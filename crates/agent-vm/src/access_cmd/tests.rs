//! `agent-vm access` in process: selection, the window, the labels and the
//! footers.
//!
//! `run_in` takes its clock and its sinks, so a case drives the *whole* command —
//! including the exit status — against a real refusal log and real sockets, with
//! no `run_with_timeout` copy (#514) and no process boundary.

use std::path::Path;

use super::*;
use crate::refusal::log::SessionsDir;
use crate::refusal::{
    Destination, EntryKey, GuestName, Kind, RefusalEntry, SessionInfo, SessionSnapshot,
};

async fn run_in_blocking(
    dir: Option<&SessionsDir>,
    project: &crate::project::ProjectDir,
    args: &Args,
    allowances: &crate::allowances::ProjectView,
    now_ms: i64,
    out: &mut impl std::io::Write,
    err: &mut impl std::io::Write,
) -> anyhow::Result<i32> {
    let route = command_route(args);
    let durable = matches!(route, CommandRoute::Revoke(RevokeRoute::Durable(_)));
    let state_root = dir.and_then(|dir| dir.path().parent().map(Path::to_path_buf));
    tokio::task::block_in_place(|| {
        let ctx = if durable {
            let root = state_root.as_deref().unwrap_or(project.path());
            CommandContext::with_directory(project, None, allowances, now_ms, route)?
                .with_state_root(root)
        } else {
            CommandContext::with_directory(project, dir, allowances, now_ms, route)?
        };
        run_in(ctx, args, out, err)
    })
}

/// 2025-10-09T08:53:20Z.
const NOW: i64 = 1_760_000_000_000;

fn session_dir(root: &Path) -> SessionsDir {
    let project = live_project(root);
    SessionsDir::open_or_create(&ProjectSession::at_state_root(&project, root).sessions_dir())
        .unwrap()
}

fn snapshot(id: &str, started_ms: i64, entries: Vec<RefusalEntry>) -> SessionSnapshot {
    let mut snapshot = SessionSnapshot::new(SessionInfo {
        id: SessionId::parse(id).unwrap(),
        pid: 4242,
        started_ms,
        socket: true,
    });
    snapshot.entries = entries;
    snapshot.rev = 1;
    snapshot
}

fn entry(id: &str, destination: Destination, last_ms: i64) -> RefusalEntry {
    RefusalEntry {
        id: id.to_owned(),
        key: EntryKey {
            kind: Kind::NetworkDenial,
            destination,
            credential: None,
        },
        layer: "tenant".into(),
        last_site: "tcp-syn".into(),
        last_ip: None,
        name: None,
        last_location: None,
        last_reason: None,
        last_revision: 1,
        count: 1,
        ignored: None,
        first_ms: last_ms,
        last_ms,
    }
}

fn address(ip: &str, port: u16) -> Destination {
    Destination::Address {
        protocol: "tcp".into(),
        ip: Some(ip.parse().unwrap()),
        port: Some(port),
    }
}

/// No store: every row keeps slice 1's ACTION text.
fn empty_view() -> crate::allowances::ProjectView {
    crate::allowances::ProjectView::empty()
}

/// Run the command with no live sockets: only the log answers.
async fn run_logged(dir: &SessionsDir, args: Args) -> (i32, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = run_in_blocking(
        Some(dir),
        &test_project(),
        &args,
        &empty_view(),
        NOW,
        &mut out,
        &mut err,
    )
    .await
    .expect("the command succeeds");
    (
        status,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// A captured project for the command's `--project` writes. It is a real
/// directory, so a store write lands in a tempdir that no assertion reads.
fn test_project() -> crate::project::ProjectDir {
    crate::project::ProjectDir::from_path_for_tests(&std::env::temp_dir())
        .expect("the temp directory is capturable")
}

const DEFAULT: Args = Args {
    command: None,
    session: None,
    all: false,
};

const ALL: Args = Args {
    command: None,
    session: None,
    all: true,
};

fn table_args() -> Args {
    DEFAULT
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn table_golden() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());

    // One address-shaped denial with DNS-cache evidence, one hostname denial
    // with a later address, one DNS query, one platform lock.
    let mut first = entry("46d712fd", address("203.0.113.10", 443), NOW - 60_000);
    first.count = 3;
    first.last_site = "tcp-syn".into();
    first.name = Some(GuestName {
        name: "api.example.com".into(),
        source: "dns-cache".into(),
        truncated: false,
    });
    let mut host = entry(
        "88f5da9d",
        Destination::Host {
            protocol: "tcp".into(),
            name: "cdn.example".into(),
            port: Some(443),
        },
        NOW - 120_000,
    );
    host.name = Some(GuestName {
        name: "cdn.example".into(),
        source: "sni".into(),
        truncated: false,
    });
    host.last_ip = Some("198.51.100.8".parse().unwrap());
    let mut dns = entry(
        "71aca03c",
        Destination::DnsName {
            name: "blocked.example".into(),
        },
        NOW - 180_000,
    );
    dns.last_site = "dns-query".into();
    dns.name = Some(GuestName {
        name: "blocked.example".into(),
        source: "dns-query".into(),
        truncated: false,
    });
    let mut locked = entry("a00b2078", address("10.0.0.7", 53), NOW - 240_000);
    locked.key.kind = Kind::PolicyLock;
    locked.layer = "platform".into();
    locked.last_site = "icmp".into();

    dir.write(&snapshot("0a1b2c3d", NOW - 300_000, vec![first, host]), NOW)
        .unwrap();
    dir.write(&snapshot("0e0f1011", NOW - 200_000, vec![dns, locked]), NOW)
        .unwrap();

    let (status, out, err) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert_eq!(
        out,
        "\
ID        KIND            DESTINATION                                                         COUNT  FIRST-SEEN         LAST-SEEN          SESSION          ACTION
46d712fd  network denial  tcp 203.0.113.10:443 · api.example.com (DNS cache, guest-supplied)  3      2025-10-09 08:52Z  2025-10-09 08:52Z  ended (unclean)  session ended; run `agent-vm access allow 46d712fd --session 0a1b2c3d --project`
88f5da9d  network denial  tcp cdn.example:443 (SNI, guest-supplied) · last IP 198.51.100.8    1      2025-10-09 08:51Z  2025-10-09 08:51Z  ended (unclean)  this hostname was seen over plain HTTP, so an allowance cannot name a port for it without allowing every name on that port
71aca03c  network denial  dns blocked.example (DNS query, guest-supplied)                     1      2025-10-09 08:50Z  2025-10-09 08:50Z  ended (unclean)  session ended; run `agent-vm access allow 71aca03c --session 0e0f1011 --project`
a00b2078  policy lock     tcp 10.0.0.7:53                                                     1      2025-10-09 08:49Z  2025-10-09 08:49Z  ended (unclean)  can't be allowed: platform policy
"
    );
    assert!(err.is_empty(), "{err}");
}

/// A credential-refusal entry: the three facts the runtime stated, and `None`
/// wherever it stated nothing.
fn credential_entry(
    id: &str,
    destination: Destination,
    last_ms: i64,
    credential: Option<&str>,
    location: Option<&str>,
    reason: Option<&str>,
) -> RefusalEntry {
    RefusalEntry {
        key: EntryKey {
            kind: Kind::CredentialRefusal,
            destination,
            credential: credential.map(str::to_owned),
        },
        last_site: "secret-violation".into(),
        last_location: location.map(str::to_owned),
        last_reason: reason.map(str::to_owned),
        ..entry(id, address("203.0.113.10", 443), last_ms)
    }
}

/// What a reader with a hidden 403 needs: which credential was refused, where it
/// was sent, and why its secret could not serve it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credential_refusal_rows_state_the_credential_the_location_and_the_reason() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let entries = vec![
        credential_entry(
            "1a000001",
            Destination::Host {
                protocol: "tcp".into(),
                name: "api.deepseek.com".into(),
                port: Some(443),
            },
            NOW - 1_000,
            Some("MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            Some("header"),
            Some("host-not-covered"),
        ),
        credential_entry(
            "1a000002",
            address("203.0.113.11", 443),
            NOW - 2_000,
            Some("OPENAI_API_KEY"),
            Some("query"),
            Some("credential-unavailable"),
        ),
        credential_entry(
            "1a000003",
            address("203.0.113.12", 443),
            NOW - 3_000,
            Some("OPENAI_API_KEY"),
            Some("trailer"),
            Some("destination-unverified"),
        ),
    ];
    dir.write(&snapshot("0a1b2c3d", NOW - 5_000, entries), NOW)
        .unwrap();

    let (status, out, err) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(err.is_empty(), "{err}");
    for expected in [
        "can't be allowed here: credential policy; MSB_AGENT_VM_ANTHROPIC_UNUSED was sent in a \
         request header, and its secret does not cover the destination",
        "can't be allowed here: credential policy; OPENAI_API_KEY was sent in the query string, \
         and the real value could not be read outside the sandbox",
        "can't be allowed here: credential policy; OPENAI_API_KEY was sent in a request trailer, \
         and the destination could not be verified",
    ] {
        assert!(out.contains(expected), "missing {expected:?} in:\n{out}");
    }
    assert_eq!(out.matches("credential refusal").count(), 3, "{out}");
}

/// A log written by a build before these fields existed: read and rendered, never
/// reported as damaged. The row says what the record said, which is nothing about
/// the credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_written_before_the_credential_fields_still_renders() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let raw = serde_json::json!({
        "v": 1,
        "evicted_sessions": 0,
        "sessions": [{
            "info": {"id": "0a1b2c3d", "pid": 1, "started_ms": NOW - 9_000, "socket": true},
            "rev": 1, "ended_ms": null, "heartbeat_ms": null,
            "suppressed": 0, "lost": 0, "gap": false,
            "entries": [{
                "id": "1a000001",
                "key": {"kind": "credential_refusal", "destination": {
                    "variant": "host", "protocol": "tcp",
                    "name": "api.deepseek.com", "port": 443}},
                "layer": "tenant", "last_site": "secret-violation", "last_ip": null,
                "name": null, "last_revision": 1, "count": 1,
                "first_ms": NOW - 1_000, "last_ms": NOW - 1_000
            }]
        }]
    });
    std::fs::write(
        dir.path().join("refusals.json"),
        serde_json::to_vec(&raw).unwrap(),
    )
    .unwrap();

    let (status, out, err) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(err.is_empty(), "an old log is not damage: {err}");
    assert!(
        out.contains("can't be allowed here: credential policy\n")
            || out
                .trim_end()
                .ends_with("can't be allowed here: credential policy"),
        "{out}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn guest_names_are_escaped_and_marked() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut sneaky = entry(
        "abcdef01",
        Destination::Host {
            protocol: "tcp".into(),
            name: "evil\nname".into(),
            port: Some(443),
        },
        NOW - 1000,
    );
    // A name that would otherwise forge a launcher line, and one that was cut.
    sneaky.name = Some(GuestName {
        name: "evil\nname".into(),
        source: "sni".into(),
        truncated: true,
    });
    dir.write(&snapshot("0a1b2c3d", NOW - 5000, vec![sneaky]), NOW)
        .unwrap();
    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(
        !out.contains("evil\nname"),
        "a guest name cannot break the line: {out}"
    );
    assert!(out.contains("guest-supplied"), "{out}");
    assert!(out.contains("name truncated"), "{out}");
    // The escaped spelling is the one every other diagnostic uses.
    assert!(
        out.contains(&crate::config::escape_str("evil\nname")),
        "{out}"
    );
}

/// Every column that can carry text a forged log chose: the ID, the protocol, the
/// destination, the name source, the site `reason()` names, and the credential it
/// names. Under the guard only the host user writes these, but the documented
/// upgrade path admits older launchers that leave `.sessions` writable to their
/// guests (AC5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_untrusted_cell_is_escaped() {
    const ESC: char = '\u{1b}';
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut sneaky = entry(
        &format!("{ESC}[31mdead"),
        Destination::Host {
            protocol: format!("tcp{ESC}[0m"),
            name: format!("evil{ESC}[2J.example"),
            port: Some(443),
        },
        NOW - 1_000,
    );
    // A policy lock names the site it locked, so the reason column carries it.
    sneaky.key.kind = Kind::PolicyLock;
    sneaky.last_site = format!("tcp-syn{ESC}[31m");
    sneaky.name = Some(GuestName {
        name: format!("evil{ESC}[2J.example"),
        source: format!("sni{ESC}[0m"),
        truncated: false,
    });
    // A credential refusal's cell carries the credential the record named, which a
    // forged record can fill with anything.
    let forged_credential = format!("evil{ESC}[31mKEY");
    let credential = credential_entry(
        "abcdef02",
        address("203.0.113.10", 443),
        NOW - 2_000,
        Some(&forged_credential),
        Some("header"),
        Some("host-not-covered"),
    );
    dir.write(
        &snapshot("0a1b2c3d", NOW - 5_000, vec![sneaky, credential]),
        NOW,
    )
    .unwrap();

    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(
        !out.contains(ESC),
        "no raw escape reaches the terminal: {out:?}"
    );
    assert!(
        out.contains("\\x1b"),
        "the escaped spelling is printed: {out:?}"
    );
    assert!(
        out.contains("can't be allowed: built-in rule tcp-syn\\x1b[31m"),
        "{out:?}"
    );
    assert!(
        out.contains("tcp\\x1b[0m evil\\x1b[2J.example:443"),
        "{out:?}"
    );
    assert!(
        out.contains("SNI") || out.contains("sni\\x1b[0m"),
        "{out:?}"
    );
    assert!(
        out.contains(&crate::config::escape_str(&forged_credential)),
        "the credential is escaped like every other untrusted cell: {out:?}"
    );

    // A session ID read from the log is validated, so a forged one does not even
    // reach the table.
    let raw = serde_json::json!({
        "v": 1,
        "evicted_sessions": 0,
        "sessions": [{
            "info": {"id": format!("{ESC}[31mdead"), "pid": 1, "started_ms": NOW, "socket": true},
            "rev": 1, "ended_ms": null, "heartbeat_ms": null,
            "suppressed": 0, "lost": 0, "gap": false, "entries": []
        }]
    });
    std::fs::write(
        dir.path().join("refusals.json"),
        serde_json::to_vec(&raw).unwrap(),
    )
    .unwrap();
    let (status, out, err) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(!out.contains(ESC) && !err.contains(ESC), "{out:?} {err:?}");
    assert!(
        err.contains("could not be used"),
        "a log whose session ID is not one is reported, not shown: {err:?}"
    );
}

/// #744: a forged ID is text from a refused guest, so it must not set the
/// table's layout or cost the viewer the whole table. 65 536 characters is where
/// `{:<width$}` gives up with "Formatting argument out of range"; 162 is well
/// before that and used to push every later column off the screen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forged_id_cannot_widen_the_table_or_panic_it() {
    for forged in ["f".repeat(162), "e".repeat(200_000)] {
        let root = tempfile::tempdir().unwrap();
        let dir = session_dir(root.path());
        let mut wide = entry(&forged, address("203.0.113.10", 443), NOW - 1_000);
        wide.last_site = "tcp-syn".into();
        // A good row in the same table, which a panic used to take with it.
        let good = entry("aaaaaaaa", address("198.51.100.8", 443), NOW - 500);
        dir.write(&snapshot("0a1b2c3d", NOW - 5_000, vec![wide, good]), NOW)
            .unwrap();

        let (status, out, err) = run_logged(&dir, table_args()).await;
        assert_eq!(status, 0, "{} wide: {out}{err}", forged.len());
        assert!(out.contains("aaaaaaaa"), "the good row survives: {out}");
        assert!(out.contains("[truncated]"), "a cut cell says so: {out}");
        // The ID column is the renderer's, not the log's: every data line's ID
        // cell is bounded, whatever the forged row holds.
        for line in out.lines().skip(1) {
            let id = line.split("  ").next().unwrap_or_default();
            assert!(
                id.chars().count() <= 120,
                "{} chars of ID: {line}",
                id.chars().count()
            );
        }
    }
}

/// #598: `reason()` escapes the untrusted text it names exactly once, and both
/// surfaces print that text, so `access allow`'s error and the table's ACTION
/// cell must show the record's bytes alike. A backslash is the discriminating
/// byte: escaping it again is visible, while a control byte's `\xNN` only gains a
/// doubled backslash.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forged_reason_is_escaped_once_in_the_error_and_the_table() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut forged = entry("abcdef01", address("203.0.113.10", 443), NOW - 1_000);
    forged.key.kind = Kind::PolicyLock;
    // Only a forged log can put a backslash in a site: a decoded record carries a
    // wire token, and `reason()` escapes whatever a forged one holds.
    forged.last_site = r"a\b".to_owned();
    dir.write(&snapshot("0a1b2c3d", NOW - 5_000, vec![forged]), NOW)
        .unwrap();

    let (status, table, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    let (status, _, error) =
        run_command(root.path(), allow("abcdef01", false), &empty_view()).await;
    assert_eq!(status, 1, "{error}");

    // The reason starts at the same words on both surfaces and ends the line in
    // the table, the parentheses in the error.
    let reason_in = |text: &str| {
        let start = text
            .find("can't be allowed: ")
            .unwrap_or_else(|| panic!("the reason is printed: {text:?}"));
        text[start..].trim_end_matches([')', '\n']).to_owned()
    };
    let in_table = reason_in(&table);
    let in_error = reason_in(&error);
    assert_eq!(in_error, in_table, "one refusal, one spelling");
    assert_eq!(in_table, r"can't be allowed: built-in rule a\\b");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn window_hides_older_than_24h_unless_all() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let recent = entry("aaaaaaa1", address("203.0.113.10", 443), NOW - 1000);
    let old = entry(
        "bbbbbbb2",
        address("203.0.113.11", 443),
        NOW - WINDOW_MS - 60_000,
    );
    dir.write(
        &snapshot("0a1b2c3d", NOW - WINDOW_MS - 120_000, vec![recent, old]),
        NOW,
    )
    .unwrap();

    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(out.contains("aaaaaaa1"), "{out}");
    assert!(!out.contains("bbbbbbb2"), "the window hides it: {out}");
    assert!(
        out.contains("Showing the last 24 hours; --all shows the whole log (1 older)"),
        "{out}"
    );

    let (status, out, _) = run_logged(&dir, ALL).await;
    assert_eq!(status, 0);
    assert!(
        out.contains("aaaaaaa1") && out.contains("bbbbbbb2"),
        "{out}"
    );
    assert!(!out.contains("Showing the last 24 hours"), "{out}");
}

/// The window is about the *last* sighting, and FIRST-SEEN is the first one.
///
/// The two are separate fields, so a window that selected on `first_ms` would
/// hide a refusal still happening now (first seen days ago) and show one that
/// stopped a day ago (first seen minutes ago as an old log is re-read). Both rows
/// below sit on opposite sides of the boundary, so the two rules disagree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_window_selects_on_the_last_sighting_not_the_first() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    // First seen 30 h ago, refused again a minute ago: inside the window.
    let mut refreshed = entry("aaaaaaa1", address("203.0.113.10", 443), NOW - 60_000);
    refreshed.first_ms = NOW - 30 * 60 * 60 * 1000;
    // First seen a minute ago, last refused the day before yesterday: outside.
    let mut lapsed = entry(
        "bbbbbbb2",
        address("203.0.113.11", 443),
        NOW - WINDOW_MS - 60_000,
    );
    lapsed.first_ms = NOW - 60_000;
    dir.write(
        &snapshot(
            "0a1b2c3d",
            NOW - 30 * 60 * 60 * 1000,
            vec![refreshed, lapsed],
        ),
        NOW,
    )
    .unwrap();

    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    let row = out
        .lines()
        .find(|line| line.starts_with("aaaaaaa1"))
        .unwrap_or_else(|| panic!("no row: {out}"));
    assert!(
        row.contains("2025-10-08 02:53Z  2025-10-09 08:52Z"),
        "FIRST-SEEN keeps the first sighting, LAST-SEEN the last: {row}"
    );
    assert!(!out.contains("bbbbbbb2"), "the window hides it: {out}");
    assert!(
        out.contains("Showing the last 24 hours; --all shows the whole log (1 older)"),
        "{out}"
    );

    let (status, out, _) = run_logged(&dir, ALL).await;
    assert_eq!(status, 0);
    assert!(out.contains("bbbbbbb2"), "--all shows it: {out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_session_id_exits_1() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    dir.write(
        &snapshot(
            "0a1b2c3d",
            NOW - 5000,
            vec![entry("aaaaaaa1", address("203.0.113.10", 443), NOW)],
        ),
        NOW,
    )
    .unwrap();
    let args = Args {
        command: None,
        session: Some("deadbeef".to_owned()),
        all: false,
    };
    let (status, out, err) = run_logged(&dir, args).await;
    assert_eq!(status, 1);
    assert!(out.is_empty(), "{out}");
    assert_eq!(
        err.trim(),
        "no session deadbeef in this project's running sessions or refusal log"
    );

    // The one accepted spelling is 8 lowercase hex.
    for bad in ["DEADBEEF", "deadbee", "deadbeef0", ""] {
        let args = Args {
            command: None,
            session: Some(bad.to_owned()),
            all: false,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert!(
            run_in_blocking(
                Some(&dir),
                &test_project(),
                &args,
                &empty_view(),
                NOW,
                &mut out,
                &mut err
            )
            .await
            .is_err(),
            "{bad:?} is not a session ID"
        );
    }

    // A known ID shows that session alone, and shows it whole.
    let args = Args {
        command: None,
        session: Some("0a1b2c3d".to_owned()),
        all: false,
    };
    let (status, out, _) = run_logged(&dir, args).await;
    assert_eq!(status, 0);
    assert!(out.contains("aaaaaaa1"), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_labels_match_the_table() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());

    // `ended`: the session told us.
    let mut ended = snapshot(
        "00000001",
        NOW - 10_000,
        vec![entry("aaaaaaa1", address("203.0.113.1", 443), NOW - 5_000)],
    );
    ended.ended_ms = Some(NOW - 1_000);
    // `ended (unclean)`: no socket, no heartbeat, no end.
    let unclean = snapshot(
        "00000002",
        NOW - 10_000,
        vec![entry("aaaaaaa2", address("203.0.113.2", 443), NOW - 5_000)],
    );
    let mut unclean = unclean;
    unclean.info.socket = false;
    // `running (no control socket)`: no socket, but a fresh heartbeat.
    let mut heartbeat = snapshot(
        "00000003",
        NOW - 10_000,
        vec![entry("aaaaaaa3", address("203.0.113.3", 443), NOW - 5_000)],
    );
    heartbeat.info.socket = false;
    heartbeat.heartbeat_ms = Some(NOW - 1_000);
    for snapshot in [&ended, &unclean, &heartbeat] {
        dir.write(snapshot, NOW).unwrap();
    }
    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    for (id, label) in [
        ("aaaaaaa1", "ended"),
        ("aaaaaaa2", "ended (unclean)"),
        ("aaaaaaa3", "running (no control socket)"),
    ] {
        let line = out
            .lines()
            .find(|line| line.starts_with(id))
            .unwrap_or_else(|| panic!("{id} has a row: {out}"));
        assert!(line.contains(label), "{id} is {label}: {line}");
    }

    // `running` and `not responding` need a real socket: one answers, one hangs.
    let responding = start_live(root.path()).await;
    let hung_dir = dir.clone();
    let hung_id = SessionId::parse("00000009").unwrap();
    let listener = tokio::net::UnixListener::bind(hung_dir.socket_path(&hung_id)).unwrap();
    let hung = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let mut logged = snapshot(
        "00000009",
        NOW - 10_000,
        vec![entry("aaaaaaa9", address("203.0.113.9", 443), NOW - 5_000)],
    );
    logged.info.socket = true;
    dir.write(&logged, NOW).unwrap();

    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    let live_line = out
        .lines()
        .find(|line| line.contains("0a1b2c3d") || line.contains(responding.id().as_str()));
    assert!(
        live_line.is_none(),
        "the live session refused nothing yet: {out}"
    );
    // The hung session's row is labelled from the socket, not from the log: the
    // fixture already carries `aaaaaaa9`, so accepting "the entry is somewhere" or
    // "some row says not responding" let the label regress unseen.
    let hung_line = out
        .lines()
        .find(|line| line.starts_with("aaaaaaa9"))
        .unwrap_or_else(|| panic!("the hung session's entry has a row: {out}"));
    assert!(
        hung_line.contains("not responding"),
        "a bound socket that does not answer is `not responding`: {hung_line}"
    );
    hung.abort();
    responding.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shared_id_is_flagged_not_renamed() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    for (session, started) in [("00000001", NOW - 20_000), ("00000002", NOW - 10_000)] {
        dir.write(
            &snapshot(
                session,
                started,
                vec![entry("deadbeef", address("203.0.113.10", 443), NOW - 1_000)],
            ),
            NOW,
        )
        .unwrap();
    }
    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    // The same ID twice, not renamed...
    assert_eq!(
        out.lines()
            .filter(|line| line.starts_with("deadbeef"))
            .count(),
        2,
        "{out}"
    );
    // ...each row's command qualifying the ID with its own session, because the
    // ID alone names both...
    for session in ["00000001", "00000002"] {
        assert!(
            out.contains(&format!(
                "agent-vm access allow deadbeef --session {session} --project"
            )),
            "{out}"
        );
    }
    // ...and flagged once.
    assert!(
        out.contains("the same refusal ID appears in more than one session: deadbeef"),
        "{out}"
    );
}

/// A state that cannot confirm a live change is offered no command at all: a
/// table that offered one would be promising a mutation `allow` refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_cannot_be_asked_offers_no_command() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());

    // `running (no control socket)`: alive (a fresh heartbeat), bound no socket.
    let mut no_socket = snapshot(
        "00000005",
        NOW - 10_000,
        vec![entry("aaaaaaa5", address("203.0.113.15", 443), NOW - 5_000)],
    );
    no_socket.info.socket = false;
    no_socket.heartbeat_ms = Some(NOW - 1_000);
    dir.write(&no_socket, NOW).unwrap();

    // `not responding`: the socket is bound and never answers.
    let hung_id = SessionId::parse("00000006").unwrap();
    let listener = tokio::net::UnixListener::bind(dir.socket_path(&hung_id)).unwrap();
    let hung = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    let mut logged = snapshot(
        "00000006",
        NOW - 10_000,
        vec![entry("aaaaaaa6", address("203.0.113.16", 443), NOW - 5_000)],
    );
    logged.info.socket = true;
    dir.write(&logged, NOW).unwrap();

    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    for (refusal, state) in [
        ("aaaaaaa5", "running (no control socket)"),
        ("aaaaaaa6", "not responding"),
    ] {
        let row = out
            .lines()
            .find(|line| line.starts_with(refusal))
            .unwrap_or_else(|| panic!("{refusal} has a row: {out}"));
        assert!(row.contains(state), "{refusal} is {state}: {row}");
        assert!(
            row.ends_with("session cannot confirm live change; relaunch with --allow-egress"),
            "{row}"
        );
        assert!(
            !row.contains("agent-vm access allow"),
            "a session that cannot confirm offers no command: {row}"
        );
    }
    hung.abort();
}

/// The two time columns are two fields: a destination refused again keeps its
/// first sighting, so `FIRST-SEEN` cannot be `LAST-SEEN` rewritten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_seen_is_its_own_column_and_keeps_the_evidence_markers() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut repeated = entry("46d712fd", address("203.0.113.10", 443), NOW - 60_000);
    repeated.first_ms = NOW - 600_000;
    repeated.count = 2;
    repeated.name = Some(GuestName {
        name: "api.example.com".into(),
        source: "dns-cache".into(),
        truncated: false,
    });
    dir.write(&snapshot("00000001", NOW - 700_000, vec![repeated]), NOW)
        .unwrap();

    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    let header = out.lines().next().expect("a header line");
    assert!(
        header.find("FIRST-SEEN") < header.find("LAST-SEEN"),
        "FIRST-SEEN comes before LAST-SEEN: {header}"
    );
    let row = out
        .lines()
        .find(|line| line.starts_with("46d712fd"))
        .unwrap_or_else(|| panic!("no row: {out}"));
    // Cells are two spaces apart and none holds two in a row, so this is the
    // column split the header describes.
    let cells: Vec<&str> = row.split("  ").filter(|cell| !cell.is_empty()).collect();
    assert_eq!(cells.len(), 8, "{row}");
    assert_eq!(cells[3], "2", "COUNT: {row}");
    assert_eq!(cells[4], "2025-10-09 08:43Z", "FIRST-SEEN: {row}");
    assert_eq!(cells[5], "2025-10-09 08:52Z", "LAST-SEEN: {row}");
    assert!(
        cells[2].contains("api.example.com (DNS cache, guest-supplied)"),
        "DESTINATION keeps the evidence markers: {row}"
    );
}

/// A refusal ID becomes a command word, so only the 8-hex spelling the feed
/// assigns may reach the ACTION cell. A log the guest can write must not be able
/// to make `access` print a command (AC5).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_refusal_id_never_becomes_a_command() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let forged = entry("$(id)", address("203.0.113.10", 443), NOW - 60_000);
    dir.write(&snapshot("00000001", NOW - 300_000, vec![forged]), NOW)
        .unwrap();

    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(
        out.contains("cannot build allow command: malformed refusal ID"),
        "{out}"
    );
    // The row is still shown — it is a refusal — but it names no command.
    let row = out
        .lines()
        .find(|line| line.starts_with("$(id)"))
        .unwrap_or_else(|| panic!("no row: {out}"));
    assert!(!row.contains("agent-vm access allow"), "{row}");
    let action = row.split("  ").filter(|cell| !cell.is_empty()).last();
    assert_eq!(
        action,
        Some("cannot build allow command: malformed refusal ID"),
        "{row}"
    );

    // Nor does a malformed ID reach the mutation: it is parsed before anything is
    // looked up, so the same spelling rule decides both what is printed and what
    // runs.
    let view = live_view(root.path());
    let (status, out, err) = run_command(root.path(), allow("$(id)", false), &view).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains("`<ID>` takes an 8-hex refusal ID"), "{err}");
    assert!(
        !err.contains("$(id)"),
        "an untrusted ID is never echoed: {err}"
    );
    assert_eq!(live_view(root.path()).allowances().len(), 0, "no record");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_project_prints_no_refusals_and_creates_nothing() {
    let root = tempfile::tempdir().unwrap();
    // No `.sessions` directory at all: the command must not create one.
    let path = root.path().join("ab12cd34ef56.sessions");
    assert!(!path.exists());
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = run_in_blocking(
        None,
        &test_project(),
        &table_args(),
        &empty_view(),
        NOW,
        &mut out,
        &mut err,
    )
    .await
    .unwrap();
    assert_eq!(status, 0);
    assert_eq!(
        String::from_utf8(out).unwrap(),
        "No refusals in the last 24 hours.\n"
    );
    assert!(err.is_empty());
    assert!(!path.exists(), "reading a project creates nothing");

    // An empty log reads the same way, and still creates nothing new.
    let dir = session_dir(root.path());
    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert_eq!(out, "No refusals in the last 24 hours.\n");
    assert_eq!(
        std::fs::read_dir(dir.path()).unwrap().count(),
        0,
        "reading an empty log writes nothing at all"
    );

    // A directory that is not host-only is an error, not an empty answer.
    let loose = root.path().join("loose");
    std::fs::create_dir(&loose).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(SessionsDir::open(&loose).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_session_is_listed_before_it_has_ended() {
    let root = tempfile::tempdir().unwrap();
    let live = start_live(root.path()).await;
    let dir = session_dir(root.path());
    let (status, _, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    // A session that has refused nothing has no row, but it is not an error and
    // it is not reported as absent by `--session`.
    let args = Args {
        command: None,
        session: Some(live.id().as_str().to_owned()),
        all: false,
    };
    let (status, out, err) = run_logged(&dir, args).await;
    assert_eq!(status, 0, "{err}");
    assert_eq!(out, "No refusals in the last 24 hours.\n");
    live.finish().await;
}

/// Start a session with a temporary store: no test may touch the real
/// `~/.config/agent-vm` (R13).
async fn start_live(root: &Path) -> crate::session_control::LiveSession {
    start_live_ignoring(root, &[]).await
}

/// [`start_live`] with the session's declared ignores (ADR-0088), fixed before
/// the feed follows anything.
async fn start_live_ignoring(
    root: &Path,
    pairs: &[(&str, &str)],
) -> crate::session_control::LiveSession {
    let session = project(root);
    let project = crate::project::ProjectDir::from_path_for_tests(root).expect("a project");
    let store = crate::allowances::StoreHandle::at_for_tests(&root.join("allowances-store"));
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    crate::session_control::LiveSession::start(
        &session,
        crate::session_control::LiveSetup {
            project: &project,
            store,
            plan,
            ignores: crate::ignores::DeclaredIgnores::for_tests(pairs),
            adopted: &[],
            narrowing: crate::effective_egress::EgressNarrowing::default(),
        },
    )
}

fn project(root: &Path) -> ProjectSession {
    ProjectSession::at_state_root(&live_project(root), root)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn footers_report_suppressed_lost_and_gap_never_as_rows() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut noisy = snapshot(
        "00000001",
        NOW - 10_000,
        vec![entry("aaaaaaa1", address("203.0.113.10", 443), NOW - 1_000)],
    );
    noisy.suppressed = 12;
    noisy.lost = 3;
    noisy.gap = true;
    dir.write(&noisy, NOW).unwrap();
    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert_eq!(
        out.lines()
            .filter(|line| line.starts_with("aaaaaaa1"))
            .count(),
        1,
        "one row: {out}"
    );
    assert!(out.contains("12 refusal(s) were not recorded"), "{out}");
    assert!(
        out.contains("3 refusal(s) to destinations beyond the per-session limit"),
        "{out}"
    );
    assert!(
        out.contains("some refusals were missed (count unknown)"),
        "{out}"
    );
    // None of the three became a row: one row and one header line.
    assert_eq!(out.lines().count(), 1 + 1 + 3, "{out}");
}

/// The counters are properties of a *session*, not of the rows the window happens
/// to show. A session whose only news is a `suppressed` count, or whose every
/// entry is older than the window, has nothing to put in the table — and used to
/// be dropped before the footers and the "K older" count were computed, so its
/// counters vanished and it was missing from the count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_outside_the_window_still_reports_its_footers_and_its_old_entries() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    // Nothing to show as a row: no entries at all, one suppressed counter. No
    // socket, but a fresh heartbeat, so the session is live and its record is
    // kept (an empty socketless session with a stale heartbeat is pruned).
    let mut counters_only = snapshot("00000002", NOW - 10_000, Vec::new());
    counters_only.info.socket = false;
    counters_only.heartbeat_ms = Some(NOW - 1_000);
    counters_only.suppressed = 5;
    dir.write(&counters_only, NOW).unwrap();
    // Nothing recent: every entry is older than the window, and there are two.
    let mut stale = snapshot(
        "00000003",
        NOW - WINDOW_MS - 200_000,
        vec![
            entry(
                "bbbbbbb1",
                address("203.0.113.11", 443),
                NOW - WINDOW_MS - 100_000,
            ),
            entry(
                "bbbbbbb2",
                address("203.0.113.12", 443),
                NOW - WINDOW_MS - 100_000,
            ),
        ],
    );
    stale.gap = true;
    dir.write(&stale, NOW).unwrap();

    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(out.contains("No refusals in the last 24 hours."), "{out}");
    assert!(
        out.contains("session 00000002: 5 refusal(s) were not recorded"),
        "a counter with no row is still reported: {out}"
    );
    assert!(
        out.contains("session 00000003: some refusals were missed"),
        "{out}"
    );
    assert!(
        out.contains("--all shows the whole log (2 older)"),
        "a wholly old session is counted, not omitted: {out}"
    );
    assert!(!out.contains("bbbbbbb1"), "{out}");

    // ...and `--all` shows them.
    let (status, out, _) = run_logged(&dir, ALL).await;
    assert_eq!(status, 0);
    assert!(
        out.contains("bbbbbbb1") && out.contains("bbbbbbb2"),
        "{out}"
    );
}

/// The eviction footer needs a log that really evicted something: the count is the
/// writer's, not the reader's guess.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_evicted_session_is_reported_in_the_footer() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    // Five sessions of `MAX_ENTRIES_PER_SESSION` entries: 2,560 against the
    // 2,048-entry bound, so a write has to evict.
    for index in 0..5u8 {
        let id = format!("0000000{index}");
        let mut snapshot = snapshot(&id, NOW - 20_000, Vec::new());
        // Ended, so the eviction is a record that is gone and is counted; a live
        // session's eviction is not (its owner writes it back).
        snapshot.ended_ms = Some(NOW - 10_000);
        snapshot.entries = (0..crate::refusal::MAX_ENTRIES_PER_SESSION)
            .map(|port| {
                entry(
                    &format!("{index}{:07x}", port % 0xf00000),
                    address("203.0.113.10", 1024 + port as u16),
                    NOW - 1_000,
                )
            })
            .collect();
        dir.write(&snapshot, NOW).unwrap();
    }
    let evicted = dir.read().unwrap().evicted_sessions;
    assert!(evicted > 0, "the log had to evict: {evicted}");

    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(
        out.contains(&format!(
            "{evicted} session(s) were evicted from the refusal log to keep it bounded"
        )),
        "{out}"
    );
}

/// ADR-0064 decision 2 and USAGE's degradation table: a log a *newer* agent-vm
/// wrote is read, and one warning says so — the reader is otherwise unable to
/// tell rows this build decoded from records a later shape introduced and this
/// one dropped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_version_log_is_read_with_one_warning_and_never_replaced() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut snapshot = snapshot(
        "0a1b2c3d",
        NOW - 120_000,
        vec![entry("aaaaaaa1", address("203.0.113.10", 443), NOW - 1_000)],
    );
    snapshot.ended_ms = Some(NOW - 60_000);
    dir.write(&snapshot, NOW).unwrap();

    // Exactly what a later build's file looks like to this one: the version
    // alone is newer; the shape is this build's.
    let record = dir.record();
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    value["v"] = serde_json::json!(99);
    let bytes = serde_json::to_vec(&value).unwrap();
    std::fs::write(&record, &bytes).unwrap();

    let (status, out, err) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(out.contains("aaaaaaa1"), "the rows are still read: {out}");
    assert_eq!(
        err.matches("was written by a newer agent-vm").count(),
        1,
        "one warning, naming the file: {err:?}"
    );
    assert!(
        err.contains("refusals.json"),
        "the warning names the file: {err:?}"
    );
    assert_eq!(
        std::fs::read(&record).unwrap(),
        bytes,
        "reading a newer log never replaces it"
    );
}

// ---------------------------------------------------------------------------
// ADR-0065: the ACTION cell of a covered row
// ---------------------------------------------------------------------------

/// Run with a store in force.
async fn run_with(
    dir: &SessionsDir,
    allowances: &crate::allowances::ProjectView,
) -> (i32, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = run_in_blocking(
        Some(dir),
        &test_project(),
        &DEFAULT,
        allowances,
        NOW,
        &mut out,
        &mut err,
    )
    .await
    .expect("the command succeeds");
    (
        status,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// A covered row names the record and says application is *not* confirmed; an
/// uncovered row keeps slice 1's text byte for byte.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn covered_row_says_recorded_not_confirmed() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    // The address's own record covers it.
    let covered = entry("46d712fd", address("203.0.113.10", 443), NOW - 60_000);
    // A hostname's record covers it, through SNI.
    let mut host = entry(
        "88f5da9d",
        Destination::Host {
            protocol: "tcp".into(),
            name: "cdn.example".into(),
            port: Some(443),
        },
        NOW - 120_000,
    );
    host.name = Some(GuestName {
        name: "cdn.example".into(),
        source: "sni".into(),
        truncated: false,
    });
    // The name was TLS-verified at this site, which is what makes an exact
    // record a claim `covers` will make.
    host.last_site = "tls-sni".into();
    // Nothing recorded names this one.
    let uncovered = entry("a00b2078", address("10.0.0.7", 8443), NOW - 240_000);
    dir.write(
        &snapshot("0a1b2c3d", NOW - 300_000, vec![covered, host, uncovered]),
        NOW,
    )
    .unwrap();

    let view = crate::allowances::ProjectView::for_tests(
        &["tcp://[203.0.113.10/32]:443", "cdn.example"],
        NOW - 60_000,
        None,
    );
    let (status, out, err) = run_with(&dir, &view).await;
    assert_eq!(status, 0);
    assert!(err.is_empty(), "{err}");
    let action = |id: &str| -> String {
        out.lines()
            .find(|line| line.starts_with(id))
            .unwrap_or_else(|| panic!("no row {id}: {out}"))
            .split("  ")
            .filter(|cell| !cell.is_empty())
            .last()
            .unwrap()
            .to_owned()
    };
    assert_eq!(
        action("46d712fd"),
        "recorded project allowance tcp://[203.0.113.10/32]:443 (2025-10-09 08:52Z); not confirmed for this session"
    );
    assert_eq!(
        action("88f5da9d"),
        "recorded project allowance cdn.example (2025-10-09 08:52Z); not confirmed for this session"
    );
    // Slice 1's text is gone: no record names it, so the row offers the one
    // command that would create one, qualified by its own session.
    assert_eq!(
        action("a00b2078"),
        "session ended; run `agent-vm access allow a00b2078 --session 0a1b2c3d --project`"
    );
    // The claim is about a file, never about the session: the old wording that
    // promised nothing must not survive on a covered row.
    assert!(!out.contains("; allowed"));
}

/// #745: a record in the store that this session has not applied is one command
/// from a live grant, so a session that can confirm one names it. A session that
/// cannot keeps the sentence and no command: `--project` would only rewrite the
/// record that already names the destination.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recorded_row_offers_the_live_command_to_a_running_session() {
    let root = tempfile::tempdir().unwrap();
    let live = start_fixture(root.path(), None).await;
    let id = ingest_denial(&live);
    let sid = live.id().as_str().to_owned();
    // The record exists; the live session's snapshot does not hold it, which is
    // the state of every session that was running when a `--project` grant was
    // recorded.
    let view = crate::allowances::ProjectView::for_tests(
        &["tcp://[203.0.113.10/32]:443"],
        NOW - 60_000,
        None,
    );
    let dir = session_dir(root.path());

    let (status, out, err) = run_with(&dir, &view).await;
    assert_eq!(status, 0, "{out}{err}");
    let row = out
        .lines()
        .find(|line| line.starts_with(&id))
        .unwrap_or_else(|| panic!("no row {id}: {out}"));
    assert!(
        row.contains("recorded project allowance tcp://[203.0.113.10/32]:443"),
        "{row}"
    );
    assert!(
        row.contains(&format!("run `agent-vm access allow {id} --session {sid}`")),
        "a running session names the live command: {row}"
    );
    assert!(
        !row.contains("--project"),
        "the record already names it, so no second record is offered: {row}"
    );

    live.finish().await;
    let (status, out, err) = run_with(&dir, &view).await;
    assert_eq!(status, 0, "{out}{err}");
    let row = out
        .lines()
        .find(|line| line.starts_with(&id))
        .unwrap_or_else(|| panic!("no row {id}: {out}"));
    assert!(row.contains("recorded project allowance"), "{row}");
    assert!(
        !row.contains("agent-vm access allow"),
        "an ended session cannot apply it: {row}"
    );
}

/// One store problem is one `warning:` line, and it changes no row: the table
/// is what the log says either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_problem_is_one_warning() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let row = entry("46d712fd", address("203.0.113.10", 443), NOW - 60_000);
    dir.write(&snapshot("0a1b2c3d", NOW - 300_000, vec![row]), NOW)
        .unwrap();

    let view = crate::allowances::ProjectView::for_tests(
        &[],
        NOW - 60_000,
        Some(
            "project allowances not applied: \"/home/a/.config/agent-vm/allowances.json\" could not be used (not a JSON document this build reads); this version does not repair it — move it aside to start over",
        ),
    );
    let (status, out, err) = run_with(&dir, &view).await;
    assert_eq!(status, 0, "{out}");
    assert_eq!(
        err.lines()
            .filter(|line| line.starts_with("warning: "))
            .count(),
        1,
        "{err}"
    );
    assert!(err.contains("allowances.json"), "{err}");
    // Not covered, so the row offers the command that would cover it and claims
    // no record.
    assert!(
        out.contains("run `agent-vm access allow 46d712fd --session 0a1b2c3d --project`"),
        "{out}"
    );
    assert!(!out.contains("recorded project allowance"), "{out}");
}

// ---------------------------------------------------------------------------
// Group C: `access allow|allowances|revoke` (PR 2)
// ---------------------------------------------------------------------------

use crate::allowances::ProjectView;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn live_project(root: &Path) -> crate::project::ProjectDir {
    crate::project::ProjectDir::from_path_for_tests(root).unwrap()
}

/// The view the CLI writes through: the same directory the live session's store
/// handle points at, so a `--project` write and a later read agree.
fn live_view(root: &Path) -> ProjectView {
    let project = live_project(root);
    ProjectView::at_dir_for_tests(
        &root.join("allowances-store"),
        &crate::image_pin::ProjectId::of(&project),
    )
}

/// A policy updater a test can fail or count, sharing one revision counter.
#[derive(Default)]
struct Updater {
    calls: AtomicUsize,
    fail: AtomicBool,
    unsupported: AtomicBool,
    seen: Mutex<Vec<microsandbox::NetworkPolicy>>,
}

impl Updater {
    fn handle(self: &Arc<Self>) -> crate::allowances::PolicyUpdater {
        let updater = Arc::clone(self);
        Arc::new(move |policy| {
            let updater = Arc::clone(&updater);
            Box::pin(async move {
                if updater.unsupported.load(Ordering::SeqCst) {
                    return Err(microsandbox::MicrosandboxError::Unsupported {
                        op: microsandbox::Operation::SandboxUpdateNetworkPolicy,
                        reason: microsandbox::UnsupportedReason::NotAvailable("test".to_owned()),
                    });
                }
                if updater.fail.load(Ordering::SeqCst) {
                    return Err(microsandbox::MicrosandboxError::ControlStateChanged);
                }
                updater.seen.lock().unwrap().push(policy);
                let previous = updater.calls.fetch_add(1, Ordering::SeqCst);
                Ok(previous as u64 + 2)
            })
        })
    }
}

/// Start a live session over `root`'s sessions directory, optionally attaching a
/// test updater (the launcher's `follow` does this after `create`).
async fn start_fixture(
    root: &Path,
    updater: Option<crate::allowances::PolicyUpdater>,
) -> crate::session_control::LiveSession {
    start_fixture_with_ignores(
        root,
        &[],
        updater,
        crate::ignores::DeclaredIgnores::default(),
    )
    .await
}

/// Ingest one `tcp-syn` denial and return its refusal ID.
fn ingest_denial(live: &crate::session_control::LiveSession) -> String {
    // The session refuses any record older than its own start, so the timestamp
    // is "now" rather than the command's injected clock.
    let now_ms = crate::refusal::feed::now_ms();
    let record = microsandbox::logs::NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(now_ms).unwrap(),
        s: microsandbox::logs::LogSource::Network,
        event: microsandbox::logs::NetworkLogEvent::Refusal(microsandbox::logs::NetworkRefusal {
            site: microsandbox::logs::RefusalSite::TcpSyn,
            layer: microsandbox::logs::RefusalLayer::Tenant,
            protocol: microsandbox_types::Protocol::Tcp,
            dst_ip: Some("203.0.113.10".parse().unwrap()),
            dst_port: Some(443),
            name: None,
            name_source: microsandbox::logs::NameSource::Absent,
            revision: 1,
            credential: None,
            location: None,
            reason: None,
        }),
    };
    let feed = live.refusals().expect("a live refusal feed");
    let mut dirty = false;
    assert!(feed.ingest(&record, &mut dirty, now_ms).is_some());
    feed.snapshot().entries[0].id.clone()
}

async fn run_command(
    root: &Path,
    command: AccessSubcommand,
    view: &ProjectView,
) -> (i32, String, String) {
    let dir = session_dir(root);
    let args = Args {
        command: Some(command),
        session: None,
        all: false,
    };
    let project = live_project(root);
    let route = command_route(&args);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let durable = matches!(route, CommandRoute::Revoke(RevokeRoute::Durable(_)));
    let ctx = if durable {
        CommandContext::with_directory(&project, None, view, NOW, route)
            .unwrap()
            .with_state_root(root)
    } else {
        CommandContext::with_directory(&project, Some(&dir), view, NOW, route).unwrap()
    };
    let status = tokio::task::block_in_place(|| run_in(ctx, &args, &mut out, &mut err))
        .expect("the command succeeds");
    (
        status,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn allow(id: &str, project: bool) -> AccessSubcommand {
    AccessSubcommand::Allow(AllowArgs {
        id: id.to_owned(),
        project,
        session: None,
    })
}

fn allow_in_session(id: &str, project: bool, session: &str) -> AccessSubcommand {
    AccessSubcommand::Allow(AllowArgs {
        id: id.to_owned(),
        project,
        session: Some(session.to_owned()),
    })
}

fn revoke_in_session(destination: &str, session: &str) -> AccessSubcommand {
    AccessSubcommand::Revoke(RevokeArgs {
        destination: destination.to_owned(),
        project: false,
        session_only: false,
        session: Some(session.to_owned()),
    })
}

/// C1: `allow` (session), `allow --project`, the table's applied row, the
/// listing, and `revoke`, all in process against one live session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_session_and_project_end_to_end_in_process() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let id = ingest_denial(&live);
    let view = live_view(root.path());

    // Before any allowance, the refusal's row offers both scopes and names this
    // session in each command.
    let sid = live.id().as_str();
    let (status, table, err) = run_logged(&session_dir(root.path()), table_args()).await;
    assert_eq!(status, 0, "{err}");
    assert!(
        table.contains(&format!(
            "run `agent-vm access allow {id} --session {sid}` (session) or `agent-vm access \
             allow {id} --session {sid} --project`"
        )),
        "{table}"
    );

    // A plain allow changes the session only.
    let (status, out, err) = run_command(root.path(), allow(&id, false), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("allowed tcp://[203.0.113.10/32]:443"), "{out}");
    assert!(out.contains("policy revision 2"), "{out}");
    // Nothing was recorded for the project.
    assert_eq!(view.allowances().len(), 0);

    // The row says applied, with the revision.
    let (_, table, _) = run_command(
        root.path(),
        AccessSubcommand::Allowances(AllowancesArgs { session: None }),
        &view,
    )
    .await;
    assert!(table.contains("session"), "{table}");
    assert!(table.contains("applied (rev 2)"), "{table}");

    // `--project` on the same destination records it, without another swap.
    let (status, out, err) = run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("and recorded for this project"), "{out}");
    assert_eq!(updater.calls.load(Ordering::SeqCst), 1, "no second swap");
    assert_eq!(
        live_view(root.path()).allowances().len(),
        1,
        "the project record was written"
    );

    // `access` renders the applied project allowance for this session.
    let (status, table, _) = run_logged(&session_dir(root.path()), table_args()).await;
    assert_eq!(status, 0);
    assert!(
        table.contains("applied project allowance tcp://[203.0.113.10/32]:443")
            && table.contains("allowed in this session (rev 2)"),
        "{table}"
    );

    // Revoke both: the destination leaves this session's policy.
    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: false,
            session_only: false,
            session: None,
        }),
        &view,
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("revoked tcp://[203.0.113.10/32]:443"), "{out}");
    assert_eq!(updater.calls.load(Ordering::SeqCst), 2);
    let (_, table, _) = run_logged(&session_dir(root.path()), table_args()).await;
    assert!(
        !table.contains("applied"),
        "the row is no longer applied: {table}"
    );
    live.finish().await;
}

/// C2: an older runtime records the allowance for the next launch and exits 0;
/// a store that cannot be written exits 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn older_runtime_without_policy_update_yields_next_launch_grant_and_never_fails() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    updater.unsupported.store(true, Ordering::SeqCst);
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let id = ingest_denial(&live);
    let view = live_view(root.path());
    let (status, out, err) = run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("recorded"), "{out}");
    assert_eq!(live_view(root.path()).allowances().len(), 1);
    live.finish().await;

    // A damaged store is a failure, not a silent no-op.
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    updater.unsupported.store(true, Ordering::SeqCst);
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let id = ingest_denial(&live);
    let store_dir = root.path().join("allowances-store");
    std::fs::create_dir(&store_dir).unwrap();
    std::fs::write(store_dir.join("allowances.json"), b"not json").unwrap();
    let view = live_view(root.path());
    let (status, _, err) = run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(status, 1, "{err}");
    assert!(err.contains("could not be used"), "{err}");
    live.finish().await;
}

/// C3: a runtime failure writes no record; a store failure after the runtime
/// confirmed demotes to session scope and every later render says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_grant_writes_no_record_when_live_session_cannot_confirm() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    updater.fail.store(true, Ordering::SeqCst);
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let id = ingest_denial(&live);
    let view = live_view(root.path());
    let (status, _, err) = run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(status, 1, "{err}");
    assert!(
        err.contains("the runtime could not apply the change"),
        "{err}"
    );
    // The store itself is untouched: a stale view would agree with any bug, so
    // the file's absence is the assertion (and kills the mutant that records on
    // a runtime failure).
    assert!(
        !root
            .path()
            .join("allowances-store/allowances.json")
            .exists(),
        "no record was written"
    );
    assert_eq!(
        live_view(root.path()).allowances().len(),
        0,
        "the store was not written"
    );
    live.finish().await;
}

/// C3(d): the runtime applies it, the store cannot record it, and `access`,
/// `access allowances` and `access egress` render the demoted session-only
/// status afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applied_not_recorded_demotes_to_session_scope_across_subsequent_access_allowances_and_egress_calls()
 {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let id = ingest_denial(&live);
    // An authority directory another account could write: the writer refuses.
    use std::os::unix::fs::PermissionsExt as _;
    let store_dir = root.path().join("allowances-store");
    std::fs::create_dir(&store_dir).unwrap();
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let view = live_view(root.path());

    let (status, _, err) = run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(status, 1, "{err}");
    assert!(
        err.contains("applied session allowance tcp://[203.0.113.10/32]:443")
            && err.contains("applied to this session only (rev 2), not recorded for the project:"),
        "{err}"
    );
    // Both later renders carry the demotion.
    let (_, table, _) = run_logged(&session_dir(root.path()), table_args()).await;
    assert!(
        table.contains("applied to this session only (rev 2), not recorded for the project:"),
        "{table}"
    );
    let (_, listing, _) = run_command(
        root.path(),
        AccessSubcommand::Allowances(AllowancesArgs { session: None }),
        &view,
    )
    .await;
    assert!(
        listing.contains("not recorded for the project") && listing.contains("rev 2"),
        "{listing}"
    );
    // `access egress` keeps the row in the session tier at the revision the
    // runtime confirmed, never the project tier the record does not carry.
    let session_id = live.id().as_str().to_owned();
    let (status, egress, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 0, "{err}");
    assert_eq!(
        egress,
        format!(
            "Session {session_id} (policy rev 2)\n\
DESTINATION      PORTS    VIA  SOURCE             STATUS\n\
203.0.113.10/32  tcp:443  -    session allowance  applied (rev 2)\n\
DNS: denied\n"
        )
    );
    live.finish().await;
}

/// C4: an unconfirmed revoke deletes the project record, keeps memory, names the
/// session and the hard cut, and exits 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_exits_nonzero_and_names_session_when_unconfirmed() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let id = ingest_denial(&live);
    let view = live_view(root.path());
    run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(live_view(root.path()).allowances().len(), 1);
    let before = live.allowances().snapshot();

    updater.fail.store(true, Ordering::SeqCst);
    let (status, _, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: false,
            session_only: false,
            session: None,
        }),
        &view,
    )
    .await;
    assert_eq!(status, 1, "row:revoke-unconfirmed-succeeds {err}");
    assert!(err.contains("could not confirm revoking"), "{err}");
    assert!(
        err.contains("Stopping the session is the guaranteed hard cut"),
        "{err}"
    );
    assert_eq!(
        live_view(root.path()).allowances().len(),
        0,
        "the project record is still deleted"
    );
    assert_eq!(
        live.allowances().snapshot(),
        before,
        "unconfirmed removes no in-memory entry"
    );
    live.finish().await;
}

/// C5: siblings are named with their exact states before and after, and are not
/// changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn siblings_are_named_before_and_after_with_exact_states() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let target = start_fixture(root.path(), Some(updater.handle())).await;
    let sibling = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let id = ingest_denial(&target);
    let view = live_view(root.path());

    let (status, out, err) = run_command(root.path(), allow(&id, false), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    let sibling_id = sibling.id().as_str();
    for line in out.lines().filter(|line| line.contains("sibling sessions")) {
        assert!(line.contains(&format!("{sibling_id} (running)")), "{line}");
    }
    assert_eq!(
        out.matches("sibling sessions").count(),
        2,
        "named before and after: {out}"
    );
    // The sibling's own policy never changed.
    assert!(sibling.allowances().snapshot().session.is_empty());
    target.finish().await;
    sibling.finish().await;
}

/// C5 / B-S2 / C-M5: the sibling line names **all five** states, and an offline
/// revoke names its siblings too.
///
/// The five labels come from the same rule the table uses, so a `row.label`
/// replaced by a literal `"running"` has to fail here — that is the mutant this
/// test exists to kill. The offline half is the case the ticket names as the
/// reason target-only is acceptable: a project whose sessions have all ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn siblings_are_named_in_every_state_and_offline_revoke_names_them() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let now = NOW;
    // Five sessions, one per label, plus the target of the live change.
    let mut wanted = Vec::new();
    let mut cases: Vec<(String, String, SessionSnapshot)> = Vec::new();
    for (index, label) in [
        "running",
        "running (no control socket)",
        "not responding",
        "ended",
        "ended (unclean)",
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("0000000{index}");
        let entry_id = format!("aaaaaaa{index}");
        let mut snap = snapshot(
            &id,
            now - 10_000,
            vec![entry(&entry_id, address("203.0.113.10", 443), now - 5_000)],
        );
        match label {
            "running" => {}
            "running (no control socket)" => {
                snap.info.socket = false;
                snap.heartbeat_ms = Some(now - 1_000);
            }
            "not responding" => {
                // A bound socket that never answers: discovery dials it and its
                // `EXCHANGE_TIMEOUT` expires, which is the only way to produce
                // this label (see the hung listener below).
                snap.heartbeat_ms = Some(now - 1_000);
            }
            "ended" => snap.ended_ms = Some(now - 1_000),
            _ => snap.info.socket = false,
        }
        cases.push((id, label.to_owned(), snap));
        wanted.push(entry_id);
    }
    for (_, _, snap) in &cases {
        dir.write(snap, now).unwrap();
    }
    // The `not responding` session's socket accepts and never answers.
    let hung_id = SessionId::parse(&cases[2].0).unwrap();
    let listener = tokio::net::UnixListener::bind(dir.socket_path(&hung_id)).unwrap();
    let hung = tokio::spawn(async move {
        let mut streams = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            streams.push(stream);
        }
    });
    // The target for the live path is the one `running` session; its own row is
    // not a sibling, so four labels must appear beside the change.
    let view = empty_view();
    let args = AccessSubcommand::Allow(AllowArgs {
        id: wanted[0].clone(),
        project: false,
        session: None,
    });
    let (status, out, err) = run_command(root.path(), args, &view).await;
    assert!(status != 0, "the stale socket cannot confirm: {out}{err}");
    let before = out
        .lines()
        .find(|line| line.starts_with("sibling sessions (not targeted"))
        .unwrap_or_else(|| panic!("a before line: {out}{err}"));
    for (id, label) in cases.iter().map(|(id, label, _)| (id, label)) {
        if id == &cases[0].0 {
            assert!(
                !before.contains(&format!("{id} ({label})")),
                "the target is not a sibling"
            );
            continue;
        }
        assert!(
            before.contains(&format!("{id} ({label})")),
            "row:sibling-label-hardcoded {label}: {before}"
        );
    }
    hung.abort();

    // Offline: every session has ended, so `revoke` has no target — and must
    // still name them.
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut ended = snapshot(
        "0000000a",
        now - 10_000,
        vec![entry("aaaaaa0a", address("203.0.113.20", 443), now - 5_000)],
    );
    ended.ended_ms = Some(now - 1_000);
    dir.write(&ended, now).unwrap();
    let mut unclean = snapshot("0000000b", now - 10_000, Vec::new());
    unclean.info.socket = false;
    dir.write(&unclean, now).unwrap();
    let offline_view = live_view(root.path());
    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.20/32]:443".to_owned(),
            project: false,
            session_only: false,
            session: None,
        }),
        &offline_view,
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        out.contains("no session is active"),
        "the offline answer: {out}"
    );
    for line in out.lines().filter(|line| line.contains("sibling sessions")) {
        assert!(line.contains("0000000a (ended)"), "{line}");
        assert!(line.contains("0000000b (ended (unclean))"), "{line}");
    }
    assert_eq!(
        out.matches("sibling sessions").count(),
        2,
        "named before and after the offline change: {out}"
    );
}

/// B01: a revoke of a destination that only the launch's own authority admits is
/// reported as *still allowed*, never as "not in force", and claims no revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_of_a_launch_configured_destination_is_not_reported_as_gone() {
    let root = tempfile::tempdir().unwrap();
    let session = project(root.path());
    let live_project = live_project(root.path());
    let store = crate::allowances::StoreHandle::at_for_tests(&root.path().join("allowances-store"));
    let plan = crate::network::plan_for_tests(&["tcp://[203.0.113.0/24]:443"], false)
        .live_policy_plan(None);
    let live = crate::session_control::LiveSession::start(
        &session,
        crate::session_control::LiveSetup {
            project: &live_project,
            store,
            plan,
            ignores: crate::ignores::DeclaredIgnores::default(),
            adopted: &[],
            narrowing: crate::effective_egress::EgressNarrowing::default(),
        },
    );
    let view = live_view(root.path());
    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.0/24]:443".to_owned(),
            project: false,
            session_only: false,
            session: None,
        }),
        &view,
    )
    .await;
    assert_eq!(status, 0, "the honest answer is not a failure: {out}{err}");
    assert!(
        out.contains("is not a session or project allowance of session"),
        "{out}"
    );
    assert!(
        out.contains("still allowed by this launch's own --allow-egress or [network] authority"),
        "{out}"
    );
    assert!(!out.contains("not in force"), "the false claim: {out}");
    assert!(
        !out.contains("confirmed "),
        "no runtime call happened: {out}"
    );
    assert!(
        !out.contains("policy revision"),
        "no revision was observed: {out}"
    );
    live.finish().await;
}

/// C-M1: a demoted live project entry beside a store record keeps saying so.
///
/// This is the state the review's surviving mutation needs: the store read lists
/// the destination (so the record loop runs) *and* the session's live snapshot
/// carries the same destination with a demotion. Collapsing the match to
/// `(Some(_), None) => applied (rev N)` used to render it as a plain project
/// allowance and nothing failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowances_keeps_a_demoted_live_project_entry_demoted() {
    let view = ProjectView::for_tests(&["tcp://[203.0.113.30/32]:443"], NOW - 60_000, None);
    let id = SessionId::parse("0000000c").unwrap();
    let snap = crate::allowances::SessionAllowancesSnapshot {
        session: Vec::new(),
        project: vec![crate::allowances::WireAllowance {
            destination: crate::egress_policy::Allowance::parse("tcp://[203.0.113.30/32]:443")
                .unwrap(),
            granted_ms: NOW - 30_000,
            revision: Some(2),
            not_recorded_error: Some("the store is not trusted".to_owned()),
        }],
    };
    let discovery = crate::session_control::Discovery {
        live: Vec::new(),
        logged: Vec::new(),
        unresponsive: Vec::new(),
        live_allowances: vec![(id.clone(), snap)],
        evicted_sessions: 0,
        warnings: Vec::new(),
        directory: crate::session_control::DirectoryObservation::Enumerated,
        log: crate::session_control::LogObservation::Readable,
        unresolved: Vec::new(),
        directory_notice: None,
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let roster = SessionRoster::of(&discovery, NOW);
    let status = run_allowances(
        &view,
        &discovery,
        &roster,
        &AllowancesArgs { session: None },
        &mut out,
        &mut err,
    )
    .unwrap();
    assert_eq!(status, 0);
    let listing = String::from_utf8(out).unwrap();
    let row = listing
        .lines()
        .find(|line| line.starts_with("project"))
        .unwrap_or_else(|| panic!("a project row: {listing}"));
    assert!(
        row.contains("applied to this session only (rev 2), not recorded for the project: the store is not trusted"),
        "row:demoted-status-collapsed {row}"
    );
}

/// C6: a session allowance writes nothing anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_allowance_never_touches_disk_or_another_project() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let id = ingest_denial(&live);
    let view = live_view(root.path());
    let (status, out, err) = run_command(root.path(), allow(&id, false), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        !root.path().join("allowances-store").exists(),
        "a session grant creates no authority directory"
    );
    assert!(view.allowances().len() == 0);
    let refusals = std::fs::read_to_string(session_dir(root.path()).record()).unwrap_or_default();
    assert!(
        !refusals.contains("203.0.113.10/32"),
        "the in-memory grant is not persisted in the refusal log"
    );
    live.finish().await;
}

/// AC9: the listing unions the store and every live session, one row per
/// `(project allowance, active session)`, and names a session that cannot answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowances_subcommand_unions_store_and_live_sessions_and_names_unresponsive() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let target = start_fixture(root.path(), Some(updater.handle())).await;
    let other = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let id = ingest_denial(&target);
    let view = live_view(root.path());
    let (status, out, err) = run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    // Re-read the store: a view is one read, and the grant just wrote it.
    let view = live_view(root.path());

    // A bound socket that holds its connections is `not responding`.
    let hung_id = SessionId::parse("00000009").unwrap();
    let dir = session_dir(root.path());
    let listener = tokio::net::UnixListener::bind(dir.socket_path(&hung_id)).unwrap();
    let held = tokio::spawn(async move {
        let mut streams = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            streams.push(stream);
        }
    });

    let (status, listing, err) = run_command(
        root.path(),
        AccessSubcommand::Allowances(AllowancesArgs { session: None }),
        &view,
    )
    .await;
    assert_eq!(status, 0, "{listing}{err}");
    let target_id = target.id().as_str().to_owned();
    let other_id = other.id().as_str().to_owned();
    let applied = listing
        .lines()
        .find(|line| line.starts_with("project") && line.contains(&target_id))
        .unwrap_or_else(|| panic!("a project row for the target: {listing}"));
    assert!(applied.contains("applied (rev 2)"), "{applied}");
    let pending = listing
        .lines()
        .find(|line| line.starts_with("project") && line.contains(&other_id))
        .unwrap_or_else(|| panic!("a project row for the sibling: {listing}"));
    assert!(pending.contains("not in force until relaunch"), "{pending}");
    assert!(
        err.contains("00000009") && err.contains("not responding"),
        "{err}"
    );
    // AC9's "and in STATUS": the session that could not be asked gets its own row
    // whose STATUS names it, so "not in force" (a session that answered) and "not
    // asked" never share a cell (D1).
    let unasked = listing
        .lines()
        .find(|line| {
            line.starts_with("project") && line.contains("00000009") && line.contains("not shown")
        })
        .unwrap_or_else(|| panic!("the unresponsive session in STATUS: {listing}"));
    assert!(
        unasked.contains("session 00000009 not responding"),
        "{unasked}"
    );
    assert!(
        !pending.contains("00000009"),
        "an answered session's row must not name another session's silence: {pending}"
    );
    held.abort();
    target.finish().await;
    other.finish().await;
}

/// D1, structurally: `--session X` lists X and nobody else.
///
/// The verifier's probe pins the borrowed-suffix half (X's row must not name a
/// session it never asked). This pins the other half: now that a session that
/// could not be asked gets its own row, the filter has to exclude *that row too*,
/// or a listing scoped to X still names Y — and the row is where the leak is
/// observable once the suffix is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowances_session_filter_lists_only_the_named_session() {
    let root = tempfile::tempdir().unwrap();
    let target = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let id = ingest_denial(&target);
    let view = live_view(root.path());
    let (status, out, err) = run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    let view = live_view(root.path());
    let target_id = target.id().as_str().to_owned();

    // A second session that binds a socket and never answers.
    let hung_id = SessionId::parse("00000009").unwrap();
    let dir = session_dir(root.path());
    let listener = tokio::net::UnixListener::bind(dir.socket_path(&hung_id)).unwrap();
    let held = tokio::spawn(async move {
        let mut streams = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            streams.push(stream);
        }
    });

    let (status, listing, err) = run_command(
        root.path(),
        AccessSubcommand::Allowances(AllowancesArgs {
            session: Some(target_id.clone()),
        }),
        &view,
    )
    .await;
    assert_eq!(status, 0, "{listing}{err}");
    assert!(listing.contains(&target_id), "{listing}");
    assert!(
        !listing.contains("00000009"),
        "row:allowances-silence-not-per-session a session the filter excluded must not appear in the listing: {listing}"
    );
    // The warning still names it: the filter narrows the table, not the report of
    // what could not be asked.
    assert!(
        err.contains("00000009") && err.contains("not responding"),
        "{err}"
    );

    held.abort();
    target.finish().await;
}

/// The CLI's store failures are the writer's own `WriteError` line: both the
/// offline record and the project delete name the same refused directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_record_and_forget_failures_use_the_writer_line() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut ended = snapshot(
        "00000001",
        NOW - 10_000,
        vec![entry("aaaaaaa1", address("203.0.113.10", 443), NOW - 5_000)],
    );
    ended.info.socket = false;
    ended.ended_ms = Some(NOW - 4_000);
    dir.write(&ended, NOW).unwrap();

    let store_dir = root.path().join("allowances-store");
    std::fs::create_dir(&store_dir).unwrap();
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let view = live_view(root.path());

    let expected =
        "the project allowance store is not trusted: is in a group- or other-writable directory";
    let (status, out, err) = run_command(root.path(), allow("aaaaaaa1", true), &view).await;
    assert_eq!(status, 1, "{out}{err}");
    assert_eq!(
        err.trim_end(),
        format!("could not record the project allowance: {expected}"),
        "{out}{err}"
    );

    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: true,
            session_only: false,
            session: None,
        }),
        &view,
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert_eq!(
        err.trim_end(),
        format!("could not delete the project record: {expected}"),
        "{out}{err}"
    );
}

/// AC2 (offline half): an ended session records a `--project` grant for the next
/// launch and refuses a session-only one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_on_ended_session_records_project_and_refuses_session_only() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut ended = snapshot(
        "00000001",
        NOW - 10_000,
        vec![entry("aaaaaaa1", address("203.0.113.10", 443), NOW - 5_000)],
    );
    ended.info.socket = false;
    ended.ended_ms = Some(NOW - 4_000);
    dir.write(&ended, NOW).unwrap();
    let view = live_view(root.path());

    // Session-only cannot be recorded: the session that asked is gone.
    let (status, out, err) = run_command(root.path(), allow("aaaaaaa1", false), &view).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains("has ended"), "{err}");
    assert_eq!(live_view(root.path()).allowances().len(), 0);

    // `--project` records it for the next launch.
    let (status, out, err) = run_command(root.path(), allow("aaaaaaa1", true), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("recorded project allowance"), "{out}");
    assert_eq!(
        live_view(root.path()).allowances().len(),
        1,
        "the record is what the next launch reads"
    );
}

/// B9: the same refusal ID in a live session and in a session that has ended.
///
/// An unqualified ID names both, so `allow` must refuse it rather than mutate the
/// one the listing happened to reach first; a command qualified with the ended
/// session must write the project record and must not touch the live session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ambiguous_refusal_id_is_refused_and_never_targets_the_wrong_session() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let id = ingest_denial(&live);
    let view = live_view(root.path());

    // An 8-hex ID is unique per *session*, not across sessions.
    let mut ended = snapshot(
        "00000002",
        NOW - 10_000,
        vec![entry(&id, address("203.0.113.10", 443), NOW - 5_000)],
    );
    ended.info.socket = false;
    ended.ended_ms = Some(NOW - 4_000);
    session_dir(root.path()).write(&ended, NOW).unwrap();

    // Unqualified: two sessions carry it, so nothing is mutated.
    let (status, out, err) = run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains("more than one session"), "{err}");
    assert!(err.contains(live.id().as_str()), "{err}");
    assert!(err.contains("00000002"), "{err}");
    assert!(err.contains("--session <ID>"), "{err}");
    assert_eq!(updater.calls.load(Ordering::SeqCst), 0, "no runtime call");
    assert_eq!(view.allowances().len(), 0, "no record was written");
    assert!(
        live.allowances().snapshot().session.is_empty(),
        "the live session was not mutated"
    );

    // Qualified with the ended session: the record, and only the record.
    let (status, out, err) =
        run_command(root.path(), allow_in_session(&id, true, "00000002"), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("recorded project allowance"), "{out}");
    assert_eq!(live_view(root.path()).allowances().len(), 1);
    assert!(
        live.allowances().snapshot().session.is_empty(),
        "the live session that shares the ID was not mutated"
    );
    assert_eq!(
        updater.calls.load(Ordering::SeqCst),
        0,
        "an ended session takes no policy swap"
    );
    live.finish().await;
}

/// An ID copied from another session still says where it lives: filtering by
/// `--session` first must not hide the answer the ID-only lookup gave.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_names_the_session_that_holds_a_qualified_id() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    for (session, refusal, started) in [
        ("00000007", "aaaaaaa7", NOW - 20_000),
        ("00000008", "aaaaaaa8", NOW - 10_000),
    ] {
        let mut ended = snapshot(
            session,
            started,
            vec![entry(refusal, address("203.0.113.10", 443), NOW - 1_000)],
        );
        ended.info.socket = false;
        ended.ended_ms = Some(NOW - 500);
        dir.write(&ended, NOW).unwrap();
    }
    let view = live_view(root.path());

    let (status, out, err) = run_command(
        root.path(),
        allow_in_session("aaaaaaa7", true, "00000008"),
        &view,
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains("refusal aaaaaaa7 is not in session 00000008; it is in 00000007 (ended)"),
        "{err}"
    );
    assert_eq!(live_view(root.path()).allowances().len(), 0, "no record");
}

/// `allow`, `allowances`, `egress` and `revoke` share one `--session` rule
/// ([`parse_session_flag`]), so all four answer a value that is not an ID with
/// the same line, before they look anything up, and none of them acts on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_verbs_that_take_a_session_reject_a_malformed_one_in_the_same_words() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut ended = snapshot(
        "00000001",
        NOW - 20_000,
        vec![entry("aaaaaaa1", address("203.0.113.10", 443), NOW - 1_000)],
    );
    ended.info.socket = false;
    ended.ended_ms = Some(NOW - 500);
    dir.write(&ended, NOW).unwrap();
    let view = live_view(root.path());

    let verbs: [(&str, AccessSubcommand); 4] = [
        (
            "allow",
            AccessSubcommand::Allow(AllowArgs {
                id: "aaaaaaa1".to_owned(),
                project: true,
                session: Some("nothex".to_owned()),
            }),
        ),
        (
            "allowances",
            AccessSubcommand::Allowances(AllowancesArgs {
                session: Some("nothex".to_owned()),
            }),
        ),
        ("egress", egress_request(Some("nothex"))),
        (
            "revoke",
            revoke_in_session("tcp://[203.0.113.10/32]:443", "nothex"),
        ),
    ];
    for (verb, command) in verbs {
        let (status, out, err) = run_command(root.path(), command, &view).await;
        assert_eq!(status, 1, "{verb}: {out}{err}");
        assert_eq!(err, "`--session` takes an 8-hex session ID\n", "{verb}");
        // Not the lookup it used to be: a value this command cannot parse names
        // no session, so it must not be echoed back as one.
        assert!(!err.contains("is not in session"), "{verb}: {err}");
        assert_eq!(out, "", "{verb}");
    }
    assert_eq!(live_view(root.path()).allowances().len(), 0, "no record");
}

/// #742: a `--session` that is not an ID is an argument error, so it costs
/// nothing — not the project record `revoke` used to delete before noticing. A
/// well-formed ID that names no session still costs the record (R10/V7): that is
/// a lookup miss, and the difference is the point.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_rejects_a_malformed_session_at_no_cost() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut ended = snapshot(
        "00000001",
        NOW - 20_000,
        vec![entry("aaaaaaa1", address("203.0.113.10", 443), NOW - 1_000)],
    );
    ended.info.socket = false;
    ended.ended_ms = Some(NOW - 500);
    dir.write(&ended, NOW).unwrap();
    let view = live_view(root.path());
    let destination = "tcp://[203.0.113.10/32]:443";

    // An ended session records the allowance for the next launch, so there is a
    // record the malformed flag could cost.
    let (status, out, err) = run_command(root.path(), allow("aaaaaaa1", true), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert_eq!(live_view(root.path()).allowances().len(), 1, "the record");

    let (status, out, err) =
        run_command(root.path(), revoke_in_session(destination, "zz"), &view).await;
    assert_eq!(status, 1, "{out}{err}");
    assert_eq!(err, "`--session` takes an 8-hex session ID\n");
    assert_eq!(out, "", "nothing was listed or revoked: {out}");
    assert_eq!(
        live_view(root.path()).allowances().len(),
        1,
        "an argument error must not cost the record"
    );

    // The lookup miss keeps its delete, and still says that it happened.
    let (status, _, err) = run_command(
        root.path(),
        revoke_in_session(destination, "00000009"),
        &view,
    )
    .await;
    assert_eq!(status, 1, "{err}");
    assert!(err.contains("the project record was deleted"), "{err}");
    assert_eq!(live_view(root.path()).allowances().len(), 0);
}

/// Two entries of one ID cannot be resolved by any flag, so `allow` refuses
/// them — and a user who already named a session is never told to name one again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_log_is_refused_and_never_advises_a_named_session() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut doubled = snapshot(
        "00000001",
        NOW - 20_000,
        vec![
            entry("deadbeee", address("203.0.113.12", 443), NOW - 1_000),
            entry("deadbeee", address("203.0.113.13", 443), NOW - 2_000),
            entry("deadbeef", address("203.0.113.10", 443), NOW - 1_000),
            entry("deadbeef", address("203.0.113.11", 443), NOW - 2_000),
        ],
    );
    doubled.info.socket = false;
    doubled.ended_ms = Some(NOW - 500);
    dir.write(&doubled, NOW).unwrap();
    let mut other = snapshot(
        "00000002",
        NOW - 10_000,
        vec![entry("deadbeef", address("203.0.113.14", 443), NOW - 1_000)],
    );
    other.info.socket = false;
    other.ended_ms = Some(NOW - 500);
    dir.write(&other, NOW).unwrap();
    let view = live_view(root.path());

    // One session records one ID twice: no `--session` can choose between them.
    let (status, out, err) = run_command(
        root.path(),
        allow_in_session("deadbeee", true, "00000001"),
        &view,
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains(
            "refusal deadbeee appears in more than one entry of 00000001 (ended); the refusal log \
             is damaged"
        ),
        "{err}"
    );
    assert!(!err.contains("--session <ID>"), "{err}");
    assert_eq!(live_view(root.path()).allowances().len(), 0, "no record");

    // Unqualified, the same ID in two sessions is the documented ambiguity.
    let (status, out, err) = run_command(root.path(), allow("deadbeef", true), &view).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains("is in more than one session"), "{err}");
    assert!(err.contains("00000001 (ended)"), "{err}");
    assert!(err.contains("00000002 (ended)"), "{err}");
    assert!(err.contains("--session <ID>"), "{err}");
    assert_eq!(live_view(root.path()).allowances().len(), 0, "no record");

    // Named, and recorded twice in that session while another session carries it
    // too: the damaged-log answer, taken from the named session's own entries.
    let (status, out, err) = run_command(
        root.path(),
        allow_in_session("deadbeef", true, "00000001"),
        &view,
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains(
            "refusal deadbeef appears in more than one entry of 00000001 (ended); the refusal log \
             is damaged"
        ),
        "{err}"
    );
    assert!(!err.contains("--session <ID>"), "{err}");
    assert!(!err.contains("00000002"), "{err}");
    assert_eq!(live_view(root.path()).allowances().len(), 0, "no record");
}

/// #743: the ACTION cell never names a command `access allow` would refuse, and a
/// session recording one ID twice is the case only the entry list can answer — the
/// renderer sees the row's own entry, while `run_allow` decides from the matched
/// entries. Both rows say why; the ID that session recorded once keeps its command.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_doubly_recorded_id_names_no_command_and_says_why() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut damaged = snapshot(
        "00000001",
        NOW - 20_000,
        vec![
            entry("deadbeee", address("203.0.113.12", 443), NOW - 1_000),
            entry("deadbeee", address("203.0.113.13", 443), NOW - 2_000),
            entry("deadbeef", address("203.0.113.10", 443), NOW - 1_000),
        ],
    );
    damaged.info.socket = false;
    damaged.ended_ms = Some(NOW - 500);
    dir.write(&damaged, NOW).unwrap();

    let (status, out, err) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0, "{err}");
    let doubled: Vec<&str> = out
        .lines()
        .filter(|line| line.starts_with("deadbeee"))
        .collect();
    assert_eq!(doubled.len(), 2, "both entries are listed: {out}");
    for row in &doubled {
        assert!(
            row.contains("the ID is recorded twice in this session"),
            "{row}"
        );
        assert!(
            !row.contains("agent-vm access allow"),
            "a command here would exit 1: {row}"
        );
    }
    // The ID this session recorded once is untouched.
    let single = out
        .lines()
        .find(|line| line.starts_with("deadbeef"))
        .unwrap_or_else(|| panic!("no row deadbeef: {out}"));
    assert!(
        single.contains("run `agent-vm access allow deadbeef --session 00000001 --project`"),
        "{single}"
    );

    // The reason is the one the command itself gives, not a second story.
    let (status, _, err) = run_command(
        root.path(),
        allow_in_session("deadbeee", true, "00000001"),
        &live_view(root.path()),
    )
    .await;
    assert_eq!(status, 1, "{err}");
    assert!(err.contains("the refusal log is damaged"), "{err}");
}

/// A refusal older than the window is still shown when `--session` names it, and
/// a session that has ended is offered `--project` only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_ended_session_is_shown_by_session_and_allows_project_only() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let idle = 30 * 60 * 60 * 1000;
    let mut stale = snapshot(
        "00000004",
        NOW - idle,
        vec![entry("aaaaaaa4", address("203.0.113.10", 443), NOW - idle)],
    );
    stale.info.socket = false;
    stale.ended_ms = Some(NOW - idle);
    dir.write(&stale, NOW).unwrap();
    let view = live_view(root.path());

    // The default window hides it.
    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0);
    assert!(out.contains("No refusals in the last 24 hours."), "{out}");

    // `--session` is a question about one session, not a window over it.
    let (status, out, _) = run_logged(
        &dir,
        Args {
            command: None,
            session: Some("00000004".to_owned()),
            all: false,
        },
    )
    .await;
    assert_eq!(status, 0);
    let row = out
        .lines()
        .find(|line| line.starts_with("aaaaaaa4"))
        .unwrap_or_else(|| panic!("no row: {out}"));
    assert!(
        row.contains(
            "session ended; run `agent-vm access allow aaaaaaa4 --session 00000004 --project`"
        ),
        "{row}"
    );

    // The row's own command, without `--project`, cannot be recorded.
    let (status, out, err) = run_command(
        root.path(),
        allow_in_session("aaaaaaa4", false, "00000004"),
        &view,
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains("has ended"), "{err}");
    assert_eq!(live_view(root.path()).allowances().len(), 0);

    // With `--project` it records what the next launch reads.
    let (status, out, err) = run_command(
        root.path(),
        allow_in_session("aaaaaaa4", true, "00000004"),
        &view,
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("recorded project allowance"), "{out}");
    assert_eq!(live_view(root.path()).allowances().len(), 1);
}

// ---------------------------------------------------------------------------
// Group D: `access egress` (#631)
// ---------------------------------------------------------------------------

/// `start_fixture` over an explicit launch authority: the egress table reports
/// the policy, not the refusals.
async fn start_fixture_plan(
    root: &Path,
    allow_egress: &[&str],
    updater: Option<crate::allowances::PolicyUpdater>,
) -> crate::session_control::LiveSession {
    start_fixture_with_ignores(
        root,
        allow_egress,
        updater,
        crate::ignores::DeclaredIgnores::default(),
    )
    .await
}

/// [`start_fixture_plan`] with the launch's declared ignores fixed before the
/// feed follows anything — the only moment a launch can fix them.
async fn start_fixture_with_ignores(
    root: &Path,
    allow_egress: &[&str],
    updater: Option<crate::allowances::PolicyUpdater>,
    ignores: crate::ignores::DeclaredIgnores,
) -> crate::session_control::LiveSession {
    let session = project(root);
    let project = live_project(root);
    let store = crate::allowances::StoreHandle::at_for_tests(&root.join("allowances-store"));
    let plan = crate::network::plan_for_tests(allow_egress, false).live_policy_plan(None);
    let live = crate::session_control::LiveSession::start(
        &session,
        crate::session_control::LiveSetup {
            project: &project,
            store,
            plan,
            ignores,
            adopted: &[],
            narrowing: crate::effective_egress::EgressNarrowing::default(),
        },
    );
    if let Some(updater) = updater {
        live.allowances().attach_updater(updater);
    }
    live
}

fn egress_request(session: Option<&str>) -> AccessSubcommand {
    AccessSubcommand::Egress(EgressArgs {
        session: session.map(str::to_owned),
    })
}

/// AC1 and AC2: the whole table before the allow, after it, and after the
/// revoke — byte for byte. A cell in the wrong column or a row out of order must
/// fail here, because this is the only test of the real controller → socket →
/// CLI path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_end_to_end_allow_then_revoke() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture_plan(root.path(), &["api.example.com"], Some(updater.handle())).await;
    let id = live.id().as_str().to_owned();
    let view = live_view(root.path());

    let (status, out, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert_eq!(
        out,
        format!(
            "Session {id} (policy rev 1)\n\
DESTINATION      PORTS  VIA  SOURCE          STATUS\n\
api.example.com  443    -    --allow-egress  applied\n\
DNS: allowed hostnames only\n"
        )
    );

    let denied = ingest_denial(&live);
    let (status, _, err) = run_command(root.path(), allow(&denied, false), &view).await;
    assert_eq!(status, 0, "{err}");
    let (status, out, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    // The new row goes last, in the address section, and the wider cells re-pad
    // the whole table.
    assert_eq!(
        out,
        format!(
            "Session {id} (policy rev 2)\n\
DESTINATION      PORTS    VIA  SOURCE             STATUS\n\
api.example.com  443      -    --allow-egress     applied\n\
203.0.113.10/32  tcp:443  -    session allowance  applied (rev 2)\n\
DNS: allowed hostnames only\n"
        )
    );

    let (status, _, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: false,
            session_only: true,
            session: None,
        }),
        &view,
    )
    .await;
    assert_eq!(status, 0, "{err}");
    let (status, out, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    // Only the session row is gone; the configured row and its padding stay.
    assert_eq!(
        out,
        format!(
            "Session {id} (policy rev 3)\n\
DESTINATION      PORTS  VIA  SOURCE          STATUS\n\
api.example.com  443    -    --allow-egress  applied\n\
DNS: allowed hostnames only\n"
        )
    );
}

/// Finding 3: `access egress` prints no store warning. Its subject is not
/// effective egress, and `access allowances` is where it belongs; the pointer
/// line sends the reader there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_prints_no_store_warning_with_no_session() {
    let root = tempfile::tempdir().unwrap();
    let view = crate::allowances::ProjectView::for_tests(
        &[],
        NOW - 60_000,
        Some(
            "project allowances not applied: \"/home/a/.config/agent-vm/allowances.json\" could not be used (not a JSON document this build reads); this version does not repair it — move it aside to start over",
        ),
    );
    let (status, out, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert_eq!(
        out,
        "No running session in this project; `agent-vm access allowances` lists its recorded project allowances.\n"
    );
    assert_eq!(err, "", "the store warning is not this command's");
}

/// Finding 3, the misleading case: beside a live table, whose boot-adopted rows
/// say `applied`, a warning saying they were "not applied" contradicts it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_prints_no_store_warning_with_a_live_session() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture_plan(root.path(), &["api.example.com"], Some(updater.handle())).await;
    let view = crate::allowances::ProjectView::for_tests(
        &[],
        NOW - 60_000,
        Some(
            "project allowances not applied: \"/home/a/.config/agent-vm/allowances.json\" could not be used (not a JSON document this build reads); this version does not repair it — move it aside to start over",
        ),
    );
    let (status, out, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        out.starts_with(&format!("Session {} (policy rev 1)\n", live.id().as_str())),
        "{out}"
    );
    assert!(out.contains("api.example.com"), "{out}");
    assert!(
        out.contains(" applied\n"),
        "the row the warning contradicts: {out}"
    );
    assert_eq!(err, "", "no store warning beside the table");
}

/// AC3: no session is one pointer line and a success status.
///
/// "No running session" includes a project whose only session has ended: the
/// refusal log row is a candidate, but not an active one, so the pointer is the
/// whole answer. Verified against a real launcher whose session had ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_with_no_session_points_and_exits_0() {
    let root = tempfile::tempdir().unwrap();
    let view = live_view(root.path());
    let (status, out, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 0, "{err}");
    assert_eq!(
        out,
        "No running session in this project; `agent-vm access allowances` lists its recorded project allowances.\n"
    );
    assert_eq!(err, "");

    // An ended session in the log changes nothing: still the pointer, exit 0.
    session_dir(root.path())
        .write(&snapshot("0000000b", NOW - 10 * 60 * 1000, vec![]), NOW)
        .unwrap();
    let (status, out, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 0, "{err}");
    assert_eq!(
        out,
        "No running session in this project; `agent-vm access allowances` lists its recorded project allowances.\n"
    );
    assert_eq!(err, "");
}

/// AC3: an ambiguous selection is a usage error naming every candidate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_with_two_sessions_is_a_usage_error_naming_both() {
    let root = tempfile::tempdir().unwrap();
    let first = start_fixture_plan(root.path(), &[], None).await;
    let second = start_fixture_plan(root.path(), &[], None).await;
    let view = live_view(root.path());
    let (status, out, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 2, "{out}{err}");
    assert_eq!(out, "", "nothing on stdout");
    assert!(err.contains("more than one session is running"), "{err}");
    for live in [&first, &second] {
        assert!(err.contains(live.id().as_str()), "{err}");
    }
    assert!(err.contains("--session <ID>"), "{err}");
}

/// AC3's `--session` cases: the ended and the unknown one are refused, the
/// running one is selected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_named_session_selects_it_and_rejects_ended_and_unknown() {
    let root = tempfile::tempdir().unwrap();
    let live = start_fixture_plan(root.path(), &["api.example.com"], None).await;
    let dir = session_dir(root.path());
    // A logged session with no socket and a stale heartbeat: `ended (unclean)`.
    dir.write(&snapshot("0000000a", NOW - 10 * 60 * 1000, vec![]), NOW)
        .unwrap();
    let view = live_view(root.path());
    let id = live.id().as_str().to_owned();

    let (status, out, err) = run_command(root.path(), egress_request(Some(&id)), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.starts_with(&format!("Session {id} ")), "{out}");

    let (status, out, err) =
        run_command(root.path(), egress_request(Some("0000000a")), &view).await;
    assert_eq!(status, 1, "{out}{err}");
    assert_eq!(out, "");
    assert!(
        err.contains("session 0000000a (ended (unclean)) is not running; effective egress exists only while a session runs"),
        "{err}"
    );

    let (status, out, err) =
        run_command(root.path(), egress_request(Some("0000000b")), &view).await;
    assert_eq!(status, 1, "{out}{err}");
    assert_eq!(out, "");
    assert!(
        err.contains("no session 0000000b in this project's running sessions or refusal log"),
        "{err}"
    );

    let (status, _, err) = run_command(root.path(), egress_request(Some("nothex")), &view).await;
    assert_eq!(status, 1);
    assert!(
        err.contains("`--session` takes an 8-hex session ID"),
        "{err}"
    );
}

/// Review finding 3: a socket that accepted and never answered, with no log
/// record, is a candidate — reported, never silently skipped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_counts_a_socket_only_unresponsive_session() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let hung = SessionId::parse("0000000c").unwrap();
    let listener = tokio::net::UnixListener::bind(dir.socket_path(&hung)).unwrap();
    let held = tokio::spawn(async move {
        let mut streams = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            streams.push(stream);
        }
    });
    let view = live_view(root.path());

    // Alone: reported, not treated as "no session".
    let (status, out, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 1, "{out}{err}");
    assert_eq!(out, "");
    assert_eq!(
        err,
        "effective egress is not available for session 0000000c (not responding): it is not responding\n"
    );

    // Beside a healthy session: the selection is ambiguous, and every active
    // candidate is named with its own label — the log row first, then the
    // socket-only one. This is the whole line: a wrong label, separator or
    // order must fail here.
    let live = start_fixture_plan(root.path(), &[], None).await;
    let (status, out, err) = run_command(root.path(), egress_request(None), &view).await;
    assert_eq!(status, 2, "{out}{err}");
    assert_eq!(out, "");
    assert_eq!(
        err,
        format!(
            "more than one session is running: {} (running), 0000000c (not responding); name one with --session <ID>\n",
            live.id().as_str()
        )
    );

    // Named: reported not available, never "no session".
    let (status, out, err) =
        run_command(root.path(), egress_request(Some("0000000c")), &view).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains("effective egress is not available for session 0000000c (not responding)"),
        "{err}"
    );

    // The other commands are unchanged: the unresponsive warning still prints.
    let (status, _, err) = run_command(
        root.path(),
        AccessSubcommand::Allowances(AllowancesArgs { session: None }),
        &view,
    )
    .await;
    assert_eq!(status, 0);
    assert!(
        err.contains("session 0000000c is not responding; its live allowances are not shown"),
        "{err}"
    );
    held.abort();
}

/// The Specification's example, byte for byte, plus the two degenerate tables
/// and escaping of every wire string.
#[test]
fn egress_render_golden() {
    use crate::effective_egress::*;
    let row = |destination: RowDestination,
               ports: RowPorts,
               via: Option<&str>,
               source: RowSource,
               status: RowStatus| EgressRow {
        destination,
        ports,
        via: via.map(str::to_owned),
        source,
        status,
    };
    let egress = EffectiveEgress {
        policy_revision: Some(2),
        rows: vec![
            row(
                RowDestination::Hostname {
                    name: "api.anthropic.com".to_owned(),
                },
                RowPorts::Tls { ports: vec![443] },
                Some("set:anthropic"),
                RowSource::PersistedGrant,
                RowStatus::Applied,
            ),
            row(
                RowDestination::Hostname {
                    name: "platform.claude.com".to_owned(),
                },
                RowPorts::Tls { ports: vec![443] },
                Some("set:anthropic"),
                RowSource::PersistedGrant,
                RowStatus::Applied,
            ),
            row(
                RowDestination::Hostname {
                    name: "crates.io".to_owned(),
                },
                RowPorts::Tls { ports: vec![443] },
                Some("set:rust"),
                RowSource::PersistedGrant,
                RowStatus::Applied,
            ),
            row(
                RowDestination::Hostname {
                    name: "api.github.com".to_owned(),
                },
                RowPorts::Tls { ports: vec![443] },
                None,
                RowSource::PersistedGrant,
                RowStatus::Applied,
            ),
            row(
                RowDestination::Address {
                    network: "203.0.113.10/32".to_owned(),
                },
                RowPorts::Address {
                    transport: Some(WireTransport::Tcp),
                    port: Some(443),
                },
                None,
                RowSource::SessionAllowance,
                RowStatus::AppliedAt { revision: 2 },
            ),
            row(
                RowDestination::Group {
                    group: EgressGroup::Internet,
                },
                RowPorts::All,
                None,
                RowSource::AllowInternetEgress,
                RowStatus::Applied,
            ),
        ],
        dns: DnsAuthorization::AnyName {
            via: vec!["--allow-internet-egress".to_owned()],
        },
        narrowing: EgressNarrowing {
            credential_rules: true,
            github_repos: vec!["gregwebs/agent-vm".to_owned()],
        },
    };
    let id = SessionId::parse("3f9a12c4").unwrap();
    assert_eq!(
        egress::render(&id, &egress).unwrap().join("\n"),
        "Session 3f9a12c4 (policy rev 2)\n\
DESTINATION          PORTS    VIA            SOURCE                   STATUS\n\
api.anthropic.com    443      set:anthropic  persisted grant          applied\n\
platform.claude.com  443      set:anthropic  persisted grant          applied\n\
crates.io            443      set:rust       persisted grant          applied\n\
api.github.com       443      -              persisted grant          applied\n\
203.0.113.10/32      tcp:443  -              session allowance        applied (rev 2)\n\
internet (public)    all      -              --allow-internet-egress  applied\n\
DNS: any name, via --allow-internet-egress\n\
Narrowed by: credential rules; GitHub repos gregwebs/agent-vm"
    );

    // Starting: no confirmed revision, and nothing narrowing yet.
    let starting = EffectiveEgress {
        policy_revision: None,
        rows: egress.rows.clone(),
        dns: DnsAuthorization::Denied,
        narrowing: EgressNarrowing::default(),
    };
    let lines = egress::render(&id, &starting).unwrap();
    assert_eq!(lines[0], "Session 3f9a12c4 (starting)");
    assert_eq!(lines.last().unwrap(), "DNS: denied");

    // Nothing allowed: header, then exactly one sentence.
    let nothing = EffectiveEgress {
        policy_revision: Some(1),
        rows: Vec::new(),
        dns: DnsAuthorization::Denied,
        narrowing: EgressNarrowing::default(),
    };
    assert_eq!(
        egress::render(&id, &nothing).unwrap(),
        vec![
            "Session 3f9a12c4 (policy rev 1)".to_owned(),
            "All guest egress denied.".to_owned(),
        ]
    );

    // Every wire string is escaped: repo names come from the project's remotes.
    let hostile = EffectiveEgress {
        policy_revision: Some(1),
        rows: vec![row(
            RowDestination::Hostname {
                name: "\u{1b}[31mhost".to_owned(),
            },
            RowPorts::Tls { ports: vec![443] },
            Some("\u{1b}[32mset:x"),
            RowSource::PersistedGrant,
            RowStatus::Applied,
        )],
        dns: DnsAuthorization::AnyName {
            via: vec!["\u{1b}[33mflag".to_owned()],
        },
        narrowing: EgressNarrowing {
            credential_rules: true,
            github_repos: vec!["\u{1b}[34mowner/repo".to_owned()],
        },
    };
    let rendered = egress::render(&id, &hostile).unwrap().join("\n");
    assert!(!rendered.contains('\u{1b}'), "{rendered}");
    assert!(rendered.contains("\\x1b[31mhost"), "{rendered}");
    assert!(rendered.contains("\\x1b[32mset:x"), "{rendered}");
    assert!(rendered.contains("\\x1b[33mflag"), "{rendered}");
    assert!(rendered.contains("\\x1b[34mowner/repo"), "{rendered}");
}

/// The guest marker is the launcher's own, and nothing else.
#[test]
fn in_guest_is_exactly_is_sandbox_1() {
    let lookup = |value: Option<&'static str>| {
        move |name: &str| {
            assert_eq!(name, "IS_SANDBOX", "one variable decides this");
            value.map(str::to_owned)
        }
    };
    assert!(egress::in_guest(lookup(Some("1"))));
    for value in [None, Some("0"), Some("true"), Some(" 1"), Some("1 ")] {
        assert!(!egress::in_guest(lookup(value)), "{value:?}");
    }
}

/// Ingest one named refusal into a live session's feed, as the runtime would.
fn ingest_named(
    live: &crate::session_control::LiveSession,
    site: microsandbox::logs::RefusalSite,
    name: &str,
    port: u16,
    source: microsandbox::logs::NameSource,
) {
    let now_ms = crate::refusal::feed::now_ms();
    let record = microsandbox::logs::NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(now_ms).unwrap(),
        s: microsandbox::logs::LogSource::Network,
        event: microsandbox::logs::NetworkLogEvent::Refusal(microsandbox::logs::NetworkRefusal {
            site,
            layer: microsandbox::logs::RefusalLayer::Tenant,
            protocol: microsandbox_types::Protocol::Tcp,
            dst_ip: Some("198.51.100.7".parse().unwrap()),
            dst_port: Some(port),
            name: Some(name.to_owned()),
            name_source: source,
            revision: 1,
            credential: None,
            location: None,
            reason: None,
        }),
    };
    let feed = live.refusals().expect("a live refusal feed");
    let mut dirty = false;
    assert!(feed.ingest(&record, &mut dirty, now_ms).is_some());
}

/// T-access-1 (ADR-0088 A4): an ignored refusal is marked in the ACTION cell for
/// a live session and for an ended one, with the allow command unchanged; a mixed
/// row counts only what was announced; and a mark the log forged is not a mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignored_rows_are_marked_with_their_tool_on_running_and_ended_sessions() {
    use microsandbox::logs::{NameSource, RefusalSite};

    let root = tempfile::tempdir().unwrap();
    let live = start_live_ignoring(root.path(), &[("play.googleapis.com", "agy")]).await;
    let sid = live.session_id().as_str().to_owned();
    // Two ignored DNS attempts: the whole row is ignored.
    for _ in 0..2 {
        ingest_named(
            &live,
            RefusalSite::DnsQuery,
            "play.googleapis.com",
            53,
            NameSource::DnsQuery,
        );
    }
    // One ignored SNI attempt and one plain-HTTP attempt that share the `Host`
    // row: only the first is announcable, so the row is mixed — and the second
    // makes the row ungrantable, so its action is a sentence with no command.
    ingest_named(
        &live,
        RefusalSite::TlsSni,
        "play.googleapis.com",
        443,
        NameSource::Sni,
    );
    ingest_named(
        &live,
        RefusalSite::HttpAuthority,
        "play.googleapis.com",
        443,
        NameSource::HttpHost,
    );

    let (status, table, err) = run_logged(&session_dir(root.path()), table_args()).await;
    assert_eq!(status, 0, "{err}");
    let row = |needle: &str| -> String {
        table
            .lines()
            .find(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("no row for {needle} in:\n{table}"))
            .to_owned()
    };
    let full = row("dns play.googleapis.com");
    let dns_id = full.split(' ').next().expect("the ID column").to_owned();
    assert!(
        full.ends_with(&format!(
            "ignored (tool agy); run `agent-vm access allow {dns_id} --session {sid}` (session) or \
             `agent-vm access allow {dns_id} --session {sid} --project`"
        )),
        "the mark precedes the unchanged allow command: {full}"
    );
    let mixed = row("tcp play.googleapis.com");
    assert!(
        mixed.contains("ignored (tool agy) for 1 of 2; "),
        "the mixed row counts only the announced attempt: {mixed}"
    );
    assert!(
        mixed.contains("this hostname was seen over plain HTTP"),
        "and keeps its no-command action after the prefix: {mixed}"
    );

    // The ended session renders the same mark, with the ended command.
    live.finish().await;
    let (status, table, err) = run_logged(&session_dir(root.path()), table_args()).await;
    assert_eq!(status, 0, "{err}");
    let ended = table
        .lines()
        .find(|line| line.contains("dns play.googleapis.com"))
        .unwrap_or_else(|| panic!("no ended row in:\n{table}"))
        .to_owned();
    assert!(
        ended.ends_with(&format!(
            "ignored (tool agy); session ended; run `agent-vm access allow {dns_id} --session {sid} \
             --project`"
        )),
        "{ended}"
    );

    // A log-only fixture: a doubled ID and a forged label are both no-command or
    // unmarked, and neither may put a terminal escape on the screen.
    let other = tempfile::tempdir().unwrap();
    let dir = session_dir(other.path());
    let mut ignored = entry(
        "aaaaaaa1",
        Destination::DnsName {
            name: "quiet.example".into(),
        },
        NOW - 1_000,
    );
    ignored.last_site = "dns-query".into();
    ignored.count = 2;
    ignored.ignored = Some(crate::ignores::Ignored {
        tool: "agy".into(),
        count: 2,
    });
    // Two rows the log records under one ID: `access allow` refuses the ID, so
    // neither row may print a command.
    let mut doubled_second = ignored.clone();
    doubled_second.id = "aaaaaaa2".into();
    doubled_second.key.destination = Destination::DnsName {
        name: "also-quiet.example".into(),
    };
    let mut doubled_first = doubled_second.clone();
    doubled_first.key.destination = Destination::DnsName {
        name: "quiet.example".into(),
    };
    let mut forged = ignored.clone();
    forged.id = "aaaaaaa3".into();
    forged.key.destination = Destination::DnsName {
        name: "forged.example".into(),
    };
    forged.name = None;
    forged.ignored = Some(crate::ignores::Ignored {
        tool: "forged".into(),
        count: 2,
    });
    let mut unmarked = entry(
        "aaaaaaa4",
        Destination::DnsName {
            name: "plain.example".into(),
        },
        NOW - 1_000,
    );
    unmarked.last_site = "dns-query".into();
    let snapshot = snapshot(
        "00000001",
        NOW - 10_000,
        vec![ignored, doubled_first, doubled_second, forged, unmarked],
    );
    dir.write(&snapshot, NOW).unwrap();
    // `serde_json` writes the escape as `\u001b`, so the forged mark is exactly
    // the shape a newer or hostile writer could produce.
    let text = std::fs::read_to_string(dir.record()).unwrap();
    let forged_text = text.replace(
        "\"tool\":\"forged\"",
        "\"tool\":\"forged\\u001b[31mdo-not-print\"",
    );
    assert_ne!(forged_text, text, "the forged mark was planted");
    std::fs::write(dir.record(), forged_text).unwrap();

    let (status, table, err) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0, "{err}");
    let row_of = |id: &str| -> String {
        table
            .lines()
            .find(|line| line.starts_with(&format!("{id}  ")))
            .unwrap_or_else(|| panic!("no row for {id} in:\n{table}"))
            .to_owned()
    };
    assert!(
        row_of("aaaaaaa1")
            .contains("ignored (tool agy); session ended; run `agent-vm access allow"),
        "{}",
        row_of("aaaaaaa1")
    );
    assert!(
        row_of("aaaaaaa2").contains(
            "ignored (tool agy); the ID is recorded twice in this session, so no command can name \
             it; the refusal log is damaged"
        ),
        "{}",
        row_of("aaaaaaa2")
    );
    let forged_row = row_of("aaaaaaa3");
    assert!(!forged_row.contains("ignored (tool"), "{forged_row}");
    assert!(!forged_row.contains('\u{1b}'), "{forged_row}");
    assert!(!table.contains("do-not-print"), "{table}");
    let plain_row = row_of("aaaaaaa4");
    assert!(!plain_row.contains("ignored (tool"), "{plain_row}");
    assert!(
        plain_row.contains("session ended; run `agent-vm access allow aaaaaaa4"),
        "{plain_row}"
    );
}

// ---------------------------------------------------------------------------
// `access ignores` (#904 PR 1)
// ---------------------------------------------------------------------------

fn ignores_request(session: Option<&str>) -> AccessSubcommand {
    AccessSubcommand::Ignores(IgnoresArgs {
        session: session.map(str::to_owned),
    })
}

/// [`run_command`] with the sessions directory the caller already opened, which
/// is how the R3/D cases drive a directory that changed after `open`.
async fn run_command_at(
    dir: Option<&SessionsDir>,
    root: &Path,
    command: AccessSubcommand,
) -> (i32, String, String) {
    let args = Args {
        command: Some(command),
        session: None,
        all: false,
    };
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = run_in_blocking(
        dir,
        &live_project(root),
        &args,
        &crate::allowances::ProjectView::empty(),
        NOW,
        &mut out,
        &mut err,
    )
    .await
    .expect("the command succeeds");
    (
        status,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// A socket that is **bound but never listening**: a connect is refused with
/// `ECONNREFUSED` while the file stays on disk. `UnixListener` cannot express
/// that state, and it is the whole R1 fixture.
fn refused_socket(dir: &SessionsDir, id: &SessionId) -> std::os::fd::OwnedFd {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, socket};
    let fd = socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("a unix socket");
    let address = SocketAddrUnix::new(dir.socket_path(id)).expect("a socket path");
    bind(&fd, &address).expect("a bound, unlistening socket");
    fd
}

/// Every row of `out` that names `id` in the SESSION column.
fn rows_for<'a>(out: &'a str, id: &str) -> Vec<&'a str> {
    out.lines()
        .filter(|line| line.starts_with(id) || line.split_whitespace().next() == Some(id))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_renders_session_source_and_keeps_declared_source_distinct() {
    use crate::ignores::{DeclaredIgnores, IgnoredName, RecordId};
    let root = tempfile::tempdir().unwrap();
    let live = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        DeclaredIgnores::for_tests(&[("declared.example", "build")]),
    )
    .await;
    let id = live.id().as_str().to_owned();
    let feed = live.refusals().expect("the live feed exists");
    let record = RecordId::for_tests(&"ab".repeat(16));
    let result = feed.apply_session_ignore(
        &IgnoredName::parse("session.example").unwrap(),
        &record,
        None,
    );
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    let (status, out, err) = run_command_at(
        Some(&session_dir(root.path())),
        root.path(),
        ignores_request(Some(&id)),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    let cells = |name: &str| -> Vec<Vec<String>> {
        rows_for(&out, &id)
            .into_iter()
            .filter(|row| row.trim_end().ends_with(name))
            .map(|row| {
                row.split("  ")
                    .map(str::trim)
                    .filter(|cell| !cell.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .collect()
    };
    let session = cells("session.example");
    assert_eq!(session.len(), 1, "{out}");
    assert_eq!(session[0][1], "session", "{out}");
    assert_eq!(session[0][2], "session", "{out}");
    let declared = cells("declared.example");
    assert_eq!(declared.len(), 1, "{out}");
    assert_eq!(declared[0][1], "tool build", "{out}");
    assert_eq!(declared[0][2], "adopted", "{out}");
    assert!(!root.path().join("ignores.json").exists());
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_lists_each_live_source_before_any_refusal() {
    let root = tempfile::tempdir().unwrap();
    // Two launches adopt `x.example` from different tools, and `x.example` is also
    // declared in two spellings in the first: one destination, one row.
    let one = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        // Two declarers of one name, in one launch: the first wins, and the
        // second is not a second row.
        crate::ignores::DeclaredIgnores::for_tests(&[
            ("X.Example.", "agy"),
            ("z.example", "agy"),
            ("x.example", "build"),
        ]),
    )
    .await;
    let two = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::for_tests(&[("x.example", "build")]),
    )
    .await;
    let empty = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::default(),
    )
    .await;
    let (one_id, two_id, empty_id) = (
        one.id().as_str().to_owned(),
        two.id().as_str().to_owned(),
        empty.id().as_str().to_owned(),
    );

    // No refusal has been ingested: this lists adoption, not inference.
    let (status, out, err) = run_command_at(
        Some(&session_dir(root.path())),
        root.path(),
        ignores_request(None),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        out.starts_with(super::ignores::SCOPE),
        "an unqualified report is qualified: {out}"
    );
    assert!(out.contains("SESSION"), "{out}");
    assert!(out.contains("SOURCE"), "{out}");
    assert!(out.contains("ADOPTION"), "{out}");
    assert!(out.contains("COVERAGE"), "{out}");
    assert!(out.contains("DESTINATION"), "{out}");
    // Each session names its own first declarer, and neither imports the other's.
    let one_rows = rows_for(&out, &one_id);
    assert_eq!(one_rows.len(), 2, "{out}");
    assert!(one_rows.iter().all(|row| row.contains("tool agy")), "{out}");
    assert!(
        one_rows.iter().any(|row| row.ends_with("x.example")),
        "{out}"
    );
    assert!(
        one_rows.iter().any(|row| row.ends_with("z.example")),
        "{out}"
    );
    let two_rows = rows_for(&out, &two_id);
    assert_eq!(two_rows.len(), 1, "{out}");
    assert!(two_rows[0].contains("tool build"), "{out}");
    assert!(two_rows[0].ends_with("x.example"), "{out}");
    // A confirmed empty set says so, and is not an error.
    assert!(
        out.contains(&format!("Session {empty_id}: no ignored destinations.")),
        "{out}"
    );

    // The selector: one session, no scope line, no other session's rows.
    let (status, out, err) = run_command_at(
        Some(&session_dir(root.path())),
        root.path(),
        ignores_request(Some(&two_id)),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(!out.starts_with(super::ignores::SCOPE), "{out}");
    assert!(!out.contains(&one_id), "{out}");
    assert!(rows_for(&out, &two_id)[0].contains("tool build"), "{out}");

    // A socket-only peer with no retained log row stays visible, and its own
    // refusal is the one reason printed.
    let refused = SessionId::parse("0000dead").unwrap();
    let held = refused_socket(&session_dir(root.path()), &refused);
    for (label, selector, expected) in [
        ("unqualified", None, 1),
        ("named", Some("0000dead"), 1),
        // An unrelated failed peer cannot discredit a verified live answer.
        ("healthy sibling", Some(two_id.as_str()), 0),
    ] {
        let (status, out, err) = run_command_at(
            Some(&session_dir(root.path())),
            root.path(),
            ignores_request(selector),
        )
        .await;
        assert_eq!(status, expected, "{label}: {out}{err}");
        if label != "healthy sibling" {
            assert!(
                err.contains(
                    "Session 0000dead: ignored destinations unknown: control socket refused connection"
                ),
                "{label}: {err}"
            );
            assert_eq!(
                err.matches("Session 0000dead").count(),
                1,
                "{label}: one bounded reason, not a second generic peer error: {err}"
            );
        }
    }
    // R1: the strict mode never unlinks the socket it could not reach.
    assert!(
        std::fs::symlink_metadata(session_dir(root.path()).socket_path(&refused)).is_ok(),
        "a refused socket is retained, not cleaned up"
    );
    // The healthy rows survived the failure.
    let (status, out, err) = run_command_at(
        Some(&session_dir(root.path())),
        root.path(),
        ignores_request(Some(&one_id)),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert_eq!(rows_for(&out, &one_id).len(), 2, "{out}");

    // A fresh socketless session and an ended one are observed, and neither is a
    // live answer. The refused fixture is removed first so this phase's status
    // has one cause.
    drop(held);
    std::fs::remove_file(session_dir(root.path()).socket_path(&refused)).unwrap();
    let dir = session_dir(root.path());
    let mut socketless = snapshot(
        "0000beef",
        NOW - 10_000,
        vec![entry("aaaa0001", address("203.0.113.9", 443), NOW - 5_000)],
    );
    socketless.info.socket = false;
    socketless.heartbeat_ms = Some(NOW);
    dir.write(&socketless, NOW).unwrap();
    let mut ended = snapshot(
        "0000cafe",
        NOW - 20_000,
        vec![entry("aaaa0002", address("203.0.113.8", 443), NOW - 15_000)],
    );
    ended.ended_ms = Some(NOW - 15_000);
    dir.write(&ended, NOW).unwrap();
    let (status, out, err) = run_command_at(
        Some(&session_dir(root.path())),
        root.path(),
        ignores_request(None),
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains("Session 0000beef: ignored destinations unknown: control socket missing"),
        "{err}"
    );
    // An ended session is not a *running* session, so an unqualified report
    // neither lists it nor fails because of it.
    assert!(!out.contains("0000cafe"), "{out}");
    assert!(!err.contains("0000cafe"), "{err}");
    // Naming it reports the observed state, and says it is not a live answer.
    let (status, out, err) = run_command_at(
        Some(&session_dir(root.path())),
        root.path(),
        ignores_request(Some("0000cafe")),
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains("Session 0000cafe: ignored destinations unknown: the session has ended"),
        "{err}"
    );

    // A malformed selector is the shared flag error, and costs nothing.
    let (status, out, err) = run_command_at(
        Some(&session_dir(root.path())),
        root.path(),
        ignores_request(Some("nope")),
    )
    .await;
    assert_eq!(status, 1);
    assert!(
        err.contains("`--session` takes an 8-hex session ID"),
        "{err}"
    );
    assert!(out.is_empty(), "{out}");

    one.finish().await;
    two.finish().await;
    empty.finish().await;
}

/// One `EffectiveEgress` row, for the join's unit cases.
fn egress_row(
    source: crate::effective_egress::RowSource,
    name: &str,
    ports: crate::effective_egress::RowPorts,
    status: crate::effective_egress::RowStatus,
) -> crate::effective_egress::EgressRow {
    crate::effective_egress::EgressRow {
        destination: crate::effective_egress::RowDestination::Hostname {
            name: name.to_owned(),
        },
        ports,
        via: None,
        source,
        status,
    }
}

fn tls(ports: &[u16]) -> crate::effective_egress::RowPorts {
    crate::effective_egress::RowPorts::Tls {
        ports: ports.to_vec(),
    }
}

fn authority(
    rows: Vec<crate::effective_egress::EgressRow>,
) -> crate::effective_egress::EffectiveEgress {
    crate::effective_egress::EffectiveEgress {
        policy_revision: Some(2),
        rows,
        dns: crate::effective_egress::DnsAuthorization::Denied,
        narrowing: crate::effective_egress::EgressNarrowing::default(),
    }
}

/// The join is applied authority, per attempt: every tier that can be applied,
/// every port, and nothing else.
#[test]
fn ignores_join_every_applied_tier_and_no_other_row() {
    use super::ignores::{Coverage, applied_ports, coverage_cell, coverage_of};
    use crate::effective_egress::{EgressGroup, RowDestination, RowPorts, RowSource, RowStatus};

    // The five tiers an ignore can be moot against, one name each.
    let rows = vec![
        egress_row(
            RowSource::PersistedGrant,
            "a.example",
            tls(&[443]),
            RowStatus::Applied,
        ),
        egress_row(
            RowSource::AllowEgress,
            "b.example",
            tls(&[8443]),
            RowStatus::Applied,
        ),
        egress_row(
            RowSource::AuthorizedTool,
            "c.example",
            tls(&[443]),
            RowStatus::AppliedAt { revision: 2 },
        ),
        egress_row(
            RowSource::ProjectAllowance,
            "d.example",
            tls(&[443]),
            RowStatus::Applied,
        ),
        // A session allowance confirmed by a live swap, at the revision this
        // session reached: `applied-at` may never exceed `policy_revision`.
        egress_row(
            RowSource::SessionAllowance,
            "e.example",
            tls(&[443]),
            RowStatus::AppliedAt { revision: 2 },
        ),
        // Duplicate and unsorted ports: one name, ascending, deduplicated.
        egress_row(
            RowSource::AllowEgress,
            "f.example",
            tls(&[8443, 443, 8443]),
            RowStatus::Applied,
        ),
        // A queued grant has not reached the runtime: it marks nothing moot.
        egress_row(
            RowSource::SessionAllowance,
            "queued.example",
            tls(&[443]),
            RowStatus::Queued,
        ),
        // One name, an applied 443 and a queued 8443: only 443 is moot.
        egress_row(
            RowSource::AllowEgress,
            "g.example",
            tls(&[443]),
            RowStatus::Applied,
        ),
        egress_row(
            RowSource::SessionAllowance,
            "g.example",
            tls(&[8443]),
            RowStatus::Queued,
        ),
        // An address and a group are not names an ignore can recognise.
        crate::effective_egress::EgressRow {
            destination: RowDestination::Address {
                network: "203.0.113.10/32".to_owned(),
            },
            ports: RowPorts::Address {
                transport: Some(crate::effective_egress::WireTransport::Tcp),
                port: Some(443),
            },
            via: None,
            source: RowSource::AllowHost,
            status: RowStatus::Applied,
        },
        crate::effective_egress::EgressRow {
            destination: RowDestination::Group {
                group: EgressGroup::Internet,
            },
            ports: RowPorts::All,
            via: None,
            source: RowSource::AllowInternetEgress,
            status: RowStatus::Applied,
        },
    ];
    let grants = applied_ports(&authority(rows)).expect("a consistent authority");
    let names: Vec<&str> = grants.keys().map(|name| name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "a.example",
            "b.example",
            "c.example",
            "d.example",
            "e.example",
            "f.example",
            "g.example"
        ],
        "every applied name tier, and no queued or non-name row"
    );
    assert_eq!(
        grants[&crate::ignores::IgnoredName::parse("f.example").unwrap()],
        [443u16, 8443].into_iter().collect(),
        "ports are sorted and deduplicated"
    );
    assert!(!grants.contains_key(&crate::ignores::IgnoredName::parse("queued.example").unwrap()));

    // A contradictory row is unknown, never an empty map: dropping it would
    // claim the name is not granted.
    for bad in [
        egress_row(
            RowSource::AllowEgress,
            "a.example",
            RowPorts::Address {
                transport: None,
                port: None,
            },
            RowStatus::Applied,
        ),
        egress_row(
            RowSource::AllowEgress,
            "a.example",
            tls(&[]),
            RowStatus::Applied,
        ),
        egress_row(
            RowSource::AllowEgress,
            "a.example",
            tls(&[0]),
            RowStatus::Applied,
        ),
        egress_row(
            RowSource::AllowEgress,
            "A.Example",
            tls(&[443]),
            RowStatus::Applied,
        ),
        egress_row(
            RowSource::AllowEgress,
            "a.example:443",
            tls(&[443]),
            RowStatus::Applied,
        ),
        egress_row(
            RowSource::AllowEgress,
            "a.example",
            tls(&[443]),
            RowStatus::AppliedAt { revision: 1 },
        ),
    ] {
        assert!(
            applied_ports(&authority(vec![bad.clone()])).is_err(),
            "{bad:?}"
        );
        assert!(matches!(
            coverage_of(&authority(vec![bad])),
            Coverage::Unknown
        ));
    }

    // Revisions are checked against the session's own policy revision, not per
    // row: a revision is a monotone counter, and a row cannot have been applied
    // at one the session never reached. Each of these would otherwise print a
    // confident `moot` from an impossible authority.
    let moot_row = |revision| {
        vec![egress_row(
            RowSource::AllowEgress,
            "a.example",
            tls(&[443]),
            revision,
        )]
    };
    for (why, policy_revision, row, reason) in [
        (
            "no revision at all",
            None,
            RowStatus::Applied,
            "without a policy revision",
        ),
        (
            "revision zero",
            Some(0),
            RowStatus::Applied,
            "impossible policy revision",
        ),
        (
            "applied-at above the session",
            Some(2),
            RowStatus::AppliedAt { revision: 3 },
            "revision this session never reached",
        ),
        (
            "applied-at 7 under revision 2",
            Some(2),
            RowStatus::AppliedAt { revision: 7 },
            "revision this session never reached",
        ),
        (
            "applied-at 2 under revision 1",
            Some(1),
            RowStatus::AppliedAt { revision: 2 },
            "revision this session never reached",
        ),
    ] {
        let mut view = authority(moot_row(row));
        view.policy_revision = policy_revision;
        assert!(applied_ports(&view).is_err(), "{why}");
        let (coverage, named) = super::ignores::coverage_and_reason(&view);
        assert!(
            matches!(coverage, Coverage::Unknown),
            "{why} is not a confident answer"
        );
        // The specific reason reaches the reader instead of the generic sentence.
        let named = named.unwrap_or_else(|| panic!("{why} must name its reason"));
        assert!(named.contains(reason), "{why}: {named}");
    }
    // The valid cases: plain `applied` under any attached revision, and
    // `applied-at` equal to the session's own revision.
    for (policy_revision, row) in [
        (Some(1), RowStatus::Applied),
        (Some(2), RowStatus::Applied),
        (Some(2), RowStatus::AppliedAt { revision: 2 }),
        (Some(9), RowStatus::AppliedAt { revision: 4 }),
    ] {
        let mut view = authority(moot_row(row));
        view.policy_revision = policy_revision;
        assert!(
            matches!(coverage_of(&view), Coverage::Known(_)),
            "{row:?} at {policy_revision:?} is a grant this session reached"
        );
    }

    // Nothing attached yet is `starting`, and it says so rather than "no grant".
    let mut starting = authority(vec![egress_row(
        RowSource::SessionAllowance,
        "a.example",
        tls(&[443]),
        RowStatus::Queued,
    )]);
    starting.policy_revision = None;
    assert!(matches!(coverage_of(&starting), Coverage::Starting));
    let name = crate::ignores::IgnoredName::parse("a.example").unwrap();
    assert_eq!(
        coverage_cell(&name, &coverage_of(&starting)),
        "starting; no applied grant"
    );

    // An applied row under no revision is a contradiction, not an authority.
    let mut impossible = authority(Vec::new());
    impossible.policy_revision = None;
    impossible.rows.push(egress_row(
        RowSource::AllowEgress,
        "a.example",
        tls(&[443]),
        RowStatus::Applied,
    ));
    assert!(matches!(coverage_of(&impossible), Coverage::Unknown));

    // The cells: one port, several sorted ports, and no grant at all.
    let grants = Coverage::Known(grants);
    let a = crate::ignores::IgnoredName::parse("a.example").unwrap();
    let f = crate::ignores::IgnoredName::parse("f.example").unwrap();
    let none = crate::ignores::IgnoredName::parse("nothing.example").unwrap();
    assert_eq!(coverage_cell(&a, &grants), "moot: TLS port 443");
    assert_eq!(coverage_cell(&f, &grants), "moot: TLS ports 443/8443");
    assert_eq!(coverage_cell(&none, &grants), "no applied name grant");
    assert_eq!(coverage_cell(&a, &Coverage::Unknown), "unknown");

    // A destination with more ports than the padded cell holds: a whole-port
    // prefix that always fits, and a pointer to the rest. Never half a port.
    let wide: std::collections::BTreeSet<u16> = (1..=4000u16).collect();
    let mut wide_grants = std::collections::BTreeMap::new();
    wide_grants.insert(a.clone(), wide.clone());
    let cell = coverage_cell(&a, &Coverage::Known(wide_grants));
    assert!(cell.len() <= 120, "the padded cell budget: {cell}");
    assert!(cell.ends_with("more; see access egress"), "{cell}");
    assert!(
        cell.strip_prefix("moot: TLS ports ")
            .unwrap()
            .split('+')
            .next()
            .unwrap()
            .split('/')
            .all(|port| !port.is_empty() && port.parse::<u16>().is_ok()),
        "no half port: {cell}"
    );
}

/// The join in the real command: a launch's own authority marks only the names
/// and ports it applied, and a queued grant stays out of it until the runtime
/// confirms it.
///
/// The launch intercepts 443 **and** 8443 (`network.rs`'s intercepted-port set is
/// launch-wide), so `a.example` can really gain 8443 at runtime — the constraint
/// is that no launch can *add* a port after boot, not that a name cannot hold two.
/// The `access ignores` report for one session, over `root`'s sessions directory.
async fn read_ignores(root: &Path, id: &str) -> (i32, String, String) {
    let dir = session_dir(root);
    run_command_at(Some(&dir), root, ignores_request(Some(id))).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_joins_applied_tls_ports_not_queued_or_address_rows() {
    let root = tempfile::tempdir().unwrap();
    // Two names, one intercepted port each, in one launch: 443 and 8443 are both
    // intercepted for the whole session.
    let live = start_fixture_with_ignores(
        root.path(),
        &["tcp://a.example:443", "tcp://b.example:8443"],
        None,
        crate::ignores::DeclaredIgnores::for_tests(&[("a.example", "agy"), ("b.example", "agy")]),
    )
    .await;
    let id = live.id().as_str().to_owned();

    let list = |out: &str, name: &str| -> String {
        out.lines()
            .find(|line| line.starts_with(&id) && line.ends_with(name))
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("no row for {name} in {out}"))
    };

    // Queued before the runtime attaches: the grant has not reached it yet.
    let queued = live
        .allowances()
        .grant(
            Some("tcp://a.example:8443"),
            crate::allowances::AllowanceScope::Session,
            NOW,
        )
        .await;
    assert!(
        matches!(queued, crate::allowances::GrantResult::QueuedForBoot { .. }),
        "{queued:?}"
    );

    // The runtime attaches with the configured rows applied and the session grant
    // still queued. The listing must show `a.example` on 443 only.
    let updater = Arc::new(Updater::default());
    live.allowances().attach_updater(updater.handle());
    let (status, out, err) = read_ignores(root.path(), &id).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        list(&out, "a.example").contains("moot: TLS port 443"),
        "the applied 443 only: {out}"
    );
    assert!(
        !list(&out, "a.example").contains("8443"),
        "a queued 8443 makes nothing moot: {out}"
    );
    assert!(
        list(&out, "b.example").contains("moot: TLS port 8443"),
        "{out}"
    );

    // The flush promotes the queued grant, and the next listing reflects the new
    // authority — on `a.example` only.
    assert!(
        live.allowances().flush_queued().await.is_empty(),
        "the queued grant flushed without a failure"
    );
    let (status, out, err) = read_ignores(root.path(), &id).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        list(&out, "a.example").contains("moot: TLS ports 443/8443"),
        "the flushed 8443 is moot beside 443: {out}"
    );
    assert!(
        list(&out, "b.example").contains("moot: TLS port 8443"),
        "the other name's ports did not move: {out}"
    );

    // A live revoke takes it away again, and still not from the other name.
    let revoke = live
        .allowances()
        .revoke(
            &crate::egress_policy::Allowance::parse("tcp://a.example:8443").unwrap(),
            crate::allowances::AllowanceScope::Session,
        )
        .await;
    assert!(
        matches!(revoke, crate::allowances::RevokeResult::Revoked { .. }),
        "{revoke:?}"
    );
    let (status, out, err) = read_ignores(root.path(), &id).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        list(&out, "a.example").contains("moot: TLS port 443"),
        "back to the applied 443 only: {out}"
    );
    assert!(!list(&out, "a.example").contains("8443"), "{out}");
    assert!(
        list(&out, "b.example").contains("moot: TLS port 8443"),
        "{out}"
    );
    live.finish().await;
}

/// The record's bytes, inode and modification time: what "nothing changed" means
/// for a file.
struct FileFacts {
    bytes: Vec<u8>,
    inode: u64,
    modified: std::time::SystemTime,
}

fn file_facts(path: &Path) -> FileFacts {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(path).unwrap();
    FileFacts {
        bytes: std::fs::read(path).unwrap(),
        inode: metadata.ino(),
        modified: metadata.modified().unwrap(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_cannot_change_the_session_or_files() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture_with_ignores(
        root.path(),
        &["a.example.com"],
        Some(updater.handle()),
        crate::ignores::DeclaredIgnores::for_tests(&[("a.example.com", "agy")]),
    )
    .await;
    let id = live.id().as_str().to_owned();
    let dir = session_dir(root.path());
    let record = file_facts(&dir.record());
    let feed_before = live.refusals().unwrap().snapshot();
    let allowances_before = live.allowances().snapshot();
    let calls_before = updater.calls.load(Ordering::SeqCst);

    for selector in [None, Some(id.as_str())] {
        let (status, out, err) =
            run_command_at(Some(&dir), root.path(), ignores_request(selector)).await;
        assert_eq!(status, 0, "{out}{err}");
        assert!(out.contains("a.example.com"), "{out}");
    }

    let record_after = file_facts(&dir.record());
    assert_eq!(record_after.bytes, record.bytes, "the record's bytes");
    assert_eq!(
        record_after.inode, record.inode,
        "the record is the same file"
    );
    assert_eq!(
        record_after.modified, record.modified,
        "the record was not rewritten"
    );
    assert_eq!(
        live.refusals().unwrap().snapshot(),
        feed_before,
        "no entry, counter or revision moved"
    );
    assert_eq!(
        live.allowances().snapshot(),
        allowances_before,
        "no grant tier moved"
    );
    assert_eq!(
        updater.calls.load(Ordering::SeqCst),
        calls_before,
        "the runtime was never asked"
    );
    // Reading adoption never opens a store and never creates one.
    assert!(
        !root
            .path()
            .join("allowances-store")
            .join("allowances.json")
            .exists(),
        "no allowance record was created"
    );
    for candidate in [
        dir.path().join("ignores.json"),
        root.path().join("ignores.json"),
        root.path()
            .join(".config")
            .join("agent-vm")
            .join("ignores.json"),
    ] {
        assert!(
            !candidate.exists(),
            "{} was created",
            crate::one_line::path(&candidate)
        );
    }
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_retains_refused_socket_without_log() {
    // The endpoint is genuinely refused: a bound socket with no `listen`.
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let a = SessionId::parse("0000aaaa").unwrap();
    let held = refused_socket(&dir, &a);
    let error = tokio::net::UnixStream::connect(dir.socket_path(&a))
        .await
        .expect_err("a bound, unlistening socket refuses");
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::ConnectionRefused,
        "the fixture is a refusal, not a timeout"
    );

    // Alone: no log row at all, yet not an absent project and not an empty one.
    let (status, out, err) = run_command_at(Some(&dir), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(out.starts_with(super::ignores::SCOPE), "{out}");
    assert!(!out.contains(super::ignores::NO_SESSION), "{out}");
    assert!(
        err.contains(
            "Session 0000aaaa: ignored destinations unknown: control socket refused connection"
        ),
        "{err}"
    );
    assert!(
        err.contains(super::ignores::INCOMPLETE),
        "an unresolved peer is incomplete discovery: {err}"
    );
    assert_eq!(
        err.matches("Session 0000aaaa").count(),
        1,
        "one reason, not a generic peer error as well: {err}"
    );
    // Strict discovery keeps the socket; only the legacy path unlinks a stale one.
    assert!(
        std::fs::symlink_metadata(dir.socket_path(&a)).is_ok(),
        "a refused socket is never unlinked by `access ignores`"
    );
    // An explicit selection of the refused session is that session's answer, 1.
    let (status, _, err) =
        run_command_at(Some(&dir), root.path(), ignores_request(Some("0000aaaa"))).await;
    assert_eq!(status, 1, "{err}");
    assert!(err.contains("control socket refused connection"), "{err}");
    drop(held);

    // Alongside a healthy session: the table survives, the global status is 1,
    // and naming the healthy session is 0.
    let root = tempfile::tempdir().unwrap();
    let healthy = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::for_tests(&[("x.example", "agy")]),
    )
    .await;
    let healthy_id = healthy.id().as_str().to_owned();
    let dir = session_dir(root.path());
    let held = refused_socket(&dir, &a);
    let (status, out, err) = run_command_at(Some(&dir), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        out.contains("x.example"),
        "the healthy table survives: {out}"
    );
    assert!(rows_for(&out, &healthy_id)[0].contains("tool agy"), "{out}");
    assert!(
        !out.contains("0000aaaa"),
        "no rows are inferred for A: {out}"
    );
    assert!(err.contains("Session 0000aaaa"), "{err}");
    let (status, out, err) =
        run_command_at(Some(&dir), root.path(), ignores_request(Some(&healthy_id))).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("x.example"), "{out}");
    let (status, _, err) =
        run_command_at(Some(&dir), root.path(), ignores_request(Some("0000aaaa"))).await;
    assert_eq!(status, 1, "{err}");
    assert!(err.contains("control socket refused connection"));

    // The legacy command is unchanged: the same stale socket is reported ended
    // from the log and removed.
    let legacy = run_logged(&dir, table_args()).await;
    assert_eq!(legacy.0, 0, "{}", legacy.2);
    assert!(
        std::fs::symlink_metadata(dir.socket_path(&a)).is_err(),
        "the legacy discovery still unlinks a stale socket"
    );
    drop(held);
    healthy.finish().await;
}

/// R3: a record that was there and is gone when the open reaches it is not a
/// healthy empty project.
fn move_record_aside(path: &Path) {
    let _ = std::fs::rename(path, path.with_file_name("refusals.json.moved"));
}

/// R3's second window: the record is gone before the stat, after the listing.
fn delete_record(path: &Path) {
    let _ = std::fs::remove_file(path);
}

fn socketless_snapshot(id: &str) -> SessionSnapshot {
    let mut snapshot = snapshot(
        id,
        NOW - 10_000,
        vec![entry("aaaa0001", address("203.0.113.9", 443), NOW - 5_000)],
    );
    snapshot.info.socket = false;
    snapshot.heartbeat_ms = Some(NOW);
    snapshot
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_distinguishes_missing_log_from_loss_after_stat() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    dir.write(&socketless_snapshot("0000beef"), NOW).unwrap();
    let bytes = std::fs::read(dir.record()).unwrap();

    // A normal read observes the socketless heartbeat: it is a session, and a
    // session with no socket is not a live answer.
    let (status, out, err) = run_command_at(Some(&dir), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains("0000beef"), "{err}");
    std::fs::rename(dir.record().with_file_name("refusals.json"), dir.record()).unwrap();
    assert_eq!(std::fs::read(dir.record()).unwrap(), bytes);

    // The same read, with the record removed after the stat classified it.
    let hooked = SessionsDir::open(dir.path())
        .unwrap()
        .unwrap()
        .with_before_record_open_for_test(move_record_aside);
    let (status, out, err) =
        run_command_at(Some(&hooked), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(out.starts_with(super::ignores::SCOPE), "{out}");
    assert!(
        !out.contains(super::ignores::NO_SESSION),
        "a lost record is not an empty project: {out}"
    );
    assert!(
        err.contains("refusal log") && err.contains("disappeared during discovery"),
        "{err}"
    );
    assert_eq!(
        err.matches("disappeared during discovery").count(),
        1,
        "one diagnostic: {err}"
    );
    assert!(
        !err.contains("damaged") && !err.contains("moved to refusals.json.damaged"),
        "a disappearance is not damage, and no repair is advised: {err}"
    );
    assert!(!err.contains("0000beef"), "no rows inferred: {err}");
    // It moved, and nothing recreated it.
    assert!(!dir.record().exists(), "the record moved");
    assert!(
        dir.path().join("refusals.json.moved").exists(),
        "the fixture proved the rename"
    );
    assert!(
        !dir.path().join("refusals.json.damaged").exists(),
        "the reader repaired nothing"
    );
    std::fs::rename(dir.path().join("refusals.json.moved"), dir.record()).unwrap();
    assert_eq!(std::fs::read(dir.record()).unwrap(), bytes, "byte for byte");

    // Control: absent from the start is a healthy, qualified empty success.
    let fresh = tempfile::tempdir().unwrap();
    let fresh_dir = session_dir(fresh.path());
    let (status, out, err) =
        run_command_at(Some(&fresh_dir), fresh.path(), ignores_request(None)).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.starts_with(super::ignores::SCOPE), "{out}");
    assert!(out.contains(super::ignores::NO_SESSION), "{out}");
    assert!(err.is_empty(), "{err}");

    // A healthy sibling survives the same race, and naming it is 0.
    let healthy = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::for_tests(&[("x.example", "agy")]),
    )
    .await;
    let healthy_id = healthy.id().as_str().to_owned();
    let hooked = SessionsDir::open(dir.path())
        .unwrap()
        .unwrap()
        .with_before_record_open_for_test(move_record_aside);
    let (status, out, err) =
        run_command_at(Some(&hooked), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(out.contains("x.example"), "the live answer survives: {out}");
    // The verified explicit selection is 0 **under the same race**, not from a
    // later read of a restored file: the hook must be re-armed for each read.
    std::fs::write(dir.record(), &bytes).unwrap();
    let hooked = SessionsDir::open(dir.path())
        .unwrap()
        .unwrap()
        .with_before_record_open_for_test(move_record_aside);
    let (status, out, err) = run_command_at(
        Some(&hooked),
        root.path(),
        ignores_request(Some(&healthy_id)),
    )
    .await;
    assert_eq!(
        status, 0,
        "an unrelated log race does not discredit B: {out}{err}"
    );
    assert!(out.contains("x.example"), "{out}");
    assert!(
        err.contains("disappeared during discovery"),
        "the discovery diagnostic is kept: {err}"
    );
    let _ = std::fs::remove_file(dir.path().join("refusals.json.moved"));
    healthy.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_sees_log_lost_between_enumeration_and_stat() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    dir.write(&socketless_snapshot("0000beef"), NOW).unwrap();
    let bytes = std::fs::read(dir.record()).unwrap();

    // The record is there when the listing sees it and gone before the stat: the
    // second absence window, which must read as loss and not as initial absence.
    let hooked = SessionsDir::open(dir.path())
        .unwrap()
        .unwrap()
        .with_before_record_stat_for_test(delete_record);
    let (status, out, err) =
        run_command_at(Some(&hooked), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(!out.contains(super::ignores::NO_SESSION), "{out}");
    assert!(
        err.contains("disappeared during discovery"),
        "a record seen by the listing is not initially absent: {err}"
    );
    assert!(!dir.record().exists());
    std::fs::write(dir.record(), &bytes).unwrap();

    // Control: never present, so the same hook runs and the answer is healthy.
    let fresh = tempfile::tempdir().unwrap();
    let fresh_dir = session_dir(fresh.path());
    let hooked = SessionsDir::open(fresh_dir.path())
        .unwrap()
        .unwrap()
        .with_before_record_stat_for_test(delete_record);
    let (status, out, err) =
        run_command_at(Some(&hooked), fresh.path(), ignores_request(None)).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains(super::ignores::NO_SESSION), "{out}");
    assert!(err.is_empty(), "{err}");

    // A healthy sibling created beforehand still lists, and naming it is 0 under
    // the same pre-stat race.
    let healthy = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::for_tests(&[("x.example", "agy")]),
    )
    .await;
    let healthy_id = healthy.id().as_str().to_owned();
    let hooked = SessionsDir::open(dir.path())
        .unwrap()
        .unwrap()
        .with_before_record_stat_for_test(delete_record);
    let (status, out, err) =
        run_command_at(Some(&hooked), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(out.contains("x.example"), "{out}");
    std::fs::write(dir.record(), &bytes).unwrap();
    let hooked = SessionsDir::open(dir.path())
        .unwrap()
        .unwrap()
        .with_before_record_stat_for_test(delete_record);
    let (status, out, err) = run_command_at(
        Some(&hooked),
        root.path(),
        ignores_request(Some(&healthy_id)),
    )
    .await;
    assert_eq!(
        status, 0,
        "a verified explicit selection survives the lost record: {out}{err}"
    );
    assert!(out.contains("x.example"), "{out}");
    assert!(
        err.contains("disappeared during discovery"),
        "the loss is still reported: {err}"
    );
    let _ = std::fs::write(dir.record(), &bytes);
    healthy.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_uncertain_log_keeps_verified_live_answers() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    dir.write(&socketless_snapshot("0000beef"), NOW).unwrap();
    // The socketless heartbeat is observed, and it is unknown rather than absent.
    let (status, _, err) = run_command_at(Some(&dir), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{err}");
    assert!(
        err.contains("Session 0000beef: ignored destinations unknown: control socket missing"),
        "{err}"
    );

    // A live sibling exists before the damage, so its answer can survive it.
    let healthy = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::for_tests(&[("x.example", "agy")]),
    )
    .await;
    let healthy_id = healthy.id().as_str().to_owned();

    // Damage: bytes that are not a refusal log at all.
    std::fs::write(dir.record(), b"not a refusal log").unwrap();
    let damaged = std::fs::read(dir.record()).unwrap();
    let (status, out, err) = run_command_at(Some(&dir), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(!out.contains(super::ignores::NO_SESSION), "{out}");
    assert!(out.contains("x.example"), "the live answer survives: {out}");
    assert!(err.contains("could not be used"), "{err}");
    // The reader repaired nothing.
    assert_eq!(std::fs::read(dir.record()).unwrap(), damaged);
    assert!(!dir.path().join("refusals.json.damaged").exists());

    // The verified explicit selection is 0 while an unrelated log is unusable.
    let (status, out, err) =
        run_command_at(Some(&dir), root.path(), ignores_request(Some(&healthy_id))).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("x.example"), "{out}");
    // A SID the log might have held cannot be called absent.
    let (status, _, err) =
        run_command_at(Some(&dir), root.path(), ignores_request(Some("00c0ffee"))).await;
    assert_eq!(status, 1, "{err}");
    assert!(
        err.contains("cannot establish live status for session ID 00c0ffee"),
        "{err}"
    );

    // A newer build's schema this build cannot decode is read, reported, and
    // never rewritten.
    let newer = br#"{"v":2,"evicted_sessions":0,"sessions":[{"nonsense":1}]}"#.to_vec();
    std::fs::write(dir.record(), &newer).unwrap();
    let (status, out, err) = run_command_at(Some(&dir), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains("written by a newer agent-vm"), "{err}");
    assert!(out.contains("x.example"), "{out}");
    assert_eq!(
        std::fs::read(dir.record()).unwrap(),
        newer,
        "never replaced"
    );
    healthy.finish().await;
}

/// A session record with `entries` entries, for the eviction fixture.
fn crowded(id: &str, started_ms: i64, entries: usize) -> SessionSnapshot {
    let mut snapshot = SessionSnapshot::new(SessionInfo {
        id: SessionId::parse(id).unwrap(),
        pid: 4242,
        started_ms,
        socket: true,
    });
    for index in 0..entries {
        snapshot.entries.push(entry(
            &format!("{index:08x}"),
            address("203.0.113.10", 443),
            started_ms + 1_000,
        ));
    }
    snapshot.rev = 1;
    snapshot
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_qualifies_a_healthy_log_after_live_eviction() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    // Five full sessions: 2,560 entries against a 2,048 cap. The oldest is
    // socketless with a fresh heartbeat, so it is a session the log drops while
    // its launcher is still running — the case no eviction counter reports.
    let oldest = {
        let mut snapshot = crowded(
            "0000000a",
            NOW - 100_000,
            crate::refusal::MAX_ENTRIES_PER_SESSION,
        );
        snapshot.info.socket = false;
        snapshot.heartbeat_ms = Some(NOW);
        snapshot
    };
    dir.write(&oldest, NOW - 100_000).unwrap();
    for index in 0..4u8 {
        let other = crowded(
            &format!("0000000{index}"),
            NOW - 1_000 + i64::from(index),
            crate::refusal::MAX_ENTRIES_PER_SESSION,
        );
        dir.write(&other, NOW).unwrap();
    }
    let log = dir.read().unwrap();
    assert!(
        !log.sessions
            .iter()
            .any(|session| session.info.id.as_str() == "0000000a"),
        "the oldest session was evicted to make room"
    );
    assert_eq!(
        log.evicted_sessions, 0,
        "an eviction a live owner restores is not counted, so the count is no completeness proof"
    );

    // The report is qualified even though it saw nothing missing, and it does not
    // claim the evicted session is absent.
    let (status, out, err) = run_command_at(Some(&dir), root.path(), ignores_request(None)).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.starts_with(super::ignores::SCOPE), "{out}");
    assert!(out.contains(super::ignores::NO_SESSION), "{out}");
    assert!(!out.contains("0000000a"), "{out}");

    // Its owner's next write restores it, and the no-socket diagnostic returns.
    dir.write(&oldest, NOW).unwrap();
    let (status, out, err) = run_command_at(Some(&dir), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains("Session 0000000a: ignored destinations unknown: control socket missing"),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_detects_directory_loss_after_open() {
    // A directory that vanished after `SessionsDir::open` said it existed is not
    // an absent project.
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let moved = root.path().join("moved-away");
    std::fs::rename(dir.path(), &moved).unwrap();
    let (status, out, err) = run_command_at(Some(&dir), root.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(out.starts_with(super::ignores::SCOPE), "{out}");
    assert!(!out.contains(super::ignores::NO_SESSION), "{out}");
    assert!(err.contains("warning: could not read"), "{err}");
    assert!(err.contains(super::ignores::INCOMPLETE), "{err}");
    std::fs::rename(&moved, dir.path()).unwrap();

    // The same report for a directory that was absent when it was opened is a
    // qualified empty success, with no creation.
    let absent = tempfile::tempdir().unwrap();
    let absent_path = absent.path().join("ab12cd34ef56.sessions");
    assert!(SessionsDir::open(&absent_path).unwrap().is_none());
    let (status, out, err) = run_command_at(None, absent.path(), ignores_request(None)).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains(super::ignores::NO_SESSION), "{out}");
    assert!(err.is_empty(), "{err}");
    assert!(
        !absent_path.exists(),
        "asking what a project ignored created nothing"
    );

    // Both observations failing say so independently: ENOTDIR for the directory
    // and for the log.
    let both = tempfile::tempdir().unwrap();
    let both_dir = session_dir(both.path());
    std::fs::remove_dir(both_dir.path()).unwrap();
    std::fs::write(both_dir.path(), b"not a directory").unwrap();
    let (status, out, err) =
        run_command_at(Some(&both_dir), both.path(), ignores_request(None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains("could not read"),
        "the directory reason: {err}"
    );
    assert!(
        err.contains("could not read the refusal log"),
        "the log reason: {err}"
    );
    assert!(err.contains(super::ignores::INCOMPLETE), "{err}");
}

/// The join is per **selected SID**: one launch's grant never marks another
/// launch's ignore moot.
///
/// Two sessions, the same adopted name, one launch with authority for it and one
/// without. A listing that joined on the name alone — or that asked the authority
/// once and reused the answer — would make the second row moot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_never_lends_one_launchs_grants_to_another() {
    let root = tempfile::tempdir().unwrap();
    // A runtime is attached to both: an unattached one has no applied authority
    // at all (`starting`), which would make the two rows differ for a reason that
    // is not the join.
    let granted = start_fixture_with_ignores(
        root.path(),
        &["x.example"],
        Some(Arc::new(Updater::default()).handle()),
        crate::ignores::DeclaredIgnores::for_tests(&[("x.example", "agy")]),
    )
    .await;
    let bare = start_fixture_with_ignores(
        root.path(),
        &[],
        Some(Arc::new(Updater::default()).handle()),
        crate::ignores::DeclaredIgnores::for_tests(&[("x.example", "build")]),
    )
    .await;
    let (granted_id, bare_id) = (
        granted.id().as_str().to_owned(),
        bare.id().as_str().to_owned(),
    );
    let (status, out, err) = run_command_at(
        Some(&session_dir(root.path())),
        root.path(),
        ignores_request(None),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    let row = |id: &str| -> String {
        out.lines()
            .find(|line| line.starts_with(id))
            .map(str::to_owned)
            .unwrap_or_else(|| panic!("no row for {id} in {out}"))
    };
    assert!(
        row(&granted_id).contains("moot: TLS port 443"),
        "the launch with authority marks its own row moot: {out}"
    );
    assert!(
        row(&bare_id).contains("no applied name grant"),
        "the launch without authority must not inherit the other's grant: {out}"
    );
    granted.finish().await;
    bare.finish().await;
}

const B2_FORWARD_TABLE: &str = r####"ID        KIND            DESTINATION                                                               COUNT  FIRST-SEEN         LAST-SEEN          SESSION          ACTION
59a3723b  network denial  tcp mixed.example:443 (HTTP host, guest-supplied) · last IP 203.0.113.30  2      2025-10-09 08:53Z  2025-10-09 08:53Z  ended (unclean)  this hostname was seen over plain HTTP, so an allowance cannot name a port for it without allowing every name on that port
"####;
const B2_REVERSE_TABLE: &str = r####"ID        KIND            DESTINATION                                                          COUNT  FIRST-SEEN         LAST-SEEN          SESSION          ACTION
59a3723b  network denial  tcp mixed.example:443 (SNI, guest-supplied) · last IP 198.51.100.20  2      2025-10-09 08:53Z  2025-10-09 08:53Z  ended (unclean)  this hostname was seen over plain HTTP, so an allowance cannot name a port for it without allowing every name on that port
"####;

fn mixed_legacy_session(order: &[&str]) -> crate::refusal::SessionRefusals {
    let mut session = crate::refusal::SessionRefusals::new(SessionInfo {
        id: SessionId::parse("0a1b2c3d").expect("fixed session id"),
        pid: 1,
        started_ms: NOW - 10_000,
        socket: false,
    });
    for (position, attempt) in order.iter().enumerate() {
        let (site, source, ip) = match *attempt {
            "http" => (
                microsandbox::logs::RefusalSite::HttpAuthority,
                microsandbox::logs::NameSource::HttpHost,
                "198.51.100.20",
            ),
            "sni" => (
                microsandbox::logs::RefusalSite::TlsSni,
                microsandbox::logs::NameSource::Sni,
                "203.0.113.30",
            ),
            other => panic!("unknown attempt {other}"),
        };
        let record = microsandbox::logs::NetworkLogRecord {
            v: 1,
            t: chrono::DateTime::from_timestamp_millis(NOW - 3_000 + position as i64 * 1_000)
                .expect("a timestamp"),
            s: microsandbox::logs::LogSource::Network,
            event: microsandbox::logs::NetworkLogEvent::Refusal(
                microsandbox::logs::NetworkRefusal {
                    site,
                    layer: microsandbox::logs::RefusalLayer::Tenant,
                    protocol: microsandbox_types::Protocol::Tcp,
                    dst_ip: Some(ip.parse().expect("an ip")),
                    dst_port: Some(443),
                    name: Some("mixed.example".to_owned()),
                    name_source: source,
                    revision: position as u64 + 1,
                    credential: None,
                    location: None,
                    reason: None,
                },
            ),
        };
        assert!(session.ingest(&record).is_some());
    }
    session
}

/// B2/T3: no-ignore mixed HTTP/SNI rows preserve the base `access` table bytes
/// in both orders (distinct IPs, legacy first-name/latest-IP mixing).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_ignore_mixed_http_sni_table_bytes_are_literal_in_both_orders() {
    for (label, order, expected) in [
        ("forward", ["http", "sni"], B2_FORWARD_TABLE),
        ("reverse", ["sni", "http"], B2_REVERSE_TABLE),
    ] {
        let root = tempfile::tempdir().unwrap();
        let dir = session_dir(root.path());
        let snapshot = mixed_legacy_session(&order).snapshot();
        dir.write(&snapshot, NOW).unwrap();
        let (status, out, err) = run_logged(&dir, ALL).await;
        assert_eq!(status, 0, "{err}");
        assert!(err.is_empty(), "{err}");
        let _ = crate::test_fixtures::capture_bytes(&format!("{label}.table.txt"), out.as_bytes());
        if std::env::var_os("A915_CAPTURE_DIR").is_none() {
            assert_eq!(out, expected, "{label} table");
        }
    }
}

const B3_UNQUALIFIED_STDOUT: &str = r####"Scope: sessions observed through project sockets and the retained refusal log. Sessions without either may be missing.
Session 0a1b2c3d: no ignored destinations.
"####;
const B3_UNQUALIFIED_STDERR: &str = r####""####;
const B3_SELECTED_STDOUT: &str = r####"Session 0a1b2c3d: no ignored destinations.
"####;
const B3_SELECTED_STDERR: &str = r####""####;

/// A fixed-ID socket peer answering v1 `list` and v4 `ignores` with an empty
/// adoption page. Mirrors the production wire exactly enough to drive
/// `access ignores` discovery without a launch's random session ID.
struct EmptyAdoptionPeer {
    path: std::path::PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl EmptyAdoptionPeer {
    fn start(dir: &SessionsDir, id: &str) -> Self {
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::net::UnixListener;
        let path = dir.socket_path(&SessionId::parse(id).expect("fixed session id"));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind fixed peer");
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let row = serde_json::json!({
                "info": {"id": id, "pid": 1, "started_ms": NOW - 60_000, "socket": true},
                "rev": 1,
                "ended_ms": null,
                "heartbeat_ms": NOW - 30_000,
                "suppressed": 0,
                "lost": 0,
                "gap": false,
                "entries": [],
        });
        let list = format!("{{\"reply\":\"session\",\"v\":1,\"session\":{row}}}");
        let ignores = format!(
            "{{\"reply\":\"ignores\",\"v\":5,\"page\":{{\"session\":\"{id}\",\"generation\":0,\"capabilities\":[],\"rows\":[],\"more\":false}}}}"
        );
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { break };
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() {
                    continue;
                }
                let reply = if line.contains("\"op\":\"list\"") {
                    &list
                } else if line.contains("\"op\":\"ignores\"") {
                    &ignores
                } else {
                    ""
                };
                if reply.is_empty() {
                    continue;
                }
                let mut writer = &stream;
                let _ = writer.write_all(reply.as_bytes());
                let _ = writer.write_all(b"\n");
                let _ = writer.flush();
            }
        });
        Self {
            path,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for EmptyAdoptionPeer {
    fn drop(&mut self) {
        use std::os::unix::net::UnixStream;
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.path);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// B3: a fixed peer with confirmed empty adoption produces the exact legacy
/// transcript for both the unqualified and selected forms of `access ignores`
/// (no refusal/adoption rows, no coverage read, empty stderr, exit 0).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_adoption_transcript_bytes() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let id = "0a1b2c3d";
    let peer = EmptyAdoptionPeer::start(&dir, id);
    let (status, out, err) = run_command_at(Some(&dir), root.path(), ignores_request(None)).await;
    assert_eq!(status, 0, "{out}{err}");
    if std::env::var_os("A915_CAPTURE_DIR").is_none() {
        assert_eq!(err, B3_UNQUALIFIED_STDERR);
        assert_eq!(out, B3_UNQUALIFIED_STDOUT);
    }
    let _ = crate::test_fixtures::capture_bytes("B3/unqualified.stdout", out.as_bytes());
    let _ = crate::test_fixtures::capture_bytes("B3/unqualified.stderr", err.as_bytes());

    let (status, out, err) =
        run_command_at(Some(&dir), root.path(), ignores_request(Some(id))).await;
    assert_eq!(status, 0, "{out}{err}");
    if std::env::var_os("A915_CAPTURE_DIR").is_none() {
        assert_eq!(err, B3_SELECTED_STDERR);
        assert_eq!(out, B3_SELECTED_STDOUT);
    }
    let _ = crate::test_fixtures::capture_bytes("B3/selected.stdout", out.as_bytes());
    let _ = crate::test_fixtures::capture_bytes("B3/selected.stderr", err.as_bytes());
    drop(peer);
}

// ---------------------------------------------------------------------------
// #916: access ignore / access unignore through run_in against a real socket
// ---------------------------------------------------------------------------

fn ignore_command(id: &str, session: Option<&str>) -> AccessSubcommand {
    AccessSubcommand::Ignore(IgnoreArgs {
        id: id.to_owned(),
        project: false,
        session: session.map(str::to_owned),
    })
}

fn unignore_command(destination: &str, session: Option<&str>) -> AccessSubcommand {
    AccessSubcommand::Unignore(UnignoreArgs {
        destination: destination.to_owned(),
        project: false,
        session_only: false,
        session: session.map(str::to_owned),
    })
}

fn live_row_id(live: &crate::session_control::LiveSession, name: &str) -> String {
    live.refusals()
        .unwrap()
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains(name))
        .expect("the row exists")
        .id
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c13_in_process_cli_against_real_live_session_ignore_and_unignore() {
    use crate::refusal::announcement::{AttemptState, Surface};
    use microsandbox::logs::{NameSource, RefusalSite};
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let sid = live.id().as_str().to_owned();
    ingest_named(
        &live,
        RefusalSite::TlsSni,
        "c13.example",
        443,
        NameSource::Sni,
    );
    let id = live_row_id(&live, "c13.example");
    let raw_before = serde_json::to_vec(&live.refusals().unwrap().snapshot()).unwrap();
    let allowances_before = format!("{:?}", live.allowances().snapshot());
    let egress_before = serde_json::to_vec(
        &live
            .allowances()
            .effective_egress(crate::effective_egress::EgressNarrowing::default()),
    )
    .unwrap();
    let calls_before = updater.calls.load(Ordering::SeqCst);
    let dir = session_dir(root.path());

    let (status, out, err) =
        run_command_at(Some(&dir), root.path(), ignore_command(&id, None)).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        out.contains(&format!("ignored c13.example for session {sid} (record ")),
        "{out}"
    );
    assert!(
        out.contains("announcements stop now; egress is unchanged"),
        "{out}"
    );
    let feed = live.refusals().unwrap();
    feed.with_session(|session| {
        assert_eq!(
            session
                .session_ignores()
                .active_record(&crate::ignores::IgnoredName::parse("c13.example").unwrap())
                .map(|record| record.as_str().len()),
            Some(32)
        );
    });
    assert_eq!(
        serde_json::to_vec(&feed.snapshot()).unwrap(),
        raw_before,
        "raw snapshot and log bytes unchanged"
    );
    assert_eq!(
        format!("{:?}", live.allowances().snapshot()),
        allowances_before
    );
    assert_eq!(
        serde_json::to_vec(
            &live
                .allowances()
                .effective_egress(crate::effective_egress::EgressNarrowing::default()),
        )
        .unwrap(),
        egress_before,
        "effective egress is byte-identical"
    );
    assert_eq!(updater.calls.load(Ordering::SeqCst), calls_before);

    // A fresh record on an already active name reports AlreadyPresent.
    let (status, out, err) =
        run_command_at(Some(&dir), root.path(), ignore_command(&id, None)).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("is already ignored for session"), "{out}");
    assert!(out.contains("nothing changed"), "{out}");

    let (status, out, err) = run_command_at(
        Some(&dir),
        root.path(),
        unignore_command("c13.example", None),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("unignored c13.example for session"), "{out}");
    assert!(
        out.contains("the next refusal of that name is announced normally"),
        "{out}"
    );
    feed.with_session(|session| {
        assert!(
            !session
                .session_ignores()
                .is_active(&crate::ignores::IgnoredName::parse("c13.example").unwrap())
        );
    });
    // Next refusal is announced normally (new Owed attempt; old ignored stays so).
    ingest_named(
        &live,
        RefusalSite::TlsSni,
        "c13.example",
        443,
        NameSource::Sni,
    );
    let id2 = live_row_id(&live, "c13.example");
    assert_eq!(id2, id);
    feed.with_session(|session| {
        let book = session.book().expect("projection active");
        assert!(matches!(
            book.states.get(&(
                Surface::Desktop,
                id.clone(),
                crate::refusal::announcement::Ordinal(2)
            )),
            Some(AttemptState::Owed { .. })
        ));
    });
    let (status, out, err) = run_command_at(
        Some(&dir),
        root.path(),
        unignore_command("c13.example", None),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("is not ignored in session"), "{out}");
    assert!(!root.path().join("ignores.json").exists());
    assert!(!root.path().join("allowances.json").exists());
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c4_declared_cli_ignore_and_unignore_print_literal_config_path_and_exit_codes() {
    use microsandbox::logs::{NameSource, RefusalSite};
    let root = tempfile::tempdir().unwrap();
    let config_path = "/home/me/agent-vm.toml";
    let mut declared = crate::ignores::DeclaredIgnores::default();
    declared.insert_first_with_source(
        &crate::ignores::IgnoredName::parse("declared.example").unwrap(),
        "build",
        crate::ignores::DeclaredSource::user(std::path::PathBuf::from(config_path)),
    );
    let live = start_fixture_with_ignores(root.path(), &[], None, declared).await;
    ingest_named(
        &live,
        RefusalSite::TlsSni,
        "declared.example",
        443,
        NameSource::Sni,
    );
    let id = live_row_id(&live, "declared.example");
    let dir = session_dir(root.path());
    let (status, out, err) =
        run_command_at(Some(&dir), root.path(), ignore_command(&id, None)).await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        out.contains(&format!(
            "declared.example is already ignored by tool build in user:{config_path}; nothing changed"
        )),
        "{out}"
    );
    let (status, out, err) = run_command_at(
        Some(&dir),
        root.path(),
        unignore_command("declared.example", None),
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains(&format!(
            "declared.example is declared by tool build in user:{config_path}; remove it from that tool's ignore_egress there; nothing changed"
        )),
        "{err}"
    );
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c2_structural_invalid_and_plain_http_only_rows_are_refused_before_change() {
    use microsandbox::logs::{NameSource, RefusalSite};
    let root = tempfile::tempdir().unwrap();
    let live = start_fixture(root.path(), None).await;
    // Address row: rejected by the offline structural precheck.
    let address_id = ingest_denial(&live);
    let dir = session_dir(root.path());
    let (status, out, err) =
        run_command_at(Some(&dir), root.path(), ignore_command(&address_id, None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains("cannot ignore"), "{err}");
    assert!(err.contains("nothing changed"), "{err}");
    // Plain-HTTP-only row passes the structural precheck and is refused by the
    // live server as NotIgnorable.
    ingest_named(
        &live,
        RefusalSite::HttpAuthority,
        "http-only.example",
        443,
        NameSource::HttpHost,
    );
    let http_id = live_row_id(&live, "http-only.example");
    let (status, out, err) =
        run_command_at(Some(&dir), root.path(), ignore_command(&http_id, None)).await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains(&format!("cannot ignore {http_id}:")), "{err}");
    assert!(err.contains("nothing changed"), "{err}");
    live.refusals().unwrap().with_session(|session| {
        assert!(
            !session
                .session_ignores()
                .is_active(&crate::ignores::IgnoredName::parse("http-only.example").unwrap())
        );
    });
    live.finish().await;
}

// ---------------------------------------------------------------------------
// #916 scripted CLI matrix: launcher states, v5 outcomes, transport failures
// ---------------------------------------------------------------------------

const MATRIX_SESSION: &str = "12345678";
const MATRIX_ROW: &str = "12345678";

fn matrix_snapshot(declared: bool) -> SessionSnapshot {
    let mut entry = entry(
        MATRIX_ROW,
        Destination::Host {
            protocol: "tcp".into(),
            name: "matrix.example".into(),
            port: Some(443),
        },
        NOW - 2_000,
    );
    entry.last_site = "tls-sni".into();
    entry.name = Some(GuestName {
        name: "matrix.example".into(),
        source: "sni".into(),
        truncated: false,
    });
    if declared {
        entry.ignored = Some(crate::ignores::Ignored {
            tool: "agy".into(),
            count: 1,
        });
    }
    let mut snap = snapshot(MATRIX_SESSION, NOW - 60_000, vec![entry]);
    snap.info.socket = true;
    snap.heartbeat_ms = Some(NOW - 1_000);
    snap
}

async fn run_scripted_mutation(
    declared: bool,
    reply: Option<String>,
    drop_before_mutation: bool,
    command: AccessSubcommand,
) -> (i32, String, String) {
    use crate::session_control::Reply;
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let id = SessionId::parse(MATRIX_SESSION).unwrap();
    let snap = matrix_snapshot(declared);
    let list_reply = serde_json::to_string(&Reply::Session {
        v: 1,
        session: snap,
    })
    .unwrap()
        + "\n";
    let listener = tokio::net::UnixListener::bind(dir.socket_path(&id)).unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let mut reader = tokio::io::BufReader::new(stream);
            let mut line = String::new();
            if tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
                .await
                .is_err()
            {
                continue;
            }
            let mut stream = reader.into_inner();
            if line.contains("\"op\":\"list\"") {
                let _ =
                    tokio::io::AsyncWriteExt::write_all(&mut stream, list_reply.as_bytes()).await;
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
            } else if line.contains("\"op\":\"allowances\"") {
                let reply = "{\"reply\":\"allowances\",\"v\":2,\"allowances\":{\"session\":[],\"project\":[]}}\n";
                let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, reply.as_bytes()).await;
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
                if drop_before_mutation {
                    break;
                }
            } else {
                if let Some(reply) = reply.clone() {
                    let _ =
                        tokio::io::AsyncWriteExt::write_all(&mut stream, reply.as_bytes()).await;
                }
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
            }
        }
    });
    let (status, out, err) = run_command_at(Some(&dir), root.path(), command).await;
    task.abort();
    (status, out, err)
}

fn reply_line<T: serde::Serialize>(reply: &T) -> String {
    serde_json::to_string(reply).unwrap() + "\n"
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c_ignore_unignore_scripted_launcher_state_and_outcome_matrix() {
    use crate::ignores::{SessionIgnoreResult as IR, SessionUnignoreResult as UR};
    use crate::session_control::Reply;
    let id = MATRIX_SESSION;
    let error = |v: u32, code: &str, supported: Option<Vec<u32>>| {
        reply_line(&Reply::Error {
            v,
            code: code.to_owned(),
            supported,
        })
    };
    let record = "ab".repeat(16);
    let ignore_cases: Vec<(Option<String>, i32, &str)> = vec![
        (
            Some(reply_line(&Reply::Ignore {
                v: 5,
                result: IR::Applied {
                    destination: "matrix.example".into(),
                    record_id: record.clone(),
                    generation: 1,
                },
            })),
            0,
            "ignored matrix.example for session 12345678",
        ),
        (
            Some(reply_line(&Reply::Ignore {
                v: 5,
                result: IR::AlreadyApplied {
                    destination: "matrix.example".into(),
                    record_id: record.clone(),
                    generation: 1,
                },
            })),
            0,
            "was already applied by this request",
        ),
        (
            Some(reply_line(&Reply::Ignore {
                v: 5,
                result: IR::AlreadyPresent {
                    destination: "matrix.example".into(),
                    record_id: record.clone(),
                    generation: 1,
                },
            })),
            0,
            "is already ignored for session 12345678",
        ),
        (
            Some(reply_line(&Reply::Ignore {
                v: 5,
                result: IR::Superseded {
                    destination: "matrix.example".into(),
                    record_id: record.clone(),
                    generation: 1,
                },
            })),
            1,
            "is no longer current in session 12345678",
        ),
        (
            Some(reply_line(&Reply::Ignore {
                v: 5,
                result: IR::Declared {
                    destination: "matrix.example".into(),
                    tool: "build".into(),
                    source: "user:/tmp/agent-vm.toml".into(),
                },
            })),
            0,
            "is already ignored by tool build in user:/tmp/agent-vm.toml",
        ),
        (
            Some(reply_line(&Reply::Ignore {
                v: 5,
                result: IR::NotIgnorable {
                    destination: "matrix.example".into(),
                    reason: "no eligible hostname attempt".into(),
                },
            })),
            1,
            "cannot ignore 12345678: no eligible hostname attempt",
        ),
        (
            Some(reply_line(&Reply::Ignore {
                v: 5,
                result: IR::Full {
                    destination: "matrix.example".into(),
                    max: 64,
                },
            })),
            1,
            "already holds 64 session ignores",
        ),
        (
            Some(reply_line(&Reply::Ignore {
                v: 5,
                result: IR::Ending {
                    destination: "matrix.example".into(),
                },
            })),
            1,
            "is ending and cannot change its ignores",
        ),
        (
            Some(error(5, "bad-request", None)),
            1,
            "newer or incompatible",
        ),
        (
            Some(error(5, "unsupported-version", Some(vec![1, 2, 3, 4]))),
            1,
            "running an older agent-vm",
        ),
        (
            Some(error(5, "unsupported-version", Some(vec![1, 2, 3, 4, 6]))),
            1,
            "newer or incompatible",
        ),
        (Some(error(5, "other", None)), 1, "may have been applied"),
        (
            Some(error(4, "bad-request", None)),
            1,
            "may have been applied",
        ),
        (None, 1, "may have been applied"),
        (Some("garbage\n".into()), 1, "may have been applied"),
    ];
    for (reply, status, needle) in ignore_cases {
        let (code, out, err) = run_scripted_mutation(
            false,
            reply.clone(),
            false,
            ignore_command(MATRIX_ROW, None),
        )
        .await;
        let text = format!("{out}{err}");
        assert_eq!(code, status, "{reply:?}: {text}");
        assert!(text.contains(needle), "{reply:?}: {text}");
    }
    // A launcher that answered discovery and then vanished before the mutation
    // is Unreachable with "nothing changed".
    let (code, out, err) =
        run_scripted_mutation(false, None, true, ignore_command(MATRIX_ROW, None)).await;
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("could not reach session"), "{err}");
    assert!(err.contains("nothing changed"), "{err}");
    // Declared raw mark falls back to config ownership for every non-v5 outcome.
    for reply in [
        error(5, "unsupported-version", Some(vec![1, 2, 3, 4])),
        reply_line(&Reply::Ignore {
            v: 5,
            result: IR::Ending {
                destination: "matrix.example".into(),
            },
        }),
        error(4, "bad-request", None),
        "garbage\n".into(),
    ] {
        let (code, out, err) = run_scripted_mutation(
            true,
            Some(reply.clone()),
            false,
            ignore_command(MATRIX_ROW, None),
        )
        .await;
        assert_eq!(code, 0, "{reply:?}: {out}{err}");
        assert!(
            out.contains("already ignored by tool agy (declared in its tool config"),
            "{reply:?}: {out}"
        );
    }
    assert_eq!(id, MATRIX_SESSION);

    let unignore_cases: Vec<(Option<String>, i32, &str)> = vec![
        (
            Some(reply_line(&Reply::Unignore {
                v: 5,
                result: UR::Removed {
                    destination: "matrix.example".into(),
                    record_id: record.clone(),
                    removed_record_id: "cd".repeat(16),
                    generation: 2,
                },
            })),
            0,
            "unignored matrix.example for session 12345678",
        ),
        (
            Some(reply_line(&Reply::Unignore {
                v: 5,
                result: UR::AlreadyRemoved {
                    destination: "matrix.example".into(),
                    record_id: record.clone(),
                    generation: 2,
                },
            })),
            0,
            "was already applied by this request",
        ),
        (
            Some(reply_line(&Reply::Unignore {
                v: 5,
                result: UR::NotIgnored {
                    destination: "matrix.example".into(),
                    generation: 1,
                },
            })),
            0,
            "is not ignored in session 12345678",
        ),
        (
            Some(reply_line(&Reply::Unignore {
                v: 5,
                result: UR::Declared {
                    destination: "matrix.example".into(),
                    tool: "build".into(),
                    source: "project:/work/config.toml".into(),
                },
            })),
            1,
            "remove it from that tool's ignore_egress there",
        ),
        (
            Some(reply_line(&Reply::Unignore {
                v: 5,
                result: UR::Superseded {
                    destination: "matrix.example".into(),
                    record_id: record.clone(),
                    generation: 1,
                },
            })),
            1,
            "is no longer current",
        ),
        (
            Some(reply_line(&Reply::Unignore {
                v: 5,
                result: UR::Ending {
                    destination: "matrix.example".into(),
                },
            })),
            1,
            "is ending and cannot change its ignores",
        ),
        (
            Some(error(5, "unsupported-version", Some(vec![1, 2, 3, 4]))),
            1,
            "running an older agent-vm",
        ),
        (
            Some(error(5, "unsupported-version", Some(vec![1, 2, 3, 4, 6]))),
            1,
            "newer or incompatible",
        ),
        (
            Some(error(4, "bad-request", None)),
            1,
            "may have been applied",
        ),
        (None, 1, "may have been applied"),
    ];
    for (reply, status, needle) in unignore_cases {
        let (code, out, err) = run_scripted_mutation(
            false,
            reply.clone(),
            false,
            unignore_command("matrix.example", None),
        )
        .await;
        let text = format!("{out}{err}");
        assert_eq!(code, status, "{reply:?}: {text}");
        assert!(text.contains(needle), "{reply:?}: {text}");
    }
    // Declared unignore requires the live v5 answer; Older does not fall back.
    let (code, _out, err) = run_scripted_mutation(
        true,
        Some(error(5, "unsupported-version", Some(vec![1, 2, 3, 4]))),
        false,
        unignore_command("matrix.example", None),
    )
    .await;
    assert_eq!(code, 1);
    assert!(err.contains("running an older agent-vm"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c_ignore_and_unignore_classify_older_launcher_error_reply_as_older() {
    // A real older launcher answers `unsupported-version` with its protocol
    // error version (`v: 2`), not the requested `v: 5`. That pre-apply refusal
    // is definitive: it must report Older/Newer/Unsupported and never "may have
    // been applied".
    use crate::session_control::Reply;
    for (supported, needle) in [
        (vec![1, 2, 3, 4], "running an older agent-vm"),
        (vec![1, 2, 3, 4, 6], "newer or incompatible"),
        (vec![1, 2, 3, 4, 5], "newer or incompatible"),
    ] {
        let reply = reply_line(&Reply::Error {
            v: 2,
            code: "unsupported-version".to_owned(),
            supported: Some(supported),
        });
        let (code, out, err) = run_scripted_mutation(
            false,
            Some(reply.clone()),
            false,
            ignore_command(MATRIX_ROW, None),
        )
        .await;
        let text = format!("{out}{err}");
        assert_eq!(code, 1, "ignore {reply}: {text}");
        assert!(err.contains(needle), "ignore {reply}: {text}");
        assert!(err.contains("nothing changed"), "ignore {reply}: {text}");
        assert!(
            !err.contains("may have been applied"),
            "ignore {reply}: {text}"
        );
        let (code, out, err) = run_scripted_mutation(
            false,
            Some(reply.clone()),
            false,
            unignore_command("matrix.example", None),
        )
        .await;
        let text = format!("{out}{err}");
        assert_eq!(code, 1, "unignore {reply}: {text}");
        assert!(err.contains(needle), "unignore {reply}: {text}");
        assert!(err.contains("nothing changed"), "unignore {reply}: {text}");
        assert!(
            !err.contains("may have been applied"),
            "unignore {reply}: {text}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c_ignore_unignore_state_matrix_ended_socketless_and_no_active_session() {
    // Ended, ended (unclean), and running-without-socket rows never reach a
    // socket and report the state refusal.
    for (label, socket, ended_ms, heartbeat, expected) in [
        ("ended", true, Some(NOW - 1_000), Some(NOW), "has ended"),
        ("ended unclean", false, None, None, "has ended"),
        (
            "running no socket",
            false,
            None,
            Some(NOW),
            "cannot confirm a live change",
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        let dir = session_dir(root.path());
        let mut snap = matrix_snapshot(false);
        snap.info.socket = socket;
        snap.ended_ms = ended_ms;
        snap.heartbeat_ms = heartbeat;
        dir.write(&snap, NOW).unwrap();
        let (code, out, err) =
            run_command_at(Some(&dir), root.path(), ignore_command(MATRIX_ROW, None)).await;
        assert_eq!(code, 1, "{label}: {out}{err}");
        assert!(err.contains(expected), "{label}: {err}");
        let (code, _out, err) = run_command_at(
            Some(&dir),
            root.path(),
            unignore_command("matrix.example", Some(MATRIX_SESSION)),
        )
        .await;
        assert_eq!(code, 1, "{label}: {err}");
        if label == "ended" {
            assert!(err.contains("cannot confirm a live change"), "{err}");
        }
    }
    // Unignore with no active session: postcondition holds trivially, exit 0.
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut ended = matrix_snapshot(false);
    ended.info.socket = false;
    ended.ended_ms = Some(NOW - 1_000);
    dir.write(&ended, NOW).unwrap();
    let (code, out, err) = run_command_at(
        Some(&dir),
        root.path(),
        unignore_command("matrix.example", None),
    )
    .await;
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("no session is active"), "{out}");
    assert!(out.contains("nothing changed"), "{out}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c_ignore_rejects_invalid_rows_and_unignore_bad_grammar_before_change() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let valid_destination = Destination::Host {
        protocol: "tcp".into(),
        name: "matrix.example".into(),
        port: Some(443),
    };
    let mut policy_lock = entry("11111111", address("10.0.0.7", 53), NOW - 1000);
    policy_lock.key.kind = Kind::PolicyLock;
    policy_lock.layer = "platform".into();
    let credential = credential_entry(
        "22222222",
        valid_destination.clone(),
        NOW - 1000,
        Some("SECRET"),
        Some("header"),
        Some("rejected"),
    );
    let mut platform = entry("33333333", valid_destination.clone(), NOW - 1000);
    platform.layer = "platform".into();
    platform.last_site = "tls-sni".into();
    let malformed = entry(
        "44444444",
        Destination::Host {
            protocol: "tcp".into(),
            name: "not a host".into(),
            port: Some(443),
        },
        NOW - 1000,
    );
    let doubled = entry("55555555", valid_destination.clone(), NOW - 1000);
    let doubled_again = entry("55555555", valid_destination, NOW - 1000);
    let snap = snapshot(
        "00000001",
        NOW - 10_000,
        vec![
            policy_lock,
            credential,
            platform,
            malformed,
            doubled,
            doubled_again,
        ],
    );
    dir.write(&snap, NOW).unwrap();
    for id in ["11111111", "22222222", "33333333", "44444444", "55555555"] {
        let args = Args {
            command: Some(ignore_command(id, None)),
            session: None,
            all: false,
        };
        let (code, out, err) = run_logged(&dir, args).await;
        assert_eq!(code, 1, "{id}: {out}{err}");
        assert!(
            err.contains("cannot ignore") || err.contains("appears in more than one entry"),
            "{id}: {err}"
        );
    }
    for id in ["nothex", "deadbeef"] {
        let args = Args {
            command: Some(ignore_command(id, None)),
            session: None,
            all: false,
        };
        let (code, _out, err) = run_logged(&dir, args).await;
        assert_eq!(code, 1, "{id}: {err}");
        assert!(
            err.contains("`<ID>` takes an 8-hex refusal ID") || err.contains("no refusal"),
            "{id}: {err}"
        );
    }
    let args = Args {
        command: Some(unignore_command("tcp://matrix.example:443", None)),
        session: None,
        all: false,
    };
    let (code, _out, err) = run_logged(&dir, args).await;
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("`<DESTINATION>` takes a hostname"), "{err}");
    // Same refusal ID across two sessions without --session is ambiguous.
    let two = tempfile::tempdir().unwrap();
    let two_dir = session_dir(two.path());
    let first = snapshot(
        "00000002",
        NOW - 10_000,
        vec![entry("66666666", address("203.0.113.10", 443), NOW - 1000)],
    );
    let second = snapshot(
        "00000003",
        NOW - 10_000,
        vec![entry("66666666", address("203.0.113.10", 443), NOW - 1000)],
    );
    two_dir.write(&first, NOW).unwrap();
    two_dir.write(&second, NOW).unwrap();
    let args = Args {
        command: Some(ignore_command("66666666", None)),
        session: None,
        all: false,
    };
    let (code, _out, err) = run_logged(&two_dir, args).await;
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("is in more than one session"), "{err}");
}

// ---------------------------------------------------------------------------
// #875: thin CLI, durable v5 routing, and whole-session doubled rendering
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_all_live_revoke_sends_one_v5_intended_scope_no_v2() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let project = live_project(root.path());
    let view = live_view(root.path());
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    let unrelated = crate::egress_policy::Allowance::parse("tcp://[198.51.100.44/32]:443").unwrap();
    let other_project_path = root.path().join("other-project");
    std::fs::create_dir_all(&other_project_path).unwrap();
    let other_project =
        crate::project::ProjectDir::from_path_for_tests(&other_project_path).unwrap();
    let store_file = root.path().join("allowances-store/allowances.json");
    let record = crate::allowances::ProjectRecord::new(view.store_handle(), &project);
    record
        .record(&destination, 1_000)
        .await
        .expect("seeded record");
    record
        .record(&unrelated, 1_000)
        .await
        .expect("unrelated record");
    let other_record = crate::allowances::ProjectRecord::new(view.store_handle(), &other_project);
    other_record
        .record(&destination, 1_000)
        .await
        .expect("second-project record");
    let other_project_id = crate::image_pin::ProjectId::of(&other_project)
        .as_str()
        .to_owned();
    let project_id = crate::image_pin::ProjectId::of(&project)
        .as_str()
        .to_owned();
    let id = SessionId::parse("aaaaaaaa").unwrap();
    let socket = dir.socket_path(&id);
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = Arc::clone(&requests);
    let store_file_for_server = store_file.clone();
    let responder = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let captured = Arc::clone(&captured);
            let store_file = store_file_for_server.clone();
            let project_id = project_id.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
                let mut line = String::new();
                {
                    let mut reader = tokio::io::BufReader::new(&mut stream);
                    if reader.read_line(&mut line).await.is_err() {
                        return;
                    }
                }
                captured.lock().unwrap().push(line.trim_end().to_owned());
                let reply = if line.contains("\"op\":\"list\"") {
                    let snapshot = serde_json::to_value(snapshot(
                        "aaaaaaaa",
                        NOW - 10_000,
                        vec![entry("deadbeef", address("203.0.113.10", 443), NOW - 1_000)],
                    ))
                    .unwrap();
                    serde_json::json!({"reply":"session","v":1,"session":snapshot}).to_string()
                } else if line.contains("\"op\":\"allowances\"") {
                    "{\"reply\":\"allowances\",\"v\":2,\"allowances\":{\"session\":[],\"project\":[]}}"
                        .to_owned()
                } else if line.contains("\"op\":\"revoke-record\"") {
                    let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                    let destination = request["destination"].as_str().unwrap();
                    let mut value: serde_json::Value = std::fs::read_to_string(&store_file)
                        .ok()
                        .and_then(|text| serde_json::from_str(&text).ok())
                        .unwrap_or_else(|| serde_json::json!({"v": 1, "records": []}));
                    if let Some(records) = value["records"].as_array_mut() {
                        records.retain(|record| {
                            !(record["project"] == project_id
                                && record["destination"] == destination)
                        });
                    }
                    use std::os::unix::fs::PermissionsExt as _;
                    std::fs::write(&store_file, serde_json::to_string(&value).unwrap()).unwrap();
                    std::fs::set_permissions(&store_file, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                    serde_json::json!({
                        "reply": "revoke-record",
                        "v": 5,
                        "outcome": {
                            "Completed": {
                                "removed": "Removed",
                                "result": {
                                    "Revoked": {
                                        "destination": "tcp://[203.0.113.10/32]:443",
                                        "scope": "All",
                                        "revision": 3,
                                        "still_effective": false
                                    }
                                }
                            }
                        }
                    })
                    .to_string()
                } else {
                    String::new()
                };
                let _ = stream.write_all(format!("{reply}\n").as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });

    let args = Args {
        command: Some(AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: false,
            session_only: false,
            session: None,
        })),
        session: None,
        all: false,
    };
    let route = command_route(&args);
    let eager =
        open_sessions_for_route_at_state_root(&project, &route, root.path()).expect("eager open");
    let mut out = Vec::new();
    let mut err = Vec::new();
    let ctx = CommandContext::with_directory(&project, eager.as_ref(), &view, NOW, route)
        .expect("the production context")
        .with_state_root(root.path());
    let status = tokio::task::block_in_place(|| run_in(ctx, &args, &mut out, &mut err)).unwrap();
    let out = String::from_utf8(out).unwrap();
    let err = String::from_utf8(err).unwrap();
    let requests = requests.lock().unwrap().clone();
    assert!(
        requests.iter().any(|line| line.contains("\"op\":\"list\"")),
        "the fixture peer was probed by discovery: {requests:?}"
    );
    let revoke_records: Vec<&String> = requests
        .iter()
        .filter(|line| line.contains("\"op\":\"revoke-record\""))
        .collect();
    assert_eq!(
        revoke_records.len(),
        1,
        "row:revoke-record-orchestration-bypasses-serialized exactly one v5 revoke-record request: {requests:?}"
    );
    let line = revoke_records[0];
    assert!(
        line.contains("\"v\":5") && line.contains("\"scope\":\"all\""),
        "row:revoke-record-orchestration-bypasses-serialized v5 all request: {line}"
    );
    assert!(
        requests
            .iter()
            .all(|line| !line.contains("\"op\":\"revoke\"")),
        "row:revoke-record-orchestration-bypasses-serialized no v2 revoke request: {requests:?}"
    );
    let fresh = live_view(root.path());
    assert!(
        fresh
            .allowances()
            .entries()
            .iter()
            .all(|entry| entry.destination() != &destination),
        "row:revoke-record-orchestration-bypasses-serialized the seeded record was deleted"
    );
    let fresh_destinations: Vec<String> = fresh
        .allowances()
        .entries()
        .iter()
        .map(|entry| entry.destination().to_string())
        .collect();
    assert!(
        fresh
            .allowances()
            .entries()
            .iter()
            .any(|entry| entry.destination() == &unrelated),
        "unrelated record preserved: {fresh_destinations:?} notice={:?} raw={}",
        fresh.notice(),
        std::fs::read_to_string(&store_file).unwrap()
    );
    let fresh_store: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&store_file).unwrap()).unwrap();
    assert!(
        fresh_store["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|record| record["project"] == other_project_id
                && record["destination"] == destination.to_string()),
        "the same destination under the second project survived the fake delete"
    );
    assert_eq!(
        status, 0,
        "row:revoke-record-orchestration-bypasses-serialized {out}{err}"
    );
    assert!(out.contains("revoked tcp://[203.0.113.10/32]:443"), "{out}");
    responder.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn doubled_entry_outside_the_window_still_names_no_command() {
    let root = tempfile::tempdir().unwrap();
    let dir = session_dir(root.path());
    let mut row = snapshot(
        "0a1b2c3d",
        NOW - 5 * 24 * 60 * 60 * 1000,
        vec![
            entry("deadbeef", address("203.0.113.10", 443), NOW - 1_000),
            entry(
                "deadbeef",
                address("203.0.113.10", 443),
                NOW - 3 * 24 * 60 * 60 * 1000,
            ),
        ],
    );
    row.ended_ms = Some(NOW - 2 * 24 * 60 * 60 * 1000);
    dir.write(&row, NOW).unwrap();
    let (status, out, _) = run_logged(&dir, table_args()).await;
    assert_eq!(status, 0, "{out}");
    let line = out
        .lines()
        .find(|line| line.starts_with("deadbeef"))
        .unwrap_or_else(|| panic!("a visible row: {out}"));
    assert!(
        line.contains("recorded twice in this session, so no command can name it"),
        "the duplicate outside the window still disables the visible row's command: {line}"
    );
    let args = Args {
        command: None,
        session: Some("0a1b2c3d".to_owned()),
        all: false,
    };
    let (status, named, _) = run_logged(&dir, args).await;
    assert_eq!(status, 0, "{named}");
    assert_eq!(
        named
            .lines()
            .filter(|line| line.starts_with("deadbeef"))
            .count(),
        2,
        "the named report shows both entries: {named}"
    );
    for line in named.lines().filter(|line| line.starts_with("deadbeef")) {
        assert!(
            line.contains("recorded twice in this session, so no command can name it"),
            "{line}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_project_revoke_deletes_the_launcher_store_record_through_op_lock() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let id = ingest_denial(&live);
    let view = live_view(root.path());
    let (status, out, err) = run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert_eq!(live_view(root.path()).allowances().len(), 1);
    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: true,
            session_only: false,
            session: None,
        }),
        &view,
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("the project record was deleted"), "{out}");
    assert_eq!(live_view(root.path()).allowances().len(), 0);
    assert!(live.allowances().snapshot().project.is_empty());
    live.finish().await;
}

fn remove_sessions_after_open(path: &Path) {
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disappearance_after_open_before_enumeration_refuses_and_keeps_seeded_record() {
    let root = tempfile::tempdir().unwrap();
    let project = live_project(root.path());
    let view = live_view(root.path());
    let record = crate::allowances::ProjectRecord::new(view.store_handle(), &project);
    record
        .record(
            &crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap(),
            1_000,
        )
        .await
        .expect("a seeded record");
    let dir = session_dir(root.path());
    assert!(dir.path().exists());
    crate::session_control::set_prepare_after_open_hook_for_tests(Some(remove_sessions_after_open));
    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: false,
            session_only: false,
            session: None,
        }),
        &view,
    )
    .await;
    crate::session_control::set_prepare_after_open_hook_for_tests(None);
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains("session selection is uncertain"),
        "a directory lost after open is not offline: {err}"
    );
    assert_eq!(
        live_view(root.path()).allowances().len(),
        1,
        "the seeded record must remain"
    );
}

struct FailingWriter;

impl std::io::Write for FailingWriter {
    fn write(&mut self, _buffer: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("sink closed"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("sink closed"))
    }
}

fn durable_revoke_args(destination: &str, project: bool, session_only: bool) -> Args {
    Args {
        command: Some(AccessSubcommand::Revoke(RevokeArgs {
            destination: destination.to_owned(),
            project,
            session_only,
            session: None,
        })),
        session: None,
        all: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warning_write_failure_aborts_before_v5_mutation() {
    for failing_sink in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let project = live_project(root.path());
        let view = live_view(root.path());
        let destination =
            crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
        crate::allowances::ProjectRecord::new(view.store_handle(), &project)
            .record(&destination, 1_000)
            .await
            .expect("a seeded record");
        let dir = session_dir(root.path());
        let record = dir.record();
        std::fs::write(&record, "{\"v\":99,\"evicted_sessions\":0,\"sessions\":[]}").unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
        let id = SessionId::parse("aaaaaaaa").unwrap();
        let socket = dir.socket_path(&id);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = Arc::clone(&requests);
        let project_id = crate::image_pin::ProjectId::of(&project)
            .as_str()
            .to_owned();
        let store_file = root.path().join("allowances-store/allowances.json");
        let responder = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let captured = Arc::clone(&captured);
                let project_id = project_id.clone();
                let store_file = store_file.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
                    let mut line = String::new();
                    {
                        let mut reader = tokio::io::BufReader::new(&mut stream);
                        if reader.read_line(&mut line).await.is_err() {
                            return;
                        }
                    }
                    captured.lock().unwrap().push(line.trim_end().to_owned());
                    let reply = if line.contains("\"op\":\"list\"") {
                        let snapshot =
                            serde_json::to_value(snapshot("aaaaaaaa", NOW - 10_000, vec![]))
                                .unwrap();
                        serde_json::json!({"reply":"session","v":1,"session":snapshot}).to_string()
                    } else if line.contains("\"op\":\"revoke-record\"") {
                        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                        let destination = request["destination"].as_str().unwrap();
                        let mut value: serde_json::Value = std::fs::read_to_string(&store_file)
                            .ok()
                            .and_then(|text| serde_json::from_str(&text).ok())
                            .unwrap_or_else(|| serde_json::json!({"v": 1, "records": []}));
                        if let Some(records) = value["records"].as_array_mut() {
                            records.retain(|record| {
                                !(record["project"] == project_id
                                    && record["destination"] == destination)
                            });
                        }
                        use std::os::unix::fs::PermissionsExt as _;
                        std::fs::write(&store_file, serde_json::to_string(&value).unwrap())
                            .unwrap();
                        std::fs::set_permissions(
                            &store_file,
                            std::fs::Permissions::from_mode(0o600),
                        )
                        .unwrap();
                        serde_json::json!({
                            "reply": "revoke-record",
                            "v": 5,
                            "outcome": {
                                "Completed": {
                                    "removed": "Removed",
                                    "result": {
                                        "Revoked": {
                                            "destination": "tcp://[203.0.113.10/32]:443",
                                            "scope": "All",
                                            "revision": 3,
                                            "still_effective": false
                                        }
                                    }
                                }
                            }
                        })
                        .to_string()
                    } else {
                        String::new()
                    };
                    let _ = stream.write_all(format!("{reply}\n").as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        let args = Args {
            command: Some(AccessSubcommand::Revoke(RevokeArgs {
                destination: "tcp://[203.0.113.10/32]:443".to_owned(),
                project: false,
                session_only: false,
                session: Some("aaaaaaaa".to_owned()),
            })),
            session: None,
            all: false,
        };
        let route = command_route(&args);
        let eager = open_sessions_for_route(&project, &route).expect("the eager open decision");
        assert!(eager.is_none());
        let view_after = live_view(root.path());
        let ctx = CommandContext::with_directory(&project, eager.as_ref(), &view_after, NOW, route)
            .unwrap()
            .with_state_root(root.path());
        let mut out = Vec::new();
        let mut err = Vec::new();
        if failing_sink {
            let mut failing = FailingWriter;
            let error = tokio::task::block_in_place(|| run_in(ctx, &args, &mut out, &mut failing))
                .expect_err("the warning write failure aborts");
            assert!(
                format!("{error:#}").contains("writing a warning"),
                "warning-specific error: {error:#}"
            );
            assert_eq!(
                request_ops_from(&requests.lock().unwrap()),
                ["list"],
                "discovery only; zero mutation requests"
            );
            assert_eq!(
                live_view(root.path()).allowances().entries().len(),
                1,
                "the seeded record remains intact"
            );
        } else {
            let status = tokio::task::block_in_place(|| run_in(ctx, &args, &mut out, &mut err))
                .expect("the writable sink reaches v5");
            assert_eq!(
                status,
                0,
                "{}{}",
                String::from_utf8_lossy(&out),
                String::from_utf8_lossy(&err)
            );
            assert!(
                String::from_utf8_lossy(&err).contains("newer agent-vm"),
                "the same warning was written before v5: {}",
                String::from_utf8_lossy(&err)
            );
            assert_eq!(
                request_ops_from(&requests.lock().unwrap()),
                ["list", "revoke-record"],
                "the writable control reaches v5"
            );
            assert!(
                live_view(root.path()).allowances().entries().is_empty(),
                "the control's seeded record was deleted by v5"
            );
        }
        responder.abort();
    }
}

fn request_ops_from(requests: &[String]) -> Vec<String> {
    requests
        .iter()
        .map(|line| {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            value["op"].as_str().unwrap().to_owned()
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_preflight_failure_aborts_before_socket_grant() {
    let root = tempfile::tempdir().unwrap();
    let target = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let sibling = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let id = ingest_denial(&target);
    let view = live_view(root.path());
    let dir = session_dir(root.path());
    let args = Args {
        command: Some(AccessSubcommand::Allow(AllowArgs {
            id,
            project: false,
            session: None,
        })),
        session: None,
        all: false,
    };
    let route = command_route(&args);
    let context_project = project_dir_for(root.path());
    let ctx =
        CommandContext::with_directory(&context_project, Some(&dir), &view, NOW, route).unwrap();
    let mut out = FailingWriter;
    let result = tokio::task::block_in_place(|| run_in(ctx, &args, &mut out, &mut Vec::new()));
    assert!(
        result.is_err(),
        "the failed sibling preflight aborted the grant"
    );
    assert!(
        target.allowances().snapshot().session.is_empty(),
        "no socket grant was made after the preflight write failed"
    );
    assert!(view.allowances().entries().is_empty());
    target.finish().await;
    sibling.finish().await;
}

fn project_dir_for(root: &Path) -> crate::project::ProjectDir {
    live_project(root)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_only_preflight_failure_aborts_before_v2_revoke() {
    let root = tempfile::tempdir().unwrap();
    let target = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let sibling = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let id = ingest_denial(&target);
    let view = live_view(root.path());
    let (status, out, err) = run_command(root.path(), allow(&id, false), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    let before = target.allowances().snapshot();
    assert!(!before.session.is_empty());
    let dir = session_dir(root.path());
    let args = Args {
        command: Some(AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: false,
            session_only: true,
            session: Some(target.id().as_str().to_owned()),
        })),
        session: None,
        all: false,
    };
    let route = command_route(&args);
    let context_project = project_dir_for(root.path());
    let ctx =
        CommandContext::with_directory(&context_project, Some(&dir), &view, NOW, route).unwrap();
    let mut out = FailingWriter;
    let result = tokio::task::block_in_place(|| run_in(ctx, &args, &mut out, &mut Vec::new()));
    assert!(
        result.is_err(),
        "the failed sibling preflight aborted the v2 revoke"
    );
    assert_eq!(
        target.allowances().snapshot(),
        before,
        "no v2 revoke was sent after the preflight write failed"
    );
    target.finish().await;
    sibling.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v5_output_failure_happens_after_mutation() {
    let root = tempfile::tempdir().unwrap();
    let updater = Arc::new(Updater::default());
    let live = start_fixture(root.path(), Some(updater.handle())).await;
    let sibling = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let id = ingest_denial(&live);
    let view = live_view(root.path());
    let (status, out, err) = run_command(root.path(), allow(&id, true), &view).await;
    assert_eq!(status, 0, "{out}{err}");
    assert_eq!(live_view(root.path()).allowances().entries().len(), 1);
    let sibling_before = sibling.allowances().snapshot();
    let view = live_view(root.path());
    let args = Args {
        command: Some(AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: true,
            session_only: false,
            session: Some(live.id().as_str().to_owned()),
        })),
        session: None,
        all: false,
    };
    let route = command_route(&args);
    let context_project = live_project(root.path());
    let dir = open_sessions_for_route(&context_project, &route).unwrap();
    let ctx = CommandContext::with_directory(&context_project, dir.as_ref(), &view, NOW, route)
        .unwrap()
        .with_state_root(root.path());
    let mut out = FailingWriter;
    let result = tokio::task::block_in_place(|| run_in(ctx, &args, &mut out, &mut Vec::new()));
    assert!(result.is_err(), "the failed output after the v5 attempt");
    assert!(
        live_view(root.path()).allowances().entries().is_empty(),
        "the v5 deletion had already happened"
    );
    assert!(
        live.allowances().snapshot().project.is_empty(),
        "the target's live project entry was revoked"
    );
    assert_eq!(
        sibling.allowances().snapshot(),
        sibling_before,
        "the live sibling policy is unchanged"
    );
    live.finish().await;
    sibling.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v5_stdout_ordering_with_live_sibling_traces_requests_and_disk() {
    let root = tempfile::tempdir().unwrap();
    let project = live_project(root.path());
    let view = live_view(root.path());
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    let unrelated = crate::egress_policy::Allowance::parse("tcp://[198.51.100.44/32]:443").unwrap();
    let record = crate::allowances::ProjectRecord::new(view.store_handle(), &project);
    record.record(&destination, 1_000).await.unwrap();
    record.record(&unrelated, 1_000).await.unwrap();
    let dir = session_dir(root.path());
    let requests = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let project_id = crate::image_pin::ProjectId::of(&project)
        .as_str()
        .to_owned();
    let store_file = root.path().join("allowances-store/allowances.json");
    let mut handles = Vec::new();
    for (id, mutation) in [("aaaaaaaa", true), ("bbbbbbbb", false)] {
        let socket = dir.socket_path(&SessionId::parse(id).unwrap());
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let captured = Arc::clone(&requests);
        let peer_id = id.to_owned();
        let project_id = project_id.clone();
        let store_file = store_file.clone();
        handles.push(tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let captured = Arc::clone(&captured);
                let peer_id = peer_id.clone();
                let project_id = project_id.clone();
                let store_file = store_file.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};
                    let mut line = String::new();
                    {
                        let mut reader = tokio::io::BufReader::new(&mut stream);
                        if reader.read_line(&mut line).await.is_err() {
                            return;
                        }
                    }
                    captured
                        .lock()
                        .unwrap()
                        .push((peer_id.clone(), line.trim_end().to_owned()));
                    let reply = if line.contains("\"op\":\"list\"") {
                        let snapshot =
                            serde_json::to_value(snapshot(id, NOW - 10_000, vec![])).unwrap();
                        serde_json::json!({"reply":"session","v":1,"session":snapshot}).to_string()
                    } else if mutation && line.contains("\"op\":\"revoke-record\"") {
                        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                        let destination = request["destination"].as_str().unwrap();
                        let mut value: serde_json::Value = std::fs::read_to_string(&store_file)
                            .ok()
                            .and_then(|text| serde_json::from_str(&text).ok())
                            .unwrap_or_else(|| serde_json::json!({"v": 1, "records": []}));
                        if let Some(records) = value["records"].as_array_mut() {
                            records.retain(|record| {
                                !(record["project"] == project_id
                                    && record["destination"] == destination)
                            });
                        }
                        use std::os::unix::fs::PermissionsExt as _;
                        std::fs::write(&store_file, serde_json::to_string(&value).unwrap())
                            .unwrap();
                        std::fs::set_permissions(
                            &store_file,
                            std::fs::Permissions::from_mode(0o600),
                        )
                        .unwrap();
                        serde_json::json!({
                            "reply": "revoke-record",
                            "v": 5,
                            "outcome": {
                                "Completed": {
                                    "removed": "Removed",
                                    "result": {
                                        "Revoked": {
                                            "destination": "tcp://[203.0.113.10/32]:443",
                                            "scope": "Project",
                                            "revision": 3,
                                            "still_effective": false
                                        }
                                    }
                                }
                            }
                        })
                        .to_string()
                    } else {
                        String::new()
                    };
                    let _ = stream.write_all(format!("{reply}\n").as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        }));
    }
    let args = Args {
        command: Some(AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: true,
            session_only: false,
            session: Some("aaaaaaaa".to_owned()),
        })),
        session: None,
        all: false,
    };
    let route = command_route(&args);
    let eager = open_sessions_for_route(&project, &route).unwrap();
    let view_after = live_view(root.path());
    let ctx = CommandContext::with_directory(&project, eager.as_ref(), &view_after, NOW, route)
        .unwrap()
        .with_state_root(root.path());
    let mut out = FailingWriter;
    let result = tokio::task::block_in_place(|| run_in(ctx, &args, &mut out, &mut Vec::new()));
    assert!(result.is_err(), "the failed sibling write happens after v5");
    let requests = requests.lock().unwrap().clone();
    let target: Vec<String> = requests
        .iter()
        .filter(|(id, _)| id == "aaaaaaaa")
        .map(|(_, line)| line.clone())
        .collect();
    let sibling: Vec<String> = requests
        .iter()
        .filter(|(id, _)| id == "bbbbbbbb")
        .map(|(_, line)| line.clone())
        .collect();
    assert_eq!(
        request_ops_from(&target),
        ["list", "revoke-record"],
        "target list then one v5: {target:?}"
    );
    assert_eq!(
        request_ops_from(&sibling),
        ["list"],
        "sibling list only: {sibling:?}"
    );
    let remaining = live_view(root.path());
    assert!(
        remaining
            .allowances()
            .entries()
            .iter()
            .all(|entry| entry.destination() != &destination),
        "target record deleted before render"
    );
    assert!(
        remaining
            .allowances()
            .entries()
            .iter()
            .any(|entry| entry.destination() == &unrelated),
        "unrelated record preserved"
    );
    for handle in handles {
        handle.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_fallback_delete_happens_before_render() {
    let root = tempfile::tempdir().unwrap();
    let project = live_project(root.path());
    let view = live_view(root.path());
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    crate::allowances::ProjectRecord::new(view.store_handle(), &project)
        .record(&destination, 1_000)
        .await
        .expect("a seeded record");
    let dir = session_dir(root.path());
    for id in ["aaaaaaaa", "bbbbbbbb"] {
        let mut ended = snapshot(id, NOW - 10_000, vec![]);
        ended.ended_ms = Some(NOW - 1_000);
        dir.write(&ended, NOW).unwrap();
    }
    let args = durable_revoke_args("tcp://[203.0.113.10/32]:443", false, false);
    let route = command_route(&args);
    let eager = open_sessions_for_route(&project, &route).unwrap();
    assert!(eager.is_none());
    let view_after = live_view(root.path());
    let ctx = CommandContext::with_directory(&project, eager.as_ref(), &view_after, NOW, route)
        .unwrap()
        .with_state_root(root.path());
    let mut out = FailingWriter;
    let result = tokio::task::block_in_place(|| run_in(ctx, &args, &mut out, &mut Vec::new()));
    assert!(
        result.is_err(),
        "the failed sibling output happens after delete"
    );
    assert!(
        live_view(root.path()).allowances().entries().is_empty(),
        "the direct delete happened before rendering the ended siblings"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_stopped_writer_renders_bounded_store_only_message() {
    let root = tempfile::tempdir().unwrap();
    let project = live_project(root.path());
    let view = live_view(root.path());
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    crate::allowances::ProjectRecord::new(view.store_handle(), &project)
        .record(&destination, 1_000)
        .await
        .expect("a seeded record");
    let huge = format!("{}{}", "é".repeat(3_000), "a".repeat(3_000));
    crate::allowances::set_forget_stopped_for_tests(Some(&huge));
    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: false,
            session_only: false,
            session: None,
        }),
        &view,
    )
    .await;
    crate::allowances::set_forget_stopped_for_tests(None);
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains(
            "could not confirm deleting the project record for tcp://[203.0.113.10/32]:443"
        ),
        "{err}"
    );
    assert!(
        err.contains(
            "no live session was contacted, so the project record may or may not have been deleted"
        ),
        "{err}"
    );
    assert!(!err.contains("Stopping the session"), "{err}");
    assert!(!err.contains("queued"), "{err}");
    assert!(
        err.len() < 12_000,
        "the local cause was bounded: {} bytes",
        err.len()
    );
    assert!(
        err.contains("..."),
        "the bounded cause is marked cut: {err}"
    );
    assert_eq!(
        live_view(root.path()).allowances().entries().len(),
        1,
        "the stopped delete left the record unconfirmed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boot_pending_durable_receipt_uses_real_launcher_split_seam() {
    let root = tempfile::tempdir().unwrap();
    let project = live_project(root.path());
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    let view = live_view(root.path());
    crate::allowances::ProjectRecord::new(view.store_handle(), &project)
        .record(&destination, 1_000)
        .await
        .expect("a seeded record");
    let view = live_view(root.path());
    let adopted = view.allowances().entries().to_vec();
    let session = ProjectSession::at_state_root(&project, root.path());
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    let live = crate::session_control::LiveSession::start(
        &session,
        crate::session_control::LiveSetup {
            project: &project,
            store: view.store_handle(),
            plan,
            ignores: crate::ignores::DeclaredIgnores::default(),
            adopted: &adopted,
            narrowing: crate::effective_egress::EgressNarrowing::default(),
        },
    );
    let queued = live
        .allowances()
        .grant(
            Some("udp://[203.0.113.9/32]:53"),
            crate::allowances::AllowanceScope::Session,
            2_000,
        )
        .await;
    assert!(
        matches!(queued, crate::allowances::GrantResult::QueuedForBoot { .. }),
        "{queued:?}"
    );
    let updater = Arc::new(|_policy: microsandbox::NetworkPolicy| {
        Box::pin(async move { Ok(2u64) })
            as futures::future::BoxFuture<'static, microsandbox::MicrosandboxResult<u64>>
    });
    assert!(
        live.allowances().attach_updater(updater),
        "the split seam has queued boot work"
    );
    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: true,
            session_only: false,
            session: None,
        }),
        &view,
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains("the session is still applying its queued allowances, so the live revoke was not applied — retry in a moment"),
        "{err}"
    );
    assert!(err.contains("(the project record was deleted)"), "{err}");
    assert!(!err.contains("nothing changed"), "{err}");
    assert!(live_view(root.path()).allowances().entries().is_empty());
    live.finish().await;
}

fn remove_discover_placeholder(path: &Path) {
    if path.file_name().and_then(|name| name.to_str()) == Some("deadbeef.sock") {
        let _ = std::fs::remove_file(path);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_scan_with_responsive_peer_warns_and_refuses_unqualified() {
    let root = tempfile::tempdir().unwrap();
    let project = live_project(root.path());
    let view = live_view(root.path());
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    crate::allowances::ProjectRecord::new(view.store_handle(), &project)
        .record(&destination, 1_000)
        .await
        .expect("a seeded record");
    let live = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let dir = session_dir(root.path());
    std::fs::write(dir.path().join("deadbeef.sock"), b"placeholder").unwrap();
    crate::session_control::set_discover_before_metadata_hook_for_tests(Some(
        remove_discover_placeholder,
    ));
    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: false,
            session_only: false,
            session: None,
        }),
        &view,
    )
    .await;
    crate::session_control::set_discover_before_metadata_hook_for_tests(None);
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.contains("warning: could not examine an entry"),
        "the strict directory notice is emitted before dispatch: {err}"
    );
    assert!(
        err.contains("sessions directory only partially enumerated"),
        "the refusal names the unhealthy observation even with a validated peer: {err}"
    );
    assert!(
        err.contains(&format!("session {} (running)", live.id().as_str())),
        "the validated peer is still named: {err}"
    );
    assert_eq!(
        live_view(root.path()).allowances().entries().len(),
        1,
        "the partial-scan refusal deleted nothing"
    );
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_validated_peer_targets_on_partial_scan() {
    let root = tempfile::tempdir().unwrap();
    let project = live_project(root.path());
    let view = live_view(root.path());
    let destination =
        crate::egress_policy::Allowance::parse("tcp://[203.0.113.10/32]:443").unwrap();
    crate::allowances::ProjectRecord::new(view.store_handle(), &project)
        .record(&destination, 1_000)
        .await
        .expect("a seeded record");
    let live = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let dir = session_dir(root.path());
    std::fs::write(dir.path().join("deadbeef.sock"), b"placeholder").unwrap();
    crate::session_control::set_discover_before_metadata_hook_for_tests(Some(
        remove_discover_placeholder,
    ));
    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: "tcp://[203.0.113.10/32]:443".to_owned(),
            project: false,
            session_only: false,
            session: Some(live.id().as_str().to_owned()),
        }),
        &view,
    )
    .await;
    crate::session_control::set_discover_before_metadata_hook_for_tests(None);
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        err.contains("warning: could not examine an entry"),
        "a named validated peer still emits the partial scan warning: {err}"
    );
    assert!(
        live_view(root.path()).allowances().entries().is_empty(),
        "the named validated peer's v5 delete proceeded"
    );
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn genuine_lock_unopenable_remedy_survives_v5_remote_refusal() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let store_dir = root.path().join("allowances-store");
    std::fs::create_dir(&store_dir).unwrap();
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let lock = store_dir.join("allowances.lock");
    std::fs::create_dir(&lock).unwrap();
    std::fs::set_permissions(&lock, std::fs::Permissions::from_mode(0o700)).unwrap();
    let live = start_fixture(root.path(), Some(Arc::new(Updater::default()).handle())).await;
    let destination = "tcp://[203.0.113.10/32]:443";
    let granted = live
        .allowances()
        .grant(
            Some(destination),
            crate::allowances::AllowanceScope::Session,
            NOW,
        )
        .await;
    assert!(
        matches!(granted, crate::allowances::GrantResult::Applied { .. }),
        "{granted:?}"
    );
    let before = live.allowances().snapshot();
    let view = live_view(root.path());
    let (status, out, err) = run_command(
        root.path(),
        AccessSubcommand::Revoke(RevokeArgs {
            destination: destination.to_owned(),
            project: true,
            session_only: false,
            session: None,
        }),
        &view,
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(
        err.starts_with("could not delete the project record: "),
        "{err}"
    );
    assert!(
        err.contains("waiting will not help, so check that directory's permissions"),
        "the genuine full remedy was preserved: {err}"
    );
    assert!(
        err.len() > 200,
        "the full LockUnopenable remedy is longer than the nested cause budget: {} bytes",
        err.len()
    );
    assert_eq!(
        live.allowances().snapshot(),
        before,
        "no live change after store refusal"
    );
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unconfirmed_rendering_keeps_v2_bytes_and_scopes_the_absent_suffix() {
    let id = SessionId::parse("aaaaaaaa").unwrap();
    let destination = "tcp://[203.0.113.10/32]:443";
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = report_revoke(
        &mut out,
        &mut err,
        &id,
        false,
        false,
        crate::allowances::RevokeResult::Unconfirmed {
            destination: destination.to_owned(),
            scope: crate::allowances::AllowanceScope::Session,
            reason: crate::allowances::UnconfirmedReason::BootPending,
        },
    )
    .unwrap();
    assert_eq!(code, 1);
    assert!(out.is_empty(), "v2 unconfirmed writes no stdout");
    let v2 = String::from_utf8(err).unwrap();
    assert_eq!(
        v2,
        format!(
            "session aaaaaaaa (running) could not confirm revoking {destination}: the session is still applying its queued allowances; nothing changed \\xe2\\x80\\x94 retry in a moment. Stopping the session is the guaranteed hard cut\n"
        ),
        "complete v2 stderr bytes"
    );

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = report_revoke(
        &mut out,
        &mut err,
        &id,
        true,
        true,
        crate::allowances::RevokeResult::Unconfirmed {
            destination: destination.to_owned(),
            scope: crate::allowances::AllowanceScope::Project,
            reason: crate::allowances::UnconfirmedReason::BootPending,
        },
    )
    .unwrap();
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert_eq!(
        String::from_utf8(err).unwrap(),
        format!(
            "session aaaaaaaa (running) could not confirm revoking {destination}: the session is still applying its queued allowances, so the live revoke was not applied — retry in a moment (the project record was deleted). Stopping the session is the guaranteed hard cut\n"
        )
    );

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = report_revoke(
        &mut out,
        &mut err,
        &id,
        false,
        true,
        crate::allowances::RevokeResult::Unconfirmed {
            destination: destination.to_owned(),
            scope: crate::allowances::AllowanceScope::Project,
            reason: crate::allowances::UnconfirmedReason::BootPending,
        },
    )
    .unwrap();
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert_eq!(
        String::from_utf8(err).unwrap(),
        format!(
            "session aaaaaaaa (running) could not confirm revoking {destination}: the session is still applying its queued allowances, so the live revoke was not applied — retry in a moment (no project record named it). Stopping the session is the guaranteed hard cut\n"
        )
    );

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = report_revoke(
        &mut out,
        &mut err,
        &id,
        false,
        true,
        crate::allowances::RevokeResult::Unconfirmed {
            destination: destination.to_owned(),
            scope: crate::allowances::AllowanceScope::Project,
            reason: crate::allowances::UnconfirmedReason::RuntimeFailed {
                message: "boom".to_owned(),
            },
        },
    )
    .unwrap();
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert_eq!(
        String::from_utf8(err).unwrap(),
        format!(
            "session aaaaaaaa (running) could not confirm revoking {destination}: the runtime could not apply the change (boom). Stopping the session is the guaranteed hard cut\n"
        ),
        "non-BootPending absent receipt keeps the historical suffix"
    );
}

// ---------------------------------------------------------------------------
// #917: project ignores and the ignores.json store
// ---------------------------------------------------------------------------

fn project_ignore_store_dir(root: &Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = root.join("ignores-store");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn project_ignore_view(root: &Path) -> crate::ignores::ProjectIgnoreView {
    let dir = project_ignore_store_dir(root);
    let project = live_project(root);
    crate::ignores::store::view_at_for_tests(&dir, &crate::image_pin::ProjectId::of(&project))
}

fn ignore_project_command(id: &str, session: Option<&str>) -> AccessSubcommand {
    AccessSubcommand::Ignore(IgnoreArgs {
        id: id.to_owned(),
        project: true,
        session: session.map(str::to_owned),
    })
}

fn unignore_scoped_command(
    destination: &str,
    project: bool,
    session_only: bool,
    session: Option<&str>,
) -> AccessSubcommand {
    AccessSubcommand::Unignore(UnignoreArgs {
        destination: destination.to_owned(),
        project,
        session_only,
        session: session.map(str::to_owned),
    })
}

async fn run_command_with_ignores(
    root: &Path,
    command: AccessSubcommand,
    ignore_view: crate::ignores::ProjectIgnoreView,
) -> (i32, String, String) {
    let dir = session_dir(root);
    let args = Args {
        command: Some(command),
        session: None,
        all: false,
    };
    let project = live_project(root);
    let route = command_route(&args);
    let empty_allowances = crate::allowances::ProjectView::empty();
    let ctx = CommandContext::with_directory(&project, Some(&dir), &empty_allowances, NOW, route)
        .unwrap()
        .with_project_ignores(ignore_view);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let status = tokio::task::block_in_place(|| run_in(ctx, &args, &mut out, &mut err))
        .expect("the command succeeds");
    (
        status,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_ignore_cli_records_after_launcher_accepts_and_listing_joins_sources() {
    use microsandbox::logs::{NameSource, RefusalSite};
    let root = tempfile::tempdir().unwrap();
    let live = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::default(),
    )
    .await;
    ingest_named(
        &live,
        RefusalSite::TlsSni,
        "proj.example",
        443,
        NameSource::Sni,
    );
    let id = live_row_id(&live, "proj.example");
    let sid = live.id().as_str().to_owned();
    let egress_before = live.allowances().snapshot();
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        ignore_project_command(&id, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("ignored proj.example for session"), "{out}");
    assert!(
        out.contains("project ignore proj.example recorded"),
        "{out}"
    );
    assert!(err.is_empty(), "{err}");
    assert_eq!(
        live.allowances().snapshot(),
        egress_before,
        "an ignore never changes effective egress"
    );
    assert!(
        !root
            .path()
            .join("allowances-store")
            .join("allowances.json")
            .exists(),
        "an ignore never writes allowances.json"
    );
    let store_file = project_ignore_store_dir(root.path()).join(crate::ignores::store::FILE);
    let value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&store_file).unwrap()).unwrap();
    assert_eq!(value["records"][0]["destination"], "proj.example");
    assert_eq!(
        value["records"][0]["project"],
        live_project(root.path()).digest_hex()
    );
    assert!(
        !value["records"][0]["record_id"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    live.refusals().unwrap().with_session(|session| {
        assert!(
            session
                .session_ignores()
                .is_active(&crate::ignores::IgnoredName::parse("proj.example").unwrap())
        );
    });

    // The running session was launched before the record existed: the listing
    // must not claim the project source was adopted, even though the session
    // mark itself is active.
    let (status, listing, err) = run_command_with_ignores(
        root.path(),
        ignores_request(Some(&sid)),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{listing}{err}");
    let rows: Vec<&str> = listing
        .lines()
        .filter(|line| line.ends_with("proj.example"))
        .collect();
    assert!(rows.iter().any(|row| row.contains("session")), "{listing}");
    assert!(
        rows.iter()
            .any(|row| row.contains("project") && row.contains("not adopted")),
        "{listing}"
    );
    live.finish().await;

    // A launch that adopted the store record shows the project source adopted,
    // and a later forgotten record is reported still in force, not absent.
    let record_id =
        crate::ignores::RecordId::parse(value["records"][0]["record_id"].as_str().unwrap())
            .unwrap();
    let mut declared = crate::ignores::DeclaredIgnores::default();
    declared.insert_project(
        &crate::ignores::IgnoredName::parse("proj.example").unwrap(),
        record_id.clone(),
        store_file.to_string_lossy().to_string(),
    );
    let live2 = start_fixture_with_ignores(root.path(), &[], None, declared).await;
    let sid2 = live2.id().as_str().to_owned();
    let (status, listing, err) = run_command_with_ignores(
        root.path(),
        ignores_request(Some(&sid2)),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{listing}{err}");
    assert!(
        listing.lines().any(|line| line.contains("project")
            && line.contains("adopted")
            && line.ends_with("proj.example")),
        "{listing}"
    );
    project_ignore_view(root.path())
        .handle()
        .forget(
            &live_project(root.path()).digest_hex(),
            &crate::ignores::IgnoredName::parse("proj.example").unwrap(),
        )
        .unwrap();
    let (status, listing, err) = run_command_with_ignores(
        root.path(),
        ignores_request(Some(&sid2)),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{listing}{err}");
    assert!(
        listing.lines().any(|line| line.contains("project")
            && line.contains("forgotten in store; still in force")
            && line.ends_with("proj.example")),
        "{listing}"
    );
    live2.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_ignore_cli_writes_nothing_when_launcher_or_precheck_rejects() {
    use microsandbox::logs::{NameSource, RefusalSite};
    let root = tempfile::tempdir().unwrap();
    let live = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::default(),
    )
    .await;
    // A plain-HTTP-only row passes the offline precheck but the launcher refuses
    // it, and the store must stay untouched.
    ingest_named(
        &live,
        RefusalSite::HttpAuthority,
        "plain.example",
        443,
        NameSource::HttpHost,
    );
    let id = live_row_id(&live, "plain.example");
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        ignore_project_command(&id, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains("cannot ignore"), "{out}{err}");
    assert!(
        !project_ignore_store_dir(root.path())
            .join(crate::ignores::store::FILE)
            .exists(),
        "the launcher refusal must not write a project record"
    );

    // A structurally invalid address row is refused before any socket or store
    // work.
    let address_id = ingest_denial(&live);
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        ignore_project_command(&address_id, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(err.contains("cannot ignore"), "{out}{err}");
    assert!(
        !project_ignore_store_dir(root.path())
            .join(crate::ignores::store::FILE)
            .exists()
    );
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_ignore_partial_store_failure_leaves_session_applied_and_store_bytes() {
    use microsandbox::logs::{NameSource, RefusalSite};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let root = tempfile::tempdir().unwrap();
    let live = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::default(),
    )
    .await;
    ingest_named(
        &live,
        RefusalSite::TlsSni,
        "partial.example",
        443,
        NameSource::Sni,
    );
    let id = live_row_id(&live, "partial.example");
    let dir = project_ignore_store_dir(root.path());
    let file = dir.join(crate::ignores::store::FILE);
    let corrupt = b"not a store";
    std::fs::write(&file, corrupt).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let before = std::fs::metadata(&file).unwrap();
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        ignore_project_command(&id, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 1, "{out}{err}");
    assert!(out.contains("ignored partial.example for session"), "{out}");
    assert!(err.contains("could not record the project ignore"), "{err}");
    live.refusals().unwrap().with_session(|session| {
        assert!(
            session
                .session_ignores()
                .is_active(&crate::ignores::IgnoredName::parse("partial.example").unwrap()),
            "the session change stands"
        );
    });
    let after = std::fs::metadata(&file).unwrap();
    assert_eq!(after.ino(), before.ino());
    assert_eq!(after.modified().unwrap(), before.modified().unwrap());
    assert_eq!(std::fs::read(&file).unwrap(), corrupt);
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_scoped_mutations_name_store_failure_path_once_and_keep_bytes() {
    use microsandbox::logs::{NameSource, RefusalSite};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let root = tempfile::tempdir().unwrap();
    let live = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::default(),
    )
    .await;
    ingest_named(
        &live,
        RefusalSite::TlsSni,
        "named.example",
        443,
        NameSource::Sni,
    );
    let id = live_row_id(&live, "named.example");
    let dir = project_ignore_store_dir(root.path());
    let file = dir.join(crate::ignores::store::FILE);
    let path_text = file.to_string_lossy().into_owned();
    for (label, bytes) in [
        ("damaged", b"not a store".as_slice()),
        ("newer", br#"{"v":2,"records":[]}"#.as_slice()),
    ] {
        std::fs::write(&file, bytes).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = std::fs::metadata(&file).unwrap();

        let (status, out, err) = run_command_with_ignores(
            root.path(),
            ignore_project_command(&id, None),
            project_ignore_view(root.path()),
        )
        .await;
        assert_eq!(status, 1, "{label} ignore: {out}{err}");
        assert!(out.contains("ignored named.example for session"), "{out}");
        assert!(err.contains("could not record the project ignore"), "{err}");
        assert_eq!(
            err.matches(&path_text).count(),
            1,
            "{label} ignore names the store once: {err}"
        );
        let after = std::fs::metadata(&file).unwrap();
        assert_eq!(after.ino(), before.ino(), "{label} ignore inode");
        assert_eq!(
            after.modified().unwrap(),
            before.modified().unwrap(),
            "{label} ignore mtime"
        );
        assert_eq!(std::fs::read(&file).unwrap(), bytes, "{label} ignore bytes");

        let (status, out, err) = run_command_with_ignores(
            root.path(),
            unignore_scoped_command("named.example", true, false, None),
            project_ignore_view(root.path()),
        )
        .await;
        assert_eq!(status, 1, "{label} unignore: {out}{err}");
        assert!(err.contains("could not delete the project ignore"), "{err}");
        assert_eq!(
            err.matches(&path_text).count(),
            1,
            "{label} unignore names the store once: {err}"
        );
        let after = std::fs::metadata(&file).unwrap();
        assert_eq!(after.ino(), before.ino(), "{label} unignore inode");
        assert_eq!(
            after.modified().unwrap(),
            before.modified().unwrap(),
            "{label} unignore mtime"
        );
        assert_eq!(
            std::fs::read(&file).unwrap(),
            bytes,
            "{label} unignore bytes"
        );
    }
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unignore_scopes_remove_session_and_project_independently() {
    use microsandbox::logs::{NameSource, RefusalSite};
    let root = tempfile::tempdir().unwrap();
    let live = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::default(),
    )
    .await;
    ingest_named(
        &live,
        RefusalSite::TlsSni,
        "scope.example",
        443,
        NameSource::Sni,
    );
    let id = live_row_id(&live, "scope.example");
    let name = crate::ignores::IgnoredName::parse("scope.example").unwrap();
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        ignore_project_command(&id, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    let file = project_ignore_store_dir(root.path()).join(crate::ignores::store::FILE);
    assert!(file.exists());

    // --session-only removes the session mark and leaves the project record.
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        unignore_scoped_command("scope.example", false, true, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(out.contains("unignored scope.example for session"), "{out}");
    assert_eq!(
        project_ignore_view(root.path())
            .get(&name)
            .map(|record| record.record_id().as_str().to_owned()),
        Some(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&file).unwrap()).unwrap()
                ["records"][0]["record_id"]
                .as_str()
                .unwrap()
                .to_owned()
        )
    );
    live.refusals()
        .unwrap()
        .with_session(|session| assert!(!session.session_ignores().is_active(&name)));

    // Re-add creates a fresh session mark; default unignore removes both the
    // session mark and the project record.
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        ignore_project_command(&id, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    live.refusals()
        .unwrap()
        .with_session(|session| assert!(session.session_ignores().is_active(&name)));
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        unignore_scoped_command("scope.example", false, false, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        out.contains("removed project ignore scope.example"),
        "{out}"
    );
    live.refusals()
        .unwrap()
        .with_session(|session| assert!(!session.session_ignores().is_active(&name)));
    assert!(project_ignore_view(root.path()).get(&name).is_none());

    // --project removes only the store record while a session mark stays.
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        ignore_project_command(&id, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        unignore_scoped_command("scope.example", true, false, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        out.contains("removed project ignore scope.example"),
        "{out}"
    );
    live.refusals()
        .unwrap()
        .with_session(|session| assert!(session.session_ignores().is_active(&name)));
    assert!(project_ignore_view(root.path()).get(&name).is_none());
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignores_listing_warns_once_for_damaged_store_and_reports_unknown_join() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let store_dir = project_ignore_store_dir(root.path());
    let file = store_dir.join(crate::ignores::store::FILE);
    let corrupt = b"{broken";
    std::fs::write(&file, corrupt).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let record = crate::ignores::RecordId::for_tests(&"ab".repeat(16));
    let mut declared = crate::ignores::DeclaredIgnores::default();
    declared.insert_project(
        &crate::ignores::IgnoredName::parse("known.example").unwrap(),
        record,
        file.to_string_lossy().to_string(),
    );
    let live = start_fixture_with_ignores(root.path(), &[], None, declared).await;
    let sid = live.id().as_str().to_owned();
    let (status, listing, err) = run_command_with_ignores(
        root.path(),
        ignores_request(Some(&sid)),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{listing}{err}");
    assert!(
        listing.lines().any(|line| line.contains("project")
            && line.contains("store unknown")
            && line.ends_with("known.example")),
        "{listing}"
    );
    assert!(err.contains("project ignores not applied"), "{err}");
    assert_eq!(
        err.matches(file.to_string_lossy().as_ref()).count(),
        1,
        "the file is named once: {err}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), corrupt);
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_unignore_never_touches_another_projects_record() {
    use microsandbox::logs::{NameSource, RefusalSite};
    let root = tempfile::tempdir().unwrap();
    let other_path = root.path().join("other-project");
    std::fs::create_dir_all(&other_path).unwrap();
    let other = crate::project::ProjectDir::from_path_for_tests(&other_path).unwrap();
    let store_dir = project_ignore_store_dir(root.path());
    let record_id = crate::ignores::RecordId::generate();
    crate::ignores::store::Handle::at_for_tests(&store_dir)
        .record_path(
            &other.digest_hex(),
            other.path(),
            &crate::ignores::IgnoredName::parse("scope.example").unwrap(),
            &record_id,
            1,
        )
        .unwrap();
    let live = start_fixture_with_ignores(
        root.path(),
        &[],
        None,
        crate::ignores::DeclaredIgnores::default(),
    )
    .await;
    ingest_named(
        &live,
        RefusalSite::TlsSni,
        "scope.example",
        443,
        NameSource::Sni,
    );
    let (status, out, err) = run_command_with_ignores(
        root.path(),
        unignore_scoped_command("scope.example", true, false, None),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{out}{err}");
    assert!(
        out.contains("no project ignore for scope.example is recorded"),
        "{out}"
    );
    let other_view = crate::ignores::store::view_at_for_tests(
        &store_dir,
        &crate::image_pin::ProjectId::of(&other),
    );
    assert_eq!(
        other_view
            .get(&crate::ignores::IgnoredName::parse("scope.example").unwrap())
            .map(|record| record.record_id()),
        Some(&record_id),
        "the other project's record is untouched"
    );
    live.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn project_ignore_is_moot_when_an_applied_grant_covers_the_name() {
    let root = tempfile::tempdir().unwrap();
    let project = live_project(root.path());
    let store_dir = project_ignore_store_dir(root.path());
    let record_id = crate::ignores::RecordId::generate();
    crate::ignores::store::Handle::at_for_tests(&store_dir)
        .record_path(
            &project.digest_hex(),
            project.path(),
            &crate::ignores::IgnoredName::parse("moot.example").unwrap(),
            &record_id,
            1,
        )
        .unwrap();
    let mut declared = crate::ignores::DeclaredIgnores::default();
    declared.insert_project(
        &crate::ignores::IgnoredName::parse("moot.example").unwrap(),
        record_id,
        store_dir
            .join(crate::ignores::store::FILE)
            .to_string_lossy()
            .to_string(),
    );
    let updater = Arc::new(Updater::default());
    let live = start_fixture_with_ignores(
        root.path(),
        &["moot.example"],
        Some(updater.handle()),
        declared,
    )
    .await;
    let sid = live.id().as_str().to_owned();
    let (status, listing, err) = run_command_with_ignores(
        root.path(),
        ignores_request(Some(&sid)),
        project_ignore_view(root.path()),
    )
    .await;
    assert_eq!(status, 0, "{listing}{err}");
    assert!(
        listing.lines().any(|line| line.contains("project")
            && line.contains("adopted")
            && line.contains("moot: TLS port 443")
            && line.ends_with("moot.example")),
        "{listing}"
    );
    // The grant still applies: the project ignore is display-only.
    let egress = live.allowances().effective_egress(Default::default());
    assert!(
        egress
            .rows
            .iter()
            .any(|row| row.destination.cell().contains("moot.example")),
        "{egress:?}"
    );
    live.finish().await;
}
