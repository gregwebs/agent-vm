//! `agent-vm access` as a process: the verb exists, needs nothing, and creates
//! nothing.
//!
//! `access` is dispatched before credential preflight, the MSB prologue and the
//! runtime, so it has to work with a broken user config, no patched `msb` and no
//! image. These cases hold that: they assert the process, not the code path.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn agent_vm() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-vm"))
}

/// A `$HOME` with a config file that cannot be parsed, and a `MSB_PATH` that does
/// not exist: nothing this command is allowed to need.
fn broken_home(root: &Path) -> PathBuf {
    let home = root.join("home");
    let config = home.join(".config/agent-vm/config.toml");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(config.join("config.toml"), "this is not = valid [ toml\n").unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(
        config.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700)).unwrap();
    home
}

fn run(home: &Path, state: &Path, project: &Path, args: &[&str]) -> Output {
    Command::new(agent_vm())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("AGENT_VM_STATE_DIR", state)
        .env("MSB_PATH", home.join("no-such-msb"))
        .current_dir(project)
        .args(args)
        .output()
        .expect("running agent-vm")
}

/// A broken config and no runtime do not stop the verb that reports refusals.
#[test]
fn access_works_with_a_broken_config_and_no_runtime() {
    let root = tempfile::tempdir().unwrap();
    let home = broken_home(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let out = run(&home, &state, &project, &["access"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(stdout, "No refusals in the last 24 hours.\n");
    assert!(!stderr.contains("Error"), "{stderr}");
    // Reading must not create the store that would answer.
    assert!(
        !state.join("ab12cd34ef56.sessions").exists() && !state.exists(),
        "a read creates no state root: {}",
        state.display()
    );
}

/// `access` is a reserved built-in: it appears in the help and cannot be
/// shadowed by a config tool.
#[test]
fn access_is_a_builtin_verb() {
    let root = tempfile::tempdir().unwrap();
    let home = broken_home(root.path());
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let out = run(&home, &root.path().join("state"), &project, &["--help"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("access"), "the verb is listed: {stdout}");
}

/// An unknown `--session` is a usage answer, not a crash: exit 1 and one line.
#[test]
fn an_unknown_session_exits_1() {
    let root = tempfile::tempdir().unwrap();
    let home = broken_home(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let out = run(
        &home,
        &state,
        &project,
        &["access", "--session", "deadbeef"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr).trim(),
        "no session deadbeef in this project's running sessions or refusal log"
    );
}

/// The project hash `access` looks under: the 12-hex prefix of SHA-256 over the
/// canonical project directory (`project.rs::digest_hex`).
fn hash_project(project: &Path) -> String {
    use sha2::{Digest, Sha256};
    use std::os::unix::ffi::OsStrExt;
    let path = project.canonicalize().unwrap();
    Sha256::digest(path.as_os_str().as_bytes())[..6]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One logged session, as the launcher persists it.
fn logged_session(id: &str, started_ms: i64, ended_ms: Option<i64>) -> String {
    let entry = serde_json::json!({
        "id": "0e7e41fb",
        "key": {"kind": "network_denial", "destination": {
            "variant": "address", "protocol": "tcp", "ip": "203.0.113.10", "port": 443}},
        "layer": "tenant", "last_site": "tcp-syn", "last_ip": "203.0.113.10",
        "name": null, "last_revision": 1, "count": 1,
        "first_ms": started_ms + 1_000, "last_ms": started_ms + 1_000
    });
    serde_json::json!({
        "info": {"id": id, "pid": 1, "started_ms": started_ms, "socket": true},
        "rev": 2,
        "ended_ms": ended_ms,
        "heartbeat_ms": ended_ms.unwrap_or(started_ms + 1_000),
        "suppressed": 0, "lost": 0, "gap": false,
        "entries": [entry]
    })
    .to_string()
}

/// The whole command as a user runs it, against a real project directory and the
/// log a launcher wrote: an orderly end reads `ended`, a killed launcher reads
/// `ended (unclean)`, `--session` narrows to one of them, and neither run changes
/// a byte of the log.
#[test]
fn access_reports_a_logged_session_as_a_user_reads_it() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let home = broken_home(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let sessions = state.join(format!("{}.sessions", hash_project(&project)));
    std::fs::create_dir_all(&sessions).unwrap();
    std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700)).unwrap();
    let record = sessions.join("refusals.json");
    let bytes = format!(
        "{{\"v\":1,\"evicted_sessions\":0,\"sessions\":[{},{}]}}",
        logged_session("aaaaaaaa", now - 120_000, Some(now - 60_000)),
        logged_session("bbbbbbbb", now - 90_000, None),
    );
    std::fs::write(&record, &bytes).unwrap();
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();

    let out = run(&home, &state, &project, &["access"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stdout: {stdout}");
    let ended = stdout
        .lines()
        .find(|line| line.starts_with("0e7e41fb "))
        .unwrap_or_else(|| panic!("no row: {stdout}"));
    assert!(ended.contains("  ended  "), "the orderly one: {ended:?}");
    let table = stdout
        .lines()
        .filter(|line| line.starts_with("0e7e41fb "))
        .collect::<Vec<_>>();
    assert_eq!(table.len(), 2, "one row per session: {stdout}");
    assert!(
        table
            .iter()
            .any(|line| line.contains("  ended (unclean)  ")),
        "the killed launcher says so: {stdout}"
    );

    let out = run(
        &home,
        &state,
        &project,
        &["access", "--session", "bbbbbbbb"],
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout
            .lines()
            .filter(|l| l.starts_with("0e7e41fb "))
            .count(),
        1,
        "--session shows one session: {stdout}"
    );
    assert!(stdout.contains("ended (unclean)"), "{stdout}");

    assert_eq!(
        std::fs::read(&record).unwrap(),
        bytes.as_bytes(),
        "reading a refusal log changes nothing"
    );
}

/// One logged credential refusal, with the fields PR 3 renders. Written by hand
/// so the row is asserted as a user reads it through the real binary.
fn logged_credential_refusal(id: &str, started_ms: i64) -> String {
    let entry = serde_json::json!({
        "id": "5ec0de01",
        "key": {"kind": "credential_refusal", "destination": {
            "variant": "host", "protocol": "tcp", "name": "api.deepseek.com", "port": 443},
            "credential": "MSB_AGENT_VM_ANTHROPIC_UNUSED"},
        "layer": "tenant", "last_site": "secret-violation", "last_ip": null,
        "name": null, "last_location": "header", "last_reason": "host-not-covered",
        "last_revision": 1, "count": 1,
        "first_ms": started_ms + 1_000, "last_ms": started_ms + 1_000
    });
    serde_json::json!({
        "info": {"id": id, "pid": 1, "started_ms": started_ms, "socket": true},
        "rev": 2,
        "ended_ms": started_ms + 2_000,
        "heartbeat_ms": started_ms + 2_000,
        "suppressed": 0, "lost": 0, "gap": false,
        "entries": [entry]
    })
    .to_string()
}

/// #562: outside the sandbox, `agent-vm access` says which credential was refused,
/// where it was sent and why its secret could not serve it.
#[test]
fn access_reports_a_credential_refusal_as_a_user_reads_it() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let home = broken_home(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let sessions = state.join(format!("{}.sessions", hash_project(&project)));
    std::fs::create_dir_all(&sessions).unwrap();
    std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700)).unwrap();
    let record = sessions.join("refusals.json");
    std::fs::write(
        &record,
        format!(
            "{{\"v\":1,\"evicted_sessions\":0,\"sessions\":[{}]}}",
            logged_credential_refusal("aaaaaaaa", now - 120_000),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();

    let out = run(&home, &state, &project, &["access"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stdout: {stdout}");
    let row = stdout
        .lines()
        .find(|line| line.starts_with("5ec0de01 "))
        .unwrap_or_else(|| panic!("no row: {stdout}"));
    assert!(row.contains("credential refusal"), "{row:?}");
    assert!(
        row.ends_with(
            "can't be allowed here: credential policy; MSB_AGENT_VM_ANTHROPIC_UNUSED was sent in \
             a request header, and its secret does not cover the destination"
        ),
        "{row:?}"
    );
    let err_text = String::from_utf8_lossy(&out.stderr);
    assert!(!err_text.contains("could not be used"), "{err_text}");

    // And `allow` cannot turn it into a rule: the message repeats the row's own
    // reason, so a reader who tried the wrong command learns why it cannot work.
    let out = run(&home, &state, &project, &["access", "allow", "5ec0de01"]);
    assert_eq!(out.status.code(), Some(1));
    let expected = "cannot allow 5ec0de01: this refusal is not a network denial this command can allow (can't be allowed here: credential policy; MSB_AGENT_VM_ANTHROPIC_UNUSED was sent in a request header, and its secret does not cover the destination)";
    let text = stderr(&out);
    assert!(text.lines().any(|line| line == expected), "{text}");
}

// ---------------------------------------------------------------------------
// ADR-0065: `access` reads the project allowance record
// ---------------------------------------------------------------------------

#[path = "support/authority_snapshot.rs"]
mod authority_snapshot;

/// A `$HOME` whose config is a *path a launch would refuse*, and whose
/// authority directory is a real 0700 directory: what `access` needs is only the
/// second, because the first is never read by this command.
fn home_with_authority_dir(root: &Path) -> (PathBuf, PathBuf) {
    let home = broken_home(root);
    let dir = authority_snapshot::empty_authority_dir(&home);
    (home, dir)
}

fn digest_of(project: &Path) -> String {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::ffi::OsStrExt as _;
    let path = project.canonicalize().unwrap();
    Sha256::digest(path.as_os_str().as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The store a later release would write, hand-written as literal JSON.
fn write_allowances(dir: &Path, project: &Path, destination: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = project.canonicalize().unwrap();
    let file = dir.join("allowances.json");
    std::fs::write(
        &file,
        format!(
            r#"{{"v":1,"records":[{{"project":"{}","path":"{}","destination":"{destination}","recorded_ms":1760000000000}}]}}"#,
            digest_of(project),
            path.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    file
}

fn write_store_records(dir: &Path, records: &[(&Path, &str)]) {
    use std::os::unix::fs::PermissionsExt as _;
    let file = dir.join("allowances.json");
    let records: Vec<serde_json::Value> = records
        .iter()
        .map(|(project, destination)| {
            serde_json::json!({
                "project": digest_of(project),
                "path": project.canonicalize().unwrap().display().to_string(),
                "destination": destination,
                "recorded_ms": RECORDED_MS,
            })
        })
        .collect();
    std::fs::write(
        &file,
        serde_json::to_string(&serde_json::json!({"v": 1, "records": records})).unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// One logged session whose single entry is an address denial of
/// `203.0.113.10:443`.
fn logged_address_session(id: &str, now: i64) -> String {
    serde_json::json!({
        "info": {"id": id, "pid": 1, "started_ms": now - 60_000, "socket": true},
        "rev": 2, "ended_ms": Some(now - 30_000), "heartbeat_ms": now - 30_000,
        "suppressed": 0, "lost": 0, "gap": false,
        "entries": [{
            "id": "0e7e41fb",
            "key": {"kind": "network_denial", "destination": {
                "variant": "address", "protocol": "tcp", "ip": "203.0.113.10", "port": 443}},
            "layer": "tenant", "last_site": "tcp-syn", "last_ip": "203.0.113.10",
            "name": null, "last_revision": 1, "count": 1,
            "first_ms": now - 50_000, "last_ms": now - 50_000
        }]
    })
    .to_string()
}

fn seed_session_log(state: &Path, project: &Path, now: i64) {
    use std::os::unix::fs::PermissionsExt as _;
    let sessions = state.join(format!("{}.sessions", hash_project(project)));
    std::fs::create_dir_all(&sessions).unwrap();
    std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700)).unwrap();
    let record = sessions.join("refusals.json");
    let bytes = format!(
        "{{\"v\":1,\"evicted_sessions\":0,\"sessions\":[{}]}}",
        logged_address_session("aaaaaaaa", now)
    );
    std::fs::write(&record, bytes).unwrap();
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// AC9's positive production control: the real binary loads the store and shows
/// a covered row. Without this, every other `access` test would pass with the
/// store never read.
#[test]
fn the_binary_loads_the_store_and_shows_a_recorded_row() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    seed_session_log(&state, &project, now_ms());
    write_allowances(&authority, &project, "tcp://[203.0.113.10/32]:443");

    let out = run(&home, &state, &project, &["access"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let row = stdout
        .lines()
        .find(|line| line.starts_with("0e7e41fb "))
        .unwrap_or_else(|| panic!("no row: {stdout}"));
    assert!(
        row.contains(
            "recorded project allowance tcp://[203.0.113.10/32]:443 (2025-10-09 08:53Z); not confirmed for this session"
        ),
        "{row}"
    );
    assert!(!row.contains("agent-vm access allow"), "{row}");
}

/// `access` reads the store for *this* project only: a record under another
/// project's digest is a row it must not claim, which is what makes a moved or
/// copied checkout inherit nothing here as well as at launch (ADR-0065 P2).
#[test]
fn a_record_for_another_project_claims_nothing() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    let other = root.path().join("other");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    seed_session_log(&state, &project, now_ms());
    // The same destination the session was denied, under a *different* project.
    write_allowances(&authority, &other, "tcp://[203.0.113.10/32]:443");

    let out = run(&home, &state, &project, &["access"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stderr.contains("warning:"), "{stderr}");
    assert!(!stdout.contains("recorded project allowance"), "{stdout}");
    let row = stdout
        .lines()
        .find(|line| line.starts_with("0e7e41fb "))
        .unwrap_or_else(|| panic!("no row: {stdout}"));
    // Nothing recorded names it, so the row offers the one command that would:
    // it is an ended session, so that command is `--project` only.
    assert!(
        row.contains(
            "session ended; run `agent-vm access allow 0e7e41fb --session aaaaaaaa --project`"
        ),
        "{row}"
    );
}

/// A damaged or untrusted store is one warning on stderr, makes no row claim,
/// and changes nothing on disk.
#[test]
fn damaged_and_untrusted_stores_warn_and_change_nothing() {
    use std::os::unix::fs::PermissionsExt as _;
    for (row, corrupt) in [("damaged", 0u8), ("untrusted", 1), ("newer", 2)] {
        let root = tempfile::tempdir().unwrap();
        let (home, authority) = home_with_authority_dir(root.path());
        let state = root.path().join("state");
        let project = root.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        seed_session_log(&state, &project, now_ms());
        // Every row starts from a record that would cover the session's entry
        // (`203.0.113.10:443`), so "makes no row claim" can fail: a store the
        // command wrongly trusted would print the covered ACTION cell.
        const COVERING: &str = "tcp://[203.0.113.10/32]:443";
        let file = match corrupt {
            0 => {
                let file = write_allowances(&authority, &project, COVERING);
                std::fs::write(&file, b"not json").unwrap();
                file
            }
            1 => {
                let file = write_allowances(&authority, &project, COVERING);
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
                file
            }
            _ => {
                // A newer file that *does* carry a covering record: applying
                // one token's worth of it would show up as a covered row.
                let file = write_allowances(&authority, &project, COVERING);
                let path = project.canonicalize().unwrap();
                std::fs::write(
                    &file,
                    format!(
                        r#"{{"v":2,"records":[{{"project":"{}","path":"{}","destination":"{COVERING}","recorded_ms":1760000000000}}],"added":true}}"#,
                        digest_of(&project),
                        path.display()
                    ),
                )
                .unwrap();
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
                file
            }
        };
        // The store's own facts, before the command runs.
        let before = authority_snapshot::take(&authority);
        let out = run(&home, &state, &project, &["access"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{row}: {stderr}");
        assert_eq!(
            stderr
                .lines()
                .filter(|line| line.starts_with("warning: "))
                .count(),
            1,
            "{row}: {stderr}"
        );
        assert!(stderr.contains("allowances.json"), "{row}: {stderr}");
        assert_eq!(
            authority_snapshot::take(&authority),
            before,
            "{row}: access changed the authority directory"
        );
        assert!(file.exists(), "{row}: the store was removed");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains("recorded project allowance"),
            "{row}: {stdout}"
        );
        let row_text = stdout
            .lines()
            .find(|line| line.starts_with("0e7e41fb "))
            .unwrap_or_else(|| panic!("{row}: no row: {stdout}"));
        assert!(
            row_text.contains("agent-vm access allow 0e7e41fb --session aaaaaaaa --project"),
            "{row}: a store this build must not use changed the row: {row_text}"
        );
    }
}

/// A state-root override with no `$HOME` is silent: no user config is read at
/// all then (ADR-0038), so there is no store and nothing to report.
#[test]
fn home_unset_with_state_override_is_silent() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    seed_session_log(&state, &project, now_ms());
    let out = std::process::Command::new(agent_vm())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("AGENT_VM_STATE_DIR", &state)
        .env("MSB_PATH", root.path().join("no-such-msb"))
        .current_dir(&project)
        .arg("access")
        .output()
        .expect("running agent-vm");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!stderr.contains("allowance"), "{stderr}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("agent-vm access allow"),
        "{stderr}"
    );
}

/// A `$HOME` that is set but relative is one warning, and the command still
/// answers.
#[test]
fn home_relative_with_state_override_warns() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    seed_session_log(&state, &project, now_ms());
    let out = std::process::Command::new(agent_vm())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", "relative/home")
        .env("AGENT_VM_STATE_DIR", &state)
        .env("MSB_PATH", root.path().join("no-such-msb"))
        .current_dir(&project)
        .arg("access")
        .output()
        .expect("running agent-vm");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains(
            "warning: project allowances not read: $HOME \"relative/home\" is not absolute"
        ),
        "{stderr}"
    );
}

/// R5: asking never creates the store's answer.
#[test]
fn access_creates_nothing_in_the_authority_dir() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    seed_session_log(&state, &project, now_ms());
    let before = authority_snapshot::take(&authority);
    let out = run(&home, &state, &project, &["access"]);
    assert!(out.status.success());
    assert_eq!(authority_snapshot::take(&authority), before);
    assert!(!authority.join("allowances.json").exists());
    assert!(!authority.join("allowances.lock").exists());
}

// ---------------------------------------------------------------------------
// ADR-0066: `access allow`, `access revoke` and `access allowances` as processes
//
// Every case here crosses the process boundary: the binary is spawned with a
// real `$HOME`, a real state root and a real project directory, and it reaches a
// *live* session over a real Unix socket. The crate is a binary, so an
// integration test cannot build a `LiveSession`; what it can do is speak the
// protocol one speaks, which is the boundary these cases are about. `FakeSession`
// below is that peer: it answers each request with a literal JSON line, and it
// records what it was asked, so a case can assert the *request* (scope,
// destination) and not only the rendering.
// ---------------------------------------------------------------------------

mod control_socket {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::os::unix::{
        fs::{FileTypeExt as _, PermissionsExt as _},
        net::{UnixListener, UnixStream},
    };
    use std::path::{Path, PathBuf};
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread::JoinHandle;

    /// The answers one session can give this command.
    pub struct Replies {
        pub list: String,
        pub allowances: String,
        pub egress: String,
        /// The `v: 4` `ignores` page. Empty means "no answer at all", which is
        /// how a launcher that predates the operation answers.
        pub ignores: String,
        /// The `v: 5` session-ignore answer.
        pub ignore: String,
        /// The `v: 5` session-unignore answer.
        pub unignore: String,
        pub grant: String,
        pub revoke: String,
        /// The `v: 5` `revoke-record` answer.
        pub revoke_record: String,
        /// The store the fake launcher deletes from when it answers
        /// `Completed Removed`; `Some` requires the reply to say `Removed`, and
        /// the reply may not say `Removed` without it.
        pub revoke_record_deletes: Option<PathBuf>,
        /// The project digest the deletion side effect applies to; the fake
        /// removes only this project's requested destination record.
        pub revoke_record_project: Option<String>,
        /// A project grant's *other* half. The launcher, not the CLI, writes the
        /// record — the CLI sent a project-scoped grant and the launcher answers
        /// `Applied` only after recording it — so a fake launcher that answered
        /// `Applied` without recording would be a launcher that lied.
        /// `(file, contents)` is that write.
        pub grant_records: Option<(PathBuf, String)>,
    }

    /// A live session's end of the control socket, driven by the test.
    pub struct FakeSession {
        path: PathBuf,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }

    impl FakeSession {
        /// Bind `<id>.sock` in `dir`, which must be the project's sessions
        /// directory: discovery reads the directory, never a registry.
        pub fn start(dir: &Path, id: &str, replies: Replies) -> FakeSession {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let path = dir.join(format!("{id}.sock"));
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).unwrap();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let recorded = Arc::clone(&requests);
            let stopping = Arc::clone(&stop);
            let thread = std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stopping.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else { break };
                    if let Err(error) = answer(stream, &replies, &recorded) {
                        recorded.lock().unwrap().push(format!("<error: {error}>"));
                    }
                }
            });
            FakeSession {
                path,
                requests,
                stop,
                thread: Some(thread),
            }
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        /// Every request line received, in order.
        pub fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }

        /// The one request whose `op` is `op`.
        pub fn request(&self, op: &str) -> String {
            self.request_at(op, 2)
        }

        /// The one request whose `op` is `op`, asserting the version it was sent
        /// at: an op belongs to the version that introduced it (#631).
        pub fn request_at(&self, op: &str, version: u32) -> String {
            let wanted = format!("\"op\":\"{op}\"");
            let version_wanted = format!("\"v\":{version}");
            let matches: Vec<String> = self
                .requests()
                .into_iter()
                .filter(|line| line.contains(&wanted) && line.contains(&version_wanted))
                .collect();
            assert_eq!(matches.len(), 1, "{op} v{version} requests: {matches:?}");
            matches[0].clone()
        }
    }

    impl Drop for FakeSession {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            // One last dial: the accept loop only checks the flag after a
            // connection, so this is what makes the thread leave `incoming()`.
            let _ = UnixStream::connect(&self.path);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn answer(
        stream: UnixStream,
        replies: &Replies,
        requests: &Arc<Mutex<Vec<String>>>,
    ) -> std::io::Result<()> {
        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        requests.lock().unwrap().push(line.trim_end().to_owned());
        let reply = if line.contains("\"op\":\"list\"") {
            &replies.list
        } else if line.contains("\"op\":\"allowances\"") {
            &replies.allowances
        } else if line.contains("\"op\":\"egress\"") {
            &replies.egress
        } else if line.contains("\"op\":\"unignore\"") {
            &replies.unignore
        } else if line.contains("\"op\":\"ignore\"") {
            &replies.ignore
        } else if line.contains("\"op\":\"ignores\"") {
            // Matched before the revoke fallback on purpose: an operation this
            // fixture does not know must not be answered with another one's reply.
            &replies.ignores
        } else if line.contains("\"op\":\"grant\"") {
            if line.contains("\"scope\":\"project\"")
                && let Some((file, contents)) = &replies.grant_records
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::write(file, contents)?;
                std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600))?;
            }
            &replies.grant
        } else if line.contains("\"op\":\"revoke-record\"") {
            if let Some(file) = &replies.revoke_record_deletes {
                assert!(
                    replies.revoke_record.contains("\"Removed\""),
                    "a deletion side effect requires a Removed receipt"
                );
                let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                let destination = request["destination"].as_str().expect("a destination");
                let project = replies
                    .revoke_record_project
                    .as_deref()
                    .expect("a deletion side effect requires the project identity");
                let mut value: serde_json::Value = std::fs::read_to_string(file)
                    .ok()
                    .and_then(|text| serde_json::from_str(&text).ok())
                    .unwrap_or_else(|| serde_json::json!({"v": 1, "records": []}));
                let records = value["records"]
                    .as_array_mut()
                    .expect("the store's records");
                let before = records.len();
                records.retain(|record| {
                    !(record["project"] == project && record["destination"] == destination)
                });
                assert!(
                    records.len() < before,
                    "the fake launcher was told Removed for a destination with no seeded record: {line}"
                );
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::write(file, serde_json::to_string(&value).unwrap())?;
                std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600))?;
            } else {
                assert!(
                    !replies.revoke_record.contains("\"Removed\""),
                    "a Removed receipt requires an explicit disk deletion side effect"
                );
            }
            &replies.revoke_record
        } else {
            &replies.revoke
        };
        if reply.is_empty() {
            // No answer at all: the connection closes, which is how a session
            // that cannot confirm reaches the client.
            return Ok(());
        }
        let mut writer = &stream;
        writer.write_all(reply.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()
    }

    /// Whether `path` is a socket owned by this user: what discovery requires
    /// before it will dial an entry at all.
    pub fn is_our_socket(path: &Path) -> bool {
        std::fs::symlink_metadata(path)
            .map(|metadata| metadata.file_type().is_socket())
            .unwrap_or(false)
    }
}

use control_socket::{FakeSession, Replies};

fn request_ops(peer: &FakeSession) -> Vec<String> {
    peer.requests()
        .iter()
        .map(|line| {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            value["op"].as_str().unwrap().to_owned()
        })
        .collect()
}

/// 2025-10-09T08:53:20Z, the instant `write_allowances` records.
const RECORDED_MS: i64 = 1_760_000_000_000;
const REFUSAL_ID: &str = "0e7e41fb";
const SESSION_ID: &str = "aaaaaaaa";
const DESTINATION: &str = "tcp://[203.0.113.10/32]:443";

fn sessions_dir(state: &Path, project: &Path) -> PathBuf {
    state.join(format!("{}.sessions", hash_project(project)))
}

/// One session, as `list` renders it: `ended_ms` decides `ended`, `socket`
/// decides whether it can be dialed.
fn session_line(id: &str, now: i64, socket: bool, ended: bool) -> String {
    serde_json::json!({
        "info": {"id": id, "pid": 1, "started_ms": now - 60_000, "socket": socket},
        "rev": 2,
        "ended_ms": if ended { Some(now - 30_000) } else { None },
        "heartbeat_ms": now - 30_000,
        "suppressed": 0, "lost": 0, "gap": false,
        "entries": [{
            "id": REFUSAL_ID,
            "key": {"kind": "network_denial", "destination": {
                "variant": "address", "protocol": "tcp", "ip": "203.0.113.10", "port": 443}},
            "layer": "tenant", "last_site": "tcp-syn", "last_ip": "203.0.113.10",
            "name": null, "last_revision": 1, "count": 1,
            "first_ms": now - 50_000, "last_ms": now - 50_000
        }]
    })
    .to_string()
}

/// Write the session log a launcher leaves: one record per session, newest last.
fn write_session_log(dir: &Path, sessions: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(dir).unwrap();
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let record = dir.join("refusals.json");
    std::fs::write(
        &record,
        format!("{{\"v\":1,\"evicted_sessions\":0,\"sessions\":[{sessions}]}}"),
    )
    .unwrap();
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The one reply shape every case starts from: a v1 `list` and an empty v2
/// `allowances` answer, which is what a launcher with no live allowance says.
fn replies(now: i64, socket: bool, ended: bool, grant: &str, revoke: &str) -> Replies {
    Replies {
        list: format!(
            "{{\"reply\":\"session\",\"v\":1,\"session\":{}}}",
            session_line(SESSION_ID, now, socket, ended)
        ),
        allowances:
            "{\"reply\":\"allowances\",\"v\":2,\"allowances\":{\"session\":[],\"project\":[]}}"
                .to_owned(),
        // No answer at all: a session this build cannot ask.
        egress: String::new(),
        // No answer at all: a launcher that speaks no `v: 4`.
        ignores: String::new(),
        ignore: String::new(),
        unignore: String::new(),
        grant: grant.to_owned(),
        revoke: revoke.to_owned(),
        revoke_record: String::new(),
        revoke_record_deletes: None,
        revoke_record_project: None,
        grant_records: None,
    }
}

/// The record a launcher writes for a confirmed `--project` grant.
fn record_json(project: &Path, destination: &str) -> String {
    format!(
        r#"{{"v":1,"records":[{{"project":"{}","path":"{}","destination":"{destination}","recorded_ms":{RECORDED_MS}}}]}}"#,
        digest_of(project),
        project.canonicalize().unwrap().display()
    )
}

fn applied_grant(destination: &str, revision: u64) -> String {
    format!(
        "{{\"reply\":\"grant\",\"v\":2,\"result\":{{\"Applied\":{{\"destination\":\"{destination}\",\
         \"revision\":{revision},\"recorded_ms\":{RECORDED_MS}}}}}}}"
    )
}

/// The store as a later launch reads it: parsed, because the writer's own bytes
/// order and mode are the store's business, not this command's.
fn store_records(file: &Path) -> Vec<serde_json::Value> {
    let text =
        std::fs::read_to_string(file).unwrap_or_else(|error| panic!("{}: {error}", file.display()));
    let value: serde_json::Value = serde_json::from_str(&text).expect("the store is JSON");
    assert_eq!(value["v"], 1, "the record version: {text}");
    value["records"].as_array().cloned().unwrap_or_default()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// AC2 through the process boundary: one project-scoped grant, addressed to the
/// destination the refusal named, and a store the command did not write itself.
///
/// What this test **can** see: the CLI sends exactly one `grant` with
/// `"scope":"project"` and the refusal's spelling, the record it then reads is
/// under *this* project's digest, and a second project — same `$HOME`, its own
/// state root — reads nothing from it.
///
/// What it **cannot** see: the write *order*. On the live path the launcher, not
/// the CLI, writes the record, so this fixture's `FakeSession` writes it while
/// answering the grant (`Replies::grant_records`); moving `store.record` above
/// `update_network_policy` in the launcher would leave this test green. The order
/// is pinned in process, by
/// `access_cmd::tests::project_grant_writes_no_record_when_live_session_cannot_confirm`
/// (B-S1, m15).
#[test]
fn allow_project_writes_store_updates_live_session_and_isolates_other_projects() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    let other = root.path().join("other");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    let fake = FakeSession::start(
        &dir,
        SESSION_ID,
        Replies {
            grant_records: Some((
                authority.join("allowances.json"),
                record_json(&project, DESTINATION),
            )),
            ignores: String::new(),
            ..replies(now, true, false, &applied_grant(DESTINATION, 2), "")
        },
    );

    let out = run(
        &home,
        &state,
        &project,
        &["access", "allow", REFUSAL_ID, "--project"],
    );
    let text = stdout(&out);
    assert!(
        out.status.success(),
        "stdout: {text}\nstderr: {}",
        stderr(&out)
    );
    assert!(
        text.contains(&format!(
            "allowed {DESTINATION} for session {SESSION_ID} (running) (policy revision 2) and recorded for this project"
        )),
        "{text}"
    );

    // The live half: the socket was asked for exactly this, in the project scope.
    let grant = fake.request("grant");
    assert!(grant.contains("\"scope\":\"project\""), "{grant}");
    assert!(
        grant.contains(&format!("\"destination\":\"{DESTINATION}\"")),
        "{grant}"
    );

    // The durable half: one record, this project's digest, 0600 — the record the
    // launcher writes when its reply says `scope: project`.
    let file = authority.join("allowances.json");
    let records = store_records(&file);
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["project"], digest_of(&project));
    assert_eq!(records[0]["destination"], DESTINATION);
    assert_eq!(
        records[0]["path"],
        project.canonicalize().unwrap().display().to_string()
    );
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        control_socket::is_our_socket(fake.path()),
        "the session stayed live"
    );

    // Isolation: another project reads the same store and claims nothing.
    let before = std::fs::read(&file).unwrap();
    let out = run(&home, &state, &other, &["access", "allowances"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(stdout(&out), "No allowances.\n");
    assert_eq!(
        std::fs::read(&file).unwrap(),
        before,
        "reading from another project changed the store"
    );
}

/// AC1 through the process boundary: a session-only grant is live and durable
/// in no way at all — the authority directory keeps its exact bytes, and gains
/// neither the record nor the writer's lock.
#[test]
fn allow_session_updates_live_session_and_leaves_authority_dir_untouched() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    let fake = FakeSession::start(
        &dir,
        SESSION_ID,
        replies(now, true, false, &applied_grant(DESTINATION, 2), ""),
    );
    let before = authority_snapshot::take(&authority);

    let out = run(&home, &state, &project, &["access", "allow", REFUSAL_ID]);
    let text = stdout(&out);
    assert!(out.status.success(), "{text}{}", stderr(&out));
    assert!(
        text.contains("(policy revision 2)") && !text.contains("recorded for this project"),
        "a session grant claims no record: {text}"
    );
    assert!(fake.request("grant").contains("\"scope\":\"session\""));
    assert_eq!(
        authority_snapshot::take(&authority),
        before,
        "a session-only grant touched the authority directory"
    );
}

/// AC2's offline half through the process boundary: a session that has ended can
/// have its refusal recorded for the next launch, and nothing else.
#[test]
fn allow_on_ended_session_records_project_and_refuses_session_only() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, false, true));

    let out = run(&home, &state, &project, &["access", "allow", REFUSAL_ID]);
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(
        text.contains(&format!("session {SESSION_ID} (ended) has ended")),
        "{text}"
    );
    assert!(
        text.contains("session-only allowance cannot be recorded"),
        "{text}"
    );
    assert!(
        !authority.join("allowances.json").exists(),
        "a refused command wrote the store"
    );

    let out = run(
        &home,
        &state,
        &project,
        &["access", "allow", REFUSAL_ID, "--project"],
    );
    let text = stdout(&out);
    assert!(out.status.success(), "{text}{}", stderr(&out));
    assert!(
        text.contains("the next launch of this project applies it"),
        "{text}"
    );
    let records = store_records(&authority.join("allowances.json"));
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["project"], digest_of(&project));
    assert_eq!(records[0]["destination"], DESTINATION);
}

fn seeded_store(authority: &Path, project: &Path) {
    write_allowances(authority, project, DESTINATION);
}

/// Whether the store still carries this project's record for `DESTINATION`.
fn store_carries(authority: &Path, project: &Path, destination: &str) -> bool {
    store_records(&authority.join("allowances.json"))
        .iter()
        .any(|row| row["project"] == digest_of(project) && row["destination"] == destination)
}

/// Binding scope through the process boundary: a live socketless writer blocks
/// direct deletion, while a healthy ended-only log still deletes the record and
/// says which session, why, and what the guaranteed cut is.
#[test]
fn revoke_deletes_project_record_even_when_session_cannot_confirm() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(
        &dir,
        &format!(
            "{},{}",
            session_line(SESSION_ID, now, false, false),
            session_line("bbbbbbbb", now, false, true)
        ),
    );
    seeded_store(&authority, &project);

    let out = run(&home, &state, &project, &["access", "revoke", DESTINATION]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let text = stderr(&out);
    assert!(
        text.contains("session selection is uncertain")
            && text.contains(&format!(
                "session {SESSION_ID} (running (no control socket))"
            )),
        "{text}"
    );
    assert!(
        store_carries(&authority, &project, DESTINATION),
        "a live socketless writer must block direct deletion"
    );

    // Named ended session while the socketless writer is still live.
    let out = run(
        &home,
        &state,
        &project,
        &["access", "revoke", DESTINATION, "--session", "bbbbbbbb"],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let text = stderr(&out);
    assert!(
        text.contains("session selection is uncertain")
            && text.contains(&format!(
                "session {SESSION_ID} (running (no control socket))"
            )),
        "{text}"
    );
    assert!(
        store_carries(&authority, &project, DESTINATION),
        "a named ended session must not delete while a live writer exists"
    );

    // Healthy ended-only log: direct deletion is allowed, and the ended target
    // still cannot confirm its live memory.
    let healthy = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(healthy.path());
    let state = healthy.path().join("state");
    let project = healthy.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line("bbbbbbbb", now, true, true));
    seeded_store(&authority, &project);
    let out = run(
        &home,
        &state,
        &project,
        &["access", "revoke", DESTINATION, "--session", "bbbbbbbb"],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let text = stderr(&out);
    assert!(
        text.contains("session bbbbbbbb (ended) cannot confirm a live revoke")
            && text.contains("the project record was deleted"),
        "{text}"
    );
    assert!(
        !store_carries(&authority, &project, DESTINATION),
        "a healthy ended-only log allows direct deletion"
    );
}

/// AC5 through the process boundary: `--project` asks the live peer once at v5
/// `revoke-record` with project scope, with no v2 `revoke`, and renders the
/// still-effective clause.
#[test]
fn revoke_project_deletes_the_record_and_renders_the_still_effective_clause() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    let unrelated = "tcp://[198.51.100.44/32]:443";
    let other_project = root.path().join("other-project");
    std::fs::create_dir_all(&other_project).unwrap();
    write_store_records(
        &authority,
        &[
            (&project, DESTINATION),
            (&project, unrelated),
            (&other_project, DESTINATION),
        ],
    );
    let held = format!(
        "{{\"destination\":\"{DESTINATION}\",\"granted_ms\":{RECORDED_MS},\"revision\":2,\
         \"not_recorded_error\":null}}"
    );
    let mut answers = replies(now, true, false, "", "");
    answers.allowances = format!(
        "{{\"reply\":\"allowances\",\"v\":2,\"allowances\":{{\"session\":[{held}],\
         \"project\":[{held}]}}}}"
    );
    answers.revoke_record = format!(
        "{{\"reply\":\"revoke-record\",\"v\":5,\"outcome\":{{\"Completed\":{{\"removed\":\"Removed\",\
         \"result\":{{\"Revoked\":{{\"destination\":\"{DESTINATION}\",\
         \"scope\":\"Project\",\"revision\":3,\"still_effective\":true}}}}}}}}}}"
    );
    answers.revoke_record_deletes = Some(authority.join("allowances.json"));
    answers.revoke_record_project = Some(digest_of(&project));
    let fake = FakeSession::start(&dir, SESSION_ID, answers);

    let out = run(
        &home,
        &state,
        &project,
        &["access", "revoke", DESTINATION, "--project"],
    );
    let text = stdout(&out);
    assert!(out.status.success(), "{text}{}", stderr(&out));
    assert!(
        text.contains(&format!(
            "revoked {DESTINATION} for session {SESSION_ID} (running) (policy revision 3); the project record was deleted"
        )),
        "{text}"
    );
    assert!(
        text.contains("is still in force from this launch's own --allow-egress or the other scope"),
        "the session allowance must be named as still in force: {text}"
    );
    let request = fake.request_at("revoke-record", 5);
    assert!(request.contains("\"scope\":\"project\""), "{request}");
    assert!(
        fake.requests()
            .iter()
            .all(|line| !line.contains("\"op\":\"revoke\"")),
        "no v2 revoke was sent: {:?}",
        fake.requests()
    );
    assert!(
        !store_carries(&authority, &project, DESTINATION),
        "the project record survived"
    );
    assert!(
        store_carries(&authority, &project, unrelated),
        "the fake launcher deleted only the requested record; an unrelated record survived"
    );
    assert!(
        store_carries(&authority, &other_project, DESTINATION),
        "the same destination under another project survived"
    );
}

/// AC9 through the process boundary: one table, recorded project rows first, then
/// the session's own rows, each with its own status.
#[test]
fn allowances_lists_project_and_session_entries() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    seeded_store(&authority, &project);
    const SESSION_ONLY: &str = "udp://[203.0.113.10/32]:53";
    let entry = |destination: &str| {
        format!(
            "{{\"destination\":\"{destination}\",\"granted_ms\":{RECORDED_MS},\"revision\":2,\
             \"not_recorded_error\":null}}"
        )
    };
    let mut answers = replies(now, true, false, "", "");
    answers.allowances = format!(
        "{{\"reply\":\"allowances\",\"v\":2,\"allowances\":{{\"session\":[{}],\"project\":[{}]}}}}",
        entry(SESSION_ONLY),
        entry(DESTINATION)
    );
    let _fake = FakeSession::start(&dir, SESSION_ID, answers);

    let out = run(&home, &state, &project, &["access", "allowances"]);
    let text = stdout(&out);
    assert!(out.status.success(), "{text}{}", stderr(&out));
    assert!(text.starts_with("SCOPE"), "{text}");
    let header = text.lines().next().unwrap();
    assert!(
        header.contains("DESTINATION") && header.contains("STATUS"),
        "{text}"
    );
    let project_row = text
        .lines()
        .find(|line| line.starts_with("project ") && line.contains(DESTINATION))
        .unwrap_or_else(|| panic!("no project row: {text}"));
    assert!(project_row.contains(SESSION_ID), "{project_row}");
    assert!(project_row.contains("applied (rev 2)"), "{project_row}");
    let session_row = text
        .lines()
        .find(|line| line.starts_with("session ") && line.contains(SESSION_ONLY))
        .unwrap_or_else(|| panic!("no session row: {text}"));
    assert!(session_row.contains(SESSION_ID), "{session_row}");
    assert!(session_row.contains("applied (rev 2)"), "{session_row}");
}

// ---------------------------------------------------------------------------
// `access egress` (#631)
// ---------------------------------------------------------------------------

/// The Phase 1 wire shape, as a launcher of this build answers it.
fn egress_reply() -> String {
    serde_json::json!({
        "reply": "egress",
        "v": 3,
        "egress": {
            "policy_revision": 2,
            "rows": [
                {"destination": {"kind": "hostname", "name": "api.example.com"},
                 "ports": {"kind": "tls", "ports": [443]},
                 "via": null,
                 "source": "allow-egress",
                 "status": {"kind": "applied"}},
                {"destination": {"kind": "address", "network": "203.0.113.10/32"},
                 "ports": {"kind": "address", "transport": "tcp", "port": 443},
                 "via": null,
                 "source": "session-allowance",
                 "status": {"kind": "applied-at", "revision": 2}}
            ],
            "dns": {"kind": "allowed-hostnames-only"},
            "narrowing": {"credential_rules": true, "github_repos": ["gregwebs/agent-vm"]}
        }
    })
    .to_string()
}

/// AC1 over the process boundary: the CLI asks at v3 and prints the launcher's
/// own table.
#[test]
fn egress_prints_the_launchers_table() {
    let root = tempfile::tempdir().unwrap();
    let (home, _authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    let mut answers = replies(now, true, false, "", "");
    answers.egress = egress_reply();
    let fake = FakeSession::start(&dir, SESSION_ID, answers);

    let out = run(&home, &state, &project, &["access", "egress"]);
    let text = stdout(&out);
    assert!(out.status.success(), "{text}{}", stderr(&out));
    assert!(
        text.starts_with(&format!("Session {SESSION_ID} (policy rev 2)\n")),
        "{text}"
    );
    assert!(text.contains("DESTINATION"), "{text}");
    assert!(text.contains("api.example.com"), "{text}");
    assert!(text.contains("203.0.113.10/32"), "{text}");
    assert!(text.contains("applied (rev 2)"), "{text}");
    assert!(text.contains("DNS: allowed hostnames only\n"), "{text}");
    assert!(
        text.contains("Narrowed by: credential rules; GitHub repos gregwebs/agent-vm\n"),
        "{text}"
    );
    assert!(
        fake.request_at("egress", 3).contains("\"op\":\"egress\""),
        "the egress request is v3"
    );
}

/// AC4: a launcher that predates v3 answers `unsupported-version`.
#[test]
fn egress_reports_a_pre_v3_launcher_as_not_available() {
    let root = tempfile::tempdir().unwrap();
    let (home, _authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    let mut answers = replies(now, true, false, "", "");
    answers.egress =
        "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2]}"
            .to_owned();
    let _fake = FakeSession::start(&dir, SESSION_ID, answers);

    let out = run(&home, &state, &project, &["access", "egress"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    let text = stderr(&out);
    assert!(
        text.contains(&format!(
            "effective egress is not available for session {SESSION_ID} (running): its launcher predates `access egress`; relaunch it with this agent-vm"
        )),
        "{text}"
    );
}

/// `access egress` against a running session whose launcher answers `egress`
/// with `answer`.
fn egress_against(answer: &str) -> Output {
    let root = tempfile::tempdir().unwrap();
    let (home, _authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    let mut answers = replies(now, true, false, "", "");
    answers.egress = answer.to_owned();
    let fake = FakeSession::start(&dir, SESSION_ID, answers);
    let out = run(&home, &state, &project, &["access", "egress"]);
    drop(fake);
    out
}

/// #640: a launcher that speaks only versions above this build's is reported as
/// *newer* — relaunching it with this agent-vm would reproduce nothing.
#[test]
fn egress_reports_a_newer_launcher_as_not_available() {
    let out = egress_against(
        "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[4,5]}",
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    let text = stderr(&out);
    assert!(
        text.contains(&format!(
            "effective egress is not available for session {SESSION_ID} (running): its launcher is newer than this agent-vm; update this agent-vm to read it"
        )),
        "{text}"
    );
    assert_eq!(text.lines().count(), 1, "one line: {text}");
}

/// #640: a reply with no `supported` list is the pre-v3 shape. It is never read
/// as a newer launcher.
#[test]
fn egress_reports_a_launcher_without_a_supported_list_as_pre_v3() {
    let out = egress_against("{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\"}");
    assert_eq!(out.status.code(), Some(1));
    let text = stderr(&out);
    assert!(text.contains("predates `access egress`"), "{text}");
    assert!(!text.contains("newer"), "{text}");
}

/// #639: an oversized reply is refused, and nothing of it reaches the terminal.
#[test]
fn egress_reports_an_oversized_reply_without_its_content() {
    let marker = "OVERSIZED-MARKER";
    // The marker sits in the `reply` tag, which serde would echo.
    let answer = format!(
        "{{\"reply\":\"{marker}{}\",\"v\":3}}",
        "x".repeat(1024 * 1024)
    );
    let out = egress_against(&answer);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    let text = stderr(&out);
    assert!(text.contains("larger than"), "{text}");
    assert!(!text.contains(marker), "the reply is not echoed: {text}");
    assert_eq!(text.lines().count(), 1, "one line: {text}");
    assert!(text.len() < 4096, "{} bytes: {text}", text.len());
}

/// #639: serde's own message still echoes a token from the reply — an unknown
/// `reply` tag is printed verbatim — so the single escaping site in `egress.rs`
/// still has work, and the cause is truncated before it gets there. A hostile tag
/// of 20,000 ESC bytes would be 80 KB once escaped; the budget is 200 bytes of
/// cause (at most 800 escaped), so the whole line stays far under 4 KB.
#[test]
fn egress_bounds_and_escapes_the_token_serde_echoes() {
    let answer = format!(
        "{{\"reply\":\"{}TAIL-MARKER\",\"v\":3}}",
        "\\u001b".repeat(20_000)
    );
    let out = egress_against(&answer);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    let text = stderr(&out);
    assert!(
        text.contains("its launcher answered in a form this agent-vm cannot read ("),
        "{text}"
    );
    assert!(!text.contains('\u{1b}'), "a raw ESC byte: {text:?}");
    assert!(
        text.contains("\\x1b"),
        "the token is escaped as itself: {text}"
    );
    assert!(
        !text.contains("TAIL-MARKER"),
        "the tag's tail is cut: {text}"
    );
    assert!(text.contains("..."), "the cut is marked: {text}");
    assert_eq!(text.lines().count(), 1, "one line: {text}");
    assert!(text.len() < 4096, "{} bytes: {text}", text.len());
}

/// AC4: a session with no control socket is reported, not guessed at.
#[test]
fn egress_reports_a_socketless_session_as_not_available() {
    let root = tempfile::tempdir().unwrap();
    let (home, _authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, false, false));

    let out = run(&home, &state, &project, &["access", "egress"]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    let text = stderr(&out);
    assert!(
        text.contains(&format!(
            "effective egress is not available for session {SESSION_ID} (running (no control socket)): it has no control socket"
        )),
        "{text}"
    );
}

/// AC3: no session is a pointer line, a success status and no state root.
#[test]
fn egress_with_no_session_prints_the_pointer() {
    let root = tempfile::tempdir().unwrap();
    let (home, _authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let out = run(&home, &state, &project, &["access", "egress"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(
        stdout(&out),
        "No running session in this project; `agent-vm access allowances` lists its recorded project allowances.\n"
    );
    assert!(
        !state
            .join(format!("{}.sessions", hash_project(&project)))
            .exists()
            && !state.exists(),
        "a read creates no state root: {}",
        state.display()
    );
}

/// AC5: inside the guest the command says where it runs, once.
#[test]
fn egress_inside_the_guest_prints_one_host_only_line() {
    let root = tempfile::tempdir().unwrap();
    let (home, _authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();

    let out = Command::new(agent_vm())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("AGENT_VM_STATE_DIR", &state)
        .env("MSB_PATH", home.join("no-such-msb"))
        .env("IS_SANDBOX", "1")
        .current_dir(&project)
        .args(["access", "egress"])
        .output()
        .expect("running agent-vm");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stdout(&out), "");
    assert_eq!(
        stderr(&out),
        "agent-vm access egress runs on the host: run it there, in this project's directory\n"
    );
    assert!(!state.exists(), "no state root: {}", state.display());
}

// ---------------------------------------------------------------------------
// R10: the ACTION column is an instruction, not prose
//
// The literal text the column backticks is what these cases run: split on
// whitespace (a command that needs quoting is not paste-safe), handed to the
// binary as argv, and the *next* table has to report what the command said it
// would do. The fixture holds a live session that shares a refusal ID with an
// ended one, so an unqualified command has a live session to mutate by mistake.
// ---------------------------------------------------------------------------

const HOUR_MS: i64 = 3_600_000;

/// One logged session with `(refusal ID, last octet of 203.0.113.x:443)` entries,
/// each first seen a minute after the session started and last seen a minute
/// later. `heartbeat_ms` is what separates a socketless session that is
/// `running (no control socket)` (fresh) from one that is `ended (unclean)`.
fn session_with(
    id: &str,
    started_ms: i64,
    socket: bool,
    ended_ms: Option<i64>,
    heartbeat_ms: Option<i64>,
    entries: &[(&str, u8)],
) -> String {
    let entries: Vec<serde_json::Value> = entries
        .iter()
        .map(|(refusal, octet)| {
            let ip = format!("203.0.113.{octet}");
            serde_json::json!({
                "id": refusal,
                "key": {"kind": "network_denial", "destination": {
                    "variant": "address", "protocol": "tcp", "ip": ip, "port": 443}},
                "layer": "tenant", "last_site": "tcp-syn", "last_ip": ip,
                "name": null, "last_revision": 1, "count": 1,
                "first_ms": started_ms + 60_000, "last_ms": started_ms + 120_000
            })
        })
        .collect();
    serde_json::json!({
        "info": {"id": id, "pid": 1, "started_ms": started_ms, "socket": socket},
        "rev": 2, "ended_ms": ended_ms, "heartbeat_ms": heartbeat_ms,
        "suppressed": 0, "lost": 0, "gap": false, "entries": entries
    })
    .to_string()
}

/// Every `agent-vm access allow …` word the ACTION column backticks, in order.
fn printed_commands(row: &str) -> Vec<String> {
    row.split('`')
        .filter(|part| part.starts_with("agent-vm access allow "))
        .map(str::to_owned)
        .collect()
}

/// The one row with this refusal ID whose SESSION cell is exactly `state`.
fn row_with_state<'a>(table: &'a str, refusal: &str, state: &str) -> &'a str {
    let needle = format!("  {state}  ");
    let prefix = format!("{refusal} ");
    let mut rows = table
        .lines()
        .filter(|line| line.starts_with(&prefix) && line.contains(&needle));
    let row = rows
        .next()
        .unwrap_or_else(|| panic!("no {refusal} row in state {state}: {table}"));
    assert!(
        rows.next().is_none(),
        "one {refusal} row in {state}: {table}"
    );
    row
}

/// Run one printed command exactly as a user pastes it: whitespace is argv.
fn run_printed(home: &Path, state: &Path, project: &Path, command: &str) -> Output {
    for forbidden in ['"', '\'', '`', '$'] {
        assert!(
            !command.contains(forbidden),
            "a command that needs quoting is not paste-safe: {command}"
        );
    }
    let argv: Vec<&str> = command.split_whitespace().collect();
    assert_eq!(argv[0], "agent-vm", "{command}");
    run(home, state, project, &argv[1..])
}

/// Every `grant` request the live socket received: a live mutation, and nothing
/// else the command sends is one.
fn grant_requests(fake: &FakeSession) -> Vec<String> {
    fake.requests()
        .into_iter()
        .filter(|line| line.contains("\"op\":\"grant\""))
        .collect()
}

/// B9/R10: every command the table prints runs, changes exactly its own row's
/// session, and the next table reports that change.
#[test]
fn the_action_column_command_runs_as_printed_and_the_next_table_reports_it() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);

    // `deadbeef` is in a live session and in one that ended; `abcabcab` is only
    // in the ended one; `$(id)` is a forged record; `0badf00d` is 30 h old;
    // `44444444` bound no socket and its feed is still beating.
    let live = session_with(
        "11111111",
        now - 3 * HOUR_MS,
        true,
        None,
        None,
        &[("deadbeef", 10)],
    );
    let ended = session_with(
        "22222222",
        now - 4 * HOUR_MS,
        true,
        Some(now - HOUR_MS),
        None,
        &[("deadbeef", 10), ("abcabcab", 12), ("$(id)", 11)],
    );
    let stale = session_with(
        "33333333",
        now - 30 * HOUR_MS,
        false,
        None,
        Some(now - 30 * HOUR_MS),
        &[("0badf00d", 13)],
    );
    let socketless = session_with(
        "44444444",
        now - 2 * HOUR_MS,
        false,
        None,
        Some(now - 30_000),
        &[("44aa44aa", 14)],
    );
    write_session_log(&dir, &format!("{live},{ended},{stale},{socketless}"));
    let fake = FakeSession::start(
        &dir,
        "11111111",
        Replies {
            list: format!("{{\"reply\":\"session\",\"v\":1,\"session\":{live}}}"),
            allowances: "{\"reply\":\"allowances\",\"v\":2,\"allowances\":{\"session\":[],\
                         \"project\":[]}}"
                .to_owned(),
            egress: String::new(),
            // Every mutation is refused, so a grant that reaches this socket is
            // visible both in `requests()` and in the CLI's own failure.
            grant: "{\"reply\":\"error\",\"v\":2,\"code\":\"probe-refuses-grant\"}".to_owned(),
            revoke: "{\"reply\":\"error\",\"v\":2,\"code\":\"probe-refuses-revoke\"}".to_owned(),
            revoke_record: String::new(),
            revoke_record_deletes: None,
            revoke_record_project: None,
            grant_records: None,
            ignores: String::new(),
            ignore: String::new(),
            unignore: String::new(),
        },
    );

    let out = run(&home, &state, &project, &["access", "--all"]);
    let table = stdout(&out);
    assert!(out.status.success(), "{table}{}", stderr(&out));
    let header = table.lines().next().expect("a header line");
    assert!(
        header.starts_with("ID        KIND            DESTINATION"),
        "the table keeps its first three columns: {header}"
    );
    assert!(
        header.find("FIRST-SEEN") < header.find("LAST-SEEN"),
        "FIRST-SEEN comes before LAST-SEEN: {header}"
    );

    // A live row names both scopes, each qualified by its own session.
    let live_row = row_with_state(&table, "deadbeef", "running");
    assert_eq!(
        printed_commands(live_row),
        [
            "agent-vm access allow deadbeef --session 11111111",
            "agent-vm access allow deadbeef --session 11111111 --project"
        ],
        "{live_row}"
    );
    // An ended row offers the record only — even though a live session carries
    // the same ID, and an unqualified `--project` would name both.
    let ended_row = row_with_state(&table, "deadbeef", "ended");
    assert_eq!(
        printed_commands(ended_row),
        ["agent-vm access allow deadbeef --session 22222222 --project"],
        "{ended_row}"
    );
    let abc_row = row_with_state(&table, "abcabcab", "ended");
    assert_eq!(
        printed_commands(abc_row),
        ["agent-vm access allow abcabcab --session 22222222 --project"],
        "{abc_row}"
    );

    // Run the two ended rows' commands as printed.
    for row in [ended_row, abc_row] {
        let commands = printed_commands(row);
        assert_eq!(commands.len(), 1, "one command per ended row: {row}");
        let command = &commands[0];
        let out = run_printed(&home, &state, &project, command);
        let text = stdout(&out);
        assert!(out.status.success(), "{command}: {text}{}", stderr(&out));
        assert!(
            text.contains("recorded project allowance"),
            "{command}: {text}"
        );
    }

    // The 24 h window hides the stale session; `--session` is a question about
    // one session, not a window over it, so its row and command are still there.
    let window = stdout(&run(&home, &state, &project, &["access"]));
    assert!(!window.contains("0badf00d"), "{window}");
    assert!(
        window.contains("--all shows the whole log (1 older)"),
        "{window}"
    );
    let stale_table = stdout(&run(
        &home,
        &state,
        &project,
        &["access", "--session", "33333333"],
    ));
    let stale_row = row_with_state(&stale_table, "0badf00d", "ended (unclean)");
    let stale_command = "agent-vm access allow 0badf00d --session 33333333 --project";
    assert_eq!(printed_commands(stale_row), [stale_command], "{stale_row}");
    let out = run_printed(&home, &state, &project, stale_command);
    assert!(out.status.success(), "{}", stderr(&out));

    // None of those commands may have reached the live session that shares
    // `deadbeef`: an ended row's command is a record, never a live grant.
    assert_eq!(
        grant_requests(&fake).len(),
        0,
        "an ended row's command granted live: {:?}",
        fake.requests()
    );
    let records = store_records(&authority.join("allowances.json"));
    let mut recorded: Vec<String> = records
        .iter()
        .filter(|record| record["project"] == digest_of(&project))
        .map(|record| record["destination"].as_str().unwrap().to_owned())
        .collect();
    recorded.sort();
    assert_eq!(
        recorded,
        [
            "tcp://[203.0.113.10/32]:443",
            "tcp://[203.0.113.12/32]:443",
            "tcp://[203.0.113.13/32]:443"
        ],
        "{records:?}"
    );

    // The next table reports the effect the command promised, and stops offering
    // a command for a row that now has its record.
    let after = stdout(&run(&home, &state, &project, &["access", "--all"]));
    for (refusal, octet) in [("deadbeef", 10), ("abcabcab", 12), ("0badf00d", 13)] {
        let row = row_with_state(
            &after,
            refusal,
            if refusal == "0badf00d" {
                "ended (unclean)"
            } else {
                "ended"
            },
        );
        assert!(
            row.contains(&format!(
                "recorded project allowance tcp://[203.0.113.{octet}/32]:443 ("
            )) && row.ends_with("not confirmed for this session"),
            "the record the command wrote is what the row reports: {row}"
        );
        assert!(printed_commands(row).is_empty(), "{row}");
    }

    // Both commands the live row prints run as printed, and each reaches the
    // socket with the scope its own word advertises: `(session)` first, then
    // `--project` — the exact pair pinned above, so a row that advertised one
    // scope and sent the other would fail here.
    let live_commands = printed_commands(live_row);
    assert_eq!(live_commands.len(), 2, "{live_row}");
    for command in &live_commands {
        let out = run_printed(&home, &state, &project, command);
        assert_eq!(out.status.code(), Some(1), "{command}: {}", stdout(&out));
        assert!(
            stderr(&out).contains("nothing was recorded"),
            "{command}: {}",
            stderr(&out)
        );
    }
    let grants = grant_requests(&fake);
    assert_eq!(grants.len(), 2, "{grants:?}");
    for (grant, scope) in grants.iter().zip(["session", "project"]) {
        assert!(
            grant.contains("\"destination\":\"tcp://[203.0.113.10/32]:443\""),
            "the row's own destination: {grant}"
        );
        assert!(
            grant.contains(&format!("\"scope\":\"{scope}\"")),
            "{scope} grant: {grant}"
        );
    }
    assert_eq!(
        store_records(&authority.join("allowances.json")).len(),
        records.len(),
        "a refused live grant wrote a record"
    );

    // A log-controlled ID never becomes a command, and never reaches a message
    // this command prints.
    let forged_row = table
        .lines()
        .find(|line| line.starts_with("$(id) "))
        .unwrap_or_else(|| panic!("no forged row: {table}"));
    assert!(printed_commands(forged_row).is_empty(), "{forged_row}");
    assert!(
        forged_row.ends_with("cannot build allow command: malformed refusal ID"),
        "{forged_row}"
    );
    let before = authority_snapshot::take(&authority);
    let out = run(
        &home,
        &state,
        &project,
        &["access", "allow", "$(id)", "--project"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(stderr(&out), "`<ID>` takes an 8-hex refusal ID\n");
    assert!(!stderr(&out).contains("$(id)"), "the ID is echoed");
    assert_eq!(
        authority_snapshot::take(&authority),
        before,
        "it wrote the store"
    );

    // A session that cannot confirm offers no command, and the command the row
    // would have offered in a live session is refused in the same words.
    let silent_row = row_with_state(&table, "44aa44aa", "running (no control socket)");
    assert!(printed_commands(silent_row).is_empty(), "{silent_row}");
    assert!(
        silent_row.ends_with("session cannot confirm live change; relaunch with --allow-egress"),
        "{silent_row}"
    );
    assert_eq!(
        authority_snapshot::take(&authority),
        before,
        "a read wrote the store"
    );
    let out = run(
        &home,
        &state,
        &project,
        &[
            "access",
            "allow",
            "44aa44aa",
            "--session",
            "44444444",
            "--project",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("cannot confirm a live change; nothing was recorded"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        authority_snapshot::take(&authority),
        before,
        "it wrote the store"
    );
}

// ---------------------------------------------------------------------------
// `access ignores` (#904 PR 1) as a process
// ---------------------------------------------------------------------------

/// One `v: 5` `ignores` page: one tool source per name.
fn ignores_page(id: &str, rows: &[(&str, &str)]) -> String {
    serde_json::json!({
        "reply": "ignores",
        "v": 5,
        "page": {
            "session": id,
            "generation": 0,
            "capabilities": ["session-ignore", "project-ignore"],
            "rows": rows
                .iter()
                .map(|(name, label)| serde_json::json!({
                    "name": name,
                    "sources": [{"kind": "tool", "label": label, "clipped": false}],
                }))
                .collect::<Vec<_>>(),
            "more": false,
        }
    })
    .to_string()
}

/// One `v: 3` `egress` answer: a single applied hostname grant.
fn egress_line(name: &str, ports: &[u16]) -> String {
    serde_json::json!({
        "reply": "egress",
        "v": 3,
        "egress": {
            "policy_revision": 2,
            "rows": [{
                "destination": {"kind": "hostname", "name": name},
                "ports": {"kind": "tls", "ports": ports},
                "via": null,
                "source": "allow-egress",
                "status": {"kind": "applied"},
            }],
            "dns": {"kind": "denied"},
            "narrowing": {"credential_rules": false, "github_repos": []},
        }
    })
    .to_string()
}

/// A session log row carrying an `ignored` mark, which is historical display
/// metadata and never evidence of adoption.
fn session_line_with_mark(id: &str, now: i64) -> String {
    let mut value: serde_json::Value =
        serde_json::from_str(&session_line(id, now, false, false)).expect("the base row is JSON");
    value["entries"][0]["ignored"] = serde_json::json!({"tool": "agy", "count": 1});
    value.to_string()
}

const SCOPE: &str = "Scope: sessions observed through project sockets and the retained refusal log. Sessions \
                     without either may be missing.";

#[test]
fn ignores_asks_v5_without_loading_config() {
    let root = tempfile::tempdir().unwrap();
    // A broken config, no msb and no image: the verb must not need any of them.
    let home = broken_home(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    let row = session_line(SESSION_ID, now, true, false);
    write_session_log(&dir, &row);
    let record = std::fs::read(dir.join("refusals.json")).unwrap();
    let fake = FakeSession::start(
        &dir,
        SESSION_ID,
        Replies {
            list: format!("{{\"reply\":\"session\",\"v\":1,\"session\":{row}}}"),
            ignores: ignores_page(SESSION_ID, &[("x.example", "agy")]),
            egress: egress_line("x.example", &[443]),
            ..replies(now, true, false, "", "")
        },
    );

    let out = run(&home, &state, &project, &["access", "ignores"]);
    let text = stdout(&out);
    let problems = stderr(&out);
    assert!(out.status.success(), "stdout: {text}\nstderr: {problems}");
    assert!(
        text.starts_with(SCOPE),
        "an unqualified report is qualified: {text}"
    );
    assert!(text.contains("DESTINATION"), "{text}");
    assert!(text.contains("tool agy"), "{text}");
    assert!(text.contains("adopted"), "{text}");
    assert!(text.contains("moot: TLS port 443"), "{text}");
    assert!(text.contains("x.example"), "{text}");
    // Exactly the two reads: adoption first, then the authority that marks it.
    fake.request_at("list", 1);
    fake.request_at("ignores", 5);
    fake.request_at("egress", 3);
    assert!(
        fake.requests()
            .iter()
            .all(|line| !line.contains("\"op\":\"allowances\"")),
        "the strict discovery does not probe v2: {:?}",
        fake.requests()
    );
    // Nothing was written: not the log, not a store, not an ignore file.
    assert_eq!(std::fs::read(dir.join("refusals.json")).unwrap(), record);
    for path in [
        dir.join("ignores.json"),
        home.join(".config/agent-vm/ignores.json"),
        home.join(".config/agent-vm/allowances.json"),
    ] {
        assert!(!path.exists(), "{} was created", path.display());
    }

    // The explicit selector is the same two reads, and no scope line.
    // The first peer must go first: its `Drop` unblocks its own accept loop by
    // dialing this path, and a second listener bound to the same path would take
    // that dial and leave the first thread waiting forever.
    drop(fake);
    let fake = FakeSession::start(
        &dir,
        SESSION_ID,
        Replies {
            list: format!("{{\"reply\":\"session\",\"v\":1,\"session\":{row}}}"),
            ignores: ignores_page(SESSION_ID, &[("x.example", "agy")]),
            egress: egress_line("x.example", &[443]),
            ..replies(now, true, false, "", "")
        },
    );
    let out = run(
        &home,
        &state,
        &project,
        &["access", "ignores", "--session", SESSION_ID],
    );
    let text = stdout(&out);
    assert!(out.status.success(), "{text}{}", stderr(&out));
    assert!(!text.starts_with(SCOPE), "{text}");
    assert!(text.contains("moot: TLS port 443"), "{text}");
    fake.request_at("ignores", 5);
}

#[test]
fn ignores_reports_unknown_without_guessing_from_the_log() {
    let root = tempfile::tempdir().unwrap();
    let home = broken_home(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    let row = session_line(SESSION_ID, now, true, false);

    // In the guest: this verb has no answer there, and says so in one line.
    let out = Command::new(agent_vm())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("AGENT_VM_STATE_DIR", &state)
        .env("MSB_PATH", home.join("no-such-msb"))
        .env("IS_SANDBOX", "1")
        .current_dir(&project)
        .args(["access", "ignores"])
        .output()
        .expect("running agent-vm");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("access ignores runs on the host"),
        "{}",
        stderr(&out)
    );

    // A malformed selector is the shared flag error.
    let out = run(
        &home,
        &state,
        &project,
        &["access", "ignores", "--session", "not-a-session"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).is_empty(), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("`--session` takes an 8-hex session ID"),
        "{}",
        stderr(&out)
    );

    // A forged historical mark is not adoption: with no live answer, the session
    // is unknown rather than quietly listed from the mark.
    write_session_log(&dir, &session_line_with_mark(SESSION_ID, now));
    let out = run(
        &home,
        &state,
        &project,
        &["access", "ignores", "--session", SESSION_ID],
    );
    let text = stdout(&out);
    let problems = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{text}{problems}");
    assert!(
        !text.contains("x.example") && !text.contains("tool agy"),
        "a mark is not a source: {text}"
    );
    assert!(
        problems.contains("ignored destinations unknown"),
        "{problems}"
    );

    // A launcher that predates v5, one that is newer, and one that will not say.
    for (ignores_reply, expected) in [
        (
            "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2,3]}"
                .to_owned(),
            "predates",
        ),
        // A maximum above `v: 5` and no `v: 5` in the list: this launcher only
        // speaks newer versions, so upgrading this agent-vm is the right advice.
        (
            "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2,3,6]}"
                .to_owned(),
            "newer",
        ),
        // A list that includes `v: 5` while refusing it contradicts itself: that
        // is neither an older nor a newer launcher, and telling the reader to
        // upgrade would be a guess.
        (
            "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2,3,4,5]}"
                .to_owned(),
            "refused `v: 5` without a consistent list of the versions it speaks",
        ),
        (
            "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\"}".to_owned(),
            "refused `v: 5` without a consistent list of the versions it speaks",
        ),
        (String::new(), "ignored destinations unknown"),
    ] {
        write_session_log(&dir, &row);
        let fake = FakeSession::start(
            &dir,
            SESSION_ID,
            Replies {
                list: format!("{{\"reply\":\"session\",\"v\":1,\"session\":{row}}}"),
                ignores: ignores_reply,
                egress: egress_line("x.example", &[443]),
                ..replies(now, true, false, "", "")
            },
        );
        let out = run(
            &home,
            &state,
            &project,
            &["access", "ignores", "--session", SESSION_ID],
        );
        let text = stdout(&out);
        let problems = stderr(&out);
        assert_eq!(out.status.code(), Some(1), "{expected}: {text}{problems}");
        assert!(problems.contains(expected), "{expected}: {problems}");
        assert!(
            !text.contains("x.example"),
            "{expected}: no rows are guessed: {text}"
        );
        fake.request_at("ignores", 5);
        drop(fake);
    }

    // A v3 failure loses coverage only: the adopted rows still stand.
    write_session_log(&dir, &row);
    let fake = FakeSession::start(
        &dir,
        SESSION_ID,
        Replies {
            list: format!("{{\"reply\":\"session\",\"v\":1,\"session\":{row}}}"),
            ignores: ignores_page(SESSION_ID, &[("x.example", "agy")]),
            // No answer: the authority cannot be read.
            egress: String::new(),
            ..replies(now, true, false, "", "")
        },
    );
    let out = run(
        &home,
        &state,
        &project,
        &["access", "ignores", "--session", SESSION_ID],
    );
    let text = stdout(&out);
    let problems = stderr(&out);
    assert_eq!(out.status.code(), Some(1), "{text}{problems}");
    assert!(text.contains("tool agy"), "the rows survive: {text}");
    assert!(text.contains("unknown"), "the coverage says so: {text}");
    // The stderr line names the reason the authority could not be read, instead
    // of only saying that it could not.
    assert!(
        problems.contains("its grants are unknown:")
            && problems.contains("closed without answering"),
        "the specific reason reaches the reader: {problems}"
    );
    fake.request_at("egress", 3);
}

#[test]
fn ignores_rejects_cross_sid_and_wrong_version_before_dedup() {
    // A answers with B's snapshot, and separately at a version discovery does not
    // accept. B is the only session that can establish B.
    for (a_id, b_id) in [("0000aaaa", "0000bbbb"), ("0000dddd", "0000cccc")] {
        let root = tempfile::tempdir().unwrap();
        let home = broken_home(root.path());
        let state = root.path().join("state");
        let project = root.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let now = now_ms();
        let dir = sessions_dir(&state, &project);
        // A has no log row at all: it is a socket-only peer.
        write_session_log(&dir, &session_line(b_id, now, true, false));
        let b_row = session_line(b_id, now, true, false);

        for (a_reply, reason) in [
            (
                format!("{{\"reply\":\"session\",\"v\":1,\"session\":{b_row}}}"),
                "list reply session does not match socket",
            ),
            (
                format!(
                    "{{\"reply\":\"session\",\"v\":2,\"session\":{}}}",
                    session_line(a_id, now, true, false)
                ),
                "wrong list reply version",
            ),
        ] {
            let a = FakeSession::start(
                &dir,
                a_id,
                Replies {
                    list: a_reply,
                    ignores: ignores_page(a_id, &[("a.example", "alpha")]),
                    egress: egress_line("a.example", &[443]),
                    ..replies(now, true, false, "", "")
                },
            );
            let b = FakeSession::start(
                &dir,
                b_id,
                Replies {
                    list: format!("{{\"reply\":\"session\",\"v\":1,\"session\":{b_row}}}"),
                    ignores: ignores_page(b_id, &[("b.example", "beta")]),
                    egress: egress_line("b.example", &[443]),
                    ..replies(now, true, false, "", "")
                },
            );

            let out = run(&home, &state, &project, &["access", "ignores"]);
            let text = stdout(&out);
            let problems = stderr(&out);
            assert_eq!(out.status.code(), Some(1), "{text}{problems}");
            assert!(
                problems.contains(&format!(
                    "Session {a_id}: ignored destinations unknown: {reason}"
                )),
                "{problems}"
            );
            assert_eq!(
                text.matches(b_id).count(),
                text.lines().filter(|line| line.starts_with(b_id)).count(),
                "B is named only in its own rows: {text}"
            );
            assert_eq!(
                text.lines().filter(|line| line.starts_with(b_id)).count(),
                1,
                "B is listed exactly once, from its own socket: {text}"
            );
            assert!(text.contains("b.example"), "{text}");
            assert!(
                !text.contains("a.example"),
                "A's rows are not inferred: {text}"
            );
            b.request_at("ignores", 5);
            // The reads happen in one order: discovery, then adoption, then the
            // authority that marks it. A reply read out of order is a different
            // command's answer.
            let ops = |session: &FakeSession| -> Vec<String> {
                session
                    .requests()
                    .iter()
                    .filter_map(|line| {
                        let value: serde_json::Value = serde_json::from_str(line).ok()?;
                        value["op"].as_str().map(str::to_owned)
                    })
                    .collect()
            };
            assert_eq!(
                ops(&b),
                vec!["list", "ignores", "egress"],
                "B's reads: list, v5 ignores, egress"
            );

            // Naming A is 1 with its exact reason; naming B is 0.
            let out = run(
                &home,
                &state,
                &project,
                &["access", "ignores", "--session", a_id],
            );
            assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
            assert!(stderr(&out).contains(reason), "{}", stderr(&out));
            let out = run(
                &home,
                &state,
                &project,
                &["access", "ignores", "--session", b_id],
            );
            let text = stdout(&out);
            assert_eq!(out.status.code(), Some(0), "{text}{}", stderr(&out));
            assert!(text.contains("b.example"), "{text}");
            // Even after both explicit selections, A was never asked for details:
            // its own socket could never establish it.
            assert!(
                a.requests()
                    .iter()
                    .all(|line| !line.contains("\"op\":\"ignores\"")
                        && !line.contains("\"op\":\"egress\"")),
                "A was asked for details: {:?}",
                a.requests()
            );

            // Fresh peers for the next invocation, so request counts stay
            // unambiguous.
            drop(b);
            drop(a);
        }
    }
}

/// Default scope `All` sends one v5 `revoke-record` with `scope":"all"`, never a
/// v2 `revoke`, and the fake launcher deletes the seeded record.
#[test]
fn default_all_live_revoke_uses_v5_and_deletes_the_record() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    seeded_store(&authority, &project);
    let mut answers = replies(now, true, false, "", "");
    answers.revoke_record = format!(
        "{{\"reply\":\"revoke-record\",\"v\":5,\"outcome\":{{\"Completed\":{{\"removed\":\"Removed\",\
         \"result\":{{\"Revoked\":{{\"destination\":\"{DESTINATION}\",\
         \"scope\":\"All\",\"revision\":3,\"still_effective\":false}}}}}}}}}}"
    );
    answers.revoke_record_deletes = Some(authority.join("allowances.json"));
    answers.revoke_record_project = Some(digest_of(&project));
    let fake = FakeSession::start(&dir, SESSION_ID, answers);
    let out = run(&home, &state, &project, &["access", "revoke", DESTINATION]);
    assert!(out.status.success(), "{}{}", stdout(&out), stderr(&out));
    let request = fake.request_at("revoke-record", 5);
    assert!(request.contains("\"scope\":\"all\""), "{request}");
    assert!(
        fake.requests()
            .iter()
            .all(|line| !line.contains("\"op\":\"revoke\"")),
        "no v2 revoke: {:?}",
        fake.requests()
    );
    assert!(!store_carries(&authority, &project, DESTINATION));
}

/// `--session-only` keeps the existing unbound v2 revoke exchange and never
/// deletes the project record.
#[test]
fn session_only_uses_v2_revoke_and_keeps_the_record() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    seeded_store(&authority, &project);
    let mut answers = replies(now, true, false, "", "");
    answers.revoke = format!(
        "{{\"reply\":\"revoke\",\"v\":2,\"result\":{{\"Revoked\":{{\"destination\":\"{DESTINATION}\",\
         \"scope\":\"Session\",\"revision\":3,\"still_effective\":false}}}}}}"
    );
    let fake = FakeSession::start(&dir, SESSION_ID, answers);
    let out = run(
        &home,
        &state,
        &project,
        &["access", "revoke", DESTINATION, "--session-only"],
    );
    assert!(out.status.success(), "{}{}", stdout(&out), stderr(&out));
    let request = fake.request_at("revoke", 2);
    assert!(request.contains("\"scope\":\"session\""), "{request}");
    assert!(
        fake.requests()
            .iter()
            .all(|line| !line.contains("\"op\":\"revoke-record\"")),
        "no v5 request: {:?}",
        fake.requests()
    );
    assert!(store_carries(&authority, &project, DESTINATION));
}

/// The selected peer alone receives v5 and its sibling is named in neutral
/// before/after lines; the same matrix also pins the unqualified one-peer case.
#[test]
fn legacy_durable_refusal_with_live_sibling_keeps_selected_session_guidance() {
    for (reply_v, supported, v2_capable) in [
        (1u32, "[1]", false),
        (2, "[1,2]", true),
        (2, "[1,2,3,4]", true),
    ] {
        // Named two-peer case.
        let root = tempfile::tempdir().unwrap();
        let (home, authority) = home_with_authority_dir(root.path());
        let state = root.path().join("state");
        let project = root.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let now = now_ms();
        let dir = sessions_dir(&state, &project);
        seeded_store(&authority, &project);
        let other = "bbbbbbbb";
        let mut target_answers = replies(now, true, false, "", "");
        target_answers.list = format!(
            "{{\"reply\":\"session\",\"v\":1,\"session\":{}}}",
            session_line(SESSION_ID, now, true, false)
        );
        target_answers.revoke_record = format!(
            "{{\"reply\":\"error\",\"v\":{reply_v},\"code\":\"unsupported-version\",\"supported\":{supported}}}"
        );
        let mut sibling_answers = replies(now, true, false, "", "");
        sibling_answers.list = format!(
            "{{\"reply\":\"session\",\"v\":1,\"session\":{}}}",
            session_line(other, now, true, false)
        );
        sibling_answers.revoke_record = target_answers.revoke_record.clone();
        let target = FakeSession::start(&dir, SESSION_ID, target_answers);
        let sibling = FakeSession::start(&dir, other, sibling_answers);
        let out = run(
            &home,
            &state,
            &project,
            &["access", "revoke", DESTINATION, "--session", SESSION_ID],
        );
        assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
        let text = stderr(&out);
        assert!(
            text.contains("this command sent no v2 revoke and made no direct delete"),
            "{text}"
        );
        if v2_capable {
            assert!(
                text.contains(&format!("--session {SESSION_ID}"))
                    && text.contains("--session-only"),
                "{text}"
            );
        } else {
            assert!(
                text.contains("speaks only protocol v1")
                    && text.contains("A --session-only retry is not offered"),
                "{text}"
            );
            assert!(!text.contains(&format!("--session {SESSION_ID}")), "{text}");
        }
        assert!(store_carries(&authority, &project, DESTINATION));
        assert_eq!(
            request_ops(&target),
            ["list", "revoke-record"],
            "target exact trace"
        );
        assert_eq!(
            request_ops(&sibling),
            ["list"],
            "one discovery probe per candidate and no sibling mutation"
        );
        let stdout_text = stdout(&out);
        let neutral = format!("sibling sessions (not targeted): {other} (running)");
        assert_eq!(
            stdout_text.lines().filter(|line| *line == neutral).count(),
            2,
            "neutral before and after sibling lines: {stdout_text}"
        );
        assert!(!stdout_text.contains("until relaunch"), "{stdout_text}");
        assert!(!stdout_text.contains("relaunched"), "{stdout_text}");

        // Unqualified one validated peer plus an ended sibling.
        let root = tempfile::tempdir().unwrap();
        let (home, authority) = home_with_authority_dir(root.path());
        let state = root.path().join("state");
        let project = root.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let now = now_ms();
        let dir = sessions_dir(&state, &project);
        seeded_store(&authority, &project);
        write_session_log(&dir, &session_line(other, now, true, true));
        let mut answers = replies(now, true, false, "", "");
        answers.list = format!(
            "{{\"reply\":\"session\",\"v\":1,\"session\":{}}}",
            session_line(SESSION_ID, now, true, false)
        );
        answers.revoke_record = format!(
            "{{\"reply\":\"error\",\"v\":{reply_v},\"code\":\"unsupported-version\",\"supported\":{supported}}}"
        );
        let fake = FakeSession::start(&dir, SESSION_ID, answers);
        let out = run(&home, &state, &project, &["access", "revoke", DESTINATION]);
        assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
        assert_eq!(request_ops(&fake), ["list", "revoke-record"]);
        let text = stderr(&out);
        assert!(
            text.contains("this command sent no v2 revoke and made no direct delete"),
            "{text}"
        );
        if v2_capable {
            assert!(
                text.contains(&format!("--session {SESSION_ID}"))
                    && text.contains("--session-only"),
                "{text}"
            );
        } else {
            assert!(
                text.contains("speaks only protocol v1")
                    && text.contains("A --session-only retry is not offered"),
                "{text}"
            );
            assert!(!text.contains(&format!("--session {SESSION_ID}")), "{text}");
        }
        let stdout_text = stdout(&out);
        let neutral = format!("sibling sessions (not targeted): {other} (ended)");
        assert_eq!(
            stdout_text.lines().filter(|line| *line == neutral).count(),
            2,
            "{stdout_text}"
        );
        assert!(!stdout_text.contains("until relaunch"), "{stdout_text}");
        assert!(!stdout_text.contains("relaunched"), "{stdout_text}");
        assert!(store_carries(&authority, &project, DESTINATION));
    }
}

/// Shipped legacy launchers refuse durable scope per capability, keep both store
/// and live state intact, and receive no v2 revoke.
#[test]
fn durable_legacy_answer_refuses_per_capability_without_deleting() {
    for (reply_v, supported, v2_capable) in [
        (1u32, "[1]", false),
        (2, "[1,2]", true),
        (2, "[1,2,3,4]", true),
    ] {
        let root = tempfile::tempdir().unwrap();
        let (home, authority) = home_with_authority_dir(root.path());
        let state = root.path().join("state");
        let project = root.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let now = now_ms();
        let dir = sessions_dir(&state, &project);
        write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
        seeded_store(&authority, &project);
        let mut answers = replies(now, true, false, "", "");
        answers.revoke_record = format!(
            "{{\"reply\":\"error\",\"v\":{reply_v},\"code\":\"unsupported-version\",\"supported\":{supported}}}"
        );
        let fake = FakeSession::start(&dir, SESSION_ID, answers);
        let out = run(&home, &state, &project, &["access", "revoke", DESTINATION]);
        assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
        let text = stderr(&out);
        if v2_capable {
            assert!(
                text.contains("predates serialized project-record revoke (v5)")
                    && text.contains(&format!("--session {SESSION_ID}"))
                    && text.contains("--session-only"),
                "{text}"
            );
        } else {
            assert!(
                text.contains("speaks only protocol v1")
                    && text.contains("A --session-only retry is not offered"),
                "{text}"
            );
            assert!(!text.contains(&format!("--session {SESSION_ID}")), "{text}");
        }
        assert!(
            text.contains("this command sent no v2 revoke and made no direct delete"),
            "{text}"
        );
        assert!(store_carries(&authority, &project, DESTINATION));
        assert_eq!(request_ops(&fake), ["list", "revoke-record"]);
    }
}

/// Durable ambiguity prints no sibling lines and neither peer receives a
/// mutation; session-only ambiguity keeps its legacy sibling-before line.
#[test]
fn two_live_ambiguity_durable_and_session_only_pair() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    seeded_store(&authority, &project);
    let other = "bbbbbbbb";
    let mut a_answers = replies(now, true, false, "", "");
    a_answers.list = format!(
        "{{\"reply\":\"session\",\"v\":1,\"session\":{}}}",
        session_line(SESSION_ID, now, true, false)
    );
    let mut b_answers = replies(now, true, false, "", "");
    b_answers.list = format!(
        "{{\"reply\":\"session\",\"v\":1,\"session\":{}}}",
        session_line(other, now, true, false)
    );
    let a = FakeSession::start(&dir, SESSION_ID, a_answers);
    let b = FakeSession::start(&dir, other, b_answers);

    let durable = run(&home, &state, &project, &["access", "revoke", DESTINATION]);
    assert_eq!(durable.status.code(), Some(1), "{}", stdout(&durable));
    assert!(
        stderr(&durable).contains("more than one session is active"),
        "{}",
        stderr(&durable)
    );
    assert!(
        !stdout(&durable).contains("sibling sessions"),
        "{}",
        stdout(&durable)
    );
    assert_eq!(request_ops(&a), ["list"]);
    assert_eq!(request_ops(&b), ["list"]);
    assert!(store_carries(&authority, &project, DESTINATION));

    let session_only = run(
        &home,
        &state,
        &project,
        &["access", "revoke", DESTINATION, "--session-only"],
    );
    assert_eq!(
        session_only.status.code(),
        Some(1),
        "{}",
        stdout(&session_only)
    );
    let out = stdout(&session_only);
    assert!(
        out.contains("sibling sessions (not targeted; unchanged until relaunch):"),
        "{out}"
    );
    assert_eq!(request_ops(&a), ["list", "list", "allowances"]);
    assert_eq!(request_ops(&b), ["list", "list", "allowances"]);
    assert!(store_carries(&authority, &project, DESTINATION));
}

/// Losing the selected pathname between a successful strict list reply and the
/// mutation dial is a pre-send `NotFound`, never a direct delete.
#[test]
fn not_found_after_selected_live_never_deletes_process() {
    use std::io::{BufRead as _, BufReader, Write as _};
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    seeded_store(&authority, &project);
    std::fs::create_dir_all(&dir).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.join(format!("{SESSION_ID}.sock"));
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let captured = std::sync::Arc::clone(&requests);
    let thread = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() >= deadline {
                        return;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => return,
            }
        };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
        let mut reader = BufReader::new(&stream);
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() {
            return;
        }
        captured.lock().unwrap().push(line.trim_end().to_owned());
        std::fs::remove_file(&socket).unwrap();
        let reply = format!(
            "{{\"reply\":\"session\",\"v\":1,\"session\":{}}}\n",
            session_line(SESSION_ID, now, true, false)
        );
        let mut writer = &stream;
        let _ = writer.write_all(reply.as_bytes());
        let _ = writer.flush();
    });
    let out = run(&home, &state, &project, &["access", "revoke", DESTINATION]);
    thread.join().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let text = stderr(&out);
    assert!(
        text.contains("could not reach session aaaaaaaa (running):")
            && text.contains("No such file or directory"),
        "actual pathname-gone diagnostic: {text}"
    );
    assert!(
        text.contains("this command sent no revoke and made no direct delete"),
        "{text}"
    );
    assert!(!text.contains("unchanged"), "{text}");
    assert!(!text.contains("not changed"), "{text}");
    let requests = requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert!(requests[0].contains("\"op\":\"list\""), "{requests:?}");
    assert!(store_carries(&authority, &project, DESTINATION));
}

/// A remote controller `Stopped` outcome renders as durable `Unknown`
/// indeterminate, not as a store refusal or lost peer.
#[test]
fn remote_stopped_is_indeterminate_and_deletes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    seeded_store(&authority, &project);
    let mut answers = replies(now, true, false, "", "");
    answers.revoke_record = "{\"reply\":\"revoke-record\",\"v\":5,\"outcome\":{\"Stopped\":{\"message\":\"controller task stopped\"}}}".to_owned();
    let _fake = FakeSession::start(&dir, SESSION_ID, answers);
    let out = run(&home, &state, &project, &["access", "revoke", DESTINATION]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let text = stderr(&out);
    assert!(
        text.contains("could not confirm the outcome of revoking")
            && text.contains("may still be queued or may have completed")
            && text.contains("Stopping the session is the guaranteed hard cut"),
        "{text}"
    );
    assert!(text.contains("controller task stopped"), "{text}");
    assert!(store_carries(&authority, &project, DESTINATION));
}

#[test]
fn oversized_control_and_multibyte_diagnostics_are_bounded_and_escaped() {
    let marker = "TAIL-MARKER-875";
    let long = format!("head\u{1b}[31m{}{marker}", "é".repeat(3000));
    for reply in [
        serde_json::json!({"reply":"revoke-record","v":5,"outcome":{"Stopped":{"message":long}}}).to_string(),
        serde_json::json!({"reply":"revoke-record","v":5,"outcome":{"RecordRefused":{"message":long}}}).to_string(),
        serde_json::json!({"reply":"revoke-record","v":5,"outcome":{"Completed":{"removed":"Removed","result":{"Unconfirmed":{"destination":DESTINATION,"scope":"Project","reason":{"RuntimeFailed":{"message":long}}}}}}}).to_string(),
    ] {
        let root = tempfile::tempdir().unwrap();
        let (home, authority) = home_with_authority_dir(root.path());
        let state = root.path().join("state");
        let project = root.path().join("project");
        std::fs::create_dir_all(&project).unwrap();
        let now = now_ms();
        let dir = sessions_dir(&state, &project);
        write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
        seeded_store(&authority, &project);
        let mut answers = replies(now, true, false, "", "");
        answers.revoke_record = reply.clone();
        if reply.contains("\"Removed\"") {
            answers.revoke_record_deletes = Some(authority.join("allowances.json"));
            answers.revoke_record_project = Some(digest_of(&project));
        }
        let _fake = FakeSession::start(&dir, SESSION_ID, answers);
        let out = run(&home, &state, &project, &["access", "revoke", DESTINATION, "--project"]);
        assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
        let text = stderr(&out);
        assert!(
            text.len() < 10_000,
            "the diagnostic is bounded: {} bytes",
            text.len()
        );
        assert!(
            !text.contains(marker),
            "the oversized tail was cut: {text}"
        );
        assert!(
            !text.contains('\u{1b}'),
            "the raw terminal control byte was escaped: {text:?}"
        );
        assert!(
            text.contains("\\x1b"),
            "the escaped control spelling is visible: {text}"
        );
    }
}

/// A remote `RecordRefused` prints the store-error line and no sibling lines even
/// with a live sibling; the intended named peer received the one v5 request.
#[test]
fn remote_store_refusal_with_sibling_prints_no_sibling_line() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(
        &dir,
        &format!(
            "{},{}",
            session_line(SESSION_ID, now, true, false),
            session_line("bbbbbbbb", now, true, false)
        ),
    );
    seeded_store(&authority, &project);
    let other = "bbbbbbbb";
    let mut target_answers = replies(now, true, false, "", "");
    target_answers.list = format!(
        "{{\"reply\":\"session\",\"v\":1,\"session\":{}}}",
        session_line(SESSION_ID, now, true, false)
    );
    target_answers.revoke_record = "{\"reply\":\"revoke-record\",\"v\":5,\"outcome\":{\"RecordRefused\":{\"message\":\"the store is busy\"}}}".to_owned();
    let target = FakeSession::start(&dir, SESSION_ID, target_answers);
    let mut other_answers = replies(now, true, false, "", "");
    other_answers.list = format!(
        "{{\"reply\":\"session\",\"v\":1,\"session\":{}}}",
        session_line(other, now, true, false)
    );
    let sibling = FakeSession::start(&dir, other, other_answers);
    let out = run(
        &home,
        &state,
        &project,
        &["access", "revoke", DESTINATION, "--session", SESSION_ID],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let text = stderr(&out);
    assert!(
        text.contains("could not delete the project record: the store is busy"),
        "{text}"
    );
    assert!(
        !stdout(&out).contains("sibling sessions"),
        "{}",
        stdout(&out)
    );
    assert_eq!(request_ops(&target), ["list", "revoke-record"]);
    assert_eq!(request_ops(&sibling), ["list"]);
    assert!(store_carries(&authority, &project, DESTINATION));
}

/// Post-send loss reports an indeterminate outcome, keeps the record, and names
/// the snapshot-not-barrier limit.
#[test]
fn post_send_loss_is_indeterminate_and_deletes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    seeded_store(&authority, &project);
    let mut answers = replies(now, true, false, "", "");
    answers.revoke_record = String::new();
    let fake = FakeSession::start(&dir, SESSION_ID, answers);
    let out = run(&home, &state, &project, &["access", "revoke", DESTINATION]);
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let text = stderr(&out);
    assert!(
        text.contains("could not confirm the outcome of revoking"),
        "{text}"
    );
    assert!(
        text.contains("shows only a snapshot, not proof the operation finished"),
        "{text}"
    );
    assert_eq!(request_ops(&fake), ["list", "revoke-record"]);
    assert!(store_carries(&authority, &project, DESTINATION));
}

/// A durable `BootPending` receipt renders the live-only clause plus the record
/// receipt and never says nothing changed.
#[test]
fn boot_pending_with_removed_record_says_live_revoke_not_applied() {
    let root = tempfile::tempdir().unwrap();
    let (home, authority) = home_with_authority_dir(root.path());
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &session_line(SESSION_ID, now, true, false));
    seeded_store(&authority, &project);
    let mut answers = replies(now, true, false, "", "");
    answers.revoke_record = format!(
        "{{\"reply\":\"revoke-record\",\"v\":5,\"outcome\":{{\"Completed\":{{\"removed\":\"Removed\",\
         \"result\":{{\"Unconfirmed\":{{\"destination\":\"{DESTINATION}\",\"scope\":\"Project\",\
         \"reason\":\"BootPending\"}}}}}}}}}}"
    );
    answers.revoke_record_deletes = Some(authority.join("allowances.json"));
    answers.revoke_record_project = Some(digest_of(&project));
    let fake = FakeSession::start(&dir, SESSION_ID, answers);
    let out = run(
        &home,
        &state,
        &project,
        &["access", "revoke", DESTINATION, "--project"],
    );
    assert_eq!(out.status.code(), Some(1), "{}", stdout(&out));
    let text = stderr(&out);
    assert!(
        text.contains("the session is still applying its queued allowances, so the live revoke was not applied — retry in a moment"),
        "{text}"
    );
    assert!(text.contains("(the project record was deleted)"), "{text}");
    assert!(!text.contains("nothing changed"), "{text}");
    assert_eq!(request_ops(&fake), ["list", "revoke-record"]);
    assert!(!store_carries(&authority, &project, DESTINATION));
}

/// #917 through the process boundary: `access ignore <ID> --project` writes the
/// store at `$HOME/.config/agent-vm/ignores.json`, keyed by the project path's
/// SHA-256, and only after the launcher accepts the mutation.
#[test]
fn ignore_project_cli_writes_home_store_after_launcher_accepts() {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let state = root.path().join("state");
    let project = root.path().join("project");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    let mut row: serde_json::Value =
        serde_json::from_str(&session_line(SESSION_ID, now, true, false)).unwrap();
    row["entries"][0]["key"]["destination"] = serde_json::json!({
        "variant": "host", "protocol": "tcp", "name": "wire.example", "port": 443
    });
    row["entries"][0]["layer"] = serde_json::json!("tenant");
    row["entries"][0]["last_site"] = serde_json::json!("tls-sni");
    row["entries"][0]["name"] = serde_json::json!({
        "name": "wire.example", "source": "sni", "truncated": false
    });
    write_session_log(&dir, &row.to_string());
    let record_id = "ab".repeat(16);
    let reply = serde_json::json!({
        "reply": "ignore",
        "v": 5,
        "result": {
            "result": "applied",
            "destination": "wire.example",
            "record_id": record_id,
            "generation": 1,
        }
    })
    .to_string();
    let fake = FakeSession::start(
        &dir,
        SESSION_ID,
        Replies {
            list: format!("{{\"reply\":\"session\",\"v\":1,\"session\":{row}}}"),
            ignore: reply,
            ..replies(now, true, false, "", "")
        },
    );
    let out = run(
        &home,
        &state,
        &project,
        &["access", "ignore", REFUSAL_ID, "--project"],
    );
    let text = stdout(&out);
    let problems = stderr(&out);
    assert!(out.status.success(), "stdout: {text}\nstderr: {problems}");
    assert!(
        text.contains("project ignore wire.example recorded"),
        "{text}"
    );
    fake.request_at("ignore", 5);
    let store = home.join(".config/agent-vm/ignores.json");
    let meta = std::fs::metadata(&store).expect("the home store exists");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(&store).unwrap()).unwrap();
    assert_eq!(value["v"], 1);
    let record = &value["records"][0];
    assert_eq!(record["destination"], "wire.example");
    assert_eq!(
        record["path"],
        project.canonicalize().unwrap().to_string_lossy().as_ref()
    );
    assert_eq!(record["project"], digest_of(&project));
    assert!(project_ignore_lock_for_test(&home).exists());

    // A second project under the same HOME reads its own digest and sees nothing.
    let other = root.path().join("other");
    std::fs::create_dir_all(&other).unwrap();
    assert_ne!(digest_of(&project), digest_of(&other));
}

fn project_ignore_lock_for_test(home: &Path) -> PathBuf {
    home.join(".config/agent-vm/ignores.lock")
}

struct UnignoreCliHome {
    _root: tempfile::TempDir,
    home: PathBuf,
    state: PathBuf,
    project: PathBuf,
    dir: PathBuf,
    store: PathBuf,
    seeded_record: String,
    now: i64,
}

fn unignore_cli_home(sessions: impl FnOnce(i64) -> String) -> UnignoreCliHome {
    use std::os::unix::fs::PermissionsExt as _;
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let state = root.path().join("state");
    let project = root.path().join("project");
    let config = home.join(".config/agent-vm");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::create_dir_all(&project).unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o700)).unwrap();
    let now = now_ms();
    let dir = sessions_dir(&state, &project);
    write_session_log(&dir, &sessions(now));
    let store = config.join("ignores.json");
    let seeded_record = "ab".repeat(16);
    let store_json = serde_json::json!({
        "v": 1,
        "records": [{
            "project": digest_of(&project),
            "path": project.canonicalize().unwrap().to_string_lossy(),
            "destination": "wire.example",
            "record_id": &seeded_record,
            "recorded_ms": now - 10_000,
        }],
    });
    std::fs::write(&store, serde_json::to_vec(&store_json).unwrap()).unwrap();
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o600)).unwrap();
    UnignoreCliHome {
        _root: root,
        home,
        state,
        project,
        dir,
        store,
        seeded_record,
        now,
    }
}

/// `access unignore` as a process: it asks the live session at v5, removes the
/// project record from `$HOME/.config/agent-vm/ignores.json`, and never touches
/// `allowances.json`.
#[test]
fn unignore_cli_removes_session_ignore_and_home_project_record() {
    let UnignoreCliHome {
        _root,
        home,
        state,
        project,
        dir,
        store,
        seeded_record,
        now,
    } = unignore_cli_home(|now| session_line(SESSION_ID, now, true, false));
    let reply = serde_json::json!({
        "reply": "unignore",
        "v": 5,
        "result": {
            "result": "removed",
            "destination": "wire.example",
            "record_id": "cd".repeat(16),
            "removed_record_id": seeded_record,
            "generation": 2,
        }
    })
    .to_string();
    let fake = FakeSession::start(
        &dir,
        SESSION_ID,
        Replies {
            unignore: reply,
            ..replies(now, true, false, "", "")
        },
    );

    let out = run(
        &home,
        &state,
        &project,
        &["access", "unignore", "wire.example"],
    );
    let text = stdout(&out);
    let problems = stderr(&out);
    assert!(out.status.success(), "stdout: {text}\nstderr: {problems}");
    assert!(
        text.contains("unignored wire.example for session"),
        "{text}"
    );
    assert!(
        text.contains("removed project ignore wire.example"),
        "{text}"
    );
    assert_eq!(request_ops(&fake), ["list", "allowances", "unignore"]);
    let request = fake.request_at("unignore", 5);
    assert!(
        request.contains("\"destination\":\"wire.example\""),
        "{request}"
    );
    let after: serde_json::Value = serde_json::from_slice(&std::fs::read(&store).unwrap()).unwrap();
    assert_eq!(after["records"].as_array().unwrap().len(), 0, "{after}");
    assert!(!home.join(".config/agent-vm/allowances.json").exists());
}

#[derive(Clone, Copy, Debug)]
enum UnignoreCliReply {
    Ended,
    EndedUnclean,
    NoSocket,
    Empty,
    Older,
    BadRequest,
    Superseded,
    Ending,
    Declared,
    Project,
    NotIgnored,
}

impl UnignoreCliReply {
    fn session_line(self, now: i64) -> String {
        match self {
            Self::Ended => session_line(SESSION_ID, now, false, true),
            Self::EndedUnclean => session_line(SESSION_ID, now, true, false),
            Self::NoSocket => session_line(SESSION_ID, now, false, false),
            _ => session_line(SESSION_ID, now, true, false),
        }
    }

    fn reply(self, fixture: &UnignoreCliHome) -> Option<String> {
        Some(match self {
            Self::Ended | Self::EndedUnclean | Self::NoSocket => return None,
            Self::Empty => String::new(),
            Self::Older => {
                "{\"reply\":\"error\",\"v\":2,\"code\":\"unsupported-version\",\"supported\":[1,2]}"
                    .to_owned()
            }
            Self::BadRequest => "{\"reply\":\"error\",\"v\":5,\"code\":\"bad-request\"}".to_owned(),
            Self::Superseded => serde_json::json!({
                "reply": "unignore",
                "v": 5,
                "result": {
                    "result": "superseded",
                    "destination": "wire.example",
                    "record_id": "cd".repeat(16),
                    "generation": 3,
                }
            })
            .to_string(),
            Self::Ending => serde_json::json!({
                "reply": "unignore",
                "v": 5,
                "result": {"result": "ending", "destination": "wire.example"}
            })
            .to_string(),
            Self::Declared => serde_json::json!({
                "reply": "unignore",
                "v": 5,
                "result": {
                    "result": "declared",
                    "destination": "wire.example",
                    "tool": "agy",
                    "source": "built-in",
                }
            })
            .to_string(),
            Self::Project => serde_json::json!({
                "reply": "unignore",
                "v": 5,
                "result": {
                    "result": "project",
                    "destination": "wire.example",
                    "record_id": &fixture.seeded_record,
                }
            })
            .to_string(),
            Self::NotIgnored => serde_json::json!({
                "reply": "unignore",
                "v": 5,
                "result": {
                    "result": "not-ignored",
                    "destination": "wire.example",
                    "generation": 2,
                }
            })
            .to_string(),
        })
    }
}

#[test]
fn unignore_cli_removes_the_project_record_whatever_the_session_answers() {
    for (kind, expect_exit, expected) in [
        (UnignoreCliReply::Ended, 0, "has ended"),
        (
            UnignoreCliReply::EndedUnclean,
            1,
            "(ended (unclean)) cannot confirm",
        ),
        (
            UnignoreCliReply::NoSocket,
            1,
            "(running (no control socket)) cannot confirm",
        ),
        (UnignoreCliReply::Empty, 1, "may have been applied"),
        (UnignoreCliReply::Older, 1, "older agent-vm"),
        (UnignoreCliReply::BadRequest, 1, "newer or incompatible"),
        (UnignoreCliReply::Superseded, 1, "no longer current"),
        (UnignoreCliReply::Ending, 1, "is ending"),
        (UnignoreCliReply::Declared, 1, "declared by tool"),
        (UnignoreCliReply::Project, 0, "keeps it until relaunch"),
        (UnignoreCliReply::NotIgnored, 0, "is not ignored in session"),
    ] {
        let label = format!("{kind:?}");
        let fixture = unignore_cli_home(|now| kind.session_line(now));
        let fake = kind.reply(&fixture).map(|reply| {
            FakeSession::start(
                &fixture.dir,
                SESSION_ID,
                Replies {
                    unignore: reply,
                    ..replies(fixture.now, true, false, "", "")
                },
            )
        });
        let out = run(
            &fixture.home,
            &fixture.state,
            &fixture.project,
            &[
                "access",
                "unignore",
                "wire.example",
                "--session",
                SESSION_ID,
            ],
        );
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert_eq!(out.status.code(), Some(expect_exit), "{label}: {text}");
        let (expected_stream, other_stream) = if expect_exit == 0 {
            (stdout(&out), stderr(&out))
        } else {
            (stderr(&out), stdout(&out))
        };
        assert!(
            expected_stream.contains(expected),
            "{label}: expected {expected:?} on its stream: {text}"
        );
        assert!(
            !other_stream.contains(expected),
            "{label}: {expected:?} leaked to the wrong stream: {text}"
        );
        assert!(!text.contains("nothing changed"), "{label}: {text}");
        let records = store_records(&fixture.store);
        assert!(records.is_empty(), "{label}: {records:?}");
        assert!(
            !fixture
                .home
                .join(".config/agent-vm/allowances.json")
                .exists(),
            "{label}: allowances.json must not exist"
        );
        drop(fake);
    }
}

#[test]
fn unignore_project_cli_contacts_no_session() {
    for (args, expect_exit, keep) in [
        (
            vec!["access", "unignore", "wire.example", "--project"],
            0,
            false,
        ),
        (
            vec![
                "access",
                "unignore",
                "wire.example",
                "--project",
                "--session",
                "deadbeef",
            ],
            0,
            false,
        ),
        (
            vec![
                "access",
                "unignore",
                "wire.example",
                "--project",
                "--session",
                "nope",
            ],
            1,
            true,
        ),
    ] {
        let fixture = unignore_cli_home(|now| session_line(SESSION_ID, now, true, false));
        let fake = FakeSession::start(
            &fixture.dir,
            SESSION_ID,
            replies(fixture.now, true, false, "", ""),
        );
        let out = run(&fixture.home, &fixture.state, &fixture.project, &args);
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert_eq!(out.status.code(), Some(expect_exit), "{args:?}: {text}");
        assert!(
            fake.requests().is_empty(),
            "{args:?}: session was contacted: {:?}",
            fake.requests()
        );
        let records = store_records(&fixture.store);
        assert_eq!(records.len(), usize::from(keep), "{args:?}: {records:?}");
    }
}

#[test]
fn unignore_cli_attempts_the_project_record_when_the_sessions_directory_is_unusable() {
    use std::os::unix::fs::PermissionsExt as _;
    type Case<'a> = (&'a [&'a str], i32, bool, &'a [&'a str], &'a [&'a str]);
    let cases: [Case<'_>; 5] = [
        (
            &["access", "unignore", "wire.example"],
            1,
            false,
            &[
                "has mode 0755, not 0700",
                "no session was changed",
                "removed project ignore",
            ],
            &[],
        ),
        (
            &[
                "access",
                "unignore",
                "wire.example",
                "--session",
                SESSION_ID,
            ],
            1,
            false,
            &[
                "has mode 0755, not 0700",
                "no session was changed",
                "removed project ignore",
            ],
            &[],
        ),
        (
            &["access", "unignore", "wire.example", "--session-only"],
            1,
            true,
            &["has mode 0755, not 0700", "no session was changed"],
            &["removed project ignore"],
        ),
        (
            &["access", "unignore", "wire.example", "--project"],
            0,
            false,
            &["removed project ignore"],
            &["0755", "could not check"],
        ),
        (
            &["access", "unignore", "http://bad"],
            1,
            true,
            &["takes a hostname"],
            &["0755", "could not check"],
        ),
    ];
    for (args, expect_exit, keep, expected, forbidden) in cases {
        let fixture = unignore_cli_home(|now| session_line(SESSION_ID, now, true, false));
        std::fs::set_permissions(&fixture.dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = run(&fixture.home, &fixture.state, &fixture.project, args);
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert_eq!(out.status.code(), Some(expect_exit), "{args:?}: {text}");
        for expected in expected {
            assert!(
                text.contains(expected),
                "{args:?}: missing {expected:?}: {text}"
            );
        }
        for forbidden in forbidden {
            assert!(
                !text.contains(forbidden),
                "{args:?}: found {forbidden:?}: {text}"
            );
        }
        assert!(
            !text.contains("no active session was found"),
            "{args:?}: {text}"
        );
        let records = store_records(&fixture.store);
        assert_eq!(records.len(), usize::from(keep), "{args:?}: {records:?}");
    }
}

#[test]
fn unignore_cli_relative_state_dir_reports_reason_and_removes_the_project_record() {
    let fixture = unignore_cli_home(|now| session_line(SESSION_ID, now, true, false));
    let out = Command::new(agent_vm())
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", &fixture.home)
        .env("AGENT_VM_STATE_DIR", "relative/state")
        .env("MSB_PATH", fixture.home.join("no-such-msb"))
        .current_dir(&fixture.project)
        .args(["access", "unignore", "wire.example"])
        .output()
        .expect("running agent-vm");
    let text = format!("{}{}", stdout(&out), stderr(&out));
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        stderr(&out).contains("AGENT_VM_STATE_DIR is not an absolute path"),
        "{text}"
    );
    assert!(!text.contains("nothing changed"), "{text}");
    assert!(
        store_records(&fixture.store).is_empty(),
        "the project record must be removed: {}",
        stdout(&out)
    );
    assert!(
        !fixture
            .home
            .join(".config/agent-vm/allowances.json")
            .exists()
    );
}
