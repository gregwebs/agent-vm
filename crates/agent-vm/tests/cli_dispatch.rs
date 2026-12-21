//! #879 binary outcome and observation tests: config-free built-ins execute with
//! zero bootstrap loads and zero Tokio runtimes, configured routes load once,
//! and the debug-only record seams prove real work ran.
#![cfg(debug_assertions)]

#[path = "support/fake_msb.rs"]
mod fake_msb;
#[path = "support/mod.rs"]
mod support;

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(30);

fn agent_vm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-vm"))
}

struct Harness {
    _root: tempfile::TempDir,
    home: PathBuf,
    state: PathBuf,
    project: PathBuf,
    loads: PathBuf,
    runtime: PathBuf,
    fake_msb: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let root = tempfile::tempdir_in(support::workspace_tmpdir()).unwrap();
        let base = root.path().canonicalize().unwrap();
        let home = base.join("home");
        let state = base.join("state");
        let project = base.join("project");
        let bin = base.join("bin");
        std::fs::create_dir_all(home.join(".config/agent-vm")).unwrap();
        std::fs::set_permissions(
            home.join(".config/agent-vm"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let fake_msb = fake_msb::write(&bin);
        let loads = base.join("loads.log");
        let runtime = base.join("runtime.log");
        Self {
            _root: root,
            home,
            state,
            project,
            loads,
            runtime,
            fake_msb,
        }
    }

    fn project_config(&self) -> PathBuf {
        support::project_config_path(&self.home, &self.project)
    }

    fn write_config(&self, path: &Path, body: &str) {
        let dir = path.parent().unwrap();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(path, body).unwrap();
    }

    fn write_user_config(&self, body: &str) {
        self.write_config(&self.home.join(".config/agent-vm/config.toml"), body);
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(agent_vm_bin());
        cmd.args(args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &self.home)
            .env("AGENT_VM_STATE_DIR", &self.state)
            .env("MSB_PATH", &self.fake_msb)
            .env("AGENT_VM_TEST_CONFIG_LOAD_RECORD", &self.loads)
            .env("AGENT_VM_TEST_RUNTIME_RECORD", &self.runtime)
            .current_dir(&self.project);
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        support::run_with_timeout(self.command(args), TIMEOUT)
    }

    fn load_lines(&self) -> Vec<String> {
        std::fs::read_to_string(&self.loads)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn runtime_lines(&self) -> Vec<String> {
        std::fs::read_to_string(&self.runtime)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn assert_no_load_or_runtime(&self, route: &str) {
        let loads = self.load_lines();
        let bootstrap: Vec<_> = loads
            .iter()
            .filter(|line| *line == "load" || *line == "load_for_dispatch")
            .collect();
        assert!(bootstrap.is_empty(), "{route} loaded config: {loads:?}");
        assert!(
            self.runtime_lines().is_empty(),
            "{route} constructed a runtime: {:?}",
            self.runtime_lines()
        );
    }
}

#[test]
fn intercept_hook_api_github_uses_offline_blocking_transport_with_zero_load_and_runtime() {
    let h = Harness::new();
    h.write_user_config("not valid [[[");
    let state_dir = h.home.join("hook-state/project");
    std::fs::create_dir_all(&state_dir).unwrap();
    let secrets = h.home.join("hook-state/project.secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::write(secrets.join("gh"), "  REAL-TOKEN-879\n").unwrap();
    let response = h.home.join("stub-response.http");
    std::fs::write(
        &response,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: secret=1\r\n\r\n{\"marker\":\"forwarded-879\"}",
    )
    .unwrap();
    let recorded = h.home.join("stub-request.txt");
    let state_str = state_dir.to_string_lossy().into_owned();
    let response_str = response.to_string_lossy().into_owned();
    let recorded_str = recorded.to_string_lossy().into_owned();
    let mut cmd = h.command(&[
        "_intercept-hook",
        "--state-dir",
        &state_str,
        "--allowed-repo",
        "o/r",
    ]);
    cmd.env("MSB_INTERCEPT_SNI", "api.github.com")
        .env("AGENT_VM_TEST_HOOK_RESPONSE", &response_str)
        .env("AGENT_VM_TEST_HOOK_REQUEST", &recorded_str)
        .env(
            "AGENT_VM_TEST_HOOK_EXPECT_AUTHORIZATION",
            "token REAL-TOKEN-879",
        );
    let request = "GET /repos/o/r?access_token=SYNTHETIC-QUERY-SECRET-879 HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token msb-gh-placeholder-v2\r\n\r\n";
    let out = support::run_with_input(cmd, Some(request), TIMEOUT);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("HTTP/1.1 200 OK"), "{stdout}");
    assert!(stdout.contains("forwarded-879"), "{stdout}");
    assert!(!stdout.contains("Set-Cookie"), "{stdout}");
    let recorded_text = std::fs::read_to_string(&recorded).unwrap();
    assert!(
        recorded_text.contains("upstream api.github.com"),
        "{recorded_text}"
    );
    assert!(
        !recorded_text.contains("url "),
        "the recorder wrote request URL data: {recorded_text}"
    );
    assert!(
        !recorded_text.contains("access_token")
            && !recorded_text.contains("SYNTHETIC-QUERY-SECRET-879")
            && !recorded_text.contains("/repos/o/r"),
        "the recorder leaked the request target or query: {recorded_text}"
    );
    assert!(
        recorded_text.contains("authorization_present true"),
        "{recorded_text}"
    );
    assert!(
        recorded_text.contains("authorization_matches_fixture true"),
        "{recorded_text}"
    );
    assert!(recorded_text.contains("body_bytes 0"), "{recorded_text}");
    assert!(
        !recorded_text.contains("REAL-TOKEN-879"),
        "the recorder leaked the credential: {recorded_text}"
    );
    assert!(
        !recorded_text.contains("msb-gh-placeholder"),
        "the recorder wrote a request header value: {recorded_text}"
    );
    assert_eq!(
        std::fs::metadata(&recorded).unwrap().permissions().mode() & 0o777,
        0o600,
        "the record is private"
    );
    h.assert_no_load_or_runtime("_intercept-hook");
}

#[test]
fn intercept_hook_rejects_oversized_upstream_response_with_502() {
    // Mirrors MAX_UPSTREAM_RESPONSE_BYTES in crates/agent-vm/src/intercept_hook.rs.
    const MAX_UPSTREAM_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

    let h = Harness::new();
    h.write_user_config("not valid [[[");
    let state_dir = h.home.join("hook-state/project");
    std::fs::create_dir_all(&state_dir).unwrap();
    let secrets = h.home.join("hook-state/project.secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::write(secrets.join("gh"), "  REAL-TOKEN-806\n").unwrap();
    let response = h.home.join("stub-response.http");
    let mut stub = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        MAX_UPSTREAM_RESPONSE_BYTES + 1
    )
    .into_bytes();
    stub.resize(stub.len() + MAX_UPSTREAM_RESPONSE_BYTES + 1, b'x');
    std::fs::write(&response, &stub).unwrap();
    let state_str = state_dir.to_string_lossy().into_owned();
    let response_str = response.to_string_lossy().into_owned();
    let mut cmd = h.command(&[
        "_intercept-hook",
        "--state-dir",
        &state_str,
        "--allowed-repo",
        "o/r",
    ]);
    cmd.env("MSB_INTERCEPT_SNI", "api.github.com")
        .env("AGENT_VM_TEST_HOOK_RESPONSE", &response_str);
    let request = "GET /repos/o/r HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token msb-gh-placeholder-v2\r\n\r\n";
    let out = support::run_with_input(cmd, Some(request), TIMEOUT);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("HTTP/1.1 502"), "{stdout}");
    assert!(
        !stdout.contains("HTTP/1.1 200"),
        "the oversized upstream response must not be forwarded: {stdout}"
    );
    assert!(
        stdout.len() < MAX_UPSTREAM_RESPONSE_BYTES,
        "the oversized body must not reach stdout: {} bytes",
        stdout.len()
    );
    h.assert_no_load_or_runtime("_intercept-hook oversized response");
}

#[test]
fn intercept_hook_unsupported_socks_proxy_is_a_normal_hook_failure() {
    let h = Harness::new();
    h.write_user_config("not valid [[[");
    let state_dir = h.home.join("hook-state/project");
    std::fs::create_dir_all(&state_dir).unwrap();
    let state_str = state_dir.to_string_lossy().into_owned();
    let mut cmd = h.command(&[
        "_intercept-hook",
        "--state-dir",
        &state_str,
        "--allowed-repo",
        "o/r",
    ]);
    cmd.env("MSB_INTERCEPT_SNI", "api.github.com")
        .env("HTTPS_PROXY", "socks5h://127.0.0.1:9");
    let request = "GET /repos/o/r HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token msb-gh-placeholder-v2\r\n\r\n";
    let out = support::run_with_input(cmd, Some(request), TIMEOUT);
    assert!(
        out.status.success(),
        "a SOCKS setting is a normal hook failure, not a panic: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("HTTP/1.1 502"), "{stdout}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("panic"), "{stderr}");
    assert!(!stderr.contains("Enable feature socks-proxy"), "{stderr}");
    h.assert_no_load_or_runtime("_intercept-hook SOCKS");
}

#[test]
fn intercept_hook_recorder_replaces_an_existing_loose_mode_file() {
    let h = Harness::new();
    h.write_user_config("not valid [[[");
    let state_dir = h.home.join("hook-state/project");
    std::fs::create_dir_all(&state_dir).unwrap();
    let secrets = h.home.join("hook-state/project.secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::write(secrets.join("gh"), "  REAL-TOKEN-879\n").unwrap();
    let response = h.home.join("stub-response.http");
    std::fs::write(&response, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
    let recorded = h.home.join("existing-record.txt");
    std::fs::write(&recorded, "stale loose content\n").unwrap();
    std::fs::set_permissions(&recorded, std::fs::Permissions::from_mode(0o644)).unwrap();
    let state_str = state_dir.to_string_lossy().into_owned();
    let response_str = response.to_string_lossy().into_owned();
    let recorded_str = recorded.to_string_lossy().into_owned();
    let mut cmd = h.command(&[
        "_intercept-hook",
        "--state-dir",
        &state_str,
        "--allowed-repo",
        "o/r",
    ]);
    cmd.env("MSB_INTERCEPT_SNI", "api.github.com")
        .env("AGENT_VM_TEST_HOOK_RESPONSE", &response_str)
        .env("AGENT_VM_TEST_HOOK_REQUEST", &recorded_str);
    let request = "GET /repos/o/r?access_token=SYNTHETIC-QUERY-SECRET-879 HTTP/1.1\r\nHost: api.github.com\r\nAuthorization: token msb-gh-placeholder-v2\r\n\r\n";
    let out = support::run_with_input(cmd, Some(request), TIMEOUT);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let metadata = std::fs::metadata(&recorded).unwrap();
    assert!(metadata.file_type().is_file());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    let recorded_text = std::fs::read_to_string(&recorded).unwrap();
    assert!(!recorded_text.contains("stale loose content"));
    assert!(recorded_text.contains("upstream api.github.com"));
    assert!(!recorded_text.contains("access_token"));
    assert!(!recorded_text.contains("SYNTHETIC-QUERY-SECRET-879"));
    assert!(!recorded_text.contains("REAL-TOKEN-879"));
    h.assert_no_load_or_runtime("_intercept-hook loose recorder");
}

#[test]
fn intercept_hook_smart_host_denies_traversal_with_zero_load_and_runtime() {
    let h = Harness::new();
    h.write_user_config("not valid [[[");
    let mut cmd = h.command(&[
        "_intercept-hook",
        "--state-dir",
        "/tmp",
        "--allowed-repo",
        "o/r",
    ]);
    cmd.env("MSB_INTERCEPT_SNI", "github.com");
    let request = "GET /repos/../o/r/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: github.com\r\nAuthorization: token x\r\n\r\n";
    let out = support::run_with_input(cmd, Some(request), TIMEOUT);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("HTTP/1.1 403"), "{stdout}");
    assert!(stdout.contains("traversal rejected"), "{stdout}");
    h.assert_no_load_or_runtime("_intercept-hook smart host");
}

#[test]
fn config_free_builtins_execute_real_outcomes_with_zero_records() {
    let h = Harness::new();
    h.write_user_config("not valid [[[");

    let out = h.run(&["tools", "print"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("[[tools]]"));
    h.assert_no_load_or_runtime("tools print");
    assert!(!h.state.exists(), "tools print creates no state root");

    let out = h.run(&["image", "pins"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    h.assert_no_load_or_runtime("image pins");
    assert!(!h.state.exists(), "image pins creates no state root");

    let project_config = h.project_config();
    h.write_config(
        &project_config,
        "[[tools]]\nname = \"t\"\ncommand = \"true\"\n",
    );
    let out = h.run(&["config", "rm"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!project_config.exists(), "config rm removed the file");
    h.assert_no_load_or_runtime("config rm");

    let out = h.run(&["config", "diff"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    h.assert_no_load_or_runtime("config diff");

    let out = h.run(&["config", "repos", "show"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    h.assert_no_load_or_runtime("config repos show");
    assert!(!h.state.exists(), "config repos creates no state root");

    // clipboard records a marker through put/get and creates no runtime.
    let out = h.run(&["clipboard", "put", "clipboard-marker-879"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = h.run(&["clipboard", "get"]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout), "clipboard-marker-879");
    h.assert_no_load_or_runtime("clipboard");

    // secret ls reaches the recording keychain without a runtime or load.
    let secret_record = h.home.join("secret-record.txt");
    let mut cmd = h.command(&["secret", "ls"]);
    cmd.env("AGENT_VM_TEST_SECRET_RECORD", &secret_record);
    let out = support::run_with_timeout(cmd, TIMEOUT);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    h.assert_no_load_or_runtime("secret ls");

    // _notify-click writes its .command script and opens through the stub.
    let opener = h.home.join("open-stub");
    std::fs::write(&opener, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&opener, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = h.command(&[
        "_notify-click",
        "--session",
        "3f9a12c4",
        "--project",
        &h.project.to_string_lossy(),
        "--state-dir",
        &h.state.to_string_lossy(),
    ]);
    cmd.env("AGENT_VM_TEST_OPEN", &opener);
    let out = support::run_with_timeout(cmd, TIMEOUT);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let click_dir = h.home.join(".cache/agent-vm/notify-click");
    let scripts: Vec<_> = std::fs::read_dir(click_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".command"))
        .collect();
    assert_eq!(scripts.len(), 1, "one click script: {scripts:?}");
    h.assert_no_load_or_runtime("_notify-click");
}

#[test]
fn doctor_reset_moves_db_and_never_loads_or_starts_a_runtime() {
    let h = Harness::new();
    h.write_user_config("not valid [[[");
    let db_dir = h.state.join("msb-home/db");
    std::fs::create_dir_all(&db_dir).unwrap();
    std::fs::write(db_dir.join("msb.db"), b"db").unwrap();
    let out = h.run(&["doctor", "--reset-msb-db"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Moved microsandbox db aside"));
    assert!(!db_dir.exists());
    h.assert_no_load_or_runtime("doctor --reset-msb-db");
}

const SESSION_ID: &str = "0a1b2c3d";
const REFUSAL_ID: &str = "aaaaaaa1";
const DESTINATION: &str = "tcp://[203.0.113.10/32]:443";
const RECORDED_MS: i64 = 1_760_000_000_000;

fn sessions_dir(h: &Harness) -> PathBuf {
    use sha2::{Digest as _, Sha256};
    let hash: String = Sha256::digest(h.project.as_os_str().as_encoded_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let dir = h.state.join(format!("{}.sessions", &hash[..12]));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn session_snapshot_json(now: i64) -> serde_json::Value {
    serde_json::json!({
        "info": {"id": SESSION_ID, "pid": 1, "started_ms": now - 1000, "socket": true},
        "rev": 1,
        "ended_ms": null,
        "heartbeat_ms": null,
        "suppressed": 0,
        "lost": 0,
        "gap": false,
        "entries": [{
            "id": REFUSAL_ID,
            "key": {
                "kind": "network_denial",
                "destination": {"variant": "address", "protocol": "tcp", "ip": "203.0.113.10", "port": 443}
            },
            "layer": "tenant",
            "last_site": "tcp-syn",
            "last_ip": null,
            "name": null,
            "last_revision": 1,
            "count": 1,
            "first_ms": now - 1000,
            "last_ms": now - 1000
        }]
    })
}

#[derive(Default)]
struct FakeReplies {
    list: String,
    allowances: String,
    egress: String,
    ignores: String,
    grant: String,
    revoke: String,
}

struct FakeSession {
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl FakeSession {
    fn start(dir: &Path, replies: FakeReplies) -> Self {
        let path = dir.join(format!("{SESSION_ID}.sock"));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut line = String::new();
                        let _ = reader.read_line(&mut line);
                        recorded.lock().unwrap().push(line.trim_end().to_owned());
                        let value: serde_json::Value =
                            serde_json::from_str(&line).unwrap_or(serde_json::Value::Null);
                        let op = value.get("op").and_then(|v| v.as_str()).unwrap_or("");
                        let reply = match op {
                            "list" => &replies.list,
                            "allowances" => &replies.allowances,
                            "egress" => &replies.egress,
                            "ignores" => &replies.ignores,
                            "grant" => &replies.grant,
                            "revoke" => &replies.revoke,
                            _ => "",
                        };
                        if !reply.is_empty() {
                            let _ = writeln!(stream, "{reply}");
                            let _ = stream.flush();
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    fn requested(&self, op: &str) -> bool {
        let needle = format!("\"op\":\"{op}\"");
        self.requests().iter().any(|line| line.contains(&needle))
    }
}

impl Drop for FakeSession {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn live_replies(now: i64) -> FakeReplies {
    FakeReplies {
        list: serde_json::json!({
            "reply": "session", "v": 1, "session": session_snapshot_json(now)
        })
        .to_string(),
        allowances: serde_json::json!({
            "reply": "allowances",
            "v": 2,
            "allowances": {
                "session": [],
                "project": [{
                    "destination": DESTINATION,
                    "granted_ms": RECORDED_MS,
                    "revision": 2,
                    "not_recorded_error": null
                }]
            }
        })
        .to_string(),
        egress: serde_json::json!({
            "reply": "egress",
            "v": 3,
            "egress": {
                "policy_revision": 2,
                "rows": [{
                    "destination": {"kind": "hostname", "name": "x.example"},
                    "ports": {"kind": "tls", "ports": [443]},
                    "via": null,
                    "source": "allow-egress",
                    "status": {"kind": "applied"}
                }],
                "dns": {"kind": "denied"},
                "narrowing": {"credential_rules": false, "github_repos": []}
            }
        })
        .to_string(),
        ignores: serde_json::json!({
            "reply": "ignores",
            "v": 5,
            "page": {
                "session": SESSION_ID,
                "generation": 0,
                "capabilities": [],
                "rows": [{
                    "name": "x.example",
                    "sources": [{"kind": "tool", "label": "agy", "clipped": false}]
                }],
                "more": false
            }
        })
        .to_string(),
        grant: serde_json::json!({
            "reply": "grant",
            "v": 2,
            "result": {"Applied": {
                "destination": DESTINATION,
                "revision": 2,
                "recorded_ms": RECORDED_MS
            }}
        })
        .to_string(),
        revoke: serde_json::json!({
            "reply": "revoke",
            "v": 2,
            "result": {"Revoked": {
                "destination": DESTINATION,
                "scope": "Session",
                "revision": 3,
                "still_effective": false
            }}
        })
        .to_string(),
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

#[test]
fn access_live_session_uses_sync_socket_with_zero_records_and_no_state_creation_on_read() {
    let h = Harness::new();
    h.write_user_config("not valid [[[");
    let dir = sessions_dir(&h);
    let fake = FakeSession::start(&dir, live_replies(now_ms()));
    let out = h.run(&["access"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(REFUSAL_ID), "{stdout}");
    assert!(
        stdout.contains("applied project allowance tcp://[203.0.113.10/32]:443"),
        "the live allowances reply is used: {stdout}"
    );
    assert!(fake.requested("list"));
    assert!(fake.requested("allowances"));
    drop(fake);
    assert!(std::fs::symlink_metadata(&dir).is_ok());
    h.assert_no_load_or_runtime("access");
}

#[test]
fn access_live_operations_use_the_sync_socket_with_zero_records() {
    let h = Harness::new();
    h.write_user_config("not valid [[[");
    let dir = sessions_dir(&h);
    let fake = FakeSession::start(&dir, live_replies(now_ms()));

    let out = h.run(&["access", "allow", REFUSAL_ID, "--session", SESSION_ID]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(&format!("allowed {DESTINATION}")),
        "{stdout}"
    );
    assert!(stdout.contains("policy revision 2"), "{stdout}");
    assert!(
        fake.requests()
            .iter()
            .any(|line| line.contains("\"op\":\"grant\"")
                && line.contains("\"scope\":\"session\"")),
        "grant request sent: {:?}",
        fake.requests()
    );
    h.assert_no_load_or_runtime("access allow");

    let out = h.run(&["access", "egress", "--session", SESSION_ID]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("x.example"), "{stdout}");
    assert!(stdout.contains("policy rev 2"), "{stdout}");
    assert!(fake.requested("egress"));
    h.assert_no_load_or_runtime("access egress");

    let before_ignores = fake.requests().len();
    let out = h.run(&["access", "ignores", "--session", SESSION_ID]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("x.example"), "{stdout}");
    assert!(stdout.contains("adopted"), "{stdout}");
    assert!(stdout.contains("moot: TLS port 443"), "{stdout}");
    let ignores_requests = fake.requests()[before_ignores..].to_vec();
    assert!(
        ignores_requests
            .iter()
            .any(|line| line.contains("\"op\":\"ignores\""))
    );
    assert!(
        ignores_requests
            .iter()
            .any(|line| line.contains("\"op\":\"egress\"") && line.contains("\"v\":3")),
        "ignore coverage used the v3 egress reply: {ignores_requests:?}"
    );
    assert!(
        !ignores_requests
            .iter()
            .any(|line| line.contains("\"op\":\"allowances\"")),
        "strict ignores discovery asks no v2 allowances: {ignores_requests:?}"
    );
    h.assert_no_load_or_runtime("access ignores");

    let out = h.run(&[
        "access",
        "revoke",
        DESTINATION,
        "--session",
        SESSION_ID,
        "--session-only",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(&format!("revoked {DESTINATION}")),
        "{stdout}"
    );
    assert!(stdout.contains("policy revision 3"), "{stdout}");
    assert!(fake.requested("revoke"));
    h.assert_no_load_or_runtime("access revoke");
    drop(fake);
    assert!(std::fs::symlink_metadata(&dir).is_ok());
}

#[test]
fn config_approve_runs_config_free_with_no_records_or_state() {
    let h = Harness::new();
    let source = h.project.join("pinned.toml");
    let bytes = b"# pinned source\n";
    std::fs::write(&source, bytes).unwrap();
    let project_config = h.project_config();
    h.write_config(
        &project_config,
        "[[sources]]\nname = \"repo\"\npath = \"./pinned.toml\"\n",
    );
    use sha2::{Digest as _, Sha256};
    let digest: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let expect = format!("repo=sha256:{digest}");
    let out = h.run(&["config", "approve", "--expect", &expect]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        stdout.contains("approved repo") || stderr.contains("==> approved repo "),
        "approval receipt: stdout={stdout} stderr={stderr}"
    );
    let manifest = std::fs::read_to_string(project_config.parent().unwrap().join("pins.json"))
        .expect("pins manifest");
    assert!(manifest.contains(&digest), "{manifest}");
    assert!(
        h.load_lines().is_empty(),
        "config approve bootstrap-loaded config: {:?}",
        h.load_lines()
    );
    assert!(h.runtime_lines().is_empty());
    assert!(!h.state.exists(), "config approve created a state root");
}

#[test]
fn doctor_config_show_help_and_unknown_verb_load_exactly_once() {
    let h = Harness::new();
    let project_config = h.project_config();
    h.write_config(
        &project_config,
        "[[tools]]\nname = \"solo\"\ncommand = \"true\"\n",
    );

    let out = h.run(&["doctor"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(h.load_lines(), vec!["load_for_dispatch"]);
    assert!(h.runtime_lines().is_empty());

    std::fs::remove_file(&h.loads).unwrap();
    let out = h.run(&["config", "show"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(h.load_lines(), vec!["load_for_dispatch"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("project config:"));
    assert!(h.runtime_lines().is_empty());

    std::fs::remove_file(&h.loads).unwrap();
    let out = h.run(&["--help"]);
    assert!(out.status.success());
    assert_eq!(h.load_lines(), vec!["load_for_dispatch"]);
    assert_eq!(out.status.code(), Some(0));

    h.write_user_config("not valid [[[");
    std::fs::remove_file(&h.loads).unwrap();
    let out = h.run(&["doctro"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("similar subcommand exists: 'doctor'"));
    assert_eq!(h.load_lines(), vec!["load_for_dispatch"]);
}

#[test]
fn config_show_broken_config_writes_header_then_error_with_one_load() {
    let h = Harness::new();
    let project_config = h.project_config();
    h.write_config(&project_config, "not valid [[[");
    let out = h.run(&["config", "show"]);
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("project config:"), "{stdout}");
    assert!(stdout.contains("(found)"), "{stdout}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("error:"));
    assert_eq!(h.load_lines(), vec!["load_for_dispatch"]);
    assert!(h.runtime_lines().is_empty());
}

#[test]
fn msb_passthrough_keeps_its_db_guard_runtime_positive_control() {
    let h = Harness::new();
    let out = h.run(&["msb", "--version"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("msb 0.7.13"));
    assert!(h.load_lines().is_empty(), "msb loads no config");
    assert!(h.runtime_lines().is_empty(), "no DB: no guard runtime");

    let db_dir = h.state.join("msb-home/db");
    std::fs::create_dir_all(&db_dir).unwrap();
    std::fs::write(db_dir.join("msb.db"), b"not a sqlite db").unwrap();
    let out = h.run(&["msb", "--version"]);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        h.runtime_lines()
            .iter()
            .any(|line| line.starts_with("current_thread:")),
        "the DB guard's runtime is observed: {:?}",
        h.runtime_lines()
    );
    assert!(h.load_lines().is_empty());
}

#[test]
fn config_edit_runs_its_validation_read_with_zero_bootstrap_loads() {
    let h = Harness::new();
    let project_config = h.project_config();
    h.write_config(
        &project_config,
        "[[tools]]\nname = \"t\"\ncommand = \"true\"\n",
    );
    let mut cmd = h.command(&["config", "edit"]);
    cmd.env("EDITOR", "true").env_remove("VISUAL");
    let out = support::run_with_timeout(cmd, TIMEOUT);
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let lines = h.load_lines();
    assert!(
        !lines
            .iter()
            .any(|line| line == "load" || line == "load_for_dispatch"),
        "config edit must not bootstrap-load: {lines:?}"
    );
    assert!(
        lines.iter().any(|line| line == "load_expecting"),
        "config edit ran its revision-bound validation read: {lines:?}"
    );
    assert!(h.runtime_lines().is_empty());
}
