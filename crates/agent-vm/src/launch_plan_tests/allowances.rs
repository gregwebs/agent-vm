use std::path::{Path, PathBuf};

use super::authority_snapshot;
use super::harness::*;

fn allowance_digest(path: &Path) -> String {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::ffi::OsStrExt as _;
    Sha256::digest(path.as_os_str().as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn allowance_record(project: &Path, destination: &str) -> String {
    format!(
        r#"{{"project":"{}","path":"{}","destination":"{}","recorded_ms":1762680120000}}"#,
        allowance_digest(project),
        project.display(),
        destination
    )
}

fn allowance_file(records: &[String]) -> String {
    format!(r#"{{"v":1,"records":[{}]}}"#, records.join(","))
}

fn seed_allowances(h: &PlanHarness, bytes: &str) -> PathBuf {
    let dir = authority_snapshot::empty_authority_dir(&h.home_root);
    let file = dir.join("allowances.json");
    std::fs::write(&file, bytes).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    file
}

fn applied_rules(config: &serde_json::Value) -> Vec<serde_json::Value> {
    config["network"]["policy"]["rules"]
        .as_array()
        .expect("the policy has a rule list")
        .clone()
}

fn warnings_mentioning(notices: &str, needle: &str) -> Vec<String> {
    notices
        .lines()
        .filter(|line| line.starts_with("warning: ") && line.contains(needle))
        .map(str::to_owned)
        .collect()
}

fn allowance_warnings(notices: &str) -> Vec<String> {
    warnings_mentioning(notices, "allowances.json")
}

fn allowance_facts(directory: &Path) -> authority_snapshot::Snapshot {
    use std::ffi::OsString;
    let mut facts = authority_snapshot::take(directory);
    let directory = facts.remove(&OsString::new()).unwrap_or_default();
    let identity = directory
        .split_once(" size=")
        .map_or(directory.clone(), |(head, _)| head.to_owned());
    facts.remove(&OsString::from("image-pins.json"));
    facts.remove(&OsString::from("image-pins.lock"));
    facts.insert(OsString::new(), identity);
    facts
}

#[tokio::test]
async fn project_allowance_reaches_the_sandbox_config() {
    let h = PlanHarness::new();
    seed_allowances(
        &h,
        &allowance_file(&[allowance_record(
            &h.project_root,
            "tcp://[203.0.113.10/32]:443",
        )]),
    );
    let planned = h.launch("shell", &[]).await.expect_planned();
    let notices = planned.notices_text();
    assert!(
        applied_rules(&planned.config_json)
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"
                && rule["ports"] == serde_json::json!([{"start": 443, "end": 443}])),
        "{notices}"
    );
    assert!(
        notices.contains(
            "==> Egress policy: allowing tcp://[203.0.113.10/32]:443 (project allowance)"
        ),
        "{notices}"
    );
    assert!(
        notices.contains("project allowance(s) from \""),
        "the header names the file: {notices}"
    );
    assert!(allowance_warnings(&notices).is_empty(), "{notices}");
}

#[tokio::test]
async fn project_allowance_is_not_inherited_by_another_moved_or_copied_project() {
    let h = PlanHarness::new();
    seed_allowances(
        &h,
        &allowance_file(&[allowance_record(
            &h.project_root,
            "tcp://[203.0.113.10/32]:443",
        )]),
    );
    let scratch = project_tempdir();
    let sibling = scratch.path().join("sibling");
    let moved = scratch.path().join("moved");
    let copied = scratch.path().join("copied");
    std::fs::create_dir(&sibling).unwrap();
    std::fs::rename(&h.project_root, &moved).unwrap();
    std::fs::create_dir_all(&h.project_root).unwrap();
    std::fs::create_dir_all(&copied).unwrap();
    for project in [&sibling, &moved, &copied] {
        let planned = h
            .launch_in(project, "shell", &[], &[])
            .await
            .expect_planned();
        let notices = planned.notices_text();
        assert!(
            !applied_rules(&planned.config_json)
                .iter()
                .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
            "{}: the record followed the project: {notices}",
            project.display()
        );
        assert!(allowance_warnings(&notices).is_empty(), "{notices}");
    }
}

#[tokio::test]
async fn project_allowance_degraded_store_warns_once_and_reaches_build() {
    use std::os::unix::fs::PermissionsExt as _;
    const CONFIGURED: &str = "198.51.100.0/24";
    fn good(h: &PlanHarness) -> String {
        allowance_record(&h.project_root, "tcp://[203.0.113.10/32]:443")
    }
    fn oversized(h: &PlanHarness) -> String {
        let mut body = allowance_file(&[good(h)]);
        body.push_str(&" ".repeat(1024 * 1024 + 1 - body.len()));
        body
    }
    type Seed = Box<dyn Fn(&PlanHarness) -> PathBuf>;
    let cases: Vec<(&str, Seed)> = vec![
        (
            "undecodable",
            Box::new(move |h| seed_allowances(h, "this is not json")),
        ),
        (
            "unknown field",
            Box::new(move |h| {
                seed_allowances(
                    h,
                    &format!(r#"{{"v":1,"records":[{}],"extra":1}}"#, good(h)),
                )
            }),
        ),
        (
            "group-writable",
            Box::new(move |h| {
                let file = seed_allowances(h, &allowance_file(&[good(h)]));
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
                file
            }),
        ),
        (
            "symlink",
            Box::new(move |h| {
                let dir = authority_snapshot::empty_authority_dir(&h.home_root);
                let target = h.home_root.join("elsewhere.json");
                std::fs::write(&target, allowance_file(&[good(h)])).unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
                let file = dir.join("allowances.json");
                std::os::unix::fs::symlink(&target, &file).unwrap();
                file
            }),
        ),
        (
            "newer version",
            Box::new(move |h| {
                seed_allowances(
                    h,
                    &format!(r#"{{"v":2,"records":[{}],"extra":1}}"#, good(h)),
                )
            }),
        ),
        (
            "older version",
            Box::new(move |h| seed_allowances(h, &format!(r#"{{"v":0,"records":[{}]}}"#, good(h)))),
        ),
        (
            "over one MiB",
            Box::new(move |h| seed_allowances(h, &oversized(h))),
        ),
        (
            "directory at the name",
            Box::new(move |h| {
                let dir = authority_snapshot::empty_authority_dir(&h.home_root);
                let file = dir.join("allowances.json");
                std::fs::create_dir(&file).unwrap();
                file
            }),
        ),
        ("empty file", Box::new(move |h| seed_allowances(h, ""))),
        (
            "wrong digest",
            Box::new(move |h| {
                seed_allowances(
                    h,
                    &allowance_file(&[format!(
                        r#"{{"project":"{}","path":"{}","destination":"tcp://[203.0.113.10/32]:443","recorded_ms":1}}"#,
                        allowance_digest(Path::new("/some/other/project")),
                        h.project_root.display()
                    )]),
                )
            }),
        ),
        (
            "duplicate key",
            Box::new(move |h| {
                let record = good(h);
                seed_allowances(h, &allowance_file(&[record.clone(), record]))
            }),
        ),
        (
            "fifo at the name",
            Box::new(move |h| {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt as _;
                let dir = authority_snapshot::empty_authority_dir(&h.home_root);
                let file = dir.join("allowances.json");
                let path = CString::new(file.as_os_str().as_bytes()).unwrap();
                assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
                file
            }),
        ),
        (
            "group-writable directory",
            Box::new(move |h| {
                let file = seed_allowances(h, &allowance_file(&[good(h)]));
                std::fs::set_permissions(
                    file.parent().unwrap(),
                    std::fs::Permissions::from_mode(0o777),
                )
                .unwrap();
                file
            }),
        ),
    ];
    for (row, seed) in cases {
        let h = PlanHarness::new();
        let file = seed(&h);
        let directory = h.home_root.join(".config/agent-vm");
        let before = allowance_facts(&directory);
        let planned = h
            .launch("shell", &["--allow-egress", CONFIGURED])
            .await
            .expect_planned();
        let notices = planned.notices_text();
        let warnings = allowance_warnings(&notices);
        assert_eq!(warnings.len(), 1, "{row}: {warnings:?}\n{notices}");
        assert!(
            warnings[0].contains("project allowances not applied:"),
            "{row}: {warnings:?}"
        );
        assert!(
            warnings[0].contains(&format!("\"{}\"", file.display())),
            "{row}: the warning does not name {}: {warnings:?}",
            file.display()
        );
        let expected = serde_json::json!([{
            "direction": "egress",
            "destination": {"cidr": CONFIGURED},
            "protocols": [],
            "ports": [],
            "action": "allow",
        }]);
        assert_eq!(
            applied_rules(&planned.config_json),
            expected.as_array().unwrap().clone(),
            "{row}: the launch did not keep exactly its configured authority: {notices}"
        );
        assert_eq!(
            allowance_facts(&directory),
            before,
            "{row}: the launch changed the authority directory"
        );
    }
}

#[tokio::test]
async fn project_allowance_skips_one_unparseable_destination() {
    let h = PlanHarness::new();
    seed_allowances(
        &h,
        &allowance_file(&[
            allowance_record(&h.project_root, "tool:codex"),
            allowance_record(&h.project_root, "tcp://[203.0.113.10/32]:443"),
        ]),
    );
    let planned = h.launch("shell", &[]).await.expect_planned();
    let notices = planned.notices_text();
    let warnings = allowance_warnings(&notices);
    assert_eq!(warnings.len(), 1, "{notices}");
    assert!(warnings[0].contains("\"tool:codex\""), "{notices}");
    assert!(
        applied_rules(&planned.config_json)
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
        "the other record still applies: {notices}"
    );
}

#[tokio::test]
async fn project_allowance_hostname_is_skipped_under_a_host_proxy() {
    let h = PlanHarness::new();
    seed_allowances(
        &h,
        &allowance_file(&[
            allowance_record(&h.project_root, "api.example.com"),
            allowance_record(&h.project_root, "tcp://[203.0.113.10/32]:443"),
        ]),
    );
    let planned = h
        .launch_with_env("shell", &[], &[("HTTPS_PROXY", "http://127.0.0.1:9")])
        .await
        .expect_planned();
    let notices = planned.notices_text();
    assert!(
        !notices.contains("refuses hostname allowances with a host HTTP proxy"),
        "the launch was refused: {notices}"
    );
    let warnings = warnings_mentioning(&notices, "allowance");
    assert_eq!(warnings.len(), 1, "{notices}");
    assert!(
        warnings[0].contains("1 project hostname allowance(s) not applied"),
        "{notices}"
    );
    let rules = applied_rules(&planned.config_json);
    assert!(
        rules
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
        "{notices}"
    );
    assert!(
        !rules
            .iter()
            .any(|rule| rule["destination"]["domain"].is_string()),
        "{notices}"
    );
    assert!(!notices.contains("allowing TLS to"), "{notices}");
}

#[tokio::test]
async fn project_allowance_record_only_hostname_enables_interception() {
    let h = PlanHarness::new();
    seed_allowances(
        &h,
        &allowance_file(&[allowance_record(
            &h.project_root,
            "tcp://api.example.com:8443",
        )]),
    );
    let planned = h.launch("shell", &[]).await.expect_planned();
    let notices = planned.notices_text();
    let config = &planned.config_json;
    assert_eq!(config["network"]["tls"]["enabled"], true, "{notices}");
    assert_eq!(
        config["network"]["tls"]["intercepted_ports"],
        serde_json::json!([443, 8443]),
        "8443 is the record's contribution; a default-only set would be [443]"
    );
    assert!(
        applied_rules(config)
            .iter()
            .any(|rule| rule["destination"]["domain"] == "api.example.com"
                && rule["ports"] == serde_json::json!([{"start": 8443, "end": 8443}])),
        "{notices}"
    );
    assert!(
        notices.contains(
            "==> Egress policy: allowing TLS to api.example.com on ports 8443 (project allowance)"
        ),
        "{notices}"
    );
}

#[tokio::test]
async fn a_launch_without_a_store_creates_none() {
    let h = PlanHarness::new();
    let planned = h.launch("shell", &[]).await.expect_planned();
    let notices = planned.notices_text();
    assert!(
        !h.home_root
            .join(".config/agent-vm/allowances.json")
            .exists()
    );
    assert!(
        !h.home_root
            .join(".config/agent-vm/allowances.lock")
            .exists()
    );
    assert!(allowance_warnings(&notices).is_empty(), "{notices}");

    let directory = authority_snapshot::empty_authority_dir(&h.home_root);
    let before = authority_snapshot::take(&directory);
    let planned = h.launch("shell", &[]).await.expect_planned();
    assert!(
        allowance_warnings(&planned.notices_text()).is_empty(),
        "an empty directory is silently nothing: {}",
        planned.notices_text()
    );
    assert_eq!(authority_snapshot::take(&directory), before);
}

#[tokio::test]
async fn unreadable_allowances_degrades_not_refuses() {
    use std::os::unix::fs::PermissionsExt as _;
    if unsafe { libc::geteuid() } == 0 {
        eprintln!(
            "unreadable allowances fixture NOT RUN: running as root, so mode 000 is readable"
        );
        return;
    }
    let h = PlanHarness::new();
    let file = seed_allowances(
        &h,
        &allowance_file(&[allowance_record(
            &h.project_root,
            "tcp://[203.0.113.10/32]:443",
        )]),
    );
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    let planned = h.launch("shell", &[]).await.expect_planned();
    let notices = planned.notices_text();
    let warnings = allowance_warnings(&notices);
    assert_eq!(warnings.len(), 1, "{notices}");
    assert!(
        warnings[0].contains("could not be read"),
        "the warning names the cause: {warnings:?}"
    );
    assert!(
        !applied_rules(&planned.config_json)
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
        "{notices}"
    );
}
