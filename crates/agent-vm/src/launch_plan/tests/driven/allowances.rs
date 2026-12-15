//! Project allowances: what this project recorded, and how a damaged store
//! degrades instead of refusing.
//!
//! The store is `$HOME/.config/agent-vm/allowances.json`, read by `prepare` and
//! adopted into the launch's policy. Every fixture here is hand-written as
//! literal JSON, against an independently computed project digest, so no row can
//! pass because the production writer and reader agree.

use super::*;

/// The record table's `project` column: the full lowercase hex SHA-256 of the
/// canonical path's bytes, computed here independently of the launcher
/// (`project::digest_hex`).
fn allowance_digest(path: &Path) -> String {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::ffi::OsStrExt as _;
    // The bytes of the canonical path the caller names; the fixture project is
    // already canonical, and a fabricated record hashes the path it states.
    Sha256::digest(path.as_os_str().as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One record line, as literal JSON: PR 1 has no writer, so every fixture is
/// hand-written exactly as a later release would encode it.
fn allowance_record(project: &Path, destination: &str) -> String {
    format!(
        r#"{{"project":"{}","path":"{}","destination":"{}","recorded_ms":1762680120000}}"#,
        allowance_digest(project),
        project.to_string_lossy(),
        destination
    )
}

fn allowance_file(records: &[String]) -> String {
    format!(r#"{{"v":1,"records":[{}]}}"#, records.join(","))
}

/// Write the authority directory and a store into it: 0700 and 0600, the modes
/// the launcher itself writes.
fn seed_allowances(env: &TestEnv, bytes: &str) -> PathBuf {
    let dir = authority_snapshot::empty_authority_dir(&env.home);
    let file = dir.join("allowances.json");
    std::fs::write(&file, bytes).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    file
}

/// The network rules the launch applied, as the runtime would receive them.
fn applied_rules(plan: &LaunchPlan) -> Vec<serde_json::Value> {
    sandbox_config(plan)["network"]["policy"]["rules"]
        .as_array()
        .expect("the policy has a rule list")
        .clone()
}

/// The `warning:` notices that mention `needle`, in order. A count is only
/// meaningful over lines that actually say what they are about.
fn warnings_mentioning(plan: &LaunchPlan, needle: &str) -> Vec<String> {
    notice_text(plan)
        .lines()
        .filter(|line| line.starts_with("warning: ") && line.contains(needle))
        .map(str::to_owned)
        .collect()
}

/// Exactly one `warning:` line naming the store's file, and it is the store's.
/// Two warnings for one broken store is a bug; none is a silent degradation; and
/// a warning that does not name the file fails AC4's "naming the file".
fn allowance_warnings(plan: &LaunchPlan) -> Vec<String> {
    warnings_mentioning(plan, "allowances.json")
}

/// AC1: a usable address record for this project is a rule in the config the
/// next launch builds, and the notices name it as the project's own.
#[tokio::test]
async fn project_allowance_reaches_the_sandbox_config() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    seed_allowances(
        &env,
        &allowance_file(&[allowance_record(
            env.project.path(),
            "tcp://[203.0.113.10/32]:443",
        )]),
    );
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a recorded project allowance");
    assert!(
        applied_rules(&plan).iter().any(|rule| {
            rule["destination"]["cidr"] == "203.0.113.10/32"
                && rule["ports"] == serde_json::json!([{"start": 443, "end": 443}])
        }),
        "{:?}",
        applied_rules(&plan)
    );
    let text = notice_text(&plan);
    assert!(
        text.contains(
            "==> Egress policy: allowing tcp://[203.0.113.10/32]:443 (project allowance)"
        ),
        "{text}"
    );
    assert!(
        text.contains("project allowance(s) from \""),
        "the header names the file: {text}"
    );
    assert!(allowance_warnings(&plan).is_empty(), "{text}");
}

/// AC1's negative half: another project inherits nothing — not a sibling
/// directory, not the same directory moved, not a copy of it.
///
/// The reader selects by the record's `project` digest, which is a hash of the
/// canonical path, so each case is a real captured project at its own path: a
/// sibling, a recursive `std::fs` copy, and the original moved aside.
#[tokio::test]
async fn project_allowance_is_not_inherited_by_another_moved_or_copied_project() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    let original = env.project.path().to_owned();
    // A marker so the copy is a byte copy of a nonempty tree.
    std::fs::write(original.join("marker"), "contents").unwrap();
    seed_allowances(
        &env,
        &allowance_file(&[allowance_record(&original, "tcp://[203.0.113.10/32]:443")]),
    );

    // Positive control: the project the record names does get the rule.
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "the recorded project");
    assert!(
        applied_rules(&plan)
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
        "the record must apply to its own project: {:?}",
        applied_rules(&plan)
    );

    let root = TestEnv::workspace_tmp_root();
    std::fs::create_dir_all(&root).unwrap();
    let scratch = tempfile::tempdir_in(&root).unwrap();
    let sibling = scratch.path().join("sibling");
    std::fs::create_dir(&sibling).unwrap();
    let copied = scratch.path().join("copied");
    copy_tree(&original, &copied);

    // A sibling project: a different path, so a different digest.
    let sibling_project = ProjectDir::from_path_for_tests(&sibling).unwrap();
    let (result, _sink) = env
        .attempt_in(
            &sibling_project,
            &["agent-vm", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "the sibling project");
    assert!(
        !applied_rules(&plan)
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
        "the record followed the project to a sibling: {:?}",
        applied_rules(&plan)
    );
    assert!(
        allowance_warnings(&plan).is_empty(),
        "{}",
        notice_text(&plan)
    );

    // A copy of the same bytes at a new path: same contents, different digest.
    let copied_project = ProjectDir::from_path_for_tests(&copied).unwrap();
    let (result, _sink) = env
        .attempt_in(
            &copied_project,
            &["agent-vm", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "the copied project");
    assert!(
        !applied_rules(&plan)
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
        "the record followed the copied project: {:?}",
        applied_rules(&plan)
    );
    assert!(
        allowance_warnings(&plan).is_empty(),
        "{}",
        notice_text(&plan)
    );

    // The same directory moved: the record stayed with the old path's digest.
    let moved = scratch.path().join("moved");
    std::fs::rename(&original, &moved).unwrap();
    let moved_project = ProjectDir::from_path_for_tests(&moved).unwrap();
    let (result, _sink) = env
        .attempt_in(
            &moved_project,
            &["agent-vm", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "the moved project");
    assert!(
        !applied_rules(&plan)
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
        "the record followed the moved project: {:?}",
        applied_rules(&plan)
    );
    assert!(
        allowance_warnings(&plan).is_empty(),
        "{}",
        notice_text(&plan)
    );
}

/// Recursively copy `from` into `to` with `std::fs` only (§5.3 asks for
/// independent temp trees rather than a shell copy).
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// AC4: every way a store can be unusable degrades to configured authority with
/// exactly one warning naming the file, reaches the builder, and leaves the
/// authority directory untouched.
///
/// "Configured authority only" is asserted as the whole applied rule vector,
/// against a launch that configures one address: a regression that dropped the
/// configured rule together with the unusable store, or added an unrelated one,
/// fails here.
#[tokio::test]
async fn project_allowance_degraded_store_warns_once_and_reaches_build() {
    const CONFIGURED: &str = "198.51.100.0/24";
    fn good(env: &TestEnv) -> String {
        allowance_record(env.project.path(), "tcp://[203.0.113.10/32]:443")
    }
    fn oversized(env: &TestEnv) -> String {
        let mut body = allowance_file(&[good(env)]);
        body.push_str(&" ".repeat(1024 * 1024 + 1 - body.len()));
        body
    }
    type Seed = Box<dyn Fn(&TestEnv) -> PathBuf>;
    let cases: Vec<(&str, Seed)> = vec![
        (
            "undecodable",
            Box::new(move |env| seed_allowances(env, "this is not json")),
        ),
        (
            "unknown field",
            Box::new(move |env| {
                seed_allowances(
                    env,
                    &format!(r#"{{"v":1,"records":[{}],"extra":1}}"#, good(env)),
                )
            }),
        ),
        (
            "group-writable",
            Box::new(move |env| {
                let file = seed_allowances(env, &allowance_file(&[good(env)]));
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
                file
            }),
        ),
        (
            "symlink",
            Box::new(move |env| {
                let dir = authority_snapshot::empty_authority_dir(&env.home);
                let target = env.home.join("elsewhere.json");
                std::fs::write(&target, allowance_file(&[good(env)])).unwrap();
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
                let file = dir.join("allowances.json");
                std::os::unix::fs::symlink(&target, &file).unwrap();
                file
            }),
        ),
        (
            "newer version",
            Box::new(move |env| {
                seed_allowances(
                    env,
                    &format!(r#"{{"v":2,"records":[{}],"extra":1}}"#, good(env)),
                )
            }),
        ),
        (
            "older version",
            Box::new(move |env| {
                seed_allowances(env, &format!(r#"{{"v":0,"records":[{}]}}"#, good(env)))
            }),
        ),
        (
            "over one MiB",
            Box::new(move |env| seed_allowances(env, &oversized(env))),
        ),
        (
            "directory at the name",
            Box::new(move |env| {
                let dir = authority_snapshot::empty_authority_dir(&env.home);
                let file = dir.join("allowances.json");
                std::fs::create_dir(&file).unwrap();
                file
            }),
        ),
        // The states below are each a *different* `from_read` arm or damage
        // clause, and the fixture beside the broken bytes is a record this
        // launch must not apply.
        ("empty file", Box::new(move |env| seed_allowances(env, ""))),
        (
            "wrong digest",
            Box::new(move |env| {
                seed_allowances(
                    env,
                    &allowance_file(&[format!(
                        r#"{{"project":"{}","path":"{}","destination":"tcp://[203.0.113.10/32]:443","recorded_ms":1}}"#,
                        allowance_digest(Path::new("/some/other/project")),
                        env.project.path().to_string_lossy()
                    )]),
                )
            }),
        ),
        (
            "duplicate key",
            Box::new(move |env| {
                let record = good(env);
                seed_allowances(env, &allowance_file(&[record.clone(), record]))
            }),
        ),
        (
            "fifo at the name",
            Box::new(move |env| {
                use std::ffi::CString;
                use std::os::unix::ffi::OsStrExt as _;
                let dir = authority_snapshot::empty_authority_dir(&env.home);
                let file = dir.join("allowances.json");
                let path = CString::new(file.as_os_str().as_bytes()).unwrap();
                // SAFETY: `mkfifo` takes a NUL-terminated path and a mode, both valid here.
                assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
                file
            }),
        ),
        (
            "group-writable directory",
            Box::new(move |env| {
                let file = seed_allowances(env, &allowance_file(&[good(env)]));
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
        let mut env = TestEnv::new();
        env.clear_proxies();
        let file = seed(&env);
        let directory = env.home.join(".config/agent-vm");
        // The image is a stub, so no pin is written: every name, byte and mode
        // bit in this directory is this row's evidence.
        let before = authority_snapshot::take(&directory);
        let (result, _sink) = env
            .attempt(
                &["agent-vm", "--allow-egress", CONFIGURED, "shell"],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        let plan = expect_plan(result, row);
        let warnings = allowance_warnings(&plan);
        assert_eq!(
            warnings.len(),
            1,
            "{row}: {warnings:?}\n{}",
            notice_text(&plan)
        );
        assert!(
            warnings[0].contains("project allowances not applied:"),
            "{row}: {warnings:?}"
        );
        // AC4: the warning names the file it read.
        assert!(
            warnings[0].contains(&format!("\"{}\"", file.to_string_lossy())),
            "{row}: the warning does not name {}: {warnings:?}",
            file.to_string_lossy()
        );
        // Configured authority only, as the whole rule vector: the one address
        // the launch asked for, and nothing from the store.
        let expected = serde_json::json!([{
            "direction": "egress",
            "destination": {"cidr": CONFIGURED},
            "protocols": [],
            "ports": [],
            "action": "allow",
        }]);
        assert_eq!(
            applied_rules(&plan),
            expected.as_array().unwrap().clone(),
            "{row}: the launch did not keep exactly its configured authority"
        );
        assert_eq!(
            authority_snapshot::take(&directory),
            before,
            "{row}: the launch changed the authority directory"
        );
    }
}

/// AC5: one unparseable destination is skipped with one warning naming it, and
/// the launch's other records still apply.
#[tokio::test]
async fn project_allowance_skips_one_unparseable_destination() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    seed_allowances(
        &env,
        &allowance_file(&[
            allowance_record(env.project.path(), "tool:codex"),
            allowance_record(env.project.path(), "tcp://[203.0.113.10/32]:443"),
        ]),
    );
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "one unparseable destination");
    let warnings = allowance_warnings(&plan);
    assert_eq!(warnings.len(), 1, "{}", notice_text(&plan));
    assert!(warnings[0].contains("\"tool:codex\""), "{warnings:?}");
    assert!(
        applied_rules(&plan)
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
        "the other record still applies: {:?}",
        applied_rules(&plan)
    );
}

/// AC6: under a host HTTP proxy the recorded hostname is skipped with one
/// warning, the address still applies, and the launch is not refused.
#[tokio::test]
async fn project_allowance_hostname_is_skipped_under_a_host_proxy() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    seed_allowances(
        &env,
        &allowance_file(&[
            allowance_record(env.project.path(), "api.example.com"),
            allowance_record(env.project.path(), "tcp://[203.0.113.10/32]:443"),
        ]),
    );
    let (result, _sink) = env
        .attempt_with_env(
            &["agent-vm", "shell"],
            &[("HTTPS_PROXY", "http://127.0.0.1:9")],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a hostname under a host HTTP proxy");
    let text = notice_text(&plan);
    assert!(
        !text.contains("refuses hostname allowances with a host HTTP proxy"),
        "the launch was refused: {text}"
    );
    // The proxy skip is not the file's fault, so its line does not name the
    // file: count it as an allowance warning, not a store warning.
    let warnings = warnings_mentioning(&plan, "allowance");
    assert_eq!(warnings.len(), 1, "{text}");
    assert!(
        warnings[0].contains("1 project hostname allowance(s) not applied"),
        "{warnings:?}"
    );
    let rules = applied_rules(&plan);
    assert!(
        rules
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
        "{rules:?}"
    );
    assert!(
        !rules
            .iter()
            .any(|rule| rule["destination"]["domain"].is_string()),
        "{rules:?}"
    );
    // "TLS is off" is `network::tests`' claim: a real launch's credential
    // overlay unions its own interception ports (ADR-0037), so `tls.enabled`
    // here says nothing about the recorded set.
    assert!(!text.contains("allowing TLS to"), "{text}");
}

/// AC2: a launch whose only hostname is a recorded one installs interception,
/// and the notices say where it came from.
///
/// The record names port 8443 rather than 443, so the intercepted-ports
/// assertion discriminates: `[443]` is the dense default even when TLS is off,
/// and only the recorded set contributes 8443 beside it.
#[tokio::test]
async fn project_allowance_record_only_hostname_enables_interception() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    seed_allowances(
        &env,
        &allowance_file(&[allowance_record(
            env.project.path(),
            "tcp://api.example.com:8443",
        )]),
    );
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a record-only hostname");
    let config = sandbox_config(&plan);
    assert_eq!(config["network"]["tls"]["enabled"], true);
    assert_eq!(
        config["network"]["tls"]["intercepted_ports"],
        serde_json::json!([443, 8443]),
        "8443 is the record's contribution; a default-only set would be [443]"
    );
    assert!(
        applied_rules(&plan).iter().any(|rule| {
            rule["destination"]["domain"] == "api.example.com"
                && rule["ports"] == serde_json::json!([{"start": 8443, "end": 8443}])
        }),
        "{:?}",
        applied_rules(&plan)
    );
    assert!(
        notice_text(&plan).contains(
            "==> Egress policy: allowing TLS to api.example.com on ports 8443 (project allowance)"
        ),
        "{}",
        notice_text(&plan)
    );
}

/// R5: a launch with no store does not create one, and the authority directory
/// keeps exactly the entries it had.
#[tokio::test]
async fn a_launch_without_a_store_creates_none() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a launch with no store");
    let directory = env.home.join(".config/agent-vm");
    assert!(!directory.join("allowances.json").exists());
    assert!(!directory.join("allowances.lock").exists());
    // AC4's other half: an absent store prints *nothing*, not an empty warning.
    assert!(
        allowance_warnings(&plan).is_empty(),
        "{}",
        notice_text(&plan)
    );

    // And with an authority directory present but empty, reading it adds
    // nothing — not a lock, not a file.
    let directory = authority_snapshot::empty_authority_dir(&env.home);
    let before = authority_snapshot::take(&directory);
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "an empty authority directory");
    assert!(
        allowance_warnings(&plan).is_empty(),
        "an empty directory is silently nothing: {}",
        notice_text(&plan)
    );
    assert_eq!(authority_snapshot::take(&directory), before);
}

/// AC4's unreadable row, and the guard's boundary: `lstat` succeeds, so the
/// launch is not refused; the *read* fails, so the store degrades with one
/// warning. The only row that cannot run as root, where mode 000 is readable.
#[tokio::test]
async fn unreadable_allowances_degrades_not_refuses() {
    if unsafe { libc::geteuid() } == 0 {
        // A root runner reads mode 000, so the row cannot express its property.
        // The process-level test keeps the same skip.
        return;
    }
    let mut env = TestEnv::new();
    env.clear_proxies();
    let file = seed_allowances(
        &env,
        &allowance_file(&[allowance_record(
            env.project.path(),
            "tcp://[203.0.113.10/32]:443",
        )]),
    );
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "an unreadable store");
    let warnings = allowance_warnings(&plan);
    assert_eq!(warnings.len(), 1, "{}", notice_text(&plan));
    assert!(
        warnings[0].contains("could not be read"),
        "the warning names the cause: {warnings:?}"
    );
    assert!(
        !applied_rules(&plan)
            .iter()
            .any(|rule| rule["destination"]["cidr"] == "203.0.113.10/32"),
        "{:?}",
        applied_rules(&plan)
    );
}
