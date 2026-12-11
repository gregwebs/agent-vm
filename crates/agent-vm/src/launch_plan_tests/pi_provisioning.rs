use std::path::{Path, PathBuf};
use std::process::Command;

use super::harness::*;

const PI_WARN_HEADER: &str = "==> WARNING: potentially sensitive guest-managed Pi credentials";
const GUEST_PLACEHOLDER: &str = "msb-anthropic-placeholder-a-v2";

fn intercept_rule_hosts(config: &serde_json::Value) -> Vec<&str> {
    config["network"]["intercept"]["rules"]
        .as_array()
        .map(|rules| {
            rules
                .iter()
                .map(|rule| rule["host"].as_str().unwrap())
                .collect()
        })
        .unwrap_or_default()
}

fn seed_pi(state_dir: &Path, auth: &str, models: Option<&str>) {
    let agent = state_dir.join("pi/agent");
    std::fs::create_dir_all(&agent).unwrap();
    std::fs::write(agent.join("auth.json"), auth).unwrap();
    if let Some(models) = models {
        std::fs::write(agent.join("models.json"), models).unwrap();
    }
}

async fn probe_state_dir(harness: &PlanHarness, tool: &str) -> PathBuf {
    let planned = harness.launch_default(tool).await.expect_planned();
    let notices = planned.notices_text();
    assert!(
        !notices.contains(PI_WARN_HEADER),
        "unseeded state must be quiet:\n{notices}"
    );
    planned.state_dir
}

fn assert_secret_mount_isolation(config: &serde_json::Value, secrets_sibling: &Path) {
    let secrets_sibling = secrets_sibling.canonicalize().unwrap();
    for mount in config["mounts"].as_array().unwrap() {
        let host = Path::new(mount["host"].as_str().unwrap())
            .canonicalize()
            .unwrap();
        assert!(
            !host.starts_with(&secrets_sibling) && !secrets_sibling.starts_with(&host),
            "{} exposes the host-only secret directory",
            host.display()
        );
    }
}

fn state_regular_files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let entries = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()));
        for entry in entries {
            let path = entry.unwrap().path();
            let file_type = std::fs::symlink_metadata(&path).unwrap().file_type();
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                walk(&path, out);
            } else if file_type.is_file() {
                let bytes = std::fs::read(&path)
                    .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
                out.push((path, bytes));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

#[tokio::test]
async fn pi_launches_with_no_host_credentials_while_claude_still_bails() {
    let harness = PlanHarness::starter();
    for relative in [
        ".claude/.credentials.json",
        ".cache/claude-vm/copilot-token.json",
        ".codex/auth.json",
        ".local/share/opencode/auth.json",
    ] {
        let path = harness.home_root.join(relative);
        std::fs::remove_file(&path)
            .unwrap_or_else(|error| panic!("removing seeded credential {relative}: {error}"));
        assert!(!path.exists(), "{relative} must be gone before the launch");
    }

    harness.launch_default("pi").await.expect_planned();

    let (err, _, streamed) = harness.launch_default("claude").await.expect_error();
    let claude_msg = format!("{err:#}\n{streamed}");
    assert!(
        claude_msg.contains("no usable Claude credential found on the host"),
        "claude must bail with its missing-credential diagnostic: {claude_msg}"
    );
}

#[tokio::test]
async fn a_pi_launch_spares_a_guest_authored_claude_credential() {
    let harness = PlanHarness::starter();
    let host_credential = harness.home_root.join(".claude/.credentials.json");
    std::fs::remove_file(&host_credential).unwrap();
    assert!(
        !host_credential.exists(),
        "the host credential must be gone"
    );

    let state = probe_state_dir(&harness, "pi").await;
    let guest_credential = r#"{"claudeAiOauth":{"accessToken":"sk-ant-guest-real-canary"}}"#;
    write(&state.join("claude/.credentials.json"), guest_credential);

    harness.launch_default("pi").await.expect_planned();
    assert_eq!(
        std::fs::read_to_string(state.join("claude/.credentials.json")).unwrap(),
        guest_credential,
        "a guest-authored Claude credential must survive a pi launch"
    );
}

#[tokio::test]
async fn a_pi_launch_overwrites_a_guest_authored_claude_credential_with_the_placeholder() {
    let harness = PlanHarness::starter();
    assert!(
        harness.home_root.join(".claude/.credentials.json").exists(),
        "this test needs the harness's host Claude credential"
    );

    let state = probe_state_dir(&harness, "pi").await;
    let guest_credential = r#"{"claudeAiOauth":{"accessToken":"sk-ant-guest-real-canary"}}"#;
    write(&state.join("claude/.credentials.json"), guest_credential);

    harness.launch_default("pi").await.expect_planned();

    let after = std::fs::read_to_string(state.join("claude/.credentials.json")).unwrap();
    assert!(
        after.contains(GUEST_PLACEHOLDER),
        "a pi launch must overwrite a guest-authored credential with the proxy placeholder: {after}"
    );
    assert!(
        !after.contains("sk-ant-guest-real-canary"),
        "the guest-authored credential must be gone after capture: {after}"
    );
}

#[tokio::test]
async fn a_shell_placeholder_survives_the_next_pi_launch() {
    let harness = PlanHarness::starter();
    let shell = harness.launch_default("shell").await.expect_planned();
    let state = shell.state_dir;
    let placeholder = std::fs::read(state.join("claude/.credentials.json"))
        .expect("the shell launch writes the Anthropic placeholder");
    assert!(
        String::from_utf8_lossy(&placeholder).contains("msb-anthropic-placeholder"),
        "expected the proxy placeholder, got: {placeholder:?}"
    );

    harness.launch_default("pi").await.expect_planned();
    assert_eq!(
        std::fs::read(state.join("claude/.credentials.json"))
            .expect("a pi launch must not delete the placeholder it re-wires"),
        placeholder,
        "a pi launch must leave the shell-written placeholder in place"
    );
}

#[tokio::test]
async fn a_pi_launch_writes_the_anthropic_bypass_configs_without_a_host_credential() {
    let harness = PlanHarness::starter();
    std::fs::remove_file(harness.home_root.join(".claude/.credentials.json")).unwrap();

    let planned = harness.launch_default("pi").await.expect_planned();
    let state = &planned.state_dir;

    let settings_text = std::fs::read_to_string(state.join("claude/settings.json"))
        .expect("a pi launch writes claude/settings.json even without capture");
    let settings: serde_json::Value = serde_json::from_str(&settings_text).unwrap();
    assert_eq!(settings["hasCompletedOnboarding"], serde_json::json!(true));

    let root_text = std::fs::read_to_string(state.join("claude.json"))
        .expect("a pi launch writes claude.json even without capture");
    let root: serde_json::Value = serde_json::from_str(&root_text).unwrap();
    assert_eq!(root["hasCompletedOnboarding"], serde_json::json!(true));
    assert_eq!(
        root["bypassPermissionsModeAccepted"],
        serde_json::json!(true)
    );
    assert!(!settings_text.contains("fake"), "{settings_text}");
    assert!(!root_text.contains("fake"), "{root_text}");
}

#[tokio::test]
async fn pi_without_a_host_codex_login_launches_and_wires_no_openai() {
    let harness = PlanHarness::starter();
    let host_credential = harness.home_root.join(".codex/auth.json");
    std::fs::remove_file(&host_credential).unwrap();
    assert!(
        !host_credential.exists(),
        "the host Codex credential must be gone before the launch"
    );

    let planned = harness.launch_default("pi").await.expect_planned();
    let config = &planned.config_json;
    let state = &planned.state_dir;

    assert!(
        !registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
        "a failed capture must register no OpenAI secret"
    );
    assert!(
        !intercept_rule_hosts(config).contains(&"auth.openai.com"),
        "a failed capture must register no OpenAI refresh route"
    );
    assert!(
        !state.join("codex/auth.json").exists(),
        "a failed capture must write no guest Codex placeholder"
    );
}

#[tokio::test]
async fn a_pi_launch_overwrites_a_guest_authored_codex_credential_with_the_placeholder() {
    let harness = PlanHarness::starter();
    assert!(
        harness.home_root.join(".codex/auth.json").exists(),
        "this test needs the harness's host Codex credential"
    );

    let state = probe_state_dir(&harness, "pi").await;
    let guest_credential = r#"{"tokens":{"access_token":"guest-codex-real-canary","refresh_token":"guest-codex-real-refresh-canary","account_id":"11111111-1111-1111-1111-111111111111"}}"#;
    write(&state.join("codex/auth.json"), guest_credential);

    harness.launch_default("pi").await.expect_planned();

    let after = std::fs::read_to_string(state.join("codex/auth.json")).unwrap();
    assert!(
        after.contains("msb-openai-placeholder-a-v2"),
        "a pi launch must overwrite a guest-authored Codex credential with the proxy placeholder: {after}"
    );
    assert!(
        !after.contains("guest-codex-real-canary"),
        "the guest-authored access token must be gone after capture: {after}"
    );
    assert!(
        !after.contains("guest-codex-real-refresh-canary"),
        "the guest-authored refresh token must be gone after capture: {after}"
    );
}

#[tokio::test]
async fn a_pi_launch_with_no_host_codex_login_spares_a_guest_authored_codex_credential() {
    let harness = PlanHarness::starter();
    let host_credential = harness.home_root.join(".codex/auth.json");
    std::fs::remove_file(&host_credential).unwrap();
    assert!(
        !host_credential.exists(),
        "the host Codex credential must be gone before the launch"
    );

    let state = probe_state_dir(&harness, "pi").await;
    let guest_credential = r#"{"tokens":{"access_token":"guest-codex-real-spared-canary","refresh_token":"guest-codex-real-spared-refresh","account_id":"33333333-3333-3333-3333-333333333333"}}"#;
    write(&state.join("codex/auth.json"), guest_credential);

    harness.launch_default("pi").await.expect_planned();
    assert_eq!(
        std::fs::read_to_string(state.join("codex/auth.json")).unwrap(),
        guest_credential,
        "a guest-authored Codex credential must survive a pi launch that captured nothing"
    );
}

#[tokio::test]
async fn a_codex_placeholder_survives_the_next_pi_launch() {
    let harness = PlanHarness::starter();
    let codex = harness.launch_default("codex").await.expect_planned();
    let state = codex.state_dir;
    let placeholder = std::fs::read(state.join("codex/auth.json"))
        .expect("the codex launch writes the Codex placeholder");
    assert!(
        String::from_utf8_lossy(&placeholder).contains("msb-openai-placeholder-a-v2"),
        "expected the proxy placeholder, got: {placeholder:?}"
    );

    harness.launch_default("pi").await.expect_planned();
    assert_eq!(
        std::fs::read(state.join("codex/auth.json"))
            .expect("a pi launch must not delete the placeholder it re-wires"),
        placeholder,
        "a pi launch must leave the codex-written placeholder in place"
    );
}

#[tokio::test]
async fn a_pi_launch_discloses_no_host_openai_token_bytes() {
    const ACCESS: &str = "canary-360-access-do-not-leak";
    const REFRESH: &str = "canary-360-refresh-do-not-leak";
    const ID_TOKEN: &str = "canary-360-id-token-do-not-leak";
    const ACCOUNT: &str = "22222222-2222-2222-2222-222222222222";

    let harness = PlanHarness::starter();
    let host_path = harness.home_root.join(".codex/auth.json");
    write(
        &host_path,
        &format!(
            r#"{{"tokens":{{"access_token":"{ACCESS}","refresh_token":"{REFRESH}","id_token":"{ID_TOKEN}","account_id":"{ACCOUNT}"}}}}"#
        ),
    );

    let planned = harness.launch_default("pi").await.expect_planned();
    let config = &planned.config_json;
    let state = &planned.state_dir;
    let secrets_sibling = PathBuf::from(format!("{}.secrets", state.display()));

    let seeded = std::fs::read_to_string(&host_path).unwrap();
    for canary in [ACCESS, REFRESH, ID_TOKEN] {
        assert!(
            seeded.contains(canary),
            "the seeded host document must hold {canary}"
        );
    }
    let captured = std::fs::read_to_string(secrets_sibling.join("openai"))
        .expect("capture must write the host-only OpenAI token file");
    assert!(
        captured.contains(ACCESS),
        "the host-only secret file must hold the access token -- without this the scan proves nothing"
    );
    let guest = std::fs::read_to_string(state.join("codex/auth.json"))
        .expect("a successful capture writes the guest Codex placeholder");
    for placeholder in [
        "msb-openai-placeholder-a-v2",
        "msb-openai-placeholder-r-v2",
        "msb-openai-placeholder-id-v2",
    ] {
        assert!(
            guest.contains(placeholder),
            "the guest document must hold {placeholder} instead: {guest}"
        );
    }
    assert!(
        guest.contains(ACCOUNT),
        "the account id is not a secret and must survive for codex: {guest}"
    );

    let mut scanned = 0usize;
    for (path, bytes) in state_regular_files(state) {
        scanned += 1;
        let text = String::from_utf8_lossy(&bytes);
        for canary in [ACCESS, REFRESH, ID_TOKEN] {
            assert!(!text.contains(canary), "{} leaks {canary}", path.display());
        }
    }
    assert!(
        scanned > 0,
        "the leak scan must have read guest-visible files"
    );

    for (key, value) in env_pairs(config) {
        for canary in [ACCESS, REFRESH, ID_TOKEN] {
            assert!(
                !key.contains(canary) && !value.contains(canary),
                "{key} leaks {canary}"
            );
        }
    }

    let notices = planned.notices_text();
    for canary in [ACCESS, REFRESH, ID_TOKEN] {
        assert!(!notices.contains(canary), "notices leak {canary}");
    }

    assert_secret_mount_isolation(config, &secrets_sibling);
}

#[test]
fn secrets_mount_isolation_rejects_overlaps() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let secrets = root.join("state/project.secrets");
    write(&secrets.join("openai"), "test-only-token");
    for relative in [
        "project",
        "state/project",
        "state/project/home",
        "state/unrelated",
        "state/project.secrets-other",
    ] {
        std::fs::create_dir_all(root.join(relative)).unwrap();
    }
    for (relative, rejected) in [
        ("state/project.secrets", true),
        ("state/project.secrets/openai", true),
        ("state", true),
        ("project", false),
        ("state/project", false),
        ("state/project/home", false),
        ("state/unrelated", false),
        ("state/project.secrets-other", false),
    ] {
        let config = serde_json::json!({"mounts": [{"host": root.join(relative)}]});
        assert_eq!(
            std::panic::catch_unwind(|| assert_secret_mount_isolation(&config, &secrets)).is_err(),
            rejected,
            "mount isolation control: {relative}"
        );
    }
}

#[tokio::test]
async fn root_launch_refuses_a_guest_planted_home_symlink() {
    let harness = PlanHarness::starter();

    let probe = harness.launch("pi", &["--root"]).await.expect_planned();
    let state = probe.state_dir;

    let fake_host = tempfile::tempdir().unwrap();
    let fake_host = fake_host.path().canonicalize().unwrap();
    write(&fake_host.join(".pi/agent/auth.json"), "HOST-AUTH-SENTINEL");
    write(
        &fake_host.join(".pi/agent/models.json"),
        "HOST-MODELS-SENTINEL",
    );
    std::os::unix::fs::symlink(&fake_host, state.join("home")).unwrap();

    let (err, _, streamed) = harness.launch("pi", &["--root"]).await.expect_error();
    let rendered = format!("{err:#}\n{streamed}");
    assert!(
        rendered.contains(&state.join("home").display().to_string()),
        "the refusal must name the redirected ancestor: {rendered}"
    );

    assert_eq!(
        std::fs::read(fake_host.join(".pi/agent/auth.json")).unwrap(),
        b"HOST-AUTH-SENTINEL"
    );
    assert_eq!(
        std::fs::read(fake_host.join(".pi/agent/models.json")).unwrap(),
        b"HOST-MODELS-SENTINEL"
    );
    assert!(fake_host.join(".pi").is_dir());
    assert_eq!(std::fs::read_link(state.join("home")).unwrap(), fake_host);
    assert!(!state.join("pi/agent/auth.json").exists());
    assert!(!state.join("pi/agent/models.json").exists());
}

#[tokio::test]
async fn root_first_upgrade_moves_the_legacy_pi_home() {
    let harness = PlanHarness::starter();

    let probe = harness.launch("pi", &["--root"]).await.expect_planned();
    let state = probe.state_dir;

    let legacy = state.join("home/.pi/agent");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(legacy.join("auth.json"), b"pre-96-sentinel").unwrap();

    let root_planned = harness.launch("pi", &["--root"]).await.expect_planned();
    assert_eq!(
        std::fs::read(state.join("pi/agent/auth.json")).unwrap(),
        b"pre-96-sentinel"
    );
    assert!(!state.join("home/.pi").exists());
    let root_config = root_planned.normalized_config(&harness).to_string();
    assert!(
        root_config.contains("/agent-vm-state/pi"),
        "the root launch must bake /root/.pi -> /agent-vm-state/pi: {root_config}"
    );

    harness.launch_default("pi").await.expect_planned();
    assert_eq!(
        std::fs::read_link(state.join("home/.pi")).unwrap(),
        PathBuf::from("/agent-vm-state/pi")
    );
    assert_eq!(
        std::fs::read(state.join("pi/agent/auth.json")).unwrap(),
        b"pre-96-sentinel"
    );
}

#[tokio::test]
async fn nonroot_first_upgrade_moves_the_legacy_pi_home() {
    let harness = PlanHarness::starter();

    let probe = harness.launch_default("pi").await.expect_planned();
    let state = probe.state_dir;
    assert_eq!(
        std::fs::read_link(state.join("home/.pi")).unwrap(),
        PathBuf::from("/agent-vm-state/pi")
    );

    std::fs::remove_file(state.join("home/.pi")).unwrap();
    let legacy = state.join("home/.pi/agent");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(legacy.join("auth.json"), b"nonroot-pre-96").unwrap();

    harness.launch_default("pi").await.expect_planned();
    assert_eq!(
        std::fs::read_link(state.join("home/.pi")).unwrap(),
        PathBuf::from("/agent-vm-state/pi")
    );
    assert_eq!(
        std::fs::read(state.join("pi/agent/auth.json")).unwrap(),
        b"nonroot-pre-96"
    );
}

#[tokio::test]
async fn every_launch_warns_on_guest_managed_pi_credentials() {
    let harness = PlanHarness::starter();
    let state = probe_state_dir(&harness, "shell").await;
    seed_pi(
        &state,
        r#"{"anthropic":{"type":"api_key","key":"guest-managed"}}"#,
        None,
    );

    for tool in DEFAULT_TOOLS {
        let planned = harness.launch_default(tool).await.expect_planned();
        let notices = planned.notices_text();
        assert!(
            notices.contains(PI_WARN_HEADER),
            "{tool} must warn:\n{notices}"
        );
        assert!(
            notices.contains("auth.json: provider=anthropic type=api_key fields=key"),
            "{tool} must name the field:\n{notices}"
        );
    }

    let root = harness.launch("pi", &["--root"]).await.expect_planned();
    assert!(
        root.notices_text().contains(PI_WARN_HEADER),
        "root-mode pi must warn:\n{}",
        root.notices_text()
    );

    let again = harness.launch_default("pi").await.expect_planned();
    assert!(again.notices_text().contains(PI_WARN_HEADER));
}

#[tokio::test]
async fn quiet_pi_state_produces_no_structural_warning() {
    let harness = PlanHarness::starter();
    let state = probe_state_dir(&harness, "pi").await;
    std::fs::create_dir_all(state.join("pi/agent")).unwrap();
    std::fs::write(
        state.join("pi/agent/auth.json"),
        format!(r#"{{"anthropic":{{"type":"api_key","key":"{GUEST_PLACEHOLDER}"}}}}"#),
    )
    .unwrap();

    for (tool, extra) in [("pi", vec![]), ("pi", vec!["--root"]), ("shell", vec![])] {
        let planned = harness.launch(tool, &extra).await.expect_planned();
        let notices = planned.notices_text();
        assert!(
            !notices.contains(PI_WARN_HEADER),
            "{tool} {extra:?} must be quiet with placeholder-only state:\n{notices}"
        );
    }
}

#[tokio::test]
async fn malformed_and_models_only_pi_state_still_warn() {
    let harness = PlanHarness::starter();
    let state = probe_state_dir(&harness, "pi").await;
    seed_pi(
        &state,
        "not json at all",
        Some(r#"{"providers":{"demo":{"apiKey":"guest-managed"}}}"#),
    );

    let planned = harness.launch_default("pi").await.expect_planned();
    let notices = planned.notices_text();
    assert!(notices.contains(PI_WARN_HEADER), "{notices}");
    assert!(
        notices.contains("auth.json: potentially sensitive; unrecognized or malformed structure"),
        "{notices}"
    );
    assert!(
        notices.contains("models.json: provider=demo type=configuration fields=apiKey"),
        "{notices}"
    );
    assert!(!notices.contains("not json at all"), "{notices}");
}

#[tokio::test]
async fn legacy_pi_home_is_migrated_before_the_scan() {
    let harness = PlanHarness::starter();
    let state = probe_state_dir(&harness, "pi").await;
    std::fs::remove_file(state.join("home/.pi")).unwrap();
    let legacy = state.join("home/.pi/agent");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(
        legacy.join("auth.json"),
        r#"{"anthropic":{"type":"api_key","key":"guest-managed"}}"#,
    )
    .unwrap();

    let planned = harness.launch_default("pi").await.expect_planned();
    let notices = planned.notices_text();
    assert!(notices.contains(PI_WARN_HEADER), "{notices}");
    assert!(
        notices.contains("auth.json: provider=anthropic type=api_key fields=key"),
        "canonical location expected after migration:\n{notices}"
    );
    assert!(
        !notices.contains("legacy pre-#96"),
        "a launch migrates, so it must not report legacy state:\n{notices}"
    );
    assert!(
        !state.join("home/.pi").exists(),
        "migration left the legacy dir"
    );
    assert!(state.join("pi/agent/auth.json").exists());
}

#[tokio::test]
async fn every_launch_scan_resolves_nothing() {
    use std::os::unix::fs::PermissionsExt as _;

    let harness = PlanHarness::new();
    let state = probe_state_dir(&harness, "shell").await;

    let sentinel_dir = harness.home_root.join("credential-sentinels");
    std::fs::create_dir_all(&sentinel_dir).unwrap();
    let marker = harness.home_root.join(".credential-sentinel-marker");
    let sentinel = sentinel_dir.join("credential-sentinel");
    std::fs::write(
        &sentinel,
        "#!/bin/sh\nprintf 'ran\\n' >> \"$CREDENTIAL_SENTINEL_MARKER\"\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o755)).unwrap();

    let control = Command::new(&sentinel)
        .env("CREDENTIAL_SENTINEL_MARKER", &marker)
        .status()
        .expect("sentinel should spawn");
    assert!(!control.success(), "the sentinel must exit nonzero");
    assert!(
        marker.exists(),
        "the live sentinel did not append its marker"
    );
    std::fs::remove_file(&marker).unwrap();

    seed_pi(
        &state,
        &format!(
            r#"{{"anthropic":{{"type":"api_key","key":"!{sentinel} --auth"}},
                 "envprov":{{"type":"api_key","key":"","env":{{"TOKEN":"$SECRET"}}}}}}"#,
            sentinel = sentinel.display(),
        ),
        Some(&format!(
            r#"{{"providers":{{"demo":{{"apiKey":"!{sentinel} --models"}}}}}}"#,
            sentinel = sentinel.display(),
        )),
    );

    let path_val = format!("{}:/usr/bin:/bin", sentinel_dir.display());
    let marker_val = marker.to_string_lossy().into_owned();
    let planned = harness
        .launch_with_env(
            "shell",
            &[],
            &[
                ("PATH", &path_val),
                ("CREDENTIAL_SENTINEL_MARKER", &marker_val),
                ("SECRET", "should-not-be-read"),
            ],
        )
        .await
        .expect_planned();
    let notices = planned.notices_text();

    assert!(notices.contains(PI_WARN_HEADER), "{notices}");
    assert!(
        notices.contains("auth.json: provider=anthropic type=api_key fields=key"),
        "{notices}"
    );
    assert!(
        notices.contains("auth.json: provider=envprov type=api_key fields=env"),
        "{notices}"
    );
    assert!(
        notices.contains("models.json: provider=demo type=configuration fields=apiKey"),
        "{notices}"
    );

    assert!(
        !marker.exists(),
        "the launch executed a guest credential command: {:?}",
        std::fs::read_to_string(&marker)
    );
    assert!(
        !notices.contains("credential-sentinel"),
        "the sentinel path leaked:\n{notices}"
    );
    assert!(!notices.contains("--auth"), "a command leaked:\n{notices}");
    assert!(
        !notices.contains("SECRET"),
        "an env name leaked:\n{notices}"
    );
}
