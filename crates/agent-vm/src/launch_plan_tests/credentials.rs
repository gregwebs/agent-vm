use std::path::PathBuf;

use super::canary::{RUNTIME_DISK_IMAGES, assert_no_canary_files};
use super::harness::*;

const ONE_YAML_TOOL: &str =
    "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\"]\n";

const YAML_ANTHROPIC: &str = "\
credentials:
  - service: anthropic
    apiKey:
      name: ANTHROPIC_API_KEY
      sentinelEnv: true
      inject:
        - domain: api.anthropic.com
          header: x-api-key
          format: \"%s\"
";

const VALID_MY_SERVICE_YAML: &str = "\
credentials:
  - service: my-service
    apiKey:
      name: MY_SERVICE_KEY
      sentinelEnv: true
      inject: [{domain: api.my-service.example, header: x-api-key, format: \"%s\"}]
";

const IMAGE_METADATA_REFUSAL: &str = "the boot image's environment could not be read, so agent-vm cannot verify that a `sentinelEnv: false` variable is unset in the guest";
const ENV_UNSET_REASON: &str = "the host environment variable `MY_SERVICE_KEY` selected by `my-service` (`source: env`) was unset or empty when agent-vm started; export it before launching";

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

fn env_yaml(required: bool, sentinel: bool) -> String {
    format!(
        "credentials:\n  - service: my-service\n    source: env\n    required: {required}\n    apiKey:\n      name: MY_SERVICE_KEY\n      sentinelEnv: {sentinel}\n      inject: [{{domain: api.my-service.example, scheme: bearer}}]\n"
    )
}

fn env_harness(required: bool, sentinel: bool) -> PlanHarness {
    let h = PlanHarness::new();
    if !sentinel {
        // Tests of `sentinelEnv: false` fail-closed exercise LaunchPlan::prepare's
        // image_env check when image metadata is unreadable.
        // Callers can override h.image_env as needed.
    }
    h.write_user(ONE_YAML_TOOL);
    write_credentials(&h.home_root, &env_yaml(required, sentinel));
    h
}

#[tokio::test]
async fn requested_name_without_an_authorization_fails_the_launch() {
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    let (err, _, _) = harness.launch("t", &[]).await.expect_error();
    let msg = format!("{err:#}");
    assert!(msg.contains("my-service"), "{msg}");
    assert!(msg.contains("credentials.yaml"), "{msg}");
    assert!(msg.contains("built-in credential provider"), "{msg}");
}

#[tokio::test]
async fn a_launch_that_requests_no_credential_never_reads_the_authorization_file() {
    let harness = PlanHarness::new();
    harness.write_user("[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = []\ncredentials = []\n");
    write_credentials(
        &harness.home_root,
        "credentials: [this is not a list of entries\n",
    );
    let planned = harness.launch("t", &[]).await.expect_planned();
    let notices = planned.notices_text();
    assert!(
        !notices.contains("credentials.yaml"),
        "the authorization file was read for a launch that requests nothing: {notices}"
    );
}

#[tokio::test]
async fn malformed_credentials_yaml_fails_the_launch_with_a_redacted_message() {
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    let canary = "sk-CANARY-6f2a1b3c4d5e6071829304a5b6c7d8e9";
    write_credentials(
        &harness.home_root,
        &format!(
            "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject:\n        - domain: \"{canary}/x\"\n          header: x-api-key\n          format: \"%s\"\n"
        ),
    );
    let (err, _, streamed) = harness.launch("t", &[]).await.expect_error();
    let rendered = format!("{err:#}\n{streamed}");
    assert!(rendered.contains("credentials.yaml"), "{rendered}");
    assert!(
        rendered.contains("credentials[0].apiKey.inject[0].domain")
            && rendered.contains("must not contain a path"),
        "{rendered}"
    );
    assert!(
        !rendered.contains(canary),
        "the launch echoed file content: {rendered}"
    );
}

#[tokio::test]
async fn an_owned_credential_name_is_never_forwarded_from_the_host() {
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: OPENAI_API_KEY\n      sentinelEnv: true\n      inject: [{domain: api.my-service.example, header: x-api-key, format: \"%s\"}]\n",
    );
    let canary = "sk-host-real-canary-3f1a2b4c5d6e7f8091a2b3c4d5e6f708";
    let planned = harness
        .launch_with_env(
            "t",
            &[],
            &[
                ("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-test-owned-value"),
                ("OPENAI_API_KEY", canary),
            ],
        )
        .await
        .expect_planned();
    let env = env_pairs(&planned.config_json);
    assert!(
        env.iter()
            .any(|(key, value)| *key == "OPENAI_API_KEY" && *value == "proxy-managed"),
        "the sentinel was not published last: {env:?}"
    );
    assert!(
        !env.iter().any(|(_, value)| *value == canary),
        "the host's real key was forwarded: {env:?}"
    );
    assert!(
        !planned.notices_text().contains(canary),
        "the value leaked to notices: {}",
        planned.notices_text()
    );
}

#[tokio::test]
async fn a_sentinel_false_credential_fails_closed_when_image_metadata_is_unreadable() {
    let mut harness = PlanHarness::new();
    harness.image_env = None;
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject:\n        - domain: api.my-service.example\n          header: x-api-key\n          format: \"%s\"\n",
    );
    let (err, _, streamed) = harness.launch("t", &[]).await.expect_error();
    let rendered = format!("{err:#}\n{streamed}");
    assert!(rendered.contains(IMAGE_METADATA_REFUSAL), "{rendered}");
    assert!(
        rendered.contains("Alternatively declare") && rendered.contains("`sentinelEnv: true`"),
        "{rendered}"
    );
}

#[tokio::test]
async fn a_same_named_authorization_replaces_the_built_in_but_not_its_configuration() {
    let harness = PlanHarness::starter();
    write_credentials(&harness.home_root, YAML_ANTHROPIC);
    let planned = harness
        .launch_with_env(
            "claude",
            &[],
            &[
                ("AGENT_VM_TEST_CREDENTIAL", "anthropic=sk-test-replacement"),
                ("ANTHROPIC_API_KEY", "sk-host-raw-must-not-reach-the-guest"),
            ],
        )
        .await
        .expect_planned();
    let config = &planned.config_json;
    let state = &planned.state_dir;

    assert!(
        !registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "the built-in substitution entry must not be registered"
    );
    assert!(
        !state.join("claude/.credentials.json").exists(),
        "the built-in placeholder must not be provisioned"
    );
    assert!(
        !intercept_rule_hosts(config).contains(&"platform.claude.com"),
        "the built-in OAuth refresh route must not be registered"
    );

    let creds = &config["network"]["secrets"]["header_credentials"];
    assert_eq!(creds[0]["reference"], "anthropic");
    assert_eq!(creds[0]["origin"]["host"], "api.anthropic.com");
    assert_eq!(creds[0]["header"], "x-api-key");
    let env = env_pairs(config);
    assert_eq!(
        env.iter()
            .find(|(key, _)| *key == "ANTHROPIC_API_KEY")
            .map(|(_, value)| *value),
        Some("proxy-managed"),
        "D10: the sentinel, never the host's raw value"
    );
    assert!(
        !env.iter()
            .any(|(_, value)| *value == "sk-host-raw-must-not-reach-the-guest"),
        "the host's raw key reached the guest env: {env:?}"
    );
    let host_secrets = PathBuf::from(format!("{}.secrets", state.display()));
    for root in [state, &host_secrets] {
        assert_no_file_contains(root, "sk-test-replacement");
        assert_no_file_contains(root, "sk-host-raw-must-not-reach-the-guest");
    }

    assert!(read_json(&state.join("claude/settings.json")).is_some());
    assert!(read_json(&state.join("claude.json")).is_some());
    assert!(
        std::fs::symlink_metadata(state.join("home/.claude"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "the `.claude` guest-HOME link is furniture and must remain"
    );
}

#[tokio::test]
async fn replacing_a_built_in_clears_the_placeholder_an_earlier_launch_left() {
    let harness = PlanHarness::starter();
    let first = harness.launch_default("claude").await.expect_planned();
    let state = first.state_dir.clone();
    assert!(
        state.join("claude/.credentials.json").exists(),
        "launch 1 wires the built-in placeholder"
    );
    let host_secrets = PathBuf::from(format!("{}.secrets", state.display()));
    assert!(
        host_secrets.join("anthropic").exists(),
        "launch 1 captured the real host credential to disk (S6/R8)"
    );

    write_credentials(&harness.home_root, YAML_ANTHROPIC);
    let _second = harness
        .launch_with_env(
            "claude",
            &[],
            &[("AGENT_VM_TEST_CREDENTIAL", "anthropic=sk-test-replacement")],
        )
        .await
        .expect_planned();
    assert!(
        !state.join("claude/.credentials.json").exists(),
        "the stale built-in placeholder must be cleared (ADR-0017)"
    );
    assert!(
        host_secrets.join("anthropic").exists(),
        "a replacement must not delete the earlier launch's host token copy (S6)"
    );
}

#[tokio::test]
async fn an_unrequested_authorization_leaves_the_built_in_alone() {
    let harness = PlanHarness::starter();
    write_credentials(&harness.home_root, YAML_ANTHROPIC);
    let planned = harness.launch_default("codex").await.expect_planned();
    assert_matches_golden("codex", &planned.observation(&harness));
}

async fn assert_the_override_does_not_bypass(
    harness: &PlanHarness,
    tool: &str,
    envs: &[(&str, &str)],
    reason: &str,
) {
    for extra in [&[][..], &["--allow-missing-credentials"][..]] {
        let (err, _, streamed) = harness
            .launch_with_env(tool, extra, envs)
            .await
            .expect_error();
        let rendered = format!("{err:#}\n{streamed}");
        assert!(
            rendered.contains(reason),
            "flag={extra:?} did not name this row's reason {reason:?}: {rendered}"
        );
    }
}

#[tokio::test]
async fn the_override_does_not_bypass_a_malformed_authorization_file() {
    let canary = "sk-CANARY-6f2a1b3c4d5e6071829304a5b6c7d8e9";
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        &format!(
            "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject:\n        - domain: \"{canary}/x\"\n          header: x-api-key\n          format: \"%s\"\n"
        ),
    );
    assert_the_override_does_not_bypass(
        &harness,
        "t",
        &[],
        "credentials[0].apiKey.inject[0].domain",
    )
    .await;

    let control = PlanHarness::new();
    control.write_user(ONE_YAML_TOOL);
    write_credentials(&control.home_root, VALID_MY_SERVICE_YAML);
    control
        .launch_with_env(
            "t",
            &[],
            &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-control-value")],
        )
        .await
        .expect_planned();
}

#[tokio::test]
async fn the_override_does_not_bypass_an_unsupported_field() {
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: my-service\n    permissions:\n      network: [x]\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject: [{domain: api.my-service.example, header: x-api-key, format: \"%s\"}]\n",
    );
    assert_the_override_does_not_bypass(&harness, "t", &[], "`permissions` is not supported").await;
}

#[tokio::test]
async fn the_override_does_not_bypass_a_wildcard_destination() {
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject: [{domain: \"*.example.com\", header: x-api-key, format: \"%s\"}]\n",
    );
    assert_the_override_does_not_bypass(&harness, "t", &[], "wildcards are not supported").await;
}

#[tokio::test]
async fn the_override_does_not_bypass_a_group_writable_authorization_file() {
    use std::os::unix::fs::PermissionsExt as _;
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(&harness.home_root, VALID_MY_SERVICE_YAML);
    let path = harness.home_root.join(".config/agent-vm/credentials.yaml");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert_the_override_does_not_bypass(
        &harness,
        "t",
        &[],
        "group- or other-writable; refusing to trust it",
    )
    .await;
}

#[tokio::test]
async fn the_override_does_not_bypass_a_rejected_stored_value() {
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(&harness.home_root, VALID_MY_SERVICE_YAML);
    assert_the_override_does_not_bypass(
        &harness,
        "t",
        &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-trailing-space ")],
        "cannot be used",
    )
    .await;
}

#[tokio::test]
async fn the_override_does_not_bypass_unreadable_image_metadata() {
    let mut harness = PlanHarness::new();
    harness.image_env = None;
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject:\n        - domain: api.my-service.example\n          header: x-api-key\n          format: \"%s\"\n",
    );
    assert_the_override_does_not_bypass(&harness, "t", &[], IMAGE_METADATA_REFUSAL).await;
}

#[tokio::test]
async fn the_override_does_not_bypass_a_tool_env_conflict() {
    let harness = PlanHarness::new();
    harness.write_user(
        "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\"]\nenv = { MY_SERVICE_KEY = \"x\" }\n",
    );
    write_credentials(&harness.home_root, VALID_MY_SERVICE_YAML);
    assert_the_override_does_not_bypass(
        &harness,
        "t",
        &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-value")],
        "`MY_SERVICE_KEY`, which is owned by an authorized credential",
    )
    .await;
}

#[tokio::test]
async fn the_override_does_not_bypass_a_built_in_missing_credential() {
    let harness = PlanHarness::starter();
    std::fs::remove_file(harness.home_root.join(".claude/.credentials.json")).unwrap();
    assert_the_override_does_not_bypass(
        &harness,
        "claude",
        &[],
        "no usable Claude credential found on the host",
    )
    .await;
}

#[tokio::test]
async fn the_override_skips_an_unauthorized_request_and_still_boots() {
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    let planned = harness
        .launch("t", &["--allow-missing-credentials"])
        .await
        .expect_planned();
    let rendered = planned.notices_text();
    assert!(rendered.contains("my-service"), "{rendered}");
    assert!(
        rendered.contains("--allow-missing-credentials"),
        "{rendered}"
    );
}

#[tokio::test]
async fn the_override_warns_and_proceeds_for_an_unavailable_required_credential() {
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: my-service\n    required: true\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject: [{domain: api.my-service.example, header: x-api-key, format: \"%s\"}]\n",
    );
    let planned = harness
        .launch_with_env(
            "t",
            &["--allow-missing-credentials"],
            &[("AGENT_VM_TEST_CREDENTIAL", "my-other-service=sk-x")],
        )
        .await
        .expect_planned();
    let rendered = planned.notices_text();
    assert!(
        rendered.contains("warning: no value is stored in the system keychain for `my-service`"),
        "{rendered}"
    );
    assert!(
        rendered.contains("; continuing without it because --allow-missing-credentials was passed"),
        "the withheld credential must be rendered as a warning, not a fatal error: {rendered}"
    );
}

#[tokio::test]
async fn a_replaced_provider_does_not_inherit_the_built_in_requirement() {
    let harness = PlanHarness::starter();
    std::fs::remove_file(harness.home_root.join(".claude/.credentials.json")).unwrap();
    write_credentials(&harness.home_root, YAML_ANTHROPIC);
    let planned = harness
        .launch_with_env(
            "claude",
            &[],
            &[("AGENT_VM_TEST_CREDENTIAL", "anthropic=sk-test-replacement")],
        )
        .await
        .expect_planned();
    let rendered = planned.notices_text();
    assert!(
        !rendered.contains("no usable Claude credential found on the host"),
        "a replaced provider must not inherit the built-in requirement: {rendered}"
    );
}

#[tokio::test]
async fn a_renamed_replacement_does_not_forward_the_hosts_raw_key() {
    let harness = PlanHarness::starter();
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: anthropic\n    apiKey:\n      name: MY_KEY\n      sentinelEnv: true\n      inject: [{domain: api.anthropic.example, header: x-api-key, format: \"%s\"}]\n",
    );
    let canary = "sk-CANARY-163-renamed";
    let planned = harness
        .launch_with_env(
            "claude",
            &[],
            &[
                ("AGENT_VM_TEST_CREDENTIAL", "anthropic=sk-test-replacement"),
                ("ANTHROPIC_API_KEY", canary),
            ],
        )
        .await
        .expect_planned();
    let rendered = planned.notices_text();
    assert!(!rendered.contains(canary));
    assert!(!rendered.contains("still forwarded"));
    assert!(
        !env_pairs(&planned.config_json)
            .iter()
            .any(|(name, _)| *name == "ANTHROPIC_API_KEY")
    );
}

#[tokio::test]
async fn a_same_named_replacement_does_not_warn_about_raw_forwarding() {
    let harness = PlanHarness::starter();
    write_credentials(&harness.home_root, YAML_ANTHROPIC);
    let planned = harness
        .launch_with_env(
            "claude",
            &[],
            &[
                ("AGENT_VM_TEST_CREDENTIAL", "anthropic=sk-test-replacement"),
                ("ANTHROPIC_API_KEY", "sk-host-canary-must-not-be-forwarded"),
            ],
        )
        .await
        .expect_planned();
    let rendered = planned.notices_text();
    assert!(!rendered.contains("is still forwarded"), "{rendered}");
    assert_eq!(
        env_pairs(&planned.config_json)
            .iter()
            .find(|(key, _)| *key == "ANTHROPIC_API_KEY")
            .map(|(_, value)| *value),
        Some("proxy-managed")
    );
}

#[tokio::test]
async fn a_sentinel_opencode_replacement_publishes_the_key_but_retires_the_model_pin() {
    let harness = PlanHarness::new();
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: opencode-static\n    apiKey:\n      name: OPENAI_API_KEY\n      sentinelEnv: true\n      inject: [{domain: api.openai.com, header: authorization, format: \"Bearer %s\"}]\n",
    );
    harness.write_project(
        "[[tools]]\nname = \"oc\"\ncommand = \"/bin/echo\"\ncredentials = [\"opencode-static\"]\n",
    );
    let planned = harness
        .launch_with_env(
            "oc",
            &[],
            &[(
                "AGENT_VM_TEST_CREDENTIAL",
                "opencode-static=sk-test-replacement",
            )],
        )
        .await
        .expect_planned();
    assert_eq!(
        env_pairs(&planned.config_json)
            .iter()
            .find(|(key, _)| *key == "OPENAI_API_KEY")
            .map(|(_, value)| *value),
        Some("proxy-managed"),
        "the authorization owns OPENAI_API_KEY, so the sentinel must be published: {:?}",
        env_pairs(&planned.config_json)
    );
    let opencode: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(planned.state_dir.join("opencode-config/opencode.json")).unwrap(),
    )
    .unwrap();
    assert!(
        opencode.get("model").is_none(),
        "the pin is retired for a replaced provider: {opencode}"
    );
    assert_eq!(opencode["autoupdate"], serde_json::json!(false));
}

#[tokio::test]
async fn a_replaced_copilot_still_gets_its_trust_configuration_and_no_token() {
    let harness = PlanHarness::starter();
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: copilot\n    apiKey:\n      name: COPILOT_TOKEN\n      sentinelEnv: true\n      inject: [{domain: api.githubcopilot.com, scheme: bearer}]\n",
    );
    let planned = harness
        .launch_with_env(
            "copilot",
            &[],
            &[("AGENT_VM_TEST_CREDENTIAL", "copilot=sk-test-replacement")],
        )
        .await
        .expect_planned();
    let config = &planned.config_json;
    let state = &planned.state_dir;

    let copilot = read_json(&state.join("copilot/config.json"))
        .expect("a replaced Copilot must still get its trust configuration");
    assert_eq!(copilot["trusted_folders"], serde_json::json!(["/"]));
    assert!(
        copilot.get("github_token").is_none(),
        "no placeholder may be written for a replaced provider: {copilot}"
    );
    assert!(
        std::fs::symlink_metadata(state.join("home/.copilot"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "the `.copilot` guest-HOME link must remain"
    );

    assert!(
        !registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_COPILOT_UNUSED"),
        "the built-in substitution entry must not be registered"
    );
    let env = env_pairs(config);
    assert!(
        !env.iter().any(|(key, _)| *key == "COPILOT_GITHUB_TOKEN"),
        "the built-in placeholder bearer must not be exported: {env:?}"
    );
    assert_eq!(
        env.iter()
            .find(|(key, _)| *key == "COPILOT_TOKEN")
            .map(|(_, value)| *value),
        Some("proxy-managed"),
        "the authorization owns COPILOT_TOKEN, so its sentinel must be published"
    );
}

#[test]
#[should_panic(expected = "canary in durable file")]
fn the_canary_sweep_reads_files_larger_than_any_size_cap() {
    let dir = tempfile::tempdir().unwrap();
    let canary = "sk-CANARY-202-sweep-control";
    let mut bytes = vec![b'x'; 9 * 1024 * 1024];
    bytes.extend_from_slice(canary.as_bytes());
    std::fs::write(dir.path().join("not-a-disk-image.bin"), &bytes).unwrap();
    assert_no_canary_files(dir.path(), canary);
}

#[test]
fn the_canary_sweep_skips_only_the_runtimes_own_images() {
    let dir = tempfile::tempdir().unwrap();
    let canary = "sk-CANARY-202-sweep-image";
    for image in RUNTIME_DISK_IMAGES {
        let mut bytes = vec![0u8; 9 * 1024 * 1024];
        bytes.extend_from_slice(canary.as_bytes());
        std::fs::write(dir.path().join(image), &bytes).unwrap();
    }
    assert_no_canary_files(dir.path(), canary);
}

#[tokio::test]
async fn an_env_source_with_sentinel_false_fails_closed_on_unreadable_image_metadata_without_echo()
{
    let mut h = env_harness(false, false);
    h.image_env = None;
    let canary = "sk-CANARY-163-s2";
    let (err, _, streamed) = h
        .launch_with_env("t", &[], &[("MY_SERVICE_KEY", canary)])
        .await
        .expect_error();
    let rendered = format!("{err:#}\n{streamed}");
    assert!(rendered.contains(IMAGE_METADATA_REFUSAL), "{rendered}");
    assert!(
        rendered.contains("Alternatively declare") && rendered.contains("`sentinelEnv: true`"),
        "{rendered}"
    );
    assert!(!rendered.contains(canary), "{rendered}");
    assert_no_canary_files(&h.state_root, canary);

    for (source, argv, envs) in [
        ("cli", vec!["--image", "../rootfs"], vec![]),
        ("env", vec![], vec![("AGENT_VM_IMAGE_TAG", "../rootfs")]),
    ] {
        let (err, _, streamed) = h.launch_argv("t", &argv, &envs).await.expect_error();
        let rendered = format!("{err:#}\n{streamed}");
        assert!(
            rendered.contains(IMAGE_METADATA_REFUSAL),
            "{source}: {rendered}"
        );
        assert!(
            rendered.contains("Alternatively declare") && rendered.contains("`sentinelEnv: true`"),
            "{source}: the alternative must be offered: {rendered}"
        );
        assert!(
            !rendered.contains("agent-vm image pull"),
            "{source}: a local launch must not recommend refresh: {rendered}"
        );
        assert!(!rendered.contains(canary), "{source}: {rendered}");
        assert_no_canary_files(&h.state_root, canary);
    }
}

async fn assert_unset_stage(required: bool, extra: &[&str], envs: &[(&str, &str)]) {
    let h = env_harness(required, true);
    let outcome = h.launch_with_env("t", extra, envs).await;
    let rescued = !extra.is_empty();
    if !required || rescued {
        let planned = outcome.expect_planned();
        let rendered = planned.notices_text();
        let suffix = if required {
            "; continuing without it because --allow-missing-credentials was passed"
        } else {
            "; continuing without it"
        };
        assert!(
            rendered.contains(&format!("warning: {ENV_UNSET_REASON}{suffix}")),
            "{rendered}"
        );
        assert!(!rendered.contains("sk-CANARY-163-s3"));
    } else {
        let (err, _, streamed) = outcome.expect_error();
        let rendered = format!("{err:#}\n{streamed}");
        assert!(rendered.contains(ENV_UNSET_REASON), "{rendered}");
        assert!(!rendered.contains(&format!("warning: {ENV_UNSET_REASON}")));
        assert!(!rendered.contains(IMAGE_METADATA_REFUSAL));
        assert!(!rendered.contains("sk-CANARY-163-s3"));
    }
}

#[tokio::test]
async fn an_unset_optional_env_source_warns_and_proceeds_to_the_image_metadata_guard() {
    assert_unset_stage(
        false,
        &[],
        &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-CANARY-163-s3")],
    )
    .await;
}

#[tokio::test]
async fn an_unset_required_env_source_fails_before_the_image_stage() {
    assert_unset_stage(
        true,
        &[],
        &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-CANARY-163-s3")],
    )
    .await;
}

#[tokio::test]
async fn an_unset_required_env_source_with_the_override_warns_and_proceeds_to_the_image_metadata_guard()
 {
    assert_unset_stage(
        true,
        &["--allow-missing-credentials"],
        &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-CANARY-163-s3")],
    )
    .await;
}

#[tokio::test]
async fn an_empty_env_value_is_unset_but_a_malformed_one_is_refused() {
    assert_unset_stage(false, &[], &[("MY_SERVICE_KEY", "")]).await;
    for extra in [&[][..], &["--allow-missing-credentials"][..]] {
        let h = env_harness(false, true);
        let (err, _, streamed) = h
            .launch_with_env("t", extra, &[("MY_SERVICE_KEY", " sk-CANARY-163-s4")])
            .await
            .expect_error();
        let rendered = format!("{err:#}\n{streamed}");
        assert!(rendered.contains("MY_SERVICE_KEY"), "{rendered}");
        assert!(rendered.contains("leading or trailing space"), "{rendered}");
        assert!(!rendered.contains("sk-CANARY-163-s4"), "{rendered}");
        assert!(!rendered.contains(IMAGE_METADATA_REFUSAL), "{rendered}");
    }
}

#[tokio::test]
async fn an_unset_env_source_does_not_fall_back_to_a_stored_value() {
    let h = env_harness(false, true);
    h.write_user(&ONE_YAML_TOOL.replace("[\"my-service\"]", "[\"my-service\", \"other-service\"]"));
    write_credentials(
        &h.home_root,
        &(env_yaml(false, true)
            + "  - service: other-service\n    apiKey:\n      name: OTHER_SERVICE_KEY\n      inject: [{domain: api.other.example, scheme: bearer}]\n"),
    );
    let planned = h
        .launch_with_env(
            "t",
            &[],
            &[(
                "AGENT_VM_TEST_CREDENTIAL",
                "my-service=sk-CANARY-163-keychain",
            )],
        )
        .await
        .expect_planned();
    let rendered = planned.notices_text();
    assert!(
        rendered.contains(&format!(
            "warning: {ENV_UNSET_REASON}; continuing without it"
        )),
        "{rendered}"
    );
    assert!(
        rendered.contains("warning: no value is stored in the system keychain for `other-service`"),
        "{rendered}"
    );
    assert!(!rendered.contains("sk-CANARY-163-keychain"));
}

#[tokio::test]
async fn host_api_key_variables_are_never_forwarded() {
    let h = PlanHarness::starter();
    let planned = h
        .launch_with_env(
            "claude",
            &[],
            &[
                ("ANTHROPIC_API_KEY", "sk-CANARY-163-anthropic"),
                ("OPENAI_API_KEY", "sk-CANARY-163-openai"),
            ],
        )
        .await
        .expect_planned();
    let rendered = planned.notices_text();
    assert!(!rendered.contains("sk-CANARY-163-"));
    assert!(
        !env_pairs(&planned.config_json).iter().any(|(name, _)| [
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY"
        ]
        .contains(name))
    );
    assert!(
        registered_secret_env_vars(&planned.config_json).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED")
    );
}

#[tokio::test]
async fn the_override_does_not_bypass_an_unknown_source() {
    let h = env_harness(false, true);
    write_credentials(
        &h.home_root,
        &env_yaml(false, true).replace("source: env", "source: vault"),
    );
    assert_the_override_does_not_bypass(&h, "t", &[], "`source` must be `keychain`").await;
}
