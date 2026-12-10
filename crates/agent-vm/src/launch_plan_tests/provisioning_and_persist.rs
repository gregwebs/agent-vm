use std::path::{Path, PathBuf};

use super::harness::*;

const AIDER_PERSIST: &str = "[[tools]]\nname = \"aider\"\ncommand = \"/bin/echo\"\n\
     credentials = []\npersist = [\".aider.conf.yml\", \".cache/aider\"]\n";

const AIDER_PLAIN: &str =
    "[[tools]]\nname = \"aider\"\ncommand = \"/bin/echo\"\ncredentials = []\n";

const COMPILED_LINKS: [&str; 8] = [
    ".claude",
    ".claude.json",
    ".local/share/opencode",
    ".config/opencode",
    ".copilot",
    ".gitconfig",
    ".config/gh",
    ".bash_history",
];

#[tokio::test]
async fn a_codex_launch_provisions_openai_only() {
    let harness = PlanHarness::starter();
    let planned = harness.launch_default("codex").await.expect_planned();
    let config = &planned.config_json;
    let state = &planned.state_dir;

    assert!(
        !registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "a codex launch must not register the Anthropic secret"
    );
    let rules = config["network"]["intercept"]["rules"].as_array().unwrap();
    assert!(
        rules
            .iter()
            .all(|rule| rule["host"].as_str() != Some("platform.claude.com")),
        "a codex launch must not register an Anthropic intercept route"
    );
    assert!(
        !state.join("claude/.credentials.json").exists(),
        "a codex launch must not write the Claude placeholder"
    );
    let host_secrets = PathBuf::from(format!("{}.secrets", state.display()));
    assert!(
        !host_secrets.join("anthropic").exists(),
        "the host's Anthropic token must never be captured for codex"
    );
    assert!(
        std::fs::symlink_metadata(state.join("home/.claude"))
            .unwrap()
            .file_type()
            .is_symlink(),
        "the `.claude` guest-HOME link must remain (furniture is not a capability)"
    );
}

#[tokio::test]
async fn a_shell_launch_provisions_all_four_with_a_working_copilot() {
    let harness = PlanHarness::starter();
    let planned = harness.launch_default("shell").await.expect_planned();
    let config = &planned.config_json;
    let state = &planned.state_dir;

    let env_vars = registered_secret_env_vars(config);
    for expected in [
        "MSB_AGENT_VM_ANTHROPIC_UNUSED",
        "MSB_AGENT_VM_OPENAI_UNUSED",
        "MSB_AGENT_VM_OPENCODE_OPENAI_UNUSED",
        "MSB_AGENT_VM_COPILOT_UNUSED",
    ] {
        assert!(
            env_vars.contains(&expected),
            "shell missing {expected}: {env_vars:?}"
        );
    }
    let env = env_pairs(config);
    assert_eq!(
        env.iter()
            .find(|(key, _)| *key == "COPILOT_GITHUB_TOKEN")
            .map(|(_, value)| *value),
        Some("msb-copilot-placeholder-v2")
    );
    let copilot = read_json(&state.join("copilot/config.json")).expect("copilot config present");
    assert_eq!(copilot["github_token"], "msb-copilot-placeholder-v2");
}

#[tokio::test]
async fn no_default_verb_provisions_a_placeholder_without_its_substitution_entry() {
    for tool in DEFAULT_TOOLS {
        let harness = PlanHarness::starter();
        let planned = harness.launch_default(tool).await.expect_planned();
        let config = &planned.config_json;
        let state = &planned.state_dir;
        let registered = registered_secret_env_vars(config);
        let placeholder_requires_its_entry = [
            (
                state.join("claude/.credentials.json").exists(),
                "MSB_AGENT_VM_ANTHROPIC_UNUSED",
                "claude/.credentials.json",
            ),
            (
                state.join("codex/auth.json").exists(),
                "MSB_AGENT_VM_OPENAI_UNUSED",
                "codex/auth.json",
            ),
            (
                read_json(&state.join("copilot/config.json"))
                    .and_then(|value| value.get("github_token").cloned())
                    .is_some(),
                "MSB_AGENT_VM_COPILOT_UNUSED",
                "copilot/config.json",
            ),
            (
                read_json(&state.join("opencode/auth.json"))
                    .and_then(|value| value.get("openai").cloned())
                    .is_some(),
                "MSB_AGENT_VM_OPENCODE_OPENAI_UNUSED",
                "opencode/auth.json",
            ),
        ];
        for (placeholder_present, entry, file) in placeholder_requires_its_entry {
            assert_eq!(
                placeholder_present,
                registered.contains(&entry),
                "for {tool}: a placeholder in {file} must exist iff {entry} is registered",
            );
        }
    }
}

#[tokio::test]
async fn a_failed_copilot_capture_clears_the_stale_shell_placeholder() {
    let harness = PlanHarness::starter();

    let first = harness.launch_default("copilot").await.expect_planned();
    let state = first.state_dir;
    let copilot = read_json(&state.join("copilot/config.json")).expect("copilot config written");
    assert_eq!(copilot["github_token"], "msb-copilot-placeholder-v2");

    std::fs::remove_file(
        harness
            .home_root
            .join(".cache/claude-vm/copilot-token.json"),
    )
    .unwrap();

    let second = harness.launch_default("shell").await.expect_planned();
    let config = &second.config_json;
    assert!(
        !registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_COPILOT_UNUSED"),
        "no substitution entry was registered, so no secret may be"
    );
    let env = env_pairs(config);
    assert!(
        !env.iter().any(|(key, _)| *key == "COPILOT_GITHUB_TOKEN"),
        "an unsubstituted placeholder bearer must not be exported"
    );
    let copilot = read_json(&state.join("copilot/config.json")).unwrap();
    assert!(
        copilot.get("github_token").is_none(),
        "the stale placeholder must be cleared: {copilot}"
    );
}

#[tokio::test]
async fn a_dangling_tools_reference_fails_a_launch_but_not_doctor() {
    let harness = PlanHarness::new();
    harness.write_project("[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ntools = [\"nope\"]\n");

    let (err, _, _) = harness.launch_default("t").await.expect_error();
    let launch_err = format!("{err:#}");
    assert!(launch_err.contains("config:"), "{launch_err}");
    assert!(launch_err.contains(TYPO_REFERENCE_SENTENCE), "{launch_err}");
    assert!(
        !launch_err.contains("unrecognized subcommand"),
        "it must not degrade into clap's unrecognized-subcommand: {launch_err}"
    );

    let doctor = harness.doctor(&[]);
    assert!(doctor.result.is_err(), "doctor must fail on broken config");
    for heading in [
        "==> active microsandbox home",
        "==> host agent credentials",
        "==> tool configuration",
        "==> agent-vm doctor: available operations",
    ] {
        assert!(
            doctor.stdout.contains(heading),
            "missing {heading}: {}",
            doctor.stdout
        );
    }
    assert!(
        doctor.stdout.contains(TYPO_REFERENCE_SENTENCE),
        "the config section must render the failure: {}",
        doctor.stdout
    );
}

#[tokio::test]
async fn a_zero_provisioning_launch_boots_with_no_tls_overlay() {
    let harness = PlanHarness::new();
    harness.write_project(
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ninteractive_shell = true\ntools = []\n",
    );
    let planned = harness.launch_default("shell").await.expect_planned();
    let config = &planned.config_json;
    assert!(
        registered_secret_env_vars(config).is_empty(),
        "no provider is provisioned"
    );

    assert_default_deny_zero_provision_network(
        &config["network"],
        "zero-provisioning shell",
        false,
    );

    let sdk_default_policy =
        serde_json::to_value(&microsandbox_network::config::NetworkConfig::default().policy)
            .unwrap();
    assert_ne!(
        config["network"]["policy"], sdk_default_policy,
        "the launcher must not inherit the SDK default policy"
    );
    assert!(
        sdk_default_policy["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["destination"]["group"] == "public"),
        "the SDK default policy must still carry a public group"
    );
}

#[tokio::test]
async fn a_fallback_shell_under_a_custom_catalog_provisions_nothing() {
    let harness = PlanHarness::new();
    harness.write_user("[[tools]]\nname = \"solo\"\ncommand = \"/bin/echo\"\n");
    let planned = harness.launch_default("shell").await.expect_planned();
    let config = &planned.config_json;
    let env_vars = registered_secret_env_vars(config);
    assert!(
        !env_vars.contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED")
            && !env_vars.contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
        "the built-in fallback shell closes over its own file only: {env_vars:?}"
    );
    let state = &planned.state_dir;
    assert!(!state.join("claude/.credentials.json").exists());
    let host_secrets = PathBuf::from(format!("{}.secrets", state.display()));
    assert!(!host_secrets.join("anthropic").exists());
    assert_default_deny_zero_provision_network(&config["network"], "fallback shell", false);
}

#[tokio::test]
async fn host_credentials_are_never_bind_mounted_into_the_guest() {
    let harness = PlanHarness::starter();
    let planned = harness.launch_default("shell").await.expect_planned();
    let config = &planned.config_json;
    let state = &planned.state_dir;
    let secrets = PathBuf::from(format!("{}.secrets", state.display()));

    for provider in ["anthropic", "openai", "copilot"] {
        assert!(
            secrets.join(provider).exists(),
            "a shell launch must capture the host {provider} token, else this test proves nothing"
        );
    }

    let mut mounted_hosts: Vec<&str> = Vec::new();
    for mount in config["mounts"].as_array().unwrap() {
        let host = mount["host"].as_str().unwrap();
        mounted_hosts.push(host);
        assert!(
            !Path::new(host).starts_with(&secrets),
            "the host secret dir must never be bind-mounted; got {host}"
        );
    }
    assert!(
        mounted_hosts
            .iter()
            .any(|host| *host == state.to_string_lossy()),
        "the state dir must be a mount source: {mounted_hosts:?}"
    );
}

#[tokio::test]
async fn copilot_is_captured_despite_no_git() {
    for tool in ["copilot", "shell"] {
        let harness = PlanHarness::starter();
        let planned = harness.launch(tool, &["--no-git"]).await.expect_planned();
        let config = &planned.config_json;
        let env_vars = registered_secret_env_vars(config);
        assert!(
            env_vars.contains(&"MSB_AGENT_VM_COPILOT_UNUSED"),
            "{tool} --no-git must still capture Copilot from the device-flow cache: {env_vars:?}"
        );
        assert_eq!(
            env_pairs(config)
                .iter()
                .find(|(key, _)| *key == "COPILOT_GITHUB_TOKEN")
                .map(|(_, value)| *value),
            Some("msb-copilot-placeholder-v2"),
            "{tool} --no-git must still export COPILOT_GITHUB_TOKEN"
        );
    }
}

#[tokio::test]
async fn a_missing_required_host_credential_bails_before_boot() {
    let harness = PlanHarness::starter();
    std::fs::remove_file(harness.home_root.join(".claude/.credentials.json")).unwrap();
    let (err, _, streamed) = harness.launch_default("claude").await.expect_error();
    let rendered = format!("{err:#}\n{streamed}");
    assert!(
        rendered.contains("no usable Claude credential found on the host"),
        "claude must hard-bail with the actionable message:\n{rendered}"
    );

    let harness = PlanHarness::starter();
    std::fs::remove_file(harness.home_root.join(".codex/auth.json")).unwrap();
    let planned = harness.launch_default("codex").await.expect_planned();
    assert!(
        registered_secret_env_vars(&planned.config_json).is_empty(),
        "no OpenAI credential means nothing to register"
    );
    assert!(
        !planned.state_dir.join("codex/auth.json").exists(),
        "a placeholder must not appear without its substitution entry"
    );
}

#[tokio::test]
async fn a_shell_launch_with_no_host_credentials_wires_nothing() {
    let harness = PlanHarness::starter();
    for relative in [
        ".claude/.credentials.json",
        ".codex/auth.json",
        ".cache/claude-vm/copilot-token.json",
    ] {
        std::fs::remove_file(harness.home_root.join(relative)).unwrap();
    }
    let planned = harness.launch_default("shell").await.expect_planned();
    let config = &planned.config_json;
    assert!(
        registered_secret_env_vars(config).is_empty(),
        "nothing was captured, so nothing may be registered"
    );
    assert!(
        !env_pairs(config)
            .iter()
            .any(|(key, _)| *key == "COPILOT_GITHUB_TOKEN"),
        "an unwired Copilot must not export a placeholder bearer"
    );
    let state = &planned.state_dir;
    for rel in [
        "claude/.credentials.json",
        "codex/auth.json",
        "copilot/config.json",
    ] {
        assert!(!state.join(rel).exists(), "{rel} must not exist");
    }
    let secrets = PathBuf::from(format!("{}.secrets", state.display()));
    for provider in ["anthropic", "openai", "copilot"] {
        assert!(
            !secrets.join(provider).exists(),
            "{provider} must not be captured"
        );
    }
}

#[tokio::test]
async fn a_declared_persist_tool_links_into_state_and_stays_additive() {
    let harness = PlanHarness::new();
    harness.write_project(AIDER_PERSIST);

    let planned = harness.launch("aider", &[]).await.expect_planned();
    let state = &planned.state_dir;
    let snap = snapshot(state);

    assert_eq!(
        snap.get("link:.aider.conf.yml").map(String::as_str),
        Some("/agent-vm-state/persist/.aider.conf.yml")
    );
    assert_eq!(
        snap.get("link:.cache/aider").map(String::as_str),
        Some("/agent-vm-state/persist/.cache/aider")
    );
    assert!(
        state.join("persist/.cache").is_dir(),
        "the declared target's parent must exist"
    );
    for compiled in COMPILED_LINKS {
        assert!(
            snap.contains_key(&format!("link:{compiled}")),
            "the compiled link {compiled} must remain: {snap:?}"
        );
    }
}

#[tokio::test]
async fn root_mode_bakes_declared_persist_links_into_the_rootfs() {
    let harness = PlanHarness::new();
    harness.write_project(AIDER_PERSIST);

    let planned = harness.launch("aider", &["--root"]).await.expect_planned();
    let patches = planned.config_json["patches"].as_array().unwrap();

    let symlinks: Vec<(&str, &str)> = patches
        .iter()
        .filter_map(|patch| {
            patch.get("Symlink").map(|link| {
                (
                    link["target"].as_str().unwrap(),
                    link["link"].as_str().unwrap(),
                )
            })
        })
        .collect();
    let mkdirs: Vec<&str> = patches
        .iter()
        .filter_map(|patch| patch.get("Mkdir").and_then(|mkdir| mkdir["path"].as_str()))
        .collect();

    for expected in [
        (
            "/agent-vm-state/persist/.aider.conf.yml",
            "/root/.aider.conf.yml",
        ),
        ("/agent-vm-state/persist/.cache/aider", "/root/.cache/aider"),
        ("/agent-vm-state/claude", "/root/.claude"),
    ] {
        assert!(
            symlinks.contains(&expected),
            "missing {expected:?}: {symlinks:?}"
        );
    }
    assert!(
        mkdirs.contains(&"/root/.cache"),
        "missing /root/.cache: {mkdirs:?}"
    );
}

#[tokio::test]
async fn persist_is_additive_with_credential_links() {
    let harness = PlanHarness::new();
    harness.write_project(
        "[[tools]]\nname = \"mytool\"\ncommand = \"/bin/echo\"\ncredentials = [\"anthropic\"]\npersist = [\".x\"]\n",
    );

    let planned = harness.launch("mytool", &[]).await.expect_planned();
    let snap = snapshot(&planned.state_dir);
    assert!(snap.contains_key("link:.claude"), "{snap:?}");
    assert!(snap.contains_key("link:.claude.json"), "{snap:?}");
    assert_eq!(
        snap.get("link:.x").map(String::as_str),
        Some("/agent-vm-state/persist/.x")
    );
}

#[tokio::test]
async fn a_declared_persist_link_survives_a_second_launch() {
    let harness = PlanHarness::new();
    harness.write_project(AIDER_PERSIST);

    let first = harness.launch("aider", &[]).await.expect_planned();
    let state = first.state_dir;
    std::fs::write(state.join("persist/.aider.conf.yml"), "guest wrote this").unwrap();

    harness.launch("aider", &[]).await.expect_planned();
    let link = state.join("home/.aider.conf.yml");
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        PathBuf::from("/agent-vm-state/persist/.aider.conf.yml"),
        "the link must still resolve to the persist namespace"
    );
    assert_eq!(
        std::fs::read_to_string(state.join("persist/.aider.conf.yml")).unwrap(),
        "guest wrote this"
    );
}

#[tokio::test]
async fn a_pre_existing_home_file_is_migrated_into_the_persist_namespace() {
    let harness = PlanHarness::new();
    harness.write_project(AIDER_PLAIN);
    let first = harness.launch("aider", &[]).await.expect_planned();
    let state = first.state_dir;

    std::fs::write(state.join("home/.aider.conf.yml"), "old home content").unwrap();

    harness.write_project(AIDER_PERSIST);
    harness.launch("aider", &[]).await.expect_planned();
    assert_eq!(
        std::fs::read_to_string(state.join("persist/.aider.conf.yml")).unwrap(),
        "old home content",
        "the pre-existing content must be moved, not deleted"
    );
    assert_eq!(
        std::fs::read_link(state.join("home/.aider.conf.yml")).unwrap(),
        PathBuf::from("/agent-vm-state/persist/.aider.conf.yml")
    );
}

#[tokio::test]
async fn a_persist_path_shadowing_a_mount_under_home_is_rejected_before_boot() {
    let harness = PlanHarness::new();
    harness.write_project(
        "[[tools]]\nname = \"aider\"\ncommand = \"/bin/echo\"\ncredentials = []\npersist = [\"code\"]\n",
    );
    let guest = format!("{}/code", harness.home_root.display());
    let mount = format!("{}:{guest}", harness.project_root.display());

    let (err, _, streamed) = harness
        .launch("aider", &["--mount", &mount])
        .await
        .expect_error();
    let rendered = format!("{err:#}\n{streamed}");
    assert!(
        rendered.contains("would collide with the guest mount point"),
        "expected the mount-shadowing rejection: {rendered}"
    );
}

#[tokio::test]
async fn a_guest_planted_symlinked_ancestor_is_refused_before_boot() {
    let harness = PlanHarness::new();
    harness.write_project(
        "[[tools]]\nname = \"aider\"\ncommand = \"/bin/echo\"\ncredentials = []\npersist = [\".aider.conf.yml\"]\n",
    );
    let first = harness.launch("aider", &[]).await.expect_planned();
    let state = first.state_dir;

    let planted = harness.project_root.join("planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::create_dir_all(state.join("home")).unwrap();
    std::os::unix::fs::symlink(&planted, state.join("home/.cache")).unwrap();

    harness.write_project(
        "[[tools]]\nname = \"aider\"\ncommand = \"/bin/echo\"\ncredentials = []\npersist = [\".cache/aider\"]\n",
    );
    let (err, _, streamed) = harness.launch("aider", &[]).await.expect_error();
    let rendered = format!("{err:#}\n{streamed}");
    assert!(
        rendered.contains("symlink"),
        "expected the refusal: {rendered}"
    );
    assert!(
        std::fs::read_dir(&planted).unwrap().next().is_none(),
        "provisioning followed the planted symlink"
    );
}
