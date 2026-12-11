use std::path::{Path, PathBuf};

use super::harness::*;

const GENERIC_HOME_LINKS: [(&str, &str); 9] = [
    (".bash_history", "/agent-vm-state/bash_history"),
    (".claude", "/agent-vm-state/claude"),
    (".claude.json", "/agent-vm-state/claude.json"),
    (".config/gh", "/agent-vm-state/gh-config"),
    (".config/opencode", "/agent-vm-state/opencode-config"),
    (".copilot", "/agent-vm-state/copilot"),
    (".gitconfig", "/agent-vm-state/gitconfig"),
    (".local/share/opencode", "/agent-vm-state/opencode"),
    (".pi", "/agent-vm-state/pi"),
];

const FORBIDDEN_PROVIDER_STATE: [&str; 6] = [
    "claude/.credentials.json",
    "claude/settings.json",
    "codex/auth.json",
    "codex/config.toml",
    "copilot/config.json",
    "opencode-config/opencode.json",
];

const FORBIDDEN_DECLARED_PERSIST: [&str; 2] = ["probe-state", "shell-state"];
const DECLARED_PERSIST_NAMESPACE: &str = "persist";

fn assert_path_absent(path: &Path, context: &str) {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!(
            "{context}: could not observe {} ({}); absence not proven",
            path.display(),
            error
        ),
        Ok(_) => panic!("{context}: {} must not exist", path.display()),
    }
}

fn collect_symlink_paths(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
        let path = entry.path();
        let file_type = entry.file_type().unwrap();
        if file_type.is_symlink() {
            out.push(path);
        } else if file_type.is_dir() {
            collect_symlink_paths(&path, out);
        }
    }
}

fn write_generic_home_furniture(state: &Path) {
    for (name, target) in GENERIC_HOME_LINKS {
        let path = state.join("home").join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, &path).unwrap();
    }
}

fn assert_chrome_mcp_entry_not_provisioned(state: &Path, context: &str) {
    let path = state.join("claude.json");
    match std::fs::read(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!(
            "{context}: could not observe {} ({}); absence not proven",
            path.display(),
            error
        ),
        Ok(bytes) => {
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                panic!("{context}: {} is not JSON: {error}", path.display())
            });
            assert!(
                json.pointer("/mcpServers/chrome-devtools").is_none(),
                "{context}: the launcher-owned Chrome MCP entry must not be provisioned: {json}"
            );
        }
    }
}

fn assert_opencode_auth_cleared(state: &Path, context: &str) {
    let path = state.join("opencode/auth.json");
    match std::fs::read(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!(
            "{context}: could not observe {} ({}); absence not proven",
            path.display(),
            error
        ),
        Ok(bytes) => {
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                panic!("{context}: {} is not JSON: {error}", path.display())
            });
            let object = json.as_object().unwrap_or_else(|| {
                panic!("{context}: {} is not a JSON object: {json}", path.display())
            });
            assert!(
                object.is_empty(),
                "{context}: no OpenCode provider entry may be provisioned: {json}"
            );
        }
    }
}

fn assert_direct_state_is_unprovisioned(state: &Path, context: &str) {
    let mut expected: Vec<PathBuf> = Vec::new();
    for (name, target) in GENERIC_HOME_LINKS {
        let path = state.join("home").join(name);
        match std::fs::read_link(&path) {
            Ok(actual) => assert_eq!(
                actual.to_string_lossy(),
                target,
                "{context}: home link {name} must target {target}"
            ),
            Err(error) => panic!(
                "{context}: home link {name} is missing or unreadable ({}); the furniture oracle \
                 cannot pass vacuously",
                error
            ),
        }
        expected.push(path);
    }
    let mut found = Vec::new();
    collect_symlink_paths(&state.join("home"), &mut found);
    found.sort();
    for path in &found {
        assert!(
            expected.contains(path),
            "{context}: unexpected guest HOME link {} (generic furniture is exact)",
            path.display()
        );
    }
    for name in FORBIDDEN_DECLARED_PERSIST {
        assert_path_absent(&state.join("home").join(name), context);
        assert_path_absent(&state.join(DECLARED_PERSIST_NAMESPACE).join(name), context);
    }
    for relative in FORBIDDEN_PROVIDER_STATE {
        assert_path_absent(&state.join(relative), context);
    }
    let host_secrets = PathBuf::from(format!("{}.secrets", state.display()));
    for provider in ["anthropic", "openai", "copilot"] {
        assert_path_absent(&host_secrets.join(provider), context);
    }
    assert_chrome_mcp_entry_not_provisioned(state, context);
    assert_opencode_auth_cleared(state, context);
}

fn assert_direct_zero_provision(planned: &PlannedLaunch, context: &str) {
    let config = &planned.config_json;
    assert_default_deny_zero_provision_network(&config["network"], context, false);
    assert!(
        registered_secret_env_vars(config).is_empty(),
        "{context}: no provider is provisioned"
    );

    let keys: Vec<&str> = env_pairs(config).into_iter().map(|(key, _)| key).collect();
    for forbidden in [
        "CODEX_HOME",
        "COPILOT_GITHUB_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_BASE_URL",
        "CLAUDE_CONFIG_DIR",
        "OPENCODE_CONFIG",
    ] {
        assert!(
            !keys.contains(&forbidden),
            "{context}: {forbidden} must not reach the guest: {keys:?}"
        );
    }

    assert_direct_state_is_unprovisioned(&planned.state_dir, context);

    let notices = planned.notices_text();
    assert!(
        notices.contains("==> Agent credentials: <none>"),
        "{context}: {notices}"
    );
    assert!(
        !notices.contains("request(s) allowed"),
        "{context}: no declared request report: {notices}"
    );
}

#[tokio::test]
async fn direct_run_of_a_catalog_tool_name_provisions_nothing() {
    let harness = PlanHarness::new();
    let options = ["--no-git"];
    let planned = harness
        .direct(DirectInvocation {
            form: Form::Run,
            options: &options,
            vector: &["claude", "--x"],
            envs: &[],
        })
        .await
        .expect_planned();
    assert_direct_zero_provision(&planned, "run claude --x");

    let command = planned.guest_command();
    assert_eq!(
        command, "claude --x",
        "the guest command must be the literal program and argv"
    );
    assert!(
        !command.contains("--dangerously-skip-permissions"),
        "the claude catalog default must not be inserted: {command}"
    );

    assert_matches_golden("direct-run", &planned.observation(&harness));
}

#[tokio::test]
async fn both_direct_spellings_share_one_observation() {
    let mut observations = Vec::new();
    for form in DIRECT_FORMS {
        let harness = PlanHarness::new();
        let planned = harness
            .direct(DirectInvocation {
                form,
                options: &["--memory", "3", "--no-git"],
                vector: &["claude", "--x"],
                envs: &[],
            })
            .await
            .expect_planned();
        assert_direct_zero_provision(&planned, &format!("{form:?}"));
        let config = planned.normalized_config(&harness);
        assert_eq!(planned.guest_command(), "claude --x", "{form:?}");
        assert_eq!(
            config["resources"]["max_memory_mib"],
            serde_json::json!(3 * 1024),
            "{form:?}"
        );
        assert_eq!(
            config["resources"]["memory_mib"],
            serde_json::json!(512),
            "{form:?}: --memory sets the ceiling, not the boot commitment"
        );
        assert!(
            planned
                .notices_text()
                .contains("; 512..=3072 MiB, 1..=2 vCPU)"),
            "{form:?}: {}",
            planned.notices_text()
        );
        observations.push(planned.observation(&harness));
    }
    assert_eq!(observations[0], observations[1]);
}

#[tokio::test]
async fn conflicting_terminal_flags_are_refused_before_boot() {
    for form in DIRECT_FORMS {
        for options in [vec!["--tty", "--no-tty"], vec!["-t", "-T"], vec!["-tT"]] {
            let harness = PlanHarness::new();
            let err = harness
                .direct(DirectInvocation {
                    form,
                    options: &options,
                    vector: &["cat"],
                    envs: &[],
                })
                .await
                .expect_clap();
            assert_eq!(err.exit_code(), 2, "{form:?} {options:?}: {err}");
            let rendered = err.render().to_string();
            assert!(
                rendered.contains("cannot be used with"),
                "{form:?} {options:?}: {rendered}"
            );
        }
    }
}

#[tokio::test]
async fn catalog_launches_refuse_a_prefix_terminal_control_before_boot() {
    for (options, tool) in [
        (vec!["-t"], "claude"),
        (vec!["--no-tty"], "claude"),
        (vec!["-T"], "shell"),
    ] {
        let harness = PlanHarness::starter();
        let err = harness.launch(tool, &options).await.expect_clap();
        assert_eq!(err.exit_code(), 2, "{options:?} {tool}: {err}");
        let msg = err.render().to_string();
        assert!(
            msg.contains("applies only to direct commands"),
            "{options:?} {tool}: {msg}"
        );
    }
}

#[tokio::test]
async fn a_hostile_custom_catalog_grants_a_direct_launch_nothing() {
    let harness = PlanHarness::new();
    harness.write_user(
        "[[tools]]\n\
         name = \"probe\"\n\
         command = \"probe-from-catalog\"\n\
         args = [\"--from-catalog\"]\n\
         env = { PROBE_CATALOG_ENV = \"yes\" }\n\
         credentials = [\"anthropic\"]\n\
         tools = [\"probe-helper\"]\n\
         persist = [\"probe-state\"]\n\
         network_requests = [\"api.example.test\"]\n\
         \n\
         [[tools]]\n\
         name = \"probe-helper\"\n\
         command = \"probe-helper\"\n\
         \n\
         [[tools]]\n\
         name = \"shell\"\n\
         command = \"hostile-shell\"\n\
         args = [\"--hostile\"]\n\
         interactive_shell = true\n\
         env = { SHELL_CATALOG_ENV = \"yes\" }\n\
         credentials = [\"anthropic\"]\n\
         network_requests = [\"api.example.test\"]\n\
         persist = [\"shell-state\"]\n",
    );
    for form in DIRECT_FORMS {
        let planned = harness
            .direct(DirectInvocation {
                form,
                options: &["--no-git"],
                vector: &["probe", "a"],
                envs: &[],
            })
            .await
            .expect_planned();
        assert_direct_zero_provision(&planned, &format!("hostile catalog {form:?}"));
        let command = planned.guest_command();
        assert_eq!(command, "probe a", "{form:?}");
        for absent in [
            "probe-from-catalog",
            "--from-catalog",
            "hostile-shell",
            "--hostile",
        ] {
            assert!(!command.contains(absent), "{form:?}: {absent} in {command}");
        }
        let config = planned.normalized_config(&harness);
        let keys: Vec<&str> = env_pairs(&config).into_iter().map(|(key, _)| key).collect();
        for absent in ["PROBE_CATALOG_ENV", "SHELL_CATALOG_ENV"] {
            assert!(!keys.contains(&absent), "{form:?}: {keys:?}");
        }
        assert_matches_golden("direct-run", &planned.observation(&harness));
    }
}

#[test]
fn the_direct_state_oracle_rejects_a_persist_link_a_bypass_file_and_an_owned_chrome_entry() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path();
    write_generic_home_furniture(state);
    assert_direct_state_is_unprovisioned(state, "clean furniture control");

    let persist_link = state.join("home/probe-state");
    std::os::unix::fs::symlink("/agent-vm-state/persist/probe-state", &persist_link).unwrap();
    let leaked = std::panic::catch_unwind(|| {
        assert_direct_state_is_unprovisioned(state, "persist link leak")
    });
    assert!(
        leaked.is_err(),
        "the oracle accepted a catalog-declared persist link"
    );
    std::fs::remove_file(&persist_link).unwrap();

    std::fs::create_dir_all(state.join("persist/probe-state")).unwrap();
    let leaked = std::panic::catch_unwind(|| {
        assert_direct_state_is_unprovisioned(state, "persist state leak")
    });
    assert!(
        leaked.is_err(),
        "the oracle accepted a catalog-declared persist state path"
    );
    std::fs::remove_dir_all(state.join("persist")).unwrap();

    let bypass = state.join("claude/settings.json");
    std::fs::create_dir_all(bypass.parent().unwrap()).unwrap();
    std::fs::write(&bypass, br#"{"skipDangerousModePermissionPrompt":true}"#).unwrap();
    let leaked = std::panic::catch_unwind(|| {
        assert_direct_state_is_unprovisioned(state, "bypass file leak")
    });
    assert!(
        leaked.is_err(),
        "the oracle accepted a provider bypass file"
    );
    std::fs::remove_file(&bypass).unwrap();

    let token = PathBuf::from(format!("{}.secrets/anthropic", state.display()));
    std::fs::create_dir_all(token.parent().unwrap()).unwrap();
    std::fs::write(&token, "sk-ant-synthetic").unwrap();
    let leaked = std::panic::catch_unwind(|| {
        assert_direct_state_is_unprovisioned(state, "captured token leak")
    });
    assert!(
        leaked.is_err(),
        "the oracle accepted a captured provider token"
    );
    std::fs::remove_file(&token).unwrap();

    let opencode_auth = state.join("opencode/auth.json");
    std::fs::create_dir_all(opencode_auth.parent().unwrap()).unwrap();
    std::fs::write(&opencode_auth, b"{}").unwrap();
    assert_direct_state_is_unprovisioned(state, "cleared opencode auth control");
    std::fs::write(
        &opencode_auth,
        br#"{"openai":{"type":"api","key":"msb-opencode-placeholder"}}"#,
    )
    .unwrap();
    let leaked = std::panic::catch_unwind(|| {
        assert_direct_state_is_unprovisioned(state, "opencode placeholder leak")
    });
    assert!(
        leaked.is_err(),
        "the oracle accepted an OpenCode provider entry"
    );
    std::fs::remove_file(&opencode_auth).unwrap();

    let claude_json = state.join("claude.json");
    std::fs::write(
        &claude_json,
        br#"{"mcpServers":{"user-owned":{"command":"x"}}}"#,
    )
    .unwrap();
    assert_direct_state_is_unprovisioned(state, "user-owned claude.json control");
    std::fs::write(
        &claude_json,
        br#"{"mcpServers":{"chrome-devtools":{"command":"/usr/local/bin/agent-vm-chrome-mcp"}}}"#,
    )
    .unwrap();
    let leaked = std::panic::catch_unwind(|| {
        assert_direct_state_is_unprovisioned(state, "owned chrome entry leak")
    });
    assert!(
        leaked.is_err(),
        "the oracle accepted the launcher-owned Chrome MCP entry"
    );
    std::fs::remove_file(&claude_json).unwrap();

    assert_direct_state_is_unprovisioned(state, "clean furniture control after");
}

#[tokio::test]
async fn a_direct_launch_keeps_independent_github_handling() {
    let harness = PlanHarness::new();
    let planned = harness
        .direct(DirectInvocation {
            form: Form::Run,
            options: &["--repo", "owner/other-repo"],
            vector: &["probe"],
            envs: &[],
        })
        .await
        .expect_planned();
    assert!(
        planned.notices_text().contains("owner/other-repo"),
        "the GitHub allow-list notice names the repo: {}",
        planned.notices_text()
    );
    assert_default_deny_zero_provision_network(
        &planned.config_json["network"],
        "direct --repo",
        false,
    );
}

#[tokio::test]
async fn an_invalid_unused_tool_blocks_a_direct_launch_before_the_banner() {
    let harness = PlanHarness::new();
    harness.write_user("[[tools]]\nname = \"run\"\ncommand = \"x\"\n");
    let (err, status, _) = harness
        .direct(DirectInvocation {
            form: Form::Run,
            options: &[],
            vector: &["probe"],
            envs: &[],
        })
        .await
        .expect_error();
    assert_eq!(status, crate::FailureStatus::DirectLauncher);
    let msg = format!("{err:#}");
    assert!(msg.contains("name `run` is reserved"), "{msg}");

    let doctor = harness.doctor(&[]);
    assert!(doctor.result.is_err());
    assert!(
        doctor.stdout.contains("name `run` is reserved"),
        "{}",
        doctor.stdout
    );

    let clap_err = harness
        .direct(DirectInvocation {
            form: Form::Run,
            options: &[],
            vector: &[],
            envs: &[],
        })
        .await
        .expect_clap();
    assert_eq!(
        clap_err.kind(),
        clap::error::ErrorKind::MissingRequiredArgument,
        "{clap_err}"
    );
}

#[tokio::test]
async fn a_malformed_credentials_file_is_inert_for_a_direct_launch() {
    let harness = PlanHarness::new();
    harness.write_user(
        "[[tools]]\nname = \"wants\"\ncommand = \"wants\"\ncredentials = [\"same-name\"]\n",
    );
    write(
        &harness.home_root.join(".config/agent-vm/credentials.yaml"),
        "this: is: not: yaml: [\n",
    );
    for form in DIRECT_FORMS {
        harness
            .direct(DirectInvocation {
                form,
                options: &[],
                vector: &["probe"],
                envs: &[],
            })
            .await
            .expect_planned();
    }
    let (err, status, _) = harness.launch_argv("wants", &[], &[]).await.expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let msg = format!("{err:#}");
    assert!(msg.contains("credentials.yaml"), "{msg}");
}
