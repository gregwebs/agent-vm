use std::path::{Path, PathBuf};

use super::harness::*;
use super::source_pins;

fn v25_repo() -> String {
    "[[tools]]\nname = \"app\"\ncommand = \"/bin/echo\"\nargs = [\"--own-arg\"]\n\
     env = { APP_OWN = \"own-sentinel\" }\ncredentials = [\"openai\"]\npersist = [\".app-own\"]\n\
     mounts = [\"~/app-own:/app-own:ro\"]\n\
     network_requests = [\"app.example\", \"app.example:8443\"]\ntools = [\"helper\"]\n\
     [[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\n\
     env = { HELPER_ENV = \"helper-sentinel\" }\ncredentials = [\"anthropic\"]\n\
     persist = [\".helper\"]\nmounts = [\"~/helper:/helper:ro\"]\n\
     network_requests = [\"helper.example\"]\ntools = []\n\
     [[tools]]\nname = \"unused\"\ncommand = \"/bin/echo\"\n\
     env = { UNUSED_ENV = \"unused-sentinel\" }\ncredentials = [\"copilot\"]\n\
     persist = [\".unused\"]\nmounts = [\"~/unused:/unused:ro\"]\n\
     network_requests = [\"unused.example\"]\ntools = []\n\
     [[tools]]\nname = \"rsh\"\ncommand = \"bash\"\nargs = [\"-O\", \"histappend\"]\n\
     interactive_shell = true\ntools = []\n"
        .to_string()
}

fn v25_project(allow: &str) -> String {
    format!(
        "{allow}\
         [[sources]]\nname = \"repo\"\npath = \"./.agent-vm/config.toml\"\n"
    )
}

fn v25_approve(h: &PlanHarness) {
    source_pins::approve(
        &h.home_root,
        &h.project_root,
        &h.project_root.join(".agent-vm/config.toml"),
    );
}

fn v25_seed(h: &PlanHarness, name: &str) {
    let path = h.home_root.join(name);
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("marker"), name).unwrap();
}

fn commands_block(help: &str) -> &str {
    let start = help.split("Commands:\n").nth(1).expect("a command list");
    match start.find("\n\n") {
        Some(end) => &start[..end],
        None => start,
    }
}

fn v25_binds(config: &serde_json::Value) -> Vec<(String, String)> {
    config["mounts"]
        .as_array()
        .expect("mounts is an array")
        .iter()
        .filter(|mount| mount["type"] == "Bind")
        .map(|mount| {
            (
                mount["guest"].as_str().expect("guest").to_string(),
                mount["host"].as_str().expect("host").to_string(),
            )
        })
        .collect()
}

fn pin_store(h: &PlanHarness) -> PathBuf {
    source_pins::store_dir(&h.home_root, &h.project_root)
}

fn recorded_active(store: &Path, source: &Path) -> String {
    source_pins::active_digest(store, source)
}

#[tokio::test]
async fn an_authorized_source_tool_activates_every_field_of_its_closure() {
    let h = PlanHarness::new();
    for name in ["app-own", "helper", "unused"] {
        v25_seed(&h, name);
    }
    h.write_user("# tools-only\n");
    write(&h.project_root.join(".agent-vm/config.toml"), &v25_repo());
    v25_approve(&h);
    h.write_project(&v25_project(""));

    let help = h.help_text(&["agent-vm", "-h"], &[]);
    assert!(help.contains("  app  "), "app is a verb: {help}");

    let planned = h
        .launch_with_tool_args("app", &[], &["x", "y"], &[])
        .await
        .expect_planned();
    let config = &planned.config_json;
    assert_eq!(
        planned.guest_command(),
        "/bin/echo --own-arg x y",
        "command and argv are the definition's own"
    );
    let env = env_pairs(config);
    assert!(env.contains(&("APP_OWN", "own-sentinel")), "{env:?}");
    assert!(
        env.contains(&("HELPER_ENV", "helper-sentinel")),
        "a referenced helper's env folds over the same closure: {env:?}"
    );
    assert!(
        !env.iter().any(|(name, _)| *name == "UNUSED_ENV"),
        "{env:?}"
    );
    let mut secrets = registered_secret_env_vars(config);
    secrets.sort_unstable();
    assert_eq!(
        secrets,
        [
            "MSB_AGENT_VM_ANTHROPIC_UNUSED",
            "MSB_AGENT_VM_OPENAI_UNUSED"
        ],
        "the authorized closure's providers, and no other"
    );
    let state = snapshot(&planned.state_dir);
    assert!(state.contains_key("link:.app-own"), "{state:?}");
    assert!(state.contains_key("link:.helper"), "{state:?}");
    assert!(!state.contains_key("link:.unused"), "{state:?}");
    let binds = v25_binds(config);
    let guests: Vec<&str> = binds.iter().map(|(guest, _)| guest.as_str()).collect();
    assert!(guests.contains(&"/app-own"), "{guests:?}");
    assert!(guests.contains(&"/helper"), "{guests:?}");
    assert!(!guests.contains(&"/unused"), "{guests:?}");
    assert_eq!(
        domain_rules_of(config),
        [
            ("app.example".to_owned(), vec![443, 8443]),
            ("helper.example".to_owned(), vec![443]),
        ],
        "the launched tool's own ports and its referenced helper's request are \
         both granted; the unreferenced tool's domain is not"
    );
    let notices = planned.notices_text();
    assert!(notices.contains("(tool app)"), "{notices}");
    assert!(
        !notices.contains("requests never grant access"),
        "{notices}"
    );

    let planned = h
        .launch_with_tool_args("rsh", &[], &["a b"], &[])
        .await
        .expect_planned();
    assert_eq!(planned.guest_command(), "bash -O histappend -c 'a b'");
}

#[tokio::test]
async fn a_source_declaration_activates_only_its_own_launch_and_direct_keeps_deny() {
    let h = PlanHarness::new();
    for name in ["app-own", "helper", "unused"] {
        v25_seed(&h, name);
    }
    h.write_user("# tools-only\n");
    write(&h.project_root.join(".agent-vm/config.toml"), &v25_repo());
    v25_approve(&h);
    h.write_project(&v25_project(""));

    let planned = h.launch("shell", &[]).await.expect_planned();
    let config = &planned.config_json;
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([]),
        "only a launched declaration grants egress"
    );
    let guests: Vec<String> = v25_binds(config)
        .into_iter()
        .map(|(guest, _)| guest)
        .collect();
    assert_eq!(guests.len(), 3, "core binds only: {guests:?}");
    assert!(env_pairs(config).iter().all(|(name, _)| *name != "APP_OWN"));

    for (case, allow) in [("declared", ""), ("undeclared", "# no [[tools]]\n")] {
        let h = PlanHarness::new();
        for name in ["app-own", "helper", "unused"] {
            v25_seed(&h, name);
        }
        h.write_user("# tools-only\n");
        write(&h.project_root.join(".agent-vm/config.toml"), &v25_repo());
        v25_approve(&h);
        h.write_project(&v25_project(allow));
        for form in DIRECT_FORMS {
            let planned = h
                .direct(DirectInvocation {
                    form,
                    options: &[],
                    vector: &["/bin/echo", "--own-arg", "x", "y"],
                    envs: &[],
                })
                .await
                .expect_planned();
            let config = &planned.config_json;
            assert_eq!(
                config["network"]["policy"]["rules"],
                serde_json::json!([]),
                "{case}/{form:?}: a direct launch keeps ADR-0036 default-deny"
            );
            assert!(
                env_pairs(config).iter().all(|(name, _)| *name != "APP_OWN"),
                "{case}/{form:?}: a direct launch gets none of the tool's env"
            );
            assert!(
                registered_secret_env_vars(config).is_empty(),
                "{case}/{form:?}: a direct launch provisions no credential"
            );
            assert_eq!(
                v25_binds(config).len(),
                3,
                "{case}/{form:?}: core binds only, so no tool mount"
            );
        }
    }
}

#[tokio::test]
async fn declarations_keep_their_own_order_in_the_help_list() {
    let h = PlanHarness::new();
    h.write_user(
        "\
         [[tools]]\nname = \"a\"\ncommand = \"/bin/echo\"\n\
         [[tools]]\nname = \"b\"\ncommand = \"/bin/echo\"\n\
         [[tools]]\nname = \"c\"\ncommand = \"/bin/echo\"\n",
    );
    h.write_project("");
    let help = h.help_text(&["agent-vm", "--help"], &[]);
    let commands: Vec<&str> = commands_block(&help)
        .lines()
        .filter(|line| line.starts_with("  "))
        .filter_map(|line| line.split_whitespace().next())
        .filter(|verb| ["a", "b", "c", "shell"].contains(verb))
        .collect();
    assert_eq!(commands, ["a", "b", "c", "shell"], "{commands:?}\n{help}");

    let h = PlanHarness::new();
    h.write_user(
        "\
         [[tools]]\nname = \"a\"\ncommand = \"/bin/echo\"\n\
         [[tools]]\nname = \"b\"\ncommand = \"/bin/echo\"\n",
    );
    h.write_project("sources = []\n");
    let help = h.help_text(&["agent-vm", "--help"], &[]);
    let commands: Vec<&str> = commands_block(&help)
        .lines()
        .filter(|line| line.starts_with("  "))
        .filter_map(|line| line.split_whitespace().next())
        .filter(|verb| ["a", "b", "shell"].contains(verb))
        .collect();
    assert_eq!(commands, ["shell"], "{commands:?}\n{help}");
}

#[tokio::test]
async fn a_stamped_pin_launches_and_the_branch_it_reads_becomes_the_baseline() {
    let h = PlanHarness::new();
    let source = h.project_root.join("conf/agent-vm.toml");
    write(&source, &pin_source("\"--v1\""));
    h.write_project(&pin_project(false));
    let v1 = source_pins::approve(&h.home_root, &h.project_root, &source);
    let store = pin_store(&h);

    let planned = h.launch_default("echoer").await.expect_planned();
    assert_eq!(planned.guest_command(), "/bin/echo --v1");
    assert!(
        !planned.notices_text().contains("[y/N]"),
        "an approved source never prompts"
    );
    assert_eq!(recorded_active(&store, &source), v1);

    write(&source, &pin_source("\"--v2\""));
    let v2 = source_pins::sha256_hex(&std::fs::read(&source).unwrap());
    let mut pins = source_pins::Pins::new(&h.home_root, &h.project_root);
    pins.approve_bytes(&source, pin_source("\"--v1\"").as_bytes())
        .approve_bytes_keeping_active(&source, pin_source("\"--v2\"").as_bytes())
        .write();
    assert_eq!(
        recorded_active(&store, &source),
        v1,
        "v1 stays the baseline"
    );
    let planned = h.launch_default("echoer").await.expect_planned();
    assert_eq!(planned.guest_command(), "/bin/echo --v2");
    assert!(
        !planned.notices_text().contains("[y/N]"),
        "an approved branch never prompts"
    );
    assert_eq!(
        recorded_active(&store, &source),
        v2,
        "the launch recorded the branch it read"
    );

    write(&source, &pin_source("\"--v1\""));
    let planned = h.launch_default("echoer").await.expect_planned();
    assert_eq!(planned.guest_command(), "/bin/echo --v1");
    assert!(!planned.notices_text().contains("[y/N]"));
    assert_eq!(recorded_active(&store, &source), v1);

    write(&source, &pin_source("\"--v3\""));
    let v3 = source_pins::sha256_hex(&std::fs::read(&source).unwrap());
    let before = source_pins::manifest_bytes(&store).unwrap();
    let (err, status, streamed) = h.launch_default("echoer").await.expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let rendered = format!("{err:#}\n{streamed}");
    assert!(
        rendered.contains(&format!(
            "differs from every approved version (current sha256:{v3}; last approved sha256:{v1})"
        )),
        "the refusal names both digests: {rendered}"
    );
    assert!(
        !rendered.contains("[y/N]"),
        "no terminal, no prompt: {rendered}"
    );
    assert_eq!(
        source_pins::manifest_bytes(&store).unwrap(),
        before,
        "a refused launch writes no pin state"
    );
}

#[tokio::test]
async fn an_approved_allow_true_source_adopts_every_facet_and_a_byte_change_refuses() {
    let h = PlanHarness::new();
    let shared = h.home_root.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("marker"), "shared").unwrap();
    let source = h.project_root.join("conf/agent-vm.toml");
    let body = "image = \"localhost:1/repo:latest\"\n\
                mounts = [\"~/shared:/shared:ro\"]\n\
                [network]\nallow_lan = true\n\
                [[tools]]\nname = \"echoer\"\ncommand = \"/bin/echo\"\nargs = [\"--adopted\"]\n";
    write(&source, body);
    h.write_project(&pin_project(true));
    source_pins::approve(&h.home_root, &h.project_root, &source);

    let planned = h.launch_default("echoer").await.expect_planned();
    assert_eq!(planned.guest_command(), "/bin/echo --adopted");
    let config = &planned.config_json;
    assert!(
        v25_binds(config)
            .iter()
            .any(|(guest, host)| guest == "/shared" && host == shared.to_str().unwrap()),
        "the adopted mount reached the launch plan: {:?}",
        v25_binds(config)
    );
    assert!(
        config["network"]["policy"]["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .any(|rule| rule["destination"]["group"] == "private"),
        "the adopted `allow_lan` reached the policy: {}",
        config["network"]["policy"]
    );
    assert!(!planned.notices_text().contains("[y/N]"));

    let changed = body.replace("--adopted", "--changed");
    write(&source, &changed);
    let current = source_pins::sha256_hex(changed.as_bytes());
    let (err, status, _) = h.launch_default("echoer").await.expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!("current sha256:{current}; last approved")),
        "{msg}"
    );
}

#[tokio::test]
async fn the_effective_defaults_grant_exactly_the_shell_and_an_authored_direct_route() {
    const HELPERS: &str = "[[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\ncredentials = [\"openai\"]\npersist = [\".helper\"]\n";

    let shell = PlanHarness::new();
    shell.write_user(&format!("default_tools = [\"helper\"]\n{HELPERS}"));
    let planned = shell.launch("shell", &[]).await.expect_planned();
    assert!(
        registered_secret_env_vars(&planned.config_json).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
        "the shell affordance provisions the authored default"
    );
    assert!(
        snapshot(&planned.state_dir).contains_key("link:.helper"),
        "and its persist path"
    );

    let direct = PlanHarness::new();
    direct.write_user(&format!("default_tools = [\"helper\"]\n{HELPERS}"));
    let planned = direct
        .direct(DirectInvocation {
            form: Form::Run,
            options: &[],
            vector: &["/bin/echo", "x"],
            envs: &[],
        })
        .await
        .expect_planned();
    assert_eq!(
        planned.guest_command(),
        "/bin/echo x",
        "the command itself is unchanged"
    );
    assert!(
        registered_secret_env_vars(&planned.config_json).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
        "an authored default_tools list is honoured on the direct route too"
    );
    assert!(
        snapshot(&planned.state_dir).contains_key("link:.helper"),
        "and its persist path"
    );

    for form in DIRECT_FORMS {
        let bare = PlanHarness::new();
        bare.write_user(HELPERS);
        let planned = bare
            .direct(DirectInvocation {
                form,
                options: &[],
                vector: &["/bin/echo", "x"],
                envs: &[],
            })
            .await
            .expect_planned();
        assert!(
            registered_secret_env_vars(&planned.config_json).is_empty(),
            "{form:?}: a direct command with no authored default grants nothing"
        );
        assert!(
            !snapshot(&planned.state_dir).contains_key("link:.helper"),
            "{form:?}: and links no persist path"
        );
    }

    let sourced = PlanHarness::new();
    let source = sourced.home_root.join("sourced-shell.toml");
    write(
        &source,
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ncredentials = [\"copilot\"]\n\
         persist = [\".sourced\"]\n\
         network_requests = [\"sourced.example\", \"tcp://sourced.example:8443\"]\n",
    );
    sourced.write_project(&format!(
        "default_tools = [\"helper\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\ncredentials = [\"openai\"]\n\
         persist = [\".helper\"]\nnetwork_requests = [\"helper.example\"]\n\
         [[sources]]\nname = \"repo\"\npath = {:?}\ntrust = true\nallow = true\n",
        source.display().to_string()
    ));
    let planned = sourced.launch("repo:shell", &[]).await.expect_planned();
    let config = &planned.config_json;
    assert!(
        !registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
        "repo:shell must not inherit the project's default_tools grant"
    );
    assert!(
        registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_COPILOT_UNUSED"),
        "it keeps its own closure's provider"
    );
    assert_eq!(
        domain_rules_of(config),
        [("sourced.example".to_owned(), vec![443, 8443])],
        "repo:shell grants its own exact host and ports, and never the project default's host"
    );
    let snap = snapshot(&planned.state_dir);
    assert!(snap.contains_key("link:.sourced"), "{snap:?}");
    assert!(
        !snap.contains_key("link:.helper"),
        "the project default's persist path must not be linked: {snap:?}"
    );
}

#[tokio::test]
async fn an_authored_defaults_named_service_is_provisioned_on_the_direct_route() {
    const HELPERS: &str = "[[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\n\
         credentials = [\"matrix-service\"]\n";
    const MATRIX_SERVICE_YAML: &str = "\
credentials:
  - service: matrix-service
    source: env
    apiKey:
      name: MATRIX_SERVICE_KEY
      sentinelEnv: true
      inject: [{domain: api.matrix-service.example, scheme: bearer}]
";
    const ENVS: &[(&str, &str)] = &[("MATRIX_SERVICE_KEY", "sk-test-matrix")];

    fn assert_provisioned(planned: &PlannedLaunch, label: &str) {
        let config = &planned.config_json;
        let records = config["network"]["secrets"]["header_credentials"]
            .as_array()
            .unwrap_or_else(|| panic!("{label}: no header_credentials"));
        assert_eq!(records.len(), 1, "{label}: {records:?}");
        assert_eq!(records[0]["reference"], "matrix-service", "{label}");
        assert_eq!(
            records[0]["origin"]["host"], "api.matrix-service.example",
            "{label}"
        );
        assert!(
            env_pairs(config).contains(&("MATRIX_SERVICE_KEY", "proxy-managed")),
            "{label}: the named service's sentinel is provisioned"
        );
    }

    fn assert_unrequested(planned: &PlannedLaunch, label: &str) {
        let config = &planned.config_json;
        assert!(
            config["network"]["secrets"]
                .get("header_credentials")
                .is_none(),
            "{label}: no named credential may be registered"
        );
        assert!(
            !env_pairs(config)
                .iter()
                .any(|(key, _)| *key == "MATRIX_SERVICE_KEY"),
            "{label}: the sentinel must not reach the guest env"
        );
    }

    let shell = PlanHarness::new();
    shell.write_user(&format!("default_tools = [\"helper\"]\n{HELPERS}"));
    write_credentials(&shell.home_root, MATRIX_SERVICE_YAML);
    let planned = shell
        .launch_with_env("shell", &[], ENVS)
        .await
        .expect_planned();
    assert_provisioned(&planned, "shell");

    let direct = PlanHarness::new();
    direct.write_user(&format!("default_tools = [\"helper\"]\n{HELPERS}"));
    write_credentials(&direct.home_root, MATRIX_SERVICE_YAML);
    for form in DIRECT_FORMS {
        let planned = direct
            .direct(DirectInvocation {
                form,
                options: &[],
                vector: &["/bin/echo", "x"],
                envs: ENVS,
            })
            .await
            .expect_planned();
        assert_provisioned(&planned, &format!("direct {form:?}"));
    }

    let bare = PlanHarness::new();
    bare.write_user(HELPERS);
    write_credentials(&bare.home_root, MATRIX_SERVICE_YAML);
    for form in DIRECT_FORMS {
        let planned = bare
            .direct(DirectInvocation {
                form,
                options: &[],
                vector: &["/bin/echo", "x"],
                envs: ENVS,
            })
            .await
            .expect_planned();
        assert_unrequested(&planned, &format!("direct {form:?} without default_tools"));
    }

    let planned = direct
        .direct(DirectInvocation {
            form: Form::Run,
            options: &[],
            vector: &["/bin/echo", "x"],
            envs: ENVS,
        })
        .await
        .expect_planned();
    assert_eq!(planned.guest_command(), "/bin/echo x");
}

#[tokio::test]
async fn a_blocked_default_contributor_refuses_a_direct_launch() {
    const BODY: &str = "[[tools]]\nname = \"x\"\ncommand = \"/bin/echo\"\n\
         env = { X_ENV = \"x-sentinel\" }\ncredentials = [\"openai\"]\npersist = [\".x\"]\n\
         network_requests = [\"x.example\"]\n";

    let clean = PlanHarness::new();
    clean.write_user(BODY);
    clean.write_project("default_tools = [\"x\"]\n");
    for tool in ["x", "shell"] {
        clean.launch(tool, &[]).await.expect_planned();
    }
    let planned = clean
        .direct(DirectInvocation {
            form: Form::Run,
            options: &[],
            vector: &["/bin/echo", "x"],
            envs: &[],
        })
        .await
        .expect_planned();
    assert!(
        registered_secret_env_vars(&planned.config_json).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
        "the control does provision the authored default"
    );

    let blocked = PlanHarness::new();
    let target = blocked.home_root.join(".config/agent-vm/dotfile");
    write(&target, BODY);
    blocked.symlink_user_config(&target);
    blocked.write_project("default_tools = [\"x\"]\n");
    for tool in ["x", "shell"] {
        let (err, status, _) = blocked.launch(tool, &[]).await.expect_error();
        assert_eq!(status, crate::FailureStatus::Ordinary, "{tool}");
        assert!(
            format!("{err:#}").contains("requires config.toml to be a regular file"),
            "{tool}: {err:#}"
        );
    }
    for form in DIRECT_FORMS {
        let (err, status, _) = blocked
            .direct(DirectInvocation {
                form,
                options: &[],
                vector: &["/bin/echo", "x"],
                envs: &[],
            })
            .await
            .expect_error();
        assert_eq!(
            status,
            crate::FailureStatus::DirectLauncher,
            "{form:?}: a direct launch inherits its contributor's verdict"
        );
        assert!(
            format!("{err:#}").contains("requires config.toml to be a regular file"),
            "{form:?}: {err:#}"
        );
    }
}

#[tokio::test]
async fn a_bare_mount_flag_is_refused_with_the_migration() {
    let h = PlanHarness::new();
    h.write_user("[mount_sets]\nagent = [\"/nonexistent-agent:/agent:ro\"]\n");
    for (argv, expected) in [
        (
            "agent",
            "--mount value \"agent\": a bare word is not a mount declaration; write set:agent \
             for the set, or an absolute path such as \"$PWD/agent\"",
        ),
        (
            "agent:ro",
            "--mount value \"agent:ro\": a bare word is not a mount declaration; write set:agent \
             for the set (modes go on its members), or an absolute path such as \"$PWD/agent:ro\"",
        ),
        (
            "relative-host",
            "--mount value \"relative-host\": a bare word is not a mount declaration; write \
             set:relative-host for the set, or an absolute path such as \"$PWD/relative-host\"",
        ),
    ] {
        let (err, _, _) = h.launch("shell", &["--mount", argv]).await.expect_error();
        let msg = format!("{err:#}");
        assert!(
            msg.contains(expected),
            "{argv}: expected {expected:?} in {msg}"
        );
        assert!(
            msg.contains("parsing --mount"),
            "{argv}: the frame must name the flag: {msg}"
        );
    }
}

#[tokio::test]
async fn a_renamed_default_user_config_answers_to_its_own_alias() {
    let h = PlanHarness::new();
    let shared = h.home_root.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    h.write_user(&format!(
        "[mount_sets]\nagent = [\"{}:/agent:ro\"]\n[egress_sets]\ncorp = [\"corp.example.com\"]\n",
        shared.display()
    ));
    let user_config = h.user_config();
    h.write_project(&format!(
        "[[sources]]\nname = \"dot\"\npath = {:?}\ntrust = true\nallow = true\n",
        user_config.display().to_string()
    ));

    let planned = h
        .launch(
            "shell",
            &["--mount", "set:dot:agent", "--allow-egress", "set:dot:corp"],
        )
        .await
        .expect_planned();
    assert!(
        cli_binds(&planned.config_json)
            .iter()
            .any(|(host, guest, readonly)| Path::new(host) == shared
                && guest == "/agent"
                && *readonly),
        "set:dot:agent must bind dot's leaf"
    );
    assert_eq!(
        domain_rules_of(&planned.config_json),
        [("corp.example.com".to_owned(), vec![443])],
        "set:dot:corp must grant dot's allowance"
    );

    let planned = h
        .launch("shell", &["--mount", "set:agent"])
        .await
        .expect_planned();
    assert!(
        planned.notices_text().contains(&format!(
            "==> Mounting {} -> /agent (read-only)",
            shared.display()
        )),
        "set:agent resolves against the default user file: {}",
        planned.notices_text()
    );

    let (err, _, _) = h
        .launch("shell", &["--mount", "set:home:agent"])
        .await
        .expect_error();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("\"home\" is not a source this project declares")
            && msg.contains("it declares dot"),
        "the refusal must list the declared aliases: {msg}"
    );

    // When an earlier source and the renamed default user file both declare
    // `agent`, the conflict advice settles using the default user file's own
    // alias (`dot`), not the first candidate (`corp`).
    let corp_config = h.home_root.join("corp.toml");
    std::fs::write(
        &corp_config,
        format!(
            "[mount_sets]\nagent = [\"{}:/corp:ro\"]\n",
            shared.display()
        ),
    )
    .unwrap();
    h.write_project(&format!(
        "[[sources]]\nname = \"corp\"\npath = {:?}\ntrust = true\nallow = true\n\
         [[sources]]\nname = \"dot\"\npath = {:?}\ntrust = true\nallow = true\n",
        corp_config.display().to_string(),
        user_config.display().to_string()
    ));
    let (err, _, _) = h
        .launch("shell", &["--mount", "set:agent"])
        .await
        .expect_error();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("use_mounts = [\"dot:agent\"]"),
        "conflict advice must name the renamed default user alias `dot`: {msg}"
    );
}

#[tokio::test]
async fn cli_set_references_follow_the_project_scope() {
    let h = PlanHarness::new();
    let shared = h.home_root.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    h.write_user(&format!(
        "[mount_sets]\nagent = [\"{0}:/agent:ro\"]\nother = [\"{0}:/other:ro\"]\n\
         [egress_sets]\ncorp = [\"corp.example.com\"]\nelsewhere = [\"elsewhere.example.com\"]\n",
        shared.display()
    ));

    for selection in ["set:agent", "set:home:agent"] {
        let planned = h
            .launch("shell", &["--mount", selection])
            .await
            .expect_planned();
        assert!(
            planned.notices_text().contains(&format!(
                "==> Mounting {} -> /agent (read-only)",
                shared.display()
            )),
            "{selection}: {}",
            planned.notices_text()
        );
    }
    for selection in ["set:corp", "set:home:corp"] {
        let planned = h
            .launch("shell", &["--allow-egress", selection])
            .await
            .expect_planned();
        assert_eq!(
            domain_rules_of(&planned.config_json),
            [("corp.example.com".to_owned(), vec![443])],
            "{selection}"
        );
    }

    let (err, status, _) = h
        .launch("shell", &["--mount", "set:home:missing"])
        .await
        .expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let msg = format!("{err:#}");
    assert!(
        msg.contains("declares no mount set \"missing\""),
        "no fallback to another file's set: {msg}"
    );

    const SENTINEL: &str = "sk-live-scope";
    for (flag, entry) in [
        ("--mount", format!("set:ghost:{SENTINEL}")),
        ("--allow-egress", format!("set:ghost:{SENTINEL}")),
    ] {
        let (err, status, _) = h.launch("shell", &[flag, &entry]).await.expect_error();
        assert_eq!(status, crate::FailureStatus::Ordinary, "{flag}");
        let msg = format!("{err:#}");
        assert!(
            msg.contains("is not a source this project declares")
                || msg.contains("source alias is not one this project declares"),
            "{flag}: {msg}"
        );
        if flag == "--allow-egress" {
            assert!(!msg.contains(SENTINEL), "egress stays value-free: {msg}");
        }
    }
}

#[tokio::test]
async fn a_cli_mount_set_resolves_through_the_project_scope() {
    let h = PlanHarness::new();
    let home_leaf = h.home_root.join("home-leaf");
    let repo_leaf = h.home_root.join("repo-leaf");
    std::fs::create_dir_all(&home_leaf).unwrap();
    std::fs::create_dir_all(&repo_leaf).unwrap();
    h.write_user(&format!(
        "[mount_sets]\na = [\"{}:/a:ro\"]\nmissing = [\"{}:/missing:ro\"]\n",
        home_leaf.display(),
        home_leaf.display()
    ));
    let repo = h.home_root.join("repo-sets.toml");
    write(
        &repo,
        &format!("[mount_sets]\na = [\"{}:/a:ro\"]\n", repo_leaf.display()),
    );
    h.write_project(&format!(
        "[[sources]]\nname = \"repo\"\npath = {:?}\ntrust = true\nallow = true\n",
        repo.display().to_string()
    ));

    let planned = h
        .launch("shell", &["--mount", "set:repo:a"])
        .await
        .expect_planned();
    let binds = cli_binds(&planned.config_json);
    assert!(
        binds
            .iter()
            .any(|(host, guest, readonly)| Path::new(host) == repo_leaf
                && guest == "/a"
                && *readonly),
        "{binds:?}"
    );
    assert!(
        !binds
            .iter()
            .any(|(host, _, _)| Path::new(host) == home_leaf),
        "home's same-named set must not answer: {binds:?}"
    );

    let only_repo = h.home_root.join("only-repo-leaf");
    std::fs::create_dir_all(&only_repo).unwrap();
    write(
        &repo,
        &format!(
            "[mount_sets]\na = [\"{}:/a:ro\"]\nuniqueb = [\"{}:/uniqueb:ro\"]\n",
            repo_leaf.display(),
            only_repo.display()
        ),
    );
    let planned = h
        .launch("shell", &["--mount", "set:uniqueb"])
        .await
        .expect_planned();
    let binds = cli_binds(&planned.config_json);
    assert!(
        binds
            .iter()
            .any(|(host, guest, _)| Path::new(host) == only_repo && guest == "/uniqueb"),
        "a bare unique non-home holder answers: {binds:?}"
    );

    let (err, status, _) = h
        .launch("shell", &["--mount", "set:repo:missing"])
        .await
        .expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let msg = format!("{err:#}");
    assert!(
        msg.contains("declares no mount set \"missing\"") && msg.contains("source repo"),
        "no fallback to home's set: {msg}"
    );
}

#[tokio::test]
async fn a_two_holder_launch_notice_is_pinned() {
    let h = PlanHarness::new();
    h.write_user("[egress_sets]\ncorp = [\"tcp://git.home.example:443\"]\n");
    let repo = h.home_root.join("repo-corp.toml");
    write(
        &repo,
        "[egress_sets]\ncorp = [\"tcp://git.repo.example:8443\"]\n",
    );
    h.write_project(&format!(
        "use_egress = [\"home:corp\"]\n\
         [[sources]]\nname = \"home\"\npath = {:?}\ntrust = true\nallow = true\n\
         [[sources]]\nname = \"repo\"\npath = {:?}\ntrust = true\nallow = true\n\
         [egress_sets]\ncorp = [\"tcp://git.project.example:9443\"]\n\
         [network]\nallow_egress = [\"set:corp\", \"set:home:corp\"]\n",
        h.user_config().display().to_string(),
        repo.display().to_string()
    ));
    let planned = h
        .launch("shell", &["--allow-egress", "set:repo:corp"])
        .await
        .expect_planned();
    let notices = planned.notices_text();
    let lines: Vec<&str> = notices
        .lines()
        .filter(|line| line.starts_with("==> Egress policy: allowing TLS to "))
        .collect();
    assert_eq!(
        lines,
        [
            "==> Egress policy: allowing TLS to corp (1) on ports 9443",
            "==> Egress policy: allowing TLS to home:corp (1) on ports 443",
            "==> Egress policy: allowing TLS to repo:corp (1) on ports 8443 (--allow-egress)",
        ],
        "{notices}"
    );
}

#[tokio::test]
async fn a_declared_but_absent_default_user_config_is_named() {
    let h = PlanHarness::new();
    let user_config = h.user_config();
    h.write_project(&format!(
        "[[sources]]\nname = \"home\"\npath = {:?}\ntrust = true\nallow = true\n",
        user_config.display().to_string()
    ));
    let (err, _, _) = h
        .launch("shell", &["--mount", "set:home:agent"])
        .await
        .expect_error();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("does not exist") && msg.contains(&user_config.display().to_string()),
        "the refusal must name the missing file: {msg}"
    );

    let (err, _, _) = h
        .launch("shell", &["--mount", "set:agent"])
        .await
        .expect_error();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("no file this project reads declares mount set \"agent\""),
        "{msg}"
    );
}

#[tokio::test]
async fn an_undeclared_alias_is_refused_naming_the_declared_ones() {
    const SENTINEL: &str = "sk-live-sentinel";
    let h = PlanHarness::new();
    h.write_user(&format!(
        "[mount_sets]\n{SENTINEL} = [\"/nonexistent:/g:ro\"]\n\
         [egress_sets]\n{SENTINEL} = [\"sentinel.example.com\"]\n"
    ));
    let (err, _, _) = h
        .launch("shell", &["--mount", &format!("set:ghost:{SENTINEL}")])
        .await
        .expect_error();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("\"ghost\" is not a source this project declares")
            && msg.contains("it declares home"),
        "{msg}"
    );
    assert!(
        msg.contains(&format!("\"set:ghost:{SENTINEL}\"")),
        "a mount refusal quotes the reference it refused: {msg}"
    );

    let (err, _, _) = h
        .launch(
            "shell",
            &["--allow-egress", &format!("set:ghost:{SENTINEL}")],
        )
        .await
        .expect_error();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("source alias is not one this project declares"),
        "{msg}"
    );
    assert!(
        !msg.contains(SENTINEL),
        "the egress refusal is value-free: {msg}"
    );
}

#[tokio::test]
async fn set_spellings_with_two_colons_are_qualified() {
    let h = PlanHarness::new();
    let shared = h.home_root.join("ro");
    std::fs::create_dir_all(&shared).unwrap();
    h.write_user(&format!(
        "[mount_sets]\nro = [\"{}:/ro:ro\"]\n[egress_sets]\nro = [\"ro.example.com\"]\n",
        shared.display()
    ));
    let user_config = h.user_config();
    h.write_project(&format!(
        "[[sources]]\nname = \"agent\"\npath = {:?}\ntrust = true\nallow = true\n",
        user_config.display().to_string()
    ));
    let planned = h
        .launch(
            "shell",
            &["--mount", "set:agent:ro", "--allow-egress", "set:agent:ro"],
        )
        .await
        .expect_planned();
    assert!(
        cli_binds(&planned.config_json)
            .iter()
            .any(|(host, guest, readonly)| Path::new(host) == shared
                && guest == "/ro"
                && *readonly),
        "set:agent:ro must resolve the set ro"
    );
    assert_eq!(
        domain_rules_of(&planned.config_json),
        [("ro.example.com".to_owned(), vec![443])],
        "the egress twin resolves the same way"
    );

    for (flag, entry) in [
        ("--mount", "set:agent:ro:fork"),
        ("--allow-egress", "set:agent:ro:fork"),
    ] {
        let (err, _, _) = h.launch("shell", &[flag, entry]).await.expect_error();
        let msg = format!("{err:#}");
        assert!(msg.contains("set:NAME or set:ALIAS:NAME"), "{entry}: {msg}");
    }
}
