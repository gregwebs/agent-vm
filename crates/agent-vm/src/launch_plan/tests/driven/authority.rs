//! Authority: which bytes a launch may act on, and in which order it refuses.
//!
//! The verified read happens before the TOML decode, so a refused authority
//! never reaches a decode error — that ordering is the property, and it is
//! observable in the plan error's own text.

use super::*;

/// `default_tools` requires a regular `config.toml`, and that verdict is
/// reached **before** decoding, so a malformed value never surfaces as a
/// decode error.
#[tokio::test]
async fn the_default_tools_trigger_is_verified_before_decoding() {
    for body in ["default_tools = []\n", "default_tools = 7\n"] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        // A symlinked user config: `default_tools` demands a regular file.
        let target = env.home.join("dotfile");
        std::fs::write(&target, body).unwrap();
        let config = env.user_config();
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &config).unwrap();

        let (result, sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        let message = expect_refusal(result, body);
        assert!(
            message.contains(&format!(
                "config: \"{}\": default_tools requires config.toml to be a regular file",
                config.to_string_lossy()
            )),
            "{body}: {message}"
        );
        assert!(!message.contains("unknown field"), "{body}: {message}");
        assert!(
            sink.is_empty(),
            "{body}: a refused authority records no notice"
        );
    }
}

/// A tool declared by a **default user config** that fails the verified read
/// cannot launch, under either spelling, while the fallback shell still can.
///
/// This is the control of mutation row `user-tool-launch-verdict-bypassed`.
#[tokio::test]
async fn an_unverified_user_configs_tool_cannot_launch() {
    use std::os::unix::fs::PermissionsExt as _;

    let body = requests_tool("x", &["x.example"]);
    // Both spellings of one definition: the bare name it wins and the
    // `<alias>:<name>` a sourced definition is always reachable by.
    let verbs = ["x", "home:x"];

    // Control: a regular, singly linked file that passes the verified read
    // launches under both spellings and grants the tool's own request.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(&body);
        for verb in verbs {
            let (result, _sink) = env
                .attempt(&["agent-vm", verb], stub_image(), &mut BTreeMap::new())
                .await;
            let plan = expect_plan(result, verb);
            assert_eq!(
                domain_rules_of(&sandbox_config(&plan)),
                [("x.example".to_owned(), vec![443])],
                "{verb}"
            );
        }
    }

    for (shape, needle) in [
        (
            "symlinked",
            "launching a tool from the default user config requires config.toml to be a regular \
             file, but it is reached through a symbolic link; its target may be writable by a \
             guest or project, so review the [[tools]] definition it launches before trusting the \
             file (a symlinked config without declaring a tool still works)",
        ),
        (
            "group-writable",
            "launching a tool from the default user config refuses a group- or other-writable \
             config.toml; a guest or another account may have written its [[tools]] definition it \
             launches, so review the [[tools]] definition it launches before trusting the file \
             (fixing the mode does not establish authorship)",
        ),
        (
            "directory-writable",
            "launching a tool from the default user config refuses a config.toml whose directory \
             is group- or other-writable; a guest or another account may be able to replace the \
             file, so review the [[tools]] definition it launches before trusting it",
        ),
    ] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let config = env.user_config();
        match shape {
            "symlinked" => {
                let target = env.home.join("dotfile");
                std::fs::write(&target, &body).unwrap();
                std::fs::create_dir_all(config.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(&target, &config).unwrap();
            }
            "group-writable" => {
                env.write_user_config(&body);
                std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o664)).unwrap();
            }
            "directory-writable" => {
                env.write_user_config(&body);
                std::fs::set_permissions(
                    config.parent().unwrap(),
                    std::fs::Permissions::from_mode(0o777),
                )
                .unwrap();
            }
            other => panic!("unknown shape {other}"),
        }

        // The file still loads for safe operations: the fallback shell launches.
        let (result, _sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        expect_plan(result, shape);

        // Its own declaration cannot launch, in either spelling.
        for verb in verbs {
            let (result, sink) = env
                .attempt(&["agent-vm", verb], stub_image(), &mut BTreeMap::new())
                .await;
            let message = expect_refusal(result, shape);
            assert!(
                message.contains(&format!(
                    "config: \"{}\": {needle}",
                    config.to_string_lossy()
                )),
                "{shape}/{verb}: {message}"
            );
            assert!(
                sink.is_empty(),
                "{shape}/{verb}: a refused launch records no notice"
            );
        }
    }
}

/// The effective `default_tools` list grants the shell affordance and an
/// authored direct route, and a sourced `repo:shell` keeps its own exact
/// closure instead of inheriting either.
///
/// This is the controls of mutation rows `direct-default-grant-dropped`,
/// `sourced-shell-takes-the-defaults-over` and
/// `direct-default-trust-bypassed`'s sibling.
#[tokio::test]
async fn the_effective_defaults_grant_exactly_the_shell_and_an_authored_direct_route() {
    const HELPERS: &str = "[[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\n\
         credentials = [\"openai\"]\npersist = [\".helper\"]\n";

    // 1. `agent-vm shell` gets the effective list.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(&format!("default_tools = [\"helper\"]\n{HELPERS}"));
        let (result, _sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, "the shell affordance");
        assert!(
            declared_env_names(&sandbox_config(&plan)).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
            "the shell affordance provisions the authored default"
        );
        assert!(
            guest_home_link(&plan, ".helper"),
            "and links its persist path"
        );
    }

    // 2. A direct command gets it only because the file wrote the key.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(&format!("default_tools = [\"helper\"]\n{HELPERS}"));
        let (result, _sink) = env
            .attempt(
                &["agent-vm", "--", "/bin/echo", "x"],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        let plan = expect_plan(result, "an authored direct route");
        assert!(
            rendered(&plan).ends_with("; exec -- '/bin/echo' 'x'"),
            "the command itself is unchanged: {}",
            rendered(&plan)
        );
        assert!(
            declared_env_names(&sandbox_config(&plan)).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
            "an authored default_tools list is honoured on the direct route too"
        );
        assert!(
            guest_home_link(&plan, ".helper"),
            "and links its persist path"
        );
    }

    // 3. With no authored list, a direct command provisions nothing — on both
    //    spellings of the route.
    for separator in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(HELPERS);
        let mut argv = vec!["agent-vm"];
        if separator {
            argv.push("--");
        } else {
            argv.push("run");
        }
        argv.extend_from_slice(&["/bin/echo", "x"]);
        let (result, _sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
        let plan = expect_plan(result, "a bare direct route");
        assert!(
            declared_env_names(&sandbox_config(&plan)).is_empty(),
            "a direct command with no authored default grants nothing"
        );
        assert!(
            !guest_home_link(&plan, ".helper"),
            "and links no persist path"
        );
    }

    // 4. `repo:shell` keeps its own exact closure: its own provider, its own
    //    persist path and its own exact host/port egress, and neither the
    //    project's default nor its facets (E3/E12).
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    let source = env.home.join("sourced-shell.toml");
    std::fs::write(
        &source,
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ncredentials = [\"copilot\"]\n\
         persist = [\".sourced\"]\n\
         network_requests = [\"sourced.example\", \"tcp://sourced.example:8443\"]\n",
    )
    .unwrap();
    // The project declares the default project-locally: a project that lists
    // sources does not read the user config (ADR-0074). The default carries its
    // own request, so a leaked grant is visible as an extra rule.
    env.write_project_config(&format!(
        "default_tools = [\"helper\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\ncredentials = [\"openai\"]\n\
         persist = [\".helper\"]\nnetwork_requests = [\"helper.example\"]\n\
         [[sources]]\nname = \"repo\"\npath = {:?}\ntrust = true\nallow = true\n",
        source.to_string_lossy().to_string()
    ));
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "repo:shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "repo:shell");
    let config = sandbox_config(&plan);
    let registered = declared_env_names(&config);
    assert!(
        !registered.contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
        "repo:shell must not inherit the project's default_tools grant: {registered:?}"
    );
    assert!(
        registered.contains(&"MSB_AGENT_VM_COPILOT_UNUSED"),
        "it keeps its own closure's provider: {registered:?}"
    );
    assert_eq!(
        domain_rules_of(&config),
        [("sourced.example".to_owned(), vec![443, 8443])],
        "repo:shell grants its own exact host and ports, and never the project default's host"
    );
    assert!(guest_home_link(&plan, ".sourced"), "its own persist path");
    assert!(
        !guest_home_link(&plan, ".helper"),
        "the project default's persist path must not be linked"
    );
}

/// The authored defaults' **named YAML** requests reach the direct route.
///
/// A built-in provider travels in `provisioned` on both routes already, so the
/// grant matrix cannot see this hole: without the requested names threaded into
/// the direct target, a `default_tools` contributor's named service is never
/// captured and `credentials.yaml` is never asked for it. The shell arm is the
/// control that proves the fixture's service is provisionable at all.
#[tokio::test]
async fn an_authored_defaults_named_service_is_provisioned_on_the_direct_route() {
    const HELPERS: &str = "[[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\ncredentials = [\"matrix-service\"]\n";
    const MATRIX_SERVICE_YAML: &str = "\
credentials:
  - service: matrix-service
    source: env
    apiKey:
      name: MATRIX_SERVICE_KEY
      sentinelEnv: true
      inject: [{domain: api.matrix-service.example, scheme: bearer}]
";

    let values = || {
        let mut values: BTreeMap<String, std::ffi::OsString> = BTreeMap::new();
        values.insert("MATRIX_SERVICE_KEY".to_owned(), "sk-test-matrix".into());
        values
    };
    // The service's own host and sentinel are what a provisioned named
    // credential produces, and nothing else in this fixture names it.
    let assert_provisioned = |result: Result<LaunchPlan>, label: &str| {
        let plan = expect_plan(result, label);
        let config = sandbox_config(&plan);
        let records = config["network"]["secrets"]["header_credentials"]
            .as_array()
            .unwrap_or_else(|| panic!("{label}: no header_credentials: {config}"));
        assert_eq!(records.len(), 1, "{label}: {records:?}");
        assert_eq!(records[0]["reference"], "matrix-service", "{label}");
        assert_eq!(
            records[0]["origin"]["host"], "api.matrix-service.example",
            "{label}"
        );
        assert!(
            env_pairs(&config).contains(&("MATRIX_SERVICE_KEY", "proxy-managed")),
            "{label}: the named service's sentinel is provisioned"
        );
    };
    let assert_unrequested = |result: Result<LaunchPlan>, label: &str| {
        let plan = expect_plan(result, label);
        let config = sandbox_config(&plan);
        assert!(
            config["network"]["secrets"]
                .get("header_credentials")
                .is_none(),
            "{label}: no named credential may be registered"
        );
        assert!(
            !env_pairs(&config)
                .iter()
                .any(|(key, _)| *key == "MATRIX_SERVICE_KEY"),
            "{label}: the sentinel must not reach the guest env"
        );
    };

    // 1. The shell affordance gets the authored default's service.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(&format!("default_tools = [\"helper\"]\n{HELPERS}"));
        write_credentials(&env, MATRIX_SERVICE_YAML);
        let (result, _sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut values())
            .await;
        assert_provisioned(result, "shell");
    }

    // 2. A direct command gets it because a file wrote the key (E5).
    for separator in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(&format!("default_tools = [\"helper\"]\n{HELPERS}"));
        write_credentials(&env, MATRIX_SERVICE_YAML);
        let mut argv = vec!["agent-vm"];
        argv.push(if separator { "--" } else { "run" });
        argv.extend_from_slice(&["/bin/echo", "x"]);
        let (result, _sink) = env.attempt(&argv, stub_image(), &mut values()).await;
        assert_provisioned(result, if separator { "direct --" } else { "direct run" });
    }

    // 3. With no authored list the same service is never requested, so the
    //    direct route stays empty even though the host value is present.
    for separator in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(HELPERS);
        write_credentials(&env, MATRIX_SERVICE_YAML);
        let mut argv = vec!["agent-vm"];
        argv.push(if separator { "--" } else { "run" });
        argv.extend_from_slice(&["/bin/echo", "x"]);
        let (result, _sink) = env.attempt(&argv, stub_image(), &mut values()).await;
        assert_unrequested(
            result,
            if separator {
                "direct -- without default_tools"
            } else {
                "direct run without default_tools"
            },
        );
    }
}

/// A `default_tools` contributor comes from the default user config, so a
/// config that cannot be trusted blocks the direct route too — under the
/// direct route's own status policy, which the boundary target owns.
///
/// This is the control of mutation row `direct-default-trust-bypassed`.
#[tokio::test]
async fn a_blocked_default_contributor_refuses_a_direct_launch() {
    const BODY: &str = "[[tools]]\nname = \"x\"\ncommand = \"/bin/echo\"\n\
         env = { X_ENV = \"x-sentinel\" }\ncredentials = [\"openai\"]\npersist = [\".x\"]\n\
         network_requests = [\"x.example\"]\n";
    let direct = |separator: bool| {
        let mut argv = vec!["agent-vm"];
        argv.push(if separator { "--" } else { "run" });
        argv.extend_from_slice(&["/bin/echo", "x"]);
        argv.into_iter().collect::<Vec<_>>()
    };
    let owned: Vec<Vec<&str>> = [false, true].into_iter().map(direct).collect();

    // The positively measured contributor: a regular, singly linked file.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(BODY);
        env.write_project_config("default_tools = [\"x\"]\n");
        for tool in ["x", "shell"] {
            let (result, _sink) = env
                .attempt(&["agent-vm", tool], stub_image(), &mut BTreeMap::new())
                .await;
            expect_plan(result, tool);
        }
        for argv in &owned {
            let (result, _sink) = env.attempt(argv, stub_image(), &mut BTreeMap::new()).await;
            let plan = expect_plan(result, "an authored direct route");
            assert!(
                declared_env_names(&sandbox_config(&plan)).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
                "the control does provision the authored default"
            );
        }
    }

    // The blocked contributor: a symlinked default user config.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    let target = env.home.join("dotfile");
    std::fs::write(&target, BODY).unwrap();
    let config = env.user_config();
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &config).unwrap();
    env.write_project_config("default_tools = [\"x\"]\n");
    for tool in ["x", "shell"] {
        let (result, _sink) = env
            .attempt(&["agent-vm", tool], stub_image(), &mut BTreeMap::new())
            .await;
        let message = expect_refusal(result, tool);
        assert!(
            message.contains("requires config.toml to be a regular file"),
            "{tool}: {message}"
        );
    }
    // A direct launch inherits its contributor's verdict; the boundary target
    // owns the route's own status code, which a plan cannot carry.
    for argv in &owned {
        let (result, sink) = env.attempt(argv, stub_image(), &mut BTreeMap::new()).await;
        let message = expect_refusal(result, "a blocked contributor's direct route");
        assert!(
            message.contains("requires config.toml to be a regular file"),
            "{message}"
        );
        assert!(
            sink.is_empty(),
            "nothing may be provisioned from a refused file"
        );
    }
}

/// A seeded host directory, so a declaration's `~/…` source really exists.
fn v25_seed(env: &TestEnv, name: &str) {
    let path = env.home.join(name);
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("marker"), name).unwrap();
}

/// V25(a): authorizing a tool activates **all** of its fields — command, argv,
/// interactive shell, env, credentials, persist, mounts and network_requests —
/// including from a non-`:trust` `repo` source. Every facet folds over the same
/// transitive `tools` closure, so a referenced helper's env and requests reach
/// the launch too (#749 AC2/AC3, E10).
///
/// This is the control of mutation row `closure-env-fold-dropped`.
#[tokio::test]
async fn an_authorized_source_tool_activates_every_field_of_its_closure() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    for name in ["app-own", "helper", "unused"] {
        v25_seed(&env, name);
    }
    env.write_user_config("# tools-only\n");
    let project_dir = env.project.path().to_owned();
    let repo = project_dir.join(".agent-vm/config.toml");
    std::fs::create_dir_all(repo.parent().unwrap()).unwrap();
    std::fs::write(&repo, v25_repo()).unwrap();
    // The source is inside the checkout, so `trust = true` would be refused; the
    // rows are about authorization and facets, not pinning, so the pin is stated
    // by the independent oracle rather than turning every row into a pin test.
    source_pins::approve(&env.home, &project_dir, &repo);
    env.write_project_config(&v25_project(""));

    let (result, _sink) = env
        .attempt(
            &["agent-vm", "app", "x", "y"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "an authorized source tool");
    // The command and its arguments are the definition's own, quoted so their
    // boundaries survive.
    assert!(
        rendered(&plan).ends_with("; exec -- '/bin/echo' '--own-arg' 'x' 'y'"),
        "command and argv are the definition's own: {}",
        rendered(&plan)
    );
    let config = sandbox_config(&plan);
    let pairs = env_pairs(&config);
    assert!(pairs.contains(&("APP_OWN", "own-sentinel")), "{pairs:?}");
    assert!(
        pairs.contains(&("HELPER_ENV", "helper-sentinel")),
        "a referenced helper's env folds over the same closure: {pairs:?}"
    );
    assert!(
        !pairs.iter().any(|(name, _)| *name == "UNUSED_ENV"),
        "{pairs:?}"
    );
    let mut names = declared_env_names(&config);
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "MSB_AGENT_VM_ANTHROPIC_UNUSED",
            "MSB_AGENT_VM_OPENAI_UNUSED"
        ],
        "the authorized closure's providers, and no other"
    );
    assert!(guest_home_link(&plan, ".app-own"), "its own persist path");
    assert!(
        guest_home_link(&plan, ".helper"),
        "the helper's persist path"
    );
    assert!(
        !guest_home_link(&plan, ".unused"),
        "the unreferenced tool's persist path must not be linked"
    );
    let guests: Vec<String> = cli_binds(&config)
        .into_iter()
        .map(|(_, guest, _)| guest)
        .collect();
    assert!(guests.contains(&"/app-own".to_owned()), "{guests:?}");
    assert!(guests.contains(&"/helper".to_owned()), "{guests:?}");
    assert!(!guests.contains(&"/unused".to_owned()), "{guests:?}");
    assert_eq!(
        domain_rules_of(&config),
        [
            ("app.example".to_owned(), vec![443, 8443]),
            ("helper.example".to_owned(), vec![443]),
        ],
        "the launched tool's own ports and its referenced helper's request are both \
         granted; the unreferenced tool's domain is not"
    );
    let text = notice_text(&plan);
    assert!(text.contains("(tool app)"), "{text}");
    assert!(!text.contains("requests never grant access"), "{text}");

    // An interactive shell keeps its argv and its `-c` form.
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "rsh", "a b"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "the interactive shell");
    assert!(
        rendered(&plan).ends_with(concat!(
            "; exec -- 'bash' '-O' 'histappend' '-c' ",
            r"''\''a b'\'''"
        ),),
        "{}",
        rendered(&plan)
    );
}

// ---------------------------------------------------------------------------
// #749/#736: a pinned source's bytes are the gate, and approving them admits
// the launch
// ---------------------------------------------------------------------------

fn pin_store(env: &TestEnv) -> PathBuf {
    source_pins::store_dir(&env.home, env.project.path())
}

/// The recorded `active` digest for the fixture's only source.
fn recorded_active(store: &Path, source: &Path) -> String {
    source_pins::active_digest(store, source)
}

/// The pinned source file and its directory, created under the project.
fn pinned_source_file(env: &TestEnv, body: &str) -> PathBuf {
    let source = env.project.path().join("conf/agent-vm.toml");
    std::fs::create_dir_all(source.parent().unwrap()).unwrap();
    std::fs::write(&source, body).unwrap();
    source
}

/// #749: a `trust = false` source's declarations are unlaunchable until the
/// project approves its exact bytes, and launchable afterwards — under both
/// spellings of the verb. A file that was never approved and one changed since
/// its approval both refuse, so the pin is the gate rather than the file's name.
#[tokio::test]
async fn an_unapproved_sources_tool_cannot_launch_and_approval_admits_it() {
    let body = pin_source("\"--v1\"");
    let verbs = ["echoer", "repo:echoer"];

    // Approved control first: one approval admits both spellings of the verb.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let source = pinned_source_file(&env, &body);
        env.write_project_config(&pin_project(true));
        source_pins::approve(&env.home, env.project.path(), &source);
        for verb in verbs {
            let (result, _sink) = env
                .attempt(&["agent-vm", verb], stub_image(), &mut BTreeMap::new())
                .await;
            let plan = expect_plan(result, verb);
            assert!(
                rendered(&plan).ends_with("; exec -- '/bin/echo' '--v1'"),
                "{verb}: {}",
                rendered(&plan)
            );
        }
    }

    // Never approved: neither spelling dispatches, and the refusal is the pin
    // store's, naming the bytes nobody approved.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        pinned_source_file(&env, &body);
        env.write_project_config(&pin_project(true));
        let pending = source_pins::sha256_hex(body.as_bytes());
        for verb in verbs {
            let (result, sink) = env
                .attempt(&["agent-vm", verb], stub_image(), &mut BTreeMap::new())
                .await;
            let message = expect_refusal(result, verb);
            assert!(
                message.contains(&format!("never approved (current sha256:{pending})")),
                "{verb}: {message}"
            );
            assert!(
                sink.is_empty(),
                "{verb}: a refused source records no notice"
            );
        }
        // The approval was never written for this project. The store directory
        // itself exists (it holds the protected project `config.toml`); what a
        // refused launch must not write is the pin manifest.
        assert!(
            source_pins::manifest_bytes(&pin_store(&env)).is_none(),
            "a refused launch writes no approval"
        );
    }

    // Changed since approval: both spellings refuse again, naming both digests.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let source = pinned_source_file(&env, &body);
        env.write_project_config(&pin_project(true));
        source_pins::approve(&env.home, env.project.path(), &source);
        let changed = body.replace("--v1", "--v2");
        std::fs::write(&source, &changed).unwrap();
        let current = source_pins::sha256_hex(changed.as_bytes());
        for verb in verbs {
            let (result, sink) = env
                .attempt(&["agent-vm", verb], stub_image(), &mut BTreeMap::new())
                .await;
            let message = expect_refusal(result, verb);
            assert!(
                message.contains(&format!(
                    "differs from every approved version (current sha256:{current}; last approved"
                )),
                "{verb}: {message}"
            );
            assert!(
                sink.is_empty(),
                "{verb}: a refused source records no notice"
            );
        }
    }
}

/// #749: the retired key is refused at any readable site of the user tier, and
/// the migration wins over ADR-0040's link, mode and hard-link refusals — the
/// reader is told what to delete, not what is wrong with the file's metadata.
#[tokio::test]
async fn the_retired_key_is_refused_before_adr_0040_in_the_user_config() {
    use std::os::unix::fs::PermissionsExt as _;
    const MIGRATION: &str = "allow_tools is retired: every [[tools]] declaration is launchable, \
         so there is no launch allow list to replace it. Delete the key, or set allow = false on \
         a source that must supply nothing automatically; move the automatic grants you still \
         want to default_tools = [...] before the first table header (the shell always gets them, \
         a direct command only when you write the key); settle a bare name two sources declare \
         with use_tools in the project config; launch one file's tool as <alias>:<tool>; and \
         after editing a pinned source, approve its changed bytes again";
    let bodies = [
        format!(
            "allow_tools = [\"x\"]\n{}",
            super::requests_tool("x", &["a.example"])
        ),
        "allow_tools = []\n".to_owned(),
        "allow_tools = 7\n".to_owned(),
    ];
    for body in bodies {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(&body);
        // The retired key outranks ADR-0040's mode refusal, so the file is
        // group-writable on purpose.
        std::fs::set_permissions(env.user_config(), std::fs::Permissions::from_mode(0o664))
            .unwrap();
        let (result, sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        let message = expect_refusal(result, &body);
        assert!(
            message.contains(&format!(
                "config: \"{}\": allow_tools: {MIGRATION}",
                env.user_config().to_string_lossy()
            )),
            "{body}: {message}"
        );
        assert!(
            sink.is_empty(),
            "{body}: a refused config records no notice"
        );
        let state = crate::session::ProjectSession::for_project(&env.project)
            .expect("the fixture project has a session")
            .state_dir;
        assert!(!state.exists(), "{body}: a refused launch creates no state");
    }

    // The same through a symlink: migration wins over the link refusal too.
    let mut env = TestEnv::new();
    env.clear_proxies();
    let target = env.home.join("dotfile");
    std::fs::write(&target, "allow_tools = []\n").unwrap();
    let config = env.user_config();
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &config).unwrap();
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "a symlinked retired key");
    assert!(
        message.contains(&format!(
            "config: \"{}\": allow_tools: {MIGRATION}",
            env.user_config().to_string_lossy()
        )),
        "{message}"
    );
}

/// V25(b) and (c): a repo declaration activates nothing unless it is the launch
/// (#749), and a **direct** launch of the same program and argv keeps
/// default-deny egress and none of the tool's facets.
#[tokio::test]
async fn a_source_declaration_activates_only_its_own_launch_and_direct_keeps_deny() {
    // (b) The declaration is a verb, but the `shell` fallback's launch activates
    // none of its facets.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        for name in ["app-own", "helper", "unused"] {
            v25_seed(&env, name);
        }
        env.write_user_config("# tools-only\n");
        let project_dir = env.project.path().to_owned();
        let repo = project_dir.join(".agent-vm/config.toml");
        std::fs::create_dir_all(repo.parent().unwrap()).unwrap();
        std::fs::write(&repo, v25_repo()).unwrap();
        source_pins::approve(&env.home, &project_dir, &repo);
        env.write_project_config(&v25_project(""));

        let (result, _sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, "the shell fallback");
        let config = sandbox_config(&plan);
        assert_eq!(
            config["network"]["policy"]["rules"],
            serde_json::json!([]),
            "only a launched declaration grants egress"
        );
        let guests: Vec<String> = cli_binds(&config)
            .into_iter()
            .map(|(_, guest, _)| guest)
            .collect();
        assert_eq!(guests.len(), 3, "core binds only: {guests:?}");
        assert!(
            env_pairs(&config)
                .iter()
                .all(|(name, _)| *name != "APP_OWN"),
            "{:?}",
            env_pairs(&config)
        );
    }

    // (c) the direct launch of the very same program and argv the *declared*
    // tool would run keeps ADR-0036 default-deny and none of the facets, in both
    // a project that declares tools and one that does not.
    for (case, allow) in [("declared", ""), ("undeclared", "# no [[tools]]\n")] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        for name in ["app-own", "helper", "unused"] {
            v25_seed(&env, name);
        }
        env.write_user_config("# tools-only\n");
        let project_dir = env.project.path().to_owned();
        let repo = project_dir.join(".agent-vm/config.toml");
        std::fs::create_dir_all(repo.parent().unwrap()).unwrap();
        std::fs::write(&repo, v25_repo()).unwrap();
        source_pins::approve(&env.home, &project_dir, &repo);
        env.write_project_config(&v25_project(allow));
        for separator in ["--", "run"] {
            let argv = ["agent-vm", separator, "/bin/echo", "--own-arg", "x", "y"];
            let (result, _sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
            let plan = expect_plan(result, &format!("{case}/{separator}"));
            let config = sandbox_config(&plan);
            assert_eq!(
                config["network"]["policy"]["rules"],
                serde_json::json!([]),
                "{case}/{separator}: a direct launch keeps ADR-0036 default-deny"
            );
            assert!(
                env_pairs(&config)
                    .iter()
                    .all(|(name, _)| *name != "APP_OWN"),
                "{case}/{separator}: a direct launch gets none of the tool's env"
            );
            assert!(
                declared_env_names(&config).is_empty(),
                "{case}/{separator}: a direct launch provisions no credential"
            );
            assert_eq!(
                cli_binds(&config).len(),
                3,
                "{case}/{separator}: core binds only, so no tool mount"
            );
        }
    }
}

/// V35: approving by hand is enough to launch; a newer already-approved branch
/// launches without a prompt and becomes the baseline; switching back does the
/// same; and a byte nobody approved refuses, naming the baseline it differs
/// from.
#[tokio::test]
async fn a_stamped_pin_launches_and_the_branch_it_reads_becomes_the_baseline() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    let source = pinned_source_file(&env, &pin_source("\"--v1\""));
    env.write_project_config(&pin_project(false));
    let v1 = source_pins::approve(&env.home, env.project.path(), &source);
    let store = pin_store(&env);

    // (a) one hand-written approval, and the launch runs the source's own argv.
    let (result, _sink) = env
        .attempt(&["agent-vm", "echoer"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "(a) an approved source");
    assert!(
        rendered(&plan).ends_with("; exec -- '/bin/echo' '--v1'"),
        "{}",
        rendered(&plan)
    );
    assert_eq!(recorded_active(&store, &source), v1);

    // (b) v2 is approved but not active; the file on disk is v2. The launch
    // reads it without a question and records it as the baseline.
    std::fs::write(&source, pin_source("\"--v2\"")).unwrap();
    let mut pins = source_pins::Pins::new(&env.home, env.project.path());
    pins.approve_bytes(&source, pin_source("\"--v1\"").as_bytes())
        .approve_bytes_keeping_active(&source, pin_source("\"--v2\"").as_bytes())
        .write();
    assert_eq!(
        recorded_active(&store, &source),
        v1,
        "v1 stays the baseline"
    );
    let (result, _sink) = env
        .attempt(&["agent-vm", "echoer"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "(b) a newer approved branch");
    assert!(
        rendered(&plan).ends_with("; exec -- '/bin/echo' '--v2'"),
        "{}",
        rendered(&plan)
    );
    // The *baseline* update is main's, after the parse (`pins_cmd::record_active`)
    // and not part of `prepare`; the boundary target keeps that leg. Here the
    // branch the plan runs is the approved one that was read.

    // (c) back to the older approved version: the plan runs it again.
    std::fs::write(&source, pin_source("\"--v1\"")).unwrap();
    let (result, _sink) = env
        .attempt(&["agent-vm", "echoer"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "(c) the older branch again");
    assert!(
        rendered(&plan).ends_with("; exec -- '/bin/echo' '--v1'"),
        "{}",
        rendered(&plan)
    );

    // (d) a byte nobody approved refuses and names the baseline it differs from.
    std::fs::write(&source, pin_source("\"--v3\"")).unwrap();
    let v3 = source_pins::sha256_hex(&std::fs::read(&source).unwrap());
    let (result, sink) = env
        .attempt(&["agent-vm", "echoer"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "(d) an unapproved branch");
    assert!(
        message.contains(&format!(
            "differs from every approved version (current sha256:{v3}; last approved sha256:{v1})"
        )),
        "the refusal names both digests: {message}"
    );
    assert!(
        sink.is_empty(),
        "nothing may be provisioned from a refused source"
    );
    // The manifest bytes are the boundary's leg: `record_active` runs in main.
    assert!(
        source_pins::manifest_bytes(&store).is_some(),
        "the fixture's approval manifest survives a refused launch"
    );
}

/// V43's approved half: `(trust = false, allow = true)` adopts the declared
/// mount, egress table and tool into the real launch plan, and one changed byte
/// refuses again before any of them is adopted.
#[tokio::test]
async fn an_approved_allow_true_source_adopts_every_facet_and_a_byte_change_refuses() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    let shared = env.home.canonicalize().unwrap().join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("marker"), "shared").unwrap();
    let body = "image = \"localhost:1/repo:latest\"\n\
                mounts = [\"~/shared:/shared:ro\"]\n\
                [network]\nallow_lan = true\n\
                [[tools]]\nname = \"echoer\"\ncommand = \"/bin/echo\"\nargs = [\"--adopted\"]\n";
    let source = pinned_source_file(&env, body);
    env.write_project_config(&pin_project(true));
    source_pins::approve(&env.home, env.project.path(), &source);

    let (result, _sink) = env
        .attempt(&["agent-vm", "echoer"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "an approved allow = true source");
    assert!(
        rendered(&plan).ends_with("; exec -- '/bin/echo' '--adopted'"),
        "{}",
        rendered(&plan)
    );
    let config = sandbox_config(&plan);
    assert!(
        cli_binds(&config)
            .iter()
            .any(|(host, guest, _)| guest == "/shared" && Path::new(host) == shared),
        "the adopted mount reached the launch plan: {:?}",
        cli_binds(&config)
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

    // One changed byte, and the same adopted facets must not appear: the launch
    // is refused before a plan exists.
    let changed = body.replace("--adopted", "--changed");
    std::fs::write(&source, &changed).unwrap();
    let current = source_pins::sha256_hex(changed.as_bytes());
    let (result, sink) = env
        .attempt(&["agent-vm", "echoer"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "a changed byte");
    assert!(
        message.contains(&format!("current sha256:{current}; last approved")),
        "{message}"
    );
    assert!(
        sink.is_empty(),
        "nothing may be provisioned from a refused source"
    );
}
