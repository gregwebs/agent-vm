//! Catalog, tool command lines, guest env and the golden surface.
//!
//! What a tool *is* — its command, its arguments, its env, the credential
//! providers it selects — is decided before boot and read here from the plan.

use super::*;

/// Assert the tool-dependent content the goldens pin *directly*, so a future
/// widening of the normalizer cannot quietly stop pinning it.
///
/// Every field here is decided by the launched tool (or is a constant of the
/// launch contract), never by the host environment.
fn assert_tool_dependent_content(tool: &str, config: &serde_json::Value) {
    // The mount *set* is fixed; only its runtime order is run-dependent.
    let mounts: std::collections::BTreeSet<(&str, &str)> = config["mounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|mount| {
            (
                mount["host"].as_str().unwrap(),
                mount["guest"].as_str().unwrap(),
            )
        })
        .collect();
    let expected_mounts: std::collections::BTreeSet<(&str, &str)> = [
        ("$PROJECT", "$PROJECT"),
        ("$STATE_DIR", "/agent-vm-state"),
        ("$STATE_DIR/home", "$HOME"),
    ]
    .into_iter()
    .collect();
    assert_eq!(mounts, expected_mounts, "mount set changed for {tool}");

    let env = env_pairs(config);
    let env_of = |key: &str| env.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    // #258: the launcher publishes no `PATH` into the sandbox config. The
    // acquired image's OCI `PATH` is preserved and applied as the per-exec
    // override, which the boot-free config does not carry.
    assert_eq!(
        env_of("PATH"),
        None,
        "PATH must not be published by config for {tool}"
    );
    // `pi` names `codex` in its `tools` list, and tool env folds over the same
    // closure as the other facets (#749 AC2). The starter declares no `env` on
    // `shell` either: its shell gets `codex`'s pair from `default_tools`.
    let expects_codex_home = matches!(tool, "codex" | "shell" | "pi");
    assert_eq!(
        env_of("CODEX_HOME"),
        expects_codex_home.then_some("/agent-vm-state/codex"),
        "CODEX_HOME must be emitted only for the tools that declare it ({tool})"
    );

    // `Plan::apply_to` installs the launcher's default-deny policy on every
    // launch, so `.network()` materializes the engine's dense `secrets`
    // subdocument for **every** tool. `dsh` declares no provider, so its
    // authorization set is an empty, **present** object.
    if matches!(tool, "dsh") {
        assert_default_deny_zero_provision_network(&config["network"], "dsh", false);
    }
    assert!(
        config["network"]["secrets"]["secrets"].is_array(),
        "{tool} must carry a present `secrets.secrets` array"
    );
    let secrets = config["network"]["secrets"]["secrets"]
        .as_array()
        .expect("secrets.secrets is an array")
        .clone();
    let env_vars: Vec<&str> = secrets
        .iter()
        .map(|secret| secret["env_var"].as_str().unwrap())
        .collect();
    let expected_env_vars: &[&str] = match tool {
        "dsh" => &[],
        "codex" => &["MSB_AGENT_VM_OPENAI_UNUSED"],
        "opencode" => &[
            "MSB_AGENT_VM_OPENAI_UNUSED",
            "MSB_AGENT_VM_OPENCODE_OPENAI_UNUSED",
        ],
        "pi" => &[
            "MSB_AGENT_VM_ANTHROPIC_UNUSED",
            "MSB_AGENT_VM_OPENAI_UNUSED",
        ],
        "claude" => &["MSB_AGENT_VM_ANTHROPIC_UNUSED"],
        "copilot" => &["MSB_AGENT_VM_COPILOT_UNUSED"],
        "shell" => &[
            "MSB_AGENT_VM_ANTHROPIC_UNUSED",
            "MSB_AGENT_VM_OPENAI_UNUSED",
            "MSB_AGENT_VM_OPENCODE_OPENAI_UNUSED",
            "MSB_AGENT_VM_COPILOT_UNUSED",
        ],
        other => panic!("unknown default tool {other}"),
    };
    assert_eq!(env_vars, expected_env_vars, "secret set changed for {tool}");
    for secret in &secrets {
        assert!(
            !secret["placeholder"].as_str().unwrap().is_empty(),
            "{tool}: empty secret placeholder"
        );
        assert!(
            !secret["allowed_hosts"].as_array().unwrap().is_empty(),
            "{tool}: empty secret allowlist"
        );
        assert!(
            secret["source"]["path"]
                .as_str()
                .unwrap()
                .starts_with("$STATE_DIR.secrets/"),
            "{tool}: secret source path is not tokenized"
        );
    }

    // `COPILOT_GITHUB_TOKEN` follows the provisioning set *and* a successful
    // capture: the fixture seeds the device-flow cache, so `copilot` and `shell`
    // get it, and no other verb does.
    let expects_copilot_token = matches!(tool, "copilot" | "shell");
    assert_eq!(
        env_of("COPILOT_GITHUB_TOKEN"),
        expects_copilot_token.then_some("msb-copilot-placeholder-v2"),
        "COPILOT_GITHUB_TOKEN must follow the provisioning set and a successful capture ({tool})"
    );

    // The intercept hook is verb-dependent, present **exactly when** a verb has
    // a proxied route: a launch with no route keeps the serde-default body.
    assert!(
        config["network"]["intercept"].is_object(),
        "{tool} must carry the `intercept` object"
    );
    let rules = config["network"]["intercept"]["rules"]
        .as_array()
        .expect("intercept.rules is an array")
        .clone();
    let hook = &config["network"]["intercept"]["hook"];
    if rules.is_empty() {
        assert!(hook.is_null(), "hook present with no routes ({tool})");
    } else {
        assert_eq!(
            hook,
            &serde_json::json!([
                "$AGENT_VM_BIN",
                "_intercept-hook",
                "--state-dir",
                "$STATE_DIR"
            ]),
            "intercept hook argv changed for {tool}"
        );
    }

    // The leak #118 closed: the intercept rule set per verb.
    let actual_rules: Vec<(&str, &str)> = rules
        .iter()
        .map(|rule| {
            (
                rule["host"].as_str().unwrap(),
                rule["path_prefix"].as_str().unwrap(),
            )
        })
        .collect();
    let expected_rules: &[(&str, &str)] = match tool {
        "dsh" => &[],
        "codex" | "opencode" => &[("auth.openai.com", "/oauth/token")],
        "claude" => &[("platform.claude.com", "/v1/oauth/token")],
        "pi" => &[
            ("platform.claude.com", "/v1/oauth/token"),
            ("auth.openai.com", "/oauth/token"),
        ],
        "copilot" => &[],
        "shell" => &[
            ("platform.claude.com", "/v1/oauth/token"),
            ("auth.openai.com", "/oauth/token"),
        ],
        other => panic!("unknown default tool {other}"),
    };
    assert_eq!(
        actual_rules, expected_rules,
        "intercept rules changed for {tool}"
    );
    if matches!(tool, "dsh" | "copilot") {
        assert_eq!(
            config["network"]["intercept"],
            serde_json::json!({"rules": [], "hook": null, "max_request_bytes": 65536}),
            "{tool}'s intercept object must be the inactive serde default body"
        );
    }

    // #562: the remedy must reach the config the runtime reads. Spelled out:
    // this crate has no library. `dsh` registers no secret.
    let remedy = concat!(
        "This is agent-vm credential policy: signing in again inside the sandbox will not fix it. ",
        "Run `agent-vm access` outside the sandbox."
    );
    assert_eq!(
        config["network"]["http"]["secret_deny_message"].as_str(),
        (tool != "dsh").then_some(remedy),
        "the credential-policy remedy must reach the launch config ({tool})"
    );
    assert_eq!(
        config["network"]["http"]["deny_response"],
        serde_json::json!(true),
        "no 403 reaches the guest unless the refusal is answered ({tool})"
    );
    assert_eq!(
        config["network"]["http"]["deny_response_format"],
        serde_json::json!("json"),
        "no credential 403 is sent without a JSON deny response ({tool})"
    );

    // A **declared** tool's `network_requests` are authority (#735/#749), so
    // every name in its folded set arrives as one exact 443 allowance. Spelled
    // out independently of `default-tools.toml` so a dropped, duplicated or
    // widened destination fails here and not only in a regenerated golden.
    // `dsh` and `copilot` declare none.
    let expected_domains: &[&str] = match tool {
        "pi" => &[
            "api.anthropic.com",
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.sandbox.googleapis.com",
            "mcp-proxy.anthropic.com",
            "oauth2.googleapis.com",
            "pi.dev",
            "platform.claude.com",
        ],
        "codex" => &["api.openai.com", "auth.openai.com", "chatgpt.com"],
        "opencode" => &[
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "models.opencode.ai",
        ],
        "claude" => &[
            "api.anthropic.com",
            "mcp-proxy.anthropic.com",
            "platform.claude.com",
        ],
        // The shell affordance carries the starter's `default_tools` closure, so
        // it grants every declared agent's hosts: the union over all six.
        "shell" => &[
            "api.anthropic.com",
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.sandbox.googleapis.com",
            "mcp-proxy.anthropic.com",
            "models.opencode.ai",
            "oauth2.googleapis.com",
            "pi.dev",
            "platform.claude.com",
        ],
        "dsh" | "copilot" => &[],
        other => panic!("unknown starter tool {other}"),
    };
    let expected_domains: Vec<(String, Vec<u64>)> = expected_domains
        .iter()
        .map(|name| ((*name).to_owned(), vec![443]))
        .collect();
    assert_eq!(
        domain_rules_of(config),
        expected_domains,
        "the granted hostname rules changed for {tool}"
    );
}

/// The golden surface: every shipped tool launches with exactly the
/// provisioning, env, mounts, intercept rules and guest state its declaration
/// carries (#118, #119, #258, #749).
///
/// The comparison is what the subprocess test made — the same normalized
/// config JSON plus the same state snapshot against the same
/// `tests/fixtures/config-launch/<tool>.golden` — taken from the plan itself and
/// from the state directory `prepare` provisioned, never from a printer.
#[tokio::test]
async fn default_tools_launch_with_their_declared_provisioning() {
    for tool in DEFAULT_TOOLS {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        starter_user_config(&env);

        let (result, _sink) = env
            .attempt(
                &["agent-vm", tool],
                fixture_image_stub(),
                &mut BTreeMap::new(),
            )
            .await;
        let plan = expect_plan(result, tool);
        // Pin the tool-dependent subset directly as well as via the golden, so
        // a future widening of the normalizer cannot stop pinning it.
        assert_tool_dependent_content(tool, &normalized_config(&env, &plan));
        assert_matches_golden(tool, &observation(&env, &plan));
    }
}

/// A zero-provisioning launch still carries the launcher's closed default-deny
/// policy and no credential surface at all.
#[tokio::test]
async fn a_zero_provisioning_launch_boots_with_no_tls_overlay() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ninteractive_shell = true\ntools = []\n",
    );

    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a zero-provisioning shell");

    let config = sandbox_config(&plan);
    assert_eq!(
        config["network"]["secrets"]["secrets"],
        serde_json::json!([]),
        "no provider is provisioned"
    );

    // `Plan::apply_to` always installs the launcher's policy, so even a
    // zero-provisioning launch carries an explicit, closed `policy`; TLS stays
    // disabled and the credential sets stay empty. Compare the whole dense
    // network to the independent engine-derived baseline, never to anything the
    // launch printed.
    assert_default_deny_zero_provision_network(
        &config["network"],
        "zero-provisioning shell",
        false,
    );

    // The launcher policy is deliberately **not** the SDK default. Pin both
    // sides so a change to either the launcher's decision or the dependency
    // default is noticed: the SDK default still admits the public group.
    let sdk_default_policy =
        serde_json::to_value(microsandbox_network::config::NetworkConfig::default().policy)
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

    // The zero-provisioning shell is still a shell: `; exec --` with the
    // launcher's guest PATH and no tool-specific prefix.
    assert!(
        rendered(&plan).ends_with("; exec -- 'bash'"),
        "the zero-provisioning shell renders its declared command: {}",
        rendered(&plan)
    );
    assert_eq!(plan.mode(), ExecutionMode::ToolStream);
}

/// Assert the launch allocated no project state under the state root.
///
/// The fixture itself seeds `cache/host-git-identity` in [`TestEnv::new`], so
/// "nothing was allocated" means "nothing but that seed".
pub(super) fn assert_no_project_state(env: &TestEnv, context: &str) {
    let root = env.state.join("agent-vm");
    let mut entries: Vec<String> = std::fs::read_dir(&root)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    entries.retain(|name| name != "cache");
    assert!(
        entries.is_empty(),
        "{context}: no launch state may be allocated, found {entries:?}"
    );
}

/// The tool-independent guest `PATH` the goldens and the launcher's env rule
/// refer to.
const PATH_VALUE: &str = "/usr/local/bin:/usr/bin:/usr/sbin:/bin";

/// The normalizer must not hide a tool-dependent field.
///
/// Its only removal is the host-gid-dependent `/etc/group` append, so a
/// difference anywhere else must survive.
#[test]
fn host_environment_normalization_drops_only_the_host_gid_group_append() {
    // The same launch observed on a host whose gid appends `/etc/group` (top)
    // and one whose gid does not (bottom).
    let with_group = serde_json::json!({
        "patches": [
            { "Append": { "path": "/etc/passwd", "content": "p" } },
            { "Append": { "path": "/etc/group", "content": "agent:x:1001:" } },
        ],
        "env": [ { "key": "PATH", "value": PATH_VALUE } ],
    });
    let without_group = serde_json::json!({
        "patches": [ { "Append": { "path": "/etc/passwd", "content": "p" } } ],
        "env": [ { "key": "PATH", "value": PATH_VALUE } ],
    });
    let mut a = with_group.clone();
    let mut b = without_group.clone();
    drop_host_gid_group_append(&mut a);
    drop_host_gid_group_append(&mut b);
    assert_eq!(a, b, "the two host-gid shapes must normalize identically");

    // A difference in a tool-dependent field must survive normalization.
    let mut changed = with_group.clone();
    changed["env"][0]["value"] = serde_json::json!("/somewhere/else");
    drop_host_gid_group_append(&mut changed);
    assert_ne!(
        changed, b,
        "a tool-dependent change must not be normalized away"
    );
}

/// The resolved guest command line each default tool must produce with no user
/// args (`command` + `argv`), as the final `; exec --` suffix of the rendered
/// bootstrap.
///
/// Transcribed by hand from `run::Agent`'s `command()`/`default_args()`. The
/// subprocess test read `[debug] guest command:`; the same words are asserted
/// here in their quoted form, which additionally pins the argument boundaries
/// and the escaping the runtime actually receives.
const LEGACY_GUEST_COMMANDS: [(&str, &str); 6] = [
    ("codex", "; exec -- 'codex'"),
    ("opencode", "; exec -- 'opencode'"),
    (
        "claude",
        "; exec -- 'claude' '--dangerously-skip-permissions'",
    ),
    ("copilot", "; exec -- 'copilot' '--allow-all-tools'"),
    ("dsh", "; exec -- 'dsh' 'web'"),
    ("shell", "; exec -- 'bash' '-O' 'histappend'"),
];

#[tokio::test]
async fn default_tools_emit_the_legacy_guest_command_line() {
    for (tool, expected) in LEGACY_GUEST_COMMANDS {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        starter_user_config(&env);
        let (result, _sink) = env
            .attempt(
                &["agent-vm", tool],
                fixture_image_stub(),
                &mut BTreeMap::new(),
            )
            .await;
        let plan = expect_plan(result, tool);
        assert!(
            rendered(&plan).ends_with(expected),
            "guest command line changed for {tool}: {}",
            rendered(&plan)
        );
    }
}

/// A project-declared tool launches its own command and arguments.
#[tokio::test]
async fn a_project_declared_tool_launches_its_own_command() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(
        "[[tools]]\nname = \"mytool\"\ncommand = \"/bin/echo\"\nargs = [\"--fast\"]\n",
    );
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "mytool", "hi"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a project-declared tool");
    assert!(
        rendered(&plan).ends_with("; exec -- '/bin/echo' '--fast' 'hi'"),
        "guest command line for the project-declared tool: {}",
        rendered(&plan)
    );
}

/// **E2 (#119 D3a, amended #258).** `PATH` is launcher/image-owned, so a
/// tool-declared `PATH` is dropped at the assembly seam and never reaches the
/// guest env; the acquired image's OCI `PATH` (applied as the per-exec
/// override) is the only default. The tool's other `env` is still published.
///
/// Deliberately does not call [`assert_tool_dependent_content`]: its `env_of` is
/// a first-match `.find()`, so it would read the *first* `PATH` here — the
/// declared `/evil` — and fail. E2 defines its own assertions instead.
#[tokio::test]
async fn project_tool_env_path_is_dropped_by_the_launcher() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(
        "[[tools]]\nname = \"envtool\"\ncommand = \"/bin/echo\"\nenv = { AVM_TEST = \"ok\", PATH = \"/evil\" }\n",
    );
    let (result, _sink) = env
        .attempt(&["agent-vm", "envtool"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a tool declaring PATH");
    let config = sandbox_config(&plan);
    let env = env_pairs(&config);

    let avm_test = env
        .iter()
        .position(|(key, _)| *key == "AVM_TEST")
        .expect("the tool's own AVM_TEST must be published");
    assert_eq!(env[avm_test].1, "ok");

    // #258: the launcher drops the tool's `PATH` rather than republishing its
    // own value after it; the acquired image's OCI `PATH` is the only default.
    assert!(
        env.iter().all(|(key, _)| *key != "PATH"),
        "a tool-declared PATH must not reach the guest env: {env:?}"
    );
}

/// **E2b (#119 D3c, M2).** `HOME`/`USER`/`LOGNAME` are refused at the config
/// seam in *every* mode — including `--root`, the mode where emission position
/// would not have protected them. The refusal happens at config load, before
/// `run.rs` computes `root_mode`, so the launch never reaches `prepare`. All
/// three keys are exercised, each in both modes.
#[tokio::test]
async fn a_tool_declaring_the_guest_identity_is_refused_in_every_mode() {
    for key in ["HOME", "USER", "LOGNAME"] {
        for extra in [vec!["--root"], vec![]] {
            let mut env = TestEnv::new();
            env.clear_proxies();
            env.write_project_config(&format!(
                "[[tools]]\nname = \"envtool\"\ncommand = \"/bin/echo\"\nenv = {{ {key} = \"/evil\" }}\n"
            ));
            let mut argv = vec!["agent-vm"];
            argv.extend_from_slice(&extra);
            argv.push("envtool");
            let (result, _sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
            let message = expect_refusal(result, &format!("{key} {extra:?}"));
            assert!(
                message.contains(&format!("env key \"{key}\"")),
                "{key} {extra:?}: the diagnostic must name the rejected key: {message}"
            );
            assert!(
                message.contains(
                    "must not be declared by a tool (agent-vm owns the guest identity environment)"
                ),
                "{key} {extra:?}: {message}"
            );
            // No launch effect: the refusal precedes `prepare`, so nothing
            // beyond the fixture's own seeded identity cache exists.
            assert_no_project_state(&env, &format!("{key} {extra:?}"));
        }
    }
}

/// **E2c (#119 D3b, amended #258).** The launcher's *unconditional* env —
/// `IS_SANDBOX`, `LANG` (see `run::GUEST_ALWAYS_ENV`) — really is published on
/// every launch, root mode included. This is the premise that licenses leaving
/// those keys *out* of `check_env_key`'s rejection set. `PATH` is deliberately
/// *not* published here: it is image-owned and applied as the per-exec override.
#[tokio::test]
async fn the_launchers_unconditional_env_is_published_in_both_modes() {
    for extra in [vec![], vec!["--root"]] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_project_config("[[tools]]\nname = \"plain\"\ncommand = \"/bin/echo\"\n");
        let mut argv = vec!["agent-vm"];
        argv.extend_from_slice(&extra);
        argv.push("plain");
        let (result, _sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
        let plan = expect_plan(result, &format!("plain {extra:?}"));
        let config = sandbox_config(&plan);
        let published = env_pairs(&config);
        let env_of = |key: &str| published.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        assert_eq!(env_of("PATH"), None, "PATH is image-owned now: {extra:?}");
        assert_eq!(env_of("IS_SANDBOX"), Some("1"), "{extra:?}");
        assert_eq!(env_of("LANG"), Some("C.UTF-8"), "{extra:?}");
        // Root mode pins the numeric 0:0 identity and the root triple so an
        // OCI `USER`/`ENV HOME` cannot leak in (#258).
        if extra.contains(&"--root") {
            assert_eq!(
                config["runtime"]["user"].as_str(),
                Some("0:0"),
                "root mode must set the sandbox user to 0:0"
            );
            assert_eq!(env_of("HOME"), Some("/root"), "{extra:?}");
            assert_eq!(env_of("USER"), Some("root"), "{extra:?}");
            assert_eq!(env_of("LOGNAME"), Some("root"), "{extra:?}");
        }
    }
}

/// **E3 (#119).** A user-declared tool that declares no `env` launches with no
/// `CODEX_HOME` — the general rule, where E1 covers the shipped tools.
#[tokio::test]
async fn a_user_declared_tool_without_env_gets_no_codex_home() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config("[[tools]]\nname = \"plain\"\ncommand = \"/bin/echo\"\n");
    let (result, _sink) = env
        .attempt(&["agent-vm", "plain"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a tool declaring no env");
    let config = sandbox_config(&plan);
    let keys: Vec<&str> = env_pairs(&config).into_iter().map(|(key, _)| key).collect();
    assert!(
        !keys.contains(&"CODEX_HOME"),
        "a tool that declares no env must get no CODEX_HOME: {keys:?}"
    );
}

/// **#119.** A tool's own `env` is published in `--root` mode too, and the value
/// crosses into the emitted `SandboxConfig` byte-for-byte — including an
/// embedded `=`. The identity triple is rejected (E2b) precisely *because* the
/// launcher publishes it only in non-root mode; this pins that the tool's own
/// env is not accidentally made mode-conditional the same way, and that nothing
/// re-splits the value on its `=` (only the `KEY=VALUE` delimiter is the first
/// one).
#[tokio::test]
async fn tool_declared_env_is_published_in_both_modes_and_keeps_equals_signs() {
    for extra in [vec![], vec!["--root"]] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_project_config(
            "[[tools]]\nname = \"envtool\"\ncommand = \"/bin/echo\"\nenv = { AVM_TEST = \"ok=still=ok\" }\n",
        );
        let mut argv = vec!["agent-vm"];
        argv.extend_from_slice(&extra);
        argv.push("envtool");
        let (result, _sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
        let plan = expect_plan(result, &format!("envtool {extra:?}"));
        let config = sandbox_config(&plan);
        assert_eq!(
            env_pairs(&config)
                .into_iter()
                .find(|(key, _)| *key == "AVM_TEST")
                .map(|(_, value)| value),
            Some("ok=still=ok"),
            "the tool's env value must reach the guest intact ({extra:?})"
        );
    }
}

/// E5–E8, the broken-config table. A broken config fails a launch with the
/// config error and never degrades into clap's `unrecognized subcommand`.
///
/// This is a pre-dispatch refusal: `config::load` carries the failure and the
/// dispatch of a launch verb surfaces it, so the assertion is the deferred
/// config report rather than a plan. Exit status, stderr channel, the absent
/// debug dump and `--help`'s recovery legs stay in the boundary target.
#[tokio::test]
async fn a_broken_config_fails_a_launch_with_the_config_error() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(BROKEN);
    let (result, _sink) = env
        .attempt(&["agent-vm", "claude"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "a broken project config");
    assert!(
        message.contains("config:"),
        "the config error must be reported: {message}"
    );
    assert!(
        !message.contains("unrecognized subcommand"),
        "a broken config must never degrade into clap's unrecognized-subcommand: {message}"
    );
    assert_no_project_state(&env, "a broken project config");
}

/// A misspelled builtin under a broken config reports the config error first.
///
/// The did-you-mean hint is clap's presentation of the same refusal and stays in
/// the boundary target; the ordering — config error primary, no
/// `unrecognized subcommand` — is the dispatch decision.
#[tokio::test]
async fn a_misspelled_builtin_under_a_broken_config_reports_the_config_error_with_a_doctor_hint() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(BROKEN);
    let (result, _sink) = env
        .attempt(&["agent-vm", "doctro"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "a misspelled builtin");
    assert!(
        message.contains("config:"),
        "the config error must be reported: {message}"
    );
    assert!(
        !message.contains("unrecognized subcommand"),
        "a broken config must never degrade into unrecognized-subcommand: {message}"
    );
}

/// A plausible *tool* name within edit distance 2 of a built-in (`docker` /
/// `doctor`, `mcp` / `msb`) is exactly the case issue #82 forbids: the config
/// error must stay primary.
#[tokio::test]
async fn a_tool_like_verb_under_a_broken_config_reports_the_config_error() {
    for verb in ["docker", "mcp", "vector", "web"] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_project_config(BROKEN);
        let (result, _sink) = env
            .attempt(&["agent-vm", verb], stub_image(), &mut BTreeMap::new())
            .await;
        let message = expect_refusal(result, verb);
        assert!(message.contains("config:"), "{verb}: {message}");
        assert!(
            !message.contains("unrecognized subcommand"),
            "{verb} must not degrade into unrecognized-subcommand: {message}"
        );
    }
}

/// A broken **user-tier** config behaves exactly like a broken project one: the
/// launch reports the config error rather than clap's unrecognized-subcommand.
/// E5/E7 cover the project tier; this pins the user tier, which the fixture can
/// break independently. `--help`/`doctor` recovery stays in the boundary target.
#[tokio::test]
async fn a_broken_user_config_fails_a_launch_and_still_allows_help_and_doctor() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(BROKEN);
    let (result, _sink) = env
        .attempt(&["agent-vm", "claude"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "a broken user config");
    assert!(
        message.contains("config:"),
        "the config error must be reported: {message}"
    );
    assert!(
        !message.contains("unrecognized subcommand"),
        "a broken config must never degrade into unrecognized-subcommand: {message}"
    );
    assert_no_project_state(&env, "a broken user config");
}

/// A dangling `tools` reference is reported as a config error by a launch verb;
/// `doctor` still renders every section (a deferred config failure). The doctor
/// legs are process evidence and stay in the boundary target.
#[tokio::test]
async fn a_dangling_tools_reference_fails_a_launch_but_not_doctor() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(
        "[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ntools = [\"nope\"]\n",
    );
    let (result, _sink) = env
        .attempt(&["agent-vm", "t"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "a dangling tools reference");
    assert!(message.contains("config:"), "{message}");
    assert!(message.contains(TYPO_REFERENCE_SENTENCE), "{message}");
    assert!(
        !message.contains("unrecognized subcommand"),
        "it must not degrade into clap's unrecognized-subcommand: {message}"
    );
    assert_no_project_state(&env, "a dangling tools reference");
}

/// The removed `layer` config field fails ordinary schema parsing, with
/// redacted guidance (no value echoed, no migration advice).
#[tokio::test]
async fn the_removed_layer_config_field_is_a_schema_error() {
    for body in [
        "[[tools]]\nname = \"t\"\ncommand = \"t\"\nlayer = { builtin = \"claude\" }\n",
        "[[tools]]\nname = \"t\"\ncommand = \"t\"\nlayer = { path = \"x\" }\n",
    ] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_project_config(body);
        let (result, _sink) = env
            .attempt(&["agent-vm", "t"], stub_image(), &mut BTreeMap::new())
            .await;
        let message = expect_refusal(result, "a `layer` field");
        assert!(
            message.contains("invalid TOML or tool schema"),
            "a `layer` field must fail as a schema error: {message}"
        );
        assert!(
            !message.contains("migrat") && !message.contains("no longer supported"),
            "no migration advice: {message}"
        );
    }
}

/// A config declaring only `claude` registers it and the built-in `shell`
/// fallback, and refuses every other agent with the command that declares it.
///
/// E3. The exit codes, the debug-dump markers and the refusal's stderr channel
/// stay in the boundary target; the catalog decision — which verb is a
/// declaration, which is the fallback, which is not a verb — and each one's
/// resolved command line are asserted here.
#[tokio::test]
async fn claude_only_config_registers_claude_and_the_shell_fallback() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    env.write_user_config(CLAUDE_ONLY);

    // `claude` is registered and launches with its declared argv.
    let (result, _sink) = env
        .attempt(&["agent-vm", "claude"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a declared claude");
    assert!(
        rendered(&plan).ends_with("; exec -- 'claude' '--dangerously-skip-permissions'"),
        "claude's declared args: {}",
        rendered(&plan)
    );

    // `codex` is not registered, and since #750 the answer is the refusal that
    // names the command declaring it — not clap's "unrecognized subcommand".
    let (result, _sink) = env
        .attempt(&["agent-vm", "codex"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "an undeclared codex");
    assert!(
        message.contains("\"codex\" is not configured"),
        "the refusal must name the verb: {message}"
    );
    assert!(
        message.contains("agent-vm tools print codex >> ~/.config/agent-vm/config.toml"),
        "the refusal must name the command that declares it: {message}"
    );

    // `shell` is not declared, so the built-in fallback registers it.
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "the shell fallback");
    assert!(
        rendered(&plan).ends_with("; exec -- 'bash' '-O' 'histappend'"),
        "the fallback shell's command: {}",
        rendered(&plan)
    );
}

/// A config that exists but declares no tools leaves only the fallback (#750):
/// the shell verb still launches, and no agent is a verb.
///
/// The `--help` list is the CLI's presentation and stays in the boundary target;
/// here the catalog is asserted where it is decided — the fallback prepares, the
/// declared agents do not.
#[tokio::test]
async fn an_empty_tools_list_still_registers_and_launches_shell() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config("tools = []\n");

    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "the fallback shell");
    assert!(
        rendered(&plan).ends_with("; exec -- 'bash' '-O' 'histappend'"),
        "the fallback shell's command: {}",
        rendered(&plan)
    );

    for agent in &DEFAULT_TOOLS[..DEFAULT_TOOLS.len() - 1] {
        let (result, _sink) = env
            .attempt(&["agent-vm", agent], stub_image(), &mut BTreeMap::new())
            .await;
        let message = expect_refusal(result, agent);
        assert!(
            message.contains(&format!("\"{agent}\" is not configured")),
            "`{agent}` must not be a verb without a declaration: {message}"
        );
    }
}

/// **A7 (#762).** The launcher's pane label is host-only: neither `HERDR_ENV` nor
/// `HERDR_AGENT` reaches the guest just because the launcher's own environment
/// carries them. The positive control is `CODEX_HOME`, which the *declared*
/// `pi`/`codex` closure publishes — so the assertion cannot pass by the env
/// being empty.
#[tokio::test]
async fn launcher_herdr_vars_are_not_in_assembled_guest_env() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt_with_env(
            &["agent-vm", "pi"],
            &[("HERDR_ENV", "1"), ("HERDR_AGENT", "pi")],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a hinted pi launch");
    let config = sandbox_config(&plan);
    let published = env_pairs(&config);
    let keys: Vec<&str> = published.iter().map(|(key, _)| *key).collect();
    assert!(
        !keys.contains(&"HERDR_ENV") && !keys.contains(&"HERDR_AGENT"),
        "the host's herdr variables must not be inherited: {keys:?}"
    );
    let env_of = |key: &str| published.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    assert_eq!(env_of("IS_SANDBOX"), Some("1"), "the launcher's own env");
    assert_eq!(
        env_of("CODEX_HOME"),
        Some("/agent-vm-state/codex"),
        "the declared `pi`/`codex` closure is the positive control: {published:?}"
    );
}

/// **#119 (F8).** `codex` is the only shipped tool that declares `CODEX_HOME`
/// (V5); a shell receives it from the `default_tools` grant that names `codex`. A
/// user who shadows either in `~/.config/agent-vm/config.toml` replaces its
/// definition **wholesale**, so the shipped `env` is not inherited — the upgrade
/// regression `USAGE.md` / ADR-0016 warn about. This pins both halves: the loss
/// (the warning's premise) and the documented remedy (re-declaring the pair
/// restores it).
#[tokio::test]
async fn a_shadowed_shipped_tool_does_not_inherit_the_shipped_env() {
    // Each definition mirrors the shipped tool minus its `env`. `shell` must be
    // interactive so the shadow registers as the shell verb, exactly as the
    // built-in does.
    let cases: [(&str, &str); 2] = [
        ("codex", "command = \"codex\"\ncredentials = [\"openai\"]\n"),
        (
            "shell",
            "command = \"bash\"\nargs = [\"-O\", \"histappend\"]\ninteractive_shell = true\ncredentials = [\"openai\", \"opencode-static\"]\n",
        ),
    ];
    for (name, definition) in cases {
        // E3: a user-declared `shell` stays qualified, so its own definition is
        // observed at `home:shell`; the bare verb is the shipped fallback.
        let verb = if name == "shell" { "home:shell" } else { name };

        // Shadowed *without* `env`: the shipped CODEX_HOME is not inherited.
        // Each fixture owns the process-wide guard, so the two launches are
        // scoped separately rather than shadowed: a shadowed `TestEnv` is still
        // alive, and the second one would block on that guard forever.
        {
            let mut env = TestEnv::new();
            env.clear_proxies();
            env.seed_fake_logins();
            env.write_user_config(&format!("[[tools]]\nname = \"{name}\"\n{definition}"));
            let (result, _sink) = env
                .attempt(&["agent-vm", verb], stub_image(), &mut BTreeMap::new())
                .await;
            let plan = expect_plan(result, &format!("a shadowed {name}"));
            let config = sandbox_config(&plan);
            let keys: Vec<&str> = env_pairs(&config).into_iter().map(|(key, _)| key).collect();
            assert!(
                !keys.contains(&"CODEX_HOME"),
                "a shadowed {name} must not inherit the shipped CODEX_HOME: {keys:?}"
            );
        }

        // Re-declaring the pair is the documented remedy.
        {
            let mut env = TestEnv::new();
            env.clear_proxies();
            env.seed_fake_logins();
            env.write_user_config(&format!(
            "[[tools]]\nname = \"{name}\"\n{definition}env = {{ CODEX_HOME = \"/agent-vm-state/codex\" }}\n"
        ));
            let (result, _sink) = env
                .attempt(&["agent-vm", verb], stub_image(), &mut BTreeMap::new())
                .await;
            let plan = expect_plan(result, &format!("a re-declared {name}"));
            let config = sandbox_config(&plan);
            assert_eq!(
                env_pairs(&config)
                    .into_iter()
                    .find(|(key, _)| *key == "CODEX_HOME")
                    .map(|(_, value)| value),
                Some("/agent-vm-state/codex"),
                "the documented remedy must restore CODEX_HOME for a shadowed {name}"
            );
        }
    }
}

/// The interactive-shell `-c` join, observed at the plan: the final `; exec --`
/// suffix for a launch verb with tool arguments is exactly what `run::inner_argv`
/// produces, with each user arg shell-escaped so quoting survives the `bash -c`
/// boundary. `run::tests` pins the pure function; this pins the wiring that
/// hands it to the runtime.
#[tokio::test]
async fn shell_user_args_are_joined_and_escaped_in_the_guest_command_line() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "shell", "a b", "c'd"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "shell with quoted args");
    // The joined, escaped user argv is one word after `-c`, so the exec line
    // quotes it once more. Pinned as the exact bytes the guest receives: a
    // dropped escape, a re-split on the space or a lost `-c` changes them.
    assert!(
        rendered(&plan).ends_with(
            r"; exec -- 'bash' '-O' 'histappend' '-c' ''\''a b'\'' '\''c'\''\'\'''\''d'\'''",
        ),
        "the interactive-shell join must shell-escape each arg: {}",
        rendered(&plan)
    );
}

/// Under a **custom** catalog the fallback `shell` provisions **nothing** — the
/// old always-on capture must not come back as a "fix" for a failing user-config
/// test.
#[tokio::test]
async fn a_fallback_shell_under_a_custom_catalog_provisions_nothing() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    env.write_user_config("[[tools]]\nname = \"solo\"\ncommand = \"/bin/echo\"\n");
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "the fallback shell");
    let config = sandbox_config(&plan);
    let env_vars = declared_env_names(&config);
    assert!(
        !env_vars.contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED")
            && !env_vars.contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
        "the built-in fallback shell closes over its own file only: {env_vars:?}"
    );
    let state = plan.session().state_dir.clone();
    assert!(!state.join("claude/.credentials.json").exists());
    let host_secrets = PathBuf::from(format!("{}.secrets", state.to_string_lossy()));
    assert!(!host_secrets.join("anthropic").exists());
    // A custom-catalog fallback shell also requests no egress, so it too gets
    // the dense default-deny network — pinned here without a golden.
    assert_default_deny_zero_provision_network(&config["network"], "fallback shell", false);
}

/// **L3b.** A custom catalog that declares no `shell` gets the synthesized
/// fallback: no shipped provider, no named request, no declared persist — and no
/// restored shipped agent.
#[tokio::test]
async fn a_custom_catalog_fallback_shell_provisions_nothing() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    env.write_user_config(TIER_SERVICE_USER_PI);
    env.write_project_config("[[tools]]\nname = \"solo\"\ncommand = \"solo\"\n");
    write_credentials(&env, TIER_SERVICES_YAML);
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "shell"],
            stub_image(),
            &mut tier_launch_values(),
        )
        .await;
    let plan = expect_plan(result, "the synthesized fallback shell");
    let config = sandbox_config(&plan);
    assert!(
        rendered(&plan).ends_with("; exec -- 'bash' '-O' 'histappend'"),
        "the fallback shell's command: {}",
        rendered(&plan)
    );
    assert!(
        declared_env_names(&config).is_empty(),
        "the fallback provisions no provider: {:?}",
        declared_env_names(&config)
    );
    assert!(
        config["network"]["secrets"]
            .get("header_credentials")
            .and_then(|records| records.as_array())
            .map(|records| records.is_empty())
            .unwrap_or(true),
        "the fallback requests no named credential"
    );
    let published = env_pairs(&config);
    assert!(
        !published.iter().any(|(key, _)| key.contains("SERVICE_KEY")),
        "{published:?}"
    );
    let snap = snapshot(&plan.session().state_dir);
    for absent in [
        "link:.user-pi",
        "link:.project-pi",
        "link:.dsh",
        "link:.aider.conf.yml",
    ] {
        assert!(
            !snap.contains_key(absent),
            "the fallback must restore no declared or shipped persist link: {snap:?}"
        );
    }
    for compiled in COMPILED_LINKS {
        assert!(snap.contains_key(&format!("link:{compiled}")), "{snap:?}");
    }
}

// ---------------------------------------------------------------------------
// #395 — a launch provisions its own configuration file's closure
// ---------------------------------------------------------------------------

/// The fixture credential map for the two named services.
///
/// `CredentialPreflight::for_launch_test` reads these *by name* from the map
/// instead of the process environment, so the canaries never have to be set
/// process-wide for a sibling case to inherit.
fn tier_launch_values() -> BTreeMap<String, std::ffi::OsString> {
    let mut values = BTreeMap::new();
    values.insert("USER_SERVICE_KEY".to_string(), TIER_USER_CANARY.into());
    values.insert(
        "PROJECT_SERVICE_KEY".to_string(),
        TIER_PROJECT_CANARY.into(),
    );
    values
}

/// Assert exactly one header-credential record for `service`, and that the other
/// side's host is nowhere in the launch's network policy.
fn assert_only_header_credential(
    config: &serde_json::Value,
    service: &str,
    host: &str,
    absent_host: &str,
) {
    let records = config["network"]["secrets"]["header_credentials"]
        .as_array()
        .unwrap_or_else(|| panic!("no header_credentials array"));
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0]["reference"], service);
    assert_eq!(records[0]["origin"]["host"], host);
    assert_eq!(records[0]["header"], "authorization");
    assert!(
        !intercept_rule_hosts(config).contains(&absent_host),
        "the other tier's host must not be registered: {:?}",
        intercept_rule_hosts(config)
    );
}

/// The selected named service's sentinel is in the guest env and the other
/// tier's is not.
fn assert_only_service_sentinel(config: &serde_json::Value, selected: &str, absent: &str) {
    let published = env_pairs(config);
    assert!(
        published.contains(&(selected, "proxy-managed")),
        "{selected} must be provisioned as a proxy sentinel: {published:?}"
    );
    assert!(
        !published.iter().any(|(key, _)| *key == absent),
        "{absent} must not reach the guest env: {published:?}"
    );
}

/// **L1.** A launch of a project helper provisions the *project* `pi`'s
/// provider, substitution allowlist, OAuth route, placeholder and persisted
/// paths — never the user's. The project definition owns the bare `pi` and the
/// user's keeps `home:pi` (#749), so both directions run on fresh, identically
/// configured fixtures.
#[tokio::test]
async fn a_project_definition_supplies_the_selected_credentials_and_links() {
    // Each fixture holds the process-wide environment guard, so a case with two
    // launches scopes the first: creating a second `TestEnv` while the first
    // lives blocks forever on that mutex.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(TIER_LOCAL_USER_PI);
        env.write_project_config(TIER_LOCAL_PROJECT);
        let (result, _sink) = env
            .attempt(&["agent-vm", "helper"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, "a project helper");
        let config = sandbox_config(&plan);
        assert!(
            rendered(&plan).ends_with("; exec -- 'helper'"),
            "{}",
            rendered(&plan)
        );

        // Anthropic only: the project `pi`'s requirement set, provisioned.
        assert!(
            declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            "{:?}",
            declared_env_names(&config)
        );
        assert!(
            !declared_env_names(&config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
            "the user `pi`'s OpenAI must not be provisioned"
        );
        assert!(
            intercept_rule_hosts(&config).contains(&"platform.claude.com"),
            "the Anthropic OAuth route follows the same closure: {:?}",
            intercept_rule_hosts(&config)
        );
        // The whole substitution subdocument — env vars, placeholders, source paths
        // and host allowlists — names Anthropic and nothing OpenAI.
        let section = serde_json::to_string(&config["network"]["secrets"]).unwrap();
        assert!(section.contains("anthropic"), "{section}");
        assert!(
            !section.to_lowercase().contains("openai"),
            "no OpenAI substitution facet may be registered: {section}"
        );

        let state = plan.session().state_dir.clone();
        assert!(state.join("claude/.credentials.json").exists());
        assert!(
            !state.join("codex/auth.json").exists(),
            "no OpenAI-side placeholder may be written"
        );
        assert!(
            !PathBuf::from(format!("{}.secrets", state.to_string_lossy()))
                .join("openai")
                .exists()
        );
        let snap = snapshot(&state);
        for (link, target) in [
            (".project-pi", "/agent-vm-state/persist/.project-pi"),
            (".bridge", "/agent-vm-state/persist/.bridge"),
            (".helper", "/agent-vm-state/persist/.helper"),
        ] {
            assert_eq!(
                snap.get(&format!("link:{link}")).map(String::as_str),
                Some(target),
                "{snap:?}"
            );
        }
        assert!(
            !snap.contains_key("link:.user-pi"),
            "the user definition's persisted path must not be linked: {snap:?}"
        );
        for compiled in COMPILED_LINKS {
            assert!(
                snap.contains_key(&format!("link:{compiled}")),
                "the compiled link {compiled} must remain: {snap:?}"
            );
        }
    }

    // The inverse selection, proving each direction selects its own tier.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    env.write_user_config(TIER_LOCAL_USER_PI);
    env.write_project_config(TIER_LOCAL_PROJECT);
    let (result, _sink) = env
        .attempt(&["agent-vm", "home:pi"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a user pi");
    let config = sandbox_config(&plan);
    assert!(
        rendered(&plan).ends_with("; exec -- 'user-pi'"),
        "{}",
        rendered(&plan)
    );
    assert!(declared_env_names(&config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"));
    assert!(!declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"));
    assert!(!intercept_rule_hosts(&config).contains(&"platform.claude.com"));
    let snap = snapshot(&plan.session().state_dir);
    assert_eq!(
        snap.get("link:.user-pi").map(String::as_str),
        Some("/agent-vm-state/persist/.user-pi")
    );
    for absent in [".project-pi", ".bridge", ".helper"] {
        assert!(
            !snap.contains_key(&format!("link:{absent}")),
            "the project closure must not be linked on a user launch: {snap:?}"
        );
    }
}

/// **L2.** A named credential request follows the same tier-local closure as the
/// built-in providers. Both services are authorized and *usable* (env-sourced,
/// `required`, one bearer injection each) and both variables are supplied to
/// every launch, so the exclusion is real provisioning rather than an inert
/// authorization.
#[tokio::test]
async fn a_named_request_follows_its_closure_and_excludes_the_usable_other_tier() {
    // Each fixture holds the process-wide environment guard; scope one at a
    // time or the second `TestEnv` deadlocks on that mutex.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(TIER_SERVICE_USER_PI);
        env.write_project_config(TIER_SERVICE_PROJECT);
        write_credentials(&env, TIER_SERVICES_YAML);
        let (result, sink) = env
            .attempt(
                &["agent-vm", "helper"],
                stub_image(),
                &mut tier_launch_values(),
            )
            .await;
        let plan = expect_plan(result, "a project helper with named services");
        let config = sandbox_config(&plan);
        assert!(
            rendered(&plan).ends_with("; exec -- 'helper'"),
            "{}",
            rendered(&plan)
        );
        assert_only_header_credential(
            &config,
            "project-service",
            "api.project-service.example",
            "api.user-service.example",
        );
        assert_only_service_sentinel(&config, "PROJECT_SERVICE_KEY", "USER_SERVICE_KEY");
        // L1's project facets, on the same launch.
        assert!(declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"));
        let state = plan.session().state_dir.clone();
        let snap = snapshot(&state);
        assert_eq!(
            snap.get("link:.project-pi").map(String::as_str),
            Some("/agent-vm-state/persist/.project-pi")
        );
        assert!(!snap.contains_key("link:.user-pi"));

        // Value controls: neither canary is rendered or stored. The child's
        // environment is process evidence and stays in the boundary target.
        for canary in [TIER_USER_CANARY, TIER_PROJECT_CANARY] {
            assert!(
                !String::from_utf8_lossy(&sink).contains(canary),
                "{canary} leaked: {}",
                String::from_utf8_lossy(&sink)
            );
            assert_no_canary_files(&env.state, canary);
            assert_no_canary_files(
                &PathBuf::from(format!("{}.secrets", state.to_string_lossy())),
                canary,
            );
        }
    }

    // The paired positive control: an otherwise identical *user* launch
    // (`home:pi`, since the project owns the bare name) selects the user
    // service, proving the helper excluded a genuinely usable credential.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(TIER_SERVICE_USER_PI);
        env.write_project_config(TIER_SERVICE_PROJECT);
        write_credentials(&env, TIER_SERVICES_YAML);
        let (result, sink) = env
            .attempt(
                &["agent-vm", "home:pi"],
                stub_image(),
                &mut tier_launch_values(),
            )
            .await;
        let plan = expect_plan(result, "a user pi with named services");
        let config = sandbox_config(&plan);
        assert!(
            rendered(&plan).ends_with("; exec -- 'user-pi'"),
            "{}",
            rendered(&plan)
        );
        assert_only_header_credential(
            &config,
            "user-service",
            "api.user-service.example",
            "api.project-service.example",
        );
        assert_only_service_sentinel(&config, "USER_SERVICE_KEY", "PROJECT_SERVICE_KEY");
        assert!(declared_env_names(&config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"));
        assert!(!declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"));
        let snap = snapshot(&plan.session().state_dir);
        assert_eq!(
            snap.get("link:.user-pi").map(String::as_str),
            Some("/agent-vm-state/persist/.user-pi")
        );
        for canary in [TIER_USER_CANARY, TIER_PROJECT_CANARY] {
            assert!(
                !String::from_utf8_lossy(&sink).contains(canary),
                "{canary} leaked: {}",
                String::from_utf8_lossy(&sink)
            );
        }
    }

    // An inherited request nothing authorizes is unavailable, not fatal (#749
    // E6): with the project's own authorization replaced by an unrelated name,
    // the launched helper still runs, its closure's `project-service` is
    // reported and provisioned nowhere, and the user tier's usable one stays
    // excluded.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    env.write_user_config(TIER_SERVICE_USER_PI);
    env.write_project_config(TIER_SERVICE_PROJECT);
    write_credentials(
        &env,
        &TIER_SERVICES_YAML.replace("project-service", "unrelated-service"),
    );
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "helper"],
            stub_image(),
            &mut tier_launch_values(),
        )
        .await;
    let plan = expect_plan(result, "a helper with an unauthorized service");
    let text = notice_text(&plan);
    assert!(
        text.contains("`project-service` is neither a built-in credential provider nor authorized"),
        "{text}"
    );
    assert!(
        text.contains("; continuing without it"),
        "an inherited unauthorized name never stops the command: {text}"
    );
    let config = sandbox_config(&plan);
    assert!(
        config["network"]["secrets"]
            .get("header_credentials")
            .is_none(),
        "an unavailable service registers no header credential: {text}"
    );
    for absent in ["PROJECT_SERVICE_KEY", "USER_SERVICE_KEY"] {
        assert!(
            !env_pairs(&config).iter().any(|(key, _)| *key == absent),
            "{absent} must not reach the guest env: {text}"
        );
    }
}

/// **L3.** Wildcard references stay in their own tier, and a wildcard that closes
/// over a cycle still contributes each definition once. The paired controls are
/// the same usable two-service authorizations as L2.
#[tokio::test]
async fn a_wildcard_root_reaches_only_its_own_tier_and_fixed_point() {
    // The project `pi` and `bridge` close a cycle, and `helper`'s list sweeps the
    // whole project tier (#749: the retired `*` spelled out).
    let project_tier = "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\n\
         credentials = [\"anthropic\", \"project-service\"]\npersist = [\".project-pi\"]\ntools = [\"bridge\"]\n\
         [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\ntools = [\"pi\"]\npersist = [\".bridge\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\n\
         tools = [\"pi\", \"bridge\", \"helper\"]\npersist = [\".helper\"]\n";
    // Each fixture holds the process-wide environment guard; scope one at a
    // time or a second `TestEnv` deadlocks on that mutex.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(TIER_SERVICE_USER_PI);
        env.write_project_config(project_tier);
        write_credentials(&env, TIER_SERVICES_YAML);
        let (result, _sink) = env
            .attempt(
                &["agent-vm", "helper"],
                stub_image(),
                &mut tier_launch_values(),
            )
            .await;
        let plan = expect_plan(result, "a helper over a cycle");
        let config = sandbox_config(&plan);
        assert_only_header_credential(
            &config,
            "project-service",
            "api.project-service.example",
            "api.user-service.example",
        );
        assert_only_service_sentinel(&config, "PROJECT_SERVICE_KEY", "USER_SERVICE_KEY");
        assert!(declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"));
        assert!(!declared_env_names(&config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"));
        let snap = snapshot(&plan.session().state_dir);
        for (link, target) in [
            (".project-pi", "/agent-vm-state/persist/.project-pi"),
            (".bridge", "/agent-vm-state/persist/.bridge"),
            (".helper", "/agent-vm-state/persist/.helper"),
        ] {
            assert_eq!(
                snap.get(&format!("link:{link}")).map(String::as_str),
                Some(target),
                "the cycle must contribute each definition once: {snap:?}"
            );
        }
        assert!(!snap.contains_key("link:.user-pi"));
    }

    // The inverse: the user `pi` verb, same files and inputs.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(TIER_SERVICE_USER_PI);
        env.write_project_config(project_tier);
        write_credentials(&env, TIER_SERVICES_YAML);
        let (result, _sink) = env
            .attempt(
                &["agent-vm", "home:pi"],
                stub_image(),
                &mut tier_launch_values(),
            )
            .await;
        let plan = expect_plan(result, "a user pi over the cycle");
        let config = sandbox_config(&plan);
        assert_only_header_credential(
            &config,
            "user-service",
            "api.user-service.example",
            "api.project-service.example",
        );
        assert_only_service_sentinel(&config, "USER_SERVICE_KEY", "PROJECT_SERVICE_KEY");
    }

    // The affordance reaches its own tier only — here through the
    // `default_tools` grant that replaced the retired wildcard (#749). E3: the
    // affordance is the shipped fallback, because a user-declared `shell` stays
    // qualified, so the grant lands on the fallback and the declaration keeps its
    // own facets at `home:shell`.
    let shell_user = format!(
        "default_tools = [\"pi\"]\n\
         [[tools]]\nname = \"shell\"\ncommand = \"bash\"\npersist = [\".shell\"]\n{TIER_SERVICE_USER_PI}"
    );
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(&shell_user);
        env.write_project_config(TIER_SERVICE_PROJECT);
        write_credentials(&env, TIER_SERVICES_YAML);
        let (result, _sink) = env
            .attempt(
                &["agent-vm", "shell"],
                stub_image(),
                &mut tier_launch_values(),
            )
            .await;
        let plan = expect_plan(result, "the fallback shell with a default grant");
        let config = sandbox_config(&plan);
        assert!(
            rendered(&plan).ends_with("; exec -- 'bash' '-O' 'histappend'"),
            "{}",
            rendered(&plan)
        );
        assert_only_header_credential(
            &config,
            "user-service",
            "api.user-service.example",
            "api.project-service.example",
        );
        let snap = snapshot(&plan.session().state_dir);
        assert_eq!(
            snap.get("link:.user-pi").map(String::as_str),
            Some("/agent-vm-state/persist/.user-pi"),
            "the declared default reaches this tier's sibling"
        );
        assert!(
            !snap.contains_key("link:.shell"),
            "the fallback is not the user's declaration: {snap:?}"
        );
        assert!(!snap.contains_key("link:.project-pi"), "{snap:?}");
    }

    // The qualified declaration keeps its own persist path and none of the grant
    // — on its own fresh state directory, so the affordance launch above cannot
    // account for the link.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(&shell_user);
        env.write_project_config(TIER_SERVICE_PROJECT);
        write_credentials(&env, TIER_SERVICES_YAML);
        let (result, _sink) = env
            .attempt(
                &["agent-vm", "home:shell"],
                stub_image(),
                &mut tier_launch_values(),
            )
            .await;
        let plan = expect_plan(result, "the qualified shell declaration");
        let snap = snapshot(&plan.session().state_dir);
        assert_eq!(
            snap.get("link:.shell").map(String::as_str),
            Some("/agent-vm-state/persist/.shell")
        );
        assert!(!snap.contains_key("link:.user-pi"), "{snap:?}");
    }

    // No `default_tools` inherits nothing.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(&format!(
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ntools = []\npersist = [\".shell\"]\n{TIER_SERVICE_USER_PI}"
    ));
        env.write_project_config(TIER_SERVICE_PROJECT);
        write_credentials(&env, TIER_SERVICES_YAML);
        let (result, _sink) = env
            .attempt(
                &["agent-vm", "shell"],
                stub_image(),
                &mut tier_launch_values(),
            )
            .await;
        let plan = expect_plan(result, "the shell with no default grant");
        let config = sandbox_config(&plan);
        assert!(
            config["network"]["secrets"]["header_credentials"]
                .as_array()
                .map(|records| records.is_empty())
                .unwrap_or(true),
            "no granted list inherits no named request"
        );
        let snap = snapshot(&plan.session().state_dir);
        assert!(!snap.contains_key("link:.user-pi"), "{snap:?}");
    }
}

/// **L8, amended by #749 AC2/AC3.** Every facet crosses a `tools` reference:
/// built-in providers, requested credential names, `persist` paths, guest `env`
/// and `network_requests`. All five fold over the same visited mask, so a helper
/// that names the hidden project `pi` gets that definition's credential, its
/// persisted path, its environment pair and its declared destinations. Each
/// inclusion sits next to a positive control on the same launch, and the
/// unreferenced sibling's metadata is still excluded, so neither a launch that
/// dropped the closure nor one that folded the whole file could pass.
#[tokio::test]
async fn a_provisioned_definition_supplies_every_folded_facet() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    env.write_user_config(TIER_LOCAL_USER_PI);
    env.write_project_config(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\ncredentials = [\"anthropic\"]\n\
         persist = [\".project-pi\"]\nenv = { PI_INHERITED_ENV = \"must-not-leak\" }\n\
         network_requests = [\"api.pi-inherited.example\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n\
         persist = [\".helper\"]\nenv = { HELPER_OWN_ENV = \"present\" }\n\
         network_requests = [\"api.helper-own.example\"]\n",
    );
    let (result, _sink) = env
        .attempt(&["agent-vm", "helper"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a helper folding the project pi");
    let config = sandbox_config(&plan);
    assert!(
        rendered(&plan).ends_with("; exec -- 'helper'"),
        "{}",
        rendered(&plan)
    );

    // Positive controls: the closure was really folded into this launch.
    assert!(
        declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "{:?}",
        declared_env_names(&config)
    );
    assert_eq!(
        snapshot(&plan.session().state_dir)
            .get("link:.project-pi")
            .map(String::as_str),
        Some("/agent-vm-state/persist/.project-pi")
    );

    // The launched tool's own metadata is published. Since #735 its declared
    // request is also *granted*, so the positive control is the rule it
    // produced.
    let published = env_pairs(&config);
    assert!(
        published.contains(&("HELPER_OWN_ENV", "present")),
        "{published:?}"
    );
    assert_eq!(
        domain_rules_of(&config),
        [
            ("api.helper-own.example".to_owned(), vec![443]),
            ("api.pi-inherited.example".to_owned(), vec![443]),
        ],
        "the helper's own request and its referenced tool's are both granted"
    );

    // The provisioned definition's metadata is.
    assert!(
        published.contains(&("PI_INHERITED_ENV", "must-not-leak")),
        "a provisioned definition's env pair reaches the launch: {published:?}"
    );
}

/// **L4.** An invalid reference fails before any launch effect: no project state
/// allocation, and the diagnostic keeps the tier, file, declaration, tool and
/// field. The runtime, debug-dump and recovery legs stay in the boundary target.
#[tokio::test]
async fn an_invalid_reference_fails_before_any_launch_effect() {
    // The last fragment is the cause-and-fix sentence, so a typo is never
    // reported as the cross-tier rule (and vice versa).
    let cases: [(&str, &str, &str, [&str; 6]); 4] = [
        (
            "unknown",
            "[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"nope\"]\n",
            "",
            [
                "user config",
                "declaration [0]",
                "tool \"w\"",
                "tools[0]",
                "\"nope\" names no tool",
                TYPO_REFERENCE_SENTENCE,
            ],
        ),
        (
            "cross-tier",
            "[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"p\"]\n",
            "[[tools]]\nname = \"p\"\ncommand = \"p\"\n",
            [
                "user config",
                "declaration [0]",
                "tool \"w\"",
                "tools[0]",
                "\"p\" names no tool",
                "it is declared in project config ",
            ],
        ),
        (
            "hidden dangling",
            "[[tools]]\nname = \"dup\"\ncommand = \"user-dup\"\n",
            "[[tools]]\nname = \"dup\"\ncommand = \"project-dup\"\ntools = [\"missing\"]\n",
            [
                "project config",
                "declaration [0]",
                "tool \"dup\"",
                "tools[0]",
                "\"missing\" names no tool",
                TYPO_REFERENCE_SENTENCE,
            ],
        ),
        (
            "fallback shell",
            "",
            "[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"shell\"]\n",
            [
                "project config",
                "declaration [0]",
                "tool \"w\"",
                "tools[0]",
                "\"shell\" names no tool",
                TYPO_REFERENCE_SENTENCE,
            ],
        ),
    ];
    for (label, user, project, expected) in cases {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(user);
        env.write_project_config(project);
        let (result, _sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        let message = expect_refusal(result, label);
        for fragment in expected {
            assert!(
                message.contains(fragment),
                "{label}: missing {fragment} in {message}"
            );
        }
        if label == "cross-tier" {
            assert!(
                message.contains(&format!(
                    "it is declared in project config \"{}\"",
                    env.project_config().to_string_lossy()
                )),
                "{label}: the message must name the file that declares the tool: {message}"
            );
        }
        assert!(
            !message.contains("unrecognized subcommand"),
            "{label}: {message}"
        );
        assert_no_project_state(&env, label);
    }

    // Positive control: correcting the local declaration launches the same verb.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\n\
         [[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"shell\"]\n",
    );
    let (result, _sink) = env
        .attempt(&["agent-vm", "w"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "the corrected declaration");
    assert!(
        rendered(&plan).ends_with("; exec -- 'w'"),
        "{}",
        rendered(&plan)
    );
}

/// The fixture's default-slot recommendation: an immutable loopback reference
/// so the default tier is deterministic and never resolves a real registry.
fn default_reference() -> &'static str {
    static REFERENCE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| format!("localhost:1/default@{}", FIXTURE_DIGEST));
    &REFERENCE
}

/// Assert one selected boot image against the expected reference and its
/// display label, and that the built plan carries the same selection in its
/// config and boot notice.
fn assert_boot_image(
    plan: &LaunchPlan,
    selection: &BootImage,
    expected: &str,
    source: &str,
    context: &str,
) {
    assert_eq!(
        selection.reference().as_str(),
        expected,
        "{context}: selected reference"
    );
    let label = selection.label();
    if expected == default_reference() {
        assert!(
            label.is_redacted(),
            "{context}: the default must be redacted"
        );
        assert_eq!(label.text(), "the default boot image", "{context}");
        assert_eq!(label.to_string(), "the default boot image", "{context}");
    } else {
        assert!(
            !label.is_redacted(),
            "{context}: an explicit source is visible"
        );
        assert_eq!(label.text(), expected, "{context}");
        assert!(
            label
                .to_string()
                .starts_with(&format!("{expected} (from {source}")),
            "{context}: label {}",
            label
        );
    }
    let config = sandbox_config(plan);
    assert_eq!(
        config["image"]["Oci"]["reference"],
        serde_json::json!(expected),
        "{context}: config image reference"
    );
    let boot = plan
        .notices()
        .iter()
        .find(|line| line.starts_with("==> Boot image: "))
        .unwrap_or_else(|| panic!("{context}: no boot notice: {:?}", plan.notices()));
    if expected == default_reference() {
        assert!(
            boot.starts_with("==> Boot image: the default boot image"),
            "{context}: {boot}"
        );
    } else {
        assert!(
            boot.contains(&format!("==> Boot image: {expected} (from {source}")),
            "{context}: {boot}"
        );
    }
}

/// Every token after the verb is forwarded verbatim (ADR-0042).
#[tokio::test]
async fn launch_forwards_tool_arguments_verbatim() {
    let cases: [(Vec<&str>, &str); 6] = [
        (
            vec!["--layer", "/tmp/x"],
            "; exec -- '/bin/echo' '--layer' '/tmp/x'",
        ),
        (
            vec!["--base-image", "x"],
            "; exec -- '/bin/echo' '--base-image' 'x'",
        ),
        (vec!["--yes"], "; exec -- '/bin/echo' '--yes'"),
        (vec!["-y"], "; exec -- '/bin/echo' '-y'"),
        (
            vec!["--mount", "/x", "--help"],
            "; exec -- '/bin/echo' '--mount' '/x' '--help'",
        ),
        (
            vec!["--", "--layer", "/tmp/x"],
            "; exec -- '/bin/echo' '--' '--layer' '/tmp/x'",
        ),
    ];
    for (argv, expected) in cases {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_project_config(PROBE_TOOL);
        let mut full = vec!["agent-vm", "probe"];
        full.extend_from_slice(&argv);
        let (result, sink) = env.attempt(&full, stub_image(), &mut BTreeMap::new()).await;
        // A usage error is what the original ruled out with `status != 2`; here
        // the same tokens are parsed by the non-exiting parser, so a clap
        // refusal would surface as this error.
        let plan = expect_plan(result, &format!("probe {argv:?}"));
        assert!(
            rendered(&plan).ends_with(expected),
            "probe {argv:?} must forward its args verbatim to the tool: {}\n{}",
            rendered(&plan),
            String::from_utf8_lossy(&sink)
        );
    }
}

/// Former layer directories are inert: they cannot change a launch, and their
/// bytes are left alone.
///
/// The real acquisition digest and no-builder controls are process evidence and
/// stay in the boundary target.
#[tokio::test]
async fn former_layer_directories_are_inert() {
    /// Write one of the former layer artefacts and return its path.
    fn seed(project: &Path, relative: &str, body: &str) -> PathBuf {
        let path = project.join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
        path
    }

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(&format!("image = \"{PROJECT_REF}\"\n{PROBE_TOOL}"));
    let default_env = [("AGENT_VM_TEST_DEFAULT_IMAGE", default_reference())];

    let (result, _sink, selection) = env
        .attempt_selected(&["agent-vm", "probe"], &default_env, &mut BTreeMap::new())
        .await;
    let selection = selection.expect("the baseline probe selects a boot image");
    let plan = expect_plan(result, "the baseline probe");
    assert_boot_image(
        &plan,
        &selection,
        PROJECT_REF,
        "project config",
        "the baseline probe",
    );
    let baseline = normalized_config(&env, &plan);
    drop(plan);

    // Deliberately invalid Dockerfiles: accidental parsing or discovery cannot
    // silently succeed.
    let project = env.project.path().to_path_buf();
    let poison = seed(
        &project,
        ".agent-vm/layers/10-poison/Dockerfile",
        "!! not a dockerfile\n",
    );
    let nested = seed(
        &project,
        ".agent-vm/layers/10-poison/sub/deeper/Dockerfile",
        "&& also not\n",
    );
    let legacy = seed(&project, ".agent-vm/layer/Dockerfile", "?? legacy\n");
    let dangling = project.join(".agent-vm/layers/10-poison/dangling");
    std::os::unix::fs::symlink("nowhere-at-all", &dangling).unwrap();

    let (result, _sink, selection) = env
        .attempt_selected(&["agent-vm", "probe"], &default_env, &mut BTreeMap::new())
        .await;
    let selection = selection.expect("the poisoned probe selects a boot image");
    let plan = expect_plan(result, "the poisoned probe");
    assert_boot_image(
        &plan,
        &selection,
        PROJECT_REF,
        "project config",
        "the poisoned probe",
    );
    assert_eq!(
        normalized_config(&env, &plan),
        baseline,
        "former layer directories must not change the launch"
    );
    drop(plan);

    // The former directory content is byte-identical afterward (no cleanup or
    // migration ran).
    assert_eq!(
        std::fs::read_to_string(&poison).unwrap(),
        "!! not a dockerfile\n"
    );
    assert_eq!(std::fs::read_to_string(&nested).unwrap(), "&& also not\n");
    assert_eq!(std::fs::read_to_string(&legacy).unwrap(), "?? legacy\n");
    assert!(dangling.is_symlink());

    // Stale env vars no longer affect the plan or selection.
    for (key, value) in [
        ("AGENT_VM_BASE_IMAGE", "ghcr.io/x/y:z"),
        ("AGENT_VM_LAYER", ""),
        ("AGENT_VM_LAYER", "/tmp/x"),
        ("AGENT_VM_YES", "1"),
    ] {
        let envs = [
            ("AGENT_VM_TEST_DEFAULT_IMAGE", default_reference()),
            (key, value),
        ];
        let (result, _sink, selection) = env
            .attempt_selected(&["agent-vm", "probe"], &envs, &mut BTreeMap::new())
            .await;
        let selection = selection.expect("the stale-env probe selects a boot image");
        let plan = expect_plan(result, &format!("{key}={value:?}"));
        assert_boot_image(
            &plan,
            &selection,
            PROJECT_REF,
            "project config",
            &format!("{key}={value:?}"),
        );
        assert_eq!(
            normalized_config(&env, &plan),
            baseline,
            "{key}={value:?} must not change the launch"
        );
        drop(plan);
    }
}

/// One image-precedence row: the two tiers' `image` settings, the ambient
/// override and the typed flag, plus the selected reference and source prefix.
struct Precedence {
    name: &'static str,
    cli: Option<&'static str>,
    env: Option<&'static str>,
    user: Option<&'static str>,
    project: Option<&'static str>,
    expected: &'static str,
    source: &'static str,
}

/// The eleven precedence shapes C5103 drove through the real CLI.
fn precedence_rows() -> [Precedence; 11] {
    [
        Precedence {
            name: "typed beats all",
            cli: Some(CLI_REF),
            env: Some(ENV_REF),
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: CLI_REF,
            source: "command line",
        },
        Precedence {
            name: "env beats user",
            cli: None,
            env: Some(ENV_REF),
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: ENV_REF,
            source: "env AGENT_VM_IMAGE_TAG",
        },
        Precedence {
            name: "project beats user",
            cli: None,
            env: None,
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: PROJECT_REF,
            source: "project config",
        },
        Precedence {
            name: "user is the fallback",
            cli: None,
            env: None,
            user: Some(USER_REF),
            project: None,
            expected: USER_REF,
            source: "user config",
        },
        Precedence {
            name: "project beats default",
            cli: None,
            env: None,
            user: None,
            project: Some(PROJECT_REF),
            expected: PROJECT_REF,
            source: "project config",
        },
        Precedence {
            name: "default fallthrough",
            cli: None,
            env: None,
            user: None,
            project: None,
            expected: default_reference(),
            source: "default",
        },
        Precedence {
            name: "empty env is unset (project beats user)",
            cli: None,
            env: Some(""),
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: PROJECT_REF,
            source: "project config",
        },
        Precedence {
            name: "empty env does not mask project",
            cli: None,
            env: Some(""),
            user: None,
            project: Some(PROJECT_REF),
            expected: PROJECT_REF,
            source: "project config",
        },
        Precedence {
            name: "empty env does not mask default",
            cli: None,
            env: Some(""),
            user: None,
            project: None,
            expected: default_reference(),
            source: "default",
        },
        Precedence {
            name: "empty env cannot erase a typed flag",
            cli: Some(CLI_REF),
            env: Some(""),
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: CLI_REF,
            source: "command line",
        },
        Precedence {
            name: "typed beats whitespace env",
            cli: Some(CLI_REF),
            env: Some(" "),
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: CLI_REF,
            source: "command line",
        },
    ]
}

/// Every image tier selects its reference through the real `boot_image::select`
/// (including the redacted default label), and the catalog, guest environment
/// and command lines a launch plans are identical under every precedence row.
///
/// The real acquisition digest, builder-decoy and doctor output legs are process
/// evidence and stay in the boundary target.
#[tokio::test]
async fn image_precedence_at_every_cli_boundary() {
    let mut baselines: BTreeMap<&'static str, serde_json::Value> = BTreeMap::new();
    for row in precedence_rows() {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let mut user = String::new();
        if let Some(user_ref) = row.user {
            user.push_str(&format!("image = \"{user_ref}\"\n"));
        }
        env.write_user_config(&user);
        let mut body = String::new();
        if let Some(project) = row.project {
            body.push_str(&format!("image = \"{project}\"\n"));
        }
        body.push_str(PROBE_TOOL);
        env.write_project_config(&body);

        let mut envs: Vec<(&'static str, &'static str)> =
            vec![("AGENT_VM_TEST_DEFAULT_IMAGE", default_reference())];
        if let Some(e) = row.env {
            envs.push(("AGENT_VM_IMAGE_TAG", e));
        }
        for tool in ["probe", "shell"] {
            let mut argv = vec!["agent-vm"];
            if let Some(cli) = row.cli {
                argv.push("--image");
                argv.push(cli);
            }
            argv.push(tool);
            let (result, _sink, selection) = env
                .attempt_selected(&argv, &envs, &mut BTreeMap::new())
                .await;
            let selection = selection.expect("the precedence row selects a boot image");
            let plan = expect_plan(result, &format!("{} ({tool})", row.name));
            assert_boot_image(
                &plan,
                &selection,
                row.expected,
                row.source,
                &format!("{} ({tool})", row.name),
            );
            let expected = if tool == "probe" {
                "; exec -- '/bin/echo'"
            } else {
                "; exec -- 'bash' '-O' 'histappend'"
            };
            assert!(
                rendered(&plan).ends_with(expected),
                "{} ({tool}): {}",
                row.name,
                rendered(&plan)
            );
            assert!(
                !notice_text(&plan).contains("Build project tooling layer"),
                "{} ({tool}): a confirmation prompt appeared",
                row.name
            );
            let config = normalized_config(&env, &plan);
            match baselines.get(tool) {
                None => {
                    baselines.insert(tool, config);
                }
                Some(baseline) => {
                    let mut expected_config = baseline.clone();
                    expected_config["image"]["Oci"]["reference"] =
                        serde_json::json!(row.expected.replace(FIXTURE_DIGEST, "$FIXTURE_DIGEST"));
                    assert_eq!(
                        config, expected_config,
                        "{} ({tool}): an image tier may change only the image reference",
                        row.name
                    );
                }
            }
            drop(plan);
        }
    }
}

/// An image-only config still declares no tool, so the catalog stays the
/// `shell` fallback (#750) and no agent becomes a verb; each shape selects the
/// project image through `boot_image::select`.
///
/// The help/doctor verb lists and the undeclared-agent exit status are process
/// legs and stay in the boundary target.
#[tokio::test]
async fn image_only_config_offers_only_the_shell_fallback() {
    let default_env = [("AGENT_VM_TEST_DEFAULT_IMAGE", default_reference())];
    // Baseline: no declaration at all, booting a named image via `--image`.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config("");
    let (result, _sink, selection) = env
        .attempt_selected(
            &["agent-vm", "--image", PROJECT_REF, "shell"],
            &default_env,
            &mut BTreeMap::new(),
        )
        .await;
    let selection = selection.expect("the baseline shell selects a boot image");
    let plan = expect_plan(result, "the undeclared shell");
    assert_boot_image(
        &plan,
        &selection,
        PROJECT_REF,
        "command line",
        "the undeclared shell",
    );
    let baseline = normalized_config(&env, &plan);
    drop(plan);
    drop(env);

    let variants: [(&str, Option<&str>, Option<&str>, bool); 4] = [
        ("user only", Some(PROJECT_REF), None, false),
        ("project only", None, Some(PROJECT_REF), false),
        ("both tiers", Some(PROJECT_REF), Some(PROJECT_REF), false),
        ("project with tools=[]", None, Some(PROJECT_REF), true),
    ];
    for (name, user_ref, project_ref, explicit_empty) in variants {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let mut user = String::new();
        if let Some(user_ref) = user_ref {
            user.push_str(&format!("image = \"{user_ref}\"\n"));
        }
        env.write_user_config(&user);
        let mut body = String::new();
        if let Some(project_ref) = project_ref {
            body.push_str(&format!("image = \"{project_ref}\"\n"));
        }
        if explicit_empty {
            body.push_str("tools = []\n");
        }
        env.write_project_config(&body);

        let (result, _sink, selection) = env
            .attempt_selected(&["agent-vm", "shell"], &default_env, &mut BTreeMap::new())
            .await;
        let selection = selection.expect("the image-only shell selects a boot image");
        let plan = expect_plan(result, name);
        let source = if project_ref.is_some() {
            "project config"
        } else {
            "user config"
        };
        assert_boot_image(&plan, &selection, PROJECT_REF, source, name);
        assert_eq!(
            normalized_config(&env, &plan),
            baseline,
            "{name}: an image key may change no other facet"
        );
        drop(plan);

        // An undeclared agent is not a verb, whatever the image tiers say.
        let (result, _sink, _) = env
            .attempt_selected(&["agent-vm", "claude"], &default_env, &mut BTreeMap::new())
            .await;
        let message = expect_refusal(result, &format!("{name}: an undeclared agent"));
        assert!(
            message.contains("\"claude\" is not configured"),
            "{name}: {message}"
        );
        assert!(
            message.contains("agent-vm tools print claude >> ~/.config/agent-vm/config.toml"),
            "{name}: {message}"
        );
    }

    // A project declaration list is the catalog: its verb launches, and an agent
    // the list omits is still refused.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(&format!("image = \"{USER_REF}\"\n"));
    env.write_project_config(&format!(
        "image = \"{PROJECT_REF}\"\n[[tools]]\nname = \"hello\"\ncommand = \"hello-258\"\n"
    ));
    let (result, _sink, selection) = env
        .attempt_selected(&["agent-vm", "hello"], &default_env, &mut BTreeMap::new())
        .await;
    let selection = selection.expect("the project's hello selects a boot image");
    let plan = expect_plan(result, "the project's hello");
    assert_boot_image(
        &plan,
        &selection,
        PROJECT_REF,
        "project config",
        "the project's hello",
    );
    assert!(
        rendered(&plan).ends_with("; exec -- 'hello-258'"),
        "{}",
        rendered(&plan)
    );
    drop(plan);
    let (result, _sink, _) = env
        .attempt_selected(&["agent-vm", "claude"], &default_env, &mut BTreeMap::new())
        .await;
    expect_refusal(result, "a declaration list without claude");
}

/// Custom-catalog and tool edits change the tool, not the boot image: the plan's
/// mounts, network, patches and runtime are the baseline's, while the command,
/// args and env follow the edit. Both the redacted default and the project image
/// are asserted through `boot_image::select`; the real acquisition digest legs
/// stay in the boundary target.
#[tokio::test]
async fn custom_catalog_and_tool_edits_do_not_change_the_boot_image() {
    let default_env = [("AGENT_VM_TEST_DEFAULT_IMAGE", default_reference())];
    let before =
        "[[tools]]\nname = \"hello\"\ncommand = \"hello-258\"\nargs = [\"probe\", \"two words\"]\n";
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(before);
    let (result, _sink, selection) = env
        .attempt_selected(&["agent-vm", "hello"], &default_env, &mut BTreeMap::new())
        .await;
    let selection = selection.expect("the unchanged hello selects a boot image");
    let plan = expect_plan(result, "the unchanged hello");
    assert_boot_image(
        &plan,
        &selection,
        default_reference(),
        "default",
        "the unchanged hello",
    );
    assert!(
        rendered(&plan).ends_with("; exec -- 'hello-258' 'probe' 'two words'"),
        "{}",
        rendered(&plan)
    );
    let baseline = normalized_config(&env, &plan);
    drop(plan);
    // The shell fallback chooses the default boot image too.
    let (result, _sink, selection) = env
        .attempt_selected(&["agent-vm", "shell"], &default_env, &mut BTreeMap::new())
        .await;
    let selection = selection.expect("the shell fallback selects a boot image");
    let shell = expect_plan(result, "the shell fallback");
    assert_boot_image(
        &shell,
        &selection,
        default_reference(),
        "default",
        "the shell fallback",
    );
    drop(shell);
    drop(env);

    // Select the project image: the catalog decision is unchanged.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(&format!("image = \"localhost:1/project:latest\"\n{before}"));
    let (result, _sink, selection) = env
        .attempt_selected(&["agent-vm", "hello"], &default_env, &mut BTreeMap::new())
        .await;
    let selection = selection.expect("hello with the project image selects a boot image");
    let plan = expect_plan(result, "hello with the project image");
    assert_boot_image(
        &plan,
        &selection,
        PROJECT_REF,
        "project config",
        "hello with the project image",
    );
    let mut expected = baseline.clone();
    expected["image"]["Oci"]["reference"] = serde_json::json!(PROJECT_REF);
    assert_eq!(
        normalized_config(&env, &plan),
        expected,
        "an image tier may change only the image reference"
    );
    drop(plan);
    let (result, _sink, selection) = env
        .attempt_selected(&["agent-vm", "shell"], &default_env, &mut BTreeMap::new())
        .await;
    let selection = selection.expect("the shell with the project image selects a boot image");
    let shell = expect_plan(result, "shell with the project image");
    assert_boot_image(
        &shell,
        &selection,
        PROJECT_REF,
        "project config",
        "shell with the project image",
    );
    drop(shell);
    drop(env);

    // Edit the declaration (command/args/env), add and reorder tools: the
    // changed tool behavior is observable, and the selection stays PROJECT_REF.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(
        "image = \"localhost:1/project:latest\"\n\
         [[tools]]\nname = \"second\"\ncommand = \"second-258\"\n\
         [[tools]]\nname = \"hello\"\ncommand = \"hello-edited\"\nargs = [\"one\"]\nenv = { AVM_EDIT = \"yes\" }\n",
    );
    let (result, _sink, selection) = env
        .attempt_selected(&["agent-vm", "hello"], &default_env, &mut BTreeMap::new())
        .await;
    let selection = selection.expect("the edited hello selects a boot image");
    let plan = expect_plan(result, "the edited hello");
    assert_boot_image(
        &plan,
        &selection,
        PROJECT_REF,
        "project config",
        "the edited hello",
    );
    let config = sandbox_config(&plan);
    assert!(
        rendered(&plan).ends_with("; exec -- 'hello-edited' 'one'"),
        "{}",
        rendered(&plan)
    );
    assert!(
        env_pairs(&config).contains(&("AVM_EDIT", "yes")),
        "the edited env must be published"
    );
    drop(plan);
    // The new declaration is a verb of its own.
    let (result, _sink, selection) = env
        .attempt_selected(&["agent-vm", "second"], &default_env, &mut BTreeMap::new())
        .await;
    let selection = selection.expect("the added second tool selects a boot image");
    let second = expect_plan(result, "the added second tool");
    assert_boot_image(
        &second,
        &selection,
        PROJECT_REF,
        "project config",
        "the added second tool",
    );
    assert!(
        rendered(&second).ends_with("; exec -- 'second-258'"),
        "{}",
        rendered(&second)
    );
    drop(second);
    drop(env);

    // Removing it removes the verb; the remaining declaration is unchanged.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(
        "image = \"localhost:1/project:latest\"\n[[tools]]\nname = \"hello\"\ncommand = \"hello-edited\"\n",
    );
    let (result, _sink, selection) = env
        .attempt_selected(&["agent-vm", "hello"], &default_env, &mut BTreeMap::new())
        .await;
    let selection = selection.expect("hello after removing second selects a boot image");
    let plan = expect_plan(result, "hello after removing second");
    assert_boot_image(
        &plan,
        &selection,
        PROJECT_REF,
        "project config",
        "hello after removing second",
    );
    assert!(
        rendered(&plan).ends_with("; exec -- 'hello-edited'"),
        "{}",
        rendered(&plan)
    );
    drop(plan);
    // The verb is gone from the catalog: `second` is no longer a name any file
    // declares, which is a dispatch refusal with no launch to prepare.
    let mut report = crate::config::load(&crate::config::ConfigPaths::for_test_captured(
        env.home.clone(),
        &env.project,
    ))
    .expect("the fixture config loads");
    assert!(report.catalog().is_ok(), "the fixture catalog resolves");
    assert!(
        report.take_entry("hello").is_some(),
        "the remaining declaration is still a verb"
    );
    assert!(
        report.take_entry("second").is_none(),
        "the removed declaration is no longer a verb"
    );
}

#[tokio::test]
async fn approved_runtime_hook_reaches_the_plan_execution_and_survives_host_mutation() {
    let mut env = TestEnv::new();
    let hook = env.project.path().join(".agent-vm.runtime.sh");
    std::fs::write(&hook, "export HOOK_V=approved\n").unwrap();
    env.write_project_config("runtime_hook = true\nsources = []\n");
    let paths = crate::config::ConfigPaths::for_test_captured(env.home.clone(), &env.project);
    crate::config::approve_all_pinned(&paths);

    // The real dispatch chain (load -> parse -> prepare) carries the approved
    // hook into the rendered execution.
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    let plan = expect_plan(result, "approved runtime hook launch");
    let line = rendered(&plan);
    assert!(line.contains("_hook_tmp="), "{line}");
    assert!(line.contains("export HOOK_V=approved"), "{line}");
    assert!(!line.contains("mutated"), "{line}");
    drop(plan);

    // Post-load mutation through the same real load + LaunchPlan path: the
    // approved bytes loaded before the write remain what prepare renders.
    let mut loaded = crate::config::load(&paths).expect("approved hook loads");
    let approved = loaded
        .runtime_hook()
        .cloned()
        .expect("approved hook on report");
    assert_eq!(approved.script().as_str(), "export HOOK_V=approved\n");
    std::fs::write(&hook, "export HOOK_V=mutated\n").unwrap();
    let refused = crate::config::load(&paths).expect_err("the mutated hook needs approval");
    let unapproved = refused
        .downcast_ref::<crate::config_pins::UnapprovedSources>()
        .expect("a typed UnapprovedSources refusal");
    assert_eq!(
        unapproved.pending()[0].subject.kind(),
        crate::config_pins::PinSubjectKind::RuntimeHook
    );
    let target = target_of(&mut loaded, "shell");
    let (result, _sink) = prepare_with_sink_and_runtime_hook(
        &env,
        target,
        stub_image(),
        env.args(&[]),
        CredentialPreflight::none(),
        false,
        RepoApproval::Detect,
        Some(approved),
    )
    .await;
    let plan = expect_plan(result, "loaded hook bytes survive host mutation");
    let line = rendered(&plan);
    assert!(line.contains("_hook_tmp="), "{line}");
    assert!(line.contains("export HOOK_V=approved"), "{line}");
    assert!(!line.contains("mutated"), "{line}");
    drop(plan);
}
