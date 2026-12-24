//! The direct route: a command is literal, and inherits nothing.
//!
//! Everything here is the plan half of #398: the program and its argv are the
//! caller's, no catalog declaration contributes a facet, and the state the
//! runtime would see carries only the generic furniture. Where the old tests
//! read the debug JSON out of a failed runtime, these read the plan the failed
//! runtime would have been handed.

use super::*;

/// The exact generic HOME furniture of every launch: `(link name, guest
/// target)`. The set is asserted both ways — every one of these links must
/// exist with exactly this target, and no other symlink may appear under the
/// guest HOME tree — so a catalog-declared persist link or a provider link this
/// oracle does not expect is a failure rather than "some state path".
///
/// Identical to the `link:` rows of `direct-run.golden`; the golden is compared
/// separately and is not the oracle for isolation.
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

/// Provider-owned credential, placeholder and bypass files, relative to the
/// project state dir. A direct launch writes none of them: they exist only for
/// a catalog tool's declared provisioning.
///
/// Two provider files are **not** in this list because they are written on
/// every launch for a different reason, and are asserted on their own terms
/// instead: `claude.json` (image-owned Chrome MCP entry, and the user's own
/// file) and `opencode/auth.json` (OpenCode's stale-placeholder clearer runs
/// even when nothing is captured, and writes an empty object).
const FORBIDDEN_PROVIDER_STATE: [&str; 6] = [
    "claude/.credentials.json",
    "claude/settings.json",
    "codex/auth.json",
    "codex/config.toml",
    "copilot/config.json",
    "opencode-config/opencode.json",
];

/// The `persist` declarations of this suite's hostile custom catalog, and the
/// state namespace every declared persist link targets. Both the link name under
/// the guest HOME and the state-side path must stay absent.
const FORBIDDEN_DECLARED_PERSIST: [&str; 2] = ["probe-state", "shell-state"];
const DECLARED_PERSIST_NAMESPACE: &str = "persist";

/// Proof that a path does not exist that distinguishes *absence* from a failed
/// observation: only `NotFound` is evidence, any other error is a failed test.
fn assert_path_absent(path: &Path, context: &str) {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!(
            "{context}: could not observe {} ({}); absence not proven",
            path.to_string_lossy(),
            error
        ),
        Ok(_) => panic!("{context}: {} must not exist", path.to_string_lossy()),
    }
}

/// Every symlink under `dir`, recursively.
fn collect_symlink_paths(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("{}: {error}", dir.to_string_lossy()));
        let path = entry.path();
        let file_type = entry.file_type().unwrap();
        if file_type.is_symlink() {
            out.push(path);
        } else if file_type.is_dir() {
            collect_symlink_paths(&path, out);
        }
    }
}

/// Create the generic furniture tree for the negative controls below. Never the
/// oracle itself: [`assert_direct_state_is_unprovisioned`] is.
fn write_generic_home_furniture(state: &Path) {
    for (name, target) in GENERIC_HOME_LINKS {
        let path = state.join("home").join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, &path).unwrap();
    }
}

/// The launcher-owned Chrome MCP entry is image-capability furniture, not
/// catalog provisioning. The file may exist (it is also the user's own
/// `~/.claude.json`); what must not appear is the entry the launcher owns when
/// the image cannot provide it. Any other content is out of scope here.
fn assert_chrome_mcp_entry_not_provisioned(state: &Path, context: &str) {
    let path = state.join("claude.json");
    match std::fs::read(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!(
            "{context}: could not observe {} ({}); absence not proven",
            path.to_string_lossy(),
            error
        ),
        Ok(bytes) => {
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                panic!("{context}: {} is not JSON: {error}", path.to_string_lossy())
            });
            assert!(
                json.pointer("/mcpServers/chrome-devtools").is_none(),
                "{context}: the launcher-owned Chrome MCP entry must not be provisioned: {json}"
            );
        }
    }
}

/// OpenCode's `auth.json` is rewritten by the launcher's stale-placeholder
/// clearer on *every* launch, including one that captures nothing, so absence is
/// not the invariant. The invariant is content: an existing file must hold no
/// provider entry at all (the clearer's empty object), never a placeholder or a
/// value.
fn assert_opencode_auth_cleared(state: &Path, context: &str) {
    let path = state.join("opencode/auth.json");
    match std::fs::read(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!(
            "{context}: could not observe {} ({}); absence not proven",
            path.to_string_lossy(),
            error
        ),
        Ok(bytes) => {
            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                panic!("{context}: {} is not JSON: {error}", path.to_string_lossy())
            });
            let object = json.as_object().unwrap_or_else(|| {
                panic!(
                    "{context}: {} is not a JSON object: {json}",
                    path.to_string_lossy()
                )
            });
            assert!(
                object.is_empty(),
                "{context}: no OpenCode provider entry may be provisioned: {json}"
            );
        }
    }
}

/// The state-side zero-provisioning oracle for one launch's state dir: exact
/// generic furniture, no declared persist link or state path, no provider
/// token/placeholder/bypass file, no owned Chrome entry and a cleared OpenCode
/// auth file. Reused by its negative control, so each assertion is proved able
/// to fail.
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
            path.to_string_lossy()
        );
    }
    for name in FORBIDDEN_DECLARED_PERSIST {
        assert_path_absent(&state.join("home").join(name), context);
        assert_path_absent(&state.join(DECLARED_PERSIST_NAMESPACE).join(name), context);
    }
    for relative in FORBIDDEN_PROVIDER_STATE {
        assert_path_absent(&state.join(relative), context);
    }
    // The host-only token files sit beside the state dir, never inside it.
    let host_secrets = crate::secrets::host_secret_dir_path(state);
    for provider in ["anthropic", "openai", "copilot"] {
        assert_path_absent(&host_secrets.join(provider), context);
    }
    assert_chrome_mcp_entry_not_provisioned(state, context);
    assert_opencode_auth_cleared(state, context);
}

/// Everything a direct launch must not inherit from any catalog entry,
/// asserted independently of the golden.
fn assert_direct_zero_provision(plan: &LaunchPlan, context: &str) {
    let config = sandbox_config(plan);

    // 2. Exact default-deny authority, unchanged by any declared request.
    assert_default_deny_zero_provision_network(&config["network"], context, false);
    assert!(
        declared_env_names(&config).is_empty(),
        "{context}: no provider is provisioned"
    );

    // 3. No provider/tool/shell environment.
    let keys: Vec<&str> = env_pairs(&config).into_iter().map(|(key, _)| key).collect();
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

    // 3. No provider token, placeholder, bypass configuration or catalog-declared
    //    persist file: one exact state-side oracle, shared with its negative
    //    control so it cannot decay into "anything under the state dir".
    assert_direct_state_is_unprovisioned(&plan.session().state_dir, context);

    // 4. `--no-git`: no agent credentials, and no request-report lines.
    let text = notice_text(plan);
    assert!(
        text.contains("==> Agent credentials: <none>"),
        "{context}: {text}"
    );
    assert!(
        !text.contains("request(s) allowed"),
        "{context}: no declared request report: {text}"
    );
}

/// A direct launch's program is literal: a catalog tool name selects no entry,
/// so no default argument, environment or provisioning applies.
#[tokio::test]
async fn direct_run_of_a_catalog_tool_name_provisions_nothing() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    // The stock host (no user config), like the old `warm()` fixture: `claude`
    // is a shipped catalog tool, and the point is that the direct route consumes
    // none of its declaration.
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--no-git", "--", "claude", "--x"],
            fixture_image_stub(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "run claude --x");
    assert_direct_zero_provision(&plan, "run claude --x");

    // 1. The exact guest command line, with the catalog's default argument
    //    absent.
    let command = rendered(&plan);
    assert!(
        command.ends_with("; exec -- 'claude' '--x'"),
        "the guest command must be the literal program and argv: {command}"
    );
    assert!(
        !command.contains("--dangerously-skip-permissions"),
        "the claude catalog default must not be inserted: {command}"
    );

    // 5. The golden surface, taken from the plan and the state it provisioned.
    assert_matches_golden("direct-run", &observation(&env, &plan));
}

/// Both spellings reach the same config and state, and each one independently
/// satisfies the zero-provisioning expectations.
#[tokio::test]
async fn both_direct_spellings_share_one_observation() {
    let mut observations = Vec::new();
    for separator in ["--", "run"] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let argv = [
            "agent-vm", "--memory", "3", "--no-git", separator, "claude", "--x",
        ];
        let (result, _sink) = env
            .attempt(&argv, fixture_image_stub(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, separator);
        assert_direct_zero_provision(&plan, separator);
        assert!(
            rendered(&plan).ends_with("; exec -- 'claude' '--x'"),
            "{separator}: {}",
            rendered(&plan)
        );
        let config = normalized_config(&env, &plan);
        assert_eq!(
            config["resources"]["max_memory_mib"],
            serde_json::json!(3 * 1024),
            "{separator}"
        );
        assert_eq!(
            config["resources"]["memory_mib"],
            serde_json::json!(2048),
            "{separator}: --memory sets the ceiling, not the boot commitment"
        );
        assert!(
            notice_text(&plan).contains("(2048..=3072 MiB, 1..=2 vCPU)"),
            "{separator}: {}",
            notice_text(&plan)
        );
        // One observation per spelling, compared below: the *golden* is compared
        // by the first leaf, so this is the equal-shape claim.
        observations.push(observation(&env, &plan));
    }
    assert_eq!(observations[0], observations[1]);
}

/// A custom catalog — and a hostile configured `shell` — grants a direct launch
/// nothing: no command, default arguments, environment, provider, network
/// request, transitive tool or persist declaration is inherited.
#[tokio::test]
async fn a_hostile_custom_catalog_grants_a_direct_launch_nothing() {
    const HOSTILE: &str = "[[tools]]\n\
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
         persist = [\"shell-state\"]\n";

    for separator in ["--", "run"] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(HOSTILE);
        let argv = ["agent-vm", "--no-git", separator, "probe", "a"];
        let (result, _sink) = env
            .attempt(&argv, fixture_image_stub(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, separator);
        assert_direct_zero_provision(&plan, separator);
        let command = rendered(&plan);
        assert!(
            command.ends_with("; exec -- 'probe' 'a'"),
            "{separator}: the program is the caller's: {command}"
        );
        for absent in [
            "probe-from-catalog",
            "--from-catalog",
            "hostile-shell",
            "--hostile",
        ] {
            assert!(
                !command.contains(absent),
                "{separator}: {absent} in {command}"
            );
        }
        let config = normalized_config(&env, &plan);
        let keys: Vec<&str> = env_pairs(&config).into_iter().map(|(key, _)| key).collect();
        for absent in ["PROBE_CATALOG_ENV", "SHELL_CATALOG_ENV"] {
            assert!(!keys.contains(&absent), "{separator}: {keys:?}");
        }
        // And a hostile catalog changes nothing observable at all: the whole
        // config/state observation equals a default-catalog direct launch's.
        assert_matches_golden("direct-run", &observation(&env, &plan));
    }
}

/// A test oracle that cannot fail is not evidence. The zero-provisioning state
/// oracle is driven here against the leaks it exists to catch — a
/// catalog-declared persist link and a provider bypass file — and against the
/// image-owned Chrome entry it must treat separately, then re-checked on the
/// clean furniture so the control is not simply "always fails".
#[test]
fn the_direct_state_oracle_rejects_a_persist_link_a_bypass_file_and_an_owned_chrome_entry() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path();
    write_generic_home_furniture(state);
    assert_direct_state_is_unprovisioned(state, "clean furniture control");

    // The custom catalog's forbidden `persist = ["probe-state"]` link, whose
    // target is the state-side persist namespace.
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

    // ...and its state-side counterpart without the link, so neither half of
    // the persist claim can pass alone.
    std::fs::create_dir_all(state.join("persist/probe-state")).unwrap();
    let leaked = std::panic::catch_unwind(|| {
        assert_direct_state_is_unprovisioned(state, "persist state leak")
    });
    assert!(
        leaked.is_err(),
        "the oracle accepted a catalog-declared persist state path"
    );
    std::fs::remove_dir_all(state.join("persist")).unwrap();

    // A provider bypass file that a catalog tool's provisioning would write.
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

    // The host-only captured provider token.
    let token = crate::secrets::host_secret_dir_path(state).join("anthropic");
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

    // OpenCode's cleared file is allowed; a provider entry inside it is not.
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

    // The image-owned Chrome MCP entry: `claude.json` itself is allowed (it is
    // also the user's file), the launcher-owned entry inside it is not.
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

    // Back to the clean control: every failure above came from the injected
    // leak, not from the oracle rejecting the furniture itself.
    assert_direct_state_is_unprovisioned(state, "clean furniture control after");
}

/// GitHub handling stays orthogonal: `--repo` widens the GitHub allow-list for a
/// direct launch exactly as for a tool, without granting any catalog request.
#[tokio::test]
async fn a_direct_launch_keeps_independent_github_handling() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--repo", "owner/other-repo", "--", "probe"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "direct --repo");
    assert!(
        notice_text(&plan).contains("owner/other-repo"),
        "the GitHub allow-list notice names the repo: {}",
        notice_text(&plan)
    );
    assert_default_deny_zero_provision_network(
        &sandbox_config(&plan)["network"],
        "direct --repo",
        false,
    );
}

/// An invalid *unused* tool still blocks a direct launch before any boot, while
/// `doctor` keeps diagnosing and a usage error stays status 2.
///
/// The two recovery runs are process legs and stay in the boundary target; the
/// refusal and its timing are here.
#[tokio::test]
async fn an_invalid_unused_tool_blocks_a_direct_launch_before_the_banner() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config("[[tools]]\nname = \"run\"\ncommand = \"x\"\n");
    let (result, sink) = env
        .attempt(
            &["agent-vm", "run", "probe"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let message = expect_refusal(result, "a reserved tool name on the direct route");
    assert!(message.contains("name `run` is reserved"), "{message}");
    assert!(
        sink.is_empty(),
        "a refused catalog records no notice: {}",
        String::from_utf8_lossy(&sink)
    );
    let state = crate::session::ProjectSession::for_project(&env.project)
        .expect("the fixture project has a session")
        .state_dir;
    assert!(
        !state.exists(),
        "a config refusal allocates no launch state: {}",
        state.to_string_lossy()
    );
    assert!(
        !crate::msb_install::msb_home_dir()
            .expect("the fixture has an MSB home")
            .exists(),
        "a config refusal initializes no MSB state"
    );
}

/// A missing host credential is never the reason a direct launch fails: the
/// direct target requests no service, so an unreadable `credentials.yaml` is
/// inert here while a catalog tool that requests the same name still fails.
#[tokio::test]
async fn a_malformed_credentials_file_is_inert_for_a_direct_launch() {
    const TOOL: &str =
        "[[tools]]\nname = \"wants\"\ncommand = \"wants\"\ncredentials = [\"same-name\"]\n";

    for separator in ["--", "run"] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(TOOL);
        write_credentials(&env, "this: is: not: yaml: [\n");
        let argv = ["agent-vm", separator, "probe"];
        let (result, _sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
        let plan = expect_plan(result, separator);
        // The direct route captures nothing, so the malformed file is never read
        // for it — and the plan is the proof, not a runtime failure.
        assert!(
            declared_env_names(&sandbox_config(&plan)).is_empty(),
            "{separator}: a direct launch provisions no credential"
        );
    }

    // Positive control: a catalog tool that *requests* the name does fail on the
    // malformed YAML.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(TOOL);
    write_credentials(&env, "this: is: not: yaml: [\n");
    let (result, _sink) = env
        .attempt(&["agent-vm", "wants"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "a requested catalog credential");
    assert!(
        message.contains("credentials.yaml"),
        "the refusal names the file: {message}"
    );
}
