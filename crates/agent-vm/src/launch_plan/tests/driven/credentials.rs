//! Credentials: what a launch requests, what it may use, and what it refuses.
//!
//! `CredentialPreflight` and the credential planner both run before boot, so a
//! request that no authorization can answer is a `prepare` error — the same one
//! the process-level test read from exit status and stderr.

use super::*;

/// The host-only secret directory (`<state>.secrets`), the sibling the guest
/// never mounts.
fn host_secrets(plan: &LaunchPlan) -> PathBuf {
    crate::secrets::host_secret_dir_path(&plan.session().state_dir)
}

/// The same stub with no readable image environment: the real fail-closed
/// input for `sentinelEnv: false`, instead of a cold acquisition failure.
///
/// Spelled out rather than `..stub_image()`, which cannot move out of a type
/// with a `Drop` hook.
fn stub_without_image_env() -> TestImageStub {
    TestImageStub {
        boot: BootImage::launch_build(
            ImageRef::from_override("example/app:dev".to_string()).unwrap(),
            PathBuf::from("Dockerfile"),
        ),
        sdk_reference: "example/app:dev".to_string(),
        pull_policy: PullPolicy::IfMissing,
        is_local_registry: false,
        image_env: None,
        request_labels: None,
        on_drop: None,
    }
}

fn read_json(path: &Path) -> Option<serde_json::Value> {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

/// Assert no file under `root` holds `needle` (a credential canary).
fn assert_no_file_contains(root: &Path, needle: &str) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            assert_no_file_contains(&path, needle);
        } else if file_type.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                !String::from_utf8_lossy(&bytes).contains(needle),
                "canary {needle:?} leaked into {}",
                path.to_string_lossy()
            );
        }
    }
}

/// A tool that requests a named service no `credentials.yaml` authorizes must
/// name the request, the file and the built-in it did not find. It must not
/// report some unrelated failure, and it must not reach a plan.
#[tokio::test]
async fn requested_name_without_an_authorization_fails_the_launch() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(
        "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\"]\n",
    );

    let (result, sink) = env
        .attempt(&["agent-vm", "t"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "a request no authorization answers");
    assert!(message.contains("my-service"), "{message}");
    assert!(message.contains("credentials.yaml"), "{message}");
    assert!(
        message.contains("built-in credential provider"),
        "{message}"
    );
    // A refused launch records nothing that claims the launch happened.
    assert!(
        !String::from_utf8_lossy(&sink).contains("launching"),
        "a refused launch must not announce itself"
    );
}

/// A missing named service that a launch **inherits** from `default_tools` is
/// reported and withheld; the same name on the launched tool's own list stops
/// the launch. Provenance, not fatality, decides.
///
/// This is the control of mutation row `tool-request-provenance-widened`.
#[tokio::test]
async fn an_inherited_missing_yaml_service_continues_and_a_selected_one_fails() {
    const YAML: &str = "\
credentials:
  - service: required-service
    source: env
    required: true
    apiKey:
      name: REQUIRED_SERVICE_KEY
      sentinelEnv: true
      inject: [{domain: api.required-service.example, scheme: bearer}]
";
    // `unlisted-service` is named by no authorization at all, `required-service`
    // is authorized and required; both are missing on this host.
    const INHERITED: &str = "default_tools = [\"helper\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\n\
         credentials = [\"unlisted-service\", \"required-service\"]\n";

    let assert_continued = |result: Result<LaunchPlan>, label: &str| {
        let plan = expect_plan(result, label);
        let text = notice_text(&plan);
        assert!(
            text.contains(
                "`unlisted-service` is neither a built-in credential provider nor authorized"
            ),
            "{label}: the unauthorized inherited name is reported: {text}"
        );
        assert!(
            text.contains(
                "the host environment variable `REQUIRED_SERVICE_KEY` selected by \
                 `required-service` (`source: env`) was unset or empty"
            ),
            "{label}: the required inherited value is reported: {text}"
        );
        assert_eq!(
            text.matches("; continuing without it").count(),
            2,
            "{label}: both are withheld, not fatal: {text}"
        );
        assert!(
            sandbox_config(&plan)["network"]["secrets"]
                .get("header_credentials")
                .is_none(),
            "{label}: an unavailable service registers no header credential"
        );
    };

    // The shell affordance inherits both names from its effective defaults.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(INHERITED);
        write_credentials(&env, YAML);
        let (result, _sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        assert_continued(result, "shell");
    }

    // The direct route carries the same requests with the same provenance; the
    // route's own status policy is the boundary target's.
    for separator in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(INHERITED);
        write_credentials(&env, YAML);
        let mut argv = vec!["agent-vm"];
        argv.push(if separator { "--" } else { "run" });
        argv.extend_from_slice(&["/bin/echo", "x"]);
        let (result, _sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
        assert_continued(result, if separator { "direct --" } else { "direct run" });
    }

    // Control: the *same* two names on the launched tool's own list still stop
    // the launch, so "inherited" is a provenance and not "nothing is fatal".
    for (service, expected) in [
        (
            "unlisted-service",
            "neither a built-in credential provider nor authorized",
        ),
        (
            "required-service",
            "the host environment variable `REQUIRED_SERVICE_KEY`",
        ),
    ] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(&format!(
            "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ncredentials = [\"{service}\"]\n"
        ));
        write_credentials(&env, YAML);
        let (result, sink) = env
            .attempt(
                &["agent-vm", "home:shell"],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        let message = expect_refusal(result, service);
        assert!(message.contains(expected), "{service}: {message}");
        assert!(
            !String::from_utf8_lossy(&sink).contains("continuing without it"),
            "{service}: a selected missing name stops the launch"
        );
    }
}

/// The missing-credential matrix: **own** versus **inherited** providers,
/// present versus absent, on both routes. An inherited requirement never bails;
/// a directly selected one always does.
///
/// This is the control of mutation row `own-requirement-dropped`.
#[tokio::test]
async fn the_missing_credential_matrix_separates_own_from_inherited_on_both_routes() {
    const OWN: &str =
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ncredentials = [\"anthropic\"]\n";
    const INHERITED: &str = "default_tools = [\"helper\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ncredentials = [\"anthropic\"]\n";

    // Own × present: the directly selected tool's own login is captured.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(OWN);
        let (result, _sink) = env
            .attempt(
                &["agent-vm", "home:shell"],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        let plan = expect_plan(result, "own × present");
        assert!(
            declared_env_names(&sandbox_config(&plan)).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            "an own provider that is present is provisioned"
        );
    }

    // Own × absent: the directly selected tool's own requirement bails.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(OWN);
        let (result, sink) = env
            .attempt(
                &["agent-vm", "home:shell"],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        let message = expect_refusal(result, "own × absent");
        assert!(message.contains("no usable Claude credential"), "{message}");
        assert!(
            !String::from_utf8_lossy(&sink).contains("continuing without it"),
            "an own missing provider is never withheld silently"
        );
    }

    // Inherited × present: the grant is provisioned by the shell affordance.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(INHERITED);
        let (result, _sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, "inherited × present");
        assert!(
            declared_env_names(&sandbox_config(&plan)).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            "an inherited provider that is present is provisioned"
        );
    }

    // Inherited × absent: unavailable, and the launch continues.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(INHERITED);
        let (result, _sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, "inherited × absent");
        assert!(
            !declared_env_names(&sandbox_config(&plan)).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            "an absent inherited provider registers no substitution"
        );
        assert!(
            !notice_text(&plan).contains("no usable Claude credential"),
            "an inherited requirement never bails"
        );
    }

    // Direct × present: the same inherited provenance on the other route.
    for separator in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(INHERITED);
        let mut argv = vec!["agent-vm"];
        argv.push(if separator { "--" } else { "run" });
        argv.extend_from_slice(&["/bin/echo", "x"]);
        let (result, _sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
        let plan = expect_plan(result, "direct × present");
        assert!(
            declared_env_names(&sandbox_config(&plan)).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            "the authored default's provider is provisioned on the direct route"
        );
    }

    // Direct × absent: unavailable, and the command continues.
    for separator in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(INHERITED);
        let mut argv = vec!["agent-vm"];
        argv.push(if separator { "--" } else { "run" });
        argv.extend_from_slice(&["/bin/echo", "x"]);
        let (result, _sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
        let plan = expect_plan(result, "direct × absent");
        assert!(
            !declared_env_names(&sandbox_config(&plan)).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            "an absent inherited provider registers no substitution"
        );
        assert!(
            !notice_text(&plan).contains("no usable Claude credential"),
            "a direct command never inherits a hard bail"
        );
    }
}

// ---------------------------------------------------------------------------
// The authorization file and the owned host variable (#96, #161, #162)
// ---------------------------------------------------------------------------

/// A same-named authorization for the built-in `anthropic` provider: the entry
/// #162 makes precedence-setting.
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

/// A valid authorization for the `my-service` name [`ONE_YAML_TOOL`] requests,
/// with `sentinelEnv: true` so the launch needs no image-metadata read.
const VALID_MY_SERVICE_YAML: &str = "\
credentials:
  - service: my-service
    apiKey:
      name: MY_SERVICE_KEY
      sentinelEnv: true
      inject: [{domain: api.my-service.example, header: x-api-key, format: \"%s\"}]
";

/// The file is only read when the launch's credential closure requests
/// something, so a tool that requests none is unaffected by a broken one.
///
/// `shell` is deliberately not that tool: its default `tools = ["*"]` pulls in
/// every built-in provider. Reaching a plan *is* the positive control — the
/// credential resolution stage ran.
#[tokio::test]
async fn a_launch_that_requests_no_credential_never_reads_the_authorization_file() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(
        "[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = []\ncredentials = []\n",
    );
    write_credentials(&env, "credentials: [this is not a list of entries\n");

    let (result, sink) = env
        .attempt(&["agent-vm", "t"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(
        result,
        "a launch that requests no credential reaches the plan stage",
    );
    let rendered = format!("{}{}", String::from_utf8_lossy(&sink), notice_text(&plan));
    assert!(
        !rendered.contains("credentials.yaml"),
        "the authorization file was read for a launch that requests nothing: {rendered}"
    );
    // Positive control: the launch really reached session setup, so the silence
    // above is not a launch that died before credential resolution.
    assert!(
        state_dir(&env).exists(),
        "the launch must reach session setup"
    );
}

/// A malformed authorization file refuses the launch with the failing YAML path
/// and never echoes the file's own bytes.
#[tokio::test]
async fn malformed_credentials_yaml_fails_the_launch_with_a_redacted_message() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    let canary = "sk-CANARY-6f2a1b3c4d5e6071829304a5b6c7d8e9";
    write_credentials(
        &env,
        &format!(
            "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject:\n        - domain: \"{canary}/x\"\n          header: x-api-key\n          format: \"%s\"\n"
        ),
    );

    let (result, sink) = env
        .attempt(&["agent-vm", "t"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "a malformed authorization file");
    let rendered = format!("{message}{}", String::from_utf8_lossy(&sink));
    // The specific rule the canary tripped must be named, so ignoring the file
    // entirely cannot satisfy this case.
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

/// An authorized credential owns its guest variable: the host's real
/// `OPENAI_API_KEY` is never forwarded, and the credential-owned sentinel is
/// what the guest sees.
#[tokio::test]
async fn an_owned_credential_name_is_never_forwarded_from_the_host() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(
        &env,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: OPENAI_API_KEY\n      sentinelEnv: true\n      inject: [{domain: api.my-service.example, header: x-api-key, format: \"%s\"}]\n",
    );
    let canary = "sk-host-real-canary-3f1a2b4c5d6e7f8091a2b3c4d5e6f708";

    let (result, sink) = env
        .attempt_with_env(
            &["agent-vm", "t"],
            &[
                ("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-test-owned-value"),
                ("OPENAI_API_KEY", canary),
            ],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "an owned credential name");
    let config = sandbox_config(&plan);
    let pairs = env_pairs(&config);
    assert!(
        pairs
            .iter()
            .any(|(key, value)| *key == "OPENAI_API_KEY" && *value == "proxy-managed"),
        "the sentinel was not published last: {pairs:?}"
    );
    assert!(
        !pairs.iter().any(|(_, value)| *value == canary),
        "the host's real key was forwarded: {pairs:?}"
    );
    assert!(
        !String::from_utf8_lossy(&sink).contains(canary),
        "the value leaked to the launch's own output"
    );
}

/// When the boot image's own environment cannot be read, an authorization that
/// must leave its variable *unset* is refused with a recovery instruction
/// rather than warned about and continued.
///
/// `image_env: None` is the real fail-closed input: the cold OCI leg this case
/// used to rely on only proved that acquisition failed.
#[tokio::test]
async fn a_sentinel_false_credential_fails_closed_when_image_metadata_is_unreadable() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(
        &env,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject:\n        - domain: api.my-service.example\n          header: x-api-key\n          format: \"%s\"\n",
    );

    let (result, sink) = env
        .attempt(
            &["agent-vm", "t"],
            stub_without_image_env(),
            &mut BTreeMap::new(),
        )
        .await;
    let message = expect_refusal(result, "unreadable image metadata");
    let rendered = format!("{message}{}", String::from_utf8_lossy(&sink));
    assert!(
        rendered.contains("the boot image's environment could not be read"),
        "{rendered}"
    );
    assert!(rendered.contains("sentinelEnv: true"), "{rendered}");
}

/// AC1 + AC2: a same-named authorization replaces the built-in's *credential*
/// facets and leaves its *configuration and persistence* alone.
#[tokio::test]
async fn a_same_named_authorization_replaces_the_built_in_but_not_its_configuration() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    write_credentials(&env, YAML_ANTHROPIC);

    let (result, _sink) = env
        .attempt_with_env(
            &["agent-vm", "claude"],
            &[
                ("AGENT_VM_TEST_CREDENTIAL", "anthropic=sk-test-replacement"),
                ("ANTHROPIC_API_KEY", "sk-host-raw-must-not-reach-the-guest"),
            ],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a same-named authorization");
    let config = sandbox_config(&plan);
    let state = plan.session().state_dir.clone();

    // -- credential facets: gone -------------------------------------------
    assert!(
        !declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "the built-in substitution entry must not be registered"
    );
    assert!(
        !state.join("claude/.credentials.json").exists(),
        "the built-in placeholder must not be provisioned"
    );
    assert!(
        !intercept_rule_hosts(&config).contains(&"platform.claude.com"),
        "the built-in OAuth refresh route must not be registered"
    );

    // -- the authorization's own facets: present ---------------------------
    let creds = &config["network"]["secrets"]["header_credentials"];
    assert_eq!(creds[0]["reference"], "anthropic");
    assert_eq!(creds[0]["origin"]["host"], "api.anthropic.com");
    assert_eq!(creds[0]["header"], "x-api-key");
    assert_eq!(
        env_pairs(&config)
            .iter()
            .find(|(key, _)| *key == "ANTHROPIC_API_KEY")
            .map(|(_, value)| *value),
        Some("proxy-managed"),
        "D10: the sentinel, never the host's raw value"
    );
    assert!(
        !env_pairs(&config)
            .iter()
            .any(|(_, value)| *value == "sk-host-raw-must-not-reach-the-guest"),
        "the host's raw key reached the guest env"
    );
    // Neither the authorization's value nor the host's raw key is observable
    // anywhere under the project state dir or its host-only sibling.
    for root in [&state, &host_secrets(&plan)] {
        assert_no_file_contains(root, "sk-test-replacement");
        assert_no_file_contains(root, "sk-host-raw-must-not-reach-the-guest");
    }

    // -- configuration + persistence: untouched (AC2) ----------------------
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

/// D4: the built-in placeholder a previous launch left is cleared once the
/// authorization takes over (ADR-0017: no placeholder without its substitution
/// entry). Both launches share the fixture's state dir.
#[tokio::test]
async fn replacing_a_built_in_clears_the_placeholder_an_earlier_launch_left() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);

    let state = {
        let (first, _sink) = env
            .attempt(&["agent-vm", "claude"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(first, "launch 1");
        let state = plan.session().state_dir.clone();
        assert!(
            state.join("claude/.credentials.json").exists(),
            "launch 1 wires the built-in placeholder"
        );
        assert!(
            host_secrets(&plan).join("anthropic").exists(),
            "launch 1 captured the real host credential to disk (S6/R8)"
        );
        state
    };

    write_credentials(&env, YAML_ANTHROPIC);
    let (second, _sink) = env
        .attempt_with_env(
            &["agent-vm", "claude"],
            &[("AGENT_VM_TEST_CREDENTIAL", "anthropic=sk-test-replacement")],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(second, "launch 2");
    assert!(
        !state.join("claude/.credentials.json").exists(),
        "the stale built-in placeholder must be cleared (ADR-0017)"
    );
    // S6/R8: the real host token copy is deliberately **left in place** —
    // deleting it would be new destructive behaviour on data a concurrent
    // launch may hold.
    assert!(
        host_secrets(&plan).join("anthropic").exists(),
        "a replacement must not delete the earlier launch's host token copy (S6)"
    );
}

/// AC2/AC5: an authorization nobody requests is inert. `codex` requests only
/// `openai`, so an `anthropic` authorization changes nothing — the launch is
/// byte-identical to the untouched `codex` golden.
#[tokio::test]
async fn an_unrequested_authorization_leaves_the_built_in_alone() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    write_credentials(&env, YAML_ANTHROPIC);

    let (result, _sink) = env
        .attempt(
            &["agent-vm", "codex"],
            fixture_image_stub(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "an unrequested authorization");
    assert_matches_golden("codex", &observation(&env, &plan));
}

// ---------------------------------------------------------------------------
// The availability override cannot bypass configuration or security (#162)
// ---------------------------------------------------------------------------

/// Run the same input twice, with and without `--allow-missing-credentials`,
/// and assert **both** refuse for the row's own stated reason.
///
/// The reason must be specific to the row: a bare "credentials.yaml" would let
/// two unrelated failures satisfy the pairing.
async fn assert_the_override_does_not_bypass(
    env: &mut TestEnv,
    tool: &str,
    envs: &[(&'static str, &'static str)],
    stub: fn() -> TestImageStub,
    reason: &str,
) {
    for extra in [&[][..], &["--allow-missing-credentials"][..]] {
        let mut argv = vec!["agent-vm"];
        argv.extend_from_slice(extra);
        argv.push(tool);
        let (result, sink) = env
            .attempt_with_env(&argv, envs, stub(), &mut BTreeMap::new())
            .await;
        let message = expect_refusal(result, &format!("flag={extra:?}"));
        let rendered = format!("{message}{}", String::from_utf8_lossy(&sink));
        assert!(
            rendered.contains(reason),
            "flag={extra:?} did not name this row's reason {reason:?}: {rendered}"
        );
    }
}

/// Row 1: an unsupported destination in the authorization file. Carries the
/// positive control for the whole pairing template.
#[tokio::test]
async fn the_override_does_not_bypass_a_malformed_authorization_file() {
    let canary = "sk-CANARY-6f2a1b3c4d5e6071829304a5b6c7d8e9";
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(
        &env,
        &format!(
            "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject:\n        - domain: \"{canary}/x\"\n          header: x-api-key\n          format: \"%s\"\n"
        ),
    );
    assert_the_override_does_not_bypass(
        &mut env,
        "t",
        &[],
        stub_image,
        "credentials[0].apiKey.inject[0].domain",
    )
    .await;
    // The process-wide environment guard is exclusive: a second fixture may only
    // be built once this one (and its guard) is gone.
    drop(env);

    // Positive control: the same fixture with the problem removed prepares, so
    // "both runs refused" cannot be satisfied by a fixture that never could.
    let mut control = TestEnv::new();
    control.clear_proxies();
    control.write_user_config(ONE_YAML_TOOL);
    write_credentials(&control, VALID_MY_SERVICE_YAML);
    let (result, _sink) = control
        .attempt_with_env(
            &["agent-vm", "t"],
            &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-control-value")],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    expect_plan(result, "the positive control");
}

/// Unsupported functionality remains refused under the override.
#[tokio::test]
async fn the_override_does_not_bypass_an_unsupported_field() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(
        &env,
        "credentials:\n  - service: my-service\n    permissions:\n      network: [x]\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject: [{domain: api.my-service.example, header: x-api-key, format: \"%s\"}]\n",
    );
    assert_the_override_does_not_bypass(
        &mut env,
        "t",
        &[],
        stub_image,
        "`permissions` is not supported",
    )
    .await;
}

/// Row 3: a wildcard destination can never be expanded by the override.
#[tokio::test]
async fn the_override_does_not_bypass_a_wildcard_destination() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(
        &env,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject: [{domain: \"*.example.com\", header: x-api-key, format: \"%s\"}]\n",
    );
    assert_the_override_does_not_bypass(
        &mut env,
        "t",
        &[],
        stub_image,
        "wildcards are not supported",
    )
    .await;
}

/// Row 4: a group-writable authorization file is a security refusal, not an
/// availability one.
#[tokio::test]
async fn the_override_does_not_bypass_a_group_writable_authorization_file() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(&env, VALID_MY_SERVICE_YAML);
    let path = env
        .home
        .join(crate::config::USER_CONFIG_DIR_RELATIVE)
        .join(crate::credential_yaml::CREDENTIALS_FILE_NAME);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert_the_override_does_not_bypass(
        &mut env,
        "t",
        &[],
        stub_image,
        "group- or other-writable; refusing to trust it",
    )
    .await;
}

/// Row 5: present-but-invalid is a configuration error, not an unavailable
/// source. A trailing space is rejected by `SecretValue`.
#[tokio::test]
async fn the_override_does_not_bypass_a_rejected_stored_value() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(&env, VALID_MY_SERVICE_YAML);
    assert_the_override_does_not_bypass(
        &mut env,
        "t",
        &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-trailing-space ")],
        stub_image,
        "cannot be used",
    )
    .await;
}

/// Row 6: unreadable boot-image metadata for a `sentinelEnv: false` credential
/// fails closed regardless of the flag.
///
/// The real `image_env: None` input, not a cold acquisition failure.
#[tokio::test]
async fn the_override_does_not_bypass_unreadable_image_metadata() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(
        &env,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject:\n        - domain: api.my-service.example\n          header: x-api-key\n          format: \"%s\"\n",
    );
    assert_the_override_does_not_bypass(
        &mut env,
        "t",
        &[],
        stub_without_image_env,
        "the boot image's environment could not be read",
    )
    .await;
}

/// Row 7: a tool-declared `env` key for an owned name is a hard error under both
/// policies. The value is ready so the launch reaches `assemble_guest_env`.
#[tokio::test]
async fn the_override_does_not_bypass_a_tool_env_conflict() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(
        "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\"]\nenv = { MY_SERVICE_KEY = \"x\" }\n",
    );
    write_credentials(&env, VALID_MY_SERVICE_YAML);
    assert_the_override_does_not_bypass(
        &mut env,
        "t",
        &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-value")],
        stub_image,
        "`MY_SERVICE_KEY`, which is owned by an authorized credential",
    )
    .await;
}

/// Row 8: the flag does **not** reach a built-in provider's own
/// missing-credential bail (decision D). This pins the flag's scope as a
/// contract rather than an unstated omission.
#[tokio::test]
async fn the_override_does_not_bypass_a_built_in_missing_credential() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    assert_the_override_does_not_bypass(
        &mut env,
        "claude",
        &[],
        stub_image,
        "no usable Claude credential found on the host",
    )
    .await;
}

/// The `NotAuthorized` path owns no guest variable, so it does not trip the
/// image-env check and the launch really prepares.
#[tokio::test]
async fn the_override_skips_an_unauthorized_request_and_still_boots() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL); // no credentials.yaml at all
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--allow-missing-credentials", "t"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "an unauthorized request under the override");
    let text = notice_text(&plan);
    assert!(text.contains("my-service"), "{text}");
    assert!(text.contains("--allow-missing-credentials"), "{text}");
}

/// The authorized-but-unavailable override path: it warns, withholds, and
/// prepares.
#[tokio::test]
async fn the_override_warns_and_proceeds_for_an_unavailable_required_credential() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(
        &env,
        "credentials:\n  - service: my-service\n    required: true\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject: [{domain: api.my-service.example, header: x-api-key, format: \"%s\"}]\n",
    );
    // A *different* service is ready, so `TestCredentialSource::resolve`
    // returns `Missing` for `my-service` deterministically.
    let (result, _sink) = env
        .attempt_with_env(
            &["agent-vm", "--allow-missing-credentials", "t"],
            &[("AGENT_VM_TEST_CREDENTIAL", "my-other-service=sk-x")],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(
        result,
        "a required unavailable credential under the override",
    );
    let text = notice_text(&plan);
    assert!(
        text.contains("warning: no value is stored in the system keychain for `my-service`"),
        "{text}"
    );
    assert!(
        text.contains("; continuing without it because --allow-missing-credentials was passed"),
        "the withheld credential must be a warning, not a fatal error: {text}"
    );
    assert!(
        !declared_env_names(&sandbox_config(&plan)).contains(&"MSB_AGENT_VM_MY_SERVICE_UNUSED"),
        "a withheld credential registers no substitution"
    );
}

// ---------------------------------------------------------------------------
// Replacement semantics (#162): requirement, raw forwarding, provider facets
// ---------------------------------------------------------------------------

/// D7: a replaced provider does not inherit the built-in requirement. Anthropic
/// is `required` by the `claude` tool, but the authorization is not, so the
/// launch proceeds instead of bailing.
#[tokio::test]
async fn a_replaced_provider_does_not_inherit_the_built_in_requirement() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    write_credentials(&env, YAML_ANTHROPIC);
    let (result, _sink) = env
        .attempt_with_env(
            &["agent-vm", "claude"],
            &[("AGENT_VM_TEST_CREDENTIAL", "anthropic=sk-test-replacement")],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a replaced provider");
    assert!(
        !notice_text(&plan).contains("no usable Claude credential found on the host"),
        "a replaced provider must not inherit the built-in requirement"
    );
}

/// A renamed replacement never publishes the host's raw key (#163).
#[tokio::test]
async fn a_renamed_replacement_does_not_forward_the_hosts_raw_key() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    write_credentials(
        &env,
        "credentials:\n  - service: anthropic\n    apiKey:\n      name: MY_KEY\n      sentinelEnv: true\n      inject: [{domain: api.anthropic.example, header: x-api-key, format: \"%s\"}]\n",
    );
    let canary = "sk-CANARY-163-renamed";
    let (result, sink) = env
        .attempt_with_env(
            &["agent-vm", "claude"],
            &[
                ("AGENT_VM_TEST_CREDENTIAL", "anthropic=sk-test-replacement"),
                ("ANTHROPIC_API_KEY", canary),
            ],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a renamed replacement");
    let rendered = format!("{}{}", notice_text(&plan), String::from_utf8_lossy(&sink));
    assert!(!rendered.contains(canary), "{rendered}");
    assert!(
        !env_pairs(&sandbox_config(&plan))
            .iter()
            .any(|(name, _)| *name == "ANTHROPIC_API_KEY"),
        "the built-in's variable must not be published for a renamed replacement"
    );
}

/// The asymmetric partner of the case above: when the authorization owns the
/// host's own variable name, nothing is forwarded and no notice fires.
#[tokio::test]
async fn a_same_named_replacement_does_not_warn_about_raw_forwarding() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    write_credentials(&env, YAML_ANTHROPIC);
    let (result, sink) = env
        .attempt_with_env(
            &["agent-vm", "claude"],
            &[
                ("AGENT_VM_TEST_CREDENTIAL", "anthropic=sk-test-replacement"),
                ("ANTHROPIC_API_KEY", "sk-host-canary-must-not-be-forwarded"),
            ],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a same-named replacement");
    let rendered = format!("{}{}", notice_text(&plan), String::from_utf8_lossy(&sink));
    assert!(!rendered.contains("is still forwarded"), "{rendered}");
    assert_eq!(
        env_pairs(&sandbox_config(&plan))
            .iter()
            .find(|(key, _)| *key == "ANTHROPIC_API_KEY")
            .map(|(_, value)| *value),
        Some("proxy-managed"),
        "the authorization owns the name, so its sentinel is published"
    );
}

/// **R3/S2 (#162).** The replacement shape ADR-0025's examples use: an
/// `opencode-static` authorization naming `OPENAI_API_KEY` and injecting at
/// `api.openai.com`. The guest gets the sentinel through the proxy, yet
/// agent-vm captured no OpenAI host credential, so it retires the `model` pin.
#[tokio::test]
async fn a_sentinel_opencode_replacement_publishes_the_key_but_retires_the_model_pin() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    write_credentials(
        &env,
        "credentials:\n  - service: opencode-static\n    apiKey:\n      name: OPENAI_API_KEY\n      sentinelEnv: true\n      inject: [{domain: api.openai.com, header: authorization, format: \"Bearer %s\"}]\n",
    );
    env.write_project_config(
        "[[tools]]\nname = \"oc\"\ncommand = \"/bin/echo\"\ncredentials = [\"opencode-static\"]\n",
    );
    let (result, _sink) = env
        .attempt_with_env(
            &["agent-vm", "oc"],
            &[(
                "AGENT_VM_TEST_CREDENTIAL",
                "opencode-static=sk-test-replacement",
            )],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "an opencode replacement");
    let config = sandbox_config(&plan);
    assert_eq!(
        env_pairs(&config)
            .iter()
            .find(|(key, _)| *key == "OPENAI_API_KEY")
            .map(|(_, value)| *value),
        Some("proxy-managed"),
        "the authorization owns OPENAI_API_KEY, so the sentinel is published"
    );
    let opencode = read_json(
        &plan
            .session()
            .state_dir
            .join("opencode-config/opencode.json"),
    )
    .expect("the opencode config is written");
    assert!(
        opencode.get("model").is_none(),
        "the pin is retired for a replaced provider: {opencode}"
    );
    assert_eq!(opencode["autoupdate"], serde_json::json!(false));
}

/// **D11 (#162).** A same-named `copilot` authorization still gets the
/// non-secret trust configuration, while every credential facet is suppressed.
#[tokio::test]
async fn a_replaced_copilot_still_gets_its_trust_configuration_and_no_token() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    write_credentials(
        &env,
        "credentials:\n  - service: copilot\n    apiKey:\n      name: COPILOT_TOKEN\n      sentinelEnv: true\n      inject: [{domain: api.githubcopilot.com, scheme: bearer}]\n",
    );
    let (result, _sink) = env
        .attempt_with_env(
            &["agent-vm", "copilot"],
            &[("AGENT_VM_TEST_CREDENTIAL", "copilot=sk-test-replacement")],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a replaced copilot");
    let config = sandbox_config(&plan);
    let state = plan.session().state_dir.clone();

    // -- configuration facet: written on a fresh state dir (AC2, D11) -------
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

    // -- credential facets: suppressed (AC1) --------------------------------
    assert!(
        !declared_env_names(&config).contains(&"MSB_AGENT_VM_COPILOT_UNUSED"),
        "the built-in substitution entry must not be registered"
    );
    let pairs = env_pairs(&config);
    assert!(
        !pairs.iter().any(|(key, _)| *key == "COPILOT_GITHUB_TOKEN"),
        "the built-in placeholder bearer must not be exported: {pairs:?}"
    );
    assert_eq!(
        pairs
            .iter()
            .find(|(key, _)| *key == "COPILOT_TOKEN")
            .map(|(_, value)| *value),
        Some("proxy-managed"),
        "the authorization owns COPILOT_TOKEN, so its sentinel is published"
    );
}

// ---------------------------------------------------------------------------
// The provisioning set gates every provider-owned facet (#118)
// ---------------------------------------------------------------------------

/// The #118 acceptance criterion: a `codex` guest holds no Anthropic
/// capability — no host secret, no intercept rule, no guest placeholder — while
/// the `.claude` symlink stays (furniture is not a capability).
#[tokio::test]
async fn a_codex_launch_provisions_openai_only() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(&["agent-vm", "codex"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a codex launch");
    let config = sandbox_config(&plan);
    let state = plan.session().state_dir.clone();

    assert!(
        !declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "a codex launch must not register the Anthropic secret"
    );
    assert!(
        !intercept_rule_hosts(&config).contains(&"platform.claude.com"),
        "a codex launch must not register an Anthropic intercept route"
    );
    assert!(
        !state.join("claude/.credentials.json").exists(),
        "a codex launch must not write the Claude placeholder"
    );
    assert!(
        !host_secrets(&plan).join("anthropic").exists(),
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

/// A `shell` guest gets all four, and Copilot is *working*: substitution entry,
/// placeholder config and env var all present together.
#[tokio::test]
async fn a_shell_launch_provisions_all_four_with_a_working_copilot() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a shell launch");
    let config = sandbox_config(&plan);

    let env_vars = declared_env_names(&config);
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
    assert_eq!(
        env_pairs(&config)
            .iter()
            .find(|(key, _)| *key == "COPILOT_GITHUB_TOKEN")
            .map(|(_, value)| *value),
        Some("msb-copilot-placeholder-v2")
    );
    let copilot = read_json(&plan.session().state_dir.join("copilot/config.json"))
        .expect("copilot config present");
    assert_eq!(copilot["github_token"], "msb-copilot-placeholder-v2");
}

/// Placeholder ⇒ substitution entry, for every default verb. The general form of
/// the two cases above, so a future provider cannot be added without it.
#[tokio::test]
async fn no_default_verb_provisions_a_placeholder_without_its_substitution_entry() {
    for tool in DEFAULT_TOOLS {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        starter_user_config(&env);
        let (result, _sink) = env
            .attempt(&["agent-vm", tool], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, tool);
        let config = sandbox_config(&plan);
        let state = plan.session().state_dir.clone();
        let registered = declared_env_names(&config);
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

/// A failed Copilot capture on a `shell` launch removes the stale placeholder a
/// previous `copilot` launch left behind (the exact scenario the criterion
/// names). Both launches share one state dir.
#[tokio::test]
async fn a_failed_copilot_capture_clears_the_stale_shell_placeholder() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);

    // (a) A successful copilot launch writes the placeholder config.
    let state = {
        let (first, _sink) = env
            .attempt(&["agent-vm", "copilot"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(first, "a successful copilot capture");
        let copilot = read_json(&plan.session().state_dir.join("copilot/config.json"))
            .expect("copilot config written");
        assert_eq!(copilot["github_token"], "msb-copilot-placeholder-v2");
        plan.session().state_dir.clone()
    };

    // (b) Remove the device-flow cache so the next capture fails.
    std::fs::remove_file(env.home.join(".cache/claude-vm/copilot-token.json")).unwrap();

    // (c) A shell launch provisions Copilot but cannot capture it.
    let (second, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(second, "a shell launch with a failed Copilot capture");
    let config = sandbox_config(&plan);
    assert!(
        !declared_env_names(&config).contains(&"MSB_AGENT_VM_COPILOT_UNUSED"),
        "no substitution entry was registered, so no secret may be"
    );
    assert!(
        !env_pairs(&config)
            .iter()
            .any(|(key, _)| *key == "COPILOT_GITHUB_TOKEN"),
        "an unsubstituted placeholder bearer must not be exported"
    );
    let copilot = read_json(&state.join("copilot/config.json")).unwrap();
    assert!(
        copilot.get("github_token").is_none(),
        "the stale placeholder must be cleared: {copilot}"
    );
}

/// The host's real tokens live in the `<state>.secrets` sibling, which is never
/// bind-mounted, so a non-provisioned provider is unreadable rather than merely
/// unsubstitutable. A `shell` launch captures all three, which keeps the "no
/// such mount" assertion load-bearing instead of vacuous.
#[tokio::test]
async fn host_credentials_are_never_bind_mounted_into_the_guest() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a shell launch");
    let config = sandbox_config(&plan);
    let state = plan.session().state_dir.clone();
    let secrets = host_secrets(&plan);

    for provider in ["anthropic", "openai", "copilot"] {
        assert!(
            secrets.join(provider).exists(),
            "a shell launch must capture the host {provider} token, else this test proves nothing"
        );
    }

    let mut mounted_hosts: Vec<&str> = Vec::new();
    // A bind's host side is canonicalized by the launch, so compare canonical
    // paths: on macOS the fixture root is `/private/tmp/...`.
    let secrets = secrets.canonicalize().unwrap_or(secrets);
    for mount in config["mounts"].as_array().unwrap() {
        let host = mount["host"].as_str().unwrap();
        mounted_hosts.push(host);
        assert!(
            !Path::new(host).starts_with(&secrets),
            "the host secret dir must never be bind-mounted; got {host}"
        );
    }
    // The state dir itself *is* mounted (at `/agent-vm-state`); it holds
    // placeholders only.
    let state = state.canonicalize().unwrap_or(state);
    assert!(
        mounted_hosts
            .iter()
            .any(|host| *host == state.to_string_lossy()),
        "the state dir must be a mount source: {mounted_hosts:?}"
    );
}

/// Copilot is not repo-scoped, so `--no-git` (which suppresses GitHub egress)
/// must not suppress its capture: the device-flow cache is still read and
/// `COPILOT_GITHUB_TOKEN` is still exported.
#[tokio::test]
async fn copilot_is_captured_despite_no_git() {
    for tool in ["copilot", "shell"] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        starter_user_config(&env);
        let (result, _sink) = env
            .attempt(
                &["agent-vm", "--no-git", tool],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        let plan = expect_plan(result, tool);
        let config = sandbox_config(&plan);
        assert!(
            declared_env_names(&config).contains(&"MSB_AGENT_VM_COPILOT_UNUSED"),
            "{tool} --no-git must still capture Copilot from the device-flow cache: {:?}",
            declared_env_names(&config)
        );
        assert_eq!(
            env_pairs(&config)
                .iter()
                .find(|(key, _)| *key == "COPILOT_GITHUB_TOKEN")
                .map(|(_, value)| *value),
            Some("msb-copilot-placeholder-v2"),
            "{tool} --no-git must still export COPILOT_GITHUB_TOKEN"
        );
    }
}

/// A **required** provider with no host credential fails loudly *before boot*;
/// a provider with no `missing_credential_error` degrades quietly.
#[tokio::test]
async fn a_missing_required_host_credential_bails_before_boot() {
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        starter_user_config(&env);
        let (result, sink) = env
            .attempt(&["agent-vm", "claude"], stub_image(), &mut BTreeMap::new())
            .await;
        let message = expect_refusal(result, "a required provider with no host credential");
        assert!(
            message.contains("no usable Claude credential found on the host"),
            "claude must hard-bail with the actionable message: {message}"
        );
        // The refusal happens before any credential is written.
        assert!(
            !String::from_utf8_lossy(&sink).contains("[debug] sandbox config"),
            "the bail must happen before the sandbox is built"
        );
    }

    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(&["agent-vm", "codex"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a degraded codex without its login");
    let config = sandbox_config(&plan);
    assert!(
        declared_env_names(&config).is_empty(),
        "no OpenAI credential means nothing to register"
    );
    assert!(
        !plan.session().state_dir.join("codex/auth.json").exists(),
        "a placeholder must not appear without its substitution entry"
    );
}

/// The broadest verb with **no** host credential at all: `shell` provisions all
/// four, requires none, so it prepares with an empty wire and the placeholder
/// invariant holds at its zero-boundary.
#[tokio::test]
async fn a_shell_launch_with_no_host_credentials_wires_nothing() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a shell launch with no host credentials");
    let config = sandbox_config(&plan);
    assert!(
        declared_env_names(&config).is_empty(),
        "nothing was captured, so nothing may be registered"
    );
    assert!(
        !env_pairs(&config)
            .iter()
            .any(|(key, _)| *key == "COPILOT_GITHUB_TOKEN"),
        "an unwired Copilot must not export a placeholder bearer"
    );
    let state = plan.session().state_dir.clone();
    // AC2: with *no* `credentials.yaml`, built-in behaviour is unchanged, so a
    // provisioned Copilot whose capture failed writes nothing.
    for rel in [
        "claude/.credentials.json",
        "codex/auth.json",
        "copilot/config.json",
    ] {
        assert!(!state.join(rel).exists(), "{rel} must not exist");
    }
    let secrets = host_secrets(&plan);
    for provider in ["anthropic", "openai", "copilot"] {
        assert!(
            !secrets.join(provider).exists(),
            "{provider} must not be captured"
        );
    }
}

// ---------------------------------------------------------------------------
// `pi` on a host with no agent login (#96, #360)
// ---------------------------------------------------------------------------

fn write_file(path: &Path, contents: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

/// No guest mount exposes the host-only secret directory, and the directory is
/// not hidden inside a mount either.
fn assert_secret_mount_isolation(config: &serde_json::Value, secrets_sibling: &Path) {
    let secrets_sibling = secrets_sibling.canonicalize().unwrap();
    for mount in config["mounts"].as_array().unwrap() {
        let host = Path::new(mount["host"].as_str().unwrap())
            .canonicalize()
            .unwrap();
        assert!(
            !host.starts_with(&secrets_sibling) && !secrets_sibling.starts_with(&host),
            "{} exposes the host-only secret directory",
            host.to_string_lossy()
        );
    }
}

/// **L5.** An inherited provider is provisioned but never *required*: without
/// the host Anthropic credential, a helper that reaches a hidden
/// Anthropic-requiring definition still prepares, while the same requirement on
/// the launched tool itself still bails.
#[tokio::test]
async fn an_inherited_provider_never_imposes_its_missing_login_bail() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(
        "[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\ncredentials = [\"anthropic\"]\n",
    );
    env.write_project_config(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\ncredentials = [\"anthropic\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );

    {
        let (result, _sink) = env
            .attempt(&["agent-vm", "helper"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, "an inherited provider");
        assert!(
            !declared_env_names(&sandbox_config(&plan)).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            "an uncaptured provider registers no substitution entry"
        );
    }

    // The launched tool's *own* requirement still bails.
    let (result, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "an own requirement");
    assert!(message.contains("no usable Claude credential"), "{message}");
}

/// #96: `pi` declares no `credentials`, so a host with no agent logins at all
/// must still launch it; a tool that *does* declare them still hard-bails.
#[tokio::test]
async fn pi_launches_with_no_host_credentials_while_claude_still_bails() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    {
        let (result, _sink) = env
            .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
            .await;
        expect_plan(result, "pi with no host credential");
    }
    let (result, sink) = env
        .attempt(&["agent-vm", "claude"], stub_image(), &mut BTreeMap::new())
        .await;
    let message = expect_refusal(result, "claude with no host credential");
    assert!(
        message.contains("no usable Claude credential found on the host"),
        "claude must bail with its missing-credential diagnostic: {message}"
    );
    assert!(
        !String::from_utf8_lossy(&sink).contains("[debug] sandbox config"),
        "claude must not reach the builder without its credential"
    );
}

/// **V4.** A *real* credential a guest wrote into the project's persistent
/// `~/.claude/.credentials.json` is untouched by a `pi` launch on a host with no
/// Claude login.
#[tokio::test]
async fn a_pi_launch_spares_a_guest_authored_claude_credential() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);
    let guest_credential = r#"{"claudeAiOauth":{"accessToken":"sk-ant-guest-real-canary"}}"#;
    write_file(&state.join("claude/.credentials.json"), guest_credential);

    let (result, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    expect_plan(result, "pi with no host credential");
    assert_eq!(
        std::fs::read_to_string(state.join("claude/.credentials.json")).unwrap(),
        guest_credential,
        "a guest-authored Claude credential must survive a pi launch"
    );
}

/// **V7.** When capture *succeeds*, `refresh_anthropic` **overwrites** a
/// guest-authored `~/.claude/.credentials.json` with the placeholder.
#[tokio::test]
async fn a_pi_launch_overwrites_a_guest_authored_claude_credential_with_the_placeholder() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let state = state_dir(&env);
    let guest_credential = r#"{"claudeAiOauth":{"accessToken":"sk-ant-guest-real-canary"}}"#;
    write_file(&state.join("claude/.credentials.json"), guest_credential);

    let (result, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    expect_plan(result, "pi with a host Claude credential");
    let after = std::fs::read_to_string(state.join("claude/.credentials.json")).unwrap();
    assert!(
        after.contains("msb-anthropic-placeholder-a-v2"),
        "a pi launch must overwrite a guest-authored credential with the proxy placeholder: {after}"
    );
    assert!(
        !after.contains("sk-ant-guest-real-canary"),
        "the guest-authored credential must be gone after capture: {after}"
    );
}

/// **V5.** The stale-placeholder ordering: a `shell`-written Anthropic
/// placeholder is not deleted by the next launch that re-wires Anthropic.
#[tokio::test]
async fn a_shell_placeholder_survives_the_next_pi_launch() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);

    let (state, placeholder) = {
        let (first, _sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(first, "the shell launch");
        let state = plan.session().state_dir.clone();
        let placeholder = std::fs::read(state.join("claude/.credentials.json"))
            .expect("the shell launch writes the Anthropic placeholder");
        assert!(
            String::from_utf8_lossy(&placeholder).contains("msb-anthropic-placeholder"),
            "expected the proxy placeholder, got: {placeholder:?}"
        );
        (state, placeholder)
    };

    let (result, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    expect_plan(result, "pi after a shell launch");
    assert_eq!(
        std::fs::read(state.join("claude/.credentials.json"))
            .expect("a pi launch must not delete the placeholder it re-wires"),
        placeholder,
        "a pi launch must leave the shell-written placeholder in place"
    );
}

/// **V6.** `write_bypass_configs` follows the **provisioning set**, not capture,
/// so a `pi` launch writes the Anthropic onboarding/permission bypass files even
/// on a host with no Claude login. They hold no credential bytes.
#[tokio::test]
async fn a_pi_launch_writes_the_anthropic_bypass_configs_without_a_host_credential() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "pi without a host login");
    let state = plan.session().state_dir.clone();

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

/// T4 (#360): naming `codex` from `pi` follows ADR-0017 alternative 2, so
/// `openai` is provisioned but never required. A host with no Codex login must
/// still get a `pi` launch, with no secret, no refresh route and no guest
/// placeholder.
#[tokio::test]
async fn pi_without_a_host_codex_login_launches_and_wires_no_openai() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "pi with no host Codex login");
    let config = sandbox_config(&plan);
    let state = plan.session().state_dir.clone();

    assert!(
        !declared_env_names(&config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
        "a failed capture must register no OpenAI secret"
    );
    assert!(
        !intercept_rule_hosts(&config).contains(&"auth.openai.com"),
        "a failed capture must register no OpenAI refresh route"
    );
    assert!(
        !state.join("codex/auth.json").exists(),
        "a failed capture must write no guest Codex placeholder"
    );
}

/// T5 (#360). A successful capture **overwrites** a guest-authored
/// `codex/auth.json` with the placeholder.
#[tokio::test]
async fn a_pi_launch_overwrites_a_guest_authored_codex_credential_with_the_placeholder() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let state = state_dir(&env);
    let guest_credential = r#"{"tokens":{"access_token":"guest-codex-real-canary","refresh_token":"guest-codex-real-refresh-canary","account_id":"11111111-1111-1111-1111-111111111111"}}"#;
    write_file(&state.join("codex/auth.json"), guest_credential);

    let (result, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    expect_plan(result, "pi with a host Codex login");
    let after = std::fs::read_to_string(state.join("codex/auth.json")).unwrap();
    assert!(
        after.contains("msb-openai-placeholder-a-v2"),
        "a pi launch must overwrite a guest-authored Codex credential: {after}"
    );
    assert!(
        !after.contains("guest-codex-real-canary")
            && !after.contains("guest-codex-real-refresh-canary"),
        "the guest-authored tokens must be gone after capture: {after}"
    );
}

/// T6 (#360). The converse of T5: when capture fails, the stale-placeholder
/// clearer must leave a guest-authored `codex/auth.json` byte-identical.
#[tokio::test]
async fn a_pi_launch_with_no_host_codex_login_spares_a_guest_authored_codex_credential() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);
    let guest_credential = r#"{"tokens":{"access_token":"guest-codex-real-spared-canary","refresh_token":"guest-codex-real-spared-refresh","account_id":"33333333-3333-3333-3333-333333333333"}}"#;
    write_file(&state.join("codex/auth.json"), guest_credential);

    let (result, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    expect_plan(result, "pi with no host Codex login");
    assert_eq!(
        std::fs::read_to_string(state.join("codex/auth.json")).unwrap(),
        guest_credential,
        "a guest-authored Codex credential must survive a pi launch that captured nothing"
    );
}

/// T7 (#360). `pi` re-wires OpenAI, so the placeholder a `codex` launch wrote is
/// kept rather than deleted as unwired.
#[tokio::test]
async fn a_codex_placeholder_survives_the_next_pi_launch() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);

    let (state, placeholder) = {
        let (first, _sink) = env
            .attempt(&["agent-vm", "codex"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(first, "the codex launch");
        let state = plan.session().state_dir.clone();
        let placeholder = std::fs::read(state.join("codex/auth.json"))
            .expect("the codex launch writes the Codex placeholder");
        assert!(
            String::from_utf8_lossy(&placeholder).contains("msb-openai-placeholder-a-v2"),
            "expected the proxy placeholder, got: {placeholder:?}"
        );
        (state, placeholder)
    };

    let (result, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    expect_plan(result, "pi after a codex launch");
    assert_eq!(
        std::fs::read(state.join("codex/auth.json"))
            .expect("a pi launch must not delete the placeholder it re-wires"),
        placeholder,
        "a pi launch must leave the codex-written placeholder in place"
    );
}

/// T8 (#360). Three distinct canaries in the host Codex login must not appear in
/// anything the guest can read, with three positive controls so the scan cannot
/// pass vacuously.
#[tokio::test]
async fn a_pi_launch_discloses_no_host_openai_token_bytes() {
    const ACCESS: &str = "canary-360-access-do-not-leak";
    const REFRESH: &str = "canary-360-refresh-do-not-leak";
    const ID_TOKEN: &str = "canary-360-id-token-do-not-leak";
    const ACCOUNT: &str = "22222222-2222-2222-2222-222222222222";

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let host_path = env.home.join(".codex/auth.json");
    write_file(
        &host_path,
        &format!(
            r#"{{"tokens":{{"access_token":"{ACCESS}","refresh_token":"{REFRESH}","id_token":"{ID_TOKEN}","account_id":"{ACCOUNT}"}}}}"#
        ),
    );

    let (result, sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "pi with a canaried host login");
    let config = sandbox_config(&plan);
    let state = plan.session().state_dir.clone();
    let secrets_sibling = host_secrets(&plan);

    // -- positive controls: capture was exercised ---------------------------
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

    // -- (a) every regular file the guest can read under $STATE -------------
    let mut scanned = 0usize;
    for (path, bytes) in state_regular_files(&state) {
        scanned += 1;
        let text = String::from_utf8_lossy(&bytes);
        for canary in [ACCESS, REFRESH, ID_TOKEN] {
            assert!(
                !text.contains(canary),
                "{} leaks {canary}",
                path.to_string_lossy()
            );
        }
    }
    assert!(
        scanned > 0,
        "the leak scan must have read guest-visible files"
    );

    // -- (b) the assembled guest environment --------------------------------
    for (key, value) in env_pairs(&config) {
        for canary in [ACCESS, REFRESH, ID_TOKEN] {
            assert!(
                !key.contains(canary) && !value.contains(canary),
                "{key} leaks {canary}"
            );
        }
    }

    // -- (c) the launch's own output ----------------------------------------
    let output = String::from_utf8_lossy(&sink).into_owned();
    for canary in [ACCESS, REFRESH, ID_TOKEN] {
        assert!(!output.contains(canary), "the launch output leaks {canary}");
    }

    // -- no guest mount exposes the host-only secret directory --------------
    assert_secret_mount_isolation(&config, &secrets_sibling);
}

/// The isolation helper's own controls, so the leaf above cannot pass because
/// the check is vacuous.
#[test]
fn secrets_mount_isolation_rejects_overlaps() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    let secrets = root.join("state/project.secrets");
    write_file(&secrets.join("openai"), "test-only-token");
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

// ---------------------------------------------------------------------------
// `source: env` (#163, #202) and the pi-home upgrades (#96)
// ---------------------------------------------------------------------------

const IMAGE_METADATA_REFUSAL: &str = "the boot image's environment could not be read, so agent-vm cannot verify that a `sentinelEnv: false` variable is unset in the guest";
/// The env-source fixture: a tool that requests `my-service`, whose value must
/// come from the caller's map (never the process environment).
fn env_harness(required: bool, sentinel: bool) -> TestEnv {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(&env, &env_yaml(required, sentinel));
    env
}

/// A `source: env` value is registered, published as the proxy sentinel, and
/// reaches no guest-visible file or the launch's own output.
///
/// The child-environment and capability-probe legs stay process-only.
#[tokio::test]
async fn an_env_sourced_credential_is_registered_and_its_value_reaches_no_guest_file_output_or_child()
 {
    let mut env = env_harness(false, true);
    let canary = "sk-CANARY-163-s1";
    let mut values = BTreeMap::new();
    values.insert("MY_SERVICE_KEY".to_string(), canary.into());

    let (result, sink) = env
        .attempt(&["agent-vm", "t"], stub_image(), &mut values)
        .await;
    let plan = expect_plan(result, "an env-sourced credential");
    let config = sandbox_config(&plan);
    let def = &config["network"]["secrets"]["header_credentials"][0];
    assert_eq!(def["reference"], "my-service");
    assert_eq!(def["origin"]["host"], "api.my-service.example");
    assert_eq!(def["header"], "authorization");
    assert!(env_pairs(&config).contains(&("MY_SERVICE_KEY", "proxy-managed")));

    let rendered = String::from_utf8_lossy(&sink).into_owned();
    assert!(!rendered.contains(canary), "{rendered}");
    assert_no_file_contains(&env.state, canary);
    assert_no_file_contains(&host_secrets(&plan), canary);
}

/// An env source with `sentinelEnv: false` fails closed on unreadable image
/// metadata, and neither policy spelling echoes the value.
#[tokio::test]
async fn an_env_source_with_sentinel_false_fails_closed_on_unreadable_image_metadata_without_echo()
{
    let mut env = env_harness(false, false);
    let canary = "sk-CANARY-163-s2";
    let mut values = BTreeMap::new();
    values.insert("MY_SERVICE_KEY".to_string(), canary.into());

    let (result, sink) = env
        .attempt(&["agent-vm", "t"], stub_without_image_env(), &mut values)
        .await;
    let message = expect_refusal(result, "unreadable image metadata");
    let rendered = format!("{message}{}", String::from_utf8_lossy(&sink));
    assert!(rendered.contains(IMAGE_METADATA_REFUSAL), "{rendered}");
    assert!(
        rendered.contains("Alternatively declare") && rendered.contains("`sentinelEnv: true`"),
        "the alternative must be offered: {rendered}"
    );
    assert!(!rendered.contains(canary), "{rendered}");
}

/// The unset-stage table, driven from the caller's map: optional or rescued
/// warns and prepares; required without the override stops before the image
/// stage with the environment reason.
async fn assert_unset_stage(required: bool, extra: &[&'static str], rescued: bool) {
    let mut env = env_harness(required, true);
    let mut argv = vec!["agent-vm"];
    argv.extend_from_slice(extra);
    argv.push("t");
    // The keychain seam says a value exists for this service: an env source must
    // not fall back to it.
    let (result, sink) = env
        .attempt_with_env(
            &argv,
            &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-CANARY-163-s3")],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let rendered = match result {
        Ok(plan) => format!("{}{}", notice_text(&plan), String::from_utf8_lossy(&sink)),
        Err(error) => format!("{}{}", message(&error), String::from_utf8_lossy(&sink)),
    };
    assert!(!rendered.contains("sk-CANARY-163-s3"), "{rendered}");

    if !required || rescued {
        let suffix = if rescued {
            "; continuing without it because --allow-missing-credentials was passed"
        } else {
            "; continuing without it"
        };
        assert!(
            rendered.contains(&format!("warning: {ENV_UNSET_REASON}{suffix}")),
            "{rendered}"
        );
    } else {
        assert!(rendered.contains(ENV_UNSET_REASON), "{rendered}");
        assert!(
            !rendered.contains(&format!("warning: {ENV_UNSET_REASON}")),
            "{rendered}"
        );
        assert!(!rendered.contains(IMAGE_METADATA_REFUSAL), "{rendered}");
    }
}

#[tokio::test]
async fn an_unset_optional_env_source_warns_and_proceeds_to_the_image_metadata_guard() {
    assert_unset_stage(false, &[], false).await;
}

#[tokio::test]
async fn an_unset_required_env_source_fails_before_the_image_stage() {
    assert_unset_stage(true, &[], false).await;
}

#[tokio::test]
async fn an_unset_required_env_source_with_the_override_warns_and_proceeds_to_the_image_metadata_guard()
 {
    assert_unset_stage(true, &["--allow-missing-credentials"], true).await;
}

/// An empty selected variable is a *selected* value: unset, warned about, and
/// the launch prepares; a malformed one is refused under both policies and the
/// value is never echoed.
#[tokio::test]
async fn an_empty_env_value_is_unset_but_a_malformed_one_is_refused() {
    {
        let mut env = env_harness(false, true);
        let mut values = BTreeMap::new();
        values.insert("MY_SERVICE_KEY".to_string(), "".into());
        let (result, sink) = env
            .attempt(&["agent-vm", "t"], stub_image(), &mut values)
            .await;
        let plan = expect_plan(result, "an empty env value");
        let rendered = format!("{}{}", notice_text(&plan), String::from_utf8_lossy(&sink));
        assert!(rendered.contains(ENV_UNSET_REASON), "{rendered}");
    }

    for extra in [&[][..], &["--allow-missing-credentials"][..]] {
        let mut env = env_harness(false, true);
        let mut argv = vec!["agent-vm"];
        argv.extend_from_slice(extra);
        argv.push("t");
        let mut values = BTreeMap::new();
        values.insert("MY_SERVICE_KEY".to_string(), " sk-CANARY-163-s4".into());
        let (result, sink) = env.attempt(&argv, stub_image(), &mut values).await;
        let message = expect_refusal(result, "a malformed env value");
        let rendered = format!("{message}{}", String::from_utf8_lossy(&sink));
        assert!(rendered.contains("MY_SERVICE_KEY"), "{rendered}");
        assert!(rendered.contains("leading or trailing space"), "{rendered}");
        assert!(!rendered.contains("sk-CANARY-163-s4"), "{rendered}");
        assert!(!rendered.contains(IMAGE_METADATA_REFUSAL), "{rendered}");
    }
}

/// An unset env source does not fall back to the keychain's stored value, and a
/// keychain-sourced sibling still reports its own reason.
#[tokio::test]
async fn an_unset_env_source_does_not_fall_back_to_a_stored_value() {
    let mut env = env_harness(false, true);
    env.write_user_config(
        "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\", \"other-service\"]\n",
    );
    write_credentials(
        &env,
        &(env_yaml(false, true)
            + "  - service: other-service\n    apiKey:\n      name: OTHER_SERVICE_KEY\n      inject: [{domain: api.other.example, scheme: bearer}]\n"),
    );
    let (result, sink) = env
        .attempt_with_env(
            &["agent-vm", "t"],
            &[(
                "AGENT_VM_TEST_CREDENTIAL",
                "my-service=sk-CANARY-163-keychain",
            )],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "an unset env source");
    let rendered = format!("{}{}", notice_text(&plan), String::from_utf8_lossy(&sink));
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
    assert!(!rendered.contains("sk-CANARY-163-keychain"), "{rendered}");
}

/// The host's own API-key variables are never forwarded into the guest.
#[tokio::test]
async fn host_api_key_variables_are_never_forwarded() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (result, sink) = env
        .attempt_with_env(
            &["agent-vm", "claude"],
            &[
                ("ANTHROPIC_API_KEY", "sk-CANARY-163-anthropic"),
                ("OPENAI_API_KEY", "sk-CANARY-163-openai"),
            ],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a launch with host API keys");
    let rendered = format!("{}{}", notice_text(&plan), String::from_utf8_lossy(&sink));
    assert!(!rendered.contains("sk-CANARY-163-"), "{rendered}");
    let config = sandbox_config(&plan);
    assert!(
        !env_pairs(&config)
            .iter()
            .any(|(name, _)| ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"].contains(name)),
        "a host API-key variable reached the guest"
    );
    assert!(declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"));
}

/// The override does not rescue an unknown `source`.
#[tokio::test]
async fn the_override_does_not_bypass_an_unknown_source() {
    let mut env = env_harness(false, true);
    write_credentials(
        &env,
        &env_yaml(false, true).replace("source: env", "source: vault"),
    );
    assert_the_override_does_not_bypass(
        &mut env,
        "t",
        &[],
        stub_image,
        "`source` must be `keychain`",
    )
    .await;
}

// ---------------------------------------------------------------------------
// Guest-planted HOME and the pi-home upgrade (#96)
// ---------------------------------------------------------------------------

/// Q1: a previous guest can leave `<state>/home` as a symlink to the host HOME.
/// A root-mode launch (where the HOME bind is absent from the mount preflight)
/// must refuse at the migration instead of renaming the host's real `~/.pi`.
#[tokio::test]
async fn root_launch_refuses_a_guest_planted_home_symlink() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);

    let state = {
        let (probe, _sink) = env
            .attempt(
                &["agent-vm", "--root", "pi"],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        let plan = expect_plan(probe, "the root probe launch");
        plan.session().state_dir.clone()
    };

    // Root mode ensures the eager `<state>/home` as an empty directory. Remove
    // it so the guest-planted symlink occupies that exact path.
    std::fs::remove_dir(state.join("home")).unwrap();

    // The fake host HOME a previous guest pointed `<state>/home` at.
    let fake_host = tempfile::tempdir_in("/tmp").unwrap();
    let fake_host = fake_host.path().canonicalize().unwrap();
    write_file(&fake_host.join(".pi/agent/auth.json"), "HOST-AUTH-SENTINEL");
    write_file(
        &fake_host.join(".pi/agent/models.json"),
        "HOST-MODELS-SENTINEL",
    );
    std::os::unix::fs::symlink(&fake_host, state.join("home")).unwrap();

    let (attacked, sink) = env
        .attempt(
            &["agent-vm", "--root", "pi"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let message = expect_refusal(attacked, "a guest-planted HOME symlink");
    let rendered = format!("{message}{}", String::from_utf8_lossy(&sink));
    assert!(
        rendered.contains(&state.join("home").to_string_lossy().to_string()),
        "the refusal must name the redirected ancestor: {rendered}"
    );

    // The host home is unchanged and still in place.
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
    // No sentinel entered guest state.
    assert!(!state.join("pi/agent/auth.json").exists());
    assert!(!state.join("pi/agent/models.json").exists());
}

/// Root-first upgrade rehearsal: a pre-#96 real `<state>/home/.pi` is moved by a
/// `--root` launch, and a later non-root launch materializes the compiled link
/// over the same bytes.
#[tokio::test]
async fn root_first_upgrade_moves_the_legacy_pi_home() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);

    let state = {
        let (probe, _sink) = env
            .attempt(
                &["agent-vm", "--root", "pi"],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        let plan = expect_plan(probe, "the root probe launch");
        plan.session().state_dir.clone()
    };

    // A pre-#96 non-root guest left a real `.pi` directory in the persistent
    // guest HOME.
    let legacy = state.join("home/.pi/agent");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(legacy.join("auth.json"), b"pre-96-sentinel").unwrap();

    {
        let (root_out, _sink) = env
            .attempt(
                &["agent-vm", "--root", "pi"],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        let plan = expect_plan(root_out, "the root launch");
        assert_eq!(
            std::fs::read(state.join("pi/agent/auth.json")).unwrap(),
            b"pre-96-sentinel"
        );
        assert!(!state.join("home/.pi").exists());
        assert!(
            normalized_config(&env, &plan)
                .to_string()
                .contains("/agent-vm-state/pi"),
            "the root launch must bake /root/.pi -> /agent-vm-state/pi"
        );
    }

    // An independent, later non-root launch migrates nothing new and materializes
    // the compiled link over the same bytes.
    let (nonroot, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    expect_plan(nonroot, "the non-root launch");
    assert_eq!(
        std::fs::read_link(state.join("home/.pi")).unwrap(),
        PathBuf::from("/agent-vm-state/pi")
    );
    assert_eq!(
        std::fs::read(state.join("pi/agent/auth.json")).unwrap(),
        b"pre-96-sentinel"
    );
}

/// Non-root-first upgrade rehearsal: a real non-root launch is the first
/// migrator, so the migration must run before `<state>/home/.pi` provisioning
/// (which would otherwise abort on the real directory `force_symlink` refuses).
#[tokio::test]
async fn nonroot_first_upgrade_moves_the_legacy_pi_home() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);

    let state = {
        let (probe, _sink) = env
            .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(probe, "the first non-root launch");
        let state = plan.session().state_dir.clone();
        assert_eq!(
            std::fs::read_link(state.join("home/.pi")).unwrap(),
            PathBuf::from("/agent-vm-state/pi")
        );
        state
    };

    // Rewind to the pre-#96 shape: a real `<state>/home/.pi` directory holding
    // the bytes a previous guest left behind.
    std::fs::remove_file(state.join("home/.pi")).unwrap();
    let legacy = state.join("home/.pi/agent");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(legacy.join("auth.json"), b"nonroot-pre-96").unwrap();

    let (migrated, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    expect_plan(migrated, "the migrating non-root launch");
    assert_eq!(
        std::fs::read_link(state.join("home/.pi")).unwrap(),
        PathBuf::from("/agent-vm-state/pi")
    );
    assert_eq!(
        std::fs::read(state.join("pi/agent/auth.json")).unwrap(),
        b"nonroot-pre-96"
    );
}

// ---------------------------------------------------------------------------
// `source: secretspec` (#202) through the fixture endpoint
// ---------------------------------------------------------------------------

/// The authorization file for one SecretSpec-sourced service, transcribed from
/// the integration fixture's own generator.
fn secretspec_yaml(
    service: &str,
    env_name: &str,
    executable: &Path,
    manifest: &Path,
    extra: &[&str],
) -> String {
    let mut table = String::new();
    for line in extra {
        table.push_str(&format!("      {line}\n"));
    }
    format!(
        "credentials:\n  - service: {service}\n    source: secretspec\n    apiKey:\n      \
         name: {env_name}\n      sentinelEnv: true\n      inject: [{{domain: \
         api.{service}.example, scheme: bearer}}]\n    secretspec:\n      executable: \
         {executable}\n      manifest: {manifest}\n      profile: default\n{table}",
        executable = executable.to_string_lossy(),
        manifest = manifest.to_string_lossy(),
    )
}

/// SecretSpec 0.21's schema for one env-provider secret.
fn secretspec_manifest(secret: &str) -> String {
    format!(
        "[project]\nname = \"agent-vm-test\"\nrevision = \"1.0\"\n\n[profiles.default]\n\
         {secret} = {{ description = \"agent-vm test secret\", providers = [\"env\"], required = \
         false }}\n"
    )
}

/// A `source: secretspec` credential registered through the real plan while its
/// value is served by the in-process fake endpoint: the header entry and the
/// proxy sentinel are asserted, and the value reaches no file or output.
///
/// The child-environment and transcript legs stay in `tests/launch_boundaries.rs`.
#[tokio::test]
async fn a_secretspec_sourced_credential_is_registered_and_its_value_reaches_no_guest_file_output_or_child()
 {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    let manifest = env.project.path().join("secretspec.toml");
    write_file(&manifest, &secretspec_manifest("MY_SERVICE_KEY"));
    // A controlled executable: the installed starter never spawns it, but the
    // path is absolute and runnable, so nothing about the fixture is fake by
    // accident.
    let executable = env.home.join("fake-secretspec");
    write_file(&executable, "#!/bin/sh\nexit 93\n");
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o755)).unwrap();
    write_credentials(
        &env,
        &secretspec_yaml("my-service", "MY_SERVICE_KEY", &executable, &manifest, &[]),
    );

    let canary = "sk-CANARY-202-e1";
    let guard = crate::credential_secretspec::with_launch_scenario_for_test(serde_json::json!({
        "secrets": {"MY_SERVICE_KEY": {"value": canary}}
    }));
    let (result, sink) = env
        .attempt(
            &["agent-vm", "--root", "t"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a SecretSpec-sourced credential");
    assert!(
        guard.consumed(),
        "the plan never read the installed SecretSpec scenario"
    );

    let config = sandbox_config(&plan);
    let def = &config["network"]["secrets"]["header_credentials"][0];
    assert_eq!(def["reference"], "my-service");
    assert_eq!(def["origin"]["host"], "api.my-service.example");
    assert_eq!(def["header"], "authorization");
    assert!(env_pairs(&config).contains(&("MY_SERVICE_KEY", "proxy-managed")));

    let rendered = format!("{}{}", notice_text(&plan), String::from_utf8_lossy(&sink));
    assert!(
        !rendered.contains(canary),
        "a value reached agent-vm's own output"
    );
    assert_no_file_contains(&env.state, canary);
    assert_no_file_contains(&host_secrets(&plan), canary);
}

/// A duplicated `source` or `profile` key is not valid YAML for the schema and
/// refuses under both availability policies, before any transport is built.
#[tokio::test]
async fn a_duplicate_source_or_secretspec_key_is_refused_by_the_black_box() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    let manifest = env.project.path().join("secretspec.toml");
    write_file(&manifest, &secretspec_manifest("MY_SERVICE_KEY"));
    let executable = env.home.join("unused-secretspec");
    let base = secretspec_yaml("my-service", "MY_SERVICE_KEY", &executable, &manifest, &[]);
    let duplicates = [
        base.replace(
            "    source: secretspec\n",
            "    source: secretspec\n    source: env\n",
        ),
        base.replace(
            "      profile: default\n",
            "      profile: default\n      profile: other\n",
        ),
    ];
    for body in duplicates {
        write_credentials(&env, &body);
        for extra in [&[][..], &["--allow-missing-credentials"][..]] {
            let mut argv = vec!["agent-vm"];
            argv.extend_from_slice(extra);
            argv.push("t");
            let (result, sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
            let message = expect_refusal(result, &format!("flag={extra:?}"));
            let rendered = format!("{message}{}", String::from_utf8_lossy(&sink));
            assert!(
                rendered.contains("not valid YAML for this schema"),
                "{rendered}"
            );
        }
    }
}
