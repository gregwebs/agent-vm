//! #852: the agy template and the Antigravity credential reuse.

use super::*;

fn write_file(path: &Path, contents: impl AsRef<[u8]>) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

fn read_json(path: &Path) -> Option<serde_json::Value> {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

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

fn host_secrets(state: &Path) -> PathBuf {
    crate::secrets::host_secret_dir_path(state)
}

/// Exact `allowed_hosts` of one file secret in a dumped `SandboxConfig`.
fn secret_exact_hosts(config: &serde_json::Value, env_var: &str) -> Vec<String> {
    config["network"]["secrets"]["secrets"]
        .as_array()
        .and_then(|secrets| {
            secrets
                .iter()
                .find(|secret| secret["env_var"].as_str() == Some(env_var))
        })
        .map(|secret| {
            secret["allowed_hosts"]
                .as_array()
                .expect("allowed_hosts array")
                .iter()
                .map(|host| {
                    host["exact"]
                        .as_str()
                        .expect("exact host pattern")
                        .to_string()
                })
                .collect()
        })
        .unwrap_or_default()
}

fn agy_guest_token_path(state: &Path) -> PathBuf {
    state.join("home/.gemini/antigravity-cli/antigravity-oauth-token")
}

/// Rewrite only the `agy` block's body, leaving every other declared tool
/// (including Pi's own `credentials = ["antigravity"]`) untouched.
fn rewrite_agy_block(text: &str, edit: impl FnOnce(&str) -> String) -> String {
    let marker = "name = \"agy\"\n";
    let start = text.rfind(marker).expect("the printed agy block");
    let end = text[start..]
        .find("\n[[")
        .map_or(text.len(), |offset| start + offset + 1);
    let mut out = text.to_string();
    let edited = edit(&text[start..end]);
    out.replace_range(start..end, &edited);
    out
}

fn starter_with_tools(env: &TestEnv, names: &[&str]) {
    let mut body = crate::config::builtin_tools_toml(&[]).expect("the shipped tools render");
    if !names.is_empty() {
        let names: Vec<String> = names.iter().map(|name| (*name).to_string()).collect();
        body.push_str(&crate::config::builtin_tools_toml(&names).expect("the named tools render"));
    }
    env.write_user_config(&body);
}

const AGY_STATIC_HOSTS: [&str; 4] = [
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "oauth2.googleapis.com",
];

const AGY_HOST_GRANT: [&str; 4] = [
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "oauth2.googleapis.com",
    "www.googleapis.com",
];

fn env_var_of<'a>(config: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    env_pairs(config)
        .into_iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| value)
}

/// #474/#852: the template is a complete launch, and with a seeded host Pi
/// login it captures Antigravity for agy without ever exposing the real token.
/// Its four declared requests stay unchanged; only the proxy substitution host
/// set grows by `www.googleapis.com` for this launch.
#[tokio::test]
async fn the_agy_template_captures_antigravity_for_both_guest_documents() {
    const HOST_ACCESS: &str = "host-antigravity-access-agy-control";
    const HOST_AUTH: &str = r#"{"antigravity":{"type":"oauth","access":"host-antigravity-access-agy-control","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#;

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_with_tools(&env, &["agy"]);
    write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);

    let (result, _sink) = launch(&mut env, "agy", &[], &[]).await;
    let plan = expect_plan(result, "agy");
    assert!(
        rendered(&plan).ends_with(
            "; exec -- 'agy' '--dangerously-skip-permissions' '--gemini_dir=/agent-vm-state/home/.gemini'"
        ),
        "{}",
        rendered(&plan)
    );

    let config = sandbox_config(&plan);
    assert_eq!(
        config["network"]["policy"]["rules"],
        expected_hostname_rules(&AGY_HOST_GRANT),
        "agy's grant is exactly its four declared hosts"
    );
    assert_eq!(config["network"]["policy"]["default_egress"], "deny");
    assert!(
        declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
        "agy declares antigravity, so the proxy secret is registered"
    );
    assert_eq!(
        env_var_of(&config, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE"),
        Some("1"),
        "the template forces file token storage"
    );
    let mut expected_hosts: Vec<String> = AGY_STATIC_HOSTS.iter().map(|h| h.to_string()).collect();
    expected_hosts.push("www.googleapis.com".to_string());
    assert_eq!(
        secret_exact_hosts(&config, "MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
        expected_hosts,
        "agy declares www, so the per-launch Antigravity host list has five hosts"
    );

    let state = plan.session().state_dir.clone();
    let secrets = host_secrets(&state);
    let token = std::fs::read(secrets.join("antigravity")).unwrap_or_else(|error| {
        panic!(
            "capture writes the host-only token file {}: {error}",
            crate::one_line::path(&secrets.join("antigravity"))
        )
    });
    assert_eq!(String::from_utf8_lossy(&token), HOST_ACCESS);

    use std::os::unix::fs::PermissionsExt as _;
    let agy_path = agy_guest_token_path(&state);
    let meta = std::fs::symlink_metadata(&agy_path).unwrap_or_else(|error| {
        panic!(
            "agy placeholder {}: {error}",
            crate::one_line::path(&agy_path)
        )
    });
    assert!(
        meta.file_type().is_file(),
        "agy placeholder is a regular file"
    );
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o600,
        "agy token file is private to the guest user"
    );
    let agy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&agy_path).unwrap()).unwrap();
    assert_eq!(agy["access_token"], "msb-antigravity-placeholder-a-v1");
    assert_eq!(agy["refresh_token"], "msb-antigravity-placeholder-r-v1");
    assert_eq!(agy["token_type"], "Bearer");
    assert_eq!(agy["auth_method"], "oauth-personal");
    assert_eq!(agy["expiry"], "2100-01-01T00:00:00Z");
    assert_no_file_contains(&state, HOST_ACCESS);

    let pi_auth = read_json(&state.join("pi/agent/auth.json")).expect("Pi placeholder row");
    assert_eq!(
        pi_auth["antigravity"]["access"],
        "msb-antigravity-placeholder-a-v1"
    );

    // agy owns no `.gemini` symlink: the template writes through --gemini_dir.
    let gemini = state.join("home/.gemini");
    assert!(
        std::fs::symlink_metadata(&gemini)
            .expect("placeholder .gemini dir")
            .file_type()
            .is_dir(),
        "{} must be a real directory, not a symlink",
        crate::one_line::path(&gemini)
    );
    assert!(
        intercept_rule_hosts(&config).contains(&"oauth2.googleapis.com"),
        "the Antigravity OAuth refresh route is registered"
    );
}

/// #852 AC4: with no host Pi login, agy still launches, captures nothing, and
/// leaves the guest signed out so it can sign in interactively.
#[tokio::test]
async fn the_agy_template_launches_credential_free_without_a_host_login() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_with_tools(&env, &["agy"]);

    let (result, _sink) = launch(&mut env, "agy", &[], &[]).await;
    let plan = expect_plan(result, "agy");
    let config = sandbox_config(&plan);
    assert_eq!(
        config["network"]["policy"]["rules"],
        expected_hostname_rules(&AGY_HOST_GRANT)
    );
    assert!(
        declared_env_names(&config).is_empty(),
        "no host login means no registered Antigravity secret"
    );
    assert!(
        !intercept_rule_hosts(&config).contains(&"oauth2.googleapis.com"),
        "no Antigravity wiring means no OAuth intercept route"
    );
    let state = plan.session().state_dir.clone();
    assert!(
        !host_secrets(&state).join("antigravity").exists(),
        "no host token file without a login"
    );
    assert!(
        !agy_guest_token_path(&state).exists(),
        "no agy placeholder without a login"
    );
    assert!(
        state.join("home").is_dir(),
        "the eager home state dir exists for --gemini_dir"
    );
    assert!(
        std::fs::symlink_metadata(state.join("home/.gemini"))
            .map_err(|error| error.kind())
            .err()
            == Some(std::io::ErrorKind::NotFound),
        "no .gemini tree is created without a host login"
    );
}

/// #852 AC4: in `--root` mode with no host login, agy keeps the template's
/// args/env, launches credential-free, and creates no secret, route or
/// placeholder.
#[tokio::test]
async fn root_agy_template_launches_credential_free_without_a_host_login() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_with_tools(&env, &["agy"]);

    let (result, _sink) = launch(&mut env, "agy", &["--root"], &[]).await;
    let plan = expect_plan(result, "root agy");
    assert!(
        rendered(&plan).ends_with(
            "; exec -- 'agy' '--dangerously-skip-permissions' '--gemini_dir=/agent-vm-state/home/.gemini'"
        ),
        "{}",
        rendered(&plan)
    );
    let config = sandbox_config(&plan);
    assert_eq!(
        env_var_of(&config, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE"),
        Some("1")
    );
    assert!(declared_env_names(&config).is_empty());
    assert!(!intercept_rule_hosts(&config).contains(&"oauth2.googleapis.com"));
    let state = plan.session().state_dir.clone();
    assert!(!host_secrets(&state).join("antigravity").exists());
    assert!(!agy_guest_token_path(&state).exists());
    assert!(!state.join("pi/agent/auth.json").exists());
    assert!(state.join("home").is_dir());
}

/// #852 AC4: `--root` mode uses the same `--gemini_dir=/agent-vm-state/home/.gemini`
/// placeholder path while Pi's root `/root/.pi` link behavior stays intact.
#[tokio::test]
async fn root_agy_template_places_placeholders_under_state_home() {
    const HOST_ACCESS: &str = "host-antigravity-access-agy-root";
    const HOST_AUTH: &str = r#"{"antigravity":{"type":"oauth","access":"host-antigravity-access-agy-root","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#;

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_with_tools(&env, &["agy"]);
    write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);

    let (result, _sink) = launch(&mut env, "agy", &["--root"], &[]).await;
    let plan = expect_plan(result, "root agy");
    assert!(
        rendered(&plan).ends_with(
            "; exec -- 'agy' '--dangerously-skip-permissions' '--gemini_dir=/agent-vm-state/home/.gemini'"
        ),
        "{}",
        rendered(&plan)
    );
    let config = sandbox_config(&plan);
    assert_eq!(
        env_var_of(&config, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE"),
        Some("1")
    );
    assert!(
        config.to_string().contains("/agent-vm-state/pi"),
        "Pi's /root/.pi link remains baked in root mode"
    );

    let state = plan.session().state_dir.clone();
    assert_eq!(
        std::fs::read_to_string(host_secrets(&state).join("antigravity")).unwrap(),
        HOST_ACCESS
    );
    let agy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(agy_guest_token_path(&state)).unwrap()).unwrap();
    assert_eq!(agy["access_token"], "msb-antigravity-placeholder-a-v1");
    let pi_auth = read_json(&state.join("pi/agent/auth.json")).expect("root Pi placeholder row");
    assert_eq!(
        pi_auth["antigravity"]["access"],
        "msb-antigravity-placeholder-a-v1"
    );
    assert!(state.join("home").is_dir());
    assert_no_file_contains(&state, HOST_ACCESS);
}

/// #852 R9: the documented legacy opt-out (remove `credentials` from the agy
/// block) suppresses capture, placeholder, secret and OAuth route even with a
/// seeded host login, so guest sign-in's `/token` exchange is not intercepted.
#[tokio::test]
async fn root_agy_opt_out_from_legacy_template_skips_antigravity_wiring() {
    const HOST_AUTH: &str = r#"{"antigravity":{"type":"oauth","access":"host-antigravity-access-agy-optout","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#;

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_with_tools(&env, &["agy"]);
    let text = std::fs::read_to_string(env.user_config()).unwrap();
    let legacy = rewrite_agy_block(&text, |block| {
        block.replace("credentials = [\"antigravity\"]\n", "")
    });
    assert_ne!(legacy, text, "the printed agy block declares antigravity");
    assert!(
        legacy.contains("name = \"pi\"") && legacy.contains("credentials = [\"antigravity\"]"),
        "the Pi block keeps its own antigravity requirement"
    );
    env.write_user_config(&legacy);
    write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);

    let (result, _sink) = launch(&mut env, "agy", &["--root"], &[]).await;
    let plan = expect_plan(result, "root agy opt out");
    let config = sandbox_config(&plan);
    assert!(!declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTIGRAVITY_UNUSED"));
    assert!(
        !intercept_rule_hosts(&config).contains(&"oauth2.googleapis.com"),
        "guest sign-in's token exchange must not be intercepted when opted out"
    );
    let state = plan.session().state_dir.clone();
    assert!(!host_secrets(&state).join("antigravity").exists());
    assert!(!agy_guest_token_path(&state).exists());
    assert!(!state.join("pi/agent/auth.json").exists());
}

/// #852 item 5: removing only agy's own `credentials` still provisions
/// Antigravity when the launch's effective closure inherits Pi.
#[tokio::test]
async fn root_agy_opt_out_that_still_inherits_pi_still_provisions_antigravity() {
    const HOST_AUTH: &str = r#"{"antigravity":{"type":"oauth","access":"host-antigravity-access-agy-inherit","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#;

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_with_tools(&env, &["agy"]);
    let text = std::fs::read_to_string(env.user_config()).unwrap();
    let inherited = rewrite_agy_block(&text, |block| {
        block
            .replace("credentials = [\"antigravity\"]\n", "")
            .replace("name = \"agy\"\n", "name = \"agy\"\ntools = [\"pi\"]\n")
    });
    assert_ne!(inherited, text);
    env.write_user_config(&inherited);
    write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);

    let (result, _sink) = launch(&mut env, "agy", &["--root"], &[]).await;
    let plan = expect_plan(result, "inherited agy");
    let config = sandbox_config(&plan);
    assert!(
        declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
        "the inherited Pi edge still provisions Antigravity"
    );
    assert!(intercept_rule_hosts(&config).contains(&"oauth2.googleapis.com"));
    let state = plan.session().state_dir.clone();
    assert!(agy_guest_token_path(&state).exists());
    assert!(state.join("pi/agent/auth.json").exists());
}

/// #852 R9: the launch-wide `credentials.yaml` replacement opt-out suppresses
/// Antigravity capture and the `/token` intercept in root mode, and clears both
/// preseeded guest placeholders while keeping the earlier host token copy.
#[tokio::test]
async fn root_agy_opt_out_via_yaml_replacement_skips_antigravity_wiring() {
    const HOST_AUTH: &str = r#"{"antigravity":{"type":"oauth","access":"host-antigravity-access-agy-yaml","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#;
    const YAML_ANTIGRAVITY: &str = "\
credentials:
  - service: antigravity
    apiKey:
      name: AGY_TEST_KEY
      sentinelEnv: true
      inject:
        - domain: api.antigravity.invalid
          header: x-api-key
          format: \"%s\"
";

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_with_tools(&env, &["agy"]);
    write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);

    // Preseed both guest placeholders with a normal host-login launch.
    let (first, _sink) = launch(&mut env, "agy", &["--root"], &[]).await;
    let first_plan = expect_plan(first, "first agy launch");
    let state = first_plan.session().state_dir.clone();
    assert!(agy_guest_token_path(&state).exists());
    assert!(state.join("pi/agent/auth.json").exists());

    write_credentials(&env, YAML_ANTIGRAVITY);
    let (result, _sink) = env
        .attempt_with_env(
            &["agent-vm", "--root", "agy"],
            &[(
                "AGENT_VM_TEST_CREDENTIAL",
                "antigravity=sk-test-replacement",
            )],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "replacement launch");
    assert_eq!(plan.session().state_dir, state);
    let config = sandbox_config(&plan);
    assert!(!declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTIGRAVITY_UNUSED"));
    assert!(
        !intercept_rule_hosts(&config).contains(&"oauth2.googleapis.com"),
        "a YAML replacement suppresses the built-in OAuth route"
    );
    assert!(
        host_secrets(&state).join("antigravity").exists(),
        "the earlier host token copy is kept (S6 policy)"
    );
    assert!(!agy_guest_token_path(&state).exists());
    assert!(!state.join("pi/agent/auth.json").exists());
}

/// #852 decision 8: on a Pi-only launch the host login is authoritative and
/// overwrites a guest-authored agy token file; without a host login, the same
/// guest-authored file survives.
#[tokio::test]
async fn pi_only_launch_overwrites_guest_agy_token_only_with_a_host_login() {
    const HOST_AUTH: &str = r#"{"antigravity":{"type":"oauth","access":"host-antigravity-access-pi-only","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#;
    let guest_token = br#"{"access_token":"guest-authored-real","refresh_token":"guest-refresh","token_type":"Bearer","auth_method":"oauth-personal"}"#;

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (first, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    let first_plan = expect_plan(first, "first pi launch");
    let state = first_plan.session().state_dir.clone();
    let agy_path = agy_guest_token_path(&state);
    write_file(&agy_path, guest_token);

    // No host login: a second Pi launch leaves the guest-authored file intact.
    let (second, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    expect_plan(second, "second pi launch");
    assert_eq!(std::fs::read(&agy_path).unwrap(), guest_token);

    // Host login present: Pi's launch overwrites it with the placeholder.
    write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);
    let (third, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    expect_plan(third, "third pi launch");
    let agy_path = agy_guest_token_path(&state);
    let agy: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&agy_path).unwrap()).unwrap();
    assert_eq!(agy["access_token"], "msb-antigravity-placeholder-a-v1");
}

/// #852 decision 8: an agy `.gemini` placement failure must not break Pi's
/// valid placement or drop the shared host token file.
#[tokio::test]
async fn agy_placement_failure_does_not_break_pi_placement() {
    const HOST_ACCESS: &str = "host-antigravity-access-placement";
    const HOST_AUTH: &str = r#"{"antigravity":{"type":"oauth","access":"host-antigravity-access-placement","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#;

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (probe, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    let probe_plan = expect_plan(probe, "probe pi launch");
    let state = probe_plan.session().state_dir.clone();

    // A guest-planted symlink at `<state>/home/.gemini` makes the agy write
    // fail through the no-follow walker.
    let planted = tempfile::tempdir_in("/tmp").unwrap();
    let gemini_link = state.join("home/.gemini");
    std::os::unix::fs::symlink(planted.path(), &gemini_link).unwrap();
    write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);

    let (result, _sink) = env
        .attempt(&["agent-vm", "pi"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "pi launch with bad agy path");
    let config = sandbox_config(&plan);
    assert!(
        declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
        "the surviving Pi placement keeps Antigravity wired"
    );
    assert_eq!(
        std::fs::read_to_string(host_secrets(&state).join("antigravity")).unwrap(),
        HOST_ACCESS
    );
    let pi_auth = read_json(&state.join("pi/agent/auth.json")).expect("Pi placeholder row");
    assert_eq!(
        pi_auth["antigravity"]["access"],
        "msb-antigravity-placeholder-a-v1"
    );
    assert!(
        !planted
            .path()
            .join("antigravity-cli/antigravity-oauth-token")
            .exists(),
        "the failed agy write must not follow the planted symlink"
    );
}

/// #852 R5: only the launch's *declared tool requests* widen the Antigravity
/// host list; Pi and the starter shell stay at four hosts, agy and a shell
/// granted agy get five, and a user `[network]` grant alone never widens it.
#[tokio::test]
async fn antigravity_www_host_follows_declared_tool_requests_only() {
    const HOST_AUTH: &str = r#"{"antigravity":{"type":"oauth","access":"host-antigravity-access-hosts","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#;
    let static_hosts: Vec<String> = AGY_STATIC_HOSTS.iter().map(|h| h.to_string()).collect();
    let mut five_hosts = static_hosts.clone();
    five_hosts.push("www.googleapis.com".to_string());

    // Pi declared requests exclude www -> four hosts.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        starter_user_config(&env);
        write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);
        let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
        let plan = expect_plan(result, "pi");
        assert_eq!(
            secret_exact_hosts(&sandbox_config(&plan), "MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
            static_hosts,
            "Pi-only launch keeps the static four hosts"
        );
    }

    // agy declares www -> five hosts.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        starter_with_tools(&env, &["agy"]);
        write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);
        let (result, _sink) = launch(&mut env, "agy", &[], &[]).await;
        let plan = expect_plan(result, "agy");
        assert_eq!(
            secret_exact_hosts(&sandbox_config(&plan), "MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
            five_hosts,
            "agy launch declares www, so it gets five hosts"
        );
    }

    // Starter shell does not include agy's requests -> four hosts.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        starter_user_config(&env);
        write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);
        let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
        let plan = expect_plan(result, "shell");
        assert_eq!(
            secret_exact_hosts(&sandbox_config(&plan), "MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
            static_hosts,
            "starter shell keeps the static four hosts"
        );
    }

    // A shell whose default_tools names agy inherits agy's declared www -> five.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        let printed_agy = crate::config::builtin_tools_toml(&["agy".to_string()]).unwrap();
        env.write_user_config(&format!("default_tools = [\"agy\"]\n{printed_agy}"));
        write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);
        let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
        let plan = expect_plan(result, "shell with agy");
        assert_eq!(
            secret_exact_hosts(&sandbox_config(&plan), "MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
            five_hosts,
            "a shell granted agy gets the fifth host through the folded tool requests"
        );
    }

    // A user [network] grant for www alone must not widen Pi's four hosts.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        starter_user_config(&env);
        let starter = std::fs::read_to_string(env.user_config()).unwrap();
        env.write_user_config(&format!(
            "{starter}\n[network]\nallow_egress = [\"www.googleapis.com\"]\n"
        ));
        write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);
        let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
        let plan = expect_plan(result, "pi with network grant");
        assert_eq!(
            secret_exact_hosts(&sandbox_config(&plan), "MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
            static_hosts,
            "a [network] grant alone must not widen credential substitution"
        );
    }

    // A CLI --allow-egress for www alone must not widen Pi's four hosts either.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        starter_user_config(&env);
        write_file(&env.home.join(".pi/agent/auth.json"), HOST_AUTH);
        let (result, _sink) = launch(
            &mut env,
            "pi",
            &["--allow-egress", "www.googleapis.com"],
            &[],
        )
        .await;
        let plan = expect_plan(result, "pi with CLI grant");
        assert_eq!(
            secret_exact_hosts(&sandbox_config(&plan), "MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
            static_hosts,
            "a CLI egress grant alone must not widen credential substitution"
        );
    }
}
