//! Egress: what a launch authorizes, what it refuses, and the policy the
//! runtime is handed.
//!
//! The network decision is fully made before boot (`network::Plan::apply_to`
//! writes it into the sandbox config), so every assertion here reads the plan.

use super::*;

/// A rejected hostname allowance refuses the launch **before** any launch state
/// exists, and its TLS twin still prepares.
///
/// Both halves share the same nonempty fork source and the same fake Claude
/// login, so the only difference is the allowance's scheme. The unit side of the
/// case is the network decision and the fork contents; that a real runtime is
/// never invoked is process evidence and lives in `launch_boundaries`.
#[tokio::test]
async fn rejected_allowance_is_refused_before_launch_state_is_created() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    // The starter catalog, so `claude` still requests its built-in provider: the
    // point of the positive twin is a captured host credential beside the fork.
    starter_user_config(&env);
    let source = fork_source();
    let mount = format!("{}:/forked:fork", source.path().to_string_lossy());

    // Rejected: the allowance stops the launch while the network plan is built,
    // before the session exists.
    let rejected = env
        .attempt(
            &[
                "agent-vm",
                "--mount",
                &mount,
                "--allow-egress",
                "udp://api.example.com",
                "claude",
            ],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let message = expect_refusal(rejected.0, "a UDP hostname allowance");
    assert!(
        message.contains("hostnames allow TLS over TCP only"),
        "{message}"
    );
    assert!(
        !message.contains("api.example.com"),
        "the raw hostname must not be echoed: {message}"
    );
    // The sink is the partial output: nothing may name the rejected host either.
    assert!(
        !String::from_utf8_lossy(&rejected.1).contains("api.example.com"),
        "a refusal must not leak into the notice sink"
    );
    // The refusal must leave no launch state behind: no project state, no fork or
    // secret store, and no runtime home (old C7434's forbidden-effect leg).
    assert_no_launch_state(&env, "the rejected UDP hostname allowance");

    // Positive control: the same fixture with a TLS allowance prepares, and the
    // state the rejection must avoid is present.
    let valid: &[&str] = &["--mount", &mount, "--allow-egress", "api.example.com"];
    let mut argv = vec!["agent-vm"];
    argv.extend_from_slice(valid);
    argv.push("claude");
    let (result, _sink) = env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await;
    let plan = expect_plan(result, "the TLS twin");
    let mounts = plan.session().mount_store_dir();
    assert!(
        dir_contains(&mounts, "sentinel", "seed"),
        "the fork store must carry the seeded sentinel: {}",
        mounts.to_string_lossy()
    );
    let secrets = crate::secrets::host_secret_dir_path(&plan.session().state_dir);
    let listing: Vec<_> = std::fs::read_dir(&secrets)
        .map(|entries| entries.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    assert!(
        secrets.join("anthropic").exists(),
        "the control must capture the host credential: {} holds {listing:?}",
        secrets.to_string_lossy()
    );
    assert!(
        plan.session().guest_home_dir().exists(),
        "the control must provision the guest home"
    );
}

/// An unsafe user `config.toml` is refused before any launch state exists, in
/// every shape #305 names, and the two safe shapes still prepare.
#[tokio::test]
async fn unsafe_user_network_is_refused_before_launch_state() {
    use std::os::unix::fs::PermissionsExt as _;

    for shape in [
        "group",
        "other",
        "directory",
        "hardlink",
        "symlink",
        "safe",
        "readable",
    ] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config("# sk-live-SENTINEL-305\n[network]\nallow_host = true\n");
        let file = env.user_config();
        let expected = match shape {
            "group" => {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o664)).unwrap();
                Some("group- or other-writable config.toml")
            }
            "other" => {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o646)).unwrap();
                Some("group- or other-writable config.toml")
            }
            "directory" => {
                std::fs::set_permissions(
                    file.parent().unwrap(),
                    std::fs::Permissions::from_mode(0o775),
                )
                .unwrap();
                Some("directory is group- or other-writable")
            }
            "hardlink" => {
                std::fs::hard_link(&file, env.project.path().join("alias")).unwrap();
                Some("2 hard links")
            }
            "symlink" => {
                let target = env.home.join("dotfile");
                std::fs::rename(&file, &target).unwrap();
                std::os::unix::fs::symlink(&target, &file).unwrap();
                Some("reached through a symbolic link")
            }
            "readable" => {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
                None
            }
            _ => None,
        };
        let (result, _sink) = env
            .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
            .await;
        match expected {
            Some(reason) => {
                let message = expect_refusal(result, shape);
                assert!(
                    message.contains(reason),
                    "{shape}: expected {reason:?} in {message}"
                );
                assert!(
                    !message.contains("sk-live-SENTINEL-305"),
                    "{shape}: a refusal must not echo a value: {message}"
                );
            }
            None => {
                let plan = expect_plan(result, shape);
                // A safe file still reaches the policy: `allow_host` is the one
                // declared grant, so it is in the assembled rules.
                let config = sandbox_config(&plan);
                assert!(
                    config["network"]["policy"]["rules"]
                        .as_array()
                        .is_some_and(|rules| !rules.is_empty()),
                    "{shape}: a readable authority still assembles a policy: {config}"
                );
            }
        }
    }
}

/// A user `[network]` table reaches the sandbox policy as the same rules the
/// file declares, its notice names the file as the authority, and TLS
/// interception covers exactly the ports it granted.
///
/// This is the control of mutation row `user-allowances-dropped`.
#[tokio::test]
async fn user_network_table_reaches_the_sandbox_policy() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(
        "[network]\nallow_lan = true\nallow_egress = [\"10.0.0.0/24\",\"tcp://[192.168.10.0/24]:22\",\"api.example.com\"]\n",
    );

    let (result, _sink) = env
        .attempt(&["agent-vm", "shell"], stub_image(), &mut BTreeMap::new())
        .await;
    let plan = expect_plan(result, "a user network table");
    let config = sandbox_config(&plan);
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([
            {"direction":"egress","destination":{"cidr":"10.0.0.0/24"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"cidr":"192.168.10.0/24"},"protocols":["tcp"],"ports":[{"start":22,"end":22}],"action":"allow"},
            {"direction":"egress","destination":{"group":"private"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}
        ])
    );
    assert_eq!(
        config["network"]["tls"]["intercepted_ports"],
        serde_json::json!([443])
    );
    let text = notices(&plan);
    for expected in [
        "allowing 10.0.0.0/24 (persisted grants)",
        "allowing tcp://[192.168.10.0/24]:22 (persisted grants)",
        "==> Egress policy: allowing TLS to api.example.com",
    ] {
        assert!(text.contains(expected), "{expected:?} in {text}");
    }
    // The persisted grants are attributed to the file that supplied them, in
    // one announcement rather than per-destination lines.
    assert!(
        text.contains("Egress authority: persisted grants from"),
        "the grant's file is named as the authority: {text}"
    );
}

/// Under the printed starter, each verb's policy carries exactly its declared
/// destinations, and nothing it did not declare.
///
/// The bare `shell` is the affordance that folds the header's names; the user's
/// own `home:shell` declaration grants only what it declares.
#[tokio::test]
async fn starter_tool_network_requests_are_granted() {
    for (tool, names) in STARTER_REQUESTS {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        starter_user_config(&env);
        let (result, _sink) = env
            .attempt(&["agent-vm", tool], stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, tool);
        let config = sandbox_config(&plan);
        assert_eq!(
            config["network"]["policy"]["rules"],
            expected_hostname_rules(if tool == "shell" {
                &SHELL_FALLBACK_REQUESTS
            } else {
                names
            }),
            "{tool}"
        );
        // The grant narrows nothing else: what is not declared is still denied.
        assert_eq!(
            config["network"]["policy"]["default_egress"], "deny",
            "{tool}"
        );
    }

    // The declared `shell` is the user's own entry and declares nothing.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "home:shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "home:shell");
    assert_eq!(
        domain_rules_of(&sandbox_config(&plan)),
        [],
        "a declaration is granted only what it declares"
    );
}

/// A declared tool grants exactly the hostnames and ports it declares — plus
/// whatever `--allow-egress` names separately — and each grant is attributed to
/// the declaration that made it.
///
/// This is the control of mutation row `authorized-tool-egress-dropped`.
#[tokio::test]
async fn an_authorized_tool_grants_its_exact_hostnames() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(&requests_tool(
        "fetcher",
        &["api.example.com", "git.example.com:8443"],
    ));

    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--allow-egress", "bare.example.com", "fetcher"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a declared tool");
    let config = sandbox_config(&plan);
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([
            {"direction":"egress","destination":{"domain":"bare.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443},{"start":8443,"end":8443}],"action":"allow"},
            {"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},
            {"direction":"egress","destination":{"domain":"git.example.com"},"protocols":["tcp"],"ports":[{"start":8443,"end":8443}],"action":"allow"}
        ])
    );
    assert_eq!(
        config["network"]["tls"]["intercepted_ports"],
        serde_json::json!([443, 8443])
    );
    // Two lines for the tool's two requests (one name each, on its own port set),
    // and the bare CLI name keeps its own widened line.
    let text = notices(&plan);
    assert!(
        text.contains(
            "==> Egress policy: allowing TLS to bare.example.com on ports 443, 8443 (--allow-egress)\n\
             ==> Egress policy: allowing TLS to api.example.com on ports 443 (tool fetcher)\n\
             ==> Egress policy: allowing TLS to git.example.com on ports 8443 (tool fetcher)"
        ),
        "{text}"
    );
}

/// A `set:` reference is answered only by a holder it **names**, and a named
/// holder that is a symlink is refused with the trust reason — before any launch
/// state exists.
///
/// This is the control of mutation row `reference-trust-unchecked`.
#[tokio::test]
async fn cli_set_reference_requires_a_verified_user_file() {
    let body = requests_tool("x", &["a.example"]);
    let symlinked = |env: &TestEnv| {
        let target = env.home.join("dotfile");
        std::fs::write(&target, &body).unwrap();
        let config = env.user_config();
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &config).unwrap();
    };

    // A symlinked config without an egress reference still launches: the refusal
    // below is about the reference, not about the link. Scoped so the fixture
    // (and the process-wide env guard it holds) is dropped before the next one
    // is created — a second `TestEnv` while the first lives deadlocks on that
    // mutex.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        symlinked(&env);
        let (result, _sink) = env
            .attempt(
                &["agent-vm", "--allow-egress", "api.example.com", "shell"],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        expect_plan(result, "a symlinked config with no egress reference");
    }

    // #738 A1/G9 (G13): `set:home:corp` names the file, so its verdict answers.
    // A bare name no file declares has no holder to ask and is simply unknown.
    let mut env = TestEnv::new();
    env.clear_proxies();
    symlinked(&env);
    let config = env.user_config();
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--allow-egress", "set:home:corp", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let message = expect_refusal(result, "a named holder that is a symlink");
    assert!(
        message.contains(&format!(
            "--allow-egress #1: config: \"{}\": an egress reference requires config.toml to be a \
             regular file, but it is reached through a symbolic link; its target may be writable \
             by a guest or project, so review the [egress_sets] table before trusting the file \
             (a symlinked config without an egress reference still works)",
            config.to_string_lossy()
        )),
        "{message}"
    );
}

// ---------------------------------------------------------------------------
// Local oracles and fixture shapes shared by the policy cases below
// ---------------------------------------------------------------------------

/// The committed two-tool egress config the probe case launches.
const EGRESS_CONFIG: &str =
    include_str!("../../../../../../script/test/fixtures/egress-config.toml");

/// The two set-specific refusals, written out independently of the production
/// constants so a reworded sentence fails here rather than moving with it.
const EGRESS_SET_UNKNOWN: &str = "no file this project reads declares an egress set of that name";

/// [`launch`] with ambient variables the case itself sets.
async fn launch_with_env(
    env: &mut TestEnv,
    tool: &str,
    options: &[&str],
    envs: &[(&'static str, &'static str)],
) -> (Result<LaunchPlan>, Vec<u8>) {
    let mut argv: Vec<String> = vec!["agent-vm".to_string()];
    argv.extend(options.iter().map(|option| option.to_string()));
    argv.push(tool.to_string());
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    env.attempt_with_env(&argv, envs, stub_image(), &mut BTreeMap::new())
        .await
}

const OVERLAY_CREDENTIALS: &str = "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      sentinelEnv: true\n      inject: [{domain: 'api.my-service.example:9443', header: x-api-key, format: '%s'}]\n";

/// The starter's printed blocks plus the named-only templates a user appends,
/// which is the in-process stand-in for `tools print` followed by `>>`.
fn starter_with_tools(env: &TestEnv, names: &[&str]) {
    let mut body = crate::config::builtin_tools_toml(&[]).expect("the shipped tools render");
    if !names.is_empty() {
        let names: Vec<String> = names.iter().map(|name| (*name).to_string()).collect();
        body.push_str(&crate::config::builtin_tools_toml(&names).expect("the named tools render"));
    }
    env.write_user_config(&body);
}

/// `G3`: the network flags reach the dumped `SandboxConfig`. A malformed
/// allowance fails before any egress is installed; the accepted set emits
/// exactly the §3.1 rule list, in order.
#[tokio::test]
async fn network_flags_reach_the_sandbox_config() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    // The bracketed-CIDR typo is rejected at parse time, so this launch never
    // reaches the builder.
    let (result, _sink) = launch(
        &mut env,
        "shell",
        &[
            "--allow-internet-egress",
            "--allow-lan",
            "--allow-egress",
            "tcp://[10.0.0.0/24]:22",
            "--allow-egress",
            "10.0.0.0/24:22",
        ],
        &[],
    )
    .await;
    let message = expect_refusal(result, "a rejected allowance");
    assert!(
        message.contains("--allow-egress #2: a port on a CIDR needs brackets"),
        "{message}"
    );

    // The accepted set emits the documented rules, in order.
    let (result, _sink) = launch(
        &mut env,
        "shell",
        &[
            "--allow-internet-egress",
            "--allow-lan",
            "--allow-egress",
            "tcp://[10.0.0.0/24]:22",
            "--allow-egress",
            "api.example.com",
            "--allow-egress",
            "tcp://git.example.com:8443",
        ],
        &[],
    )
    .await;
    let plan = expect_plan(result, "the accepted allowance set");
    let config = sandbox_config(&plan);
    assert_eq!(config["network"]["policy"]["default_egress"], "deny");
    assert_eq!(config["network"]["policy"]["default_ingress"], "allow");
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([
            {"direction":"egress","destination":{"cidr":"10.0.0.0/24"},"protocols":["tcp"],"ports":[{"start":22,"end":22}],"action":"allow"},
            {"direction":"egress","destination":{"group":"host"},"protocols":["udp","tcp"],"ports":[{"start":53,"end":53}],"action":"allow"},
            {"direction":"egress","destination":{"group":"public"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"group":"private"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443},{"start":8443,"end":8443}],"action":"allow"},
            {"direction":"egress","destination":{"domain":"git.example.com"},"protocols":["tcp"],"ports":[{"start":8443,"end":8443}],"action":"allow"}
        ])
    );
    assert_eq!(config["network"]["tls"]["enabled"], true);
    assert_eq!(
        config["network"]["tls"]["intercepted_ports"],
        serde_json::json!([443, 8443])
    );
}

/// `G5` (ADR-0076 R3): a `[network]` table in the verified project config grants
/// egress, and the grant reaches the sandbox policy exactly like the user
/// config's — attributed to the file as the persisted authority.
#[tokio::test]
async fn project_network_table_reaches_the_sandbox_policy() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config("[network]\nallow_lan = true\nallow_egress = [\"10.0.0.0/24\"]\n");
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    let plan = expect_plan(result, "a project network table");
    let config = sandbox_config(&plan);
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([
            {"direction":"egress","destination":{"cidr":"10.0.0.0/24"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"group":"private"},"protocols":[],"ports":[],"action":"allow"}
        ])
    );
    let text = notices(&plan);
    assert!(
        text.contains("==> Egress authority: persisted grants from"),
        "{text}"
    );
    assert!(
        text.contains("allowing 10.0.0.0/24 (persisted grants)"),
        "{text}"
    );
}

/// `RJ1`: each rejected allowance reports the exact `--allow-egress #1:`
/// diagnostic and never echoes the rejected input. This is the host-side oracle
/// the native harness's `rejection_diagnostic` mirrors.
#[tokio::test]
async fn allowance_rejections_report_exact_messages() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    for (value, expected) in [
        (
            "udp://reject.invalid",
            "--allow-egress #1: hostnames allow TLS over TCP only; use tcp://HOST:PORT, or an IP/CIDR for UDP",
        ),
        (
            "reject.invalid:53",
            "--allow-egress #1: ports 53 and 853 carry the sandbox DNS path and cannot be hostname-allowed; use an IP/CIDR",
        ),
        (
            "host.microsandbox.internal",
            "--allow-egress #1: host.microsandbox.internal is the sandbox host; use --allow-host",
        ),
        (
            "*.reject.invalid",
            "--allow-egress #1: not an IP address, CIDR or hostname (hostnames: one or more labels of ASCII letters, digits and '-', not ending in a numeric label; write non-ASCII names as A-labels; no wildcards)",
        ),
        (
            "1.2.3",
            "--allow-egress #1: not an IP address, CIDR or hostname (hostnames: one or more labels of ASCII letters, digits and '-', not ending in a numeric label; write non-ASCII names as A-labels; no wildcards)",
        ),
        (
            "10.0.0.0/24:18080",
            "--allow-egress #1: a port on a CIDR needs brackets, e.g. tcp://[10.0.0.0/24]:22",
        ),
        (
            "http://1.1.1.1:80",
            "--allow-egress #1: unsupported scheme; use tcp:// or udp:// (or no scheme for all protocols)",
        ),
    ] {
        let (result, _sink) = launch(&mut env, "shell", &["--allow-egress", value], &[]).await;
        let message = expect_refusal(result, value);
        assert!(message.contains(expected), "{value}: {message}");
        assert!(
            (value == "host.microsandbox.internal" || !message.contains(value)),
            "{value} must not be echoed: {message}"
        );
    }
}

/// `G6`: credential provisioning installs no egress (story 33). The credential
/// overlay is present, but the launcher's policy is still the empty default-deny
/// list.
#[tokio::test]
async fn credential_provisioning_adds_no_egress() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    // The narrowest credential-bearing declaration: `claude`'s provider, no
    // `network_requests` (#750, G6).
    env.write_user_config(
        "[[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n",
    );
    let (result, _sink) = launch(&mut env, "claude", &[], &[]).await;
    let plan = expect_plan(result, "a credential-only claude launch");
    let config = sandbox_config(&plan);
    assert_eq!(config["network"]["policy"]["default_egress"], "deny");
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([]),
        "credential provisioning must not add egress"
    );
    assert!(
        !declared_env_names(&config).is_empty(),
        "the credential overlay must still be present"
    );
    assert_eq!(config["network"]["tls"]["enabled"], true);
    assert!(config["network"]["intercept"].is_object());
}

/// `G7`: the harness's committed two-tool config drives a launch whose tool
/// arguments land verbatim in the guest command, under the default-deny policy
/// and the dense zero-provision network.
#[tokio::test]
async fn harness_probe_tool_launches_with_its_tool_arguments() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(EGRESS_CONFIG);
    let (result, _sink) = launch(&mut env, "egressprobe", &[], &["D1", "id-1"]).await;
    let plan = expect_plan(result, "egressprobe");
    assert!(
        rendered(&plan).ends_with("; exec -- 'bash' './egress-probe.sh' 'D1' 'id-1'"),
        "the tool arguments must reach the guest command verbatim: {}",
        rendered(&plan)
    );
    let config = sandbox_config(&plan);
    super::assert_default_deny_zero_provision_network(&config["network"], "egressprobe", false);
}

/// Assert a refusal left no launch state behind: no project state, no fork or
/// secret store beside it, and no runtime home.
fn assert_no_launch_state(env: &TestEnv, context: &str) {
    let state = state_dir(env);
    let hash = state.file_name().unwrap().to_string_lossy().into_owned();
    let msb_home = crate::msb_install::msb_home_dir().expect("the fixture has an MSB home");
    for path in [
        state.clone(),
        state.with_file_name(format!("{hash}.mounts")),
        state.with_file_name(format!("{hash}.secrets")),
        msb_home,
        env.home.join(".config/agent-vm/image-pins.json"),
    ] {
        assert!(
            !path.exists(),
            "{context}: a refused launch must not create {}",
            path.to_string_lossy()
        );
    }
}

/// A hostname grant cannot be enforced through a host proxy, so the launch is
/// refused before any launch state exists; the same launch without a proxy
/// prepares with exactly that grant.
#[tokio::test]
async fn hostname_with_host_proxy_is_refused_before_launch_state_is_created() {
    let mut env = TestEnv::new();
    let (result, _sink) = launch_with_env(
        &mut env,
        "shell",
        &["--allow-egress", "api.example.com"],
        &[("HTTPS_PROXY", "http://127.0.0.1:9")],
    )
    .await;
    let message = expect_refusal(result, "a hostname grant under a host proxy");
    assert!(message.contains("hostname allowances cannot be enforced through the host HTTP proxy (HTTPS_PROXY/HTTP_PROXY/ALL_PROXY): the proxy resolves the name, so the address scope is not checked; unset the proxy, use an IP/CIDR allowance, or use --allow-internet-egress"), "{message}");
    assert!(!message.contains("api.example.com"), "{message}");
    assert!(!message.contains("127.0.0.1:9"), "{message}");
    assert_no_launch_state(&env, "the proxy refusal");

    // The positive control: the same grant without the proxy prepares.
    let (result, _sink) = launch(
        &mut env,
        "shell",
        &["--allow-egress", "api.example.com"],
        &[],
    )
    .await;
    let plan = expect_plan(result, "the proxy-free twin");
    assert_eq!(
        domain_rules_of(&sandbox_config(&plan)),
        [("api.example.com".to_owned(), vec![443])]
    );
}

/// A zero-provision tool granted one hostname enables TLS interception for
/// exactly that name, with no secret and no intercept rule.
#[tokio::test]
async fn zero_provision_hostname_launch_enables_interception() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config("[[tools]]\nname = \"plain\"\ncommand = \"/bin/echo\"\ntools = []\n");
    let (result, _sink) = launch(
        &mut env,
        "plain",
        &["--allow-egress", "api.example.com"],
        &[],
    )
    .await;
    let plan = expect_plan(result, "a zero-provision hostname grant");
    let config = sandbox_config(&plan);
    let network = &config["network"];
    assert_eq!(network["tls"]["enabled"], true);
    assert_eq!(network["strict"], true);
    assert_eq!(
        network["tls"]["intercepted_ports"],
        serde_json::json!([443])
    );
    assert_eq!(network["secrets"]["secrets"], serde_json::json!([]));
    assert!(
        network["secrets"].get("header_credentials").is_none(),
        "an empty header-credential set is wire-omitted"
    );
    assert_eq!(
        network["policy"]["rules"],
        serde_json::json!([
            {"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}
        ])
    );
}

/// The credential overlay adds its intercept port and its header credential
/// without touching the CLI's allowances: both granted hostnames keep their
/// ports and stay the only rules.
#[tokio::test]
async fn hostname_allowance_survives_the_credential_overlay() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(ONE_YAML_TOOL);
    write_credentials(&env, OVERLAY_CREDENTIALS);
    let (result, _sink) = env
        .attempt_with_env(
            &[
                "agent-vm",
                "--allow-egress",
                "api.example.com",
                "--allow-egress",
                "tcp://git.example.com:8443",
                "t",
            ],
            &[(
                "AGENT_VM_TEST_CREDENTIAL",
                "my-service=sk-test-overlay-value",
            )],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a hostname grant beside the overlay");
    let config = sandbox_config(&plan);
    let network = &config["network"];
    assert_eq!(network["tls"]["enabled"], true);
    assert_eq!(
        network["tls"]["intercepted_ports"],
        serde_json::json!([443, 8443, 9443])
    );
    assert_eq!(
        network["policy"],
        serde_json::json!({"default_egress":"deny","default_ingress":"allow","rules":[
            {"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443},{"start":8443,"end":8443}],"action":"allow"},
            {"direction":"egress","destination":{"domain":"git.example.com"},"protocols":["tcp"],"ports":[{"start":8443,"end":8443}],"action":"allow"}
        ]})
    );
}

/// `#735`: an **authorized** user tool's own requests are granted by that
/// authorization, whatever the flags add.
#[tokio::test]
async fn requests_of_an_authorized_tool_are_granted() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(&format!(
        "{FETCHER}network_requests = [\"api.example.com\",\"tcp://git.corp.example:8443\"]\n"
    ));
    for flags in [
        vec![],
        vec!["--allow-egress", "api.example.com"],
        vec!["--allow-internet-egress"],
    ] {
        let (result, _sink) = launch(&mut env, "fetcher", &flags, &[]).await;
        let plan = expect_plan(result, &format!("fetcher {flags:?}"));
        // The grant is real authority: both requests reach policy even when no
        // flag names them. A bare name widens to every intercepted port, so the
        // flagless launch is the one that pins ports.
        let rules = domain_rules_of(&sandbox_config(&plan));
        let names: Vec<&str> = rules.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["api.example.com", "git.corp.example"], "{flags:?}");
        if flags.is_empty() {
            assert_eq!(
                rules,
                [
                    ("api.example.com".to_owned(), vec![443]),
                    ("git.corp.example".to_owned(), vec![8443]),
                ]
            );
        }
    }
}

/// `#307`: a malformed `network_requests` entry is a config-load refusal naming
/// the tier, the file, the declaration and the entry index, and it echoes no
/// value.
#[tokio::test]
async fn requests_rejected_before_state_both_tiers() {
    for user in [false, true] {
        for (raw, reason) in [
            (
                "udp://SENTINEL-9c1f.example",
                "requests name TLS over TCP; udp:// is not accepted",
            ),
            (
                "10.0.0.0/8",
                "an IP address or CIDR is network authority, not a request; name the host (HOST, tcp://HOST or tcp://HOST:PORT)",
            ),
            (
                "SENTINEL-9c1f.example\n==> Egress policy: allowing everything",
                "port must be a decimal number 1-65535",
            ),
        ] {
            let mut env = TestEnv::new();
            env.clear_proxies();
            let body = format!(
                "{FETCHER}network_requests = [{}]\n",
                serde_json::to_string(raw).unwrap()
            );
            if user {
                env.write_user_config(&body);
            } else {
                env.write_project_config(&body);
            }
            let (result, _sink) = launch(&mut env, "fetcher", &[], &[]).await;
            let message = expect_refusal(result, raw);
            let (tier, path) = if user {
                ("user config", env.user_config())
            } else {
                ("project config", env.project_config())
            };
            assert_eq!(
                message,
                format!(
                    "config: {tier} \"{}\" declaration [0] tool \"fetcher\": network_requests[0]: {reason}",
                    path.to_string_lossy()
                ),
                "{raw}"
            );
            for forbidden in ["SENTINEL-9c1f", "sentinel-9c1f", "allowing everything"] {
                assert!(!message.contains(forbidden), "{raw}: {message}");
            }
            assert_no_launch_state(&env, raw);
        }
    }
}

/// `#750`/`#749`: a declared launch grants its folded requests rather than
/// leaving them unmet, and a launch that cannot load its config grants nothing.
#[tokio::test]
async fn a_declared_launch_grants_its_folded_requests() {
    // A project load error keeps the deferred-error clause alive: a broken config
    // produces no launch at all. #738 P3 made a project `[mount_sets]` legal, so
    // the broken fixture is a reference no file declares. Each fixture is scoped
    // in its own block: the environment guard is process-exclusive, so a second
    // live `TestEnv` would deadlock.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_project_config(&format!(
            "mounts = [\"set:nope\"]\n{FETCHER}network_requests = [\"api.example.com\",\"tcp://git.corp.example:8443\"]\n"
        ));
        let (result, _sink) = launch(&mut env, "fetcher", &[], &[]).await;
        let message = expect_refusal(result, "a broken project config");
        assert!(
            message.contains("no file this project reads declares mount set"),
            "{message}"
        );
    }

    // A `tools` reference folds the referenced tool's requests over the same
    // closure as its credentials, so a declared launch *grants* them. (A user
    // shell is qualified, so `home:shell` names the declaration here.)
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(
            "\
             [[tools]]\nname = \"a\"\ncommand = \"a\"\nnetwork_requests = [\"a.example\"]\n\
             [[tools]]\nname = \"shell\"\ncommand = \"bash\"\ntools = [\"a\"]\n",
        );
        let (result, _sink) = launch(&mut env, "home:shell", &[], &[]).await;
        let plan = expect_plan(result, "home:shell");
        assert!(
            domain_rules_of(&sandbox_config(&plan))
                .iter()
                .any(|(name, _)| name == "a.example"),
            "a `tools` reference folds its sibling's requests into the launch's grant"
        );
    }

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(
        "default_tools = [\"a\"]\n\
         [[tools]]\nname = \"a\"\ncommand = \"a\"\nnetwork_requests = [\"a.example\"]\n\
         [[tools]]\nname = \"shell\"\ncommand = \"bash\"\n",
    );
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    let plan = expect_plan(result, "the default_tools closure");
    assert!(
        domain_rules_of(&sandbox_config(&plan))
            .iter()
            .any(|(name, _)| name == "a.example"),
        "the effective default_tools closure grants its declared requests"
    );
}

/// `#735`: an authorized tool's requests may change the rule list and nothing
/// else. For three tiers and four flag sets, a launch with requests and the same
/// launch without them must agree on TLS ports, DNS, default-deny, provisioning,
/// state and every non-hostname notice, and every rule the flags alone grant must
/// survive; a request may only ever name itself.
#[tokio::test]
async fn requests_runtime_input_noninterference() {
    for tier in 0..3 {
        for flags in [
            vec![],
            vec!["--allow-egress", "api.example.com"],
            vec!["--allow-internet-egress"],
            vec![
                "--allow-egress",
                "tcp://git.corp.example:8443",
                "--allow-lan",
            ],
        ] {
            let mut captures = Vec::new();
            for with in [false, true] {
                let mut env = TestEnv::new();
                env.clear_proxies();
                env.seed_fake_logins();
                let requests = if with {
                    "network_requests = [\"api.example.com\",\"tcp://git.corp.example:8443\",\"other.example\"]\n"
                } else {
                    ""
                };
                if tier == 0 {
                    env.write_user_config(&format!("{FETCHER}{requests}"));
                } else if tier == 1 {
                    env.write_project_config(&format!("{FETCHER}{requests}"));
                } else {
                    // The winning (user) definition carries both the requests and
                    // the credential-bearing provisioning; the discarded project
                    // shadow differs in credentials and tools, so it cannot
                    // supply either facet.
                    env.write_user_config(&format!(
                        "[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ncredentials = [\"anthropic\"]\ntools = []\n{requests}"
                    ));
                    env.write_project_config(
                        "[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ncredentials = [\"openai\"]\ntools = [\"t\"]\n",
                    );
                }
                let tool = if tier == 2 { "home:t" } else { "fetcher" };
                let (result, _sink) = launch(&mut env, tool, &flags, &[]).await;
                let plan = expect_plan(result, &format!("tier {tier} {flags:?}"));
                let config = normalized_config(&env, &plan);
                let state = snapshot(&plan.session().state_dir);
                if tier == 2 {
                    // Built-in providers publish no guest env, so the observed
                    // provisioning facets are the proxy secret env var and the
                    // credential state dir.
                    let secrets = declared_env_names(&config);
                    assert!(
                        secrets.contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
                        "the winning definition must provision the Anthropic proxy secret"
                    );
                    assert!(
                        !secrets.contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
                        "the discarded project definition must not provision the OpenAI proxy secret"
                    );
                    assert!(
                        !state["claude/.credentials.json"].starts_with("absent"),
                        "the winning definition must write the Claude credential state"
                    );
                    assert!(
                        state["codex/auth.json"].starts_with("absent"),
                        "the discarded project definition must not write Codex state"
                    );
                    // `other.example` is a request and never a flag, so its
                    // presence is exactly the winning definition's grant.
                    let granted = domain_rules_of(&config);
                    assert_eq!(
                        granted.iter().any(|(name, _)| name == "other.example"),
                        with,
                        "the winning user definition's requests must be granted: {granted:?}"
                    );
                }
                let notices: Vec<String> = plan
                    .notices()
                    .iter()
                    .filter(|line| {
                        line.starts_with("==> Egress policy:")
                            || line.starts_with("==> Egress DNS:")
                    })
                    .cloned()
                    .collect();
                captures.push((config, state, notices));
            }
            // Compare without rendering the observed values: the state snapshot
            // holds raw credential-file bytes, so a failure message would be a
            // cleartext log of them. Name only what changed.
            let (config_a, state_a, notices_a) = &captures[0];
            let (config_b, state_b, notices_b) = &captures[1];
            let network_without_rules = |config: &serde_json::Value| {
                let mut stripped = config.clone();
                stripped["network"]["policy"]["rules"] = serde_json::json!([]);
                stripped["network"]["tls"]["intercepted_ports"] = serde_json::json!([]);
                stripped["network"]["tls"]["enabled"] = serde_json::json!(false);
                stripped
            };
            assert_eq!(
                network_without_rules(config_a),
                network_without_rules(config_b),
                "tier {tier} flags {flags:?}: requests changed the normalized config beyond the grants"
            );
            let rules_a = config_a["network"]["policy"]["rules"]
                .as_array()
                .unwrap()
                .clone();
            let rules_b = config_b["network"]["policy"]["rules"]
                .as_array()
                .unwrap()
                .clone();
            // A rule may merge with (and so be widened by) the tool's own grant
            // for the same destination, so compare destinations and require the
            // flag's ports to survive inside the merged rule.
            let rules_for = |rules: &Vec<serde_json::Value>,
                             rule: &serde_json::Value|
             -> Vec<serde_json::Value> {
                rules
                    .iter()
                    .filter(|candidate| candidate["destination"] == rule["destination"])
                    .cloned()
                    .collect()
            };
            for rule in &rules_a {
                let merged = rules_for(&rules_b, rule);
                assert!(
                    !merged.is_empty(),
                    "tier {tier} flags {flags:?}: the flags' own destination was lost: {rule}"
                );
                for port in rule["ports"].as_array().unwrap() {
                    assert!(
                        merged
                            .iter()
                            .any(|candidate| candidate["ports"].as_array().unwrap().contains(port)),
                        "tier {tier} flags {flags:?}: the flags' own port was lost: {rule}"
                    );
                }
            }
            let requested = ["api.example.com", "git.corp.example", "other.example"];
            for rule in &rules_b {
                if !rules_for(&rules_a, rule).is_empty() {
                    continue;
                }
                let domain = rule["destination"]["domain"]
                    .as_str()
                    .unwrap_or("a non-hostname grant");
                assert!(
                    requested.contains(&domain),
                    "tier {tier} flags {flags:?}: requests granted more than themselves: {rule}"
                );
            }
            if state_a != state_b {
                let mut keys: Vec<&str> = Vec::new();
                for key in state_a.keys().chain(state_b.keys()) {
                    if state_a.get(key) != state_b.get(key) && !keys.contains(&key.as_str()) {
                        keys.push(key.as_str());
                    }
                }
                panic!("tier {tier} flags {flags:?}: requests changed state entries {keys:?}");
            }
            // The notices are derived from the authority above, and a request may
            // only ever name itself: no other hostname may appear on a hostname
            // line.
            for notices in [notices_a, notices_b] {
                for line in notices
                    .iter()
                    .filter(|line| line.contains("allowing TLS to "))
                {
                    for token in line.split_whitespace() {
                        let mut name = token.trim_matches(|c: char| c == ',' || c == ':');
                        if !name.contains('.') {
                            continue;
                        }
                        name = name.rsplit_once(':').map_or(name, |(head, _)| head);
                        name = name.strip_prefix("tcp://").unwrap_or(name);
                        assert!(
                            requested.contains(&name),
                            "tier {tier} flags {flags:?}: a request named or granted \"{name}\": {line}"
                        );
                    }
                }
            }
        }
    }
}

/// One grouped grant line for seven persisted hostnames, unchanged rules, and a
/// saved config that is not rewritten: detects per-name repetition returning.
#[tokio::test]
async fn grouped_hostname_egress_notices_preserve_policy_and_saved_config() {
    const NAMES: [&str; 7] = [
        "api.deepseek.com",
        "api.anthropic.com",
        "platform.claude.com",
        "api.openai.com",
        "auth.openai.com",
        "chatgpt.com",
        "models.opencode.ai",
    ];
    let mut env = TestEnv::new();
    env.clear_proxies();
    let table: Vec<String> = NAMES.iter().map(|name| format!("\"{name}\"")).collect();
    env.write_user_config(&format!(
        "[network]\nallow_egress = [{}]\n",
        table.join(",")
    ));
    let file = env.user_config();
    let bytes = std::fs::read(&file).unwrap();
    let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
    let inventory = || {
        let mut entries: Vec<_> = std::fs::read_dir(file.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        entries
    };
    // First launch legitimately creates host approval files; subsequent launches
    // must not save network allowances or alter the configuration inventory.
    let (first, _sink) = launch(&mut env, "shell", &[], &[]).await;
    expect_plan(first, "the first launch");
    let before = inventory();
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    let plan = expect_plan(result, "the second launch");
    let config = sandbox_config(&plan);
    let rules: Vec<serde_json::Value> = NAMES
        .iter()
        .map(|name| {
            serde_json::json!(
                {"direction":"egress","destination":{"domain":name},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}
            )
        })
        .collect();
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::Value::Array(rules)
    );
    assert_eq!(
        config["network"]["tls"]["intercepted_ports"],
        serde_json::json!([443])
    );
    let text = notices(&plan);
    assert!(
        text.contains(
            "==> Egress policy: allowing TLS to 7 hosts\n==> list: agent-vm access egress\n"
        ),
        "{text}"
    );
    assert_eq!(
        text.matches("==> Egress policy: allowing TLS to").count(),
        1
    );
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert_eq!(std::fs::metadata(&file).unwrap().modified().unwrap(), mtime);
    assert_eq!(inventory(), before);
}

/// `T2`: an explicit `false` wins over a persisted `true`, and says so.
#[tokio::test]
async fn cli_false_overrides_a_saved_true() {
    for (setting, flag, group) in [
        (
            "allow_internet_egress",
            "--allow-internet-egress=false",
            "public",
        ),
        ("allow_lan", "--allow-lan=false", "private"),
        ("allow_host", "--allow-host=false", "host"),
    ] {
        for override_flag in [false, true] {
            let mut env = TestEnv::new();
            env.clear_proxies();
            env.write_user_config(&format!("[network]\n{setting} = true\n"));
            let extra: &[&str] = if override_flag { &[flag] } else { &[] };
            let (result, _sink) = launch(&mut env, "shell", extra, &[]).await;
            let plan = expect_plan(result, &format!("{setting} {override_flag}"));
            let config = sandbox_config(&plan);
            let found = config["network"]["policy"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|rule| rule["destination"]["group"] == group);
            assert_eq!(found, !override_flag);
            if override_flag {
                assert!(notice_text(&plan).contains(&format!(
                    "{flag} overrides persisted grant {setting} = true"
                )));
            }
        }
    }
}

/// `T3`: the canonical union is launch-only. The persisted allowance and the CLI
/// numbers reach one policy, and nothing is saved back.
#[tokio::test]
async fn cli_allowances_union_with_saved_ones_and_nothing_is_saved() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config("[network]\nallow_egress = [\"10.0.0.5\",\"api.example.com\"]\n");
    let file = env.user_config();
    let bytes = std::fs::read(&file).unwrap();
    let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
    let inventory = || {
        let mut entries: Vec<_> = std::fs::read_dir(file.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        entries
    };
    // First launch legitimately creates host approval files; subsequent launches
    // must not save network allowances or alter the configuration inventory.
    let (first, _sink) = launch(&mut env, "shell", &[], &[]).await;
    expect_plan(first, "the first launch");
    let before = inventory();
    let (result, _sink) = launch(
        &mut env,
        "shell",
        &[
            "--allow-egress",
            "10.0.0.5/32",
            "--allow-egress",
            "192.168.1.0/24",
        ],
        &[],
    )
    .await;
    let plan = expect_plan(result, "the union launch");
    let config = sandbox_config(&plan);
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([
            {"direction":"egress","destination":{"cidr":"10.0.0.5/32"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"cidr":"192.168.1.0/24"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}
        ])
    );
    assert!(
        notice_text(&plan).contains("10.0.0.5/32 (persisted grants and --allow-egress)"),
        "{}",
        notice_text(&plan)
    );
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert_eq!(std::fs::metadata(&file).unwrap().modified().unwrap(), mtime);
    assert_eq!(inventory(), before);
}

/// `T11`: a Boolean `=false` cannot subtract persisted allowances; detects an
/// override path that discards the persisted union.
#[tokio::test]
async fn cli_false_keeps_persisted_allowances() {
    for (setting, flag, group) in [
        (
            "allow_internet_egress",
            "--allow-internet-egress=false",
            "public",
        ),
        ("allow_lan", "--allow-lan=false", "private"),
        ("allow_host", "--allow-host=false", "host"),
    ] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(&format!(
            "[network]\n{setting} = true\nallow_egress = [\"10.0.0.9\"]\n"
        ));
        let (result, _sink) = launch(&mut env, "shell", &[flag], &[]).await;
        let plan = expect_plan(result, flag);
        let config = sandbox_config(&plan);
        let rules = config["network"]["policy"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|rule| rule["destination"]["cidr"] == "10.0.0.9/32"),
            "{flag} dropped a persisted allowance: {rules:?}"
        );
        assert!(
            !rules
                .iter()
                .any(|rule| rule["destination"]["group"] == group),
            "{flag} left the {group} group enabled: {rules:?}"
        );
        let text = notices(&plan);
        assert!(
            text.contains(&format!(
                "{flag} overrides persisted grant {setting} = true"
            )),
            "{text}"
        );
        assert!(text.contains("10.0.0.9/32 (persisted grants)"), "{text}");
    }
}

/// `RA`: a `config.toml` that carries `[network]` but cannot be read fails the
/// launch closed (a read error), rather than silently treating the unreadable
/// authority as absent.
#[tokio::test]
async fn unreadable_user_network_config_fails_closed() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config("[network]\nallow_host = true\n");
    std::fs::set_permissions(env.user_config(), std::fs::Permissions::from_mode(0o000)).unwrap();
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    let message = expect_refusal(result, "an unreadable config");
    assert!(message.contains("config"), "{message}");
    assert!(
        !crate::msb_install::msb_home_dir()
            .expect("the fixture has an MSB home")
            .exists()
    );
    // Restore the mode so the `TempDir` guard can remove the tree.
    std::fs::set_permissions(env.user_config(), std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// `RB`: the config path is a directory, not a regular file: refused, with no
/// launch state created.
#[tokio::test]
async fn directory_at_the_user_config_path_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut env = TestEnv::new();
    env.clear_proxies();
    let dir = env.user_config();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    expect_refusal(result, "a directory at the config path");
    assert_no_launch_state(&env, "a directory at the config path");
}

/// `RC`: the config **directory** is a symlink to another directory holding a
/// normal `0600`, singly-linked `[network]` file — the documented ADR-0040 route,
/// so the table is accepted.
#[tokio::test]
async fn symlinked_user_config_directory_is_followed() {
    use std::os::unix::fs::PermissionsExt as _;
    let mut env = TestEnv::new();
    env.clear_proxies();
    let real = env.home.join("realcfg");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join("config.toml"), "[network]\nallow_host = true\n").unwrap();
    std::fs::set_permissions(
        real.join("config.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = env.user_config().parent().unwrap().to_path_buf();
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    let plan = expect_plan(result, "a symlinked config directory");
    assert!(
        !domain_rules_of(&sandbox_config(&plan)).is_empty()
            || !sandbox_config(&plan)["network"]["policy"]["rules"]
                .as_array()
                .unwrap()
                .is_empty(),
        "an accepted table is granted"
    );
}

/// `RD`: `[network]` type and unknown-key errors are value-safe: the launch is
/// refused and the sentinel never appears in the error.
#[tokio::test]
async fn user_network_type_errors_are_value_safe() {
    const SENTINEL: &str = "sk-live-SENTINEL-305";
    for text in [
        format!("[network]\nallow_egress = \"{SENTINEL}\"\n"),
        format!("[network]\nallow_host = \"{SENTINEL}\"\n"),
        format!("[network]\n{SENTINEL} = true\n"),
        "[network]\nallow_egress = [\"10.0.0.1\", 7]\n".to_string(),
    ] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(&text);
        let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
        let message = expect_refusal(result, &text);
        assert!(!message.contains(SENTINEL), "value leaked: {message}");
    }
}

/// `T5`: a tools-only symlinked config remains compatible; detects unconditional
/// refusal.
#[tokio::test]
async fn symlinked_user_config_without_network_still_launches() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config("# no authority\n");
    let target = env.home.join("dotfile");
    std::fs::rename(env.user_config(), &target).unwrap();
    let config = env.user_config();
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &config).unwrap();
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    expect_plan(result, "a symlinked config with no authority");
}

/// `T6`: persisted hostnames refuse proxies before state, and the refusal names
/// the file whose grants cannot be honoured; a `[network]` table with no grant
/// launches under the same proxy.
#[tokio::test]
async fn saved_hostname_with_host_proxy_is_refused_before_state() {
    for extra in [
        vec![],
        vec!["--allow-lan=false", "--allow-egress", "10.0.0.1"],
    ] {
        let mut env = TestEnv::new();
        env.write_user_config(
            "# sk-live-SENTINEL-305\n[network]\nallow_egress = [\"api.example.com\"]\n",
        );
        let (result, _sink) = launch_with_env(
            &mut env,
            "shell",
            &extra,
            &[("HTTPS_PROXY", "http://127.0.0.1:9")],
        )
        .await;
        let message = expect_refusal(result, "a persisted hostname under a proxy");
        assert!(
            message.contains("hostname allowances cannot be enforced through the host HTTP proxy"),
            "{message}"
        );
        assert!(
            message.contains(&format!("persisted hostname grants from \"{}\" [network] apply to every launch; remove them there", env.user_config().to_string_lossy())),
            "{message}"
        );
        assert!(!message.contains("sk-live-SENTINEL-305"), "{message}");
        assert_no_launch_state(&env, "a persisted hostname under a proxy");
    }

    let mut env = TestEnv::new();
    env.write_user_config("[network]\n");
    let (result, _sink) = launch_with_env(
        &mut env,
        "shell",
        &[],
        &[("HTTPS_PROXY", "http://127.0.0.1:9")],
    )
    .await;
    expect_plan(result, "an empty network table under a proxy");
}

/// `T7`: a persisted hostname grant and the authorized tool's own request for
/// the same name collapse to one rule attributed to both tiers.
#[tokio::test]
async fn saved_hostname_grant_merges_with_the_authorized_tools_request() {
    for saved in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_project_config(&format!(
            "{FETCHER}network_requests = [\"api.example.com\"]\n"
        ));
        if saved {
            env.write_user_config("[network]\nallow_egress = [\"api.example.com\"]\n");
        }
        let (result, _sink) = launch(&mut env, "fetcher", &[], &[]).await;
        let plan = expect_plan(result, &format!("saved {saved}"));
        assert_eq!(
            sandbox_config(&plan)["network"]["policy"]["rules"],
            serde_json::json!([
                {"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}
            ]),
            "saved {saved}: one rule, whichever tiers grant it"
        );
        let expected_tag = if saved {
            "==> Egress policy: allowing TLS to api.example.com (persisted grants and tool fetcher)\n"
        } else {
            "==> Egress policy: allowing TLS to api.example.com (tool fetcher)\n"
        };
        let text = notices(&plan);
        assert!(text.contains(expected_tag), "saved {saved}: {text}");
    }
    // With the saved grant, the persisted tier is named on its own line, so a
    // mutation that dropped reference expansion would lose it.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(&format!(
        "{FETCHER}network_requests = [\"other.example\"]\n"
    ));
    env.write_user_config("[network]\nallow_egress = [\"api.example.com\"]\n");
    let (result, _sink) = launch(&mut env, "fetcher", &[], &[]).await;
    let plan = expect_plan(result, "the split grant");
    assert_eq!(
        domain_rules_of(&sandbox_config(&plan)),
        [
            ("api.example.com".to_owned(), vec![443]),
            ("other.example".to_owned(), vec![443]),
        ],
        "the persisted grant must still reach the policy"
    );
    let text = notices(&plan);
    assert!(
        text.contains("==> Egress policy: allowing TLS to other.example (tool fetcher)\n"),
        "{text}"
    );
}

/// `T8`: credential overlays preserve grants; detects policy replacement.
#[tokio::test]
async fn saved_grants_survive_the_credential_overlay() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(&format!(
        "{ONE_YAML_TOOL}\n[network]\nallow_lan = true\nallow_egress = [\"api.example.com\",\"tcp://git.example.com:8443\"]\n"
    ));
    write_credentials(&env, OVERLAY_CREDENTIALS);
    let (result, _sink) = env
        .attempt_with_env(
            &["agent-vm", "t"],
            &[(
                "AGENT_VM_TEST_CREDENTIAL",
                "my-service=sk-test-overlay-value",
            )],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "the overlay launch");
    let config = sandbox_config(&plan);
    assert_eq!(
        config["network"]["tls"]["intercepted_ports"],
        serde_json::json!([443, 8443, 9443])
    );
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([
            {"direction":"egress","destination":{"group":"private"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443},{"start":8443,"end":8443}],"action":"allow"},
            {"direction":"egress","destination":{"domain":"git.example.com"},"protocols":["tcp"],"ports":[{"start":8443,"end":8443}],"action":"allow"}
        ])
    );
    assert!(
        !config["network"]["secrets"]["header_credentials"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

/// `T9`: the persisted-network rows render exactly the shared oracle's
/// diagnostics — the native harness and this launcher share one evidence table.
#[tokio::test]
async fn native_row_oracles_are_rendered_diagnostics() {
    let rows: std::collections::BTreeSet<_> = PN_ORACLES
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split_once('\t').unwrap().0)
        .collect();
    assert_eq!(
        rows,
        ["PN1", "PN2", "PN3", "PN4B", "PN5"].into_iter().collect()
    );
    for row in ["PN1", "PN2", "PN3", "PN4B"] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        if row != "PN1" {
            env.write_user_config(PN_HOST);
        }
        if row == "PN4B" {
            let target = env.home.join("dotfile");
            std::fs::rename(env.user_config(), &target).unwrap();
            let config = env.user_config();
            std::fs::create_dir_all(config.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(&target, &config).unwrap();
        }
        let extra: &[&str] = if row == "PN3" {
            &["--allow-host=false"]
        } else {
            &[]
        };
        let (result, _sink) = launch(&mut env, "shell", extra, &[]).await;
        // PN4B is the symlinked file *with* `[network]`, so its read is refused;
        // the oracle's rows are the refusal's rendering rather than a plan's
        // notices. The other rows prepare and render the same text as notices.
        let text = if row == "PN4B" {
            expect_refusal(result, row)
        } else {
            notices(&expect_plan(result, row))
        };
        for (_, expected) in PN_ORACLES
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .filter(|(key, _)| *key == row)
        {
            assert!(text.contains(expected), "{row}: {text}");
        }
    }
}

/// Finding 2's control: with **no** config nothing is granted. Bare `shell` and
/// the direct route prepare at default-deny, and an agent name — which is not a
/// verb at all — never reaches a launch.
#[tokio::test]
async fn no_config_launches_grant_no_destination() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    let plan = expect_plan(result, "bare shell with no config");
    assert_eq!(
        sandbox_config(&plan)["network"]["policy"],
        default_deny_policy()
    );
    for separator in [false, true] {
        let (result, _sink) = direct_launch(&mut env, separator, &["--no-git"], &["probe"]).await;
        let plan = expect_plan(result, "the direct route with no config");
        assert_eq!(
            sandbox_config(&plan)["network"]["policy"],
            default_deny_policy(),
            "separator {separator}: the direct route grants nothing"
        );
    }
    // A tool or agent name with no config is clap's `InvalidSubcommand` (an
    // exiting parser outcome this module may not call), so "the name never
    // reaches a boot" is process evidence and stays in `launch_boundaries`.
}

/// `R7`: a named-only template a user appended is a complete launch — agy's
/// argv, exactly its four hosts, and no provider-owned facet, although the host
/// Google login is present and a `pi` control captures it.
#[tokio::test]
async fn the_agy_template_launches_with_its_argv_and_requests() {
    const AGY_REQUESTS: [&str; 4] = [
        "cloudcode-pa.googleapis.com",
        "daily-cloudcode-pa.googleapis.com",
        "oauth2.googleapis.com",
        "www.googleapis.com",
    ];
    // An unexpired synthetic Google login. The raw access token is a canary: it
    // must reach the host-only secret dir on a capture and never the guest.
    const HOST_ACCESS: &str = "host-antigravity-access-agy-control";
    const HOST_AUTH: &str = r#"{"antigravity":{"type":"oauth","access":"host-antigravity-access-agy-control","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#;

    // The control: the seed really is capturable, so the absences below mean
    // something. `pi` *selects* the `antigravity` provider.
    {
        let mut control = TestEnv::new();
        control.clear_proxies();
        control.seed_fake_logins();
        starter_user_config(&control);
        let auth = control.home.join(".pi/agent/auth.json");
        std::fs::create_dir_all(auth.parent().unwrap()).unwrap();
        std::fs::write(&auth, HOST_AUTH).unwrap();
        let (result, _sink) = launch(&mut control, "pi", &[], &[]).await;
        let pi = expect_plan(result, "the pi control");
        let pi_config = sandbox_config(&pi);
        let registered = declared_env_names(&pi_config);
        assert!(
            registered
                .iter()
                .any(|name| name == &"MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
            "the control must register the Antigravity proxy secret"
        );
        let pi_state = pi.session().state_dir.clone();
        let pi_secrets = crate::secrets::host_secret_dir_path(&pi_state);
        let token = std::fs::read(pi_secrets.join("antigravity")).unwrap_or_else(|error| {
            panic!(
                "the control writes the host-only token file {}: {error}",
                pi_secrets.join("antigravity").to_string_lossy()
            )
        });
        assert_eq!(
            String::from_utf8_lossy(&token),
            HOST_ACCESS,
            "the real token reaches the host-only secret dir"
        );
        let guest_auth = pi_state.join("pi/agent/auth.json");
        let bytes = std::fs::read(&guest_auth).unwrap_or_else(|error| {
            panic!(
                "the control writes the guest placeholder {}: {error}",
                guest_auth.to_string_lossy()
            )
        });
        let guest_auth: serde_json::Value =
            serde_json::from_slice(&bytes).expect("the guest auth document is JSON");
        let guest_access = guest_auth["antigravity"]["access"]
            .as_str()
            .unwrap_or_else(|| {
                panic!("the guest auth document carries an antigravity row: {guest_auth}")
            });
        assert_ne!(
            guest_access, HOST_ACCESS,
            "the guest never receives the host's access token"
        );
        assert!(
            guest_access.starts_with("msb-antigravity-placeholder"),
            "the guest row is the launcher's placeholder: {guest_auth}"
        );
    }

    // The launch under test, whose state dir no launch has written yet.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_with_tools(&env, &["agy"]);
    let auth = env.home.join(".pi/agent/auth.json");
    std::fs::create_dir_all(auth.parent().unwrap()).unwrap();
    std::fs::write(&auth, HOST_AUTH).unwrap();

    let (result, _sink) = launch(&mut env, "agy", &[], &[]).await;
    let plan = expect_plan(result, "agy");
    assert!(
        rendered(&plan).ends_with("; exec -- 'agy' '--dangerously-skip-permissions'"),
        "{}",
        rendered(&plan)
    );

    let config = sandbox_config(&plan);
    assert_eq!(
        config["network"]["policy"]["rules"],
        expected_hostname_rules(&AGY_REQUESTS),
        "agy's grant is exactly its four declared hosts"
    );
    assert_eq!(config["network"]["policy"]["default_egress"], "deny");
    assert!(
        declared_env_names(&config).is_empty(),
        "agy declares no credential, so nothing is registered — although the host \
         login is there and the `pi` control captured it"
    );

    let state = plan.session().state_dir.clone();
    let secrets = crate::secrets::host_secret_dir_path(&state);
    for name in ["anthropic", "openai", "copilot", "antigravity"] {
        let path = secrets.join(name);
        assert_eq!(
            std::fs::symlink_metadata(&path)
                .map_err(|error| error.kind())
                .err(),
            Some(std::io::ErrorKind::NotFound),
            "no host token file for {name}: {}",
            path.to_string_lossy()
        );
    }
    let pi_auth = state.join("pi/agent/auth.json");
    assert_eq!(
        std::fs::symlink_metadata(&pi_auth)
            .map_err(|error| error.kind())
            .err(),
        Some(std::io::ErrorKind::NotFound),
        "no Pi auth.json: {}",
        pi_auth.to_string_lossy()
    );
    let gemini = state.join("home/.gemini");
    assert_eq!(
        std::fs::symlink_metadata(&gemini)
            .map_err(|error| error.kind())
            .err(),
        Some(std::io::ErrorKind::NotFound),
        "no ~/.gemini link in the guest home: {}",
        gemini.to_string_lossy()
    );
    let normalized = normalized_config(&env, &plan);
    assert!(
        cli_binds(&normalized).contains(&("$STATE_DIR/home".to_owned(), "$HOME".to_owned(), false)),
        "the guest HOME is still the project's state-dir bind: {:?}",
        cli_binds(&normalized)
    );
}

/// A starter launch grants hostnames, so a host proxy it cannot honour refuses
/// it before the boot; the same launch without a proxy prepares with exactly
/// those grants.
#[tokio::test]
async fn starter_launch_with_a_host_proxy_is_refused_and_its_twin_boots() {
    let mut env = TestEnv::new();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (refused, _sink) = launch_with_env(
        &mut env,
        "claude",
        &[],
        &[("HTTPS_PROXY", "http://127.0.0.1:9")],
    )
    .await;
    let message = expect_refusal(refused, "a starter launch under a proxy");
    assert!(
        message.contains("hostname allowances cannot be enforced through the host HTTP proxy"),
        "{message}"
    );
    assert!(
        message.contains("authorized tool \"claude\" grants its network_requests for this launch"),
        "the refusal names the declaration to remove: {message}"
    );

    let (booted, _sink) = launch(&mut env, "claude", &[], &[]).await;
    let plan = expect_plan(booted, "the starter twin");
    assert_eq!(
        domain_rules_of(&sandbox_config(&plan)),
        [
            ("api.anthropic.com".to_owned(), vec![443]),
            ("mcp-proxy.anthropic.com".to_owned(), vec![443]),
            ("platform.claude.com".to_owned(), vec![443]),
        ]
    );
}

/// ADR-0075 R2/R7: with `tool:` gone from every grammar, the allowance grammar
/// decides. `tool:<port>` is an ordinary literal hostname; `tool:<name>` is a
/// port error that grants nothing, on the flag and in a persisted list alike,
/// and never echoes the entry.
#[tokio::test]
async fn tool_prefixed_entries_are_decided_by_the_allowance_grammar() {
    // Scoped: the per-case fixture below must not overlap this one under the
    // process-wide environment guard.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let (result, _sink) =
            launch(&mut env, "shell", &["--allow-egress", "tool:8443"], &[]).await;
        let plan = expect_plan(result, "tool:8443");
        let config = sandbox_config(&plan);
        assert_eq!(
            config["network"]["policy"]["rules"],
            serde_json::json!([
                {"direction":"egress","destination":{"domain":"tool"},"protocols":["tcp"],"ports":[{"start":8443,"end":8443}],"action":"allow"}
            ])
        );
        assert_eq!(
            config["network"]["tls"]["intercepted_ports"],
            serde_json::json!([443, 8443])
        );
        let text = notices(&plan);
        assert!(
            text.contains("==> Egress policy: allowing TLS to tool on ports 8443\n"),
            "a numeric suffix is a port, not a tool reference: {text}"
        );
    }

    for persisted in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let (args, position) = if persisted {
            env.write_user_config("[network]\nallow_egress = [\"tool:codex\"]\n");
            (vec![], "network.allow_egress[0]")
        } else {
            (vec!["--allow-egress", "tool:codex"], "--allow-egress #1")
        };
        let (result, _sink) = launch(&mut env, "shell", &args, &[]).await;
        let message = expect_refusal(result, "tool:codex");
        assert!(
            message.contains(&format!(
                "{position}: port must be a decimal number 1-65535"
            )),
            "{message}"
        );
        assert!(
            !message.contains("tool:codex"),
            "the entry leaked: {message}"
        );
        assert_no_launch_state(&env, "tool:codex");
    }
}

/// `#749`: a project tool needs no list to launch, and its own request is granted
/// by the declaration that is its authority.
#[tokio::test]
async fn a_project_tool_launches_and_grants_its_own_request() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config("# no tools\n");
    env.write_project_config(&requests_tool("fetcher", &["p.example"]));
    let (result, _sink) = launch(&mut env, "fetcher", &[], &[]).await;
    let plan = expect_plan(result, "a project tool's own request");
    assert_eq!(
        domain_rules_of(&sandbox_config(&plan)),
        [("p.example".to_owned(), vec![443])],
        "the declaration is the authority; no list is required"
    );
}

/// `A33`: every direct spelling accepts and refuses a `set:` reference exactly
/// like a catalog launch. The exit status difference is process evidence and
/// lives in `launch_boundaries`.
#[tokio::test]
async fn direct_routes_accept_and_refuse_references_like_catalog_launches() {
    let sets = "[egress_sets]\ncorp = [\"api.example.com\", \"tcp://git.example.com:8443\"]\n";
    for separator in [false, true] {
        // Positive: the expansion reaches policy.
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(sets);
        let (result, _sink) = direct_launch(
            &mut env,
            separator,
            &["--allow-egress", "set:corp"],
            &["probe"],
        )
        .await;
        let plan = expect_plan(result, "set:corp on a direct route");
        assert_eq!(
            domain_rules_of(&sandbox_config(&plan)),
            [
                ("api.example.com".to_owned(), vec![443, 8443]),
                ("git.example.com".to_owned(), vec![8443]),
            ],
            "separator {separator}"
        );
    }

    // Negative: malformed and unknown, on both route shapes.
    for (options, reason) in [
        (
            &["--allow-egress", "set:-x"][..],
            "an egress reference must be set:NAME or set:ALIAS:NAME with a valid source alias ([a-z] first, then [a-z0-9_-]) and egress-set name ([A-Za-z0-9_] first, then [A-Za-z0-9_.-])".to_owned(),
        ),
        (
            &["--allow-egress", "set:nope"][..],
            EGRESS_SET_UNKNOWN.to_owned(),
        ),
    ] {
        for separator in [false, true] {
            let mut env = TestEnv::new();
            env.clear_proxies();
            env.write_user_config(sets);
            let (result, _sink) =
                direct_launch(&mut env, separator, options, &["probe"]).await;
            let message = expect_refusal(result, &format!("{options:?}"));
            assert!(message.contains(&reason), "{message}");
        }
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(sets);
        let (result, _sink) = launch(&mut env, "shell", options, &[]).await;
        let message = expect_refusal(result, &format!("{options:?} on the catalog route"));
        assert!(message.contains(&reason), "{message}");
    }
}

/// `A33`, positive CLI half: a user config with **no** `[network]` table, and
/// `--allow-egress set:fetcher` on both direct spellings, with a bare literal in
/// the same launch so the widened ports are visible next to the pinned ones.
#[tokio::test]
async fn direct_routes_expand_a_cli_set_reference_with_no_user_network_table() {
    let sets = "[egress_sets]\nfetcher = [\"api.example.com\", \"tcp://git.example.com:8443\"]\n";
    let options = [
        "--allow-egress",
        "set:fetcher",
        "--allow-egress",
        "bare.example.com",
    ];
    for separator in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(sets);
        let (result, _sink) = direct_launch(&mut env, separator, &options, &["probe"]).await;
        let plan = expect_plan(result, "the direct set reference");
        assert_set_reference_expansion(&plan, &format!("direct {separator}"));
    }
    // The catalog route, for parity: the same flags, the same policy.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(sets);
    let (result, _sink) = launch(
        &mut env,
        "shell",
        &[
            "--allow-egress",
            "set:fetcher",
            "--allow-egress",
            "bare.example.com",
        ],
        &[],
    )
    .await;
    let plan = expect_plan(result, "the catalog set reference");
    assert_set_reference_expansion(&plan, "catalog");
}

/// The policy and notice a CLI `set:` reference produces beside a bare literal.
fn assert_set_reference_expansion(plan: &LaunchPlan, route: &str) {
    let config = sandbox_config(plan);
    assert_eq!(
        domain_rules_of(&config),
        [
            ("api.example.com".to_owned(), vec![443, 8443]),
            ("git.example.com".to_owned(), vec![8443]),
            ("bare.example.com".to_owned(), vec![443, 8443]),
        ],
        "{route}"
    );
    assert_eq!(
        config["network"]["tls"]["intercepted_ports"],
        serde_json::json!([443, 8443]),
        "{route}"
    );
    let text = notices(plan);
    assert!(
        text.contains(
            "==> Egress policy: allowing TLS to fetcher (1), bare.example.com on ports 443, 8443 (--allow-egress)\n\
             ==> Egress policy: allowing TLS to fetcher (1) on ports 8443 (--allow-egress)\n\
             ==> list: agent-vm access egress\n"
        ),
        "{route}: {text}"
    );
    // R20/A23: a CLI reference is never called persisted.
    assert!(!text.contains("persisted"), "{route}: {text}");
}

/// `A13`/`Q6`: a symlinked user file that declares `[egress_sets]` is refused at
/// load for the *table*, with nothing referencing it; the same file without the
/// table still launches.
#[tokio::test]
async fn egress_sets_unsafe_file_is_refused_before_launch_state() {
    // Scoped so the positive control below gets the environment guard.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let target = env.home.join(".config/agent-vm/dotfile");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "[egress_sets]\ncorp = [\"10.0.0.5\"]\n").unwrap();
        let config = env.user_config();
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &config).unwrap();
        let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
        let message = expect_refusal(result, "a symlinked [egress_sets]");
        assert!(
            message.contains(&format!(
                "config: \"{}\": [egress_sets] requires config.toml to be a regular file",
                env.user_config().to_string_lossy()
            )),
            "{message}"
        );
        assert!(
            message.contains("review the [egress_sets] table"),
            "{message}"
        );
        assert_no_launch_state(&env, "a symlinked [egress_sets]");
    }

    // The same file without the table still launches, so the refusal is about
    // this field and not about symlinks.
    let mut env = TestEnv::new();
    env.clear_proxies();
    let target = env.home.join(".config/agent-vm/dotfile");
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::write(&target, requests_tool("custom", &["a.example"])).unwrap();
    let config = env.user_config();
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&target, &config).unwrap();
    let (result, _sink) = launch(
        &mut env,
        "shell",
        &["--allow-egress", "api.example.com"],
        &[],
    )
    .await;
    expect_plan(result, "a symlinked file without [egress_sets]");
}

/// `A27`/`R20`/`R23–R25`: a persisted nested set reaches policy — domains and
/// numeric allowances alike — and the notices name the reference the user wrote,
/// never the set it nests.
#[tokio::test]
async fn persisted_set_reference_grants_its_nested_closure() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(
        "[egress_sets]\n\
         agents = [\"api.openai.com\", \"set:corp\"]\n\
         corp = [\"git.corp.example\", \"10.0.0.5\"]\n\
         \n\
         [network]\nallow_egress = [\"set:agents\"]\n",
    );
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    let plan = expect_plan(result, "a nested set");
    let config = sandbox_config(&plan);
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([
            {"direction":"egress","destination":{"cidr":"10.0.0.5/32"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"domain":"api.openai.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"},
            {"direction":"egress","destination":{"domain":"git.corp.example"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}
        ])
    );
    assert_eq!(
        config["network"]["tls"]["intercepted_ports"],
        serde_json::json!([443])
    );
    let text = notices(&plan);
    assert!(
        text.contains("==> Egress policy: allowing 10.0.0.5/32 (persisted grants via set:agents)"),
        "{text}"
    );
    assert!(
        text.contains(
            "==> Egress policy: allowing TLS to agents (2)\n==> list: agent-vm access egress\n"
        ),
        "{text}"
    );
    // A nested chain is never named: only the entry the user wrote.
    assert!(!text.contains("set:corp"), "{text}");
}

/// `A28`: a CLI `set:` resolves with no user `[network]` table at all, and its
/// tag names the reference on the CLI tier.
#[tokio::test]
async fn cli_set_reference_expands_without_a_network_table() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config("[egress_sets]\nagents = [\"api.openai.com\"]\n");
    let (result, _sink) = launch(&mut env, "shell", &["--allow-egress", "set:agents"], &[]).await;
    let plan = expect_plan(result, "a CLI set reference");
    assert_eq!(
        domain_rules_of(&sandbox_config(&plan)),
        [("api.openai.com".to_owned(), vec![443])]
    );
    let text = notices(&plan);
    assert!(
        text.contains(
            "==> Egress policy: allowing TLS to agents (1) (--allow-egress)\n==> list: agent-vm access egress\n"
        ),
        "{text}"
    );
    assert!(!text.contains("persisted"), "{text}");
}

/// `A29`: declaring a set grants nothing. Definitions alone mount nothing, and
/// here nothing at all is allowed — no rule, no tag.
#[tokio::test]
async fn declared_egress_sets_grant_nothing() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(
        "[egress_sets]\ncorp = [\"10.0.0.5\", \"git.corp.example\"]\nempty = []\n",
    );
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    let plan = expect_plan(result, "a declaration-only config");
    let config = sandbox_config(&plan);
    assert_eq!(config["network"]["policy"]["default_egress"], "deny");
    assert_eq!(config["network"]["policy"]["rules"], serde_json::json!([]));
    let text = notices(&plan);
    assert!(!text.contains("via set:"), "{text}");
    assert!(!text.contains("10.0.0.5"), "{text}");
    assert!(!text.contains("git.corp.example"), "{text}");
}

/// `A31`, CLI half: a reference with no user config at all, and an undeclared
/// name, both fail at the entry's position and create no launch state.
#[tokio::test]
async fn cli_set_reference_errors_before_launch_state() {
    // Scoped so the declared-set fixture below gets the environment guard.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let (result, _sink) = launch(&mut env, "shell", &["--allow-egress", "set:corp"], &[]).await;
        let message = expect_refusal(result, "set:corp with no user config");
        assert!(
            message.contains(&format!("--allow-egress #1: {EGRESS_SET_UNKNOWN}")),
            "{message}"
        );
        assert_no_launch_state(&env, "set:corp with no user config");
    }

    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(&format!(
        "{}[egress_sets]\ncorp = [\"10.0.0.5\"]\n",
        requests_tool("x", &["a.example"])
    ));
    let (result, _sink) = launch(&mut env, "shell", &["--allow-egress", "set:nope"], &[]).await;
    let message = expect_refusal(result, "set:nope");
    assert!(
        message.contains(&format!("--allow-egress #1: {EGRESS_SET_UNKNOWN}")),
        "{message}"
    );
    assert_no_launch_state(&env, "set:nope");
}

/// `A36`/`R28`: no set refusal echoes a key, a set name or an entry, whichever
/// of the three carries a sentinel — on load and on the CLI route alike.
#[tokio::test]
async fn set_refusals_never_echo_the_entry_or_its_name() {
    const SENTINEL: &str = "sk-live-SENTINEL-511";
    // A key the name rule refuses.
    let bad_key = format!("[egress_sets]\n\"{SENTINEL} x\" = [\"10.0.0.5\"]\n");
    // A valid name nothing declares.
    let undeclared = format!(
        "[egress_sets]\nok = [\"10.0.0.5\"]\n\n[network]\nallow_egress = [\"set:{SENTINEL}\"]\n"
    );
    // An entry the allowance grammar refuses.
    let bad_entry = format!("[egress_sets]\nok = [\"a b {SENTINEL}\"]\n");
    // A nested set nothing declares.
    let unknown_nested = format!("[egress_sets]\nok = [\"set:{SENTINEL}\"]\n");

    for (body, expected) in [
        (
            bad_key,
            "egress_sets: definition 0 has an invalid name".to_owned(),
        ),
        (
            undeclared,
            format!("network.allow_egress[0]: {EGRESS_SET_UNKNOWN}"),
        ),
        (bad_entry, "egress_sets[0][0]: ".to_owned()),
        (
            unknown_nested,
            format!("egress_sets[0][0]: {EGRESS_SET_UNKNOWN}"),
        ),
    ] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(&body);
        let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
        let message = expect_refusal(result, &body);
        assert!(message.contains(&expected), "{body}: {message}");
        assert!(
            !message.contains(SENTINEL),
            "{body} echoed the sentinel: {message}"
        );
    }

    // The CLI route: an unknown name and a malformed one, both silent about it.
    for entry in [format!("set:{SENTINEL}"), format!("set:{SENTINEL}/x")] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config("[egress_sets]\nok = [\"10.0.0.5\"]\n");
        let (result, _sink) = launch(&mut env, "shell", &["--allow-egress", &entry], &[]).await;
        let message = expect_refusal(result, &entry);
        assert!(!message.contains(SENTINEL), "{entry}: {message}");
        assert_no_launch_state(&env, &entry);
    }
}

/// `A39`: a persisted set error fails load, so every route reports it — both
/// direct spellings and a catalog launch. The exit statuses and the `doctor`
/// section are process evidence and stay in `launch_boundaries`.
#[tokio::test]
async fn persisted_set_error_fails_every_route_and_doctor() {
    let reason = format!("egress_sets[0][0]: {EGRESS_SET_UNKNOWN}");
    let user_config =
        "[egress_sets]\ncorp = [\"set:nope\"]\n\n[network]\nallow_egress = [\"set:corp\"]\n"
            .to_owned();
    for separator in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(&user_config);
        let (result, _sink) = direct_launch(&mut env, separator, &[], &["probe"]).await;
        let message = expect_refusal(result, &format!("direct {separator}"));
        assert!(message.contains(&reason), "{message}");
        assert_no_launch_state(&env, "a persisted set error on a direct route");
    }
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(&user_config);
    let (result, _sink) = launch(&mut env, "shell", &[], &[]).await;
    let message = expect_refusal(result, "the catalog route");
    assert!(message.contains(&reason), "{message}");
    assert_no_launch_state(&env, "a persisted set error on the catalog route");
}
