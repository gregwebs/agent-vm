use super::harness::*;

const ONE_YAML_TOOL: &str =
    "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\"]\n";

const FETCHER: &str = "[[tools]]\nname = \"fetcher\"\ncommand = \"/bin/echo\"\ntools = []\n";
const FETCH_REQUESTS: &str =
    "network_requests = [\"api.example.com\",\"tcp://git.corp.example:8443\"]\n";

const PN_ORACLES: &str =
    include_str!("../../../../script/test/fixtures/persisted-network/expected-stderr.tsv");
const PN_HOST: &str =
    include_str!("../../../../script/test/fixtures/persisted-network/user-allow-host.toml");

async fn assert_refused_without_launch_state(
    harness: &PlanHarness,
    outcome: PrepareOutcome,
    expected_status: crate::FailureStatus,
    route: &str,
    message: &str,
) {
    let (err, status, streamed) = outcome.expect_error();
    assert_eq!(status, expected_status, "{route}: unexpected status");
    let rendered = format!("{err:#}\n{streamed}");
    assert!(rendered.contains(message), "{route}: {rendered}");
    assert!(
        !streamed.lines().any(|line| line.starts_with("==> ")),
        "{route}: a refused launch prints no notice: {streamed}"
    );
    let hash = project_hash(&harness.project_root);
    for absent in [
        hash.clone(),
        format!("{hash}.mounts"),
        format!("{hash}.secrets"),
    ] {
        assert!(
            !harness.state_root.join(&absent).exists(),
            "{route}: a refused launch must not create {absent}"
        );
    }
    assert!(
        !harness
            .home_root
            .join(".config/agent-vm/image-pins.json")
            .exists(),
        "{route}: a refused launch must not record an approval"
    );
}

fn assert_saved_refusal(h: &PlanHarness, outcome: PrepareOutcome, reason: &str) {
    let (err, _, streamed) = outcome.expect_error();
    let rendered = format!("{err:#}\n{streamed}");
    assert!(rendered.contains(reason), "{rendered}");
    assert!(
        rendered.contains(&h.user_config().display().to_string()),
        "{rendered}"
    );
    assert!(!rendered.contains("sk-live-SENTINEL-305"));
    assert!(
        !h.home_root
            .join(".config/agent-vm/image-pins.json")
            .exists()
    );
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
}

#[tokio::test]
async fn network_flags_reach_the_sandbox_config() {
    let harness = PlanHarness::new();
    let (err, _, _) = harness
        .launch(
            "shell",
            &[
                "--allow-internet-egress",
                "--allow-lan",
                "--allow-egress",
                "tcp://[10.0.0.0/24]:22",
                "--allow-egress",
                "10.0.0.0/24:22",
            ],
        )
        .await
        .expect_error();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("--allow-egress #2: a port on a CIDR needs brackets"),
        "{msg}"
    );

    let harness = PlanHarness::new();
    let planned = harness
        .launch(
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
        )
        .await
        .expect_planned();
    let config = planned.normalized_config(&harness);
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

#[tokio::test]
async fn rejected_allowance_is_refused_before_launch_state_is_created() {
    let mount_source = project_tempdir();
    std::fs::write(mount_source.path().join("sentinel"), "seed").unwrap();

    let rejected = PlanHarness::starter();
    let mount = format!("{}:/forked:fork", mount_source.path().display());
    let (err, _, streamed) = rejected
        .launch(
            "claude",
            &["--mount", &mount, "--allow-egress", "udp://api.example.com"],
        )
        .await
        .expect_error();
    assert!(
        !rejected
            .home_root
            .join(".config/agent-vm/image-pins.json")
            .exists()
    );
    let rendered = format!("{err:#}\n{streamed}");
    assert!(
        rendered.contains("hostnames allow TLS over TCP only"),
        "{rendered}"
    );
    assert!(
        !rendered.contains("api.example.com"),
        "the raw hostname must not be echoed: {rendered}"
    );
    let hash = project_hash(&rejected.project_root);
    assert!(
        !rejected.state_root.join(&hash).exists(),
        "a rejected launch must not create the project state dir"
    );
    assert!(
        !rejected.state_root.join(format!("{hash}.mounts")).exists(),
        "a rejected launch must not create the fork store"
    );
    assert!(
        !rejected.state_root.join(format!("{hash}.secrets")).exists(),
        "a rejected launch must not capture credentials"
    );

    let control = PlanHarness::starter();
    let mount = format!("{}:/forked:fork", mount_source.path().display());
    let _planned = control
        .launch(
            "claude",
            &["--mount", &mount, "--allow-egress", "api.example.com"],
        )
        .await
        .expect_planned();
    let hash = project_hash(&control.project_root);
    let mounts = control.state_root.join(format!("{hash}.mounts"));
    assert!(mounts.exists(), "the fork store must be created");
    assert!(
        dir_contains(&mounts, "sentinel", "seed"),
        "the fork seed must contain the sentinel"
    );
    assert!(
        control
            .state_root
            .join(format!("{hash}.secrets"))
            .join("anthropic")
            .exists(),
        "the control must capture the host credential before the image pull fails"
    );
    assert!(
        control.state_root.join(&hash).join("home").exists(),
        "the control must provision the guest home"
    );
}

#[tokio::test]
async fn a_refused_resource_ceiling_is_refused_before_the_runtime_prologue() {
    let mount_source = project_tempdir();
    std::fs::write(mount_source.path().join("sentinel"), "seed").unwrap();
    let mount = format!("{}:/forked:fork", mount_source.path().display());

    type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)], &'a str);
    let cases: [Case; 6] = [
        (&["--memory", "0"], &[], "--memory must be at least 1 GiB"),
        (&["--cpus", "0"], &[], "--cpus must be at least 1"),
        (
            &["--memory", "4194304"],
            &[],
            "--memory in GiB overflows u32 MiB",
        ),
        (
            &[],
            &[("AGENT_VM_MEMORY_GIB", "0")],
            "--memory must be at least 1 GiB",
        ),
        (&[], &[("AGENT_VM_CPUS", "0")], "--cpus must be at least 1"),
        (
            &[],
            &[("AGENT_VM_MEMORY_GIB", "4194304")],
            "--memory in GiB overflows u32 MiB",
        ),
    ];

    for (options, environment, message) in cases {
        for tool in ["claude", "shell"] {
            let harness = PlanHarness::starter();
            let mut argv: Vec<&str> = options.to_vec();
            argv.extend(["--mount", &mount]);
            let outcome = harness.launch_with_env(tool, &argv, environment).await;
            let route = format!("{tool} {options:?} {environment:?}");
            assert_refused_without_launch_state(
                &harness,
                outcome,
                crate::FailureStatus::Ordinary,
                &route,
                message,
            )
            .await;
        }
        for form in DIRECT_FORMS {
            let harness = PlanHarness::new();
            let mut options_with_mount: Vec<&str> = options.to_vec();
            options_with_mount.extend(["--mount", &mount]);
            let outcome = harness
                .direct(DirectInvocation {
                    form,
                    options: &options_with_mount,
                    vector: &["claude"],
                    envs: environment,
                })
                .await;
            let route = format!("{form:?} {options:?} {environment:?}");
            assert_refused_without_launch_state(
                &harness,
                outcome,
                crate::FailureStatus::DirectLauncher,
                &route,
                message,
            )
            .await;
        }
    }

    let control = PlanHarness::starter();
    let hash = project_hash(&control.project_root);
    let mounts = control.state_root.join(format!("{hash}.mounts"));
    assert!(
        !mounts.exists(),
        "the control must not have published a fork store before its launch"
    );
    let _planned = control
        .launch("claude", &["--memory", "1", "--mount", &mount])
        .await
        .expect_planned();
    assert!(
        dir_contains(&mounts, "sentinel", "seed"),
        "the control launch must publish the fork"
    );
}

#[tokio::test]
async fn a_refused_root_disk_is_a_usage_error_before_the_runtime_prologue() {
    for raw in ["0", "4194304"] {
        let options = ["--root-disk", raw];
        let mut routes: Vec<(PlanHarness, String)> = Vec::new();
        let tool = PlanHarness::starter();
        let err = tool.launch("claude", &options).await.expect_clap();
        assert_eq!(err.exit_code(), 2, "{raw}: {err}");
        routes.push((tool, err.render().to_string()));
        for form in DIRECT_FORMS {
            let direct = PlanHarness::new();
            let err = direct
                .direct(DirectInvocation {
                    form,
                    options: &options,
                    vector: &["claude"],
                    envs: &[],
                })
                .await
                .expect_clap();
            assert_eq!(err.exit_code(), 2, "{raw} {form:?}: {err}");
            routes.push((direct, err.render().to_string()));
        }
        for (harness, rendered) in routes {
            assert!(rendered.contains("--root-disk <GIB>"), "{raw}: {rendered}");
            assert!(
                rendered.contains("is not in 1..=4194303"),
                "{raw}: {rendered}"
            );
            let hash = project_hash(&harness.project_root);
            for absent in [hash.clone(), format!("{hash}.mounts")] {
                assert!(
                    !harness.state_root.join(&absent).exists(),
                    "{raw}: a refused launch must not create {absent}"
                );
            }
        }
    }
}

#[tokio::test]
async fn the_root_disk_reaches_the_builder_and_cli_beats_env() {
    async fn root_disk_mib(
        h: &PlanHarness,
        options: &[&str],
        envs: &[(&str, &str)],
    ) -> serde_json::Value {
        let mut argv = vec!["--no-git"];
        argv.extend_from_slice(options);
        let planned = h
            .direct(DirectInvocation {
                form: Form::Separator,
                options: &argv,
                vector: &["claude"],
                envs,
            })
            .await
            .expect_planned();
        planned.normalized_config(h)["image"]["Oci"]["root_disk"]["size_mib"].clone()
    }

    let harness = PlanHarness::new();
    assert_eq!(
        root_disk_mib(&harness, &[], &[]).await,
        serde_json::json!(16 * 1024),
        "the default is the writable-upper capacity"
    );
    assert_eq!(
        root_disk_mib(&harness, &[], &[("AGENT_VM_ROOT_DISK_GIB", "4")]).await,
        serde_json::json!(4 * 1024),
        "the environment binding is the same as the flag"
    );
    assert_eq!(
        root_disk_mib(
            &harness,
            &["--root-disk", "3"],
            &[("AGENT_VM_ROOT_DISK_GIB", "0")],
        )
        .await,
        serde_json::json!(3 * 1024),
        "--root-disk outranks AGENT_VM_ROOT_DISK_GIB"
    );
}

#[tokio::test]
async fn a_nondefault_ceiling_reaches_the_builder_and_cli_beats_env() {
    let harness = PlanHarness::new();
    let planned = harness
        .direct(DirectInvocation {
            form: Form::Separator,
            options: &["--memory", "16", "--cpus", "4", "--no-git"],
            vector: &["claude", "--x"],
            envs: &[("AGENT_VM_CPUS", "0"), ("AGENT_VM_MEMORY_GIB", "0")],
        })
        .await
        .expect_planned();
    let config = planned.normalized_config(&harness);
    assert_eq!(
        config["resources"],
        serde_json::json!({
            "cpus": 1,
            "memory_mib": 512,
            "max_cpus": 4,
            "max_memory_mib": 16384,
        })
    );
    assert_eq!(
        config["runtime"]["metrics_sample_interval_ms"],
        serde_json::json!(200)
    );
    assert!(
        planned
            .notices_text()
            .contains("; 512..=16384 MiB, 1..=4 vCPU)"),
        "{}",
        planned.notices_text()
    );
}

#[tokio::test]
async fn a_single_vcpu_ceiling_boots_one_vcpu_and_collapses_its_axis() {
    let harness = PlanHarness::starter();
    let planned = harness
        .launch_argv(
            "claude",
            &[
                "--image",
                BOGUS_IMAGE,
                "--memory",
                "4",
                "--cpus",
                "1",
                "--no-git",
            ],
            &[],
        )
        .await
        .expect_planned();
    let config = planned.normalized_config(&harness);
    assert_eq!(
        config["resources"],
        serde_json::json!({
            "cpus": 1,
            "memory_mib": 512,
            "max_cpus": 1,
            "max_memory_mib": 4096,
        })
    );
    assert!(
        planned.notices_text().contains("; 512..=4096 MiB, 1 vCPU)"),
        "{}",
        planned.notices_text()
    );
}

#[tokio::test]
async fn project_network_table_reaches_the_sandbox_policy() {
    let h = PlanHarness::new();
    h.write_project("[network]\nallow_lan = true\nallow_egress = [\"10.0.0.0/24\"]\n");
    let planned = h.launch_default("shell").await.expect_planned();
    let config = planned.normalized_config(&h);
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([
            {"direction":"egress","destination":{"cidr":"10.0.0.0/24"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"group":"private"},"protocols":[],"ports":[],"action":"allow"}
        ])
    );
    let notices = planned.notices_text();
    assert!(
        notices.contains("==> Egress authority: persisted grants from"),
        "{notices}"
    );
    assert!(
        notices.contains("allowing 10.0.0.0/24 (persisted grants)"),
        "{notices}"
    );
}

#[tokio::test]
async fn allowance_rejections_report_exact_messages() {
    let harness = PlanHarness::new();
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
        let (err, _, _) = harness
            .launch("shell", &["--allow-egress", value])
            .await
            .expect_error();
        let msg = format!("{err:#}");
        assert!(msg.contains(expected), "{value}: {msg}");
        assert!(
            (value == "host.microsandbox.internal" || !msg.contains(value)),
            "{value} must not be echoed: {msg}"
        );
    }
}

#[tokio::test]
async fn user_network_refusal_is_rendered_in_doctor_tool_configuration() {
    let harness = PlanHarness::new();
    harness.write_user_mode("[network]\nallow_lan = true\n", 0o600);
    let target = harness.home_root.join("dotfile");
    std::fs::rename(harness.user_config(), &target).unwrap();
    harness.symlink_user_config(&target);
    let doctor = harness.doctor(&[]);
    assert!(doctor.result.is_err(), "doctor must report config failure");
    let section = doctor
        .stdout
        .split("==> tool configuration")
        .nth(1)
        .unwrap()
        .split("\n==>")
        .next()
        .unwrap();
    assert!(section.contains("error: config:"), "{}", doctor.stdout);
    assert!(
        section.contains("reached through a symbolic link"),
        "{}",
        doctor.stdout
    );
}

#[tokio::test]
async fn credential_provisioning_adds_no_egress() {
    let harness = PlanHarness::starter();
    harness.write_user(
        "[[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n",
    );
    let planned = harness.launch_default("claude").await.expect_planned();
    let config = planned.normalized_config(&harness);
    assert_eq!(config["network"]["policy"]["default_egress"], "deny");
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([]),
        "credential provisioning must not add egress"
    );
    assert!(
        !config["network"]["secrets"]["secrets"]
            .as_array()
            .unwrap()
            .is_empty(),
        "the credential overlay must still be present"
    );
    assert_eq!(config["network"]["tls"]["enabled"], true);
    assert!(config["network"]["intercept"].is_object());
}

#[tokio::test]
async fn harness_probe_tool_launches_with_its_tool_arguments() {
    let harness = PlanHarness::new();
    harness.write_project(include_str!(
        "../../../../script/test/fixtures/egress-config.toml"
    ));
    let planned = harness
        .launch_with_tool_args("egressprobe", &["--no-git"], &["D1", "id-1"], &[])
        .await
        .expect_planned();
    assert_eq!(
        planned.guest_command(),
        "bash ./egress-probe.sh D1 id-1",
        "the tool arguments must reach the guest command verbatim"
    );
    assert_default_deny_zero_provision_network(
        &planned.config_json["network"],
        "egressprobe",
        false,
    );
}

#[tokio::test]
async fn hostname_with_host_proxy_is_refused_before_launch_state_is_created() {
    let harness = PlanHarness::new();
    let (err, _, _) = harness
        .launch_with_env(
            "shell",
            &["--allow-egress", "api.example.com"],
            &[("HTTPS_PROXY", "http://127.0.0.1:9")],
        )
        .await
        .expect_error();
    let msg = format!("{err:#}");
    assert!(
        !harness
            .home_root
            .join(".config/agent-vm/image-pins.json")
            .exists()
    );
    assert!(
        msg.contains("hostname allowances cannot be enforced through the host HTTP proxy (HTTPS_PROXY/HTTP_PROXY/ALL_PROXY): the proxy resolves the name, so the address scope is not checked; unset the proxy, use an IP/CIDR allowance, or use --allow-internet-egress"),
        "{msg}"
    );
    assert!(!msg.contains("api.example.com"));
    assert!(!msg.contains("127.0.0.1:9"));
    assert!(
        !harness
            .state_root
            .join(project_hash(&harness.project_root))
            .exists()
    );

    let control = PlanHarness::new();
    control
        .launch("shell", &["--allow-egress", "api.example.com"])
        .await
        .expect_planned();
}

#[tokio::test]
async fn zero_provision_hostname_launch_enables_interception() {
    let harness = PlanHarness::new();
    harness.write_user("[[tools]]\nname = \"plain\"\ncommand = \"/bin/echo\"\ntools = []\n");
    let planned = harness
        .launch("plain", &["--allow-egress", "api.example.com"])
        .await
        .expect_planned();
    let config = planned.normalized_config(&harness);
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

#[tokio::test]
async fn hostname_allowance_survives_the_credential_overlay() {
    let harness = PlanHarness::new();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      sentinelEnv: true\n      inject: [{domain: 'api.my-service.example:9443', header: x-api-key, format: '%s'}]\n",
    );
    let planned = harness
        .launch_with_env(
            "t",
            &[
                "--allow-egress",
                "api.example.com",
                "--allow-egress",
                "tcp://git.example.com:8443",
            ],
            &[(
                "AGENT_VM_TEST_CREDENTIAL",
                "my-service=sk-test-overlay-value",
            )],
        )
        .await
        .expect_planned();
    let config = planned.normalized_config(&harness);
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

#[tokio::test]
async fn requests_of_an_authorized_tool_are_granted() {
    let h = PlanHarness::new();
    h.write_user(&format!("{FETCHER}{FETCH_REQUESTS}"));
    for flags in [
        vec![],
        vec!["--allow-egress", "api.example.com"],
        vec!["--allow-internet-egress"],
    ] {
        let planned = h.launch("fetcher", &flags).await.expect_planned();
        let rules = domain_rules_of(&planned.normalized_config(&h));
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
            let h = PlanHarness::new();
            let body = format!(
                "{FETCHER}network_requests = [{}]\n",
                serde_json::to_string(raw).unwrap()
            );
            if user {
                h.write_user(&body);
            } else {
                h.write_project(&body);
            }
            let (err, _, streamed) = h.launch("fetcher", &[]).await.expect_error();
            let msg = format!("{err:#}");
            let (tier, path) = if user {
                ("user config", h.user_config())
            } else {
                ("project config", h.project_config())
            };
            assert_eq!(
                msg.lines().find(|l| l.starts_with("config:")).unwrap(),
                format!(
                    "config: {tier} \"{}\" declaration [0] tool \"fetcher\": network_requests[0]: {reason}",
                    path.display()
                )
            );
            let rendered = format!("{msg}\n{streamed}");
            for forbidden in ["SENTINEL-9c1f", "sentinel-9c1f", "allowing everything"] {
                assert!(!rendered.contains(forbidden), "{rendered}");
            }
            assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
            assert!(!h.state_root.join(".secrets").exists());
        }
    }
}

#[tokio::test]
async fn a_declared_launch_grants_its_folded_requests() {
    let h = PlanHarness::new();
    h.write_project(&format!(
        "mounts = [\"set:nope\"]\n{FETCHER}{FETCH_REQUESTS}"
    ));
    let (err, _, _) = h.launch("fetcher", &[]).await.expect_error();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("no file this project reads declares mount set"),
        "{msg}"
    );

    let h = PlanHarness::new();
    h.write_user(
        "\
         [[tools]]\nname = \"a\"\ncommand = \"a\"\nnetwork_requests = [\"a.example\"]\n\
         [[tools]]\nname = \"shell\"\ncommand = \"bash\"\ntools = [\"a\"]\n",
    );
    let planned = h.launch("home:shell", &[]).await.expect_planned();
    assert!(
        domain_rules_of(&planned.normalized_config(&h))
            .iter()
            .any(|(name, _)| name == "a.example"),
        "a `tools` reference folds its sibling's requests into the launch's grant"
    );

    let granted = PlanHarness::new();
    granted.write_user(
        "default_tools = [\"a\"]\n\
         [[tools]]\nname = \"a\"\ncommand = \"a\"\nnetwork_requests = [\"a.example\"]\n\
         [[tools]]\nname = \"shell\"\ncommand = \"bash\"\n",
    );
    let planned = granted.launch("shell", &[]).await.expect_planned();
    assert!(
        domain_rules_of(&planned.normalized_config(&granted))
            .iter()
            .any(|(name, _)| name == "a.example"),
        "the effective default_tools closure grants its declared requests"
    );
}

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
                let h = PlanHarness::starter();
                let requests = if with {
                    "network_requests = [\"api.example.com\",\"tcp://git.corp.example:8443\",\"other.example\"]\n"
                } else {
                    ""
                };
                if tier == 0 {
                    h.write_user(&format!("{FETCHER}{requests}"));
                } else if tier == 1 {
                    h.write_project(&format!("{FETCHER}{requests}"));
                } else {
                    h.write_user(&format!("[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ncredentials = [\"anthropic\"]\ntools = []\n{requests}"));
                    h.write_project("[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ncredentials = [\"openai\"]\ntools = [\"t\"]\n");
                }
                let planned = h
                    .launch(if tier == 2 { "home:t" } else { "fetcher" }, &flags)
                    .await
                    .expect_planned();
                let config = planned.normalized_config(&h);
                let state = snapshot(&planned.state_dir);
                if tier == 2 {
                    let secrets = registered_secret_env_vars(&config);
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
                    let granted = domain_rules_of(&config);
                    assert_eq!(
                        granted.iter().any(|(name, _)| name == "other.example"),
                        with,
                        "the winning user definition's requests must be granted: {granted:?}"
                    );
                }
                let notices: Vec<String> = planned
                    .notices_text()
                    .lines()
                    .filter(|l| {
                        l.starts_with("==> Egress policy:") || l.starts_with("==> Egress DNS:")
                    })
                    .map(str::to_owned)
                    .collect();
                captures.push((config, state, notices));
            }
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
            let requested = ["api.example.com", "git.corp.example", "other.example"];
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

#[tokio::test]
async fn user_network_table_reaches_the_sandbox_policy() {
    let h = PlanHarness::new();
    h.write_user_mode(
        "[network]\nallow_lan = true\nallow_egress = [\"10.0.0.0/24\",\"tcp://[192.168.10.0/24]:22\",\"api.example.com\"]\n",
        0o600,
    );
    let planned = h.launch_default("shell").await.expect_planned();
    let config = planned.normalized_config(&h);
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
    let notices = planned.notices_text();
    for text in [
        "==> Egress authority: persisted grants from",
        "allowing 10.0.0.0/24 (persisted grants)",
        "allowing tcp://[192.168.10.0/24]:22 (persisted grants)",
        "==> Egress policy: allowing TLS to api.example.com",
    ] {
        assert!(notices.contains(text), "{notices}");
    }
}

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
    let h = PlanHarness::new();
    let table: Vec<String> = NAMES.iter().map(|name| format!("\"{name}\"")).collect();
    h.write_user_mode(
        &format!("[network]\nallow_egress = [{}]\n", table.join(",")),
        0o600,
    );
    let file = h.user_config();
    let bytes = std::fs::read(&file).unwrap();
    let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
    let inventory = || {
        let mut entries: Vec<_> = std::fs::read_dir(file.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        entries.sort();
        entries
    };
    h.launch_default("shell").await.expect_planned();
    let before = inventory();
    let planned = h.launch_default("shell").await.expect_planned();
    let config = planned.normalized_config(&h);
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
    let notices = planned.notices_text();
    assert!(
        notices.contains(
            "==> Egress policy: allowing TLS to 7 hosts\n==> list: agent-vm access egress"
        ),
        "{notices}"
    );
    assert_eq!(
        notices
            .matches("==> Egress policy: allowing TLS to")
            .count(),
        1
    );
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert_eq!(std::fs::metadata(&file).unwrap().modified().unwrap(), mtime);
    assert_eq!(inventory(), before);
}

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
            let h = PlanHarness::new();
            h.write_user_mode(&format!("[network]\n{setting} = true\n"), 0o600);
            let extra: &[&str] = if override_flag { &[flag] } else { &[] };
            let planned = h.launch("shell", extra).await.expect_planned();
            let config = planned.normalized_config(&h);
            let found = config["network"]["policy"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["destination"]["group"] == group);
            assert_eq!(found, !override_flag);
            if override_flag {
                assert!(planned.notices_text().contains(&format!(
                    "{flag} overrides persisted grant {setting} = true"
                )));
            }
        }
    }
}

#[tokio::test]
async fn cli_allowances_union_with_saved_ones_and_nothing_is_saved() {
    let h = PlanHarness::new();
    h.write_user_mode(
        "[network]\nallow_egress = [\"10.0.0.5\",\"api.example.com\"]\n",
        0o600,
    );
    let file = h.user_config();
    let bytes = std::fs::read(&file).unwrap();
    let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();
    let inventory = || {
        let mut entries: Vec<_> = std::fs::read_dir(file.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        entries.sort();
        entries
    };
    h.launch_default("shell").await.expect_planned();
    let before = inventory();
    let planned = h
        .launch(
            "shell",
            &[
                "--allow-egress",
                "10.0.0.5/32",
                "--allow-egress",
                "192.168.1.0/24",
            ],
        )
        .await
        .expect_planned();
    let config = planned.normalized_config(&h);
    assert_eq!(
        config["network"]["policy"]["rules"],
        serde_json::json!([
            {"direction":"egress","destination":{"cidr":"10.0.0.5/32"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"cidr":"192.168.1.0/24"},"protocols":[],"ports":[],"action":"allow"},
            {"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}
        ])
    );
    assert!(
        planned
            .notices_text()
            .contains("10.0.0.5/32 (persisted grants and --allow-egress)")
    );
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert_eq!(std::fs::metadata(&file).unwrap().modified().unwrap(), mtime);
    assert_eq!(inventory(), before);
}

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
        let h = PlanHarness::new();
        h.write_user_mode(
            &format!("[network]\n{setting} = true\nallow_egress = [\"10.0.0.9\"]\n"),
            0o600,
        );
        let planned = h.launch("shell", &[flag]).await.expect_planned();
        let config = planned.normalized_config(&h);
        let rules = config["network"]["policy"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["destination"]["cidr"] == "10.0.0.9/32"),
            "{flag} dropped a persisted allowance: {rules:?}"
        );
        assert!(
            !rules.iter().any(|r| r["destination"]["group"] == group),
            "{flag} left the {group} group enabled: {rules:?}"
        );
        let notices = planned.notices_text();
        assert!(
            notices.contains(&format!(
                "{flag} overrides persisted grant {setting} = true"
            )),
            "{notices}"
        );
        assert!(
            notices.contains("10.0.0.9/32 (persisted grants)"),
            "{notices}"
        );
    }
}

#[tokio::test]
async fn unsafe_user_network_is_refused_before_launch_state() {
    use std::os::unix::fs::PermissionsExt;
    for shape in [
        "group",
        "other",
        "directory",
        "hardlink",
        "symlink",
        "safe",
        "readable",
    ] {
        let h = PlanHarness::new();
        h.write_user_mode(
            "# sk-live-SENTINEL-305\n[network]\nallow_host = true\n",
            0o600,
        );
        let file = h.user_config();
        let reason = match shape {
            "group" => {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o664)).unwrap();
                "group- or other-writable config.toml"
            }
            "other" => {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o646)).unwrap();
                "group- or other-writable config.toml"
            }
            "directory" => {
                std::fs::set_permissions(
                    file.parent().unwrap(),
                    std::fs::Permissions::from_mode(0o775),
                )
                .unwrap();
                "directory is group- or other-writable"
            }
            "hardlink" => {
                std::fs::hard_link(&file, h.project_root.join("alias")).unwrap();
                "2 hard links"
            }
            "symlink" => {
                let target = h.home_root.join("dotfile");
                std::fs::rename(&file, &target).unwrap();
                h.symlink_user_config(&target);
                "reached through a symbolic link"
            }
            "readable" => {
                std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
                ""
            }
            _ => "",
        };
        let outcome = h.launch_default("shell").await;
        if reason.is_empty() {
            outcome.expect_planned();
        } else {
            assert_saved_refusal(&h, outcome, reason);
        }
    }
}

#[tokio::test]
async fn unreadable_user_network_config_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let h = PlanHarness::new();
    h.write_user_mode("[network]\nallow_host = true\n", 0o000);
    let (err, _, _) = h.launch_default("shell").await.expect_error();
    let msg = format!("{err:#}");
    assert!(msg.contains("config"), "{msg}");
    std::fs::set_permissions(h.user_config(), std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[tokio::test]
async fn directory_at_the_user_config_path_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let h = PlanHarness::new();
    let dir = h.user_config();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    h.launch_default("shell").await.expect_error();
}

#[tokio::test]
async fn symlinked_user_config_directory_is_followed() {
    use std::os::unix::fs::PermissionsExt;
    let h = PlanHarness::new();
    let real = h.home_root.join("realcfg");
    write(&real.join("config.toml"), "[network]\nallow_host = true\n");
    std::fs::set_permissions(
        real.join("config.toml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = h.user_config().parent().unwrap().to_path_buf();
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    h.launch_default("shell").await.expect_planned();
}

#[tokio::test]
async fn user_network_type_errors_are_value_safe() {
    const SENTINEL: &str = "sk-live-SENTINEL-305";
    for text in [
        format!("[network]\nallow_egress = \"{SENTINEL}\"\n"),
        format!("[network]\nallow_host = \"{SENTINEL}\"\n"),
        format!("[network]\n{SENTINEL} = true\n"),
        "[network]\nallow_egress = [\"10.0.0.1\", 7]\n".to_string(),
    ] {
        let h = PlanHarness::new();
        h.write_user_mode(&text, 0o600);
        let (err, _, streamed) = h.launch_default("shell").await.expect_error();
        let rendered = format!("{err:#}\n{streamed}");
        assert!(!rendered.contains(SENTINEL), "value leaked: {rendered}");
    }
}

#[tokio::test]
async fn symlinked_user_config_without_network_still_launches() {
    let h = PlanHarness::new();
    h.write_user_mode("# no authority\n", 0o600);
    let target = h.home_root.join("dotfile");
    std::fs::rename(h.user_config(), &target).unwrap();
    h.symlink_user_config(&target);
    h.launch_default("shell").await.expect_planned();
}

#[tokio::test]
async fn saved_hostname_with_host_proxy_is_refused_before_state() {
    for extra in [
        vec![],
        vec!["--allow-lan=false", "--allow-egress", "10.0.0.1"],
    ] {
        let h = PlanHarness::new();
        h.write_user_mode(
            "# sk-live-SENTINEL-305\n[network]\nallow_egress = [\"api.example.com\"]\n",
            0o600,
        );
        let outcome = h
            .launch_with_env("shell", &extra, &[("HTTPS_PROXY", "http://127.0.0.1:9")])
            .await;
        let (err, _, streamed) = outcome.expect_error();
        let rendered = format!("{err:#}\n{streamed}");
        assert!(
            rendered.contains("hostname allowances cannot be enforced through the host HTTP proxy"),
            "{rendered}"
        );
        assert!(
            rendered.contains(&h.user_config().display().to_string()),
            "{rendered}"
        );
        assert!(!rendered.contains("sk-live-SENTINEL-305"));
        assert!(
            !h.home_root
                .join(".config/agent-vm/image-pins.json")
                .exists()
        );
        assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
        assert!(rendered.contains(&format!(
            "hostname allowances cannot be enforced through the host HTTP proxy (HTTPS_PROXY/HTTP_PROXY/ALL_PROXY): the proxy resolves the name, so the address scope is not checked; unset the proxy, use an IP/CIDR allowance, or use --allow-internet-egress (persisted hostname grants from \"{}\" [network] apply to every launch; remove them there)",
            h.user_config().display()
        )));
    }
    let h = PlanHarness::new();
    h.write_user_mode("[network]\n", 0o600);
    h.launch_with_env("shell", &[], &[("HTTPS_PROXY", "http://127.0.0.1:9")])
        .await
        .expect_planned();
}

#[tokio::test]
async fn saved_hostname_grant_merges_with_the_authorized_tools_request() {
    for saved in [false, true] {
        let h = PlanHarness::new();
        h.write_project(&format!(
            "{FETCHER}network_requests = [\"api.example.com\"]\n"
        ));
        if saved {
            h.write_user_mode("[network]\nallow_egress = [\"api.example.com\"]\n", 0o600);
        }
        let planned = h.launch_default("fetcher").await.expect_planned();
        assert_eq!(
            planned.normalized_config(&h)["network"]["policy"]["rules"],
            serde_json::json!([
                {"direction":"egress","destination":{"domain":"api.example.com"},"protocols":["tcp"],"ports":[{"start":443,"end":443}],"action":"allow"}
            ]),
            "saved {saved}: one rule, whichever tiers grant it"
        );
        let expected_tag = if saved {
            "==> Egress policy: allowing TLS to api.example.com (persisted grants and tool fetcher)"
        } else {
            "==> Egress policy: allowing TLS to api.example.com (tool fetcher)"
        };
        let notices = planned.notices_text();
        assert!(
            notices.contains(expected_tag),
            "saved {saved}: the tool's grant must be attributed to it: {notices}"
        );
    }

    let h = PlanHarness::new();
    h.write_project(&format!(
        "{FETCHER}network_requests = [\"other.example\"]\n"
    ));
    h.write_user_mode("[network]\nallow_egress = [\"api.example.com\"]\n", 0o600);
    let planned = h.launch_default("fetcher").await.expect_planned();
    assert_eq!(
        domain_rules_of(&planned.normalized_config(&h)),
        [
            ("api.example.com".to_owned(), vec![443]),
            ("other.example".to_owned(), vec![443]),
        ],
    );
    let notices = planned.notices_text();
    assert!(
        notices.contains("==> Egress policy: allowing TLS to other.example (tool fetcher)"),
        "{notices}"
    );
}

#[tokio::test]
async fn saved_grants_survive_the_credential_overlay() {
    let h = PlanHarness::new();
    h.write_user_mode(
        &format!(
            "{ONE_YAML_TOOL}\n[network]\nallow_lan = true\nallow_egress = [\"api.example.com\",\"tcp://git.example.com:8443\"]\n"
        ),
        0o600,
    );
    write_credentials(
        &h.home_root,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      sentinelEnv: true\n      inject: [{domain: 'api.my-service.example:9443', header: x-api-key, format: '%s'}]\n",
    );
    let planned = h
        .launch_with_env(
            "t",
            &[],
            &[(
                "AGENT_VM_TEST_CREDENTIAL",
                "my-service=sk-test-overlay-value",
            )],
        )
        .await
        .expect_planned();
    let config = planned.normalized_config(&h);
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

#[tokio::test]
async fn native_row_oracles_are_rendered_diagnostics() {
    let rows: std::collections::BTreeSet<_> = PN_ORACLES
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split_once('\t').unwrap().0)
        .collect();
    assert_eq!(
        rows,
        ["PN1", "PN2", "PN3", "PN4B", "PN5"].into_iter().collect()
    );
    for row in ["PN1", "PN2", "PN3", "PN4B"] {
        let h = PlanHarness::new();
        if row != "PN1" {
            h.write_user_mode(PN_HOST, 0o600);
        }
        if row == "PN4B" {
            let target = h.home_root.join("dotfile");
            std::fs::rename(h.user_config(), &target).unwrap();
            h.symlink_user_config(&target);
        }
        let extra: &[&str] = if row == "PN3" {
            &["--allow-host=false"]
        } else {
            &[]
        };
        let notices = match h.launch("shell", extra).await {
            PrepareOutcome::Planned(p) => p.notices_text(),
            PrepareOutcome::Error {
                error, streamed, ..
            } => format!("{error:#}\n{streamed}"),
            PrepareOutcome::Clap(err) => err.render().to_string(),
        };
        for (_, text) in PN_ORACLES
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .filter(|(key, _)| *key == row)
        {
            assert!(notices.contains(text), "{row}: {notices}");
        }
    }
}

const SHIPPED_REQUESTS: [(&str, &[&str]); 7] = [
    ("dsh", &[]),
    (
        "pi",
        &[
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
    ),
    (
        "codex",
        &["api.openai.com", "auth.openai.com", "chatgpt.com"],
    ),
    (
        "opencode",
        &[
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "models.opencode.ai",
        ],
    ),
    (
        "claude",
        &[
            "api.anthropic.com",
            "mcp-proxy.anthropic.com",
            "platform.claude.com",
        ],
    ),
    ("copilot", &[]),
    ("shell", &[]),
];

fn expected_hostname_rules(names: &[&str]) -> serde_json::Value {
    let mut names: Vec<&str> = names.to_vec();
    names.sort_unstable();
    serde_json::json!(
        names
            .into_iter()
            .map(|name| serde_json::json!({
                "direction": "egress",
                "destination": {"domain": name},
                "protocols": ["tcp"],
                "ports": [{"start": 443, "end": 443}],
                "action": "allow",
            }))
            .collect::<Vec<_>>()
    )
}

const SHELL_FALLBACK_REQUESTS: [&str; 12] = [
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
];

#[tokio::test]
async fn starter_tool_network_requests_are_granted() {
    let h = PlanHarness::starter();
    for (tool, names) in SHIPPED_REQUESTS {
        let planned = h.launch_default(tool).await.expect_planned();
        let config = planned.normalized_config(&h);
        assert_eq!(
            config["network"]["policy"]["rules"],
            expected_hostname_rules(if tool == "shell" {
                &SHELL_FALLBACK_REQUESTS
            } else {
                names
            }),
            "{tool}"
        );
        assert_eq!(
            config["network"]["policy"]["default_egress"], "deny",
            "{tool}"
        );
    }
    let planned = h.launch_default("home:shell").await.expect_planned();
    assert_eq!(
        domain_rules_of(&planned.normalized_config(&h)),
        [],
        "a declaration is granted only what it declares"
    );
}

#[tokio::test]
async fn no_config_launches_grant_no_destination() {
    let h = PlanHarness::new();
    let planned = h.launch_default("shell").await.expect_planned();
    assert_eq!(
        planned.normalized_config(&h)["network"]["policy"],
        default_deny_policy()
    );
    for form in DIRECT_FORMS {
        let planned = h
            .direct(DirectInvocation {
                form,
                options: &["--no-git"],
                vector: &["probe"],
                envs: &[],
            })
            .await
            .expect_planned();
        assert_eq!(
            planned.config_json["network"]["policy"],
            default_deny_policy(),
            "{form:?}: the direct route grants nothing"
        );
    }
    for tool in [
        "dsh",
        "pi",
        "codex",
        "opencode",
        "claude",
        "copilot",
        "home:shell",
    ] {
        let outcome = h.launch_default(tool).await;
        assert!(
            matches!(
                outcome,
                PrepareOutcome::Error { .. } | PrepareOutcome::Clap(_)
            ),
            "{tool} must not launch"
        );
    }
}

#[tokio::test]
async fn starter_launch_with_a_host_proxy_is_refused_and_its_twin_boots() {
    let h = PlanHarness::starter();
    let (err, _, _) = h
        .launch_with_env("claude", &[], &[("HTTPS_PROXY", "http://127.0.0.1:9")])
        .await
        .expect_error();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("hostname allowances cannot be enforced through the host HTTP proxy"),
        "{msg}"
    );
    assert!(
        msg.contains("authorized tool \"claude\" grants its network_requests for this launch"),
        "the refusal names the declaration to remove: {msg}"
    );
    assert!(
        !h.home_root
            .join(".config/agent-vm/image-pins.json")
            .exists(),
        "a refused launch approves nothing"
    );

    let booted = h.launch("claude", &[]).await.expect_planned();
    assert_eq!(
        domain_rules_of(&booted.normalized_config(&h)),
        [
            ("api.anthropic.com".to_owned(), vec![443]),
            ("mcp-proxy.anthropic.com".to_owned(), vec![443]),
            ("platform.claude.com".to_owned(), vec![443]),
        ]
    );
}
