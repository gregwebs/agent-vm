use super::harness::*;
use super::source_pins;

const EGRESS_SET_UNKNOWN: &str = "no file this project reads declares an egress set of that name";
const EGRESS_SET_NO_CONFIG: &str = "no file this project reads declares an egress set of that name";

#[tokio::test]
async fn tool_prefixed_entries_are_decided_by_the_allowance_grammar() {
    let h = PlanHarness::new();
    let planned = h
        .launch("shell", &["--allow-egress", "tool:8443"])
        .await
        .expect_planned();
    let config = planned.normalized_config(&h);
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
    assert!(
        planned
            .notices_text()
            .contains("==> Egress policy: allowing TLS to tool on ports 8443"),
        "a numeric suffix is a port, not a tool reference: {}",
        planned.notices_text()
    );

    for persisted in [false, true] {
        let h = PlanHarness::new();
        let (args, position) = if persisted {
            h.write_user_mode("[network]\nallow_egress = [\"tool:codex\"]\n", 0o600);
            (vec![], "network.allow_egress[0]")
        } else {
            (vec!["--allow-egress", "tool:codex"], "--allow-egress #1")
        };
        let (err, status, streamed) = h.launch("shell", &args).await.expect_error();
        assert_eq!(
            status,
            crate::FailureStatus::Ordinary,
            "persisted {persisted}"
        );
        let rendered = format!("{err:#}\n{streamed}");
        assert!(
            rendered.contains(&format!(
                "{position}: port must be a decimal number 1-65535"
            )),
            "{rendered}"
        );
        assert!(
            !rendered.contains("tool:codex"),
            "the entry leaked: {rendered}"
        );
        assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
    }
}

#[tokio::test]
async fn an_authorized_tool_grants_its_exact_hostnames() {
    let h = PlanHarness::new();
    h.write_user(&requests_tool(
        "fetcher",
        &["api.example.com", "git.example.com:8443"],
    ));
    let planned = h
        .launch("fetcher", &["--allow-egress", "bare.example.com"])
        .await
        .expect_planned();
    let config = planned.normalized_config(&h);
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
    let notices = planned.notices_text();
    assert!(
        notices.contains(
            "==> Egress policy: allowing TLS to bare.example.com on ports 443, 8443 (--allow-egress)\n\
             ==> Egress policy: allowing TLS to api.example.com on ports 443 (tool fetcher)\n\
             ==> Egress policy: allowing TLS to git.example.com on ports 8443 (tool fetcher)"
        ),
        "{notices}"
    );
}

#[tokio::test]
async fn a_project_tool_launches_and_grants_its_own_request() {
    let h = PlanHarness::new();
    h.write_user("# no tools\n");
    h.write_project(&requests_tool("fetcher", &["p.example"]));
    let planned = h.launch("fetcher", &[]).await.expect_planned();
    assert_eq!(
        domain_rules_of(&planned.normalized_config(&h)),
        [("p.example".to_owned(), vec![443])],
        "the declaration is the authority; no list is required"
    );
}

#[tokio::test]
async fn an_unverified_user_configs_tool_cannot_launch() {
    let tools_only = requests_tool("x", &["x.example"]);
    let verbs = ["x", "home:x"];

    let h = PlanHarness::new();
    h.write_user(&tools_only);
    for verb in verbs {
        let planned = h.launch(verb, &[]).await.expect_planned();
        assert_eq!(
            domain_rules_of(&planned.normalized_config(&h)),
            [("x.example".to_owned(), vec![443])],
            "{verb}"
        );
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
            "launching a tool from the default user config refuses a config.toml whose directory is \
             group- or other-writable; a guest or another account may be able to replace the file, \
             so review the [[tools]] definition it launches before trusting it",
        ),
    ] {
        let h = PlanHarness::new();
        match shape {
            "symlinked" => {
                let target = h.home_root.join(".config/agent-vm/dotfile");
                write(&target, &tools_only);
                h.symlink_user_config(&target);
            }
            "group-writable" => h.write_user_mode(&tools_only, 0o664),
            "directory-writable" => {
                use std::os::unix::fs::PermissionsExt;
                h.write_user(&tools_only);
                std::fs::set_permissions(
                    h.user_config().parent().unwrap(),
                    std::fs::Permissions::from_mode(0o777),
                )
                .unwrap();
            }
            other => panic!("unknown shape {other}"),
        }

        h.launch("shell", &[]).await.expect_planned();

        for verb in verbs {
            let (err, status, _) = h.launch(verb, &[]).await.expect_error();
            assert_eq!(status, crate::FailureStatus::Ordinary, "{shape}/{verb}");
            let msg = format!("{err:#}");
            assert!(
                msg.contains(&format!(
                    "config: \"{}\": {needle}",
                    h.user_config().display()
                )),
                "{shape}/{verb}: {msg}"
            );
        }
    }
}

#[tokio::test]
async fn an_unapproved_sources_tool_cannot_launch_and_approval_admits_it() {
    let body = pin_source("\"--v1\"");
    let verbs = ["echoer", "repo:echoer"];

    let h = PlanHarness::new();
    let source = h.project_root.join("conf/agent-vm.toml");
    write(&source, &body);
    h.write_project(&pin_project(true));
    source_pins::approve(&h.home_root, &h.project_root, &source);
    for verb in verbs {
        let planned = h.launch(verb, &[]).await.expect_planned();
        assert_eq!(planned.guest_command(), "/bin/echo --v1", "{verb}");
    }

    let h = PlanHarness::new();
    let source = h.project_root.join("conf/agent-vm.toml");
    write(&source, &body);
    h.write_project(&pin_project(true));
    let pending = source_pins::sha256_hex(body.as_bytes());
    for verb in verbs {
        let (err, status, _) = h.launch(verb, &[]).await.expect_error();
        assert_eq!(status, crate::FailureStatus::Ordinary, "{verb}");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!("never approved (current sha256:{pending})")),
            "{verb}: {msg}"
        );
    }

    let h = PlanHarness::new();
    let source = h.project_root.join("conf/agent-vm.toml");
    write(&source, &body);
    h.write_project(&pin_project(true));
    source_pins::approve(&h.home_root, &h.project_root, &source);
    let changed = body.replace("--v1", "--v2");
    write(&source, &changed);
    let current = source_pins::sha256_hex(changed.as_bytes());
    for verb in verbs {
        let (err, status, _) = h.launch(verb, &[]).await.expect_error();
        assert_eq!(status, crate::FailureStatus::Ordinary, "{verb}");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!(
                "differs from every approved version (current sha256:{current}; last approved"
            )),
            "{verb}: {msg}"
        );
    }
}

#[tokio::test]
async fn the_default_tools_trigger_is_verified_before_decoding() {
    for body in ["default_tools = []\n", "default_tools = 7\n"] {
        let h = PlanHarness::new();
        let target = h.home_root.join(".config/agent-vm/dotfile");
        write(&target, body);
        h.symlink_user_config(&target);
        let (err, status, _) = h.launch("shell", &[]).await.expect_error();
        assert_eq!(status, crate::FailureStatus::Ordinary, "{body}");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!(
                "config: \"{}\": default_tools requires config.toml to be a regular file",
                h.user_config().display()
            )),
            "{body}: {msg}"
        );
        assert!(!msg.contains("unknown field"), "{body}: {msg}");
    }
}

#[tokio::test]
async fn the_retired_key_is_refused_before_adr_0040_in_the_user_config() {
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
            requests_tool("x", &["a.example"])
        ),
        "allow_tools = []\n".to_owned(),
        "allow_tools = 7\n".to_owned(),
    ];
    for body in bodies {
        let h = PlanHarness::new();
        h.write_user_mode(&body, 0o664);
        let (err, status, _) = h.launch("shell", &[]).await.expect_error();
        assert_eq!(status, crate::FailureStatus::Ordinary, "{body}");
        let msg = format!("{err:#}");
        assert!(
            msg.contains(&format!(
                "config: \"{}\": allow_tools: {MIGRATION}",
                h.user_config().display()
            )),
            "{body}: {msg}"
        );
        assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
    }

    let h = PlanHarness::new();
    let target = h.home_root.join(".config/agent-vm/dotfile");
    write(&target, "allow_tools = []\n");
    h.symlink_user_config(&target);
    let (err, status, _) = h.launch("shell", &[]).await.expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!(
            "config: \"{}\": allow_tools: {MIGRATION}",
            h.user_config().display()
        )),
        "{msg}"
    );
}

#[tokio::test]
async fn direct_routes_accept_and_refuse_references_like_catalog_launches() {
    let sets = "[egress_sets]\ncorp = [\"api.example.com\", \"tcp://git.example.com:8443\"]\n";
    for form in DIRECT_FORMS {
        let h = PlanHarness::new();
        h.write_user(sets);
        let planned = h
            .direct(DirectInvocation {
                form,
                options: &["--allow-egress", "set:corp"],
                vector: &["probe"],
                envs: &[],
            })
            .await
            .expect_planned();
        assert_eq!(
            domain_rules_of(&planned.normalized_config(&h)),
            [
                ("api.example.com".to_owned(), vec![443, 8443]),
                ("git.example.com".to_owned(), vec![8443]),
            ],
            "{form:?}"
        );
    }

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
        for form in DIRECT_FORMS {
            let h = PlanHarness::new();
            h.write_user(sets);
            let (err, status, _) = h
                .direct(DirectInvocation {
                    form,
                    options,
                    vector: &["probe"],
                    envs: &[],
                })
                .await
                .expect_error();
            assert_eq!(
                status,
                crate::FailureStatus::DirectLauncher,
                "{form:?} {options:?}"
            );
            let msg = format!("{err:#}");
            assert!(msg.contains(&reason), "{msg}");
        }
        let h = PlanHarness::new();
        h.write_user(sets);
        let (err, status, _) = h.launch("shell", options).await.expect_error();
        assert_eq!(status, crate::FailureStatus::Ordinary, "{options:?}");
        let msg = format!("{err:#}");
        assert!(msg.contains(&reason), "{msg}");
    }
}

#[tokio::test]
async fn direct_routes_expand_a_cli_set_reference_with_no_user_network_table() {
    let sets = "[egress_sets]\nfetcher = [\"api.example.com\", \"tcp://git.example.com:8443\"]\n";
    let options = [
        "--allow-egress",
        "set:fetcher",
        "--allow-egress",
        "bare.example.com",
    ];
    let check = |h: &PlanHarness, planned: &PlannedLaunch, route: &str| {
        let config = planned.normalized_config(h);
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
        let notices = planned.notices_text();
        assert!(
            notices.contains(
                "==> Egress policy: allowing TLS to fetcher (1), bare.example.com on ports 443, 8443 (--allow-egress)\n\
                 ==> Egress policy: allowing TLS to fetcher (1) on ports 8443 (--allow-egress)\n\
                 ==> list: agent-vm access egress"
            ),
            "{route}: {notices}"
        );
        assert!(!notices.contains("persisted"), "{route}: {notices}");
    };
    for form in DIRECT_FORMS {
        let h = PlanHarness::new();
        h.write_user(sets);
        let planned = h
            .direct(DirectInvocation {
                form,
                options: &options,
                vector: &["probe"],
                envs: &[],
            })
            .await
            .expect_planned();
        check(&h, &planned, &format!("direct {form:?}"));
    }
    let h = PlanHarness::new();
    h.write_user(sets);
    let planned = h.launch("shell", &options).await.expect_planned();
    check(&h, &planned, "catalog");
}

#[tokio::test]
async fn egress_sets_unsafe_file_is_refused_before_launch_state() {
    let h = PlanHarness::new();
    let target = h.home_root.join(".config/agent-vm/dotfile");
    write(&target, "[egress_sets]\ncorp = [\"10.0.0.5\"]\n");
    h.symlink_user_config(&target);
    let (err, status, _) = h.launch("shell", &[]).await.expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!(
            "config: \"{}\": [egress_sets] requires config.toml to be a regular file",
            h.user_config().display()
        )),
        "{msg}"
    );
    assert!(msg.contains("review the [egress_sets] table"), "{msg}");
    assert!(
        !h.home_root
            .join(".config/agent-vm/image-pins.json")
            .exists()
    );
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());

    let h = PlanHarness::new();
    let target = h.home_root.join(".config/agent-vm/dotfile");
    write(&target, &requests_tool("custom", &["a.example"]));
    h.symlink_user_config(&target);
    h.launch("shell", &["--allow-egress", "api.example.com"])
        .await
        .expect_planned();
}

#[tokio::test]
async fn persisted_set_reference_grants_its_nested_closure() {
    let h = PlanHarness::new();
    h.write_user(
        "[egress_sets]\n\
         agents = [\"api.openai.com\", \"set:corp\"]\n\
         corp = [\"git.corp.example\", \"10.0.0.5\"]\n\
         \n\
         [network]\nallow_egress = [\"set:agents\"]\n",
    );
    let planned = h.launch("shell", &[]).await.expect_planned();
    let config = planned.normalized_config(&h);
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
    let notices = planned.notices_text();
    assert!(
        notices
            .contains("==> Egress policy: allowing 10.0.0.5/32 (persisted grants via set:agents)"),
        "{notices}"
    );
    assert!(
        notices.contains(
            "==> Egress policy: allowing TLS to agents (2)\n==> list: agent-vm access egress"
        ),
        "{notices}"
    );
    assert!(!notices.contains("set:corp"), "{notices}");
}

#[tokio::test]
async fn cli_set_reference_expands_without_a_network_table() {
    let h = PlanHarness::new();
    h.write_user("[egress_sets]\nagents = [\"api.openai.com\"]\n");
    let planned = h
        .launch("shell", &["--allow-egress", "set:agents"])
        .await
        .expect_planned();
    let config = planned.normalized_config(&h);
    assert_eq!(
        domain_rules_of(&config),
        [("api.openai.com".to_owned(), vec![443])]
    );
    let notices = planned.notices_text();
    assert!(
        notices.contains(
            "==> Egress policy: allowing TLS to agents (1) (--allow-egress)\n==> list: agent-vm access egress"
        ),
        "{notices}"
    );
    assert!(!notices.contains("persisted"), "{notices}");
}

#[tokio::test]
async fn declared_egress_sets_grant_nothing() {
    let h = PlanHarness::new();
    h.write_user("[egress_sets]\ncorp = [\"10.0.0.5\", \"git.corp.example\"]\nempty = []\n");
    let planned = h.launch("shell", &[]).await.expect_planned();
    let config = planned.normalized_config(&h);
    assert_eq!(config["network"]["policy"]["default_egress"], "deny");
    assert_eq!(config["network"]["policy"]["rules"], serde_json::json!([]));
    let notices = planned.notices_text();
    assert!(!notices.contains("via set:"), "{notices}");
    assert!(!notices.contains("10.0.0.5"), "{notices}");
    assert!(!notices.contains("git.corp.example"), "{notices}");
}

#[tokio::test]
async fn cli_set_reference_requires_a_verified_user_file() {
    let tools_only = requests_tool("x", &["a.example"]);
    let h = PlanHarness::new();
    let target = h.home_root.join(".config/agent-vm/dotfile");
    write(&target, &tools_only);
    h.symlink_user_config(&target);
    h.launch("shell", &["--allow-egress", "api.example.com"])
        .await
        .expect_planned();

    let h = PlanHarness::new();
    let target = h.home_root.join(".config/agent-vm/dotfile");
    write(&target, &tools_only);
    h.symlink_user_config(&target);
    let (err, status, _) = h
        .launch("shell", &["--allow-egress", "set:home:corp"])
        .await
        .expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!(
            "--allow-egress #1: config: \"{}\": an egress reference requires config.toml to be a regular file, but it is reached through a symbolic link; its target may be writable by a guest or project, so review the [egress_sets] table before trusting the file (a symlinked config without an egress reference still works)",
            h.user_config().display()
        )),
        "{msg}"
    );
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
}

#[tokio::test]
async fn cli_set_reference_errors_before_launch_state() {
    let h = PlanHarness::new();
    let (err, status, _) = h
        .launch("shell", &["--allow-egress", "set:corp"])
        .await
        .expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!("--allow-egress #1: {EGRESS_SET_NO_CONFIG}")),
        "{msg}"
    );
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());

    let h = PlanHarness::new();
    h.write_user(&format!(
        "{}[egress_sets]\ncorp = [\"10.0.0.5\"]\n",
        requests_tool("x", &["a.example"])
    ));
    let (err, status, _) = h
        .launch("shell", &["--allow-egress", "set:nope"])
        .await
        .expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!("--allow-egress #1: {EGRESS_SET_UNKNOWN}")),
        "{msg}"
    );
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
}

#[tokio::test]
async fn set_refusals_never_echo_the_entry_or_its_name() {
    const SENTINEL: &str = "sk-live-SENTINEL-511";
    let bad_key = format!("[egress_sets]\n\"{SENTINEL} x\" = [\"10.0.0.5\"]\n");
    let undeclared = format!(
        "[egress_sets]\nok = [\"10.0.0.5\"]\n\n[network]\nallow_egress = [\"set:{SENTINEL}\"]\n"
    );
    let bad_entry = format!("[egress_sets]\nok = [\"a b {SENTINEL}\"]\n");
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
        let h = PlanHarness::new();
        h.write_user(&body);
        let (err, _, streamed) = h.launch("shell", &[]).await.expect_error();
        let rendered = format!("{err:#}\n{streamed}");
        assert!(rendered.contains(&expected), "{body}: {rendered}");
        assert!(
            !rendered.contains(SENTINEL),
            "{body} echoed the sentinel: {rendered}"
        );
    }

    for entry in [format!("set:{SENTINEL}"), format!("set:{SENTINEL}/x")] {
        let h = PlanHarness::new();
        h.write_user("[egress_sets]\nok = [\"10.0.0.5\"]\n");
        let (err, status, streamed) = h
            .launch("shell", &["--allow-egress", &entry])
            .await
            .expect_error();
        assert_eq!(status, crate::FailureStatus::Ordinary, "{entry}");
        let rendered = format!("{err:#}\n{streamed}");
        assert!(!rendered.contains(SENTINEL), "{entry}: {rendered}");
    }
}

#[tokio::test]
async fn persisted_set_error_fails_every_route_and_doctor() {
    let reason = format!("egress_sets[0][0]: {EGRESS_SET_UNKNOWN}");
    let user_config =
        "[egress_sets]\ncorp = [\"set:nope\"]\n\n[network]\nallow_egress = [\"set:corp\"]\n"
            .to_owned();
    for form in DIRECT_FORMS {
        let h = PlanHarness::new();
        h.write_user(&user_config);
        let (err, status, _) = h
            .direct(DirectInvocation {
                form,
                options: &[],
                vector: &["probe"],
                envs: &[],
            })
            .await
            .expect_error();
        assert_eq!(status, crate::FailureStatus::DirectLauncher, "{form:?}");
        assert!(format!("{err:#}").contains(&reason), "{err:#}");
    }
    let h = PlanHarness::new();
    h.write_user(&user_config);
    let (err, status, _) = h.launch("shell", &[]).await.expect_error();
    assert_eq!(status, crate::FailureStatus::Ordinary);
    let msg = format!("{err:#}");
    assert!(msg.contains(&reason), "{msg}");
    assert!(
        msg.contains(&h.user_config().display().to_string()),
        "{msg}"
    );
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());

    let h = PlanHarness::new();
    h.write_user(&user_config);
    let doctor = h.doctor(&[]);
    assert!(doctor.result.is_err());
    assert!(
        doctor.stdout.contains("==> tool configuration"),
        "{}",
        doctor.stdout
    );
    assert!(doctor.stdout.contains(&reason), "{}", doctor.stdout);
}
