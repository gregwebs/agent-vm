use std::path::PathBuf;

use super::canary::assert_no_canary_files;
use super::harness::*;

const COMPILED_LINKS: [&str; 8] = [
    ".claude",
    ".claude.json",
    ".local/share/opencode",
    ".config/opencode",
    ".copilot",
    ".gitconfig",
    ".config/gh",
    ".bash_history",
];

const TIER_LOCAL_USER_PI: &str = "[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\n\
     credentials = [\"openai\"]\npersist = [\".user-pi\"]\n";

const TIER_LOCAL_PROJECT: &str = "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\n\
     credentials = [\"anthropic\"]\npersist = [\".project-pi\"]\n\
     [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\ntools = [\"pi\"]\npersist = [\".bridge\"]\n\
     [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"bridge\"]\npersist = [\".helper\"]\n";

const TIER_SERVICE_USER_PI: &str = "[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\n\
     credentials = [\"openai\", \"user-service\"]\npersist = [\".user-pi\"]\n";

const TIER_SERVICE_PROJECT: &str = "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\n\
     credentials = [\"anthropic\", \"project-service\"]\npersist = [\".project-pi\"]\n\
     [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\ntools = [\"pi\"]\npersist = [\".bridge\"]\n\
     [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"bridge\"]\npersist = [\".helper\"]\n";

const TIER_SERVICES_YAML: &str = "\
credentials:
  - service: user-service
    source: env
    required: true
    apiKey:
      name: USER_SERVICE_KEY
      sentinelEnv: true
      inject: [{domain: api.user-service.example, scheme: bearer}]
  - service: project-service
    source: env
    required: true
    apiKey:
      name: PROJECT_SERVICE_KEY
      sentinelEnv: true
      inject: [{domain: api.project-service.example, scheme: bearer}]
";

const TIER_USER_CANARY: &str = "sk-CANARY-395-user";
const TIER_PROJECT_CANARY: &str = "sk-CANARY-395-project";

fn tier_launch_env() -> [(&'static str, &'static str); 3] {
    [
        ("USER_SERVICE_KEY", TIER_USER_CANARY),
        ("PROJECT_SERVICE_KEY", TIER_PROJECT_CANARY),
        ("PRESENT_CONTROL", "visible-395"),
    ]
}

fn intercept_rule_hosts(config: &serde_json::Value) -> Vec<&str> {
    config["network"]["intercept"]["rules"]
        .as_array()
        .map(|rules| {
            rules
                .iter()
                .map(|rule| rule["host"].as_str().unwrap())
                .collect()
        })
        .unwrap_or_default()
}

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

fn assert_only_service_sentinel(config: &serde_json::Value, selected: &str, absent: &str) {
    let env = env_pairs(config);
    assert!(
        env.contains(&(selected, "proxy-managed")),
        "{selected} must be provisioned as a proxy sentinel: {env:?}"
    );
    assert!(
        !env.iter().any(|(key, _)| *key == absent),
        "{absent} must not reach the guest env: {env:?}"
    );
}

#[tokio::test]
async fn a_project_definition_supplies_the_selected_credentials_and_links() {
    let project = PlanHarness::new();
    project.write_user(TIER_LOCAL_USER_PI);
    project.write_project(TIER_LOCAL_PROJECT);
    let planned = project.launch_default("helper").await.expect_planned();
    let config = &planned.config_json;
    assert_eq!(planned.guest_command(), "helper");

    assert!(
        registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "{:?}",
        registered_secret_env_vars(config)
    );
    assert!(
        !registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"),
        "the user `pi`'s OpenAI must not be provisioned"
    );
    assert!(
        intercept_rule_hosts(config).contains(&"platform.claude.com"),
        "the Anthropic OAuth route follows the same closure: {:?}",
        intercept_rule_hosts(config)
    );
    let secrets = serde_json::to_string(&config["network"]["secrets"]).unwrap();
    assert!(secrets.contains("anthropic"), "{secrets}");
    assert!(
        !secrets.to_lowercase().contains("openai"),
        "no OpenAI substitution facet may be registered: {secrets}"
    );

    let state = &planned.state_dir;
    assert!(state.join("claude/.credentials.json").exists());
    assert!(
        !state.join("codex/auth.json").exists(),
        "no OpenAI-side placeholder may be written"
    );
    assert!(
        !PathBuf::from(format!("{}.secrets", state.display()))
            .join("openai")
            .exists()
    );
    let snap = snapshot(state);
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

    let user = PlanHarness::new();
    user.write_user(TIER_LOCAL_USER_PI);
    user.write_project(TIER_LOCAL_PROJECT);
    let planned = user.launch_default("home:pi").await.expect_planned();
    let config = &planned.config_json;
    assert_eq!(planned.guest_command(), "user-pi");
    assert!(registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"));
    assert!(!registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"));
    assert!(!intercept_rule_hosts(config).contains(&"platform.claude.com"));
    let snap = snapshot(&planned.state_dir);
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

#[tokio::test]
async fn a_named_request_follows_its_closure_and_excludes_the_usable_other_tier() {
    let project = PlanHarness::new();
    project.write_user(TIER_SERVICE_USER_PI);
    project.write_project(TIER_SERVICE_PROJECT);
    write_credentials(&project.home_root, TIER_SERVICES_YAML);
    let planned = project
        .launch_with_env("helper", &[], &tier_launch_env())
        .await
        .expect_planned();
    let rendered = planned.notices_text();
    let config = &planned.config_json;
    assert_eq!(planned.guest_command(), "helper");

    assert_only_header_credential(
        config,
        "project-service",
        "api.project-service.example",
        "api.user-service.example",
    );
    assert_only_service_sentinel(config, "PROJECT_SERVICE_KEY", "USER_SERVICE_KEY");
    assert!(registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"));
    let snap = snapshot(&planned.state_dir);
    assert_eq!(
        snap.get("link:.project-pi").map(String::as_str),
        Some("/agent-vm-state/persist/.project-pi")
    );
    assert!(!snap.contains_key("link:.user-pi"));

    for canary in [TIER_USER_CANARY, TIER_PROJECT_CANARY] {
        assert!(!rendered.contains(canary), "{canary} leaked: {rendered}");
        assert_no_canary_files(&project.state_root, canary);
        assert_no_canary_files(
            &PathBuf::from(format!("{}.secrets", planned.state_dir.display())),
            canary,
        );
    }
    assert_eq!(
        planned.post_preflight_env.get("PRESENT_CONTROL"),
        Some(&"visible-395".to_string()),
        "the control variable must remain in the post-preflight environment"
    );
    assert!(
        !planned
            .post_preflight_env
            .contains_key("PROJECT_SERVICE_KEY"),
        "the captured source must be removed from the post-preflight environment"
    );

    let user = PlanHarness::new();
    user.write_user(TIER_SERVICE_USER_PI);
    user.write_project(TIER_SERVICE_PROJECT);
    write_credentials(&user.home_root, TIER_SERVICES_YAML);
    let planned = user
        .launch_with_env("home:pi", &[], &tier_launch_env())
        .await
        .expect_planned();
    let rendered = planned.notices_text();
    let config = &planned.config_json;
    assert_eq!(planned.guest_command(), "user-pi");
    assert_only_header_credential(
        config,
        "user-service",
        "api.user-service.example",
        "api.project-service.example",
    );
    assert_only_service_sentinel(config, "USER_SERVICE_KEY", "PROJECT_SERVICE_KEY");
    assert!(registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"));
    assert!(!registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"));
    let snap = snapshot(&planned.state_dir);
    assert_eq!(
        snap.get("link:.user-pi").map(String::as_str),
        Some("/agent-vm-state/persist/.user-pi")
    );
    for canary in [TIER_USER_CANARY, TIER_PROJECT_CANARY] {
        assert!(!rendered.contains(canary), "{canary} leaked: {rendered}");
    }

    let unauthorized = PlanHarness::new();
    unauthorized.write_user(TIER_SERVICE_USER_PI);
    unauthorized.write_project(TIER_SERVICE_PROJECT);
    write_credentials(
        &unauthorized.home_root,
        &TIER_SERVICES_YAML.replace("project-service", "unrelated-service"),
    );
    let planned = unauthorized
        .launch_with_env("helper", &[], &tier_launch_env())
        .await
        .expect_planned();
    let rendered = planned.notices_text();
    assert!(
        rendered
            .contains("`project-service` is neither a built-in credential provider nor authorized"),
        "{rendered}"
    );
    assert!(
        rendered.contains("; continuing without it"),
        "an inherited unauthorized name never stops the command: {rendered}"
    );
    let config = &planned.config_json;
    assert!(
        config["network"]["secrets"]
            .get("header_credentials")
            .is_none(),
        "an unavailable service registers no header credential: {rendered}"
    );
    for absent in ["PROJECT_SERVICE_KEY", "USER_SERVICE_KEY"] {
        assert!(
            !env_pairs(config).iter().any(|(key, _)| *key == absent),
            "{absent} must not reach the guest env: {rendered}"
        );
    }
}

#[tokio::test]
async fn a_wildcard_root_reaches_only_its_own_tier_and_fixed_point() {
    let project_tier = "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\n\
         credentials = [\"anthropic\", \"project-service\"]\npersist = [\".project-pi\"]\ntools = [\"bridge\"]\n\
         [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\ntools = [\"pi\"]\npersist = [\".bridge\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\n\
         tools = [\"pi\", \"bridge\", \"helper\"]\npersist = [\".helper\"]\n";
    let project = PlanHarness::new();
    project.write_user(TIER_SERVICE_USER_PI);
    project.write_project(project_tier);
    write_credentials(&project.home_root, TIER_SERVICES_YAML);
    let planned = project
        .launch_with_env("helper", &[], &tier_launch_env())
        .await
        .expect_planned();
    let config = &planned.config_json;
    assert_only_header_credential(
        config,
        "project-service",
        "api.project-service.example",
        "api.user-service.example",
    );
    assert_only_service_sentinel(config, "PROJECT_SERVICE_KEY", "USER_SERVICE_KEY");
    assert!(registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"));
    assert!(!registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_OPENAI_UNUSED"));
    let snap = snapshot(&planned.state_dir);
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

    let user = PlanHarness::new();
    user.write_user(TIER_SERVICE_USER_PI);
    user.write_project(project_tier);
    write_credentials(&user.home_root, TIER_SERVICES_YAML);
    let planned = user
        .launch_with_env("home:pi", &[], &tier_launch_env())
        .await
        .expect_planned();
    assert_only_header_credential(
        &planned.config_json,
        "user-service",
        "api.user-service.example",
        "api.project-service.example",
    );
    assert_only_service_sentinel(
        &planned.config_json,
        "USER_SERVICE_KEY",
        "PROJECT_SERVICE_KEY",
    );

    let shell = PlanHarness::new();
    shell.write_user(&format!(
        "default_tools = [\"pi\"]\n\
         [[tools]]\nname = \"shell\"\ncommand = \"bash\"\npersist = [\".shell\"]\n{TIER_SERVICE_USER_PI}"
    ));
    shell.write_project(TIER_SERVICE_PROJECT);
    write_credentials(&shell.home_root, TIER_SERVICES_YAML);
    let planned = shell
        .launch_with_env("shell", &[], &tier_launch_env())
        .await
        .expect_planned();
    assert_eq!(planned.guest_command(), "bash -O histappend");
    assert_only_header_credential(
        &planned.config_json,
        "user-service",
        "api.user-service.example",
        "api.project-service.example",
    );
    let snap = snapshot(&planned.state_dir);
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

    let qualified = PlanHarness::new();
    qualified.write_user(&format!(
        "default_tools = [\"pi\"]\n\
         [[tools]]\nname = \"shell\"\ncommand = \"bash\"\npersist = [\".shell\"]\n{TIER_SERVICE_USER_PI}"
    ));
    qualified.write_project(TIER_SERVICE_PROJECT);
    write_credentials(&qualified.home_root, TIER_SERVICES_YAML);
    let planned = qualified
        .launch_with_env("home:shell", &[], &tier_launch_env())
        .await
        .expect_planned();
    let snap = snapshot(&planned.state_dir);
    assert_eq!(
        snap.get("link:.shell").map(String::as_str),
        Some("/agent-vm-state/persist/.shell")
    );
    assert!(!snap.contains_key("link:.user-pi"), "{snap:?}");

    let empty = PlanHarness::new();
    empty.write_user(&format!(
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ntools = []\npersist = [\".shell\"]\n{TIER_SERVICE_USER_PI}"
    ));
    empty.write_project(TIER_SERVICE_PROJECT);
    write_credentials(&empty.home_root, TIER_SERVICES_YAML);
    let planned = empty
        .launch_with_env("shell", &[], &tier_launch_env())
        .await
        .expect_planned();
    assert!(
        planned.config_json["network"]["secrets"]["header_credentials"]
            .as_array()
            .map(|records| records.is_empty())
            .unwrap_or(true),
        "no granted list inherits no named request"
    );
    let snap = snapshot(&planned.state_dir);
    assert!(!snap.contains_key("link:.user-pi"), "{snap:?}");
}

#[tokio::test]
async fn a_custom_catalog_fallback_shell_provisions_nothing() {
    let harness = PlanHarness::new();
    harness.write_user(TIER_SERVICE_USER_PI);
    harness.write_project("[[tools]]\nname = \"solo\"\ncommand = \"solo\"\n");
    write_credentials(&harness.home_root, TIER_SERVICES_YAML);
    let planned = harness
        .launch_with_env("shell", &[], &tier_launch_env())
        .await
        .expect_planned();
    let config = &planned.config_json;
    assert_eq!(planned.guest_command(), "bash -O histappend");
    assert!(
        registered_secret_env_vars(config).is_empty(),
        "the fallback provisions no provider: {:?}",
        registered_secret_env_vars(config)
    );
    assert!(
        config["network"]["secrets"]
            .get("header_credentials")
            .and_then(|records| records.as_array())
            .map(|records| records.is_empty())
            .unwrap_or(true),
        "the fallback requests no named credential"
    );
    let env = env_pairs(config);
    assert!(
        !env.iter().any(|(key, _)| key.contains("SERVICE_KEY")),
        "{env:?}"
    );
    let snap = snapshot(&planned.state_dir);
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

#[tokio::test]
async fn an_invalid_reference_fails_before_any_launch_effect() {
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
        let harness = PlanHarness::new();
        harness.write_user(user);
        harness.write_project(project);
        let (err, _, _) = harness.launch_default("shell").await.expect_error();
        let msg = format!("{err:#}");
        for fragment in expected {
            assert!(
                msg.contains(fragment),
                "{label}: missing {fragment} in {msg}"
            );
        }
        if label == "cross-tier" {
            assert!(
                msg.contains(&format!(
                    "it is declared in project config \"{}\"",
                    harness.project_config().display()
                )),
                "{label}: the message must name the file that declares the tool: {msg}"
            );
        }
        let allocated = std::fs::read_dir(&harness.state_root)
            .map(|entries| entries.count())
            .unwrap_or(0);
        assert_eq!(allocated, 0, "{label}: no project state may be allocated");

        assert!(!msg.contains("unrecognized subcommand"), "{label}: {msg}");
        let help = harness.help_text(&["agent-vm", "--help"], &[]);
        assert!(help.contains("Usage:"), "{label}: {help}");
    }

    let harness = PlanHarness::new();
    harness.write_user("");
    harness.write_project("[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"shell\"]\n");
    harness.write_project(
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\n\
         [[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"shell\"]\n",
    );
    harness.launch_default("w").await.expect_planned();
}

#[tokio::test]
async fn an_inherited_provider_never_imposes_its_missing_login_bail() {
    let harness = PlanHarness::new();
    std::fs::remove_file(harness.home_root.join(".claude/.credentials.json")).unwrap();
    harness.write_user(
        "[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\ncredentials = [\"anthropic\"]\n",
    );
    harness.write_project(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\ncredentials = [\"anthropic\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );

    let planned = harness.launch_default("helper").await.expect_planned();
    assert!(
        !registered_secret_env_vars(&planned.config_json)
            .contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "an uncaptured provider registers no substitution entry"
    );

    let (err, _, _) = harness.launch_default("pi").await.expect_error();
    let msg = format!("{err:#}");
    assert!(msg.contains("no usable Claude credential"), "{msg}");
}

#[tokio::test]
async fn the_missing_credential_matrix_separates_own_from_inherited_on_both_routes() {
    const OWN: &str =
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ncredentials = [\"anthropic\"]\n";
    const INHERITED: &str = "default_tools = [\"helper\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ncredentials = [\"anthropic\"]\n";
    fn absent(harness: &PlanHarness) {
        std::fs::remove_file(harness.home_root.join(".claude/.credentials.json")).unwrap();
    }
    async fn direct_launch(harness: &PlanHarness) -> PlannedLaunch {
        *harness
            .direct(DirectInvocation {
                form: Form::Run,
                options: &[],
                vector: &["/bin/echo", "x"],
                envs: &[],
            })
            .await
            .expect_planned()
    }

    let h = PlanHarness::new();
    h.write_user(OWN);
    let planned = h.launch_default("home:shell").await.expect_planned();
    assert!(
        registered_secret_env_vars(&planned.config_json).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "an own provider that is present is provisioned"
    );

    let h = PlanHarness::new();
    absent(&h);
    h.write_user(OWN);
    let (err, _, _) = h.launch_default("home:shell").await.expect_error();
    assert!(format!("{err:#}").contains("no usable Claude credential"));

    let h = PlanHarness::new();
    h.write_user(INHERITED);
    let planned = h.launch_default("shell").await.expect_planned();
    assert!(
        registered_secret_env_vars(&planned.config_json).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "an inherited provider that is present is provisioned"
    );

    let h = PlanHarness::new();
    absent(&h);
    h.write_user(INHERITED);
    let planned = h.launch_default("shell").await.expect_planned();
    assert!(
        !registered_secret_env_vars(&planned.config_json)
            .contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "an absent inherited provider registers no substitution"
    );
    assert!(
        !planned
            .notices_text()
            .contains("no usable Claude credential"),
        "an inherited requirement never bails"
    );

    let h = PlanHarness::new();
    h.write_user(INHERITED);
    let planned = direct_launch(&h).await;
    assert!(
        registered_secret_env_vars(&planned.config_json).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "the authored default's provider is provisioned on the direct route"
    );

    let h = PlanHarness::new();
    absent(&h);
    h.write_user(INHERITED);
    let planned = direct_launch(&h).await;
    assert!(
        !registered_secret_env_vars(&planned.config_json)
            .contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "an absent inherited provider registers no substitution"
    );
    assert!(
        !planned
            .notices_text()
            .contains("no usable Claude credential"),
        "a direct command never inherits a hard bail"
    );
}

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
    const INHERITED: &str = "default_tools = [\"helper\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\n\
         credentials = [\"unlisted-service\", \"required-service\"]\n";

    fn assert_continued(planned: &PlannedLaunch, label: &str) {
        let notices = planned.notices_text();
        assert!(
            notices.contains(
                "`unlisted-service` is neither a built-in credential provider nor authorized"
            ),
            "{label}: the unauthorized inherited name is reported: {notices}"
        );
        assert!(
            notices.contains(
                "the host environment variable `REQUIRED_SERVICE_KEY` selected by \
                 `required-service` (`source: env`) was unset or empty"
            ),
            "{label}: the required inherited value is reported: {notices}"
        );
        assert_eq!(
            notices.matches("; continuing without it").count(),
            2,
            "{label}: both are withheld, not fatal: {notices}"
        );
        assert!(
            planned.config_json["network"]["secrets"]
                .get("header_credentials")
                .is_none(),
            "{label}: an unavailable service registers no header credential: {notices}"
        );
    }

    let inherited_shell = PlanHarness::new();
    inherited_shell.write_user(INHERITED);
    write_credentials(&inherited_shell.home_root, YAML);
    let planned = inherited_shell.launch("shell", &[]).await.expect_planned();
    assert_continued(&planned, "shell");

    for form in DIRECT_FORMS {
        let h = PlanHarness::new();
        h.write_user(INHERITED);
        write_credentials(&h.home_root, YAML);
        let planned = h
            .direct(DirectInvocation {
                form,
                options: &[],
                vector: &["/bin/echo", "x"],
                envs: &[],
            })
            .await
            .expect_planned();
        assert_continued(&planned, &format!("direct {form:?}"));
    }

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
        let own = PlanHarness::new();
        own.write_user(&format!(
            "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ncredentials = [\"{service}\"]\n"
        ));
        write_credentials(&own.home_root, YAML);
        let (err, status, _) = own.launch("home:shell", &[]).await.expect_error();
        assert_eq!(status, crate::FailureStatus::Ordinary, "{service}");
        let msg = format!("{err:#}");
        assert!(msg.contains(expected), "{service}: {msg}");
    }
}

#[tokio::test]
async fn hidden_persisted_paths_provision_in_both_guest_modes() {
    let harness = PlanHarness::new();
    harness.write_user(TIER_LOCAL_USER_PI);
    harness.write_project(TIER_LOCAL_PROJECT);
    let planned = harness.launch_default("helper").await.expect_planned();
    let snap = snapshot(&planned.state_dir);
    assert_eq!(
        snap.get("link:.project-pi").map(String::as_str),
        Some("/agent-vm-state/persist/.project-pi")
    );
    for compiled in COMPILED_LINKS {
        assert!(snap.contains_key(&format!("link:{compiled}")), "{snap:?}");
    }

    let root = PlanHarness::new();
    root.write_user(TIER_LOCAL_USER_PI);
    root.write_project(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".cache/persist-pi\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );
    let planned = root.launch("helper", &["--root"]).await.expect_planned();
    let patches = planned.config_json["patches"].as_array().unwrap();
    let symlinks: Vec<(&str, &str)> = patches
        .iter()
        .filter_map(|patch| {
            patch.get("Symlink").map(|link| {
                (
                    link["target"].as_str().unwrap(),
                    link["link"].as_str().unwrap(),
                )
            })
        })
        .collect();
    let mkdirs: Vec<&str> = patches
        .iter()
        .filter_map(|patch| patch.get("Mkdir").and_then(|mkdir| mkdir["path"].as_str()))
        .collect();
    assert!(
        symlinks.contains(&(
            "/agent-vm-state/persist/.cache/persist-pi",
            "/root/.cache/persist-pi"
        )),
        "{symlinks:?}"
    );
    assert!(mkdirs.contains(&"/root/.cache"), "{mkdirs:?}");
    assert!(
        symlinks.contains(&("/agent-vm-state/claude", "/root/.claude")),
        "compiled furniture remains: {symlinks:?}"
    );

    let migrate = PlanHarness::new();
    migrate.write_user(TIER_LOCAL_USER_PI);
    migrate.write_project(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );
    let first = migrate.launch_default("helper").await.expect_planned();
    let state = first.state_dir;
    std::fs::write(state.join("home/.project-pi"), "old hidden content").unwrap();
    migrate.write_project(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".project-pi\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );
    migrate.launch_default("helper").await.expect_planned();
    assert_eq!(
        std::fs::read_to_string(state.join("persist/.project-pi")).unwrap(),
        "old hidden content"
    );
    assert_eq!(
        std::fs::read_link(state.join("home/.project-pi")).unwrap(),
        PathBuf::from("/agent-vm-state/persist/.project-pi")
    );

    std::fs::remove_file(state.join("home/.project-pi")).unwrap();
    std::fs::write(state.join("home/.project-pi"), "second source").unwrap();
    let (err, _, _) = migrate.launch_default("helper").await.expect_error();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("holds real content and its persist target"),
        "{msg}"
    );
    assert_eq!(
        std::fs::read_to_string(state.join("persist/.project-pi")).unwrap(),
        "old hidden content",
        "the existing target must not be overwritten"
    );
}

#[tokio::test]
async fn hidden_persisted_paths_keep_the_mount_and_symlink_guards() {
    for root in [false, true] {
        let harness = PlanHarness::new();
        harness.write_user(TIER_LOCAL_USER_PI);
        harness.write_project(
            "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\"code\"]\n\
             [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
        );
        let home = if root {
            PathBuf::from("/root")
        } else {
            harness.home_root.clone()
        };
        let mount = format!("{}:{}/code", harness.project_root.display(), home.display());
        let options: Vec<&str> = if root {
            vec!["--root", "--mount", &mount]
        } else {
            vec!["--mount", &mount]
        };
        let (err, _, _) = harness.launch("helper", &options).await.expect_error();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("would collide with the guest mount point"),
            "root={root}: {msg}"
        );
    }

    let harness = PlanHarness::new();
    harness.write_user(TIER_LOCAL_USER_PI);
    harness.write_project(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".aider.conf.yml\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );
    let first = harness.launch_default("helper").await.expect_planned();
    let state = first.state_dir;
    let planted = harness.project_root.join("planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::create_dir_all(state.join("home")).unwrap();
    std::os::unix::fs::symlink(&planted, state.join("home/.cache")).unwrap();
    harness.write_project(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".cache/persist-pi\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );
    let (err, _, _) = harness.launch_default("helper").await.expect_error();
    let msg = format!("{err:#}");
    assert!(msg.contains("symlink"), "{msg}");
    assert!(
        std::fs::read_dir(&planted).unwrap().next().is_none(),
        "provisioning followed the planted symlink"
    );
}

#[tokio::test]
async fn a_provisioned_definition_supplies_every_folded_facet() {
    let harness = PlanHarness::new();
    harness.write_user(TIER_LOCAL_USER_PI);
    harness.write_project(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\ncredentials = [\"anthropic\"]\n\
         persist = [\".project-pi\"]\nenv = { PI_INHERITED_ENV = \"must-not-leak\" }\n\
         network_requests = [\"api.pi-inherited.example\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n\
         persist = [\".helper\"]\nenv = { HELPER_OWN_ENV = \"present\" }\n\
         network_requests = [\"api.helper-own.example\"]\n",
    );
    let planned = harness.launch_default("helper").await.expect_planned();
    let config = &planned.config_json;
    assert_eq!(planned.guest_command(), "helper");

    assert!(
        registered_secret_env_vars(config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "{:?}",
        registered_secret_env_vars(config)
    );
    assert_eq!(
        snapshot(&planned.state_dir)
            .get("link:.project-pi")
            .map(String::as_str),
        Some("/agent-vm-state/persist/.project-pi")
    );

    let published_env = env_pairs(config);
    assert!(
        published_env.contains(&("HELPER_OWN_ENV", "present")),
        "{published_env:?}"
    );
    assert_eq!(
        domain_rules_of(config),
        [
            ("api.helper-own.example".to_owned(), vec![443]),
            ("api.pi-inherited.example".to_owned(), vec![443]),
        ],
        "the helper's own request and its referenced tool's are both granted"
    );
    assert!(
        published_env.contains(&("PI_INHERITED_ENV", "must-not-leak")),
        "a provisioned definition's env pair reaches the launch: {published_env:?}"
    );
}
