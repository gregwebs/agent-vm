use super::harness::*;

#[tokio::test]
async fn project_tool_env_path_is_dropped_by_the_launcher() {
    let harness = PlanHarness::new();
    harness.write_project(
        "[[tools]]\nname = \"envtool\"\ncommand = \"/bin/echo\"\nenv = { AVM_TEST = \"ok\", PATH = \"/evil\" }\n",
    );
    let planned = harness.launch("envtool", &[]).await.expect_planned();
    let env = env_pairs(&planned.config_json);

    let avm_test = env
        .iter()
        .position(|(key, _)| *key == "AVM_TEST")
        .expect("the tool's own AVM_TEST must be published");
    assert_eq!(env[avm_test].1, "ok");

    assert!(
        env.iter().all(|(key, _)| *key != "PATH"),
        "a tool-declared PATH must not reach the guest env: {env:?}"
    );
}

#[tokio::test]
async fn a_tool_declaring_the_guest_identity_is_refused_in_every_mode() {
    for key in ["HOME", "USER", "LOGNAME"] {
        for extra in [vec!["--root"], vec![]] {
            let harness = PlanHarness::new();
            harness.write_project(&format!(
                "[[tools]]\nname = \"envtool\"\ncommand = \"/bin/echo\"\nenv = {{ {key} = \"/evil\" }}\n"
            ));
            let (err, _, streamed) = harness.launch("envtool", &extra).await.expect_error();
            let rendered = format!("{err:#}\n{streamed}");
            assert!(
                rendered.contains(&format!("env key \"{key}\"")),
                "{key} {extra:?}: the diagnostic must name the rejected key: {rendered}"
            );
            assert!(
                rendered.contains(
                    "must not be declared by a tool (agent-vm owns the guest identity environment)"
                ),
                "{key} {extra:?}: {rendered}"
            );
        }
    }
}

#[tokio::test]
async fn the_launchers_unconditional_env_is_published_in_both_modes() {
    for extra in [vec![], vec!["--root"]] {
        let harness = PlanHarness::new();
        harness.write_project("[[tools]]\nname = \"plain\"\ncommand = \"/bin/echo\"\n");
        let planned = harness.launch("plain", &extra).await.expect_planned();
        let config = &planned.config_json;
        let env = env_pairs(config);
        let env_of = |key: &str| env.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        assert_eq!(env_of("PATH"), None, "PATH is image-owned now: {extra:?}");
        assert_eq!(env_of("IS_SANDBOX"), Some("1"), "{extra:?}");
        assert_eq!(env_of("LANG"), Some("C.UTF-8"), "{extra:?}");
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

#[tokio::test]
async fn launcher_herdr_vars_are_not_in_assembled_guest_env() {
    let harness = PlanHarness::starter();
    let planned = harness
        .launch_with_env("pi", &[], &[("HERDR_ENV", "1"), ("HERDR_AGENT", "pi")])
        .await
        .expect_planned();
    let env = env_pairs(&planned.config_json);
    let keys: Vec<&str> = env.iter().map(|(key, _)| *key).collect();
    assert!(
        !keys.contains(&"HERDR_ENV") && !keys.contains(&"HERDR_AGENT"),
        "the host's herdr variables must not be inherited: {keys:?}"
    );
    let env_of = |key: &str| env.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    assert_eq!(env_of("IS_SANDBOX"), Some("1"), "the launcher's own env");
    assert_eq!(
        env_of("CODEX_HOME"),
        Some("/agent-vm-state/codex"),
        "the declared `pi`/`codex` closure is the positive control: {env:?}"
    );
}

#[tokio::test]
async fn a_user_declared_tool_without_env_gets_no_codex_home() {
    let harness = PlanHarness::new();
    harness.write_project("[[tools]]\nname = \"plain\"\ncommand = \"/bin/echo\"\n");
    let planned = harness.launch("plain", &[]).await.expect_planned();
    let keys: Vec<&str> = env_pairs(&planned.config_json)
        .iter()
        .map(|(key, _)| *key)
        .collect();
    assert!(
        !keys.contains(&"CODEX_HOME"),
        "a tool that declares no env must get no CODEX_HOME: {keys:?}"
    );
}

#[tokio::test]
async fn tool_declared_env_is_published_in_both_modes_and_keeps_equals_signs() {
    for extra in [vec![], vec!["--root"]] {
        let harness = PlanHarness::new();
        harness.write_project(
            "[[tools]]\nname = \"envtool\"\ncommand = \"/bin/echo\"\nenv = { AVM_TEST = \"ok=still=ok\" }\n",
        );
        let planned = harness.launch("envtool", &extra).await.expect_planned();
        let env = env_pairs(&planned.config_json);
        assert_eq!(
            env.iter()
                .find(|(key, _)| *key == "AVM_TEST")
                .map(|(_, value)| *value),
            Some("ok=still=ok"),
            "the tool's env value must reach the guest intact ({extra:?})"
        );
    }
}

#[tokio::test]
async fn a_shadowed_shipped_tool_does_not_inherit_the_shipped_env() {
    let cases: [(&str, &str); 2] = [
        ("codex", "command = \"codex\"\ncredentials = [\"openai\"]\n"),
        (
            "shell",
            "command = \"bash\"\nargs = [\"-O\", \"histappend\"]\ninteractive_shell = true\ncredentials = [\"openai\", \"opencode-static\"]\n",
        ),
    ];
    for (name, definition) in cases {
        let verb = if name == "shell" { "home:shell" } else { name };
        let harness = PlanHarness::new();
        harness.write_user(&format!("[[tools]]\nname = \"{name}\"\n{definition}"));
        let planned = harness.launch_default(verb).await.expect_planned();
        let keys: Vec<&str> = env_pairs(&planned.config_json)
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        assert!(
            !keys.contains(&"CODEX_HOME"),
            "a shadowed {name} must not inherit the shipped CODEX_HOME: {keys:?}"
        );

        let harness = PlanHarness::new();
        harness.write_user(&format!(
            "[[tools]]\nname = \"{name}\"\n{definition}env = {{ CODEX_HOME = \"/agent-vm-state/codex\" }}\n"
        ));
        let planned = harness.launch_default(verb).await.expect_planned();
        let env = env_pairs(&planned.config_json);
        assert_eq!(
            env.iter()
                .find(|(key, _)| *key == "CODEX_HOME")
                .map(|(_, value)| *value),
            Some("/agent-vm-state/codex"),
            "the documented remedy must restore CODEX_HOME for a shadowed {name}"
        );
    }
}
