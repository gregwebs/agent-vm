use super::harness::*;

#[tokio::test]
async fn default_tools_launch_with_their_declared_provisioning() {
    for tool in DEFAULT_TOOLS {
        let harness = PlanHarness::starter();
        let planned = harness.launch_default(tool).await.expect_planned();
        assert_tool_dependent_content(tool, &planned.normalized_config(&harness));
        assert_matches_golden(tool, &planned.observation(&harness));
    }
}

#[tokio::test]
async fn host_environment_normalization_drops_only_the_host_gid_group_append() {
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

    let mut changed = with_group.clone();
    changed["env"][0]["value"] = serde_json::json!("/somewhere/else");
    drop_host_gid_group_append(&mut changed);
    assert_ne!(
        changed, b,
        "a tool-dependent change must not be normalized away"
    );
}

#[tokio::test]
async fn default_tools_emit_the_legacy_guest_command_line() {
    for (tool, expected) in LEGACY_GUEST_COMMANDS {
        let harness = PlanHarness::starter();
        let planned = harness.launch_default(tool).await.expect_planned();
        assert_eq!(
            planned.guest_command(),
            expected,
            "guest command line changed for {tool}"
        );
    }
}

const CLAUDE_ONLY: &str = "[[tools]]\nname = \"claude\"\ncommand = \"claude\"\n\
     args = [\"--dangerously-skip-permissions\"]\ncredentials = [\"anthropic\"]\n";

#[tokio::test]
async fn claude_only_config_registers_claude_and_the_shell_fallback() {
    let harness = PlanHarness::new();
    harness.write_user(CLAUDE_ONLY);

    harness.launch_default("claude").await.expect_planned();

    let codex_err = harness.launch_default("codex").await.expect_clap();
    assert_eq!(codex_err.exit_code(), 2, "{codex_err}");
    let codex_msg = codex_err.render().to_string();
    assert!(
        codex_msg.contains("\"codex\" is not configured"),
        "the refusal must name the verb: {codex_msg}"
    );
    assert!(
        codex_msg.contains("agent-vm tools print codex >> ~/.config/agent-vm/config.toml"),
        "the refusal must name the command that declares it: {codex_msg}"
    );

    harness.launch_default("shell").await.expect_planned();
}

#[tokio::test]
async fn a_project_declared_tool_launches_its_own_command() {
    let harness = PlanHarness::new();
    harness.write_project(
        "[[tools]]\nname = \"mytool\"\ncommand = \"/bin/echo\"\nargs = [\"--fast\"]\n",
    );

    let planned = harness
        .launch_with_tool_args("mytool", &[], &["hi"], &[])
        .await
        .expect_planned();
    assert_eq!(planned.guest_command(), "/bin/echo --fast hi");
}

#[tokio::test]
async fn an_empty_tools_list_still_registers_and_launches_shell() {
    let harness = PlanHarness::new();
    harness.write_project("tools = []\n");

    let help_text = harness.help_text(&["agent-vm", "--help"], &[]);
    assert_eq!(help_tool_order(&help_text), ["shell"], "{help_text}");
    for agent in &DEFAULT_TOOLS[..DEFAULT_TOOLS.len() - 1] {
        assert!(
            !help_text.contains(&format!("\n  {agent} ")),
            "`{agent}` must not be a verb without a declaration: {help_text}"
        );
    }

    harness.launch_default("shell").await.expect_planned();
}

#[tokio::test]
async fn shell_user_args_are_joined_and_escaped_in_the_guest_command_line() {
    let harness = PlanHarness::new();
    let planned = harness
        .launch_with_tool_args("shell", &[], &["a b", "c'd"], &[])
        .await
        .expect_planned();

    assert_eq!(
        planned.guest_command(),
        r#"bash -O histappend -c 'a b' 'c'\''d'"#,
        "the interactive-shell join must shell-escape each arg"
    );
}
