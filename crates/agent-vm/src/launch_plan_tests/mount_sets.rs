use std::collections::BTreeMap;
use std::path::Path;

use super::harness::*;

fn state_regular_files(root: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(std::path::PathBuf, Vec<u8>)>) {
        let entries = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()));
        for entry in entries {
            let path = entry.unwrap().path();
            let file_type = std::fs::symlink_metadata(&path).unwrap().file_type();
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                walk(&path, out);
            } else if file_type.is_file() {
                let bytes = std::fs::read(&path)
                    .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
                out.push((path, bytes));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

fn top_level_state(harness: &PlanHarness) -> Vec<std::ffi::OsString> {
    let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(&harness.state_root)
        .map(|entries| entries.map(|entry| entry.unwrap().file_name()).collect())
        .unwrap_or_default();
    names.sort();
    names
}

#[tokio::test]
async fn named_mount_sets_join_every_launch_route_without_touching_provisioning() {
    type Facets = (
        String,
        Vec<(String, String, bool)>,
        BTreeMap<String, String>,
    );

    async fn facets(route: &str, options: &[&str], with_sets: bool) -> Facets {
        let h = PlanHarness::new();
        let source = h.home_root.join("fm");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("marker"), "marker").unwrap();
        if with_sets {
            h.write_user(
                "mounts = [\"set:fm-set\"]\n[mount_sets]\nfm-set = [\"~/fm:/fm:ro\"]\nother = [\"/nonexistent-agent-vm-launch-probe:/probe:ro\"]\n",
            );
        }
        h.write_project(
            "[[tools]]\nname = \"proj\"\ncommand = \"/bin/echo\"\ncredentials = [\"anthropic\"]\n\
             persist = [\"code\"]\n",
        );
        let planned = match route {
            "tool" => h.launch("proj", options).await.expect_planned(),
            "shell" => h.launch("shell", options).await.expect_planned(),
            _ => h
                .direct(DirectInvocation {
                    form: Form::Run,
                    options,
                    vector: &["/bin/echo", "direct"],
                    envs: &[],
                })
                .await
                .expect_planned(),
        };
        let binds = cli_binds(&planned.config_json);
        (
            planned.guest_command().to_string(),
            binds,
            snapshot(&planned.state_dir),
        )
    }

    for route in ["tool", "shell", "direct"] {
        let (baseline_command, baseline_binds, baseline_snapshot) = facets(route, &[], false).await;
        assert_eq!(
            baseline_command,
            match route {
                "tool" => "/bin/echo",
                "shell" => "bash -O histappend",
                _ => "/bin/echo direct",
            },
            "{route}: the baseline route must be the expected one"
        );
        assert!(
            !baseline_binds.iter().any(|(_, guest, _)| guest == "/fm"),
            "{route}: the control must not mount the set's source: {baseline_binds:?}"
        );
        for (label, options) in [
            ("default", vec![]),
            (
                "opt-out plus explicit set",
                vec!["--no-config-mounts", "--mount", "set:fm-set"],
            ),
        ] {
            let (command, binds, snapshot) = facets(route, &options, true).await;
            let source = binds.iter().find(|(_, guest, _)| guest == "/fm");
            assert!(
                source.is_some_and(|(_, _, readonly)| *readonly),
                "{route} ({label}): the selected set must bind /fm read-only: {binds:?}"
            );
            assert!(
                !binds.iter().any(|(_, guest, _)| guest == "/probe"),
                "{route} ({label}): an unselected set must bind nothing: {binds:?}"
            );
            assert_eq!(
                command, baseline_command,
                "{route} ({label}): guest command"
            );
            assert_eq!(
                snapshot, baseline_snapshot,
                "{route} ({label}): provisioning and persisted paths"
            );
        }
    }
}

#[tokio::test]
async fn tool_mount_inheritance_changes_binds_not_other_provisioning_rules() {
    let harness = PlanHarness::new();
    let own = harness.home_root.join("own");
    let inherited = harness.home_root.join("inherited");
    for dir in [&own, &inherited] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("marker"),
            dir.file_name().unwrap().to_str().unwrap(),
        )
        .unwrap();
    }
    harness.write_user(
        "[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ntools = [\"u\"]\n\
         env = { T_ONLY = \"t-value\" }\n\
         network_requests = [\"t.example\"]\n\
         mounts = [\"~/own:/own:ro\"]\n\
         [[tools]]\nname = \"u\"\ncommand = \"/bin/echo\"\ntools = []\n\
         env = { U_ONLY = \"u-value\" }\n\
         network_requests = [\"u.example\"]\n\
         credentials = [\"anthropic\"]\n\
         persist = [\"u-state\"]\n\
         mounts = [\"~/inherited:/inherited:ro\"]\n",
    );

    let applied = harness.launch("t", &[]).await.expect_planned();
    let state = applied.state_dir.clone();
    let after_applied = snapshot(&state);
    let suppressed = harness
        .launch("t", &["--no-config-mounts"])
        .await
        .expect_planned();
    assert_eq!(
        suppressed.state_dir, state,
        "the two launches must share the state directory the comparison is about"
    );

    let sorted_binds = |planned: &PlannedLaunch| {
        let mut binds = cli_binds(&planned.config_json);
        binds.sort();
        binds
    };
    let applied_binds = sorted_binds(&applied);
    for (dir, guest) in [(&own, "/own"), (&inherited, "/inherited")] {
        assert!(
            applied_binds
                .iter()
                .any(|(host, path, readonly)| Path::new(host) == dir.as_path()
                    && path == guest
                    && *readonly),
            "{guest} must bind {} read-only: {applied_binds:?}",
            dir.display()
        );
    }
    let without_automatic: Vec<_> = applied_binds
        .iter()
        .filter(|(_, guest, _)| guest != "/own" && guest != "/inherited")
        .cloned()
        .collect();
    assert_eq!(
        without_automatic,
        sorted_binds(&suppressed),
        "the opt-out must remove only the inherited tool mounts"
    );

    let strip = |planned: &PlannedLaunch| {
        let mut config = planned.normalized_config(&harness);
        config["mounts"] = serde_json::json!([]);
        config
    };
    assert_eq!(
        strip(&applied),
        strip(&suppressed),
        "only `mounts` may differ between the applied and suppressed launches"
    );
    assert_eq!(
        snapshot(&state),
        after_applied,
        "the suppressed launch must leave every provisioning artifact as the applied launch left it"
    );

    assert!(
        after_applied.contains_key("link:u-state"),
        "the referenced tool's persist link is inherited: {after_applied:?}"
    );
    assert!(
        snapshot(&state).contains_key("link:u-state"),
        "the mount opt-out must not drop the inherited persist link"
    );
    assert!(
        registered_secret_env_vars(&applied.config_json).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "the referenced tool's provider is inherited and captured"
    );
    assert!(
        registered_secret_env_vars(&suppressed.config_json)
            .contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "the mount opt-out must not drop the inherited provider"
    );

    let env = env_pairs(&applied.config_json);
    assert!(env.contains(&("T_ONLY", "t-value")), "{env:?}");
    assert!(
        env.contains(&("U_ONLY", "u-value")),
        "a referenced tool's env reaches the guest: {env:?}"
    );
    assert_eq!(
        domain_rules_of(&applied.config_json),
        [
            ("t.example".to_owned(), vec![443]),
            ("u.example".to_owned(), vec![443]),
        ],
        "the launching tool's own request and the referenced tool's are both granted"
    );
    assert_eq!(
        domain_rules_of(&suppressed.config_json),
        [
            ("t.example".to_owned(), vec![443]),
            ("u.example".to_owned(), vec![443]),
        ],
        "the opt-out must not change the granted requests either"
    );
}

#[tokio::test]
async fn shell_tool_mount_opt_out_does_not_disable_inherited_provisioning() {
    let shell = |tail: &str| {
        format!(
            "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ninteractive_shell = true\n{tail}\
             [[tools]]\nname = \"agent\"\ncommand = \"/bin/echo\"\ntools = []\n\
             credentials = [\"anthropic\"]\npersist = [\"agent-state\"]\n\
             mounts = [\"~/own:/own:ro\"]\n"
        )
    };
    for (label, default_tools, options, inherited) in [
        ("granted", "default_tools = [\"agent\"]\n", Vec::new(), true),
        (
            "granted under the opt-out",
            "default_tools = [\"agent\"]\n",
            vec!["--no-config-mounts"],
            true,
        ),
        ("no grant", "", Vec::new(), false),
        (
            "no grant under the opt-out",
            "",
            vec!["--no-config-mounts"],
            false,
        ),
    ] {
        let harness = PlanHarness::new();
        harness.write_user(&format!("{default_tools}{}", shell("")));
        std::fs::create_dir_all(harness.home_root.join("own")).unwrap();
        std::fs::write(harness.home_root.join("own/marker"), "own").unwrap();
        let planned = harness.launch("shell", &options).await.expect_planned();
        let env_vars = registered_secret_env_vars(&planned.config_json);
        assert_eq!(
            env_vars.contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            inherited,
            "{label}: the grant, not the mount selection, governs providers: {env_vars:?}"
        );
        assert_eq!(
            snapshot(&planned.state_dir).contains_key("link:agent-state"),
            inherited,
            "{label}: the same switch governs inherited persistence"
        );
        let binds: Vec<String> = planned.config_json["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|mount| mount["type"] == "Bind")
            .map(|mount| mount["guest"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            binds.iter().any(|guest| guest == "/own"),
            inherited && options.is_empty(),
            "{label}: the mount facet follows both switches: {binds:?}"
        );
    }

    for options in [Vec::new(), vec!["--no-config-mounts"]] {
        let harness = PlanHarness::new();
        harness.write_user(
            "[[tools]]\nname = \"agent\"\ncommand = \"/bin/echo\"\ntools = []\n\
             credentials = [\"anthropic\"]\npersist = [\"agent-state\"]\n\
             mounts = [\"~/own:/own:ro\"]\n",
        );
        std::fs::create_dir_all(harness.home_root.join("own")).unwrap();
        std::fs::write(harness.home_root.join("own/marker"), "own").unwrap();
        let planned = harness.launch("shell", &options).await.expect_planned();
        assert!(
            !registered_secret_env_vars(&planned.config_json)
                .contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            "{options:?}: the fallback provisions nothing"
        );
        assert!(
            !snapshot(&planned.state_dir).contains_key("link:agent-state"),
            "{options:?}: the fallback inherits no persisted path"
        );
        assert!(
            !planned.config_json["mounts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|mount| mount["guest"] == "/own"),
            "{options:?}: the fallback inherits no mount"
        );
    }
}

#[tokio::test]
async fn tool_mount_invalid_topology_precedes_common_launch_effects() {
    let harness = PlanHarness::new();
    std::fs::create_dir_all(harness.home_root.join("live")).unwrap();
    std::fs::create_dir_all(harness.home_root.join("fork-src")).unwrap();
    std::fs::write(harness.home_root.join("fork-src/marker"), "seed").unwrap();
    let shadow = format!("{}/x-state", harness.home_root.display());
    harness.write_user(&format!(
        "[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ntools = [\"u\"]\n\
         mounts = [\"~/fork-src:/f:fork\", \"~/live:{shadow}:ro\"]\n\
         [[tools]]\nname = \"u\"\ncommand = \"/bin/echo\"\ntools = []\npersist = [\"x-state\"]\n"
    ));
    let files_before = state_regular_files(&harness.state_root);
    let names_before = top_level_state(&harness);
    let (err, _, streamed) = harness.launch("t", &[]).await.expect_error();
    let rendered = format!("{err:#}\n{streamed}");
    assert!(
        rendered.contains("would collide with the guest mount point"),
        "the inherited persist collision must be named: {rendered}"
    );
    assert!(
        !rendered.contains("Initialized fork"),
        "the valid fork in the same closure must not be published: {rendered}"
    );
    assert_eq!(state_regular_files(&harness.state_root), files_before);
    assert_eq!(top_level_state(&harness), names_before);
}
