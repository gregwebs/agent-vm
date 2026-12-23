//! Mounts, forks and the guest home.
//!
//! Which host path lands where, and with which mode, is decided by the mount
//! planner before boot; the plan carries the assembled tuples.

use super::*;

/// A bare word on `--mount` is refused with the migration text, naming the flag
/// and the value, and provisions nothing.
#[tokio::test]
async fn a_bare_mount_flag_is_refused_with_the_migration() {
    for (value, expected) in [
        (
            "agent",
            "--mount value \"agent\": a bare word is not a mount declaration; write set:agent \
             for the set, or an absolute path such as \"$PWD/agent\"",
        ),
        (
            "agent:ro",
            "--mount value \"agent:ro\": a bare word is not a mount declaration; write set:agent \
             for the set (modes go on its members), or an absolute path such as \"$PWD/agent:ro\"",
        ),
        (
            "relative-host",
            "--mount value \"relative-host\": a bare word is not a mount declaration; write \
             set:relative-host for the set, or an absolute path such as \"$PWD/relative-host\"",
        ),
    ] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config("[mount_sets]\nagent = [\"/nonexistent-agent:/agent:ro\"]\n");

        let (result, sink) = env
            .attempt(
                &["agent-vm", "--mount", value, "shell"],
                stub_image(),
                &mut BTreeMap::new(),
            )
            .await;
        let message = expect_refusal(result, value);
        assert!(
            message.contains(expected),
            "{value}: expected {expected:?} in {message}"
        );
        assert!(
            message.contains("parsing --mount"),
            "{value}: the frame must name the flag: {message}"
        );
        // Nothing was provisioned: the refusal precedes any launch state.
        assert!(
            sink.is_empty(),
            "{value}: a refused mount records no notice"
        );
    }
}

/// A renamed default user config answers to its own alias `dot`, a bare
/// `set:NAME` still reaches the one holder the project has, `set:home:…` is
/// refused naming the aliases the project actually declares, and a two-holder
/// conflict settles with the derived default-user alias rather than the
/// hardcoded `home`.
///
/// This is the control of mutation row `default-user-alias-hardcoded`.
#[tokio::test]
async fn a_renamed_default_user_config_answers_to_its_own_alias() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    // The runtime records the canonical host path, so the fixture must name the
    // same path it will compare against (on macOS `/tmp` is `/private/tmp`).
    let shared = env.home.canonicalize().unwrap().join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    env.write_user_config(&format!(
        "[mount_sets]\nagent = [\"{}:/agent:ro\"]\n[egress_sets]\ncorp = [\"corp.example.com\"]\n",
        shared.to_string_lossy()
    ));
    let user_config = env.user_config();
    env.write_project_config(&format!(
        "[[sources]]\nname = \"dot\"\npath = {:?}\ntrust = true\nallow = true\n",
        user_config.to_string_lossy().to_string()
    ));

    // The qualified spelling resolves against `dot`'s own sets, on both flags.
    let (result, _sink) = env
        .attempt(
            &[
                "agent-vm",
                "--mount",
                "set:dot:agent",
                "--allow-egress",
                "set:dot:corp",
                "shell",
            ],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "set:dot:agent");
    let config = sandbox_config(&plan);
    assert!(
        cli_binds(&config)
            .iter()
            .any(
                |(host, guest, readonly)| std::path::Path::new(host) == shared
                    && guest == "/agent"
                    && *readonly
            ),
        "set:dot:agent must bind dot's leaf: {config}"
    );
    assert_eq!(
        domain_rules_of(&config),
        [("corp.example.com".to_owned(), vec![443])],
        "set:dot:corp must grant dot's allowance"
    );

    // The unqualified spelling still reaches the one holder the project has.
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--mount", "set:agent", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "set:agent");
    assert!(
        notice_text(&plan).contains(&format!(
            "==> Mounting {} -> /agent (read-only)",
            shared.to_string_lossy()
        )),
        "set:agent resolves against the default user file: {}",
        notice_text(&plan)
    );

    // `home` is not declared here, so it is an undeclared alias — and the
    // refusal names the alias the project does declare.
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--mount", "set:home:agent", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let message = expect_refusal(result, "an undeclared alias");
    assert!(
        message.contains("\"home\" is not a source this project declares")
            && message.contains("it declares dot"),
        "the refusal must list the declared aliases: {message}"
    );

    // A two-holder conflict emits the settlement advice. The default user file is
    // listed second so the candidate order cannot itself name `dot`; only the
    // alias derived from the reads can settle it correctly. `home` is never
    // declared here, so hardcoding it falls back to the first candidate (`repo`).
    let repo = env.home.join("repo-sets.toml");
    std::fs::write(
        &repo,
        format!(
            "[mount_sets]\nagent = [\"{}:/agent:ro\"]\n\
             [egress_sets]\ncorp = [\"repo.example.com\"]\n",
            shared.to_string_lossy()
        ),
    )
    .unwrap();
    env.write_project_config(&format!(
        "[[sources]]\nname = \"repo\"\npath = {:?}\ntrust = true\nallow = true\n\
         [[sources]]\nname = \"dot\"\npath = {:?}\ntrust = true\nallow = true\n",
        repo.to_string_lossy().to_string(),
        user_config.to_string_lossy().to_string()
    ));

    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--mount", "set:agent", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let message = expect_refusal(result, "a mount-set conflict");
    assert_eq!(
        message,
        format!(
            "parsing --mount: \"set:agent\" is declared by source repo \"{}\" and user config \"{}\"; \
             write set:repo:agent or set:dot:agent, or settle it with use_mounts = [\"dot:agent\"]",
            repo.to_string_lossy(),
            user_config.to_string_lossy()
        )
    );

    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--allow-egress", "set:corp", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let message = expect_refusal(result, "an egress-set conflict");
    assert_eq!(
        message,
        format!(
            "--allow-egress #1: that egress-set name is declared by source repo \"{}\" and user config \"{}\"; \
             qualify it as set:repo:NAME or set:dot:NAME, or settle it with use_egress = [\"dot:NAME\"]",
            repo.to_string_lossy(),
            user_config.to_string_lossy()
        )
    );
}

/// A `--mount set:` reference resolves through the **project scope**: a
/// qualified reference binds its own holder's leaf and never the user file's
/// same-named one, a bare name only another holder declares is answered by that
/// holder, and a named miss never falls back to `home`'s set.
///
/// This is the control of mutation row `cli-mount-set-ignores-scope`.
#[tokio::test]
async fn a_cli_mount_set_resolves_through_the_project_scope() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    let home = env.home.canonicalize().unwrap();
    let home_leaf = home.join("home-leaf");
    let repo_leaf = home.join("repo-leaf");
    std::fs::create_dir_all(&home_leaf).unwrap();
    std::fs::create_dir_all(&repo_leaf).unwrap();
    env.write_user_config(&format!(
        "[mount_sets]\na = [\"{}:/a:ro\"]\nmissing = [\"{}:/missing:ro\"]\n",
        home_leaf.to_string_lossy(),
        home_leaf.to_string_lossy()
    ));
    let repo = home.join("repo-sets.toml");
    std::fs::write(
        &repo,
        format!(
            "[mount_sets]\na = [\"{}:/a:ro\"]\n",
            repo_leaf.to_string_lossy()
        ),
    )
    .unwrap();
    env.write_project_config(&format!(
        "[[sources]]\nname = \"repo\"\npath = {:?}\ntrust = true\nallow = true\n",
        repo.to_string_lossy().to_string()
    ));

    // `set:repo:a` binds repo's leaf, not home's same-named one.
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--mount", "set:repo:a", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "set:repo:a");
    let binds = cli_binds(&sandbox_config(&plan));
    assert!(
        binds.iter().any(
            |(host, guest, readonly)| std::path::Path::new(host) == repo_leaf
                && guest == "/a"
                && *readonly
        ),
        "{binds:?}"
    );
    assert!(
        !binds
            .iter()
            .any(|(host, _, _)| std::path::Path::new(host) == home_leaf),
        "home's same-named set must not answer: {binds:?}"
    );

    // A bare name **only** repo declares is answered by repo with no
    // qualification at all (the P3 "unique non-home holder" leg).
    let only_repo = home.join("only-repo-leaf");
    std::fs::create_dir_all(&only_repo).unwrap();
    std::fs::write(
        &repo,
        format!(
            "[mount_sets]\na = [\"{}:/a:ro\"]\nuniqueb = [\"{}:/uniqueb:ro\"]\n",
            repo_leaf.to_string_lossy(),
            only_repo.to_string_lossy()
        ),
    )
    .unwrap();
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--mount", "set:uniqueb", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "set:uniqueb");
    let binds = cli_binds(&sandbox_config(&plan));
    assert!(
        binds
            .iter()
            .any(|(host, guest, _)| std::path::Path::new(host) == only_repo && guest == "/uniqueb"),
        "a bare unique non-home holder answers: {binds:?}"
    );

    // A named miss is `UnknownInSource` naming repo, never home's `missing`.
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--mount", "set:repo:missing", "shell"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let message = expect_refusal(result, "a named miss");
    assert!(
        message.contains("declares no mount set \"missing\"") && message.contains("source repo"),
        "no fallback to home's set: {message}"
    );
}

// ---------------------------------------------------------------------------
// #83 — per-tool persisted guest paths
// ---------------------------------------------------------------------------

/// A project tool that adds no credential provider, only `persist` paths — the
/// headline case from issue #83.
const AIDER_PERSIST: &str = "[[tools]]\nname = \"aider\"\ncommand = \"/bin/echo\"\n\
     credentials = []\npersist = [\".aider.conf.yml\", \".cache/aider\"]\n";

/// The same tool declared *without* `persist`, so the state dir can be landed
/// before the migration case rewrites the config.
const AIDER_PLAIN: &str =
    "[[tools]]\nname = \"aider\"\ncommand = \"/bin/echo\"\ncredentials = []\n";

/// The `(target, link)` pairs of a root-mode config's symlink patches.
fn symlink_patches(config: &serde_json::Value) -> Vec<(String, String)> {
    config["patches"]
        .as_array()
        .expect("patches")
        .iter()
        .filter_map(|patch| {
            patch.get("Symlink").map(|link| {
                (
                    link["target"].as_str().expect("target").to_string(),
                    link["link"].as_str().expect("link").to_string(),
                )
            })
        })
        .collect()
}

/// The `/root/...` mkdir patch paths of a root-mode config.
fn mkdir_patches(config: &serde_json::Value) -> Vec<String> {
    config["patches"]
        .as_array()
        .expect("patches")
        .iter()
        .filter_map(|patch| {
            patch
                .get("Mkdir")
                .and_then(|mkdir| mkdir["path"].as_str())
                .map(str::to_owned)
        })
        .collect()
}

/// The guest-visible mount point of the project state dir.
///
/// The state dir is bound at this fixed path, so a persisted link resolves to
/// `/agent-vm-state/...` inside the guest whatever the host path is.
const STATE_GUEST: &str = "/agent-vm-state";

/// The provisioned guest-HOME links, as `link:<relative>` -> guest target.
///
/// [`super::snapshot`] walks the tree, so a nested compiled link
/// (`.local/share/opencode`) and a nested persist link (`.cache/aider`) are
/// both found; a flat `read_dir` would miss one and pass a partition.
fn home_links(plan: &LaunchPlan) -> BTreeMap<String, String> {
    super::snapshot(&plan.session().state_dir)
        .into_iter()
        .filter(|(key, _)| key.starts_with("link:"))
        .collect()
}

/// **V10 (AC1, AC2).** A tool with no credential provider gets its `persist`
/// entries linked into the project state dir under the `persist/` namespace,
/// and the eight compiled links remain — additive, not replacing.
#[tokio::test]
async fn a_declared_persist_tool_links_into_state_and_stays_additive() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(AIDER_PERSIST);
    let (result, _sink) = launch(&mut env, "aider", &[], &[]).await;
    let plan = expect_plan(result, "aider");
    let state = plan.session().state_dir.clone();
    let links = home_links(&plan);
    for name in [".aider.conf.yml", ".cache/aider"] {
        assert_eq!(
            links.get(&format!("link:{name}")).map(String::as_str),
            Some(format!("{STATE_GUEST}/persist/{name}").as_str()),
            "{name}: {links:?}"
        );
    }
    assert!(
        state.join("persist/.cache").is_dir(),
        "the declared target's parent must exist"
    );
    let links = home_links(&plan);
    for compiled in COMPILED_LINKS {
        assert!(
            links.contains_key(&format!("link:{compiled}")),
            "the compiled link {compiled} must remain: {links:?}"
        );
    }
}

/// **V11 (AC1).** In `--root` mode the same list is baked into the rootfs: the
/// declared links become `/root/...` symlink patches, a `/root/.cache` mkdir is
/// emitted for the ancestor, and the compiled symlink steps are unchanged.
#[tokio::test]
async fn root_mode_bakes_declared_persist_links_into_the_rootfs() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(AIDER_PERSIST);
    let (result, _sink) = launch(&mut env, "aider", &["--root"], &[]).await;
    let plan = expect_plan(result, "aider --root");
    let config = sandbox_config(&plan);
    let symlinks = symlink_patches(&config);
    let mkdirs = mkdir_patches(&config);
    for (target, link) in [
        (
            format!("{STATE_GUEST}/persist/.aider.conf.yml"),
            "/root/.aider.conf.yml",
        ),
        (
            format!("{STATE_GUEST}/persist/.cache/aider"),
            "/root/.cache/aider",
        ),
        // A compiled link, unchanged.
        (format!("{STATE_GUEST}/claude"), "/root/.claude"),
    ] {
        assert!(
            symlinks.contains(&(target.clone(), link.to_string())),
            "missing {target:?} -> {link:?}: {symlinks:?}"
        );
    }
    assert!(
        mkdirs.iter().any(|path| path == "/root/.cache"),
        "missing /root/.cache: {mkdirs:?}"
    );
}

/// **V12 (AC2).** `persist` is additive with a tool's credential links: a tool
/// declaring `credentials = ["anthropic"]` and `persist = [".x"]` keeps
/// `.claude`/`.claude.json` without restating them.
#[tokio::test]
async fn persist_is_additive_with_credential_links() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    env.write_project_config(
        "[[tools]]\nname = \"mytool\"\ncommand = \"/bin/echo\"\ncredentials = [\"anthropic\"]\npersist = [\".x\"]\n",
    );
    let (result, _sink) = launch(&mut env, "mytool", &[], &[]).await;
    let plan = expect_plan(result, "mytool");
    let links = home_links(&plan);
    for compiled in [".claude", ".claude.json"] {
        assert!(
            links.contains_key(&format!("link:{compiled}")),
            "{compiled}: {links:?}"
        );
    }
    assert_eq!(
        links.get("link:.x").map(String::as_str),
        Some(format!("{STATE_GUEST}/persist/.x").as_str())
    );
}

/// **V13 (AC4).** The link survives a second launch: after the guest writes the
/// real file through the link, a relaunch neither errors nor migrates it — the
/// link still resolves to the persist namespace and the content is intact.
#[tokio::test]
async fn a_declared_persist_link_survives_a_second_launch() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(AIDER_PERSIST);
    {
        let (first, _sink) = launch(&mut env, "aider", &[], &[]).await;
        expect_plan(first, "the first launch");
    }
    let state = state_dir(&env);
    // The guest's `open(O_CREAT)` through the dangling link creates the real
    // file host-side; simulate it.
    std::fs::write(state.join("persist/.aider.conf.yml"), "guest wrote this").unwrap();

    let (second, _sink) = launch(&mut env, "aider", &[], &[]).await;
    expect_plan(second, "the second launch");
    let link = state.join("home/.aider.conf.yml");
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        PathBuf::from(format!("{STATE_GUEST}/persist/.aider.conf.yml")),
        "the link must still resolve to the persist namespace"
    );
    assert_eq!(
        std::fs::read_to_string(state.join("persist/.aider.conf.yml")).unwrap(),
        "guest wrote this"
    );
}

/// **V13b (migration).** A real file already in the (persistent, non-root) guest
/// HOME is *moved* into the state dir the first time the tool declares it —
/// never deleted.
#[tokio::test]
async fn a_pre_existing_home_file_is_migrated_into_the_persist_namespace() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(AIDER_PLAIN);
    {
        let (first, _sink) = launch(&mut env, "aider", &[], &[]).await;
        expect_plan(first, "the first launch");
    }
    let state = state_dir(&env);
    std::fs::write(state.join("home/.aider.conf.yml"), "old home content").unwrap();

    env.write_project_config(AIDER_PERSIST);
    let (second, _sink) = launch(&mut env, "aider", &[], &[]).await;
    expect_plan(second, "the second launch");
    assert_eq!(
        std::fs::read_to_string(state.join("persist/.aider.conf.yml")).unwrap(),
        "old home content",
        "the pre-existing content must be moved, not deleted"
    );
    assert_eq!(
        std::fs::read_link(state.join("home/.aider.conf.yml")).unwrap(),
        PathBuf::from(format!("{STATE_GUEST}/persist/.aider.conf.yml"))
    );
}

/// **V13b (mount check).** A `persist` path that would be shadowed by a mount
/// under HOME is rejected before boot.
#[tokio::test]
async fn a_persist_path_shadowing_a_mount_under_home_is_rejected_before_boot() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(
        "[[tools]]\nname = \"aider\"\ncommand = \"/bin/echo\"\ncredentials = []\npersist = [\"code\"]\n",
    );
    // A `--mount` whose guest path is under the mirrored HOME and overlaps the
    // declared `code` path. The guest HOME is the canonical host path.
    let guest = format!("{}/code", env.home.to_string_lossy());
    let mount = format!("{}:{guest}", env.project.path().to_string_lossy());
    let (result, sink) = launch(&mut env, "aider", &["--mount", &mount], &[]).await;
    let message = expect_refusal(result, "a mount shadowing a persist path");
    assert!(
        message.contains("would collide with the guest mount point"),
        "expected the mount-shadowing rejection: {message}"
    );
    assert!(sink.is_empty(), "a refused launch records no notice");
}

/// **Q1 guard, end to end.** A symlink the in-guest agent planted at an ancestor
/// of a declared `persist` path must be refused, not followed.
#[tokio::test]
async fn a_guest_planted_symlinked_ancestor_is_refused_before_boot() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_project_config(
        "[[tools]]\nname = \"aider\"\ncommand = \"/bin/echo\"\ncredentials = []\npersist = [\".aider.conf.yml\"]\n",
    );
    {
        let (first, _sink) = launch(&mut env, "aider", &[], &[]).await;
        expect_plan(first, "the first launch");
    }
    let state = state_dir(&env);
    // The agent plants `~/.cache` as a symlink out of the state dir.
    let planted = env.project.path().join("planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::create_dir_all(state.join("home")).unwrap();
    std::os::unix::fs::symlink(&planted, state.join("home/.cache")).unwrap();

    // The second launch declares `persist = [".cache/aider"]`, so provisioning
    // walks the planted `.cache` ancestor.
    env.write_project_config(
        "[[tools]]\nname = \"aider\"\ncommand = \"/bin/echo\"\ncredentials = []\npersist = [\".cache/aider\"]\n",
    );
    let (second, _sink) = launch(&mut env, "aider", &[], &[]).await;
    let message = expect_refusal(second, "a planted symlinked ancestor");
    assert!(
        message.contains("symlink"),
        "expected the refusal: {message}"
    );
    assert!(
        std::fs::read_dir(&planted).unwrap().next().is_none(),
        "provisioning followed the planted symlink"
    );
}

// ---------------------------------------------------------------------------
// #170 — duplicate Pi extension warnings are advisory
// ---------------------------------------------------------------------------

const PI_EXTENSION_WARNING: &str =
    "==> WARNING: duplicate Pi extensions in this project's persistent state";

fn seed_pi_settings(state: &Path, body: &str) {
    let agent = state.join("pi/agent");
    std::fs::create_dir_all(&agent).unwrap();
    std::fs::write(agent.join("settings.json"), body).unwrap();
}

fn seed_pi_extension(state: &Path, name: &str) {
    let extensions = state.join("pi/agent/extensions");
    std::fs::create_dir_all(&extensions).unwrap();
    std::fs::write(extensions.join(name), "// user extension\n").unwrap();
}

#[tokio::test]
async fn clean_pi_extension_state_is_quiet() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);

    let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
    let text = notices(&expect_plan(result, "a clean Pi launch"));
    assert!(!text.contains(PI_EXTENSION_WARNING), "{text}");
}

#[tokio::test]
async fn a_user_npm_pi_claude_bridge_warns_at_launch() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);
    seed_pi_settings(&state, r#"{"packages":["npm:pi-claude-bridge@0.13.3"]}"#);
    let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
    let text = notices(&expect_plan(result, "a duplicate bridge launch"));
    assert!(text.contains(PI_EXTENSION_WARNING), "{text}");
    assert!(
        text.contains("pi-claude-bridge: user-installed copy duplicates the image-owned package"),
        "{text}"
    );
    assert!(text.contains("AGENT_VM_PI_NO_BRIDGE=1"), "{text}");
}

#[tokio::test]
async fn repeated_user_extension_identities_warn_generically() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);
    seed_pi_settings(
        &state,
        r#"{"packages":[{"source":"git+https://example.invalid/pi/first.git"},"../other/first","npm:second@1.0.0","npm:second@2.0.0"]}"#,
    );

    let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
    let text = notices(&expect_plan(result, "repeated user extensions"));
    assert!(text.contains(PI_EXTENSION_WARNING), "{text}");
    assert!(
        text.contains("first: user extension identity appears 2 times"),
        "{text}"
    );
    assert!(
        text.contains("second: user extension identity appears 2 times"),
        "{text}"
    );
}

#[tokio::test]
async fn an_image_owned_extension_file_warns_at_launch() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);
    seed_pi_extension(&state, "agent-vm-codex.js");

    let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
    let text = notices(&expect_plan(result, "an image-owned extension file"));
    assert!(text.contains(PI_EXTENSION_WARNING), "{text}");
    assert!(
        text.contains(
            "agent-vm-codex: user-installed copy duplicates the image-owned extension file"
        ),
        "{text}"
    );
}

#[tokio::test]
async fn an_extension_file_can_duplicate_the_image_owned_bridge_package() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);
    seed_pi_extension(&state, "pi-claude-bridge.js");

    let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
    let text = notices(&expect_plan(result, "an image-owned bridge extension file"));
    assert!(text.contains(PI_EXTENSION_WARNING), "{text}");
    assert!(
        text.contains("pi-claude-bridge: user-installed copy duplicates the image-owned package"),
        "{text}"
    );
    assert!(text.contains("AGENT_VM_PI_NO_BRIDGE=1"), "{text}");
}

#[tokio::test]
async fn malformed_or_absent_pi_extension_state_does_not_fail_launch() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);

    let (absent, _sink) = launch(&mut env, "pi", &[], &[]).await;
    expect_plan(absent, "an absent Pi state");

    seed_pi_settings(&state, "not JSON");
    let (malformed, _sink) = launch(&mut env, "pi", &[], &[]).await;
    let text = notices(&expect_plan(malformed, "a malformed Pi settings file"));
    assert!(!text.contains(PI_EXTENSION_WARNING), "{text}");
}

// ---------------------------------------------------------------------------
// #93 — every launch reports guest-managed Pi credentials, read-only
// ---------------------------------------------------------------------------

const GUEST_PLACEHOLDER: &str = "msb-anthropic-placeholder-a-v2";

/// `V4`: one shared pre-boot hook covers every tool and both guest modes, and a
/// second invocation is neither suppressed nor cached.
///
/// The warning's position *before* the build seam is process evidence and stays
/// in `launch_boundaries::every_launch_warns_on_guest_managed_pi_credentials_output`.
#[tokio::test]
async fn every_launch_warns_on_guest_managed_pi_credentials() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let state = state_dir(&env);
    seed_pi(
        &state,
        r#"{"anthropic":{"type":"api_key","key":"guest-managed"}}"#,
        None,
    );

    for tool in DEFAULT_TOOLS {
        let text = {
            let (result, _sink) = launch(&mut env, tool, &[], &[]).await;
            let plan = expect_plan(result, tool);
            notices(&plan)
        };
        assert!(text.contains(PI_WARN_HEADER), "{tool} must warn:\n{text}");
        assert!(
            text.contains("auth.json: provider=anthropic type=api_key fields=key"),
            "{tool} must name the field:\n{text}"
        );
    }

    // Root-mode Pi is covered by the same hook.
    let root = {
        let (result, _sink) = launch(&mut env, "pi", &["--root"], &[]).await;
        notices(&expect_plan(result, "pi --root"))
    };
    assert!(
        root.contains(PI_WARN_HEADER),
        "root-mode pi must warn:\n{root}"
    );

    // A second invocation is not suppressed or cached.
    let again = {
        let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
        notices(&expect_plan(result, "pi again"))
    };
    assert!(again.contains(PI_WARN_HEADER), "{again}");
}

/// `V4` quiet controls: placeholder-only state, and a tool with no Pi relevance,
/// must produce no structural warning in either guest mode.
#[tokio::test]
async fn quiet_pi_state_produces_no_structural_warning() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);
    std::fs::create_dir_all(state.join("pi/agent")).unwrap();
    std::fs::write(
        state.join("pi/agent/auth.json"),
        format!(r#"{{"anthropic":{{"type":"api_key","key":"{GUEST_PLACEHOLDER}"}}}}"#),
    )
    .unwrap();

    for (tool, extra) in [("pi", vec![]), ("pi", vec!["--root"]), ("shell", vec![])] {
        let text = {
            let (result, _sink) = launch(&mut env, tool, &extra, &[]).await;
            notices(&expect_plan(result, &format!("{tool} {extra:?}")))
        };
        assert!(
            !text.contains(PI_WARN_HEADER),
            "{tool} {extra:?} must be quiet with placeholder-only state:\n{text}"
        );
    }
}

/// `V4`: a malformed auth file becomes one fixed potentially-sensitive line
/// (never the raw input), and a models-only credential is still reported.
#[tokio::test]
async fn malformed_and_models_only_pi_state_still_warn() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);
    seed_pi(
        &state,
        "not json at all",
        Some(r#"{"providers":{"demo":{"apiKey":"guest-managed"}}}"#),
    );

    let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
    let text = notices(&expect_plan(result, "pi"));
    assert!(text.contains(PI_WARN_HEADER), "{text}");
    assert!(
        text.contains("auth.json: potentially sensitive; unrecognized or malformed structure"),
        "{text}"
    );
    assert!(
        text.contains("models.json: provider=demo type=configuration fields=apiKey"),
        "{text}"
    );
    // The raw input is not echoed.
    assert!(!text.contains("not json at all"), "{text}");
}

/// `V4`: #96's migration runs before the scan, so a real pre-#96 `home/.pi`
/// directory is reported at its canonical location, not as legacy state.
#[tokio::test]
async fn legacy_pi_home_is_migrated_before_the_scan() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);
    // The first launch provisions the compiled `<state>/home/.pi` symlink; rewind
    // to the pre-#96 shape (a real directory a previous guest left behind).
    {
        let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
        expect_plan(result, "the provisioning launch");
    }
    std::fs::remove_file(state.join("home/.pi")).unwrap();
    let legacy = state.join("home/.pi/agent");
    std::fs::create_dir_all(&legacy).unwrap();
    std::fs::write(
        legacy.join("auth.json"),
        r#"{"anthropic":{"type":"api_key","key":"guest-managed"}}"#,
    )
    .unwrap();

    let (result, _sink) = launch(&mut env, "pi", &[], &[]).await;
    let text = notices(&expect_plan(result, "the migrated launch"));
    assert!(text.contains(PI_WARN_HEADER), "{text}");
    assert!(
        text.contains("auth.json: provider=anthropic type=api_key fields=key"),
        "canonical location expected after migration:\n{text}"
    );
    assert!(
        !text.contains("legacy pre-#96"),
        "a launch migrates, so it must not report legacy state:\n{text}"
    );
    assert!(
        !state.join("home/.pi").exists(),
        "migration left the legacy dir"
    );
    assert!(state.join("pi/agent/auth.json").exists());
}

/// `S-2`: the acceptance criterion names *both* surfaces — sentinel resolvers
/// prove doctor **and warning scans** execute nothing. This is the launch half:
/// a `!command` naming a live sentinel must never run it.
#[tokio::test]
async fn every_launch_scan_resolves_nothing() {
    use std::os::unix::fs::PermissionsExt as _;

    let mut env = TestEnv::new();
    env.clear_proxies();
    starter_user_config(&env);
    let state = state_dir(&env);

    let sentinel_dir = env.home.join("credential-sentinels");
    std::fs::create_dir_all(&sentinel_dir).unwrap();
    let marker = env.home.join(".credential-sentinel-marker");
    let sentinel = sentinel_dir.join("credential-sentinel");
    std::fs::write(
        &sentinel,
        "#!/bin/sh\nprintf 'ran\\n' >> \"$CREDENTIAL_SENTINEL_MARKER\"\nexit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&sentinel, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Prove the sentinel is live before relying on its silence: without this
    // control, a non-executable or off-PATH sentinel would make the launch
    // assertion vacuous.
    let control = std::process::Command::new(&sentinel)
        .env("CREDENTIAL_SENTINEL_MARKER", &marker)
        .status()
        .expect("sentinel should spawn");
    assert!(!control.success(), "the sentinel must exit nonzero");
    assert!(
        marker.exists(),
        "the live sentinel did not append its marker"
    );
    std::fs::remove_file(&marker).unwrap();

    seed_pi(
        &state,
        &format!(
            r#"{{"anthropic":{{"type":"api_key","key":"!{sentinel} --auth"}},
                 "envprov":{{"type":"api_key","key":"","env":{{"TOKEN":"$SECRET"}}}}}}"#,
            sentinel = sentinel.to_string_lossy(),
        ),
        Some(&format!(
            r#"{{"providers":{{"demo":{{"apiKey":"!{sentinel} --models"}}}}}}"#,
            sentinel = sentinel.to_string_lossy(),
        )),
    );

    // The scan must not resolve the sentinel even when its directory is on the
    // `PATH` the launch runs with, so the fixture prepends it.
    let path = format!(
        "{}:{}",
        sentinel_dir.to_string_lossy(),
        std::env::var("PATH").unwrap_or_default()
    );
    let path: &'static str = Box::leak(path.into_boxed_str());
    let (result, sink) = env
        .attempt_with_env(
            &["agent-vm", "shell"],
            &[
                ("PATH", path),
                ("CREDENTIAL_SENTINEL_MARKER", {
                    let leaked: &'static str =
                        Box::leak(marker.to_string_lossy().to_string().into_boxed_str());
                    leaked
                }),
            ],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "the sentinel launch");
    let text = notices(&plan);
    // The scan ran on the critical path and classified the guest files
    // field-only: the `!command` is a non-placeholder `key`, the signed-in `env`
    // map warns, and a models-only entry still reports its field.
    assert!(text.contains(PI_WARN_HEADER), "{text}");
    assert!(
        text.contains("auth.json: provider=anthropic type=api_key fields=key"),
        "{text}"
    );
    assert!(
        text.contains("auth.json: provider=envprov type=api_key fields=env"),
        "{text}"
    );
    assert!(
        text.contains("models.json: provider=demo type=configuration fields=apiKey"),
        "{text}"
    );
    assert!(
        !marker.exists(),
        "the launch's credential scan executed the sentinel"
    );
    let combined = format!("{}{}", String::from_utf8_lossy(&sink), text);
    assert!(
        !combined.contains("credential-sentinel"),
        "the sentinel path leaked:\n{combined}"
    );
    assert!(
        !combined.contains("--auth"),
        "a command leaked:\n{combined}"
    );
    assert!(
        !combined.contains("SECRET"),
        "an env name leaked:\n{combined}"
    );
}

// ---------------------------------------------------------------------------
// Hidden definitions, named mount sets and inherited tool mounts (#396/#397)
// ---------------------------------------------------------------------------

/// The state root's top-level entry names, so a refused launch cannot have
/// created a project state directory or a fork store without writing a file.
fn top_level_state(env: &TestEnv) -> Vec<std::ffi::OsString> {
    let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(&env.state)
        .map(|entries| entries.map(|entry| entry.unwrap().file_name()).collect())
        .unwrap_or_default();
    names.sort();
    names
}

/// **L6.** A hidden definition's persisted paths provision in both guest modes,
/// migrate pre-existing content rather than deleting it, and refuse to resolve
/// two sources of truth.
#[tokio::test]
async fn hidden_persisted_paths_provision_in_both_guest_modes() {
    // Non-root: the exact link target, plus the compiled furniture.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(TIER_LOCAL_USER_PI);
        env.write_project_config(TIER_LOCAL_PROJECT);
        let (result, _sink) = launch(&mut env, "helper", &[], &[]).await;
        let plan = expect_plan(result, "helper (non-root)");
        let links = home_links(&plan);
        assert_eq!(
            links.get("link:.project-pi").map(String::as_str),
            Some(format!("{STATE_GUEST}/persist/.project-pi").as_str()),
            "{links:?}"
        );
        for compiled in COMPILED_LINKS {
            assert!(
                links.contains_key(&format!("link:{compiled}")),
                "{compiled}: {links:?}"
            );
        }
    }

    // Root: the same list baked into the rootfs, with the ancestor mkdir for a
    // nested hidden path.
    {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(TIER_LOCAL_USER_PI);
        env.write_project_config(
            "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".cache/persist-pi\"]\n\
             [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
        );
        let (result, _sink) = launch(&mut env, "helper", &["--root"], &[]).await;
        let plan = expect_plan(result, "helper (root)");
        let config = sandbox_config(&plan);
        let symlinks = symlink_patches(&config);
        let mkdirs = mkdir_patches(&config);
        assert!(
            symlinks.contains(&(
                format!("{STATE_GUEST}/persist/.cache/persist-pi"),
                "/root/.cache/persist-pi".to_string()
            )),
            "{symlinks:?}"
        );
        assert!(
            mkdirs.iter().any(|path| path == "/root/.cache"),
            "{mkdirs:?}"
        );
        assert!(
            symlinks.contains(&(format!("{STATE_GUEST}/claude"), "/root/.claude".to_string())),
            "compiled furniture remains: {symlinks:?}"
        );
    }

    // Migration and the two-sources-of-truth refusal, sharing one state dir.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(TIER_LOCAL_USER_PI);
    env.write_project_config(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );
    {
        let (first, _sink) = launch(&mut env, "helper", &[], &[]).await;
        expect_plan(first, "the first launch");
    }
    let state = state_dir(&env);
    std::fs::write(state.join("home/.project-pi"), "old hidden content").unwrap();
    env.write_project_config(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".project-pi\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );
    {
        let (second, _sink) = launch(&mut env, "helper", &[], &[]).await;
        expect_plan(second, "the migrating launch");
    }
    assert_eq!(
        std::fs::read_to_string(state.join("persist/.project-pi")).unwrap(),
        "old hidden content"
    );
    assert_eq!(
        std::fs::read_link(state.join("home/.project-pi")).unwrap(),
        PathBuf::from(format!("{STATE_GUEST}/persist/.project-pi"))
    );

    // Two sources of truth are refused rather than overwritten. The link holds a
    // *guest* target, so it is replaced by real content first.
    std::fs::remove_file(state.join("home/.project-pi")).unwrap();
    std::fs::write(state.join("home/.project-pi"), "second source").unwrap();
    let (third, _sink) = launch(&mut env, "helper", &[], &[]).await;
    let message = expect_refusal(third, "two sources of truth");
    assert!(
        message.contains("holds real content and its persist target"),
        "{message}"
    );
    assert_eq!(
        std::fs::read_to_string(state.join("persist/.project-pi")).unwrap(),
        "old hidden content",
        "the existing target must not be overwritten"
    );
}

/// **L7.** The hidden path keeps the same safety checks as a declared one: a
/// guest mount overlapping it is refused before boot, and a guest-planted
/// symlinked ancestor is refused without writing outside the state dir.
#[tokio::test]
async fn hidden_persisted_paths_keep_the_mount_and_symlink_guards() {
    // A mount under the mirrored HOME overlapping the hidden path.
    for root in [false, true] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.write_user_config(TIER_LOCAL_USER_PI);
        env.write_project_config(
            "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\"code\"]\n\
             [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
        );
        let home = if root {
            PathBuf::from("/root")
        } else {
            env.home.clone()
        };
        let mount = format!(
            "{}:{}/code",
            env.project.path().to_string_lossy(),
            home.to_string_lossy()
        );
        let options: Vec<&str> = if root {
            vec!["--root", "--mount", &mount]
        } else {
            vec!["--mount", &mount]
        };
        let (result, _sink) = launch(&mut env, "helper", &options, &[]).await;
        let message = expect_refusal(result, &format!("root={root}"));
        assert!(
            message.contains("would collide with the guest mount point"),
            "root={root}: {message}"
        );
    }

    // A guest-planted symlink at an ancestor of the hidden path.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(TIER_LOCAL_USER_PI);
    env.write_project_config(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".aider.conf.yml\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );
    {
        let (first, _sink) = launch(&mut env, "helper", &[], &[]).await;
        expect_plan(first, "the first launch");
    }
    let state = state_dir(&env);
    let planted = env.project.path().join("planted");
    std::fs::create_dir_all(&planted).unwrap();
    std::fs::create_dir_all(state.join("home")).unwrap();
    std::os::unix::fs::symlink(&planted, state.join("home/.cache")).unwrap();
    env.write_project_config(
        "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".cache/persist-pi\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
    );
    let (second, _sink) = launch(&mut env, "helper", &[], &[]).await;
    let message = expect_refusal(second, "a planted symlinked ancestor");
    assert!(message.contains("symlink"), "{message}");
    assert!(
        std::fs::read_dir(&planted).unwrap().next().is_none(),
        "provisioning followed the planted symlink"
    );
}

/// The guest command line without the fixture-dependent wrapper prologue.
///
/// The rendered execution is a script whose preamble names the fixture's own
/// project path, so a cross-fixture comparison must start at the `exec -- ` that
/// names the guest program and its arguments.
fn guest_command(plan: &LaunchPlan) -> &str {
    let text = rendered(plan);
    text.find("exec -- ").map_or(text, |at| &text[at..])
}

/// One route's observables: the rendered guest command line, the sandbox's
/// serialized `(host, guest, readonly)` binds, and the provisioning snapshot.
type Facets = (
    String,
    Vec<(String, String, bool)>,
    BTreeMap<String, String>,
);

/// The three facets for one route, from a fixture with or without the named set.
async fn facets(route: &str, options: &[&str], with_sets: bool) -> Facets {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    let source = env.home.join("fm");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("marker"), "marker").unwrap();
    if with_sets {
        env.write_user_config(
            "mounts = [\"set:fm-set\"]\n[mount_sets]\nfm-set = [\"~/fm:/fm:ro\"]\nother = [\"/nonexistent-agent-vm-launch-probe:/probe:ro\"]\n",
        );
    }
    env.write_project_config(
        "[[tools]]\nname = \"proj\"\ncommand = \"/bin/echo\"\ncredentials = [\"anthropic\"]\n\
         persist = [\"code\"]\n",
    );
    let (result, sink) = match route {
        "tool" => launch(&mut env, "proj", options, &[]).await,
        "shell" => launch(&mut env, "shell", options, &[]).await,
        _ => direct_launch(&mut env, false, options, &["/bin/echo", "direct"]).await,
    };
    let plan = expect_plan(result, &format!("{route} {options:?}"));
    assert!(
        !String::from_utf8_lossy(&sink).contains("Initialized fork"),
        "{route}: no fork belongs in this fixture"
    );
    let config = sandbox_config(&plan);
    (
        guest_command(&plan).to_owned(),
        cli_binds(&config),
        super::snapshot(&plan.session().state_dir),
    )
}

/// **#397.** A named mount set is a mount-selection input on all three launch
/// routes — a project tool, the builtin `shell`, and a direct command — and it is
/// the *only* thing it changes: the resolved guest command line, the credential
/// files under the project state dir and every persisted guest-HOME link are
/// identical with the set selected as a default, selected explicitly under the
/// opt-out, and with no set at all.
#[tokio::test]
async fn named_mount_sets_join_every_launch_route_without_touching_provisioning() {
    for route in ["tool", "shell", "direct"] {
        let (baseline_command, baseline_binds, baseline_snapshot) = facets(route, &[], false).await;
        assert!(
            baseline_command.ends_with(match route {
                "tool" => "exec -- '/bin/echo'",
                "shell" => "exec -- 'bash' '-O' 'histappend'",
                _ => "exec -- '/bin/echo' 'direct'",
            }),
            "{route}: the baseline route must be the expected one: {baseline_command}"
        );
        assert!(
            !baseline_binds.iter().any(|(_, guest, _)| guest == "/fm"),
            "{route}: the control must not mount the set's source: {baseline_binds:?}"
        );
        // A named default, and the same set selected explicitly under the opt-out.
        for (label, options) in [
            ("default", Vec::new()),
            (
                "opt-out plus explicit set",
                vec!["--no-config-mounts", "--mount", "set:fm-set"],
            ),
        ] {
            let (command, binds, snapshot) = facets(route, &options, true).await;
            // The mount join itself, against the serialized bind list: the
            // selected set's leaf is bound read-only at its guest path on *every*
            // route, and the unrelated definition in the same table is not bound.
            let source = binds.iter().find(|(_, guest, _)| guest == "/fm");
            assert!(
                source.is_some_and(|(_, _, readonly)| *readonly),
                "{route} ({label}): the selected set must bind /fm read-only: {binds:?}"
            );
            assert!(
                !binds.iter().any(|(_, guest, _)| guest == "/probe"),
                "{route} ({label}): an unselected set must bind nothing: {binds:?}"
            );
            // Provisioning is a separate facet: the guest command line, the
            // credential files and every persisted HOME link are unchanged.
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

/// `#396 AC-union/AC-opt-out`: inheriting a tool's `mounts` adds exactly the bind
/// facet. Every other provisioning rule is unchanged by the mount list and by
/// the automatic opt-out.
#[tokio::test]
async fn tool_mount_inheritance_changes_binds_not_other_provisioning_rules() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    let own = env.home.join("own");
    let inherited = env.home.join("inherited");
    for dir in [&own, &inherited] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(
            dir.join("marker"),
            dir.file_name().unwrap().to_str().unwrap(),
        )
        .unwrap();
    }
    env.write_user_config(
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

    // The first launch's provisioning state is captured *before* the second one
    // starts: both share a project, so only a retained before-image can show that
    // the suppressed launch left every credential file and persisted link as it
    // found it.
    let (config, state, after_applied, suppressed_config) = {
        let (result, _sink) = launch(&mut env, "t", &[], &[]).await;
        let plan = expect_plan(result, "the applied launch");
        // The normalized config: the project-path `Mkdir` patches a mount's
        // guest ancestors add are a function of the fixture path, and the
        // golden normalizer drops them. Everything the launch *chose* remains.
        let config = super::normalized_config(&env, &plan);
        let state = plan.session().state_dir.clone();
        let after_applied = super::snapshot(&state);
        drop(plan);

        let (result, _sink) = launch(&mut env, "t", &["--no-config-mounts"], &[]).await;
        let plan = expect_plan(result, "the suppressed launch");
        assert_eq!(
            plan.session().state_dir,
            state,
            "the two launches must share the state directory the comparison is about"
        );
        let suppressed_config = super::normalized_config(&env, &plan);
        (config, state, after_applied, suppressed_config)
    };

    // Observation 1: the serialized bind list. Every automatic declaration is
    // inherited — the launched tool's own leaf and the referenced tool's — and
    // suppressing the automatic facet removes exactly those and nothing else.
    let binds_of = |config: &serde_json::Value| {
        let mut binds = cli_binds(config);
        binds.sort();
        binds
    };
    let applied_binds = binds_of(&config);
    // The bind host is tokenized by the normalizer, so the fixture's own
    // directories are `$HOME/...` — the same value on both launches.
    for guest in ["/own", "/inherited"] {
        assert!(
            applied_binds
                .iter()
                .any(|(host, path, readonly)| host == &format!("$HOME{guest}")
                    && path == guest
                    && *readonly),
            "{guest} must bind $HOME{guest} read-only: {applied_binds:?}"
        );
    }
    let without_automatic: Vec<_> = applied_binds
        .iter()
        .filter(|(_, guest, _)| guest != "/own" && guest != "/inherited")
        .cloned()
        .collect();
    assert_eq!(
        without_automatic,
        binds_of(&suppressed_config),
        "the opt-out must remove only the inherited tool mounts"
    );

    // Observation 2: the whole normalized sandbox config apart from `mounts`, and
    // the provider-produced state as the *first* launch left it.
    let strip = |mut config: serde_json::Value| {
        config["mounts"] = serde_json::json!([]);
        // Default mount ownership is derived from the bind list, so the mount
        // opt-out removes its inherited entries with the binds themselves.
        if let Some(presence) = config
            .get_mut("field_presence")
            .and_then(|presence| presence.as_object_mut())
        {
            presence.remove("default_mount_ownership");
        }
        config
    };
    assert_eq!(
        strip(config.clone()),
        strip(suppressed_config.clone()),
        "only `mounts` may differ between the applied and suppressed launches"
    );
    assert_eq!(
        super::snapshot(&state),
        after_applied,
        "the suppressed launch must leave every provisioning artifact as the applied launch left it"
    );

    // Observation 3: the inherited facets really are active in both launches, so
    // the equality above is not the equality of two empty observations.
    assert!(
        after_applied.contains_key("link:u-state"),
        "the referenced tool's persist link is inherited: {after_applied:?}"
    );
    assert!(
        super::snapshot(&state).contains_key("link:u-state"),
        "the mount opt-out must not drop the inherited persist link"
    );
    assert!(
        super::declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        "the referenced tool's provider is inherited and captured"
    );

    // Observation 4: env and granted egress fold over the same closure; both
    // declared requests are granted, and the opt-out changes neither.
    let env = super::env_pairs(&config);
    assert!(env.contains(&("T_ONLY", "t-value")), "{env:?}");
    assert!(
        env.contains(&("U_ONLY", "u-value")),
        "a referenced tool's env reaches the guest: {env:?}"
    );
    assert_eq!(
        super::domain_rules_of(&config),
        [
            ("t.example".to_owned(), vec![443]),
            ("u.example".to_owned(), vec![443]),
        ],
        "the launching tool's own request and the referenced tool's are both granted"
    );
    assert_eq!(
        super::domain_rules_of(&suppressed_config),
        [
            ("t.example".to_owned(), vec![443]),
            ("u.example".to_owned(), vec![443]),
        ],
        "the opt-out must not change the granted requests either"
    );
}

/// `#396 AC-opt-out/AC-shell`: a declared `shell` reaching same-tier tools through
/// its omitted `tools` wildcard keeps their whole provisioning set when the mount
/// facet is suppressed — and loses it when the grant is absent.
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
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(&format!("{default_tools}{}", shell("")));
        std::fs::create_dir_all(env.home.join("own")).unwrap();
        std::fs::write(env.home.join("own/marker"), "own").unwrap();
        let (result, _sink) = launch(&mut env, "shell", &options, &[]).await;
        let plan = expect_plan(result, label);
        let config = sandbox_config(&plan);
        let env_vars = super::declared_env_names(&config);
        assert_eq!(
            env_vars.contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            inherited,
            "{label}: the grant, not the mount selection, governs providers: {env_vars:?}"
        );
        assert_eq!(
            super::snapshot(&plan.session().state_dir).contains_key("link:agent-state"),
            inherited,
            "{label}: the same switch governs inherited persistence"
        );
        let binds = cli_binds(&config);
        assert_eq!(
            binds.iter().any(|(_, guest, _)| guest == "/own"),
            inherited && options.is_empty(),
            "{label}: the mount facet follows both switches: {binds:?}"
        );
    }

    // The fallback singleton: no declared shell, so the shipped one is synthesized
    // in its own scope and inherits nothing — with or without the mount opt-out.
    for options in [Vec::new(), vec!["--no-config-mounts"]] {
        let mut env = TestEnv::new();
        env.clear_proxies();
        env.seed_fake_logins();
        env.write_user_config(
            "[[tools]]\nname = \"agent\"\ncommand = \"/bin/echo\"\ntools = []\n\
             credentials = [\"anthropic\"]\npersist = [\"agent-state\"]\n\
             mounts = [\"~/own:/own:ro\"]\n",
        );
        std::fs::create_dir_all(env.home.join("own")).unwrap();
        std::fs::write(env.home.join("own/marker"), "own").unwrap();
        let (result, _sink) = launch(&mut env, "shell", &options, &[]).await;
        let plan = expect_plan(result, &format!("{options:?}"));
        let config = sandbox_config(&plan);
        assert!(
            !super::declared_env_names(&config).contains(&"MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            "{options:?}: the fallback provisions nothing"
        );
        assert!(
            !super::snapshot(&plan.session().state_dir).contains_key("link:agent-state"),
            "{options:?}: the fallback inherits no persisted path"
        );
        assert!(
            !cli_binds(&config)
                .iter()
                .any(|(_, guest, _)| guest == "/own"),
            "{options:?}: the fallback inherits no mount"
        );
    }
}

/// `#396 AC-guards`: a selected topology error — a closure mount colliding with an
/// inherited declared `persist` link — is decided before the common launch
/// effects, even with an otherwise valid fork in the same closure.
#[tokio::test]
async fn tool_mount_invalid_topology_precedes_common_launch_effects() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    std::fs::create_dir_all(env.home.join("live")).unwrap();
    std::fs::create_dir_all(env.home.join("fork-src")).unwrap();
    std::fs::write(env.home.join("fork-src/marker"), "seed").unwrap();
    let shadow = format!("{}/x-state", env.home.to_string_lossy());
    env.write_user_config(&format!(
        "[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ntools = [\"u\"]\n\
         mounts = [\"~/fork-src:/f:fork\", \"~/live:{shadow}:ro\"]\n\
         [[tools]]\nname = \"u\"\ncommand = \"/bin/echo\"\ntools = []\npersist = [\"x-state\"]\n"
    ));
    // Everything the launch could have written, before it is even started.
    let files_before = state_regular_files(&env.state);
    let names_before = top_level_state(&env);
    let (result, sink) = launch(&mut env, "t", &[], &[]).await;
    let message = expect_refusal(result, "the inherited persist collision");
    assert!(
        message.contains("would collide with the guest mount point"),
        "the inherited persist collision must be named: {message}"
    );
    assert!(
        !String::from_utf8_lossy(&sink).contains("Initialized fork"),
        "the valid fork in the same closure must not be published"
    );
    assert_eq!(state_regular_files(&env.state), files_before);
    assert_eq!(top_level_state(&env), names_before);
}

/// `#738 B2.3`, the P2 half: both flags answer through the load's one scope, so a
/// qualified reference names its holder, a bare one resolves against the only
/// holder P2 has, and neither ever falls back to another file's same-named set.
#[tokio::test]
async fn cli_set_references_follow_the_project_scope() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    // The recorded mount notice and bind host are canonical.
    let shared = env.home.canonicalize().unwrap().join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    env.write_user_config(&format!(
        "[mount_sets]\nagent = [\"{0}:/agent:ro\"]\nother = [\"{0}:/other:ro\"]\n\
         [egress_sets]\ncorp = [\"corp.example.com\"]\nelsewhere = [\"elsewhere.example.com\"]\n",
        shared.to_string_lossy()
    ));

    // The bare and the qualified spelling both select the user's leaves, and the
    // header attributes the selection to the file that declared them.
    for selection in ["set:agent", "set:home:agent"] {
        let text = {
            let (result, _sink) = launch(&mut env, "shell", &["--mount", selection], &[]).await;
            notices(&expect_plan(result, selection))
        };
        assert!(
            text.contains(&format!(
                "==> Mounting {} -> /agent (read-only)",
                shared.to_string_lossy()
            )),
            "{selection}: {text}"
        );
    }
    for selection in ["set:corp", "set:home:corp"] {
        let (result, _sink) = launch(&mut env, "shell", &["--allow-egress", selection], &[]).await;
        let plan = expect_plan(result, selection);
        assert_eq!(
            super::domain_rules_of(&sandbox_config(&plan)),
            [("corp.example.com".to_owned(), vec![443])],
            "{selection}"
        );
    }

    // A declared alias whose named set is not the one it declares gets
    // `UnknownInSource` with **no fallback** to the set another file declares.
    let (result, _sink) = launch(&mut env, "shell", &["--mount", "set:home:missing"], &[]).await;
    let message = expect_refusal(result, "a named miss");
    assert!(
        message.contains("declares no mount set \"missing\""),
        "no fallback to another file's set: {message}"
    );

    // An undeclared alias is refused on both flags, and the egress sentence stays
    // value-free.
    const SENTINEL: &str = "sk-live-scope";
    for (flag, entry) in [
        ("--mount", format!("set:ghost:{SENTINEL}")),
        ("--allow-egress", format!("set:ghost:{SENTINEL}")),
    ] {
        let (result, _sink) = launch(&mut env, "shell", &[flag, &entry], &[]).await;
        let message = expect_refusal(result, flag);
        assert!(
            message.contains("is not a source this project declares")
                || message.contains("source alias is not one this project declares"),
            "{flag}: {message}"
        );
        if flag == "--allow-egress" {
            assert!(
                !message.contains(SENTINEL),
                "egress stays value-free: {message}"
            );
        }
    }
}

/// `#738 P3` (G5, G17): the two-holder launch notice, with the real bytes the
/// renderer produced. `home` and `repo` each declare `corp` and the project
/// declares its own, so a source prints `ALIAS:NAME` and the project prints the
/// bare `NAME`, each keeping its own destination and ports.
#[tokio::test]
async fn a_two_holder_launch_notice_is_pinned() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    env.write_user_config("[egress_sets]\ncorp = [\"tcp://git.home.example:443\"]\n");
    let repo = env.home.join("repo-corp.toml");
    std::fs::write(
        &repo,
        "[egress_sets]\ncorp = [\"tcp://git.repo.example:8443\"]\n",
    )
    .unwrap();
    env.write_project_config(&format!(
        "use_egress = [\"home:corp\"]\n\
         [[sources]]\nname = \"home\"\npath = {:?}\ntrust = true\nallow = true\n\
         [[sources]]\nname = \"repo\"\npath = {:?}\ntrust = true\nallow = true\n\
         [egress_sets]\ncorp = [\"tcp://git.project.example:9443\"]\n\
         [network]\nallow_egress = [\"set:corp\", \"set:home:corp\"]\n",
        env.user_config().to_string_lossy().to_string(),
        repo.to_string_lossy().to_string()
    ));
    let (result, _sink) =
        launch(&mut env, "shell", &["--allow-egress", "set:repo:corp"], &[]).await;
    let plan = expect_plan(result, "the three holders");
    // Recorded from the renderer, not predicted: the collapsed labels and the
    // port grouping are the real output's.
    let lines: Vec<&str> = plan
        .notices()
        .iter()
        .map(String::as_str)
        .filter(|line| line.starts_with("==> Egress policy: allowing TLS to "))
        .collect();
    assert_eq!(
        lines,
        [
            "==> Egress policy: allowing TLS to corp (1) on ports 9443",
            "==> Egress policy: allowing TLS to home:corp (1) on ports 443",
            "==> Egress policy: allowing TLS to repo:corp (1) on ports 8443 (--allow-egress)",
        ]
    );
}

/// A declared alias whose file does not exist is named with its path, not as an
/// unknown source and not as an unknown set; the bare spelling reports the
/// missing namespace instead.
#[tokio::test]
async fn a_declared_but_absent_default_user_config_is_named() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    let user_config = env.user_config();
    // No `write_user_config`: the path the project declares is absent.
    env.write_project_config(&format!(
        "[[sources]]\nname = \"home\"\npath = {:?}\ntrust = true\nallow = true\n",
        user_config.to_string_lossy().to_string()
    ));
    let (result, _sink) = launch(&mut env, "shell", &["--mount", "set:home:agent"], &[]).await;
    let message = expect_refusal(result, "an absent declared file");
    assert!(
        message.contains("does not exist")
            && message.contains(&user_config.to_string_lossy().to_string()),
        "the refusal must name the missing file: {message}"
    );
    // The bare spelling reports the missing namespace instead.
    let (result, _sink) = launch(&mut env, "shell", &["--mount", "set:agent"], &[]).await;
    let message = expect_refusal(result, "a bare set with no file");
    assert!(
        message.contains("no file this project reads declares mount set \"agent\""),
        "{message}"
    );
}

/// An undeclared alias is refused for *both* flags; the mount sentence quotes the
/// reference it refused and the egress sentence stays value-free.
#[tokio::test]
async fn an_undeclared_alias_is_refused_naming_the_declared_ones() {
    const SENTINEL: &str = "sk-live-sentinel";
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.write_user_config(&format!(
        "[mount_sets]\n{SENTINEL} = [\"/nonexistent:/g:ro\"]\n\
         [egress_sets]\n{SENTINEL} = [\"sentinel.example.com\"]\n"
    ));
    let (result, _sink) = launch(
        &mut env,
        "shell",
        &["--mount", &format!("set:ghost:{SENTINEL}")],
        &[],
    )
    .await;
    let message = expect_refusal(result, "an undeclared mount alias");
    assert!(
        message.contains("\"ghost\" is not a source this project declares")
            && message.contains("it declares home"),
        "{message}"
    );
    assert!(
        message.contains(&format!("\"set:ghost:{SENTINEL}\"")),
        "a mount refusal quotes the reference it refused: {message}"
    );

    let (result, _sink) = launch(
        &mut env,
        "shell",
        &["--allow-egress", &format!("set:ghost:{SENTINEL}")],
        &[],
    )
    .await;
    let message = expect_refusal(result, "an undeclared egress alias");
    assert!(
        message.contains("source alias is not one this project declares"),
        "{message}"
    );
    assert!(
        !message.contains(SENTINEL),
        "the egress refusal is value-free: {message}"
    );
}

/// `G9`: two colons after `set:` are alias plus name, always. With a renamed
/// default user whose alias is `agent` and which declares `ro`, `set:agent:ro` is
/// a lookup — not a modifier — and three colons are malformed at both flags.
#[tokio::test]
async fn set_spellings_with_two_colons_are_qualified() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    let shared = env.home.join("ro");
    std::fs::create_dir_all(&shared).unwrap();
    env.write_user_config(&format!(
        "[mount_sets]\nro = [\"{}:/ro:ro\"]\n[egress_sets]\nro = [\"ro.example.com\"]\n",
        shared.to_string_lossy()
    ));
    let user_config = env.user_config();
    env.write_project_config(&format!(
        "[[sources]]\nname = \"agent\"\npath = {:?}\ntrust = true\nallow = true\n",
        user_config.to_string_lossy().to_string()
    ));
    let (result, _sink) = launch(
        &mut env,
        "shell",
        &["--mount", "set:agent:ro", "--allow-egress", "set:agent:ro"],
        &[],
    )
    .await;
    let plan = expect_plan(result, "set:agent:ro");
    let config = sandbox_config(&plan);
    assert!(
        cli_binds(&config).iter().any(|(host, guest, readonly)| {
            std::path::Path::new(host) == shared.canonicalize().unwrap()
                && guest == "/ro"
                && *readonly
        }),
        "set:agent:ro must resolve the set ro: {config}"
    );
    assert_eq!(
        super::domain_rules_of(&config),
        [("ro.example.com".to_owned(), vec![443])],
        "the egress twin resolves the same way"
    );
    // Three colons are malformed, on both flags, with no lookup at all.
    for (flag, entry) in [
        ("--mount", "set:agent:ro:fork"),
        ("--allow-egress", "set:agent:ro:fork"),
    ] {
        let (result, _sink) = launch(&mut env, "shell", &[flag, entry], &[]).await;
        let message = expect_refusal(result, entry);
        assert!(
            message.contains("set:NAME or set:ALIAS:NAME"),
            "{entry}: {message}"
        );
    }
}
