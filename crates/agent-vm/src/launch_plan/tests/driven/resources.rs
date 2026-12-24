//! Resource ceilings: what the plan hands the builder, and where an impossible
//! ceiling is refused.
//!
//! The ceiling is parsed while the argv is validated, before any launch state
//! exists, so a refused ceiling is an `Err` from the parse step and never a
//! `LaunchPlan`. Everything a usable ceiling decides — the boot commitment, the
//! maximum and the range the notice names — is read from the plan.

use super::*;

/// The `resources` block of a plan's sandbox config.
fn resources_of(plan: &LaunchPlan) -> serde_json::Value {
    sandbox_config(plan)["resources"].clone()
}

/// `{cpus, memory_mib, max_cpus, max_memory_mib}` as the plan states them.
fn expected_resources(
    cpus: u64,
    memory_mib: u64,
    max_cpus: u64,
    max_memory_mib: u64,
) -> serde_json::Value {
    serde_json::json!({
        "cpus": cpus,
        "memory_mib": memory_mib,
        "max_cpus": max_cpus,
        "max_memory_mib": max_memory_mib,
    })
}

/// #531: the writable root disk defaults to the capacity the constant names,
/// `--root-disk` reaches the builder in MiB, its environment binding does too,
/// and the flag outranks the environment.
#[tokio::test]
async fn the_root_disk_reaches_the_builder_and_cli_beats_env() {
    // One direct launch per row: the same route the old test used, stopping at
    // the plan instead of at a failed runtime.
    async fn root_disk_mib(
        env: &mut TestEnv,
        options: &[&'static str],
        envs: &[(&'static str, &'static str)],
    ) -> u64 {
        let mut argv = vec!["agent-vm", "--no-git"];
        argv.extend_from_slice(options);
        argv.extend_from_slice(&["--", "claude"]);
        let (result, _sink) = env
            .attempt_with_env(&argv, envs, stub_image(), &mut BTreeMap::new())
            .await;
        let plan = expect_plan(result, &format!("{options:?} {envs:?}"));
        sandbox_config(&plan)["image"]["Oci"]["root_disk"]["size_mib"]
            .as_u64()
            .expect("the root disk is a MiB size")
    }

    let mut env = TestEnv::new();
    env.clear_proxies();
    assert_eq!(
        root_disk_mib(&mut env, &[], &[]).await,
        16 * 1024,
        "the default is the writable-upper capacity"
    );
    assert_eq!(
        root_disk_mib(&mut env, &[], &[("AGENT_VM_ROOT_DISK_GIB", "4")]).await,
        4 * 1024,
        "the environment binding is the same as the flag"
    );
    assert_eq!(
        root_disk_mib(
            &mut env,
            &["--root-disk", "3"],
            &[("AGENT_VM_ROOT_DISK_GIB", "0")]
        )
        .await,
        3 * 1024,
        "--root-disk outranks AGENT_VM_ROOT_DISK_GIB"
    );
}

/// #645 AC9: a nondefault ceiling reaches the builder, and the CLI beats the
/// environment on both options.
#[tokio::test]
async fn a_nondefault_ceiling_reaches_the_builder_and_cli_beats_env() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    // Both environment bindings are invalid; the flags must win before either is
    // read, so their presence is what makes "CLI beats env" a real claim.
    let (result, _sink) = env
        .attempt_with_env(
            &[
                "agent-vm", "--memory", "16", "--cpus", "4", "--no-git", "--", "claude", "--x",
            ],
            &[("AGENT_VM_CPUS", "0"), ("AGENT_VM_MEMORY_GIB", "0")],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a nondefault ceiling");
    assert_eq!(
        resources_of(&plan),
        expected_resources(1, 4096, 4, 16 * 1024),
        "the boot commitment stays 1 vCPU / 4096 MiB and the flags set the ceiling"
    );
    assert_eq!(
        sandbox_config(&plan)["runtime"]["metrics_sample_interval_ms"],
        serde_json::json!(200)
    );
    // The stub's boot image is a launch build (`--dockerfile Dockerfile`), so
    // the notice's source clause differs from the old `--image` launch; the
    // resource-owned parenthetical is pinned whole.
    assert!(
        notice_text(&plan).contains("(4096..=16384 MiB, 1..=4 vCPU)"),
        "the boot notice names the configured range: {}",
        notice_text(&plan)
    );
}

/// #645: a ceiling that equals the boot commitment on the CPU axis prints one
/// number, and the booted shape is still one vCPU.
#[tokio::test]
async fn a_single_vcpu_ceiling_boots_one_vcpu_and_collapses_its_axis() {
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(
            &[
                "agent-vm", "--memory", "4", "--cpus", "1", "--no-git", "claude",
            ],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "a single-vCPU ceiling");
    assert_eq!(
        resources_of(&plan),
        expected_resources(1, 2048, 1, 4 * 1024),
        "the ceiling collapses onto the single boot vCPU"
    );
    assert!(
        notice_text(&plan).contains("(2048..=4096 MiB, 1 vCPU)"),
        "a collapsed axis prints one number: {}",
        notice_text(&plan)
    );
}

/// #645: a resource ceiling that cannot boot is refused *while parsing*, so no
/// launch state, fork, captured credential or approval is ever created — the
/// counterpart of a launch-time refusal that does reach the runtime probe.
///
/// The six shapes are the three values on each of the two bindings (the flag and
/// the environment); a fixed ceiling and an overflow are different refusals, so
/// they keep separate rows.
#[tokio::test]
async fn a_refused_resource_ceiling_is_refused_before_the_runtime_prologue() {
    // (argv options, environment, exact fixed refusal text)
    type Case = (
        &'static [&'static str],
        &'static [(&'static str, &'static str)],
        &'static str,
    );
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

    // The fork source is present in every row, so "no fork was published" is an
    // observation about this launch rather than about a missing fixture.
    let source = fork_source();
    let mount = format!("{}:/forked:fork", source.path().to_string_lossy());

    for (options, environment, message) in cases {
        // A tool and `shell` both carry the ceiling into `prepare`; each is a
        // separate route in the original status matrix.
        for tool in ["claude", "shell"] {
            let mut env = TestEnv::new();
            env.clear_proxies();
            starter_user_config(&env);
            let mut argv = vec!["agent-vm"];
            argv.extend_from_slice(options);
            argv.extend_from_slice(&["--mount", &mount, tool]);
            let (result, sink) = env
                .attempt_with_env(&argv, environment, stub_image(), &mut BTreeMap::new())
                .await;
            let route = format!("{tool} {options:?} {environment:?}");
            let refusal = expect_refusal(result, &route);
            assert!(
                refusal.contains(message),
                "{route}: expected {message:?} in {refusal}"
            );
            assert!(
                sink.is_empty(),
                "{route}: a refused ceiling records no notice"
            );
            assert_no_launch_state(&env, &route);
        }
        // Both direct spellings.
        for separator in ["--", "run"] {
            let mut env = TestEnv::new();
            env.clear_proxies();
            let mut argv = vec!["agent-vm"];
            argv.extend_from_slice(options);
            argv.extend_from_slice(&["--mount", &mount, separator, "claude"]);
            let (result, sink) = env
                .attempt_with_env(&argv, environment, stub_image(), &mut BTreeMap::new())
                .await;
            let route = format!("{separator} {options:?} {environment:?}");
            let refusal = expect_refusal(result, &route);
            assert!(
                refusal.contains(message),
                "{route}: expected {message:?} in {refusal}"
            );
            assert!(
                sink.is_empty(),
                "{route}: a refused ceiling records no notice"
            );
            assert_no_launch_state(&env, &route);
        }
    }

    // Non-vacuity control: the same route and mount with a valid ceiling
    // prepares, and the state the refusals must avoid exists.
    let mut env = TestEnv::new();
    env.clear_proxies();
    env.seed_fake_logins();
    starter_user_config(&env);
    let (result, _sink) = env
        .attempt(
            &["agent-vm", "--memory", "1", "--mount", &mount, "claude"],
            stub_image(),
            &mut BTreeMap::new(),
        )
        .await;
    let plan = expect_plan(result, "the valid-ceiling control");
    assert!(
        dir_contains(&plan.session().mount_store_dir(), "sentinel", "seed"),
        "the control must publish the fork"
    );
    assert!(
        plan.session().guest_home_dir().exists(),
        "and provision the guest home"
    );
}

/// Nothing a refused ceiling could have created exists: no project state, fork
/// store, captured credentials, MSB state or image approval.
fn assert_no_launch_state(env: &TestEnv, route: &str) {
    let state = crate::session::ProjectSession::for_project(&env.project)
        .expect("the fixture project has a session")
        .state_dir;
    // `TestEnv::new` seeds the host identity under `$XDG_STATE_HOME`, so the
    // launch's own directory is the project-hash path inside it.
    assert!(
        !state.exists(),
        "{route}: a refused launch must not create {}",
        state.to_string_lossy()
    );
    let hash = state.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        !state.with_file_name(format!("{hash}.mounts")).exists(),
        "{route}: a refused launch must not create the fork store"
    );
    assert!(
        !crate::secrets::host_secret_dir_path(&state).exists(),
        "{route}: a refused launch must not capture credentials"
    );
    assert!(
        !crate::msb_install::msb_home_dir()
            .expect("the fixture has an MSB home")
            .exists(),
        "{route}: a refused launch must not initialize MSB launch state"
    );
    assert!(
        !env.home.join(".config/agent-vm/image-pins.json").exists(),
        "{route}: a refused launch must not record an approval"
    );
}
