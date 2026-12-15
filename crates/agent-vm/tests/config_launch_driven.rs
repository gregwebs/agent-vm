//! Smoke roots for the real `agent-vm` binary.
//!
//! The launch-plan assertions migrated in-process to
//! `launch_plan::tests::driven`; the independent process contracts live in
//! `tests/launch_boundaries.rs`. What remains here is the small binary-level
//! smoke suite: a broken-config `--help`, clap's `--root-disk` range refusal,
//! and the direct-route exit mapping plus its `AGENT_VM_DEBUG_CONFIG=1` format.

use std::process::Output;

mod support;

#[path = "support/launch_cli.rs"]
mod launch_cli;
use launch_cli::*;

#[path = "support/launch_oracles.rs"]
mod launch_oracles;
use launch_oracles::*;

#[path = "support/fake_msb.rs"]
mod fake_msb;
#[path = "support/image_archive.rs"]
mod image_archive;

#[test]
fn top_level_help_with_a_broken_config_exits_zero_on_stdout() {
    let harness = Harness::new();
    harness.write_project(BROKEN);

    let out = harness.base_command().arg("--help").output().unwrap();
    assert!(
        out.status.success(),
        "--help must exit 0; stderr: {}",
        stderr_of(&out)
    );
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("setup") && stdout.contains("doctor"),
        "the built-ins must still be listed: {stdout}"
    );
    assert!(
        stdout.contains("could not be read") && stdout.contains("agent-vm doctor"),
        "the help must note the broken config and point at doctor: {stdout}"
    );
    assert!(
        !stderr_of(&out).contains("could not be read"),
        "help must not be on stderr: {}",
        stderr_of(&out)
    );
}

#[test]
fn a_refused_root_disk_is_a_usage_error_before_the_runtime_prologue() {
    for raw in ["0", "4194304"] {
        let options = ["--root-disk", raw];
        let mut routes: Vec<(Harness, Output)> = Vec::new();
        // The catalog tool route renders clap's message and exits 2 itself.
        let tool = Harness::cold_starter();
        let out = tool.launch("claude", &options);
        routes.push((tool, out));
        // Both direct spellings answer the same usage error (#398).
        for form in DIRECT_FORMS {
            let direct = Harness::new();
            let out = direct.direct(DirectInvocation {
                form,
                options: &options,
                vector: &["claude"],
                envs: &[],
            });
            routes.push((direct, out));
        }
        for (harness, out) in routes {
            let stderr = stderr_of(&out);
            assert_eq!(out.status.code(), Some(2), "{raw}: {stderr}");
            assert!(stderr.contains("--root-disk <GIB>"), "{raw}: {stderr}");
            assert!(stderr.contains("is not in 1..=4194303"), "{raw}: {stderr}");
            assert!(
                !stderr.lines().any(|line| line.starts_with("==> ")),
                "{raw}: a refused launch prints no notice: {stderr}"
            );
            assert_eq!(
                harness.msb_log(),
                "",
                "{raw}: the refusal must precede the MSB identity probe"
            );
            let hash = project_hash(&harness.project_root);
            for absent in [
                hash.clone(),
                format!("{hash}.mounts"),
                "msb-home".to_string(),
            ] {
                assert!(
                    !harness.state_root.join(&absent).exists(),
                    "{raw}: a refused launch must not create {absent}"
                );
            }
        }
    }
}

/// The failed runtime is a direct launcher failure for the direct route and
/// keeps anyhow's status 1 for a catalog tool, in the same harness.
#[test]
fn only_the_direct_route_maps_a_failed_runtime_to_125() {
    fn assert_debug_dump(out: &Output, expected_guest_command: Option<&str>) {
        let stderr = stderr_of(out);
        let stdout = stdout_of(out);
        assert!(
            !stdout.contains(CONFIG_MARKER),
            "config marker must not be on stdout: {stdout}"
        );
        assert!(
            !stdout.contains(GUEST_CMD_MARKER),
            "guest-command marker must not be on stdout: {stdout}"
        );
        let config_positions: Vec<usize> = stderr
            .match_indices(CONFIG_MARKER)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            config_positions.len(),
            1,
            "expected exactly one config marker in stderr:\n{stderr}"
        );
        let after = &stderr[config_positions[0] + CONFIG_MARKER.len()..];
        let mut stream = serde_json::Deserializer::from_str(after).into_iter::<serde_json::Value>();
        let config = stream
            .next()
            .unwrap_or_else(|| panic!("no JSON after the marker:\n{stderr}"))
            .unwrap_or_else(|error| panic!("debug JSON parse failed: {error}\nstderr:\n{stderr}"));
        let offset = stream.byte_offset();
        assert!(
            config.is_object(),
            "the debug record must be a JSON object:\n{stderr}"
        );
        assert!(
            after[..offset].contains('\n'),
            "the debug record must be multiline:\n{stderr}"
        );
        assert_eq!(
            after.as_bytes().get(offset),
            Some(&b'\n'),
            "the complete object must end at a newline:\n{stderr}"
        );
        let guest_positions: Vec<usize> = stderr
            .match_indices(GUEST_CMD_MARKER)
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            guest_positions.len(),
            1,
            "expected exactly one guest-command marker in stderr:\n{stderr}"
        );
        assert!(
            guest_positions[0] > config_positions[0],
            "the guest-command marker must follow the config:\n{stderr}"
        );
        if let Some(expected) = expected_guest_command {
            let line = &stderr[guest_positions[0] + GUEST_CMD_MARKER.len()..];
            assert_eq!(
                line.lines().next().unwrap_or_default(),
                expected,
                "guest command line:\n{stderr}"
            );
        }
    }

    let harness = Harness::starter();
    let direct = harness.direct(DirectInvocation {
        form: Form::Separator,
        options: &["--image", BOGUS_IMAGE, "--no-git"],
        vector: &["probe"],
        envs: &[],
    });
    assert_eq!(direct.status.code(), Some(125), "{}", stderr_of(&direct));
    assert_debug_dump(&direct, Some("probe"));

    let tool = harness.launch_argv("claude", &["--image", BOGUS_IMAGE, "--no-git"], &[]);
    assert_eq!(tool.status.code(), Some(1), "{}", stderr_of(&tool));
    assert_debug_dump(&tool, None);

    // The same direct refusal without the opt-in carries neither debug marker.
    let mut cmd = harness.base_command();
    cmd.env_remove("AGENT_VM_DEBUG_CONFIG");
    cmd.args(["--image", BOGUS_IMAGE, "--no-git", "--", "probe"]);
    let no_debug = support::run_with_timeout(cmd, std::time::Duration::from_secs(20));
    assert_eq!(
        no_debug.status.code(),
        Some(125),
        "{}",
        stderr_of(&no_debug)
    );
    let stderr = stderr_of(&no_debug);
    let stdout = stdout_of(&no_debug);
    assert!(
        !stderr.contains(CONFIG_MARKER) && !stderr.contains(GUEST_CMD_MARKER),
        "debug markers without the opt-in:\n{stderr}"
    );
    assert!(
        !stdout.contains(CONFIG_MARKER) && !stdout.contains(GUEST_CMD_MARKER),
        "debug markers on stdout without the opt-in:\n{stdout}"
    );
}
