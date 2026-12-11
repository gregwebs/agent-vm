//! Boot-free `FakeMsb` CLI smoke suite for `agent-vm`.
//!
//! Pre-boot launch planning, egress, mount, credential, and tier-closure logic
//! is tested in-process in `src/launch_plan_tests/`. Subprocess boot-image
//! selection, publication barrier, and SecretSpec round-trip suites live in
//! `tests/boot_image_selection.rs`, `tests/image_publication_barrier.rs`, and
//! `tests/secretspec_launch.rs`. This binary retains the 22 binary-level CLI
//! dispatch/PTY/stdin/reexec/probe/keychain tests plus 3 focused `FakeMsb` CLI
//! smoke tests.

#![allow(dead_code)]

#[path = "support/launch_harness.rs"]
mod launch_harness;
mod support;

use launch_harness::{
    BOGUS_IMAGE, CLI_REF, CONFIG_MARKER, DIRECT_FORMS, DirectInvocation, Form, GUEST_CMD_MARKER,
    Harness, debug_config_json, debug_guest_command, default_ref, env_pairs, rendered_output,
    state_dir, stderr_of, stdout_of, write, write_credentials,
};
use std::{
    path::PathBuf,
    process::{Output, Stdio},
    time::Duration,
};
use support::canary::assert_no_canary_files;
use support::run_with_timeout;

const BROKEN: &str = "this is not = = toml\n";
const ONE_YAML_TOOL: &str =
    "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\"]\n";
const PROBE_TOOL: &str = "[[tools]]\nname = \"probe\"\ncommand = \"/bin/echo\"\n";
const REDACTED_DEFAULT_MARKER: &str = "<redacted default boot image>";
const ENV_UNSET_REASON: &str = "the host environment variable `MY_SERVICE_KEY` selected by `my-service` (`source: env`) was unset or empty when agent-vm started; export it before launching";

fn env_yaml(required: bool, sentinel: bool) -> String {
    format!(
        "credentials:\n  - service: my-service\n    source: env\n    required: {required}\n    apiKey:\n      name: MY_SERVICE_KEY\n      sentinelEnv: {sentinel}\n      inject: [{{domain: api.my-service.example, scheme: bearer}}]\n"
    )
}

fn env_harness(required: bool, sentinel: bool) -> Harness {
    let h = if sentinel {
        Harness::warm()
    } else {
        Harness::new()
    };
    h.write_user(ONE_YAML_TOOL);
    write_credentials(&h.home_root, &env_yaml(required, sentinel));
    h
}

// ---------------------------------------------------------------------------
// 3 focused FakeMsb CLI smoke tests (Issue #860)
// ---------------------------------------------------------------------------

#[test]
fn cli_smoke_emits_debug_config_json_and_guest_command() {
    let h = Harness::starter();
    let out = h.launch("claude", &[]);
    let stderr = stderr_of(&out);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains(CONFIG_MARKER), "{stderr}");
    assert!(stderr.contains(GUEST_CMD_MARKER), "{stderr}");
    let config = debug_config_json(&stderr);
    assert_eq!(
        config["image"]["Oci"]["reference"].as_str(),
        Some(launch_harness::fixture_sdk_reference(BOGUS_IMAGE).as_str())
    );
    assert!(config["network"].is_object(), "{config}");
    assert!(config["env"].is_array(), "{config}");
    assert_eq!(
        debug_guest_command(&stderr),
        "claude --dangerously-skip-permissions"
    );
    assert!(
        h.saw_capability_probe(),
        "expected FakeMsb capability probe, got: {}",
        h.msb_log()
    );

    let direct = Harness::warm();
    let direct_out = direct.direct(launch_harness::DirectInvocation {
        form: launch_harness::Form::Run,
        options: &["--image", BOGUS_IMAGE],
        vector: &["/bin/echo", "hi"],
        envs: &[],
    });
    let direct_stderr = stderr_of(&direct_out);
    assert!(!direct_out.status.success(), "{direct_stderr}");
    assert!(direct_stderr.contains(CONFIG_MARKER), "{direct_stderr}");
    assert_eq!(debug_guest_command(&direct_stderr), "/bin/echo hi");
}

#[test]
fn cli_smoke_redacts_default_tier_image_in_debug_config() {
    let h = Harness::warm();
    h.write_project(PROBE_TOOL);
    let out = h.launch_argv(
        "probe",
        &[],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("==> Boot image: the default boot image"),
        "{stderr}"
    );
    let config = debug_config_json(&stderr);
    assert_eq!(
        config["image"]["Oci"]["reference"].as_str(),
        Some(REDACTED_DEFAULT_MARKER)
    );
    assert!(
        !stderr.contains(default_ref()),
        "default-tier reference leaked to stderr: {stderr}"
    );
}

#[test]
fn cli_smoke_refuses_invalid_resource_and_root_disk_before_runtime_prologue() {
    for (args, expected_code) in [(&["--memory", "0"][..], 1), (&["--root-disk", "0"][..], 2)] {
        let h = Harness::new();
        let out = h.launch_argv("shell", args, &[]);
        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(expected_code), "{args:?}: {stderr}");
        assert!(!stderr.contains(CONFIG_MARKER), "{args:?}: {stderr}");
        assert!(
            h.msb_log().is_empty(),
            "{args:?} invoked runtime prologue: {}",
            h.msb_log()
        );
        assert!(
            !h.state_root.join("msb-home").exists(),
            "{args:?} must not create msb-home"
        );
    }
}

// ---------------------------------------------------------------------------
// 22 retained binary-level CLI smoke tests
// ---------------------------------------------------------------------------

#[test]
fn a_credential_bearing_launch_runs_the_capability_probe() {
    // A *genuinely* credential-bearing create (a durable `header_credentials`
    // entry) must make the SDK run `<msb> __launch-protocol`. The subprocess has no
    // fake OS keychain, so the credential is made ready through the debug-only
    // `AGENT_VM_TEST_CREDENTIAL` seam. Two independent positive controls: the
    // fake msb logged the probe, and the launch's outcome is the bogus-image
    // failure rather than the capability refusal. Replacing the fake's
    // capability answer with anything invalid flips the outcome and fails this
    // test (agent-vm #161 review, M4).
    let harness = Harness::warm();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      sentinelEnv: true\n      inject:\n        - domain: api.my-service.example\n          header: x-api-key\n          format: \"%s\"\n",
    );
    let out = harness.launch_with_env(
        "t",
        &[],
        &[("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-test-probe-value")],
    );
    let rendered = format!("{}{}", stderr_of(&out), stdout_of(&out));
    assert!(
        harness.saw_capability_probe(),
        "a credential-bearing create never probed the runtime: {rendered}\nmsb log:\n{}",
        harness.msb_log()
    );
    assert!(
        !rendered.contains("does not support origin-scoped header credentials"),
        "the fake msb failed the capability probe: {rendered}"
    );
}

/// **M1 (#762).** The production re-exec seam, proved without booting a VM:
/// started with `HERDR_ENV=1` and **no** `HERDR_AGENT`, a hinted `pi` launch
/// replaces itself exactly once, publishing the label into the exec image herdr
/// reads, and the second image reaches the pre-boot dump as the same process.
///
/// Nothing in this harness pre-sets the label, so the `HERDR_AGENT=pi` the fake
/// runtime records can only come from `main`/`try_exec_with_pane_hint`. The
/// environment the runtime inherits would not prove an exec on its own — a
/// `setenv` in place of the re-exec reaches host children too — so the decisive
/// row reads the runtime's parent's **exec-time** environment, through
/// `/proc/<ppid>/environ` on Linux and `ps -E` on macOS. Exactly one
/// `CONFIG_MARKER` shows the second image proceeded instead of execing again;
/// a re-exec loop never reaches it and fails boundedly on the harness timeout.
/// The sandbox name's `-<pid>` suffix is `Session::for_project`'s spelling of
/// `std::process::id()`, so the dump carries the spawned PID.
#[test]
fn a_hinted_launch_reexecs_once_with_the_label_and_keeps_its_pid() {
    let harness = Harness::starter();
    let (out, pid) = harness.launch_with_env_and_pid("pi", &[], &[("HERDR_ENV", "1")]);
    let stderr = stderr_of(&out);
    assert_eq!(
        stderr.matches(CONFIG_MARKER).count(),
        1,
        "the second image must reach exactly one pre-boot dump: {stderr}"
    );
    let config = debug_config_json(&stderr);
    let name = config["name"].as_str().expect("the dump carries the name");
    assert!(
        name.ends_with(&format!("-{pid}")),
        "the post-exec image must be the same process: {name} must end with -{pid}"
    );
    // A7 on the success path: the label is host-only, and the positive controls
    // keep these assertions from passing on an empty dump.
    let env = env_pairs(&config);
    let keys: Vec<&str> = env.iter().map(|(key, _)| *key).collect();
    assert!(
        !keys.contains(&"HERDR_ENV") && !keys.contains(&"HERDR_AGENT"),
        "neither herdr variable may reach the guest: {keys:?}"
    );
    let env_of = |key: &str| env.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    assert_eq!(env_of("IS_SANDBOX"), Some("1"), "the launcher's own env");
    assert_eq!(
        env_of("CODEX_HOME"),
        Some("/agent-vm-state/codex"),
        "the declared `pi`/`codex` closure is the positive control: {env:?}"
    );
    // The label also reaches host children, which is how the launch observes it
    // at all. This row is the weaker half: an assignment would fill it too.
    let host_env = harness.msb_environ();
    assert!(
        host_env.lines().any(|line| line == "HERDR_AGENT=pi"),
        "the re-exec must publish the hint to host children: {host_env}"
    );
    // The decisive half: the runtime's parent is the launcher, and its exec image
    // carries the label only if the launcher really replaced itself.
    let exec_env = harness.msb_parent_exec_environ();
    assert!(
        exec_env
            .split_whitespace()
            .any(|token| token == "HERDR_AGENT=pi"),
        "the re-exec must label the launcher's own exec environment: {exec_env:?}"
    );
    // Exactly one pair. The append relies on the decision having seen
    // `HERDR_AGENT` **absent**, and nothing in the re-exec itself dedupes: a
    // second pair would shadow the appended one, so herdr would still see no
    // label, the second image would re-exec again, and the launch would fail on
    // the harness timeout instead of here.
    // Exactly one pair per image that opted in — not merely the right final
    // value. The append relies on the decision having seen `HERDR_AGENT`
    // **absent**, and `exec_with_pane_hint` does not dedupe: a second pair leaves
    // the appended one shadowed, so herdr would still see no label, the second
    // image would re-exec again, and the launch would fail on the harness timeout
    // instead of here. Both counts are per environment block, which the log
    // concatenates: one `HERDR_ENV=1` per block, so it counts the blocks.
    let opt_ins = exec_env
        .split_whitespace()
        .filter(|token| *token == "HERDR_ENV=1")
        .count();
    assert!(opt_ins > 0, "the opt-in reached the images: {exec_env:?}");
    assert_eq!(
        exec_env
            .split_whitespace()
            .filter(|token| token.starts_with("HERDR_AGENT="))
            .count(),
        opt_ins,
        "one HERDR_AGENT pair per opted-in image, none duplicated: {exec_env:?}"
    );
}

/// **A10 (#762).** Both opt-outs leave the launcher's own exec image alone.
///
/// Present-but-empty `HERDR_AGENT` is the documented way to decline the label,
/// and an unset `HERDR_ENV` means "not under herdr". Neither may re-exec, so
/// neither may publish `HERDR_AGENT=<hint>` into the block herdr reads. The
/// witness is the same exec-time environment the success path requires, so the
/// absence is meaningful: the label appears there when the re-exec does happen.
/// Only herdr's own sidebar stays live (A9/A10 in `verifications.md`).
#[test]
fn an_empty_or_absent_herdr_opt_in_never_relabels_the_launcher() {
    // The empty override is a present value, so the decision is "no" and the
    // exec image keeps `HERDR_AGENT=` rather than gaining the hint.
    let harness = Harness::starter();
    let out = harness.launch_with_env("pi", &[], &[("HERDR_ENV", "1"), ("HERDR_AGENT", "")]);
    let stderr = stderr_of(&out);
    assert_eq!(
        stderr.matches(CONFIG_MARKER).count(),
        1,
        "an empty override must not re-exec: {stderr}"
    );
    let exec_env = harness.msb_parent_exec_environ();
    let tokens: Vec<&str> = exec_env.split_whitespace().collect();
    assert!(
        tokens.contains(&"HERDR_ENV=1"),
        "the blanked opt-in reached the launcher: {exec_env:?}"
    );
    assert!(
        !tokens.contains(&"HERDR_AGENT=pi"),
        "an empty HERDR_AGENT must not be replaced by the hint: {exec_env:?}"
    );
    // The empty override stays one pair per image, never a pair plus a hint: the
    // re-exec never ran, so each exec image is the one the shell started.
    assert_eq!(
        tokens
            .iter()
            .filter(|token| **token == "HERDR_AGENT=")
            .count(),
        tokens
            .iter()
            .filter(|token| **token == "HERDR_ENV=1")
            .count(),
        "the empty override is one HERDR_AGENT pair per opted-in image: {exec_env:?}"
    );

    // Outside herdr: `base_command` clears the environment, so this launch has
    // neither variable — the ordinary-terminal shape.
    let harness = Harness::starter();
    let out = harness.launch("pi", &[]);
    let stderr = stderr_of(&out);
    assert_eq!(
        stderr.matches(CONFIG_MARKER).count(),
        1,
        "a launch outside herdr must not re-exec: {stderr}"
    );
    let exec_env = harness.msb_parent_exec_environ();
    let tokens: Vec<&str> = exec_env.split_whitespace().collect();
    assert!(
        tokens.contains(&"AGENT_VM_DEBUG_CONFIG=1"),
        "the harness's own environment reached the launcher: {exec_env:?}"
    );
    assert!(
        !tokens.iter().any(|token| token.starts_with("HERDR_AGENT=")),
        "outside herdr nothing may label the launcher: {exec_env:?}"
    );
}

#[test]
fn a_broken_config_fails_a_launch_with_the_config_error() {
    let harness = Harness::new();
    harness.write_project(BROKEN);

    let out = harness.launch_default("claude");
    assert!(
        !out.status.success(),
        "a broken config must fail the launch"
    );
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("config:"),
        "the config error must be reported: {stderr}"
    );
    assert!(
        !stderr.contains("unrecognized subcommand"),
        "a broken config must never degrade into clap's unrecognized-subcommand: {stderr}"
    );
    assert!(
        !stderr.contains(CONFIG_MARKER),
        "the launch must not proceed past a broken config: {stderr}"
    );
}

#[test]
fn a_broken_config_still_renders_every_doctor_section() {
    let harness = Harness::new();
    harness.write_project(BROKEN);

    let out = harness.base_command().arg("doctor").output().unwrap();
    assert!(!out.status.success(), "doctor must exit nonzero");
    let stdout = stdout_of(&out);
    for heading in [
        "==> active microsandbox home",
        "==> host agent credentials",
        "==> tool configuration",
        "==> agent-vm doctor: available operations",
    ] {
        assert!(stdout.contains(heading), "missing {heading}: {stdout}");
    }
    assert!(
        stdout.contains("error: config:"),
        "the config section must render the failure: {stdout}"
    );
}

#[test]
fn clipboard_help_ignores_a_broken_project_config() {
    // `clipboard` runs *inside* the guest, where a project config exists and a
    // `?` on the config result would brick the command.
    let harness = Harness::new();
    harness.write_project(BROKEN);

    let out = harness
        .base_command()
        .args(["clipboard", "--help"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "clipboard --help must succeed despite a broken project config; stderr: {}",
        stderr_of(&out)
    );
}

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
fn a_misspelled_builtin_under_a_broken_config_reports_the_config_error_with_a_doctor_hint() {
    let harness = Harness::new();
    harness.write_project(BROKEN);

    let out = harness.base_command().arg("doctro").output().unwrap();
    assert!(!out.status.success(), "`doctro` must fail");
    let stderr = stderr_of(&out);
    // Issue #82's acceptance criterion: the config error is the primary
    // message, never clap's "unrecognized subcommand". The did-you-mean is
    // appended as a hint after the real error.
    assert!(
        stderr.contains("config:"),
        "the config error must be reported: {stderr}"
    );
    assert!(
        stderr.contains("tip: a similar subcommand exists: 'doctor'"),
        "the did-you-mean hint must name `doctor`: {stderr}"
    );
    assert!(
        !stderr.contains("unrecognized subcommand"),
        "a broken config must never degrade into unrecognized-subcommand: {stderr}"
    );
}

/// A plausible *tool* name within edit distance 2 of a built-in (`docker` /
/// `doctor`, `mcp` / `msb`) is exactly the case issue #82 forbids: the config
/// error must stay primary. Before the fix, `agent-vm docker` under a broken
/// config printed clap's "unrecognized subcommand 'docker'" and even suggested
/// "did you mean doctor?".
#[test]
fn a_tool_like_verb_under_a_broken_config_reports_the_config_error() {
    let harness = Harness::new();
    harness.write_project(BROKEN);

    for verb in ["docker", "mcp", "vector", "web"] {
        let out = harness.base_command().arg(verb).output().unwrap();
        assert!(!out.status.success(), "`{verb}` must fail");
        let stderr = stderr_of(&out);
        assert!(stderr.contains("config:"), "{verb}: {stderr}");
        assert!(
            !stderr.contains("unrecognized subcommand"),
            "{verb} must not degrade into unrecognized-subcommand: {stderr}"
        );
    }
}

/// clap's synthesized `help <verb>` validates its positional before
/// `parse_from`'s dispatch, so on the broken path it must still report the
/// config error (issue #82's acceptance criterion) rather than "unrecognized
/// subcommand".
#[test]
fn help_for_a_launch_verb_under_a_broken_config_reports_the_config_error() {
    let harness = Harness::new();
    harness.write_project(BROKEN);

    let out = harness
        .base_command()
        .args(["help", "claude"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "`help claude` must fail");
    let stderr = stderr_of(&out);
    assert!(stderr.contains("config:"), "{stderr}");
    assert!(
        !stderr.contains("unrecognized subcommand"),
        "`help <verb>` must not degrade into unrecognized-subcommand: {stderr}"
    );
}

/// `help` with no argument is not a failure: it prints the top-level help on
/// stdout and exits 0, even with a broken config.
#[test]
fn help_with_no_argument_still_prints_help_and_exits_zero() {
    let harness = Harness::new();
    harness.write_project(BROKEN);

    let out = harness.base_command().arg("help").output().unwrap();
    assert!(
        out.status.success(),
        "bare `help` must exit 0; stderr: {}",
        stderr_of(&out)
    );
    let stdout = stdout_of(&out);
    assert!(stdout.contains("Usage: agent-vm"), "{stdout}");
    assert!(stdout.contains("doctor"), "{stdout}");
    assert!(stderr_of(&out).is_empty(), "{}", stderr_of(&out));
}

/// A broken **user-tier** config behaves exactly like a broken project one:
/// the launch reports the config error (never clap's unrecognized-subcommand),
/// while `--help` and `doctor` still work. E5/E7 cover the project tier; this
/// pins the user tier, which the harness can break independently.
#[test]
fn a_broken_user_config_fails_a_launch_and_still_allows_help_and_doctor() {
    let harness = Harness::new();
    harness.write_user(BROKEN);

    let launch = harness.launch_default("claude");
    assert!(
        !launch.status.success(),
        "a broken user config must fail a launch"
    );
    let launch_err = stderr_of(&launch);
    assert!(
        launch_err.contains("config:"),
        "the config error must be reported: {launch_err}"
    );
    assert!(
        !launch_err.contains("unrecognized subcommand"),
        "a broken config must never degrade into unrecognized-subcommand: {launch_err}"
    );

    let help = harness.base_command().arg("--help").output().unwrap();
    assert!(
        help.status.success(),
        "--help must still exit 0; stderr: {}",
        stderr_of(&help)
    );
    assert!(
        stdout_of(&help).contains("could not be read"),
        "the help must note the broken config: {}",
        stdout_of(&help)
    );

    let doctor = harness.base_command().arg("doctor").output().unwrap();
    assert!(!doctor.status.success(), "doctor must exit nonzero");
    assert!(
        stdout_of(&doctor).contains("error: config:"),
        "doctor must render the config failure: {}",
        stdout_of(&doctor)
    );
}

#[test]
fn an_env_sourced_credential_is_registered_and_its_value_reaches_no_guest_file_output_or_child() {
    let h = env_harness(false, true);
    let canary = "sk-CANARY-163-s1";
    let out = h.launch_with_env(
        "t",
        &[],
        &[
            ("MY_SERVICE_KEY", canary),
            ("PRESENT_CONTROL", "visible-163"),
        ],
    );
    let rendered = rendered_output(&out);
    assert!(h.saw_capability_probe(), "{rendered}");
    let config = debug_config_json(&stderr_of(&out));
    let def = &config["network"]["secrets"]["header_credentials"][0];
    assert_eq!(def["reference"], "my-service");
    assert_eq!(def["origin"]["host"], "api.my-service.example");
    assert_eq!(def["header"], "authorization");
    assert!(env_pairs(&config).contains(&("MY_SERVICE_KEY", "proxy-managed")));
    assert!(!rendered.contains(canary));
    assert_no_canary_files(&h.state_root, canary);
    let state = state_dir(&stderr_of(&out));
    assert_no_canary_files(
        &PathBuf::from(format!("{}.secrets", state.display())),
        canary,
    );
    let child = h.msb_environ();
    assert!(
        child
            .lines()
            .any(|line| line == "PRESENT_CONTROL=visible-163")
    );
    assert!(!child.contains(canary));
    assert!(
        !child
            .lines()
            .any(|line| line.starts_with("MY_SERVICE_KEY="))
    );
}

/// An empty selected variable is a *selected* value: it must be removed from
/// agent-vm's environment just like a non-empty one, so no child inherits an
/// `MY_SERVICE_KEY=` binding (set-but-empty differs from unset for a child and
/// for the guest). The non-empty case is covered by
/// `an_env_sourced_credential_is_registered_…`; the empty case only reached the
/// in-process adapter (E2/E4), never an actual child environment, so a change
/// that moved `remove_var` behind the non-empty branch would pass every
/// existing test. This drives the real binary and inspects the fake `msb`'s
/// environment.
#[test]
fn an_empty_env_value_is_removed_from_the_child_environment() {
    let h = env_harness(false, true);
    let out = h.launch_with_env(
        "t",
        &[],
        &[("MY_SERVICE_KEY", ""), ("PRESENT_CONTROL", "visible-163")],
    );
    let child = h.msb_environ();
    // Positive control: the child env dump was actually captured, so the
    // absence assertion below cannot pass on an unreadable/empty log.
    assert!(
        child
            .lines()
            .any(|line| line == "PRESENT_CONTROL=visible-163"),
        "child environment was not captured: {child:?}"
    );
    assert!(
        !child
            .lines()
            .any(|line| line.starts_with("MY_SERVICE_KEY=")),
        "an empty selected variable was inherited by a child: {child:?}"
    );
    // Same documented stage as an unset value: warn, then the image guard.
    let rendered = rendered_output(&out);
    assert!(rendered.contains(ENV_UNSET_REASON), "{rendered}");
}

#[test]
fn an_unrequested_env_authorization_is_inert() {
    let h = Harness::new();
    h.write_user(ONE_YAML_TOOL);
    write_credentials(
        &h.home_root,
        &env_yaml(false, true)
            .replace("my-service", "other")
            .replace("MY_SERVICE_KEY", "OTHER_KEY"),
    );
    let out = h.launch_with_env("t", &[], &[("OTHER_KEY", "visible-163-inert")]);
    assert!(rendered_output(&out).contains("neither a built-in"));
    assert!(
        h.msb_environ()
            .lines()
            .any(|line| line == "OTHER_KEY=visible-163-inert")
    );
}
#[test]
fn a_requested_keychain_authorization_does_not_capture_its_host_variable() {
    let h = env_harness(false, true);
    write_credentials(
        &h.home_root,
        &env_yaml(false, true).replace("    source: env\n", ""),
    );
    let out = h.launch_with_env(
        "t",
        &[],
        &[
            ("MY_SERVICE_KEY", "visible-163-keychain-name"),
            ("AGENT_VM_TEST_CREDENTIAL", "my-service=sk-CANARY-163-store"),
        ],
    );
    assert!(h.saw_capability_probe());
    assert!(
        h.msb_environ()
            .lines()
            .any(|line| line == "MY_SERVICE_KEY=visible-163-keychain-name")
    );
    assert!(!rendered_output(&out).contains("sk-CANARY-163-store"));
}

#[test]
fn a_launch_option_before_a_builtin_is_a_usage_error() {
    let harness = Harness::new();
    for (argv, option) in [
        (vec!["--mount", "/x", "doctor"], "--mount"),
        (vec!["--image", CLI_REF, "image", "pull"], "--image"),
        (vec!["--image", CLI_REF, "setup"], "--image"),
    ] {
        let out = harness.builtin(&argv, &[]);
        assert_eq!(out.status.code(), Some(2));
        assert!(stderr_of(&out).contains(&format!("'{option}'")));
    }
}

#[test]
fn bare_argv_keeps_help_independent_of_launch_env() {
    use std::os::unix::ffi::OsStringExt;
    for broken in [false, true] {
        let harness = Harness::new();
        if broken {
            harness.write_project(BROKEN);
        }
        for (name, value) in [
            ("AGENT_VM_MEMORY_GIB", std::ffi::OsString::from("4")),
            ("AGENT_VM_MEMORY_GIB", "abc".into()),
            ("AGENT_VM_CPUS", "abc".into()),
            ("AGENT_VM_ROOT_DISK_GIB", "abc".into()),
            (
                "AGENT_VM_IMAGE_TAG",
                std::ffi::OsString::from_vec(vec![0xff]),
            ),
        ] {
            let out = harness.base_command().env(name, value).output().unwrap();
            assert_eq!(out.status.code(), Some(2));
            let text = stderr_of(&out);
            for expected in ["Usage:", "doctor", "Sandbox resources", "Mounts & ports"] {
                assert!(text.contains(expected), "{text}");
            }
            for forbidden in ["requires a subcommand", "invalid value", "invalid UTF-8"] {
                assert!(!text.contains(forbidden), "{text}");
            }
        }
    }
}

/// The failed runtime is a direct launcher failure for the direct route and
/// keeps anyhow's status 1 for a catalog tool, in the same harness.
#[test]
fn only_the_direct_route_maps_a_failed_runtime_to_125() {
    let harness = Harness::starter();
    let direct = harness.direct(DirectInvocation {
        form: Form::Separator,
        options: &["--image", BOGUS_IMAGE, "--no-git"],
        vector: &["probe"],
        envs: &[],
    });
    assert_eq!(direct.status.code(), Some(125), "{}", stderr_of(&direct));
    let tool = harness.launch_argv("claude", &["--image", BOGUS_IMAGE, "--no-git"], &[]);
    assert_eq!(tool.status.code(), Some(1), "{}", stderr_of(&tool));
}

/// A launch that fails before the guest exec must not consume host stdin
/// (#399, I1). The reader is only started once the lifecycle owns an exec
/// handle, so a failed image/acquisition path leaves the caller's bytes — and
/// its still-open writer — untouched.
#[test]
fn a_direct_launch_that_fails_before_exec_reads_no_host_stdin() {
    use std::io::{Read as _, Write as _};
    for (vector, expected_status) in [(vec!["cat"], 125), (vec![""], 2)] {
        for form in DIRECT_FORMS {
            let mut harness = Harness::warm();
            // The fixture runtime fails every actual launch.
            harness.use_launch_runtime();
            let (reader, mut writer) = std::io::pipe().unwrap();
            writer.write_all(b"hello").unwrap();
            writer.flush().unwrap();
            // The test keeps its own copy of the read end, so it can prove
            // nothing was consumed even after the launcher exits.
            let mut proof = reader.try_clone().unwrap();
            let mut cmd = harness.base_command();
            cmd.args(["--image", BOGUS_IMAGE, "--no-git"]);
            cmd.arg(match form {
                Form::Run => "run",
                Form::Separator => "--",
            });
            cmd.args(&vector);
            cmd.stdin(std::process::Stdio::from(reader));
            let out = run_with_timeout(cmd, Duration::from_secs(60));
            assert_eq!(
                out.status.code(),
                Some(expected_status),
                "{form:?} {vector:?}: {}",
                stderr_of(&out)
            );
            // Close the writer **now**, after the bounded exit observation, and
            // read to EOF. Reading five bytes while the writer is still open
            // would block forever exactly when the regression consumed one of
            // them, which is the only case this oracle exists for.
            drop(writer);
            let mut remaining = Vec::new();
            proof
                .read_to_end(&mut remaining)
                .expect("the launcher consumed host stdin before the guest exec");
            assert_eq!(
                remaining, b"hello",
                "{form:?} {vector:?}: the launcher consumed host stdin before the \
                 guest exec"
            );
        }
    }
}

/// A forced PTY whose stdin is a pipe or a regular file is refused before boot
/// (#400): status 2, an actionable diagnostic, no runtime invocation, no guest
/// execution, and the caller's bytes left unread.
///
/// A bogus image is included deliberately: an image/acquisition failure later in
/// the launch must not mask the user's own mistake, which is decided in dispatch
/// before any configuration or runtime work.
#[test]
fn forced_pty_with_a_non_terminal_stdin_is_refused_before_boot() {
    use std::io::{Read as _, Write as _};

    for form in DIRECT_FORMS {
        for option in ["-t", "--tty"] {
            for source in ["pipe", "file"] {
                let mut harness = Harness::warm();
                harness.use_launch_runtime();
                // The warm phase already invoked the fixture runtime, so the
                // oracle is "no *new* invocation", not "an empty log".
                let runtime_log_before = harness.msb_log();
                let mut cmd = harness.base_command();
                cmd.args([option, "--image", BOGUS_IMAGE]);
                cmd.arg(match form {
                    Form::Run => "run",
                    Form::Separator => "--",
                });
                cmd.args(["cat"]);
                // The refusal must not read the caller's input either. A pipe
                // needs its writer dropped before EOF, so the two sources keep
                // separate read-back steps.
                let mut remaining = Vec::new();
                match source {
                    "pipe" => {
                        let (reader, mut writer) = std::io::pipe().unwrap();
                        writer.write_all(b"unread").unwrap();
                        writer.flush().unwrap();
                        let mut proof = reader.try_clone().unwrap();
                        cmd.stdin(Stdio::from(reader));
                        let out = run_with_timeout(cmd, Duration::from_secs(60));
                        drop(writer);
                        assert_refusal(
                            &out,
                            &harness,
                            Refusal {
                                label: &format!("{form:?} {option} {source}"),
                                runtime_log_before: &runtime_log_before,
                            },
                        );
                        proof.read_to_end(&mut remaining).unwrap();
                    }
                    _ => {
                        let path = harness.project_root.join("stdin.txt");
                        write(&path, "unread");
                        let file = std::fs::File::open(&path).unwrap();
                        let mut proof = file.try_clone().unwrap();
                        cmd.stdin(Stdio::from(file));
                        let out = run_with_timeout(cmd, Duration::from_secs(60));
                        assert_refusal(
                            &out,
                            &harness,
                            Refusal {
                                label: &format!("{form:?} {option} {source}"),
                                runtime_log_before: &runtime_log_before,
                            },
                        );
                        proof.read_to_end(&mut remaining).unwrap();
                    }
                }
                assert_eq!(remaining, b"unread", "{form:?} {option} {source}");
            }
        }
    }
}

struct Refusal<'a> {
    label: &'a str,
    runtime_log_before: &'a str,
}

fn assert_refusal(out: &Output, harness: &Harness, attempt: Refusal<'_>) {
    let Refusal {
        label,
        runtime_log_before,
    } = attempt;
    let stderr = stderr_of(out);
    assert_eq!(out.status.code(), Some(2), "{label}: {stderr}");
    assert!(
        stderr.contains("--tty (-t) requires terminal stdin"),
        "{label}: {stderr}"
    );
    assert!(
        stderr.contains("--no-tty (-T)"),
        "{label}: the diagnostic must name the alternative: {stderr}"
    );
    assert_eq!(
        harness.msb_log(),
        runtime_log_before,
        "{label}: the runtime was invoked for a refused launch"
    );
    assert!(
        stdout_of(out).is_empty(),
        "{label}: a refusal must not write guest-looking output"
    );
}

/// The B5 audit's binary half (#398): a known-direct route's usage failures are
/// status 2 with a value-free message, on both spellings, and no launch, state
/// or stdout is produced. A genuine administrative route keeps its legacy
/// outcome.
#[test]
fn direct_usage_failures_are_status_2_and_value_free() {
    let harness = Harness::warm();
    let cases: [(&str, &[&str], &[&str], &str); 5] = [
        (
            "invalid launch env",
            &["--image", BOGUS_IMAGE],
            &["run", "secret"],
            "abc",
        ),
        (
            // A typed value is echoed by clap's own message (legacy behavior for
            // every verb); only a scrubbed route promises value-free text.
            "invalid typed value",
            &["--image", BOGUS_IMAGE, "--memory", "abc"],
            &["run", "p"],
            "",
        ),
        (
            "unknown option with a canary",
            &["--image", BOGUS_IMAGE, "--unknown=CANARY-398"],
            &["--", "p"],
            "CANARY-398",
        ),
        (
            "repeated conflicting scalar",
            &["--image", BOGUS_IMAGE, "--memory", "4", "--memory", "8"],
            &["run", "image", "import"],
            "CANARY",
        ),
        // `run --` is the program `--` by the raw-escape rule, so an absent
        // program is the zero-value vector, not a literal separator.
        ("missing program", &["--image", BOGUS_IMAGE], &[], ""),
    ];
    for (context, options, vector, canary) in cases {
        for form in DIRECT_FORMS {
            let mut envs: Vec<(&str, &str)> = Vec::new();
            if context == "invalid launch env" {
                envs.push(("AGENT_VM_MEMORY_GIB", "abc"));
            }
            let out = harness.direct(DirectInvocation {
                form,
                options,
                vector,
                envs: &envs,
            });
            assert_eq!(
                out.status.code(),
                Some(2),
                "{context} {form:?}: {}",
                stderr_of(&out)
            );
            assert!(stdout_of(&out).is_empty(), "{context} {form:?}");
            let text = stderr_of(&out);
            if !canary.is_empty() {
                assert!(!text.contains(canary), "{context} {form:?}: {text}");
            }
            // No launch banner: nothing booted.
            assert!(
                !text.contains("==> agent-vm-"),
                "{context} {form:?}: {text}"
            );
        }
    }
    // The same malformed environment is not a usage error for the legacy
    // administrative route, and a genuine `secret` scrub keeps status 1.
    let secret = harness.builtin(&["secret", "set", "svc", "--help=CANARY-398"], &[]);
    assert_eq!(secret.status.code(), Some(1), "{}", stderr_of(&secret));
    assert!(!stderr_of(&secret).contains("CANARY-398"));
}
