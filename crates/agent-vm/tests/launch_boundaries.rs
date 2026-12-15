//! #860 §6: the launch contracts an in-process plan cannot prove.
//!
//! Every leaf here keeps the name it had in `config_launch_driven` (Appendix A's
//! `Boundary` column is the contract, and §8's driver asserts each one is
//! listed). What lives here is the *process* half of a launch: exit status and
//! channel, child environment and PID continuity, the fake runtime's argv, real
//! image acquisition and selection, SecretSpec transport, phase two, and the
//! native oracle self-tests that read a child's output.
//!
//! The plan side of the same cases is `launch_plan::tests::driven`: the two
//! halves assert different properties of the same stimulus, which is why a
//! stubbed `SandboxConfig` cannot replace anything below.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

mod support;

#[path = "support/launch_cli.rs"]
mod launch_cli;
use launch_cli::*;

#[path = "support/launch_oracles.rs"]
mod launch_oracles;
use launch_oracles::*;

#[path = "support/source_pins.rs"]
mod source_pins;

use support::{run_with_input, run_with_timeout};

#[path = "support/acquisition_gate.rs"]
mod acquisition_gate;
#[path = "support/fake_msb.rs"]
mod fake_msb;
#[path = "support/fake_secretspec.rs"]
mod fake_secretspec;
#[path = "support/image_archive.rs"]
mod image_archive;
#[path = "support/oci_registry.rs"]
mod oci_registry;

impl Harness {
    /// Replace the shell fixture with a real compiled runtime binary so the
    /// SDK selects its modern launch contract and `create` reaches native cache
    /// consumption. See `fake_msb::install_launch_binary` for why a script is
    /// not sufficient.
    fn use_launch_runtime(&mut self) {
        let dir = self.fake_msb.parent().unwrap();
        let fixture = fake_msb::install_launch_binary(
            dir,
            &self.fake_msb.with_file_name("msb-invocations.log"),
            &self.fake_msb.with_file_name("msb-environ.log"),
        );
        self.fake_msb = fixture.path;
    }

    /// The ambient cache a shared-cache launch uses.
    fn shared_command(&self, cache: &Path) -> Command {
        let mut cmd = self.base_command();
        cmd.env("AGENT_VM_SHARE_MSB_CACHE", "1")
            .env("AGENT_VM_MSB_CACHE_DIR", cache);
        cmd
    }

    /// Run a boot-free image verb against an explicit shared cache.
    fn run_shared(&self, cache: &Path, args: &[&str]) -> Output {
        let mut cmd = self.shared_command(cache);
        cmd.args(args);
        run_with_timeout(cmd, Duration::from_secs(60))
    }
    /// A bare `image pull` whose ambient selection is `reference`.
    ///
    /// The seeding shape for a fixture whose reference no launch/import has
    /// recorded: `--image` is a target filter over references already in use
    /// (ADR-0068 D10), so it cannot approve an arbitrary one.
    fn refresh_as_ambient_shared(&self, cache: &Path, reference: &str) -> Output {
        let mut cmd = self.shared_command(cache);
        cmd.env("AGENT_VM_IMAGE_TAG", reference)
            .args(["image", "pull"]);
        run_with_timeout(cmd, Duration::from_secs(60))
    }

    fn image(&self, spec: &image_archive::ArchiveSpec) -> oci_registry::Image {
        let path = self.home_root.join(format!("{}.tar", spec.marker));
        oci_registry::Image::from_archive(&path, spec)
    }

    /// A fresh directory holding executable `docker` and `buildx` decoys that
    /// append `basename argv` to `calls.log` and exit 97. The launcher must
    /// never invoke either (issue #259: no launch builds an image).
    ///
    /// Wiring control: a decoy is evidence only if a child on the **exact PATH**
    /// used for the launch reaches it, it logs the exact argv, and it exits 97.
    /// Both are invoked once through that PATH and the log is checked, then
    /// truncated, so a decoy that is unreachable or silently succeeds cannot
    /// make every zero-builder observation vacuous (Spec S2).
    fn builder_decoys(&self) -> PathBuf {
        let dir = self.home_root.join("builder-decoys");
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("calls.log");
        std::fs::write(&log, "").unwrap();
        for name in ["docker", "buildx"] {
            let script = format!(
                "#!/bin/sh\nprintf '%s %s\\n' \"$(basename \"$0\")\" \"$*\" >> '{}'\nexit 97\n",
                log.display()
            );
            let path = dir.join(name);
            fake_msb::write_executable(&path, &script);
        }
        for name in ["docker", "buildx"] {
            let output = std::process::Command::new(name)
                .arg("wiring-probe")
                .env("PATH", decoys_path(&dir))
                .output()
                .unwrap_or_else(|error| panic!("run the {name} decoy: {error}"));
            assert_eq!(
                output.status.code(),
                Some(97),
                "the {name} decoy must exit 97, not {}",
                output.status
            );
        }
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "docker wiring-probe\nbuildx wiring-probe\n",
            "the decoys must log the exact argv through the launch PATH"
        );
        std::fs::write(&log, "").unwrap();
        dir
    }

    /// The decoys' invocation log. A missing/unreadable log is a failure, never
    /// a vacuous zero.
    fn decoy_log(&self, decoys: &Path) -> String {
        std::fs::read_to_string(decoys.join("calls.log"))
            .unwrap_or_else(|error| panic!("read the decoy log: {error}"))
    }

    /// `base_command` with the decoy directory prepended to `PATH`.
    fn command_with_decoys(&self, decoys: &Path) -> Command {
        let mut cmd = self.base_command();
        cmd.env("PATH", decoys_path(decoys));
        cmd
    }

    /// Run a tool verb (with `argv`) or a built-in on a prepared command.
    fn run_on(cmd: Command, args: &[&str]) -> Output {
        let mut cmd = cmd;
        cmd.args(args);
        run_with_timeout(cmd, Duration::from_secs(20))
    }
}

// -- #161: credentials.yaml -------------------------------------------------

/// Write a `~/.config/agent-vm/credentials.yaml` with 0600 mode (the loader
/// warns above 0644 and refuses group/other *write*).
///
/// The process fixture has always left the config directory's mode to the
/// caller's umask, unlike the in-process fixture's private 0700 directory.
fn write_credentials(home_root: &Path, body: &str) {
    launch_oracles::write_credentials(home_root, body, false);
}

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

/// The process half: no readable image environment at all, because a cold OCI
/// launch cannot acquire one — status, no builder, no pin, no selection and an
/// untouched runtime.
///
/// That the *plan* refuses a `sentinelEnv: false` credential when the image
/// environment is unreadable (`image_env: None`) is
/// `launch_plan::tests::driven::credentials::a_sentinel_false_credential_fails_closed_when_image_metadata_is_unreadable`;
/// this case cannot reach that seam because acquisition fails first.
#[test]
fn a_sentinel_false_credential_fails_closed_when_image_metadata_is_unreadable() {
    // Policy: when the boot image's own environment cannot be read, an
    // authorization that must leave its variable *unset* is refused with a
    // recovery instruction rather than warned about and continued - logging is
    // not handling an error (CODING_STANDARDS, agent-vm #161 M1).
    let harness = Harness::new();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject:\n        - domain: api.my-service.example\n          header: x-api-key\n          format: \"%s\"\n",
    );
    let out = harness.launch("t", &[]);
    assert!(!out.status.success());
    let rendered = format!("{}{}", stderr_of(&out), stdout_of(&out));
    assert!(rendered.contains("preparing the boot image"), "{rendered}");
    assert_cold_preparation_failure(&harness, &out);
}

// -- #162: precedence and the availability override --------------------------

/// Run the same input twice, with and without `--allow-missing-credentials`,
/// and assert **both** refuse for the row's own stated reason. The reason must
/// be specific to the row: a bare `contains("credentials.yaml")` would let two
/// unrelated failures satisfy the pairing.
fn assert_the_override_does_not_bypass(
    harness: &Harness,
    tool: &str,
    envs: &[(&str, &str)],
    reason: &str,
) {
    for extra in [&[][..], &["--allow-missing-credentials"][..]] {
        let out = harness.launch_with_env(tool, extra, envs);
        let rendered = format!("{}{}", stderr_of(&out), stdout_of(&out));
        assert!(
            !out.status.success(),
            "flag={extra:?} must still refuse: {rendered}"
        );
        assert!(
            rendered.contains(reason),
            "flag={extra:?} did not name this row's reason {reason:?}: {rendered}"
        );
        assert!(
            !rendered.contains(CONFIG_MARKER),
            "flag={extra:?} booted anyway: {rendered}"
        );
    }
}

/// Row 6, the process half: a cold OCI launch cannot read the image's
/// environment, so both policy spellings exit non-zero before the builder and
/// write no pin or selection.
///
/// The fail-closed *reason* for a real unreadable image environment is
/// `launch_plan::tests::driven::credentials::the_override_does_not_bypass_unreadable_image_metadata`.
#[test]
fn the_override_does_not_bypass_unreadable_image_metadata() {
    let harness = Harness::new();
    harness.write_user(ONE_YAML_TOOL);
    write_credentials(
        &harness.home_root,
        "credentials:\n  - service: my-service\n    apiKey:\n      name: MY_SERVICE_KEY\n      inject:\n        - domain: api.my-service.example\n          header: x-api-key\n          format: \"%s\"\n",
    );
    assert_the_override_does_not_bypass(&harness, "t", &[], "preparing the boot image");
}

// ---------------------------------------------------------------------------
// E1 / E2 — the headline acceptance criterion
// ---------------------------------------------------------------------------

#[test]
fn claude_only_config_registers_claude_and_the_shell_fallback() {
    let harness = Harness::warm();
    harness.write_user(CLAUDE_ONLY);

    // `claude` is registered and launches.
    let claude = harness.launch_default("claude");
    assert!(
        claude.status.code().is_some(),
        "claude did not run to the debug stage"
    );
    assert!(
        stderr_of(&claude).contains(CONFIG_MARKER),
        "claude did not reach the debug dump: {}",
        stderr_of(&claude)
    );

    // `codex` is not registered, and since #750 the answer is the refusal that
    // names the commands declaring it — not clap's "unrecognized subcommand",
    // which would leave the user hunting for a typo.
    let codex = harness.launch_default("codex");
    assert_eq!(codex.status.code(), Some(2), "codex must be refused");
    let codex_err = stderr_of(&codex);
    assert!(
        codex_err.contains("\"codex\" is not configured"),
        "the refusal must name the verb: {codex_err}"
    );
    assert!(
        codex_err.contains("agent-vm tools print codex >> ~/.config/agent-vm/config.toml"),
        "the refusal must name the command that declares it: {codex_err}"
    );
    assert!(
        !codex_err.contains(CONFIG_MARKER),
        "a refused verb must not boot: {codex_err}"
    );

    // `shell` is not declared, so the built-in fallback registers it.
    let shell = harness.launch_default("shell");
    assert!(
        stderr_of(&shell).contains(CONFIG_MARKER),
        "shell fallback did not launch: {}",
        stderr_of(&shell)
    );
}

// ---------------------------------------------------------------------------
// E4 — a bespoke project tool
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Q1 (#96) — the migration must never follow a guest-planted HOME ancestor
// ---------------------------------------------------------------------------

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
    // The config error's own wording is the deferred report asserted by
    // `driven::catalog::a_broken_config_fails_a_launch_with_the_config_error`;
    // this leaf keeps the process legs: the failure status, clap's presentation
    // and the absent debug dump.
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
fn a_misspelled_builtin_under_a_broken_config_reports_the_config_error_with_a_doctor_hint() {
    let harness = Harness::new();
    harness.write_project(BROKEN);

    let out = harness.base_command().arg("doctro").output().unwrap();
    assert!(!out.status.success(), "`doctro` must fail");
    let stderr = stderr_of(&out);
    // Issue #82's acceptance criterion: the config error is the primary
    // message, never clap's "unrecognized subcommand". The error's wording is
    // asserted in `driven`; the did-you-mean is clap's presentation and stays
    // here, after the real error.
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
        // The config error's wording is asserted in `driven`; what is left here
        // is that the verb fails and does not degrade into clap's message.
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

// ---------------------------------------------------------------------------
// Verification-phase additions (issue #82): cases first probed by hand
// against the real binary, then promoted to boot-free integration tests so a
// regression fails here rather than at a manual step.
// ---------------------------------------------------------------------------

/// The acceptance criterion "`agent-vm shell` works with an empty `tools`
/// list". A config that exists but declares no tools leaves only the fallback
/// (#750): `--help` lists `shell` and no agent, and the launch still reaches the
/// debug dumps. T4c/T4d pin the resolved catalog; this pins the whole
/// CLI/launch path.
#[test]
fn an_empty_tools_list_still_registers_and_launches_shell() {
    let harness = Harness::warm();
    harness.write_project("tools = []\n");

    let help = harness.base_command().arg("--help").output().unwrap();
    assert!(
        help.status.success(),
        "--help must succeed; stderr: {}",
        stderr_of(&help)
    );
    let help_text = stdout_of(&help);
    assert_eq!(help_tool_order(&help_text), ["shell"], "{help_text}");
    for agent in &DEFAULT_TOOLS[..DEFAULT_TOOLS.len() - 1] {
        assert!(
            !help_text.contains(&format!("\n  {agent} ")),
            "`{agent}` must not be a verb without a declaration: {help_text}"
        );
    }

    let out = harness.launch_default("shell");
    assert!(
        stderr_of(&out).contains(CONFIG_MARKER),
        "the fallback shell must launch with an empty tools list: {}",
        stderr_of(&out)
    );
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
    // The config error's wording is asserted in `driven`; the failure status
    // and the recovery verbs are this leaf's process legs.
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

/// The `MSB_AGENT_VM_*` secret env vars registered in a dumped `SandboxConfig`.
fn registered_secret_env_vars(config: &serde_json::Value) -> Vec<&str> {
    config["network"]["secrets"]["secrets"]
        .as_array()
        .map(|secrets| {
            secrets
                .iter()
                .map(|secret| secret["env_var"].as_str().unwrap())
                .collect()
        })
        .unwrap_or_default()
}

/// A dangling `tools` reference is reported as a config error by a launch verb
/// while `doctor` still renders every section (a deferred config failure).
#[test]
fn a_dangling_tools_reference_fails_a_launch_but_not_doctor() {
    let harness = Harness::new();
    harness.write_project("[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ntools = [\"nope\"]\n");

    let launch = harness.launch_default("t");
    assert!(
        !launch.status.success(),
        "a dangling reference must fail the launch"
    );
    let launch_err = stderr_of(&launch);
    // The refusal's own wording is asserted in `driven`; what stays here is the
    // process contract — the failure, no debug dump and no clap message.
    assert!(
        !launch_err.contains("unrecognized subcommand"),
        "it must not degrade into clap's unrecognized-subcommand: {launch_err}"
    );
    assert!(!launch_err.contains(CONFIG_MARKER), "{launch_err}");

    let doctor = harness.base_command().arg("doctor").output().unwrap();
    assert!(!doctor.status.success(), "doctor must exit nonzero");
    let stdout = stdout_of(&doctor);
    for heading in [
        "==> active microsandbox home",
        "==> host agent credentials",
        "==> tool configuration",
        "==> agent-vm doctor: available operations",
    ] {
        assert!(stdout.contains(heading), "missing {heading}: {stdout}");
    }
    assert!(
        stdout.contains(TYPO_REFERENCE_SENTENCE),
        "the config section must render the failure: {stdout}"
    );
}

/// Learn the project state dir from a launch banner. The banner is emitted
/// before the scan, so a probe with no seeded Pi state is also a quiet control.
fn probe_state_dir(harness: &Harness, tool: &str) -> PathBuf {
    let probe = harness.launch_default(tool);
    let stderr = stderr_of(&probe);
    assert!(
        !stderr.contains(PI_WARN_HEADER),
        "unseeded state must be quiet:\n{stderr}"
    );
    state_dir(&stderr)
}

/// S-2: the acceptance criterion names *both* surfaces — "sentinel resolvers
/// to prove doctor **and warning scans** execute nothing". The doctor half
/// lives in `pi_credential_reporting.rs`; this is the launch half. A live
/// sentinel is placed on the launch's `PATH` (and referenced by absolute path,
/// so a resolver that bypassed `PATH` would still be caught) and named from a
/// `!command` in guest `auth.json`/`models.json`. The launch reaches the build
/// seam and then fails on the bogus image, but the credential sentinel must
/// never have appended its marker.
#[test]
fn every_launch_scan_resolves_nothing() {
    let harness = Harness::warm();
    let state = probe_state_dir(&harness, "shell");

    let sentinel_dir = harness.home_root.join("credential-sentinels");
    std::fs::create_dir_all(&sentinel_dir).unwrap();
    let marker = harness.home_root.join(".credential-sentinel-marker");
    let sentinel = sentinel_dir.join("credential-sentinel");
    fake_msb::write_executable(
        &sentinel,
        "#!/bin/sh\nprintf 'ran\\n' >> \"$CREDENTIAL_SENTINEL_MARKER\"\nexit 1\n",
    );

    // Prove the sentinel is live before relying on its silence: without this
    // control, a non-executable or off-PATH sentinel would make the launch
    // assertion vacuous.
    let control = Command::new(&sentinel)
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
            sentinel = sentinel.display(),
        ),
        Some(&format!(
            r#"{{"providers":{{"demo":{{"apiKey":"!{sentinel} --models"}}}}}}"#,
            sentinel = sentinel.display(),
        )),
    );

    let mut cmd = harness.base_command();
    cmd.env(
        "PATH",
        format!(
            "{}:{}",
            sentinel_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        ),
    )
    .env("CREDENTIAL_SENTINEL_MARKER", &marker)
    .env("SECRET", "should-not-be-read")
    .args(["--image", BOGUS_IMAGE])
    .arg("shell");
    let out = run_with_timeout(cmd, Duration::from_secs(20));
    let stderr = stderr_of(&out);

    // Process legs only (§6): the executable tripwire, that the scan ran on the
    // critical path, and output non-disclosure. The scan's classification
    // (`PI_WARN_HEADER`, `fields=key`, `fields=env`, and the models.json
    // `fields=apiKey` line) is asserted by
    // `driven::mounts::every_launch_scan_resolves_nothing`.
    assert!(stderr.contains(CONFIG_MARKER), "{stderr}");

    // Nothing resolved the command or read the environment, and no command,
    // path or env name reached either stream.
    assert!(
        !marker.exists(),
        "the launch executed a guest credential command: {:?}",
        std::fs::read_to_string(&marker)
    );
    let combined = format!("{}{}", stdout_of(&out), stderr);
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

// ===========================================================================
// #259 — boot-image selection
// ===========================================================================
//
// One image per session, chosen independently of the launched tool:
// `--image` > `AGENT_VM_IMAGE_TAG` (empty = unset) > project config `image` >
// user config `image` > default boot image (ADR-0074 D5). These tests drive the
// real binary through every boundary. `AGENT_VM_TEST_DEFAULT_IMAGE` (debug-only)
// gives the default slot a distinct, immediately unreachable loopback ref so a
// default fallthrough does not start a real multi-GB pull.

fn fixture_sdk_reference(source: &str) -> String {
    if source == default_ref() || source == recommendation_b() {
        return REDACTED_DEFAULT_MARKER.to_owned();
    }
    format!(
        "{}@{}",
        source.strip_suffix(":latest").unwrap_or(source),
        fixture_digest()
    )
}

/// The `Oci` reference of the dumped `SandboxConfig`.
fn oci_reference(config: &serde_json::Value) -> String {
    config["image"]["Oci"]["reference"]
        .as_str()
        .unwrap_or("<none>")
        .to_string()
}

/// The fixed marker the **display copy** of a redacted (default-tier) debug
/// config shows instead of the record/recommendation reference. Kept in sync
/// with `debug_config::REDACTED_REFERENCE`.
const REDACTED_DEFAULT_MARKER: &str = "<redacted default boot image>";

/// The reference an acquisition-config oracle may observe for `expected`: an
/// explicit source (CLI/env/user/project) is exact and visible; the default tier
/// is redacted in the debug dump, so its exact reference is asserted in memory
/// (`boot_image` unit tests) and here only the marker is observable.
fn observable_reference(expected: &str) -> &str {
    if expected == default_ref() {
        REDACTED_DEFAULT_MARKER
    } else {
        expected
    }
}

/// The two acquisition verbs as argv prefixes: boot-free `image pull` and
/// `setup`'s initial acquisition step (#389).
const ACQUISITION_VERBS: [&[&str]; 2] = [&["image", "pull"], &["setup"]];

/// One argv prefix as a printable verb name, for assertion messages.
fn verb_name(argv: &[&str]) -> String {
    argv.join(" ")
}

/// Everything one command delivered. A per-operation refresh failure is a result
/// row on stdout (ADR-0068 D10), so an oracle about the failure *reason* must
/// read both sinks.
fn delivered(out: &Output) -> String {
    format!("{}{}", stdout_of(out), stderr_of(out))
}

/// The two tiers' `image` settings (and, when `declares_tool`, the project's
/// `probe` tool). Named fields rather than two adjacent `Option<&str>`
/// parameters, so a user/project swap cannot compile
/// (`CODING_STANDARDS.md` → *Types*).
struct ImageTiers<'a> {
    user: Option<&'a str>,
    project: Option<&'a str>,
    declares_tool: bool,
}

/// Write the two tiers' `image` settings (and, when `declares_tool`, the
/// project's `probe` tool).
fn write_image_tiers(harness: &Harness, tiers: ImageTiers) {
    let ImageTiers {
        user,
        project,
        declares_tool,
    } = tiers;
    if let Some(user) = user {
        harness.write_user(&format!("image = \"{user}\"\n"));
    }
    let mut body = String::new();
    if let Some(project) = project {
        body.push_str(&format!("image = \"{project}\"\n"));
    }
    if declares_tool {
        body.push_str(PROBE_TOOL);
    }
    if !body.is_empty() {
        harness.write_project(&body);
    }
}

/// Every `[debug] sandbox config JSON:` dump in `stderr`, decoded as complete
/// JSON objects. Trailing notice/progress text between dumps is tolerated.
/// Malformed JSON after a marker is an error, never a silently dropped dump.
fn acquisition_configs(stderr: &str) -> Result<Vec<serde_json::Value>, String> {
    let mut out = Vec::new();
    let mut rest = stderr;
    while let Some(index) = rest.find(CONFIG_MARKER) {
        let after = &rest[index + CONFIG_MARKER.len()..];
        let mut stream = serde_json::Deserializer::from_str(after).into_iter::<serde_json::Value>();
        let value = stream
            .next()
            .ok_or_else(|| "no JSON after a dump marker".to_string())?;
        let value = value.map_err(|error| format!("malformed debug JSON: {error}"))?;
        let offset = stream.byte_offset();
        out.push(value);
        rest = &after[offset..];
    }
    Ok(out)
}

/// The single config dump named `name`, or an error naming how many were found.
fn acquisition_config<'a>(
    configs: &'a [serde_json::Value],
    name: &str,
) -> Result<&'a serde_json::Value, String> {
    let matches: Vec<&serde_json::Value> = configs
        .iter()
        .filter(|config| config["name"].as_str() == Some(name))
        .collect();
    match matches.len() {
        0 => Err(format!("no `{name}` config dump")),
        1 => Ok(matches[0]),
        n => Err(format!("{n} `{name}` config dumps")),
    }
}

/// The fixed marker of a boot-free native acquisition record. Kept in sync with
/// `debug_config::native_acquisition`.
const NATIVE_MARKER: &str = "[debug] native image acquisition JSON: ";

/// Every native-acquisition record in `stderr`, decoded as complete JSON
/// objects. Malformed JSON after a marker is an error, never silently dropped.
fn native_acquisitions(stderr: &str) -> Result<Vec<serde_json::Value>, String> {
    let mut out = Vec::new();
    let mut rest = stderr;
    while let Some(index) = rest.find(NATIVE_MARKER) {
        let after = &rest[index + NATIVE_MARKER.len()..];
        let mut stream = serde_json::Deserializer::from_str(after).into_iter::<serde_json::Value>();
        let value = stream
            .next()
            .ok_or_else(|| "no JSON after a native acquisition marker".to_string())?;
        let value = value.map_err(|error| format!("malformed native acquisition JSON: {error}"))?;
        let offset = stream.byte_offset();
        out.push(value);
        rest = &after[offset..];
    }
    Ok(out)
}

/// The whole acquisition oracle: exactly one `native-image-acquire` record whose
/// reference is `expected`, acquired with `Always`/`force: false`.
///
/// A selector notice, a `SandboxConfig` (launch or setup verification) or a
/// second record is not an acquisition, so all three fail this check.
fn check_pull_acquisition(stderr: &str, expected: &str) -> Result<(), String> {
    let records = native_acquisitions(stderr)?;
    let [record] = records.as_slice() else {
        return Err(format!(
            "{} native acquisition records, expected exactly one",
            records.len()
        ));
    };
    if record["kind"].as_str() != Some("native-image-acquire") {
        return Err(format!("not a native acquisition record: {record}"));
    }
    if record["pull_policy"].as_str() != Some("always") {
        return Err(format!("the record did not acquire Always: {record}"));
    }
    if record["force"].as_bool() != Some(false) {
        return Err(format!("the record forced the acquisition: {record}"));
    }
    let reference = record["reference"]
        .as_str()
        .ok_or_else(|| format!("no reference in the native acquisition record: {record}"))?;
    let expected = observable_reference(expected);
    if reference != expected {
        return Err(format!(
            "the native acquisition targets {reference}, expected {expected}"
        ));
    }
    Ok(())
}

#[test]
fn acquisition_config_oracle_rejects_notice_only_and_wrong_reference() {
    // Control: a real refresh parses and names the exact reference.
    let harness = Harness::new();
    harness.write_project(&format!("image = \"{PROJECT_REF}\"\n"));
    let out = harness.builtin(
        &["image", "pull"],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    let stderr = stderr_of(&out);
    check_pull_acquisition(&stderr, PROJECT_REF).expect("the real refresh is observable");

    // A setup verification `SandboxConfig` alone is not an acquisition.
    let verification_only = format!(
        "{CONFIG_MARKER}{{\"name\":\"agent-vm-setup-verify\",\"image\":{{\"Oci\":{{\"reference\":\"{PROJECT_REF}\"}}}}}}\n"
    );
    assert!(
        check_pull_acquisition(&verification_only, PROJECT_REF).is_err(),
        "a sandbox config with no native record must fail"
    );

    // Rejected captures.
    let notice_only = format!(
        "==> {PROJECT_REF} (from project config /x) is the image this configuration boots from\n"
    );
    assert!(
        check_pull_acquisition(&notice_only, PROJECT_REF).is_err(),
        "a notice with no JSON dump must fail"
    );

    let record = |reference: &str| {
        format!(
            "{NATIVE_MARKER}{{\"kind\":\"native-image-acquire\",\"reference\":\"{reference}\",\"pull_policy\":\"always\",\"force\":false}}"
        )
    };
    let wrong = format!(
        "{}\n==> {PROJECT_REF} (from project config /x) is the image this configuration boots from\n",
        record("localhost:1/wrong:latest")
    );
    assert!(
        check_pull_acquisition(&wrong, PROJECT_REF).is_err(),
        "a record with the wrong reference must fail on equality"
    );
    let suffix = record(&format!("{PROJECT_REF}-suffix"));
    assert!(
        check_pull_acquisition(&suffix, PROJECT_REF).is_err(),
        "a reference that merely extends the expected one must fail"
    );
    let forced = record(PROJECT_REF).replace("\"force\":false", "\"force\":true");
    assert!(
        check_pull_acquisition(&forced, PROJECT_REF).is_err(),
        "a forced acquisition must fail"
    );

    let malformed = format!("{NATIVE_MARKER}{{not json\n");
    assert!(
        check_pull_acquisition(&malformed, PROJECT_REF).is_err(),
        "malformed JSON after a marker must fail"
    );

    let duplicate = format!("{}\n{}\n", record(PROJECT_REF), record(PROJECT_REF));
    assert!(
        check_pull_acquisition(&duplicate, PROJECT_REF).is_err(),
        "two native acquisition records must fail"
    );
}

/// One precedence row. `source` is the prefix the launch/pull notice renders
/// after `(from `; the file-backed sources carry a path suffix.
struct Precedence {
    name: &'static str,
    cli: Option<&'static str>,
    env: Option<&'static str>,
    user: Option<&'static str>,
    project: Option<&'static str>,
    expected: &'static str,
    source: &'static str,
}

fn precedence_rows() -> [Precedence; 11] {
    [
        Precedence {
            name: "typed beats all",
            cli: Some(CLI_REF),
            env: Some(ENV_REF),
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: CLI_REF,
            source: "command line",
        },
        Precedence {
            name: "env beats user",
            cli: None,
            env: Some(ENV_REF),
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: ENV_REF,
            source: "env AGENT_VM_IMAGE_TAG",
        },
        // ADR-0074: the project config authorizes; the `:trust` user image is
        // the fallback.
        Precedence {
            name: "project beats user",
            cli: None,
            env: None,
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: PROJECT_REF,
            source: "project config",
        },
        Precedence {
            name: "user is the fallback",
            cli: None,
            env: None,
            user: Some(USER_REF),
            project: None,
            expected: USER_REF,
            source: "user config",
        },
        Precedence {
            name: "project beats default",
            cli: None,
            env: None,
            user: None,
            project: Some(PROJECT_REF),
            expected: PROJECT_REF,
            source: "project config",
        },
        Precedence {
            name: "default fallthrough",
            cli: None,
            env: None,
            user: None,
            project: None,
            expected: default_ref(),
            source: "default",
        },
        Precedence {
            name: "empty env is unset (project beats user)",
            cli: None,
            env: Some(""),
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: PROJECT_REF,
            source: "project config",
        },
        Precedence {
            name: "empty env does not mask project",
            cli: None,
            env: Some(""),
            user: None,
            project: Some(PROJECT_REF),
            expected: PROJECT_REF,
            source: "project config",
        },
        Precedence {
            name: "empty env does not mask default",
            cli: None,
            env: Some(""),
            user: None,
            project: None,
            expected: default_ref(),
            source: "default",
        },
        Precedence {
            name: "empty env cannot erase a typed flag",
            cli: Some(CLI_REF),
            env: Some(""),
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: CLI_REF,
            source: "command line",
        },
        Precedence {
            name: "typed beats whitespace env",
            cli: Some(CLI_REF),
            env: Some(" "),
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            expected: CLI_REF,
            source: "command line",
        },
    ]
}

#[test]
fn image_precedence_at_every_cli_boundary() {
    for row in precedence_rows() {
        // Launch planning (selection, label, notice, config, command) is
        // asserted by `driven::catalog::image_precedence_at_every_cli_boundary`.
        // This leaf keeps the acquisition/digest and doctor process legs.

        // --- image pull and setup (initial acquisition) ---
        for verb in ACQUISITION_VERBS {
            let harness = Harness::warm();
            write_image_tiers(
                &harness,
                ImageTiers {
                    user: row.user,
                    project: row.project,
                    declares_tool: false,
                },
            );
            let decoys = harness.builder_decoys();
            let mut cmd = harness.command_with_decoys(&decoys);
            cmd.env("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref());
            if let Some(env) = row.env {
                cmd.env("AGENT_VM_IMAGE_TAG", env);
            }
            let mut argv: Vec<&str> = verb.to_vec();
            if let Some(cli) = row.cli {
                argv.push("--image");
                argv.push(cli);
            }
            let out = Harness::run_on(cmd, &argv);
            let stderr = stderr_of(&out);
            let stdout = stdout_of(&out);
            let verb = verb_name(verb);
            assert!(
                !out.status.success(),
                "{} ({verb}): the bogus image must fail, stderr:\n{stderr}",
                row.name
            );
            if verb == "image pull" && row.env == Some(" ") {
                // A present-but-unusable ambient value fails the input-only
                // preflight, before any membership or registry question: the
                // whitespace is never trimmed into `unset`.
                assert_eq!(out.status.code(), Some(1), "{} ({verb})", row.name);
                assert!(
                    stderr.contains("needs a valid OCI image reference"),
                    "{} ({verb}): {stderr}",
                    row.name
                );
                assert_eq!(
                    harness.decoy_log(&decoys),
                    "",
                    "{} ({verb}): no builder calls",
                    row.name
                );
                continue;
            }
            if verb == "image pull" && row.cli.is_some() {
                // ADR-0068 D10: refresh's `--image` filters the ambient-reference
                // /held-reference union, so a fresh typed reference is refused
                // before any registry work. The selection precedence rows above
                // and below still prove launch/setup semantics.
                assert_eq!(out.status.code(), Some(1), "{} ({verb})", row.name);
                assert!(
                    stderr.contains("targets only references currently in use"),
                    "{} ({verb}): {stderr}",
                    row.name
                );
                assert_eq!(
                    harness.decoy_log(&decoys),
                    "",
                    "{} ({verb}): no builder calls",
                    row.name
                );
                continue;
            }
            if verb == "image pull" {
                // One result row per planned operation, labelled by the ambient
                // operation's own (redacted) label.
                let label = if row.expected == default_ref() {
                    "the default boot image".to_owned()
                } else {
                    row.expected.to_owned()
                };
                assert!(
                    stdout.contains(&format!("==> pull [1/1] {label} (linux/")),
                    "{} ({verb}): result row missing:\n{stdout}",
                    row.name
                );
            } else if row.expected == default_ref() {
                assert!(
                    stdout.contains(
                        "==> Acquiring the default boot image into the microsandbox image cache"
                    ),
                    "{} ({verb}): default notice missing:\n{stdout}",
                    row.name
                );
            } else {
                assert!(
                    stdout.contains(&format!(
                        "==> Acquiring {} into the microsandbox image cache",
                        row.expected
                    )),
                    "{} ({verb}): acquisition notice missing:\n{stdout}",
                    row.name
                );
            }
            // Imported content lets setup prepare successfully and verify the
            // acquired child; refresh still explicitly probes the selected source.
            let configs = acquisition_configs(&stderr).expect("dumps parse");
            if verb == "setup" {
                let config = acquisition_config(&configs, "agent-vm-setup-verify")
                    .unwrap_or_else(|problem| panic!("{}: {problem}\n{stderr}", row.name));
                assert_eq!(oci_reference(config), fixture_sdk_reference(row.expected));
                assert!(
                    stderr.contains("booting verify sandbox")
                        || stderr.contains(
                            "booting the verification sandbox from the default boot image: the registry may be unreachable or the content unavailable"
                        ),
                    "{stderr}"
                );
            } else {
                check_pull_acquisition(&stderr, row.expected)
                    .unwrap_or_else(|problem| panic!("{} ({verb}): {problem}\n{stderr}", row.name));
                assert!(
                    configs.is_empty(),
                    "refresh must not build a sandbox: {stderr}"
                );
            }
            assert_eq!(
                harness.decoy_log(&decoys),
                "",
                "{} ({verb}): no builder calls",
                row.name
            );
        }

        // --- doctor (no `--image`): rows without a typed override only ---
        if row.cli.is_none() {
            let harness = Harness::warm();
            write_image_tiers(
                &harness,
                ImageTiers {
                    user: row.user,
                    project: row.project,
                    declares_tool: false,
                },
            );
            let mut envs: Vec<(&str, &str)> = vec![("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())];
            if let Some(env) = row.env {
                envs.push(("AGENT_VM_IMAGE_TAG", env));
            }
            let out = harness.builtin(&["doctor"], &envs);
            let stdout = stdout_of(&out);
            if row.expected == default_ref() {
                assert!(
                    stdout.contains(
                        "selected (without --image): not selected; initial recommendation ["
                    ),
                    "{} (doctor): default selected row missing:\n{stdout}",
                    row.name
                );
            } else {
                assert!(
                    stdout.contains(&format!(
                        "selected (without --image): {} (from {}",
                        row.expected, row.source
                    )),
                    "{} (doctor): selected row missing:\n{stdout}",
                    row.name
                );
            }
        }
    }
}

#[test]
fn image_whitespace_and_empty_values_do_not_fall_through() {
    // Whitespace env values are PRESENT, not unset or trimmed: they are
    // retained as the environment override, and acquisition/parsing may fail
    // before a JSON dump. There must be no fallback to U/P/D and no builder.
    for present in [" ", "\t", " localhost:1/env:latest "] {
        let harness = Harness::new();
        write_image_tiers(
            &harness,
            ImageTiers {
                user: Some(USER_REF),
                project: Some(PROJECT_REF),
                declares_tool: true,
            },
        );
        let decoys = harness.builder_decoys();
        let mut cmd = harness.command_with_decoys(&decoys);
        cmd.env("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())
            .env("AGENT_VM_IMAGE_TAG", present);
        let out = Harness::run_on(cmd, &["probe"]);
        let stderr = stderr_of(&out);
        assert!(
            !out.status.success(),
            "{present:?} must fail acquisition:\n{stderr}"
        );
        assert!(
            !stderr.contains(USER_REF)
                && !stderr.contains(PROJECT_REF)
                && !stderr.contains(default_ref()),
            "{present:?} fell through to a lower tier:\n{stderr}"
        );
        assert!(
            harness.decoy_log(&decoys).is_empty(),
            "{present:?}: no builder calls"
        );

        // image pull and setup treat it the same way.
        for verb in ACQUISITION_VERBS {
            let harness = Harness::new();
            write_image_tiers(
                &harness,
                ImageTiers {
                    user: Some(USER_REF),
                    project: Some(PROJECT_REF),
                    declares_tool: false,
                },
            );
            let decoys = harness.builder_decoys();
            let mut cmd = harness.command_with_decoys(&decoys);
            cmd.env("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())
                .env("AGENT_VM_IMAGE_TAG", present);
            let out = Harness::run_on(cmd, verb);
            let verb = verb_name(verb);
            let stderr = stderr_of(&out);
            assert!(
                !out.status.success(),
                "{present:?} ({verb}) must fail:\n{stderr}"
            );
            assert!(
                harness.decoy_log(&decoys).is_empty(),
                "{present:?} ({verb}): no builder calls"
            );
        }

        // doctor reports the retained env override, not a lower tier.
        let harness = Harness::new();
        write_image_tiers(
            &harness,
            ImageTiers {
                user: Some(USER_REF),
                project: Some(PROJECT_REF),
                declares_tool: false,
            },
        );
        let out = harness.builtin(
            &["doctor"],
            &[
                ("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref()),
                ("AGENT_VM_IMAGE_TAG", present),
            ],
        );
        let stdout = stdout_of(&out);
        assert!(
            stdout.contains("(from env AGENT_VM_IMAGE_TAG)"),
            "{present:?} (doctor): env override not selected:\n{stdout}"
        );
    }

    // A typed `--image ' ref '` retains the exact argument, not a trimmed ref.
    let harness = Harness::new();
    harness.write_project(&format!("image = \"{PROJECT_REF}\"\n{PROBE_TOOL}"));
    let spaced = " localhost:1/cli:latest ";
    let out = harness.launch_argv(
        "probe",
        &["--image", spaced],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains(spaced),
        "the typed value must be retained exactly:\n{stderr}"
    );
    assert!(
        !stderr.contains("(from project config"),
        "must not fall through:\n{stderr}"
    );

    // A typed empty `--image ''` fails at the override boundary even with valid
    // lower tiers.
    let harness = Harness::new();
    write_image_tiers(
        &harness,
        ImageTiers {
            user: Some(USER_REF),
            project: Some(PROJECT_REF),
            declares_tool: true,
        },
    );
    let out = harness.launch_argv(
        "probe",
        &["--image", ""],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    assert!(!out.status.success(), "a typed empty --image must fail");
    let stderr = stderr_of(&out);
    assert!(stderr.contains("must not be empty"), "{stderr}");
    assert!(
        !stderr.contains(CONFIG_MARKER),
        "must fail before building a config:\n{stderr}"
    );
}

#[test]
fn config_images_reject_local_paths_and_empty_values() {
    // The values are TOML literals, so a tab/newline is expressed with escapes.
    let bad_values = [
        "\"\"",
        "\" \"",
        "\"\\t\"",
        "\" localhost:1/user:latest \"",
        "\"/\"",
        "\"./rootfs\"",
        "\"../rootfs\"",
        "\".\"",
        "\"..\"",
        "\"/tmp/img.disk\"",
        "\"a\\nb\"",
    ];
    for value in bad_values {
        // user tier
        let harness = Harness::new();
        harness.write_user(&format!("image = {value}\n"));
        let out = harness.launch_argv("shell", &[], &[]);
        let stderr = stderr_of(&out);
        assert!(
            !out.status.success(),
            "user image {value} must fail:\n{stderr}"
        );
        assert!(stderr.contains("image"), "user image {value}: {stderr}");
        assert!(
            !stderr.contains("==> Boot image"),
            "user image {value} must not select an image:\n{stderr}"
        );

        // project tier
        let harness = Harness::new();
        harness.write_project(&format!("image = {value}\n"));
        let out = harness.launch_argv("shell", &[], &[]);
        let stderr = stderr_of(&out);
        assert!(
            !out.status.success(),
            "project image {value} must fail:\n{stderr}"
        );
        assert!(stderr.contains("image"), "project image {value}: {stderr}");

        // doctor still renders its sections and exits nonzero.
        let harness = Harness::new();
        harness.write_project(&format!("image = {value}\n"));
        let out = harness.builtin(&["doctor"], &[]);
        let stdout = stdout_of(&out);
        assert!(
            !out.status.success(),
            "doctor must exit nonzero for image {value}"
        );
        assert!(
            stdout.contains("==> boot image"),
            "doctor sections render for {value}:\n{stdout}"
        );
        assert!(
            stdout.contains("could not be read"),
            "doctor explains the load failure for {value}:\n{stdout}"
        );
    }

    // An invalid lower tier is still an error when a higher source is set:
    // precedence is not permission to skip config validation.
    let harness = Harness::new();
    harness.write_project("image = \"/\"\n");
    let out = harness.launch_argv(
        "shell",
        &["--image", CLI_REF],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    assert!(
        !out.status.success(),
        "an invalid project image must still fail with a higher source"
    );
}

/// The tool rows `doctor` renders, in order (`  1. dsh -> "dsh"; …`).
fn doctor_tool_order(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let rest = line.trim_start().split_once(". ")?.1;
            let name = rest.split_whitespace().next()?;
            rest.contains("->").then(|| name.to_string())
        })
        .collect()
}

/// The launch verbs listed in a clap `Commands:` block, in order, excluding
/// the fixed built-ins. Command entries start with exactly two spaces;
/// wrapped description lines are indented further.
fn help_tool_order(text: &str) -> Vec<String> {
    // Fixed built-ins, including the direct runner (`run`, #398): the point of
    // this helper is the *catalog* launch verbs and their order.
    const BUILTINS: [&str; 11] = [
        "setup",
        "msb",
        "clipboard",
        "doctor",
        "secret",
        "image",
        "tools",
        // `access` (ADR-0064) and `config` (#739) are built-in reports, not
        // catalog launch verbs.
        "access",
        "config",
        "run",
        "help",
    ];
    let mut out = Vec::new();
    let mut in_commands = false;
    for line in text.lines() {
        let trimmed = line.trim_end();
        if trimmed == "Commands:" {
            in_commands = true;
            continue;
        }
        if in_commands && trimmed == "Options:" {
            break;
        }
        if !in_commands || !line.starts_with("  ") || line.starts_with("   ") {
            continue;
        }
        let token = line.split_whitespace().next().unwrap_or("");
        if !token.is_empty() && !BUILTINS.contains(&token) {
            out.push(token.to_string());
        }
    }
    out
}

#[test]
fn image_only_config_offers_only_the_shell_fallback() {
    // Launch selection and the full normalized config are asserted by
    // `driven::catalog::image_only_config_offers_only_the_shell_fallback`; this
    // leaf keeps the help/doctor verb lists and the undeclared-agent refusal.
    let variants: [(&str, Option<&str>, Option<&str>, bool); 4] = [
        ("user only", Some(PROJECT_REF), None, false),
        ("project only", None, Some(PROJECT_REF), false),
        ("both tiers", Some(PROJECT_REF), Some(PROJECT_REF), false),
        ("project with tools=[]", None, Some(PROJECT_REF), true),
    ];
    for (name, user, project, explicit_empty) in variants {
        let harness = Harness::warm();
        if let Some(user) = user {
            harness.write_user(&format!("image = \"{user}\"\n"));
        }
        let mut body = String::new();
        if let Some(project) = project {
            body.push_str(&format!("image = \"{project}\"\n"));
        }
        if explicit_empty {
            body.push_str("tools = []\n");
        }
        if !body.is_empty() {
            harness.write_project(&body);
        }

        // Help and doctor offer the one fallback verb, and no agent.
        let help = harness.builtin(&["--help"], &[]);
        assert_eq!(
            help_tool_order(&stdout_of(&help)),
            ["shell"],
            "{name}: help verb list"
        );
        let doctor = harness.builtin(&["doctor"], &[]);
        assert_eq!(
            doctor_tool_order(&stdout_of(&doctor)),
            ["shell"],
            "{name}: doctor verb list"
        );
        let claude = harness.launch_argv(
            "claude",
            &[],
            &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
        );
        assert!(
            !claude.status.success(),
            "{name}: an undeclared agent must not launch"
        );
        let refusal = stderr_of(&claude);
        assert!(
            !refusal.contains(CONFIG_MARKER),
            "{name}: an undeclared agent must not boot: {refusal}"
        );
        // Exit 2 and the commands that declare it (#750 AC2): the refusal names
        // both, and names no destination the launcher never read.
        assert_eq!(claude.status.code(), Some(2), "{name}: {refusal}");
        assert!(
            refusal.contains("\"claude\" is not configured"),
            "{name}: {refusal}"
        );
        assert!(
            refusal.contains("agent-vm tools print claude >> ~/.config/agent-vm/config.toml"),
            "{name}: {refusal}"
        );
    }

    // A user image-only tier plus project custom tools: the project tools are
    // the catalog (ADR-0015), and a declaration list without `claude` refuses it
    // before any boot.
    let harness = Harness::warm();
    harness.write_user(&format!("image = \"{USER_REF}\"\n"));
    harness.write_project(&format!(
        "image = \"{PROJECT_REF}\"\n[[tools]]\nname = \"hello\"\ncommand = \"hello-258\"\n"
    ));
    let claude = harness.launch_argv(
        "claude",
        &[],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    assert!(
        !claude.status.success() && !stderr_of(&claude).contains(CONFIG_MARKER),
        "a project declaration list without `claude` must refuse it before any boot: {}",
        stderr_of(&claude)
    );
}

#[test]
fn custom_catalog_and_tool_edits_do_not_change_the_boot_image() {
    let harness = Harness::warm();
    harness.write_project(
        "[[tools]]\nname = \"hello\"\ncommand = \"hello-258\"\nargs = [\"probe\", \"two words\"]\n",
    );

    // No image configured: both the custom verb and the shell fallback choose
    // the default boot image.
    for tool in ["hello", "shell"] {
        let out = harness.launch_argv(tool, &[], &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())]);
        assert_eq!(
            oci_reference(&debug_config_json(&stderr_of(&out))),
            REDACTED_DEFAULT_MARKER,
            "{tool}"
        );
    }
    // Select the project image: both verbs choose it.
    harness.write_project(
        "image = \"localhost:1/project:latest\"\n[[tools]]\nname = \"hello\"\ncommand = \"hello-258\"\nargs = [\"probe\", \"two words\"]\n",
    );
    for tool in ["hello", "shell"] {
        let out = harness.launch_argv(tool, &[], &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())]);
        assert_eq!(
            oci_reference(&debug_config_json(&stderr_of(&out))),
            fixture_sdk_reference(PROJECT_REF),
            "{tool}"
        );
    }

    // Edit the declaration (command/args/env), add and reorder tools: the
    // selection stays P, and the changed tool behavior is observable.
    harness.write_project(
        "image = \"localhost:1/project:latest\"\n\
         [[tools]]\nname = \"second\"\ncommand = \"second-258\"\n\
         [[tools]]\nname = \"hello\"\ncommand = \"hello-edited\"\nargs = [\"one\"]\nenv = { AVM_EDIT = \"yes\" }\n",
    );
    let edited = harness.launch_argv(
        "hello",
        &[],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    let stderr = stderr_of(&edited);
    assert_eq!(
        oci_reference(&debug_config_json(&stderr)),
        fixture_sdk_reference(PROJECT_REF)
    );
    // The edited command line and published env are asserted by
    // `driven::catalog::custom_catalog_and_tool_edits_do_not_change_the_boot_image`;
    // this leaf keeps the acquired digest and redaction legs.

    // Remove the second tool; selection is unchanged.
    harness.write_project(
        "image = \"localhost:1/project:latest\"\n[[tools]]\nname = \"hello\"\ncommand = \"hello-edited\"\n",
    );
    let out = harness.launch_argv(
        "hello",
        &[],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    assert_eq!(
        oci_reference(&debug_config_json(&stderr_of(&out))),
        fixture_sdk_reference(PROJECT_REF)
    );
}

#[test]
fn help_doctor_pull_setup_and_launch_agree_on_image_selection() {
    let harness = Harness::warm();
    harness.write_user(&format!("image = \"{USER_REF}\"\n"));
    harness.write_project(&format!(
        "image = \"{PROJECT_REF}\"\n[[tools]]\nname = \"hello\"\ncommand = \"hello-258\"\n"
    ));

    // The verb list agrees between `--help` and `doctor` (hello then shell, no
    // shipped agent verbs, since the project replaced the defaults).
    let help = stdout_of(&harness.builtin(&["--help"], &[]));
    let doctor = stdout_of(&harness.builtin(&["doctor"], &[]));
    assert_eq!(
        help_tool_order(&help),
        vec!["hello".to_string(), "shell".to_string()],
        "help verbs"
    );
    assert_eq!(
        doctor_tool_order(&doctor),
        vec!["hello".to_string(), "shell".to_string()],
        "doctor verbs"
    );

    // Every launch/builtin help path exposes the same precedence text and env
    // binding, and none of the removed image/build flags.
    let tool_help = harness.builtin(&["help", "hello"], &[]);
    assert!(tool_help.status.success());
    assert!(stdout_of(&tool_help).contains("tool arguments are forwarded verbatim"));
    let mut paths: Vec<(&str, Output)> = vec![
        ("--help", harness.builtin(&["--help"], &[])),
        (
            "image pull --help",
            harness.builtin(&["image", "pull", "--help"], &[]),
        ),
        ("setup --help", harness.builtin(&["setup", "--help"], &[])),
    ];
    for (what, out) in paths.drain(..) {
        let text = stdout_of(&out);
        assert!(
            out.status.success(),
            "{what} must exit 0:\n{text}\n{}",
            stderr_of(&out)
        );
        assert!(
            text.contains("--image"),
            "{what} must document --image:\n{text}"
        );
        assert!(
            text.contains("AGENT_VM_IMAGE_TAG"),
            "{what} must bind AGENT_VM_IMAGE_TAG:\n{text}"
        );
        for removed in ["--base-image", "--layer"] {
            assert!(
                !text.contains(removed),
                "{what} must not mention {removed}:\n{text}"
            );
        }
    }
}

/// S4: `image pull` is a boot-free, in-use-target verb. Its own argument
/// metadata (not the launch `ImageArgs`) owns `--image`'s help, and both the
/// flag help and the subcommand help must state the operation/holder contract,
/// the unheld-default adoption substitution and the filter/refusal rule. The
/// `set-default` control keeps its own acquisition wording.
#[test]
fn image_pull_help_describes_in_use_targets_not_booting() {
    let harness = Harness::new();
    const SHORT: &str = "Pull one in-use OCI reference without changing boot selection";
    const PULL_SHORT: &str = "Pull this project's in-use OCI references without booting a VM";
    const PULL_LONG: &str = "Re-resolve and approve the ambient boot operation and all recorded boot/output holders without asking. When adopting the host default, that operation acquires it instead of the old unheld project default; a held old default is pulled independently. A project config `dockerfile` is a launch build, not a reference: a bare pull prints \"launch build: nothing to pull\" and pulls only the held references. Use --image REF to pull one in-use reference without changing selection or adopting a default. Keep successful approvals if another target fails; exit 1 if any target fails.";
    const FLAG_LONG: &str = "Pull one OCI reference currently in use by this project on the host platform, without changing boot selection or adopting a default.\n\nWithout --image, pull the ambient boot operation and all recorded boot/output holders. When adopting the host default, that operation supersedes the old unheld project default; a held old default is pulled independently. A project config `dockerfile` is a launch build rather than a reference, so a bare pull prints \"launch build: nothing to pull\" and pulls only the held references; with --image it is no ambient reference at all. AGENT_VM_IMAGE_TAG selects the ambient boot reference; it does not restrict the pull to one target. An empty value counts as unset. A reference outside this set is refused; use setup --image REF --no-verify to acquire a new boot reference. See USAGE.md → \"Pulling in-use images\".";
    for args in [
        vec!["image", "pull", "-h"],
        vec!["image", "pull", "--help"],
        vec!["help", "image", "pull"],
    ] {
        let out = harness.builtin(&args, &[]);
        let text = stdout_of(&out);
        assert!(
            out.status.success(),
            "{args:?} must exit 0:\n{text}\n{}",
            stderr_of(&out)
        );
        // Help output wraps at the terminal width, so the pinned text is
        // compared with runs of whitespace collapsed.
        let flat = flatten(&text);
        assert!(
            !text.contains("Boot this image"),
            "{args:?} must not describe pull as a launch:\n{text}"
        );
        assert!(
            !text.contains("instead of the configured selection"),
            "{args:?} must not promise a selection override:\n{text}"
        );
        let long = args.contains(&"--help") || args[0] == "help";
        if long {
            assert!(
                flat.contains(&flatten(FLAG_LONG)),
                "{args:?} must carry the exact long flag help:\n{text}"
            );
            assert!(
                flat.contains(&flatten(PULL_LONG)),
                "{args:?} must carry the exact pull subcommand help:\n{text}"
            );
        } else {
            assert!(
                flat.contains(&flatten(SHORT)),
                "{args:?} must carry the exact short flag help:\n{text}"
            );
            assert!(
                flat.contains(&flatten(PULL_SHORT)),
                "{args:?} must carry the exact pull short help:\n{text}"
            );
        }
    }
    // #617: no surface of the verb itself may still say "refresh". The rename
    // removed the old spelling rather than aliasing it, so help that still
    // mentioned it would be the only surviving trace.
    let image_group_help = stdout_of(&harness.builtin(&["image", "--help"], &[]));
    let pull_help = stdout_of(&harness.builtin(&["image", "pull", "--help"], &[]));
    for text in [&image_group_help, &pull_help] {
        assert!(!text.to_lowercase().contains("refresh"), "{text}");
    }
}

/// #737: `image set-default`'s own leaf help names this project's config as the
/// destination, keeps every other setting, writes no approval and promises no
/// host-wide starting choice. Its own test, so a pull-help change and a
/// set-default-help change fail separately.
#[test]
fn image_set_default_help_names_the_project_config_it_writes() {
    let harness = Harness::new();
    let set_default = stdout_of(&harness.builtin(&["image", "set-default", "--help"], &[]));
    let flattened = flatten(&set_default);
    assert!(
        flattened.contains("this project's boot image in its project config"),
        "set-default's help names the project config it writes:\n{set_default}"
    );
    assert!(
        flattened.contains("projects/<project-id>/config.toml"),
        "set-default's help names the file:\n{set_default}"
    );
    assert!(
        flattened.contains("keeping every other setting"),
        "set-default's help promises a narrow edit:\n{set_default}"
    );
    assert!(
        flattened.contains("No approval is written"),
        "set-default's help says it writes no approval:\n{set_default}"
    );
    assert!(
        !flattened.contains("starting default for projects that have none yet"),
        "the host-wide starting choice is gone:\n{set_default}"
    );
    assert!(
        !set_default.contains("instead of the configured selection"),
        "set-default must not inherit pull's override wording:\n{set_default}"
    );
}

/// Collapse every whitespace run to one space, so a pinned help sentence can be
/// compared with output clap wrapped at the current terminal width.
fn flatten(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Run one of [`ACQUISITION_VERBS`] so that it really acquires `reference`:
/// `setup` takes `--image`, while `image pull` needs the reference to be its
/// ambient selection because `--image` only filters references already in use.
fn acquisition_row(harness: &Harness, verb: &[&str], reference: &str) -> Output {
    if verb_name(verb) == "image pull" {
        harness.builtin(verb, &[("AGENT_VM_IMAGE_TAG", reference)])
    } else {
        let mut argv = verb.to_vec();
        argv.extend_from_slice(&["--image", reference]);
        harness.builtin(&argv, &[])
    }
}

/// `doctor` reports the boot image but has no `--image` of its own: a launch's
/// typed override must not become reachable through it, so the flag stays an
/// ordinary clap usage error (exit 2) and neither `doctor --help` nor the
/// doctor command advertises it. This pins the "no `doctor --image` API"
/// boundary that the shared `ImageArgs` flatten would silently break if it were
/// added to `doctor`.
#[test]
fn doctor_does_not_accept_an_image_flag() {
    let harness = Harness::new();
    let out = harness.builtin(&["doctor", "--image", CLI_REF], &[]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "doctor must reject --image as a usage error:\nstdout:\n{}\nstderr:\n{}",
        stdout_of(&out),
        stderr_of(&out)
    );
    let help = stdout_of(&harness.builtin(&["doctor", "--help"], &[]));
    assert!(
        !help.contains("--image"),
        "doctor --help must not advertise --image:\n{help}"
    );
    assert!(
        !help.contains("AGENT_VM_IMAGE_TAG"),
        "doctor does not bind AGENT_VM_IMAGE_TAG through clap:\n{help}"
    );
}

#[test]
fn refresh_and_setup_reject_removed_composition_flags_as_usage_errors() {
    // `image pull`/`setup` have no trailing positional, so every removed
    // composition flag is an ordinary clap usage error (exit 2) on both verbs.
    for verb in ACQUISITION_VERBS {
        for argv in [
            vec!["--layer", "/tmp/x"],
            vec!["--base-image", "x"],
            // `--yes` is removed from the two explicit update verbs, so passing
            // it is a nested usage error there; `setup` has none, and the old
            // global `-y` remains gone. (`image pull --yes` is asserted below
            // as rejected.)
            vec!["-y"],
        ] {
            if verb_name(verb) == "setup" && argv == ["-y"] {
                // covered by the loop body; `setup --yes` is asserted below
            }
            let harness = Harness::new();
            let mut full = verb.to_vec();
            full.extend_from_slice(&argv);
            let out = harness.builtin(&full, &[]);
            let verb = verb_name(verb);
            assert_eq!(
                out.status.code(),
                Some(2),
                "{verb} {argv:?} must exit 2:\n{}",
                stderr_of(&out)
            );
            assert!(
                stderr_of(&out).contains("unexpected argument"),
                "{verb} {argv:?}: {}",
                stderr_of(&out)
            );
        }
    }
    // No verb has `--yes` any more (B4): the explicit command is the consent,
    // so both removed flags are ordinary usage errors.
    let harness = Harness::new();
    for argv in [
        vec!["image", "pull", "--yes"],
        vec!["image", "set-default", "--image", CLI_REF, "--yes"],
        vec!["setup", "--yes"],
    ] {
        let refused = harness.builtin(&argv, &[]);
        assert_eq!(
            refused.status.code(),
            Some(2),
            "{argv:?}: {}",
            stderr_of(&refused)
        );
        assert!(
            stderr_of(&refused).contains("unexpected argument"),
            "{argv:?}: {}",
            stderr_of(&refused)
        );
    }
}

/// Every token after the verb is forwarded verbatim (ADR-0042).
#[test]
fn launch_forwards_tool_arguments_verbatim() {
    let cases: [(Vec<&str>, &str); 6] = [
        (vec!["--layer", "/tmp/x"], "/bin/echo --layer /tmp/x"),
        (vec!["--base-image", "x"], "/bin/echo --base-image x"),
        (vec!["--yes"], "/bin/echo --yes"),
        (vec!["-y"], "/bin/echo -y"),
        (
            vec!["--mount", "/x", "--help"],
            "/bin/echo --mount /x --help",
        ),
        (
            vec!["--", "--layer", "/tmp/x"],
            "/bin/echo -- --layer /tmp/x",
        ),
    ];
    for (argv, expected) in cases {
        let harness = Harness::warm();
        harness.write_project(&format!("image = \"{PROJECT_REF}\"\n{PROBE_TOOL}"));
        let decoys = harness.builder_decoys();
        let mut cmd = harness.command_with_decoys(&decoys);
        cmd.env("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref());
        let mut full = vec!["probe"];
        full.extend_from_slice(&argv);
        let out = Harness::run_on(cmd, &full);
        let stderr = stderr_of(&out);
        assert_ne!(
            out.status.code(),
            Some(2),
            "probe {argv:?} must not be a usage error:\n{stderr}"
        );
        assert!(
            !stderr.contains("no longer supported") && !stderr.contains("migrat"),
            "probe {argv:?} must emit no migration advice:\n{stderr}"
        );
        assert_eq!(
            oci_reference(&debug_config_json(&stderr)),
            fixture_sdk_reference(PROJECT_REF)
        );
        assert_eq!(
            // Image preparation rewrites the image only, never tool arguments.
            debug_guest_command(&stderr),
            expected,
            "probe {argv:?} must forward its args verbatim to the tool:\n{stderr}"
        );
        assert!(
            harness.decoy_log(&decoys).is_empty(),
            "probe {argv:?}: no builder calls"
        );
    }
}

#[test]
fn the_removed_layer_config_field_is_a_schema_error() {
    // The removed `layer` config field fails ordinary schema parsing, with
    // redacted guidance (no value echoed, no migration advice).
    for body in [
        "[[tools]]\nname = \"t\"\ncommand = \"t\"\nlayer = { builtin = \"claude\" }\n",
        "[[tools]]\nname = \"t\"\ncommand = \"t\"\nlayer = { path = \"x\" }\n",
    ] {
        let harness = Harness::new();
        harness.write_project(body);
        let out = harness.launch_argv("t", &[], &[]);
        let stderr = stderr_of(&out);
        assert!(
            !out.status.success(),
            "a `layer` field must fail the launch"
        );
        // The schema error's wording is asserted in `driven`; the redaction
        // contract — no migration advice reaches the user — is process evidence.
        assert!(
            !stderr.contains("migrat") && !stderr.contains("no longer supported"),
            "no migration advice:\n{stderr}"
        );
    }
}

#[test]
fn broken_config_pull_and_setup_explain_the_image_fallback() {
    // A malformed user config leaves the configured image tiers unknown. The
    // recovery builtins select the explicit source or the default, warn, and
    // never fabricate a user/project image.
    let broken = "this is not = = toml\n";
    for (cli, env, expected) in [
        (Some(CLI_REF), None, CLI_REF),
        (None, Some(ENV_REF), ENV_REF),
        (None, None, default_ref()),
    ] {
        for verb in ACQUISITION_VERBS {
            let harness = Harness::new();
            harness.write_user(broken);
            let mut envs: Vec<(&str, &str)> = vec![("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())];
            if let Some(env) = env {
                envs.push(("AGENT_VM_IMAGE_TAG", env));
            }
            let mut args: Vec<&str> = verb.to_vec();
            if verb_name(verb) == "image pull" {
                // Refresh's `--image` is a target filter, and a fresh reference
                // in a broken catalog has no membership evidence. The same
                // reference is supplied as the ambient selection instead, which
                // is the allowed broken-configuration recovery.
                if let Some(cli) = cli {
                    envs.push(("AGENT_VM_IMAGE_TAG", cli));
                }
            } else if let Some(cli) = cli {
                args.push("--image");
                args.push(cli);
            }
            let out = harness.builtin(&args, &envs);
            let verb = verb_name(verb);
            let stderr = stderr_of(&out);
            let stdout = stdout_of(&out);
            if verb == "image pull" && cli.is_none() && env.is_none() {
                // R8/B9 (#541): a bare refresh refuses the default-tier
                // fall-through, so nothing is acquired or approved.
                assert_eq!(out.status.code(), Some(1), "{verb}: {stderr}");
                assert!(
                    stderr.contains("does not fall back to the default boot image"),
                    "{verb}: {stderr}"
                );
                assert!(
                    !harness.selection_exists() && !harness.pins_exists(),
                    "{verb} must write nothing"
                );
                continue;
            }
            assert!(
                stdout.contains("configured image settings could not be read"),
                "{verb} must warn about the unreadable image config:\n{stdout}\n{stderr}"
            );
            check_pull_acquisition(&stderr, expected)
                .unwrap_or_else(|problem| panic!("{verb}: {problem}\n{stderr}"));
            assert!(
                !stdout.contains(USER_REF) && !stdout.contains(PROJECT_REF),
                "{verb} must not fabricate a configured image:\n{stdout}"
            );
            if verb == "setup" {
                // R3 (#541): a setup made while the configuration is unreadable
                // never establishes the project's default.
                assert!(
                    !harness.defaults_record_exists(),
                    "{verb} must not establish a project default:\n{stdout}"
                );
            }
        }
    }

    // A dangling `tools` reference is a catalog error. A readable `image` still
    // survives for setup and doctor; a bare refresh refuses, because its tool
    // configuration could not be read (R8, #541).
    let harness = Harness::new();
    harness.write_project(&format!(
        "image = \"{PROJECT_REF}\"\n[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"nope\"]\n"
    ));
    for verb in ACQUISITION_VERBS {
        let out = harness.builtin(verb, &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())]);
        let stderr = stderr_of(&out);
        if verb_name(verb) == "image pull" {
            assert_eq!(out.status.code(), Some(1), "{stderr}");
            assert!(
                stderr.contains("does not fall back to the default boot image"),
                "{stderr}"
            );
            continue;
        }
        check_pull_acquisition(&stderr, PROJECT_REF)
            .unwrap_or_else(|problem| panic!("{}: {problem}\n{stderr}", verb_name(verb)));
    }
    let doctor = stdout_of(&harness.builtin(
        &["doctor"],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    ));
    assert!(
        doctor.contains(&format!("selected (without --image): {PROJECT_REF}")),
        "doctor keeps the readable image:\n{doctor}"
    );
    // The launch still reports the tool-resolution error.
    let launch = harness.launch_argv("t", &[], &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())]);
    let launch_stderr = stderr_of(&launch);
    assert!(!launch.status.success());
    assert!(
        launch_stderr.contains(TYPO_REFERENCE_SENTENCE),
        "{launch_stderr}"
    );
}

#[test]
fn failed_image_acquisition_never_invokes_a_builder() {
    // Each source selects a distinct bogus loopback ref; the launch exits
    // nonzero after the config dump, the dump has the exact reference, and the
    // builder decoys were never called.
    struct ImgSource {
        name: &'static str,
        cli: Option<&'static str>,
        env: Option<&'static str>,
        user: Option<&'static str>,
        project: Option<&'static str>,
    }
    let sources = [
        ImgSource {
            name: "command line",
            cli: Some(CLI_REF),
            env: None,
            user: None,
            project: None,
        },
        ImgSource {
            name: "env",
            cli: None,
            env: Some(ENV_REF),
            user: None,
            project: None,
        },
        ImgSource {
            name: "user",
            cli: None,
            env: None,
            user: Some(USER_REF),
            project: None,
        },
        ImgSource {
            name: "project",
            cli: None,
            env: None,
            user: None,
            project: Some(PROJECT_REF),
        },
        ImgSource {
            name: "default",
            cli: None,
            env: None,
            user: None,
            project: None,
        },
    ];
    for ImgSource {
        name,
        cli,
        env,
        user,
        project,
    } in sources
    {
        let harness = Harness::new();
        write_image_tiers(
            &harness,
            ImageTiers {
                user,
                project,
                declares_tool: true,
            },
        );
        let decoys = harness.builder_decoys();
        let mut cmd = harness.command_with_decoys(&decoys);
        cmd.env("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref());
        if let Some(env) = env {
            cmd.env("AGENT_VM_IMAGE_TAG", env);
        }
        let mut argv = vec![];
        if let Some(cli) = cli {
            argv.push("--image");
            argv.push(cli);
        }
        argv.push("probe");
        let out = Harness::run_on(cmd, &argv);
        let stderr = stderr_of(&out);
        assert_cold_preparation_failure(&harness, &out);
        assert!(
            stderr.contains("preparing the boot image"),
            "{name}: {stderr}"
        );
        assert!(
            harness.decoy_log(&decoys).is_empty(),
            "{name}: no builder calls"
        );
    }
}

/// The former layer directories' plan equality and selected reference are
/// asserted by `driven::catalog::former_layer_directories_are_inert`; this leaf
/// keeps the real acquisition digest, no-builder and no-migration process legs.
#[test]
fn former_layer_directories_are_inert() {
    let harness = Harness::warm();
    harness.write_project(&format!("image = \"{PROJECT_REF}\"\n{PROBE_TOOL}"));
    let decoys = harness.builder_decoys();

    let run = |envs: &[(&str, &str)]| {
        let mut cmd = harness.command_with_decoys(&decoys);
        cmd.env("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref());
        for (key, value) in envs {
            cmd.env(key, value);
        }
        Harness::run_on(cmd, &["probe"])
    };

    let baseline = run(&[]);
    assert_eq!(
        oci_reference(&debug_config_json(&stderr_of(&baseline))),
        fixture_sdk_reference(PROJECT_REF)
    );

    // Deliberately invalid Dockerfiles: accidental parsing/discovery cannot
    // silently succeed.
    let poison = harness
        .project_root
        .join(".agent-vm/layers/10-poison/Dockerfile");
    let nested = harness
        .project_root
        .join(".agent-vm/layers/10-poison/sub/deeper/Dockerfile");
    let legacy = harness.project_root.join(".agent-vm/layer/Dockerfile");
    write(&poison, "!! not a dockerfile\n");
    write(&nested, "&& also not\n");
    write(&legacy, "?? legacy\n");
    let dangling = harness
        .project_root
        .join(".agent-vm/layers/10-poison/dangling");
    std::os::unix::fs::symlink("nowhere-at-all", &dangling).unwrap();

    let poisoned = run(&[]);
    assert_eq!(
        oci_reference(&debug_config_json(&stderr_of(&poisoned))),
        fixture_sdk_reference(PROJECT_REF)
    );
    assert!(
        harness.decoy_log(&decoys).is_empty(),
        "former dirs: no builder calls"
    );

    // The former directory content is byte-identical afterward (no cleanup or
    // migration ran).
    assert_eq!(
        std::fs::read_to_string(&poison).unwrap(),
        "!! not a dockerfile\n"
    );
    assert_eq!(std::fs::read_to_string(&legacy).unwrap(), "?? legacy\n");
    assert!(dangling.is_symlink());

    // Stale env vars no longer affect selection or error.
    for (key, value) in [
        ("AGENT_VM_BASE_IMAGE", "ghcr.io/x/y:z"),
        ("AGENT_VM_LAYER", ""),
        ("AGENT_VM_LAYER", "/tmp/x"),
        ("AGENT_VM_YES", "1"),
    ] {
        let out = run(&[(key, value)]);
        let stderr = stderr_of(&out);
        assert_eq!(
            oci_reference(&debug_config_json(&stderr)),
            fixture_sdk_reference(PROJECT_REF),
            "{key}={value:?} must not change selection"
        );
        assert!(
            !stderr.contains("no longer supported"),
            "{key}={value:?} must not error:\n{stderr}"
        );
    }
    assert!(
        harness.decoy_log(&decoys).is_empty(),
        "stale env: no builder calls"
    );
}

/// Run one acquisition precedence row and return its stderr, or an error if the
/// actual native acquisition's reference is not the selected one. Used by the
/// two independent mutation targets below (they run separately so a refresh
/// failure cannot hide a setup failure).
fn run_builtin_acquisition(row: &Precedence, verb: &[&str]) -> Result<String, String> {
    let harness = Harness::new();
    write_image_tiers(
        &harness,
        ImageTiers {
            user: row.user,
            project: row.project,
            declares_tool: false,
        },
    );
    let decoys = harness.builder_decoys();
    let mut cmd = harness.command_with_decoys(&decoys);
    cmd.env("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref());
    if let Some(env) = row.env {
        cmd.env("AGENT_VM_IMAGE_TAG", env);
    }
    let mut argv = verb.to_vec();
    let refresh = verb_name(verb) == "image pull";
    if let Some(cli) = row.cli {
        if refresh {
            // Refresh has no selection override: its `--image` is a target
            // filter, so the same reference is supplied as the ambient
            // selection and the unfiltered acquisition is proven to be the
            // selected one.
            cmd.env("AGENT_VM_IMAGE_TAG", cli);
        } else {
            argv.push("--image");
            argv.push(cli);
        }
    }
    let verb = verb_name(verb);
    let out = Harness::run_on(cmd, &argv);
    let stderr = delivered(&out);
    if out.status.success() {
        return Err(format!("{verb} unexpectedly succeeded:\n{stderr}"));
    }
    check_pull_acquisition(&stderr, row.expected)?;
    let log = harness.decoy_log(&decoys);
    if !log.is_empty() {
        return Err(format!("{verb} invoked a builder: {log}"));
    }
    Ok(stderr)
}

#[test]
fn refresh_uses_the_actual_selected_reference() {
    for row in precedence_rows() {
        run_builtin_acquisition(&row, &["image", "pull"])
            .unwrap_or_else(|problem| panic!("{} (image pull): {problem}", row.name));
    }
}

#[test]
fn setup_pull_uses_the_actual_selected_reference() {
    for row in precedence_rows() {
        run_builtin_acquisition(&row, &["setup"])
            .unwrap_or_else(|problem| panic!("{} (setup): {problem}", row.name));
    }
}

/// A present but non-Unicode `AGENT_VM_IMAGE_TAG` is a real override value that
/// no verb can interpret. `doctor` in particular must not report it as absence
/// and print a selection launch would never make (Spec S1); the acquisition and
/// launch verbs already fail through clap's `String` binding.
#[cfg(unix)]
#[test]
fn a_non_unicode_image_override_fails_every_verb_that_reads_it() {
    use std::os::unix::ffi::OsStrExt;
    for verb in [
        &["doctor"][..],
        &["image", "pull"][..],
        &["setup"][..],
        &["shell"][..],
    ] {
        let harness = Harness::new();
        let mut cmd = harness.base_command();
        cmd.env("AGENT_VM_IMAGE_TAG", std::ffi::OsStr::from_bytes(b"\xff"));
        let out = Harness::run_on(cmd, verb);
        let verb = verb_name(verb);
        let stdout = stdout_of(&out);
        let stderr = stderr_of(&out);
        assert_ne!(
            out.status.code(),
            Some(0),
            "{verb} must fail on a non-Unicode override:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !stdout.contains("AGENT_VM_IMAGE_TAG: <unset>"),
            "{verb}: an invalid override must not be reported as unset:\n{stdout}"
        );
        assert!(
            !stdout.contains("selected (without --image):"),
            "{verb}: no selection may be printed for an invalid override:\n{stdout}"
        );
        if verb == "doctor" {
            // doctor must say *why* it refuses, naming the value as present but
            // unreadable rather than pretending it is unset.
            assert!(
                stdout.contains("AGENT_VM_IMAGE_TAG: <present but not valid Unicode"),
                "doctor must explain an unreadable override:\n{stdout}"
            );
        }
    }
}

// ===========================================================================
//
// The retained default (issue #261): a user-scoped, immutable bookmark, adopted
// only after the image was actually acquired. These are boot-free CLI checks:
// they observe selection, the record's bytes and the failure paths. The
// *successful-adoption* path needs a real acquisition and lives in the native
// `script/test/e2e.sh` retained-default group.

/// R13: setup's documented OCI-only acquisition policy is explicit. A CLI/env
/// local rootfs or disk target is refused with the local-launch advice — with
/// and without `--no-verify` — before the native acquisition, so it produces no
/// registry request, verification guest, marker or retained default.
///
/// Setup may already have run its runtime admission by then; only `image
/// refresh` promises pre-prologue rejection.
#[test]
fn setup_refuses_local_cli_env_targets_either_way() {
    for no_verify in [false, true] {
        for (source, cli, env) in [
            ("cli", Some("../rootfs"), None),
            ("env", None, Some("/private/tmp/disk.img")),
        ] {
            let harness = Harness::new();
            let mut argv = vec!["setup"];
            let mut envs: Vec<(&str, &str)> = vec![("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())];
            let target;
            if let Some(cli) = cli {
                argv.push("--image");
                target = cli;
                argv.push(target);
            } else {
                target = env.unwrap();
                envs.push(("AGENT_VM_IMAGE_TAG", target));
            }
            if no_verify {
                argv.push("--no-verify");
            }
            let out = harness.builtin(&argv, &envs);
            let stderr = stderr_of(&out);
            let context = format!("{source} (no_verify: {no_verify})");
            assert!(!out.status.success(), "{context}: must fail:\n{stderr}");
            assert!(
                stderr.contains("agent-vm --image PATH <tool>"),
                "{context}: the fixed local-launch advice must be offered:\n{stderr}"
            );
            assert!(
                !stderr.contains(target),
                "{context}: the rejected local target must not be echoed:\n{stderr}"
            );
            // No acquisition, no verification sandbox, no retained default.
            assert!(
                !stderr.contains(NATIVE_MARKER),
                "{context}: a rejected target must not acquire:\n{stderr}"
            );
            assert!(
                acquisition_configs(&stderr).unwrap().is_empty(),
                "{context}: no sandbox config may be built:\n{stderr}"
            );
            harness.assert_no_selection(&context);
        }
    }
}

/// S5: malformed OCI references and local paths are different input classes.
/// Every acquisition verb refuses each from input alone with its own fixed,
/// value-free wording: local-launch advice only for a local path, and “not a
/// valid OCI image reference” for malformed reference text (never the rejected
/// value). No acquisition record, registry marker, verification guest or
/// retained default may be produced by either class.
#[test]
fn malformed_oci_references_are_refused_value_free_while_local_paths_keep_their_advice() {
    const MALFORMED: [&str; 3] = ["Foo/Bar:tag", "repo:bad tag", "repo@sha256:short"];
    for raw in MALFORMED {
        // `image pull`, CLI and env overrides.
        for (source, argv, envs) in [
            ("refresh cli", vec!["image", "pull", "--image", raw], vec![]),
            (
                "refresh env",
                vec!["image", "pull"],
                vec![("AGENT_VM_IMAGE_TAG", raw)],
            ),
        ] {
            let harness = Harness::new();
            let out = harness.builtin(&argv, &envs);
            let stderr = stderr_of(&out);
            assert!(!out.status.success(), "{source}: {stderr}");
            assert!(
                stderr.contains("`agent-vm image pull` needs a valid OCI image reference"),
                "{source} {raw:?}: the invalid-reference wording must be used:\n{stderr}"
            );
            assert!(
                !stderr.contains(raw),
                "{source}: the rejected value must not be echoed:\n{stderr}"
            );
            assert!(
                !stderr.contains("agent-vm --image PATH <tool>"),
                "{source}: a malformed reference must not get local-launch advice:\n{stderr}"
            );
            assert!(!stderr.contains(NATIVE_MARKER), "{source}: {stderr}");
            assert!(
                acquisition_configs(&stderr).unwrap().is_empty(),
                "{source}: no acquisition may be built:\n{stderr}"
            );
            assert!(!harness.state_root.join("pulled-digests").exists());
            harness.assert_no_selection(source);
        }
        // `setup`, with and without `--no-verify`.
        for no_verify in [false, true] {
            let harness = Harness::new();
            let mut argv = vec!["setup", "--image", raw];
            if no_verify {
                argv.push("--no-verify");
            }
            let out = harness.builtin(&argv, &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())]);
            let stderr = stderr_of(&out);
            let context = format!("setup {raw:?} (no_verify: {no_verify})");
            assert!(!out.status.success(), "{context}: {stderr}");
            assert!(
                stderr.contains("`agent-vm setup` needs a valid OCI image reference"),
                "{context}: the invalid-reference wording must be used:\n{stderr}"
            );
            assert!(!stderr.contains(raw), "{context}: {stderr}");
            assert!(
                !stderr.contains("agent-vm --image PATH <tool>"),
                "{context}: a malformed reference must not get local-launch advice:\n{stderr}"
            );
            assert!(!stderr.contains(NATIVE_MARKER), "{context}: {stderr}");
            assert!(
                acquisition_configs(&stderr).unwrap().is_empty(),
                "{context}: no verification guest may be built:\n{stderr}"
            );
            assert!(!harness.state_root.join("pulled-digests").exists());
            harness.assert_no_selection(&context);
        }
        // `image set-default` uses its own clap value parser, so the refusal is
        // a usage error and the raw argv value must not be echoed by clap.
        let harness = Harness::new();
        let out = harness.builtin(&["image", "set-default", "--image", raw], &[]);
        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(2), "set-default {raw:?}: {stderr}");
        assert!(
            stderr.contains("set-default needs a valid OCI image reference"),
            "set-default {raw:?}: the invalid-reference wording must be used:\n{stderr}"
        );
        assert!(
            !stderr.contains(raw),
            "set-default: the rejected value must not be echoed:\n{stderr}"
        );
        assert!(
            !stderr.contains("agent-vm --image PATH <tool>"),
            "set-default: a malformed reference must not get local-launch advice:\n{stderr}"
        );
        harness.assert_no_selection("set-default invalid");
    }

    // Local-path controls: the same verbs keep the local-launch advice and do
    // not claim the text was a malformed reference.
    let harness = Harness::new();
    let out = harness.builtin(&["image", "pull", "--image", "../rootfs"], &[]);
    let stderr = stderr_of(&out);
    assert!(stderr.contains("agent-vm --image PATH <tool>"), "{stderr}");
    assert!(
        !stderr.contains("needs a valid OCI image reference"),
        "{stderr}"
    );
    harness.assert_no_selection("refresh local control");
    let out = harness.builtin(&["image", "set-default", "--image", "/path"], &[]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("agent-vm --image PATH <tool>"), "{stderr}");
    assert!(
        !stderr.contains("needs a valid OCI image reference"),
        "{stderr}"
    );
    harness.assert_no_selection("set-default local control");
    assert!(!harness.saw_capability_probe());
    assert!(
        harness.msb_log().lines().all(|line| line == "--version"),
        "{}",
        harness.msb_log()
    );
}

#[test]
fn diagnostics_and_help_never_create_a_selection() {
    let harness = Harness::new();
    let envs = [("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())];

    let doctor = harness.builtin(&["doctor"], &envs);
    let stdout = stdout_of(&doctor);
    assert!(
        doctor.status.success(),
        "doctor on a healthy host must exit 0:\n{stdout}\n{}",
        stderr_of(&doctor)
    );
    assert!(
        stdout.contains("default: not selected; initial recommendation ["),
        "doctor must report an uninitialized recommendation, not a retained selection:\n{stdout}"
    );
    assert!(
        !stdout.contains(default_ref()),
        "doctor must not echo the recommendation reference:\n{stdout}"
    );
    harness.assert_no_selection("doctor");

    for args in [
        vec!["--help"],
        vec!["help", "shell"],
        vec!["image", "pull", "--help"],
        vec!["image", "set-default", "--help"],
        vec!["help", "image", "pull"],
        vec!["help", "image", "set-default"],
    ] {
        let out = harness.builtin(&args, &envs);
        assert!(out.status.success(), "{args:?} must exit 0");
        harness.assert_no_selection(&format!("{args:?}"));
    }

    let reset = harness.builtin(&["doctor", "--reset-msb-db"], &envs);
    assert!(
        reset.status.success(),
        "doctor --reset-msb-db must exit 0:\n{}",
        stderr_of(&reset)
    );
    harness.assert_no_selection("doctor --reset-msb-db");
}

#[test]
fn a_failed_initial_acquisition_leaves_the_selection_absent() {
    // Success-before-adoption (M1): an unreachable recommendation must leave no
    // record, so a later compatible recommendation can still rescue the user.
    for (verb, argv) in [
        ("probe", vec!["probe"]),
        ("image pull", vec!["image", "pull"]),
        ("setup", vec!["setup"]),
    ] {
        let harness = Harness::new();
        harness.write_project(PROBE_TOOL);
        let out = harness.builtin(&argv, &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())]);
        assert!(
            !out.status.success(),
            "{verb}: an unreachable default must fail:\n{}",
            stderr_of(&out)
        );
        harness.assert_no_selection(verb);
        let doctor = stdout_of(&harness.builtin(
            &["doctor"],
            &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
        ));
        assert!(
            doctor.contains("not selected; initial recommendation"),
            "{verb}: doctor must still report an uninitialized default:\n{doctor}"
        );
    }
}

#[test]
fn a_retained_selection_survives_a_changed_recommendation() {
    // The saved bookmark, not the launcher's current recommendation, decides a
    // default launch. Changing the seam (a simulated launcher upgrade) and then
    // removing it must not move the selection or rewrite the record.
    let harness = Harness::warm();
    harness.write_project(PROBE_TOOL);
    harness.write_selection_ref(default_ref());
    let before = harness.selection_bytes().unwrap();

    for envs in [
        vec![("AGENT_VM_TEST_DEFAULT_IMAGE", recommendation_b())],
        vec![],
    ] {
        let out = harness.launch_argv("probe", &[], &envs);
        let stderr = stderr_of(&out);
        assert!(
            !out.status.success(),
            "the bogus retained image must fail acquisition:\n{stderr}"
        );
        assert_eq!(
            oci_reference(&debug_config_json(&stderr)),
            REDACTED_DEFAULT_MARKER,
            "the retained image, not the recommendation, must be booted:\n{stderr}"
        );
        assert!(
            !stderr.contains(default_ref()) && !stderr.contains(recommendation_b()),
            "neither the retained record nor the recommendation may leak:\n{stderr}"
        );
        assert_eq!(
            harness.selection_bytes().unwrap(),
            before,
            "the retained record must be byte-identical"
        );

        let doctor = stdout_of(&harness.builtin(&["doctor"], &envs));
        assert!(
            doctor.contains("default: retained default ["),
            "doctor must report the retained selection safely:\n{doctor}"
        );
        // #541 (R10, B8): the launch established this project's own default from
        // the retained record before it failed at create, and `doctor` reports
        // the project-aware selection with its own label.
        assert!(
            doctor.contains("selected (without --image): project default ["),
            "doctor must select the project default safely:\n{doctor}"
        );
        assert!(
            doctor.contains("project default: established ["),
            "doctor must report the project default row:\n{doctor}"
        );
        assert!(
            !doctor.contains(default_ref()) && !doctor.contains(recommendation_b()),
            "doctor must not echo a default-tier reference:\n{doctor}"
        );
    }

    // A *separate* fresh HOME initialized with B yields B: the recommendation is
    // still what an uninitialized host is offered.
    let other = Harness::warm();
    other.write_project(PROBE_TOOL);
    let out = other.launch_argv(
        "probe",
        &[],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", recommendation_b())],
    );
    assert_eq!(
        oci_reference(&debug_config_json(&stderr_of(&out))),
        REDACTED_DEFAULT_MARKER
    );
    assert!(
        !stderr_of(&out).contains(recommendation_b()),
        "an uninitialized recommendation must not leak either"
    );
}

#[test]
fn the_historical_interim_selection_survives_the_standard_recommendation() {
    // Observation must not acquire the historic published image: ordinary Cargo
    // tests remain boot-free and never download production image content.
    const HISTORIC: &str = "ghcr.io/wirenboard/agent-vm-template@sha256:fd05aaa697c2488e9f7384d069ba2244078faf6b5320998b546c93f98f8d5f18";
    let harness = Harness::warm();
    harness.write_selection_ref(HISTORIC);
    let before = harness.selection_bytes().unwrap();
    for envs in [
        vec![("AGENT_VM_TEST_DEFAULT_IMAGE", recommendation_b())],
        vec![],
    ] {
        let out = harness.builtin(&["doctor"], &envs);
        let doctor = stdout_of(&out);
        assert!(doctor.contains("selected (without --image): retained default ["));
        assert!(!doctor.contains(HISTORIC));
        assert_eq!(harness.selection_bytes().unwrap(), before);
    }
    for (cli, env, user, project, expected) in [
        (Some(CLI_REF), None, None, None, CLI_REF),
        (None, Some(ENV_REF), None, None, ENV_REF),
        (None, None, Some(USER_REF), None, USER_REF),
        (None, None, None, Some(PROJECT_REF), PROJECT_REF),
    ] {
        let harness = Harness::warm();
        harness.write_selection_ref(HISTORIC);
        let before = harness.selection_bytes().unwrap();
        write_image_tiers(
            &harness,
            ImageTiers {
                user,
                project,
                declares_tool: true,
            },
        );
        let mut envs = vec![("AGENT_VM_TEST_DEFAULT_IMAGE", recommendation_b())];
        if let Some(env) = env {
            envs.push(("AGENT_VM_IMAGE_TAG", env));
        }
        let mut argv = Vec::new();
        if let Some(cli) = cli {
            argv.extend(["--image", cli]);
        }
        let out = harness.launch_argv("probe", &argv, &envs);
        assert_eq!(
            oci_reference(&debug_config_json(&stderr_of(&out))),
            fixture_sdk_reference(expected)
        );
        assert_eq!(harness.selection_bytes().unwrap(), before);
    }
}

#[test]
fn explicit_sources_leave_the_selection_untouched() {
    // Neither an absent nor a present record may be read, adopted or rewritten
    // by a higher-precedence source.
    for (name, cli, env, user, project, expected) in [
        ("cli", Some(CLI_REF), None, None, None, CLI_REF),
        ("env", None, Some(ENV_REF), None, None, ENV_REF),
        ("user", None, None, Some(USER_REF), None, USER_REF),
        ("project", None, None, None, Some(PROJECT_REF), PROJECT_REF),
    ] {
        let harness = Harness::warm();
        write_image_tiers(
            &harness,
            ImageTiers {
                user,
                project,
                declares_tool: true,
            },
        );
        harness.write_selection_ref(default_ref());
        let before = harness.selection_bytes().unwrap();
        let mut envs: Vec<(&str, &str)> = vec![("AGENT_VM_TEST_DEFAULT_IMAGE", recommendation_b())];
        if let Some(env) = env {
            envs.push(("AGENT_VM_IMAGE_TAG", env));
        }
        let mut argv: Vec<&str> = Vec::new();
        if let Some(cli) = cli {
            argv.push("--image");
            argv.push(cli);
        }
        let out = harness.launch_argv("probe", &argv, &envs);
        let stderr = stderr_of(&out);
        assert_eq!(
            oci_reference(&debug_config_json(&stderr)),
            fixture_sdk_reference(expected),
            "{name}: the higher source must win"
        );
        assert_eq!(
            harness.selection_bytes().unwrap(),
            before,
            "{name}: the retained record must be untouched"
        );
    }

    // With the record absent, an explicit source must not create one.
    let harness = Harness::warm();
    write_image_tiers(
        &harness,
        ImageTiers {
            user: None,
            project: Some(PROJECT_REF),
            declares_tool: true,
        },
    );
    let out = harness.launch_argv(
        "probe",
        &[],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    assert_eq!(
        oci_reference(&debug_config_json(&stderr_of(&out))),
        fixture_sdk_reference(PROJECT_REF)
    );
    harness.assert_no_selection("explicit project image with an absent record");
}

#[test]
fn a_corrupt_selection_fails_closed_and_never_repairs() {
    const CORRUPT: &str = "{\"version\":1,\"image\":\"sk-SENSITIVE-TOKEN\"}\n";
    let harness = Harness::warm();
    harness.write_project(PROBE_TOOL);
    harness.write_selection(CORRUPT);
    let before = harness.selection_bytes().unwrap();

    // No higher source: the damaged record is a hard error *before* any
    // acquisition or config dump, and its bytes are never repaired.
    let out = harness.launch_argv(
        "probe",
        &[],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", recommendation_b())],
    );
    let stderr = stderr_of(&out);
    assert!(
        !out.status.success(),
        "a corrupt record must fail the launch:\n{stderr}"
    );
    assert!(
        stderr.contains("default-image.json") && stderr.contains("restore the intended digest"),
        "the error must name the escaped path and a recovery:\n{stderr}"
    );
    assert!(
        !stderr.contains(CONFIG_MARKER),
        "a corrupt record must fail before any acquisition:\n{stderr}"
    );
    // M2: neither the token nor the record bytes may appear anywhere.
    assert!(
        !stderr.contains("sk-SENSITIVE-TOKEN") && !stderr.contains("sk-SENSITIVE"),
        "the diagnostic leaked the record contents:\n{stderr}"
    );
    assert_eq!(harness.selection_bytes().unwrap(), before);

    // A valid explicit override still works, without parsing or rewriting it.
    let out = harness.launch_argv(
        "probe",
        &["--image", CLI_REF],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    let stderr = stderr_of(&out);
    assert_eq!(
        oci_reference(&debug_config_json(&stderr)),
        fixture_sdk_reference(CLI_REF)
    );
    assert_eq!(harness.selection_bytes().unwrap(), before);

    // Doctor reports the damage and exits nonzero while still rendering every
    // section it can.
    let doctor = harness.builtin(
        &["doctor"],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    let stdout = stdout_of(&doctor);
    assert!(
        !doctor.status.success(),
        "doctor must exit nonzero for a damaged default:\n{stdout}"
    );
    assert!(
        stdout.contains("==> boot image") && stdout.contains("default: error:"),
        "doctor must render the section and the error:\n{stdout}"
    );
    assert!(
        !stdout.contains("sk-SENSITIVE"),
        "doctor's message leaked the record contents:\n{stdout}"
    );
}

/// M2 tracing: a default-tier invocation must not let the *dependency* image
/// stack (`oci_client`, `microsandbox`, `reqwest`, `hyper`) log the
/// record-sourced reference under `RUST_LOG=trace`. The explicit-source control
/// proves dependency tracing is otherwise enabled, so the assertion is
/// discriminating and explicit-source behavior is unchanged.
#[test]
fn a_default_tier_invocation_suppresses_dependency_image_tracing() {
    const SENSITIVE_REPO: &str = "followup-private-retained-token";
    const SENSITIVE: &str = "localhost:1/followup-private-retained-token@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    let harness = Harness::new();
    harness.write_selection_ref(SENSITIVE);
    let mut cmd = harness.base_command();
    cmd.env("RUST_LOG", "trace")
        .env("AGENT_VM_TEST_DEFAULT_IMAGE", recommendation_b());
    let out = Harness::run_on(cmd, &["image", "pull"]);
    assert!(
        !out.status.success(),
        "the bogus retained ref must fail the refresh"
    );
    let combined = format!("{}{}", stdout_of(&out), stderr_of(&out));
    assert!(
        !combined.contains(SENSITIVE_REPO) && !combined.contains(SENSITIVE),
        "dependency tracing leaked the default-tier reference:\n{combined}"
    );
    assert!(
        combined.contains(REDACTED_DEFAULT_MARKER),
        "the debug-config display copy must still be redacted:\n{combined}"
    );
    assert!(
        combined.contains(
            "pulling the default boot image: the registry may be unreachable or the content unavailable"
        ),
        "the failure must stay a fixed stage reason:\n{combined}"
    );

    // Positive control: an explicit source keeps dependency tracing. If this
    // control did not see the log, the redaction assertion above would prove
    // nothing.
    let explicit = Harness::new();
    let mut cmd = explicit.base_command();
    cmd.env("RUST_LOG", "trace")
        .env("AGENT_VM_IMAGE_TAG", "localhost:1/cli-explicit:latest");
    let out = Harness::run_on(cmd, &["image", "pull"]);
    assert!(
        !out.status.success(),
        "the explicit bogus ref must fail too"
    );
    let combined = format!("{}{}", stdout_of(&out), stderr_of(&out));
    assert!(
        combined.contains("oci_client::client") && combined.contains("cli-explicit"),
        "explicit-source dependency tracing must stay enabled (positive control):\n{combined}"
    );
}

/// The defect this pins: a *valid* higher source must not mask a damaged
/// default in `doctor`. The launch still honours the override, but the
/// diagnosis of the full state is nonzero after printing every section.
#[test]
fn doctor_reports_a_damaged_default_even_with_a_valid_override() {
    let harness = Harness::new();
    harness.write_selection("{\"version\":1,\"image\":\"sk-CORRUPT-TOKEN\"}\n");
    let before = harness.selection_bytes().unwrap();

    let doctor = harness.builtin(&["doctor"], &[("AGENT_VM_IMAGE_TAG", ENV_REF)]);
    let stdout = stdout_of(&doctor);
    assert!(
        !doctor.status.success(),
        "a damaged default must fail doctor even when a valid override wins the \
         launch:\n{stdout}"
    );
    assert!(stdout.contains("==> boot image"), "{stdout}");
    assert!(stdout.contains("default: error:"), "{stdout}");
    assert!(
        stdout.contains(&format!(
            "selected (without --image): {ENV_REF} (from env AGENT_VM_IMAGE_TAG)"
        )),
        "the valid override must still be shown:\n{stdout}"
    );
    assert!(
        !stdout.contains("sk-CORRUPT"),
        "the damaged record must not leak:\n{stdout}"
    );
    assert_eq!(harness.selection_bytes().unwrap(), before);
}

/// M2: a record-sourced reference never reaches a notice, the debug-config
/// display copy, progress, or an acquisition error chain — even when valid.
#[test]
fn a_default_tier_reference_is_redacted_across_output() {
    const SENSITIVE: &str = "localhost:1/private-retained-token@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let harness = Harness::new();
    harness.write_project(PROBE_TOOL);
    harness.write_selection_ref(SENSITIVE);
    let before = harness.selection_bytes().unwrap();

    // A default-tier launch: notice, debug dump and failure are all redacted.
    let out = harness.launch_argv(
        "probe",
        &[],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", recommendation_b())],
    );
    let stderr = stderr_of(&out);
    assert!(!out.status.success(), "{stderr}");
    assert!(!stderr.contains("agent-vm image import") && !stderr.contains("hint:"));
    assert!(
        stderr.contains("==> Boot image: the default boot image"),
        "the default notice must be a fixed label:\n{stderr}"
    );
    assert!(!stderr.contains(CONFIG_MARKER));
    assert!(
        stderr.contains(
            "pulling the default boot image: the registry may be unreachable or the content unavailable"
        ),
        "acquisition failure must be a fixed, stage-specific reason:\n{stderr}"
    );
    assert!(
        !stderr.contains(SENSITIVE) && !stderr.contains(recommendation_b()),
        "neither the retained record nor the recommendation may leak:\n{stderr}"
    );
    assert_eq!(harness.selection_bytes().unwrap(), before);

    // `image pull` writes its selection notice to stdout and the dump/error
    // to stderr.
    let refresh = harness.builtin(
        &["image", "pull"],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", recommendation_b())],
    );
    assert!(!refresh.status.success());
    let combined = format!("{}{}", stdout_of(&refresh), stderr_of(&refresh));
    assert!(!combined.contains("agent-vm image import") && !combined.contains("hint:"));
    assert!(
        combined.contains("==> pull [1/1] the default boot image (linux/"),
        "refresh must name the default safely:\n{combined}"
    );
    assert!(
        combined.contains(REDACTED_DEFAULT_MARKER),
        "refresh's display copy must redact the reference:\n{combined}"
    );
    assert!(
        !combined.contains(SENSITIVE) && !combined.contains(recommendation_b()),
        "refresh leaked a default-tier reference:\n{combined}"
    );

    // An *uninitialized* host (recommendation only) is redacted too.
    let fresh = Harness::new();
    fresh.write_project(PROBE_TOOL);
    let out = fresh.launch_argv("probe", &[], &[("AGENT_VM_TEST_DEFAULT_IMAGE", SENSITIVE)]);
    let stderr = stderr_of(&out);
    assert!(
        !stderr.contains(SENSITIVE),
        "the initial recommendation leaked:\n{stderr}"
    );
    assert!(!stderr.contains(CONFIG_MARKER));
}

#[test]
fn the_selection_is_scoped_to_user_home_not_state_or_cwd() {
    let harness = Harness::warm();
    harness.write_project(PROBE_TOOL);
    harness.write_selection_ref(default_ref());
    let before = harness.selection_bytes().unwrap();

    // A different project cwd and a different state root must not move the
    // bookmark: it is user-scoped, not cache- or project-scoped. The state root
    // stays short, or the sandbox control socket exceeds `sun_path`. It is also
    // a *sibling* of the cwd, not the cwd itself: a state root inside the project
    // is refused now (ADR-0064 D2).
    let elsewhere = tempfile::tempdir_in("/tmp").unwrap();
    let state = tempfile::tempdir_in("/tmp").unwrap();
    let mut cmd = harness.shared_command(&harness.state_root.join("msb-home/cache"));
    cmd.env("AGENT_VM_TEST_DEFAULT_IMAGE", recommendation_b())
        .env("AGENT_VM_STATE_DIR", state.path())
        .current_dir(elsewhere.path());
    let out = Harness::run_on(cmd, &["shell"]);
    let stderr = stderr_of(&out);
    assert_eq!(
        oci_reference(&debug_config_json(&stderr)),
        REDACTED_DEFAULT_MARKER,
        "the retained default must not follow the state root or cwd:\n{stderr}"
    );
    assert_eq!(harness.selection_bytes().unwrap(), before);

    // A different HOME is genuinely independent.
    let other = Harness::warm();
    other.assert_no_selection("a different HOME");
}

// ---------------------------------------------------------------------------
// G3–G7 — the launcher egress policy reached through the real CLI
// ---------------------------------------------------------------------------

/// G4, the process half: a rejected UDP hostname allowance makes **no** runtime
/// call beyond the identity probe and never initializes MSB launch state; its
/// TLS twin reaches the builder.
///
/// The refusal itself, its wording, and the fork/credential/guest-home effects
/// are `launch_plan::tests::driven::network::rejected_allowance_is_refused_before_launch_state_is_created`;
/// what remains here is what only a child process can show.
#[test]
fn rejected_allowance_is_refused_before_launch_state_is_created() {
    let mount_source = support::project_tempdir();
    std::fs::write(mount_source.path().join("sentinel"), "seed").unwrap();

    let rejected = Harness::cold_starter();
    let mount = format!("{}:/forked:fork", mount_source.path().display());
    let out = rejected.launch(
        "claude",
        &["--mount", &mount, "--allow-egress", "udp://api.example.com"],
    );
    assert!(!out.status.success());
    assert_eq!(
        rejected.msb_log(),
        "--version\n",
        "a rejected launch must not make any runtime call beyond the identity probe"
    );
    assert!(
        !rejected.state_root.join("msb-home").exists(),
        "a rejected launch must not initialize MSB launch state"
    );

    // Positive control: the same launch with a TLS hostname allowance reaches the
    // (expected) bogus-image failure, having initialized the runtime.
    let control = Harness::starter();
    let mount = format!("{}:/forked:fork", mount_source.path().display());
    let out = control.launch(
        "claude",
        &["--mount", &mount, "--allow-egress", "api.example.com"],
    );
    assert!(
        stderr_of(&out).contains(CONFIG_MARKER),
        "the control must reach builder wiring: {}",
        stderr_of(&out)
    );
    assert!(
        control.state_root.join("msb-home").exists(),
        "the control must initialize MSB launch state"
    );
}

/// #645: a resource ceiling that cannot boot is refused *while parsing*, so the
/// MSB prologue (runtime unpack, `msb --version`) and every launch-side write are
/// never reached. G4's stronger-probe counterpart: a launch-time refusal logs
/// `--version`, and this one's log is empty.
///
/// Process legs only (§6): the status matrix (1 for a tool and `shell`, 125 for
/// both direct spellings), the absence of a notice line, the empty MSB log and
/// the absent launch state. The refusal text, the parsed ceiling and the fork a
/// valid control publishes are plan decisions and live in
/// `driven::resources::a_refused_resource_ceiling_is_refused_before_the_runtime_prologue`.
#[test]
fn a_refused_resource_ceiling_is_refused_before_the_runtime_prologue() {
    let mount_source = support::project_tempdir();
    std::fs::write(mount_source.path().join("sentinel"), "seed").unwrap();
    let mount = format!("{}:/forked:fork", mount_source.path().display());

    // (argv options, environment)
    type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)]);
    let cases: [Case; 6] = [
        (&["--memory", "0"], &[]),
        (&["--cpus", "0"], &[]),
        (&["--memory", "4194304"], &[]),
        (&[], &[("AGENT_VM_MEMORY_GIB", "0")]),
        (&[], &[("AGENT_VM_CPUS", "0")]),
        (&[], &[("AGENT_VM_MEMORY_GIB", "4194304")]),
    ];

    for (options, environment) in cases {
        // The tool and `shell` routes answer anyhow's status 1.
        for tool in ["claude", "shell"] {
            let harness = Harness::cold_starter();
            let mut argv: Vec<&str> = options.to_vec();
            argv.extend(["--mount", &mount]);
            let out = harness.launch_with_env(tool, &argv, environment);
            let route = format!("{tool} {options:?} {environment:?}");
            assert_eq!(out.status.code(), Some(1), "{route}: {}", stderr_of(&out));
            assert_refused_without_launch_state(&harness, &out, &route);
        }
        // Both direct spellings answer 125 (#398).
        for form in DIRECT_FORMS {
            let harness = Harness::new();
            let mut options_with_mount: Vec<&str> = options.to_vec();
            options_with_mount.extend(["--mount", &mount]);
            let out = harness.direct(DirectInvocation {
                form,
                options: &options_with_mount,
                vector: &["claude"],
                envs: environment,
            });
            let route = format!("{form:?} {options:?} {environment:?}");
            assert_eq!(out.status.code(), Some(125), "{route}: {}", stderr_of(&out));
            assert_refused_without_launch_state(&harness, &out, &route);
        }
    }

    // Non-vacuity control: the same route and mount with a valid ceiling reaches
    // the prologue. `warm()`'s import already logged `--version`, and `msb_log`
    // is cumulative, so the assertion is on the part this launch appended.
    let control = Harness::starter();
    let before = control.msb_log();
    let out = control.launch("claude", &["--memory", "1", "--mount", &mount]);
    let after = control.msb_log();
    assert!(
        after.starts_with(&before),
        "the msb log is cumulative: {after:?}"
    );
    assert!(
        after[before.len()..].starts_with("--version\n"),
        "the control launch must reach the MSB prologue, appended {:?}",
        &after[before.len()..]
    );
    assert!(
        stderr_of(&out).contains(CONFIG_MARKER),
        "the control must reach builder wiring: {}",
        stderr_of(&out)
    );
}

/// #531: the writable root disk defaults to the capacity the constant names,
/// `--root-disk` reaches the builder in MiB, its environment binding does too,
/// and the flag outranks the environment.
///
/// Process leg only (§6): every route reaches the runtime failure (125 here, for
/// a direct route). The MiB values are plan decisions and live in
/// `driven::resources::the_root_disk_reaches_the_builder_and_cli_beats_env`.
#[test]
fn the_root_disk_reaches_the_builder_and_cli_beats_env() {
    let harness = Harness::warm();
    let reaches_runtime = |options: &[&str], envs: &[(&str, &str)]| {
        let mut argv = vec!["--image", BOGUS_IMAGE, "--no-git"];
        argv.extend_from_slice(options);
        let out = harness.direct(DirectInvocation {
            form: Form::Separator,
            options: &argv,
            vector: &["claude"],
            envs,
        });
        assert_eq!(out.status.code(), Some(125), "{}", stderr_of(&out));
    };
    reaches_runtime(&[], &[]);
    reaches_runtime(&[], &[("AGENT_VM_ROOT_DISK_GIB", "4")]);
    reaches_runtime(&["--root-disk", "3"], &[("AGENT_VM_ROOT_DISK_GIB", "0")]);
}

/// The refusal assertions every route shares: no notice line, and no MSB or
/// launch-side side effect at all.
fn assert_refused_without_launch_state(harness: &Harness, out: &Output, route: &str) {
    let stderr = stderr_of(out);
    assert!(
        !stderr.lines().any(|line| line.starts_with("==> ")),
        "{route}: a refused launch prints no notice: {stderr}"
    );
    assert_eq!(
        harness.msb_log(),
        "",
        "{route}: the refusal must precede the MSB identity probe"
    );
    let hash = project_hash(&harness.project_root);
    for absent in [
        hash.clone(),
        format!("{hash}.mounts"),
        format!("{hash}.secrets"),
        "msb-home".to_string(),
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

/// #645 AC9: a nondefault ceiling reaches the builder, and the CLI beats the
/// environment on both options.
///
/// Process leg only (§6): the launch reaches the runtime failure. The parsed
/// resources block and its notice live in
/// `driven::resources::a_nondefault_ceiling_reaches_the_builder_and_cli_beats_env`.
#[test]
fn a_nondefault_ceiling_reaches_the_builder_and_cli_beats_env() {
    let harness = Harness::warm();
    let out = harness.direct(DirectInvocation {
        form: Form::Separator,
        options: &[
            "--image",
            BOGUS_IMAGE,
            "--memory",
            "16",
            "--cpus",
            "4",
            "--no-git",
        ],
        vector: &["claude", "--x"],
        envs: &[("AGENT_VM_CPUS", "0"), ("AGENT_VM_MEMORY_GIB", "0")],
    });
    assert_eq!(out.status.code(), Some(125), "{}", stderr_of(&out));
}

/// T10: doctor renders authority refusal; detects hidden deferred errors.
#[test]
fn user_network_refusal_is_rendered_in_doctor_tool_configuration() {
    let harness = Harness::new();
    harness.write_user_mode("[network]\nallow_lan = true\n", 0o600);
    let target = harness.home_root.join("dotfile");
    std::fs::rename(harness.user_config(), &target).unwrap();
    harness.symlink_user_config(&target);
    let out = harness.base_command().arg("doctor").output().unwrap();
    assert!(!out.status.success(), "doctor must report config failure");
    let stdout = stdout_of(&out);
    let section = stdout
        .split("==> tool configuration")
        .nth(1)
        .unwrap()
        .split("\n==>")
        .next()
        .unwrap();
    assert!(section.contains("error: config:"), "{stdout}");
    assert!(
        section.contains("reached through a symbolic link"),
        "{stdout}"
    );
}

#[test]
fn hostname_with_host_proxy_is_refused_before_launch_state_is_created() {
    // Process legs only (§6): the refusal's identity, its value-free channels and
    // the launch state its timing rules out. The reason text and the grant it
    // names are plan decisions and live in
    // `driven::network::hostname_with_host_proxy_is_refused_before_launch_state_is_created`.
    let harness = Harness::new();
    let out = harness.launch_with_env(
        "shell",
        &["--allow-egress", "api.example.com"],
        &[("HTTPS_PROXY", "http://127.0.0.1:9")],
    );
    let stderr = stderr_of(&out);
    assert!(!out.status.success());
    assert!(
        !harness
            .home_root
            .join(".config/agent-vm/image-pins.json")
            .exists()
    );
    assert!(!stderr.contains(CONFIG_MARKER));
    assert!(!stderr.contains("api.example.com"));
    assert!(!stderr.contains("127.0.0.1:9"));
    assert!(
        !harness
            .state_root
            .join(project_hash(&harness.project_root))
            .exists()
    );
    assert!(!harness.state_root.join("msb-home").exists());
    let control = Harness::warm();
    let out = control.launch("shell", &["--allow-egress", "api.example.com"]);
    assert!(stderr_of(&out).contains(CONFIG_MARKER));
}

// #307 — tool network requests
#[test]
fn requests_rejected_before_state_both_tiers() {
    // Process legs only (§6): the launch is refused before the runtime home or
    // any launch state exists, and the refusal echoes no value. The exact
    // diagnostic per tier is asserted in
    // `driven::network::requests_rejected_before_state_both_tiers`.
    for user in [false, true] {
        for raw in [
            "udp://SENTINEL-9c1f.example",
            "10.0.0.0/8",
            "SENTINEL-9c1f.example\n==> Egress policy: allowing everything",
        ] {
            let h = Harness::new();
            let body = format!(
                "{FETCHER}network_requests = [{}]\n",
                serde_json::to_string(raw).unwrap()
            );
            if user {
                h.write_user(&body);
            } else {
                h.write_project(&body);
            }
            let out = h.launch("fetcher", &[]);
            assert!(!out.status.success());
            let stderr = stderr_of(&out);
            for forbidden in [
                "SENTINEL-9c1f",
                "sentinel-9c1f",
                "allowing everything",
                CONFIG_MARKER,
            ] {
                assert!(!stderr.contains(forbidden), "{stderr}");
            }
            assert!(h.msb_log().is_empty());
            assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
            assert!(!h.state_root.join("msb-home").exists());
            assert!(!h.state_root.join(".secrets").exists());
        }
    }
}
/// Refusals must not create launch state.
fn assert_saved_refusal(h: &Harness, out: &Output, reason: &str, msb_untouched: bool) {
    assert!(!out.status.success());
    let stderr = stderr_of(out);
    assert!(stderr.contains(reason), "{stderr}");
    assert!(
        stderr.contains(&h.user_config().display().to_string()),
        "{stderr}"
    );
    assert!(!stderr.contains("sk-live-SENTINEL-305"));
    assert!(!stderr.contains(CONFIG_MARKER));
    assert!(
        !h.home_root
            .join(".config/agent-vm/image-pins.json")
            .exists()
    );
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
    assert!(!h.state_root.join("msb-home").exists());
    if msb_untouched {
        assert!(h.msb_log().is_empty());
    }
}

/// T4, the process half: an unsafe user `config.toml` exits non-zero, names the
/// file it refused, writes nothing (no pin, no project state, no MSB state) and
/// never invokes the runtime; the two safe shapes still reach the builder.
///
/// The reason sentence per shape is
/// `launch_plan::tests::driven::network::unsafe_user_network_is_refused_before_launch_state`;
/// what remains here is the status, the absence of every side effect, and the
/// untouched runtime log.
#[test]
fn unsafe_user_network_is_refused_before_launch_state() {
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
        let h = if matches!(shape, "safe" | "readable") {
            Harness::warm()
        } else {
            Harness::new()
        };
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
        let out = h.launch_default("shell");
        if reason.is_empty() {
            assert!(
                stderr_of(&out).contains(CONFIG_MARKER),
                "{shape}: a readable authority still reaches the builder"
            );
        } else {
            assert_saved_refusal(&h, &out, reason, true);
        }
    }
}

// Read-route coverage for #305 — the config-directory symlink, a directory at
// the config path, an unreadable file and value safety at the integration
// boundary, using the existing fake `msb` harness.
// ---------------------------------------------------------------------------

/// RA: a `config.toml` that carries `[network]` but cannot be read fails the
/// launch closed (a read error), rather than silently treating the unreadable
/// authority as absent. The failure precedes any launch state, so the fake
/// `msb` is never invoked.
#[test]
fn unreadable_user_network_config_fails_closed() {
    // Process legs only (§6): the read error fails the launch before the runtime
    // is touched. Its wording is asserted in
    // `driven::network::unreadable_user_network_config_fails_closed`.
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::new();
    h.write_user_mode("[network]\nallow_host = true\n", 0o000);
    let out = h.launch_default("shell");
    let stderr = stderr_of(&out);
    assert!(
        !out.status.success(),
        "an unreadable config must fail the launch"
    );
    assert!(!stderr.contains(CONFIG_MARKER), "{stderr}");
    assert!(!h.state_root.join("msb-home").exists());
    assert!(
        h.msb_log().is_empty(),
        "msb must not be touched: {}",
        h.msb_log()
    );
    // Restore the mode so the `TempDir` guard can remove the tree.
    std::fs::set_permissions(h.user_config(), std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// RB: the config path is a directory, not a regular file: refused, with no
/// launch state created. (The T4 `directory` row is a group-writable *parent*,
/// not a directory at the path itself.)
#[test]
fn directory_at_the_user_config_path_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::new();
    let dir = h.user_config();
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let out = h.launch_default("shell");
    let stderr = stderr_of(&out);
    assert!(!out.status.success(), "{stderr}");
    assert!(!stderr.contains(CONFIG_MARKER), "{stderr}");
    assert!(h.msb_log().is_empty(), "msb log: {}", h.msb_log());
}

/// RD: `[network]` type and unknown-key errors are value-safe at the
/// integration boundary: the launch is refused, the sentinel value never
/// reaches stderr, and the fake `msb` is untouched. The unit tests pin the
/// message text; this pins that the real binary's rendering never echoes the
/// value.
#[test]
fn user_network_type_errors_are_value_safe() {
    const SENTINEL: &str = "sk-live-SENTINEL-305";
    for text in [
        format!("[network]\nallow_egress = \"{SENTINEL}\"\n"),
        format!("[network]\nallow_host = \"{SENTINEL}\"\n"),
        format!("[network]\n{SENTINEL} = true\n"),
        "[network]\nallow_egress = [\"10.0.0.1\", 7]\n".to_string(),
    ] {
        let h = Harness::new();
        h.write_user_mode(&text, 0o600);
        let out = h.launch_default("shell");
        let stderr = stderr_of(&out);
        assert!(!out.status.success(), "must refuse: {text}");
        assert!(!stderr.contains(SENTINEL), "value leaked: {stderr}");
        assert!(h.msb_log().is_empty(), "msb log: {}", h.msb_log());
    }
}

/// T9: PN diagnostics match shared oracles; detects harness drift.
#[test]
fn native_row_oracles_are_rendered_diagnostics() {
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
        let h = Harness::warm();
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
        let out = h.launch("shell", extra);
        let stderr = stderr_of(&out);
        for (_, text) in PN_ORACLES
            .lines()
            .filter_map(|l| l.split_once('\t'))
            .filter(|(key, _)| *key == row)
        {
            assert!(stderr.contains(text), "{row}: {stderr}");
        }
    }
}

/// The other half of the same fact, and Finding 2's control: with **no** config
/// nothing is granted. Bare `shell` and the direct route boot at default-deny,
/// and an agent name — which is not a verb at all — never reaches a boot.
#[test]
fn no_config_launches_grant_no_destination() {
    // Process legs only (§6): with no config, bare `shell` still reaches builder
    // wiring, both direct spellings answer 125, and an agent name — not a verb —
    // never reaches a boot. The default-deny policy itself is asserted in
    // `driven::network::no_config_launches_grant_no_destination`.
    let h = Harness::warm();
    let out = h.launch_default("shell");
    assert!(stderr_of(&out).contains(CONFIG_MARKER));
    for form in DIRECT_FORMS {
        let out = h.direct(DirectInvocation {
            form,
            options: &["--image", BOGUS_IMAGE, "--no-git"],
            vector: &["probe"],
            envs: &[],
        });
        assert_eq!(out.status.code(), Some(125), "{form:?}");
    }
    for tool in [
        "dsh",
        "pi",
        "codex",
        "opencode",
        "claude",
        "copilot",
        "agy",
        "home:shell",
    ] {
        let out = h.launch_default(tool);
        assert!(!out.status.success(), "{tool} must not launch");
        assert!(
            !stderr_of(&out).contains(CONFIG_MARKER),
            "{tool} must not boot: {}",
            stderr_of(&out)
        );
    }
}

/// A starter launch grants hostnames, so a host proxy it cannot honour refuses
/// it before the boot; the same launch without a proxy boots with exactly those
/// grants (Finding 2's pair).
#[test]
fn starter_launch_with_a_host_proxy_is_refused_and_its_twin_boots() {
    // Process legs only (§6): the refusal's status and channel, that it approves
    // nothing, and that the proxy-free twin boots. The refusal's wording and the
    // twin's grants are asserted in
    // `driven::network::starter_launch_with_a_host_proxy_is_refused_and_its_twin_boots`.
    let h = Harness::starter();
    let refused = h.launch_with_env("claude", &[], &[("HTTPS_PROXY", "http://127.0.0.1:9")]);
    let stderr = stderr_of(&refused);
    assert!(!refused.status.success(), "{stderr}");
    assert!(!stderr.contains(CONFIG_MARKER), "{stderr}");
    assert!(
        !h.home_root
            .join(".config/agent-vm/image-pins.json")
            .exists(),
        "a refused launch approves nothing"
    );

    let booted = h.launch("claude", &[]);
    assert!(
        stderr_of(&booted).contains(CONFIG_MARKER),
        "{}",
        stderr_of(&booted)
    );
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

fn rendered_output(out: &Output) -> String {
    format!("{}{}", stdout_of(out), stderr_of(out))
}

/// The sweep's control: a file far larger than the old 8 MiB cap, and not a disk
/// image, must still be searched. The cap made the sweep skip it.
#[test]
#[should_panic(expected = "canary in durable file")]
fn the_canary_sweep_reads_files_larger_than_any_size_cap() {
    let dir = tempfile::tempdir().unwrap();
    let canary = "sk-CANARY-202-sweep-control";
    let mut bytes = vec![b'x'; 9 * 1024 * 1024];
    bytes.extend_from_slice(canary.as_bytes());
    std::fs::write(dir.path().join("not-a-disk-image.bin"), &bytes).unwrap();
    assert_no_canary_files(dir.path(), canary);
}

/// And the opposite control: the one skip is the runtime's own image, by name.
#[test]
fn the_canary_sweep_skips_only_the_runtimes_own_images() {
    let dir = tempfile::tempdir().unwrap();
    let canary = "sk-CANARY-202-sweep-image";
    for image in RUNTIME_DISK_IMAGES {
        let mut bytes = vec![0u8; 9 * 1024 * 1024];
        bytes.extend_from_slice(canary.as_bytes());
        std::fs::write(dir.path().join(image), &bytes).unwrap();
    }
    assert_no_canary_files(dir.path(), canary);
}

/// The process half: the launch reached the runtime's launch-contract probe, and
/// a real child inherits neither the canary nor a `MY_SERVICE_KEY` binding while
/// an unrelated control variable does reach it.
///
/// Registration, the sentinel and the guest-visible file sweep are
/// `launch_plan::tests::driven::credentials::an_env_sourced_credential_is_registered_and_its_value_reaches_no_guest_file_output_or_child`.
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

#[test]
fn an_env_source_with_sentinel_false_fails_closed_on_unreadable_image_metadata_without_echo() {
    let h = env_harness(false, false);
    let canary = "sk-CANARY-163-s2";
    let out = h.launch_with_env("t", &[], &[("MY_SERVICE_KEY", canary)]);
    let rendered = rendered_output(&out);
    assert!(!out.status.success());
    assert_cold_preparation_failure(&h, &out);
    assert!(!rendered.contains(canary));
    // Control: an OCI target keeps the runnable refresh suggestion.
    assert!(
        rendered.contains("preparing the boot image"),
        "the OCI control must still suggest refresh: {rendered}"
    );

    // S4: `image pull` acquires OCI references only, so recommending it for
    // a local rootfs/disk launch names a command that always refuses the
    // user's own image. The refusal and the `sentinelEnv: true` alternative
    // are `launch_plan::tests::driven::credentials::an_env_source_with_sentinel_false_fails_closed_on_unreadable_image_metadata_without_echo`;
    // what remains here is that a local launch recommends no refresh and starts
    // no VM. Both selection sources are pinned.
    for (source, argv, envs) in [
        ("cli", vec!["--image", "../rootfs"], vec![]),
        ("env", vec![], vec![("AGENT_VM_IMAGE_TAG", "../rootfs")]),
    ] {
        let out = h.launch_argv("t", &argv, &envs);
        let rendered = rendered_output(&out);
        assert!(!out.status.success(), "{source}: must fail closed");
        assert!(
            !rendered.contains("agent-vm image pull"),
            "{source}: a local launch must not recommend refresh: {rendered}"
        );
        assert!(!rendered.contains(canary), "{source}: {rendered}");
        // No VM: no capability probe and no launch invocation (the fake msb
        // still answers its version probe).
        assert!(!h.saw_capability_probe(), "{source}");
        assert!(
            h.msb_log().lines().all(|line| line == "--version"),
            "{source}: no VM may be launched: {}",
            h.msb_log()
        );
    }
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

/// The process half: a malformed env value exits non-zero under both policies,
/// never reaches the builder and never starts a runtime.
///
/// The empty/malformed distinction and its messages are
/// `launch_plan::tests::driven::credentials::an_empty_env_value_is_unset_but_a_malformed_one_is_refused`.
#[test]
fn an_empty_env_value_is_unset_but_a_malformed_one_is_refused() {
    for extra in [&[][..], &["--allow-missing-credentials"][..]] {
        let h = env_harness(false, true);
        let out = h.launch_with_env("t", extra, &[("MY_SERVICE_KEY", " sk-CANARY-163-s4")]);
        let rendered = rendered_output(&out);
        assert!(!out.status.success());
        assert!(!rendered.contains("sk-CANARY-163-s4"));
        assert!(!rendered.contains(CONFIG_MARKER));
        assert!(!h.saw_capability_probe());
    }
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

#[test]
fn a_registry_miss_for_an_explicit_tag_hints_the_import() {
    let harness = Harness::new();
    harness.write_project(PROBE_TOOL);
    let decoys = harness.builder_decoys();
    let out = Harness::run_on(
        harness.command_with_decoys(&decoys),
        &["--image", BOGUS_IMAGE, "probe"],
    );
    let stderr = stderr_of(&out);
    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains("registry error"), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "agent-vm image import --docker {BOGUS_IMAGE} --tag {BOGUS_IMAGE}"
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains("hint: an image that exists only in your local Docker daemon"),
        "{stderr}"
    );
    assert!(harness.decoy_log(&decoys).is_empty());
}

#[test]
fn a_non_ascii_tag_hint_is_copy_pasteable() {
    let harness = Harness::new();
    harness.write_project(PROBE_TOOL);
    let out = harness.launch_argv("probe", &["--image", "localhost:1/does-not-exist:é"], &[]);
    let stderr = stderr_of(&out);
    assert!(!out.status.success());
    assert!(stderr.contains("registry error"), "{stderr}");
    assert!(stderr.contains("agent-vm image import --docker $'localhost:1/does-not-exist:\\xc3\\xa9' --tag $'localhost:1/does-not-exist:\\xc3\\xa9'"), "{stderr}");
    // `$'…'` is not POSIX, so the hint names the shells that read it.
    assert!(
        stderr.contains("The commands above are quoted for bash or zsh."),
        "{stderr}"
    );
    for line in stderr
        .lines()
        .filter(|line| line.contains("agent-vm image import"))
    {
        assert!(!line.contains('é'));
    }
}

#[test]
fn refresh_and_setup_give_the_same_hint() {
    let harness = Harness::new();
    harness.write_project(PROBE_TOOL);
    for verb in ACQUISITION_VERBS {
        let out = acquisition_row(&harness, verb, CLI_REF);
        let verb = verb_name(verb);
        let stderr = delivered(&out);
        assert!(!out.status.success(), "{stderr}");
        // The registry chain stays beneath the hint: the two must not trade
        // places (the shared `pull.rs` path, story 14).
        assert!(stderr.contains("registry error"), "{verb}: {stderr}");
        assert!(
            stderr.contains("hint: an image that exists only in your local Docker daemon"),
            "{verb}: {stderr}"
        );
        assert!(
            stderr.contains(&format!(
                "agent-vm image import --docker {CLI_REF} --tag {CLI_REF}"
            )),
            "{verb}: {stderr}"
        );
        // A plain reference needs no quoting, so no shell is named.
        assert!(
            !stderr.contains("quoted for bash or zsh"),
            "{verb}: {stderr}"
        );
    }
}

#[test]
fn a_digest_pinned_registry_miss_has_no_hint() {
    let harness = Harness::new();
    harness.write_project(PROBE_TOOL);
    let raw = format!("localhost:1/does-not-exist@sha256:{}", "b".repeat(64));
    let out = harness.launch_argv("probe", &["--image", &raw], &[]);
    let stderr = stderr_of(&out);
    assert!(!out.status.success());
    assert!(stderr.contains("registry error"), "{stderr}");
    assert!(!stderr.contains("agent-vm image import"), "{stderr}");
    // The same suppression at the shared refresh/setup call site (`pull.rs`),
    // not only at launch: a digest there is equally not an import target.
    for verb in ACQUISITION_VERBS {
        let out = acquisition_row(&harness, verb, &raw);
        let verb = verb_name(verb);
        let stderr = delivered(&out);
        assert!(!out.status.success(), "{verb}: {stderr}");
        assert!(stderr.contains("registry error"), "{verb}: {stderr}");
        assert!(!stderr.contains("hint:"), "{verb}: {stderr}");
        assert!(
            !stderr.contains("agent-vm image import"),
            "{verb}: {stderr}"
        );
    }
}

// ---------------------------------------------------------------------------
// The shared/exclusive publication barrier and the launcher's cache validation
// ---------------------------------------------------------------------------

use acquisition_gate::{AcquisitionGate, AcquisitionStage, GateReply, Peer};
use oci_registry::Server;

/// The barrier's lock file in `cache`.
fn publication_lock(cache: &Path) -> PathBuf {
    cache.join(".agent-vm-publication.lock")
}

/// Assert a real `flock` attempt on the publication lock finds it held.
fn assert_barrier_held(cache: &Path) {
    let path = publication_lock(cache);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Err(rustix::io::Errno::WOULDBLOCK) => {}
        Ok(()) => panic!("the publication lock was free while a preparation held it"),
        Err(error) => panic!("probe {}: {error}", path.display()),
    }
}

/// Assert a real `flock` attempt on the publication lock can be taken *shared*:
/// the holder is a preparation, not an exclusive publisher, and another reader
/// would coexist with it.
fn assert_barrier_held_shared(cache: &Path) {
    let path = publication_lock(cache);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockShared).unwrap_or_else(
        |error| {
            panic!(
                "{} was not held in a mode a reader may share: {error}",
                path.display()
            )
        },
    );
}

/// Hold the exclusive publication lock in this test process (a faithful
/// publisher stand-in using the real syscall).
fn hold_exclusive_publication(cache: &Path) -> std::fs::File {
    std::fs::create_dir_all(cache).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(publication_lock(cache))
        .unwrap();
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .expect("the test must take the exclusive publication lock");
    file
}

fn status_ok(out: &Output, context: &str) {
    assert!(
        out.status.success(),
        "{context}:\nstdout: {}\nstderr: {}",
        stdout_of(out),
        stderr_of(out)
    );
}

fn cache_metadata(cache: &Path, raw: &str) -> PathBuf {
    microsandbox_image::GlobalCache::new(cache)
        .unwrap()
        .image_metadata_path(&raw.parse().unwrap())
}

/// The manifest digest the native cache currently holds for `raw`'s key.
fn cached_manifest_digest(cache: &Path, raw: &str) -> String {
    let path = cache_metadata(cache, raw);
    let metadata: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display())),
    )
    .unwrap();
    metadata["manifest_digest"]
        .as_str()
        .unwrap_or_else(|| panic!("no manifest digest in {metadata}"))
        .to_owned()
}

/// A cold acquisition stalled in a registry stream holds the **shared** barrier
/// (proved by an independent shared `flock` that succeeds); an unrelated warm
/// launch on the same cache still reaches the SDK's cache consumption (create),
/// with zero registry traffic of its own measured after the create attempt.
#[test]
fn unrelated_stall_does_not_block_a_warm_launch() {
    let cache = support::project_tempdir();
    let cache = cache.path();
    let server = Server::new();

    // Two projects: distinct HOME/state, one shared cache.
    let x = Harness::new();
    let y = Harness::new();
    let x_image = x.image(&image_archive::ArchiveSpec {
        marker: "a06-x".into(),
        ..Default::default()
    });
    let x_tag = format!("{}/repo:x", server.host);
    server.image("repo", "x", &x_image);
    let y_image = y.image(&image_archive::ArchiveSpec {
        marker: "a06-y".into(),
        ..Default::default()
    });
    let y_tag = format!("{}/repo:y", server.host);
    server.image("repo", "y", &y_image);
    status_ok(
        &x.refresh_as_ambient_shared(cache, &y_tag),
        "warming Y in the shared cache",
    );

    // Calibrate Y independently: no X exists to mask a missing launch hold.
    let mut y = y;
    y.use_launch_runtime();
    let mut solo_gate = AcquisitionGate::new(y._home.path());
    let mut solo_cmd = y.shared_command(cache);
    solo_cmd.args(["--image", &y_tag, "--root", "shell"]);
    let solo = Peer::spawn(solo_cmd, &solo_gate, &[]);
    let parked = solo_gate.expect(AcquisitionStage::BeforeSdkConsume);
    assert_barrier_held(cache);
    assert_barrier_held_shared(cache);
    parked.reply(GateReply::Continue);
    solo_gate
        .expect(AcquisitionStage::CreateReturned)
        .reply(GateReply::Continue);
    assert!(!solo.wait().status.success());

    // Cold X stalls mid-blob, holding the shared barrier.
    let ready = server.stall_blob(&format!("/v2/repo/blobs/{}", x_image.written.layer_digest));
    // A bare refresh also covers this project's recorded holders; the row needs
    // exactly one stalled acquisition, so it runs where only X is in use.
    let stalled_project = x.project_root.join("stalled-refresh");
    std::fs::create_dir_all(&stalled_project).unwrap();
    let mut x_cmd = x.shared_command(cache);
    x_cmd
        .current_dir(&stalled_project)
        .env("AGENT_VM_IMAGE_TAG", &x_tag)
        .args(["image", "pull"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let x_child = x_cmd.spawn().expect("spawn the stalled acquisition");
    ready
        .recv_timeout(Duration::from_secs(30))
        .expect("the stalled blob handshake must arrive");
    assert_barrier_held(cache);

    // Warm Y launch with a real runtime pair: it must reach the SDK
    // consumption gate while X is still stalled.
    let mut gate = AcquisitionGate::new(y._home.path());
    let mut y_cmd = y.shared_command(cache);
    // Root mode skips the non-root identity append, which the tiny fixture
    // rootfs cannot satisfy; the launch still consumes the cached image.
    y_cmd.args(["--image", &y_tag, "--root", "shell"]);
    let requests_before = server.count();
    let consumed_before = y
        .msb_log()
        .lines()
        .filter(|line| line.starts_with("machine "))
        .count();
    let launch = Peer::spawn(y_cmd, &gate, &[]);
    let parked = gate.expect(AcquisitionStage::BeforeSdkConsume);
    // Still stalled. The barrier is held in a mode this reader may share, which
    // an exclusive holder (or a launched create that took EX) could not offer.
    assert_barrier_held(cache);
    assert_barrier_held_shared(cache);

    parked.reply(GateReply::Continue);

    // Let create run (the fake runtime fails 93 by design) and release. The
    // request delta is read *after* the create attempt, because create is the
    // only step that could reach the registry.
    gate.expect(AcquisitionStage::CreateReturned)
        .reply(GateReply::Continue);
    let launch_out = launch.wait();
    assert_eq!(
        server.count(),
        requests_before,
        "a warm launch must not query the registry (delta measured after create)"
    );
    assert!(
        !launch_out.status.success(),
        "the fixture runtime never fakes a successful VM"
    );
    // X is still stalled: Y progressed while X legitimately owns the shared
    // barrier. The stalled stream is abandoned (the fixture's release closes
    // it), so reap it rather than pretend it can complete.
    let mut x_child = x_child;
    assert!(
        x_child.try_wait().unwrap().is_none(),
        "the unrelated acquisition finished without being released"
    );
    let _ = x_child.kill();
    let _ = x_child.wait();
    server.release_blob();

    // The launch reached native cache consumption: the runtime was invoked
    // with something other than the version/protocol probes.
    let log = y.msb_log();
    let consumed = log
        .lines()
        .filter(|line| line.starts_with("machine "))
        .count()
        > consumed_before;
    assert!(
        consumed,
        "the SDK never invoked the runtime for a warm cache; log: {log}; stderr: {}",
        stderr_of(&launch_out)
    );
}

/// Archive publication cannot cross a validated SDK consumption.
///
/// A launch parked after its cache validation and before the SDK consumes the
/// cache holds the barrier shared. Independent `flock` probes show that (shared
/// succeeds, exclusive contends), an import's exclusive publication cannot
/// proceed, and the aliases stay byte-identical until create returns. Only
/// release lets the import complete and the alias actually change. The reverse
/// order also holds: a held exclusive publisher blocks preparation before its
/// first cache read.
#[test]
fn archive_publication_cannot_cross_validated_sdk_consumption() {
    let cache = support::project_tempdir();
    let cache = cache.path();
    let server = Server::new();
    let h = Harness::new();
    let a = h.image(&image_archive::ArchiveSpec {
        marker: "a07-a".into(),
        ..Default::default()
    });
    let tag = format!("{}/repo:tag", server.host);
    server.image("repo", "tag", &a);
    status_ok(&h.refresh_as_ambient_shared(cache, &tag), "warming A");
    let mut h = h;
    h.use_launch_runtime();
    let a_digest = a.written.manifest_digest.clone();
    let canonical_a = format!("{}/repo@{a_digest}", server.host);
    let tag_bytes = std::fs::read(cache_metadata(cache, &tag)).unwrap();
    let canonical_bytes = std::fs::read(cache_metadata(cache, &canonical_a)).unwrap();

    // Launch paused after validation, before the SDK consumes the cache.
    let mut gate = AcquisitionGate::new(h._home.path());
    let mut launch_cmd = h.shared_command(cache);
    launch_cmd.args(["--image", &tag, "--root", "shell"]);
    let launch = Peer::spawn(launch_cmd, &gate, &[]);
    let before_consume = gate.expect(AcquisitionStage::BeforeSdkConsume);
    assert_barrier_held(cache);
    assert_barrier_held_shared(cache);

    assert!(
        !h.msb_log().lines().any(|line| line.starts_with("machine ")),
        "the SDK must not have consumed the cache while parked before consumption"
    );

    // Import B under the same tag AND the digest-spelled alias of A. The
    // publisher must block on the exclusive barrier, leaving both aliases
    // untouched while the launcher still owns its validated snapshot.
    let save = image_archive::write_docker_save(
        &h.home_root.join("a07-b.tar"),
        &[image_archive::DockerSaveImage {
            marker: "a07-b".into(),
            repo_tags: Some(vec![tag.clone(), canonical_a.clone()]),
        }],
    );
    let import_tag = format!("{}/repo:imported", server.host);
    let mut import_gate = AcquisitionGate::new(h._home.path());
    let mut import_cmd = h.shared_command(cache);
    import_cmd
        .args([
            "image",
            "import",
            "--input",
            &save[0].path.to_string_lossy(),
            "--tag",
            &import_tag,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let import_child = Peer::spawn(import_cmd, &import_gate, &[]);
    let waiting = import_gate.expect(AcquisitionStage::PublicationContended);
    assert_barrier_held(cache);
    assert_barrier_held_shared(cache);
    assert_eq!(
        std::fs::read(cache_metadata(cache, &tag)).unwrap(),
        tag_bytes
    );
    assert_eq!(
        std::fs::read(cache_metadata(cache, &canonical_a)).unwrap(),
        canonical_bytes
    );
    waiting.reply(GateReply::Continue);
    before_consume.reply(GateReply::Continue);
    // The import is still contended until the launch releases, and once that
    // contention passes the barrier's one-second notice threshold -- routine on a
    // loaded host -- the import pauses on its once-only notice checkpoint. That is
    // expected behaviour under contention, not a fault; leaving it unanswered
    // expires the peer's bounded gate read and surfaces as a publication-lock
    // failure, which is not what this row is about. The responder acknowledges the
    // notice and *only* the notice, and `finish` below fails the row if the peer
    // asked for anything this row does not assert.
    let import_responder = import_gate.respond_to_optional();

    // Create consumes the cache and fails (fixture runtime), releasing.
    gate.expect(AcquisitionStage::CreateReturned)
        .reply(GateReply::Continue);
    let launch_out = launch.wait();
    assert!(!launch_out.status.success());
    let import_out = import_child.wait();
    status_ok(
        &import_out,
        "the import after the launch released the barrier",
    );
    import_responder.finish();
    let log = h.msb_log();
    assert!(
        log.lines().any(|line| {
            let first = line.split_whitespace().next().unwrap_or("");
            !first.is_empty() && first != "--version" && first != "__launch-protocol"
        }),
        "the SDK never consumed the cache before the import ran; log: {log}"
    );
    // The alias overwrite really happened (the test is not vacuous) and the
    // next explicit preparation repairs canonical A.
    assert_ne!(
        std::fs::read(cache_metadata(cache, &canonical_a)).unwrap(),
        canonical_bytes,
        "the import fixture must overwrite the digest-spelled alias"
    );
    let requests_before = server.count();
    let mut repair_gate = AcquisitionGate::new(h._home.path());
    let mut repair_cmd = h.shared_command(cache);
    repair_cmd.args(["--image", &canonical_a, "--root", "shell"]);
    let repair = Peer::spawn(repair_cmd, &repair_gate, &[]);
    repair_gate
        .expect(AcquisitionStage::BeforeSdkConsume)
        .reply(GateReply::Continue);
    repair_gate
        .expect(AcquisitionStage::CreateReturned)
        .reply(GateReply::Continue);
    assert!(!repair.wait().status.success());
    assert_eq!(
        server.count(),
        requests_before,
        "receipt repair must be offline"
    );
    let receipt = std::fs::read_dir(cache.join("agent-vm-content-metadata"))
        .unwrap()
        .map(|entry| {
            serde_json::from_slice::<serde_json::Value>(
                &std::fs::read(entry.unwrap().path()).unwrap(),
            )
            .unwrap()
        })
        .find(|value| value["acquired_reference"] == canonical_a)
        .unwrap();
    assert_eq!(receipt["metadata"]["manifest_digest"], a_digest);
    assert_eq!(
        receipt["metadata"]["config_digest"],
        a.written.config_digest
    );
    assert_eq!(
        receipt["content_identity"]["config_digest"],
        receipt["metadata"]["config_digest"]
    );
    let repaired: serde_json::Value =
        serde_json::from_slice(&std::fs::read(cache_metadata(cache, &canonical_a)).unwrap())
            .unwrap();
    assert_eq!(repaired["manifest_digest"], a_digest);
    assert_eq!(repaired["config_digest"], a.written.config_digest);

    // Reverse order: an exclusive publisher blocks shared preparation before
    // its first cache read (no acquisition checkpoint at all).
    let held = hold_exclusive_publication(cache);
    let mut gate = AcquisitionGate::new(h._home.path());
    // A bare refresh also covers this project's recorded holders, so the barrier
    // row runs where only the ambient selection is in use: one acquisition, the
    // schedule this test orders against.
    let blocked_project = h.project_root.join("blocked-refresh");
    std::fs::create_dir_all(&blocked_project).unwrap();
    let mut blocked_cmd = h.shared_command(cache);
    blocked_cmd
        .current_dir(&blocked_project)
        .env("AGENT_VM_IMAGE_TAG", &tag)
        .args(["image", "pull"]);
    let blocked = Peer::spawn(blocked_cmd, &gate, &[]);
    let waiting = gate.expect(AcquisitionStage::PublicationContended);
    // The real shared attempt contended while our independent exclusive fd holds.
    waiting.reply(GateReply::Continue);
    drop(held);
    // The three stages still have to arrive in this order. The exclusive holder
    // was held across `NOTICE_AFTER`, so a slow host also interleaves the
    // once-only contention notice: that one checkpoint is acknowledged, and any
    // other intervening stage still fails the row.
    gate.expect_past_optional(AcquisitionStage::BeforeLock)
        .reply(GateReply::Continue);
    gate.expect_past_optional(AcquisitionStage::Snapshot)
        .reply(GateReply::Continue);
    gate.expect_past_optional(AcquisitionStage::NativeOk)
        .reply(GateReply::Continue);
    let blocked_out = blocked.wait();
    status_ok(
        &blocked_out,
        "preparation after the exclusive publisher released",
    );
}

/// The uppercase-hex spelling of `pin`'s digest: a real OCI reference the native
/// parser accepts that canonicalizes to `pin`. It stands in for an entry an old
/// launcher wrote under its own spelling.
fn upper_hex_spelling(pin: &str) -> String {
    let (head, hex) = pin.rsplit_once(':').expect("repo@algorithm:hex");
    format!("{head}:{}", hex.to_ascii_uppercase())
}

/// A warm cache entry written under an old spelling is reused offline: the
/// launcher validates it, republishes it under the canonical key, and the SDK's
/// `IfMissing` create therefore makes no registry request at all.
#[test]
fn an_old_spelling_warm_cache_launch_is_registry_free() {
    for kind in ["child", "tag", "index"] {
        let cache = support::project_tempdir();
        let cache = cache.path();
        let server = Server::new();
        let mut h = Harness::new();
        let seed = Harness::new();
        let a = h.image(&image_archive::ArchiveSpec {
            marker: format!("old-spelling-{kind}"),
            ..Default::default()
        });
        let child = server.image("repo", "old", &a);
        let index = server.index("repo", "index", a.index.clone());
        let local_host = format!("localhost:{}", server.host.rsplit_once(':').unwrap().1);
        let source = match kind {
            "child" => child,
            "index" => index,
            _ => format!("{}/repo:old", server.host),
        }
        .replace(&server.host, &local_host);
        let old_source = if kind == "tag" {
            source.replace("localhost", "LOCALHOST")
        } else {
            upper_hex_spelling(&source)
        };
        assert_ne!(old_source, source);
        status_ok(
            &seed.refresh_as_ambient_shared(cache, &source),
            "warming canonical source",
        );
        let canonical_path = cache_metadata(cache, &source);
        let old_path = cache_metadata(cache, &old_source);
        std::fs::rename(&canonical_path, &old_path).unwrap();
        h.use_launch_runtime();
        let requests_before = server.count();
        // The original spelling provides the bounded compatibility key; the
        // SDK consumes its canonical form, then later canonical-only launches
        // no longer need that compatibility spelling.
        for selected in [&old_source, &source] {
            let mut gate = AcquisitionGate::new(h._home.path());
            let mut cmd = h.shared_command(cache);
            cmd.args(["--image", selected, "--root", "shell"]);
            let launch = Peer::spawn(cmd, &gate, &[]);
            gate.expect(AcquisitionStage::BeforeSdkConsume)
                .reply(GateReply::Continue);
            assert!(
                canonical_path.exists(),
                "{kind}: canonical source must be republished"
            );
            gate.expect(AcquisitionStage::CreateReturned)
                .reply(GateReply::Continue);
            assert!(!launch.wait().status.success());
            assert_eq!(
                server.count(),
                requests_before,
                "{kind}: warm create must be registry-free"
            );
        }
        let receipts = cache.join("agent-vm-content-metadata");
        if kind == "tag" {
            // A native warm entry is usable without a receipt, but must not
            // invent fresh registry evidence while migrating cache metadata.
            for entry in std::fs::read_dir(&receipts).unwrap() {
                std::fs::remove_file(entry.unwrap().path()).unwrap();
            }
        }
        drop(server);
        // Registry is now unavailable, not merely returning a cache-friendly response.
        let mut gate = AcquisitionGate::new(h._home.path());
        let mut cmd = h.shared_command(cache);
        cmd.args(["--image", &source, "--root", "shell"]);
        let launch = Peer::spawn(cmd, &gate, &[]);
        gate.expect(AcquisitionStage::BeforeSdkConsume)
            .reply(GateReply::Continue);
        gate.expect(AcquisitionStage::CreateReturned)
            .reply(GateReply::Continue);
        assert!(!launch.wait().status.success());
        if kind == "tag" {
            // A cache-only validation records **content** evidence for the entry
            // it validated (D11) -- that is what makes an approved digest
            // repairable after an archive alias -- but it observes no registry
            // association, so no receipt may claim one.
            if let Ok(dir) = std::fs::read_dir(&receipts) {
                for entry in dir {
                    let receipt: serde_json::Value =
                        serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap())
                            .unwrap();
                    assert_eq!(
                        receipt["source_bindings"],
                        serde_json::json!([]),
                        "cache-only validation must not invent a source binding"
                    );
                }
            }
        }
        assert!(
            h.msb_log()
                .lines()
                .filter(|line| line.starts_with("machine "))
                .count()
                >= 3,
            "{kind}: each warm launch must reach the fake runtime, including offline"
        );
    }
}

/// A warm tag hit must not republish the tag key from metadata it read before a
/// concurrent `image pull` moved the tag.
///
/// Both live exactly once in the window between the launcher's validated read and
/// its return, and both hold the barrier shared, so nothing else excludes them.
/// Only the pre-canonical migration may publish a source key, which is what makes
/// this a deterministic interleaving instead of a race report.
#[test]
fn a_concurrent_tag_move_is_not_reverted_by_a_warm_launch() {
    let cache = support::project_tempdir();
    let cache = cache.path();
    let server = Server::new();
    let mut h = Harness::new();
    let a = h.image(&image_archive::ArchiveSpec {
        marker: "n1-a".into(),
        ..Default::default()
    });
    let b = h.image(&image_archive::ArchiveSpec {
        marker: "n1-b".into(),
        ..Default::default()
    });
    let tag = format!("{}/repo:tag", server.host);
    let moved = format!("{}/repo:moved", server.host);
    server.image("repo", "tag", &a);
    server.image("repo", "moved", &b);
    assert_ne!(a.written.manifest_digest, b.written.manifest_digest);
    status_ok(
        &h.refresh_as_ambient_shared(cache, &tag),
        "warming A under the tag",
    );
    status_ok(
        &h.refresh_as_ambient_shared(cache, &moved),
        "warming B under another tag",
    );
    assert_eq!(
        cached_manifest_digest(cache, &tag),
        a.written.manifest_digest
    );
    h.use_launch_runtime();

    // Park the launcher once it has validated A for this selection, before it
    // publishes anything.
    let mut gate = AcquisitionGate::new(h._home.path());
    let mut cmd = h.shared_command(cache);
    cmd.env("AGENT_VM_TEST_ACQUIRE_GATE_DETAIL", "1");
    cmd.args(["--image", &tag, "--root", "shell"]);
    let launch = Peer::spawn(cmd, &gate, &[]);
    let validated = gate.expect(AcquisitionStage::CacheValidated);
    assert_eq!(
        cached_manifest_digest(cache, &tag),
        a.written.manifest_digest,
        "the parked launcher must have read A"
    );
    // The tag moves to B exactly as a concurrent `image pull` would leave it.
    let moved_bytes = std::fs::read(cache_metadata(cache, &moved)).unwrap();
    std::fs::write(cache_metadata(cache, &tag), &moved_bytes).unwrap();
    validated.reply(GateReply::Continue);
    gate.expect_eventually(AcquisitionStage::BeforeSdkConsume)
        .reply(GateReply::Continue);
    assert_eq!(
        cached_manifest_digest(cache, &tag),
        b.written.manifest_digest,
        "a warm launch reverted the tag to A"
    );
    gate.expect_eventually(AcquisitionStage::CreateReturned)
        .reply(GateReply::Continue);
    assert!(!launch.wait().status.success());

    // The next warm launch consumes B: it validates the tag key that names B and
    // reaches the fake runtime with no registry traffic at all.
    let requests_before = server.count();
    let consumed_before = h
        .msb_log()
        .lines()
        .filter(|line| line.starts_with("machine "))
        .count();
    let mut gate = AcquisitionGate::new(h._home.path());
    let mut cmd = h.shared_command(cache);
    cmd.args(["--image", &tag, "--root", "shell"]);
    let launch = Peer::spawn(cmd, &gate, &[]);
    gate.expect(AcquisitionStage::BeforeSdkConsume)
        .reply(GateReply::Continue);
    assert_eq!(
        cached_manifest_digest(cache, &tag),
        b.written.manifest_digest,
        "the launch must validate the entry the tag now names"
    );
    gate.expect(AcquisitionStage::CreateReturned)
        .reply(GateReply::Continue);
    let out = launch.wait();
    assert!(
        !out.status.success(),
        "the fixture runtime never boots a VM"
    );
    assert_eq!(
        cached_manifest_digest(cache, &tag),
        b.written.manifest_digest,
        "consuming B must leave the tag naming B"
    );
    assert_eq!(
        server.count(),
        requests_before,
        "a warm launch of B must be registry-free"
    );
    assert!(
        h.msb_log()
            .lines()
            .filter(|line| line.starts_with("machine "))
            .count()
            > consumed_before,
        "the launch never reached the runtime: {}",
        stderr_of(&out)
    );
}

/// The pre-canonical migration publishes the canonical source key only while it is
/// still absent.
///
/// The canonical key is re-checked under its own guard, so a peer that published
/// it after this launch missed it is kept when validated. An incomplete entry
/// requires source reacquisition; if unavailable, failure preserves the entry
/// and cannot approve its content or reach create.
#[test]
fn an_old_spelling_migration_keeps_a_concurrent_publication() {
    for concurrent in ["validated", "incomplete", "incomplete-existing-records"] {
        let cache = support::project_tempdir();
        let cache = cache.path();
        let server = Server::new();
        let mut h = Harness::new();
        let seed = Harness::new();
        let a = h.image(&image_archive::ArchiveSpec {
            marker: format!("n1-migrate-a-{concurrent}"),
            ..Default::default()
        });
        let b = h.image(&image_archive::ArchiveSpec {
            marker: format!("n1-migrate-b-{concurrent}"),
            ..Default::default()
        });
        // The loopback spelling the acquisition cache is honestly keyed by; the
        // uppercase host is a real OCI reference that canonicalizes to it.
        let local_host = format!("localhost:{}", server.host.rsplit_once(':').unwrap().1);
        let source = format!("{local_host}/repo:old");
        let moved = format!("{local_host}/repo:moved");
        server.image("repo", "old", &a);
        server.image("repo", "moved", &b);
        status_ok(
            &seed.refresh_as_ambient_shared(cache, &source),
            "warming the canonical source",
        );
        status_ok(
            &seed.refresh_as_ambient_shared(cache, &moved),
            "warming another tag",
        );
        let old_source = source.replace("localhost", "LOCALHOST");
        assert_ne!(old_source, source);
        // An old launcher's entry: only the original spelling can find it.
        std::fs::rename(
            cache_metadata(cache, &source),
            cache_metadata(cache, &old_source),
        )
        .unwrap();
        assert!(!cache_metadata(cache, &source).exists());
        if concurrent == "incomplete-existing-records" {
            status_ok(
                &h.run_shared(cache, &["image", "set-default", "--image", &moved]),
                "establishing unrelated approval and fallback to preserve",
            );
        }
        h.use_launch_runtime();
        let requests_before = server.count();

        let mut gate = AcquisitionGate::new(h._home.path());
        let mut cmd = h.shared_command(cache);
        cmd.env("AGENT_VM_TEST_ACQUIRE_GATE_DETAIL", "1");
        cmd.args(["--image", &old_source, "--root", "shell"]);
        let launch = Peer::spawn(cmd, &gate, &[]);
        let migrating = gate.expect(AcquisitionStage::CacheValidated);
        // The peer's publication lands after this launch missed the canonical key
        // but before the migration would publish it.
        let published = match concurrent {
            "validated" => std::fs::read(cache_metadata(cache, &moved)).unwrap(),
            _ => b"{}".to_vec(),
        };
        std::fs::write(cache_metadata(cache, &source), &published).unwrap();
        let pins = h.home_root.join(".config/agent-vm/image-pins.json");
        let default = h.home_root.join(".config/agent-vm/default-image.json");
        let previous_pins = std::fs::read(&pins).ok();
        let previous_default = std::fs::read(&default).ok();
        if concurrent != "validated" {
            server.remove("/v2/repo/manifests/old");
        }
        migrating.reply(GateReply::Continue);

        match concurrent {
            "validated" => {
                gate.expect_eventually(AcquisitionStage::BeforeSdkConsume)
                    .reply(GateReply::Continue);
                assert_eq!(
                    cached_manifest_digest(cache, &source),
                    b.written.manifest_digest,
                    "the migration overwrote a concurrent publication"
                );
                gate.expect_eventually(AcquisitionStage::CreateReturned)
                    .reply(GateReply::Continue);
                let out = launch.wait();
                assert!(!out.status.success(), "the fixture runtime never boots");
                assert_eq!(
                    std::fs::read(cache_metadata(cache, &source)).unwrap(),
                    published,
                    "the peer's entry must survive byte-for-byte"
                );
                assert_eq!(
                    server.count(),
                    requests_before,
                    "using the peer's entry must stay registry-free"
                );
            }
            _ => {
                gate.expect(AcquisitionStage::BeforeLock)
                    .reply(GateReply::Continue);
                gate.expect(AcquisitionStage::Snapshot)
                    .reply(GateReply::Continue);
                let out = launch.wait();
                let stderr = stderr_of(&out);
                assert!(!out.status.success(), "{stderr}");
                assert_eq!(std::fs::read(&pins).ok(), previous_pins);
                assert_eq!(std::fs::read(&default).ok(), previous_default);
                assert_eq!(
                    std::fs::read(cache_metadata(cache, &source)).unwrap(),
                    published,
                    "the closed failure must not repair over the peer's entry"
                );
                assert_eq!(
                    &server.requests()[requests_before..],
                    &[
                        ("GET".to_owned(), "/v2/".to_owned()),
                        ("GET".to_owned(), "/v2/repo/manifests/old".to_owned()),
                    ],
                    "reacquisition must request only the source, never adopt the incomplete entry"
                );
                let log = h.msb_log();
                assert!(
                    log.lines().all(|line| {
                        let first = line.split_whitespace().next().unwrap_or("");
                        first.is_empty() || first == "--version" || first == "__launch-protocol"
                    }),
                    "a closed launch created a sandbox; log: {log}"
                );
            }
        }
    }
}

/// A warm digest launch rewrites nothing: the entry that validated is the entry
/// the launch consumes, and rewriting a validated file is not a repair.
///
/// The oracle is the inode of the preserved metadata and of its receipt. Both are
/// published by atomic rename, so any write replaces the inode; nothing else in
/// the launch does.
#[test]
fn a_warm_digest_launch_repairs_nothing() {
    use std::os::unix::fs::MetadataExt;

    let cache = support::project_tempdir();
    let cache = cache.path();
    let server = Server::new();
    let mut h = Harness::new();
    let a = h.image(&image_archive::ArchiveSpec::default());
    let pin = server.image("repo", "digest", &a);
    status_ok(
        &h.refresh_as_ambient_shared(cache, &pin),
        "warming the immutable digest",
    );
    let metadata_path = cache_metadata(cache, &pin);
    let receipt_path = std::fs::read_dir(cache.join("agent-vm-content-metadata"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| {
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(path).unwrap())
                .unwrap()
                .get("acquired_reference")
                .and_then(|value| value.as_str())
                .is_some_and(|reference| reference == pin)
        })
        .unwrap_or_else(|| panic!("no receipt for {pin}"));
    let metadata_inode = std::fs::metadata(&metadata_path).unwrap().ino();
    let receipt_inode = std::fs::metadata(&receipt_path).unwrap().ino();

    h.use_launch_runtime();
    let requests_before = server.count();
    let mut gate = AcquisitionGate::new(h._home.path());
    let mut cmd = h.shared_command(cache);
    cmd.args(["--image", &pin, "--root", "shell"]);
    let launch = Peer::spawn(cmd, &gate, &[]);
    // A write would have needed a checkpoint-free readback, but the launch is
    // parked only at the SDK boundary either way: the inode is the proof.
    gate.expect(AcquisitionStage::BeforeSdkConsume)
        .reply(GateReply::Continue);
    gate.expect(AcquisitionStage::CreateReturned)
        .reply(GateReply::Continue);
    let out = launch.wait();
    assert!(
        !out.status.success(),
        "the fixture runtime never boots a VM"
    );
    assert_eq!(
        std::fs::metadata(&metadata_path).unwrap().ino(),
        metadata_inode,
        "a warm digest launch rewrote validated cache metadata"
    );
    assert_eq!(
        std::fs::metadata(&receipt_path).unwrap().ino(),
        receipt_inode,
        "a warm digest launch rewrote its own receipt"
    );
    assert_eq!(
        server.count(),
        requests_before,
        "a warm digest launch must be registry-free"
    );
}

/// A retained *index* digest whose cached entry is the resolved host child, with
/// no receipt proving that association, still boots offline. A launch *consumes*
/// the cache: the entry it validates is the entry the SDK's `IfMissing` create
/// would boot, so it claims nothing new about where the entry came from.
///
/// This is the state a cold launch leaves behind -- the acquisition went through
/// the SDK, which stores the resolved child under the stated index key and writes
/// no receipt -- and dropping the receipt of an otherwise complete acquisition
/// reproduces exactly it. Without consumption, the launch refuses the entry as
/// "not the immutable identity" before any create, which is the regression.
#[test]
fn a_warm_index_launch_without_a_receipt_consumes_the_child() {
    let cache = support::project_tempdir();
    let cache = cache.path();
    let server = Server::new();
    let mut h = Harness::new();
    let a = h.image(&image_archive::ArchiveSpec::default());
    let child = server.image("repo", "child", &a);
    let index = server.index("repo", "indexed", a.index.clone());
    assert_ne!(
        index.rsplit('@').next().unwrap(),
        child,
        "the stated index digest must be the envelope, not the child"
    );
    status_ok(
        &h.refresh_as_ambient_shared(cache, &index),
        "establishing the index association",
    );
    let receipts = cache.join("agent-vm-content-metadata");
    assert!(
        receipts.is_dir(),
        "the acquisition must have written the receipt this test removes"
    );
    std::fs::remove_dir_all(&receipts).unwrap();

    // Offline: the association is unprovable, and the launch must still consume
    // the entry the SDK would. `BeforeSdkConsume` is only reachable through a
    // preparation that accepted the cached entry.
    drop(server);
    h.use_launch_runtime();
    let mut gate = AcquisitionGate::new(h._home.path());
    let mut cmd = h.shared_command(cache);
    cmd.args(["--image", &index, "--root", "shell"]);
    let launch = Peer::spawn(cmd, &gate, &[]);
    gate.expect(AcquisitionStage::BeforeSdkConsume)
        .reply(GateReply::Continue);
    gate.expect(AcquisitionStage::CreateReturned)
        .reply(GateReply::Continue);
    let out = launch.wait();
    let stderr = stderr_of(&out);
    assert!(
        !out.status.success(),
        "the fixture runtime never boots a VM: {stderr}"
    );
    assert!(
        !stderr.contains("usable immutable identity"),
        "a launch consuming an unprovable association must not refuse it: {stderr}"
    );
    // Consumption records **content** evidence for the entry it validated (D11),
    // which is what a later archive alias needs to be repaired, and never a
    // source binding: what the cache holds says nothing about where it came from.
    for entry in std::fs::read_dir(&receipts).unwrap() {
        let receipt: serde_json::Value =
            serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap();
        assert_eq!(
            receipt["source_bindings"],
            serde_json::json!([]),
            "consuming the cache must record no new registry association"
        );
    }
}

/// Remove the materialized content behind a cached entry, keeping its metadata and
/// receipt: the entry is then present, validated by its receipt, and incomplete.
fn drop_materialized_content(cache: &Path, digest: &str) {
    let handle = microsandbox_image::GlobalCache::new(cache).unwrap();
    let manifest = digest.parse().unwrap();
    for path in [
        handle.vmdk_path(&manifest),
        handle.fsmeta_erofs_path(&manifest),
    ] {
        std::fs::remove_file(&path)
            .unwrap_or_else(|error| panic!("remove {}: {error}", path.display()));
    }
    let now = microsandbox_image::Registry::pull_cached(
        &handle,
        &digest_reference(digest),
        &microsandbox_image::PullOptions {
            pull_policy: microsandbox_image::PullPolicy::Never,
            ..Default::default()
        },
    );
    assert!(
        !matches!(now, Ok(Some(_))),
        "the fixture must really leave the entry incomplete"
    );
}

fn digest_reference(digest: &str) -> microsandbox_image::Reference {
    format!("localhost:1/x@{digest}").parse().unwrap()
}

/// A digest entry whose content the cache no longer holds is the *completeness*
/// failure, not the generic immutable-identity one: the receipt proves what the
/// key should hold, and the layers behind it are gone.
#[test]
fn an_incomplete_digest_entry_reports_completeness() {
    let cache = support::project_tempdir();
    let cache = cache.path();
    let server = Server::new();
    let mut h = Harness::new();
    let a = h.image(&image_archive::ArchiveSpec::default());
    let pin = server.image("repo", "gapped", &a);
    status_ok(
        &h.refresh_as_ambient_shared(cache, &pin),
        "warming the immutable digest",
    );
    drop_materialized_content(cache, &a.written.manifest_digest);
    h.use_launch_runtime();
    let requests_before = server.count();
    server.remove(&format!("/v2/repo/manifests/{}", a.written.manifest_digest));
    let mut cmd = h.shared_command(cache);
    cmd.args(["--image", &pin, "--root", "shell"]);
    let out = run_with_timeout(cmd, Duration::from_secs(60));
    let stderr = stderr_of(&out);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("approved image content is not available"),
        "an unrepaired digest entry must report completeness: {stderr}"
    );
    assert!(
        !stderr.contains("usable immutable identity"),
        "it must not report a generic identity failure: {stderr}"
    );
    assert!(
        server.count() > requests_before,
        "reacquisition must request the digest"
    );
    assert!(
        server.requests()[requests_before..]
            .iter()
            .all(|request| !request.1.ends_with("/gapped"))
    );
    let log = h.msb_log();
    assert!(
        log.lines().all(|line| {
            let first = line.split_whitespace().next().unwrap_or("");
            first.is_empty() || first == "--version" || first == "__launch-protocol"
        }),
        "an incomplete entry must not create a sandbox; log: {log}"
    );
}

/// Two independently acquired sources of one child share preservation without
/// evicting either association. The immutable index is checked again after the
/// tag, so an implementation that only remembers the last source is rejected.
#[test]
fn multiple_sources_of_one_child_remain_launchable_offline() {
    for tag_first in [true, false] {
        let cache = support::project_tempdir();
        let cache = cache.path();
        let server = Server::new();
        let mut h = Harness::new();
        let image = h.image(&image_archive::ArchiveSpec::default());
        let child = server.image("repo", "tag", &image);
        let tag = format!("{}/repo:tag", server.host);
        let index = server.index("repo", "index", image.index.clone());
        let sources = if tag_first {
            [&tag, &index]
        } else {
            [&index, &tag]
        };
        // Acquire S1 -> C, then S2 -> C; the very next preparation of S1 is
        // offline, with no intervening refresh that could recreate its binding.
        for source in sources {
            status_ok(
                &h.refresh_as_ambient_shared(cache, source),
                "acquiring another source of C",
            );
        }
        let records: Vec<serde_json::Value> =
            std::fs::read_dir(cache.join("agent-vm-content-metadata"))
                .unwrap()
                .map(|entry| {
                    serde_json::from_slice(&std::fs::read(entry.unwrap().path()).unwrap()).unwrap()
                })
                .collect();
        assert_eq!(records.len(), 1, "content preservation is child-keyed");
        assert_eq!(records[0]["acquired_reference"], child);
        // Only the immutable source records a binding: the association check never
        // consults one for a mutable tag, so the tag must not spend a slot.
        let bindings = records[0]["source_bindings"].as_array().unwrap();
        assert_eq!(bindings.len(), 1, "one immutable source, one binding");
        assert_eq!(bindings[0]["reference"], index.as_str());
        assert!(
            !bindings
                .iter()
                .any(|binding| binding["reference"] == tag.as_str()),
            "a mutable tag has no association to prove"
        );
        h.use_launch_runtime();
        drop(server);
        for source in sources {
            let mut gate = AcquisitionGate::new(h._home.path());
            let mut cmd = h.shared_command(cache);
            cmd.args(["--image", source, "--root", "shell"]);
            let launch = Peer::spawn(cmd, &gate, &[]);
            gate.expect(AcquisitionStage::BeforeSdkConsume)
                .reply(GateReply::Continue);
            gate.expect(AcquisitionStage::CreateReturned)
                .reply(GateReply::Continue);
            assert!(!launch.wait().status.success());
        }
        assert_eq!(
            h.msb_log()
                .lines()
                .filter(|line| line.starts_with("machine "))
                .count(),
            2
        );
    }
}

/// A receipt that describes a different identity under this key is corruption.
///
/// A receipt copied from another identity's position is internally consistent,
/// so only the key comparison can reject it. A launch consuming an unequal
/// immutable association must report the corrupt receipt — not treat the entry
/// as an unproven association — and must not create, repair or query anything.
#[test]
fn a_receipt_for_another_identity_fails_the_launch_closed() {
    let cache = support::project_tempdir();
    let cache = cache.path();
    let server = Server::new();
    let mut h = Harness::new();
    let x = h.image(&image_archive::ArchiveSpec {
        marker: "receipt-x".into(),
        ..Default::default()
    });
    let y = h.image(&image_archive::ArchiveSpec {
        marker: "receipt-y".into(),
        ..Default::default()
    });
    // Two immutable index sources resolving to different host children: the
    // cached entry's digest legitimately differs from the stated one, so only a
    // receipt can prove each association.
    let x_child = server.image("repo", "x-child", &x);
    let x_index = server.index("repo", "x-index", x.index.clone());
    let y_child = server.image("repo", "y-child", &y);
    let y_index = server.index("repo", "y-index", y.index.clone());
    assert_ne!(x_child, y_child);
    for index in [&x_index, &y_index] {
        status_ok(
            &h.refresh_as_ambient_shared(cache, index),
            "warming an index association",
        );
    }
    let receipts = cache.join("agent-vm-content-metadata");
    let receipt_for = |pin: &str| {
        std::fs::read_dir(&receipts)
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .find(|path| {
                serde_json::from_slice::<serde_json::Value>(&std::fs::read(path).unwrap())
                    .unwrap()
                    .get("acquired_reference")
                    .and_then(|value| value.as_str())
                    .is_some_and(|reference| reference == pin)
            })
            .unwrap_or_else(|| panic!("no receipt for {pin}"))
    };
    let x_receipt = receipt_for(&x_child);
    let y_receipt = receipt_for(&y_child);
    // Same file position, different (internally consistent) identity.
    std::fs::copy(&x_receipt, &y_receipt).unwrap();

    h.use_launch_runtime();
    let mut gate = AcquisitionGate::new(h._home.path());
    let mut launch_cmd = h.shared_command(cache);
    launch_cmd.args(["--image", &y_index, "--root", "shell"]);
    let requests_before = server.count();
    let launch = Peer::spawn(launch_cmd, &gate, &[]);
    let output = launch.wait();
    assert!(
        !output.status.success(),
        "a corrupt receipt must fail the launch: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("receipt is corrupt"),
        "the receipt's own key must be what fails, not an unproven association: {stderr}"
    );
    assert!(
        !stderr.contains("not the immutable identity"),
        "a mis-keyed receipt is corruption, not a plain association mismatch: {stderr}"
    );
    assert_eq!(
        server.count(),
        requests_before,
        "a corrupt receipt must not be repaired by a registry request"
    );
    // No create: the only runtime invocations are the version/protocol probes.
    let log = h.msb_log();
    assert!(
        log.lines().all(|line| {
            let first = line.split_whitespace().next().unwrap_or("");
            first.is_empty() || first == "--version" || first == "__launch-protocol"
        }),
        "the launch created a sandbox despite the corrupt receipt; log: {log}"
    );
    gate.expect_none(Duration::from_millis(200));
}

/// A direct launch's program is literal: a catalog tool name selects no entry,
/// so no default argument, environment or provisioning applies — and the failed
/// runtime is a direct launcher failure (125), not anyhow's 1.
///
/// Process legs only (§6): the exit mapping (125), the empty stdout and the
/// debug-config marker that proves the launch reached builder wiring. Every
/// plan-side fact — the literal command, the default-deny policy, the
/// unprovisioned state and the golden — is asserted in
/// `driven::direct::direct_run_of_a_catalog_tool_name_provisions_nothing`.
#[test]
fn direct_run_of_a_catalog_tool_name_provisions_nothing() {
    let harness = Harness::warm();
    let options = ["--image", BOGUS_IMAGE, "--no-git"];
    let out = harness.direct(DirectInvocation {
        form: Form::Run,
        options: &options,
        vector: &["claude", "--x"],
        envs: &[],
    });
    assert!(stdout_of(&out).is_empty(), "{}", stdout_of(&out));
    assert_eq!(out.status.code(), Some(125), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains(CONFIG_MARKER),
        "the direct launch reached builder wiring: {}",
        stderr_of(&out)
    );
}

/// Both spellings reach the same process outcome.
///
/// Process leg only (§6): the exit mapping (125) on both spellings. That the
/// two plans are one observation is asserted in
/// `driven::direct::both_direct_spellings_share_one_observation`.
#[test]
fn both_direct_spellings_share_one_observation() {
    for form in DIRECT_FORMS {
        let harness = Harness::warm();
        let out = harness.direct(DirectInvocation {
            form,
            options: &["--image", BOGUS_IMAGE, "--memory", "3", "--no-git"],
            vector: &["claude", "--x"],
            envs: &[],
        });
        assert_eq!(out.status.code(), Some(125), "{form:?}");
    }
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

/// What one refusal attempt is: two unrelated `&str`s would be easy to swap, so
/// they travel together and are named here.
struct Refusal<'a> {
    /// The attempt being asserted, for failure messages.
    label: &'a str,
    /// The fake runtime's invocation log before this launch.
    runtime_log_before: &'a str,
}

/// The shared oracle for a pre-boot refusal: status 2, the actionable text, no
/// new runtime invocation and no guest-looking output.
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

/// Conflicting terminal flags are refused before boot on both direct routes.
#[test]
fn conflicting_terminal_flags_are_refused_before_boot() {
    for form in DIRECT_FORMS {
        for options in [vec!["--tty", "--no-tty"], vec!["-t", "-T"], vec!["-tT"]] {
            let mut harness = Harness::warm();
            harness.use_launch_runtime();
            let runtime_log_before = harness.msb_log();
            let mut cmd = harness.base_command();
            cmd.args(&options).args(["--image", BOGUS_IMAGE]);
            cmd.arg(match form {
                Form::Run => "run",
                Form::Separator => "--",
            });
            cmd.args(["cat"]);
            cmd.stdin(Stdio::null());
            let out = run_with_timeout(cmd, Duration::from_secs(60));
            let stderr = stderr_of(&out);
            assert_eq!(out.status.code(), Some(2), "{form:?} {options:?}: {stderr}");
            assert!(
                stderr.contains("cannot be used with"),
                "{form:?} {options:?}: {stderr}"
            );
            assert_eq!(
                harness.msb_log(),
                runtime_log_before,
                "{form:?} {options:?}: the runtime was invoked for a refused launch"
            );
        }
    }
}

/// A prefix terminal control is refused for a catalog tool and for `shell`,
/// before any runtime work: the flag cannot apply to a legacy launch.
#[test]
fn catalog_launches_refuse_a_prefix_terminal_control_before_boot() {
    for (options, tool) in [
        (vec!["-t"], "claude"),
        (vec!["--no-tty"], "claude"),
        (vec!["-T"], "shell"),
    ] {
        let mut harness = Harness::starter();
        harness.use_launch_runtime();
        let runtime_log_before = harness.msb_log();
        let mut cmd = harness.base_command();
        cmd.args(&options).arg(tool);
        cmd.stdin(Stdio::null());
        let out = run_with_timeout(cmd, Duration::from_secs(60));
        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(2), "{options:?} {tool}: {stderr}");
        assert!(
            stderr.contains("applies only to direct commands"),
            "{options:?} {tool}: {stderr}"
        );
        assert_eq!(
            harness.msb_log(),
            runtime_log_before,
            "{options:?} {tool}: the runtime was invoked for a refused launch"
        );
    }
}

/// An invalid *unused* tool still blocks a direct launch before any boot, while
/// `doctor` keeps diagnosing and a usage error stays status 2.
///
/// Process legs only (§6): the exit mapping, the absent banner, the
/// `--version`-only runtime log and the two recovery runs. The refusal and its
/// config-load timing are asserted in
/// `driven::direct::an_invalid_unused_tool_blocks_a_direct_launch_before_the_banner`.
#[test]
fn an_invalid_unused_tool_blocks_a_direct_launch_before_the_banner() {
    let harness = Harness::warm();
    harness.write_user("[[tools]]\nname = \"run\"\ncommand = \"x\"\n");
    let out = harness.direct(DirectInvocation {
        form: Form::Run,
        options: &["--image", BOGUS_IMAGE],
        vector: &["probe"],
        envs: &[],
    });
    assert_eq!(out.status.code(), Some(125), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stdout_of(&out).is_empty());
    // No launch banner and no runtime launch.
    assert!(!stderr.contains("==> agent-vm-"), "{stderr}");
    assert!(
        harness.msb_log().lines().all(|line| line == "--version"),
        "{}",
        harness.msb_log()
    );
    // The same broken catalog still lets `doctor` diagnose.
    let doctor = harness.builtin(&["doctor"], &[]);
    assert!(
        stderr_of(&doctor).contains("name `run` is reserved")
            || stdout_of(&doctor).contains("name `run` is reserved"),
        "{}",
        stderr_of(&doctor)
    );
    // A usage error is 2, before any of this.
    let usage = harness.direct(DirectInvocation {
        form: Form::Run,
        options: &["--image", BOGUS_IMAGE],
        vector: &[],
        envs: &[],
    });
    assert_eq!(usage.status.code(), Some(2), "{}", stderr_of(&usage));
}

/// A missing host credential is never the reason a direct launch fails: the
/// direct target requests no service, so an unreadable `credentials.yaml` is
/// inert here while a catalog tool that requests the same name still fails.
///
/// Process leg only (§6): the exit mapping on both routes (125 direct, not 125
/// for the requesting tool) and the debug-config marker. The plans themselves
/// are asserted in
/// `driven::direct::a_malformed_credentials_file_is_inert_for_a_direct_launch`.
#[test]
fn a_malformed_credentials_file_is_inert_for_a_direct_launch() {
    let harness = Harness::warm();
    harness.write_user(
        "[[tools]]\nname = \"wants\"\ncommand = \"wants\"\ncredentials = [\"same-name\"]\n",
    );
    write(
        &harness.home_root.join(".config/agent-vm/credentials.yaml"),
        "this: is: not: yaml: [\n",
    );
    for form in DIRECT_FORMS {
        let out = harness.direct(DirectInvocation {
            form,
            options: &["--image", BOGUS_IMAGE],
            vector: &["probe"],
            envs: &[],
        });
        let stderr = stderr_of(&out);
        // It reaches the runtime failure, not a YAML failure.
        assert!(
            stderr.contains(CONFIG_MARKER),
            "{form:?}: the launch reached the debug config: {stderr}"
        );
        assert_eq!(out.status.code(), Some(125), "{form:?}: {stderr}");
    }
    // Positive control: a catalog tool that *requests* the name does fail on
    // the malformed YAML.
    let requested = harness.launch_argv("wants", &["--image", BOGUS_IMAGE], &[]);
    assert_ne!(
        requested.status.code(),
        Some(125),
        "a requested catalog credential must fail like before: {}",
        stderr_of(&requested)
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

// ---------------------------------------------------------------------------
// #395 — a launch provisions its own configuration file's closure
// ---------------------------------------------------------------------------

fn tier_launch_env() -> [(&'static str, &'static str); 3] {
    [
        ("USER_SERVICE_KEY", TIER_USER_CANARY),
        ("PROJECT_SERVICE_KEY", TIER_PROJECT_CANARY),
        ("PRESENT_CONTROL", "visible-395"),
    ]
}

/// **L2.** A named credential request follows the same tier-local closure as the
/// built-in providers. Both services are authorized and *usable* (env-sourced,
/// `required`, one bearer injection each) and both variables are supplied to
/// every launch, so the exclusion is real provisioning rather than an inert
/// authorization.
#[test]
fn a_named_request_follows_its_closure_and_excludes_the_usable_other_tier() {
    // The tier-local closure — one header credential, the selected sentinel, the
    // provisioned provider, the persisted link — is asserted by
    // `driven::catalog::a_named_request_follows_its_closure_and_excludes_the_usable_other_tier`.
    // What only the real launch can show is the runtime child and the two
    // streams: exactly one capability probe, the control variable reaching the
    // child with neither captured source in it, and neither canary rendered or
    // written under the state root.
    let project = Harness::warm();
    project.write_user(TIER_SERVICE_USER_PI);
    project.write_project(TIER_SERVICE_PROJECT);
    write_credentials(&project.home_root, TIER_SERVICES_YAML);
    let out = project.launch_with_env("helper", &[], &tier_launch_env());
    let rendered = rendered_output(&out);
    assert!(project.saw_capability_probe(), "{rendered}");

    for canary in [TIER_USER_CANARY, TIER_PROJECT_CANARY] {
        assert!(!rendered.contains(canary), "{canary} leaked: {rendered}");
        assert_no_canary_files(&project.state_root, canary);
        let state = state_dir(&stderr_of(&out));
        assert_no_canary_files(
            &PathBuf::from(format!("{}.secrets", state.display())),
            canary,
        );
    }
    let child = project.msb_environ();
    assert!(
        child
            .lines()
            .any(|line| line == "PRESENT_CONTROL=visible-395"),
        "the control variable must reach the runtime child"
    );
    assert!(
        !child
            .lines()
            .any(|line| line.starts_with("PROJECT_SERVICE_KEY=")),
        "the captured source must be removed from the runtime child:\n{child}"
    );
}

/// **L3.** Wildcard references stay in their own tier, and a wildcard that closes
/// over a cycle still contributes each definition once. The paired controls are
/// the same usable two-service authorizations as L2.
#[test]
fn a_wildcard_root_reaches_only_its_own_tier_and_fixed_point() {
    // The closure, the cycle's fixed point, the tier-local header credential and
    // every persisted link are asserted by
    // `driven::catalog::a_wildcard_root_reaches_only_its_own_tier_and_fixed_point`.
    // The original's only process evidence is the capability probe: a credential
    // -bearing launch makes the SDK probe `<msb> __launch-protocol`, and that
    // round trip exists nowhere in a plan.
    let project = Harness::warm();
    project.write_user(TIER_SERVICE_USER_PI);
    project.write_project(TIER_SERVICE_PROJECT);
    write_credentials(&project.home_root, TIER_SERVICES_YAML);
    let out = project.launch_with_env("helper", &[], &tier_launch_env());
    assert!(project.saw_capability_probe(), "{}", rendered_output(&out));
}

/// **L4.** An invalid reference fails before any launch effect: no config dump,
/// no guest command, no runtime invocation, no project state allocation — and
/// the diagnostic keeps the tier, file, declaration, tool and field. Recovery
/// (`--help`, `doctor`) and a readable configured image survive.
#[test]
fn an_invalid_reference_fails_before_any_launch_effect() {
    // The last fragment is the cause-and-fix sentence, so a typo is never
    // reported as the cross-tier rule (and vice versa).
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
    for (label, user, project, _expected) in cases {
        let harness = Harness::new();
        harness.write_user(user);
        harness.write_project(project);
        let out = harness.launch_default("shell");
        let stderr = stderr_of(&out);
        let rendered = rendered_output(&out);
        // The diagnostic's own fragments and the absent project state are
        // asserted by `driven::catalog::an_invalid_reference_fails_before_any_launch_effect`.
        // What only the process can show: the failure status, no debug dump, no
        // guest command and a runtime that was never invoked.
        assert!(!out.status.success(), "{label}: {rendered}");
        assert!(!stderr.contains(CONFIG_MARKER), "{label}: {stderr}");
        assert!(!stderr.contains(GUEST_CMD_MARKER), "{label}: {stderr}");
        assert!(
            harness.msb_log().is_empty(),
            "{label}: the runtime must never be invoked: {}",
            harness.msb_log()
        );

        // Recovery stays usable, and the launch failure is never clap's.
        assert!(
            !stderr.contains("unrecognized subcommand"),
            "{label}: {stderr}"
        );
        let help = harness.builtin(&["--help"], &[]);
        assert!(help.status.success(), "{label}: {}", stderr_of(&help));
    }

    // Positive control: correcting the local declaration launches the same verb.
    let harness = Harness::warm();
    harness.write_user("");
    harness.write_project("[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"shell\"]\n");
    harness.write_project(
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\n\
         [[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"shell\"]\n",
    );
    let out = harness.launch_default("w");
    assert!(
        stderr_of(&out).contains(CONFIG_MARKER),
        "the corrected config must launch: {}",
        stderr_of(&out)
    );
}

/// #749 E6/G2, the process half: an inherited missing service lets the launch
/// and the direct command run to the runtime — the direct route's own exit code
/// is 125, not the credential refusal's 1 — while a name the launched tool
/// selects itself stops the launch with status 1 and never reaches the builder.
///
/// The reports, their count and the absent header credential are
/// `launch_plan::tests::driven::credentials::an_inherited_missing_yaml_service_continues_and_a_selected_one_fails`;
/// what remains here is the exit status, which no plan can carry.
#[test]
fn an_inherited_missing_yaml_service_continues_and_a_selected_one_fails() {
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

    // The direct route carries the same requests with the same provenance and
    // still reaches the runtime.
    for form in DIRECT_FORMS {
        let h = Harness::warm();
        h.write_user(INHERITED);
        write_credentials(&h.home_root, YAML);
        let out = h.direct(DirectInvocation {
            form,
            options: &["--image", BOGUS_IMAGE],
            vector: &["/bin/echo", "x"],
            envs: &[],
        });
        assert_eq!(
            out.status.code(),
            Some(125),
            "direct {form:?}: the command reaches the runtime, so nothing credential-related \
             stopped it: {}",
            stderr_of(&out)
        );
    }

    // Control: the *same* two names on the launched tool's own list stop the
    // launch, so "inherited" is a provenance and not "nothing is fatal".
    for service in ["unlisted-service", "required-service"] {
        let own = Harness::warm();
        own.write_user(&format!(
            "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ncredentials = [\"{service}\"]\n"
        ));
        write_credentials(&own.home_root, YAML);
        let out = own.launch("home:shell", &[]);
        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(1), "{service}: {stderr}");
        assert!(
            !stderr.contains(CONFIG_MARKER),
            "{service}: a selected missing name stops the launch: {stderr}"
        );
    }
}

/// #396 AC-guards: a selected topology error — a closure mount colliding with an
/// inherited declared `persist` link — is decided before the common launch effects,
/// even with an otherwise valid fork in the same closure.
#[test]
fn tool_mount_invalid_topology_precedes_common_launch_effects() {
    let harness = Harness::warm();
    std::fs::create_dir_all(harness.home_root.join("live")).unwrap();
    std::fs::create_dir_all(harness.home_root.join("fork-src")).unwrap();
    std::fs::write(harness.home_root.join("fork-src/marker"), "seed").unwrap();
    let shadow = format!("{}/x-state", harness.home_root.display());
    harness.write_user(&format!(
        "[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\ntools = [\"u\"]\n\
         mounts = [\"~/fork-src:/f:fork\", \"~/live:{shadow}:ro\"]\n\
         [[tools]]\nname = \"u\"\ncommand = \"/bin/echo\"\ntools = []\npersist = [\"x-state\"]\n"
    ));
    // Everything the launch could have written, before it is even started.
    let files_before = state_regular_files(&harness.state_root);
    let names_before = top_level_state(&harness);
    let out = harness.launch("t", &[]);
    let stderr = stderr_of(&out);
    assert!(!out.status.success(), "{stderr}");
    // Process legs only (§6): the inherited persist collision is decided before
    // the common launch effects. Its sentence is
    // `driven::mounts::tool_mount_invalid_topology_precedes_common_launch_effects`.
    assert!(
        !stderr.contains(CONFIG_MARKER),
        "no sandbox config may be built: {stderr}"
    );
    assert!(
        !stderr.contains(GUEST_CMD_MARKER),
        "no guest command may be built: {stderr}"
    );
    assert!(
        !stderr.contains("Initialized fork"),
        "the valid fork in the same closure must not be published: {stderr}"
    );
    assert_eq!(state_regular_files(&harness.state_root), files_before);
    assert_eq!(top_level_state(&harness), names_before);
    assert!(
        harness.msb_log().lines().all(|line| line == "--version"),
        "the runtime may only be version-probed: {}",
        harness.msb_log()
    );
}

/// The state root's top-level entry names, so a refused launch cannot have created
/// a project state directory or a fork store even if it wrote no regular file.
fn top_level_state(harness: &Harness) -> Vec<std::ffi::OsString> {
    let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(&harness.state_root)
        .map(|entries| entries.map(|entry| entry.unwrap().file_name()).collect())
        .unwrap_or_default();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// #202: `source: secretspec`, end to end through the compiled CLI
// ---------------------------------------------------------------------------
//
// Every test here runs the real binary against the debug-only fake endpoint
// (`fake::serve_if_requested`), which speaks real `secretspec.resolver/1` frames
// and returns only bytes the test wrote into its scenario. Phase 2 is reached
// through `Harness::use_launch_runtime()`: the SDK's launch-contract probe runs
// *before* the credential resolver, so a shell fixture would fail contract
// discovery and never read a second time.

const SECRETSPEC_TOOL: &str =
    "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\"]\n";

/// A warmed harness with a `source: secretspec` authorization for `my-service`,
/// the fake endpoint as its executable, and a real launch runtime.
fn secretspec_harness(extra: &[&str]) -> Harness {
    let mut h = Harness::warm();
    h.write_user(SECRETSPEC_TOOL);
    let manifest = h.project_root.join("secretspec.toml");
    write(
        &manifest,
        &fake_secretspec::manifest_with_env_provider("MY_SERVICE_KEY"),
    );
    write_credentials(
        &h.home_root,
        &fake_secretspec::secretspec_yaml(
            "my-service",
            "MY_SERVICE_KEY",
            &agent_vm_bin(),
            &manifest,
            extra,
        ),
    );
    h.use_launch_runtime();
    h
}

/// The scenario's directory: the harness home, so a test's transcript sits beside
/// the state it is swept for canaries.
fn scenario_in(
    home_root: &Path,
    name: &str,
    scenario: serde_json::Value,
) -> fake_secretspec::Scenario {
    fake_secretspec::write_scenario(home_root, name, scenario)
}

/// The process half: a real `secretspec serve` child is spawned, the ordered
/// start transcript stays protocol-clean, the fixture runtime is reached, and
/// neither the runtime's argv nor its environment carries the value.
///
/// Registration, the header entry, the proxy sentinel and the guest-visible file
/// sweep are
/// `launch_plan::tests::driven::credentials::a_secretspec_sourced_credential_is_registered_and_its_value_reaches_no_guest_file_output_or_child`.
#[test]
fn a_secretspec_sourced_credential_is_registered_and_its_value_reaches_no_guest_file_output_or_child()
 {
    let h = secretspec_harness(&[]);
    let canary = "sk-CANARY-202-e1";
    // The canary exists only in the fake's scenario: never in the launch
    // environment, so the sweep below is unconditional.
    let scenario = scenario_in(
        &h.home_root,
        "e1",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": {"value": canary}}}),
    );
    let out = h.launch_with_env(
        "t",
        &["--root"],
        &[(fake_secretspec::FAKE_ENV, scenario.path.to_str().unwrap())],
    );
    let rendered = rendered_output(&out);
    // The fixture runtime intentionally fails (93), which is evidence the launch
    // reached it rather than an invitation to assert success.
    assert!(!out.status.success(), "{rendered}");
    assert!(
        h.msb_log().lines().any(|line| line.starts_with("machine")),
        "the launch never reached the runtime: {rendered}"
    );
    assert!(
        !rendered.contains(canary),
        "a value reached agent-vm's own output"
    );
    assert!(!h.msb_log().contains(canary));
    assert!(!h.msb_environ().contains(canary));
    // The transcript is value-free by construction and the fake never recorded a
    // frame that breaks the protocol.
    assert!(fake_secretspec::violations(&scenario).is_empty());
    assert!(
        !std::fs::read_to_string(&scenario.transcript)
            .unwrap_or_default()
            .contains(canary)
    );
}

/// The authorization file for the harness's project, with the fake endpoint as
/// the executable. `required` adds the entry-level policy.
fn write_secretspec_credentials(
    h: &Harness,
    executable: &Path,
    table_extra: &[&str],
    required: bool,
) {
    let manifest = h.project_root.join("secretspec.toml");
    write(
        &manifest,
        &fake_secretspec::manifest_with_env_provider("MY_SERVICE_KEY"),
    );
    let body = fake_secretspec::secretspec_yaml(
        "my-service",
        "MY_SERVICE_KEY",
        executable,
        &manifest,
        table_extra,
    );
    let body = if required {
        body.replace(
            "    source: secretspec\n",
            "    source: secretspec\n    required: true\n",
        )
    } else {
        body
    };
    write_credentials(&h.home_root, &body);
}

fn fake_env(scenario: &fake_secretspec::Scenario) -> Vec<(&str, &str)> {
    vec![(
        fake_secretspec::FAKE_ENV,
        scenario.path.to_str().expect("a UTF-8 scenario path"),
    )]
}

/// The launch reached the runtime: the fixture exits 93 on a real `machine`
/// invocation, so "failed" plus a `machine ` line is success here.
fn assert_reached_runtime(h: &Harness, out: &Output) {
    let rendered = rendered_output(out);
    assert!(!out.status.success(), "{rendered}");
    assert!(
        h.msb_log().lines().any(|line| line.starts_with("machine")),
        "the launch never reached the runtime: {rendered}"
    );
}

#[test]
fn one_service_with_one_rule_reads_exactly_twice_and_n_rules_reads_one_plus_n() {
    // One service, one rule: phase 1 plus one rule is two reads, and the
    // transcript ends with `rpc.shutdown` even though `create` failed (93),
    // because the launch closes its sessions after `task.await` on both
    // outcomes.
    let h = secretspec_harness(&[]);
    let scenario = scenario_in(
        &h.home_root,
        "e1b-one",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": {"value": "sk-value"}}}),
    );
    let out = h.launch_with_env("t", &["--root"], &fake_env(&scenario));
    assert_reached_runtime(&h, &out);
    assert_eq!(
        fake_secretspec::requests(&scenario, "rpc.initialize").len(),
        1
    );
    assert_eq!(
        fake_secretspec::requests(&scenario, "resolver.get").len(),
        2
    );
    // The close is asserted from the *request* events, not from the transcript's
    // final line: the fake's own `exit` record is written after agent-vm has
    // already returned, so reading it here raced the child (the race was lost
    // under a loaded host, while every fact this test is about was already on
    // disk). "One shutdown, after the last read" is the claim: a launch that
    // skipped close on the failure path would still show two gets and no
    // shutdown.
    let events = fake_secretspec::transcript(&scenario);
    let shutdowns: Vec<usize> = events
        .iter()
        .enumerate()
        .filter(|(_, event)| event["event"] == "request" && event["method"] == "rpc.shutdown")
        .map(|(index, _)| index)
        .collect();
    assert_eq!(shutdowns.len(), 1, "{events:?}");
    let last_get = events
        .iter()
        .rposition(|event| event["event"] == "request" && event["method"] == "resolver.get")
        .expect("the two gets above");
    assert!(
        shutdowns[0] > last_get,
        "`rpc.shutdown` must follow the last read: {events:?}"
    );

    // One service with three rules: one phase-1 read plus three phase-2 reads.
    let h = secretspec_harness_with_rules(3);
    let scenario = scenario_in(
        &h.home_root,
        "e1b-three",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": {"value": "sk-value"}}}),
    );
    let out = h.launch_with_env("t", &["--root"], &fake_env(&scenario));
    assert_reached_runtime(&h, &out);
    assert_eq!(
        fake_secretspec::requests(&scenario, "resolver.get").len(),
        4
    );
    assert_eq!(
        fake_secretspec::requests(&scenario, "rpc.initialize").len(),
        1
    );
    assert_eq!(
        fake_secretspec::requests(&scenario, "rpc.shutdown").len(),
        1
    );
}

/// The same harness with `rules` injection rules on the one credential.
fn secretspec_harness_with_rules(rules: usize) -> Harness {
    let mut h = Harness::warm();
    h.write_user(SECRETSPEC_TOOL);
    let manifest = h.project_root.join("secretspec.toml");
    write(
        &manifest,
        &fake_secretspec::manifest_with_env_provider("MY_SERVICE_KEY"),
    );
    let inject: Vec<String> = (0..rules)
        .map(|index| format!("{{domain: api{index}.my-service.example, scheme: bearer}}"))
        .collect();
    write_credentials(
        &h.home_root,
        &format!(
            "credentials:\n  - service: my-service\n    source: secretspec\n    apiKey:\n      \
             name: MY_SERVICE_KEY\n      sentinelEnv: true\n      inject: [{}]\n    secretspec:\n      \
             executable: {}\n      manifest: {}\n      profile: default\n",
            inject.join(", "),
            agent_vm_bin().display(),
            manifest.display()
        ),
    );
    h.use_launch_runtime();
    h
}

#[test]
fn an_unavailable_required_secretspec_source_fails_before_the_image_stage() {
    let h = secretspec_harness(&[]);
    write_secretspec_credentials(&h, &agent_vm_bin(), &[], true);
    let scenario = scenario_in(
        &h.home_root,
        "e2",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": "missing"}}),
    );
    let mut envs = fake_env(&scenario);
    // The keychain seam must not rescue a SecretSpec read: this is the same
    // service name.
    let canary = "sk-CANARY-202-e2-keychain";
    let credential = format!("my-service={canary}");
    envs.push(("AGENT_VM_TEST_CREDENTIAL", credential.as_str()));
    let out = h.launch_with_env("t", &[], &envs);
    let rendered = rendered_output(&out);
    assert!(!out.status.success(), "{rendered}");
    assert!(
        rendered.contains("SecretSpec has no value for `MY_SERVICE_KEY`"),
        "{rendered}"
    );
    assert!(rendered.contains("my-service"), "{rendered}");
    assert!(!rendered.contains(canary), "{rendered}");
    // Before the image stage: no runtime and no config dump.
    assert!(!rendered.contains(CONFIG_MARKER), "{rendered}");
    assert!(!h.saw_capability_probe(), "{rendered}");
    assert!(h.msb_log().lines().all(|line| line == "--version"));
}

/// AC3's second `required: true` case. `undeclared` maps to `Missing` (§1.4), so
/// a required service must fail before the image stage exactly as `missing`
/// does, naming the service and SecretSpec.
#[test]
fn a_required_undeclared_secretspec_source_fails_before_the_image_stage() {
    let h = secretspec_harness(&[]);
    write_secretspec_credentials(&h, &agent_vm_bin(), &[], true);
    let scenario = scenario_in(
        &h.home_root,
        "e2b",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": "undeclared"}}),
    );
    let out = h.launch_with_env("t", &[], &fake_env(&scenario));
    let rendered = rendered_output(&out);
    assert!(!out.status.success(), "{rendered}");
    assert!(
        rendered.contains("SecretSpec has no value for `MY_SERVICE_KEY`"),
        "{rendered}"
    );
    assert!(rendered.contains("my-service"), "{rendered}");
    // Before the image stage: no runtime and no config dump.
    assert!(!rendered.contains(CONFIG_MARKER), "{rendered}");
    assert!(!h.saw_capability_probe(), "{rendered}");
    assert!(h.msb_log().lines().all(|line| line == "--version"));
}

#[test]
fn an_unavailable_optional_secretspec_source_warns_and_proceeds() {
    let h = secretspec_harness(&[]);
    let scenario = scenario_in(
        &h.home_root,
        "e3",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": "undeclared"}}),
    );
    let out = h.launch_with_env("t", &["--root"], &fake_env(&scenario));
    let rendered = rendered_output(&out);
    assert!(
        rendered.contains("SecretSpec has no value for `MY_SERVICE_KEY`"),
        "{rendered}"
    );
    assert!(rendered.contains("; continuing without it"), "{rendered}");
    assert_reached_runtime(&h, &out);
}

#[test]
fn a_failed_prompt_refusal_is_one_start_and_one_read() {
    // The wired half of the retry defect: the fake sends `client.prompt` and then
    // closes, so the client's *refusal* of it is the write that fails. That is a
    // session lost mid-request, so the resolve is not re-sent — one child, one
    // `resolver.get` — and the launch continues without the optional credential.
    let h = secretspec_harness(&[]);
    let scenario = scenario_in(
        &h.home_root,
        "e3b-prompt",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": "prompt_then_close_input"}}),
    );
    let out = h.launch_with_env("t", &["--root"], &fake_env(&scenario));
    let rendered = rendered_output(&out);
    assert!(rendered.contains("; continuing without it"), "{rendered}");
    assert_eq!(
        fake_secretspec::events(&scenario, "start").len(),
        1,
        "a request that was accepted must not be re-sent"
    );
    assert_eq!(
        fake_secretspec::requests(&scenario, "resolver.get").len(),
        1
    );
    assert_reached_runtime(&h, &out);
}

#[test]
fn the_override_rescues_a_required_secretspec_source() {
    let h = secretspec_harness(&[]);
    write_secretspec_credentials(&h, &agent_vm_bin(), &[], true);
    let scenario = scenario_in(
        &h.home_root,
        "e4",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": "missing"}}),
    );
    let out = h.launch_with_env(
        "t",
        &["--root", "--allow-missing-credentials"],
        &fake_env(&scenario),
    );
    let rendered = rendered_output(&out);
    assert!(
        rendered.contains("; continuing without it because --allow-missing-credentials was passed"),
        "{rendered}"
    );
    assert_reached_runtime(&h, &out);
}

#[test]
fn secretspec_startup_failures_name_the_fix() {
    // The executable is absent: no child, no transcript.
    let h = secretspec_harness(&[]);
    write_secretspec_credentials(&h, Path::new("/nonexistent/secretspec"), &[], false);
    let scenario = scenario_in(&h.home_root, "e5-absent", serde_json::json!({}));
    let out = h.launch_with_env("t", &[], &fake_env(&scenario));
    let rendered = rendered_output(&out);
    assert!(
        rendered.contains("`secretspec.executable` does not exist or is not an executable file"),
        "{rendered}"
    );
    assert!(fake_secretspec::transcript(&scenario).is_empty());

    // Each handshake failure names its own fix and, for the gate failures, sends
    // no `resolver.get` at all. The last field is "the child had already exited,
    // so its transcript cannot record a get" — every other case asserts the
    // refusal happened **before** the first read.
    let cases: [(&str, serde_json::Value, &str, bool); 8] = [
        (
            "e5-hang",
            serde_json::json!({"handshake": "hang"}),
            "did not complete its handshake within 5 seconds",
            false,
        ),
        (
            "e5-exit",
            serde_json::json!({"handshake": {"exit": {"code": 2}}}),
            "needs SecretSpec 0.21 or newer",
            true,
        ),
        (
            "e5-version",
            serde_json::json!({"handshake": {"error": {"kind": "unsupported_version"}}}),
            "does not speak `secretspec.resolver` version 1",
            false,
        ),
        (
            "e5-v2",
            serde_json::json!({"handshake": {"version": {"protocol": "secretspec.resolver", "version": 2}}}),
            "does not speak `secretspec.resolver` version 1",
            false,
        ),
        (
            "e5-norelease",
            serde_json::json!({"handshake": "no_release"}),
            "mandatory `resolver.get` and `resolver.release`",
            false,
        ),
        (
            "e5-limits",
            serde_json::json!({"handshake": {"limits": {"max_frame_bytes": 4095, "max_in_flight": 1}}}),
            "sent a frame that does not follow `secretspec.resolver/1`",
            false,
        ),
        (
            "e5-nolimits",
            serde_json::json!({"handshake": "no_limits"}),
            "sent a frame that does not follow `secretspec.resolver/1`",
            false,
        ),
        (
            "e5-writable",
            serde_json::json!({"handshake": "writable"}),
            "offered write methods",
            false,
        ),
    ];
    for (name, scenario_value, fragment, may_have_reached_child) in cases {
        let h = secretspec_harness(&[]);
        let scenario = scenario_in(&h.home_root, name, scenario_value);
        let out = h.launch_with_env("t", &[], &fake_env(&scenario));
        let rendered = rendered_output(&out);
        assert!(!out.status.success(), "{name}: {rendered}");
        assert!(rendered.contains(fragment), "{name}: {rendered}");
        if !may_have_reached_child {
            assert!(
                fake_secretspec::requests(&scenario, "resolver.get").is_empty(),
                "{name}: a get was sent after a refused gate"
            );
        }
    }
}

#[test]
fn unsupported_secretspec_features_are_refused_not_approximated() {
    for (name, answer, fragment) in [
        (
            "e6-aspth",
            serde_json::json!({"secrets": {"MY_SERVICE_KEY": "as_path"}}),
            "uses `as_path`",
        ),
        (
            "e6-prompt",
            serde_json::json!({"secrets": {"MY_SERVICE_KEY": "prompt"}}),
            "would have to be generated or prompted for",
        ),
        (
            "e6-generated",
            serde_json::json!({"secrets": {"MY_SERVICE_KEY": "generated"}}),
            "does not follow `secretspec.resolver/1`",
        ),
        (
            "e6-failed",
            serde_json::json!({"secrets": {"MY_SERVICE_KEY": {"error": {"kind": "operation_failed"}}}}),
            "provider could not resolve the secret",
        ),
        (
            "e6-binary",
            serde_json::json!({"secrets": {"MY_SERVICE_KEY": "binary"}}),
            "provider could not resolve the secret",
        ),
    ] {
        let h = secretspec_harness(&[]);
        let scenario = scenario_in(&h.home_root, name, answer);
        let out = h.launch_with_env("t", &[], &fake_env(&scenario));
        let rendered = rendered_output(&out);
        // Every one of these is an *availability* outcome per the issue's
        // mapping, so an optional credential warns and the launch proceeds; what
        // must never happen is the launch pretending the value exists.
        assert!(rendered.contains(fragment), "{name}: {rendered}");
        assert!(
            rendered.contains("; continuing without it"),
            "{name}: {rendered}"
        );
        assert!(
            !rendered.contains("sk-CANARY-202-e6"),
            "{name}: a value surfaced"
        );
        assert!(
            rendered.contains(CONFIG_MARKER),
            "{name}: the launch must proceed"
        );
    }
}

#[test]
fn a_rejected_secretspec_value_is_a_hard_error_even_with_the_override() {
    let canary = " sk-CANARY-202-e7";
    for extra in [&[][..], &["--allow-missing-credentials"][..]] {
        let h = secretspec_harness(&[]);
        let scenario = scenario_in(
            &h.home_root,
            "e7",
            serde_json::json!({"secrets": {"MY_SERVICE_KEY": {"value": canary}}}),
        );
        let out = h.launch_with_env("t", extra, &fake_env(&scenario));
        let rendered = rendered_output(&out);
        assert!(!out.status.success(), "{rendered}");
        assert!(
            rendered.contains("cannot be used: a leading or trailing space"),
            "{rendered}"
        );
        assert!(rendered.contains("Fix it in SecretSpec"), "{rendered}");
        assert!(
            !rendered.contains("sk-CANARY-202-e7"),
            "a value reached agent-vm's own output"
        );
        assert!(!rendered.contains(CONFIG_MARKER), "{rendered}");
    }
}

#[test]
fn an_unrequested_secretspec_authorization_spawns_nothing() {
    let h = secretspec_harness(&[]);
    // The tool requests a *different* service, which is unauthorized: the launch
    // fails on that (not on SecretSpec) and the SecretSpec entry stays inert.
    h.write_user("[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"other-service\"]\n");
    let scenario = scenario_in(
        &h.home_root,
        "e8",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": {"value": "sk-value"}}}),
    );
    let out = h.launch_with_env("t", &[], &fake_env(&scenario));
    let rendered = rendered_output(&out);
    assert!(!out.status.success(), "{rendered}");
    assert!(rendered.contains("other-service"), "{rendered}");
    assert!(
        !scenario.transcript.exists(),
        "an unrequested authorization must not spawn a child"
    );
}

#[test]
fn a_project_cannot_redirect_the_secretspec_source() {
    let h = secretspec_harness(&[]);
    // The configured manifest lives **outside** the project, so the project-dir
    // `secretspec.toml` below is a distinguishable decoy rather than the very
    // file that was configured: an assertion on a path both spellings share
    // would pass whichever one the child was handed.
    let configured = h.home_root.join("agent-vm-secretspec.toml");
    write(
        &configured,
        &fake_secretspec::manifest_with_env_provider("MY_SERVICE_KEY"),
    );
    write_credentials(
        &h.home_root,
        &fake_secretspec::secretspec_yaml(
            "my-service",
            "MY_SERVICE_KEY",
            &agent_vm_bin(),
            &configured,
            &[],
        ),
    );
    // A project config that tries to select the credential, a project-dir
    // manifest, a decoy executable first on PATH and in the project dir, and
    // SecretSpec's own navigation variables in the host environment.
    h.write_project("[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\"]\n");
    let decoy = h.project_root.join("secretspec");
    write(&decoy, "#!/bin/sh\ntouch \"$0.decoy-ran\"\nexit 0\n");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o755)).unwrap();
    write(
        &h.project_root.join("secretspec.toml"),
        "[project]\nname = \"decoy\"\n",
    );
    let scenario = scenario_in(
        &h.home_root,
        "e9",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": {"value": "sk-value"}}}),
    );
    let mut envs = fake_env(&scenario);
    envs.push(("SECRETSPEC_FILE", "/tmp/decoy.toml"));
    envs.push(("SECRETSPEC_PROVIDER", "env"));
    // The decoy really is first on `PATH`: without this, the assertion below
    // ("the decoy never ran") would pass on a launch whose `PATH` never
    // contained it, and story 13's claim would rest on nothing.
    let decoys = decoys_path(&h.project_root);
    envs.push(("PATH", decoys.as_str()));
    let out = h.launch_with_env("t", &["--root"], &envs);
    assert_reached_runtime(&h, &out);
    let starts = fake_secretspec::events(&scenario, "start");
    assert_eq!(starts.len(), 1, "one child, the configured one");
    // The argv/cwd/environment the child actually got.
    assert_eq!(
        starts[0]["argv"],
        serde_json::json!(["serve", "--read-only"])
    );
    assert_eq!(
        starts[0]["secretspec_env"],
        serde_json::json!([]),
        "SECRETSPEC_* is stripped from the child"
    );
    // The configured manifest (the user's own path), never the project's
    // `secretspec.toml`, and the pinned profile and provider.
    let initialize = fake_secretspec::requests(&scenario, "rpc.initialize");
    assert_eq!(initialize.len(), 1, "one initialize per session");
    assert_eq!(
        initialize[0]["params"]["application"]["manifest"]["path"],
        serde_json::json!(configured.display().to_string()),
        "the child must be handed the configured manifest, not the project's"
    );
    assert_eq!(
        initialize[0]["params"]["application"]["profile"],
        serde_json::json!("default")
    );
    assert_eq!(
        initialize[0]["params"]["application"]["provider"],
        serde_json::Value::Null
    );
    assert!(!decoy.with_extension("decoy-ran").exists());
    assert!(!h.project_root.join("secretspec.decoy-ran").exists());
}

#[test]
fn a_secretspec_leader_that_exits_between_phases_is_restarted_for_phase_two() {
    let h = secretspec_harness(&[]);
    let gate = h.home_root.join("e10-gate");
    let scenario = scenario_in(
        &h.home_root,
        "e10",
        serde_json::json!({
            "secrets": {"MY_SERVICE_KEY": {"value": "sk-value"}},
            // The leader exits after phase 1's read, leaving phase 2 to restart.
            "exit_after_gets": 1,
            "gate": gate,
        }),
    );
    let mut cmd = h.base_command();
    for (key, value) in fake_env(&scenario) {
        cmd.env(key, value);
    }
    // `--image BOGUS_IMAGE`, the override `launch_with_env` adds: without it the
    // launch falls through to the default tier and spends ~57 s of its 60 s bugdet
    // in `pull_policy: always` acquisition — real network acquisition, nothing to
    // do with SecretSpec, and the reason this test was the slowest one here.
    cmd.args(["--image", BOGUS_IMAGE]);
    cmd.args(["--root"]).arg("t");
    // A real barrier: the first get is held until this file exists, so "phase 1
    // is done" is observed rather than guessed. The opener runs on its own thread
    // so the launch itself stays inside one bound.
    let transcript = scenario.transcript.clone();
    let gate_path = gate.clone();
    let opener = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !std::fs::read_to_string(&transcript)
            .unwrap_or_default()
            .contains("\"resolver.get\"")
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        write(&gate_path, "go");
    });
    let out = run_with_timeout(cmd, Duration::from_secs(30));
    opener.join().expect("the gate opener finished");
    assert!(!out.status.success(), "the fixture runtime fails by design");
    // AC8: two children, and the launch reached the runtime through the second.
    assert_eq!(
        fake_secretspec::requests(&scenario, "rpc.initialize").len(),
        2,
        "{:?}",
        fake_secretspec::transcript(&scenario)
    );
    assert_eq!(fake_secretspec::events(&scenario, "start").len(), 2);
    assert!(
        h.msb_log().lines().any(|line| line.starts_with("machine")),
        "phase 2 never reached the runtime"
    );
}

/// The process half: both duplicated keys refuse under both policies without
/// reaching the builder. The schema reason is
/// `launch_plan::tests::driven::credentials::a_duplicate_source_or_secretspec_key_is_refused_by_the_black_box`.
#[test]
fn a_duplicate_source_or_secretspec_key_is_refused_by_the_black_box() {
    let h = secretspec_harness(&[]);
    let manifest = h.project_root.join("secretspec.toml");
    write(
        &manifest,
        &fake_secretspec::manifest_with_env_provider("MY_SERVICE_KEY"),
    );
    let base = fake_secretspec::secretspec_yaml(
        "my-service",
        "MY_SERVICE_KEY",
        &agent_vm_bin(),
        &manifest,
        &[],
    );
    let duplicates = [
        base.replace(
            "    source: secretspec\n",
            "    source: secretspec\n    source: env\n",
        ),
        base.replace(
            "      profile: default\n",
            "      profile: default\n      profile: other\n",
        ),
    ];
    let scenario = scenario_in(&h.home_root, "e14", serde_json::json!({}));
    for body in duplicates {
        write_credentials(&h.home_root, &body);
        for extra in [&[][..], &["--allow-missing-credentials"][..]] {
            let out = h.launch_with_env("t", extra, &fake_env(&scenario));
            let rendered = rendered_output(&out);
            assert!(!out.status.success(), "{rendered}");
            assert!(!rendered.contains(CONFIG_MARKER), "{rendered}");
        }
    }
}

#[test]
fn an_env_provider_value_from_the_launch_environment_is_ambient_input() {
    // The provider's own input variable is set in the *launch* environment. The
    // resolved value must reach no guest file, config dump, argv or agent-vm
    // output — while the variable itself is legitimately inherited by every
    // child of the launch, because it is that provider's input. This test exists
    // to keep E1's unconditional sweep honest about which half is guaranteed:
    // agent-vm never *newly assigns* a value to a child's environment, and it
    // does not scrub ambient host variables it was itself started with
    // (ADR-0055, USAGE "trusted input").
    let h = secretspec_harness(&[]);
    let canary = "sk-CANARY-202-e15-provider";
    let scenario = scenario_in(
        &h.home_root,
        "e15",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": {"value": canary}}}),
    );
    let mut envs = fake_env(&scenario);
    envs.push(("MY_SERVICE_KEY_PROVIDER_INPUT", canary));
    let out = h.launch_with_env("t", &["--root"], &envs);
    let rendered = rendered_output(&out);
    assert_reached_runtime(&h, &out);
    assert!(
        !rendered.contains(canary),
        "a value reached agent-vm's own output"
    );
    assert!(!h.msb_log().contains(canary), "a value reached an argv");
    assert_no_canary_files(&h.state_root, canary);
    // The deliberate positive half: an ambient host variable is passed through to
    // the launch's children, exactly as a hand-run `secretspec` would see it. It
    // is asserted, not tolerated, so nobody can read this test as "agent-vm
    // scrubs it" — the guarantee is about values it *emits*, and about the
    // authorization, not about the operator's own environment.
    let provider_input_inherited = h
        .msb_environ()
        .lines()
        .any(|line| line == format!("MY_SERVICE_KEY_PROVIDER_INPUT={canary}"));
    assert!(
        provider_input_inherited,
        "the provider's named input variable must be inherited by the launch's children"
    );
}

/// E13, in three arms, because a plain CLI verb does not discriminate: the fake
/// activates only for exactly `serve --read-only`, so a *release* binary with a
/// hook still compiled in would pass a `doctor` check.
///
/// The arms are mutually exclusive by profile, because the evidence each can
/// produce depends on which binary `CARGO_BIN_EXE_agent-vm` points at: a debug
/// run can only show that the seam *does* activate (arm c), and a release run can
/// only show that it does *not* (arms a and b). Neither arm is skipped silently —
/// whichever profile runs, this test asserts the seam's behaviour for it, and the
/// `--release` run (§5.3) is the one that is release evidence. `cargo check
/// --release` neither run nor evidence.
#[test]
fn a_release_binary_ignores_the_fake_environment() {
    let dir = tempfile::tempdir().unwrap();
    let scenario = fake_secretspec::write_scenario(
        dir.path(),
        "e13",
        serde_json::json!({"secrets": {"MY_SERVICE_KEY": {"value": "sk-CANARY-202-e13"}}}),
    );
    let binary = agent_vm_bin();
    // `env_clear` first: it clears explicitly added variables too, so setting the
    // fake's variable before it would silently unset it and make the negative
    // control vacuous (the arm would pass because the fixture never activates,
    // not because a release build ignores it).
    let activation = |binary: &Path| {
        let mut cmd = std::process::Command::new(binary);
        cmd.args(["serve", "--read-only"])
            .env_clear()
            .env(fake_secretspec::FAKE_ENV, &scenario.path)
            .stdin(std::process::Stdio::null());
        run_with_timeout(cmd, Duration::from_secs(20))
    };

    if !cfg!(debug_assertions) {
        // (a) The release binary must treat `serve --read-only` as the real CLI
        // does: rejected by clap, no transcript, no NDJSON on stdout.
        let release = activation(&binary);
        let stdout = stdout_of(&release);
        assert!(
            !stdout.starts_with("{\"jsonrpc\""),
            "a release binary answered a protocol frame: {stdout}"
        );
        assert!(
            !scenario.transcript.exists(),
            "a release binary activated the fake endpoint"
        );
        assert!(
            !release.status.success(),
            "a release binary accepted `serve --read-only` as a verb"
        );
        assert!(
            stderr_of(&release).contains("unrecognized subcommand"),
            "the real CLI must reject the argv, not fail for another reason: {}",
            stderr_of(&release)
        );
        assert!(!stdout.contains("sk-CANARY-202-e13"));

        // (b) A healthy-binary control: `doctor` runs normally with the fake env
        // set, and does not activate the fake either — it never runs
        // `secretspec`.
        let control = {
            let h = Harness::new();
            h.builtin(
                &["doctor"],
                &[(fake_secretspec::FAKE_ENV, scenario.path.to_str().unwrap())],
            )
        };
        let rendered = rendered_output(&control);
        assert!(
            control.status.success(),
            "doctor must run normally: {rendered}"
        );
        assert!(
            rendered.contains("==> this project"),
            "doctor must print its sections: {rendered}"
        );
        assert!(
            !scenario.transcript.exists(),
            "doctor must not activate the fake endpoint"
        );
    }

    // (c) The debug positive control: the same activation-shaped argv *does*
    // answer, so (a) cannot pass because the fake never activates at all.
    //
    // One `rpc.initialize` is framed here exactly as `protocol::initialize_frame`
    // frames it (P1 pins the client's own frames against this same fake), so the
    // control proves the endpoint *answers* rather than merely starting, and an
    // endpoint that hung or refused everything could not satisfy it.
    if cfg!(debug_assertions) {
        let initialize = format!(
            "{}\n",
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "rpc.initialize",
                "_meta": { "deadline_unix_ms": 4_000_000_000_000u64 },
                "params": {
                    "protocol": "secretspec.resolver",
                    "versions": [1],
                    "client": { "name": "agent-vm", "version": env!("CARGO_PKG_VERSION") },
                    "limits": { "max_frame_bytes": 16 * 1024, "max_in_flight": 1 },
                    "application": {
                        "manifest": { "kind": "path", "path": "/tmp/e13/secretspec.toml" },
                        "provider": null,
                        "profile": "default",
                        "scope": null,
                        "reason": null,
                    }
                }
            })
        );
        let mut cmd = std::process::Command::new(&binary);
        cmd.args(["serve", "--read-only"])
            .env_clear()
            .env(fake_secretspec::FAKE_ENV, &scenario.path);
        let answer = run_with_input(cmd, Some(&initialize), Duration::from_secs(20));
        let stdout = stdout_of(&answer);
        assert!(
            stdout.starts_with("{\"jsonrpc\""),
            "the debug binary must answer the fake's argv: {stdout}"
        );
        assert!(
            stdout.contains("\"protocol\":\"secretspec.resolver\""),
            "the answer must be the initialize result: {stdout}"
        );
        assert!(scenario.transcript.exists());
    }
}

/// E12 / M1 — the **real** SecretSpec binary, opt-in.
///
/// `#[ignore]` plus an environment gate, so neither a default run nor a stray
/// `--ignored` can point this at a developer's real store:
///
/// ```text
/// AGENT_VM_E2E_SECRETSPEC=/opt/homebrew/bin/secretspec cargo test -p agent-vm \
///   --test launch_boundaries a_real_secretspec_serve_round_trip -- --ignored --exact
/// ```
///
/// The configured executable is the operator's Homebrew symlink **as it is** — no
/// `chmod`, `chown`, copy or reinstall — and every input is isolated: a fresh
/// `HOME`, a manifest inside this harness's own `TempDir`, a generated canary.
/// The launch is isolated by `Harness::base_command`'s `env_clear`, so
/// agent-vm's `SECRETSPEC_*`, `XDG_*` and everything else from the developer's
/// shell is absent and the `secretspec serve` child writes its audit log under
/// the harness `HOME` by default. The audit command below reproduces **that**
/// environment exactly — `env_clear`, `HOME`, `PATH` — because it must read the
/// store the child wrote (pinning `XDG_STATE_HOME` somewhere else is how an
/// earlier version of this test reported "No audit log found").
#[test]
#[ignore = "opt-in: needs a real secretspec 0.21+ binary (AGENT_VM_E2E_SECRETSPEC)"]
fn a_real_secretspec_serve_round_trip() {
    let Ok(executable) = std::env::var("AGENT_VM_E2E_SECRETSPEC") else {
        panic!("set AGENT_VM_E2E_SECRETSPEC to a real secretspec 0.21+ binary");
    };
    let executable = PathBuf::from(executable);
    let canary = format!("sk-CANARY-202-e12-{}", std::process::id());
    let mut h = Harness::warm();
    h.write_user(SECRETSPEC_TOOL);
    // The documented provider mechanism: a manifest-level `providers = [...]`,
    // with no SecretSpec user configuration and no SECRETSPEC_PROVIDER.
    // Isolated test data: a fresh `HOME`, a manifest inside this harness's own
    // `TempDir` (private, and removed with it, so no predictable shared `/tmp`
    // path is ever written — a pre-planted symlink would otherwise redirect the
    // write), and a generated canary.
    let manifest = h.home_root.join("e12-secretspec.toml");
    write(
        &manifest,
        &format!(
            "[project]\nname = \"agent-vm-e12\"\nrevision = \"1.0\"\n\n[profiles.default]\n\
             MY_SERVICE_KEY = {{ description = \"agent-vm e12\", providers = [\"env\"], required = \
             false, default = \"{canary}\" }}\n\
             BINARY_KEY = {{ description = \"agent-vm e12 binary\", required = false, encoding = \
             \"base64\", default = \"//79\" }}\n"
        ),
    );
    write_credentials(
        &h.home_root,
        &format!(
            "credentials:\n  - service: my-service\n    source: secretspec\n    apiKey:\n      \
             name: MY_SERVICE_KEY\n      sentinelEnv: true\n      inject: [{{domain: \
             api.my-service.example, scheme: bearer}}]\n    secretspec:\n      executable: \
             {}\n      manifest: {}\n      profile: default\n",
            executable.display(),
            manifest.display()
        ),
    );
    // Shadowing decoys: the absolute path must win.
    let decoy = h.project_root.join("secretspec");
    write(&decoy, "#!/bin/sh\ntouch \"$0.decoy-ran\"\nexit 0\n");
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o755)).unwrap();
    h.use_launch_runtime();

    h.write_user(
        "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\", \"binary-key\"]\n",
    );
    let credentials =
        std::fs::read_to_string(h.home_root.join(".config/agent-vm/credentials.yaml")).unwrap();
    write_credentials(
        &h.home_root,
        &format!(
            "{credentials}  - service: binary-key\n    source: secretspec\n    apiKey:\n      \
             name: BINARY_KEY\n      sentinelEnv: true\n      inject: [{{domain: \
             api.binary-key.example, scheme: bearer}}]\n    secretspec:\n      executable: \
             {}\n      manifest: {}\n      profile: default\n      name: BINARY_KEY\n",
            executable.display(),
            manifest.display()
        ),
    );
    let out = h.launch_with_env(
        "t",
        &["--root"],
        &[(
            "PATH",
            &format!(
                "{}:{}",
                h.project_root.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )],
    );
    let rendered = rendered_output(&out);
    assert_reached_runtime(&h, &out);
    // The canary exists only in the isolated manifest and, transiently, in the
    // server's own answer.
    assert!(
        !rendered.contains(&canary),
        "a value reached agent-vm's own output"
    );
    assert!(!h.msb_log().contains(&canary));
    assert!(!h.msb_environ().contains(&canary));
    assert_no_canary_files(&h.state_root, &canary);
    assert!(!h.project_root.join("secretspec.decoy-ran").exists());
    // A real server failure reaches no value and one documented remedy. X12's
    // stated cause ("the real server refuses a base64 value that does not decode
    // to UTF-8") does **not** reproduce against 0.21.1: with `providers =
    // ["env"]` the server answers that declaration's value with the base64 text
    // itself, and it is the missing provider backend, not the encoding, that
    // produces `operation_failed` here. The audit assertion below pins the real
    // cause so this arm cannot pass for a different reason than it names.
    assert!(
        rendered.contains("provider could not resolve the secret"),
        "a real provider failure must be reported with its fixed remedy: {rendered}"
    );

    // Provenance is `purpose.consumer`, which is what `serve` records. The
    // environment is emptied first: `secretspec audit` would otherwise read the
    // operator's `SECRETSPEC_*` and `XDG_*` and report *their* audit store.
    let audit = std::process::Command::new(&executable)
        .args(["audit", "--json", "-n", "8"])
        .env_clear()
        .env("HOME", &h.home_root)
        .env("PATH", "/usr/bin:/bin")
        .output()
        .expect("secretspec audit");
    let audit_text = format!(
        "{}{}",
        String::from_utf8_lossy(&audit.stdout),
        String::from_utf8_lossy(&audit.stderr)
    );
    assert!(
        !audit_text.contains("No audit log found"),
        "the audit command must read the store the launch's child wrote"
    );
    // Two `get` entries, both attributed to agent-vm, in the project, profile and
    // key the user's authorization pinned — story 12's wire half: the server saw
    // the configured manifest (its `[project]` name), profile and name.
    // The success slice is read separately from the binary failure's own entry,
    // so that entry's outcome cannot contaminate the provenance assertion.
    let success_slice: Vec<&str> = audit_text
        .lines()
        .filter(|line| {
            line.contains("\"key\":\"MY_SERVICE_KEY\"")
                && line.contains("\"consumer\":\"agent-vm\"")
        })
        .collect();
    assert_eq!(
        success_slice.len(),
        2,
        "expected exactly two agent-vm `get` entries for MY_SERVICE_KEY: {audit_text}"
    );
    for entry in &success_slice {
        assert!(
            entry.contains("\"project\":\"agent-vm-e12\"")
                && entry.contains("\"profile\":\"default\"")
                && entry.contains("\"operation\":\"launch\""),
            "the entry must pin the configured manifest, profile and operation"
        );
        assert!(
            !entry.contains("\"outcome\":\"error\""),
            "the success reads must not have failed"
        );
    }
    let binary_slice: Vec<&str> = audit_text
        .lines()
        .filter(|line| line.contains("\"key\":\"BINARY_KEY\""))
        .collect();
    assert_eq!(
        binary_slice.len(),
        1,
        "expected one agent-vm `get` entry for BINARY_KEY: {audit_text}"
    );
    assert!(
        binary_slice[0].contains("\"outcome\":\"error\"")
            && binary_slice[0].contains("\"error_kind\":\"no_provider_configured\""),
        "the measured cause of the real failure is a missing provider backend"
    );
    let gets = audit_text.matches("\"consumer\":\"agent-vm\"").count();
    assert!(gets >= 2, "expected at least two agent-vm `get` entries");
    assert!(
        !audit_text.contains(&canary),
        "a value reached the audit log"
    );
}

// ---------------------------------------------------------------------------
// ADR-0059 → ADR-0075: `set:` is the only egress reference
// ---------------------------------------------------------------------------
//
// #735 removed `tool:NAME`, and #749 removed `allow_tools` with it: launching a
// declared tool grants its `network_requests` directly, so a tool never needs an
// egress reference. The rows below keep the claims that survive — the allowance
// grammar decides a `tool:`-prefixed entry, a declared tool's own grants are
// exact and attributed to it, and the verified-read policy guards the launch —
// and the `set:` half follows in its own section.

/// ADR-0075 R2/R7: with `tool:` gone from every grammar, the allowance grammar
/// decides. `tool:<port>` is an ordinary literal hostname, so it grants that
/// name on that port; `tool:<name>` is a port error that grants nothing, on the
/// flag and in a persisted list alike, and never echoes the entry.
#[test]
fn tool_prefixed_entries_are_decided_by_the_allowance_grammar() {
    // Process legs only (§6): the literal hostname prepares, and each
    // `tool:<name>` refusal answers status 1, makes no runtime call beyond the
    // identity probe, and creates no launch state. The policy, the intercept
    // ports and the refusal position are asserted in
    // `driven::network::tool_prefixed_entries_are_decided_by_the_allowance_grammar`.
    let h = Harness::warm();
    let out = h.launch("shell", &["--allow-egress", "tool:8443"]);
    assert!(
        stderr_of(&out).contains(CONFIG_MARKER),
        "{}",
        stderr_of(&out)
    );

    for persisted in [false, true] {
        let h = Harness::warm();
        let args: Vec<&str> = if persisted {
            h.write_user_mode("[network]\nallow_egress = [\"tool:codex\"]\n", 0o600);
            vec![]
        } else {
            vec!["--allow-egress", "tool:codex"]
        };
        let out = h.launch("shell", &args);
        assert_eq!(out.status.code(), Some(1), "persisted {persisted}");
        let stderr = stderr_of(&out);
        assert!(!stderr.contains("tool:codex"), "the entry leaked: {stderr}");
        assert!(!stderr.contains(CONFIG_MARKER), "{stderr}");
        assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
        assert!(
            h.msb_log().lines().all(|line| line == "--version"),
            "a refused launch makes no runtime call beyond the identity probe: {}",
            h.msb_log()
        );
    }
}

/// #749, the process half: an unverified default user config's own tool exits 1
/// under both spellings while the fallback shell still reaches the builder.
///
/// The verdict text per shape is
/// `launch_plan::tests::driven::authority::an_unverified_user_configs_tool_cannot_launch`;
/// what remains here is the status and the fact that the refused leg never
/// reaches the builder.
#[test]
fn an_unverified_user_configs_tool_cannot_launch() {
    use std::os::unix::fs::PermissionsExt;
    let tools_only = requests_tool("x", &["x.example"]);
    let verbs = ["x", "home:x"];

    for shape in ["symlinked", "group-writable", "directory-writable"] {
        let h = Harness::warm();
        match shape {
            "symlinked" => {
                let target = h.home_root.join(".config/agent-vm/dotfile");
                write(&target, &tools_only);
                h.symlink_user_config(&target);
            }
            "group-writable" => h.write_user_mode(&tools_only, 0o664),
            "directory-writable" => {
                h.write_user(&tools_only);
                std::fs::set_permissions(
                    h.user_config().parent().unwrap(),
                    std::fs::Permissions::from_mode(0o777),
                )
                .unwrap();
            }
            other => panic!("unknown shape {other}"),
        }

        // The file still loads for safe operations: the fallback shell launches.
        let out = h.launch("shell", &[]);
        assert!(
            stderr_of(&out).contains(CONFIG_MARKER),
            "{shape}: a tools-only file keeps ADR-0040's compatibility: {}",
            stderr_of(&out)
        );

        // Its own declaration cannot launch, in either spelling.
        for verb in verbs {
            let out = h.launch(verb, &[]);
            assert_eq!(out.status.code(), Some(1), "{shape}/{verb}");
            assert!(
                !stderr_of(&out).contains(CONFIG_MARKER),
                "{shape}/{verb}: a refused launch never reaches the builder"
            );
        }
    }
}

/// #749: a `trust = false` source's declarations are unlaunchable until the
/// project approves its exact bytes, and launchable afterwards — under both
/// spellings of the verb. A file that was never approved and one changed since
/// its approval both refuse, so the pin is the gate rather than the file's name.
///
/// Process legs only (§6): the exit mapping on both spellings (1 for a refused
/// source, a builder-reaching launch for an approved one) and the absence of
/// the debug marker on every refusal. The refusal texts, the digests they name
/// and the launched argv are asserted in
/// `driven::authority::an_unapproved_sources_tool_cannot_launch_and_approval_admits_it`.
#[test]
fn an_unapproved_sources_tool_cannot_launch_and_approval_admits_it() {
    let body = pin_source("\"--v1\"");
    let verbs = ["echoer", "repo:echoer"];

    // Approved control first: one approval admits both spellings of the verb.
    let h = Harness::warm();
    let source = h.project_root.join("conf/agent-vm.toml");
    write(&source, &body);
    h.write_project(&pin_project(true));
    source_pins::approve(&h.home_root, &h.project_root, &source);
    for verb in verbs {
        let stderr = stderr_of(&pinned_launch(&h, verb));
        assert!(stderr.contains(CONFIG_MARKER), "{verb}: {stderr}");
    }

    // Never approved: neither spelling dispatches.
    let h = Harness::warm();
    let source = h.project_root.join("conf/agent-vm.toml");
    write(&source, &body);
    h.write_project(&pin_project(true));
    for verb in verbs {
        let out = pinned_launch(&h, verb);
        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(1), "{verb}: {stderr}");
        assert!(!stderr.contains(CONFIG_MARKER), "{verb}: {stderr}");
    }

    // Changed since approval: both spellings refuse again.
    let h = Harness::warm();
    let source = h.project_root.join("conf/agent-vm.toml");
    write(&source, &body);
    h.write_project(&pin_project(true));
    source_pins::approve(&h.home_root, &h.project_root, &source);
    let changed = body.replace("--v1", "--v2");
    write(&source, &changed);
    for verb in verbs {
        let out = pinned_launch(&h, verb);
        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(1), "{verb}: {stderr}");
        assert!(!stderr.contains(CONFIG_MARKER), "{verb}: {stderr}");
    }
}

/// #749: the renamed fifth presence trigger fires before typed decode. A
/// symlinked user config that declares `default_tools` is refused by the verified
/// read with the field's sentence; dropping the trigger operand (the ledger's
/// `default-tools-authority-operand-dropped-*` rows) turns this into the schema's
/// "unknown field" instead.
#[test]
fn the_default_tools_trigger_is_verified_before_decoding() {
    for body in ["default_tools = []\n", "default_tools = 7\n"] {
        let h = Harness::new();
        let target = h.home_root.join(".config/agent-vm/dotfile");
        write(&target, body);
        h.symlink_user_config(&target);
        let out = h.launch("shell", &[]);
        assert_eq!(out.status.code(), Some(1), "{body}");
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains(&format!(
                "config: \"{}\": default_tools requires config.toml to be a regular file",
                h.user_config().display()
            )),
            "{body}: {stderr}"
        );
        assert!(!stderr.contains("unknown field"), "{body}: {stderr}");
    }
}

/// #749: the retired key is refused at any readable site of the user tier, and
/// the migration wins over ADR-0040's link, mode and hard-link refusals — the
/// reader is told what to delete, not what is wrong with the file's metadata.
///
/// Process legs only (§6): the exit mapping (1), the absent debug marker and the
/// absent launch state. The migration text, including its precedence over the
/// mode and link refusals, is asserted in
/// `driven::authority::the_retired_key_is_refused_before_adr_0040_in_the_user_config`.
#[test]
fn the_retired_key_is_refused_before_adr_0040_in_the_user_config() {
    let bodies = [
        format!(
            "allow_tools = [\"x\"]\n{}",
            requests_tool("x", &["a.example"])
        ),
        "allow_tools = []\n".to_owned(),
        "allow_tools = 7\n".to_owned(),
    ];
    for body in bodies {
        let h = Harness::new();
        h.write_user_mode(&body, 0o664);
        let out = h.launch("shell", &[]);
        assert_eq!(out.status.code(), Some(1), "{body}");
        assert!(
            !stderr_of(&out).contains(CONFIG_MARKER),
            "{body}: {}",
            stderr_of(&out)
        );
        assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
    }

    // The same through a symlink: migration wins over the link refusal too.
    let h = Harness::new();
    let target = h.home_root.join(".config/agent-vm/dotfile");
    write(&target, "allow_tools = []\n");
    h.symlink_user_config(&target);
    let out = h.launch("shell", &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!stderr_of(&out).contains(CONFIG_MARKER));
}

/// A33: every direct spelling accepts and refuses a `set:` reference exactly like
/// a catalog launch. Only the exit status differs: 125 for a direct route, 1 for
/// the catalog counterpart.
#[test]
fn direct_routes_accept_and_refuse_references_like_catalog_launches() {
    // Process legs only (§6): the exit mapping — 125 for both direct spellings,
    // 1 for the catalog counterpart — and the value-free channel. The expansion
    // and the two refusal texts are asserted in
    // `driven::network::direct_routes_accept_and_refuse_references_like_catalog_launches`.
    let sets = "[egress_sets]\ncorp = [\"api.example.com\", \"tcp://git.example.com:8443\"]\n";
    for options in [
        &["--allow-egress", "set:-x"][..],
        &["--allow-egress", "set:nope"][..],
    ] {
        for form in DIRECT_FORMS {
            let h = Harness::warm();
            h.write_user(sets);
            let mut with_image = vec!["--image", BOGUS_IMAGE];
            with_image.extend_from_slice(options);
            let out = h.direct(DirectInvocation {
                form,
                options: &with_image,
                vector: &["probe"],
                envs: &[],
            });
            assert_eq!(out.status.code(), Some(125), "{form:?} {options:?}");
        }
        let h = Harness::warm();
        h.write_user(sets);
        let out = h.launch("shell", options);
        assert_eq!(out.status.code(), Some(1), "{options:?}");
    }
}

/// A13 and Q6: a symlinked user file that declares `[egress_sets]` is refused at
/// load for the *table*, with nothing referencing it, and before any launch
/// state exists.
#[test]
fn egress_sets_unsafe_file_is_refused_before_launch_state() {
    // Process legs only (§6): status 1, no builder wiring, no approval, no launch
    // state, and no runtime call beyond the identity probe. The table's refusal
    // wording is asserted in
    // `driven::network::egress_sets_unsafe_file_is_refused_before_launch_state`.
    let h = Harness::warm();
    let target = h.home_root.join(".config/agent-vm/dotfile");
    write(&target, "[egress_sets]\ncorp = [\"10.0.0.5\"]\n");
    h.symlink_user_config(&target);
    let out = h.launch("shell", &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(!stderr.contains(CONFIG_MARKER), "{stderr}");
    assert!(
        !h.home_root
            .join(".config/agent-vm/image-pins.json")
            .exists()
    );
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
    assert!(
        h.msb_log().lines().all(|line| line == "--version"),
        "a refused launch makes no runtime call beyond the identity probe: {}",
        h.msb_log()
    );

    // The same file without the table still launches, so the refusal is about
    // this field and not about symlinks.
    let h = Harness::warm();
    let target = h.home_root.join(".config/agent-vm/dotfile");
    write(&target, &requests_tool("custom", &["a.example"]));
    h.symlink_user_config(&target);
    let out = h.launch("shell", &["--allow-egress", "api.example.com"]);
    assert!(
        stderr_of(&out).contains(CONFIG_MARKER),
        "{}",
        stderr_of(&out)
    );
}

/// A30 and Q7: a CLI `set:` against a symlinked tools-only file prints the
/// egress-reference refusal byte-identically at `#1`, and the same file without a
/// reference still launches.
///
/// This proves trust-before-lookup and the refusal bytes; *trust before the
/// repeat skip* is a review item (A46), because a refused first occurrence
/// returns before any row exists.
#[test]
fn cli_set_reference_requires_a_verified_user_file() {
    // Process legs only (§6): a reference-free symlinked file boots, and the
    // named-holder refusal answers status 1 with no launch state. The exact
    // trust sentence is asserted in
    // `driven::network::cli_set_reference_requires_a_verified_user_file`.
    let tools_only = requests_tool("x", &["a.example"]);
    let h = Harness::warm();
    let target = h.home_root.join(".config/agent-vm/dotfile");
    write(&target, &tools_only);
    h.symlink_user_config(&target);
    let out = h.launch("shell", &["--allow-egress", "api.example.com"]);
    assert!(
        stderr_of(&out).contains(CONFIG_MARKER),
        "{}",
        stderr_of(&out)
    );

    let h = Harness::warm();
    let target = h.home_root.join(".config/agent-vm/dotfile");
    write(&target, &tools_only);
    h.symlink_user_config(&target);
    // #738 A1/G9 (G13): the verdict is asked of a holder the reference *names*.
    let out = h.launch("shell", &["--allow-egress", "set:home:corp"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(
        !stderr_of(&out).contains(CONFIG_MARKER),
        "{}",
        stderr_of(&out)
    );
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
}

/// A31, CLI half: no user config at all is `NoUserSets`, an undeclared name is
/// `UnknownSet`, both at the entry's position, and neither creates launch state.
#[test]
fn cli_set_reference_errors_before_launch_state() {
    // Process legs only (§6): both refusals answer status 1 and create no launch
    // state. The refusal positions and texts are asserted in
    // `driven::network::cli_set_reference_errors_before_launch_state`.
    let h = Harness::warm();
    let out = h.launch("shell", &["--allow-egress", "set:corp"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());

    let h = Harness::warm();
    h.write_user(&format!(
        "{}[egress_sets]\ncorp = [\"10.0.0.5\"]\n",
        requests_tool("x", &["a.example"])
    ));
    let out = h.launch("shell", &["--allow-egress", "set:nope"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        !stderr_of(&out).contains(CONFIG_MARKER),
        "{}",
        stderr_of(&out)
    );
    assert!(!h.state_root.join(project_hash(&h.project_root)).exists());
}

/// A36 and R28, across the routes: no set refusal echoes a key, a set name or an
/// entry, whichever of the three carries a sentinel.
#[test]
fn set_refusals_never_echo_the_entry_or_its_name() {
    // Process legs only (§6): refusal status and that no channel echoes a key, a
    // set name or an entry. The diagnostics themselves are asserted in
    // `driven::network::set_refusals_never_echo_the_entry_or_its_name`.
    const SENTINEL: &str = "sk-live-SENTINEL-511";
    let bodies = [
        format!("[egress_sets]\n\"{SENTINEL} x\" = [\"10.0.0.5\"]\n"),
        format!(
            "[egress_sets]\nok = [\"10.0.0.5\"]\n\n[network]\nallow_egress = [\"set:{SENTINEL}\"]\n"
        ),
        format!("[egress_sets]\nok = [\"a b {SENTINEL}\"]\n"),
        format!("[egress_sets]\nok = [\"set:{SENTINEL}\"]\n"),
    ];
    for body in bodies {
        let h = Harness::new();
        h.write_user(&body);
        let out = h.launch("shell", &[]);
        assert!(!out.status.success(), "{body}");
        let stderr = stderr_of(&out);
        assert!(
            !stderr.contains(SENTINEL),
            "{body} echoed the sentinel: {stderr}"
        );
        assert!(!stderr.contains(CONFIG_MARKER), "{stderr}");
    }

    // The CLI route: an unknown name and a malformed one, both silent about it.
    for entry in [format!("set:{SENTINEL}"), format!("set:{SENTINEL}/x")] {
        let h = Harness::warm();
        h.write_user("[egress_sets]\nok = [\"10.0.0.5\"]\n");
        let out = h.launch("shell", &["--allow-egress", &entry]);
        assert_eq!(out.status.code(), Some(1), "{entry}");
        let stderr = stderr_of(&out);
        assert!(!stderr.contains(SENTINEL), "{entry}: {stderr}");
    }
}

/// A39: a persisted set error fails load, so every route reports it — 125 for both
/// direct spellings, 1 for a catalog launch, and a nonzero `doctor` that still
/// renders its tool-configuration section.
#[test]
fn persisted_set_error_fails_every_route_and_doctor() {
    // Process legs only (§6): the exit mapping across the routes — 125 for both
    // direct spellings, 1 for a catalog launch, and a nonzero `doctor` that still
    // renders its tool-configuration section. The shared reason is asserted in
    // `driven::network::persisted_set_error_fails_every_route_and_doctor`.
    let user_config =
        "[egress_sets]\ncorp = [\"set:nope\"]\n\n[network]\nallow_egress = [\"set:corp\"]\n"
            .to_owned();
    for form in DIRECT_FORMS {
        let h = Harness::warm();
        h.write_user(&user_config);
        let out = h.direct(DirectInvocation {
            form,
            options: &[],
            vector: &["probe"],
            envs: &[],
        });
        assert_eq!(out.status.code(), Some(125), "{form:?}");
    }
    let h = Harness::new();
    h.write_user(&user_config);
    let out = h.launch("shell", &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!out.status.success());
    assert!(!stderr_of(&out).contains(CONFIG_MARKER));

    let h = Harness::warm();
    h.write_user(&user_config);
    let doctor = h.builtin(&["doctor"], &[]);
    assert!(!doctor.status.success());
    let text = format!("{}{}", stdout_of(&doctor), stderr_of(&doctor));
    assert!(text.contains("==> tool configuration"), "{text}");
}

// ---------------------------------------------------------------------------
// ADR-0065: the project allowance record reaches the launch
// ---------------------------------------------------------------------------
//
// A record written by hand (PR 1 has no writer) and a real launch: the store is
// read between the control socket and the notices, and the resulting
// `SandboxConfig` is the one the runtime would be given.

/// Stamp the V25 repo source through the independent oracle.
///
/// The source is inside the checkout, so `trust = true` would be refused; the
/// rows are about authorization and facets, not pinning, so the pin is stated
/// here rather than turning every row into a pin test.
fn v25_approve(h: &Harness) {
    source_pins::approve(
        &h.home_root,
        &h.project_root,
        &h.project_root.join(".agent-vm/config.toml"),
    );
}

/// A seeded host directory, so the declaration's source really exists.
fn v25_seed(h: &Harness, name: &str) {
    let path = h.home_root.join(name);
    std::fs::create_dir_all(&path).unwrap();
    std::fs::write(path.join("marker"), name).unwrap();
}

/// The `Commands:` block of a `--help`, and nothing after it: later sections
/// indent their examples too, and one of those lines begins with a tool name.
fn commands_block(help: &str) -> &str {
    let start = help.split("Commands:\n").nth(1).expect("a command list");
    match start.find("\n\n") {
        Some(end) => &start[..end],
        None => start,
    }
}

fn v25_binds(stderr: &str) -> Vec<(String, String)> {
    debug_config_json(stderr)["mounts"]
        .as_array()
        .expect("mounts is an array")
        .iter()
        .filter(|mount| mount["type"] == "Bind")
        .map(|mount| {
            (
                mount["guest"].as_str().expect("guest").to_string(),
                mount["host"].as_str().expect("host").to_string(),
            )
        })
        .collect()
}

/// V25(a): authorizing a tool activates **all** of its fields — command, argv,
/// interactive shell, env, credentials, persist, mounts and network_requests —
/// including from a non-`:trust` `repo` source. Every facet folds over the same
/// transitive `tools` closure, so a referenced helper's env and requests reach
/// the launch too (#749 AC2/AC3, E10).
#[test]
fn an_authorized_source_tool_activates_every_field_of_its_closure() {
    let h = Harness::warm();
    for name in ["app-own", "helper", "unused"] {
        v25_seed(&h, name);
    }
    h.write_user("# tools-only\n");
    write(&h.project_root.join(".agent-vm/config.toml"), &v25_repo());
    v25_approve(&h);
    h.write_project(&v25_project(""));

    let help = stdout_of(&h.builtin(&["-h"], &[]));
    assert!(help.contains("  app  "), "app is a verb: {help}");
    // `--image` matters: `warm()` seeds the fixture references, and an ambient
    // default that needs approval would prompt on the inherited stdin.
    let out = h.launch_with_tool_args("app", &["--image", BOGUS_IMAGE], &["x", "y"], &[]);
    let stderr = stderr_of(&out);
    assert!(stderr.contains(CONFIG_MARKER), "{stderr}");
    let config = debug_config_json(&stderr);
    assert_eq!(
        debug_guest_command(&stderr),
        "/bin/echo --own-arg x y",
        "command and argv are the definition's own"
    );
    let env = env_pairs(&config);
    assert!(env.contains(&("APP_OWN", "own-sentinel")), "{env:?}");
    assert!(
        env.contains(&("HELPER_ENV", "helper-sentinel")),
        "a referenced helper's env folds over the same closure: {env:?}"
    );
    assert!(
        !env.iter().any(|(name, _)| *name == "UNUSED_ENV"),
        "{env:?}"
    );
    let mut secrets = registered_secret_env_vars(&config);
    secrets.sort_unstable();
    assert_eq!(
        secrets,
        [
            "MSB_AGENT_VM_ANTHROPIC_UNUSED",
            "MSB_AGENT_VM_OPENAI_UNUSED"
        ],
        "the authorized closure's providers, and no other"
    );
    let state = snapshot(&state_dir(&stderr));
    assert!(state.contains_key("link:.app-own"), "{state:?}");
    assert!(state.contains_key("link:.helper"), "{state:?}");
    assert!(!state.contains_key("link:.unused"), "{state:?}");
    let binds = v25_binds(&stderr);
    let guests: Vec<&str> = binds.iter().map(|(guest, _)| guest.as_str()).collect();
    assert!(guests.contains(&"/app-own"), "{guests:?}");
    assert!(guests.contains(&"/helper"), "{guests:?}");
    assert!(!guests.contains(&"/unused"), "{guests:?}");
    assert_eq!(
        domain_rules_of(&config),
        [
            ("app.example".to_owned(), vec![443, 8443]),
            ("helper.example".to_owned(), vec![443]),
        ],
        "the launched tool's own ports and its referenced helper's request are \
         both granted; the unreferenced tool's domain is not"
    );
    assert!(stderr.contains("(tool app)"), "{stderr}");
    assert!(!stderr.contains("requests never grant access"), "{stderr}");

    // An interactive shell keeps its argv and its `-c` form.
    let out = h.launch_with_tool_args("rsh", &["--image", BOGUS_IMAGE], &["a b"], &[]);
    assert!(
        stderr_of(&out).contains(CONFIG_MARKER),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(
        debug_guest_command(&stderr_of(&out)),
        "bash -O histappend -c 'a b'"
    );
}

/// V25(d): ordered inheritance — the `:trust` file's own declaration order
/// survives in the help list (#749).
#[test]
fn declarations_keep_their_own_order_in_the_help_list() {
    let h = Harness::warm();
    h.write_user(
        "\
         [[tools]]\nname = \"a\"\ncommand = \"/bin/echo\"\n\
         [[tools]]\nname = \"b\"\ncommand = \"/bin/echo\"\n\
         [[tools]]\nname = \"c\"\ncommand = \"/bin/echo\"\n",
    );
    h.write_project("");
    let help = stdout_of(&h.builtin(&["--help"], &[]));
    let commands: Vec<&str> = commands_block(&help)
        .lines()
        .filter(|line| line.starts_with("  "))
        .filter_map(|line| line.split_whitespace().next())
        .filter(|verb| ["a", "b", "c", "shell"].contains(verb))
        .collect();
    assert_eq!(commands, ["a", "b", "c", "shell"], "{commands:?}\n{help}");

    // `sources = []` opts the trusted file out entirely: shell only.
    let h = Harness::warm();
    h.write_user(
        "\
         [[tools]]\nname = \"a\"\ncommand = \"/bin/echo\"\n\
         [[tools]]\nname = \"b\"\ncommand = \"/bin/echo\"\n",
    );
    h.write_project("sources = []\n");
    let help = stdout_of(&h.builtin(&["--help"], &[]));
    let commands: Vec<&str> = commands_block(&help)
        .lines()
        .filter(|line| line.starts_with("  "))
        .filter_map(|line| line.split_whitespace().next())
        .filter(|verb| ["a", "b", "shell"].contains(verb))
        .collect();
    assert_eq!(commands, ["shell"], "{commands:?}\n{help}");
}

// ---------------------------------------------------------------------------
// #736 V35/V43: a hand-stamped pin reaches the runtime, and the branch it read
// becomes the recorded baseline
// ---------------------------------------------------------------------------
//
// The store is written by `support::source_pins`, an independent oracle: no row
// here can pass because the production writer and reader agree. Every launch
// has stdin closed, so a prompt would fail visibly instead of reading the test
// runner's terminal.

fn pin_store(h: &Harness) -> PathBuf {
    source_pins::store_dir(&h.home_root, &h.project_root)
}

/// The recorded `active` digest for the fixture's only source.
fn recorded_active(store: &Path, source: &Path) -> String {
    source_pins::active_digest(store, source)
}

/// A launch with **no stdin at all**: an approval prompt would read EOF and
/// fail, so "the launch proceeded" cannot be a prompt that was answered by the
/// harness.
fn pinned_launch(h: &Harness, tool: &str) -> Output {
    let mut cmd = h.base_command();
    cmd.stdin(Stdio::null())
        .args(["--image", BOGUS_IMAGE])
        .arg(tool);
    run_with_timeout(cmd, Duration::from_secs(30))
}

/// V35: approving by hand is enough to launch; a newer already-approved branch
/// launches without a prompt and becomes the baseline; switching back does the
/// same; and a byte nobody approved refuses, naming the baseline it differs
/// from.
///
/// The active-digest and manifest bytes are this target's legs (`record_active`
/// runs in `main`); the branch each launch runs is asserted in
/// `driven::authority::a_stamped_pin_launches_and_the_branch_it_reads_becomes_the_baseline`.
#[test]
fn a_stamped_pin_launches_and_the_branch_it_reads_becomes_the_baseline() {
    let h = Harness::warm();
    let source = h.project_root.join("conf/agent-vm.toml");
    write(&source, &pin_source("\"--v1\""));
    h.write_project(&pin_project(false));
    let v1 = source_pins::approve(&h.home_root, &h.project_root, &source);
    let store = pin_store(&h);

    // (a) one hand-written approval, and the launch reaches the fake runtime
    // without a prompt. The source's own argv is the plan's leg, asserted in
    // `driven::authority::a_stamped_pin_launches_and_the_branch_it_reads_becomes_the_baseline`.
    let out = pinned_launch(&h, "echoer");
    let stderr = stderr_of(&out);
    assert!(stderr.contains(CONFIG_MARKER), "{stderr}");
    assert!(
        !stderr.contains("[y/N]"),
        "an approved source never prompts"
    );
    assert_eq!(recorded_active(&store, &source), v1);

    // (b) v2 is approved but not active; the file on disk is v2. The launch
    // reads it without a question and records it as the baseline.
    write(&source, &pin_source("\"--v2\""));
    let v2 = source_pins::sha256_hex(&std::fs::read(&source).unwrap());
    let mut pins = source_pins::Pins::new(&h.home_root, &h.project_root);
    pins.approve_bytes(&source, pin_source("\"--v1\"").as_bytes())
        .approve_bytes_keeping_active(&source, pin_source("\"--v2\"").as_bytes())
        .write();
    assert_eq!(
        recorded_active(&store, &source),
        v1,
        "v1 stays the baseline"
    );
    let out = pinned_launch(&h, "echoer");
    let stderr = stderr_of(&out);
    assert!(stderr.contains(CONFIG_MARKER), "{stderr}");
    assert!(
        !stderr.contains("[y/N]"),
        "an approved branch never prompts"
    );
    // `pins_cmd::record_active` runs in `main`, so the baseline update is this
    // target's leg, never `prepare`'s.
    assert_eq!(
        recorded_active(&store, &source),
        v2,
        "the launch recorded the branch it read"
    );

    // (c) back to the older approved version: still no prompt, baseline returns.
    write(&source, &pin_source("\"--v1\""));
    let out = pinned_launch(&h, "echoer");
    let stderr = stderr_of(&out);
    assert!(stderr.contains(CONFIG_MARKER), "{stderr}");
    assert!(!stderr.contains("[y/N]"), "{stderr}");
    assert_eq!(recorded_active(&store, &source), v1);

    // (d) a byte nobody approved refuses; the refusal names the baseline it
    // differs from, asserted in the driven leaf.
    write(&source, &pin_source("\"--v3\""));
    let before = source_pins::manifest_bytes(&store).unwrap();
    let out = pinned_launch(&h, "echoer");
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        !stderr.contains(CONFIG_MARKER),
        "nothing launched: {stderr}"
    );
    assert!(
        !stderr.contains("[y/N]"),
        "no terminal, no prompt: {stderr}"
    );
    assert_eq!(
        source_pins::manifest_bytes(&store).unwrap(),
        before,
        "a refused launch writes no pin state"
    );
}

/// V43's approved half: `(trust = false, allow = true)` adopts the declared
/// image override, mount, egress table and tool into the real launch plan, and
/// one changed byte refuses again before any of them is adopted.
///
/// Process legs only (§6): the builder-reaching launch (marker), the absent
/// prompt, and the refused exit on a changed byte. The adopted mount, policy and
/// argv are asserted in
/// `driven::authority::an_approved_allow_true_source_adopts_every_facet_and_a_byte_change_refuses`.
#[test]
fn an_approved_allow_true_source_adopts_every_facet_and_a_byte_change_refuses() {
    let h = Harness::warm();
    let shared = h.home_root.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("marker"), "shared").unwrap();
    let source = h.project_root.join("conf/agent-vm.toml");
    let body = "image = \"localhost:1/repo:latest\"\n\
                mounts = [\"~/shared:/shared:ro\"]\n\
                [network]\nallow_lan = true\n\
                [[tools]]\nname = \"echoer\"\ncommand = \"/bin/echo\"\nargs = [\"--adopted\"]\n";
    write(&source, body);
    h.write_project(&pin_project(true));
    source_pins::approve(&h.home_root, &h.project_root, &source);

    let out = pinned_launch(&h, "echoer");
    let stderr = stderr_of(&out);
    assert!(stderr.contains(CONFIG_MARKER), "{stderr}");
    assert!(!stderr.contains("[y/N]"), "{stderr}");

    // One changed byte, and nothing launches. The adopted facets and the
    // refusal that names the digest are asserted in
    // `driven::authority::an_approved_allow_true_source_adopts_every_facet_and_a_byte_change_refuses`.
    let changed = body.replace("--adopted", "--changed");
    write(&source, &changed);
    let out = pinned_launch(&h, "echoer");
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        !stderr.contains(CONFIG_MARKER),
        "nothing launched: {stderr}"
    );
}

/// #749, the process half: a verified `default_tools` contributor launches and
/// provisions, and a symlinked one makes **both** the tool verb (status 1) and
/// the direct command (status 125, its own route policy) refuse, with nothing
/// provisioned.
///
/// The verdict text and the provisioning effect are
/// `launch_plan::tests::driven::authority::a_blocked_default_contributor_refuses_a_direct_launch`;
/// what remains here is the exit status on each route.
#[test]
fn a_blocked_default_contributor_refuses_a_direct_launch() {
    const BODY: &str = "[[tools]]\nname = \"x\"\ncommand = \"/bin/echo\"\n\
         env = { X_ENV = \"x-sentinel\" }\ncredentials = [\"openai\"]\npersist = [\".x\"]\n\
         network_requests = [\"x.example\"]\n";

    // The positively measured contributor: a regular, singly linked file.
    let clean = Harness::warm();
    clean.write_user(BODY);
    clean.write_project("default_tools = [\"x\"]\n");
    for tool in ["x", "shell"] {
        let stderr = stderr_of(&clean.launch(tool, &[]));
        assert!(
            stderr.contains(CONFIG_MARKER),
            "{tool}: a verified contributor launches: {stderr}"
        );
    }

    // The blocked contributor: a symlinked default user config.
    let blocked = Harness::warm();
    let target = blocked.home_root.join(".config/agent-vm/dotfile");
    write(&target, BODY);
    blocked.symlink_user_config(&target);
    blocked.write_project("default_tools = [\"x\"]\n");
    for tool in ["x", "shell"] {
        let out = blocked.launch(tool, &[]);
        assert_eq!(out.status.code(), Some(1), "{tool}: {}", stderr_of(&out));
    }
    for form in DIRECT_FORMS {
        let out = blocked.direct(DirectInvocation {
            form,
            options: &["--image", BOGUS_IMAGE],
            vector: &["/bin/echo", "x"],
            envs: &[],
        });
        assert_eq!(
            out.status.code(),
            Some(125),
            "{form:?}: a direct launch inherits its contributor's verdict, under the \
             direct route's own status policy: {}",
            stderr_of(&out)
        );
    }
}

// ---------------------------------------------------------------------------
// #738 P1: the `set:[ALIAS:]NAME` grammar and the declared-alias inventory at
// the command line. The project's own refusal masks what the CLI would say, so
// every negative row asserts the sentence the binary actually printed.
// ---------------------------------------------------------------------------

/// #738 B2.3, the P2 half: both flags answer through the load's one scope, so a
/// qualified reference names its holder, a bare one resolves against the only
/// holder P2 has, and neither ever falls back to another file's same-named set.
#[test]
fn cli_set_references_follow_the_project_scope() {
    // Process legs only (§6): the exit mapping for a declared-but-unnamed set and
    // for an undeclared alias on both flags, and that the egress sentence stays
    // value-free. Which holder answers, and every notice, is
    // `driven::mounts::cli_set_references_follow_the_project_scope`.
    let h = Harness::warm();
    let shared = h.home_root.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    h.write_user(&format!(
        "[mount_sets]\nagent = [\"{0}:/agent:ro\"]\nother = [\"{0}:/other:ro\"]\n\
         [egress_sets]\ncorp = [\"corp.example.com\"]\nelsewhere = [\"elsewhere.example.com\"]\n",
        shared.display()
    ));
    let out = h.launch("shell", &["--mount", "set:home:missing"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));

    const SENTINEL: &str = "sk-live-scope";
    for (flag, entry) in [
        ("--mount", format!("set:ghost:{SENTINEL}")),
        ("--allow-egress", format!("set:ghost:{SENTINEL}")),
    ] {
        let out = h.launch("shell", &[flag, &entry]);
        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(1), "{flag}: {stderr}");
        if flag == "--allow-egress" {
            assert!(
                !stderr.contains(SENTINEL),
                "egress stays value-free: {stderr}"
            );
        }
    }
}

/// #738 P3, the process half: a named `--mount set:` miss exits 1 rather than
/// falling back to another holder's set.
///
/// Which holder answers, and the refusal's text, are
/// `launch_plan::tests::driven::mounts::a_cli_mount_set_resolves_through_the_project_scope`;
/// what remains here is the status a plan cannot carry.
#[test]
fn a_cli_mount_set_resolves_through_the_project_scope() {
    let h = Harness::warm();
    let home_leaf = h.home_root.join("home-leaf");
    std::fs::create_dir_all(&home_leaf).unwrap();
    h.write_user(&format!(
        "[mount_sets]\nmissing = [\"{}:/missing:ro\"]\n",
        home_leaf.display()
    ));
    let repo = h.home_root.join("repo-sets.toml");
    write(&repo, "[mount_sets]\na = [\"/nonexistent:/a:ro\"]\n");
    h.write_project(&format!(
        "[[sources]]\nname = \"repo\"\npath = {:?}\ntrust = true\nallow = true\n",
        repo.display().to_string()
    ));

    let out = h.launch("shell", &["--mount", "set:repo:missing"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("declares no mount set \"missing\"") && stderr.contains("source repo"),
        "no fallback to home's set: {stderr}"
    );
}

// -- presentation legs (§6): the plan half lives in `launch_plan::tests::driven` --

/// The Pi warning is a **stream** artifact: it must reach stderr, and it must
/// precede the build seam's own dump so a user sees it before the launch does
/// anything. `driven::mounts` owns the structural decision; this owns the order
/// and the channel.
#[test]
fn every_launch_warns_on_guest_managed_pi_credentials_output() {
    let harness = Harness::starter();
    let state = probe_state_dir(&harness, "shell");
    seed_pi(
        &state,
        r#"{"anthropic":{"type":"api_key","key":"guest-managed"}}"#,
        None,
    );

    let out = harness.launch_default("shell");
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains(PI_WARN_HEADER),
        "the warning is on stderr:\n{stderr}"
    );
    let warn_at = stderr.find(PI_WARN_HEADER).expect("warning");
    let build_at = stderr
        .find(CONFIG_MARKER)
        .unwrap_or_else(|| panic!("the launch never reached the build seam:\n{stderr}"));
    assert!(
        warn_at < build_at,
        "the warning must precede host resolution/build:\n{stderr}"
    );
    assert!(
        !stdout_of(&out).contains(PI_WARN_HEADER),
        "a warning is not stdout output"
    );

    // Root-mode Pi is covered by the same hook, on the same channel.
    let root = harness.launch("pi", &["--root"]);
    assert!(
        stderr_of(&root).contains(PI_WARN_HEADER),
        "root-mode pi must warn on stderr"
    );
}

/// A host OpenAI credential reaches the host-only store and nothing a user can
/// see: neither raw stream may carry a byte of it.
///
/// The file and guest-environment halves are `driven::credentials`' business;
/// what remains here is the two real process streams.
#[test]
fn a_pi_launch_discloses_no_host_openai_token_bytes_output() {
    const ACCESS: &str = "canary-360-access-do-not-leak";
    const REFRESH: &str = "canary-360-refresh-do-not-leak";
    const ID_TOKEN: &str = "canary-360-id-token-do-not-leak";
    const ACCOUNT: &str = "22222222-2222-2222-2222-222222222222";

    let harness = Harness::starter();
    let host_path = harness.home_root.join(".codex/auth.json");
    write(
        &host_path,
        &format!(
            r#"{{"tokens":{{"access_token":"{ACCESS}","refresh_token":"{REFRESH}","id_token":"{ID_TOKEN}","account_id":"{ACCOUNT}"}}}}"#
        ),
    );
    assert!(
        std::fs::read_to_string(&host_path)
            .unwrap()
            .contains(ACCESS),
        "the positive control must hold the canary"
    );

    let out = harness.launch_default("pi");
    let stdout = stdout_of(&out);
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains(CONFIG_MARKER),
        "pi must reach the real config assembly: {stderr}"
    );
    for canary in [ACCESS, REFRESH, ID_TOKEN] {
        assert!(!stdout.contains(canary), "stdout leaks {canary}");
        assert!(!stderr.contains(canary), "stderr leaks {canary}");
    }
}

/// The `agy` template `tools print` renders rounds back through the config
/// parser and launches with the argv it printed.
///
/// This is the printed-template round trip only: `driven::network` owns the
/// request closure and the policy.
#[test]
fn the_agy_template_launches_with_its_argv_and_requests_output() {
    let harness = Harness::starter();
    support::append_printed_tools(&agent_vm_bin(), &harness.home_root, &["agy"]);
    let out = harness.launch_default("agy");
    let stderr = stderr_of(&out);
    assert!(stderr.contains(CONFIG_MARKER), "{stderr}");
    assert_eq!(
        debug_guest_command(&stderr),
        "agy --dangerously-skip-permissions --gemini_dir=/agent-vm-state/home/.gemini",
        "the printed template's argv is the launched argv"
    );
}
