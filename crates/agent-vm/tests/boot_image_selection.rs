//! Boot-free CLI tests for boot-image selection (#259), retained default (#261),
//! and import hints on registry misses (#401).

#![allow(dead_code)]

#[path = "support/launch_harness.rs"]
mod launch_harness;
mod support;

use launch_harness::*;
use std::process::Output;

/// A custom runtime tool the project can declare; its command exists as a guest
/// command name only, so the launch reaches `builder.build()`.
const PROBE_TOOL: &str = "[[tools]]\nname = \"probe\"\ncommand = \"/bin/echo\"\n";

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
        // --- launch (a declared custom verb and the shipped `shell`) ---
        let harness = Harness::warm();
        write_image_tiers(
            &harness,
            ImageTiers {
                user: row.user,
                project: row.project,
                declares_tool: true,
            },
        );
        let decoys = harness.builder_decoys();
        for tool in ["probe", "shell"] {
            let mut cmd = harness.command_with_decoys(&decoys);
            cmd.env("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref());
            if let Some(env) = row.env {
                cmd.env("AGENT_VM_IMAGE_TAG", env);
            }
            let mut argv: Vec<&str> = vec![];
            if let Some(cli) = row.cli {
                argv.push("--image");
                argv.push(cli);
            }
            argv.push(tool);
            let out = Harness::run_on(cmd, &argv);
            let stderr = stderr_of(&out);
            assert!(
                !out.status.success(),
                "{} ({tool}): the bogus image must fail acquisition, stderr:\n{stderr}",
                row.name
            );
            if row.expected == default_ref() {
                assert!(
                    stderr.contains("==> Boot image: the default boot image"),
                    "{} ({tool}): default notice missing:\n{stderr}",
                    row.name
                );
            } else {
                assert!(
                    stderr.contains(&format!(
                        "==> Boot image: {} (from {}",
                        row.expected, row.source
                    )),
                    "{} ({tool}): notice missing/wrong:\n{stderr}",
                    row.name
                );
            }
            assert_eq!(
                oci_reference(&debug_config_json(&stderr)),
                fixture_sdk_reference(row.expected),
                "{} ({tool})",
                row.name
            );
            if tool == "probe" {
                assert_eq!(debug_guest_command(&stderr), "/bin/echo", "{}", row.name);
            }
            assert!(
                !stderr.contains("Build project tooling layer"),
                "{} ({tool}): a confirmation prompt appeared:\n{stderr}",
                row.name
            );
        }
        assert_eq!(
            harness.decoy_log(&decoys),
            "",
            "{}: no builder calls",
            row.name
        );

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
    // Normalized SDK dumps tokenize the acquired digest, not the selected tag.
    // Baseline: no declaration at all, booting a named image via `--image`.
    let baseline_harness = Harness::warm();
    let baseline_out = baseline_harness.launch_argv(
        "shell",
        &["--image", PROJECT_REF],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    let baseline = normalized_config(&baseline_harness, &baseline_out);
    assert_eq!(
        oci_reference(&baseline),
        "localhost:1/project@$FIXTURE_DIGEST"
    );

    // Every image-only shape selects its image and changes nothing else: a
    // config key that is not a tool declaration still declares no tool, so the
    // catalog stays the `shell` fallback (#750).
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

        let out = harness.launch_argv(
            "shell",
            &[],
            &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
        );
        let config = normalized_config(&harness, &out);
        assert_eq!(
            oci_reference(&config),
            "localhost:1/project@$FIXTURE_DIGEST",
            "{name}"
        );
        assert_eq!(config, baseline, "{name}: only the image field may change");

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
    // the catalog (ADR-0015), and the project image wins (ADR-0074).
    let harness = Harness::warm();
    harness.write_user(&format!("image = \"{USER_REF}\"\n"));
    harness.write_project(&format!(
        "image = \"{PROJECT_REF}\"\n[[tools]]\nname = \"hello\"\ncommand = \"hello-258\"\n"
    ));
    let out = harness.launch_argv(
        "hello",
        &[],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    let config = normalized_config(&harness, &out);
    assert_eq!(
        oci_reference(&config),
        "localhost:1/project@$FIXTURE_DIGEST",
        "the project image outranks the user's"
    );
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
    let hello = harness.launch_argv(
        "hello",
        &[],
        &[("AGENT_VM_TEST_DEFAULT_IMAGE", default_ref())],
    );
    assert_eq!(
        debug_guest_command(&stderr_of(&hello)),
        "hello-258 probe two words"
    );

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
    assert_eq!(debug_guest_command(&stderr), "hello-edited one");
    let config = debug_config_json(&stderr);
    assert!(
        env_pairs(&config).contains(&("AVM_EDIT", "yes")),
        "the edited env must be published"
    );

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
        assert!(
            stderr.contains("invalid TOML or tool schema"),
            "a `layer` field must fail as a schema error:\n{stderr}"
        );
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
    let baseline_config = normalized_config(&harness, &baseline);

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
    assert_eq!(
        normalized_config(&harness, &poisoned),
        baseline_config,
        "former layer directories must not change the launch"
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
