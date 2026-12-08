//! Boot-free integration tests for the commands that *observe* a project config's
//! `dockerfile` (ADR-0087 R20/R21/R23, plan Phase 6).
//!
//! These are dispatch tests, not build tests: each spawns the real `agent-vm`
//! with an isolated `HOME`/`AGENT_VM_STATE_DIR`, a fake `msb`, and a project
//! config (plus an independent `pins.json` from the `source_pins` oracle). They
//! prove the pre-side-effect refusals and the bare `image pull` line — the
//! behaviours Phase 6 adds. The build/verify rows (C1, C8's guest, C16–C20) drive
//! Docker and live in the acceptance run, not here.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

#[path = "support/fake_msb.rs"]
mod fake_msb;
#[path = "support/source_pins.rs"]
mod source_pins;
mod support;

use support::run_with_timeout;

fn agent_vm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-vm"))
}

/// One isolated host: `$HOME`, `AGENT_VM_STATE_DIR`, a fake `msb`, and a project
/// checkout whose host-managed config this harness writes.
struct Harness {
    _home: tempfile::TempDir,
    _state: tempfile::TempDir,
    _bin: tempfile::TempDir,
    _project: tempfile::TempDir,
    home: PathBuf,
    state: PathBuf,
    bin: PathBuf,
    project: PathBuf,
}

impl Harness {
    fn new() -> Self {
        // `/tmp` rather than `support::project_tempdir()`: the project paths are
        // only compared lexically here, and `/tmp` keeps the emitted socket paths
        // short for the commands that reach the MSB prologue.
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let state = tempfile::tempdir_in("/tmp").unwrap();
        let bin = tempfile::tempdir_in("/tmp").unwrap();
        let project = tempfile::tempdir_in("/tmp").unwrap();
        fake_msb::write(bin.path());
        Self {
            home: home.path().to_path_buf(),
            state: state.path().to_path_buf(),
            bin: bin.path().to_path_buf(),
            project: project.path().to_path_buf(),
            _home: home,
            _state: state,
            _bin: bin,
            _project: project,
        }
    }

    fn write_project_config(&self, body: &str) {
        let path = support::project_config_path(&self.home, &self.project);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn project_config(&self) -> PathBuf {
        support::project_config_path(&self.home, &self.project)
    }

    fn dockerfile(&self) -> PathBuf {
        self.project.join("Dockerfile")
    }

    fn write_dockerfile(&self, body: &str) {
        fs::write(self.dockerfile(), body).unwrap();
    }

    /// Independently approve this project's Dockerfile in the v2 pin store.
    fn approve_dockerfile(&self) {
        let mut pins = source_pins::Pins::new(&self.home, &self.project);
        pins.approve_dockerfile(&self.dockerfile());
        pins.write();
    }

    fn store_dir(&self) -> PathBuf {
        source_pins::store_dir(&self.home, &self.project)
    }

    fn msb_home(&self) -> PathBuf {
        self.state.join("msb-home")
    }

    fn run(&self, argv: &[&str]) -> Output {
        self.run_with_env(argv, &[])
    }

    fn run_with_env(&self, argv: &[&str], extra: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(agent_vm_bin());
        cmd.env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", self.bin.display()))
            .env("HOME", &self.home)
            .env("AGENT_VM_STATE_DIR", &self.state)
            .env("MSB_PATH", self.bin.join("msb"))
            .current_dir(&self.project)
            .args(argv);
        for (key, value) in extra {
            cmd.env(key, value);
        }
        run_with_timeout(cmd, Duration::from_secs(60))
    }
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// C6 (the dispatch half): a project that failed to load while its own document
/// declares `dockerfile` refuses `setup` and bare `image pull` with the load's
/// own sentence — before the MSB prologue creates state, and with or without an
/// explicit or environment image override.
#[test]
fn a_declared_but_missing_dockerfile_refuses_setup_and_bare_pull_before_state() {
    let h = Harness::new();
    h.write_project_config("dockerfile = \"Dockerfile\"\n");
    let sentence = "not found; the project config names it as its dockerfile";

    // `setup`'s image is decided in `main` and a bare pull's in the argv
    // preflight, so both refusals precede the MSB prologue and leave no state
    // (M8). A *filtered* pull keeps its later path: it consults independently
    // held targets first, and only that membership can preserve its recovery.
    for (argv, env, before_prologue) in [
        (vec!["setup", "--no-verify"], vec![], true),
        (
            vec!["setup", "--no-verify", "--image", "localhost:1/x:tag"],
            vec![],
            true,
        ),
        (vec!["image", "pull"], vec![], true),
        (
            vec!["image", "pull"],
            vec![("AGENT_VM_IMAGE_TAG", "localhost:1/y:tag")],
            true,
        ),
        // Not bare: a filtered pull reads the authority for an independently
        // held target before it refuses.
        (
            vec!["image", "pull", "--image", "localhost:1/z:tag"],
            vec![],
            false,
        ),
    ] {
        let output = h.run_with_env(&argv, &env);
        assert!(
            !output.status.success(),
            "{argv:?} {env:?} must refuse: {}",
            stderr_of(&output)
        );
        assert!(
            stderr_of(&output).contains(sentence),
            "{argv:?} {env:?} reports the load's own sentence: {}",
            stderr_of(&output)
        );
        if before_prologue {
            assert!(
                !h.msb_home().exists(),
                "{argv:?} {env:?} must refuse before the MSB prologue creates state"
            );
        }
        assert!(
            !h.home.join(".config/agent-vm/image-pins.json").exists(),
            "{argv:?} {env:?} adopts no host default"
        );
    }
}

/// C13 (the pre-existing half): `image set-default` refuses a project that
/// declares `dockerfile` before acquisition, and leaves the bytes untouched.
#[test]
fn set_default_refuses_a_project_that_declares_dockerfile_and_preserves_its_bytes() {
    let h = Harness::new();
    h.write_dockerfile("FROM scratch\n");
    h.write_project_config("dockerfile = \"Dockerfile\"\n");
    let before = fs::read(h.project_config()).unwrap();

    let output = h.run(&["image", "set-default", "--image", "localhost:1/app:tag"]);
    assert!(
        !output.status.success(),
        "set-default must refuse: {}",
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr
            .contains("the project config declares dockerfile, which builds this project's image")
            && stderr.contains("nothing was written"),
        "{stderr}"
    );
    assert_eq!(
        fs::read(h.project_config()).unwrap(),
        before,
        "the refusing command wrote nothing"
    );
    assert!(
        !h.msb_home().exists(),
        "the refusal happens before the MSB prologue"
    );
}

/// C9 (the headline): an approved project `dockerfile` is the ambient operation
/// of a bare pull, so it reports `launch build: nothing to pull` instead of
/// resolving `agent-vm.invalid` — and establishes no default.
#[test]
fn bare_pull_reports_a_launch_build_and_establishes_no_default() {
    let h = Harness::new();
    h.write_dockerfile("FROM scratch\n");
    h.write_project_config("dockerfile = \"Dockerfile\"\n");
    h.approve_dockerfile();
    let store_before = source_pins::manifest_bytes(&h.store_dir());

    let output = h.run(&["image", "pull"]);
    assert!(
        output.status.success(),
        "a launch build has nothing to pull, which is success: {}",
        stderr_of(&output)
    );
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("==> pull: project config dockerfile ")
            && stdout.contains("Dockerfile: launch build: nothing to pull"),
        "{stdout}"
    );
    assert!(
        stdout.contains("==> image pull: 0 succeeded, 0 failed"),
        "no operation was planned: {stdout}"
    );
    assert!(
        !stdout.contains("agent-vm.invalid"),
        "the internal launch-build tag is never resolved as a registry: {stdout}"
    );
    assert!(
        !h.home.join(".config/agent-vm/image-pins.json").exists(),
        "a bare pull of a launch build does not touch the host default record"
    );
    assert_eq!(
        source_pins::manifest_bytes(&h.store_dir()),
        store_before,
        "nothing held was re-resolved, so the store is byte-identical"
    );
    assert!(
        !h.home.join(".config/agent-vm/default-image.json").exists(),
        "no host default was established"
    );
}

/// A project whose config parses without a `dockerfile` keeps the existing
/// broken-config recovery: a bare pull still refuses with its own sentence
/// rather than being mistaken for a Dockerfile project.
#[test]
fn a_plain_unloadable_project_keeps_its_existing_pull_refusal() {
    let h = Harness::new();
    h.write_project_config("tools = []\nimage = \"localhost:1/x:tag\"\n");
    // A `[[tools]]` entry with the wrong type: the document parses, so it is
    // classified `NoDockerfile`, and the load still fails.
    let path = h.project_config();
    let mut body = fs::read_to_string(&path).unwrap();
    body.push_str("\n[[tools]]\nname = 7\n");
    fs::write(&path, body).unwrap();

    let output = h.run(&["image", "pull"]);
    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("configured image settings could not be read"),
        "a non-Dockerfile load failure keeps its own recovery: {stderr}"
    );
    assert!(
        !stderr.contains("dockerfile"),
        "the refusal must not blame a Dockerfile the config never declared: {stderr}"
    );
}

/// The project config bytes a test compares against must be the ones this
/// harness wrote, so no assertion above can pass on a path it did not create.
#[test]
fn the_harness_writes_the_store_the_product_reads() {
    let h = Harness::new();
    h.write_project_config("dockerfile = \"Dockerfile\"\n");
    let expected: &Path = &h.project_config();
    assert!(expected.is_absolute());
    assert_eq!(
        fs::read_to_string(expected).unwrap(),
        "dockerfile = \"Dockerfile\"\n"
    );
}

/// H7: a declared Dockerfile path no pin record could name (longer than 4096
/// bytes) is a classified declaration refusal at load time — exit 1 with the
/// fixed clause, never a panic — and `setup` refuses before the MSB prologue.
#[test]
fn an_overlong_dockerfile_path_is_a_classified_refusal() {
    let long = "a".repeat(9000);
    let h = Harness::new();
    h.write_project_config(&format!("dockerfile = \"{long}\"\n"));
    let output = h.run(&["config", "show"]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "a declaration refusal is an ordinary error, not a panic: {}",
        stderr_of(&output)
    );
    assert!(
        stderr_of(&output).contains("the Dockerfile path is longer than 4096 bytes"),
        "the fixed clause names the rule, not the value: {}",
        stderr_of(&output)
    );
    assert!(!stderr_of(&output).contains(&long[..64]));

    let setup = h.run(&["setup", "--no-verify"]);
    assert_eq!(setup.status.code(), Some(1), "{}", stderr_of(&setup));
    assert!(
        stderr_of(&setup).contains("the Dockerfile path is longer than 4096 bytes"),
        "{}",
        stderr_of(&setup)
    );
    assert!(
        !h.msb_home().exists(),
        "the refusal precedes the MSB prologue"
    );
}

/// H7's second half: a project root that is not UTF-8 makes the resolved
/// Dockerfile path unrepresentable as a pin key, which is the same fixed
/// refusal rather than a panic.
///
/// Linux-only: APFS refuses a file name that is not valid UTF-8 (`EILSEQ`), so
/// this topology cannot exist on the macOS half of the platform set.
#[cfg(target_os = "linux")]
#[test]
fn a_non_utf8_project_prefix_is_a_classified_refusal() {
    use std::os::unix::ffi::OsStrExt as _;
    let h = Harness::new();
    let mut raw = h.home.as_os_str().as_bytes().to_vec();
    raw.extend_from_slice(b"/not-\xff-utf8");
    let project = PathBuf::from(std::ffi::OsStr::from_bytes(&raw));
    fs::create_dir_all(&project).unwrap();
    let config = support::project_config_path(&h.home, &project);
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::set_permissions(config.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(&config, "dockerfile = \"Dockerfile\"\n").unwrap();
    fs::write(project.join("Dockerfile"), "FROM scratch\n").unwrap();
    let mut cmd = Command::new(agent_vm_bin());
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &h.home)
        .env("AGENT_VM_STATE_DIR", &h.state)
        .current_dir(&project)
        .args(["config", "show"]);
    let output = run_with_timeout(cmd, Duration::from_secs(60));
    assert_eq!(
        output.status.code(),
        Some(1),
        "a non-UTF-8 project prefix is a refusal, not a panic: {}",
        stderr_of(&output)
    );
    assert!(
        stderr_of(&output).contains("the Dockerfile path is not valid UTF-8"),
        "{}",
        stderr_of(&output)
    );
}

/// M3: the exact `agent-vm config approve …` line a mixed-pin refusal prints is
/// a command that runs. Every digest renders through `ContentHash`'s `Display`
/// (which already carries `sha256:`), so no flag spells `sha256:sha256:` and
/// clap accepts the whole exact set.
#[test]
fn the_advice_a_mixed_pin_refusal_prints_is_the_command_that_approves_it() {
    let h = Harness::new();
    let source = h.project.canonicalize().unwrap().join("conf/agent-vm.toml");
    fs::create_dir_all(source.parent().unwrap()).unwrap();
    fs::write(
        &source,
        "[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n",
    )
    .unwrap();
    h.write_dockerfile("FROM scratch\n");
    h.write_project_config(
        "dockerfile = \"Dockerfile\"\n\n[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\ntrust = false\n",
    );
    // The source gate runs first, so the source is approved (and active) before
    // the Dockerfile can be reviewed: this is the mixed refusal.
    let source_hash = source_pins::approve(&h.home, &h.project, &source);

    let refused = h.run(&["run", "true"]);
    assert_eq!(refused.status.code(), Some(125), "{}", stderr_of(&refused));
    let stderr = stderr_of(&refused);
    let line = stderr
        .lines()
        .find_map(|line| {
            let start = line.find("`agent-vm config approve ")? + 1;
            let rest = &line[start..];
            let end = rest.find('`')?;
            Some(rest[..end].to_owned())
        })
        .unwrap_or_else(|| panic!("the refusal prints a complete approve command: {stderr}"));
    assert!(
        !line.contains("sha256:sha256:"),
        "no digest is printed with two prefixes: {line}"
    );
    let argv: Vec<&str> = line.split(' ').collect();
    assert_eq!(argv[0..3], ["agent-vm", "config", "approve"], "{line}");
    assert_eq!(
        argv.iter().filter(|arg| **arg == "--expect").count(),
        2,
        "one flag per declared pin: {line}"
    );

    // Run exactly what was printed, with the program name replaced by this
    // binary: the advice must be executable, not merely well-spelled.
    let output = h.run(&argv[1..]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the printed command approves the exact set: {}",
        stderr_of(&output)
    );
    let store = h.store_dir();
    assert_eq!(
        source_pins::active_digest_for(
            &store,
            "dockerfile",
            &h.project.canonicalize().unwrap().join("Dockerfile")
        ),
        source_pins::sha256_hex(b"FROM scratch\n")
    );
    assert_eq!(
        source_pins::active_digest(&store, &source),
        source_hash,
        "the already-approved source keeps its record"
    );
}

/// M5/R16: `config approve` never makes an already-approved Dockerfile active.
///
/// The reviewer's reproduction: approve A, approve B, restore A, then run the
/// exact `config approve` for A. That command reports "nothing was approved", so
/// it must also change nothing — activation is launch-only, after runtime-state
/// materialization.
#[test]
fn an_already_approved_dockerfile_approval_activates_nothing() {
    let h = Harness::new();
    h.write_dockerfile("FROM scratch\n");
    // The path spelled in the store is the canonical one the load captured.
    let dockerfile = h.project.canonicalize().unwrap().join("Dockerfile");
    h.write_project_config("dockerfile = \"Dockerfile\"\n");
    let a = source_pins::sha256_hex(b"FROM scratch\n");
    let b = source_pins::sha256_hex(b"FROM busybox\n");

    for body in ["FROM scratch\n", "FROM busybox\n"] {
        let digest = source_pins::sha256_hex(body.as_bytes());
        fs::write(h.dockerfile(), body).unwrap();
        let approved = h.run(&[
            "config",
            "approve",
            "--expect",
            &format!(":dockerfile=sha256:{digest}"),
        ]);
        assert_eq!(
            approved.status.code(),
            Some(0),
            "approving {digest}: {}",
            stderr_of(&approved)
        );
    }
    let store = h.store_dir();
    assert_eq!(
        source_pins::active_digest_for(&store, "dockerfile", &dockerfile),
        b
    );

    // Revert the file to A: A is an approved digest again, and B stays active.
    fs::write(h.dockerfile(), "FROM scratch\n").unwrap();
    let before = source_pins::manifest_bytes(&store);
    let again = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":dockerfile=sha256:{a}"),
    ]);
    assert_eq!(again.status.code(), Some(0), "{}", stderr_of(&again));
    assert!(
        stderr_of(&again).contains("nothing was approved"),
        "the command says it approved nothing: {}",
        stderr_of(&again)
    );
    assert_eq!(
        source_pins::active_digest_for(&store, "dockerfile", &dockerfile),
        b,
        "an approval that recorded nothing activated nothing (R16)"
    );
    assert_eq!(
        source_pins::manifest_bytes(&store),
        before,
        "the manifest is byte-identical: no activation was published"
    );
}

/// M7/R22: the read-only views render the one `TierPinObservation` row for the
/// same declaration — the override row when another source wins, the pin row
/// when the Dockerfile is selected, and the unreadable row when its store is
/// damaged. Only `Selected` opens the store, so an override renders even with a
/// corrupt one.
#[test]
fn the_read_only_views_agree_on_the_override_and_damaged_store_rows() {
    let h = Harness::new();
    h.write_dockerfile("FROM scratch\n");
    h.write_project_config("dockerfile = \"Dockerfile\"\n");
    // The pin key is the canonical spelling the load captured.
    let dockerfile = h.project.canonicalize().unwrap().join("Dockerfile");
    let mut pins = source_pins::Pins::new(&h.home, &h.project);
    pins.approve_dockerfile(&dockerfile);
    pins.write();
    let store = h.store_dir();
    let hash = source_pins::sha256_hex(b"FROM scratch\n");
    let overridden = [("AGENT_VM_IMAGE_TAG", "localhost:1/other:tag")];

    // Selected: `doctor` renders the pin its one read decided. `image show`
    // cannot inspect a launch build at all, so it has no selected row to compare.
    let doctor = h.run(&["doctor"]);
    assert_eq!(doctor.status.code(), Some(0), "{}", stderr_of(&doctor));
    assert!(
        stdout_of(&doctor).contains(&format!("Pin: approved sha256:{hash}")),
        "{}",
        stdout_of(&doctor)
    );

    // Overridden: both views print the same row, and neither reads the store —
    // a corrupt store cannot fail them, and their bytes are untouched.
    source_pins::damage_manifest(&store);
    let damaged = source_pins::manifest_bytes(&store);
    for argv in [vec!["image", "show"], vec!["doctor"]] {
        let output = h.run_with_env(&argv, &overridden);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{argv:?} with an override reads no Dockerfile store: {}",
            stderr_of(&output)
        );
        assert!(
            stdout_of(&output).contains("Pin: not checked (overridden)"),
            "{argv:?} prints the override row: {}",
            stdout_of(&output)
        );
        assert_eq!(
            source_pins::manifest_bytes(&store),
            damaged,
            "{argv:?} wrote to the damaged store"
        );
    }

    // Selected with the damaged store: the row is still rendered, and the
    // diagnosis fails — a healthy exit would contradict `image show`'s refusal
    // and the next launch.
    let doctor = h.run(&["doctor"]);
    assert_eq!(
        doctor.status.code(),
        Some(1),
        "a damaged selected store is a diagnostic failure: {}",
        stderr_of(&doctor)
    );
    assert!(
        stdout_of(&doctor).contains("Pin: unreadable"),
        "{}",
        stdout_of(&doctor)
    );
    assert!(
        stderr_of(&doctor).contains("pins.json"),
        "the failure names the store: {}",
        stderr_of(&doctor)
    );
}

/// M8/R21: `doctor` diagnoses the load failure's own classification instead of
/// reading the configuration a second time and calling it generic.
#[test]
fn doctor_names_the_classified_load_failure() {
    let h = Harness::new();
    // The document parses and declares a Dockerfile that is not there: the load
    // fails *classified*, so there is no fallback image.
    h.write_project_config("dockerfile = \"Dockerfile\"\n");

    let output = h.run(&["doctor"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(&output));
    let combined = format!("{}{}", stdout_of(&output), stderr_of(&output));
    assert!(
        combined.contains("not found; the project config names it as its dockerfile"),
        "the load's own sentence is the diagnosis: {combined}"
    );
    assert!(
        combined.contains("declares dockerfile, so no other image can be selected"),
        "the classification is carried, not re-read: {combined}"
    );
    assert!(!h.msb_home().exists(), "doctor creates no runtime state");
}
