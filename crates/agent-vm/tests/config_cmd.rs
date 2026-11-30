//! Binary-level coverage for `agent-vm config` part A: `show` and `rm` (#739).
//!
//! These rows exercise the real binary in a scratch `$HOME`, with the project
//! under `CARGO_TARGET_TMPDIR` and an `AGENT_VM_STATE_DIR` that is asserted not to
//! exist afterwards: both verbs are pre-runtime, so neither may create it. Source
//! pins are stamped by the independent `support::source_pins` oracle, never by a
//! production writer, so a "removed" store is checked against bytes this test
//! wrote itself.
#![allow(dead_code)]

use std::{
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

fn agent_vm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-vm"))
}

#[path = "support/source_pins.rs"]
mod source_pins;
#[path = "support/mod.rs"]
mod support;

use support::run_with_timeout;

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn write(path: &Path, contents: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

struct Harness {
    _home: tempfile::TempDir,
    _state: tempfile::TempDir,
    _project: tempfile::TempDir,
    home_root: PathBuf,
    project_root: PathBuf,
    state_dir: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let state = tempfile::tempdir_in("/tmp").unwrap();
        let project = support::project_tempdir();
        let home_root = home.path().canonicalize().unwrap();
        let state_root = state.path().canonicalize().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        let state_dir = state_root.join("must-not-be-created");
        Self {
            _home: home,
            _state: state,
            _project: project,
            home_root,
            project_root,
            state_dir,
        }
    }

    fn project_config(&self) -> PathBuf {
        support::project_config_path(&self.home_root, &self.project_root)
    }

    fn store_dir(&self) -> PathBuf {
        source_pins::store_dir(&self.home_root, &self.project_root)
    }

    fn user_config(&self) -> PathBuf {
        self.home_root.join(".config/agent-vm/config.toml")
    }

    fn write_project(&self, body: &[u8]) {
        write(&self.project_config(), body);
    }

    fn write_user(&self, body: &[u8]) {
        write(&self.user_config(), body);
    }

    fn base_command(&self) -> Command {
        let mut cmd = Command::new(agent_vm_bin());
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &self.home_root)
            .env("AGENT_VM_STATE_DIR", &self.state_dir)
            // These verbs must work with no runtime at all.
            .env("MSB_PATH", "/nonexistent/msb")
            .env("GIT_CEILING_DIRECTORIES", env!("CARGO_TARGET_TMPDIR"))
            .stdin(Stdio::null())
            .current_dir(&self.project_root);
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut cmd = self.base_command();
        cmd.args(args);
        run_with_timeout(cmd, Duration::from_secs(30))
    }
}

/// The fixture `show` renders byte for byte, with the two scratch roots tokenized.
fn show_fixture(h: &Harness) -> String {
    h.write_user(
        b"default_tools = [\"user-shell\"]\n\
          [network]\n\
          allow_egress = [\"10.0.0.5\"]\n\
          allow_lan = true\n\
          [mount_sets]\n\
          agent = [\"~/shared:ro\"]\n\
          [egress_sets]\n\
          corp = [\"api.example.com\"]\n\
          [[tools]]\n\
          name = \"user-shell\"\n\
          command = \"/bin/true\"\n",
    );
    write(
        &h.project_root.join("repo.toml"),
        b"image = \"example.com/team/tools:1\"\n\
          mounts = [\"/srv/team:/team:ro\"]\n\
          [network]\n\
          allow_egress = [\"tcp://93.184.216.34:443\"]\n\
          [[tools]]\n\
          name = \"repo-lint\"\n\
          command = \"/bin/true\"\n",
    );
    h.write_project(
        b"image = \"repo:image\"\n\
          default_tools = [\"repo:repo-lint\"]\n\
          use_tools = [\"repo:repo-lint\"]\n\
          use_mounts = [\"home:agent\"]\n\
          use_egress = [\"home:corp\"]\n\
          mounts = [\"set:home:agent\"]\n\
          [[sources]]\n\
          name = \"home\"\n\
          path = \"~/.config/agent-vm/config.toml\"\n\
          trust = true\n\
          allow = true\n\
          [[sources]]\n\
          name = \"repo\"\n\
          path = \"./repo.toml\"\n\
          allow = true\n",
    );
    source_pins::approve(
        &h.home_root,
        &h.project_root,
        &h.project_root.join("repo.toml"),
    );
    let out = h.run(&["config", "show"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    let text = stdout_of(&out)
        .replace(&h.home_root.display().to_string(), "<home>")
        .replace(&h.project_root.display().to_string(), "<project>");
    tokenize_store_id(text)
}

/// The store id is the digest of the random temp project path, so the fixture
/// names it by token rather than freezing one run's hex.
fn tokenize_store_id(mut text: String) -> String {
    let marker = "/projects/";
    let Some(position) = text.find(marker) else {
        return text;
    };
    let start = position + marker.len();
    let end = start + 64;
    if end <= text.len() && text[start..end].chars().all(|c| c.is_ascii_hexdigit()) {
        text.replace_range(start..end, "<id>");
    }
    text
}

#[test]
fn config_runs_without_a_runtime_or_state_dir() {
    let h = Harness::new();
    let out = h.run(&["config", "show"]);
    let stdout = stdout_of(&out);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    assert!(stdout.contains("(absent; the implicit home source applies)"));
    assert!(stdout.contains("sources: implicit\n"), "{stdout}");
    assert!(stdout.contains("default_tools: none\n"), "{stdout}");
    assert!(stdout.contains("mounts: none\n"), "{stdout}");
    assert!(stdout.contains("network: none\n"), "{stdout}");
    assert!(
        !h.state_dir.exists(),
        "a pre-runtime built-in created AGENT_VM_STATE_DIR"
    );
}

#[test]
fn show_prints_the_effective_configuration_byte_for_byte() {
    let h = Harness::new();
    let actual = show_fixture(&h);
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config-show.txt");
    let expected = std::fs::read_to_string(&path).unwrap_or_default();
    if std::env::var_os("UPDATE_CONFIG_SHOW_FIXTURE").is_some() {
        std::fs::write(&path, &actual).unwrap();
        return;
    }
    assert_eq!(
        actual, expected,
        "the config-show fixture drifted (rerun with UPDATE_CONFIG_SHOW_FIXTURE=1 only if intentional)"
    );
}

/// #739 C2: the allowance `show` prints is the **resolved** set, so a `set:`
/// reference that expands past `doctor`'s 64-row bound must list every grant it
/// makes. The test this replaces used two direct literals, which is why a filter
/// to direct entries shipped: it proved the renderer could print a literal, not
/// that it printed the allowance.
#[test]
fn show_renders_every_grant_of_a_set_that_expands_past_doctors_bound() {
    let h = Harness::new();
    let rendered: Vec<String> = (1..=70).map(|host| format!("10.1.0.{host}/32")).collect();
    // One set, written as 70 entries in the home config: a legal set whose
    // expansion is longer than the bounded provenance block.
    let mut sets = String::from("[egress_sets]\n");
    let entries: Vec<String> = (1..=70).map(|host| format!("\"10.1.0.{host}\"")).collect();
    sets.push_str(&format!("corp = [{}]\n", entries.join(", ")));
    h.write_user(sets.as_bytes());
    h.write_project(
        b"use_egress = [\"home:corp\"]\n[network]\nallow_egress = [\"set:home:corp\"]\n",
    );
    let out = h.run(&["config", "show"]);
    let stdout = stdout_of(&out);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    // The control: the project selects this set, so an empty allowance cannot be
    // the right answer for a file that grants nothing directly.
    assert!(stdout.contains("use_egress: home:corp\n"), "{stdout}");
    assert!(
        stdout.contains(&format!("  allow_egress: {}\n", rendered.join(", "))),
        "every expanded grant is effective, so `show` must list all 70: {stdout}"
    );
    assert!(!stdout.contains("allow_egress: none"), "{stdout}");
    // The bounded block is supplemental provenance, not the allowance: it still
    // truncates, and its truncation is stated.
    assert!(
        stdout.contains("persisted egress references in"),
        "{stdout}"
    );
    assert!(stdout.contains("+6 more"), "{stdout}");
}

#[test]
fn show_refuses_a_pending_source_naming_config_approve() {
    let h = Harness::new();
    write(
        &h.project_root.join("repo.toml"),
        b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n",
    );
    h.write_project(b"[[sources]]\nname = \"repo\"\npath = \"./repo.toml\"\nallow = true\n");
    let out = h.run(&["config", "show"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("1 pinned source is not approved"),
        "{stderr}"
    );
    assert!(stderr.contains("agent-vm config approve"), "{stderr}");
    assert!(
        stdout_of(&out).contains("project config:"),
        "the header precedes the load"
    );
}

#[test]
fn show_reports_broken_toml_after_the_header() {
    let h = Harness::new();
    h.write_project(b"image = [\n");
    let out = h.run(&["config", "show"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("error:"), "{stderr}");
    assert!(stdout_of(&out).contains("project config:"));
}

#[test]
fn show_ignores_a_malformed_launch_environment() {
    let h = Harness::new();
    let mut cmd = h.base_command();
    cmd.env("AGENT_VM_MEMORY_GIB", "0x");
    cmd.args(["config", "show"]);
    let out = run_with_timeout(cmd, Duration::from_secs(30));
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
}

#[test]
fn rm_removes_config_and_resets_pin_bytes() {
    let h = Harness::new();
    write(
        &h.project_root.join("repo.toml"),
        b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n",
    );
    h.write_project(b"[[sources]]\nname = \"repo\"\npath = \"./repo.toml\"\nallow = true\n");
    let digest = source_pins::approve(
        &h.home_root,
        &h.project_root,
        &h.project_root.join("repo.toml"),
    );
    let store = h.store_dir();
    let manifest_before = source_pins::manifest_bytes(&store).expect("the oracle wrote a manifest");
    assert!(!manifest_before.is_empty());
    let snapshot = source_pins::snapshot_path(&store, &digest);
    assert!(snapshot.exists(), "the approved snapshot exists");
    let dir_identity = std::fs::metadata(&store).unwrap();
    let pins_lock_identity = std::fs::metadata(store.join("pins.lock")).unwrap();

    let out = h.run(&["config", "rm"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("config: removed"), "{stderr}");
    assert!(
        stderr.contains("reset the source pin approvals"),
        "{stderr}"
    );

    assert!(!h.project_config().exists());
    // Bytes, not names: the manifest is gone and every stored snapshot with it.
    assert!(
        source_pins::manifest_bytes(&store).is_none(),
        "the manifest bytes survived"
    );
    assert!(!snapshot.exists(), "the snapshot bytes survived");
    assert!(
        source_pins::entries(&store)
            .iter()
            .all(|entry| !entry.starts_with("pin-")),
        "an orphan snapshot survived"
    );
    // The directory and both permanent lock inodes stay.
    let dir_after = std::fs::metadata(&store).unwrap();
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(dir_after.ino(), dir_identity.ino());
    // `rm` bootstrapped the config lock inside an existing store, and kept the
    // pin lock's permanent inode.
    assert!(store.join("config.lock").exists());
    assert_eq!(
        std::fs::metadata(store.join("pins.lock")).unwrap().ino(),
        pins_lock_identity.ino()
    );
    assert!(!h.state_dir.exists());
}

#[test]
fn rm_with_nothing_creates_nothing() {
    let h = Harness::new();
    let out = h.run(&["config", "rm"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("nothing was removed"), "{stderr}");
    assert!(
        !h.home_root.join(".config/agent-vm/projects").exists(),
        "rm created the projects directory"
    );
    assert!(!h.state_dir.exists());
}

#[test]
fn rm_works_on_broken_toml_and_non_utf8() {
    for body in [
        b"image = [\n".as_slice(),
        b"image = \"\xff\xfe\"\n".as_slice(),
    ] {
        let h = Harness::new();
        h.write_project(body);
        let out = h.run(&["config", "rm"]);
        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        assert!(stderr.contains("config: removed"), "{stderr}");
        assert!(!h.project_config().exists());
    }
}

#[test]
fn rm_then_show_uses_the_implicit_home_source() {
    let h = Harness::new();
    h.write_project(b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n");
    let removed = h.run(&["config", "rm"]);
    assert_eq!(removed.status.code(), Some(0), "{}", stderr_of(&removed));
    let shown = h.run(&["config", "show"]);
    let stdout = stdout_of(&shown);
    assert_eq!(shown.status.code(), Some(0), "{}", stderr_of(&shown));
    assert!(
        stdout.contains("(absent; the implicit home source applies)"),
        "{stdout}"
    );
    assert!(stdout.contains("sources: implicit\n"), "{stdout}");
}

/// One `trust = false` source under its own name, declared in the project.
fn declared_source(h: &Harness, name: &str, file: &str, body: &[u8]) -> PathBuf {
    let path = h.project_root.join(file);
    write(&path, body);
    h.write_project(format!("[[sources]]\nname = \"{name}\"\npath = \"./{file}\"\n").as_bytes());
    path
}

/// #739 finding 9: a matching source has nothing to review, prints nothing and
/// exits 0. The status is asserted separately from stdout because the contract is
/// "0 means no difference", not "the command ran".
#[test]
fn diff_exits_zero_and_prints_nothing_when_every_source_matches() {
    let h = Harness::new();
    let source = declared_source(&h, "repo", "repo.toml", b"image = \"example.com/a:1\"\n");
    source_pins::approve(&h.home_root, &h.project_root, &source);
    let out = h.run(&["config", "diff"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(out.stdout.is_empty(), "nothing to review prints no diff");
    assert!(
        stderr.contains("matches an approved version; nothing to review"),
        "{stderr}"
    );
}

/// #739 finding 9: a changed source prints its review and exits 1, and the final
/// stderr line names the changed alias.
#[test]
fn diff_prints_the_review_and_exits_one_for_a_changed_source() {
    let h = Harness::new();
    let source = declared_source(&h, "repo", "repo.toml", b"image = \"example.com/a:1\"\n");
    let baseline = source_pins::approve(&h.home_root, &h.project_root, &source);
    write(&source, b"image = \"example.com/a:1\"\nnew_key = true\n");
    let current = source_pins::sha256_hex(&std::fs::read(&source).unwrap());

    let out = h.run(&["config", "diff"]);
    let stdout = stdout_of(&out);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    let path = source.display().to_string();
    assert!(
        stdout.contains(&format!("--- {path}\t(last approved sha256:{baseline})\n")),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("+++ {path}\t(current sha256:{current})\n")),
        "{stdout}"
    );
    assert!(stdout.contains("+new_key = true\n"), "{stdout}");
    assert!(
        stderr.contains("1 pinned source(s) differ from the approved version: repo"),
        "{stderr}"
    );
}

/// `diff` never writes: the manifest, snapshot and lock header are byte-identical
/// after a review of a changed source.
#[test]
fn diff_writes_nothing() {
    let h = Harness::new();
    let source = declared_source(&h, "repo", "repo.toml", b"image = \"example.com/a:1\"\n");
    let baseline = source_pins::approve(&h.home_root, &h.project_root, &source);
    write(&source, b"image = \"example.com/a:2\"\n");
    let store = h.store_dir();
    let manifest = source_pins::manifest_bytes(&store).unwrap();
    let snapshot = std::fs::read(source_pins::snapshot_path(&store, &baseline)).unwrap();
    let lock = std::fs::read(store.join("pins.lock")).unwrap();

    let out = h.run(&["config", "diff"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert_eq!(source_pins::manifest_bytes(&store).unwrap(), manifest);
    assert_eq!(
        std::fs::read(source_pins::snapshot_path(&store, &baseline)).unwrap(),
        snapshot
    );
    assert_eq!(std::fs::read(store.join("pins.lock")).unwrap(), lock);
}

/// `approve` without `--expect` needs this project's interactive terminal; with
/// no terminal it refuses and writes no store byte.
#[test]
fn approve_without_a_terminal_refuses_and_writes_nothing() {
    let h = Harness::new();
    declared_source(&h, "repo", "repo.toml", b"image = \"example.com/a:1\"\n");
    let out = h.run(&["config", "approve"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("no interactive terminal to review them on"),
        "{stderr}"
    );
    assert!(
        stderr.contains("agent-vm config approve --expect SOURCE=sha256:HEX"),
        "{stderr}"
    );
    assert!(
        source_pins::manifest_bytes(&h.store_dir()).is_none(),
        "a refused approval wrote a manifest"
    );
    assert!(
        source_pins::entries(&h.store_dir())
            .iter()
            .all(|entry| entry == "config.toml"),
        "a refused approval created store state"
    );
}

/// `--expect` records exactly the inspected digest, and the same `diff` that
/// printed it then reports no difference.
#[test]
fn approve_expect_records_exactly_the_reviewed_digest() {
    let h = Harness::new();
    let source = declared_source(&h, "repo", "repo.toml", b"image = \"example.com/a:1\"\n");
    let digest = source_pins::sha256_hex(&std::fs::read(&source).unwrap());
    let out = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!("repo=sha256:{digest}"),
    ]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("==> approved repo "), "{stderr}");
    let manifest = String::from_utf8(source_pins::manifest_bytes(&h.store_dir()).unwrap()).unwrap();
    assert!(manifest.contains(&digest), "{manifest}");
    assert!(
        source_pins::entries(&h.store_dir())
            .iter()
            .any(|entry| entry.starts_with("pin-") && entry.ends_with(".toml")),
        "the approved bytes are kept for the next review"
    );
    let diff = h.run(&["config", "diff"]);
    assert_eq!(diff.status.code(), Some(0), "{}", stderr_of(&diff));
    assert!(diff.stdout.is_empty(), "{}", stdout_of(&diff));
}

/// #739 finding 5: a stale digest refuses the whole batch and names both digests.
#[test]
fn approve_expect_mismatch_writes_nothing() {
    let h = Harness::new();
    declared_source(&h, "repo", "repo.toml", b"image = \"example.com/a:1\"\n");
    let wrong = "0".repeat(64);
    let out = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!("repo=sha256:{wrong}"),
    ]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("is sha256:"),
        "the actual digest is named: {stderr}"
    );
    assert!(
        stderr.contains(&format!("not sha256:{wrong}")),
        "the expected digest is named: {stderr}"
    );
    assert!(stderr.contains("config diff"), "{stderr}");
    assert!(source_pins::manifest_bytes(&h.store_dir()).is_none());
}

/// #739 finding 5: `--expect` verifies equality against every declared
/// `trust = false` alias. A subset refuses even when the omitted source is
/// already approved; a repeated alias is a usage error before any store work; a
/// `trust = true` alias is not a pinned source.
#[test]
fn approve_expect_requires_every_declared_pinned_source_exactly_once() {
    let h = Harness::new();
    let a = h.project_root.join("a.toml");
    let b = h.project_root.join("b.toml");
    write(&a, b"# a\n");
    write(&b, b"# b\n");
    h.write_project(
        b"[[sources]]\nname = \"a\"\npath = \"./a.toml\"\n\
          [[sources]]\nname = \"b\"\npath = \"./b.toml\"\n",
    );
    let a_digest = source_pins::sha256_hex(b"# a\n");
    let subset = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!("a=sha256:{a_digest}"),
    ]);
    let stderr = stderr_of(&subset);
    assert_eq!(subset.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the trust = false source b is not named by --expect"),
        "{stderr}"
    );
    assert!(
        source_pins::manifest_bytes(&h.store_dir()).is_none(),
        "a subset wrote approvals"
    );

    let repeated = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!("a=sha256:{a_digest}"),
        "--expect",
        &format!("a=sha256:{a_digest}"),
    ]);
    let stderr = stderr_of(&repeated);
    assert_eq!(repeated.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("named more than once"), "{stderr}");
    assert!(
        source_pins::manifest_bytes(&h.store_dir()).is_none(),
        "a usage error wrote approvals"
    );

    // A `trust = true` alias is not declared as pinned, so `--expect` refuses it
    // before reading any source. The home source is the implicit trusted one.
    h.write_project(
        b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\n\
          [[sources]]\nname = \"a\"\npath = \"./a.toml\"\n",
    );
    let trusted = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!("home=sha256:{a_digest}"),
    ]);
    let stderr = stderr_of(&trusted);
    assert_eq!(trusted.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("no trust = false source is named home"),
        "{stderr}"
    );
    assert!(source_pins::manifest_bytes(&h.store_dir()).is_none());
}

/// The third status: a read failure is trouble (2), not "a diff was printed"
/// (1). Keeping it distinct is what makes `diff` scriptable.
#[test]
fn diff_reports_a_read_failure_as_status_two() {
    let h = Harness::new();
    h.write_project(b"image = [\n");
    let out = h.run(&["config", "diff"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("error:"), "{stderr}");
    assert!(out.stdout.is_empty(), "a failure prints no transcript");
}
