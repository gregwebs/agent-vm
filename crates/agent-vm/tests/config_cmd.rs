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
    /// `config edit`'s scratch root: a private `$TMPDIR` the test can inspect.
    _tmp: tempfile::TempDir,
    /// Editor fixtures and the files they record.
    fixtures: tempfile::TempDir,
    home_root: PathBuf,
    project_root: PathBuf,
    state_dir: PathBuf,
    tmp_root: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let state = tempfile::tempdir_in("/tmp").unwrap();
        let project = support::project_tempdir();
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let fixtures = tempfile::tempdir_in("/tmp").unwrap();
        let home_root = home.path().canonicalize().unwrap();
        let state_root = state.path().canonicalize().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        let tmp_root = tmp.path().canonicalize().unwrap();
        let state_dir = state_root.join("must-not-be-created");
        Self {
            _home: home,
            _state: state,
            _project: project,
            _tmp: tmp,
            fixtures,
            home_root,
            project_root,
            state_dir,
            tmp_root,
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
            .env("TMPDIR", &self.tmp_root)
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
        stderr.contains("reset the pinned-file approvals"),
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
fn rm_refuses_an_oversized_pin_manifest_that_names_a_newer_version() {
    /// The pin store's own read bound (`config_pins::MAX_PIN_STORE_BYTES`); an
    /// integration test cannot import a binary crate's constant.
    const MAX_PIN_STORE_BYTES: usize = 1_048_576;

    let h = Harness::new();
    h.write_project(b"image = \"example.com/x:1\"\n");
    // `"v"` is not the leading key, so only the pin store's 64-byte window probe
    // finds it: this is the manifest the strict probe would call damage and the
    // removal would then delete (#863 C9, B14).
    let mut manifest = String::from("{\"x\":0,\"v\":4,");
    manifest.push_str(&" ".repeat(MAX_PIN_STORE_BYTES + 1 - manifest.len()));
    let pins = h.store_dir().join("pins.json");
    write(&pins, manifest.as_bytes());
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config_before = std::fs::read(h.project_config()).unwrap();
    let pins_before = std::fs::read(&pins).unwrap();

    let out = h.run(&["config", "rm"]);
    let stderr = stderr_of(&out);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("written by a newer agent-vm (version 4)"),
        "{stderr}"
    );
    assert!(stderr.contains("nothing was removed"), "{stderr}");
    // Neither file was touched: the manifest is newer, so it is not recoverable
    // damage, and the config stays with it.
    assert_eq!(std::fs::read(h.project_config()).unwrap(), config_before);
    assert_eq!(std::fs::read(&pins).unwrap(), pins_before);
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
        stderr.contains("1 pinned file(s) differ from the approved version: repo"),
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
        stderr.contains("agent-vm config approve --expect ALIAS=sha256:HEX"),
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

// ===========================================================================
// ADR-0087 slice A: the project config's `dockerfile` on the review surfaces
// ===========================================================================
//
// Slice A parses, validates and hashes `dockerfile` and names it on every review
// surface. Nothing here selects or builds it: those rows belong to slice B.

/// A project with a Dockerfile **and** a `[[sources]]` entry literally named
/// `dockerfile`, so the two spellings that R15 keeps apart are both live.
fn dockerfile_and_named_source(h: &Harness) -> (PathBuf, PathBuf) {
    let source = h.project_root.join("dockerfile.toml");
    write(&source, b"# the source named dockerfile\n");
    let dockerfile = h.project_root.join("Dockerfile");
    write(&dockerfile, b"FROM scratch\n");
    h.write_project(
        b"dockerfile = \"Dockerfile\"\n\
          [[sources]]\nname = \"dockerfile\"\npath = \"./dockerfile.toml\"\n",
    );
    (source, dockerfile)
}

#[test]
fn the_review_surfaces_distinguish_the_dockerfile_from_a_source_named_dockerfile() {
    let h = Harness::new();
    let (source, dockerfile) = dockerfile_and_named_source(&h);
    let source_digest = source_pins::sha256_hex(&std::fs::read(&source).unwrap());
    let dockerfile_digest = source_pins::sha256_hex(&std::fs::read(&dockerfile).unwrap());

    // An unqualified diff reviews every declared pin and names each subject by
    // its typed alias.
    let all = h.run(&["config", "diff"]);
    let stdout = stdout_of(&all);
    let stderr = stderr_of(&all);
    assert_eq!(all.status.code(), Some(1), "{stderr}");
    assert!(
        stdout.contains(&format!(
            "==> source {}: never approved\n",
            source.display()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("==> declared: sources[0] dockerfile, scope checkout, allow = false\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "==> dockerfile {}: never approved\n",
            dockerfile.display()
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "--- {}\t(never approved: empty)\n",
            dockerfile.display()
        )),
        "the Dockerfile diff is a review like any other: {stdout}"
    );
    assert!(
        stdout.contains("==> declared: project config dockerfile :dockerfile, scope checkout\n"),
        "{stdout}"
    );
    assert!(
        stderr
            .contains("2 pinned file(s) differ from the approved version: dockerfile, :dockerfile"),
        "{stderr}"
    );

    // A selected-only diff inspects exactly the named pin and says it skipped
    // the rest.
    let selected = h.run(&["config", "diff", ":dockerfile"]);
    let stdout = stdout_of(&selected);
    let stderr = stderr_of(&selected);
    assert_eq!(selected.status.code(), Some(1), "{stderr}");
    assert!(stdout.contains("==> dockerfile "), "{stdout}");
    assert!(!stdout.contains("==> source "), "{stdout}");
    assert!(
        stderr.contains("other pinned files were not inspected"),
        "{stderr}"
    );

    // `--expect` must name both, exactly once each, and the receipts keep the
    // two spellings apart.
    let missing = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":dockerfile=sha256:{dockerfile_digest}"),
    ]);
    let stderr = stderr_of(&missing);
    assert_eq!(missing.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the trust = false source dockerfile is not named by --expect"),
        "{stderr}"
    );

    let approved = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!("dockerfile=sha256:{source_digest}"),
        "--expect",
        &format!(":dockerfile=sha256:{dockerfile_digest}"),
    ]);
    let stderr = stderr_of(&approved);
    assert_eq!(approved.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("==> approved dockerfile"),
        "receipt 1: {stderr:?}"
    );
    assert!(
        stderr.contains(&source_digest),
        "receipt digest: {stderr:?}"
    );
    assert!(
        stderr.contains(source.to_str().unwrap()),
        "receipt path: {stderr:?} vs {:?}",
        source
    );
    assert!(
        stderr.contains(&format!(":dockerfile {}", dockerfile.display())),
        "dockerfile receipt path: {stderr:?} vs {:?}",
        dockerfile
    );
    assert!(
        stderr.contains(&dockerfile_digest),
        "dockerfile receipt digest {dockerfile_digest}: {stderr:?}"
    );

    // A named clean diff certifies only what it read.
    let clean = h.run(&["config", "diff", ":dockerfile"]);
    let stderr = stderr_of(&clean);
    assert_eq!(clean.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("the selected pinned file(s) match an approved version"),
        "{stderr}"
    );
    assert!(
        stderr.contains("other pinned files were not inspected"),
        "{stderr}"
    );

    // L1: the same alias named twice is still one *selected* pin, so a clean
    // diff cannot certify the pinned source it never read.
    let repeated_diff = h.run(&["config", "diff", ":dockerfile", ":dockerfile"]);
    let stderr = stderr_of(&repeated_diff);
    assert_eq!(repeated_diff.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("the selected pinned file(s) match an approved version"),
        "{stderr}"
    );
    assert!(
        stderr.contains("other pinned files were not inspected"),
        "a repeated alias must not hide the skipped pin: {stderr}"
    );

    // A repeated alias is a usage error before any store work.
    let repeated = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":dockerfile=sha256:{dockerfile_digest}"),
        "--expect",
        &format!(":dockerfile=sha256:{dockerfile_digest}"),
    ]);
    let stderr = stderr_of(&repeated);
    assert_eq!(repeated.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains(":dockerfile is named more than once in --expect"),
        "{stderr}"
    );

    // A stale Dockerfile digest refuses with the Dockerfile's own sentence.
    let wrong = "0".repeat(64);
    write(&dockerfile, b"FROM busybox\n");
    let stale = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!("dockerfile=sha256:{source_digest}"),
        "--expect",
        &format!(":dockerfile=sha256:{wrong}"),
    ]);
    let stderr = stderr_of(&stale);
    assert_eq!(stale.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the project dockerfile (:dockerfile) is sha256:")
            && stderr.contains("run `agent-vm config diff :dockerfile`"),
        "{stderr}"
    );
}

#[test]
fn a_named_pin_without_a_project_config_is_trouble() {
    let h = Harness::new();
    // An empty project config file is absent configuration: nothing is declared.
    let plain = h.run(&["config", "diff"]);
    assert_eq!(plain.status.code(), Some(0), "{}", stderr_of(&plain));

    for named in [":dockerfile", "repo"] {
        let out = h.run(&["config", "diff", named]);
        let stderr = stderr_of(&out);
        assert_eq!(out.status.code(), Some(2), "{named}: {stderr}");
        assert!(
            stderr.contains("no project config for this project at"),
            "{named}: {stderr}"
        );
        assert!(
            stderr.contains(named),
            "the named pin is echoed: {named}: {stderr}"
        );
    }

    let digest = "0".repeat(64);
    let out = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":dockerfile=sha256:{digest}"),
    ]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(":dockerfile is not a pinned file here"),
        "{stderr}"
    );

    // No `HOME` at all: the project tier is unavailable rather than merely
    // config-less, and the named alias is still what the refusal echoes (L5).
    let mut cmd = h.base_command();
    cmd.env_remove("HOME");
    cmd.args([
        "config",
        "approve",
        "--expect",
        &format!(":dockerfile=sha256:{digest}"),
    ]);
    let out = run_with_timeout(cmd, Duration::from_secs(30));
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("no project config for this project at")
            && stderr.contains(":dockerfile is not a pinned file here"),
        "{stderr}"
    );
}

#[test]
fn an_oversized_review_names_its_alias_and_the_exact_expect_set() {
    // An unqualified diff inspected every declared pin, so its advice can print
    // the whole exact-set command; a selected-only diff must not invent digests
    // it never read (ADR-0087 R15).
    let h = Harness::new();
    let a = h.project_root.join("a.toml");
    let b = h.project_root.join("b.toml");
    write(
        &a,
        format!("image = \"{}\"\n", "x".repeat(5_000)).as_bytes(),
    );
    write(&b, b"# b\n");
    h.write_project(
        b"[[sources]]\nname = \"a\"\npath = \"./a.toml\"\n\
          [[sources]]\nname = \"b\"\npath = \"./b.toml\"\n",
    );
    let a_digest = source_pins::sha256_hex(&std::fs::read(&a).unwrap());
    let b_digest = source_pins::sha256_hex(&std::fs::read(&b).unwrap());

    let out = h.run(&["config", "diff"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(out.stdout.is_empty(), "nothing of the review is shown");
    assert!(
        stderr.contains(&format!(
            "--expect a=sha256:{a_digest} --expect b=sha256:{b_digest}"
        )),
        "{stderr}"
    );

    let selected = h.run(&["config", "diff", "a"]);
    let stderr = stderr_of(&selected);
    assert_eq!(selected.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "this review's own digest is `a=sha256:{a_digest}`"
        )),
        "{stderr}"
    );
    assert!(
        !stderr.contains(&format!("b=sha256:{b_digest}")),
        "a selected-only refusal never invents an uninspected digest: {stderr}"
    );
    assert!(
        stderr.contains("run `agent-vm config diff` to review and collect every declared pin's"),
        "{stderr}"
    );
}

// ===========================================================================
// `config edit` (#739 part C)
// ===========================================================================

#[path = "support/fixture_executable.rs"]
mod fixture_executable;

/// The one editor fixture. It records exactly what it was handed and does only
/// what its environment asks, so every row asserts the procedure rather than a
/// message: the argv the binary spawned, the bytes the operator would have seen,
/// and whether a store existed at that moment. It records no mode: `stat` spells
/// one differently on each platform, and the copy's mode is a fact the row reads
/// from the path the fixture was handed, while the fixture still holds it.
const EDITOR_FIXTURE: &str = r#"#!/bin/sh
out="$AGENT_VM_FIXTURE_OUT"
for last; do : ; done
{
  printf 'argc=%s\n' "$#"
  for arg; do printf 'arg=%s\n' "$arg"; done
} > "$out.argv"
cp "$last" "$out.seen" 2>/dev/null || true
if [ -n "$AGENT_VM_PROBE" ]; then
  if [ -e "$AGENT_VM_PROBE" ]; then printf 'present\n' > "$out.probe"; else printf 'absent\n' > "$out.probe"; fi
fi
if [ -n "$AGENT_VM_EDIT_BODY" ]; then cp "$AGENT_VM_EDIT_BODY" "$last"; fi
if [ -n "$AGENT_VM_EDIT_ACTION" ]; then
  case "$AGENT_VM_EDIT_ACTION" in
    fifo) rm -f "$last"; mkfifo "$last" ;;
    symlink) rm -f "$last"; ln -s "$AGENT_VM_EDIT_BODY" "$last" ;;
    directory) rm -f "$last"; mkdir "$last" ;;
    hardlink) ln "$last" "$last.second" ;;
    oversized) { head -c 1100000 /dev/zero | tr '\0' 'x'; } > "$last" ;;
    remove) rm -f "$last" ;;
    lock-probe)
      if command -v flock >/dev/null 2>&1; then
        flock -n "$AGENT_VM_LOCK_A" -c true 2>/dev/null && printf 'free\n' > "$out.lock_a" || printf 'held\n' > "$out.lock_a"
        flock -n "$AGENT_VM_LOCK_B" -c true 2>/dev/null && printf 'free\n' > "$out.lock_b" || printf 'held\n' > "$out.lock_b"
      fi
      ;;
  esac
fi
if [ -n "$AGENT_VM_WAIT_FOR" ]; then
  : > "$out.started"
  while [ ! -e "$AGENT_VM_WAIT_FOR" ]; do sleep 0.02; done
fi
if [ -n "$AGENT_VM_EDIT_EXIT" ]; then exit "$AGENT_VM_EDIT_EXIT"; fi
exit 0
"#;

/// One editor fixture instance: its program and where it records.
struct Fixture {
    program: PathBuf,
    out: PathBuf,
    body: PathBuf,
}

impl Fixture {
    fn new(h: &Harness, name: &str) -> Self {
        let program = h.fixtures.path().join(format!("editor-{name}"));
        fixture_executable::write_executable(&program, EDITOR_FIXTURE);
        let out = h.fixtures.path().join(format!("out-{name}"));
        let body = h.fixtures.path().join(format!("body-{name}.toml"));
        Self { program, out, body }
    }

    fn body(self, bytes: &[u8]) -> Self {
        std::fs::write(&self.body, bytes).unwrap();
        self
    }

    fn argv(&self) -> Vec<String> {
        std::fs::read_to_string(self.out.with_extension("argv"))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.strip_prefix("arg="))
            .map(str::to_owned)
            .collect()
    }

    fn seen(&self) -> Option<Vec<u8>> {
        std::fs::read(self.out.with_extension("seen")).ok()
    }

    fn probe(&self) -> Option<String> {
        std::fs::read_to_string(self.out.with_extension("probe")).ok()
    }

    fn receipt(&self, extension: &str) -> PathBuf {
        self.out.with_extension(extension)
    }

    /// The command one `config edit` run needs, with this fixture as `$EDITOR`.
    fn command(&self, h: &Harness, env: &[(&str, &str)]) -> Command {
        let mut cmd = h.base_command();
        cmd.args(["config", "edit"]);
        cmd.env("EDITOR", &self.program);
        cmd.env("AGENT_VM_FIXTURE_OUT", &self.out);
        if self.body.exists() {
            cmd.env("AGENT_VM_EDIT_BODY", &self.body);
        }
        for (key, value) in env {
            cmd.env(key, value);
        }
        cmd
    }

    /// Run one `config edit` with this fixture as `$EDITOR` and the given
    /// environment additions.
    fn edit(&self, h: &Harness, env: &[(&str, &str)]) -> Output {
        run_with_timeout(self.command(h, env), Duration::from_secs(60))
    }

    /// Run one `config edit` and read the copy the editor was handed — the
    /// directory it lives in and the buffer itself — while that editor still holds
    /// it.
    ///
    /// The editor pauses on `AGENT_VM_WAIT_FOR` with the buffer's path as its
    /// argument, so both modes are read at the hand-off and from the path the editor
    /// really got. A successful run deletes the directory before it returns, so a
    /// mode read afterwards — or a mode reported by the editor as a receipt — can
    /// describe a copy that no longer exists, or spell it in a form only one
    /// platform's `stat` produces.
    fn edit_reading_the_handed_copy(
        &self,
        h: &Harness,
        env: &[(&str, &str)],
    ) -> (Output, HandedCopy) {
        let mut held = HeldCopy(Some(self.out.with_extension("release")));
        let mut cmd = self.command(h, env);
        cmd.env("AGENT_VM_WAIT_FOR", held.path());
        let child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn `agent-vm config edit`");
        let started = self.receipt("started");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !started.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the editor never started, so no copy was handed over"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let argv = self.argv();
        assert_eq!(argv.len(), 1, "the buffer is appended once: {argv:?}");
        let buffer = PathBuf::from(&argv[0]);
        let copy = HandedCopy {
            directory_mode: mode_of(buffer.parent().expect("the buffer lives in a directory")),
            buffer_mode: mode_of(&buffer),
            buffer,
        };
        held.release();
        (child.wait_with_output().expect("the run finished"), copy)
    }
}

/// The copy `config edit` handed its editor, as read while the editor held it.
struct HandedCopy {
    /// The buffer's path: the editor's only argument.
    buffer: PathBuf,
    directory_mode: u32,
    buffer_mode: u32,
}

/// Releases the editor a row paused on `AGENT_VM_WAIT_FOR`. Dropped even when the
/// observation panics, so a row that cannot read the copy ends with a run that
/// exits rather than one still waiting for a file nobody will write.
struct HeldCopy(Option<PathBuf>);

impl HeldCopy {
    fn path(&self) -> &Path {
        self.0.as_deref().expect("the release path is written once")
    }

    fn release(&mut self) {
        if let Some(path) = self.0.take() {
            std::fs::write(path, b"go").expect("release the paused editor");
        }
    }
}

impl Drop for HeldCopy {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::write(path, b"go");
        }
    }
}

/// The harness's own scratch TMPDIR, where `config edit` puts the edited copy.
fn scratch_dirs(h: &Harness) -> Vec<PathBuf> {
    scratch_dirs_under(&h.tmp_root)
}

/// Every scratch directory a run could have created directly under `root`.
fn scratch_dirs_under(root: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(root)
        .map(|entries| {
            entries
                .filter_map(|entry| {
                    let entry = entry.ok()?;
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("agent-vm-config-")
                        .then(|| entry.path())
                })
                .collect()
        })
        .unwrap_or_default()
}

/// One body no fixture seeds, so a run that publishes it is unmistakable.
const CHANGED_BODY: &[u8] = b"image = \"example.com/after-editor:9\"\n";

/// Wait for a child this test spawned, bounded, killing it if it hangs: a seam a
/// test left attached must fail a row for what it observes, never by stalling.
fn wait_bounded(child: std::process::Child, within: Duration) -> std::process::Output {
    let id = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    let drain = std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(within) {
        Ok(result) => {
            drain.join().expect("the drain thread finished");
            result.expect("reaping the child")
        }
        Err(_) => {
            unsafe {
                libc::kill(id as i32, libc::SIGKILL);
            }
            panic!("the child did not exit within {within:?}");
        }
    }
}

fn make_private(path: &Path) {
    make_writable(path, 0o700);
}

/// One exact mode, so a refusal can be about that mode and nothing else.
fn make_writable(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn mtime_of(path: &Path) -> (i64, i64) {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(path).unwrap();
    (metadata.mtime(), metadata.mtime_nsec())
}

fn identity_of(path: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(path).unwrap();
    (metadata.dev(), metadata.ino())
}

/// The seed, spelled here independently of the product constant: the literal an
/// operator gets from `config edit` on a project with no config at all.
const SEED_LITERAL: &str = "[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";

#[test]
fn edit_hands_the_editor_an_owner_only_copy_and_publishes_what_it_wrote() {
    let h = Harness::new();
    let fixture = Fixture::new(&h, "seed").body(SEED_LITERAL.as_bytes());
    let (out, copy) = fixture
        .edit_reading_the_handed_copy(&h, &[("AGENT_VM_PROBE", h.store_dir().to_str().unwrap())]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    // Absent and saved back from the seed: the report names that case `created`,
    // because this run published nothing of the operator's own.
    assert!(stderr_of(&out).contains("created "), "{}", stderr_of(&out));

    // The editor was handed exactly one argument: the buffer, inside a fresh
    // directory. Both modes are read where the editor held them, because a
    // successful run deletes the copy before it returns.
    assert_eq!(copy.buffer.file_name().unwrap(), "config.toml");
    assert_eq!(
        copy.directory_mode, 0o700,
        "the scratch directory handed to the editor is 0700"
    );
    assert_eq!(
        copy.buffer_mode, 0o600,
        "the buffer handed to the editor is 0600"
    );
    // The seed, and nothing else, is what the operator would have seen.
    assert_eq!(fixture.seen().as_deref(), Some(SEED_LITERAL.as_bytes()));
    // The store did not exist before the editor ran: the copy is seeded from the
    // seed, never from a file the editor could have been shown instead.
    assert_eq!(fixture.probe().as_deref(), Some("absent\n"));

    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        SEED_LITERAL.as_bytes()
    );
    assert_eq!(mode_of(&h.project_config()), 0o600);
    assert!(
        scratch_dirs(&h).is_empty(),
        "a fully successful run deletes the edited copy: {:?}",
        scratch_dirs(&h)
    );
    assert!(!h.state_dir.exists(), "config edit is pre-runtime");
}

#[test]
fn edit_prefers_visual_and_treats_an_empty_value_as_unset() {
    let h = Harness::new();
    let visual = Fixture::new(&h, "visual")
        .body(b"image = \"example.com/visual:1\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n");
    let editor = Fixture::new(&h, "editor").body(SEED_LITERAL.as_bytes());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("VISUAL", &visual.program)
        .env("EDITOR", &editor.program)
        .env("AGENT_VM_FIXTURE_OUT", &visual.out)
        .env("AGENT_VM_EDIT_BODY", &visual.body);
    let out = run_with_timeout(cmd, Duration::from_secs(60));
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    assert!(
        std::fs::read(h.project_config())
            .unwrap()
            .starts_with(b"image = \"example.com/visual:1\""),
        "the $VISUAL bytes were published"
    );
    assert!(
        !editor.receipt("argv").exists(),
        "the $EDITOR fixture never ran"
    );

    // An empty `$VISUAL` is unset, so `$EDITOR` is used.
    let visual = Fixture::new(&h, "visual-empty").body(b"unreachable = 1\n");
    let editor = Fixture::new(&h, "editor-fallback").body(SEED_LITERAL.as_bytes());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("VISUAL", "")
        .env("EDITOR", &editor.program)
        .env("AGENT_VM_FIXTURE_OUT", &editor.out)
        .env("AGENT_VM_EDIT_BODY", &editor.body);
    let out = run_with_timeout(cmd, Duration::from_secs(60));
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    assert!(
        !visual.receipt("argv").exists(),
        "the blank $VISUAL never ran"
    );
    assert!(editor.receipt("argv").exists(), "the fallback editor ran");
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        SEED_LITERAL.as_bytes(),
        "the fallback editor's bytes were published"
    );
}

#[test]
fn a_failing_editor_keeps_its_bytes_and_writes_nothing() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = (
        identity_of(&h.project_config()),
        std::fs::read(h.project_config()).unwrap(),
    );
    let changed = b"image = \"example.com/changed:1\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    let fixture = Fixture::new(&h, "failing")
        .body(changed)
        .edit(&h, &[("AGENT_VM_EDIT_EXIT", "3")]);
    assert_eq!(fixture.status.code(), Some(1), "{}", stderr_of(&fixture));
    let stderr = stderr_of(&fixture);
    assert!(stderr.contains("the editor exited 3"), "{stderr}");
    // The exact kept bytes are the changed ones, at the printed directory.
    let kept: Vec<PathBuf> = scratch_dirs(&h);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert!(
        stderr.contains(&kept[0].to_string_lossy().replace("/private/tmp", "/tmp"))
            || stderr.contains(
                &kept[0]
                    .canonicalize()
                    .unwrap()
                    .to_string_lossy()
                    .to_string()
            ),
        "the kept directory is named: {stderr}"
    );
    assert!(
        kept[0].join("config.toml").exists(),
        "the changed bytes are still in the kept copy"
    );
    // Nothing was published.
    assert_eq!(
        (
            identity_of(&h.project_config()),
            std::fs::read(h.project_config()).unwrap()
        ),
        before
    );
}

#[test]
fn a_static_refusal_publishes_nothing_and_keeps_the_edited_copy() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = (
        identity_of(&h.project_config()),
        std::fs::read(h.project_config()).unwrap(),
    );
    let fixture = Fixture::new(&h, "static").body(b"[[sources]\nname = \"x\"\n");
    let out = fixture.edit(&h, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("nothing was written"), "{stderr}");
    assert!(stderr.contains("invalid TOML"), "{stderr}");
    assert!(
        !stderr.contains("[y/N]"),
        "no terminal means no retry question: {stderr}"
    );
    // The editor was handed the live bytes, and the kept copy holds what it wrote.
    assert_eq!(fixture.seen().as_deref(), Some(SEED_LITERAL.as_bytes()));
    // The live file kept identity and bytes.
    assert_eq!(
        (
            identity_of(&h.project_config()),
            std::fs::read(h.project_config()).unwrap()
        ),
        before
    );
    let kept = scratch_dirs(&h);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(
        std::fs::read(kept[0].join("config.toml")).unwrap(),
        b"[[sources]\nname = \"x\"\n"
    );
}

#[test]
fn a_candidate_that_cannot_load_is_saved_and_reported_as_live() {
    let h = Harness::new();
    let body = b"image = \"nope:image\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    let fixture = Fixture::new(&h, "nope").body(body);
    let out = fixture.edit(&h, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("saved "), "{stderr}");
    assert!(stderr.contains("but it does not load"), "{stderr}");
    assert!(
        stderr.contains("names a source alias that sources does not declare"),
        "the loader's reason is named: {stderr}"
    );
    assert_eq!(std::fs::read(h.project_config()).unwrap(), body);
}

#[test]
fn a_dangling_tool_reference_is_reported_and_the_catalog_is_built() {
    let h = Harness::new();
    let body = b"[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"nope\"]\n";
    let fixture = Fixture::new(&h, "dangling").body(body);
    let out = fixture.edit(&h, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("saved "), "{stderr}");
    assert!(stderr.contains("does not load"), "{stderr}");
    assert!(
        stderr.contains("names no tool in this configuration file"),
        "the catalog's own reason is reported: {stderr}"
    );
    assert_eq!(std::fs::read(h.project_config()).unwrap(), body);
}

#[test]
fn a_missing_trusted_source_is_saved_and_reports_that_launches_refuse() {
    let h = Harness::new();
    let body = b"[[sources]]\nname = \"repo\"\npath = \"./conf/absent.toml\"\ntrust = true\n";
    let fixture = Fixture::new(&h, "missing-source").body(body);
    let out = fixture.edit(&h, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("does not load"),
        "{}",
        stderr_of(&out)
    );
    assert_eq!(std::fs::read(h.project_config()).unwrap(), body);
}

#[test]
fn an_unchanged_buffer_is_never_rewritten_and_the_writer_is_not_called() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = identity_of(&h.project_config());
    let mtime_before = mtime_of(&h.project_config());
    let fixture = Fixture::new(&h, "unchanged").body(SEED_LITERAL.as_bytes());
    let out = fixture.edit(&h, &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    assert_eq!(
        identity_of(&h.project_config()),
        before,
        "an unchanged buffer must not rename the file"
    );
    assert_eq!(
        mtime_of(&h.project_config()),
        mtime_before,
        "and must not touch it: a rename is what a changed mtime would show"
    );
    assert!(
        !h.store_dir().join("config.lock").exists(),
        "the no-op branch never calls the mutating writer, which would bootstrap config.lock"
    );

    // The same, with a pending pinned source: the bytes are unchanged, so the
    // inode is untouched, and the run reports the headless advice.
    let pending = Harness::new();
    write(
        &pending.project_root.join("conf/agent-vm.toml"),
        b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n",
    );
    let body = b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n";
    pending.write_project(body);
    let before = identity_of(&pending.project_config());
    let fixture = Fixture::new(&pending, "unchanged-pending").body(body);
    let out = fixture.edit(&pending, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("no source was approved"),
        "{}",
        stderr_of(&out)
    );
    assert!(
        stderr_of(&out).contains("config: unchanged "),
        "a no-op states that it changed nothing: {}",
        stderr_of(&out)
    );
    assert!(
        !stderr_of(&out).contains("config: saved "),
        "and never that it saved: {}",
        stderr_of(&out)
    );
    assert_eq!(identity_of(&pending.project_config()), before);
}

#[test]
fn a_peer_save_before_ours_is_a_stale_refusal_and_the_peer_bytes_stay() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    // The fixture is a deliberate competing writer: it replaces the store file
    // after the binary took its snapshot.
    let mut cmd = h.base_command();
    let peer = b"image = \"example.com/peer:9\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    let peer_path = h.fixtures.path().join("peer.toml");
    std::fs::write(&peer_path, peer).unwrap();
    let ours = b"image = \"example.com/ours:1\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    let ours_path = h.fixtures.path().join("ours.toml");
    std::fs::write(&ours_path, ours).unwrap();
    let program = h.fixtures.path().join("editor-peer");
    fixture_executable::write_executable(
        &program,
        &format!(
            "#!/bin/sh\nfor last; do :; done\ncp {:?} \"$AGENT_VM_PEER_PATH\"\ncp {:?} \"$last\"\n",
            peer_path, ours_path
        ),
    );
    cmd.args(["config", "edit"])
        .env("EDITOR", &program)
        .env("AGENT_VM_PEER_PATH", h.project_config());
    let out = run_with_timeout(cmd, Duration::from_secs(60));
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("the config was not replaced"), "{stderr}");
    assert!(stderr.contains("changed after it was read"), "{stderr}");
    assert_eq!(std::fs::read(h.project_config()).unwrap(), peer);
    let kept = scratch_dirs(&h);
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(std::fs::read(kept[0].join("config.toml")).unwrap(), ours);
}

#[test]
fn a_broken_config_reaches_the_editor_verbatim_and_a_fixed_save_succeeds() {
    let h = Harness::new();
    let broken = b"[[sources]\nname = \"repo\"\npath = \"./x.toml\"\n";
    h.write_project(broken);
    let fixture = Fixture::new(&h, "broken").body(SEED_LITERAL.as_bytes());
    let out = fixture.edit(&h, &[]);
    assert_eq!(fixture.seen().as_deref(), Some(broken as &[u8]));
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        SEED_LITERAL.as_bytes()
    );
}

#[test]
fn every_non_regular_or_oversized_edited_copy_is_refused_and_kept() {
    for (action, expected) in [
        ("symlink", "is a symbolic link"),
        ("fifo", "is not a regular file"),
        ("directory", "is not a regular file"),
        ("hardlink", "has 2 names"),
        ("oversized", "exceeds 1048576 byte(s)"),
        ("remove", "is gone"),
    ] {
        let h = Harness::new();
        h.write_project(SEED_LITERAL.as_bytes());
        let before = std::fs::read(h.project_config()).unwrap();
        let fixture = Fixture::new(&h, action).body(SEED_LITERAL.as_bytes());
        let out = fixture.edit(&h, &[("AGENT_VM_EDIT_ACTION", action)]);
        assert_eq!(out.status.code(), Some(1), "{action}: {}", stderr_of(&out));
        let stderr = stderr_of(&out);
        assert!(stderr.contains(expected), "{action}: {stderr}");
        assert!(
            stderr.contains("config edit: the edited copy"),
            "{action}: the refusal names the copy: {stderr}"
        );
        assert!(
            !stderr.contains("config edit: config edit:"),
            "{action}: the verb is prefixed once, because `read_buffer`'s messages are \
             fragments: {stderr}"
        );
        assert_eq!(
            std::fs::read(h.project_config()).unwrap(),
            before,
            "{action}: nothing was published"
        );
        assert_eq!(scratch_dirs(&h).len(), 1, "{action}: kept");
    }
}

#[test]
fn a_foreign_owned_edited_copy_is_refused_and_kept() {
    // A non-root test cannot create a file another user owns, so the debug-build
    // fixture names the owner the check must expect; the refusal and its sentence
    // are the product's own.
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = std::fs::read(h.project_config()).unwrap();
    let fixture = Fixture::new(&h, "foreign-owner").body(SEED_LITERAL.as_bytes());
    let out = fixture.edit(&h, &[("AGENT_VM_TEST_SCRATCH_OWNER", "1")]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("is owned by another user"), "{stderr}");
    assert_eq!(std::fs::read(h.project_config()).unwrap(), before);
    assert_eq!(scratch_dirs(&h).len(), 1, "the directory is kept");
}

/// `$TMPDIR` naming the project's config store itself: the copy would be created
/// beside `config.toml`, `config.lock` and `pins.json`. The store is `0700` here,
/// as `save` creates it, so the private-directory rule admits it and only the
/// store exclusion can refuse.
#[test]
fn a_scratch_root_that_is_the_store_is_refused_before_the_editor() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    make_private(&h.store_dir());
    let before = std::fs::read(h.project_config()).unwrap();
    let fixture = Fixture::new(&h, "store-root").body(SEED_LITERAL.as_bytes());
    let out = fixture.edit(&h, &[("TMPDIR", h.store_dir().to_str().unwrap())]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("is this project's config store"),
        "the store is named as the reason: {stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may be handed a copy inside the store: {stderr}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        before,
        "nothing was published"
    );
    assert!(
        scratch_dirs_under(&h.store_dir()).is_empty(),
        "nothing was created in the store: {:?}",
        scratch_dirs_under(&h.store_dir())
    );
}

/// A `$TMPDIR` whose ancestor is the store: the address the run would hand the
/// editor is one the writer's own coordination files live above.
#[test]
fn a_scratch_root_beneath_the_store_is_refused_before_the_editor() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    make_private(&h.store_dir());
    let inside = h.store_dir().join("scratch-root");
    std::fs::create_dir(&inside).unwrap();
    make_private(&inside);
    let before = std::fs::read(h.project_config()).unwrap();
    let fixture = Fixture::new(&h, "store-inner").body(SEED_LITERAL.as_bytes());
    let out = fixture.edit(&h, &[("TMPDIR", inside.to_str().unwrap())]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("is this project's config store"),
        "the store is named as the reason: {stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may be handed a copy inside the store: {stderr}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        before,
        "nothing was published"
    );
    assert!(
        scratch_dirs_under(&inside).is_empty(),
        "nothing was created under the store: {:?}",
        scratch_dirs_under(&inside)
    );
}

/// A symlink outside the store that resolves into it: two spellings, one route,
/// and the route is what admission compares.
#[test]
fn a_symlink_into_the_store_is_refused_before_the_editor() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    make_private(&h.store_dir());
    let link = h.fixtures.path().join("link-into-store");
    std::os::unix::fs::symlink(h.store_dir(), &link).unwrap();
    let before = std::fs::read(h.project_config()).unwrap();
    let fixture = Fixture::new(&h, "store-link").body(SEED_LITERAL.as_bytes());
    let out = fixture.edit(&h, &[("TMPDIR", link.to_str().unwrap())]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("is this project's config store"),
        "a name that resolves into the store is the store: {stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may be handed a route into the store: {stderr}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        before,
        "nothing was published"
    );
    assert!(
        scratch_dirs_under(&h.store_dir()).is_empty(),
        "nothing was created in the store: {:?}",
        scratch_dirs_under(&h.store_dir())
    );
}

/// The store does not exist yet — no `projects/<id>`, no config — and `$TMPDIR`
/// names a directory inside it. The route is resolved as far as it exists, so the
/// refusal is the store's and does not wait for the store to be created: nothing
/// here creates it either.
#[test]
fn a_scratch_root_inside_a_store_that_does_not_exist_yet_is_refused() {
    let h = Harness::new();
    assert!(
        !h.store_dir().exists(),
        "the store is absent before the run"
    );
    let fixture = Fixture::new(&h, "absent-store").body(SEED_LITERAL.as_bytes());
    let inside = h.store_dir().join("scratch-root");
    let out = fixture.edit(&h, &[("TMPDIR", inside.to_str().unwrap())]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("is this project's config store"),
        "an uncreated store still owns the names beneath it: {stderr}"
    );
    assert!(
        !stderr.contains("resolving the temporary directory"),
        "the store is the reason, not the missing path: {stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may be handed a copy inside the store: {stderr}"
    );
    assert!(
        !h.project_config().exists(),
        "nothing was published to a store this run refused"
    );
    assert!(
        !h.store_dir().exists(),
        "the refusal created the store it refused"
    );
}

/// A world-writable parent that is not sticky: the root's own mode is private, and
/// a peer can still rename it, so the name the editor would be handed is not the
/// directory this run created. Only the parent rule can refuse this root.
#[test]
fn a_scratch_root_under_a_world_writable_parent_is_refused() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = std::fs::read(h.project_config()).unwrap();
    let parent = h.fixtures.path().join("world-writable");
    std::fs::create_dir(&parent).unwrap();
    make_writable(&parent, 0o777);
    let root = parent.join("scratch-root");
    std::fs::create_dir(&root).unwrap();
    make_private(&root);
    let fixture = Fixture::new(&h, "world-writable-parent").body(SEED_LITERAL.as_bytes());
    let out = fixture.edit(&h, &[("TMPDIR", root.to_str().unwrap())]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the directory above it"),
        "the parent is the reason, not the root: {stderr}"
    );
    assert!(
        stderr.contains("is writable by the group or by others (mode 0777)"),
        "the mode is named as the reason: {stderr}"
    );
    assert!(
        stderr.contains(&parent.canonicalize().unwrap().display().to_string()),
        "the sentence names the resolved parent: {stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may be handed a name a peer can repoint: {stderr}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        before,
        "nothing was published"
    );
    assert!(
        scratch_dirs_under(&root).is_empty(),
        "the refusal created nothing: {:?}",
        scratch_dirs_under(&root)
    );
}

/// A parent this user owns with group write: no other user can reach the root, and
/// a same-group peer can still rename it, so the modes of the root alone do not
/// admit it.
#[test]
fn a_scratch_root_under_a_group_writable_parent_is_refused() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = std::fs::read(h.project_config()).unwrap();
    let parent = h.fixtures.path().join("group-writable");
    std::fs::create_dir(&parent).unwrap();
    make_writable(&parent, 0o770);
    let root = parent.join("scratch-root");
    std::fs::create_dir(&root).unwrap();
    make_private(&root);
    let fixture = Fixture::new(&h, "group-writable-parent").body(SEED_LITERAL.as_bytes());
    let out = fixture.edit(&h, &[("TMPDIR", root.to_str().unwrap())]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("is writable by the group or by others (mode 0770)"),
        "the group write bit is the reason: {stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may run: {stderr}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        before,
        "nothing was published"
    );
    assert!(
        scratch_dirs_under(&root).is_empty(),
        "the refusal created nothing: {:?}",
        scratch_dirs_under(&root)
    );
}

/// A parent owned by a user who is neither root nor this one. That owner can
/// rename the root, so the name is not this run's — the same refusal a write bit
/// earns, for the other reason. A non-root test cannot create such a directory, so
/// a debug build is told which owner the root's own parent is judged to have.
#[test]
fn a_scratch_root_under_a_parent_owned_by_another_user_is_refused() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = std::fs::read(h.project_config()).unwrap();
    let root = h.fixtures.path().join("foreign-parent-root");
    std::fs::create_dir(&root).unwrap();
    make_private(&root);
    let fixture = Fixture::new(&h, "foreign-parent").body(SEED_LITERAL.as_bytes());
    let out = fixture.edit(
        &h,
        &[
            ("TMPDIR", root.to_str().unwrap()),
            ("AGENT_VM_TEST_PARENT_OWNER", "4242"),
        ],
    );
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("is owned by another user (4242)"),
        "the owner is named as the reason: {stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may run: {stderr}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        before,
        "nothing was published"
    );
    assert!(
        scratch_dirs_under(&root).is_empty(),
        "the refusal created nothing: {:?}",
        scratch_dirs_under(&root)
    );
}

/// The ordinary path, and the one the parent rule must not break: `/tmp` is the
/// system sticky directory, whose parent `/` is root-owned with no group or other
/// write, so a run with `TMPDIR` unset still edits.
#[test]
fn a_scratch_root_in_the_system_sticky_directory_hands_an_owner_only_copy() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let body = b"image = \"example.com/sticky:1\"\n";
    let fixture = Fixture::new(&h, "sticky-root").body(body);
    let (out, copy) = fixture.edit_reading_the_handed_copy(&h, &[("TMPDIR", "/tmp")]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(
        copy.buffer.parent().unwrap().parent().unwrap(),
        Path::new("/tmp").canonicalize().unwrap(),
        "the copy lives directly in the system sticky directory"
    );
    assert_eq!(
        copy.directory_mode, 0o700,
        "the copy handed to the editor is owner-only"
    );
    assert_eq!(copy.buffer_mode, 0o600, "the buffer is owner-only");
    // The edit proceeded, and the directory it ran in was deleted on success.
    assert_eq!(std::fs::read(h.project_config()).unwrap(), body);
    assert!(
        !copy.buffer.parent().unwrap().exists(),
        "a fully successful run deletes the edited copy"
    );
}

/// A parent that is a symbolic link: the parent rule is applied to the route the
/// link resolves to, so a name below a link to an admitted directory is admitted —
/// the same resolution the store exclusion uses, one answer for both.
#[test]
fn a_symlinked_parent_is_judged_as_resolved_and_hands_an_owner_only_copy() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let private = h.fixtures.path().join("private-parent");
    std::fs::create_dir(&private).unwrap();
    make_private(&private);
    let link = h.fixtures.path().join("link-to-private");
    std::os::unix::fs::symlink(&private, &link).unwrap();
    let root = link.join("scratch-root");
    std::fs::create_dir(&root).unwrap();
    make_private(&root);
    let body = b"image = \"example.com/linked:1\"\n";
    let fixture = Fixture::new(&h, "linked-parent").body(body);
    let (out, copy) =
        fixture.edit_reading_the_handed_copy(&h, &[("TMPDIR", root.to_str().unwrap())]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(
        copy.buffer.parent().unwrap().parent().unwrap(),
        root.canonicalize().unwrap(),
        "the copy lives in the directory the link leads to"
    );
    assert_eq!(
        copy.directory_mode, 0o700,
        "the directory handed to the editor is owner-only"
    );
    assert_eq!(copy.buffer_mode, 0o600, "the buffer is owner-only");
    assert_eq!(std::fs::read(h.project_config()).unwrap(), body);
}

/// A symlinked parent that leads into the store: the same resolution makes it the
/// store, and the store exclusion — which is decided on routes, not spellings — is
/// what refuses it, before the parent rule is asked.
#[test]
fn a_symlinked_parent_that_resolves_into_the_store_is_refused() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    make_private(&h.store_dir());
    let link = h.fixtures.path().join("link-parent-into-store");
    std::os::unix::fs::symlink(h.store_dir(), &link).unwrap();
    let root = link.join("scratch-root");
    let before = std::fs::read(h.project_config()).unwrap();
    let fixture = Fixture::new(&h, "linked-store-parent").body(SEED_LITERAL.as_bytes());
    let out = fixture.edit(&h, &[("TMPDIR", root.to_str().unwrap())]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("is this project's config store"),
        "a parent that resolves into the store is the store: {stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may be handed a route into the store: {stderr}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        before,
        "nothing was published"
    );
    assert!(
        scratch_dirs_under(&h.store_dir()).is_empty(),
        "nothing was created in the store: {:?}",
        scratch_dirs_under(&h.store_dir())
    );
}

/// A root that is renamed and replaced after admission leaves the held descriptor
/// reading the original while the absolute path handed to the editor names another
/// directory. The hand-off check is what has to refuse, and it must refuse before
/// the editor runs at all.
#[test]
fn a_displaced_scratch_root_is_refused_before_the_editor() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = std::fs::read(h.project_config()).unwrap();
    let root = h.fixtures.path().join("scratch-root");
    std::fs::create_dir(&root).unwrap();
    let fixture = Fixture::new(&h, "displaced-root").body(SEED_LITERAL.as_bytes());
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &fixture.program)
        .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
        .env("AGENT_VM_EDIT_BODY", &fixture.body)
        .env("TMPDIR", &root);
    gate.attach(&mut cmd);
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut gate = gate;
    let checkpoint = gate.wait_for("scratch-created", Duration::from_secs(30));
    // The root's name is taken by a fresh directory: the descriptor still reads the
    // directory this run created, and the path given to the editor names another.
    std::fs::rename(&root, h.fixtures.path().join("scratch-root-moved")).unwrap();
    std::fs::create_dir(&root).unwrap();
    release(checkpoint);
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(
            "no longer names the scratch directory this run created, because a parent directory \
             was replaced"
        ),
        "{stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may be handed a path a parent no longer reaches"
    );
    assert_eq!(std::fs::read(h.project_config()).unwrap(), before);
}

/// #829: admission refuses a root under a directory anyone else can write, because
/// such a peer can replace the root's name. The hand-off must re-establish the same
/// property, not a weaker "every ancestor is a directory".
///
/// This route satisfies every **identity** check: the peer moves the whole tree
/// under a fresh `0777` directory, so the inodes the run holds and the names it
/// walks are all unchanged and only the admission property moved. Nothing short of
/// asking the same predicate notices it.
///
/// The gate names **one** stage, so no later checkpoint can stall the child, and the
/// child's wait is bounded: a mutant that never refuses must fail on what it did —
/// the editor it started, the config it published — and never on a test seam hanging.
#[test]
fn a_route_that_became_writable_by_others_is_refused_at_the_hand_off() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = std::fs::read(h.project_config()).unwrap();
    // The directory above `$TMPDIR`: ours, and only we can write to it.
    let guardian = h.fixtures.path().join("guardian");
    std::fs::create_dir(&guardian).unwrap();
    make_private(&guardian);
    let root = guardian.join("scratch-root");
    std::fs::create_dir(&root).unwrap();
    make_private(&root);

    // The editor writes *changed* bytes, so a run that fails to refuse is visible
    // as a publication rather than as a no-op that saved nothing.
    let fixture = Fixture::new(&h, "writable-route").body(CHANGED_BODY);
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &fixture.program)
        .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
        .env("AGENT_VM_EDIT_BODY", &fixture.body)
        .env("AGENT_VM_TEST_CONFIG_GATE_ONLY", "scratch-created")
        .env("TMPDIR", &root);
    gate.attach(&mut cmd);
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut gate = gate;
    let checkpoint = gate.wait_for("scratch-created", Duration::from_secs(30));

    // The replacement: the same directories, reached through a new one that anyone
    // can write. Every `(device, inode)` the held descriptors compare still agrees.
    let moved = h.fixtures.path().join("guardian-moved");
    std::fs::rename(&guardian, &moved).unwrap();
    std::fs::create_dir(&guardian).unwrap();
    make_writable(&guardian, 0o777);
    std::fs::rename(moved.join("scratch-root"), &root).unwrap();
    assert_eq!(
        mode_of(&root),
        0o700,
        "the root and everything below it is untouched: only the way to it moved"
    );

    release(checkpoint);
    let out = wait_bounded(child, Duration::from_secs(60));
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("is not admitted, because the directory above it,")
            && stderr.contains("is writable by the group or by others (mode 0777)"),
        "the admission rule is the one the hand-off re-establishes: {stderr}"
    );
    assert!(
        stderr.contains(&guardian.canonicalize().unwrap().display().to_string()),
        "the sentence names the parent that changed: {stderr}"
    );
    assert!(
        stderr.contains(
            "set TMPDIR to a directory outside this project's config store that is either the \
             system sticky directory or one only you can write to, whose parents only root or you \
             own and only they can write to, or unset it to use /tmp for a fresh attempt"
        ),
        "the remedy constrains TMPDIR itself, its ownership and write rule, and its parents: \
         {stderr}"
    );
    assert!(
        stderr.contains("the edited copy was not read"),
        "the hand-off refused, so nothing was read back: {stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may be handed a name a peer can repoint: {stderr}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        before,
        "nothing was published, and the editor's changed bytes are not in it"
    );
}

/// The same route change while the editor runs: the hand-back re-establishes the
/// property **before** it opens the edited copy, so the sentence it refuses with is
/// the true one, the editor's changed bytes are never read, and nothing is published.
///
/// The test makes the read fail to compete with the refusal: the editor leaves the
/// changed bytes beside the buffer and replaces the buffer's name with a symlink to
/// them. A check that moved after a successful read could not print "the edited copy
/// was not read" here — its read would refuse the link first, in its own words — so
/// the assertion below is an observation of the order, not of the editor's receipt.
#[test]
fn a_route_that_became_writable_during_the_edit_is_refused_before_reading() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = std::fs::read(h.project_config()).unwrap();
    let guardian = h.fixtures.path().join("guardian-editing");
    std::fs::create_dir(&guardian).unwrap();
    make_private(&guardian);
    let root = guardian.join("scratch-root");
    std::fs::create_dir(&root).unwrap();
    make_private(&root);
    let program = h.fixtures.path().join("writable-route-editor");
    let ran = h.fixtures.path().join("writable-route-editor-ran");
    // Keep the bytes — the operator's change is what must not be read — under a
    // name of their own, point the buffer's name at them, record that the editor
    // ran, then make the way to the copy writable by others, which every identity
    // below still resolves.
    fixture_executable::write_executable(
        &program,
        &format!(
            "#!/bin/sh\nfor last; do :; done\ndir=$(dirname \"$last\")\n\
             cp \"$AGENT_VM_EDIT_BODY\" \"$dir/changed.toml\" || exit 9\n\
             rm -f \"$last\" && ln -s changed.toml \"$last\" || exit 9\n\
             : > \"{}\"\n\
             guardian=$(dirname \"$(dirname \"$(dirname \"$last\")\")\")\nchmod 0777 \"$guardian\"\n",
            ran.display()
        ),
    );
    let body = h.fixtures.path().join("writable-route-body.toml");
    std::fs::write(&body, CHANGED_BODY).unwrap();
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &program)
        .env("AGENT_VM_EDIT_BODY", &body)
        .env("TMPDIR", &root);
    let out = support::run_with_timeout(cmd, Duration::from_secs(60));
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        ran.exists(),
        "the editor ran, so the refusal is the hand-back's and not the hand-off's: {stderr}"
    );
    assert!(
        stderr.contains("is writable by the group or by others (mode 0777)"),
        "the admission rule is what the hand-back re-establishes: {stderr}"
    );
    assert!(
        stderr.contains("the edited copy was not read"),
        "the hand-back's refusal names what it prevented: {stderr}"
    );
    assert!(
        !stderr.contains("is a symbolic link"),
        "the read-back never ran: a check after a successful read would have reached \
         its own refusal of the link instead of this one: {stderr}"
    );
    assert!(
        !stderr.contains("the edited copy is kept in"),
        "a route a peer can repoint is not claimed to reach the bytes: {stderr}"
    );
    let kept = scratch_dirs_under(&root);
    assert_eq!(kept.len(), 1, "the refused run keeps its copy: {kept:?}");
    assert!(
        kept[0].join("changed.toml").exists(),
        "the bytes the editor wrote are still there, unread: {stderr}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        before,
        "the edited copy's bytes reached the config over a route nobody verified: {stderr}"
    );
}

/// The same displacement while the editor runs: the bytes it wrote are not read,
/// and the kept directory is named as a place the run cannot verify rather than
/// reported as reaching them.
#[test]
fn a_displaced_scratch_root_during_the_edit_is_not_read() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = std::fs::read(h.project_config()).unwrap();
    let root = h.fixtures.path().join("edit-root");
    std::fs::create_dir(&root).unwrap();
    let program = h.fixtures.path().join("moving-editor");
    // Write first — a moved name makes `$last` unreachable — then take the root
    // away, so the hand-back check is the one that has to notice.
    fixture_executable::write_executable(
        &program,
        "#!/bin/sh\nfor last; do :; done\ncp \"$AGENT_VM_EDIT_BODY\" \"$last\" || exit 9\nroot=$(dirname \"$(dirname \"$last\")\")\nmv \"$root\" \"$root-moved\"\n",
    );
    let body = h.fixtures.path().join("moving-body.toml");
    std::fs::write(&body, b"image = \"example.com/mine:2\"\n").unwrap();
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &program)
        .env("AGENT_VM_EDIT_BODY", &body)
        .env("TMPDIR", &root);
    let out = run_with_timeout(cmd, Duration::from_secs(60));
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(
            "no longer names the scratch directory this run created, because a parent directory \
             was replaced"
        ),
        "{stderr}"
    );
    let held = stderr
        .lines()
        .find(|line| line.contains("the edited copy is still held"))
        .unwrap_or_else(|| panic!("the held copy is reported: {stderr}"));
    assert!(
        held.contains("/agent-vm-config-"),
        "the path is printed: it is where the operator's bytes were created: {held}"
    );
    assert!(
        held.contains("that name is not verified to reach it"),
        "the printed path is not claimed to reach the directory: {held}"
    );
    assert!(
        !stderr.contains("the edited copy is kept in"),
        "an unverified name is not reported as the kept copy's address: {stderr}"
    );
    assert_eq!(std::fs::read(h.project_config()).unwrap(), before);
}

/// The **leaf** renamed away — not a parent — is a displacement too. The lookup
/// under the held root fails with `ENOENT`, and every failed lookup used to answer
/// "not displaced", so the bytes read through the descriptor were published under a
/// name that no longer denoted them.
#[test]
fn a_scratch_directory_renamed_away_at_the_hand_back_is_refused_and_its_bytes_kept() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = std::fs::read(h.project_config()).unwrap();
    let program = h.fixtures.path().join("renaming-leaf-editor");
    // Write first, then rename the copy's own directory away: the held descriptor
    // still reads the bytes, and the name the editor was given denotes nothing.
    fixture_executable::write_executable(
        &program,
        "#!/bin/sh\nfor last; do :; done\ncp \"$AGENT_VM_EDIT_BODY\" \"$last\" || exit 9\ndir=$(dirname \"$last\")\nmv \"$dir\" \"$dir-moved\"\n",
    );
    let body = h.fixtures.path().join("leaf-body.toml");
    std::fs::write(&body, b"image = \"example.com/mine:3\"\n").unwrap();
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &program)
        .env("AGENT_VM_EDIT_BODY", &body);
    let out = run_with_timeout(cmd, Duration::from_secs(60));
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("because its name was removed from the temporary directory"),
        "a missing name is a displacement, not a verified identity: {stderr}"
    );
    assert!(
        !stderr.contains("the edited copy is kept in"),
        "a name that denotes nothing is not reported as the copy: {stderr}"
    );
    assert!(
        stderr.contains("that name is not verified to reach it"),
        "the held copy's name is reported as unverified, not as reaching it: {stderr}"
    );
    assert_eq!(std::fs::read(h.project_config()).unwrap(), before);
    // The renamed directory still holds the operator's bytes: nothing deleted it,
    // and nothing published them.
    let moved: Vec<PathBuf> = std::fs::read_dir(&h.tmp_root)
        .unwrap()
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.to_string_lossy().ends_with("-moved"))
        .collect();
    assert_eq!(moved.len(), 1, "{moved:?}");
    assert_eq!(
        std::fs::read(moved[0].join("config.toml")).unwrap(),
        b"image = \"example.com/mine:3\"\n"
    );
}

/// An ancestor **above** the admitted root replaced by a symlink to the moved
/// original: the leaf, its parent and the file identities all still match, and the
/// path the editor would be handed resolves through a name a peer controls. Only a
/// walk of the route itself, without following links, sees it.
#[test]
fn a_symlinked_ancestor_above_the_admitted_root_is_refused_before_the_editor() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let before = std::fs::read(h.project_config()).unwrap();
    let outer = h.fixtures.path().join("outer");
    let root = outer.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let fixture = Fixture::new(&h, "symlinked-ancestor").body(SEED_LITERAL.as_bytes());
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &fixture.program)
        .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
        .env("AGENT_VM_EDIT_BODY", &fixture.body)
        .env("TMPDIR", &root);
    gate.attach(&mut cmd);
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut gate = gate;
    let checkpoint = gate.wait_for("scratch-created", Duration::from_secs(30));
    let moved = outer.with_extension("moved");
    std::fs::rename(&outer, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &outer).unwrap();
    release(checkpoint);
    // A mutant that does not walk the route runs on to later stages: releasing them
    // lets this row report the editor it spawned instead of a gate nobody answered.
    gate.release_rest();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("is no longer reachable without following a symbolic link"),
        "{stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may be handed a route that resolves through a symlink"
    );
    assert_eq!(std::fs::read(h.project_config()).unwrap(), before);
}

/// The success path's cleanup deletes through the descriptors this run holds, not
/// through the pathname: a replacement directory at the scratch's name is not this
/// run's to delete, so it survives and the run reports the copy as held at a name it
/// does not claim reaches the bytes.
#[test]
fn a_replacement_at_the_scratch_name_survives_the_cleanup_of_a_successful_run() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let changed = b"image = \"example.com/mine:4\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    let fixture = Fixture::new(&h, "replaced-before-cleanup").body(changed);
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &fixture.program)
        .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
        .env("AGENT_VM_EDIT_BODY", &fixture.body);
    gate.attach(&mut cmd);
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut gate = gate;
    // The success path is decided after the advisory check, so this is the last
    // boundary before the cleanup runs.
    let checkpoint = gate.wait_for("saved-advisory-checked", Duration::from_secs(30));
    let scratch = scratch_dirs(&h);
    assert_eq!(scratch.len(), 1, "{scratch:?}");
    let moved = h.fixtures.path().join("scratch-moved-away");
    std::fs::rename(&scratch[0], &moved).unwrap();
    std::fs::create_dir(&scratch[0]).unwrap();
    std::fs::write(scratch[0].join("peer-owns-this"), b"not ours").unwrap();
    release(checkpoint);
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        scratch[0].join("peer-owns-this").exists(),
        "cleanup deleted a directory this run did not create: {stderr}"
    );
    // This run's own bytes are still held, under the name the editor saw: a cleanup
    // that went ahead would have removed them while reporting the copy as held.
    let held = std::fs::read(moved.join("config.toml"))
        .expect("the held copy's bytes survive a cleanup that kept it");
    assert_eq!(held, changed, "{stderr}");
    assert!(
        stderr.contains("was replaced by another name after the scratch directory was created"),
        "{stderr}"
    );
    assert!(
        stderr.contains("that name is not verified to reach it"),
        "the held copy's name is reported as unverified, not as reaching it: {stderr}"
    );
    assert!(
        !stderr.contains("the edited copy is kept in"),
        "a replacement is not reported as the copy this run created: {stderr}"
    );
}

#[test]
fn a_missing_home_unsafe_route_wrong_type_or_non_utf8_config_spawns_no_editor() {
    // No `$HOME` at all: `ConfigPaths::discover` answers Ok with no project, so
    // `edit` has its own branch.
    let h = Harness::new();
    let fixture = Fixture::new(&h, "nohome");
    let mut cmd = Command::new(agent_vm_bin());
    cmd.env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("EDITOR", &fixture.program)
        .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
        .env("AGENT_VM_STATE_DIR", &h.state_dir)
        .current_dir(&h.project_root)
        .args(["config", "edit"]);
    let out = run_with_timeout(cmd, Duration::from_secs(30));
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("$HOME is unset"),
        "{}",
        stderr_of(&out)
    );
    assert!(!fixture.receipt("argv").exists(), "no editor was spawned");

    for (name, setup) in [("wrong-type", 0_u8), ("non-utf8", 1), ("read-only", 2)] {
        let h = Harness::new();
        std::fs::create_dir_all(h.store_dir()).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(h.store_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
        match setup {
            0 => std::fs::create_dir(h.project_config()).unwrap(),
            1 => std::fs::write(h.project_config(), b"\xff\xfe[[sources]]\n").unwrap(),
            _ => {
                std::fs::write(h.project_config(), SEED_LITERAL.as_bytes()).unwrap();
                std::fs::set_permissions(
                    h.project_config(),
                    std::fs::Permissions::from_mode(0o400),
                )
                .unwrap();
            }
        }
        let fixture = Fixture::new(&h, name);
        let out = fixture.edit(&h, &[]);
        assert_eq!(out.status.code(), Some(1), "{name}: {}", stderr_of(&out));
        assert!(
            !fixture.receipt("argv").exists(),
            "{name}: no editor was spawned: {}",
            stderr_of(&out)
        );
    }
}

#[test]
fn an_unsafe_store_route_spawns_no_editor() {
    let h = Harness::new();
    std::fs::create_dir_all(h.store_dir().parent().unwrap()).unwrap();
    let elsewhere = h.fixtures.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, h.store_dir()).unwrap();
    let fixture = Fixture::new(&h, "unsafe-route");
    let out = fixture.edit(&h, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(!fixture.receipt("argv").exists());
    assert!(!elsewhere.join("config.toml").exists());
}

#[test]
fn an_ordinary_writer_error_is_reported_apart_from_a_stale_refusal() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let store = h.store_dir();
    let changed = b"image = \"example.com/x:1\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    let fixture = Fixture::new(&h, "writer-error").body(changed);
    // The fixture makes the store directory unwritable: the publication then
    // fails inside the writer, which is an `Err`, not a `Refused` base.
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &fixture.program)
        .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
        .env("AGENT_VM_EDIT_BODY", &fixture.body)
        .env("AGENT_VM_EDIT_ACTION", "readonly-store")
        .env("AGENT_VM_STORE_PATH", &store);
    let program = h.fixtures.path().join("chmod-store");
    fixture_executable::write_executable(
        &program,
        "#!/bin/sh\nfor last; do :; done\nchmod 0500 \"$AGENT_VM_STORE_PATH\"\ncp \"$AGENT_VM_EDIT_BODY\" \"$last\"\n",
    );
    cmd.env("EDITOR", &program);
    let out = run_with_timeout(cmd, Duration::from_secs(60));
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(stderr.contains("the config was not replaced"), "{stderr}");
    assert!(
        !stderr.contains("changed after it was read"),
        "an ordinary error is not reported as a stale base: {stderr}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        SEED_LITERAL.as_bytes()
    );
}

/// The parent side of `AGENT_VM_TEST_CONFIG_GATE` (`src/config_gate.rs`), the
/// debug-only seam that pauses the real binary at one named boundary.
struct ConfigGate {
    path: PathBuf,
    received: std::sync::mpsc::Receiver<std::os::unix::net::UnixStream>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    acceptor: Option<std::thread::JoinHandle<()>>,
}

impl ConfigGate {
    fn new(dir: &Path) -> Self {
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(format!("cg-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (sender, received) = std::sync::mpsc::channel();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&stop);
        let acceptor = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        if sender.send(stream).is_err() {
                            return;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => return,
                }
            }
        });
        Self {
            path,
            received,
            stop,
            acceptor: Some(acceptor),
        }
    }

    fn attach(&self, command: &mut Command) {
        command.env("AGENT_VM_TEST_CONFIG_GATE", &self.path);
    }

    /// The next paused stage if one arrives within `within`.
    fn try_next(&mut self, within: Duration) -> Option<(String, std::os::unix::net::UnixStream)> {
        use std::io::BufRead as _;
        let stream = self.received.recv_timeout(within).ok()?;
        let mut line = String::new();
        std::io::BufReader::new(&stream)
            .read_line(&mut line)
            .expect("read a config-gate stage");
        Some((line.trim().to_owned(), stream))
    }

    /// The next paused stage, with the stream a reply must be written to.
    fn expect(&mut self, within: Duration) -> (String, std::os::unix::net::UnixStream) {
        use std::io::BufRead as _;
        let stream = self
            .received
            .recv_timeout(within)
            .unwrap_or_else(|_| panic!("no config-gate checkpoint arrived within {within:?}"));
        let mut line = String::new();
        std::io::BufReader::new(&stream)
            .read_line(&mut line)
            .expect("read a config-gate stage");
        (line.trim().to_owned(), stream)
    }
}

impl ConfigGate {
    /// Continue through the earlier stages and stop at `wanted`.
    fn wait_for(&mut self, wanted: &str, within: Duration) -> std::os::unix::net::UnixStream {
        loop {
            let (stage, stream) = self.expect(within);
            if stage == wanted {
                return stream;
            }
            release(stream);
        }
    }
}

impl ConfigGate {
    /// Release every later checkpoint until the child stops asking, so a row that
    /// expects a refusal still observes its real outcome when a mutant proceeds:
    /// a checkpoint nobody releases would otherwise be reported as a timeout.
    fn release_rest(self) {
        std::thread::spawn(move || {
            while let Ok(stream) = self.received.recv_timeout(Duration::from_secs(1)) {
                release(stream);
            }
        });
    }
}

impl Drop for ConfigGate {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        self.stop.store(true, Ordering::SeqCst);
        if let Some(acceptor) = self.acceptor.take() {
            let _ = acceptor.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn release(mut stream: std::os::unix::net::UnixStream) {
    use std::io::Write as _;
    writeln!(stream, "continue").unwrap();
    stream.flush().unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

#[test]
fn a_peer_replacement_after_the_advisory_check_is_a_conflict_not_a_load_failure() {
    // Once with a pending pinned source, once with malformed bytes: neither may
    // be attributed to the bytes this run published, and neither may start a
    // review.
    for (label, peer) in [
        (
            "pending",
            b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n".to_vec(),
        ),
        ("malformed", b"[[sources]\nname = \"repo\"\n".to_vec()),
    ] {
        let h = Harness::new();
        write(
            &h.project_root.join("conf/agent-vm.toml"),
            b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n",
        );
        h.write_project(
            b"image = \"example.com/mine:1\"\n[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
        );
        let changed = b"image = \"example.com/mine:2\"\n[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n";
        let fixture = Fixture::new(&h, label).body(changed);
        let gate = ConfigGate::new(h.fixtures.path());
        let mut cmd = h.base_command();
        cmd.args(["config", "edit"])
            .env("EDITOR", &fixture.program)
            .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
            .env("AGENT_VM_EDIT_BODY", &fixture.body);
        gate.attach(&mut cmd);
        let child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut gate = gate;
        let checkpoint = gate.wait_for("saved-advisory-checked", Duration::from_secs(30));
        std::fs::write(h.project_config(), &peer).unwrap();
        release(checkpoint);
        let out = child.wait_with_output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{label}: {stderr}");
        assert!(
            stderr.contains("the config changed after it was saved"),
            "{label}: {stderr}"
        );
        assert!(
            !stderr.contains("does not load") && !stderr.contains("invalid TOML"),
            "{label}: a peer's failure is never this run's: {stderr}"
        );
        assert!(
            !h.store_dir().join("pins.json").exists(),
            "{label}: no review ran, so no manifest exists"
        );
    }
}

/// A verified read that cannot establish the revision's identity is a conflict, not
/// a verdict on the file's content: a symlink in place of the saved file says
/// nothing about whether "your config loads". The bytes were never decoded.
#[test]
fn a_replacement_that_cannot_be_verified_is_a_conflict_not_a_load_failure() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let changed = b"image = \"example.com/mine:2\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    let fixture = Fixture::new(&h, "symlink-after-save").body(changed);
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &fixture.program)
        .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
        .env("AGENT_VM_EDIT_BODY", &fixture.body);
    gate.attach(&mut cmd);
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut gate = gate;
    let checkpoint = gate.wait_for("saved-advisory-checked", Duration::from_secs(30));
    // The saved file is replaced by a symlink to a copy of its own bytes: the
    // no-follow open is what refuses, so the run cannot establish the revision it
    // published.
    let elsewhere = h.fixtures.path().join("saved-copy.toml");
    std::fs::write(&elsewhere, changed).unwrap();
    std::fs::remove_file(h.project_config()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, h.project_config()).unwrap();
    release(checkpoint);
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the config changed after it was saved"),
        "an unverifiable read is a conflict: {stderr}"
    );
    assert!(
        !stderr.contains("does not load") && !stderr.contains("symbolic link"),
        "the saved file's content was never decoded, so nothing may be said about it: {stderr}"
    );
}

#[test]
fn an_intervening_removal_marker_refuses_before_any_editor() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.project_root.join("conf/agent-vm.toml"), source);
    h.write_project(b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n");
    let mut pins = source_pins::Pins::new(&h.home_root, &h.project_root);
    pins.approve_bytes(&h.project_root.join("conf/agent-vm.toml"), source)
        .write();
    let config_before = std::fs::read(h.project_config()).unwrap();

    let gate = ConfigGate::new(h.fixtures.path());
    let mut rm = h.base_command();
    gate.attach(&mut rm);
    rm.args(["config", "rm"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut rm = rm.spawn().unwrap();
    let mut gate = gate;
    let (stage, checkpoint) = gate.expect(Duration::from_secs(30));
    assert_eq!(stage, "marked");
    // The marker is live and the removal is paused here.
    let fixture = Fixture::new(&h, "removal");
    let out = fixture.edit(&h, &[]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("an interrupted `agent-vm config rm` staged its source pin removal"),
        "{stderr}"
    );
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may be spawned across a live marker"
    );
    // The store and the config are intact while the removal is paused.
    assert_eq!(std::fs::read(h.project_config()).unwrap(), config_before);
    assert!(h.store_dir().join("pins.json").exists());
    release(checkpoint);
    // `rm` has two more state changes to reach; answering them is what makes
    // this row about the marker rather than about a wedged child.
    loop {
        if rm.try_wait().unwrap().is_some() {
            break;
        }
        if let Some((_, stream)) = gate.try_next(Duration::from_millis(200)) {
            release(stream);
        }
    }
}

/// #863 B11: `config edit` checks the removal marker before it resolves an editor, so a
/// live marker is what a run with no usable editor reports.
///
/// `write_project` creates the config's parent, which is also the store directory, so the
/// `pins.lock` write below needs no `create_dir_all` (#863 F-19).
#[test]
fn a_live_marker_is_reported_before_a_missing_editor() {
    let h = Harness::new();
    h.write_project(b"image = \"example.com/team/tools:1\"\n");
    let pins_lock = h.store_dir().join("pins.lock");
    std::fs::write(
        &pins_lock,
        source_pins::marker_header(source_pins::STORE_ID, 2),
    )
    .unwrap();
    std::fs::set_permissions(
        &pins_lock,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    // No $VISUAL, no $EDITOR, stdin is not a terminal: the editor cannot resolve.
    let out = h.run(&["config", "edit"]);
    let stderr = stderr_of(&out);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("an interrupted `agent-vm config rm` staged its source pin removal"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("neither $VISUAL nor $EDITOR is set"),
        "{stderr}"
    );
}

/// #863 B11: with no marker, the editor is resolved before the store is read, so a
/// missing editor is reported even over a config the snapshot would refuse.
#[test]
fn a_missing_editor_is_reported_before_an_unreadable_config() {
    let h = Harness::new();
    h.write_project(b"image = \"example.com/team/tools:1\"\n");
    std::fs::set_permissions(
        h.project_config(),
        std::os::unix::fs::PermissionsExt::from_mode(0o620),
    )
    .unwrap();
    let out = h.run(&["config", "edit"]);
    let stderr = stderr_of(&out);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("neither $VISUAL nor $EDITOR is set and there is no terminal for vi"),
        "{stderr}"
    );
    assert!(!stderr.contains("group- or other-writable"), "{stderr}");
}

/// The early advisory reads the store back before anything is validated. A
/// replacement it cannot verify — a symlink in place of the saved file — is a
/// conflict like the verified read's is, not a load verdict and not a generic
/// error: the bytes were never decoded.
#[test]
fn a_replacement_the_advisory_cannot_verify_is_a_conflict() {
    let h = Harness::new();
    h.write_project(SEED_LITERAL.as_bytes());
    let changed = b"image = \"example.com/advisory:9\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    let fixture = Fixture::new(&h, "advisory-symlink").body(changed);
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &fixture.program)
        .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
        .env("AGENT_VM_EDIT_BODY", &fixture.body);
    gate.attach(&mut cmd);
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut gate = gate;
    // The revision is published and the store has not been read back: this is the
    // window the advisory classifies.
    let checkpoint = gate.wait_for("edit-published", Duration::from_secs(30));
    let elsewhere = h.fixtures.path().join("advisory-copy.toml");
    std::fs::write(&elsewhere, changed).unwrap();
    std::fs::remove_file(h.project_config()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, h.project_config()).unwrap();
    release(checkpoint);
    gate.release_rest();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("could not be read back as the revision this run published"),
        "a store the advisory cannot read back is a conflict: {stderr}"
    );
    assert!(
        !stderr.contains("does not load") && !stderr.contains("invalid TOML"),
        "the replacement was never decoded, so nothing may be said about its content: {stderr}"
    );
}

/// The advisory checks the removal marker **before** it compares revisions. A
/// `config rm` that has already unlinked the config leaves no revision to compare,
/// and the fact that outranks that comparison is the live marker: the Part A
/// removal report, not a conflict sentence about bytes that are already gone.
#[test]
fn a_live_marker_with_the_config_already_unlinked_is_the_removal_report() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.project_root.join("conf/agent-vm.toml"), source);
    h.write_project(SEED_LITERAL.as_bytes());
    source_pins::Pins::new(&h.home_root, &h.project_root)
        .approve_bytes(&h.project_root.join("conf/agent-vm.toml"), source)
        .write();
    let changed = b"image = \"example.com/advisory:10\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    let fixture = Fixture::new(&h, "advisory-removal").body(changed);
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &fixture.program)
        .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
        .env("AGENT_VM_EDIT_BODY", &fixture.body);
    gate.attach(&mut cmd);
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut gate = gate;
    let checkpoint = gate.wait_for("edit-published", Duration::from_secs(30));
    // A removal starts and is paused with its marker live and the config gone.
    let mut removal_gate = ConfigGate::new(h.fixtures.path());
    let mut rm = h.base_command();
    removal_gate.attach(&mut rm);
    rm.args(["config", "rm"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let removal = rm.spawn().unwrap();
    let unlinked = removal_gate.wait_for("config-unlinked", Duration::from_secs(30));
    assert!(
        !h.project_config().exists(),
        "the removal has unlinked the config this run published"
    );
    release(checkpoint);
    gate.release_rest();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("an interrupted `agent-vm config rm` staged its source pin removal"),
        "a live marker is the Part A removal report: {stderr}"
    );
    assert!(
        !stderr.contains("the config changed after"),
        "there is no revision to compare, so no conflict may be claimed: {stderr}"
    );
    // The removal has more state changes to reach; answer them so this row ends
    // with a finished child rather than a wedged one.
    release(unlinked);
    removal_gate.release_rest();
    let _ = removal.wait_with_output();
}

#[test]
fn the_editor_runs_with_no_exclusive_lock_held_on_either_inode() {
    let h = Harness::new();
    // Seed both lock files so "absent" cannot be mistaken for "free": a first
    // successful edit creates `config.lock`, and the oracle writes `pins.lock`.
    let first = Fixture::new(&h, "lock-seed").body(SEED_LITERAL.as_bytes());
    assert_eq!(first.edit(&h, &[]).status.code(), Some(0));
    let pins = source_pins::Pins::new(&h.home_root, &h.project_root);
    pins.write();
    let config_lock = h.store_dir().join("config.lock");
    let pins_lock = h.store_dir().join("pins.lock");
    assert!(config_lock.exists() && pins_lock.exists());

    let release_path = h.fixtures.path().join("release");
    let fixture = Fixture::new(&h, "lock-probe");
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &fixture.program)
        .env("AGENT_VM_FIXTURE_OUT", &fixture.out)
        .env("AGENT_VM_WAIT_FOR", &release_path);
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = fixture.receipt("started");
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while !started.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the editor never started: {}",
            stderr_of(&child.wait_with_output().unwrap())
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    for lock in [&config_lock, &pins_lock] {
        let file = std::fs::OpenOptions::new().read(true).open(lock).unwrap();
        use std::os::fd::AsRawFd as _;
        // SAFETY: `flock` only takes a descriptor this test owns.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(
            rc,
            0,
            "{}: config edit holds an exclusive lock across the editor",
            lock.display()
        );
        // SAFETY: as above; releasing a lock this test took.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    }
    std::fs::write(&release_path, b"go").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A `config rm` marker staged **after** the editor started, on a config that
/// declares no pinned source: nothing in the run reads pins, so only the advisory
/// re-check after the save can notice, and the message must state both what this
/// run wrote and the Part A sentence.
///
/// The edited bytes are the file's own, so this is the no-op branch: the sentence
/// says `unchanged` — this run wrote nothing — and not `saved`, which a run that
/// never called the writer cannot claim.
#[test]
fn a_marker_staged_during_the_run_is_reported_with_what_this_run_wrote() {
    let h = Harness::new();
    // A pin store exists, so `config rm` has a marker to stage; the config this
    // run edits declares only the implicit home source.
    let approved = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.project_root.join("conf/agent-vm.toml"), approved);
    h.write_project(SEED_LITERAL.as_bytes());
    let mut pins = source_pins::Pins::new(&h.home_root, &h.project_root);
    pins.approve_bytes(&h.project_root.join("conf/agent-vm.toml"), approved)
        .write();
    let gate = ConfigGate::new(h.fixtures.path());
    let body = h.fixtures.path().join("marker-body.toml");
    std::fs::write(&body, SEED_LITERAL.as_bytes()).unwrap();
    let program = h.fixtures.path().join("editor-marker");
    fixture_executable::write_executable(
        &program,
        "#!/bin/sh\nenv AGENT_VM_TEST_CONFIG_GATE=\"$AGENT_VM_MARKER_GATE\" \"$AGENT_VM_BIN\" \
         config rm >/dev/null 2>&1 &\ni=0\nwhile [ \"$i\" -lt 1000 ]; do\n  grep -q \
         'state=rotating' \"$AGENT_VM_STORE/pins.lock\" 2>/dev/null && break\n  i=$((i+1))\n  \
         sleep 0.02\ndone\nfor last; do :; done\ncp \"$AGENT_VM_EDIT_BODY\" \"$last\"\nexit 0\n",
    );
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &program)
        .env("AGENT_VM_EDIT_BODY", &body)
        .env("AGENT_VM_BIN", agent_vm_bin())
        .env("AGENT_VM_STORE", h.store_dir())
        .env("AGENT_VM_MARKER_GATE", &gate.path);
    let out = run_with_timeout(cmd, Duration::from_secs(60));
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("config: unchanged "),
        "the message says what this run wrote, and a no-op wrote nothing: {stderr}"
    );
    assert!(
        !stderr.contains("config: saved "),
        "a run that never called the writer cannot claim a save: {stderr}"
    );
    assert!(
        stderr.contains("an interrupted `agent-vm config rm` staged its source pin removal"),
        "the Part A sentence is present: {stderr}"
    );
    assert!(
        !stderr.contains("nothing was written"),
        "the file is live, so `nothing was written` would be false: {stderr}"
    );
    // The file this run read is what is on disk: a no-op replaced nothing.
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        SEED_LITERAL.as_bytes()
    );
    // The paused removal is still waiting; let it finish so this row ends with a
    // clean store rather than an abandoned child.
    let mut gate = gate;
    let (stage, stream) = gate.expect(Duration::from_secs(30));
    assert_eq!(stage, "marked");
    release(stream);
    let start = std::time::Instant::now();
    while h.project_config().exists() {
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the paused removal never finished"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// `edit` takes no arguments: anything else is clap's usage error, before any
/// store, scratch directory or editor.
#[test]
fn a_config_edit_usage_error_exits_two_and_touches_nothing() {
    let h = Harness::new();
    let fixture = Fixture::new(&h, "usage");
    let mut cmd = h.base_command();
    cmd.args(["config", "edit", "--not-a-flag"]);
    cmd.env("EDITOR", &fixture.program);
    cmd.env("AGENT_VM_FIXTURE_OUT", &fixture.out);
    let out = run_with_timeout(cmd, Duration::from_secs(60));
    assert_eq!(out.status.code(), Some(2), "{}", stderr_of(&out));
    assert!(
        !fixture.receipt("argv").exists(),
        "no editor may run for a usage error"
    );
    assert!(
        scratch_dirs(&h).is_empty(),
        "and no scratch directory is created"
    );
    assert!(!h.project_config().exists());
}

// ---- #804: runtime hook opt-in and exact-byte approval on the CLI ----

#[test]
fn runtime_hook_cli_diff_approve_and_explicit_absent_errors() {
    let h = Harness::new();
    let hook = h.project_root.join(".agent-vm.runtime.sh");
    let body = b"export HOOK_V=cli\n";
    write(&hook, body);
    let digest = source_pins::sha256_hex(body);

    // Naming the alias without opt-in has its own explicit error.
    h.write_project(b"sources = []\n");
    let out = h.run(&["config", "diff", ":runtime-hook"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("does not set runtime_hook = true"),
        "{}",
        stderr_of(&out)
    );

    let approve_off = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":runtime-hook=sha256:{}", "0".repeat(64)),
    ]);
    assert_eq!(
        approve_off.status.code(),
        Some(1),
        "{}",
        stderr_of(&approve_off)
    );
    assert!(
        stderr_of(&approve_off).contains("does not set runtime_hook = true"),
        "{}",
        stderr_of(&approve_off)
    );

    // Opt in: diff shows the exact hook text and its declared alias.
    h.write_project(b"runtime_hook = true\nsources = []\n");
    let out = h.run(&["config", "diff", ":runtime-hook"]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("==> declared: project runtime hook :runtime-hook, scope checkout\n"),
        "{stdout}"
    );
    assert!(stdout.contains("+export HOOK_V=cli\n"), "{stdout}");
    assert!(
        stderr_of(&out).contains(":runtime-hook"),
        "{}",
        stderr_of(&out)
    );

    // A wrong digest refuses with the generic pinned-file mismatch wording.
    let wrong = "0".repeat(64);
    let out = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":runtime-hook=sha256:{wrong}"),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains(":runtime-hook") && stderr_of(&out).contains("on disk, not"),
        "{}",
        stderr_of(&out)
    );
    assert!(source_pins::manifest_bytes(&h.store_dir()).is_none());

    // Exact approval records a v3 runtime_hook record and a reviewed snapshot.
    let out = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":runtime-hook=sha256:{digest}"),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("==> approved :runtime-hook"),
        "{}",
        stderr_of(&out)
    );
    let manifest =
        String::from_utf8(source_pins::manifest_bytes(&h.store_dir()).expect("manifest")).unwrap();
    assert!(manifest.starts_with(r#"{"v":3,"#), "{manifest}");
    assert!(
        manifest.contains(r#""purpose":"runtime_hook""#),
        "{manifest}"
    );
    assert!(manifest.contains(&digest), "{manifest}");
    assert!(
        source_pins::entries(&h.store_dir())
            .iter()
            .any(|entry| entry.starts_with("pin-")),
        "a runtime hook approval stores a reviewed snapshot: {:?}",
        source_pins::entries(&h.store_dir())
    );
    let clean = h.run(&["config", "diff", ":runtime-hook"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr_of(&clean));
    assert!(clean.stdout.is_empty(), "{}", stdout_of(&clean));

    // Enabled but absent: unqualified diff succeeds, naming it errors clearly.
    let absent = Harness::new();
    absent.write_project(b"runtime_hook = true\nsources = []\n");
    let all = absent.run(&["config", "diff"]);
    assert_eq!(all.status.code(), Some(0), "{}", stderr_of(&all));
    let out = absent.run(&["config", "diff", ":runtime-hook"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr_of(&out));
    assert!(
        stderr_of(&out).contains("runtime_hook = true") && stderr_of(&out).contains("is absent"),
        "{}",
        stderr_of(&out)
    );
    let approve_absent = absent.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":runtime-hook=sha256:{}", "0".repeat(64)),
    ]);
    assert_ne!(approve_absent.status.code(), Some(0));
    assert!(
        stderr_of(&approve_absent).contains("is absent"),
        "{}",
        stderr_of(&approve_absent)
    );
}

#[test]
fn runtime_hook_expect_requires_the_present_hook_and_every_source() {
    let h = Harness::new();
    let source = h.project_root.join("repo.toml");
    write(&source, b"# repo\n");
    let hook = h.project_root.join(".agent-vm.runtime.sh");
    let hook_body = b"export HOOK_V=batch\n";
    write(&hook, hook_body);
    h.write_project(
        b"runtime_hook = true\n\
          [[sources]]\nname = \"repo\"\npath = \"./repo.toml\"\n",
    );
    let repo_digest = source_pins::sha256_hex(b"# repo\n");
    let hook_digest = source_pins::sha256_hex(hook_body);

    let partial = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!("repo=sha256:{repo_digest}"),
    ]);
    assert_eq!(partial.status.code(), Some(1), "{}", stderr_of(&partial));
    assert!(
        stderr_of(&partial).contains(":runtime-hook")
            && stderr_of(&partial).contains("not named by --expect"),
        "{}",
        stderr_of(&partial)
    );
    assert!(source_pins::manifest_bytes(&h.store_dir()).is_none());

    let complete = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!("repo=sha256:{repo_digest}"),
        "--expect",
        &format!(":runtime-hook=sha256:{hook_digest}"),
    ]);
    assert_eq!(complete.status.code(), Some(0), "{}", stderr_of(&complete));
    let clean = h.run(&["config", "diff"]);
    assert_eq!(clean.status.code(), Some(0), "{}", stderr_of(&clean));
}

#[test]
fn runtime_hook_config_approve_activates_an_already_approved_inactive_hook() {
    let h = Harness::new();
    let hook = h.project_root.join(".agent-vm.runtime.sh");
    h.write_project(b"runtime_hook = true\nsources = []\n");
    let one = b"export HOOK_V=one\n";
    let two = b"export HOOK_V=two\n";
    let one_digest = source_pins::sha256_hex(one);
    let two_digest = source_pins::sha256_hex(two);

    write(&hook, one);
    let out = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":runtime-hook=sha256:{one_digest}"),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));

    write(&hook, two);
    let out = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":runtime-hook=sha256:{two_digest}"),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));

    // Rewinding to the old approved digest leaves it approved but inactive;
    // approving it again activates it on the source rule.
    write(&hook, one);
    let out = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!(":runtime-hook=sha256:{one_digest}"),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr_of(&out));
    let manifest =
        String::from_utf8(source_pins::manifest_bytes(&h.store_dir()).expect("manifest")).unwrap();
    assert!(manifest.contains(&one_digest), "{manifest}");
    assert!(manifest.contains(&two_digest), "{manifest}");
    assert!(
        manifest.contains(&format!(r#""active":"{one_digest}""#)),
        "the rewound hook digest is active again: {manifest}"
    );
}
