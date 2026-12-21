//! Boot-free integration and PTY harness for host-managed GitHub repository
//! allow-list authority and pure-Rust git metadata scanning (#801).

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

mod support;

#[path = "support/fake_msb.rs"]
mod fake_msb;

#[path = "support/image_archive.rs"]
mod image_archive;

#[path = "support/pty.rs"]
mod pty;

use pty::{Geometry, Pty, PtyOutput, PtyStdio};
use support::run_with_timeout;
use support::screen::BoundedScreen;

const CONFIG_MARKER: &str = "[debug] sandbox config JSON: ";
const BOOT_BANNER: &str = "==> Boot image: ";
const INTERACTION: Duration = Duration::from_secs(30);

struct Harness {
    _home: tempfile::TempDir,
    _state: tempfile::TempDir,
    _project: tempfile::TempDir,
    _runtime: tempfile::TempDir,
    home_root: PathBuf,
    state_root: PathBuf,
    project_root: PathBuf,
    fake_msb: fake_msb::FakeMsb,
    image: String,
}

impl Harness {
    fn new() -> Self {
        let home = support::project_tempdir();
        let state = tempfile::Builder::new()
            .prefix("av-ghrepos-state-")
            .tempdir_in("/tmp")
            .unwrap();
        let project = support::project_tempdir();
        let runtime = tempfile::tempdir().unwrap();
        let home_root = home.path().canonicalize().unwrap();
        let state_root = state.path().canonicalize().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        let fake_msb = fake_msb::install_pair(runtime.path(), fake_msb::Mode::LaunchSeam);
        let h = Self {
            _home: home,
            _state: state,
            _project: project,
            _runtime: runtime,
            home_root,
            state_root,
            project_root,
            fake_msb,
            image: "fixture:boot".to_owned(),
        };
        h.import_fixture_image();
        h
    }

    fn import_fixture_image(&self) {
        let archive = self.home_root.join("fixture-boot.tar");
        image_archive::write(&archive, &image_archive::ArchiveSpec::default());
        let seed_home = tempfile::Builder::new()
            .prefix("av-seed-home-")
            .tempdir()
            .unwrap();
        let mut import = Command::new(env!("CARGO_BIN_EXE_agent-vm"));
        import
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", seed_home.path())
            .env("AGENT_VM_STATE_DIR", &self.state_root)
            .env("MSB_PATH", &self.fake_msb.path)
            .current_dir(&self.project_root)
            .args([
                "image",
                "import",
                "--input",
                archive.to_str().unwrap(),
                "--tag",
                &self.image,
            ]);
        let out = run_with_timeout(import, Duration::from_secs(60));
        assert!(
            out.status.success(),
            "fixture import failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn base_command(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &self.home_root)
            .env("AGENT_VM_STATE_DIR", &self.state_root)
            .env("MSB_PATH", &self.fake_msb.path)
            .env("AGENT_VM_DEBUG_CONFIG", "1")
            .env("GIT_CEILING_DIRECTORIES", env!("CARGO_TARGET_TMPDIR"))
            .current_dir(&self.project_root);
        cmd
    }

    fn base_cmd(&self) -> Command {
        self.base_command(env!("CARGO_BIN_EXE_agent-vm"))
    }

    fn launch(&self, extra_args: &[&str]) -> Output {
        let mut cmd = self.base_cmd();
        cmd.arg("--image").arg(&self.image);
        cmd.args(extra_args);
        cmd.arg("shell");
        run_with_timeout(cmd, Duration::from_secs(60))
    }

    fn config_repos(&self, args: &[&str]) -> Output {
        let mut cmd = self.base_cmd();
        cmd.args(["config", "repos"]);
        cmd.args(args);
        run_with_timeout(cmd, Duration::from_secs(60))
    }

    fn store_dir(&self) -> PathBuf {
        support::project_config_path(&self.home_root, &self.project_root)
            .parent()
            .unwrap()
            .to_path_buf()
    }

    fn github_repos_json(&self) -> PathBuf {
        self.store_dir().join("github-repos.json")
    }

    fn github_repos_lock(&self) -> PathBuf {
        self.store_dir().join("github-repos.lock")
    }

    fn msb_invocations(&self) -> String {
        std::fs::read_to_string(&self.fake_msb.invocations).unwrap_or_default()
    }
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write_git_remote(dir: &Path, url: &str) {
    let git = dir.join(".git");
    std::fs::create_dir_all(&git).unwrap();
    std::fs::write(
        git.join("config"),
        format!("[remote \"origin\"]\n\turl = {url}\n"),
    )
    .unwrap();
}

fn write_git_remotes(dir: &Path, remotes: &[(&str, &str)]) {
    let git = dir.join(".git");
    std::fs::create_dir_all(&git).unwrap();
    let mut config = String::new();
    for (name, slug) in remotes {
        config.push_str(&format!(
            "[remote \"{name}\"]\n\turl = https://github.com/{slug}.git\n"
        ));
    }
    std::fs::write(git.join("config"), config).unwrap();
}

fn repo_scope_line(stderr: &str) -> &str {
    stderr
        .lines()
        .find(|line| line.starts_with("==> GitHub repo scope"))
        .unwrap_or_else(|| panic!("missing GitHub repo scope notice: {stderr}"))
}

#[test]
fn untrusted_clone_refuses_non_interactively_before_side_effects() {
    let h = Harness::new();
    std::fs::write(
        h.project_root.join(".gitmodules"),
        "[submodule \"infra\"]\n\tpath = infra\n\turl = https://github.com/org/private-infra.git\n",
    )
    .unwrap();

    let msb_before = h.msb_invocations();
    let out = h.launch(&[]);
    assert!(!out.status.success());
    let stderr = stderr_of(&out);
    assert!(stderr.contains("org/private-infra"), "{stderr}");
    assert!(
        stderr.contains("agent-vm config repos approve --expect org/private-infra"),
        "{stderr}"
    );
    assert!(
        stderr.contains("agent-vm config repos decline --expect org/private-infra"),
        "{stderr}"
    );
    assert!(stderr.contains("--no-git"), "{stderr}");
    assert!(!stderr.contains(BOOT_BANNER), "{stderr}");
    assert!(!stderr.contains(CONFIG_MARKER), "{stderr}");
    assert!(!h.github_repos_json().exists());
    assert!(!h.github_repos_lock().exists());
    assert!(!h.state_root.join("msb-home/db").exists());
    assert!(!h.state_root.join("msb-home/sandboxes").exists());
    assert_eq!(h.msb_invocations(), format!("{msb_before}--version\n"));

    // `--no-git` succeeds without creating github-repos.json and grants <none>.
    let no_git = h.launch(&["--no-git"]);
    let no_git_stderr = stderr_of(&no_git);
    assert!(no_git_stderr.contains(CONFIG_MARKER), "{no_git_stderr}");
    assert!(
        no_git_stderr.contains("==> GitHub repo scope: <none> (no api.github.com access)"),
        "{no_git_stderr}"
    );
    assert!(!h.github_repos_json().exists());

    // `--no-git --repo explicit/override` grants single-launch scope without persisting.
    let explicit = h.launch(&["--no-git", "--repo", "explicit/override"]);
    let explicit_stderr = stderr_of(&explicit);
    assert!(explicit_stderr.contains(CONFIG_MARKER), "{explicit_stderr}");
    assert!(
        explicit_stderr.contains("==> GitHub repo scope (1): explicit/override"),
        "{explicit_stderr}"
    );
    assert!(!h.github_repos_json().exists());

    // Invalid `--repo` exits 2 at clap parse.
    let invalid = h.launch(&["--no-git", "--repo", "../bad"]);
    assert_eq!(invalid.status.code(), Some(2));
}

#[test]
fn cross_session_guest_mutation_refuses_without_widening() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    let approve = h.config_repos(&["approve", "--expect", "org/app"]);
    assert!(approve.status.success(), "{}", stderr_of(&approve));

    let session1 = h.launch(&[]);
    let s1_err = stderr_of(&session1);
    assert!(s1_err.contains(CONFIG_MARKER), "{s1_err}");
    assert!(
        s1_err.contains("==> GitHub repo scope (1): org/app"),
        "{s1_err}"
    );

    // Simulate guest mutating .gitmodules during session 1.
    std::fs::write(
        h.project_root.join(".gitmodules"),
        "[submodule \"s\"]\n\tpath = s\n\turl = https://github.com/org/secrets.git\n",
    )
    .unwrap();

    let msb_before = h.msb_invocations();
    let session2 = h.launch(&[]);
    assert!(!session2.status.success());
    let s2_err = stderr_of(&session2);
    assert!(s2_err.contains("already approved (1): org/app"), "{s2_err}");
    assert!(s2_err.contains("+ org/secrets"), "{s2_err}");
    assert!(!s2_err.contains(BOOT_BANNER), "{s2_err}");
    assert!(!s2_err.contains(CONFIG_MARKER), "{s2_err}");
    assert_eq!(h.msb_invocations(), format!("{msb_before}--version\n"));
}

const SELECTOR_PROMPT: &str = "Selector:";
const SELECTOR_DONE: &str = "Done — confirm and finish";
const PASTE_ENABLE: &str = "\x1b[?2004h";
const PASTE_DISABLE: &str = "\x1b[?2004l";

fn selector_stdio() -> PtyStdio {
    PtyStdio {
        stdout: PtyOutput::Terminal,
        stderr: PtyOutput::Terminal,
    }
}

/// Wait for the hint, the raw-mode entry, the initial frame's Done row, and the
/// bracketed-paste enable write, in that order after `Selector:`. Raw mode is
/// entered only after the input queue was flushed, so keys sent after this
/// returns cannot be discarded by `discard_pending_input`.
fn wait_selector_prompt(pty: &mut Pty) -> String {
    let _ = pty.wait_for_text(SELECTOR_PROMPT, INTERACTION);
    let start = std::time::Instant::now();
    while pty.terminal_flags() == pty.baseline_flags() {
        if start.elapsed() > INTERACTION {
            panic!(
                "the selector never entered raw mode after printing the prompt: {}",
                pty.transcript()
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = pty.wait_for_text(SELECTOR_DONE, INTERACTION);
    let _ = pty.wait_for_text(PASTE_ENABLE, INTERACTION);
    pty.transcript()
}

/// Wait for the hint, raw-mode entry, and paste enable without requiring the
/// Done row: a short terminal's initial window may not include Done.
fn wait_selector_prompt_without_done(pty: &mut Pty) -> String {
    let _ = pty.wait_for_text(SELECTOR_PROMPT, INTERACTION);
    let start = std::time::Instant::now();
    while pty.terminal_flags() == pty.baseline_flags() {
        if start.elapsed() > INTERACTION {
            panic!(
                "the selector never entered raw mode after printing the prompt: {}",
                pty.transcript()
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = pty.wait_for_text(PASTE_ENABLE, INTERACTION);
    pty.transcript()
}

fn spawn_selector_wrapper(h: &Harness, geometry: Geometry) -> Pty {
    let mut cmd = h.base_command("sh");
    cmd.env("SELECTOR_CHILD_BIN", env!("CARGO_BIN_EXE_agent-vm"))
        .env("SELECTOR_CHILD_IMAGE", &h.image)
        .args([
            "-c",
            "\"$SELECTOR_CHILD_BIN\" --image \"$SELECTOR_CHILD_IMAGE\" shell; \
             echo SELECTOR_CHILD_DONE; read _dummy; echo WRAPPER_READ:[$_dummy]",
        ]);
    Pty::spawn_controlling_with_geometry(
        &mut cmd,
        SELECTOR_PROMPT.as_bytes(),
        selector_stdio(),
        geometry,
    )
    .expect("spawn pty")
}

fn finish_wrapper(pty: &mut Pty) -> (std::process::ExitStatus, String) {
    pty.write_all(b"\n");
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, INTERACTION)
        .expect("wrapper exits after terminal restoration");
    let mut all = pty.transcript();
    all.push_str(&String::from_utf8_lossy(&output));
    (status, all)
}

fn finish_selector(pty: &mut Pty, keys: &[u8]) -> (std::process::ExitStatus, String) {
    // A burst ending in Enter is refused by design; send the final Enter as a
    // separate write after the prefix is processed, like a human pause.
    if keys.len() > 1 && keys.last() == Some(&b'\r') {
        pty.write_all(&keys[..keys.len() - 1]);
        let _ = pty.read_available(Duration::from_millis(120), None);
        if pty.is_running() {
            pty.write_all(&keys[keys.len() - 1..]);
        }
    } else {
        pty.write_all(keys);
    }
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, INTERACTION)
        .expect("selector child exits");
    let mut all = pty.transcript();
    all.push_str(&String::from_utf8_lossy(&output));
    (status, all)
}

#[test]
fn interactive_pty_decline_and_approve_flow() {
    // 1. Decline on PTY: move to Done without marks and finish; every pending
    // repository is recorded as declined and no summary [y/N] is asked.
    let decline = Harness::new();
    write_git_remote(&decline.project_root, "https://github.com/org/app.git");
    let mut decline_cmd = decline.base_cmd();
    decline_cmd.args(["--image", &decline.image, "shell"]);
    let mut pty = Pty::spawn_controlling(
        &mut decline_cmd,
        SELECTOR_PROMPT.as_bytes(),
        selector_stdio(),
    )
    .expect("spawn pty");
    let printed = wait_selector_prompt(&mut pty);
    assert!(printed.contains("org/app"), "{printed}");
    assert!(printed.contains(SELECTOR_DONE), "{printed}");
    assert!(printed.contains(PASTE_ENABLE), "{printed}");
    assert!(!printed.contains(BOOT_BANNER), "{printed}");
    assert!(!printed.contains("[y/N]"), "{printed}");
    let (status, rest) = finish_selector(&mut pty, b"\x1b[B\r");
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {rest}"
    );
    assert!(rest.contains(PASTE_DISABLE), "{rest}");
    assert!(!rest.contains("[y/N]"), "{rest}");
    assert!(rest.contains("decline (1):"), "{rest}");
    assert!(rest.contains("    - org/app"), "{rest}");
    assert!(
        !rest.contains("==> approved GitHub repository org/app"),
        "{rest}"
    );
    let declined_manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(decline.github_repos_json()).unwrap()).unwrap();
    assert_eq!(declined_manifest["repos"][0]["slug"], "org/app");
    assert_eq!(declined_manifest["repos"][0]["decision"], "declined");

    // 2. Approve on PTY: mark with Tab, move to Done, Enter; persists
    // github-repos.json and continues past CONFIG_MARKER.
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");
    let mut approve_cmd = h.base_cmd();
    approve_cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(
        &mut approve_cmd,
        SELECTOR_PROMPT.as_bytes(),
        selector_stdio(),
    )
    .expect("spawn pty");
    let printed = wait_selector_prompt(&mut pty);
    assert!(printed.contains("org/app"), "{printed}");
    assert!(!printed.contains(BOOT_BANNER), "{printed}");
    let (status, rest_str) = finish_selector(&mut pty, b"\t\x1b[B\r");
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {rest_str}"
    );
    assert!(!rest_str.contains("[y/N]"), "{rest_str}");
    assert!(rest_str.contains(PASTE_DISABLE), "{rest_str}");
    assert!(
        rest_str.contains("==> approved GitHub repository org/app"),
        "{rest_str}"
    );
    assert!(
        rest_str.contains("==> GitHub repo scope (1): org/app"),
        "{rest_str}"
    );
    assert!(rest_str.contains(CONFIG_MARKER), "{rest_str}");
    assert_eq!(
        std::fs::metadata(h.github_repos_json()).unwrap().mode() & 0o777,
        0o600
    );

    // 3. Subsequent non-interactive warm launch succeeds with zero prompts.
    let warm = h.launch(&[]);
    let warm_err = stderr_of(&warm);
    assert!(
        warm_err.contains("==> GitHub repo scope (1): org/app"),
        "{warm_err}"
    );
    assert!(warm_err.contains(CONFIG_MARKER), "{warm_err}");
}

#[test]
fn interactive_pty_four_repos_pick_three_prompt_scope_and_announcements() {
    let h = Harness::new();
    write_git_remotes(
        &h.project_root,
        &[
            ("a", "org/a"),
            ("b", "org/b"),
            ("c", "org/c"),
            ("d", "org/d"),
        ],
    );

    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    let printed = wait_selector_prompt(&mut pty);
    assert!(printed.contains("new (undecided, 4):"), "{printed}");
    for repo in ["org/a", "org/b", "org/c", "org/d"] {
        assert!(printed.contains(repo), "{printed}");
    }

    // Up clamps at row 0; Enter/Space toggle a, b and d; c stays unmarked;
    // Down clamps at Done.
    let (status, text) = finish_selector(&mut pty, b"\x1b[A\r\x1b[B \x1b[B\x1b[B\r\x1b[B\x1b[B\r");
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {text}"
    );
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains("\x1b[2K"), "ANSI erase-line redraw: {text}");
    assert!(text.contains("\x1b[5A"), "ANSI cursor-up redraw: {text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert!(
        text.contains("==> approved GitHub repository org/a"),
        "{text}"
    );
    assert!(
        text.contains("==> approved GitHub repository org/b"),
        "{text}"
    );
    assert!(
        text.contains("==> approved GitHub repository org/d"),
        "{text}"
    );
    assert!(
        text.contains("==> declined GitHub repository org/c"),
        "{text}"
    );
    assert_eq!(
        repo_scope_line(&text),
        "==> GitHub repo scope (3): org/a, org/b, org/d"
    );
    assert!(text.contains(CONFIG_MARKER), "{text}");

    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    assert_eq!(manifest["version"], 2);
    let repos = manifest["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 4);
    assert_eq!(repos[0]["slug"], "org/a");
    assert_eq!(repos[0]["decision"], "approved");
    assert_eq!(repos[1]["slug"], "org/b");
    assert_eq!(repos[1]["decision"], "approved");
    assert_eq!(repos[2]["slug"], "org/c");
    assert_eq!(repos[2]["decision"], "declined");
    assert_eq!(repos[3]["slug"], "org/d");
    assert_eq!(repos[3]["decision"], "approved");

    // A second launch in the same project is silent about the declined repo.
    let second = h.launch(&[]);
    let second_err = stderr_of(&second);
    assert!(second_err.contains(CONFIG_MARKER), "{second_err}");
    assert_eq!(
        repo_scope_line(&second_err),
        "==> GitHub repo scope (3): org/a, org/b, org/d"
    );
    assert!(!second_err.contains("org/c"), "{second_err}");
    assert!(
        !second_err.contains("declined GitHub repository"),
        "{second_err}"
    );
    assert!(
        !second_err.contains("require host approval"),
        "{second_err}"
    );
    assert!(!second_err.contains("Selector:"), "{second_err}");
}

#[test]
fn interactive_pty_ctrl_c_aborts_writes_nothing_and_restores_terminal() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    // The wrapper keeps the session leader alive after agent-vm aborts so the
    // terminal flags remain observable instead of being revoked on exit.
    let mut cmd = h.base_command("sh");
    cmd.env("SELECTOR_CHILD_BIN", env!("CARGO_BIN_EXE_agent-vm"))
        .env("SELECTOR_CHILD_IMAGE", &h.image)
        .args([
            "-c",
            "\"$SELECTOR_CHILD_BIN\" --image \"$SELECTOR_CHILD_IMAGE\" shell; \
             echo SELECTOR_ABORT_DONE; read _dummy; echo WRAPPER_READ:[$_dummy]",
        ]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    let initial = wait_selector_prompt(&mut pty);
    assert!(initial.contains(PASTE_ENABLE), "{initial}");
    assert_ne!(
        pty.terminal_flags(),
        pty.baseline_flags(),
        "the selector should hold raw mode while waiting for keys"
    );
    pty.write_all(b"\x03SHOULD_NOT_REACH_SHELL\n");
    let text = pty.wait_for_text("SELECTOR_ABORT_DONE", INTERACTION);
    assert!(!text.contains(BOOT_BANNER), "{text}");
    assert!(!text.contains(CONFIG_MARKER), "{text}");
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert!(!h.github_repos_json().exists());
    assert!(!h.github_repos_lock().exists());
    assert_eq!(
        pty.terminal_flags(),
        pty.baseline_flags(),
        "the abort path must restore the terminal attributes"
    );
    pty.write_all(b"\n");
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, INTERACTION)
        .expect("wrapper exits after the terminal is restored");
    assert!(status.success(), "{status:?}");
    let mut all = pty.transcript();
    all.push_str(&String::from_utf8_lossy(&output));
    assert!(!all.contains("SHOULD_NOT_REACH_SHELL"), "{all}");
    assert!(all.contains("WRAPPER_READ:[]"), "{all}");
}

#[test]
fn interactive_pty_external_sigterm_restores_terminal_and_writes_nothing() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    // Direct child exits with the signal's default disposition.
    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    let selector_pid: libc::pid_t = pty.id().expect("selector pid").try_into().unwrap();
    assert_eq!(unsafe { libc::kill(selector_pid, libc::SIGTERM) }, 0);
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, INTERACTION)
        .expect("signalled selector exits");
    assert_eq!(status.signal(), Some(libc::SIGTERM), "status {status:?}");
    let direct_text = format!("{}{}", pty.transcript(), String::from_utf8_lossy(&output));
    assert!(direct_text.contains(PASTE_DISABLE), "{direct_text}");
    assert!(!direct_text.contains("[y/N]"), "{direct_text}");
    assert!(!h.github_repos_json().exists());
    assert!(!h.github_repos_lock().exists());

    // Wrapper keeps the session leader alive so the restored terminal flags
    // remain observable after the selector child exits.
    let mut cmd = h.base_command("sh");
    cmd.env("SELECTOR_CHILD_BIN", env!("CARGO_BIN_EXE_agent-vm"))
        .env("SELECTOR_CHILD_IMAGE", &h.image)
        .args([
            "-c",
            "\"$SELECTOR_CHILD_BIN\" --image \"$SELECTOR_CHILD_IMAGE\" shell; \
             echo SELECTOR_SIGNAL_DONE; read _dummy",
        ]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    let shell_pid = pty.id().expect("pty child pid");
    let ps = Command::new("ps")
        .args(["-axo", "pid=,ppid="])
        .output()
        .expect("list processes");
    let selector_pid: libc::pid_t = String::from_utf8_lossy(&ps.stdout)
        .lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let pid: u32 = parts.next()?.parse().ok()?;
            let ppid: u32 = parts.next()?.parse().ok()?;
            (ppid == shell_pid).then_some(pid)
        })
        .next()
        .expect("the selector child of the wrapper shell")
        .try_into()
        .unwrap();
    assert_ne!(
        pty.terminal_flags(),
        pty.baseline_flags(),
        "the selector should hold raw mode while waiting for keys"
    );
    assert_eq!(unsafe { libc::kill(selector_pid, libc::SIGTERM) }, 0);
    let text = pty.wait_for_text("SELECTOR_SIGNAL_DONE", INTERACTION);
    assert!(!text.contains(BOOT_BANNER), "{text}");
    assert!(!text.contains(CONFIG_MARKER), "{text}");
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert!(!h.github_repos_json().exists());
    assert!(!h.github_repos_lock().exists());
    assert_eq!(
        pty.terminal_flags(),
        pty.baseline_flags(),
        "an external termination signal must restore the terminal attributes"
    );
    pty.write_all(b"\n");
    let mut output = Vec::new();
    let _ = pty
        .wait_for_exit(&mut output, INTERACTION)
        .expect("wrapper exits after the terminal is restored");
}

/// Minimal terminal screen replay for selector frames: CR, LF, `CSI 2K`,
/// `CSI n A`, and bracketed-paste mode writes, wrapping at `cols`. Used to
/// prove the final redraw left one frame with no stale or wrapped rows.
fn screen_lines(output: &str, cols: usize) -> Vec<String> {
    let mut rows = vec![vec![' '; cols]; 64];
    let mut row = 0_usize;
    let mut col = 0_usize;
    let chars: Vec<char> = output.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\u{1b}' {
            assert_eq!(chars.get(i + 1), Some(&'['), "unexpected escape at {i}");
            let mut j = i + 2;
            while j < chars.len() && !chars[j].is_ascii_alphabetic() {
                j += 1;
            }
            let params: String = chars[i + 2..j].iter().collect();
            match (params.as_str(), chars[j]) {
                ("2", 'K') => rows[row].fill(' '),
                ("", 'J') => {
                    for line in &mut rows[row..] {
                        line.fill(' ');
                    }
                }
                ("?2004", 'h') | ("?2004", 'l') => {}
                (digits, 'A') => {
                    row = row.saturating_sub(digits.parse().expect("cursor-up count"));
                }
                _ => panic!("unexpected CSI {params:?}{}", chars[j]),
            }
            i = j + 1;
            continue;
        }
        match c {
            '\r' => col = 0,
            '\n' => {
                row += 1;
                col = 0;
                while row >= rows.len() {
                    rows.push(vec![' '; cols]);
                }
            }
            control if control.is_control() => panic!("unexpected control {control:?}"),
            printable => {
                if col >= cols {
                    col = 0;
                    row += 1;
                    while row >= rows.len() {
                        rows.push(vec![' '; cols]);
                    }
                }
                rows[row][col] = printable;
                col += 1;
            }
        }
        i += 1;
    }
    rows.into_iter()
        .map(|row| row.into_iter().collect::<String>().trim_end().to_owned())
        .filter(|line| !line.is_empty())
        .collect()
}

/// Selector frame output only: from the first erased row through the last
/// char before the selector disables bracketed paste and prints its summary.
fn selector_frame_transcript(text: &str) -> &str {
    let end = text.find(PASTE_DISABLE).unwrap_or(text.len());
    let prefix = &text[..end];
    let start = prefix
        .find("\r\x1b[2K")
        .or_else(|| prefix.find("\x1b[2K"))
        .unwrap_or(0);
    &prefix[start..]
}

/// Split selector frames at cursor-up redraw markers.
fn selector_frame_segments(transcript: &str) -> Vec<&str> {
    let bytes = transcript.as_bytes();
    let mut starts = vec![0_usize];
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == 0x1b && bytes[i + 1] == b'[' {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 2 && j < bytes.len() && bytes[j] == b'A' {
                if i > 0 {
                    starts.push(i);
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    let mut segments = Vec::new();
    for pair in starts.windows(2) {
        segments.push(&transcript[pair[0]..pair[1]]);
    }
    segments.push(&transcript[*starts.last().unwrap()..]);
    segments
}

fn leading_cursor_up(segment: &str) -> Option<usize> {
    let bytes = segment.as_bytes();
    if !bytes.starts_with(b"\x1b[") {
        return None;
    }
    let mut j = 2;
    while j < bytes.len() && bytes[j].is_ascii_digit() {
        j += 1;
    }
    if j > 2 && bytes.get(j) == Some(&b'A') {
        segment[2..j].parse().ok()
    } else {
        None
    }
}

fn assert_window(lines: &[String], start: usize, count: usize) {
    assert_eq!(lines.len(), count, "{lines:?}");
    for (offset, line) in lines.iter().take(count - 1).enumerate() {
        assert!(
            line.contains(&format!("org/r{}", start + offset)),
            "row {offset} expected org/r{}: {line:?}",
            start + offset
        );
    }
    assert_eq!(lines[count - 1], "> Done — confirm and finish");
}

fn block_rows(text: &str) -> Vec<String> {
    text.split('\n')
        .filter_map(|line| {
            let row = line
                .rsplit("\x1b[2K")
                .next()
                .unwrap_or(line)
                .trim_start_matches('\r')
                .trim_end_matches('\r');
            (row.starts_with("> [") || row.starts_with("  [") || row.contains(SELECTOR_DONE))
                .then_some(row.to_owned())
        })
        .collect()
}

#[test]
fn interactive_pty_finish_restores_terminal_for_wrapper() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    let mut cmd = h.base_command("sh");
    cmd.env("SELECTOR_CHILD_BIN", env!("CARGO_BIN_EXE_agent-vm"))
        .env("SELECTOR_CHILD_IMAGE", &h.image)
        .args([
            "-c",
            "\"$SELECTOR_CHILD_BIN\" --image \"$SELECTOR_CHILD_IMAGE\" shell; \
             echo SELECTOR_FINISH_DONE; read _dummy; echo WRAPPER_READ:[$_dummy]",
        ]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    assert_ne!(
        pty.terminal_flags(),
        pty.baseline_flags(),
        "the selector should hold raw mode while waiting for keys"
    );
    // Mark org/app with Space, move to Done and finish with no queued input.
    pty.write_all(b" \x1b[B");
    let _ = pty.read_available(Duration::from_millis(120), None);
    pty.write_all(b"\r");
    let text = pty.wait_for_text("SELECTOR_FINISH_DONE", INTERACTION);
    assert_eq!(
        pty.terminal_flags(),
        pty.baseline_flags(),
        "the finish path must restore the terminal attributes while the wrapper lives"
    );
    assert!(
        pty.read_leftover().is_empty(),
        "the restored terminal must not keep bytes for the shell"
    );
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    assert_eq!(manifest["repos"][0]["slug"], "org/app");
    assert_eq!(manifest["repos"][0]["decision"], "approved");

    pty.write_all(b"\n");
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, INTERACTION)
        .expect("wrapper exits after the restored read");
    assert!(status.success(), "{status:?}");
    let mut all = pty.transcript();
    all.push_str(&String::from_utf8_lossy(&output));
    assert!(all.contains("WRAPPER_READ:[]"), "{all}");
    assert!(!all.contains("[y/N]"), "{all}");
}

#[test]
fn interactive_pty_unsupported_keys_are_ignored_before_finishing() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    let printed = wait_selector_prompt(&mut pty);
    assert!(printed.contains(SELECTOR_DONE), "{printed}");
    assert!(printed.contains("\x1b[2K"), "{printed}");
    // Left, Right, PageUp, modified Down, and keypad Enter are all ignored;
    // then Space marks org/app, Down selects Done, Enter finishes.
    let (status, text) = finish_selector(&mut pty, b"\x1b[D\x1b[C\x1b[5~\x1b[1;5B\x1bOM \x1b[B\r");
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {text}"
    );
    assert!(
        text.contains("==> approved GitHub repository org/app"),
        "{text}"
    );
    assert_eq!(repo_scope_line(&text), "==> GitHub repo scope (1): org/app");
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
}

#[test]
fn interactive_pty_lone_esc_aborts_restores_terminal_and_disables_paste() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    let mut cmd = h.base_command("sh");
    cmd.env("SELECTOR_CHILD_BIN", env!("CARGO_BIN_EXE_agent-vm"))
        .env("SELECTOR_CHILD_IMAGE", &h.image)
        .args([
            "-c",
            "\"$SELECTOR_CHILD_BIN\" --image \"$SELECTOR_CHILD_IMAGE\" shell; \
             echo SELECTOR_ABORT_DONE; read _dummy; echo WRAPPER_READ:[$_dummy]",
        ]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    // Write Esc alone; only the 100 ms follow-up timeout distinguishes it.
    pty.write_all(b"\x1b");
    let text = pty.wait_for_text("SELECTOR_ABORT_DONE", INTERACTION);
    assert!(!text.contains(BOOT_BANNER), "{text}");
    assert!(!text.contains(CONFIG_MARKER), "{text}");
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert!(!h.github_repos_json().exists());
    assert!(!h.github_repos_lock().exists());
    assert_eq!(
        pty.terminal_flags(),
        pty.baseline_flags(),
        "lone Esc must restore the terminal attributes"
    );
    pty.write_all(b"\n");
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, INTERACTION)
        .expect("wrapper exits after the restored read");
    assert!(status.success(), "{status:?}");
    let mut all = pty.transcript();
    all.push_str(&String::from_utf8_lossy(&output));
    assert!(all.contains("WRAPPER_READ:[]"), "{all}");
}

#[test]
fn interactive_pty_esc_followed_by_key_is_ignored_and_esc_esc_aborts() {
    // Esc followed quickly by a key is Alt+key: its byte is consumed and the
    // selector stays open.
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");
    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    let (status, text) = finish_selector(&mut pty, b"\x1bx \x1b[B\r");
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {text}"
    );
    assert!(
        text.contains("==> approved GitHub repository org/app"),
        "{text}"
    );
    assert_eq!(repo_scope_line(&text), "==> GitHub repo scope (1): org/app");
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");

    // Esc Esc aborts instead of being swallowed as an unsupported sequence.
    let abort = Harness::new();
    write_git_remote(&abort.project_root, "https://github.com/org/app.git");
    let mut cmd = abort.base_command("sh");
    cmd.env("SELECTOR_CHILD_BIN", env!("CARGO_BIN_EXE_agent-vm"))
        .env("SELECTOR_CHILD_IMAGE", &abort.image)
        .args([
            "-c",
            "\"$SELECTOR_CHILD_BIN\" --image \"$SELECTOR_CHILD_IMAGE\" shell; \
             echo SELECTOR_ESC_ESC_DONE; read _dummy",
        ]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    pty.write_all(b"\x1b\x1b");
    let text = pty.wait_for_text("SELECTOR_ESC_ESC_DONE", INTERACTION);
    assert!(!text.contains(BOOT_BANNER), "{text}");
    assert!(!text.contains(CONFIG_MARKER), "{text}");
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert!(!abort.github_repos_json().exists());
    assert!(!abort.github_repos_lock().exists());
    assert_eq!(
        pty.terminal_flags(),
        pty.baseline_flags(),
        "Esc Esc must restore the terminal attributes"
    );
    pty.write_all(b"\n");
    let mut output = Vec::new();
    let _ = pty
        .wait_for_exit(&mut output, INTERACTION)
        .expect("wrapper exits after the restored read");
}

#[test]
fn interactive_pty_bracketed_paste_is_ignored_and_cannot_mark_or_finish() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    let printed = wait_selector_prompt(&mut pty);
    assert!(printed.contains(PASTE_ENABLE), "{printed}");
    assert!(printed.contains(SELECTOR_DONE), "{printed}");

    // If decoded as keys, this paste would mark all, move to Done and finish.
    pty.write_all(b"\x1b[200~a\x1b[B\r\x1b[201~");
    let spurious = pty
        .read_available(Duration::from_millis(150), None)
        .expect("drain paste response");
    assert!(
        spurious.is_empty(),
        "pasted bytes must produce no redraw or decision: {}",
        String::from_utf8_lossy(&spurious)
    );
    assert!(
        !h.github_repos_json().exists(),
        "pasted bytes must not write the store"
    );
    assert!(
        pty.is_running(),
        "pasted bytes must not finish the selector"
    );

    // Real keys after the paste close: navigate to Done unmarked and finish, so
    // the recorded decision is declined rather than the paste's mark-all.
    let (_, text) = finish_selector(&mut pty, b"\x1b[B\r");
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    assert_eq!(manifest["repos"][0]["slug"], "org/app");
    assert_eq!(manifest["repos"][0]["decision"], "declined");
}

#[test]
fn interactive_pty_long_submodule_provenance_stays_within_cols_minus_one() {
    let h = Harness::new();
    let long_name = format!("infra-{}", "x".repeat(140));
    std::fs::write(
        h.project_root.join(".gitmodules"),
        format!(
            "[submodule \"{long_name}\"]\n\tpath = infra\n\turl = https://github.com/org/long-infra.git\n"
        ),
    )
    .unwrap();

    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    let printed = wait_selector_prompt(&mut pty);
    assert!(printed.contains("[ ] org/long-infra ("), "{printed}");
    assert!(printed.contains("..."), "{printed}");
    assert!(printed.contains(SELECTOR_DONE), "{printed}");
    assert!(!printed.contains("[y/N]"), "{printed}");

    let (status, text) = finish_selector(&mut pty, b" \x1b[B\r");
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {text}"
    );
    assert!(
        text.contains("==> approved GitHub repository org/long-infra"),
        "{text}"
    );
    assert_eq!(
        repo_scope_line(&text),
        "==> GitHub repo scope (1): org/long-infra"
    );
    assert!(text.contains("\x1b[2A"), "cursor-up redraw: {text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert!(!text.contains("Current row"), "{text}");
    let rows = block_rows(&text);
    assert!(
        rows.len() >= 4,
        "initial and final frames plus Done: {rows:?}"
    );
    for row in rows {
        assert!(
            row.chars().count() <= 79,
            "block row exceeds cols - 1: {row:?} ({})",
            row.chars().count()
        );
    }
    let before_summary = text
        .find("GitHub repository decisions for")
        .map_or(text.as_str(), |index| &text[..index]);
    let lines = screen_lines(before_summary, 80);
    let done_index = lines
        .iter()
        .position(|line| line == "> Done — confirm and finish")
        .expect("Done row visible after redraw");
    assert!(done_index >= 1, "{lines:?}");
    let row = &lines[done_index - 1];
    assert!(
        row.starts_with("  [x] org/long-infra ("),
        "final marked row: {row:?}"
    );
    assert!(row.ends_with("...)"), "clipped marker: {row:?}");
    assert!(
        row.chars().count() <= 79,
        "row width {}",
        row.chars().count()
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("org/long-infra"))
            .count(),
        1,
        "one final frame with no stale row: {lines:?}"
    );
    assert!(
        !lines.iter().any(|line| line.contains("[ ] org/long-infra")),
        "stale unmarked row: {lines:?}"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    assert_eq!(manifest["repos"][0]["slug"], "org/long-infra");
    assert_eq!(manifest["repos"][0]["decision"], "approved");
}

#[test]
fn interactive_pty_delayed_escape_final_byte_leaves_all_rows_unmarked() {
    let h = Harness::new();
    write_git_remotes(&h.project_root, &[("a", "org/a"), ("b", "org/b")]);

    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    let printed = wait_selector_prompt(&mut pty);
    assert!(
        printed.contains("Selector: [x] = approve, [ ] = decline."),
        "{printed}"
    );
    // Send ESC [ now and A after the old 100 ms lone-Esc window. The tail must
    // not become Char('A')/mark-all; clamp Up keeps the cursor at row 0.
    pty.write_all(b"\x1b[");
    std::thread::sleep(Duration::from_millis(250));
    pty.write_all(b"A\x1b[B\x1b[B");
    let _ = pty.read_available(Duration::from_millis(120), None);
    pty.write_all(b"\r");
    let (status, text) = finish_selector(&mut pty, b"");
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {text}"
    );
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert!(text.contains("decline (2):"), "{text}");
    assert!(!text.contains("==> approved GitHub repository"), "{text}");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    for repo in manifest["repos"].as_array().unwrap() {
        assert_eq!(repo["decision"], "declined", "{manifest}");
    }
}

#[test]
fn interactive_pty_queued_input_blocks_done_enter_and_saves_only_real_keys() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    // On a terminal that did not bracket this burst, A marks all, ESC[B moves
    // to Done, and Enter arrives with ESC[201~ still queued. Enter on Done must
    // be ignored rather than approving every row.
    pty.write_all(b"A\x1b[B\r\x1b[201~");
    // Real keys after the burst: clear all marks, then finish on Done.
    let (status, text) = finish_selector(&mut pty, b"n\r");
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {text}"
    );
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert!(text.contains("decline (1):"), "{text}");
    assert!(!text.contains("==> approved GitHub repository"), "{text}");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    assert_eq!(manifest["repos"][0]["slug"], "org/app");
    assert_eq!(manifest["repos"][0]["decision"], "declined");
}

#[test]
fn interactive_pty_done_enter_in_burst_without_trailing_bytes_needs_separate_enter() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    // One write, no trailing bytes: a marks all, Down moves to Done, Enter
    // arrives with the rest of its burst (or its own bytes) already queued.
    // The selector must ignore that Enter and stay alive.
    pty.write_all(b"a\x1b[B\r");
    let _ = pty
        .read_available(Duration::from_millis(150), None)
        .expect("drain burst frames");
    assert!(
        !h.github_repos_json().exists(),
        "a burst-ended Enter must not write the store"
    );
    assert!(
        pty.is_running(),
        "a burst-ended Enter must not finish the selector"
    );

    // A separate Enter sent after the selector is waiting finishes with the
    // marks from the burst (a marked all).
    let (status, text) = finish_selector(&mut pty, b"\r");
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {text}"
    );
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert!(
        text.contains("==> approved GitHub repository org/app"),
        "{text}"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    assert_eq!(manifest["repos"][0]["slug"], "org/app");
    assert_eq!(manifest["repos"][0]["decision"], "approved");
}

#[test]
fn interactive_pty_resize_refuses_any_width_change_without_redraw_or_store() {
    for cols in [40_u16, 20_u16] {
        let h = Harness::new();
        write_git_remote(&h.project_root, "https://github.com/org/app.git");
        let mut cmd = h.base_cmd();
        cmd.args(["--image", &h.image, "shell"]);
        let mut pty =
            Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
                .expect("spawn pty");
        let initial = wait_selector_prompt(&mut pty);
        let initial_len = initial.len();
        pty.resize(Geometry { rows: 24, cols }).expect("resize pty");
        let (status, text) = finish_selector(&mut pty, b" \x1b[B\r");
        assert!(
            !status.success(),
            "width change to {cols} must refuse: {text}"
        );
        assert!(
            text.contains(&format!("terminal width changed from 80 to {cols}")),
            "{text}"
        );
        assert!(
            text.contains("agent-vm config repos approve --expect org/app"),
            "{text}"
        );
        assert!(
            text.contains("agent-vm config repos decline --expect org/app"),
            "{text}"
        );
        assert!(text.contains("--no-git"), "{text}");
        assert!(!text.contains("GitHub repository decisions for"), "{text}");
        assert!(text.contains(PASTE_DISABLE), "{text}");
        assert!(!h.github_repos_json().exists());
        assert!(!h.github_repos_lock().exists());

        let after_resize = text.get(initial_len..).unwrap_or("");
        assert!(
            !after_resize.contains("\x1b[2K"),
            "width change must not erase or redraw: {after_resize:?}"
        );
        // Reflow the initial frame at the new width, as a reflowing terminal
        // does on shrink: one cursor row and one row for the slug, with no
        // second frame from a redraw.
        let reflowed = screen_lines(&initial, usize::from(cols));
        assert_eq!(
            reflowed.iter().filter(|line| line.contains('>')).count(),
            1,
            "{reflowed:?}"
        );
        assert_eq!(
            reflowed
                .iter()
                .filter(|line| line.contains("org/app"))
                .count(),
            1,
            "{reflowed:?}"
        );
        let screen = screen_lines(&format!("{initial}{after_resize}"), usize::from(cols));
        assert_eq!(
            screen.iter().filter(|line| line.contains('>')).count(),
            1,
            "{screen:?}"
        );
    }
}

#[test]
fn interactive_pty_short_terminal_scrolls_to_done() {
    let h = Harness::new();
    let remotes: Vec<(String, String)> = (0..10)
        .map(|index| (format!("r{index}"), format!("org/r{index}")))
        .collect();
    let remote_refs: Vec<(&str, &str)> = remotes
        .iter()
        .map(|(name, slug)| (name.as_str(), slug.as_str()))
        .collect();
    write_git_remotes(&h.project_root, &remote_refs);

    let mut pty = spawn_selector_wrapper(&h, Geometry { rows: 6, cols: 80 });
    let initial = wait_selector_prompt_without_done(&mut pty);
    assert!(!initial.contains(SELECTOR_DONE), "{initial}");
    for index in 0..5 {
        assert!(initial.contains(&format!("org/r{index}")), "{initial}");
    }
    assert!(!initial.contains("org/r5"), "{initial}");

    // Mark r0 before it scrolls off, move to Done, then finish with a separate
    // final Enter. The wrapper keeps the session leader alive so terminal
    // attributes stay observable after agent-vm exits.
    let mut keys = vec![b' '];
    for _ in 0..10 {
        keys.extend_from_slice(b"\x1b[B");
    }
    pty.write_all(&keys);
    let _ = pty.wait_for_text(SELECTOR_DONE, INTERACTION);
    let _ = pty.read_available(Duration::from_millis(120), None);
    pty.write_all(b"\r");
    let text = pty.wait_for_text("SELECTOR_CHILD_DONE", INTERACTION);
    assert!(
        text.contains("==> approved GitHub repository org/r0"),
        "{text}"
    );
    assert!(text.contains("decline (9):"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert_eq!(
        pty.terminal_flags(),
        pty.baseline_flags(),
        "the selector must restore terminal attributes"
    );
    let (status, all) = finish_wrapper(&mut pty);
    assert!(status.success(), "{all}");

    let segments = selector_frame_segments(selector_frame_transcript(&text));
    assert_eq!(segments.len(), 12, "initial + mark + 10 Downs");
    let mut previous_rows = None;
    for (index, segment) in segments.iter().enumerate() {
        let rows = segment.matches("\x1b[2K").count();
        assert!(rows > 0 && rows <= 5, "frame {index}: {rows} rows");
        if let Some(previous) = previous_rows {
            assert_eq!(
                leading_cursor_up(segment),
                Some(previous),
                "frame {index}: cursor-up must equal previous frame rows"
            );
        }
        previous_rows = Some(rows);
    }
    let mut screen = BoundedScreen::new(6, 80);
    let mut snapshots = Vec::new();
    for segment in &segments {
        screen.feed(segment);
        snapshots.push(screen.lines());
    }
    let initial_window = &snapshots[0];
    assert_eq!(initial_window.len(), 5, "{initial_window:?}");
    for index in 0..5 {
        assert!(
            initial_window[index].contains(&format!("org/r{index}")),
            "{initial_window:?}"
        );
    }
    assert!(
        initial_window[0].starts_with("> [ ] org/r0"),
        "{initial_window:?}"
    );
    assert!(
        !initial_window
            .iter()
            .any(|line| line.contains(SELECTOR_DONE)),
        "{initial_window:?}"
    );
    assert_window(snapshots.last().unwrap(), 6, 5);

    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    let repos = manifest["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 10);
    for index in 0..10 {
        let slug = format!("org/r{index}");
        let repo = repos
            .iter()
            .find(|repo| repo["slug"].as_str() == Some(slug.as_str()))
            .unwrap_or_else(|| panic!("missing {slug}"));
        let decision = if index == 0 { "approved" } else { "declined" };
        assert_eq!(repo["decision"], decision, "{slug}");
    }
}

#[test]
fn interactive_pty_height_resize_reflows_viewport_without_refusal() {
    let h = Harness::new();
    let remotes: Vec<(String, String)> = (0..10)
        .map(|index| (format!("r{index}"), format!("org/r{index}")))
        .collect();
    let remote_refs: Vec<(&str, &str)> = remotes
        .iter()
        .map(|(name, slug)| (name.as_str(), slug.as_str()))
        .collect();
    write_git_remotes(&h.project_root, &remote_refs);

    let mut pty = spawn_selector_wrapper(&h, Geometry { rows: 6, cols: 80 });
    let initial = wait_selector_prompt_without_done(&mut pty);
    assert!(!initial.contains(SELECTOR_DONE), "{initial}");

    pty.write_all(b"\x1b[B\x1b[B\x1b[B\x1b[B\x1b[B\x1b[B\x1b[B\x1b[B\x1b[B\x1b[B");
    let _ = pty.wait_for_text(SELECTOR_DONE, INTERACTION);
    pty.resize(Geometry { rows: 4, cols: 80 })
        .expect("resize pty height");
    pty.write_all(b"\x1b[B");
    let _ = pty.wait_for_text("\x1b[J", INTERACTION);
    pty.write_all(b"\r");
    let text = pty.wait_for_text("SELECTOR_CHILD_DONE", INTERACTION);
    assert!(!text.contains("terminal width changed"), "{text}");
    assert!(!text.contains("too short"), "{text}");
    assert!(!text.contains("too narrow"), "{text}");
    assert!(text.contains("decline (10):"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert_eq!(
        pty.terminal_flags(),
        pty.baseline_flags(),
        "height resize must not leave raw mode active"
    );
    let (status, all) = finish_wrapper(&mut pty);
    assert!(status.success(), "{all}");

    let segments = selector_frame_segments(selector_frame_transcript(&text));
    assert_eq!(segments.len(), 12, "initial + 10 Downs + sized redraw");
    let mut previous_rows = None;
    for (index, segment) in segments.iter().enumerate() {
        let rows = segment.matches("\x1b[2K").count();
        if index + 1 == segments.len() {
            assert_eq!(rows, 3, "post-resize frame must have 3 body rows");
        } else {
            assert_eq!(rows, 5, "pre-resize frame must have 5 body rows");
        }
        if let Some(previous) = previous_rows {
            assert_eq!(
                leading_cursor_up(segment),
                Some(previous),
                "frame {index}: cursor-up must equal previous frame rows"
            );
        }
        previous_rows = Some(rows);
    }
    let mut screen = BoundedScreen::new(6, 80);
    let mut snapshots = Vec::new();
    for (index, segment) in segments.iter().enumerate() {
        if index + 1 == segments.len() {
            screen.resize(4, 80);
        }
        screen.feed(segment);
        snapshots.push(screen.lines());
    }
    assert_eq!(snapshots[0].len(), 5, "{:?}", snapshots[0]);
    for index in 0..5 {
        assert!(
            snapshots[0][index].contains(&format!("org/r{index}")),
            "{:?}",
            snapshots[0]
        );
    }
    assert_window(&snapshots[10], 6, 5);
    assert_window(&snapshots[11], 8, 3);
    assert_eq!(
        snapshots[11]
            .iter()
            .filter(|line| line.starts_with("> "))
            .count(),
        1
    );

    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    let repos = manifest["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 10);
    assert!(
        repos.iter().all(|repo| repo["decision"] == "declined"),
        "{manifest}"
    );
}

#[test]
fn config_repos_approve_without_expect_uses_selector_for_mixed_decisions() {
    let h = Harness::new();
    write_git_remotes(
        &h.project_root,
        &[("a", "org/a"), ("b", "org/b"), ("c", "org/c")],
    );

    let mut cmd = h.base_cmd();
    cmd.args(["config", "repos", "approve"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    // Tab marks a; b stays unmarked; Space marks c; Done + Enter finishes.
    let (status, text) = finish_selector(&mut pty, b"\t\x1b[B\x1b[B \x1b[B\r");
    assert!(status.success(), "{text}");
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(text.contains(PASTE_DISABLE), "{text}");
    assert!(
        text.contains("==> approved GitHub repository org/a"),
        "{text}"
    );
    assert!(
        text.contains("==> declined GitHub repository org/b"),
        "{text}"
    );
    assert!(
        text.contains("==> approved GitHub repository org/c"),
        "{text}"
    );

    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    let repos = manifest["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 3);
    assert_eq!(repos[0]["slug"], "org/a");
    assert_eq!(repos[0]["decision"], "approved");
    assert_eq!(repos[1]["slug"], "org/b");
    assert_eq!(repos[1]["decision"], "declined");
    assert_eq!(repos[2]["slug"], "org/c");
    assert_eq!(repos[2]["decision"], "approved");

    let show = stdout_of(&h.config_repos(&["show"]));
    assert!(show.contains("(approved: 2, declined: 1"), "{show}");
    assert!(show.contains("declined: org/b"), "{show}");
}

#[test]
fn config_repos_cli_and_doctor_lifecycle() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    // Default `config repos` (read-only show)
    let show0 = h.config_repos(&[]);
    assert!(show0.status.success(), "{}", stderr_of(&show0));
    let s0 = stdout_of(&show0);
    assert!(s0.contains("absent; nothing approved"), "{s0}");
    assert!(s0.contains("org/app"), "{s0}");
    assert!(!h.github_repos_json().exists());

    // Duplicate --expect exits 2
    let dup = h.config_repos(&["approve", "--expect", "org/app", "--expect", "ORG/APP"]);
    assert_eq!(dup.status.code(), Some(2));

    // Approve & show
    let app = h.config_repos(&["approve", "--expect", "org/app"]);
    assert!(app.status.success(), "{}", stderr_of(&app));
    assert!(stdout_of(&app).contains("==> approved GitHub repository org/app"));

    // doctor reports approved repo
    let mut doc_cmd = h.base_cmd();
    doc_cmd.arg("doctor");
    let doc = run_with_timeout(doc_cmd, Duration::from_secs(60));
    assert!(doc.status.success(), "{}", stderr_of(&doc));
    let doc_out = stdout_of(&doc);
    assert!(doc_out.contains("==> project github repos"), "{doc_out}");
    assert!(doc_out.contains("approved: org/app"), "{doc_out}");

    // Revoke non-existent preserves inode & mtime
    let before = std::fs::metadata(h.github_repos_json()).unwrap();
    let noop = h.config_repos(&["revoke", "org/other"]);
    assert!(noop.status.success());
    let after = std::fs::metadata(h.github_repos_json()).unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());

    // Revoke org/app -> launch refuses again
    let rev = h.config_repos(&["revoke", "org/app"]);
    assert!(rev.status.success());
    assert!(stdout_of(&rev).contains("==> revoked GitHub repository org/app"));
    let refused = h.launch(&[]);
    assert!(!refused.status.success());
    let refused_err = stderr_of(&refused);
    assert!(
        refused_err.contains("undecided GitHub repositories detected"),
        "{refused_err}"
    );
    assert!(!refused_err.contains(CONFIG_MARKER), "{refused_err}");

    // Re-approve then revoke --all unlinks json, keeps lock
    assert!(
        h.config_repos(&["approve", "--expect", "org/app"])
            .status
            .success()
    );
    let rev_all = h.config_repos(&["revoke", "--all"]);
    assert!(rev_all.status.success());
    assert!(!h.github_repos_json().exists());
    assert!(h.github_repos_lock().exists());
}

#[test]
fn protected_config_dir_rejects_hardlinked_github_repos_json() {
    let h = Harness::new();
    let app = h.config_repos(&["approve", "--expect", "org/app"]);
    assert!(app.status.success(), "{}", stderr_of(&app));

    let extra_link = h.home_root.join("hardlink-repos.json");
    std::fs::hard_link(h.github_repos_json(), &extra_link).unwrap();

    let out = h.launch(&["--no-git"]);
    assert!(!out.status.success());
    let stderr = stderr_of(&out);
    assert!(stderr.contains("hard links"), "{stderr}");
    assert!(!stderr.contains(CONFIG_MARKER), "{stderr}");
}

#[test]
fn linked_worktree_end_to_end_approval_and_no_git_spawn() {
    let h = Harness::new();
    let main_repo = h.home_root.join("main-repo");
    std::fs::create_dir(&main_repo).unwrap();
    let git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(cwd)
            .args(args)
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {out:?}");
    };
    git(&main_repo, &["init", "-q"]);
    git(&main_repo, &["config", "user.email", "t@example.com"]);
    git(&main_repo, &["config", "user.name", "T"]);
    std::fs::write(main_repo.join("f"), "x\n").unwrap();
    git(&main_repo, &["add", "f"]);
    git(&main_repo, &["commit", "-q", "-m", "init"]);
    git(
        &main_repo,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/org/wt-repo.git",
        ],
    );
    let wt_dir = h.project_root.join("wt");
    git(
        &main_repo,
        &["worktree", "add", "-q", wt_dir.to_str().unwrap()],
    );

    // Shadow PATH with a recording git decoy to prove launch never spawns git for repo discovery.
    let decoy_bin = h.home_root.join("decoy-bin");
    std::fs::create_dir(&decoy_bin).unwrap();
    let git_log = h.home_root.join("git-decoy.log");
    let git_decoy = decoy_bin.join("git");
    std::fs::write(
        &git_decoy,
        format!(
            "#!/bin/sh\necho \"$*\" >> \"{}\"\nexit 99\n",
            git_log.to_str().unwrap()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&git_decoy, std::fs::Permissions::from_mode(0o755)).unwrap();

    let run_in_wt = |args: &[&str]| -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agent-vm"));
        cmd.env_clear()
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    decoy_bin.to_str().unwrap(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env("HOME", &h.home_root)
            .env("AGENT_VM_STATE_DIR", &h.state_root)
            .env("MSB_PATH", &h.fake_msb.path)
            .env("AGENT_VM_DEBUG_CONFIG", "1")
            .env("GIT_CEILING_DIRECTORIES", env!("CARGO_TARGET_TMPDIR"))
            .current_dir(&wt_dir);
        cmd.args(args);
        run_with_timeout(cmd, Duration::from_secs(60))
    };

    let refused = run_in_wt(&["--image", &h.image, "shell"]);
    assert!(!refused.status.success());
    assert!(stderr_of(&refused).contains("org/wt-repo"));

    let approved = run_in_wt(&["config", "repos", "approve", "--expect", "org/wt-repo"]);
    assert!(approved.status.success(), "{}", stderr_of(&approved));

    let launched = run_in_wt(&["--image", &h.image, "shell"]);
    let launched_err = stderr_of(&launched);
    assert!(launched_err.contains(CONFIG_MARKER), "{launched_err}");
    assert!(
        launched_err.contains("==> GitHub repo scope (1): org/wt-repo"),
        "{launched_err}"
    );

    let logged = std::fs::read_to_string(&git_log).unwrap_or_default();
    assert!(
        !logged.contains("remote") && !logged.contains(".gitmodules") && !logged.contains("-C"),
        "launch must never spawn git for repo discovery, saw: {logged}"
    );
}

#[test]
fn narrowed_launch_scopes_approved_only_and_overrides_declined_per_launch() {
    let h = Harness::new();
    write_git_remotes(
        &h.project_root,
        &[
            ("a", "org/approved-1"),
            ("b", "org/approved-2"),
            ("c", "org/approved-3"),
            ("d", "org/declined"),
        ],
    );
    let approve = h.config_repos(&[
        "approve",
        "--expect",
        "org/approved-1",
        "--expect",
        "org/approved-2",
        "--expect",
        "org/approved-3",
    ]);
    assert!(approve.status.success(), "{}", stderr_of(&approve));
    let decline = h.config_repos(&["decline", "--expect", "org/declined"]);
    assert!(decline.status.success(), "{}", stderr_of(&decline));

    let manifest = h.github_repos_json();
    let store_before = std::fs::read(&manifest).unwrap();
    let meta_before = std::fs::metadata(&manifest).unwrap();

    // Every detected repository is decided: non-interactive launch succeeds with
    // scope only for the three approved repositories.
    let launch = h.launch(&[]);
    let stderr = stderr_of(&launch);
    assert!(stderr.contains(CONFIG_MARKER), "{stderr}");
    assert_eq!(
        repo_scope_line(&stderr),
        "==> GitHub repo scope (3): org/approved-1, org/approved-2, org/approved-3"
    );
    assert!(!stderr.contains("[y/N]"), "{stderr}");
    assert_eq!(std::fs::read(&manifest).unwrap(), store_before);
    let meta_after = std::fs::metadata(&manifest).unwrap();
    assert_eq!(meta_before.ino(), meta_after.ino());
    assert_eq!(
        meta_before.modified().unwrap(),
        meta_after.modified().unwrap()
    );

    // Explicit --repo grants the declined repository scope for this launch only,
    // writing nothing to the store.
    let overridden = h.launch(&["--repo", "org/declined"]);
    let overridden_stderr = stderr_of(&overridden);
    assert!(
        overridden_stderr.contains(CONFIG_MARKER),
        "{overridden_stderr}"
    );
    assert_eq!(
        repo_scope_line(&overridden_stderr),
        "==> GitHub repo scope (4): org/approved-1, org/approved-2, org/approved-3, org/declined"
    );
    assert_eq!(std::fs::read(&manifest).unwrap(), store_before);
    let meta_after_override = std::fs::metadata(&manifest).unwrap();
    assert_eq!(meta_before.ino(), meta_after_override.ino());
    assert_eq!(
        meta_before.modified().unwrap(),
        meta_after_override.modified().unwrap()
    );

    // Without the override the declined repository still gets no scope.
    let narrowed_again = h.launch(&[]);
    let narrowed_again_stderr = stderr_of(&narrowed_again);
    assert!(
        narrowed_again_stderr.contains(CONFIG_MARKER),
        "{narrowed_again_stderr}"
    );
    assert_eq!(
        repo_scope_line(&narrowed_again_stderr),
        "==> GitHub repo scope (3): org/approved-1, org/approved-2, org/approved-3"
    );

    // A fifth undecided detected repository refuses non-interactively before VM creation.
    let config_path = h.project_root.join(".git/config");
    let mut config = std::fs::read_to_string(&config_path).unwrap();
    config.push_str("[remote \"e\"]\n\turl = https://github.com/org/undecided.git\n");
    std::fs::write(&config_path, config).unwrap();

    let msb_before = h.msb_invocations();
    let refused = h.launch(&[]);
    assert!(!refused.status.success());
    let refused_stderr = stderr_of(&refused);
    assert!(
        refused_stderr.contains("undecided GitHub repositories detected"),
        "{refused_stderr}"
    );
    assert!(
        refused_stderr.contains("agent-vm config repos approve --expect org/undecided"),
        "{refused_stderr}"
    );
    assert!(
        refused_stderr.contains("agent-vm config repos decline --expect org/undecided"),
        "{refused_stderr}"
    );
    assert!(
        refused_stderr.contains("already declined (1): org/declined"),
        "{refused_stderr}"
    );
    assert!(!refused_stderr.contains(BOOT_BANNER), "{refused_stderr}");
    assert!(!refused_stderr.contains(CONFIG_MARKER), "{refused_stderr}");
    assert_eq!(h.msb_invocations(), format!("{msb_before}--version\n"));
    assert_eq!(std::fs::read(&manifest).unwrap(), store_before);
}

#[test]
fn interactive_launch_with_all_decided_shows_no_prompt_and_grants_approved_scope() {
    let h = Harness::new();
    write_git_remotes(
        &h.project_root,
        &[
            ("a", "org/approved-1"),
            ("b", "org/approved-2"),
            ("c", "org/approved-3"),
            ("d", "org/declined"),
        ],
    );
    assert!(
        h.config_repos(&[
            "approve",
            "--expect",
            "org/approved-1",
            "--expect",
            "org/approved-2",
            "--expect",
            "org/approved-3",
        ])
        .status
        .success()
    );
    assert!(
        h.config_repos(&["decline", "--expect", "org/declined"])
            .status
            .success()
    );

    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, INTERACTION)
        .expect("interactive launch with all decided repositories exits without prompting");
    let text = String::from_utf8_lossy(&output);
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {text}"
    );
    assert!(!text.contains("Selector:"), "{text}");
    assert!(!text.contains("require host approval"), "{text}");
    assert!(!text.contains("org/declined"), "{text}");
    assert!(!text.contains("declined GitHub repository"), "{text}");
    assert!(text.contains(CONFIG_MARKER), "{text}");
    assert_eq!(
        repo_scope_line(&text),
        "==> GitHub repo scope (3): org/approved-1, org/approved-2, org/approved-3"
    );
}

#[test]
fn interactive_launch_prompts_undecided_only_and_keeps_declined_out_of_scope() {
    let h = Harness::new();
    write_git_remotes(
        &h.project_root,
        &[
            ("a", "org/approved"),
            ("b", "org/declined"),
            ("c", "org/undecided"),
        ],
    );
    assert!(
        h.config_repos(&["approve", "--expect", "org/approved"])
            .status
            .success()
    );
    assert!(
        h.config_repos(&["decline", "--expect", "org/declined"])
            .status
            .success()
    );

    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    let printed = wait_selector_prompt(&mut pty);
    assert!(
        printed.contains("already approved (1): org/approved"),
        "{printed}"
    );
    assert!(printed.contains("new (undecided, 1):"), "{printed}");
    assert!(printed.contains("[ ] org/undecided"), "{printed}");
    assert!(!printed.contains("org/declined"), "{printed}");

    let (status, rest_str) = finish_selector(&mut pty, b" \x1b[B\r");
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {rest_str}"
    );
    assert!(!rest_str.contains("[y/N]"), "{rest_str}");
    assert!(rest_str.contains(PASTE_DISABLE), "{rest_str}");
    assert!(
        rest_str.contains("==> approved GitHub repository org/undecided"),
        "{rest_str}"
    );
    assert_eq!(
        repo_scope_line(&rest_str),
        "==> GitHub repo scope (2): org/approved, org/undecided"
    );
    assert!(rest_str.contains(SELECTOR_PROMPT), "{rest_str}");
}

#[test]
fn interactive_prompt_reconciles_decisions_changed_while_prompting() {
    let h = Harness::new();
    write_git_remotes(
        &h.project_root,
        &[
            ("a", "org/approved-1"),
            ("b", "org/approved-2"),
            ("d", "org/declined"),
            ("u", "org/undecided"),
        ],
    );
    assert!(
        h.config_repos(&[
            "approve",
            "--expect",
            "org/approved-1",
            "--expect",
            "org/approved-2",
        ])
        .status
        .success()
    );
    assert!(
        h.config_repos(&["decline", "--expect", "org/declined"])
            .status
            .success()
    );

    // While the launch prompt is open, decline an approved repository.
    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    let declined_during_prompt = h.config_repos(&["decline", "--expect", "org/approved-2"]);
    assert!(
        declined_during_prompt.status.success(),
        "{}",
        stderr_of(&declined_during_prompt)
    );
    let (_, output) = finish_selector(&mut pty, b" \x1b[B\r");
    assert!(!output.contains("[y/N]"), "{output}");
    assert!(
        output.contains("==> approved GitHub repository org/undecided"),
        "{output}"
    );
    assert_eq!(
        repo_scope_line(&output),
        "==> GitHub repo scope (2): org/approved-1, org/undecided"
    );
    assert!(output.contains(CONFIG_MARKER), "{output}");

    // While the next prompt is open, revoke another approved repository; the launch
    // must fail closed because a detected repository is undecided again.
    let config_path = h.project_root.join(".git/config");
    let mut config = std::fs::read_to_string(&config_path).unwrap();
    config.push_str("[remote \"v\"]\n\turl = https://github.com/org/revoked-undecided.git\n");
    std::fs::write(&config_path, config).unwrap();

    let mut cmd = h.base_cmd();
    cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut cmd, SELECTOR_PROMPT.as_bytes(), selector_stdio())
        .expect("spawn pty");
    wait_selector_prompt(&mut pty);
    let revoked_during_prompt = h.config_repos(&["revoke", "org/approved-1"]);
    assert!(
        revoked_during_prompt.status.success(),
        "{}",
        stderr_of(&revoked_during_prompt)
    );
    let (_, output) = finish_selector(&mut pty, b" \x1b[B\r");
    assert!(!output.contains("[y/N]"), "{output}");
    assert!(
        output.contains("GitHub repository decisions changed while prompting"),
        "{output}"
    );
    assert!(output.contains("org/approved-1"), "{output}");
    assert!(output.contains("no VM was started"), "{output}");
    assert!(!output.contains(CONFIG_MARKER), "{output}");
}

#[test]
fn config_repos_decline_lifecycle_show_doctor_and_v1_refusal() {
    let h = Harness::new();
    let git = h.project_root.join(".git");
    std::fs::create_dir_all(&git).unwrap();
    std::fs::write(
        git.join("config"),
        "[remote \"a\"]\n\turl = https://github.com/org/approved.git\n\
         [remote \"d\"]\n\turl = https://github.com/org/declined.git\n\
         [remote \"u\"]\n\turl = https://github.com/org/undecided.git\n",
    )
    .unwrap();

    // A duplicate --expect is a usage error and creates nothing.
    let dup = h.config_repos(&[
        "decline",
        "--expect",
        "org/declined",
        "--expect",
        "ORG/DECLINED",
    ]);
    assert_eq!(dup.status.code(), Some(2));
    assert!(!h.github_repos_json().exists());

    // Decline requires --expect.
    let missing = h.config_repos(&["decline"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(!h.github_repos_json().exists());

    // Decline two slugs, one detected and one not; each is announced.
    let decline = h.config_repos(&[
        "decline",
        "--expect",
        "org/declined",
        "--expect",
        "org/extra-declined",
    ]);
    assert!(decline.status.success(), "{}", stderr_of(&decline));
    let decline_out = stdout_of(&decline);
    assert!(
        decline_out.contains("==> declined GitHub repository org/declined"),
        "{decline_out}"
    );
    assert!(
        decline_out.contains("==> declined GitHub repository org/extra-declined"),
        "{decline_out}"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    assert_eq!(manifest["version"], 2);
    assert_eq!(
        manifest["repos"],
        serde_json::json!([
            {"slug": "org/declined", "decision": "declined", "decided_ms": manifest["repos"][0]["decided_ms"]},
            {"slug": "org/extra-declined", "decision": "declined", "decided_ms": manifest["repos"][1]["decided_ms"]}
        ])
    );

    // show lists declined entries with provenance and keeps undecided additions.
    let show = h.config_repos(&["show"]);
    assert!(show.status.success(), "{}", stderr_of(&show));
    let show_out = stdout_of(&show);
    assert!(
        show_out.contains("(approved: 0, declined: 2, mode 0600)"),
        "{show_out}"
    );
    assert!(
        show_out.contains("declined: org/declined (declined_ms=")
            && show_out.contains("remote \"d\" in .git/config"),
        "{show_out}"
    );
    assert!(
        show_out.contains("declined: org/extra-declined"),
        "{show_out}"
    );
    let additions_show = show_out
        .split_once("undecided additions")
        .map(|(_, rest)| {
            rest.split_once("declined detected")
                .map_or(rest, |(before, _)| before)
        })
        .unwrap_or("");
    assert!(additions_show.contains("org/approved"), "{show_out}");
    assert!(additions_show.contains("org/undecided"), "{show_out}");
    assert!(!additions_show.contains("org/declined"), "{show_out}");

    // doctor lists declined entries with provenance and undecided additions.
    let mut doc_cmd = h.base_cmd();
    doc_cmd.arg("doctor");
    let doc = run_with_timeout(doc_cmd, Duration::from_secs(60));
    assert!(doc.status.success(), "{}", stderr_of(&doc));
    let doc_out = stdout_of(&doc);
    assert!(
        doc_out.contains("(approved: 0, declined: 2, mode 0600)"),
        "{doc_out}"
    );
    assert!(
        doc_out.contains("declined: org/declined (declined_ms=")
            && doc_out.contains("remote \"d\" in .git/config"),
        "{doc_out}"
    );
    let detected_line = doc_out
        .lines()
        .find(|line| line.starts_with("detected (undecided):"))
        .unwrap_or("");
    assert!(detected_line.contains("org/approved"), "{doc_out}");
    assert!(detected_line.contains("org/undecided"), "{doc_out}");
    assert!(!detected_line.contains("org/declined"), "{doc_out}");

    // approve overrides a prior decline and removes the declined entry.
    let approve = h.config_repos(&["approve", "--expect", "org/declined"]);
    assert!(approve.status.success(), "{}", stderr_of(&approve));
    assert!(
        stdout_of(&approve).contains("==> approved GitHub repository org/declined"),
        "{}",
        stdout_of(&approve)
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    let declined: Vec<_> = manifest["repos"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["slug"] == "org/declined")
        .collect();
    assert_eq!(declined.len(), 1);
    assert_eq!(declined[0]["decision"], "approved");

    // revoke clears a declined entry, making a detected repo undecided again.
    let decline_u = h.config_repos(&["decline", "--expect", "org/undecided"]);
    assert!(decline_u.status.success(), "{}", stderr_of(&decline_u));
    let revoke_u = h.config_repos(&["revoke", "org/undecided"]);
    assert!(revoke_u.status.success(), "{}", stderr_of(&revoke_u));
    let show_after = stdout_of(&h.config_repos(&["show"]));
    assert!(show_after.contains("undecided additions"), "{show_after}");
    assert!(show_after.contains("org/undecided"), "{show_after}");

    // A v1 manifest is refused as older and is not rewritten.
    let v2_manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(h.github_repos_json()).unwrap()).unwrap();
    let v1 = format!(
        r#"{{"version":1,"project":"{}","repos":[{{"slug":"org/old","approved_ms":1}}]}}"#,
        v2_manifest["project"].as_str().unwrap()
    );
    std::fs::write(h.github_repos_json(), &v1).unwrap();
    let refused = h.config_repos(&["approve", "--expect", "org/new"]);
    assert!(!refused.status.success());
    let refused_err = stderr_of(&refused);
    assert!(refused_err.contains("version 1"), "{refused_err}");
    assert!(
        refused_err.contains("move github-repos.json aside"),
        "{refused_err}"
    );
    assert_eq!(std::fs::read_to_string(h.github_repos_json()).unwrap(), v1);
}
