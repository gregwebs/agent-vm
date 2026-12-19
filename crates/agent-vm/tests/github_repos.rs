//! Boot-free integration and PTY harness for host-managed GitHub repository
//! allow-list authority and pure-Rust git metadata scanning (#801).

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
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

use pty::{Pty, PtyOutput, PtyStdio};
use support::run_with_timeout;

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

    fn base_cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agent-vm"));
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

fn answer_pty(pty: &mut Pty, reply: &str) -> (std::process::ExitStatus, String) {
    let mut output = Vec::new();
    let start = std::time::Instant::now();
    loop {
        pty.write_all(reply.as_bytes());
        match pty.wait_for_exit(&mut output, Duration::from_millis(50)) {
            Ok(status) => return (status, String::from_utf8_lossy(&output).into_owned()),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                assert!(
                    start.elapsed() < INTERACTION,
                    "the child never consumed the answer within {INTERACTION:?}: {error}"
                );
            }
            Err(error) => panic!("driving the pty answer: {error}"),
        }
    }
}

#[test]
fn interactive_pty_decline_and_approve_flow() {
    let h = Harness::new();
    write_git_remote(&h.project_root, "https://github.com/org/app.git");

    // 1. Decline on PTY: nothing saved, no boot banner.
    let mut decline_cmd = h.base_cmd();
    decline_cmd.args(["--image", &h.image, "shell"]);
    let stdio = PtyStdio {
        stdout: PtyOutput::Terminal,
        stderr: PtyOutput::Terminal,
    };
    let mut pty =
        Pty::spawn_controlling(&mut decline_cmd, b"[y/N] ", stdio.clone()).expect("spawn pty");
    let printed = pty.wait_for_prompt(INTERACTION).expect("prompt appears");
    let printed_str = String::from_utf8_lossy(&printed).into_owned();
    assert!(printed_str.contains("org/app"), "{printed_str}");
    assert!(!printed_str.contains(BOOT_BANNER), "{printed_str}");
    let (status, rest) = answer_pty(&mut pty, "n\n");
    assert!(!status.success());
    assert!(!rest.contains(BOOT_BANNER), "{rest}");
    assert!(!rest.contains(CONFIG_MARKER), "{rest}");
    assert!(!h.github_repos_json().exists());

    // 2. Approve on PTY: persists github-repos.json and continues past CONFIG_MARKER.
    let mut approve_cmd = h.base_cmd();
    approve_cmd.args(["--image", &h.image, "shell"]);
    let mut pty = Pty::spawn_controlling(&mut approve_cmd, b"[y/N] ", stdio).expect("spawn pty");
    let _ = pty.wait_for_prompt(INTERACTION).expect("prompt appears");
    let (_, rest_str) = answer_pty(&mut pty, "y\n");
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
    let stdio = PtyStdio {
        stdout: PtyOutput::Terminal,
        stderr: PtyOutput::Terminal,
    };
    let mut pty = Pty::spawn_controlling(&mut cmd, b"[y/N] ", stdio).expect("spawn pty");
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, INTERACTION)
        .expect("interactive launch with all decided repositories exits without prompting");
    let text = String::from_utf8_lossy(&output);
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {text}"
    );
    assert!(!text.contains("[y/N]"), "{text}");
    assert!(!text.contains("require host approval"), "{text}");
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
    let stdio = PtyStdio {
        stdout: PtyOutput::Terminal,
        stderr: PtyOutput::Terminal,
    };
    let mut pty = Pty::spawn_controlling(&mut cmd, b"[y/N] ", stdio).expect("spawn pty");
    let printed = pty.wait_for_prompt(INTERACTION).expect("prompt appears");
    let printed_str = String::from_utf8_lossy(&printed);
    assert!(
        printed_str.contains("already approved (1): org/approved"),
        "{printed_str}"
    );
    assert!(printed_str.contains("new (undecided, 1):"), "{printed_str}");
    assert!(printed_str.contains("+ org/undecided"), "{printed_str}");
    assert!(!printed_str.contains("org/declined"), "{printed_str}");

    let (status, rest) = answer_pty(&mut pty, "y\n");
    let rest_str = rest;
    assert!(
        !status.success(),
        "fake runtime never completes a VM: {rest_str}"
    );
    assert!(
        rest_str.contains("==> approved GitHub repository org/undecided"),
        "{rest_str}"
    );
    assert_eq!(
        repo_scope_line(&rest_str),
        "==> GitHub repo scope (2): org/approved, org/undecided"
    );
    assert!(!rest_str.contains("[y/N]"), "{rest_str}");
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
    let stdio = PtyStdio {
        stdout: PtyOutput::Terminal,
        stderr: PtyOutput::Terminal,
    };
    let mut pty = Pty::spawn_controlling(&mut cmd, b"[y/N] ", stdio).expect("spawn pty");
    let _ = pty.wait_for_prompt(INTERACTION).expect("prompt appears");
    let declined_during_prompt = h.config_repos(&["decline", "--expect", "org/approved-2"]);
    assert!(
        declined_during_prompt.status.success(),
        "{}",
        stderr_of(&declined_during_prompt)
    );
    let (_, output) = answer_pty(&mut pty, "y\n");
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
    let stdio = PtyStdio {
        stdout: PtyOutput::Terminal,
        stderr: PtyOutput::Terminal,
    };
    let mut pty = Pty::spawn_controlling(&mut cmd, b"[y/N] ", stdio).expect("spawn pty");
    let _ = pty.wait_for_prompt(INTERACTION).expect("prompt appears");
    let revoked_during_prompt = h.config_repos(&["revoke", "org/approved-1"]);
    assert!(
        revoked_during_prompt.status.success(),
        "{}",
        stderr_of(&revoked_during_prompt)
    );
    let (_, output) = answer_pty(&mut pty, "y\n");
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
