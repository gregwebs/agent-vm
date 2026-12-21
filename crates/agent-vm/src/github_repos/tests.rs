use std::collections::BTreeSet;
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Barrier};

use super::parse::{DetectedRepo, parse_github_slug, scan_dir, scan_roots};
use super::prompt::{self, MAX_PROMPT_REPOS};
use super::store::{
    Damage, GithubRepoStore, LOCK_FILE, Problem, ReadOutcome, RepoDecision, RevokeOutcome,
    RevokeTarget, WriteError,
};
use super::{
    GITHUB_REPOS_FILE, InteractiveApproveOutcome, LaunchRepoInputs, MAX_APPROVED_REPOS_PER_PROJECT,
    MAX_DETECTED_REPOS, MAX_GIT_CONFIG_LINES, MAX_GIT_METADATA_FILE_BYTES,
    MAX_GITHUB_REPOS_STORE_BYTES, MAX_OWNER_BYTES, MAX_REPO_NAME_BYTES, MAX_REPO_SLUG_BYTES,
    RepoGateDecision, RepoGateFacts, RepoSlug, all_detected_decided, approve_interactive,
    ascii_slugs_equal, doctor_section_from, git_config_lines_within_limit, repo_gate_decision,
    repo_slug_bytes_valid, repo_store_within_limits, resolve_for_launch_with,
};
use crate::config_authority::AuthorityRefusal;
use crate::config_pins::prompt::{
    ApprovalTerminal, DEFAULT_TERMINAL_COLUMNS, DEFAULT_TERMINAL_ROWS, TerminalSize,
};
use crate::mount::{self, MountContext};
use crate::one_line;
use crate::project::ProjectDir;
use crate::terminal_keys::Key;

#[path = "../../tests/support/screen.rs"]
mod screen;

use screen::BoundedScreen;

fn slug(s: &str) -> RepoSlug {
    RepoSlug::parse(s).unwrap_or_else(|e| panic!("valid slug {s:?}: {e}"))
}

fn temp_project() -> (tempfile::TempDir, ProjectDir) {
    let dir = tempfile::tempdir().unwrap();
    let project = ProjectDir::from_path_for_tests(dir.path()).unwrap();
    (dir, project)
}

fn mkfifo(path: &std::path::Path) {
    let c_path = std::ffi::CString::new(path.to_str().expect("utf8 path")).unwrap();
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", io::Error::last_os_error());
}

fn test_mount_context(mount_store: &std::path::Path, home: &std::path::Path) -> MountContext {
    MountContext {
        mount_store: mount_store.to_path_buf(),
        authority_home: Some(home.to_path_buf()),
        account_home: None,
        host_home: Some(home.to_path_buf()),
        core_guest_mounts: Vec::new(),
        core_host_sources: Vec::new(),
        persisted_home: crate::guest_home::PersistedHome::none(),
        stores: Vec::new(),
        trusted_sources: Vec::new(),
        project_store: None,
    }
}

struct FakeTerminal {
    keys: std::collections::VecDeque<Key>,
    key_error_on_call: Option<usize>,
    foreground_fail_on_call: Option<usize>,
    foreground_calls: usize,
    read_calls: usize,
    key_reads: usize,
    raw_enters: usize,
    raw_leaves: usize,
    raw_active: bool,
    paste_enabled: bool,
    raw_leave_fails: bool,
    flushed_input: bool,
    columns: Option<u16>,
    rows: u16,
    size_error: bool,
    size_calls: usize,
    size_sequence: std::collections::VecDeque<TerminalSize>,
    input_pending_responses: std::collections::VecDeque<bool>,
    input_pending_calls: usize,
}

impl FakeTerminal {
    fn keys(keys: &[Key]) -> Self {
        Self {
            keys: keys.iter().copied().collect(),
            key_error_on_call: None,
            foreground_fail_on_call: None,
            foreground_calls: 0,
            read_calls: 0,
            key_reads: 0,
            raw_enters: 0,
            raw_leaves: 0,
            raw_active: false,
            paste_enabled: false,
            raw_leave_fails: false,
            flushed_input: false,
            columns: Some(DEFAULT_TERMINAL_COLUMNS),
            rows: DEFAULT_TERMINAL_ROWS,
            size_error: false,
            size_calls: 0,
            size_sequence: std::collections::VecDeque::new(),
            input_pending_responses: std::collections::VecDeque::new(),
            input_pending_calls: 0,
        }
    }

    fn failing_foreground_at(call: usize) -> Self {
        let mut term = Self::keys(&[]);
        term.foreground_fail_on_call = Some(call);
        term
    }

    fn failing_key_at(mut self, call: usize) -> Self {
        self.key_error_on_call = Some(call);
        self
    }

    fn failing_raw_restore(mut self) -> Self {
        self.raw_leave_fails = true;
        self
    }

    fn with_columns(mut self, columns: Option<u16>) -> Self {
        self.columns = columns;
        self
    }

    fn with_rows(mut self, rows: u16) -> Self {
        self.rows = rows;
        self
    }

    fn with_size_error(mut self) -> Self {
        self.size_error = true;
        self
    }

    fn with_input_pending_sequence(mut self, responses: &[bool]) -> Self {
        self.input_pending_responses = responses.iter().copied().collect();
        self
    }

    fn with_size_sequence(mut self, sizes: &[TerminalSize]) -> Self {
        self.size_sequence = sizes.iter().copied().collect();
        self
    }
}

impl Drop for FakeTerminal {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(!self.raw_active, "raw mode left active after the selector");
            assert!(
                !self.paste_enabled,
                "bracketed paste left enabled after the selector"
            );
        }
    }
}

impl ApprovalTerminal for FakeTerminal {
    fn verify_foreground(&mut self) -> io::Result<()> {
        self.foreground_calls += 1;
        if self.foreground_fail_on_call == Some(self.foreground_calls) {
            return Err(io::Error::other("not in foreground"));
        }
        Ok(())
    }

    fn discard_pending_input(&mut self) -> io::Result<()> {
        self.flushed_input = true;
        Ok(())
    }

    fn read_answer(&mut self) -> io::Result<crate::config_pins::prompt::Answer> {
        self.read_calls += 1;
        panic!("the GitHub selector must not ask a [y/N] summary question")
    }

    fn enter_raw_mode(&mut self) -> io::Result<()> {
        assert!(!self.raw_active, "raw mode entered twice without restore");
        self.raw_enters += 1;
        self.raw_active = true;
        self.paste_enabled = true;
        Ok(())
    }

    fn leave_raw_mode(&mut self) -> io::Result<()> {
        self.raw_leaves += 1;
        self.raw_active = false;
        self.paste_enabled = false;
        if self.raw_leave_fails {
            return Err(io::Error::other("restore failed"));
        }
        Ok(())
    }

    fn read_key(&mut self) -> io::Result<Key> {
        self.key_reads += 1;
        if self.key_error_on_call == Some(self.key_reads) {
            return Err(io::Error::other("key read failed"));
        }
        Ok(self.keys.pop_front().unwrap_or(Key::Eof))
    }

    fn terminal_size(&mut self) -> io::Result<TerminalSize> {
        self.size_calls += 1;
        if self.size_error {
            return Err(io::Error::other("terminal size ioctl failed"));
        }
        if let Some(size) = self.size_sequence.pop_front() {
            return Ok(size);
        }
        Ok(TerminalSize {
            rows: self.rows,
            cols: self.columns.unwrap_or(0),
        })
    }

    fn input_pending(&mut self) -> io::Result<bool> {
        self.input_pending_calls += 1;
        Ok(self.input_pending_responses.pop_front().unwrap_or(false))
    }
}

// ── Verus-erased kernel oracle tests ─────────────────────────────────────────

fn oracle_repo_slug_valid(raw: &[u8]) -> bool {
    if raw.is_empty() || raw.len() > MAX_REPO_SLUG_BYTES {
        return false;
    }
    let slash_positions: Vec<usize> = raw
        .iter()
        .enumerate()
        .filter_map(|(i, &b)| (b == b'/').then_some(i))
        .collect();
    if slash_positions.len() != 1 {
        return false;
    }
    let slash = slash_positions[0];
    let owner = &raw[..slash];
    let repo = &raw[slash + 1..];
    if owner.is_empty()
        || owner.len() > MAX_OWNER_BYTES
        || repo.is_empty()
        || repo.len() > MAX_REPO_NAME_BYTES
    {
        return false;
    }
    if owner == b"." || owner == b".." || repo == b"." || repo == b".." {
        return false;
    }
    let owner_ok = owner
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_');
    let repo_ok = repo
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_' || *b == b'.');
    owner_ok && repo_ok
}

#[test]
fn repo_slug_bytes_valid_matches_oracle() {
    let max_owner = "a".repeat(MAX_OWNER_BYTES);
    let over_owner = "a".repeat(MAX_OWNER_BYTES + 1);
    let max_repo = "r".repeat(MAX_REPO_NAME_BYTES);
    let over_repo = "r".repeat(MAX_REPO_NAME_BYTES + 1);
    let cases = [
        "".to_owned(),
        "owner".to_owned(),
        "/repo".to_owned(),
        "owner/".to_owned(),
        "owner/repo/extra".to_owned(),
        "o_w-n1/r.e_p-2".to_owned(),
        "o.wner/repo".to_owned(),
        "./repo".to_owned(),
        "../repo".to_owned(),
        "owner/.".to_owned(),
        "owner/..".to_owned(),
        "owner/...".to_owned(),
        "owner/repo.git".to_owned(),
        "owner/repo?x=1".to_owned(),
        "owner/repo#frag".to_owned(),
        "owner/repo\\x".to_owned(),
        "owner/repo%2f".to_owned(),
        "owner/repo\n".to_owned(),
        "owner/repo\0".to_owned(),
        "owner/repo space".to_owned(),
        format!("{max_owner}/{max_repo}"),
        format!("{over_owner}/repo"),
        format!("owner/{over_repo}"),
    ];
    for case in cases {
        assert_eq!(
            repo_slug_bytes_valid(case.as_bytes()),
            oracle_repo_slug_valid(case.as_bytes()),
            "mismatch on {case:?}"
        );
    }
    assert_eq!(format!("{max_owner}/{max_repo}").len(), MAX_REPO_SLUG_BYTES);
    assert!(repo_slug_bytes_valid(
        format!("{max_owner}/{max_repo}").as_bytes()
    ));
}

#[test]
fn repo_gate_decision_matches_32_row_table() {
    for bits in 0_u8..32 {
        let no_git = (bits & 1) != 0;
        let cap_exceeded = (bits & 2) != 0;
        let detected_count = usize::from((bits & 4) != 0);
        let undecided_count = usize::from((bits & 8) != 0);
        let store_usable = (bits & 16) != 0;

        let facts = RepoGateFacts {
            no_git,
            cap_exceeded,
            detected_count,
            undecided_count,
            store_usable,
        };
        let expected = if no_git {
            RepoGateDecision::SkipDetection
        } else if cap_exceeded {
            RepoGateDecision::CapExceeded
        } else if detected_count == 0 {
            RepoGateDecision::NoneDetected
        } else if !store_usable {
            RepoGateDecision::RefuseStoreProblem
        } else if undecided_count == 0 {
            RepoGateDecision::AllowDecided
        } else {
            RepoGateDecision::RequireDecision
        };
        assert_eq!(repo_gate_decision(facts), expected, "bits={bits:#07b}");
    }
}

#[test]
fn all_detected_decided_and_limits_match_oracle() {
    for mask in 0_u8..16 {
        for len in 0..=4 {
            let flags: Vec<bool> = (0..len).map(|i| (mask & (1 << i)) != 0).collect();
            assert_eq!(
                all_detected_decided(&flags),
                flags.iter().all(|&b| b),
                "flags={flags:?}"
            );
        }
    }
    assert!(ascii_slugs_equal(b"Owner/Repo", b"owner/repo"));
    assert!(!ascii_slugs_equal(b"Owner/Repo", b"owner/other"));
    assert!(repo_store_within_limits(
        MAX_APPROVED_REPOS_PER_PROJECT,
        MAX_GITHUB_REPOS_STORE_BYTES
    ));
    assert!(!repo_store_within_limits(
        MAX_APPROVED_REPOS_PER_PROJECT + 1,
        1
    ));
    assert!(!repo_store_within_limits(
        1,
        MAX_GITHUB_REPOS_STORE_BYTES + 1
    ));
    assert!(git_config_lines_within_limit(MAX_GIT_CONFIG_LINES));
    assert!(!git_config_lines_within_limit(MAX_GIT_CONFIG_LINES + 1));
}

// ── parse_github_slug & RepoSlug ─────────────────────────────────────────────

#[test]
fn parse_github_slug_https_with_and_without_dot_git() {
    assert_eq!(
        parse_github_slug("https://github.com/wirenboard/agent-vm.git"),
        Some(slug("wirenboard/agent-vm"))
    );
    assert_eq!(
        parse_github_slug("https://github.com/wirenboard/agent-vm"),
        Some(slug("wirenboard/agent-vm"))
    );
    assert_eq!(
        parse_github_slug("https://github.com/wirenboard/agent-vm/tree/main"),
        Some(slug("wirenboard/agent-vm"))
    );
    assert_eq!(
        parse_github_slug("http://github.com/o/r.git"),
        Some(slug("o/r"))
    );
    assert_eq!(
        parse_github_slug("https://GITHUB.COM./Owner/Repo.git"),
        Some(slug("Owner/Repo"))
    );
    assert_eq!(
        parse_github_slug("https://user@github.com:443/o/r.git"),
        Some(slug("o/r"))
    );
}

#[test]
fn parse_github_slug_scp_and_scheme_forms() {
    assert_eq!(
        parse_github_slug("git@github.com:wirenboard/agent-vm.git"),
        Some(slug("wirenboard/agent-vm"))
    );
    assert_eq!(
        parse_github_slug("git@github.com:wirenboard/agent-vm"),
        Some(slug("wirenboard/agent-vm"))
    );
    assert_eq!(
        parse_github_slug("ssh://git@github.com/wirenboard/agent-vm.git"),
        Some(slug("wirenboard/agent-vm"))
    );
    assert_eq!(
        parse_github_slug("ssh://git@github.com:22/wirenboard/agent-vm"),
        Some(slug("wirenboard/agent-vm"))
    );
    assert_eq!(
        parse_github_slug("git://github.com/owner/repo.git"),
        Some(slug("owner/repo"))
    );
    assert_eq!(
        parse_github_slug("git+ssh://git@github.com/owner/repo.git"),
        Some(slug("owner/repo"))
    );
    assert_eq!(
        parse_github_slug("git+https://github.com/owner/repo.git"),
        Some(slug("owner/repo"))
    );
}

#[test]
fn parse_github_slug_rejects_non_github_and_invalid_urls() {
    assert_eq!(parse_github_slug("https://gitlab.com/o/r"), None);
    assert_eq!(
        parse_github_slug("https://example.com/github.com/o/r"),
        None
    );
    assert_eq!(parse_github_slug("https://github.com/o/r?token=x"), None);
    assert_eq!(parse_github_slug("https://github.com/o/r#frag"), None);
    assert_eq!(parse_github_slug("git@github.com:o/r?x=1"), None);
    assert_eq!(parse_github_slug("file:///github.com/o/r"), None);
    assert_eq!(parse_github_slug(""), None);
    assert_eq!(parse_github_slug("not a url"), None);
}

#[test]
fn parse_github_slug_handles_dot_git_only_once() {
    assert_eq!(
        parse_github_slug("https://github.com/o/repo.git.git"),
        Some(slug("o/repo.git"))
    );
}

#[test]
fn parse_github_slug_rejects_empty_and_traversal_segments() {
    assert_eq!(parse_github_slug("https://github.com/"), None);
    assert_eq!(parse_github_slug("https://github.com/owner"), None);
    assert_eq!(parse_github_slug("https://github.com/owner/"), None);
    assert_eq!(parse_github_slug("https://github.com//repo"), None);
    assert_eq!(parse_github_slug("https://github.com/owner/.git"), None);
    assert_eq!(parse_github_slug("https://github.com/../attacker"), None);
    assert_eq!(parse_github_slug("https://github.com/owner/.."), None);
    assert_eq!(parse_github_slug("https://github.com/./repo"), None);
    assert_eq!(parse_github_slug("https://github.com/owner/."), None);
    assert_eq!(parse_github_slug("git@github.com:../attacker.git"), None);
}

#[test]
fn repo_slug_case_insensitive_dedup() {
    let mut set = BTreeSet::new();
    set.insert(slug("Owner/Repo"));
    assert!(!set.insert(slug("owner/repo")));
    assert_eq!(set.len(), 1);
    assert_eq!(set.iter().next().unwrap().as_str(), "Owner/Repo");
}

// ── INI parser, worktrees, and migrated scan tests ───────────────────────────

#[test]
fn parser_handles_git_config_syntax_constructs() {
    let dir = tempfile::tempdir().unwrap();
    let git_dir = dir.path().join(".git");
    std::fs::create_dir(&git_dir).unwrap();
    let mut bytes = Vec::from(&b"\xEF\xBB\xBF"[..]);
    bytes.extend_from_slice(
        b"# full line comment\r\n\
          ; semicolon comment\r\n\
          [core]\r\n\
          \tbare = false\r\n\
          \tcomment = ignored \\\r\n\
          [remote \"smuggled\"] url = https://github.com/evil/smuggled.git\r\n\
          [REMOTE \"origin\"] url = \"https://github.com/org/\"\\\r\n\
          app.git # trailing comment\r\n\
          \tpushurl = git@github.com:org/app-push.git\r\n\
          \tflagonly\r\n\
          [remote.legacy]\r\n\
          \turl = https://github.com/org/legacy.git ; comment\r\n\
          [remote]\r\n\
          \turl = https://github.com/ignored/no-subsection.git\r\n",
    );
    std::fs::write(git_dir.join("config"), bytes).unwrap();
    std::fs::write(
        dir.path().join(".gitmodules"),
        "[submodule \"sub\"]\n\tpath = sub\n\turl = \"https://github.com/org/sub.git\"\n",
    )
    .unwrap();

    let scan = scan_dir(dir.path(), None);
    assert!(scan.warnings.is_empty(), "{:?}", scan.warnings);
    assert!(!scan.cap_exceeded);
    let found: Vec<&str> = scan.detected.iter().map(|d| d.slug.as_str()).collect();
    assert_eq!(
        found,
        vec!["org/app", "org/app-push", "org/legacy", "org/sub"]
    );
}

#[test]
fn parser_handles_linked_worktree_commondir_and_config_worktree() {
    let root = tempfile::tempdir().unwrap();
    let common = root.path().join("repo.git");
    let wt_git = common.join("worktrees").join("wt1");
    let wt = root.path().join("wt1");
    std::fs::create_dir_all(&wt_git).unwrap();
    std::fs::create_dir_all(&wt).unwrap();
    std::fs::write(
        common.join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/org/common-app.git\n",
    )
    .unwrap();
    std::fs::write(
        wt_git.join("config.worktree"),
        "[remote \"wt\"]\n\turl = https://github.com/org/wt-only.git\n",
    )
    .unwrap();
    std::fs::write(wt_git.join("commondir"), "../..\n").unwrap();
    std::fs::write(
        wt.join(".git"),
        format!(
            "gitdir: {}\n",
            wt_git.canonicalize().unwrap().to_str().unwrap()
        ),
    )
    .unwrap();

    let scan = scan_dir(&wt, None);
    assert!(scan.warnings.is_empty(), "{:?}", scan.warnings);
    let slugs: Vec<&str> = scan.detected.iter().map(|d| d.slug.as_str()).collect();
    assert_eq!(slugs, vec!["org/common-app", "org/wt-only"]);
}

#[test]
fn parser_handles_separate_git_dir_without_commondir() {
    let root = tempfile::tempdir().unwrap();
    let separate = root.path().join("separate.git");
    let work = root.path().join("work");
    std::fs::create_dir(&separate).unwrap();
    std::fs::create_dir(&work).unwrap();
    std::fs::write(
        separate.join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/org/separate-repo.git\n",
    )
    .unwrap();
    std::fs::write(work.join(".git"), "gitdir: ../separate.git\n").unwrap();

    let scan = scan_dir(&work, None);
    assert!(scan.warnings.is_empty(), "{:?}", scan.warnings);
    let slugs: Vec<&str> = scan.detected.iter().map(|d| d.slug.as_str()).collect();
    assert_eq!(slugs, vec!["org/separate-repo"]);
}

#[test]
fn detect_github_repos_includes_submodules() {
    let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("CARGO_MANIFEST_DIR has two parents")
        .to_path_buf();
    if !workspace_root.join(".gitmodules").is_file() {
        return;
    }
    let scan = scan_roots(&workspace_root, std::iter::empty());
    assert!(
        scan.detected
            .iter()
            .any(|d| d.slug == slug("gregwebs/microsandbox")),
        "expected gregwebs/microsandbox in {:?}",
        scan.detected
    );
}

#[test]
fn github_scan_reads_prepared_fork_data_not_exclusions() {
    let source = tempfile::tempdir().unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(source.path())
        .status()
        .unwrap();
    Command::new("git")
        .args([
            "remote",
            "add",
            "origin",
            "https://github.com/example/visible.git",
        ])
        .current_dir(source.path())
        .status()
        .unwrap();
    std::fs::write(
        source.path().join(".gitmodules"),
        "[submodule \"sub\"]\n path = sub\n url = https://github.com/example/submodule.git\n",
    )
    .unwrap();
    let project = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();

    for (exclusions, expect_origin, expect_submodule) in [
        (vec![], true, true),
        (vec![".git"], false, true),
        (vec![".git/config"], false, true),
        (vec![".gitmodules"], true, false),
    ] {
        let store = tempfile::tempdir().unwrap();
        let mut raw = format!("{}:/guest:fork", source.path().to_str().unwrap());
        for exclusion in &exclusions {
            raw.push_str(&format!(":exclude={exclusion}"));
        }
        let plan = mount::prepare(
            mount::parse_extra_mounts(&[raw]).unwrap(),
            &test_mount_context(store.path(), home.path()),
        )
        .unwrap();
        let scan = scan_roots(project.path(), plan.repo_scan_roots.iter());
        assert_eq!(
            scan.detected
                .iter()
                .any(|d| d.slug == slug("example/visible")),
            expect_origin,
            "exclusions={exclusions:?}: {:?}",
            scan.detected
        );
        assert_eq!(
            scan.detected
                .iter()
                .any(|d| d.slug == slug("example/submodule")),
            expect_submodule,
            "exclusions={exclusions:?}: {:?}",
            scan.detected
        );
    }
}

#[test]
fn github_scan_reuses_committed_data_after_source_mutation() {
    let source = tempfile::tempdir().unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(source.path())
        .status()
        .unwrap();
    Command::new("git")
        .args([
            "remote",
            "add",
            "origin",
            "https://github.com/example/visible.git",
        ])
        .current_dir(source.path())
        .status()
        .unwrap();
    let project = tempfile::tempdir().unwrap();
    let store = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let raw = format!("{}:/guest:fork", source.path().to_str().unwrap());
    let context = test_mount_context(store.path(), home.path());
    let first = mount::prepare(
        mount::parse_extra_mounts(std::slice::from_ref(&raw)).unwrap(),
        &context,
    )
    .unwrap();
    assert!(
        scan_roots(project.path(), first.repo_scan_roots.iter())
            .detected
            .iter()
            .any(|d| d.slug == slug("example/visible"))
    );

    std::fs::remove_dir_all(source.path()).unwrap();
    let reused = mount::prepare(mount::parse_extra_mounts(&[raw]).unwrap(), &context).unwrap();
    let scan = scan_roots(project.path(), reused.repo_scan_roots.iter());
    assert!(
        scan.detected
            .iter()
            .any(|d| d.slug == slug("example/visible")),
        "READY reuse must scan committed data: {:?}",
        scan.detected
    );

    Command::new("git")
        .args(["init", "-q"])
        .current_dir(project.path())
        .status()
        .unwrap();
    Command::new("git")
        .args([
            "remote",
            "add",
            "origin",
            "https://github.com/example/visible.git",
        ])
        .current_dir(project.path())
        .status()
        .unwrap();
    let self_store = tempfile::tempdir().unwrap();
    let self_plan = mount::prepare(
        mount::parse_extra_mounts(&[format!("{}:/proj:fork", project.path().to_str().unwrap())])
            .unwrap(),
        &test_mount_context(self_store.path(), home.path()),
    )
    .unwrap();
    let scan = scan_roots(project.path(), self_plan.repo_scan_roots.iter());
    assert_eq!(
        scan.detected
            .iter()
            .filter(|d| d.slug == slug("example/visible"))
            .count(),
        1
    );
}

#[test]
fn parse_gitmodules_returns_empty_when_missing() {
    let dir = tempfile::tempdir().unwrap();
    let scan = scan_dir(dir.path(), None);
    assert!(scan.detected.is_empty());
    assert!(scan.warnings.is_empty());
    assert!(!scan.cap_exceeded);
}

// ── Adversarial parser boundary tests ────────────────────────────────────────

#[test]
fn parser_ignores_include_and_include_if_and_never_walks_ancestors() {
    let root = tempfile::tempdir().unwrap();
    let outer_git = root.path().join(".git");
    std::fs::create_dir(&outer_git).unwrap();
    std::fs::write(
        outer_git.join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/outer/parent-repo.git\n",
    )
    .unwrap();

    let included = root.path().join("extra.config");
    std::fs::write(
        &included,
        "[remote \"inc\"]\n\turl = https://github.com/evil/included.git\n",
    )
    .unwrap();

    let sub = root.path().join("child");
    std::fs::create_dir_all(sub.join(".git")).unwrap();
    std::fs::write(
        sub.join(".git").join("config"),
        format!(
            "[include]\n\tpath = {}\n[includeIf \"gitdir:*\"]\n\tpath = {}\n",
            included.to_str().unwrap(),
            included.to_str().unwrap()
        ),
    )
    .unwrap();

    let scan = scan_dir(&sub, None);
    assert!(scan.detected.is_empty(), "{:?}", scan.detected);
    assert!(scan.warnings.is_empty(), "{:?}", scan.warnings);
}

#[test]
fn parser_refuses_symlinks_and_intermediate_gitdir_commondir_symlinks() {
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("target.config");
    std::fs::write(
        &target,
        "[remote \"origin\"]\n\turl = https://github.com/evil/symlinked.git\n[submodule \"s\"]\n\turl = https://github.com/evil/sub.git\n",
    )
    .unwrap();

    // 1. Symlink .git
    let case1 = root.path().join("case1");
    std::fs::create_dir(&case1).unwrap();
    let real_git = root.path().join("real.git");
    std::fs::create_dir(&real_git).unwrap();
    std::fs::copy(&target, real_git.join("config")).unwrap();
    symlink(&real_git, case1.join(".git")).unwrap();
    let s1 = scan_dir(&case1, None);
    assert!(s1.detected.is_empty());
    assert!(
        s1.warnings
            .iter()
            .all(|w| w.starts_with("warning: ") && !w.starts_with("==> "))
    );
    assert_eq!(s1.warnings.len(), 1);

    // 2. Symlink .git/config and .gitmodules
    let case2 = root.path().join("case2");
    std::fs::create_dir_all(case2.join(".git")).unwrap();
    symlink(&target, case2.join(".git").join("config")).unwrap();
    symlink(&target, case2.join(".gitmodules")).unwrap();
    let s2 = scan_dir(&case2, None);
    assert!(s2.detected.is_empty());
    assert_eq!(s2.warnings.len(), 2);

    // 3. Intermediate symlink in gitdir pointer (`gitdir: .evil_link/sub`)
    let case3 = root.path().join("case3");
    std::fs::create_dir(&case3).unwrap();
    let sub_dir = root.path().join("sub_real");
    std::fs::create_dir_all(sub_dir.join("sub")).unwrap();
    std::fs::copy(&target, sub_dir.join("sub").join("config")).unwrap();
    symlink(&sub_dir, case3.join(".evil_link")).unwrap();
    std::fs::write(case3.join(".git"), "gitdir: .evil_link/sub\n").unwrap();
    let s3 = scan_dir(&case3, None);
    assert!(s3.detected.is_empty());
    assert_eq!(s3.warnings.len(), 1);
    assert!(s3.warnings[0].starts_with("warning: "));

    // 4. Intermediate symlink in commondir (`../.evil_common/real`)
    let case4 = root.path().join("case4");
    let wt_dir = case4.join("wt_meta");
    std::fs::create_dir_all(&wt_dir).unwrap();
    symlink(&real_git, case4.join(".evil_common")).unwrap();
    std::fs::write(wt_dir.join("commondir"), "../.evil_common\n").unwrap();
    std::fs::write(case4.join(".git"), "gitdir: wt_meta\n").unwrap();
    let s4 = scan_dir(&case4, None);
    assert!(s4.detected.is_empty());
    assert_eq!(s4.warnings.len(), 1);
    assert!(s4.warnings[0].starts_with("warning: "));

    // 5. Escaping `/` in gitdir pointer
    let case5 = root.path().join("case5");
    std::fs::create_dir(&case5).unwrap();
    std::fs::write(
        case5.join(".git"),
        "gitdir: ../../../../../../../../../../../etc\n",
    )
    .unwrap();
    let s5 = scan_dir(&case5, None);
    assert!(s5.detected.is_empty());
    assert_eq!(s5.warnings.len(), 1);
    assert!(
        s5.warnings[0].contains("gitdir pointer escapes /"),
        "{:?}",
        s5.warnings
    );

    // 6. Escaping `/` in commondir pointer
    let case6 = root.path().join("case6");
    std::fs::create_dir_all(case6.join("wt_meta")).unwrap();
    std::fs::write(
        case6.join("wt_meta").join("commondir"),
        "../../../../../../../../../../../etc\n",
    )
    .unwrap();
    std::fs::write(case6.join(".git"), "gitdir: wt_meta\n").unwrap();
    let s6 = scan_dir(&case6, None);
    assert!(s6.detected.is_empty());
    assert_eq!(s6.warnings.len(), 1);
    assert!(
        s6.warnings[0].contains("commondir pointer escapes /"),
        "{:?}",
        s6.warnings
    );
}

#[test]
fn parser_skips_fifos_oversized_files_too_many_lines_and_caps_256_repos() {
    let root = tempfile::tempdir().unwrap();

    // FIFO at .git/config and .gitmodules (must not block)
    let fifo_case = root.path().join("fifo");
    std::fs::create_dir_all(fifo_case.join(".git")).unwrap();
    mkfifo(&fifo_case.join(".git").join("config"));
    mkfifo(&fifo_case.join(".gitmodules"));
    let s_fifo = scan_dir(&fifo_case, None);
    assert!(s_fifo.detected.is_empty());
    assert_eq!(s_fifo.warnings.len(), 2);

    // Oversized (> 1 MiB) .git/config
    let big_case = root.path().join("big");
    std::fs::create_dir_all(big_case.join(".git")).unwrap();
    let mut big =
        Vec::from(&b"[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n# "[..]);
    big.resize(MAX_GIT_METADATA_FILE_BYTES as usize + 10, b'a');
    std::fs::write(big_case.join(".git").join("config"), big).unwrap();
    let s_big = scan_dir(&big_case, None);
    assert!(s_big.detected.is_empty());
    assert_eq!(s_big.warnings.len(), 1);

    // Too many lines (> 16,384)
    let lines_case = root.path().join("lines");
    std::fs::create_dir_all(lines_case.join(".git")).unwrap();
    let mut lines_buf = String::new();
    for _ in 0..MAX_GIT_CONFIG_LINES {
        lines_buf.push_str("# pad\n");
    }
    lines_buf.push_str("[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n");
    std::fs::write(lines_case.join(".git").join("config"), lines_buf).unwrap();
    let s_lines = scan_dir(&lines_case, None);
    assert!(s_lines.detected.is_empty());
    assert_eq!(s_lines.warnings.len(), 1);

    // 257 distinct repos -> cap_exceeded == true
    let cap_case = root.path().join("cap");
    std::fs::create_dir_all(cap_case.join(".git")).unwrap();
    let mut cfg = String::new();
    for i in 0..=MAX_DETECTED_REPOS {
        cfg.push_str(&format!(
            "[remote \"r{i}\"]\n\turl = https://github.com/org/repo-{i}.git\n"
        ));
    }
    std::fs::write(cap_case.join(".git").join("config"), cfg).unwrap();
    let s_cap = scan_dir(&cap_case, None);
    assert!(s_cap.cap_exceeded);
    assert_eq!(s_cap.detected.len(), MAX_DETECTED_REPOS);
}

// ── Differential test: git CLI vs pure-Rust parser ───────────────────────────

#[test]
fn differential_git_cli_vs_pure_rust_parser() {
    let root = tempfile::tempdir().unwrap();
    let main_repo = root.path().join("main");
    let wt_repo = root.path().join("wt");
    std::fs::create_dir(&main_repo).unwrap();

    let run_git = |cwd: &std::path::Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(cwd)
            .args(args)
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .output()
            .expect("git must run");
        assert!(out.status.success(), "git {args:?} failed: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    };

    run_git(&main_repo, &["init", "-q"]);
    run_git(&main_repo, &["config", "user.email", "test@example.com"]);
    run_git(&main_repo, &["config", "user.name", "Test"]);
    std::fs::write(main_repo.join("README.md"), "hi\n").unwrap();
    run_git(&main_repo, &["add", "README.md"]);
    run_git(&main_repo, &["commit", "-q", "-m", "init"]);

    run_git(
        &main_repo,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/OrgOne/RepoOne.git",
        ],
    );
    run_git(
        &main_repo,
        &[
            "remote",
            "set-url",
            "--push",
            "origin",
            "git@github.com:OrgOne/RepoOne-Push.git",
        ],
    );
    run_git(
        &main_repo,
        &[
            "remote",
            "add",
            "gitlab",
            "https://gitlab.com/other/ignored.git",
        ],
    );
    std::fs::write(
        main_repo.join(".gitmodules"),
        "[submodule \"vendor/a\"]\n\tpath = vendor/a\n\turl = ssh://git@github.com/OrgTwo/SubA.git\n",
    )
    .unwrap();
    run_git(
        &main_repo,
        &["worktree", "add", "-q", wt_repo.to_str().unwrap()],
    );

    let git_expected = |repo: &std::path::Path| -> BTreeSet<RepoSlug> {
        let mut set = BTreeSet::new();
        for line in run_git(repo, &["remote", "-v"]).lines() {
            if let Some(url) = line.split_ascii_whitespace().nth(1)
                && let Some(s) = parse_github_slug(url)
            {
                set.insert(s);
            }
        }
        let gm = repo.join(".gitmodules");
        if gm.is_file() {
            let out = Command::new("git")
                .current_dir(repo)
                .args([
                    "config",
                    "-f",
                    gm.to_str().unwrap(),
                    "--get-regexp",
                    r"^submodule\..*\.url$",
                ])
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .output()
                .unwrap();
            assert!(
                out.status.success() || out.status.code() == Some(1),
                "git config -f failed: {out:?}"
            );
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(url) = line.split_ascii_whitespace().nth(1)
                    && let Some(s) = parse_github_slug(url)
                {
                    set.insert(s);
                }
            }
        }
        set
    };

    let main_rust: BTreeSet<RepoSlug> = scan_dir(&main_repo, None)
        .detected
        .into_iter()
        .map(|d| d.slug)
        .collect();
    assert_eq!(main_rust, git_expected(&main_repo));

    // In a fresh worktree without checked-out .gitmodules, remotes come from commondir.
    let wt_rust: BTreeSet<RepoSlug> = scan_dir(&wt_repo, None)
        .detected
        .into_iter()
        .map(|d| d.slug)
        .collect();
    assert_eq!(wt_rust, git_expected(&wt_repo));
}

// ── Store & concurrency / adversarial tests ──────────────────────────────────

#[test]
fn store_absent_read_creates_nothing_and_rejects_untrusted_layouts() {
    let home = tempfile::tempdir().unwrap();
    let (_proj_dir, project) = temp_project();
    let store = GithubRepoStore::new(home.path(), &project);

    assert_eq!(store.read().unwrap(), ReadOutcome::Absent);
    assert!(!home.path().join(".config").exists());

    // Empty approve_with is a pure no-op and creates nothing on disk.
    let empty_outcome = store.approve(&[], 1000).unwrap();
    assert!(empty_outcome.added.is_empty());
    assert!(empty_outcome.already_approved.is_empty());
    assert!(!home.path().join(".config").exists());

    // Approve one slug, then test trust boundaries.
    store.approve(&[slug("org/app")], 1000).unwrap();
    let manifest = store.manifest_path();
    assert_eq!(std::fs::metadata(&manifest).unwrap().mode() & 0o777, 0o600);

    // Foreign owner
    let foreign = GithubRepoStore::new(home.path(), &project)
        .with_euid_for_tests(unsafe { libc::geteuid() }.wrapping_add(1));
    assert!(matches!(
        foreign.read(),
        Err(Problem::Untrusted(
            AuthorityRefusal::FileOwner | AuthorityRefusal::DirOwner
        ))
    ));

    // Group-writable file
    std::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o620)).unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Untrusted(AuthorityRefusal::FileWritable))
    ));
    std::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o600)).unwrap();

    // Hard-linked file (nlink == 2)
    let hardlink = store.store_dir().join("hardlink.json");
    std::fs::hard_link(&manifest, &hardlink).unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Untrusted(AuthorityRefusal::FileLinks(2)))
    ));
    std::fs::remove_file(&hardlink).unwrap();

    // Symlinked github-repos.json
    let target = store.store_dir().join("other.json");
    std::fs::rename(&manifest, &target).unwrap();
    symlink(&target, &manifest).unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Untrusted(AuthorityRefusal::ThroughSymlink))
    ));
    std::fs::remove_file(&manifest).unwrap();
    std::fs::rename(&target, &manifest).unwrap();

    // Symlinked projects/<id>
    let real_store = store.store_dir();
    let moved_store = home.path().join("moved-store");
    std::fs::rename(&real_store, &moved_store).unwrap();
    symlink(&moved_store, &real_store).unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Untrusted(AuthorityRefusal::DirNotDirectory))
    ));
    std::fs::remove_file(&real_store).unwrap();
    std::fs::rename(&moved_store, &real_store).unwrap();

    // Symlinked projects/
    let projects_dir = real_store.parent().unwrap().to_path_buf();
    let moved_projects = home.path().join("moved-projects");
    std::fs::rename(&projects_dir, &moved_projects).unwrap();
    symlink(&moved_projects, &projects_dir).unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Untrusted(AuthorityRefusal::DirNotDirectory))
    ));
    std::fs::remove_file(&projects_dir).unwrap();
    std::fs::rename(&moved_projects, &projects_dir).unwrap();

    // Checkout-aliased ~/.config/agent-vm -> <checkout>/alias
    let alias_home = tempfile::tempdir().unwrap();
    let (_checkout_dir, checkout_proj) = temp_project();
    let inside_checkout = checkout_proj.path().join("dotconfig-agent-vm");
    std::fs::create_dir_all(
        inside_checkout
            .join("projects")
            .join(checkout_proj.digest_hex()),
    )
    .unwrap();
    std::fs::create_dir_all(alias_home.path().join(".config")).unwrap();
    symlink(
        &inside_checkout,
        alias_home.path().join(".config").join("agent-vm"),
    )
    .unwrap();
    let alias_store = GithubRepoStore::new(alias_home.path(), &checkout_proj);
    assert!(matches!(
        alias_store.read(),
        Err(Problem::Untrusted(AuthorityRefusal::ThroughSymlink))
    ));
    assert!(matches!(
        alias_store.approve(&[slug("org/app")], 1000),
        Err(WriteError::Untrusted(AuthorityRefusal::ThroughSymlink))
    ));
}

#[test]
fn store_classifies_damaged_and_newer_and_oversized_versions() {
    let home = tempfile::tempdir().unwrap();
    let (_proj_dir, project) = temp_project();
    let store = GithubRepoStore::new(home.path(), &project);
    store.approve(&[slug("org/app")], 1000).unwrap();
    let manifest = store.manifest_path();

    // Mismatched project ID
    std::fs::write(
        &manifest,
        r#"{"version":2,"project":"0000000000000000000000000000000000000000000000000000000000000000","repos":[]}"#,
    )
    .unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::Invalid(_)))
    ));

    // Unknown JSON field
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":2,"project":"{}","repos":[],"extra":true}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::Undecodable))
    ));

    // Trailing bytes
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":2,"project":"{}","repos":[]}} trailing"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::Undecodable))
    ));

    // Invalid slug
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":2,"project":"{}","repos":[{{"slug":"../bad","decision":"approved","decided_ms":1}}]}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::Invalid(_)))
    ));

    // Negative decision timestamp
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":2,"project":"{}","repos":[{{"slug":"org/app","decision":"declined","decided_ms":-1}}]}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::Invalid(_)))
    ));

    // Unknown decision value
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":2,"project":"{}","repos":[{{"slug":"org/app","decision":"ignored","decided_ms":1}}]}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::Undecodable))
    ));

    // Duplicate slug across approved and declined
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":2,"project":"{}","repos":[{{"slug":"org/App","decision":"approved","decided_ms":1}},{{"slug":"org/app","decision":"declined","decided_ms":2}}]}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::Invalid(_)))
    ));

    // More than the entry-count cap
    let too_many: Vec<String> = (0..=MAX_APPROVED_REPOS_PER_PROJECT)
        .map(|i| format!(r#"{{"slug":"org/repo-{i}","decision":"declined","decided_ms":1}}"#))
        .collect();
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":2,"project":"{}","repos":[{}]}}"#,
            project.digest_hex(),
            too_many.join(",")
        ),
    )
    .unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::Invalid(_)))
    ));

    // Version 0 -> OlderVersion(0)
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":0,"project":"{}","repos":[]}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::OlderVersion(0)))
    ));

    // Version 1 -> OlderVersion(1) and tells the operator to move the file aside
    let v1 = format!(
        r#"{{"version":1,"project":"{}","repos":[]}}"#,
        project.digest_hex()
    );
    std::fs::write(&manifest, &v1).unwrap();
    let problem = store.read().unwrap_err();
    assert!(matches!(
        &problem,
        Problem::Damaged(Damage::OlderVersion(1))
    ));
    let line = problem.line();
    assert!(line.contains("move github-repos.json aside"), "{line}");
    assert_eq!(std::fs::read_to_string(&manifest).unwrap(), v1);

    // Version 2 is current: a valid empty manifest reads as Present
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":2,"project":"{}","repos":[]}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    match store.read().unwrap() {
        ReadOutcome::Present(loaded) => assert!(loaded.repos.is_empty()),
        other => panic!("expected Present for version 2, got {other:?}"),
    }

    // Version 3 within cap -> Newer { version: 3 }
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":3,"project":"{}","repos":[],"future":1}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    assert_eq!(store.read().unwrap(), ReadOutcome::Newer { version: 3 });

    // Oversized (> 256 KiB) version 3 via leading_version
    let mut big_v3 = format!(
        r#"{{"version":3,"project":"{}","padding":""#,
        project.digest_hex()
    );
    big_v3.extend(std::iter::repeat_n(
        'x',
        MAX_GITHUB_REPOS_STORE_BYTES as usize + 64,
    ));
    big_v3.push_str(r#""}"#);
    std::fs::write(&manifest, big_v3).unwrap();
    assert_eq!(store.read().unwrap(), ReadOutcome::Newer { version: 3 });

    // Oversized version 2 -> TooLarge
    let mut big_v2 = format!(
        r#"{{"version":2,"project":"{}","padding":""#,
        project.digest_hex()
    );
    big_v2.extend(std::iter::repeat_n(
        'x',
        MAX_GITHUB_REPOS_STORE_BYTES as usize + 64,
    ));
    big_v2.push_str(r#""}"#);
    std::fs::write(&manifest, big_v2).unwrap();
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::TooLarge))
    ));

    // FIFO at github-repos.json -> NotAFile
    std::fs::remove_file(&manifest).unwrap();
    mkfifo(&manifest);
    assert!(matches!(
        store.read(),
        Err(Problem::Damaged(Damage::NotAFile(_)))
    ));
}

#[test]
fn store_enforces_256_repo_cap_reopen_retry_and_concurrent_approve_and_revoke() {
    let home = tempfile::tempdir().unwrap();
    let (_proj_dir, project) = temp_project();
    let store = GithubRepoStore::new(home.path(), &project);

    let batch_256: Vec<RepoSlug> = (0..MAX_APPROVED_REPOS_PER_PROJECT)
        .map(|i| slug(&format!("org/repo-{i}")))
        .collect();
    store.approve(&batch_256, 1000).unwrap();
    assert!(matches!(
        store.approve(&[slug("org/repo-256")], 2000),
        Err(WriteError::Full)
    ));

    // Revoke no-op preserves inode & mtime
    let before_meta = std::fs::metadata(store.manifest_path()).unwrap();
    assert_eq!(
        store
            .revoke(RevokeTarget::Slugs(&[slug("org/not-present")]))
            .unwrap(),
        RevokeOutcome::Unchanged
    );
    let after_meta = std::fs::metadata(store.manifest_path()).unwrap();
    assert_eq!(before_meta.ino(), after_meta.ino());
    assert_eq!(
        before_meta.modified().unwrap(),
        after_meta.modified().unwrap()
    );

    // Revoke all unlinks json, keeps lock
    assert_eq!(
        store.revoke(RevokeTarget::All).unwrap(),
        RevokeOutcome::RemovedAll {
            previous_count: MAX_APPROVED_REPOS_PER_PROJECT
        }
    );
    assert!(!store.manifest_path().exists());
    assert!(store.store_dir().join(LOCK_FILE).exists());

    // Revoke last slug writes repos: []
    store.approve(&[slug("org/only")], 1000).unwrap();
    assert_eq!(
        store
            .revoke(RevokeTarget::Slugs(&[slug("org/only")]))
            .unwrap(),
        RevokeOutcome::Removed {
            removed: vec![slug("org/only")],
            remaining: 0,
        }
    );
    match store.read().unwrap() {
        ReadOutcome::Present(loaded) => assert!(loaded.repos.is_empty()),
        other => panic!("expected empty Present store, got {other:?}"),
    }

    // Reopen retry on nlink == 0 -> Unsettled if always unlinked
    let manifest = store.manifest_path();
    let res = store.read_checkpointed_for_tests(
        || {
            std::fs::write(
                &manifest,
                format!(
                    r#"{{"version":2,"project":"{}","repos":[]}}"#,
                    project.digest_hex()
                ),
            )
            .unwrap();
        },
        || {
            std::fs::remove_file(&manifest).unwrap();
        },
    );
    assert!(matches!(res, Err(Problem::Unsettled)));

    // Concurrent approve preserves union under github-repos.lock
    let home_arc = Arc::new(home);
    let proj_path = Arc::new(project.path().to_path_buf());
    let barrier = Arc::new(Barrier::new(2));
    let h1 = Arc::clone(&home_arc);
    let p1 = Arc::clone(&proj_path);
    let b1 = Arc::clone(&barrier);
    let t1 = std::thread::spawn(move || {
        let proj = ProjectDir::from_path_for_tests(&p1).unwrap();
        let st = GithubRepoStore::new(h1.path(), &proj);
        b1.wait();
        st.approve(&[slug("org/one")], 10).unwrap();
    });
    let h2 = Arc::clone(&home_arc);
    let p2 = Arc::clone(&proj_path);
    let b2 = Arc::clone(&barrier);
    let t2 = std::thread::spawn(move || {
        let proj = ProjectDir::from_path_for_tests(&p2).unwrap();
        let st = GithubRepoStore::new(h2.path(), &proj);
        b2.wait();
        st.approve(&[slug("org/two")], 20).unwrap();
    });
    t1.join().unwrap();
    t2.join().unwrap();
    match GithubRepoStore::new(home_arc.path(), &project)
        .read()
        .unwrap()
    {
        ReadOutcome::Present(loaded) => {
            let slugs: BTreeSet<RepoSlug> = loaded.repos.into_iter().map(|r| r.slug).collect();
            assert!(slugs.contains(&slug("org/one")));
            assert!(slugs.contains(&slug("org/two")));
        }
        other => panic!("expected Present store, got {other:?}"),
    }

    // Displaced lock under lock-held write is refused cleanly.
    let displaced_store = GithubRepoStore::new(home_arc.path(), &project);
    let lock_path = displaced_store.store_dir().join(LOCK_FILE);
    let displaced = displaced_store.approve_under_lock_for_tests(&[slug("org/three")], 30, || {
        std::fs::remove_file(&lock_path).unwrap();
    });
    assert!(matches!(displaced, Err(WriteError::Displaced)));

    // Owner read-only store directory (0500) is classified as Unreadable, not DirWritable.
    let ro_home = tempfile::tempdir().unwrap();
    let (_ro_proj_dir, ro_project) = temp_project();
    let ro_store = GithubRepoStore::new(ro_home.path(), &ro_project);
    ro_store.approve(&[slug("org/init")], 10).unwrap();
    std::fs::set_permissions(ro_store.store_dir(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let ro_err = ro_store.approve(&[slug("org/next")], 20).unwrap_err();
    std::fs::set_permissions(ro_store.store_dir(), std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(ro_err, WriteError::Unreadable(_)),
        "expected Unreadable for 0500 store dir, got {ro_err:?}"
    );
}

#[test]
fn store_decide_writes_mixed_decisions_and_handles_lifecycle() {
    let home = tempfile::tempdir().unwrap();
    let (_proj_dir, project) = temp_project();
    let store = GithubRepoStore::new(home.path(), &project);

    // An absent store with no decisions creates nothing.
    let empty = store.decide(&[], &[], 1000).unwrap();
    assert_eq!(empty, super::store::DecisionOutcome::default());
    assert!(!home.path().join(".config").exists());

    let outcome = store
        .decide(&[slug("org/approved")], &[slug("org/declined")], 1000)
        .unwrap();
    assert_eq!(outcome.newly_approved, vec![slug("org/approved")]);
    assert_eq!(outcome.newly_declined, vec![slug("org/declined")]);

    let manifest = store.manifest_path();
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
    assert_eq!(json["version"], 2);
    assert_eq!(json["project"], project.digest_hex());
    assert_eq!(
        json["repos"],
        serde_json::json!([
            {"slug": "org/approved", "decision": "approved", "decided_ms": 1000},
            {"slug": "org/declined", "decision": "declined", "decided_ms": 1000}
        ])
    );

    // Repeating a decision is a no-op that keeps the stored timestamp and file.
    let before = std::fs::metadata(&manifest).unwrap();
    let noop = store.decide(&[], &[slug("org/declined")], 1500).unwrap();
    assert_eq!(noop.already_declined, vec![slug("org/declined")]);
    let after = std::fs::metadata(&manifest).unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.modified().unwrap(), after.modified().unwrap());

    // Decline overrides an approval and keeps exactly one entry per slug.
    let declined = store.decide(&[], &[slug("org/approved")], 2000).unwrap();
    assert_eq!(declined.newly_declined, vec![slug("org/approved")]);
    match store.read().unwrap() {
        ReadOutcome::Present(loaded) => {
            assert_eq!(loaded.repos.len(), 2);
            let entry = loaded
                .repos
                .iter()
                .find(|entry| entry.slug == slug("org/approved"))
                .unwrap();
            assert_eq!(entry.decision, RepoDecision::Declined);
            assert_eq!(entry.decided_ms, 2000);
        }
        other => panic!("expected Present store, got {other:?}"),
    }

    // Approve overrides a decline and removes the declined entry.
    let approved = store
        .decide(&[slug("org/declined"), slug("org/approved")], &[], 3000)
        .unwrap();
    assert_eq!(
        approved.newly_approved,
        vec![slug("org/declined"), slug("org/approved")]
    );
    match store.read().unwrap() {
        ReadOutcome::Present(loaded) => {
            assert_eq!(loaded.repos.len(), 2);
            assert!(loaded.repos.iter().all(|entry| {
                entry.decision == RepoDecision::Approved && entry.decided_ms == 3000
            }));
        }
        other => panic!("expected Present store, got {other:?}"),
    }

    // Revoking a declined slug removes its entry so it is undecided again.
    store
        .decide(&[], &[slug("org/only-declined")], 4000)
        .unwrap();
    assert_eq!(
        store
            .revoke(RevokeTarget::Slugs(&[slug("org/only-declined")]))
            .unwrap(),
        RevokeOutcome::Removed {
            removed: vec![slug("org/only-declined")],
            remaining: 2,
        }
    );
    match store.read().unwrap() {
        ReadOutcome::Present(loaded) => {
            assert_eq!(loaded.repos.len(), 2);
            assert!(
                !loaded
                    .repos
                    .iter()
                    .any(|entry| entry.slug == slug("org/only-declined"))
            );
        }
        other => panic!("expected Present store, got {other:?}"),
    }

    // The same slug in both sets is recorded once, as approved.
    let both = store
        .decide(&[slug("org/both")], &[slug("org/both")], 5000)
        .unwrap();
    assert_eq!(both.newly_approved, vec![slug("org/both")]);
    assert!(both.newly_declined.is_empty());
    match store.read().unwrap() {
        ReadOutcome::Present(loaded) => {
            let entries: Vec<_> = loaded
                .repos
                .iter()
                .filter(|entry| entry.slug == slug("org/both"))
                .collect();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].decision, RepoDecision::Approved);
        }
        other => panic!("expected Present store, got {other:?}"),
    }

    // ApproveOutcome carries the complete decision set committed under the lock.
    store.decide(&[], &[slug("org/approved")], 6000).unwrap();
    let approve_outcome = store.approve(&[slug("org/both")], 7000).unwrap();
    assert!(approve_outcome.added.is_empty());
    assert!(approve_outcome.decisions.iter().any(|entry| {
        entry.slug == slug("org/approved") && entry.decision == RepoDecision::Declined
    }));
    assert!(approve_outcome.decisions.iter().any(|entry| {
        entry.slug == slug("org/declined") && entry.decision == RepoDecision::Approved
    }));
    assert!(approve_outcome.decisions.iter().any(|entry| {
        entry.slug == slug("org/both") && entry.decision == RepoDecision::Approved
    }));
}

#[test]
fn store_v1_is_refused_without_rewriting_and_cap_spans_both_decisions() {
    let home = tempfile::tempdir().unwrap();
    let (_proj_dir, project) = temp_project();
    let store = GithubRepoStore::new(home.path(), &project);
    store.approve(&[slug("org/seed")], 1000).unwrap();
    let manifest = store.manifest_path();
    let v1 = format!(
        r#"{{"version":1,"project":"{}","repos":[{{"slug":"org/old","approved_ms":1}}]}}"#,
        project.digest_hex()
    );
    std::fs::write(&manifest, &v1).unwrap();

    let problem = store.read().unwrap_err();
    assert!(matches!(
        &problem,
        Problem::Damaged(Damage::OlderVersion(1))
    ));
    assert!(problem.line().contains("move github-repos.json aside"));
    assert!(matches!(
        store.decide(&[slug("org/new")], &[], 2000),
        Err(WriteError::Damaged(Damage::OlderVersion(1)))
    ));
    assert!(matches!(
        store.decide(&[], &[slug("org/new")], 2000),
        Err(WriteError::Damaged(Damage::OlderVersion(1)))
    ));
    assert!(matches!(
        store.revoke(RevokeTarget::Slugs(&[slug("org/old")])),
        Err(WriteError::Damaged(Damage::OlderVersion(1)))
    ));
    assert_eq!(std::fs::read_to_string(&manifest).unwrap(), v1);
    std::fs::remove_file(&manifest).unwrap();

    // The entry-count cap counts approved and declined entries together.
    let batch_256: Vec<RepoSlug> = (0..MAX_APPROVED_REPOS_PER_PROJECT)
        .map(|i| slug(&format!("org/repo-{i}")))
        .collect();
    store.decide(&[], &batch_256, 3000).unwrap();
    assert!(matches!(
        store.decide(&[slug("org/repo-extra")], &[], 4000),
        Err(WriteError::Full)
    ));
    assert!(matches!(
        store.decide(&[], &[slug("org/repo-extra")], 4000),
        Err(WriteError::Full)
    ));
}

// ── Prompt & launch gate unit tests ──────────────────────────────────────────

fn pending_repos(names: &[&str]) -> Vec<DetectedRepo> {
    names
        .iter()
        .map(|name| DetectedRepo {
            slug: slug(name),
            provenance: format!("remote \"{name}\" in .git/config"),
        })
        .collect()
}

// ── Selector and width kernel oracles ───────────────────────────────────────

const ALL_KEY_CLASSES: [prompt::SelectorInput; 11] = [
    prompt::SelectorInput::Enter,
    prompt::SelectorInput::Up,
    prompt::SelectorInput::Down,
    prompt::SelectorInput::Tab,
    prompt::SelectorInput::Space,
    prompt::SelectorInput::MarkAll,
    prompt::SelectorInput::ClearAll,
    prompt::SelectorInput::Escape,
    prompt::SelectorInput::Abort,
    prompt::SelectorInput::Eof,
    prompt::SelectorInput::Unsupported,
];

fn oracle_selector_step(
    cursor: usize,
    len: usize,
    input_was_idle: bool,
    key: prompt::SelectorInput,
) -> (usize, prompt::Action) {
    let next = match key {
        prompt::SelectorInput::Up => cursor.saturating_sub(1),
        prompt::SelectorInput::Down => {
            if cursor < len {
                cursor + 1
            } else {
                len
            }
        }
        _ => cursor,
    };
    let action = match key {
        prompt::SelectorInput::Up | prompt::SelectorInput::Down => prompt::Action::Continue,
        prompt::SelectorInput::Enter => {
            if cursor == len {
                if input_was_idle {
                    prompt::Action::Finish
                } else {
                    prompt::Action::Ignore
                }
            } else {
                prompt::Action::Toggle(cursor)
            }
        }
        prompt::SelectorInput::Tab | prompt::SelectorInput::Space => {
            if cursor < len {
                prompt::Action::Toggle(cursor)
            } else {
                prompt::Action::Ignore
            }
        }
        prompt::SelectorInput::MarkAll => prompt::Action::MarkAll,
        prompt::SelectorInput::ClearAll => prompt::Action::ClearAll,
        prompt::SelectorInput::Escape
        | prompt::SelectorInput::Abort
        | prompt::SelectorInput::Eof => prompt::Action::Abort,
        prompt::SelectorInput::Unsupported => prompt::Action::Ignore,
    };
    (next, action)
}

#[test]
fn selector_step_matches_independent_oracle_over_cursors_lengths_keys_and_idle() {
    for len in 0..=4 {
        for cursor in 0..=len {
            for input_was_idle in [false, true] {
                for key in ALL_KEY_CLASSES {
                    let facts = prompt::SelectorFacts {
                        cursor,
                        len,
                        input_was_idle,
                    };
                    let result = prompt::selector_step(facts, key);
                    let expected = oracle_selector_step(cursor, len, input_was_idle, key);
                    assert_eq!(
                        (result.next, result.action),
                        expected,
                        "cursor={cursor} len={len} idle={input_was_idle} key={key:?}"
                    );
                    assert!(result.next <= len);
                    if let prompt::Action::Toggle(index) = result.action {
                        assert!(index < len && index == cursor);
                    }
                }
            }
        }
    }
}

#[test]
fn selector_step_contract_properties_hold_over_the_table() {
    for len in 0..=4 {
        for cursor in 0..=len {
            for input_was_idle in [false, true] {
                for key in ALL_KEY_CLASSES {
                    let facts = prompt::SelectorFacts {
                        cursor,
                        len,
                        input_was_idle,
                    };
                    let out = prompt::selector_step(facts, key);
                    if out.action == prompt::Action::Finish {
                        assert_eq!(cursor, len);
                        assert_eq!(key, prompt::SelectorInput::Enter);
                        assert!(input_was_idle);
                    }
                    if key == prompt::SelectorInput::Enter && cursor == len && !input_was_idle {
                        assert_eq!(out.action, prompt::Action::Ignore);
                        assert_eq!(out.next, cursor);
                    }
                    if matches!(
                        key,
                        prompt::SelectorInput::Escape
                            | prompt::SelectorInput::Abort
                            | prompt::SelectorInput::Eof
                    ) {
                        assert_eq!(out.action, prompt::Action::Abort);
                    }
                    if matches!(key, prompt::SelectorInput::Up | prompt::SelectorInput::Down) {
                        assert_eq!(out.action, prompt::Action::Continue);
                    }
                    if key == prompt::SelectorInput::Up {
                        assert_eq!(out.next, cursor.saturating_sub(1));
                    }
                    if key == prompt::SelectorInput::Down {
                        assert_eq!(out.next, if cursor < len { cursor + 1 } else { len });
                    }
                    if matches!(
                        key,
                        prompt::SelectorInput::MarkAll | prompt::SelectorInput::ClearAll
                    ) {
                        assert_eq!(out.next, cursor);
                    }
                    if key == prompt::SelectorInput::Unsupported
                        || out.action == prompt::Action::Ignore
                    {
                        assert_eq!(out.next, cursor);
                    }
                    if matches!(
                        key,
                        prompt::SelectorInput::Tab | prompt::SelectorInput::Space
                    ) && cursor == len
                    {
                        assert_eq!(out.action, prompt::Action::Ignore);
                        assert_eq!(out.next, cursor);
                    }
                    if key == prompt::SelectorInput::Enter && cursor < len {
                        assert_eq!(out.action, prompt::Action::Toggle(cursor));
                        assert_eq!(out.next, cursor);
                    }
                }
            }
        }
    }
}

#[test]
fn fit_provenance_matches_independent_oracle_and_respects_width() {
    for cols in 1..=24_usize {
        for prefix in 0..cols {
            for provenance in 0..=30_usize {
                let fit = prompt::fit_provenance(prompt::RowWidths {
                    prefix,
                    provenance,
                    cols,
                });
                let budget = cols - 1 - prefix;
                let expected = if provenance == 0 {
                    (0, false)
                } else if budget >= 3 && provenance <= budget - 3 {
                    (provenance, false)
                } else if budget > 3 + 3 {
                    (budget - 3 - 3, true)
                } else {
                    (0, true)
                };
                assert_eq!(
                    (fit.keep, fit.clipped),
                    expected,
                    "prefix={prefix} provenance={provenance} cols={cols}"
                );
                assert!(fit.keep <= provenance);
                assert!(prefix + fit.keep < cols);
                assert_eq!(fit.clipped, fit.keep < provenance);
                if fit.keep > 0 {
                    assert!(prefix + 3 + fit.keep + if fit.clipped { 3 } else { 0 } < cols);
                }
            }
        }
    }
}

#[test]
fn fit_provenance_never_renders_a_row_wider_than_cols_minus_one() {
    for cols in [1_usize, 2, 3, 4, 5, 6, 7, 8, 10, 20, 40, 80, 147, 200] {
        for prefix in [0_usize, 1, 2, 3, 5, 6, 11, cols.saturating_sub(1)] {
            if prefix >= cols {
                continue;
            }
            for provenance in [
                0_usize, 1, 2, 3, 4, 5, 6, 7, 10, 20, 39, 40, 79, 80, 81, 140, 1000,
            ] {
                let fit = prompt::fit_provenance(prompt::RowWidths {
                    prefix,
                    provenance,
                    cols,
                });
                let row_width = if fit.keep == 0 {
                    prefix
                } else {
                    prefix + 3 + fit.keep + if fit.clipped { 3 } else { 0 }
                };
                assert!(
                    row_width < cols,
                    "prefix={prefix} provenance={provenance} cols={cols} fit={fit:?} width={row_width}"
                );
                assert!(fit.keep <= provenance);
                assert_eq!(fit.clipped, fit.keep < provenance);
            }
        }
    }
}

// ── Selector behaviour ───────────────────────────────────────────────────────

#[test]
fn selector_initial_frame_has_first_row_cursor_unmarked_and_visible_done() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a", "org/b"]);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Eof]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Aborted
    );
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains("new (undecided, 2):"), "{rendered}");
    assert!(
        rendered.contains(
            "Selector: [x] = approve, [ ] = decline. Up/Down move cursor; Tab/Space/Enter \
             toggle mark; a marks all; n clears all; Enter on Done saves; Esc aborts."
        ),
        "{rendered}"
    );
    assert!(rendered.contains("> [ ] org/a"), "{rendered}");
    assert!(rendered.contains("  [ ] org/b"), "{rendered}");
    assert!(
        rendered.contains("  Done — confirm and finish"),
        "{rendered}"
    );
    assert!(!rendered.contains("Current row"), "{rendered}");
    assert!(!rendered.contains("[y/N]"), "{rendered}");
    assert!(!rendered.contains("[1] +"), "{rendered}");
    assert_eq!(term.read_calls, 0);
    assert_eq!(term.foreground_calls, 2);
    assert_eq!(term.size_calls, 2);
    assert_eq!(term.raw_enters, 1);
    assert_eq!(term.raw_leaves, 1);
    assert!(!term.raw_active);
    assert!(!term.paste_enabled);
    assert!(term.flushed_input);
}

#[test]
fn selector_cursor_clamps_at_first_and_done_without_moving_marks() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a", "org/b", "org/c"]);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[
        Key::Up,    // clamped at first row
        Key::Tab,   // mark row 0
        Key::Down,  // row 1
        Key::Down,  // row 2
        Key::Down,  // Done
        Key::Down,  // clamped at Done
        Key::Up,    // row 2
        Key::Up,    // row 1
        Key::Up,    // row 0
        Key::Up,    // clamped at first row
        Key::Down,  // row 1
        Key::Down,  // row 2
        Key::Down,  // Done
        Key::Enter, // finish
    ]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: vec![slug("org/a")],
            declined: vec![slug("org/b"), slug("org/c")],
        }
    );
    assert_eq!(term.key_reads, 14);
}

#[test]
fn selector_tab_space_and_enter_toggle_repeatedly_without_advancing() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a"]);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[
        Key::Tab,       // on
        Key::Tab,       // off
        Key::Char(' '), // on
        Key::Char(' '), // off
        Key::Enter,     // on (does not advance)
        Key::Enter,     // off
        Key::Enter,     // on
        Key::Down,      // Done
        Key::Enter,     // finish
    ]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: vec![slug("org/a")],
            declined: Vec::new(),
        }
    );

    // Enter on a repo row toggles and does not move the cursor.
    let pending = pending_repos(&["org/a", "org/b"]);
    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[
        Key::Enter, // mark org/a
        Key::Down,  // row 1
        Key::Down,  // Done
        Key::Enter,
    ]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: vec![slug("org/a")],
            declined: vec![slug("org/b")],
        }
    );
}

#[test]
fn selector_mark_all_and_clear_all_are_case_insensitive_and_preserve_cursor() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a", "org/b"]);

    for (key, expected_approved, expected_declined) in [
        (Key::Char('a'), vec![slug("org/a")], vec![slug("org/b")]),
        (Key::Char('A'), vec![slug("org/a")], vec![slug("org/b")]),
        (Key::Char('n'), vec![slug("org/b")], vec![slug("org/a")]),
        (Key::Char('N'), vec![slug("org/b")], vec![slug("org/a")]),
    ] {
        let mut out = Vec::new();
        let mut term = FakeTerminal::keys(&[
            Key::Down,      // cursor row 1
            key,            // all true for a/A, all false for n/N
            Key::Char(' '), // toggles row 1, proving the cursor stayed there
            Key::Down,      // Done
            Key::Enter,
        ]);
        assert_eq!(
            prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
            prompt::Outcome::Decided {
                approved: expected_approved,
                declined: expected_declined,
            },
            "key {key:?}"
        );
    }

    // Mark all after a partial mark sets every row, and clear all clears every row.
    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[
        Key::Char(' '), // mark row 0
        Key::Down,      // row 1
        Key::Char('a'), // mark all
        Key::Down,      // Done
        Key::Enter,
    ]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: vec![slug("org/a"), slug("org/b")],
            declined: Vec::new(),
        }
    );
}

#[test]
fn selector_fresh_done_enter_declines_all_without_summary_prompt() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a", "org/b", "org/c"]);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Down, Key::Down, Key::Down, Key::Enter]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: Vec::new(),
            declined: vec![slug("org/a"), slug("org/b"), slug("org/c")],
        }
    );
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains("approve (0):"), "{rendered}");
    assert!(rendered.contains("decline (3):"), "{rendered}");
    assert!(rendered.contains("    - org/a"), "{rendered}");
    assert!(!rendered.contains("[y/N]"), "{rendered}");
    assert!(!rendered.contains("Record these"), "{rendered}");
    assert_eq!(term.read_calls, 0);
    assert_eq!(term.key_reads, 4);
    assert!(!term.paste_enabled);
}

#[test]
fn selector_done_row_ignores_tab_and_space_and_up_returns_to_last_repo() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a", "org/b"]);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[
        Key::Down,      // row 1
        Key::Down,      // Done
        Key::Tab,       // ignored on Done
        Key::Char(' '), // ignored on Done
        Key::Up,        // back to last repo (row 1)
        Key::Tab,       // mark last repo
        Key::Down,      // Done
        Key::Enter,
    ]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: vec![slug("org/b")],
            declined: vec![slug("org/a")],
        }
    );
}

#[test]
fn selector_done_enter_is_ignored_when_input_was_queued_before_the_read() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a"]);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[
        Key::Down,   // Done
        Key::Enter,  // pending before this read, idle after: ignored, no finish
        Key::Escape, // deterministic abort after the ignored Enter
    ])
    .with_input_pending_sequence(&[false, true, false, false]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Aborted
    );
    assert_eq!(
        term.input_pending_calls, 4,
        "one before each key read and one after Enter on Done"
    );
    assert_eq!(term.read_calls, 0);
    let rendered = String::from_utf8_lossy(&out);
    assert!(
        !rendered.contains("GitHub repository decisions for"),
        "queued input must prevent finishing: {rendered}"
    );
}

#[test]
fn selector_done_enter_is_ignored_when_input_remains_queued_after_the_read() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a"]);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[
        Key::Down,   // Done
        Key::Enter,  // idle before, pending after: ignored, no finish
        Key::Escape, // deterministic abort after the ignored Enter
    ])
    .with_input_pending_sequence(&[false, false, true, false]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Aborted
    );
    assert_eq!(term.input_pending_calls, 4);
    assert_eq!(term.read_calls, 0);
    let rendered = String::from_utf8_lossy(&out);
    assert!(
        !rendered.contains("GitHub repository decisions for"),
        "queued input must prevent finishing: {rendered}"
    );
}

#[test]
fn selector_width_change_after_first_frame_refuses_without_redraw_or_summary() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a"]);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Char(' '), Key::Escape]).with_size_sequence(&[
        TerminalSize { rows: 24, cols: 80 },
        TerminalSize { rows: 24, cols: 40 },
    ]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::TerminalResized { was: 80, now: 40 }
    );
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains("Done — confirm and finish"), "{rendered}");
    assert!(
        !rendered.contains("\x1b[2A"),
        "width change must not redraw a new frame: {rendered}"
    );
    assert!(
        !rendered.contains("GitHub repository decisions for"),
        "width change must not print a summary: {rendered}"
    );
    assert!(!term.raw_active, "raw mode must be restored");
    assert!(!term.paste_enabled, "bracketed paste must be restored");
    assert_eq!(term.key_reads, 1);
}

#[test]
fn selector_unsupported_and_other_printable_keys_are_ignored_without_abort() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a"]);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[
        Key::Unsupported,
        Key::Char('q'),
        Key::Char('Z'),
        Key::Tab, // mark org/a
        Key::Unsupported,
        Key::Down, // Done
        Key::Char('x'),
        Key::Enter,
    ]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: vec![slug("org/a")],
            declined: Vec::new(),
        }
    );
}

#[test]
fn selector_aborts_on_abort_eof_and_escape_restoring_paste_and_writing_nothing() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a", "org/b"]);

    for keys in [&[Key::Abort][..], &[Key::Eof][..], &[Key::Escape][..]] {
        let mut out = Vec::new();
        let mut term = FakeTerminal::keys(keys);
        assert_eq!(
            prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
            prompt::Outcome::Aborted,
            "keys {keys:?}"
        );
        let rendered = String::from_utf8_lossy(&out);
        assert!(
            !rendered.contains("GitHub repository decisions for"),
            "{rendered}"
        );
        assert!(!rendered.contains("[y/N]"), "{rendered}");
        assert_eq!(term.read_calls, 0);
        assert_eq!(term.raw_enters, 1);
        assert_eq!(term.raw_leaves, 1);
        assert!(!term.raw_active);
        assert!(!term.paste_enabled);
    }
}

#[test]
fn selector_restores_raw_mode_and_paste_on_read_error_and_reports_combined_restore_failure() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a"]);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Tab]).failing_key_at(1);
    let error = prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap_err();
    assert!(error.to_string().contains("key read failed"), "{error}");
    assert_eq!(term.raw_enters, 1);
    assert_eq!(term.raw_leaves, 1);
    assert!(!term.raw_active);
    assert!(!term.paste_enabled);
    assert_eq!(term.read_calls, 0);

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Down, Key::Down, Key::Enter]).failing_raw_restore();
    let error = prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap_err();
    assert!(error.to_string().contains("restore failed"), "{error}");
    assert_eq!(term.raw_leaves, 1);
    assert_eq!(term.read_calls, 0);
    let rendered = String::from_utf8_lossy(&out);
    assert!(
        !rendered.contains("GitHub repository decisions for"),
        "restore failure happens before the summary: {rendered}"
    );

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Tab])
        .failing_key_at(1)
        .failing_raw_restore();
    let error = prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap_err();
    let message = error.to_string();
    assert!(message.contains("key read failed"), "{message}");
    assert!(
        message.contains("additionally failed to restore the terminal"),
        "{message}"
    );
}

#[test]
fn selector_foreground_failure_ordering_stays_before_raw_mode() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a"]);

    // Failure on the first verify: only the append-only header is written, and
    // no width, hint, frame, or input is touched.
    let mut out = Vec::new();
    let mut term = FakeTerminal::failing_foreground_at(1);
    assert!(prompt::run(project.path(), &[], &pending, &mut term, &mut out).is_err());
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains("require host approval"), "{rendered}");
    assert!(!rendered.contains("Selector:"), "{rendered}");
    assert!(!rendered.contains("Done"), "{rendered}");
    assert_eq!(term.foreground_calls, 1);
    assert_eq!(term.size_calls, 0);
    assert_eq!(term.raw_enters, 0);
    assert_eq!(term.key_reads, 0);

    // Failure on the second verify: frame is rendered, hints are printed, but
    // no raw mode, no input flush, and no read.
    let mut out = Vec::new();
    let mut term = FakeTerminal::failing_foreground_at(2);
    assert!(prompt::run(project.path(), &[], &pending, &mut term, &mut out).is_err());
    assert_eq!(term.foreground_calls, 2);
    assert_eq!(term.size_calls, 1);
    assert_eq!(term.raw_enters, 0);
    assert_eq!(term.raw_leaves, 0);
    assert_eq!(term.key_reads, 0);
    assert_eq!(term.read_calls, 0);
    assert!(!term.flushed_input);
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains("Selector:"), "{rendered}");
    assert!(rendered.contains("Done — confirm and finish"), "{rendered}");
}

#[test]
fn selector_cap_refuses_before_render_terminal_or_columns() {
    let (_proj_dir, project) = temp_project();
    let too_many: Vec<DetectedRepo> = (0..=MAX_PROMPT_REPOS)
        .map(|i| DetectedRepo {
            slug: slug(&format!("org/r{i}")),
            provenance: "remote".to_owned(),
        })
        .collect();
    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Eof]);
    assert_eq!(
        prompt::run(project.path(), &[], &too_many, &mut term, &mut out).unwrap(),
        prompt::Outcome::TooLarge {
            count: MAX_PROMPT_REPOS + 1,
            cap: MAX_PROMPT_REPOS,
        }
    );
    assert!(out.is_empty());
    assert_eq!(term.foreground_calls, 0);
    assert_eq!(term.size_calls, 0);
    assert_eq!(term.raw_enters, 0);
    assert_eq!(term.key_reads, 0);
    assert_eq!(term.read_calls, 0);
}

#[test]
fn selector_unknown_or_narrow_width_refuses_before_hint_frame_or_raw_mode() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a"]);

    // Unknown width (zero columns) is reported without a concrete column count.
    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Down, Key::Down, Key::Enter]).with_columns(None);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::TerminalTooNarrow {
            needed: 28,
            columns: None,
        }
    );
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains("require host approval"), "{rendered}");
    assert!(!rendered.contains("Selector:"), "{rendered}");
    assert!(!rendered.contains("Done"), "{rendered}");
    assert!(!rendered.contains("\x1b[2K"), "{rendered}");
    assert_eq!(term.foreground_calls, 1);
    assert_eq!(term.size_calls, 1);
    assert_eq!(term.raw_enters, 0);
    assert_eq!(term.key_reads, 0);

    // Width too narrow for the fixed Done row (Done row is 27 columns, so it
    // needs at least 28 terminal columns).
    for columns in [0, 1, 20, 27] {
        let mut out = Vec::new();
        let mut term =
            FakeTerminal::keys(&[Key::Down, Key::Down, Key::Enter]).with_columns(Some(columns));
        assert_eq!(
            prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
            prompt::Outcome::TerminalTooNarrow {
                needed: 28,
                columns: (columns > 0).then_some(columns),
            },
            "columns={columns}"
        );
        let rendered = String::from_utf8_lossy(&out);
        assert!(!rendered.contains("Selector:"), "{rendered}");
        assert!(!rendered.contains("Done"), "{rendered}");
        assert_eq!(term.raw_enters, 0);
        assert_eq!(term.key_reads, 0);
    }

    // A long slug's fixed prefix cannot fit even on a wide terminal: fail closed
    // before HINT/frame/raw mode.
    let long_slug = format!(
        "{}/{}",
        "o".repeat(MAX_OWNER_BYTES),
        "r".repeat(MAX_REPO_NAME_BYTES)
    );
    let pending = vec![DetectedRepo {
        slug: slug(&long_slug),
        provenance: "remote".to_owned(),
    }];
    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Down, Key::Down, Key::Enter]).with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::TerminalTooNarrow {
            needed: 147,
            columns: Some(80),
        }
    );
    let rendered = String::from_utf8_lossy(&out);
    assert!(!rendered.contains("Selector:"), "{rendered}");
    assert!(!rendered.contains("Done"), "{rendered}");
    assert_eq!(term.raw_enters, 0);

    // Size query errors preserve the io error rather than becoming a width.
    let pending = pending_repos(&["org/a"]);
    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Down, Key::Down, Key::Enter]).with_size_error();
    let error = prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap_err();
    assert!(
        error.to_string().contains("terminal size ioctl failed"),
        "{error}"
    );
    assert_eq!(term.raw_enters, 0);

    // The exact minimum width (28 = Done row 27 + 1) is accepted.
    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Down, Key::Down, Key::Enter]).with_columns(Some(28));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: Vec::new(),
            declined: vec![slug("org/a")],
        }
    );
}

#[test]
fn selector_single_row_height_refuses_before_hint_frame_or_raw_mode() {
    let (_proj_dir, project) = temp_project();
    let pending = numbered_repos(23);
    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Eof]).with_rows(1);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::TerminalTooShort {
            needed_rows: 2,
            rows: 1,
        }
    );
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains("require host approval"), "{rendered}");
    assert!(!rendered.contains("Selector:"), "{rendered}");
    assert!(!rendered.contains("Done"), "{rendered}");
    assert!(!rendered.contains("\x1b[2K"), "{rendered}");
    assert_eq!(term.raw_enters, 0);
    assert_eq!(term.key_reads, 0);

    // A later change to one row refuses before handling Esc (not Aborted) and
    // writes no redraw.
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&[Key::Escape]).with_size_sequence(&[
        TerminalSize { rows: 24, cols: 80 },
        TerminalSize { rows: 1, cols: 80 },
    ]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::TerminalTooShort {
            needed_rows: 2,
            rows: 1,
        }
    );
    assert_eq!(
        frame_writes(&out).len(),
        1,
        "height refusal must not redraw"
    );
    assert_eq!(term.raw_enters, 1);
    assert_eq!(term.raw_leaves, 1);
}

#[test]
fn selector_twenty_three_repos_at_24_rows_scrolls_to_done() {
    let (_proj_dir, project) = temp_project();
    let pending = numbered_repos(23);
    let total = 24;
    let capacity = 23;
    let keys: Vec<Key> = std::iter::repeat_n(Key::Down, 23)
        .chain(std::iter::once(Key::Enter))
        .collect();
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&keys).with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: Vec::new(),
            declined: (0..23).map(|i| slug(&format!("org/r{i}"))).collect(),
        }
    );
    let frames = frame_writes(&out);
    assert_eq!(frames.len(), 24, "initial frame plus 23 Down redraws");
    let heights = vec![24; frames.len()];
    let snapshots = replay_frames(&frames, &heights, 80);
    let marks = vec![false; 23];
    assert_eq!(snapshots[0], expected_window(total, 0, capacity, 0, &marks));
    assert!(
        !snapshots[0].iter().any(|line| line.contains("Done")),
        "{:?}",
        snapshots[0]
    );
    assert_eq!(
        snapshots[23],
        expected_window(total, 1, capacity, 23, &marks)
    );
    assert_eq!(snapshots[23].last().unwrap(), "> Done — confirm and finish");
    assert!(
        !snapshots[23].iter().any(|line| line.contains("org/r0")),
        "{:?}",
        snapshots[23]
    );
}

#[test]
fn selector_width_and_height_refusals_give_concrete_caller_guidance() {
    let home = tempfile::tempdir().unwrap();
    let (proj_dir, project) = temp_project();
    std::fs::create_dir(proj_dir.path().join(".git")).unwrap();
    std::fs::write(
        proj_dir.path().join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/Org/App.git\n",
    )
    .unwrap();
    let inputs = || LaunchRepoInputs {
        no_git: false,
        cli_repos: &[],
        project: &project,
        home: Some(home.path()),
        repo_scan_roots: &[],
    };

    for (columns, expected_width) in [
        (Some(20), "terminal width 20 is too narrow"),
        (None, "terminal width is unknown"),
    ] {
        let mut term = FakeTerminal::keys(&[]).with_columns(columns);
        let mut out = Vec::new();
        let err = resolve_for_launch_with(inputs(), Some(&mut term), &mut out, 1000).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains(expected_width), "{msg}");
        assert!(
            msg.contains("agent-vm config repos approve --expect Org/App"),
            "{msg}"
        );
        assert!(
            msg.contains("agent-vm config repos decline --expect Org/App"),
            "{msg}"
        );
        assert!(msg.contains("--no-git"), "{msg}");
        assert!(
            !GithubRepoStore::new(home.path(), &project)
                .manifest_path()
                .exists()
        );
    }

    // Height refusal through the same caller path.
    let mut term = FakeTerminal::keys(&[]).with_rows(1);
    let mut out = Vec::new();
    let err = resolve_for_launch_with(inputs(), Some(&mut term), &mut out, 1000).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("terminal height 1 is too short"), "{msg}");
    assert!(msg.contains("needs at least 2 rows"), "{msg}");
    assert!(
        msg.contains("agent-vm config repos approve --expect Org/App"),
        "{msg}"
    );
    assert!(
        msg.contains("agent-vm config repos decline --expect Org/App"),
        "{msg}"
    );
    assert!(msg.contains("--no-git"), "{msg}");
    assert!(
        !GithubRepoStore::new(home.path(), &project)
            .manifest_path()
            .exists()
    );

    // `config repos approve` has the matching approve/decline guidance.
    let mut term = FakeTerminal::keys(&[]).with_columns(Some(20));
    let mut out = Vec::new();
    let err = approve_interactive(home.path(), &project, Some(&mut term), &mut out, 2000)
        .err()
        .expect("width refusal");
    let msg = format!("{err:#}");
    assert!(msg.contains("terminal width 20 is too narrow"), "{msg}");
    assert!(
        msg.contains("config repos approve --expect Org/App"),
        "{msg}"
    );
    assert!(
        msg.contains("config repos decline --expect Org/App"),
        "{msg}"
    );
    assert!(
        !GithubRepoStore::new(home.path(), &project)
            .manifest_path()
            .exists()
    );

    // Width change after the first frame refuses through both callers.
    let mut term = FakeTerminal::keys(&[Key::Char(' ')]).with_size_sequence(&[
        TerminalSize { rows: 24, cols: 80 },
        TerminalSize { rows: 24, cols: 40 },
    ]);
    let mut out = Vec::new();
    let err = resolve_for_launch_with(inputs(), Some(&mut term), &mut out, 3000).unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("terminal width changed from 80 to 40"),
        "{msg}"
    );
    assert!(msg.contains("no VM was started"), "{msg}");
    assert!(
        msg.contains("agent-vm config repos approve --expect Org/App"),
        "{msg}"
    );
    assert!(
        msg.contains("agent-vm config repos decline --expect Org/App"),
        "{msg}"
    );
    assert!(msg.contains("--no-git"), "{msg}");
    assert!(
        !GithubRepoStore::new(home.path(), &project)
            .manifest_path()
            .exists()
    );

    let mut term = FakeTerminal::keys(&[Key::Char(' ')]).with_size_sequence(&[
        TerminalSize { rows: 24, cols: 80 },
        TerminalSize { rows: 24, cols: 40 },
    ]);
    let mut out = Vec::new();
    let err = approve_interactive(home.path(), &project, Some(&mut term), &mut out, 4000)
        .err()
        .expect("resize refusal");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("terminal width changed from 80 to 40"),
        "{msg}"
    );
    assert!(
        msg.contains("config repos approve --expect Org/App"),
        "{msg}"
    );
    assert!(
        msg.contains("config repos decline --expect Org/App"),
        "{msg}"
    );
    assert!(
        !GithubRepoStore::new(home.path(), &project)
            .manifest_path()
            .exists()
    );
}

#[test]
fn selector_escapes_and_clips_long_untrusted_provenance_keeping_prefix_intact() {
    let (_proj_dir, project) = temp_project();
    let pending = vec![DetectedRepo {
        slug: slug("org/wide"),
        provenance: format!(
            "remote \u{1b}[31m \u{043f} control\u{0007} \"{}\"",
            "x".repeat(200)
        ),
    }];
    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Down, Key::Enter]).with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: Vec::new(),
            declined: vec![slug("org/wide")],
        }
    );
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("> [ ] org/wide ("), "{rendered}");
    assert!(
        rendered.contains("\\x1b[31m"),
        "escape byte is escaped: {rendered}"
    );
    assert!(
        rendered.contains("\\xd0\\xbf"),
        "non-ASCII escaped: {rendered}"
    );
    assert!(rendered.contains("\\x07"), "control escaped: {rendered}");
    assert!(!rendered.contains("\u{1b}[31m"), "no raw SGR: {rendered}");
    assert!(
        !rendered.contains('\u{043f}'),
        "no raw non-ASCII: {rendered}"
    );

    // Every block row in every frame is at most cols - 1 = 79 columns.
    for line in rendered.split('\n') {
        let line = line.rsplit("\u{1b}[2K").next().unwrap_or(line);
        let line = line.trim_start_matches('\r');
        if line.starts_with("> [") || line.starts_with("  [") || line.contains("Done —") {
            assert!(
                line.chars().count() <= 79,
                "block row wider than cols - 1: {line:?} ({})",
                line.chars().count()
            );
        }
    }
    let long_row = rendered
        .split('\n')
        .filter_map(|line| line.rsplit("\u{1b}[2K").next())
        .find(|line| line.starts_with("> [ ] org/wide"))
        .expect("repo row rendered");
    assert!(
        long_row.ends_with("...)"),
        "clipped row ends with marker: {long_row:?}"
    );
}

struct RecordingWriter {
    bytes: Vec<u8>,
    writes: Vec<Vec<u8>>,
}

impl RecordingWriter {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            writes: Vec::new(),
        }
    }
}

impl io::Write for RecordingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.bytes.extend_from_slice(buf);
        self.writes.push(buf.to_vec());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn selector_redraws_in_place_with_single_write_per_frame_and_ignored_keys_do_not_redraw() {
    let (_proj_dir, project) = temp_project();
    let pending = pending_repos(&["org/a", "org/b"]);
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&[
        Key::Tab,         // mark row 0 -> redraw 2
        Key::Unsupported, // ignored
        Key::Char('q'),   // ignored
        Key::Down,        // row 1 -> redraw 3
        Key::Char(' '),   // mark row 1 -> redraw 4
        Key::Down,        // Done -> redraw 5
        Key::Char('x'),   // ignored
        Key::Enter,       // finish, no redraw
    ]);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: vec![slug("org/a"), slug("org/b")],
            declined: Vec::new(),
        }
    );

    let frame_writes: Vec<&Vec<u8>> = out
        .writes
        .iter()
        .filter(|write| write.windows(4).any(|w| w == b"\x1b[2K"))
        .collect();
    assert_eq!(frame_writes.len(), 5, "one write_all per rendered frame");

    // First frame: each line starts with CR + erase, no cursor-up prefix.
    let first = String::from_utf8(frame_writes[0].clone()).unwrap();
    assert!(first.starts_with("\r\x1b[2K> [ ] org/a"), "{first:?}");
    assert!(!first.starts_with("\x1b[3A"), "{first:?}");
    assert_eq!(first.matches("Done — confirm and finish").count(), 1);
    assert_eq!(first.matches("\x1b[2K").count(), 3);
    assert!(first.ends_with('\n'));

    // Later frames start with cursor-up over all three block lines.
    for frame in &frame_writes[1..] {
        let text = String::from_utf8((*frame).clone()).unwrap();
        assert!(text.starts_with("\x1b[3A\r\x1b[2K"), "{text:?}");
        assert_eq!(text.matches("\x1b[2K").count(), 3, "{text:?}");
        assert_eq!(text.matches("Done — confirm and finish").count(), 1);
        assert!(text.ends_with('\n'));
    }
    // No appended plain frames or old Current row lines.
    let all = String::from_utf8(out.bytes).unwrap();
    assert!(!all.contains("Current row"), "{all}");
    assert!(!all.contains("Row 1/"), "{all}");
    assert!(!all.contains("[y/N]"), "{all}");
}

struct Screen {
    rows: Vec<Vec<char>>,
    cols: usize,
    row: usize,
    col: usize,
}

impl Screen {
    fn new(cols: usize) -> Self {
        Self {
            rows: vec![vec![' '; cols]; 64],
            cols,
            row: 0,
            col: 0,
        }
    }

    fn ensure_row(&mut self) {
        while self.row >= self.rows.len() {
            self.rows.push(vec![' '; self.cols]);
        }
    }

    fn feed(&mut self, output: &str) {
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
                let final_char = chars[j];
                match (params.as_str(), final_char) {
                    ("2", 'K') => {
                        self.ensure_row();
                        self.rows[self.row].fill(' ');
                    }
                    ("", 'J') => {
                        self.ensure_row();
                        for row in &mut self.rows[self.row..] {
                            row.fill(' ');
                        }
                    }
                    ("?2004", 'h') | ("?2004", 'l') => {}
                    (digits, 'A') => {
                        let count = digits.parse::<usize>().expect("cursor-up count");
                        self.row = self.row.saturating_sub(count);
                    }
                    _ => panic!("unexpected CSI {params:?}{final_char}"),
                }
                i = j + 1;
                continue;
            }
            match c {
                '\r' => self.col = 0,
                '\n' => {
                    self.row += 1;
                    self.col = 0;
                    self.ensure_row();
                }
                control if control.is_control() => panic!("unexpected control {control:?}"),
                printable => {
                    if self.col >= self.cols {
                        self.col = 0;
                        self.row += 1;
                        self.ensure_row();
                    }
                    self.rows[self.row][self.col] = printable;
                    self.col += 1;
                }
            }
            i += 1;
        }
    }

    fn line(&self, row: usize) -> String {
        self.rows[row]
            .iter()
            .collect::<String>()
            .trim_end()
            .to_owned()
    }

    fn lines(&self) -> Vec<String> {
        (0..self.rows.len())
            .map(|row| self.line(row))
            .filter(|line| !line.is_empty())
            .collect()
    }
}

#[test]
fn selector_screen_model_replay_keeps_one_frame_and_no_wrapped_long_row() {
    let (_proj_dir, project) = temp_project();
    let pending = vec![
        DetectedRepo {
            slug: slug("org/a"),
            provenance: "remote \"a\" in .git/config".to_owned(),
        },
        DetectedRepo {
            slug: slug("org/long"),
            provenance: format!("remote \"{}\"", "z".repeat(120)),
        },
    ];
    let columns = 80_u16;
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&[
        Key::Tab,       // mark org/a
        Key::Down,      // row 1
        Key::Char(' '), // mark org/long
        Key::Down,      // Done
        Key::Enter,     // finish
    ])
    .with_columns(Some(columns));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: vec![slug("org/a"), slug("org/long")],
            declined: Vec::new(),
        }
    );

    let mut screen = Screen::new(usize::from(columns));
    screen.feed(&String::from_utf8(out.bytes).unwrap());
    let lines = screen.lines();
    let done_index = lines
        .iter()
        .position(|line| line == "> Done — confirm and finish")
        .expect("Done row is visible");
    assert!(done_index >= 2, "{lines:?}");
    let block = &lines[done_index - 2..=done_index];
    assert_eq!(block[0], "  [x] org/a (remote \\\"a\\\" in .git/config)");
    assert!(
        block[1].starts_with("  [x] org/long ("),
        "long row keeps prefix: {:?}",
        block[1]
    );
    assert!(
        block[1].ends_with("...)"),
        "long row clipped: {:?}",
        block[1]
    );
    assert!(
        block[1].chars().count() < usize::from(columns),
        "long row width {} <= cols - 1",
        block[1].chars().count()
    );
    assert_eq!(block[2], "> Done — confirm and finish");

    // The redraw overwrote old markers in place: only the final marks remain.
    let marked_lines: Vec<_> = lines
        .iter()
        .filter(|line| line.contains("[x] org/"))
        .collect();
    assert_eq!(marked_lines.len(), 2, "{lines:?}");
    assert!(
        !lines
            .iter()
            .any(|line| line.contains("> [ ]") || line.contains("  [ ]")),
        "stale unmarked cursor/marker survived: {lines:?}"
    );
    // The summary follows the frame, one line below Done.
    assert!(
        lines[done_index + 1..]
            .iter()
            .any(|line| line.contains("GitHub repository decisions for")),
        "{lines:?}"
    );
}

fn numbered_repos(count: usize) -> Vec<DetectedRepo> {
    (0..count)
        .map(|index| DetectedRepo {
            slug: slug(&format!("org/r{index}")),
            provenance: format!("remote \"org/r{index}\" in .git/config"),
        })
        .collect()
}

fn numbered_row(index: usize, total: usize, cursor: usize, marked: bool) -> String {
    let active = if cursor == index { "> " } else { "  " };
    if index + 1 == total {
        format!("{active}Done — confirm and finish")
    } else {
        let mark = if marked { "[x]" } else { "[ ]" };
        format!("{active}{mark} org/r{index} (remote \\\"org/r{index}\\\" in .git/config)")
    }
}

fn expected_window(
    total: usize,
    start: usize,
    capacity: usize,
    cursor: usize,
    marks: &[bool],
) -> Vec<String> {
    (start..start + capacity)
        .map(|index| {
            let marked = marks.get(index).copied().unwrap_or(false);
            numbered_row(index, total, cursor, marked)
        })
        .collect()
}

fn frame_writes(out: &RecordingWriter) -> Vec<String> {
    out.writes
        .iter()
        .filter(|write| write.windows(4).any(|window| window == b"\x1b[2K"))
        .map(|write| String::from_utf8(write.clone()).expect("frame write is UTF-8"))
        .collect()
}

fn oracle_viewport_capacity(total: usize, available: usize) -> usize {
    total.min(available)
}

fn oracle_viewport_start(total: usize, capacity: usize, cursor: usize, start: usize) -> usize {
    let max_start = total - capacity;
    let clamped = start.min(max_start);
    if cursor < clamped {
        cursor
    } else if cursor >= clamped + capacity {
        cursor + 1 - capacity
    } else {
        clamped
    }
}

fn replay_frames(frames: &[String], heights: &[usize], cols: usize) -> Vec<Vec<String>> {
    assert_eq!(frames.len(), heights.len());
    let mut screen = BoundedScreen::new(heights[0], cols);
    let mut snapshots = Vec::with_capacity(frames.len());
    let mut previous_rows = None;
    for (index, (frame, &height)) in frames.iter().zip(heights).enumerate() {
        if let Some(rows) = previous_rows {
            let expected = format!("\x1b[{rows}A");
            assert!(
                frame.starts_with(&expected),
                "frame {index} must move up exactly {rows} rows: {frame:?}"
            );
        }
        if height != screen.height() {
            screen.resize(height, cols);
        }
        screen.feed(frame);
        snapshots.push(screen.lines());
        previous_rows = Some(frame.matches("\x1b[2K").count());
    }
    snapshots
}

fn parsed_window_start(lines: &[String], total: usize) -> usize {
    let first = lines.first().expect("frame has rows");
    if first.contains("Done — confirm and finish") {
        return total - 1;
    }
    let marker = "org/r";
    let pos = first.find(marker).expect("repo row") + marker.len();
    let digits: String = first[pos..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().expect("repo index")
}

fn assert_selector_snapshot(lines: &[String], max_rows: usize, cursor: usize, total: usize) {
    assert!(
        lines.len() <= max_rows,
        "frame rows {} exceed {max_rows}: {lines:?}",
        lines.len()
    );
    assert_eq!(
        lines.iter().filter(|line| line.starts_with("> ")).count(),
        1,
        "one active row: {lines:?}"
    );
    if cursor == total - 1 {
        assert!(
            lines
                .iter()
                .any(|line| line == "> Done — confirm and finish"),
            "Done is visible when active: {lines:?}"
        );
    }
}

#[test]
fn viewport_kernel_matches_scrolling_oracle() {
    let totals = (1usize..=16).chain(std::iter::once(65));
    for total in totals {
        for available in 1..=total + 2 {
            let capacity = prompt::viewport_capacity(total, available);
            assert_eq!(capacity, oracle_viewport_capacity(total, available));
            assert!(capacity >= 1 && capacity <= total && capacity <= available);
        }
        for capacity in 1..=total {
            for start in 0..=total + 2 {
                for cursor in 0..total {
                    let next = prompt::viewport_start(prompt::ViewportFacts {
                        total,
                        capacity,
                        cursor,
                        start,
                    });
                    let expected = oracle_viewport_start(total, capacity, cursor, start);
                    assert_eq!(
                        next, expected,
                        "total={total} capacity={capacity} cursor={cursor} start={start}"
                    );
                    assert!(next <= total - capacity);
                    assert!(next <= cursor);
                    assert!(cursor < next + capacity);
                    if capacity == total {
                        assert_eq!(next, 0);
                    }
                    let clamped = start.min(total - capacity);
                    if cursor < clamped {
                        assert_eq!(next, cursor);
                    } else if cursor >= clamped + capacity {
                        assert_eq!(next, cursor + 1 - capacity);
                    } else {
                        assert_eq!(next, clamped);
                    }
                }
            }
        }
    }
}

#[test]
fn selector_64_repos_scrolls_at_small_heights() {
    let (_proj_dir, project) = temp_project();
    let pending = numbered_repos(64);
    let total = 65;
    let declined: Vec<_> = (0..64).map(|i| slug(&format!("org/r{i}"))).collect();
    let mut keys = Vec::with_capacity(194);
    keys.extend(vec![Key::Down; 64]);
    keys.extend(vec![Key::Up; 64]);
    keys.extend(vec![Key::Down; 64]);
    keys.push(Key::Down);
    keys.push(Key::Enter);
    let marks = vec![false; 64];

    for rows in [2_u16, 3, 4, 5, 8, 24, 65, 66] {
        let capacity = usize::from(rows - 1).min(total);
        let mut out = RecordingWriter::new();
        let mut term = FakeTerminal::keys(&keys)
            .with_rows(rows)
            .with_columns(Some(80));
        assert_eq!(
            prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
            prompt::Outcome::Decided {
                approved: Vec::new(),
                declined: declined.clone(),
            },
            "height {rows}"
        );
        let frames = frame_writes(&out);
        assert_eq!(frames.len(), 194, "height {rows}: initial plus 193 redraws");

        let mut screen = BoundedScreen::new(usize::from(rows), 80);
        let mut cursor = 0usize;
        let mut start = 0usize;
        let mut starts = Vec::with_capacity(frames.len());
        for (frame_index, frame) in frames.iter().enumerate() {
            if frame_index > 0 {
                if frame_index <= 64 || frame_index > 128 {
                    cursor = (cursor + 1).min(total - 1);
                } else {
                    cursor = cursor.saturating_sub(1);
                }
                start = oracle_viewport_start(total, capacity, cursor, start);
            }
            screen.feed(frame);
            let lines = screen.lines();
            assert_eq!(
                lines,
                expected_window(total, start, capacity, cursor, &marks),
                "height {rows} frame {frame_index} start {start} cursor {cursor}"
            );
            assert_selector_snapshot(&lines, usize::from(rows) - 1, cursor, total);
            assert_eq!(parsed_window_start(&lines, total), start);
            starts.push(start);
        }
        assert_eq!(
            starts[193], starts[192],
            "extra Down at Done keeps the bounded window at height {rows}"
        );

        match rows {
            2 => {
                assert_eq!(starts[1], 1);
                assert_eq!(starts[64], 64);
                assert_eq!(starts[65], 63);
                assert_eq!(starts[128], 0);
                assert_eq!(starts[129], 1);
                assert_eq!(starts[192], 64);
            }
            5 => {
                assert_eq!(starts[0], 0);
                assert_eq!(starts[3], 0);
                assert_eq!(starts[4], 1);
                assert_eq!(starts[64], 61);
                assert_eq!(starts[67], 61);
                assert_eq!(starts[68], 60);
                assert_eq!(starts[128], 0);
                assert_eq!(starts[129], 0);
                assert_eq!(starts[132], 1);
                assert_eq!(starts[192], 61);
            }
            24 => {
                assert_eq!(starts[0], 0);
                assert_eq!(starts[22], 0);
                assert_eq!(starts[23], 1);
                assert_eq!(starts[64], 42);
            }
            65 => {
                assert_eq!(starts[0], 0);
                assert_eq!(starts[63], 0);
                assert_eq!(starts[64], 1);
                assert_eq!(starts[65], 1);
                assert_eq!(starts[67], 1);
                assert_eq!(starts[128], 0);
                assert_eq!(starts[192], 1);
            }
            66 => {
                assert!(starts.iter().all(|&start| start == 0));
            }
            _ => {}
        }
    }
}

#[test]
fn selector_transitions_keep_cursor_visible_with_minimal_scroll() {
    let (_proj_dir, project) = temp_project();
    let pending = numbered_repos(64);
    let total = 65;
    let declined: Vec<_> = (0..64).map(|i| slug(&format!("org/r{i}"))).collect();
    let marks = vec![false; 64];
    let h5 = TerminalSize { rows: 5, cols: 80 };

    let mut keys = vec![Key::Down; 64];
    keys.push(Key::Down);
    keys.push(Key::Enter);

    // Grow at Done: height 5 (start 61) -> height 24 (start 42).
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&keys)
        .with_rows(24)
        .with_size_sequence(&vec![h5; 65])
        .with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: Vec::new(),
            declined: declined.clone(),
        }
    );
    let frames = frame_writes(&out);
    assert_eq!(frames.len(), 66);
    let mut heights = vec![5; 65];
    heights.push(24);
    let snapshots = replay_frames(&frames, &heights, 80);
    assert_eq!(snapshots[64], expected_window(total, 61, 4, 64, &marks));
    assert_eq!(snapshots[65], expected_window(total, 42, 23, 64, &marks));
    assert_eq!(parsed_window_start(&snapshots[64], total), 61);
    assert_eq!(parsed_window_start(&snapshots[65], total), 42);

    // Fallback at Done: height 5 (start 61) -> rows 0 (full list, start 0).
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&keys)
        .with_rows(0)
        .with_size_sequence(&vec![h5; 65])
        .with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: Vec::new(),
            declined: declined.clone(),
        }
    );
    let frames = frame_writes(&out);
    assert_eq!(frames.len(), 66);
    let mut heights = vec![5; 65];
    heights.push(66);
    let snapshots = replay_frames(&frames, &heights, 80);
    assert_eq!(snapshots[64], expected_window(total, 61, 4, 64, &marks));
    assert_eq!(snapshots[65], expected_window(total, 0, 65, 64, &marks));
    assert_eq!(parsed_window_start(&snapshots[65], total), 0);

    // Return from fallback: rows 0 -> height 5 at Done (start 0 -> 61).
    let zero = TerminalSize { rows: 0, cols: 80 };
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&keys)
        .with_rows(5)
        .with_size_sequence(&vec![zero; 65])
        .with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: Vec::new(),
            declined: declined.clone(),
        }
    );
    let frames = frame_writes(&out);
    assert_eq!(frames.len(), 66);
    let mut heights = vec![66; 65];
    heights.push(5);
    let snapshots = replay_frames(&frames, &heights, 80);
    assert_eq!(snapshots[64], expected_window(total, 0, 65, 64, &marks));
    assert_eq!(snapshots[65], expected_window(total, 61, 4, 64, &marks));
    assert_eq!(parsed_window_start(&snapshots[65], total), 61);

    // Shrink mid-list: cursor 22, height 24 -> height 5 keeps the cursor and
    // minimal start (start 0 -> 19).
    let mut keys = vec![Key::Down; 22];
    keys.push(Key::Char(' '));
    keys.push(Key::Eof);
    let h24 = TerminalSize { rows: 24, cols: 80 };
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&keys)
        .with_rows(5)
        .with_size_sequence(&[h24; 23])
        .with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Aborted
    );
    let frames = frame_writes(&out);
    assert_eq!(frames.len(), 24);
    let mut heights = vec![24; 23];
    heights.push(5);
    let snapshots = replay_frames(&frames, &heights, 80);
    let mut marked = vec![false; 64];
    marked[22] = true;
    assert_eq!(snapshots[22], expected_window(total, 0, 23, 22, &marks));
    assert_eq!(snapshots[23], expected_window(total, 19, 4, 22, &marked));
    assert!(
        snapshots[23]
            .iter()
            .any(|line| line.starts_with("> [x] org/r22"))
    );

    // Up from Done at height 2 moves the one-row window to the previous repo.
    let mut keys = vec![Key::Down; 64];
    keys.push(Key::Up);
    keys.push(Key::Eof);
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&keys)
        .with_rows(2)
        .with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Aborted
    );
    let frames = frame_writes(&out);
    assert_eq!(frames.len(), 66);
    let snapshots = replay_frames(&frames, &vec![2; 66], 80);
    assert_eq!(snapshots[64], expected_window(total, 64, 1, 64, &marks));
    assert_eq!(snapshots[65], expected_window(total, 63, 1, 63, &marks));
    assert_eq!(parsed_window_start(&snapshots[64], total), 64);
    assert_eq!(parsed_window_start(&snapshots[65], total), 63);
}

#[test]
fn selector_zero_rows_renders_full_list() {
    let (_proj_dir, project) = temp_project();
    let pending = numbered_repos(64);
    let total = 65;
    let declined: Vec<_> = (1..64).map(|i| slug(&format!("org/r{i}"))).collect();
    let declined_all: Vec<_> = (0..64).map(|i| slug(&format!("org/r{i}"))).collect();

    let mut keys = vec![Key::Tab];
    keys.extend(vec![Key::Down; 64]);
    keys.push(Key::Enter);
    let ended = FakeTerminal::keys(&keys);
    let mut out = RecordingWriter::new();
    let mut term = ended.with_rows(0).with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: vec![slug("org/r0")],
            declined: declined.clone(),
        }
    );
    let frames = frame_writes(&out);
    assert_eq!(frames.len(), 66);
    let snapshots = replay_frames(&frames, &vec![66; 66], 80);
    let mut marked = vec![false; 64];
    marked[0] = true;
    assert_eq!(snapshots[0], expected_window(total, 0, 65, 0, &[false; 64]));
    assert_eq!(snapshots[1], expected_window(total, 0, 65, 0, &marked));
    assert_eq!(snapshots[65], expected_window(total, 0, 65, 64, &marked));
    assert!(snapshots.iter().all(|lines| lines.len() == 65));

    // Height changes 5 -> 0 -> 5 at Done.
    let h5 = TerminalSize { rows: 5, cols: 80 };
    let zero = TerminalSize { rows: 0, cols: 80 };
    let mut sizes = vec![h5; 65];
    sizes.push(zero);
    let mut keys = vec![Key::Down; 64];
    keys.push(Key::Down);
    keys.push(Key::Down);
    keys.push(Key::Enter);
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&keys)
        .with_rows(5)
        .with_size_sequence(&sizes)
        .with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Decided {
            approved: Vec::new(),
            declined: declined_all,
        }
    );
    let frames = frame_writes(&out);
    assert_eq!(frames.len(), 67);
    let mut heights = vec![5; 65];
    heights.push(66);
    heights.push(5);
    let snapshots = replay_frames(&frames, &heights, 80);
    let marks = vec![false; 64];
    assert_eq!(snapshots[64], expected_window(total, 61, 4, 64, &marks));
    assert_eq!(snapshots[65], expected_window(total, 0, 65, 64, &marks));
    assert_eq!(snapshots[66], expected_window(total, 61, 4, 64, &marks));
}

#[test]
fn selector_height_shrink_redraw_clears_stale_rows() {
    let (_proj_dir, project) = temp_project();
    let pending = numbered_repos(24);
    let total = 25;
    let h8 = TerminalSize { rows: 8, cols: 80 };
    let h4 = TerminalSize { rows: 4, cols: 80 };
    let mut keys = vec![Key::Down; 2];
    keys.push(Key::Char(' '));
    keys.push(Key::Char(' '));
    keys.push(Key::Eof);
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&keys)
        .with_rows(8)
        .with_size_sequence(&[h8, h8, h4, h4, h8])
        .with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Aborted
    );
    let frames = frame_writes(&out);
    assert_eq!(frames.len(), 5);
    assert!(!frames[0].contains("\x1b[J"));
    assert!(!frames[1].contains("\x1b[J"));
    assert!(
        frames[2].contains("\x1b[J"),
        "shrink frame: {:?}",
        frames[2]
    );
    assert!(frames[2].starts_with("\x1b[7A"), "{:?}", frames[2]);
    assert!(!frames[3].contains("\x1b[J"));
    assert!(frames[3].starts_with("\x1b[3A"), "{:?}", frames[3]);
    assert!(!frames[4].contains("\x1b[J"));
    assert!(frames[4].starts_with("\x1b[3A"), "{:?}", frames[4]);

    let snapshots = replay_frames(&frames, &[8, 8, 4, 4, 8], 80);
    let marks = vec![false; 24];
    assert_eq!(snapshots[0], expected_window(total, 0, 7, 0, &marks));
    assert_eq!(snapshots[1], expected_window(total, 0, 7, 1, &marks));
    assert_eq!(snapshots[2], expected_window(total, 0, 3, 2, &marks));
    let mut marked = vec![false; 24];
    marked[2] = true;
    assert_eq!(snapshots[3], expected_window(total, 0, 3, 2, &marked));
    assert_eq!(snapshots[4], expected_window(total, 0, 7, 2, &marks));
}

#[test]
fn selector_width_resize_still_refuses_if_height_also_changes() {
    let (_proj_dir, project) = temp_project();
    let pending = numbered_repos(2);
    for next in [
        TerminalSize { rows: 10, cols: 40 },
        TerminalSize { rows: 1, cols: 40 },
    ] {
        let mut out = RecordingWriter::new();
        let mut term = FakeTerminal::keys(&[Key::Char(' ')])
            .with_size_sequence(&[TerminalSize { rows: 24, cols: 80 }, next]);
        assert_eq!(
            prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
            prompt::Outcome::TerminalResized { was: 80, now: 40 },
            "next size {next:?}"
        );
        assert_eq!(frame_writes(&out).len(), 1, "next size {next:?}");
    }
}

#[test]
fn selector_shrink_resize_to_one_row_refuses_before_redraw() {
    let (_proj_dir, project) = temp_project();
    let pending = numbered_repos(24);
    let mut out = RecordingWriter::new();
    let mut term = FakeTerminal::keys(&[Key::Down, Key::Down, Key::Down, Key::Down, Key::Down])
        .with_rows(8)
        .with_size_sequence(&[
            TerminalSize { rows: 8, cols: 80 },
            TerminalSize { rows: 8, cols: 80 },
            TerminalSize { rows: 8, cols: 80 },
            TerminalSize { rows: 8, cols: 80 },
            TerminalSize { rows: 8, cols: 80 },
            TerminalSize { rows: 1, cols: 80 },
        ])
        .with_columns(Some(80));
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::TerminalTooShort {
            needed_rows: 2,
            rows: 1,
        }
    );
    assert_eq!(frame_writes(&out).len(), 5);
}

#[test]
fn resolve_for_launch_enforces_gate_across_all_modes() {
    let home = tempfile::tempdir().unwrap();
    let (proj_dir, project) = temp_project();
    std::fs::create_dir(proj_dir.path().join(".git")).unwrap();
    std::fs::write(
        proj_dir.path().join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/Org/App.git\n",
    )
    .unwrap();

    // 1. Non-interactive unapproved fails closed and writes nothing.
    let mut out = Vec::new();
    let err = resolve_for_launch_with(
        LaunchRepoInputs {
            no_git: false,
            cli_repos: &[],
            project: &project,
            home: Some(home.path()),
            repo_scan_roots: &[],
        },
        None,
        &mut out,
        1000,
    )
    .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("Org/App"));
    assert!(msg.contains("agent-vm config repos approve --expect Org/App"));
    assert!(msg.contains("agent-vm config repos decline --expect Org/App"));
    assert!(
        !GithubRepoStore::new(home.path(), &project)
            .manifest_path()
            .exists()
    );

    // 2. $HOME unset fails closed when repos detected, succeeds with --no-git.
    let err_no_home = resolve_for_launch_with(
        LaunchRepoInputs {
            no_git: false,
            cli_repos: &[],
            project: &project,
            home: None,
            repo_scan_roots: &[],
        },
        None,
        &mut out,
        1000,
    )
    .unwrap_err();
    assert!(format!("{err_no_home:#}").contains("$HOME is unset"));

    let no_git_res = resolve_for_launch_with(
        LaunchRepoInputs {
            no_git: true,
            cli_repos: &[slug("cli/override")],
            project: &project,
            home: None,
            repo_scan_roots: &[],
        },
        None,
        &mut out,
        1000,
    )
    .unwrap();
    assert_eq!(no_git_res.allowed_repos, vec!["cli/override"]);
    assert_eq!(
        no_git_res.no_git_override_notice.as_deref(),
        Some(
            "==> --no-git skips cwd remote auto-detection, but --repo overrides are kept (1 entry)"
        )
    );

    // Duplicate --repo overrides (case-insensitively equal) deduplicate in both allowed_repos and the notice count.
    let no_git_dup = resolve_for_launch_with(
        LaunchRepoInputs {
            no_git: true,
            cli_repos: &[slug("cli/override"), slug("CLI/OVERRIDE")],
            project: &project,
            home: None,
            repo_scan_roots: &[],
        },
        None,
        &mut out,
        1000,
    )
    .unwrap();
    assert_eq!(no_git_dup.allowed_repos, vec!["cli/override"]);
    assert_eq!(
        no_git_dup.no_git_override_notice.as_deref(),
        Some(
            "==> --no-git skips cwd remote auto-detection, but --repo overrides are kept (1 entry)"
        )
    );

    // 3. Aborting the selector writes nothing.
    let mut term = FakeTerminal::keys(&[Key::Escape]);
    let err_aborted = resolve_for_launch_with(
        LaunchRepoInputs {
            no_git: false,
            cli_repos: &[],
            project: &project,
            home: Some(home.path()),
            repo_scan_roots: &[],
        },
        Some(&mut term),
        &mut out,
        1000,
    )
    .unwrap_err();
    assert!(format!("{err_aborted:#}").contains("aborted"));
    assert!(
        !GithubRepoStore::new(home.path(), &project)
            .manifest_path()
            .exists()
    );

    // 4. Interactive approve persists and allows subsequent non-interactive launch (case-insensitive).
    let mut term = FakeTerminal::keys(&[Key::Char(' '), Key::Down, Key::Enter]);
    let approved = resolve_for_launch_with(
        LaunchRepoInputs {
            no_git: false,
            cli_repos: &[],
            project: &project,
            home: Some(home.path()),
            repo_scan_roots: &[],
        },
        Some(&mut term),
        &mut out,
        1000,
    )
    .unwrap();
    assert_eq!(approved.allowed_repos, vec!["Org/App"]);
    assert_eq!(term.read_calls, 0);
    assert!(String::from_utf8_lossy(&out).contains("==> approved GitHub repository Org/App"));

    std::fs::write(
        proj_dir.path().join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/org/app.git\n",
    )
    .unwrap();
    let warm = resolve_for_launch_with(
        LaunchRepoInputs {
            no_git: false,
            cli_repos: &[slug("ORG/APP"), slug("extra/repo")],
            project: &project,
            home: Some(home.path()),
            repo_scan_roots: &[],
        },
        None,
        &mut out,
        2000,
    )
    .unwrap();
    assert_eq!(warm.allowed_repos, vec!["org/app", "extra/repo"]);
    let _ = (GITHUB_REPOS_FILE, one_line::text("ok"));
}

#[test]
fn narrowed_launch_grants_approved_only_and_requires_decisions_for_undecided() {
    let home = tempfile::tempdir().unwrap();
    let (proj_dir, project) = temp_project();
    let git = proj_dir.path().join(".git");
    std::fs::create_dir(&git).unwrap();
    let config_path = git.join("config");
    let decided_config = "[remote \"a\"]\n\turl = https://github.com/org/approved-1.git\n\
         [remote \"b\"]\n\turl = https://github.com/org/approved-2.git\n\
         [remote \"c\"]\n\turl = https://github.com/org/approved-3.git\n\
         [remote \"d\"]\n\turl = https://github.com/org/declined.git\n";
    std::fs::write(&config_path, decided_config).unwrap();

    let store = GithubRepoStore::new(home.path(), &project);
    let approved = [
        slug("org/approved-1"),
        slug("org/approved-2"),
        slug("org/approved-3"),
    ];
    store
        .decide(&approved, &[slug("org/declined")], 1000)
        .unwrap();
    let manifest = store.manifest_path();
    let before_bytes = std::fs::read(&manifest).unwrap();
    let before_meta = std::fs::metadata(&manifest).unwrap();

    fn inputs<'a>(
        project: &'a ProjectDir,
        home: &'a Path,
        cli_repos: &'a [RepoSlug],
    ) -> LaunchRepoInputs<'a> {
        LaunchRepoInputs {
            no_git: false,
            cli_repos,
            project,
            home: Some(home),
            repo_scan_roots: &[],
        }
    }
    let mut out = Vec::new();

    // Every detected repository is decided: non-interactive launch narrows to approved only.
    let narrowed =
        resolve_for_launch_with(inputs(&project, home.path(), &[]), None, &mut out, 2000).unwrap();
    assert_eq!(
        narrowed.allowed_repos,
        vec!["org/approved-1", "org/approved-2", "org/approved-3"]
    );
    assert_eq!(std::fs::read(&manifest).unwrap(), before_bytes);
    let after_meta = std::fs::metadata(&manifest).unwrap();
    assert_eq!(before_meta.ino(), after_meta.ino());
    assert_eq!(
        before_meta.modified().unwrap(),
        after_meta.modified().unwrap()
    );

    // Explicit --repo grants single-launch scope for a declined repository without writing.
    let overridden = resolve_for_launch_with(
        inputs(&project, home.path(), &[slug("org/declined")]),
        None,
        &mut out,
        2000,
    )
    .unwrap();
    assert_eq!(
        overridden.allowed_repos,
        vec![
            "org/approved-1",
            "org/approved-2",
            "org/approved-3",
            "org/declined"
        ]
    );
    assert_eq!(std::fs::read(&manifest).unwrap(), before_bytes);

    // Interactive launch with every detected repository decided prompts nothing.
    let mut silent = FakeTerminal::keys(&[]);
    let interactive = resolve_for_launch_with(
        inputs(&project, home.path(), &[]),
        Some(&mut silent),
        &mut out,
        2000,
    )
    .unwrap();
    assert_eq!(
        interactive.allowed_repos,
        vec!["org/approved-1", "org/approved-2", "org/approved-3"]
    );
    assert_eq!(silent.foreground_calls, 0);
    assert_eq!(silent.read_calls, 0);

    // A fifth undecided repository refuses non-interactively with both commands.
    std::fs::write(
        &config_path,
        format!("{decided_config}[remote \"e\"]\n\turl = https://github.com/org/undecided.git\n"),
    )
    .unwrap();
    let err = resolve_for_launch_with(inputs(&project, home.path(), &[]), None, &mut out, 3000)
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(
        msg.contains("undecided GitHub repositories detected"),
        "{msg}"
    );
    assert!(msg.contains("already declined (1): org/declined"), "{msg}");
    assert!(msg.contains("+ org/undecided"), "{msg}");
    assert!(
        msg.contains("agent-vm config repos approve --expect org/undecided"),
        "{msg}"
    );
    assert!(
        msg.contains("agent-vm config repos decline --expect org/undecided"),
        "{msg}"
    );
    assert_eq!(std::fs::read(&manifest).unwrap(), before_bytes);

    // Interactive launch prompts for the undecided repository only; approval narrows to
    // approved repositories and keeps the declined one out of the launch scope.
    let mut term = FakeTerminal::keys(&[Key::Char(' '), Key::Down, Key::Enter]);
    out.clear();
    let approved_after = resolve_for_launch_with(
        inputs(&project, home.path(), &[]),
        Some(&mut term),
        &mut out,
        4000,
    )
    .unwrap();
    let rendered = String::from_utf8_lossy(&out);
    assert!(rendered.contains("new (undecided, 1):"), "{rendered}");
    assert!(rendered.contains("[ ] org/undecided"), "{rendered}");
    assert!(!rendered.contains("org/declined"), "{rendered}");
    assert_eq!(term.read_calls, 0);
    assert_eq!(
        approved_after.allowed_repos,
        vec![
            "org/approved-1",
            "org/approved-2",
            "org/approved-3",
            "org/undecided"
        ]
    );
    let loaded = match store.read().unwrap() {
        ReadOutcome::Present(loaded) => loaded,
        other => panic!("expected present store, got {other:?}"),
    };
    assert!(
        loaded
            .declined()
            .any(|entry| entry.slug == slug("org/declined"))
    );
}

#[test]
fn launch_selector_abort_escape_eof_and_ignored_keys_leave_store_unchanged() {
    let home = tempfile::tempdir().unwrap();
    let (proj_dir, project) = temp_project();
    let git = proj_dir.path().join(".git");
    std::fs::create_dir(&git).unwrap();
    std::fs::write(
        git.join("config"),
        "[remote \"a\"]\n\turl = https://github.com/org/a.git\n\
         [remote \"u\"]\n\turl = https://github.com/org/undecided.git\n",
    )
    .unwrap();
    let store = GithubRepoStore::new(home.path(), &project);
    store
        .decide(&[slug("org/a")], &[slug("org/declined")], 1000)
        .unwrap();
    let manifest = store.manifest_path();
    let before = std::fs::read(&manifest).unwrap();

    let cases = [
        FakeTerminal::keys(&[Key::Escape]),
        FakeTerminal::keys(&[Key::Abort]),
        FakeTerminal::keys(&[Key::Eof]),
        FakeTerminal::keys(&[Key::Unsupported, Key::Char('q'), Key::Escape]),
    ];
    for mut term in cases {
        let mut out = Vec::new();
        let err = resolve_for_launch_with(
            LaunchRepoInputs {
                no_git: false,
                cli_repos: &[],
                project: &project,
                home: Some(home.path()),
                repo_scan_roots: &[],
            },
            Some(&mut term),
            &mut out,
            2000,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("no VM was started"), "{err:#}");
        assert!(!term.raw_active, "raw mode must be restored");
        assert!(!term.paste_enabled, "bracketed paste must be restored");
        assert_eq!(term.read_calls, 0);
        assert_eq!(std::fs::read(&manifest).unwrap(), before);
    }
    let loaded = match store.read().unwrap() {
        ReadOutcome::Present(loaded) => loaded,
        other => panic!("expected Present store, got {other:?}"),
    };
    assert!(
        loaded
            .declined()
            .any(|entry| entry.slug == slug("org/declined"))
    );
    assert!(
        !loaded
            .repos
            .iter()
            .any(|entry| entry.slug == slug("org/undecided"))
    );
}

#[test]
fn launch_selector_done_with_all_unmarked_declines_undecided_and_grants_no_new_scope() {
    let home = tempfile::tempdir().unwrap();
    let (proj_dir, project) = temp_project();
    let git = proj_dir.path().join(".git");
    std::fs::create_dir(&git).unwrap();
    std::fs::write(
        git.join("config"),
        "[remote \"a\"]\n\turl = https://github.com/org/a.git\n\
         [remote \"u\"]\n\turl = https://github.com/org/undecided.git\n",
    )
    .unwrap();
    let store = GithubRepoStore::new(home.path(), &project);
    store.decide(&[slug("org/a")], &[], 1000).unwrap();

    let mut out = Vec::new();
    // One pending row: move to Done without marking it, then finish.
    let mut term = FakeTerminal::keys(&[Key::Down, Key::Down, Key::Enter]);
    let resolved = resolve_for_launch_with(
        LaunchRepoInputs {
            no_git: false,
            cli_repos: &[],
            project: &project,
            home: Some(home.path()),
            repo_scan_roots: &[],
        },
        Some(&mut term),
        &mut out,
        2000,
    )
    .unwrap();
    assert_eq!(resolved.allowed_repos, vec!["org/a"]);
    assert_eq!(term.read_calls, 0);
    let loaded = match store.read().unwrap() {
        ReadOutcome::Present(loaded) => loaded,
        other => panic!("expected Present store, got {other:?}"),
    };
    assert!(
        loaded
            .declined()
            .any(|entry| entry.slug == slug("org/undecided"))
    );
    assert!(!loaded.repos.iter().any(
        |entry| entry.slug == slug("org/undecided") && entry.decision == RepoDecision::Approved
    ));
}

#[test]
fn approve_interactive_prompts_only_undecided_and_skips_declined() {
    let home = tempfile::tempdir().unwrap();
    let (proj_dir, project) = temp_project();
    let git = proj_dir.path().join(".git");
    std::fs::create_dir(&git).unwrap();
    std::fs::write(
        git.join("config"),
        "[remote \"a\"]\n\turl = https://github.com/org/approved.git\n\
         [remote \"b\"]\n\turl = https://github.com/org/declined.git\n\
         [remote \"c\"]\n\turl = https://github.com/org/undecided.git\n",
    )
    .unwrap();
    let store = GithubRepoStore::new(home.path(), &project);
    store
        .decide(&[slug("org/approved")], &[slug("org/declined")], 1000)
        .unwrap();

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Char(' '), Key::Down, Key::Enter]);
    let (outcome, _) =
        approve_interactive(home.path(), &project, Some(&mut term), &mut out, 2000).unwrap();
    let rendered = String::from_utf8_lossy(&out);
    assert!(
        rendered.contains("already approved (1): org/approved"),
        "{rendered}"
    );
    assert!(rendered.contains("new (undecided, 1):"), "{rendered}");
    assert!(rendered.contains("[ ] org/undecided"), "{rendered}");
    assert!(!rendered.contains("org/declined"), "{rendered}");
    assert_eq!(term.read_calls, 0);
    match outcome {
        InteractiveApproveOutcome::Decided { approved, declined } => {
            assert_eq!(approved, vec![slug("org/undecided")]);
            assert!(declined.is_empty());
        }
        InteractiveApproveOutcome::NothingPending => panic!("expected the undecided repository"),
    }

    // Every detected repository is now decided, so no terminal is needed or touched.
    let mut out = Vec::new();
    let (outcome, _) = approve_interactive(home.path(), &project, None, &mut out, 3000).unwrap();
    assert!(matches!(outcome, InteractiveApproveOutcome::NothingPending));
    assert!(out.is_empty());
    let loaded = match store.read().unwrap() {
        ReadOutcome::Present(loaded) => loaded,
        other => panic!("expected present store, got {other:?}"),
    };
    assert!(
        loaded
            .declined()
            .any(|entry| entry.slug == slug("org/declined"))
    );
}

#[test]
fn approve_interactive_records_mixed_selector_decisions_and_abort_writes_nothing() {
    let home = tempfile::tempdir().unwrap();
    let (proj_dir, project) = temp_project();
    let git = proj_dir.path().join(".git");
    std::fs::create_dir(&git).unwrap();
    std::fs::write(
        git.join("config"),
        "[remote \"a\"]\n\turl = https://github.com/org/a.git\n\
         [remote \"b\"]\n\turl = https://github.com/org/b.git\n",
    )
    .unwrap();

    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[
        Key::Char(' '), // mark org/a
        Key::Down,      // row org/b, leave unmarked
        Key::Down,      // Done
        Key::Enter,     // finish
    ]);
    let (outcome, _) =
        approve_interactive(home.path(), &project, Some(&mut term), &mut out, 2000).unwrap();
    match outcome {
        InteractiveApproveOutcome::Decided { approved, declined } => {
            assert_eq!(approved, vec![slug("org/a")]);
            assert_eq!(declined, vec![slug("org/b")]);
        }
        InteractiveApproveOutcome::NothingPending => panic!("expected pending repositories"),
    }
    let loaded = match GithubRepoStore::new(home.path(), &project).read().unwrap() {
        ReadOutcome::Present(loaded) => loaded,
        other => panic!("expected Present store, got {other:?}"),
    };
    let approved: Vec<_> = loaded
        .repos
        .iter()
        .filter(|entry| entry.decision == RepoDecision::Approved)
        .map(|entry| entry.slug.clone())
        .collect();
    let declined: Vec<_> = loaded.declined().map(|entry| entry.slug.clone()).collect();
    assert_eq!(approved, vec![slug("org/a")]);
    assert_eq!(declined, vec![slug("org/b")]);

    // A fresh project aborts on Ctrl-C and creates no store or lock.
    let abort_home = tempfile::tempdir().unwrap();
    let (abort_dir, abort_project) = temp_project();
    std::fs::create_dir(abort_dir.path().join(".git")).unwrap();
    std::fs::write(
        abort_dir.path().join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/org/a.git\n",
    )
    .unwrap();
    let mut out = Vec::new();
    let mut term = FakeTerminal::keys(&[Key::Abort]);
    assert!(
        approve_interactive(
            abort_home.path(),
            &abort_project,
            Some(&mut term),
            &mut out,
            3000
        )
        .is_err()
    );
    let abort_store = GithubRepoStore::new(abort_home.path(), &abort_project);
    assert!(!abort_store.manifest_path().exists());
    assert!(!abort_store.store_dir().join(LOCK_FILE).exists());
    assert!(!term.raw_active);
    assert!(!term.paste_enabled);
    assert_eq!(term.read_calls, 0);
}

#[test]
fn doctor_section_from_covers_home_store_and_scan_states() {
    let (_proj_dir, project) = temp_project();

    // 1. $HOME unset
    let (sec, err) = doctor_section_from(Ok(None), Some(&project));
    assert!(sec.contains("==> project github repos"), "{sec}");
    assert!(sec.contains("$HOME is not set"), "{sec}");
    assert!(err.is_none());

    // 2. $HOME lookup error
    let (sec, err) = doctor_section_from(Err(anyhow::anyhow!("bad home")), Some(&project));
    assert!(sec.contains("not read (bad home)"), "{sec}");
    assert!(err.is_some());

    // 3. Project directory unavailable
    let home = tempfile::tempdir().unwrap();
    let (sec, err) = doctor_section_from(Ok(Some(home.path().to_path_buf())), None);
    assert!(
        sec.contains("current project directory could not be resolved"),
        "{sec}"
    );
    assert!(err.is_none());

    // 4. Absent store with detected undecided repo
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/org/one.git\n",
    )
    .unwrap();
    let (sec, err) = doctor_section_from(Ok(Some(home.path().to_path_buf())), Some(&project));
    assert!(sec.contains("(absent; nothing approved)"), "{sec}");
    assert!(sec.contains("detected (undecided): org/one"), "{sec}");
    assert!(err.is_none());

    // 5. Present store with partial approval + new detected unapproved
    let store = GithubRepoStore::new(home.path(), &project);
    store.approve(&[slug("org/one")], 1000).unwrap();
    std::fs::write(
        project.path().join(".gitmodules"),
        "[submodule \"s\"]\n\tpath = s\n\turl = https://github.com/org/two.git\n",
    )
    .unwrap();
    let (sec, err) = doctor_section_from(Ok(Some(home.path().to_path_buf())), Some(&project));
    assert!(
        sec.contains("(approved: 1, declined: 0, mode 0600)"),
        "{sec}"
    );
    assert!(sec.contains("approved: org/one"), "{sec}");
    assert!(sec.contains("detected (undecided): org/two"), "{sec}");
    assert!(err.is_none());

    // 5b. Declined entry is listed with provenance; undecided additions remain listed.
    store.decide(&[], &[slug("org/two")], 2000).unwrap();
    std::fs::write(
        project.path().join(".gitmodules"),
        "[submodule \"s\"]\n\tpath = s\n\turl = https://github.com/org/two.git\n\
         [submodule \"u\"]\n\tpath = u\n\turl = https://github.com/org/three.git\n",
    )
    .unwrap();
    let (sec, err) = doctor_section_from(Ok(Some(home.path().to_path_buf())), Some(&project));
    assert!(
        sec.contains("(approved: 1, declined: 1, mode 0600)"),
        "{sec}"
    );
    assert!(sec.contains("approved: org/one"), "{sec}");
    assert!(
        sec.contains("declined: org/two (declined_ms=2000, submodule \"s\" in .gitmodules)"),
        "{sec}"
    );
    assert!(sec.contains("detected (undecided): org/three"), "{sec}");
    assert!(!sec.contains("detected (undecided): org/two"), "{sec}");
    assert!(err.is_none());

    // 6. Cap exceeded scan
    let mut many = String::new();
    for i in 0..=MAX_DETECTED_REPOS {
        many.push_str(&format!(
            "[remote \"r{i}\"]\n\turl = https://github.com/org/cap-{i}.git\n"
        ));
    }
    std::fs::write(project.path().join(".git").join("config"), many).unwrap();
    let (sec, err) = doctor_section_from(Ok(Some(home.path().to_path_buf())), Some(&project));
    assert!(sec.contains("exceeds 256 repository cap"), "{sec}");
    assert!(err.is_none());

    // 7. Newer store version
    let manifest = store.manifest_path();
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":3,"project":"{}","repos":[]}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    let (sec, err) = doctor_section_from(Ok(Some(home.path().to_path_buf())), Some(&project));
    assert!(sec.contains("newer agent-vm, version 3"), "{sec}");
    assert!(err.is_some());

    // 8. Damaged store
    std::fs::write(&manifest, b"{not json").unwrap();
    let (sec, err) = doctor_section_from(Ok(Some(home.path().to_path_buf())), Some(&project));
    assert!(sec.contains("not used:"), "{sec}");
    assert!(err.is_some());

    // 9. Untrusted (group-writable) store
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":2,"project":"{}","repos":[]}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&manifest, std::fs::Permissions::from_mode(0o620)).unwrap();
    let (sec, err) = doctor_section_from(Ok(Some(home.path().to_path_buf())), Some(&project));
    assert!(sec.contains("not used:"), "{sec}");
    assert!(sec.contains("not trusted"), "{sec}");
    assert!(err.is_some());
}

// ---- §1.7.3/§1.7.4: the GitHub store's directory route ----

/// A captured `$HOME` beside a real checkout, with every route level created by
/// hand: one shape on disk per table row, and nothing touching the process's
/// `HOME` or umask.
struct RouteFixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    project: ProjectDir,
}

impl RouteFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let home = base.join("home");
        let checkout = base.join("checkout");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&checkout).unwrap();
        let project = ProjectDir::from_path_for_tests(&checkout).unwrap();
        Self {
            _root: root,
            home,
            project,
        }
    }

    fn store(&self) -> GithubRepoStore<'_> {
        GithubRepoStore::new(&self.home, &self.project)
    }

    fn store_dir(&self) -> PathBuf {
        self.store().store_dir()
    }

    fn manifest(&self) -> PathBuf {
        self.store().manifest_path()
    }

    fn lock(&self) -> PathBuf {
        self.store_dir().join(LOCK_FILE)
    }

    fn projects(&self) -> PathBuf {
        crate::project_config::projects_dir(&self.home)
    }

    fn agent_vm(&self) -> PathBuf {
        self.home.join(crate::config::USER_CONFIG_DIR_RELATIVE)
    }

    fn dotconfig(&self) -> PathBuf {
        self.home.join(".config")
    }

    fn mkdir(&self, path: &Path, mode: u32) -> PathBuf {
        std::fs::create_dir_all(path).unwrap();
        self.chmod(path, mode);
        path.to_path_buf()
    }

    fn chmod(&self, path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `.config/agent-vm/projects/`, and no store.
    fn route_only(&self) {
        self.mkdir(&self.dotconfig(), 0o700);
        self.mkdir(&self.agent_vm(), 0o700);
        self.mkdir(&self.projects(), 0o700);
    }

    /// The whole route down to an empty store at `store_mode`.
    fn store_only(&self, store_mode: u32) {
        self.route_only();
        self.mkdir(&self.store_dir(), store_mode);
    }

    /// One approved slug through the store's own write path, so the manifest's
    /// shape and mode are the ones a real approval leaves.
    fn with_manifest(&self) {
        self.store().approve(&[slug("org/app")], 1000).unwrap();
    }
}

impl Drop for RouteFixture {
    fn drop(&mut self) {
        // A `0o100`/`0o300`/`0o500` level cannot be listed or removed, so every
        // level of the route is restored before the tempdir removes itself.
        for level in [
            &self.dotconfig(),
            &self.agent_vm(),
            &self.projects(),
            &self.store_dir(),
            &self.home,
        ] {
            let _ = std::fs::set_permissions(level, std::fs::Permissions::from_mode(0o700));
        }
    }
}

/// §1.7.3's route outcomes, projected so each row can be asserted exactly:
/// [`Problem`] and [`WriteError`] carry no `PartialEq` of their own.
#[derive(Debug, PartialEq, Eq)]
enum RouteProblem {
    Untrusted(AuthorityRefusal),
    Unreadable(String),
}

fn route_problem(problem: Problem) -> RouteProblem {
    match problem {
        Problem::Untrusted(refusal) => RouteProblem::Untrusted(refusal),
        Problem::Unreadable(text) => RouteProblem::Unreadable(text),
        other => panic!("the GitHub store route refused with a non-route problem: {other:?}"),
    }
}

fn route_write_error(error: WriteError) -> RouteProblem {
    match error {
        WriteError::Untrusted(refusal) => RouteProblem::Untrusted(refusal),
        WriteError::Unreadable(text) => RouteProblem::Unreadable(text),
        other => panic!("the GitHub store route refused with a non-route error: {other:?}"),
    }
}

/// `read()`'s refusal for `row`; the read must not have succeeded instead.
fn read_refusal(fixture: &RouteFixture, row: &str) -> RouteProblem {
    match fixture.store().read() {
        Ok(outcome) => panic!("row {row}: the GitHub store route must refuse, read {outcome:?}"),
        Err(problem) => route_problem(problem),
    }
}

/// `revoke(All)`'s refusal for `row`: its preflight is the same walk.
fn revoke_refusal(fixture: &RouteFixture, row: &str) -> RouteProblem {
    match fixture.store().revoke(RevokeTarget::All) {
        Ok(outcome) => panic!("row {row}: revoke must refuse, got {outcome:?}"),
        Err(error) => route_write_error(error),
    }
}

/// `approve`'s refusal for `row`, as the typed value the caller sees.
fn approve_refusal(fixture: &RouteFixture, row: &str) -> RouteProblem {
    match fixture.store().approve(&[slug("org/app")], 1000) {
        Ok(outcome) => panic!("row {row}: approve must refuse, got {outcome:?}"),
        Err(error) => route_write_error(error),
    }
}

/// `approve` must refuse as unreadable, with the writer's own phrase in the text.
fn approve_unreadable(fixture: &RouteFixture, row: &str, phrase: &str) {
    match fixture.store().approve(&[slug("org/app")], 1000) {
        Err(WriteError::Unreadable(text)) => assert!(
            text.contains(phrase),
            "row {row}: the writer's own sentence is kept; got {text}"
        ),
        other => panic!("row {row}: expected an unreadable writer refusal, got {other:?}"),
    }
}

/// A refused walk creates no file, so it never bootstraps the coordination lock.
fn assert_no_lock(fixture: &RouteFixture, row: &str) {
    assert!(
        !fixture.lock().exists(),
        "row {row}: a refused walk creates no `{LOCK_FILE}`"
    );
}

/// §1.7.3's route table for `read()` and `revoke(All)`, and §1.7.4's verdicts for
/// `approve`, each in HEAD's words and order.
///
/// A8: passes on this phase's predecessor and after it (#863 Phase 4).
#[test]
fn github_store_route_matches_the_table() {
    if crate::host_paths::current_euid() == 0 {
        eprintln!("route table fixture NOT RUN: running as root, so permission rows do not hold");
        return;
    }
    let p = |path: &Path| crate::one_line::path(path).to_string();
    let q = |path: &Path| crate::one_line::quoted_path(path).to_string();
    let errno = |code: std::ffi::c_int| std::io::Error::from_raw_os_error(code).to_string();

    // Row 1: any route level, or the store, missing is `Absent` for both `read()`
    // and `revoke(All)`, and nothing is created.
    let f = RouteFixture::new();
    let levels = [f.dotconfig(), f.agent_vm(), f.projects(), f.store_dir()];
    for present in 0..=levels.len() {
        match f.store().read() {
            Ok(ReadOutcome::Absent) => {}
            other => {
                panic!("row 1 ({present} levels present): expected an absent read, got {other:?}")
            }
        }
        assert_eq!(
            f.store().revoke(RevokeTarget::All).unwrap(),
            RevokeOutcome::Absent,
            "row 1 ({present} levels present): revoke reports absence"
        );
        if let Some(level) = levels.get(present) {
            f.mkdir(level, 0o700);
            f.chmod(level, 0o700);
        }
    }
    assert_eq!(
        std::fs::read_dir(f.store_dir()).unwrap().count(),
        0,
        "row 1: a read of an empty store creates nothing"
    );

    // Row 2: a level up to and including `projects` that cannot be opened for a
    // reason other than `ELOOP`/`ENOTDIR` is unreadable, named by `projects` —
    // whichever level the kernel refused, because HEAD named the open that failed.
    for level in 0..2 {
        let f = RouteFixture::new();
        f.store_only(0o700);
        let refused = if level == 0 {
            f.dotconfig()
        } else {
            f.agent_vm()
        };
        f.chmod(&refused, 0o600);
        let want = RouteProblem::Unreadable(format!(
            "opening {}: {}",
            p(&f.projects()),
            errno(libc::EACCES)
        ));
        assert_eq!(
            read_refusal(&f, "2"),
            want,
            "row 2, refusing {}",
            p(&refused)
        );
        assert_eq!(revoke_refusal(&f, "2"), want, "row 2 through revoke");
    }

    // Row 3: a level up to and including `projects` that is not a directory or
    // loops, and a symlinked `projects`, is untrusted.
    let f = RouteFixture::new();
    f.route_only();
    let elsewhere = f.home.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::remove_dir(f.projects()).unwrap();
    symlink(&elsewhere, f.projects()).unwrap();
    assert_eq!(
        read_refusal(&f, "3a"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory),
        "a symlinked `projects` is untrusted"
    );
    assert_eq!(
        revoke_refusal(&f, "3a"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory)
    );
    let f = RouteFixture::new();
    std::fs::write(f.dotconfig(), b"not a directory").unwrap();
    assert_eq!(
        read_refusal(&f, "3b"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory),
        "a `.config` that is not a directory is untrusted"
    );
    assert_eq!(
        revoke_refusal(&f, "3b"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory)
    );
    let f = RouteFixture::new();
    symlink(f.dotconfig(), f.dotconfig()).unwrap();
    assert_eq!(
        read_refusal(&f, "3c"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory),
        "a `.config` that loops is untrusted"
    );
    assert_eq!(
        revoke_refusal(&f, "3c"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory)
    );

    // Row 4: `projects` fails the directory authority rule.
    let f = RouteFixture::new();
    f.store_only(0o700);
    f.chmod(&f.projects(), 0o770);
    assert_eq!(
        read_refusal(&f, "4"),
        RouteProblem::Untrusted(AuthorityRefusal::DirWritable)
    );
    assert_eq!(
        revoke_refusal(&f, "4"),
        RouteProblem::Untrusted(AuthorityRefusal::DirWritable)
    );

    // Row 5: the store is a symbolic link, or is not a directory.
    let f = RouteFixture::new();
    f.route_only();
    let moved = f.home.join("moved-store");
    std::fs::create_dir_all(&moved).unwrap();
    symlink(&moved, f.store_dir()).unwrap();
    assert_eq!(
        read_refusal(&f, "5a"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory)
    );
    assert_eq!(
        revoke_refusal(&f, "5a"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory)
    );
    let f = RouteFixture::new();
    f.route_only();
    std::fs::write(f.store_dir(), b"not a directory").unwrap();
    assert_eq!(
        read_refusal(&f, "5b"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory)
    );
    assert_eq!(
        revoke_refusal(&f, "5b"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory)
    );

    // Row 6 (§1.7.6 S5): the store cannot be opened for another reason — an owner
    // who may search but not read it — is unreadable, named by the store. HEAD
    // already opened it, so this row does not move.
    let f = RouteFixture::new();
    f.store_only(0o300);
    let want = RouteProblem::Unreadable(format!(
        "opening {}: {}",
        p(&f.store_dir()),
        errno(libc::EACCES)
    ));
    assert_eq!(read_refusal(&f, "6"), want);
    assert_eq!(revoke_refusal(&f, "6"), want);

    // Row 7: the store fails the directory authority rule.
    let f = RouteFixture::new();
    f.store_only(0o770);
    assert_eq!(
        read_refusal(&f, "7"),
        RouteProblem::Untrusted(AuthorityRefusal::DirWritable)
    );
    assert_eq!(
        revoke_refusal(&f, "7"),
        RouteProblem::Untrusted(AuthorityRefusal::DirWritable)
    );

    // Row 8: the store resolves inside the active project (an `agent-vm` alias).
    let f = RouteFixture::new();
    let evil = f.project.path().join("evil");
    std::fs::create_dir_all(evil.join("projects").join(f.project.digest_hex())).unwrap();
    f.mkdir(&f.dotconfig(), 0o700);
    symlink(&evil, f.agent_vm()).unwrap();
    assert_eq!(
        read_refusal(&f, "8"),
        RouteProblem::Untrusted(AuthorityRefusal::ThroughSymlink),
        "a store reached inside the active project is untrusted"
    );
    assert_eq!(
        revoke_refusal(&f, "8"),
        RouteProblem::Untrusted(AuthorityRefusal::ThroughSymlink)
    );

    // Row 9: no stable fixture exists — `canonicalize` must fail for a directory
    // the walk already opened — so GitHub's own alias→`Problem` mapping is exercised
    // directly: the row asserts the variant that mapping produces, not only the
    // sentence the refusal carries.
    let f = RouteFixture::new();
    let kind = std::io::ErrorKind::NotFound;
    let route = crate::project_config::ProjectTierPaths::uncaptured(f.manifest());
    assert_eq!(
        route_problem(super::store::alias_problem(
            &route,
            crate::project_config::ProjectRouteRefusal::Unresolvable(kind)
        )),
        RouteProblem::Unreadable(format!(
            "config: {}: resolving project store directory failed ({kind:?})",
            q(&f.manifest())
        )),
        "a route that cannot be stated is unreadable, in HEAD's sentence"
    );
    assert_eq!(
        route_problem(super::store::alias_problem(
            &route,
            crate::project_config::ProjectRouteRefusal::InsideProject
        )),
        RouteProblem::Untrusted(AuthorityRefusal::ThroughSymlink),
        "the alias rule's own refusal stays untrusted"
    );

    // §1.7.4: the verdict HEAD's prose matching reached for each writer sentence is
    // decided by the sentence's kind, and no refusal creates the lock.
    let f = RouteFixture::new();
    f.store_only(0o700);
    f.chmod(&f.projects(), 0o770);
    assert_eq!(
        approve_refusal(&f, "§1.7.4 authority"),
        RouteProblem::Untrusted(AuthorityRefusal::DirWritable),
        "a `projects/` this user does not own exclusively keeps its own refusal"
    );
    assert_no_lock(&f, "§1.7.4 authority");

    let f = RouteFixture::new();
    f.route_only();
    let elsewhere = f.home.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    symlink(&elsewhere, f.store_dir()).unwrap();
    assert_eq!(
        approve_refusal(&f, "§1.7.4 symbolic link"),
        RouteProblem::Untrusted(AuthorityRefusal::ThroughSymlink)
    );
    assert_no_lock(&f, "§1.7.4 symbolic link");

    let f = RouteFixture::new();
    f.route_only();
    std::fs::write(f.store_dir(), b"not a directory").unwrap();
    assert_eq!(
        approve_refusal(&f, "§1.7.4 not a directory"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory)
    );
    assert_no_lock(&f, "§1.7.4 not a directory");

    let f = RouteFixture::new();
    f.mkdir(&f.dotconfig(), 0o700);
    symlink(f.home.join("nowhere"), f.agent_vm()).unwrap();
    assert_eq!(
        approve_refusal(&f, "§1.7.4 dangling alias"),
        RouteProblem::Untrusted(AuthorityRefusal::ThroughSymlink)
    );
    assert_no_lock(&f, "§1.7.4 dangling alias");

    let f = RouteFixture::new();
    let evil = f.project.path().join("evil");
    std::fs::create_dir_all(evil.join("projects").join(f.project.digest_hex())).unwrap();
    f.mkdir(&f.dotconfig(), 0o700);
    symlink(&evil, f.agent_vm()).unwrap();
    assert_eq!(
        approve_refusal(&f, "§1.7.4 inside the project"),
        RouteProblem::Untrusted(AuthorityRefusal::ThroughSymlink)
    );
    assert_no_lock(&f, "§1.7.4 inside the project");

    let f = RouteFixture::new();
    f.store_only(0o700);
    let captured = f.project.path().with_extension("captured");
    std::fs::rename(f.project.path(), &captured).unwrap();
    assert_eq!(
        approve_refusal(&f, "§1.7.4 project root replaced"),
        RouteProblem::Untrusted(AuthorityRefusal::ThroughSymlink)
    );
    assert_no_lock(&f, "§1.7.4 project root replaced");
    std::fs::rename(&captured, f.project.path()).unwrap();

    let f = RouteFixture::new();
    let shared = tempfile::tempdir().unwrap();
    let writable = shared.path().join("shared");
    let target = writable.join("config");
    std::fs::create_dir_all(target.join("agent-vm")).unwrap();
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
    symlink(&target, f.dotconfig()).unwrap();
    assert_eq!(
        approve_refusal(&f, "§1.7.4 uncontrolled ancestry"),
        RouteProblem::Untrusted(AuthorityRefusal::ThroughSymlink)
    );
    assert_no_lock(&f, "§1.7.4 uncontrolled ancestry");

    let f = RouteFixture::new();
    f.store_only(0o700);
    f.chmod(&f.agent_vm(), 0o600);
    approve_unreadable(
        &f,
        "§1.7.4 no owner search",
        "has no owner search permission",
    );
    assert_no_lock(&f, "§1.7.4 no owner search");

    let f = RouteFixture::new();
    f.store_only(0o500);
    approve_unreadable(
        &f,
        "§1.7.4 not owner-writable",
        "is not writable by its owner",
    );
    assert_no_lock(&f, "§1.7.4 not owner-writable");
}

/// §6.7 F-4 (amended): HEAD compared the rendered line **case-sensitively**, so a
/// `$HOME` that is not a directory — `open("$HOME", O_DIRECTORY)` failing `ENOTDIR`, the
/// stable form of the window between the walk's classification and its open — keeps HEAD's
/// `Unreadable` verdict, sentence and all. The sentence below was captured from `26bdf535`
/// by running HEAD's `approve` on this fixture in a detached worktree.
#[test]
fn a_home_that_is_not_a_directory_keeps_heads_unreadable_verdict() {
    let f = RouteFixture::new();
    std::fs::remove_dir(&f.home).unwrap();
    std::fs::write(&f.home, b"not a directory").unwrap();
    match f.store().approve(&[slug("org/app")], 1000) {
        Err(WriteError::Unreadable(text)) => assert_eq!(
            text,
            format!(
                "config: {}: opening $HOME: Not a directory (os error 20)",
                one_line::quoted_path(&f.manifest())
            ),
            "HEAD's refusal for this fixture, verbatim"
        ),
        Ok(outcome) => panic!(
            "an approval must not walk through a `$HOME` that is not a directory; stored {outcome:?}"
        ),
        Err(other) => {
            panic!("a `$HOME` that is not a directory is unreadable, as at HEAD; got {other:?}")
        }
    }
    assert!(
        !f.lock().exists(),
        "a refused approval creates no `{LOCK_FILE}`"
    );
    assert!(
        !f.manifest().exists(),
        "a refused approval writes no manifest"
    );
}

/// §6.7 F-4 (amended): `ELOOP` still reaches `Untrusted(ThroughSymlink)`, which is what
/// HEAD's case-sensitive `symbolic link` match did with "Too many levels of symbolic
/// links". No fixture makes the walk produce `RouteKind::Io(ELOOP)` — `open_child`
/// classifies a looping name into `refuse_child`'s `SymbolicLink` before any `Io`
/// refusal is built — so the mapping itself is asserted, on the error the walk would
/// build for that syscall.
#[test]
fn a_syscall_symbolic_link_loop_is_untrusted() {
    use crate::project_config_writer::route::{RouteFailure, RouteKind};
    let error = anyhow::Error::new(RouteFailure::new(
        RouteKind::Io(rustix::io::Errno::LOOP),
        "config: q: opening $HOME".to_owned(),
    ));
    assert_eq!(
        route_write_error(super::store::approval_refusal(&error)),
        RouteProblem::Untrusted(AuthorityRefusal::ThroughSymlink),
        "a `Too many levels of symbolic links` cause is untrusted, as at HEAD"
    );
}

/// §6.7 F-5: HEAD re-opened the created store by pathname before publishing, so a
/// `projects/` renamed aside and replaced between creation and re-admission refused
/// with `store directory missing`. The descriptor-only re-admission must refuse the
/// same way, and must publish nothing into the store it still holds open.
#[test]
fn an_approval_refuses_when_projects_is_replaced_after_the_create_walk() {
    let f = RouteFixture::new();
    let projects = f.projects();
    let detached = f.agent_vm().join("projects-moved-aside");
    let outcome = f
        .store()
        .approve_checkpointed_for_tests(&[slug("org/app")], 1000, || {
            std::fs::create_dir_all(f.agent_vm()).unwrap();
            std::fs::rename(&projects, &detached).unwrap();
            std::fs::create_dir(&projects).unwrap();
            std::fs::set_permissions(&projects, std::fs::Permissions::from_mode(0o700)).unwrap();
        });
    match outcome {
        Err(WriteError::Unreadable(text)) => assert_eq!(
            text, "store directory missing",
            "a replaced `projects/` is refused in HEAD's words"
        ),
        Ok(outcome) => panic!(
            "an approval must not publish through a replaced `projects/`; stored {outcome:?}"
        ),
        Err(other) => panic!("a replaced `projects/` is unreadable; got {other:?}"),
    }
    assert!(
        !f.lock().exists(),
        "a refused approval creates no `{LOCK_FILE}`"
    );
    assert!(
        !f.manifest().exists(),
        "a refused approval writes no manifest"
    );
    let held = detached.join(f.project.digest_hex());
    assert!(
        !held.join(GITHUB_REPOS_FILE).exists() && !held.join(LOCK_FILE).exists(),
        "the store the walk still holds open gets neither a lock nor a manifest: {}",
        one_line::path(&held)
    );
}

/// §1.7.4's second half: the store the walk created is re-admitted on the
/// descriptors it holds, and a store made writable once the manifest is open is
/// untrusted rather than read.
///
/// A8: passes on this phase's predecessor and after it (#863 Phase 4).
#[test]
fn a_store_made_writable_after_the_manifest_open_is_untrusted() {
    if crate::host_paths::current_euid() == 0 {
        eprintln!("reader fence fixture NOT RUN: running as root, so permission rows do not hold");
        return;
    }
    let f = RouteFixture::new();
    f.store_only(0o700);
    f.with_manifest();
    let store_dir = f.store_dir();
    let outcome = f.store().read_checkpointed_for_tests(
        || {},
        || {
            std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        },
    );
    assert!(
        matches!(
            outcome,
            Err(Problem::Untrusted(AuthorityRefusal::DirWritable))
        ),
        "a store made writable while its manifest is open is untrusted; got {outcome:?}"
    );
    std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// A read is a read: a healthy store with no coordination lock still reads, and
/// the read leaves no `github-repos.lock` behind.
///
/// A8: passes on this phase's predecessor and after it (#863 Phase 4).
#[test]
fn a_read_creates_no_lock() {
    let f = RouteFixture::new();
    f.store_only(0o700);
    f.with_manifest();
    // The approval created the lock; removing it leaves the healthy store a read
    // must not re-create it in.
    std::fs::remove_file(f.lock()).unwrap();
    match f.store().read() {
        Ok(ReadOutcome::Present(approved)) => assert_eq!(
            approved.repos,
            vec![super::store::DecidedRepo {
                slug: slug("org/app"),
                decision: RepoDecision::Approved,
                decided_ms: 1000,
            }]
        ),
        other => panic!("a healthy store without a lock reads, got {other:?}"),
    }
    assert!(!f.lock().exists(), "a read creates no `{LOCK_FILE}`");
}

/// N1 for the GitHub store (§1.7.6 S4): a `.config` the owner can search but not
/// read refuses the store in §1.7.3 row 2's words, because the descriptor walk
/// opens the level HEAD only traversed by pathname. HEAD proceeds with the same
/// route, so A7: fails on this phase's predecessor, passes after it.
#[test]
fn a_dotconfig_the_owner_can_search_but_not_read_makes_the_github_store_unreadable() {
    if crate::host_paths::current_euid() == 0 {
        eprintln!("N1 fixture NOT RUN: running as root, so permission rows do not hold");
        return;
    }
    let f = RouteFixture::new();
    f.store_only(0o700);
    f.chmod(&f.dotconfig(), 0o100);
    let want = RouteProblem::Unreadable(format!(
        "opening {}: {}",
        crate::one_line::path(&f.projects()),
        std::io::Error::from_raw_os_error(libc::EACCES)
    ));
    assert_eq!(read_refusal(&f, "N1"), want);
    assert_eq!(revoke_refusal(&f, "N1"), want);
    f.chmod(&f.dotconfig(), 0o700);
    assert_eq!(
        f.store().read().unwrap(),
        ReadOutcome::Absent,
        "restoring the mode makes the same store readable again"
    );
}
