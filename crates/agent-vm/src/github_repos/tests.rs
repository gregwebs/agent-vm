use std::collections::BTreeSet;
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::process::Command;
use std::sync::{Arc, Barrier};

use super::parse::{DetectedRepo, parse_github_slug, scan_dir, scan_roots};
use super::prompt::{self, MAX_PROMPT_REPOS};
use super::store::{
    Damage, GithubRepoStore, LOCK_FILE, Problem, ReadOutcome, RevokeOutcome, RevokeTarget,
    WriteError,
};
use super::{
    GITHUB_REPOS_FILE, LaunchRepoInputs, MAX_APPROVED_REPOS_PER_PROJECT, MAX_DETECTED_REPOS,
    MAX_GIT_CONFIG_LINES, MAX_GIT_METADATA_FILE_BYTES, MAX_GITHUB_REPOS_STORE_BYTES,
    MAX_OWNER_BYTES, MAX_REPO_NAME_BYTES, MAX_REPO_SLUG_BYTES, RepoGateDecision, RepoGateFacts,
    RepoSlug, all_detected_approved, ascii_slugs_equal, doctor_section_from,
    git_config_lines_within_limit, repo_gate_decision, repo_slug_bytes_valid,
    repo_store_within_limits, resolve_for_launch_with,
};
use crate::config_authority::AuthorityRefusal;
use crate::config_pins::prompt::{Answer, ApprovalTerminal};
use crate::mount::{self, MountContext};
use crate::one_line;
use crate::project::ProjectDir;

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
    answer: io::Result<Answer>,
    foreground_fail_on_call: Option<usize>,
    foreground_calls: usize,
    flushed_input: bool,
}

impl FakeTerminal {
    fn answering(answer: Answer) -> Self {
        Self {
            answer: Ok(answer),
            foreground_fail_on_call: None,
            foreground_calls: 0,
            flushed_input: false,
        }
    }

    fn failing_foreground_at(call: usize) -> Self {
        Self {
            answer: Ok(Answer::Approve),
            foreground_fail_on_call: Some(call),
            foreground_calls: 0,
            flushed_input: false,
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

    fn read_answer(&mut self) -> io::Result<Answer> {
        match &self.answer {
            Ok(a) => Ok(*a),
            Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
        }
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
        let unapproved_count = usize::from((bits & 8) != 0);
        let store_usable = (bits & 16) != 0;

        let facts = RepoGateFacts {
            no_git,
            cap_exceeded,
            detected_count,
            unapproved_count,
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
        } else if unapproved_count == 0 {
            RepoGateDecision::AllowDetected
        } else {
            RepoGateDecision::RequireApproval
        };
        assert_eq!(repo_gate_decision(facts), expected, "bits={bits:#07b}");
    }
}

#[test]
fn all_detected_approved_and_limits_match_oracle() {
    for mask in 0_u8..16 {
        for len in 0..=4 {
            let flags: Vec<bool> = (0..len).map(|i| (mask & (1 << i)) != 0).collect();
            assert_eq!(
                all_detected_approved(&flags),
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
        r#"{"version":1,"project":"0000000000000000000000000000000000000000000000000000000000000000","repos":[]}"#,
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
            r#"{{"version":1,"project":"{}","repos":[],"extra":true}}"#,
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
            r#"{{"version":1,"project":"{}","repos":[]}} trailing"#,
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
            r#"{{"version":1,"project":"{}","repos":[{{"slug":"../bad","approved_ms":1}}]}}"#,
            project.digest_hex()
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

    // Version 2 within cap
    std::fs::write(
        &manifest,
        format!(
            r#"{{"version":2,"project":"{}","repos":[],"future":1}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    assert_eq!(store.read().unwrap(), ReadOutcome::Newer { version: 2 });

    // Oversized (> 256 KiB) version 2 via leading_version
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
    assert_eq!(store.read().unwrap(), ReadOutcome::Newer { version: 2 });

    // Oversized version 1 -> TooLarge
    let mut big_v1 = format!(
        r#"{{"version":1,"project":"{}","padding":""#,
        project.digest_hex()
    );
    big_v1.extend(std::iter::repeat_n(
        'x',
        MAX_GITHUB_REPOS_STORE_BYTES as usize + 64,
    ));
    big_v1.push_str(r#""}"#);
    std::fs::write(&manifest, big_v1).unwrap();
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
                    r#"{{"version":1,"project":"{}","repos":[]}}"#,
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

// ── Prompt & launch gate unit tests ──────────────────────────────────────────

#[test]
fn prompt_handles_approve_decline_eof_foreground_and_too_large() {
    let (_proj_dir, project) = temp_project();
    let pending = vec![DetectedRepo {
        slug: slug("org/app"),
        provenance: "remote \"origin\" in .git/config".to_owned(),
    }];

    let mut out = Vec::new();
    let mut term = FakeTerminal::answering(Answer::Approve);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Approved
    );
    assert!(term.flushed_input);
    assert_eq!(term.foreground_calls, 2);

    let mut out = Vec::new();
    let mut term = FakeTerminal::answering(Answer::Decline);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::Declined
    );

    let mut out = Vec::new();
    let mut term = FakeTerminal::answering(Answer::NoAnswer);
    assert_eq!(
        prompt::run(project.path(), &[], &pending, &mut term, &mut out).unwrap(),
        prompt::Outcome::NoAnswer
    );

    let mut out = Vec::new();
    let mut term = FakeTerminal::failing_foreground_at(2);
    assert!(prompt::run(project.path(), &[], &pending, &mut term, &mut out).is_err());

    let too_many: Vec<DetectedRepo> = (0..=MAX_PROMPT_REPOS)
        .map(|i| DetectedRepo {
            slug: slug(&format!("org/r{i}")),
            provenance: "remote".to_owned(),
        })
        .collect();
    let mut out = Vec::new();
    let mut term = FakeTerminal::answering(Answer::Approve);
    assert_eq!(
        prompt::run(project.path(), &[], &too_many, &mut term, &mut out).unwrap(),
        prompt::Outcome::TooLarge {
            count: MAX_PROMPT_REPOS + 1,
            cap: MAX_PROMPT_REPOS,
        }
    );
    assert!(out.is_empty());
    assert_eq!(term.foreground_calls, 0);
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

    // 3. Interactive decline writes nothing.
    let mut term = FakeTerminal::answering(Answer::Decline);
    let err_declined = resolve_for_launch_with(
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
    assert!(format!("{err_declined:#}").contains("declined"));
    assert!(
        !GithubRepoStore::new(home.path(), &project)
            .manifest_path()
            .exists()
    );

    // 4. Interactive approve persists and allows subsequent non-interactive launch (case-insensitive).
    let mut term = FakeTerminal::answering(Answer::Approve);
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

    // 4. Absent store with detected unapproved repo
    std::fs::create_dir(project.path().join(".git")).unwrap();
    std::fs::write(
        project.path().join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/org/one.git\n",
    )
    .unwrap();
    let (sec, err) = doctor_section_from(Ok(Some(home.path().to_path_buf())), Some(&project));
    assert!(sec.contains("(absent; nothing approved)"), "{sec}");
    assert!(sec.contains("detected (unapproved): org/one"), "{sec}");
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
    assert!(sec.contains("(approved: 1, mode 0600)"), "{sec}");
    assert!(sec.contains("approved: org/one"), "{sec}");
    assert!(sec.contains("detected (unapproved): org/two"), "{sec}");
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
            r#"{{"version":2,"project":"{}","repos":[]}}"#,
            project.digest_hex()
        ),
    )
    .unwrap();
    let (sec, err) = doctor_section_from(Ok(Some(home.path().to_path_buf())), Some(&project));
    assert!(sec.contains("newer agent-vm, version 2"), "{sec}");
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
            r#"{{"version":1,"project":"{}","repos":[]}}"#,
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
