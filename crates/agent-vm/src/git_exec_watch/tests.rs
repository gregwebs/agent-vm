use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};

use super::*;

/// A project with a config and one executable hook.
fn project() -> tempfile::TempDir {
    let project = tempfile::tempdir().unwrap();
    let hooks = project.path().join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    fs::write(project.path().join(".git/config"), "[core]\n").unwrap();
    fs::write(hooks.join("pre-commit"), "#!/bin/sh\n").unwrap();
    chmod(&hooks.join("pre-commit"), 0o755);
    project
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// What the report prints after `session` acted on `project`.
fn report(project: &Path, session: impl FnOnce(&Path)) -> String {
    let watch = GitExecWatch::start(project).unwrap();
    session(project);
    let mut output = Vec::new();
    watch
        .report(false, &mut LaunchNotices::new(&mut output))
        .unwrap();
    String::from_utf8(output).unwrap()
}

#[test]
fn a_guest_not_confirmed_stopped_is_warned_about_even_without_a_change() {
    let project = project();
    let watch = GitExecWatch::start(project.path()).unwrap();
    let mut output = Vec::new();
    watch
        .report(true, &mut LaunchNotices::new(&mut output))
        .unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("could not conclusively check"), "{output}");
    assert!(output.contains("not confirmed stopped"), "{output}");
}

/// The check runs after the session, so it must not imply that reviewing first
/// keeps the host safe.
#[test]
fn both_warnings_say_that_host_git_may_already_have_run_the_change() {
    let project = project();
    let changed = report(project.path(), |root| {
        fs::write(root.join(".git/config"), "[core]\nfsmonitor=x\n").unwrap();
    });
    assert!(changed.contains("may already have run"), "{changed}");

    let watch = GitExecWatch::start(project.path()).unwrap();
    let mut output = Vec::new();
    watch
        .report(true, &mut LaunchNotices::new(&mut output))
        .unwrap();
    let unstopped = String::from_utf8(output).unwrap();
    assert!(unstopped.contains("may already have run"), "{unstopped}");
}

#[test]
fn submodule_and_worktree_git_directories_are_watched() {
    let project = project();
    let git = project.path().join(".git");
    // A submodule whose name has a slash, with a nested one.
    let outer = git.join("modules/vendor/lib");
    let inner = outer.join("modules/inner");
    let worktree = git.join("worktrees/topic");
    for directory in [&outer, &inner, &worktree] {
        fs::create_dir_all(directory).unwrap();
        fs::write(directory.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }
    fs::write(outer.join("config"), "[core]\n").unwrap();

    let output = report(project.path(), |_| {
        fs::write(outer.join("config"), "[core]\nfsmonitor=x\n").unwrap();
        fs::create_dir(inner.join("hooks")).unwrap();
        fs::write(inner.join("hooks/post-checkout"), "x").unwrap();
        fs::write(worktree.join("config.worktree"), "x").unwrap();
        fs::write(outer.join("index"), "other state").unwrap();
    });
    assert_eq!(
        rows(&output),
        [
            r#"changed ".git/modules/vendor/lib/config""#,
            r#"added ".git/modules/vendor/lib/modules/inner/hooks""#,
            r#"added ".git/modules/vendor/lib/modules/inner/hooks/post-checkout""#,
            r#"added ".git/worktrees/topic/config.worktree""#,
        ]
    );
}

/// The `label "path"` rows of a report.
fn rows(report: &str) -> Vec<String> {
    report
        .lines()
        .filter(|line| line.starts_with("      "))
        .map(|line| {
            let (label, path) = line.trim_start().split_once('"').unwrap();
            format!("{} \"{path}", label.trim_end())
        })
        .collect()
}

#[test]
fn an_unchanged_session_prints_nothing() {
    let project = project();
    let output = report(project.path(), |root| {
        // Git rewrites config by renaming a new file over it.
        fs::write(root.join(".git/config.lock"), "[core]\n").unwrap();
        fs::rename(root.join(".git/config.lock"), root.join(".git/config")).unwrap();
        fs::write(root.join(".git/index"), "other state").unwrap();
        fs::write(root.join("Makefile"), "all:\n").unwrap();
    });
    assert_eq!(output, "");
}

#[test]
fn a_project_without_git_prints_nothing() {
    let project = tempfile::tempdir().unwrap();
    assert_eq!(report(project.path(), |_| {}), "");
}

#[test]
fn every_kind_of_change_names_the_file() {
    type Session = fn(&Path);
    let cases: [(Session, &str); 9] = [
        (
            |root| fs::write(root.join(".git/hooks/post-checkout"), "x").unwrap(),
            r#"added ".git/hooks/post-checkout""#,
        ),
        (
            |root| fs::write(root.join(".git/hooks/pre-commit"), "#!/bin/no\n").unwrap(),
            r#"changed ".git/hooks/pre-commit""#,
        ),
        (
            |root| fs::remove_file(root.join(".git/hooks/pre-commit")).unwrap(),
            r#"removed ".git/hooks/pre-commit""#,
        ),
        (
            |root| chmod(&root.join(".git/hooks/pre-commit"), 0o644),
            r#"changed ".git/hooks/pre-commit""#,
        ),
        (
            |root| fs::write(root.join(".git/config"), "[core]\nfsmonitor=x\n").unwrap(),
            r#"changed ".git/config""#,
        ),
        (
            |root| fs::remove_file(root.join(".git/config")).unwrap(),
            r#"removed ".git/config""#,
        ),
        (
            |root| fs::write(root.join(".git/config.worktree"), "x").unwrap(),
            r#"added ".git/config.worktree""#,
        ),
        (
            |root| fs::write(root.join(".git/commondir"), "../elsewhere\n").unwrap(),
            r#"added ".git/commondir""#,
        ),
        (
            |root| fs::write(root.join("HEAD"), "ref: refs/heads/main\n").unwrap(),
            r#"added "HEAD""#,
        ),
    ];
    for (session, expected) in cases {
        let project = project();
        let output = report(project.path(), session);
        assert_eq!(rows(&output), [expected], "{output}");
    }
}

#[test]
fn a_repository_created_by_the_session_is_reported() {
    let project = tempfile::tempdir().unwrap();
    let output = report(project.path(), |root| {
        fs::create_dir_all(root.join(".git/hooks")).unwrap();
        fs::write(root.join(".git/hooks/pre-push"), "x").unwrap();
    });
    assert_eq!(
        rows(&output),
        [
            r#"added ".git""#,
            r#"added ".git/hooks""#,
            r#"added ".git/hooks/pre-push""#,
        ]
    );
}

#[test]
fn symlinks_are_compared_by_target_and_never_followed() {
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret"), "one").unwrap();
    let project = project();
    let hook = project.path().join(".git/hooks/post-merge");
    symlink(outside.path(), &hook).unwrap();

    let behind_the_link = report(project.path(), |_| {
        fs::write(outside.path().join("secret"), "two").unwrap();
    });
    assert_eq!(behind_the_link, "");

    let retargeted = report(project.path(), |_| {
        fs::remove_file(&hook).unwrap();
        symlink("/dev/zero", &hook).unwrap();
    });
    assert_eq!(rows(&retargeted), [r#"changed ".git/hooks/post-merge""#]);
}

#[test]
fn a_git_directory_replaced_by_a_symlink_is_reported_and_not_followed() {
    let project = project();
    let output = report(project.path(), |root| {
        fs::rename(root.join(".git"), root.join("moved")).unwrap();
        symlink("moved", root.join(".git")).unwrap();
    });
    assert_eq!(
        rows(&output),
        [
            r#"changed ".git""#,
            r#"removed ".git/config""#,
            r#"removed ".git/hooks""#,
            r#"removed ".git/hooks/pre-commit""#,
        ]
    );
}

#[test]
fn a_fifo_is_reported_without_blocking_on_it() {
    let project = project();
    let output = report(project.path(), |root| {
        for name in [".git/config", ".git/hooks/pre-push"] {
            let path = root.join(name);
            let _ = fs::remove_file(&path);
            let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: a NUL-terminated path owned for the duration of the call.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o755) }, 0);
        }
    });
    assert_eq!(
        rows(&output),
        [r#"changed ".git/config""#, r#"added ".git/hooks/pre-push""#,]
    );
}

#[test]
fn a_file_past_the_read_bound_is_still_compared() {
    let project = project();
    let hook = project.path().join(".git/hooks/large");
    let file = fs::File::create(&hook).unwrap();
    file.set_len(MAX_FILE_BYTES + 1).unwrap();

    assert_eq!(report(project.path(), |_| {}), "");
    let output = report(project.path(), |_| {
        file.set_len(MAX_FILE_BYTES + 2).unwrap()
    });
    assert_eq!(rows(&output), [r#"changed ".git/hooks/large""#]);
}

#[test]
fn files_past_the_total_read_bound_are_reported_as_not_checked() {
    let project = project();
    let output = report(project.path(), |root| {
        for index in 0..MAX_TOTAL_BYTES / MAX_FILE_BYTES {
            let hook = root.join(format!(".git/hooks/big-{index:02}"));
            let file = fs::File::create(hook).unwrap();
            file.set_len(MAX_FILE_BYTES).unwrap();
        }
    });
    // The config, read first, leaves too little for the last one.
    assert!(
        rows(&output).contains(&r#"not checked ".git/hooks/big-15""#.to_owned()),
        "{output}"
    );
}

#[test]
fn a_directory_past_the_entry_bound_is_reported_as_not_checked() {
    let project = project();
    let output = report(project.path(), |root| {
        for index in 0..MAX_ENTRIES {
            fs::write(root.join(format!(".git/hooks/{index}")), "").unwrap();
        }
    });
    assert_eq!(rows(&output), [r#"not checked ".git/hooks""#]);
}

#[test]
fn a_tree_past_the_depth_bound_is_reported_as_not_checked() {
    let project = project();
    let mut deepest = PathBuf::from(".git/hooks");
    deepest.extend(std::iter::repeat_n("d", MAX_DEPTH));
    let output = report(project.path(), |root| {
        fs::create_dir_all(root.join(&deepest)).unwrap();
    });
    assert!(
        rows(&output).contains(&format!("not checked \"{}\"", deepest.to_str().unwrap())),
        "{output}"
    );
}

#[test]
fn a_head_directory_at_the_project_root_is_not_a_repository() {
    let project = project();
    let output = report(project.path(), |root| {
        fs::create_dir(root.join("HEAD")).unwrap();
        fs::write(root.join("HEAD/notes"), "x").unwrap();
    });
    assert_eq!(output, "");
}

#[test]
fn a_guest_chosen_name_cannot_reach_the_terminal_unescaped() {
    let project = project();
    let output = report(project.path(), |root| {
        let name = "a\n==> forged\x1b[2J\u{202e}\"";
        fs::write(root.join(".git/hooks").join(name), "").unwrap();
    });
    assert_eq!(
        rows(&output),
        [r#"added ".git/hooks/a\n==> forged\x1b[2J\xe2\x80\xae\"""#],
        "{output:?}"
    );
}

#[test]
fn a_project_that_cannot_be_read_afterwards_still_warns() {
    let project = project();
    let output = report(project.path(), |root| {
        fs::remove_dir_all(root).unwrap();
    });
    assert!(
        output.contains("WARNING: could not check the project's Git hooks and config"),
        "{output}"
    );
}
