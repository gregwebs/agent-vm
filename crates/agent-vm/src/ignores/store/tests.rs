use super::*;
use crate::ignores::IgnoredName;
use crate::image_pin::ProjectId;
use crate::project::ProjectDir;
use std::os::unix::fs::PermissionsExt as _;

fn project_at(root: &Path, name: &str) -> ProjectDir {
    let path = root.join(name);
    std::fs::create_dir_all(&path).unwrap();
    ProjectDir::from_path_for_tests(&path).unwrap()
}

fn store_dir(root: &Path) -> PathBuf {
    let dir = root.join("config");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn view_at(root: &Path, project: &ProjectDir) -> ProjectIgnoreView {
    view_at_for_tests(&store_dir(root), &ProjectId::of(project))
}

fn name(text: &str) -> IgnoredName {
    IgnoredName::parse(text).unwrap()
}

fn record_for(
    root: &Path,
    project: &ProjectDir,
    destination: &str,
    id: &RecordId,
    at_ms: i64,
) -> RecordOutcome {
    view_at(root, project)
        .handle()
        .record_path(
            ProjectId::of(project).as_str(),
            project.path(),
            &name(destination),
            id,
            at_ms,
        )
        .unwrap()
}

fn facts(path: &Path) -> (Vec<u8>, u64, std::time::SystemTime) {
    let meta = std::fs::metadata(path).unwrap();
    (
        std::fs::read(path).unwrap(),
        std::os::unix::fs::MetadataExt::ino(&meta),
        meta.modified().unwrap(),
    )
}

#[test]
fn record_is_keyed_by_project_path_and_never_leaks_between_projects() {
    let root = tempfile::tempdir().unwrap();
    let a = project_at(root.path(), "a");
    let b = project_at(root.path(), "b");
    let id = RecordId::generate();
    let outcome = record_for(root.path(), &a, "quiet.example", &id, 1_000);
    assert!(outcome.was_recorded());
    assert_eq!(outcome.record().record_id(), &id);

    let view_a = view_at(root.path(), &a);
    assert_eq!(view_a.state(), ViewState::Current);
    assert_eq!(
        view_a.get(&name("quiet.example")).map(|r| r.record_id()),
        Some(&id)
    );
    let view_b = view_at(root.path(), &b);
    assert_eq!(view_b.state(), ViewState::Current);
    assert!(view_b.records().next().is_none());

    let file = store_dir(root.path()).join(FILE);
    let bytes = std::fs::read(&file).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["v"], 1);
    let record = &value["records"][0];
    assert_eq!(record["project"], a.digest_hex());
    assert_eq!(record["path"], a.path().to_string_lossy().as_ref());
    assert_eq!(record["destination"], "quiet.example");
    assert_eq!(record["record_id"], id.as_str());
    assert_eq!(record["recorded_ms"], 1_000);

    let removed = view_a
        .handle()
        .forget(&a.digest_hex(), &name("quiet.example"))
        .unwrap();
    assert!(matches!(removed, ForgetOutcome::Removed(_)));
    assert!(view_at(root.path(), &a).records().next().is_none());
}

#[test]
fn record_is_idempotent_unchanged_and_readd_draws_a_fresh_identity() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path(), "p");
    let first = RecordId::generate();
    let second = RecordId::generate();
    let third = RecordId::generate();
    assert!(record_for(root.path(), &project, "x.example", &first, 100).was_recorded());
    let file = store_dir(root.path()).join(FILE);
    let before = facts(&file);
    let again = record_for(root.path(), &project, "x.example", &second, 200);
    assert!(!again.was_recorded());
    assert_eq!(again.record().record_id(), &first);
    assert_eq!(again.record().recorded_ms(), 100);
    assert_eq!(
        facts(&file),
        before,
        "an idempotent record rewrote the file"
    );

    let view = view_at(root.path(), &project);
    view.handle()
        .forget(&project.digest_hex(), &name("x.example"))
        .unwrap();
    let readded = record_for(root.path(), &project, "x.example", &third, 300);
    assert!(readded.was_recorded());
    assert_ne!(readded.record().record_id(), &first);
    assert_eq!(readded.record().record_id(), &third);
}

#[test]
fn damaged_newer_and_oversized_stores_are_named_once_and_never_rewritten() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path(), "p");
    let dir = store_dir(root.path());
    let file = dir.join(FILE);
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("undecodable", b"not json".to_vec(), "could not be used"),
        ("newer", br#"{"v":2,"records":[]}"#.to_vec(), "newer agent-vm"),
        (
            "nonabsolute",
            br#"{"v":1,"records":[{"project":"","path":"rel","destination":"x.example","record_id":"00000000000000000000000000000000","recorded_ms":0}]}"#.to_vec(),
            "not absolute",
        ),
        (
            "negative-time",
            {
                let path = project.path().to_string_lossy().into_owned();
                format!(r#"{{"v":1,"records":[{{"project":"{}","path":"{}","destination":"x.example","record_id":"00000000000000000000000000000000","recorded_ms":-1}}]}}"#, project.digest_hex(), path).into_bytes()
            },
            "negative",
        ),
        (
            "noncanonical",
            {
                let path = project.path().to_string_lossy().into_owned();
                format!(r#"{{"v":1,"records":[{{"project":"{}","path":"{}","destination":"X.Example","record_id":"00000000000000000000000000000000","recorded_ms":0}}]}}"#, project.digest_hex(), path).into_bytes()
            },
            "not canonical",
        ),
        (
            "duplicate-canonical",
            {
                let path = project.path().to_string_lossy().into_owned();
                let record = format!(r#"{{"project":"{}","path":"{}","destination":"x.example","record_id":"00000000000000000000000000000000","recorded_ms":0}}"#, project.digest_hex(), path);
                format!(r#"{{"v":1,"records":[{record},{record}]}}"#).into_bytes()
            },
            "same project and destination",
        ),
        (
            "bad-digest",
            {
                let path = project.path().to_string_lossy().into_owned();
                format!(r#"{{"v":1,"records":[{{"project":"{}","path":"{}","destination":"x.example","record_id":"00000000000000000000000000000000","recorded_ms":0}}]}}"#, "0".repeat(64), path).into_bytes()
            },
            "SHA-256",
        ),
        (
            "bad-record-id",
            {
                let path = project.path().to_string_lossy().into_owned();
                format!(r#"{{"v":1,"records":[{{"project":"{}","path":"{}","destination":"x.example","record_id":"not-hex","recorded_ms":0}}]}}"#, project.digest_hex(), path).into_bytes()
            },
            "record_id",
        ),
        (
            "unknown-field",
            {
                let path = project.path().to_string_lossy().into_owned();
                format!(r#"{{"v":1,"extra":1,"records":[{{"project":"{}","path":"{}","destination":"x.example","record_id":"00000000000000000000000000000000","recorded_ms":0}}]}}"#, project.digest_hex(), path).into_bytes()
            },
            "could not be used",
        ),
    ];
    for (label, bytes, expected) in cases {
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, &bytes).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = facts(&file);
        let view = view_at(root.path(), &project);
        assert_eq!(view.state(), ViewState::Unavailable, "{label}");
        assert!(view.records().next().is_none(), "{label}");
        let notice = view.notice().expect("a notice").to_owned();
        assert!(
            notice.contains(file.to_string_lossy().as_ref()),
            "{label}: {notice}"
        );
        assert_eq!(
            notice.matches(file.to_string_lossy().as_ref()).count(),
            1,
            "{label}: names the file once"
        );
        assert!(notice.contains(expected), "{label}: {notice}");
        let error = view
            .handle()
            .record_path(
                &project.digest_hex(),
                project.path(),
                &name("y.example"),
                &RecordId::generate(),
                1,
            )
            .expect_err("a damaged store refuses writes");
        assert!(!error.line().is_empty(), "{label}");
        assert_eq!(facts(&file), before, "{label}: bytes/inode/mtime changed");
    }

    // More records than the store bound, even when they all belong to another
    // project, is validated before filtering and refuses the whole file.
    let mut records = Vec::new();
    for index in 0..=MAX_RECORDS {
        records.push(format!(
            r#"{{"project":"{}","path":"/tmp/other","destination":"n{index}.example","record_id":"00000000000000000000000000000000","recorded_ms":0}}"#,
            crate::project::digest_hex_of(Path::new("/tmp/other"))
        ));
    }
    let huge = format!(r#"{{"v":1,"records":[{}]}}"#, records.join(","));
    // Keep the byte bound out of the way: this is the count cap, above is the
    // byte cap's own contract.
    std::fs::write(&file, huge.as_bytes()).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let before = facts(&file);
    let view = view_at(root.path(), &project);
    assert_eq!(view.state(), ViewState::Unavailable);
    assert!(view.notice().unwrap().contains("more than 4096 records"));
    assert_eq!(facts(&file), before);

    // Oversized bytes are classified as damage (or Newer) and never rewritten.
    let oversized = vec![b' '; (MAX_BYTES + 1) as usize];
    std::fs::write(&file, &oversized).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let before = facts(&file);
    let view = view_at(root.path(), &project);
    assert_eq!(view.state(), ViewState::Unavailable);
    assert!(
        view.notice()
            .unwrap()
            .contains(file.to_string_lossy().as_ref())
    );
    assert!(
        view.handle()
            .forget(&project.digest_hex(), &name("x.example"))
            .is_err()
    );
    assert_eq!(facts(&file), before);
}

#[test]
fn symlink_and_untrusted_directory_are_not_applied() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path(), "p");
    let dir = store_dir(root.path());
    let target = root.path().join("target.json");
    std::fs::write(&target, b"{\"v\":1,\"records\":[]}").unwrap();
    let link = dir.join(FILE);
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let view = view_at(root.path(), &project);
    assert_eq!(view.state(), ViewState::Unavailable);
    assert!(view.notice().unwrap().contains("symbolic link"));
    std::fs::remove_file(&link).unwrap();
    std::fs::write(&link, b"{\"v\":1,\"records\":[]}").unwrap();
    std::fs::set_permissions(&link, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let view = view_at_for_tests(&dir, &ProjectId::of(&project));
    assert_eq!(view.state(), ViewState::Unavailable);
    assert!(
        view.notice()
            .unwrap()
            .contains("group- or other-writable directory")
    );
    let error = view
        .handle()
        .record_path(
            &project.digest_hex(),
            project.path(),
            &name("x.example"),
            &RecordId::generate(),
            1,
        )
        .expect_err("untrusted dir refuses writes");
    assert!(error.line().contains("not trusted"));
}

#[test]
fn writer_refuses_relative_path_and_foreign_project_identity() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path(), "p");
    let handle = view_at(root.path(), &project).handle().clone();
    let bad_path = handle
        .record_path(
            &project.digest_hex(),
            Path::new("relative"),
            &name("x.example"),
            &RecordId::generate(),
            1,
        )
        .expect_err("relative path");
    assert!(
        bad_path.line().contains("not absolute"),
        "{}",
        bad_path.line()
    );
    let bad_id = handle
        .record_path(
            &"0".repeat(64),
            project.path(),
            &name("x.example"),
            &RecordId::generate(),
            1,
        )
        .expect_err("mismatched project id");
    assert!(bad_id.line().contains("SHA-256"), "{}", bad_id.line());
    assert!(!store_dir(root.path()).join(FILE).exists());
}

#[test]
fn concurrent_writers_serialize_on_the_separate_ignores_lock() {
    let root = tempfile::tempdir().unwrap();
    let dir = store_dir(root.path());
    let mut projects = Vec::new();
    for index in 0..8 {
        projects.push(project_at(root.path(), &format!("p{index}")));
    }
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(projects.len()));
    let mut threads = Vec::new();
    let specs: Vec<(String, PathBuf, String)> = projects
        .iter()
        .enumerate()
        .map(|(index, project)| {
            let digest = project.digest_hex();
            (
                digest.clone(),
                project.path().to_owned(),
                format!("n{index}.example"),
            )
        })
        .collect();
    for (digest, path, destination) in specs {
        let barrier = std::sync::Arc::clone(&barrier);
        let store = dir.clone();
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            let handle = Handle::at_for_tests(&store);
            handle
                .record_path(
                    &digest,
                    &path,
                    &name(&destination),
                    &RecordId::generate(),
                    1,
                )
                .unwrap()
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }
    assert!(dir.join(LOCK_FILE).exists(), "ignores.lock was used");
    assert!(!dir.join("allowances.lock").exists());
    for project in &projects {
        let view = view_at_for_tests(&dir, &ProjectId::of(project));
        assert_eq!(view.state(), ViewState::Current);
        assert_eq!(
            view.records().count(),
            1,
            "{}",
            project.path().to_string_lossy()
        );
    }
}

#[test]
fn writer_creates_a_private_directory_and_file() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path(), "p");
    let dir = root.path().join("nested/config/agent-vm");
    assert!(!dir.exists());
    Handle::at_for_tests(&dir)
        .record_path(
            &project.digest_hex(),
            project.path(),
            &name("x.example"),
            &RecordId::generate(),
            1,
        )
        .unwrap();
    let dir_meta = std::fs::metadata(&dir).unwrap();
    assert_eq!(
        std::os::unix::fs::MetadataExt::mode(&dir_meta) & 0o777,
        0o700
    );
    let file_meta = std::fs::metadata(dir.join(FILE)).unwrap();
    assert_eq!(
        std::os::unix::fs::MetadataExt::mode(&file_meta) & 0o777,
        0o600
    );
}
