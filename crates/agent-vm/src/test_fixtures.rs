//! Executable fixtures for `#[cfg(test)]` unit tests.
//!
//! A fixture that a test writes and then `exec`s must not leave a writable
//! descriptor in this process. `fork` duplicates the whole descriptor table
//! into the child, and Linux refuses to `execve` an inode while any process
//! still holds a write descriptor for it — reported as `ETXTBSY`. With over a
//! thousand tests forking in parallel, a `fork` lands inside the write window
//! often enough to fail CI on an unrelated PR (issue #315), and no
//! write-then-`rename` sequence narrows that window: `rename` keeps the inode
//! the duplicated descriptor points at. Writing the fixture from a child
//! process keeps the descriptor out of this process, so no other test can
//! inherit it.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// Discover the workspace root from a package manifest directory by parsing
/// ancestor `Cargo.toml` files as TOML and looking for a top-level `workspace`
/// table (including quoted headers and other valid TOML forms). Falls back to
/// the package root only when no ancestor declares a workspace. Never derived
/// from process cwd.
fn workspace_root_from_manifest(manifest_dir: &Path) -> PathBuf {
    for ancestor in manifest_dir.ancestors() {
        let cargo_toml = ancestor.join("Cargo.toml");
        let Ok(contents) = std::fs::read_to_string(&cargo_toml) else {
            continue;
        };
        let Ok(table) = contents.parse::<toml::Table>() else {
            continue;
        };
        if table.contains_key("workspace") {
            return ancestor.to_path_buf();
        }
    }
    manifest_dir.to_path_buf()
}

/// The workspace root, captured at compile time from the package manifest.
/// Never derived from process cwd.
fn workspace_root() -> PathBuf {
    workspace_root_from_manifest(Path::new(env!("CARGO_MANIFEST_DIR")))
}

/// Canonicalize a path, preserving filesystem resolution: try `canonicalize`
/// on the path exactly as spelled (`..` after a symlink resolves physically),
/// and only when that fails pop trailing components from the original path and
/// append the missing suffix after the deepest existing prefix canonicalizes.
fn canonicalize_existing_ancestor(path: &Path) -> PathBuf {
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    let mut current = path.to_path_buf();
    loop {
        if let Ok(canonical) = std::fs::canonicalize(&current) {
            let mut out = canonical;
            for component in suffix.iter().rev() {
                out.push(component);
            }
            return out;
        }
        let Some(parent) = current.parent() else {
            return path.to_path_buf();
        };
        let removed = current
            .strip_prefix(parent)
            .ok()
            .map(|relative| relative.as_os_str().to_os_string())
            .or_else(|| current.file_name().map(|name| name.to_os_string()));
        if let Some(removed) = removed
            && !removed.is_empty()
        {
            suffix.push(removed);
        }
        current = parent.to_path_buf();
    }
}

/// Locate the exe-derived Cargo artifact root: the nearest ancestor carrying
/// Cargo's `CACHEDIR.TAG` or `.rustc_info.json`, else the profile's parent
/// directory. On cross-target builds Cargo writes markers at both the target
/// root and the target-triple directory; the nearest marker is the triple
/// directory, which is intentionally accepted as inside the resolved base.
fn exe_marker_root(exe: &Path) -> PathBuf {
    for ancestor in exe.ancestors().skip(1) {
        if ancestor.join("CACHEDIR.TAG").is_file() || ancestor.join(".rustc_info.json").is_file() {
            return ancestor.to_path_buf();
        }
    }
    let deps = exe.parent().expect("test binary has a parent directory");
    let profile = deps
        .parent()
        .expect("test binary is under a deps directory");
    profile
        .parent()
        .expect("test binary's deps directory has a target directory")
        .to_path_buf()
}

fn validate_exe_placement(resolved_base: &Path, exe: &Path) -> Result<(), String> {
    let base = canonicalize_existing_ancestor(resolved_base);
    let marker_root = canonicalize_existing_ancestor(&exe_marker_root(exe));
    if marker_root.starts_with(&base) {
        return Ok(());
    }
    Err(format!(
        "Cargo artifacts for this test binary are built outside the resolved fixture target base \
         {} (executable marker root {}). Split build/target layouts (for example build.build-dir or \
         a templated CARGO_BUILD_BUILD_DIR) cannot be inferred safely; set CARGO_TARGET_DIR to an \
         absolute off-tmpfs path.",
        crate::one_line::path(&base),
        crate::one_line::path(&marker_root)
    ))
}

/// Resolve the scratch target base for fixtures.
///
/// An absolute `CARGO_TARGET_DIR` is trusted even when Cargo's build directory
/// is elsewhere. A relative `CARGO_TARGET_DIR` resolves against the workspace
/// root (never the package test cwd), and an unset value uses
/// `<workspace>/target`. Before any directory is created, the exe-derived
/// artifact root must be inside that resolved base; a layout where Cargo built
/// artifacts elsewhere is rejected with an actionable diagnostic.
fn resolve_fixture_target_root(
    workspace_root: &Path,
    target_dir: Option<&OsStr>,
    exe: &Path,
) -> Result<PathBuf, String> {
    if let Some(target) = target_dir.filter(|value| !value.is_empty()) {
        let target = PathBuf::from(target);
        if target.is_absolute() {
            return Ok(target);
        }
        let resolved = canonicalize_existing_ancestor(&workspace_root.join(target));
        validate_exe_placement(&resolved, exe)?;
        return Ok(resolved);
    }
    let resolved = canonicalize_existing_ancestor(&workspace_root.join("target"));
    validate_exe_placement(&resolved, exe)?;
    Ok(resolved)
}

fn create_fixture_root(
    workspace_root: &Path,
    target_dir: Option<&OsStr>,
    exe: &Path,
    name: &str,
) -> Result<tempfile::TempDir, String> {
    let target = resolve_fixture_target_root(workspace_root, target_dir, exe)?;
    let base = target.join(name);
    std::fs::create_dir_all(&base).map_err(|error| {
        format!(
            "creating test fixture root {}: {error}",
            crate::one_line::path(&base)
        )
    })?;
    let dir = tempfile::tempdir_in(&base).map_err(|error| {
        format!(
            "creating fixture temp dir in {}: {error}",
            crate::one_line::path(&base)
        )
    })?;
    assert_off_guest_tmpfs(dir.path());
    Ok(dir)
}

/// Write raw capture bytes when a baseline run supplies a destination directory.
/// Returns whether the capture ran, so the literal assertion is skipped only in
/// the explicit capture process and never in ordinary test runs.
#[cfg(test)]
pub(crate) fn capture_bytes(key: &str, bytes: &[u8]) -> bool {
    let Some(dir) = std::env::var_os("A915_CAPTURE_DIR") else {
        return false;
    };
    let path = std::path::PathBuf::from(dir).join(key);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("capture parent directory");
    }
    std::fs::write(&path, bytes).expect("writing raw capture bytes");
    true
}

/// Create a test fixture root under the resolved Cargo target base, failing
/// fast if its canonical path is under a guest tmpfs prefix. The directory is
/// unique and cleaned up by `TempDir`.
pub(crate) fn fixture_root(name: &str) -> tempfile::TempDir {
    let workspace = workspace_root();
    let exe = std::env::current_exe().expect("locating the running test binary");
    create_fixture_root(
        &workspace,
        std::env::var_os("CARGO_TARGET_DIR").as_deref(),
        &exe,
        name,
    )
    .unwrap_or_else(|error| panic!("{error}"))
}

/// Panic with an actionable message instead of a product-looking failure.
pub(crate) fn assert_off_guest_tmpfs(path: &Path) {
    let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let Some(s) = path.to_str() else {
        return;
    };
    if let Some(prefix) = crate::guest_paths::TMPFS_GUEST_PREFIXES
        .iter()
        .copied()
        .find(|p| s == *p || s.starts_with(&format!("{p}/")))
    {
        panic!(
            "test fixture root {} is under the guest tmpfs prefix `{prefix}`: the fixture scratch \
             root is the resolved Cargo target base, and the runtime mounts a tmpfs there. Move the \
             checkout off the guest tmpfs prefixes, or set CARGO_TARGET_DIR to an absolute \
             off-tmpfs directory (e.g. `CARGO_TARGET_DIR=/build/target cargo test -p agent-vm`); \
             ambiguous split build/target layouts require an absolute CARGO_TARGET_DIR. See \
             CONTRIBUTING.md, \"`CARGO_TARGET_DIR` must not be on a tmpfs prefix\".",
            crate::one_line::quoted_path(&path)
        );
    }
}

/// The `worktrees/<id>` entry whose `gitdir` back-pointer names `checkout`'s
/// `.git`, so a row can spell that registration through an alias without
/// guessing Git's id.
pub(crate) fn registration_of(common: &Path, checkout: &Path) -> PathBuf {
    let wanted = checkout.join(".git").canonicalize().unwrap();
    for entry in std::fs::read_dir(common.join("worktrees")).unwrap() {
        let path = entry.unwrap().path();
        let Ok(text) = std::fs::read_to_string(path.join("gitdir")) else {
            continue;
        };
        if Path::new(text.trim()).canonicalize().ok().as_deref() == Some(wanted.as_path()) {
            return path;
        }
    }
    panic!("no registration names {}", crate::one_line::path(&wanted));
}

/// The ordered frames of an `anyhow::Error` chain.
pub(crate) fn chain(error: &anyhow::Error) -> Vec<String> {
    error.chain().map(|frame| frame.to_string()).collect()
}

/// Require `path` to be absent (a dangling symlink or dangling entry counts as
/// present), using `symlink_metadata` rather than `exists`. Test fixtures start
/// fresh, so absence after a refusal proves the refusal created no state.
pub(crate) fn assert_absent(path: &Path) {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => panic!(
            "expected absent, but present: {}",
            crate::one_line::path(path)
        ),
        Err(error) => panic!("expected absent {}: {error}", crate::one_line::path(path)),
    }
}

/// Write `contents` to `path` as a mode-0755 executable.
///
/// `contents` and `path` travel as arguments, so quoting and spacing in either
/// reach the file byte-for-byte. Failing to write is a harness error, not an
/// assertion under test, so it panics.
pub(crate) fn write_executable(path: &Path, contents: &str) {
    let status = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("printf '%s' \"$1\" > \"$2\"")
        .arg("write-test-executable")
        .arg(contents)
        .arg(path)
        .status()
        .unwrap_or_else(|error| panic!("spawning /bin/sh to write {}: {error}", path.display()));
    assert!(
        status.success(),
        "writing the executable fixture {} failed: {status}",
        path.display()
    );

    use std::os::unix::fs::PermissionsExt as _;
    let mut perms = std::fs::metadata(path)
        .unwrap_or_else(|error| panic!("stat {}: {error}", path.display()))
        .permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms)
        .unwrap_or_else(|error| panic!("chmod {}: {error}", path.display()));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_marker(dir: &Path, marker: &str) {
        std::fs::write(dir.join(marker), "").unwrap();
    }

    #[test]
    fn absolute_override_with_exe_in_separate_build_dir_is_accepted() {
        let sandbox = fixture_root("fixture-root-tests");
        let workspace = sandbox.path().join("workspace");
        let absolute_target = sandbox.path().join("external-target");
        let build_root = sandbox.path().join("split-build/{workspace-path-hash}");
        std::fs::create_dir_all(build_root.join("debug/deps")).unwrap();
        write_marker(&build_root, "CACHEDIR.TAG");
        let exe = build_root.join("debug/deps/agent_vm-test");

        assert_eq!(
            resolve_fixture_target_root(&workspace, Some(absolute_target.as_os_str()), &exe)
                .unwrap(),
            absolute_target
        );
        let dir = create_fixture_root(
            &workspace,
            Some(absolute_target.as_os_str()),
            &exe,
            "absolute-fixtures",
        )
        .unwrap();
        assert_eq!(
            dir.path().parent().unwrap(),
            absolute_target.join("absolute-fixtures")
        );
    }

    #[test]
    fn relative_override_resolves_against_workspace_root_not_cwd_or_package() {
        let sandbox = fixture_root("fixture-root-tests");
        let workspace = sandbox.path().join("workspace");
        let target_root = workspace.join("relative-target");
        std::fs::create_dir_all(target_root.join("debug/deps")).unwrap();
        write_marker(&target_root, "CACHEDIR.TAG");
        let exe = target_root.join("debug/deps/agent_vm-test");

        assert_eq!(
            resolve_fixture_target_root(&workspace, Some(OsStr::new("relative-target")), &exe)
                .unwrap(),
            target_root
        );
        let dir = create_fixture_root(
            &workspace,
            Some(OsStr::new("relative-target")),
            &exe,
            "relative-fixtures",
        )
        .unwrap();
        assert_eq!(
            dir.path().parent().unwrap(),
            target_root.join("relative-fixtures")
        );
        assert!(
            !std::env::current_dir()
                .unwrap()
                .join("relative-target/relative-fixtures")
                .exists()
        );
        assert!(
            !Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("relative-target/relative-fixtures")
                .exists()
        );
    }

    #[test]
    fn unset_override_uses_workspace_target_when_exe_is_under_it() {
        let sandbox = fixture_root("fixture-root-tests");
        let workspace = sandbox.path().join("workspace");
        let target_root = workspace.join("target");
        std::fs::create_dir_all(target_root.join("debug/deps")).unwrap();
        write_marker(&target_root, ".rustc_info.json");
        let exe = target_root.join("debug/deps/agent_vm-test");

        assert_eq!(
            resolve_fixture_target_root(&workspace, None, &exe).unwrap(),
            target_root
        );
        let dir = create_fixture_root(&workspace, None, &exe, "unset-fixtures").unwrap();
        assert_eq!(
            dir.path().parent().unwrap(),
            target_root.join("unset-fixtures")
        );
    }

    #[test]
    fn split_build_dir_outside_resolved_base_is_diagnosed_before_create() {
        let sandbox = fixture_root("fixture-root-tests");
        let workspace = sandbox.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let build_root = sandbox
            .path()
            .join("intermediates/{workspace-path-hash}/build");
        std::fs::create_dir_all(build_root.join("debug/deps")).unwrap();
        write_marker(&build_root, "CACHEDIR.TAG");
        write_marker(&build_root, ".rustc_info.json");
        let exe = build_root.join("debug/deps/agent_vm-test");

        for (target, expected_base) in [
            (None, workspace.join("target")),
            (
                Some(OsStr::new("template-target")),
                workspace.join("template-target"),
            ),
        ] {
            let error = create_fixture_root(&workspace, target, &exe, "must-not-exist")
                .expect_err("split layout must be diagnosed");
            assert!(error.contains("build.build-dir"), "{error}");
            assert!(error.contains("CARGO_BUILD_BUILD_DIR"), "{error}");
            assert!(error.contains("CARGO_TARGET_DIR"), "{error}");
            assert!(error.contains("absolute"), "{error}");
            assert!(!expected_base.exists(), "scratch base created on error");
            assert!(!build_root.join("must-not-exist").exists());
        }
    }

    #[test]
    fn cross_target_exe_under_resolved_base_is_accepted() {
        let sandbox = fixture_root("fixture-root-tests");
        let workspace = sandbox.path().join("workspace");
        let target_root = workspace.join("target");
        let triple = target_root.join("aarch64-apple-darwin");
        std::fs::create_dir_all(triple.join("debug/deps")).unwrap();
        write_marker(&target_root, "CACHEDIR.TAG");
        write_marker(&triple, "CACHEDIR.TAG");
        let exe = triple.join("debug/deps/agent_vm-test");

        assert_eq!(
            resolve_fixture_target_root(&workspace, None, &exe).unwrap(),
            target_root
        );
        let dir = create_fixture_root(&workspace, None, &exe, "cross-fixtures").unwrap();
        assert_eq!(
            dir.path().parent().unwrap(),
            target_root.join("cross-fixtures")
        );
    }

    #[test]
    fn package_or_cwd_fallback_target_is_rejected() {
        let sandbox = fixture_root("fixture-root-tests");
        let workspace = sandbox.path().join("workspace");
        let package_dir = workspace.join("crates/agent-vm");
        let package_target = package_dir.join("target");
        std::fs::create_dir_all(package_target.join("debug/deps")).unwrap();
        write_marker(&package_target, "CACHEDIR.TAG");
        let exe = package_target.join("debug/deps/agent_vm-test");

        let error = resolve_fixture_target_root(&workspace, Some(OsStr::new("target")), &exe)
            .expect_err("package-local target must not be accepted as the workspace target");
        assert!(error.contains("CARGO_TARGET_DIR"), "{error}");
        assert!(error.contains("absolute"), "{error}");
    }

    #[test]
    fn symlink_alias_to_same_target_is_accepted() {
        let sandbox = fixture_root("fixture-root-tests");
        let workspace = sandbox.path().join("workspace");
        let real_target = workspace.join("real-target");
        std::fs::create_dir_all(real_target.join("debug/deps")).unwrap();
        write_marker(&real_target, "CACHEDIR.TAG");
        let alias = workspace.join("alias-target");
        std::os::unix::fs::symlink(&real_target, &alias).unwrap();

        let expected_target = real_target.canonicalize().unwrap();

        // Executable spelled through the alias, override spelling through alias.
        let alias_exe = alias.join("debug/deps/agent_vm-test");
        assert_eq!(
            resolve_fixture_target_root(&workspace, Some(OsStr::new("alias-target")), &alias_exe,)
                .unwrap(),
            expected_target
        );
        let dir = create_fixture_root(
            &workspace,
            Some(OsStr::new("alias-target")),
            &alias_exe,
            "alias-fixtures",
        )
        .unwrap();
        assert_eq!(
            dir.path().parent().unwrap(),
            expected_target.join("alias-fixtures")
        );

        // Executable spelled through the real path while target override is alias.
        let real_exe = real_target.join("debug/deps/agent_vm-test");
        assert_eq!(
            resolve_fixture_target_root(&workspace, Some(OsStr::new("alias-target")), &real_exe,)
                .unwrap(),
            expected_target
        );
    }

    #[test]
    fn build_dir_symlink_escaping_resolved_base_is_rejected_before_create() {
        let sandbox = fixture_root("fixture-root-tests");
        let workspace = sandbox.path().join("workspace");
        let resolved_target = workspace.join("escape-target");
        std::fs::create_dir_all(&resolved_target).unwrap();
        let outside_build = sandbox.path().join("outside-build");
        std::fs::create_dir_all(outside_build.join("debug/deps")).unwrap();
        write_marker(&outside_build, "CACHEDIR.TAG");
        let linked_build = resolved_target.join("linked-build");
        std::os::unix::fs::symlink(&outside_build, &linked_build).unwrap();
        let exe = linked_build.join("debug/deps/agent_vm-test");

        let error = create_fixture_root(
            &workspace,
            Some(OsStr::new("escape-target")),
            &exe,
            "escape-fixtures",
        )
        .expect_err("escaping build-dir symlink must be diagnosed");
        assert!(error.contains("CARGO_TARGET_DIR"), "{error}");
        assert!(error.contains("absolute"), "{error}");
        assert!(!resolved_target.join("escape-fixtures").exists());
        assert!(!outside_build.join("escape-fixtures").exists());
    }

    #[test]
    fn relative_target_with_symlink_then_dotdot_resolves_to_physical_target() {
        let sandbox = fixture_root("fixture-root-tests");
        let workspace = sandbox.path().join("workspace");
        std::fs::create_dir_all(&workspace).unwrap();
        let outside = sandbox.path().join("outside");
        let child = outside.join("child");
        std::fs::create_dir_all(&child).unwrap();
        let physical_target = outside.join("dotdot-target");
        std::fs::create_dir_all(physical_target.join("debug/deps")).unwrap();
        write_marker(&physical_target, "CACHEDIR.TAG");
        let link = workspace.join("dotdot-link");
        std::os::unix::fs::symlink(&child, &link).unwrap();

        let exe = workspace.join("dotdot-link/../dotdot-target/debug/deps/agent_vm-test");
        let expected_target = physical_target.canonicalize().unwrap();
        assert_eq!(
            resolve_fixture_target_root(
                &workspace,
                Some(OsStr::new("dotdot-link/../dotdot-target")),
                &exe,
            )
            .unwrap(),
            expected_target
        );
        let dir = create_fixture_root(
            &workspace,
            Some(OsStr::new("dotdot-link/../dotdot-target")),
            &exe,
            "dotdot-fixtures",
        )
        .unwrap();
        assert_eq!(
            dir.path().parent().unwrap(),
            expected_target.join("dotdot-fixtures")
        );
        assert!(!workspace.join("dotdot-target").exists());
    }

    #[test]
    fn escaping_build_dir_with_symlink_then_dotdot_is_rejected_before_create() {
        let sandbox = fixture_root("fixture-root-tests");
        let workspace = sandbox.path().join("workspace");
        let resolved_target = workspace.join("dotdot-escape-target");
        std::fs::create_dir_all(&resolved_target).unwrap();
        let outside = sandbox.path().join("outside");
        let child = outside.join("child");
        std::fs::create_dir_all(&child).unwrap();
        let physical_build = outside.join("intermediates");
        std::fs::create_dir_all(physical_build.join("debug/deps")).unwrap();
        write_marker(&physical_build, "CACHEDIR.TAG");
        let link = resolved_target.join("linked-build");
        std::os::unix::fs::symlink(&child, &link).unwrap();
        let exe = resolved_target.join("linked-build/../intermediates/debug/deps/agent_vm-test");

        let error = create_fixture_root(
            &workspace,
            Some(OsStr::new("dotdot-escape-target")),
            &exe,
            "dotdot-escape-fixtures",
        )
        .expect_err("escaping symlink/.. build path must be diagnosed");
        assert!(error.contains("CARGO_TARGET_DIR"), "{error}");
        assert!(error.contains("absolute"), "{error}");
        assert!(!resolved_target.join("dotdot-escape-fixtures").exists());
        assert!(!physical_build.join("dotdot-escape-fixtures").exists());
    }

    #[test]
    fn workspace_root_detection_parses_valid_toml_forms() {
        let sandbox = fixture_root("fixture-root-tests");
        for (label, workspace_header) in
            [("quoted", "[\"workspace\"]\n"), ("plain", "[workspace]\n")]
        {
            let workspace = sandbox.path().join(label);
            let member = workspace.join("crates/member");
            std::fs::create_dir_all(&member).unwrap();
            std::fs::write(
                workspace.join("Cargo.toml"),
                format!("{workspace_header}members = [\"crates/member\"]\n"),
            )
            .unwrap();
            std::fs::write(
                member.join("Cargo.toml"),
                "[package]\nname = \"member\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
            )
            .unwrap();
            assert_eq!(
                workspace_root_from_manifest(&member),
                workspace,
                "{label} workspace header"
            );
        }

        // A standalone package with no workspace ancestor resolves to itself.
        let standalone = tempfile::tempdir().unwrap();
        std::fs::write(
            standalone.path().join("Cargo.toml"),
            "[package]\nname = \"standalone\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        assert_eq!(
            workspace_root_from_manifest(standalone.path()),
            standalone.path()
        );
    }

    #[test]
    fn workspace_root_is_discovered_from_manifest() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(
            workspace_root(),
            manifest.parent().unwrap().parent().unwrap()
        );
    }
}

/// Shared test pause gates (synchronous and asynchronous), factored once.
#[cfg(test)]
pub(crate) mod gates {
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::{Arc, Condvar, Mutex};

    pub(crate) struct SyncGate {
        state: Mutex<u8>,
        cv: Condvar,
    }

    impl SyncGate {
        pub(crate) fn new() -> Self {
            Self {
                state: Mutex::new(0),
                cv: Condvar::new(),
            }
        }
        pub(crate) fn hit(&self) {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            *state = 1;
            self.cv.notify_all();
            while *state < 2 {
                state = self.cv.wait(state).unwrap_or_else(|p| p.into_inner());
            }
        }
        pub(crate) fn wait_reached(&self) {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            while *state < 1 {
                state = self.cv.wait(state).unwrap_or_else(|p| p.into_inner());
            }
        }
        pub(crate) fn release(&self) {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            *state = 2;
            self.cv.notify_all();
        }
    }

    pub(crate) type SyncRegistry<K> = Mutex<Vec<(K, Option<String>, Arc<SyncGate>)>>;

    pub(crate) fn arm_sync<K: Copy + Eq>(
        gates: &SyncRegistry<K>,
        point: K,
        target: Option<&str>,
    ) -> Arc<SyncGate> {
        let gate = Arc::new(SyncGate::new());
        gates.lock().unwrap_or_else(|p| p.into_inner()).push((
            point,
            target.map(str::to_owned),
            Arc::clone(&gate),
        ));
        gate
    }

    pub(crate) fn hit_sync<K: Copy + Eq>(gates: &SyncRegistry<K>, point: K, target: Option<&str>) {
        let gate = {
            let mut gates = gates.lock().unwrap_or_else(|p| p.into_inner());
            gates
                .iter()
                .position(|(p, t, _)| {
                    *p == point
                        && match target {
                            Some(target) => t.as_deref() == Some(target),
                            None => t.is_none(),
                        }
                })
                .map(|index| gates.remove(index).2)
        };
        if let Some(gate) = gate {
            gate.hit();
        }
    }

    pub(crate) struct AsyncGate {
        reached: tokio::sync::Notify,
        release: tokio::sync::Notify,
        state: AtomicU8,
    }

    impl AsyncGate {
        pub(crate) fn new() -> Self {
            Self {
                reached: tokio::sync::Notify::new(),
                release: tokio::sync::Notify::new(),
                state: AtomicU8::new(0),
            }
        }
        pub(crate) fn pause(&self) {
            self.state.store(1, Ordering::SeqCst);
            self.reached.notify_waiters();
        }
        pub(crate) fn is_reached(&self) -> bool {
            self.state.load(Ordering::SeqCst) >= 1
        }
        pub(crate) async fn reached(&self) {
            loop {
                if self.state.load(Ordering::SeqCst) >= 1 {
                    return;
                }
                self.reached.notified().await;
            }
        }
        pub(crate) fn release(&self) {
            self.state.store(2, Ordering::SeqCst);
            self.release.notify_waiters();
        }
        pub(crate) async fn hit(&self) {
            self.pause();
            loop {
                if self.state.load(Ordering::SeqCst) >= 2 {
                    return;
                }
                self.release.notified().await;
            }
        }
    }

    pub(crate) type AsyncRegistry<K> = Mutex<Vec<(K, Option<String>, Arc<AsyncGate>)>>;

    pub(crate) fn arm_async<K: Copy + Eq>(
        gates: &AsyncRegistry<K>,
        point: K,
        target: Option<&str>,
    ) -> Arc<AsyncGate> {
        let gate = Arc::new(AsyncGate::new());
        gates.lock().unwrap_or_else(|p| p.into_inner()).push((
            point,
            target.map(str::to_owned),
            Arc::clone(&gate),
        ));
        gate
    }

    pub(crate) async fn hit_async<K: Copy + Eq>(
        gates: &AsyncRegistry<K>,
        point: K,
        target: Option<&str>,
    ) {
        let gate = {
            let mut gates = gates.lock().unwrap_or_else(|p| p.into_inner());
            gates
                .iter()
                .position(|(p, t, _)| {
                    *p == point
                        && match target {
                            Some(target) => t.as_deref() == Some(target),
                            None => t.is_none(),
                        }
                })
                .map(|index| gates.remove(index).2)
        };
        if let Some(gate) = gate {
            gate.hit().await;
        }
    }
}
