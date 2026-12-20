//! Boot-free integration tests for #802: every host credential store is
//! protected against live binds, ancestor mounts, symlink aliases, and fork
//! copies (ADR-0020 amended by ADR-0091).
//!
//! Table-driven over all five new stores plus Pi as baseline. Modeled on
//! `mount_protected_pi.rs`: controlled HOME/state/project, fake `msb`, and
//! `AGENT_VM_DEBUG_CONFIG`. No VM boots.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

mod support;

#[path = "support/image_archive.rs"]
mod image_archive;

#[path = "support/fake_msb.rs"]
mod fake_msb;

use support::run_with_timeout;

fn agent_vm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-vm"))
}

struct Store {
    name: &'static str,
    /// `$HOME`-relative credential file.
    relative: &'static str,
    /// `$HOME`-relative credential directory.
    dir: &'static str,
    /// Credential file relative to its credential directory.
    inside: &'static str,
    description: &'static str,
    /// Ancestors to mount (empty string = `$HOME`), excluding the credential
    /// directory itself, which the `:ro`/`:rw` rows cover.
    ancestors: &'static [&'static str],
}

const STORES: [Store; 6] = [
    Store {
        name: "pi",
        relative: ".pi/agent/auth.json",
        dir: ".pi",
        inside: "agent/auth.json",
        description: "host Pi credential file",
        ancestors: &[""],
    },
    Store {
        name: "claude",
        relative: ".claude/.credentials.json",
        dir: ".claude",
        inside: ".credentials.json",
        description: "host Claude credential file",
        ancestors: &[""],
    },
    Store {
        name: "codex",
        relative: ".codex/auth.json",
        dir: ".codex",
        inside: "auth.json",
        description: "host Codex credential file",
        ancestors: &[""],
    },
    Store {
        name: "opencode",
        relative: ".local/share/opencode/auth.json",
        dir: ".local/share/opencode",
        inside: "auth.json",
        description: "host OpenCode credential file",
        ancestors: &["", ".local", ".local/share"],
    },
    Store {
        name: "gh",
        relative: ".config/gh/hosts.yml",
        dir: ".config/gh",
        inside: "hosts.yml",
        description: "host GitHub CLI credential file",
        ancestors: &["", ".config"],
    },
    Store {
        name: "copilot",
        relative: ".cache/claude-vm/copilot-token.json",
        dir: ".cache/claude-vm",
        inside: "copilot-token.json",
        description: "host Copilot token file",
        ancestors: &["", ".cache"],
    },
];

/// One isolated `$HOME` + `AGENT_VM_STATE_DIR` + project dir (cwd) + fake
/// `MSB_PATH`. The fake runtime lives in its own directory so `$HOME` starts
/// clean for the fork-of-`$HOME` rows.
struct Harness {
    home: tempfile::TempDir,
    state: tempfile::TempDir,
    project: tempfile::TempDir,
    tools: tempfile::TempDir,
    image: String,
    seeded_state: std::collections::BTreeSet<std::ffi::OsString>,
    fake_msb: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let mut h = Self::bare();
        let state = h.state.path().canonicalize().unwrap();
        h.seed_image_at_state(&state);
        h.seeded_state = state_entries(&state);
        h
    }

    fn seed_image_at_state(&self, state: &Path) {
        let archive = self.tools.path().join("fixture-boot.tar");
        image_archive::write(&archive, &image_archive::ArchiveSpec::default());
        // The import approves its own result reference under its own HOME;
        // never the harness HOME whose topology the rows assert.
        let seed_home = tempfile::Builder::new()
            .prefix("av-seed-home-")
            .tempdir()
            .unwrap();
        let mut import = Command::new(agent_vm_bin());
        import
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", seed_home.path())
            .env("AGENT_VM_STATE_DIR", state)
            .env("MSB_PATH", &self.fake_msb)
            .current_dir(self.project.path())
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
            stderr_of(&out)
        );
    }

    fn bare() -> Self {
        let home = tempfile::tempdir_in(support::workspace_tmpdir()).unwrap();
        let state = tempfile::tempdir_in("/tmp").unwrap();
        let project = support::project_tempdir();
        let tools = tempfile::tempdir_in(support::workspace_tmpdir()).unwrap();
        let fake_msb = fake_msb::write(tools.path());
        Self {
            home,
            state,
            project,
            tools,
            image: "fixture:boot".to_string(),
            seeded_state: std::collections::BTreeSet::new(),
            fake_msb,
        }
    }

    fn home_path(&self) -> PathBuf {
        self.home.path().canonicalize().unwrap()
    }

    fn run_shell(&self, mounts: &[&str]) -> Output {
        self.run_verb("shell", mounts, false, self.project.path())
    }

    fn run_verb(&self, verb: &str, mounts: &[&str], root: bool, project: &Path) -> Output {
        let (_stub, security) = support::security_without_host_keychain();
        let mut cmd = Command::new(agent_vm_bin());
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("AGENT_VM_TEST_SECURITY", security)
            .env("HOME", self.home.path())
            .env(
                "AGENT_VM_STATE_DIR",
                self.state.path().canonicalize().unwrap(),
            )
            .env("MSB_PATH", &self.fake_msb)
            .env("AGENT_VM_DEBUG_CONFIG", "1")
            .current_dir(project);
        if root {
            cmd.arg("--root");
        }
        for mount in mounts {
            cmd.arg("--mount").arg(mount);
        }
        cmd.args(["--no-git", "--image", &self.image]).arg(verb);
        run_with_timeout(cmd, Duration::from_secs(15))
    }

    fn write_user(&self, contents: &str) {
        use std::os::unix::fs::PermissionsExt;
        let path = self.home_path().join(".config/agent-vm/config.toml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, support::authorized_tools(contents, &[])).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(
            path.parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }

    fn fork_data(&self) -> Option<PathBuf> {
        let state = self.state.path().canonicalize().unwrap();
        let entry = std::fs::read_dir(&state)
            .ok()?
            .filter_map(|entry| entry.ok())
            .find(|entry| entry.file_name().to_string_lossy().ends_with(".mounts"))?;
        let forks = entry.path().join("forks");
        let entry = std::fs::read_dir(&forks).ok()?.next()?.ok()?;
        Some(entry.path().join("data"))
    }
}

fn state_entries(state: &Path) -> std::collections::BTreeSet<std::ffi::OsString> {
    std::fs::read_dir(state)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Extract the `SandboxConfig` JSON that `AGENT_VM_DEBUG_CONFIG=1` dumps to
/// stderr right after `builder.build()`.
fn debug_config_json(stderr: &str) -> serde_json::Value {
    const MARKER: &str = "[debug] sandbox config JSON: ";
    let idx = stderr
        .find(MARKER)
        .unwrap_or_else(|| panic!("no debug config JSON found in stderr:\n{stderr}"));
    let rest = &stderr[idx + MARKER.len()..];
    serde_json::Deserializer::from_str(rest)
        .into_iter::<serde_json::Value>()
        .next()
        .unwrap_or_else(|| panic!("no JSON value found after debug marker in stderr:\n{stderr}"))
        .unwrap_or_else(|e| panic!("debug config JSON failed to parse: {e}\nstderr:\n{stderr}"))
}

/// The `(host, guest, readonly)` triples of a dumped config's `Bind` mounts.
fn bind_mounts(config: &serde_json::Value) -> Vec<(String, String, bool)> {
    config["mounts"]
        .as_array()
        .expect("config.mounts must be an array")
        .iter()
        .filter(|m| m["type"] == "Bind")
        .map(|m| {
            (
                m["host"].as_str().expect("host").to_string(),
                m["guest"].as_str().expect("guest").to_string(),
                m["options"]["readonly"].as_bool().expect("readonly"),
            )
        })
        .collect()
}

fn write_file(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

fn seed_credential(h: &Harness, store: &Store) -> PathBuf {
    let path = h.home_path().join(store.relative);
    write_file(&path, "host-secret");
    path
}

fn assert_no_launch_side_effects(harness: &Harness, stderr: &str) {
    for notice in [
        "[debug] sandbox config JSON:",
        "==> agent-vm-",
        "GitHub repo scope",
        "Initialized fork",
        "Reusing fork",
        "==> Mounting",
    ] {
        assert!(
            !stderr.contains(notice),
            "a rejected plan must not emit {notice:?}: {stderr}"
        );
    }
    let entries = state_entries(&harness.state.path().canonicalize().unwrap());
    assert_eq!(
        entries, harness.seeded_state,
        "a rejected plan must not create session, fork, credential, or builder state"
    );
}

fn assert_refused(h: &Harness, out: Output, store: &Store, host_path: &Path) {
    let stderr = stderr_of(&out);
    assert!(!out.status.success(), "{}: {stderr}", store.name);
    assert!(
        stderr.contains(&format!("would expose the {}", store.description)),
        "{}: {stderr}",
        store.name
    );
    assert!(
        stderr.contains(&host_path.display().to_string()),
        "{}: expected {} in: {stderr}",
        store.name,
        host_path.display()
    );
    assert_no_launch_side_effects(h, &stderr);
}

#[test]
fn ro_and_rw_mounts_of_every_credential_store_are_refused() {
    for store in STORES {
        let h = Harness::new();
        let file = seed_credential(&h, &store);
        let dir = h.home_path().join(store.dir);
        for mode in ["ro", "rw"] {
            let out = h.run_shell(&[&format!("{}:/store:{}", dir.display(), mode)]);
            let stderr = stderr_of(&out);
            assert_refused(&h, out, &store, &file);
            // The credential directory itself is at/inside the remedy scope.
            assert!(
                stderr.contains(&format!("Use `--mount {}:fork`", dir.display())),
                "{} {mode}: {stderr}",
                store.name
            );
        }
    }
}

#[test]
fn ancestor_mounts_of_every_credential_store_are_refused() {
    for store in STORES {
        for ancestor in store.ancestors {
            let h = Harness::new();
            let file = seed_credential(&h, &store);
            let root = if ancestor.is_empty() {
                h.home_path()
            } else {
                h.home_path().join(ancestor)
            };
            let out = h.run_shell(&[&format!("{}:/ancestor:ro", root.display())]);
            assert_refused(&h, out, &store, &file);
        }
    }
}

#[test]
fn fork_of_each_credential_store_omits_credential_and_keeps_siblings() {
    for store in STORES {
        let h = Harness::new();
        let file = seed_credential(&h, &store);
        let sibling = h.home_path().join(store.dir).join("sibling.txt");
        write_file(&sibling, "sibling");
        let dir = h.home_path().join(store.dir);
        let out = h.run_shell(&[&format!("{}:/fork:fork", dir.display())]);
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains("Initialized fork"),
            "{}: {stderr}",
            store.name
        );
        assert!(
            stderr.contains(&format!("Omitted {} {}", store.description, store.inside)),
            "{}: {stderr}",
            store.name
        );
        let data = h
            .fork_data()
            .unwrap_or_else(|| panic!("{}: fork must be published", store.name));
        assert_eq!(
            std::fs::read_to_string(data.join("sibling.txt")).unwrap(),
            "sibling",
            "{}",
            store.name
        );
        assert!(
            !data.join(store.inside).exists(),
            "{}: credential copied",
            store.name
        );
        assert!(file.is_file(), "{}: host credential changed", store.name);
    }
}

const ALL_EIGHT: [(&str, &str, &str); 8] = [
    (
        ".pi/agent/auth.json",
        "host Pi credential file",
        ".pi/settings.json",
    ),
    (
        ".pi/agent/models.json",
        "host Pi provider-configuration file",
        ".pi/other.json",
    ),
    (
        ".pi/agent/antigravity-accounts.json",
        "host Pi Antigravity account store",
        ".pi/extra.json",
    ),
    (
        ".claude/.credentials.json",
        "host Claude credential file",
        ".claude/settings.json",
    ),
    (
        ".codex/auth.json",
        "host Codex credential file",
        ".codex/config.toml",
    ),
    (
        ".local/share/opencode/auth.json",
        "host OpenCode credential file",
        ".local/share/opencode/state",
    ),
    (
        ".config/gh/hosts.yml",
        "host GitHub CLI credential file",
        ".config/gh/config.yml",
    ),
    (
        ".cache/claude-vm/copilot-token.json",
        "host Copilot token file",
        ".cache/claude-vm/cache",
    ),
];

#[test]
fn fork_of_home_omits_every_protected_file() {
    let h = Harness::new();
    for (relative, _, sibling) in ALL_EIGHT {
        write_file(&h.home_path().join(relative), "host-secret");
        write_file(&h.home_path().join(sibling), "sibling");
    }
    let home = h.home_path();
    let out = h.run_shell(&[&format!("{}:/home-fork:fork", home.display())]);
    let stderr = stderr_of(&out);
    assert!(stderr.contains("Initialized fork"), "{stderr}");
    for (relative, description, _) in ALL_EIGHT {
        assert!(
            stderr.contains(&format!("Omitted {description} {relative}")),
            "{relative}: {stderr}"
        );
    }
    let data = h.fork_data().expect("fork must be published");
    for (relative, _, sibling) in ALL_EIGHT {
        assert!(
            !data.join(relative).exists(),
            "{relative} must be omitted from a `$HOME:fork`"
        );
        assert_eq!(
            std::fs::read_to_string(data.join(sibling)).unwrap(),
            "sibling",
            "{sibling} must be copied"
        );
        assert!(
            home.join(relative).is_file(),
            "{relative}: host credential changed"
        );
    }
}

#[test]
fn fork_of_ancestor_directories_omits_credentials() {
    let cases = [
        ("opencode", ".local", "share/opencode/auth.json"),
        ("opencode", ".local/share", "opencode/auth.json"),
        ("gh", ".config", "gh/hosts.yml"),
        ("copilot", ".cache", "claude-vm/copilot-token.json"),
    ];
    for (name, ancestor, inside) in cases {
        let store = STORES.iter().find(|store| store.name == name).unwrap();
        let h = Harness::new();
        let file = seed_credential(&h, store);
        let sibling = h.home_path().join(ancestor).join("sibling.txt");
        write_file(&sibling, "sibling");
        let root = h.home_path().join(ancestor);
        let out = h.run_shell(&[&format!("{}:/ancestor-fork:fork", root.display())]);
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains(&format!("Omitted {} {inside}", store.description)),
            "{name} {ancestor}: {stderr}"
        );
        let data = h.fork_data().expect("fork must be published");
        assert!(!data.join(inside).exists(), "{name} {ancestor}");
        assert!(
            std::fs::read_to_string(data.join("sibling.txt")).unwrap() == "sibling",
            "{name} {ancestor}"
        );
        assert!(file.is_file(), "{name} {ancestor}");
    }
}

#[test]
fn symlink_aliases_for_every_store_are_refused_at_both_spellings() {
    use std::os::unix::fs::symlink;
    for store in STORES {
        // A directory alias under `$HOME`, mounted at both spellings.
        let h = Harness::new();
        let file = seed_credential(&h, &store);
        let dir = h.home_path().join(store.dir);
        let alias = h.home_path().join(format!("alias-{}", store.name));
        symlink(&dir, &alias).unwrap();
        for root in [&dir, &alias] {
            for mode in ["ro", "rw"] {
                let out = h.run_shell(&[&format!("{}:/alias:{}", root.display(), mode)]);
                assert_refused(&h, out, &store, &file);
            }
        }

        // A symlink to the credential file; its target directory and the file
        // itself are refused.
        let h = Harness::new();
        let ext = tempfile::tempdir_in(support::workspace_tmpdir()).unwrap();
        let ext = ext.path().canonicalize().unwrap();
        let target = ext.join("target");
        let target_file = target.join("secret");
        write_file(&target_file, "host-secret");
        let link = h.home_path().join(store.relative);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        symlink(&target_file, &link).unwrap();
        // The target directory takes either mode; the file itself only `:ro`
        // (a writable file bind is rejected before the protected-file guard).
        for mode in ["ro", "rw"] {
            let out = h.run_shell(&[&format!("{}:/file-target:{}", target.display(), mode)]);
            assert_refused(&h, out, &store, &target_file);
        }
        for root in [&link, &target_file] {
            let out = h.run_shell(&[&format!("{}:/file-direct:ro", root.display())]);
            assert_refused(&h, out, &store, &target_file);
        }

        // The store directory itself is symlinked outside `$HOME`; both the
        // link spelling and the target are refused, and a fork of the target
        // omits the credential.
        let h = Harness::new();
        let ext = tempfile::tempdir_in(support::workspace_tmpdir()).unwrap();
        let ext = ext.path().canonicalize().unwrap();
        let target = ext.join("store");
        let target_file = target.join(store.inside);
        write_file(&target_file, "host-secret");
        write_file(&target.join("sibling.txt"), "sibling");
        if let Some(parent) = h.home_path().join(store.dir).parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let link = h.home_path().join(store.dir);
        symlink(&target, &link).unwrap();
        for root in [&link, &target] {
            for mode in ["ro", "rw"] {
                let out = h.run_shell(&[&format!("{}:/outside:{}", root.display(), mode)]);
                assert_refused(&h, out, &store, &target_file);
            }
        }
        let out = h.run_shell(&[&format!("{}:/target-fork:fork", target.display())]);
        let stderr = stderr_of(&out);
        assert!(stderr.contains("Initialized fork"), "{stderr}");
        assert!(
            stderr.contains(&format!("Omitted {} {}", store.description, store.inside)),
            "{}: {stderr}",
            store.name
        );
        let data = h.fork_data().expect("fork must be published");
        assert!(data.join("sibling.txt").is_file(), "{}", store.name);
        assert!(
            !data.join(store.inside).exists(),
            "{}: credential copied",
            store.name
        );
    }
}

#[test]
fn follow_links_discovered_credential_file_is_refused_for_every_store() {
    use std::os::unix::fs::symlink;
    for store in STORES {
        let h = Harness::new();
        let _file = seed_credential(&h, &store);
        let source = tempfile::tempdir_in(support::workspace_tmpdir()).unwrap();
        write_file(&source.path().join("keep"), "keep");
        symlink(h.home_path().join(store.dir), source.path().join("leak")).unwrap();
        let out = h.run_shell(&[&format!(
            "{}:/links:ro:follow-links",
            source.path().display()
        )]);
        let stderr = stderr_of(&out);
        assert!(!out.status.success(), "{}: {stderr}", store.name);
        assert!(
            stderr.contains(&format!("would expose the {}", store.description)),
            "{}: {stderr}",
            store.name
        );
        assert!(stderr.contains("discovered by --mount"), "{stderr}");
        assert_no_launch_side_effects(&h, &stderr);
    }
}

/// Source-tree symlink to the credential file itself: `:follow-links` only
/// discovers directory targets, so the file symlink is skipped with a warning
/// and never becomes a discovered bind. This does not make an independently
/// mounted target directory unreachable; it only means this declaration plans
/// no bind for the file symlink.
#[test]
fn follow_links_skips_source_symlink_to_credential_file_for_every_store() {
    use std::os::unix::fs::symlink;
    for store in STORES {
        let h = Harness::new();
        let file = seed_credential(&h, &store);
        let source = tempfile::tempdir_in(support::workspace_tmpdir()).unwrap();
        let source_canonical = source.path().canonicalize().unwrap();
        write_file(&source.path().join("keep"), "keep");
        symlink(&file, source.path().join("leak")).unwrap();
        let out = h.run_shell(&[&format!(
            "{}:/links:ro:follow-links",
            source.path().display()
        )]);
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains("skipping symlink") && stderr.contains("(not a directory)"),
            "{}: {stderr}",
            store.name
        );
        assert!(
            !stderr.contains("would expose the host"),
            "{}: file symlink must not become a discovered bind: {stderr}",
            store.name
        );
        assert!(!stderr.contains("discovered by --mount"), "{stderr}");
        assert!(
            stderr.contains("[debug] sandbox config JSON:"),
            "{}: the launch must still reach the builder: {stderr}",
            store.name
        );
        let binds = bind_mounts(&debug_config_json(&stderr));
        let file_canonical = file.canonicalize().unwrap();
        assert!(
            binds
                .iter()
                .any(|(host, guest, _)| Path::new(host) == source_canonical && guest == "/links"),
            "{}: the declared root bind must be planned: {binds:?}",
            store.name
        );
        assert!(
            binds.iter().all(|(host, guest, _)| {
                Path::new(host) != file_canonical
                    && !Path::new(host).starts_with(&file_canonical)
                    && guest != &file_canonical.display().to_string()
                    && !guest.ends_with("/leak")
            }),
            "{}: no discovered bind may target the credential file: {binds:?}",
            store.name
        );
    }
}

/// S2: a symlink whose target crosses a regular file (`ENOTDIR`) must not
/// block a launch without mounts, for both a credential-directory symlink and
/// a credential-file symlink.
#[test]
fn symlink_target_through_regular_file_does_not_block_launch() {
    use std::os::unix::fs::symlink;
    let store = &STORES[1];

    // Directory symlink -> regular-file/child.
    let h = Harness::new();
    let blocker_root = tempfile::tempdir_in(support::workspace_tmpdir()).unwrap();
    let blocker = blocker_root
        .path()
        .canonicalize()
        .unwrap()
        .join("regular-file");
    write_file(&blocker, "not a directory");
    std::fs::create_dir_all(h.home_path().join(".config")).unwrap();
    symlink(blocker.join("child"), h.home_path().join(store.dir)).unwrap();
    let stderr = stderr_of(&h.run_shell(&[]));
    assert!(
        stderr.contains("[debug] sandbox config JSON:"),
        "directory symlink through a regular file must not block launch: {stderr}"
    );

    // File symlink -> regular-file/child.
    let h = Harness::new();
    std::fs::create_dir_all(h.home_path().join(store.dir)).unwrap();
    symlink(blocker.join("child"), h.home_path().join(store.relative)).unwrap();
    let stderr = stderr_of(&h.run_shell(&[]));
    assert!(
        stderr.contains("[debug] sandbox config JSON:"),
        "file symlink through a regular file must not block launch: {stderr}"
    );
}

#[test]
fn snapshot_wide_severity_refuses_broad_ancestors() {
    let broad = [
        (
            ".config",
            "host GitHub CLI credential file",
            ".config/gh/hosts.yml",
        ),
        (
            ".cache",
            "host Copilot token file",
            ".cache/claude-vm/copilot-token.json",
        ),
        (
            ".local/share",
            "host OpenCode credential file",
            ".local/share/opencode/auth.json",
        ),
        (
            ".local",
            "host OpenCode credential file",
            ".local/share/opencode/auth.json",
        ),
    ];
    for store in STORES.iter().filter(|store| store.name != "pi") {
        for (ancestor, description, relative) in broad {
            let h = Harness::new();
            let home = h.home_path();
            std::fs::create_dir_all(home.join(store.dir)).unwrap();
            for (ancestor, _, _) in broad {
                std::fs::create_dir_all(home.join(ancestor)).unwrap();
            }
            let out = h.run_shell(&[&format!("{}:/broad:ro", home.join(ancestor).display())]);
            let stderr = stderr_of(&out);
            assert!(
                !out.status.success(),
                "{} present, {ancestor}: {stderr}",
                store.name
            );
            assert!(
                stderr.contains(&format!("would expose the {description}")),
                "{} present, {ancestor}: {stderr}",
                store.name
            );
            assert!(
                stderr.contains(&home.join(relative).display().to_string()),
                "{} present, {ancestor}: {stderr}",
                store.name
            );
            assert_no_launch_side_effects(&h, &stderr);
        }
    }
}

#[test]
fn severity_boundary_advises_broad_mount_until_a_credential_directory_exists() {
    // No protected credential directory: an unrelated mount reaches the
    // builder, and `$HOME:ro` yields an advisory, not a refusal.
    let h = Harness::new();
    let unrelated_root = tempfile::tempdir_in(support::workspace_tmpdir()).unwrap();
    let unrelated = unrelated_root.path().canonicalize().unwrap();
    write_file(&unrelated.join("note.txt"), "note");
    let stderr = stderr_of(&h.run_shell(&[&format!("{}:/unrelated:ro", unrelated.display())]));
    assert!(
        stderr.contains("[debug] sandbox config JSON:"),
        "an unrelated mount must not be refused: {stderr}"
    );
    assert!(!stderr.contains("would expose"), "{stderr}");

    let home = h.home_path();
    let stderr = stderr_of(&h.run_shell(&[&format!("{}:/home-ro:ro", home.display())]));
    assert!(
        stderr.contains("[debug] sandbox config JSON:"),
        "a broad mount must advise, not refuse, with no credential directory: {stderr}"
    );
    assert!(
        stderr.contains("would expose host credential files if you create a host login"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("would expose the host "),
        "no credential file should be named while no directory exists: {stderr}"
    );

    // Create one credential directory: the same broad mount is now refused.
    let h = Harness::new();
    std::fs::create_dir_all(h.home_path().join(".claude")).unwrap();
    let out = h.run_shell(&[&format!("{}:/home-ro:ro", h.home_path().display())]);
    let stderr = stderr_of(&out);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("would expose the host Claude credential file"),
        "{stderr}"
    );
    assert_no_launch_side_effects(&h, &stderr);
}

#[test]
fn unrelated_root_keeps_same_named_files() {
    let h = Harness::new();
    let source = tempfile::tempdir_in(support::workspace_tmpdir()).unwrap();
    let source = source.path().canonicalize().unwrap();
    let names = [
        "agent/auth.json",
        ".credentials.json",
        "auth.json",
        "hosts.yml",
        "copilot-token.json",
    ];
    for name in names {
        write_file(&source.join(name), name);
    }
    let out = h.run_shell(&[&format!("{}:/unrelated-fork:fork", source.display())]);
    let stderr = stderr_of(&out);
    assert!(stderr.contains("Initialized fork"), "{stderr}");
    assert!(!stderr.contains("Omitted host "), "{stderr}");
    let data = h.fork_data().expect("fork must be published");
    for name in names {
        assert_eq!(
            std::fs::read_to_string(data.join(name)).unwrap(),
            name,
            "{name} must survive an unrelated fork"
        );
    }
}

#[test]
fn new_store_live_bind_is_refused_in_both_guest_modes() {
    for root in [false, true] {
        let h = Harness::new();
        let store = &STORES[1];
        let _file = seed_credential(&h, store);
        h.write_user(
            "[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\n\
             mounts = [\"~/.claude:/claude-live:ro\"]\n",
        );
        let launched = h.run_verb("t", &[], root, h.project.path());
        let stderr = stderr_of(&launched);
        assert!(!launched.status.success(), "root={root}: {stderr}");
        assert!(
            stderr.contains("tools[0].mounts[0] in"),
            "root={root}: {stderr}"
        );
        assert!(
            stderr.contains("would expose the host Claude credential file"),
            "root={root}: {stderr}"
        );
        assert_no_launch_side_effects(&h, &stderr);
    }
}
