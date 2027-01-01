use super::*;
use crate::config_mounts::{ResolvedMountList, UserMounts};
use crate::git_metadata::GitMountMode;
use crate::guest_home::GuestHomeLink;
use crate::mount_selection::ConfigMountPolicy;
use crate::test_fixtures::{assert_absent, chain, fixture_root, registration_of};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicUsize, Ordering};

static EMPTY_TOOL: LazyLock<ResolvedMountList> = LazyLock::new(ResolvedMountList::empty);
static NEXT_CONFIG: AtomicUsize = AtomicUsize::new(0);

#[test]
fn raw_authority_home_selected() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::time::{Duration, Instant};
    let raw = PathBuf::from(OsString::from_vec(b"/agent-vm-m11a-home-\xff".to_vec()));
    assert!(raw.to_str().is_none());
    let mut child = Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env("HOME", raw.as_os_str())
        .env("AGENT_VM_M11A_CHILD", "1")
        .args([
            "--exact",
            "launch_mounts::tests::authority_home_selection_child",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The child emits only a bounded test report, below pipe capacity.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("M11a child timed out");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{:?}", out);
    assert!(String::from_utf8_lossy(&out.stdout).contains("M11A_RAW_AUTHORITY_HOME_OK"));
}

#[test]
fn authority_home_selection_child() {
    use std::os::unix::ffi::OsStrExt;
    if std::env::var_os("AGENT_VM_M11A_CHILD").as_deref() != Some(std::ffi::OsStr::new("1")) {
        return;
    }
    assert!(crate::user::resolve_guest_identity(true).unwrap().is_none());
    let project =
        crate::project::ProjectDir::from_path_for_tests(&std::env::current_dir().unwrap()).unwrap();
    let context = launch_mount_context(
        PathBuf::from("/agent-vm-m11a-unused-store"),
        crate::user::host_home_dir(),
        Vec::new(),
        Vec::new(),
        crate::guest_home::PersistedHome::none(),
        Vec::new(),
        Vec::new(),
        &project,
    )
    .unwrap();
    let selected = context.authority_home.as_ref().expect("raw authority HOME");
    assert!(selected.to_str().is_none());
    assert_eq!(selected.as_os_str().as_bytes(), b"/agent-vm-m11a-home-\xff");
    assert_ne!(context.host_home.as_ref(), Some(selected));
    assert_ne!(context.account_home.as_ref(), Some(selected));
    println!("M11A_RAW_AUTHORITY_HOME_OK");
}

/// An isolated fixture root under the workspace `target/` (off the guest tmpfs
/// prefixes), with an owned state root, HOME and config dir. It isolates state
/// writes and session/mount/runtime stores only: production protection still
/// measures the real account home / `ProtectedHostFiles` / `host_home_dir()` by
/// design (ADR-0038, ADR-0020).
struct Fixture {
    _guard: crate::test_env::EnvGuard,
    _root: tempfile::TempDir,
    root_path: PathBuf,
    home: PathBuf,
    state_root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = fixture_root("launch-mounts-fixtures");
        let root_path = root.path().canonicalize().expect("canonical fixture root");
        let home = root_path.join("home");
        let xdg_state = root_path.join("xdg-state");
        let config = root_path.join("config");
        let msb = root_path.join("msb");
        let state_root = root_path.join("state/agent-vm");
        for dir in [&home, &xdg_state, &config, &msb, &state_root] {
            fs::create_dir_all(dir).expect("create fixture dir");
        }
        let mut guard = crate::test_env::guard();
        guard.set_var("HOME", &home);
        guard.set_var("XDG_STATE_HOME", &xdg_state);
        guard.set_var("XDG_CONFIG_HOME", &config);
        guard.set_var("MSB_HOME", &msb);
        guard.set_var("AGENT_VM_STATE_DIR", &state_root);
        for variable in [
            "AGENT_VM_ROOT",
            "AGENT_VM_M11A_CHILD",
            "AGENT_VM_TEST_CREDENTIAL",
            "AGENT_VM_DEBUG_CONFIG",
            crate::access_prompt::SETTING,
            crate::notify::NO_NOTIFICATIONS_SETTING,
            crate::notify::terminal::TERMINAL_SETTING,
        ] {
            guard.remove_var(variable);
        }
        Self {
            _guard: guard,
            _root: root,
            root_path,
            home,
            state_root,
        }
    }

    fn path(&self) -> &Path {
        &self.root_path
    }

    fn set_state_root(&mut self, path: &Path) {
        fs::create_dir_all(path).expect("create fixture state root");
        self._guard
            .set_var(crate::host_paths::AGENT_VM_STATE_DIR_ENV_NAME, path);
        self.state_root = path.to_path_buf();
    }

    fn project(&self, path: &Path) -> (ProjectDir, ProjectSession) {
        let project = ProjectDir::from_path_for_tests(path).expect("capture fixture project");
        let session = ProjectSession::for_project(&project).expect("session");
        assert!(session.state_dir.starts_with(&self.root_path));
        assert!(session.state_dir.starts_with(&self.state_root));
        assert!(session.mount_store_dir().starts_with(&self.root_path));
        assert!(session.sessions_dir().starts_with(&self.root_path));
        assert!(session.guest_home_dir().starts_with(&self.root_path));
        assert!(
            crate::msb_install::msb_home_dir()
                .expect("msb home")
                .starts_with(&self.root_path)
        );
        (project, session)
    }

    fn git(&self, dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &self.home)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .current_dir(dir)
            .stdin(Stdio::null())
            .args([
                "-c",
                "init.defaultBranch=main",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "fixture git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn linked_worktree_at(&self, project_path: &Path) -> LinkedWorktree {
        self.linked_worktree_with_main(project_path, &self.root_path.join("home/repos/main"))
    }

    fn linked_worktree_with_main(&self, project_path: &Path, main: &Path) -> LinkedWorktree {
        fs::create_dir_all(main).expect("create main repo");
        if let Some(parent) = project_path.parent() {
            fs::create_dir_all(parent).expect("create worktree parent");
        }
        fs::create_dir_all(project_path).expect("create worktree dir");
        self.git(main, &["init", "-q"]);
        self.git(main, &["config", "user.name", "gm"]);
        self.git(main, &["config", "user.email", "gm@example.invalid"]);
        fs::write(main.join("tracked.txt"), "seed\n").expect("seed file");
        self.git(main, &["add", "tracked.txt"]);
        self.git(main, &["commit", "-q", "-m", "seed"]);
        self.git(
            main,
            &[
                "worktree",
                "add",
                "-q",
                project_path.to_str().unwrap(),
                "-b",
                "wt",
            ],
        );
        LinkedWorktree {
            main: main.canonicalize().expect("canonical main"),
            worktree: project_path.canonicalize().expect("canonical worktree"),
            common: main.join(".git").canonicalize().expect("canonical common"),
        }
    }

    fn seed_bare_repo(&self, bare: &Path) {
        fs::create_dir_all(bare.parent().unwrap()).expect("create bare parent");
        self.git(
            &self.root_path,
            &["init", "-q", "--bare", bare.to_str().unwrap()],
        );
        let seed = self.root_path.join(format!(
            "seed-repo-{}",
            NEXT_CONFIG.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&seed).expect("create seed repo");
        self.git(&seed, &["init", "-q"]);
        self.git(&seed, &["config", "user.name", "gm"]);
        self.git(&seed, &["config", "user.email", "gm@example.invalid"]);
        fs::write(seed.join("tracked.txt"), "seed\n").expect("seed file");
        self.git(&seed, &["add", "tracked.txt"]);
        self.git(&seed, &["commit", "-q", "-m", "seed"]);
        self.git(&seed, &["push", "-q", bare.to_str().unwrap(), "HEAD:main"]);
    }

    fn add_worktree(&self, bare: &Path, checkout: &Path, branch: &str) {
        if let Some(parent) = checkout.parent() {
            fs::create_dir_all(parent).expect("create worktree parent");
        }
        self.git(
            &self.root_path,
            &[
                "--git-dir",
                bare.to_str().unwrap(),
                "worktree",
                "add",
                "-q",
                checkout.to_str().unwrap(),
                "-b",
                branch,
            ],
        );
    }

    fn bare_with_external_worktree(&self, bare: &Path, external: &Path) -> PathBuf {
        self.seed_bare_repo(bare);
        self.add_worktree(bare, external, "wt");
        external
            .canonicalize()
            .expect("canonical external worktree")
    }

    fn bare_with_external_and_inner_worktrees(
        &self,
        bare: &Path,
        external: &Path,
        inner: &Path,
    ) -> (PathBuf, PathBuf) {
        self.seed_bare_repo(bare);
        self.add_worktree(bare, external, "wt");
        self.add_worktree(bare, inner, "inner");
        (
            external
                .canonicalize()
                .expect("canonical external worktree"),
            inner.canonicalize().expect("canonical inner worktree"),
        )
    }

    /// Create a linked worktree whose main checkout lives inside it, so the
    /// common metadata directory is reachable through the project bind.
    fn worktree_with_metadata_inside_project(&self, project: &Path) -> LinkedWorktree {
        let linked = self.linked_worktree_at(project);
        let moved = project.join("main");
        fs::create_dir(&moved).expect("create moved main");
        for entry in fs::read_dir(&linked.main).expect("read main checkout") {
            let entry = entry.expect("main entry");
            fs::rename(entry.path(), moved.join(entry.file_name())).expect("move main entry");
        }
        fs::remove_dir(&linked.main).expect("remove old main");
        self.git(&moved, &["worktree", "repair", project.to_str().unwrap()]);
        let worktree = project.canonicalize().expect("canonical worktree");
        let main = moved.canonicalize().expect("canonical moved main");
        let common = main.join(".git").canonicalize().expect("canonical common");
        LinkedWorktree {
            main,
            worktree,
            common,
        }
    }

    fn bare_with_inner_worktree(&self, bare: &Path) -> PathBuf {
        self.seed_bare_repo(bare);
        let inner = bare.join("other");
        self.add_worktree(bare, &inner, "other");
        inner.canonicalize().expect("canonical inner checkout")
    }

    /// A verified-read config file kept alive under the fixture root, returning
    /// its path and the parsed `UserMounts`.
    fn user_mounts_from(&self, body: &str) -> (PathBuf, UserMounts) {
        use crate::config_authority::{
            AuthorityTriggers, MountAuthorityFacts, mount_authority_present, verify,
        };
        let dir = self
            .root_path
            .join("config-fixtures")
            .join(format!("c{}", NEXT_CONFIG.fetch_add(1, Ordering::SeqCst)));
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("config.toml");
        fs::write(&file, body).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let read =
            crate::host_paths::read_bounded_regular_file_noting_symlink(&file, 4096).unwrap();
        let table: toml::Table = body.parse().unwrap();
        let tool_values: Vec<crate::config_mounts::ToolMountValue<'_>> = table
            .get("tools")
            .and_then(toml::Value::as_array)
            .map(|tools| {
                tools
                    .iter()
                    .enumerate()
                    .filter_map(|(declaration, tool)| {
                        tool.as_table()
                            .and_then(|table| table.get("mounts"))
                            .map(|value| crate::config_mounts::ToolMountValue {
                                declaration,
                                value,
                            })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let authorized = verify(
            &read,
            AuthorityTriggers {
                network: false,
                mounts: mount_authority_present(MountAuthorityFacts {
                    top_level: table.get("mounts").is_some(),
                    tool_field: !tool_values.is_empty(),
                }),
                mount_sets: table.get("mount_sets").is_some(),
                egress_sets: table.get("egress_sets").is_some(),
                default_tools: false,
            },
        )
        .unwrap()
        .authorized
        .expect("a present mount field is authority-bearing");
        let user = crate::config_mounts::from_verified_value_fresh(
            &authorized,
            crate::config_mounts::MountValues {
                defaults: table.get("mounts"),
                sets: table.get("mount_sets"),
                tools: &tool_values,
            },
            Some(self.home.as_path()),
        )
        .expect("the fixture parses");
        (file, user)
    }
}

struct LinkedWorktree {
    main: PathBuf,
    worktree: PathBuf,
    common: PathBuf,
}

/// Fresh-state absence check: every fixture starts with no state, so absence
/// after a refusal proves the refusal created none.
fn assert_no_session_state(session: &ProjectSession) {
    assert_absent(&session.state_dir);
    assert_absent(&session.mount_store_dir());
    assert_absent(&session.sessions_dir());
    assert_absent(&session.guest_home_dir());
}

fn quoted(path: &Path) -> String {
    crate::one_line::quoted_path(path).to_string()
}

fn plain(path: &Path) -> String {
    crate::one_line::path(path).to_string()
}

fn mount_inputs<'a>(
    project: &'a ProjectDir,
    session: &'a ProjectSession,
    guest_identity: Option<&'a crate::user::GuestIdentity>,
    home_links: &'a [GuestHomeLink],
    user: Option<&'a UserMounts>,
    git_mode: GitMountMode,
    cli: &'a [String],
) -> Result<LaunchMountInputs<'a>> {
    Ok(LaunchMountInputs {
        project: LaunchProject::new(project, session)?,
        guest_identity,
        home_links,
        declarations: LaunchMountDeclarations {
            user,
            tool: &EMPTY_TOOL,
            sets: None,
            config_policy: ConfigMountPolicy::Apply,
            git_mode,
            git_mode_explicit: false,
            cli,
        },
        trusted_sources: Vec::new(),
    })
}

fn prepare_mounts(
    project: &ProjectDir,
    session: &ProjectSession,
    guest_identity: Option<&crate::user::GuestIdentity>,
    home_links: &[GuestHomeLink],
    user: Option<&UserMounts>,
    git_mode: GitMountMode,
    cli: &[String],
) -> Result<PreparedMounts> {
    LaunchMounts::prepare(mount_inputs(
        project,
        session,
        guest_identity,
        home_links,
        user,
        git_mode,
        cli,
    )?)
}

fn finalize_mounts(
    mounts: PreparedMounts,
    session: &ProjectSession,
    links: &[GuestHomeLink],
    root_mode: bool,
) -> Result<FinalizedMounts> {
    session.ensure_dirs(links)?;
    if !root_mode {
        session.provision_guest_home(links)?;
    }
    mounts.finalize_for_session()
}

const NOTICE_RO: &str =
    "==> Git metadata: linked worktree, read-only (--git-mount=rw|off to change)";

/// The shared refusal every strict-ancestor selection test expects.
fn shadowed_message(worktree: &Path, common: &Path) -> String {
    format!(
        "linked worktree metadata for {} cannot be mounted at its host paths: the automatic Git \
         metadata mount (common directory) at {} would shadow --mount, which does not hand the \
         guest that same directory. Pass --git-mount=off to launch without automatic Git metadata \
         mounts.",
        quoted(worktree),
        quoted(common)
    )
}

fn assert_no_preparation_frames(frames: &[String]) {
    for frame in frames {
        assert!(!frame.contains("preparing --mount"), "{frames:?}");
        assert!(!frame.contains("preparing mounts (including"), "{frames:?}");
        assert!(!frame.contains("is unusable"), "{frames:?}");
    }
}

#[test]
fn prepare_binds_linked_worktree_metadata_and_orders_notices() {
    let fixture = Fixture::new();
    let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
    assert!(linked.main.is_dir(), "{}", plain(&linked.main));
    let (project, session) = fixture.project(&linked.worktree);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = crate::guest_home::links(&[]);

    // (a) automatic only
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &[],
    )
    .expect("linked worktree prepares");
    assert!(mounts.repo_scan_roots().is_empty());
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    assert_eq!(
        finalized.notices(),
        [
            NOTICE_RO.to_string(),
            "==> Mounts: 2".to_string(),
            format!("==> Mounting {} (read-only)", plain(&linked.common)),
            format!(
                "==> Mounting {} (read-only)",
                plain(&linked.worktree.join(".git"))
            ),
        ]
    );
    let parts = finalized.into_builder_parts();
    assert_eq!(parts.core_binds.len(), 3);
    let automatic_binds = &parts.extra_binds;
    assert_eq!(automatic_binds.len(), 2, "{automatic_binds:?}");
    let bind = &automatic_binds[0];
    assert_eq!(&bind.guest, &linked.common);
    assert_eq!(&bind.host, &linked.common);
    assert_eq!(bind.access, ExtraBindAccess::ReadOnly);
    let pointer = &automatic_binds[1];
    assert_eq!(&pointer.guest, &linked.worktree.join(".git"));
    assert_eq!(&pointer.host, &linked.worktree.join(".git"));
    assert_eq!(pointer.access, ExtraBindAccess::ReadOnly);

    // (b) explicit-origin scan control: same path, explicit `:ro` spelling
    let cli = vec![format!(
        "{}:{}:ro",
        plain(&linked.common),
        plain(&linked.common)
    )];
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .expect("explicit equivalent prepares");
    assert_eq!(mounts.repo_scan_roots().len(), 1);
    assert_eq!(
        mounts.repo_scan_roots()[0].host,
        linked.common.canonicalize().unwrap()
    );
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    assert_eq!(
        finalized.notices(),
        [
            NOTICE_RO.to_string(),
            "==> Mounts: 2 (--mount)".to_string(),
            format!("==> Mounting {} (read-only)", plain(&linked.common)),
            format!(
                "==> Mounting {} (read-only)",
                plain(&linked.worktree.join(".git"))
            ),
        ]
    );
    let parts = finalized.into_builder_parts();
    let explicit_binds = &parts.extra_binds;
    assert_eq!(explicit_binds.len(), 2, "{explicit_binds:?}");
    let bind = &explicit_binds[0];
    assert_eq!(&bind.guest, &linked.common);
    assert_eq!(&bind.host, &linked.common);
    assert_eq!(bind.access, ExtraBindAccess::ReadOnly);
    let pointer = &explicit_binds[1];
    assert_eq!(&pointer.guest, &linked.worktree.join(".git"));
    assert_eq!(pointer.access, ExtraBindAccess::ReadOnly);

    // (c) mixed declarations: argv order then automatic metadata, with distinct
    // guests and modes.
    let rw_src = fixture.path().join("rw-src");
    let ro_src = fixture.path().join("ro-src");
    fs::create_dir_all(&rw_src).unwrap();
    fs::create_dir_all(&ro_src).unwrap();
    let rw_canon = rw_src.canonicalize().unwrap();
    let ro_canon = ro_src.canonicalize().unwrap();
    let cli = vec![
        format!("{}:/guest-rw", plain(&rw_src)),
        format!("{}:/guest-ro:ro", plain(&ro_src)),
    ];
    let mixed = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .expect("mixed linked worktree plan prepares");
    let expected_lines = vec![
        NOTICE_RO.to_string(),
        "==> Mounts: 4 (--mount)".to_string(),
        format!(
            "==>   view all 4 mounts: agent-vm msb inspect {}",
            session.sandbox_name
        ),
    ];
    assert_eq!(
        mixed
            .repo_scan_roots()
            .iter()
            .map(|root| root.host.clone())
            .collect::<Vec<_>>(),
        vec![rw_canon.clone(), ro_canon.clone()]
    );
    let finalized = finalize_mounts(mixed, &session, &links, false).expect("finalize");
    assert_eq!(finalized.notices(), expected_lines.as_slice());
    let parts = finalized.into_builder_parts();
    let binds = &parts.extra_binds;
    assert_eq!(binds.len(), 4, "{binds:?}");
    let pointer_path = linked.worktree.join(".git");
    let expected_binds = [
        ("/guest-rw", rw_canon.clone(), ExtraBindAccess::Writable),
        ("/guest-ro", ro_canon.clone(), ExtraBindAccess::ReadOnly),
        (
            linked.common.to_str().unwrap(),
            linked.common.clone(),
            ExtraBindAccess::ReadOnly,
        ),
        (
            pointer_path.to_str().unwrap(),
            pointer_path.clone(),
            ExtraBindAccess::ReadOnly,
        ),
    ];
    for (bind, (guest, host, access)) in binds.iter().zip(expected_binds.iter()) {
        assert_eq!(&bind.guest, &PathBuf::from(guest));
        assert_eq!(&bind.host, host);
        assert_eq!(&bind.access, access);
    }

    // (d) a CLI `:fork` adds its lifecycle notice after the mount section's
    // header and listed binds.
    let fork_src = fixture.path().join("fork-src");
    fs::create_dir_all(&fork_src).unwrap();
    fs::write(fork_src.join("seed"), "fork-seed\n").unwrap();
    let cli = vec![format!("{}:/guest-fork:fork", plain(&fork_src))];
    let fork_mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .expect("linked worktree with CLI fork prepares");
    let fork_entries: Vec<PathBuf> = fs::read_dir(session.mount_store_dir().join("forks"))
        .expect("forks directory")
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(fork_entries.len(), 1, "{fork_entries:?}");
    let fork_entry = &fork_entries[0];
    let finalized = finalize_mounts(fork_mounts, &session, &links, false).expect("finalize");
    assert_eq!(
        finalized.notices(),
        [
            NOTICE_RO.to_string(),
            "==> Mounts: 3 (--mount)".to_string(),
            format!("==> Mounting {} (read-only)", plain(&linked.common)),
            format!(
                "==> Mounting {} (read-only)",
                plain(&linked.worktree.join(".git"))
            ),
            format!(
                "==> Initialized fork {} -> {}; delete {} to reset",
                plain(&fork_src),
                plain(&fork_entry.join("data")),
                plain(fork_entry)
            ),
        ]
    );
}

#[test]
fn prepare_selection_precedes_git_discovery() {
    let fixture = Fixture::new();
    let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
    let other = fixture.path().join("other");
    fs::create_dir_all(&other).unwrap();
    let (project, session) = fixture.project(&linked.worktree);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = crate::guest_home::links(&[]);
    // Strict guest ancestor of `<common>` (`<root>/home/repos/main`). An equal
    // guest path is not an enclosure in `enclosing_declaration`
    // (git_metadata.rs:466-480): it would instead reach `mount::prepare`'s claim
    // conflict, so a strict ancestor is what makes selection-before-discovery
    // observable.
    let ancestor = linked.common.parent().unwrap().to_path_buf();
    let cli = vec![format!("{}:{}", plain(&other), plain(&ancestor))];
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("strict ancestor shadows automatic metadata");
    let frames = chain(&error);
    assert_eq!(
        frames,
        vec![shadowed_message(&linked.worktree, &linked.common)]
    );
    assert_eq!(frames.len(), 1);
    for forbidden in [
        "preparing --mount",
        "preparing mounts (including",
        "is unusable",
    ] {
        assert!(!frames[0].contains(forbidden), "{forbidden}: {frames:?}");
    }
    assert_no_preparation_frames(&frames);
}

#[test]
fn prepare_discovery_refusal_publishes_nothing_and_yields_to_argv_or_set_errors() {
    let fixture = Fixture::new();
    let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
    let other = fixture.path().join("other");
    let forksrc = fixture.path().join("forksrc");
    fs::create_dir_all(&other).unwrap();
    fs::create_dir_all(&forksrc).unwrap();
    fs::write(forksrc.join("seed"), "seed\n").unwrap();
    let (project, session) = fixture.project(&linked.worktree);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = crate::guest_home::links(&[]);
    let ancestor = linked.common.parent().unwrap().to_path_buf();
    let fork = format!("{}:/forks:fork", plain(&forksrc));
    let shadow = format!("{}:{}", plain(&other), plain(&ancestor));

    // (a) valid fork selected before discovery refuses; nothing is published.
    let cli = vec![fork.clone(), shadow.clone()];
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("discovery refusal");
    let frames = chain(&error);
    assert_eq!(
        frames,
        vec![shadowed_message(&linked.worktree, &linked.common)]
    );
    assert_no_session_state(&session);

    // (b) malformed argv wins over discovery and publishes nothing.
    let mut cli = vec![fork.clone(), shadow.clone()];
    cli.push("relative/host:/guest".to_string());
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("malformed argv");
    let frames = chain(&error);
    assert_eq!(frames.first().map(String::as_str), Some("parsing --mount"));
    let parse_frame = frames.get(1).expect("parse error frame");
    assert!(parse_frame.contains("--mount host path"), "{frames:?}");
    assert!(parse_frame.contains("must be absolute"), "{frames:?}");
    for frame in &frames {
        assert!(!frame.contains("linked worktree metadata"), "{frames:?}");
        assert!(!frame.contains("would shadow"), "{frames:?}");
    }
    assert_no_session_state(&session);

    // (c) unresolved explicit set wins over discovery and publishes nothing.
    let cli = vec![fork, shadow, "set:absent".to_string()];
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("unresolved set");
    let frames = chain(&error);
    assert_eq!(frames.len(), 2, "{frames:?}");
    assert_eq!(frames[0], "parsing --mount");
    assert!(
        frames[1].contains("no file this project reads declares mount set"),
        "{frames:?}"
    );
    assert!(frames[1].contains("absent"), "{frames:?}");
    assert_no_session_state(&session);
}

#[test]
fn prepare_filters_project_dir_from_git_core_sources() {
    let fixture = Fixture::new();
    let bare = fixture.path().join("home/repos/bare");
    let inner = fixture.bare_with_inner_worktree(&bare);
    let alias = fixture.path().join("home/repos/alias");
    symlink(bare.canonicalize().unwrap(), &alias).unwrap();
    let id = registration_of(&bare, &inner);
    let id = id.file_name().unwrap().to_os_string();
    let mut spelled = alias.join("worktrees");
    spelled.push(&id);
    fs::write(inner.join(".git"), format!("gitdir: {}\n", plain(&spelled))).unwrap();
    let (project, session) = fixture.project(&inner);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = crate::guest_home::links(&[]);
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &[],
    )
    .err()
    .expect("inner checkout containment refusal");
    let frames = chain(&error);
    assert_eq!(frames.len(), 1, "{frames:?}");
    let message = &frames[0];
    assert!(
        message.contains("cannot be mounted at its host paths"),
        "{message}"
    );
    assert!(message.contains("contains the checkout"), "{message}");
    assert!(
        message.contains(&plain(&inner.canonicalize().unwrap())),
        "{message}"
    );
    assert!(message.contains("--git-mount=off"), "{message}");
    assert!(
        !message.contains("contains one of agent-vm's own mounts"),
        "{message}"
    );
    assert!(!message.contains("git worktree repair"), "{message}");
    assert_no_preparation_frames(&frames);
}

#[test]
fn prepare_persist_collision_context_and_git_annotation() {
    let fixture = Fixture::new();
    let valid_dir = fixture.path().join("valid-dir");
    let other_dir = fixture.path().join("other-dir");
    fs::create_dir_all(&valid_dir).unwrap();
    fs::create_dir_all(&other_dir).unwrap();
    let forksrc = fixture.root_path.join("forksrc");
    fs::create_dir_all(&forksrc).unwrap();
    fs::write(forksrc.join("seed"), "seed\n").unwrap();

    let linked = fixture.linked_worktree_with_main(
        &fixture.path().join("home/code"),
        &fixture.path().join("repos/main"),
    );
    let (project, session) = fixture.project(&linked.worktree);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = crate::guest_home::links(&[crate::config::PersistPath::for_test("code")]);
    let annotation = "preparing mounts (including automatic Git metadata mounts for this linked \
                       worktree; --git-mount=off launches without them, and every other check \
                       still applies)";

    // (a) config-context positive control with automatic requests present.
    let (config_file, user) =
        fixture.user_mounts_from(&format!("mounts = [\"{}:/g:ro\"]\n", plain(&valid_dir)));
    let cli = vec![format!("{}:/g", plain(&other_dir))];
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        Some(&user),
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("claim conflict");
    let expected_config_context = format!(
        "preparing mounts (including mounts from {}; --no-config-mounts skips them)",
        quoted(&config_file)
    );
    let expected_conflict = format!(
        "guest path /g is claimed by different declarations (mounts[0] in {} and --mount); \
         identical declarations are merged and different ones are refused",
        quoted(&config_file)
    );
    assert_eq!(
        chain(&error),
        vec![
            annotation.to_string(),
            expected_config_context,
            expected_conflict
        ]
    );
    assert_no_session_state(&session);

    // (b) argv-only context, with and without automatic requests.
    let cli = vec![
        format!("{}:/g:ro", plain(&valid_dir)),
        format!("{}:/g", plain(&other_dir)),
    ];
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("argv claim conflict");
    assert_eq!(
        chain(&error),
        vec![
            annotation.to_string(),
            "preparing --mount".to_string(),
            "--mount guest path /g is claimed by different declarations".to_string(),
        ]
    );
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::Off,
        &cli,
    )
    .err()
    .expect("argv claim conflict without automatic mounts");
    assert_eq!(
        chain(&error),
        vec![
            "preparing --mount".to_string(),
            "--mount guest path /g is claimed by different declarations".to_string(),
        ]
    );
    assert_no_session_state(&session);

    // (c) PersistCollision with automatic requests and a valid fork.
    let (_, user) =
        fixture.user_mounts_from(&format!("mounts = [\"{}:/valid:ro\"]\n", plain(&valid_dir)));
    let cli = vec![format!("{}:/forks:fork", plain(&forksrc))];
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        Some(&user),
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("persist collision");
    let expected_persist = format!(
        "config: persist path code would collide with the guest mount point {}; rename the \
         persist path or move the mount",
        crate::one_line::path(&fixture.path().join("home/code"))
    );
    assert_eq!(
        chain(&error),
        vec![annotation.to_string(), expected_persist.clone()]
    );
    for frame in chain(&error) {
        assert!(!frame.contains("preparing --mount"), "{frame}");
        assert!(
            !frame.contains("preparing mounts (including mounts from"),
            "{frame}"
        );
    }
    assert_no_session_state(&session);

    // (d) PersistCollision without automatic requests: no annotation.
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        Some(&user),
        GitMountMode::Off,
        &cli,
    )
    .err()
    .expect("persist collision without automatic mounts");
    assert_eq!(chain(&error), vec![expected_persist]);
    assert_no_session_state(&session);
}

#[test]
fn prepare_refuses_metadata_repointed_after_discovery() {
    // Valid baseline on its own fresh fixture: provisioning it cannot disturb
    // the race fixture's absence oracle, and the read-only metadata bind is all
    // it prepares. The fixture is dropped before the race fixture is created
    // because each holds the process-wide environment guard.
    {
        let baseline_fixture = Fixture::new();
        let baseline_linked =
            baseline_fixture.linked_worktree_at(&baseline_fixture.path().join("wt"));
        let (baseline_project, baseline_session) =
            baseline_fixture.project(&baseline_linked.worktree);
        let baseline_identity = crate::user::resolve_guest_identity(false).unwrap();
        let baseline_links = crate::guest_home::links(&[]);
        let mounts = prepare_mounts(
            &baseline_project,
            &baseline_session,
            baseline_identity.as_ref(),
            &baseline_links,
            None,
            GitMountMode::ReadOnly,
            &[],
        )
        .expect("valid baseline");
        assert_absent(&baseline_session.mount_store_dir());
        let finalized =
            finalize_mounts(mounts, &baseline_session, &baseline_links, false).expect("finalize");
        assert_eq!(
            finalized.notices(),
            [
                NOTICE_RO.to_string(),
                "==> Mounts: 2".to_string(),
                format!(
                    "==> Mounting {} (read-only)",
                    plain(&baseline_linked.common)
                ),
                format!(
                    "==> Mounting {} (read-only)",
                    plain(&baseline_linked.worktree.join(".git"))
                ),
            ]
        );
        let parts = finalized.into_builder_parts();
        let baseline_binds = &parts.extra_binds;
        assert_eq!(baseline_binds.len(), 2, "{baseline_binds:?}");
        let bind = &baseline_binds[0];
        assert_eq!(&bind.guest, &baseline_linked.common);
        assert_eq!(&bind.host, &baseline_linked.common);
        assert_eq!(bind.access, ExtraBindAccess::ReadOnly);
    }

    let fixture = Fixture::new();
    let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
    let forksrc = fixture.path().join("forksrc");
    fs::create_dir_all(&forksrc).unwrap();
    fs::write(forksrc.join("seed"), "race-seed\n").unwrap();
    let (project, session) = fixture.project(&linked.worktree);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = crate::guest_home::links(&[]);
    let cli = vec![format!("{}:/forks:fork", plain(&forksrc))];

    // Race: repoint the common directory after discovery but before prepare.
    // The valid fork in `cli` is published by this attempt before the race
    // refusal, and must survive it.
    let second = fixture.path().join("second");
    fs::create_dir_all(&second).unwrap();
    let common = linked.common.clone();
    let moved = fixture.path().join("moved-common");
    let second_for_hook = second.clone();
    let common_for_hook = common.clone();
    let inputs = mount_inputs(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .unwrap();
    let error = LaunchMounts::prepare_with(inputs, move || {
        fs::rename(&common_for_hook, &moved).unwrap();
        symlink(&second_for_hook, &common_for_hook).unwrap();
    })
    .err()
    .expect("repointed metadata refused");
    let expected = format!(
        "linked worktree metadata for {} changed while preparing the launch: the prepared bind at \
         {} names {} instead of {}. Pass --git-mount=off to launch without automatic Git \
         metadata mounts.",
        quoted(&linked.worktree),
        quoted(&common),
        quoted(&second),
        quoted(&common)
    );
    assert_eq!(chain(&error), vec![expected]);
    assert_absent(&session.state_dir);
    assert_absent(&session.sessions_dir());
    assert_absent(&session.guest_home_dir());
    // The READY fork published by this attempt survives the post-prepare
    // refusal: no fork rollback. The store was absent before the call, so this
    // entry proves the race attempt initialized it.
    let forks = session.mount_store_dir().join("forks");
    let entries: Vec<PathBuf> = fs::read_dir(&forks)
        .expect("forks directory")
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry = &entries[0];
    assert_eq!(
        fs::read_to_string(entry.join("data/seed")).expect("copied seed"),
        "race-seed\n"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(entry.join("manifest.json")).expect("fork manifest"))
            .expect("fork manifest JSON");
    assert_eq!(manifest["id"], entry.file_name().unwrap().to_str().unwrap());
    assert_eq!(manifest["source"], plain(&forksrc));
    assert_eq!(manifest["guest"], "/forks");
    assert_eq!(manifest["kind"], "directory");
}

#[test]
fn prepare_stops_before_ensure_dirs_and_provision() {
    let fixture = Fixture::new();
    let project_path = fixture.path().join("proj");
    fs::create_dir_all(&project_path).unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = crate::guest_home::links(&[]);
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &[],
    )
    .expect("ordinary project prepares");
    assert_eq!(
        mounts.project_guest_path(),
        project_path.canonicalize().unwrap().to_str().unwrap()
    );
    assert!(mounts.remap_reason().is_none());
    assert_no_session_state(&session);
}

#[test]
fn prepare_pi_home_host_root_uses_writable_fork_or_bind_only() {
    let fixture = Fixture::new();
    let project_path = fixture.path().join("proj");
    fs::create_dir_all(&project_path).unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = crate::guest_home::links(&[]);
    let pi_src = fixture.path().join("pi-src");
    fs::create_dir_all(&pi_src).unwrap();
    fs::write(pi_src.join("seed"), "seed\n").unwrap();
    let pi_home_guest = fixture.home.join(".pi");

    // :fork at the Pi home guest path -> the fork data directory.
    let cli = vec![format!("{}:{}:fork", plain(&pi_src), plain(&pi_home_guest))];
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .expect("pi fork");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize pi fork");
    let root = finalized
        .pi_home_host_root()
        .expect("fork is the guest Pi home");
    assert!(root.ends_with("data"), "{}", plain(root));
    assert!(
        root.starts_with(session.mount_store_dir().join("forks")),
        "{}",
        plain(root)
    );
    assert!(root.join("seed").is_file());

    // :fork at an unrelated guest path -> None.
    let cli = vec![format!("{}:/guest-other:fork", plain(&pi_src))];
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .expect("unrelated fork");
    let finalized =
        finalize_mounts(mounts, &session, &links, false).expect("finalize unrelated fork");
    assert!(finalized.pi_home_host_root().is_none());

    // writable bind at the Pi home guest path -> canonical source.
    let cli = vec![format!("{}:{}", plain(&pi_src), plain(&pi_home_guest))];
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .expect("writable pi bind");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize pi bind");
    assert_eq!(
        finalized.pi_home_host_root(),
        Some(pi_src.canonicalize().unwrap().as_path())
    );

    // read-only bind at the Pi home guest path -> None.
    let cli = vec![format!("{}:{}:ro", plain(&pi_src), plain(&pi_home_guest))];
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .expect("read-only pi bind");
    let finalized =
        finalize_mounts(mounts, &session, &links, false).expect("finalize read-only pi bind");
    assert!(finalized.pi_home_host_root().is_none());
}

#[test]
fn mkdir_chain_yields_path_prefixes() {
    let chain = mkdir_chain(Path::new("/home/user/proj"));
    assert_eq!(chain, vec!["/home", "/home/user", "/home/user/proj"]);
}

#[test]
fn mkdir_chain_root_is_empty() {
    let chain = mkdir_chain(Path::new("/"));
    assert_eq!(chain, Vec::<String>::new());
}

#[test]
fn mkdir_chain_single_segment() {
    let chain = mkdir_chain(Path::new("/workspace"));
    assert_eq!(chain, vec!["/workspace"]);
}

#[test]
fn guest_path_is_mountable_allows_non_ascii_and_space_not_control() {
    // Mount points travel via the byte-transparent boot-params side
    // channel, so non-ASCII and spaces are mountable.
    assert!(crate::guest_paths::guest_path_is_mountable(
        "/home/boger/проект-тест"
    ));
    assert!(crate::guest_paths::guest_path_is_mountable(
        "/home/boger/😀proj"
    ));
    assert!(crate::guest_paths::guest_path_is_mountable(
        "/home/My Project"
    ));
    assert!(crate::guest_paths::guest_path_is_mountable(
        "/home/boger/work"
    ));
    // Control characters (TAB/newline/DEL) break the KEY\tVALUE\n
    // framing and are rejected.
    assert!(!crate::guest_paths::guest_path_is_mountable("/home/x\ty"));
    assert!(!crate::guest_paths::guest_path_is_mountable("/home/x\ny"));
    assert!(!crate::guest_paths::guest_path_is_mountable(
        "/home/x\u{7f}y"
    ));
}

#[test]
fn resolve_project_guest_path_mirrors_real_path_and_only_remaps_unmountable() {
    // Plain ASCII path is mirrored 1:1 with no remap notice.
    let (guest, reason) =
        LaunchMounts::resolve_project_guest_path(Path::new("/home/boger/proj"), "/home/boger/proj");
    assert_eq!(guest, "/home/boger/proj");
    assert!(reason.is_none());

    // Cyrillic, emoji, and space are now mirrored at their REAL path —
    // the mount spec rides the side channel and the cwd the exec
    // channel, so there's no /workspace fallback and no remap notice.
    for p in ["/home/boger/проект", "/home/boger/😀p", "/home/My Project"] {
        let (guest, reason) = LaunchMounts::resolve_project_guest_path(Path::new(p), p);
        assert_eq!(guest, p, "{p:?} should be mirrored at its real path");
        assert!(reason.is_none(), "{p:?} should not report a remap reason");
    }

    // A path under a guest tmpfs mount still remaps (would be wiped at
    // boot), regardless of being otherwise ASCII-clean.
    let (guest, reason) =
        LaunchMounts::resolve_project_guest_path(Path::new("/tmp/proj"), "/tmp/proj");
    assert_eq!(guest, "/workspace");
    assert!(reason.is_some_and(|r| r.contains("tmpfs")));

    // A control character in the path can't be framed for the side
    // channel → defensive /workspace fallback.
    let (guest, reason) =
        LaunchMounts::resolve_project_guest_path(Path::new("/home/a\tb"), "/home/a\tb");
    assert_eq!(guest, "/workspace");
    assert!(reason.is_some_and(|r| r.contains("control characters")));
}

#[test]
fn guest_path_safe_for_normal_paths() {
    assert!(crate::guest_paths::guest_path_is_safe(Path::new(
        "/home/u/proj"
    )));
    assert!(crate::guest_paths::guest_path_is_safe(Path::new(
        "/workspace"
    )));
    assert!(crate::guest_paths::guest_path_is_safe(Path::new(
        "/opt/foo"
    )));
}

#[test]
fn guest_path_unsafe_under_tmpfs_prefixes() {
    // The guest tmpfs-mounts these at boot, wiping any bake-time
    // mount point — so we can't mirror them.
    assert!(!crate::guest_paths::guest_path_is_safe(Path::new("/tmp")));
    assert!(!crate::guest_paths::guest_path_is_safe(Path::new(
        "/tmp/anything"
    )));
    assert!(!crate::guest_paths::guest_path_is_safe(Path::new("/run")));
    assert!(!crate::guest_paths::guest_path_is_safe(Path::new(
        "/run/user/1000"
    )));
    assert!(!crate::guest_paths::guest_path_is_safe(Path::new(
        "/dev/shm"
    )));
    assert!(!crate::guest_paths::guest_path_is_safe(Path::new(
        "/var/run/foo"
    )));
}

#[test]
fn guest_path_safe_for_lookalikes_outside_tmpfs() {
    // /tmpfoo is NOT under /tmp/ — must remain safe.
    assert!(crate::guest_paths::guest_path_is_safe(Path::new("/tmpfoo")));
    assert!(crate::guest_paths::guest_path_is_safe(Path::new(
        "/run-extra"
    )));
}

// ---------------------------------------------------------------------------
// Direct `LaunchMounts` finalization, rootfs lowering, and Collision/topology
// controls migrated from the subprocess suites (#869).
// ---------------------------------------------------------------------------

const AUTOMATIC_GIT_ANNOTATION: &str = "preparing mounts (including automatic Git metadata \
mounts for this linked worktree; --git-mount=off launches without them, and every other check \
still applies)";
const NOTICE_RW: &str = "==> Git metadata: linked worktree, writable: the guest can change \
refs, objects, hooks and config shared by every worktree of this repository";
const NOTICE_IN_PROJECT: &str = "==> Git metadata: linked worktree, inside the project bind \
(writable); no automatic mount was added";
const NOTICE_ENCLOSING: &str = "==> Git metadata: linked worktree, reachable through ";

fn compiled_links() -> Vec<GuestHomeLink> {
    crate::guest_home::links(&[])
}

fn compiled_link_patches() -> Vec<RootfsPatch> {
    compiled_links()
        .into_iter()
        .map(|link| RootfsPatch::Symlink {
            target: link.guest_target(),
            link: format!("/root/{}", link.home_relative.to_str().unwrap()),
            replace: true,
        })
        .collect()
}

fn extra_access(parts: &BuilderParts) -> Vec<(PathBuf, PathBuf, ExtraBindAccess)> {
    parts
        .extra_binds
        .iter()
        .map(|bind| (bind.guest.clone(), bind.host.clone(), bind.access))
        .collect()
}

#[test]
fn finalize_canonicalizes_all_core_binds_in_order_with_aliases() {
    let mut fixture = Fixture::new();
    let real_state = fixture.path().join("real-state");
    fs::create_dir_all(&real_state).unwrap();
    let state_alias = fixture.path().join("state-alias");
    symlink(&real_state, &state_alias).unwrap();
    fixture.set_state_root(&state_alias);

    let project_path = fixture.path().join("proj");
    fs::create_dir_all(&project_path).unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = compiled_links();
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::Off,
        &[],
    )
    .expect("prepare");

    session.ensure_dirs(&links).unwrap();
    session.provision_guest_home(&links).unwrap();
    let guest_home = session.guest_home_dir();
    let home_real = guest_home.with_file_name("home-real");
    fs::rename(&guest_home, &home_real).unwrap();
    symlink("home-real", &guest_home).unwrap();
    let captured_project = project.path().to_path_buf();
    let moved_project = fixture.path().join("moved-proj");
    fs::rename(&captured_project, &moved_project).unwrap();
    symlink(&moved_project, &captured_project).unwrap();

    let expected_home_host = home_real.canonicalize().unwrap();
    let expected_project_host = moved_project.canonicalize().unwrap();
    let expected_state_host = session.state_dir.canonicalize().unwrap();
    let project_guest = mounts.project_guest_path().to_owned();
    let finalized = mounts.finalize_for_session().expect("finalize");
    let parts = finalized.into_builder_parts();
    assert_eq!(
        parts.core_binds,
        vec![
            CoreBind {
                guest: identity.as_ref().unwrap().host_home().to_string(),
                host: expected_home_host,
            },
            CoreBind {
                guest: project_guest.clone(),
                host: expected_project_host.clone(),
            },
            CoreBind {
                guest: "/agent-vm-state".to_string(),
                host: expected_state_host.clone(),
            },
        ]
    );

    // Root mode has no HOME core bind; project precedes state.
    let root_mounts = prepare_mounts(
        &project,
        &session,
        None,
        &links,
        None,
        GitMountMode::Off,
        &[],
    )
    .expect("root prepare");
    let root_guest = root_mounts.project_guest_path().to_owned();
    let root_parts = root_mounts
        .finalize_for_session()
        .expect("root finalize")
        .into_builder_parts();
    assert_eq!(
        root_parts.core_binds,
        vec![
            CoreBind {
                guest: root_guest,
                host: expected_project_host,
            },
            CoreBind {
                guest: "/agent-vm-state".to_string(),
                host: expected_state_host,
            },
        ]
    );
}

#[test]
fn finalize_canonicalization_reports_first_missing_core_source() {
    // Non-root: HOME precedes project and state.
    {
        let fixture = Fixture::new();
        let project_path = fixture.path().join("proj");
        fs::create_dir_all(&project_path).unwrap();
        let (project, session) = fixture.project(&project_path);
        let identity = crate::user::resolve_guest_identity(false).unwrap();
        let links = compiled_links();
        let mounts = prepare_mounts(
            &project,
            &session,
            identity.as_ref(),
            &links,
            None,
            GitMountMode::Off,
            &[],
        )
        .expect("prepare");
        session.ensure_dirs(&links).unwrap();
        session.provision_guest_home(&links).unwrap();
        let home_source = session.guest_home_dir();
        fs::remove_dir_all(&home_source).unwrap();
        fs::remove_dir_all(project.path()).unwrap();
        let error = mounts
            .finalize_for_session()
            .err()
            .expect("missing HOME canonicalization fails");
        let frames = chain(&error);
        assert_eq!(
            frames[0],
            format!(
                "canonicalizing core bind source {} for {}",
                plain(&home_source),
                plain(Path::new(identity.as_ref().unwrap().host_home()))
            )
        );
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    // Root mode: project precedes state, deterministically with two missing
    // sources.
    {
        let fixture = Fixture::new();
        let project_path = fixture.path().join("proj");
        fs::create_dir_all(&project_path).unwrap();
        let (project, session) = fixture.project(&project_path);
        let links = compiled_links();
        let mounts = prepare_mounts(
            &project,
            &session,
            None,
            &links,
            None,
            GitMountMode::Off,
            &[],
        )
        .expect("root prepare");
        let project_guest = mounts.project_guest_path().to_owned();
        let project_source = project.path().to_path_buf();
        fs::remove_dir_all(&project_source).unwrap();
        let _ = fs::remove_dir_all(&session.state_dir);
        let error = mounts
            .finalize_for_session()
            .err()
            .expect("missing project canonicalization fails");
        let frames = chain(&error);
        assert_eq!(
            frames[0],
            format!(
                "canonicalizing core bind source {} for {}",
                plain(&project_source),
                project_guest
            )
        );
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }
}

#[test]
fn finalize_canonicalization_error_context_escapes_control_chars() {
    let fixture = Fixture::new();
    let project_path = fixture.path().join("bad\nname");
    fs::create_dir_all(&project_path).unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = compiled_links();
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::Off,
        &[],
    )
    .expect("prepare");
    session.ensure_dirs(&links).unwrap();
    session.provision_guest_home(&links).unwrap();
    let project_source = project.path().to_path_buf();
    fs::remove_dir_all(&project_source).unwrap();
    let error = mounts
        .finalize_for_session()
        .err()
        .expect("missing project canonicalization fails");
    let frames = chain(&error);
    assert_eq!(
        frames[0],
        format!(
            "canonicalizing core bind source {} for /workspace",
            plain(&project_source)
        )
    );
    assert!(frames[0].contains("\\x0a"), "{}", frames[0]);
    assert!(!frames[0].contains('\n'), "{}", frames[0]);
    assert!(!frames[0].contains("\"/"), "{}", frames[0]);
    assert_eq!(
        error
            .root_cause()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .kind(),
        std::io::ErrorKind::NotFound
    );
}

#[test]
fn finalize_mount_notice_escapes_control_characters() {
    let fixture = Fixture::new();
    let dir = fixture.home.join("ok\nFORGED-MOUNT");
    fs::create_dir_all(&dir).unwrap();
    let (_, user) = fixture.user_mounts_from("mounts = [\"~/ok\\nFORGED-MOUNT:/g/x:rw\"]\n");
    let project_path = fixture.path().join("proj");
    fs::create_dir_all(&project_path).unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = compiled_links();
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        Some(&user),
        GitMountMode::Off,
        &[],
    )
    .expect("prepare");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    let notices = finalized.notices();
    let expected = format!(
        "==> Mounting {}/ok\\x0aFORGED-MOUNT -> /g/x",
        plain(&fixture.home)
    );
    assert!(
        notices.iter().any(|line| line == &expected),
        "missing escaped notice {expected:?}: {notices:?}"
    );
    assert!(
        !notices.join("\n").contains("\nFORGED-MOUNT")
            && !notices.iter().any(|line| line == "FORGED-MOUNT -> /g/x"),
        "{notices:?}"
    );
}

#[test]
fn finalize_mount_notice_prints_non_ascii_host_and_guest() {
    let fixture = Fixture::new();
    let dir = fixture.home.join("проект-тест");
    fs::create_dir_all(&dir).unwrap();
    let (_, user) = fixture.user_mounts_from("mounts = [\"~/проект-тест:/g/п:rw\"]\n");
    let project_path = fixture.path().join("proj");
    fs::create_dir_all(&project_path).unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = compiled_links();
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        Some(&user),
        GitMountMode::Off,
        &[],
    )
    .expect("prepare");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    let expected = format!("==> Mounting {}/проект-тест -> /g/п", plain(&fixture.home));
    assert!(
        finalized.notices().iter().any(|line| line == &expected),
        "missing raw non-ASCII notice {expected:?}: {:?}",
        finalized.notices()
    );
}

#[test]
fn finalize_lowers_extra_mount_node_kinds_to_literal_mount_mkdirs() {
    let fixture = Fixture::new();
    let remapped = fixture.path().join("project\tremap");
    let extra_dir = fixture.path().join("extra-dir");
    let extra_file = fixture.path().join("leaf.txt");
    let fork_src = fixture.path().join("fork-src");
    fs::create_dir_all(&remapped).unwrap();
    fs::create_dir_all(&extra_dir).unwrap();
    fs::write(&extra_file, "leaf\n").unwrap();
    fs::create_dir_all(&fork_src).unwrap();
    fs::write(fork_src.join("seed"), "seed\n").unwrap();
    let (project, session) = fixture.project(&remapped);
    let links = compiled_links();
    let cli = vec![
        format!("{}:/gmnt-dir", plain(&extra_dir)),
        format!("{}:/gmnt-file/deep/leaf.txt:ro", plain(&extra_file)),
        format!("{}:/fork-dir:fork", plain(&fork_src)),
    ];
    let mounts = prepare_mounts(
        &project,
        &session,
        None,
        &links,
        None,
        GitMountMode::Off,
        &cli,
    )
    .expect("root prepare");
    let finalized = finalize_mounts(mounts, &session, &links, true).expect("finalize");
    let parts = finalized.into_builder_parts();
    let mut expected_session = vec![
        RootfsPatch::Mkdir("/workspace".to_string()),
        RootfsPatch::Mkdir("/root/.local".to_string()),
        RootfsPatch::Mkdir("/root/.local/share".to_string()),
        RootfsPatch::Mkdir("/root/.config".to_string()),
    ];
    expected_session.extend(compiled_link_patches());
    assert_eq!(
        parts.rootfs_patches,
        RootfsPatches {
            mount_mkdirs: vec![
                "/gmnt-dir".to_string(),
                "/gmnt-file".to_string(),
                "/gmnt-file/deep".to_string(),
                "/fork-dir".to_string(),
            ],
            session: expected_session,
        }
    );
}

#[test]
fn finalize_lowers_root_home_links_with_parents_and_symlinks_in_order() {
    let fixture = Fixture::new();
    let remapped = fixture.path().join("project\tremap");
    fs::create_dir_all(&remapped).unwrap();
    let (project, session) = fixture.project(&remapped);
    let links = crate::guest_home::links(&[crate::config::PersistPath::for_test(".cache/aider")]);
    let mounts = prepare_mounts(
        &project,
        &session,
        None,
        &links,
        None,
        GitMountMode::Off,
        &[],
    )
    .expect("root prepare");
    let finalized = finalize_mounts(mounts, &session, &links, true).expect("finalize");
    let parts = finalized.into_builder_parts();
    let mut expected_session = vec![
        RootfsPatch::Mkdir("/workspace".to_string()),
        RootfsPatch::Mkdir("/root/.local".to_string()),
        RootfsPatch::Mkdir("/root/.local/share".to_string()),
        RootfsPatch::Mkdir("/root/.config".to_string()),
        RootfsPatch::Mkdir("/root/.cache".to_string()),
    ];
    expected_session.extend(compiled_link_patches());
    expected_session.push(RootfsPatch::Symlink {
        target: "/agent-vm-state/persist/.cache/aider".to_string(),
        link: "/root/.cache/aider".to_string(),
        replace: true,
    });
    assert_eq!(
        parts.rootfs_patches,
        RootfsPatches {
            mount_mkdirs: Vec::new(),
            session: expected_session,
        }
    );
}

#[test]
fn finalize_lowers_non_root_identity_branch_at_gid_999_and_1000() {
    for gid in [999, 1000] {
        let fixture = Fixture::new();
        let remapped = fixture.path().join("project\tremap");
        fs::create_dir_all(&remapped).unwrap();
        let (project, session) = fixture.project(&remapped);
        let identity = crate::user::test_identity("guest", 1000, gid, "/home/guest");
        let links = compiled_links();
        let mounts = prepare_mounts(
            &project,
            &session,
            Some(&identity),
            &links,
            None,
            GitMountMode::Off,
            &[],
        )
        .expect("non-root prepare");
        let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
        let parts = finalized.into_builder_parts();
        let mut expected_session = vec![
            RootfsPatch::Mkdir("/workspace".to_string()),
            RootfsPatch::Append {
                path: "/etc/passwd".to_string(),
                content: format!("guest:x:1000:{gid}::/home/guest:/bin/bash\n"),
            },
        ];
        if gid >= 1000 {
            expected_session.push(RootfsPatch::Append {
                path: "/etc/group".to_string(),
                content: format!("agent:x:{gid}:\n"),
            });
        }
        assert_eq!(
            parts.rootfs_patches,
            RootfsPatches {
                mount_mkdirs: Vec::new(),
                session: expected_session,
            },
            "gid={gid}"
        );
    }
}

#[test]
fn finalize_into_builder_parts_orders_core_then_extra_and_preserves_access() {
    let fixture = Fixture::new();
    let remapped = fixture.path().join("project\tremap");
    let extra_dir = fixture.path().join("extra-dir");
    let extra_file = fixture.path().join("leaf.txt");
    let fork_src = fixture.path().join("fork-src");
    fs::create_dir_all(&remapped).unwrap();
    fs::create_dir_all(&extra_dir).unwrap();
    fs::write(&extra_file, "leaf\n").unwrap();
    fs::create_dir_all(&fork_src).unwrap();
    fs::write(fork_src.join("seed"), "seed\n").unwrap();
    let (project, session) = fixture.project(&remapped);
    let identity = crate::user::test_identity("guest", 1000, 999, "/home/guest");
    let links = compiled_links();
    let cli = vec![
        format!("{}:/xdir", plain(&extra_dir)),
        format!("{}:/xfile/leaf:ro", plain(&extra_file)),
        format!("{}:/xfork:fork", plain(&fork_src)),
    ];
    let mounts = prepare_mounts(
        &project,
        &session,
        Some(&identity),
        &links,
        None,
        GitMountMode::Off,
        &cli,
    )
    .expect("prepare");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    let parts = finalized.into_builder_parts();
    assert_eq!(parts.core_binds.len(), 3);
    assert_eq!(parts.extra_binds.len(), 3);
    assert_eq!(
        parts.core_binds,
        vec![
            CoreBind {
                guest: "/home/guest".to_string(),
                host: session.guest_home_dir().canonicalize().unwrap(),
            },
            CoreBind {
                guest: "/workspace".to_string(),
                host: remapped.canonicalize().unwrap(),
            },
            CoreBind {
                guest: "/agent-vm-state".to_string(),
                host: session.state_dir.canonicalize().unwrap(),
            },
        ]
    );
    let extras = extra_access(&parts);
    assert_eq!(extras.len(), 3, "{extras:?}");
    assert_eq!(
        extras[0],
        (
            PathBuf::from("/xdir"),
            extra_dir.canonicalize().unwrap(),
            ExtraBindAccess::Writable
        )
    );
    assert_eq!(
        extras[1],
        (
            PathBuf::from("/xfile/leaf"),
            extra_file.canonicalize().unwrap(),
            ExtraBindAccess::ReadOnly
        )
    );
    assert_eq!(extras[2].0, PathBuf::from("/xfork"));
    assert_eq!(extras[2].2, ExtraBindAccess::Writable);
    assert!(
        extras[2]
            .1
            .starts_with(session.mount_store_dir().join("forks")),
        "{:?}",
        extras[2]
    );
    assert!(extras[2].1.ends_with("data"), "{:?}", extras[2]);
    assert_eq!(
        parts.rootfs_patches,
        RootfsPatches {
            mount_mkdirs: vec![
                "/xdir".to_string(),
                "/xfile".to_string(),
                "/xfork".to_string(),
            ],
            session: vec![
                RootfsPatch::Mkdir("/workspace".to_string()),
                RootfsPatch::Append {
                    path: "/etc/passwd".to_string(),
                    content: "guest:x:1000:999::/home/guest:/bin/bash\n".to_string(),
                },
            ],
        }
    );
}

fn persist_collision(home_relative: &str, mount: &Path) -> String {
    format!(
        "config: persist path {home_relative} would collide with the guest mount point {}; \
         rename the persist path or move the mount",
        plain(mount)
    )
}

fn persist_links(home_relative: &str) -> Vec<GuestHomeLink> {
    crate::guest_home::links(&[crate::config::PersistPath::for_test(home_relative)])
}

#[test]
fn prepare_cli_fork_shadowing_persist_publishes_nothing() {
    let fixture = Fixture::new();
    let project_path = fixture.path().join("proj");
    let src = fixture.path().join("src");
    fs::create_dir_all(&project_path).unwrap();
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("seed"), "seed\n").unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = persist_links("code");
    let guest = fixture.home.join("code");
    let cli = vec![format!("{}:{}:fork", plain(&src), plain(&guest))];
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("persist collision");
    let frames = chain(&error);
    assert_eq!(frames, vec![persist_collision("code", &guest)]);
    for frame in &frames {
        assert!(!frame.contains("preparing --mount"), "{frames:?}");
        assert!(!frame.contains("Initialized fork"), "{frames:?}");
    }
    assert_no_session_state(&session);
}

#[test]
fn prepare_unrelated_fork_and_colliding_live_bind_publish_nothing() {
    let fixture = Fixture::new();
    let project_path = fixture.path().join("proj");
    let other = fixture.path().join("other");
    let live = fixture.path().join("live");
    fs::create_dir_all(&project_path).unwrap();
    fs::create_dir_all(&other).unwrap();
    fs::create_dir_all(&live).unwrap();
    fs::write(other.join("seed"), "seed\n").unwrap();
    fs::write(live.join("content"), "content\n").unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = persist_links("code");
    let guest = fixture.home.join("code");
    let cli = vec![
        format!("{}:/f:fork", plain(&other)),
        format!("{}:{}:ro", plain(&live), plain(&guest)),
    ];
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("persist collision");
    let frames = chain(&error);
    assert_eq!(frames, vec![persist_collision("code", &guest)]);
    assert!(!frames.iter().any(|f| f.contains("Initialized fork")));
    assert_no_session_state(&session);
}

#[test]
fn prepare_non_ascii_persist_collision_prints_raw_paths() {
    let fixture = Fixture::new();
    let project_path = fixture.path().join("proj");
    let src = fixture.path().join("src");
    fs::create_dir_all(&project_path).unwrap();
    fs::create_dir_all(&src).unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = persist_links("код");
    let guest = fixture.home.join("код");
    let cli = vec![format!("{}:{}:fork", plain(&src), plain(&guest))];
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("persist collision");
    let frames = chain(&error);
    assert_eq!(frames, vec![persist_collision("код", &guest)]);
    assert!(frames[0].contains("код"), "{frames:?}");
    assert!(!frames[0].contains("\\xd0"), "{frames:?}");
    assert_no_session_state(&session);
}

#[test]
fn prepare_config_fork_shadowing_persist_refuses_without_git_requests() {
    let fixture = Fixture::new();
    let project_path = fixture.path().join("proj");
    let src = fixture.path().join("src");
    fs::create_dir_all(&project_path).unwrap();
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("seed"), "seed\n").unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = persist_links("code");
    let guest = fixture.home.join("code");
    let (_, user) = fixture.user_mounts_from(&format!(
        "mounts = [\"{}:{}:fork\"]\n",
        plain(&src),
        plain(&guest)
    ));
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        Some(&user),
        GitMountMode::ReadOnly,
        &[],
    )
    .err()
    .expect("persist collision");
    let frames = chain(&error);
    assert_eq!(frames, vec![persist_collision("code", &guest)]);
    assert!(
        !frames
            .iter()
            .any(|f| f.contains("preparing") || f.contains("automatic Git metadata")),
        "{frames:?}"
    );
    assert_absent(&session.mount_store_dir());
    assert_no_session_state(&session);
}

#[test]
fn prepare_config_fork_with_non_overlapping_persist_publishes_ready_fork() {
    let fixture = Fixture::new();
    let project_path = fixture.path().join("proj");
    let src = fixture.path().join("src");
    fs::create_dir_all(&project_path).unwrap();
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("seed"), "seed\n").unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = persist_links("other");
    let guest = fixture.home.join("code");
    let (config_file, user) = fixture.user_mounts_from(&format!(
        "mounts = [\"{}:{}:fork\"]\n",
        plain(&src),
        plain(&guest)
    ));
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        Some(&user),
        GitMountMode::ReadOnly,
        &[],
    )
    .expect("fork prepares");
    let forks = session.mount_store_dir().join("forks");
    let entries: Vec<PathBuf> = fs::read_dir(&forks)
        .expect("forks directory")
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry = &entries[0];
    assert_eq!(
        fs::read_to_string(entry.join("data/seed")).expect("copied seed"),
        "seed\n"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(entry.join("manifest.json")).expect("manifest"))
            .expect("manifest JSON");
    assert_eq!(manifest["id"], entry.file_name().unwrap().to_str().unwrap());
    assert_eq!(manifest["source"], plain(&src));
    assert_eq!(manifest["guest"], plain(&guest));
    assert_eq!(manifest["kind"], "directory");

    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    let header = format!("==> Mounts: 1 (config {})", quoted(&config_file));
    let init = format!(
        "==> Initialized fork \"{}\" -> {}; delete {} to reset",
        plain(&src),
        plain(&entry.join("data")),
        plain(entry)
    );
    assert_eq!(finalized.notices(), [header, init]);
}

#[test]
fn prepare_root_mode_config_fork_shadowing_persist_refuses() {
    let fixture = Fixture::new();
    let project_path = fixture.path().join("proj");
    let src = fixture.path().join("src");
    fs::create_dir_all(&project_path).unwrap();
    fs::create_dir_all(&src).unwrap();
    let (project, session) = fixture.project(&project_path);
    let links = persist_links("code");
    let (_, user) =
        fixture.user_mounts_from(&format!("mounts = [\"{}:/root/code:fork\"]\n", plain(&src)));
    let error = prepare_mounts(
        &project,
        &session,
        None,
        &links,
        Some(&user),
        GitMountMode::ReadOnly,
        &[],
    )
    .err()
    .expect("persist collision");
    let frames = chain(&error);
    assert_eq!(
        frames,
        vec![persist_collision("code", Path::new("/root/code"))]
    );
    assert_no_session_state(&session);
}

#[test]
fn prepare_automatic_git_persist_collision_and_off_control() {
    for mode in [GitMountMode::ReadOnly, GitMountMode::ReadWrite] {
        let fixture = Fixture::new();
        let bare = fixture.home.join("code");
        let external = fixture.path().join("proj");
        let project_path = fixture.bare_with_external_worktree(&bare, &external);
        let (project, session) = fixture.project(&project_path);
        let identity = crate::user::resolve_guest_identity(false).unwrap();
        let links = persist_links("code");
        let error = prepare_mounts(
            &project,
            &session,
            identity.as_ref(),
            &links,
            None,
            mode,
            &[],
        )
        .err()
        .expect("persist collision");
        let frames = chain(&error);
        assert_eq!(
            frames,
            vec![
                AUTOMATIC_GIT_ANNOTATION.to_string(),
                persist_collision("code", &bare),
            ],
            "mode={mode:?}"
        );
        assert_absent(&session.mount_store_dir());
        assert_absent(&session.sessions_dir());
        assert_no_session_state(&session);
    }

    let fixture = Fixture::new();
    let bare = fixture.home.join("code");
    let external = fixture.path().join("proj");
    let project_path = fixture.bare_with_external_worktree(&bare, &external);
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = persist_links("code");
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::Off,
        &[],
    )
    .expect("off ignores metadata and persist does not collide");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    assert!(finalized.notices().is_empty(), "{:?}", finalized.notices());
    let parts = finalized.into_builder_parts();
    assert!(parts.extra_binds.is_empty());
    assert_eq!(parts.core_binds.len(), 3);
}

fn layout_refusal(worktree: &Path, reason: &str) -> String {
    format!(
        "linked worktree metadata for {} cannot be mounted at its host paths: {reason}. Pass \
         --git-mount=off to launch without automatic Git metadata mounts.",
        quoted(worktree)
    )
}

#[test]
fn prepare_refuses_common_directory_containing_another_checkout() {
    for mode in [GitMountMode::ReadOnly, GitMountMode::ReadWrite] {
        {
            let fixture = Fixture::new();
            let bare = fixture.path().join("bare");
            let external = fixture.path().join("ext");
            let inner = bare.join("other");
            let (external, inner) =
                fixture.bare_with_external_and_inner_worktrees(&bare, &external, &inner);
            fs::write(inner.join("SECRET-OTHER.txt"), "SENTINEL-OTHER\n").unwrap();
            let (project, session) = fixture.project(&external);
            let identity = crate::user::resolve_guest_identity(false).unwrap();
            let links = compiled_links();
            let error = prepare_mounts(
                &project,
                &session,
                identity.as_ref(),
                &links,
                None,
                mode,
                &[],
            )
            .err()
            .expect("bare common containing a checkout is refused");
            let metadata = bare.canonicalize().unwrap();
            let expected = layout_refusal(
                &external,
                &format!(
                    "{} contains the checkout {}, so the bind would include another worktree's \
                     source",
                    quoted(&metadata),
                    quoted(&inner)
                ),
            );
            let frames = chain(&error);
            assert_eq!(frames, vec![expected], "mode={mode:?}");
            assert!(
                !frames[0].contains("contains one of agent-vm's own mounts"),
                "{frames:?}"
            );
            assert!(!frames[0].contains("git worktree repair"), "{frames:?}");
            assert!(!frames[0].contains("preparing --mount"), "{frames:?}");
            for frame in &frames {
                assert!(!frame.contains("SECRET-OTHER"), "{frames:?}");
                assert!(!frame.contains("SENTINEL-OTHER"), "{frames:?}");
            }
            assert_no_session_state(&session);
        }

        {
            let fixture = Fixture::new();
            let bare = fixture.path().join("bare");
            let inner = bare.join("other");
            fixture.seed_bare_repo(&bare);
            fixture.add_worktree(&bare, &inner, "inner");
            let inner = inner.canonicalize().unwrap();
            let bare_canon = bare.canonicalize().unwrap();
            let alias = fixture.path().join("alias");
            symlink(&bare_canon, &alias).unwrap();
            let id = registration_of(&bare, &inner)
                .file_name()
                .unwrap()
                .to_os_string();
            let mut spelled = alias.join("worktrees");
            spelled.push(&id);
            fs::write(inner.join(".git"), format!("gitdir: {}\n", plain(&spelled))).unwrap();
            fs::write(inner.join("SECRET-OTHER.txt"), "SENTINEL-OTHER\n").unwrap();
            let (project, session) = fixture.project(&inner);
            let identity = crate::user::resolve_guest_identity(false).unwrap();
            let links = compiled_links();
            let error = prepare_mounts(
                &project,
                &session,
                identity.as_ref(),
                &links,
                None,
                mode,
                &[],
            )
            .err()
            .expect("aliased bare common containing a checkout is refused");
            let expected = layout_refusal(
                &inner,
                &format!(
                    "{} contains the checkout {}, so the bind would include another worktree's \
                     source",
                    quoted(&bare_canon),
                    quoted(&inner)
                ),
            );
            let frames = chain(&error);
            assert_eq!(frames, vec![expected], "mode={mode:?}");
            assert!(!frames[0].contains("git worktree repair"), "{frames:?}");
            for frame in &frames {
                assert!(!frame.contains("SECRET-OTHER"), "{frames:?}");
                assert!(!frame.contains("SENTINEL-OTHER"), "{frames:?}");
            }
            assert_no_session_state(&session);
        }
    }

    // `off` accepts the same aliased layout and binds no metadata.
    let fixture = Fixture::new();
    let bare = fixture.path().join("bare");
    let inner = bare.join("other");
    fixture.seed_bare_repo(&bare);
    fixture.add_worktree(&bare, &inner, "inner");
    let inner = inner.canonicalize().unwrap();
    let bare_canon = bare.canonicalize().unwrap();
    let alias = fixture.path().join("alias");
    symlink(&bare_canon, &alias).unwrap();
    let id = registration_of(&bare, &inner)
        .file_name()
        .unwrap()
        .to_os_string();
    let mut spelled = alias.join("worktrees");
    spelled.push(&id);
    fs::write(inner.join(".git"), format!("gitdir: {}\n", plain(&spelled))).unwrap();
    let (project, session) = fixture.project(&inner);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = compiled_links();
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::Off,
        &[],
    )
    .expect("off accepts aliased bare common");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    assert!(finalized.notices().is_empty(), "{:?}", finalized.notices());
    let parts = finalized.into_builder_parts();
    assert!(parts.extra_binds.is_empty());
    assert_eq!(parts.core_binds.len(), 3);
}

#[test]
fn prepare_accepts_bare_common_directory_with_all_worktrees_outside() {
    for mode in [GitMountMode::ReadOnly, GitMountMode::ReadWrite] {
        let fixture = Fixture::new();
        let bare = fixture.path().join("bare");
        let external = fixture.path().join("ext");
        let external = fixture.bare_with_external_worktree(&bare, &external);
        let bare_canon = bare.canonicalize().unwrap();
        let (project, session) = fixture.project(&external);
        let identity = crate::user::resolve_guest_identity(false).unwrap();
        let links = compiled_links();
        let mounts = prepare_mounts(
            &project,
            &session,
            identity.as_ref(),
            &links,
            None,
            mode,
            &[],
        )
        .expect("bare common with external worktrees prepares");
        let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
        let readonly = mode == GitMountMode::ReadOnly;
        let expected_notices = if readonly {
            vec![
                NOTICE_RO.to_string(),
                "==> Mounts: 2".to_string(),
                format!("==> Mounting {} (read-only)", plain(&bare_canon)),
                format!("==> Mounting {} (read-only)", plain(&external.join(".git"))),
            ]
        } else {
            vec![
                NOTICE_RW.to_string(),
                "==> Mounts: 1".to_string(),
                format!("==> Mounting {}", plain(&bare_canon)),
            ]
        };
        assert_eq!(
            finalized.notices(),
            expected_notices.as_slice(),
            "mode={mode:?}"
        );
        let parts = finalized.into_builder_parts();
        let mut expected_access = vec![(
            bare_canon.clone(),
            bare_canon,
            if readonly {
                ExtraBindAccess::ReadOnly
            } else {
                ExtraBindAccess::Writable
            },
        )];
        if readonly {
            expected_access.push((
                external.join(".git"),
                external.join(".git"),
                ExtraBindAccess::ReadOnly,
            ));
        }
        assert_eq!(extra_access(&parts), expected_access, "mode={mode:?}");
    }
}

#[test]
fn prepare_refuses_common_directory_containing_state_source() {
    for mode in [GitMountMode::ReadOnly, GitMountMode::ReadWrite] {
        let mut fixture = Fixture::new();
        let bare = fixture.path().join("b");
        let external = fixture.path().join("proj");
        let external = fixture.bare_with_external_worktree(&bare, &external);
        let bare_canon = bare.canonicalize().unwrap();
        let alias = fixture.path().join("core-alias");
        symlink(&bare_canon, &alias).unwrap();
        let id = registration_of(&bare, &external)
            .file_name()
            .unwrap()
            .to_os_string();
        let mut spelled = alias.join("worktrees");
        spelled.push(&id);
        fs::write(
            external.join(".git"),
            format!("gitdir: {}\n", plain(&spelled)),
        )
        .unwrap();
        let state = bare.join("s");
        fixture.set_state_root(&state);
        let (project, session) = fixture.project(&external);
        let identity = crate::user::resolve_guest_identity(false).unwrap();
        let links = compiled_links();
        let error = prepare_mounts(
            &project,
            &session,
            identity.as_ref(),
            &links,
            None,
            mode,
            &[],
        )
        .err()
        .expect("bare common containing state is refused");
        let expected = layout_refusal(
            &external,
            &format!(
                "{} contains one of agent-vm's own mounts",
                quoted(&bare_canon)
            ),
        );
        let frames = chain(&error);
        assert_eq!(frames, vec![expected], "mode={mode:?}");
        assert!(frames[0].contains(&plain(&bare_canon)), "{frames:?}");
        assert!(frames[0].contains("--git-mount=off"), "{frames:?}");
        assert!(!frames[0].contains("git worktree repair"), "{frames:?}");
        assert_no_session_state(&session);
    }

    // Same layout with `off`: no metadata is discovered and nothing is bound.
    let mut fixture = Fixture::new();
    let bare = fixture.path().join("b");
    let external = fixture.path().join("proj");
    let external = fixture.bare_with_external_worktree(&bare, &external);
    let state = bare.join("s");
    fixture.set_state_root(&state);
    let (project, session) = fixture.project(&external);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = compiled_links();
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::Off,
        &[],
    )
    .expect("off bypasses discovery");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    assert!(finalized.notices().is_empty(), "{:?}", finalized.notices());
    let parts = finalized.into_builder_parts();
    assert!(parts.extra_binds.is_empty());
}

#[test]
fn prepare_refuses_worktree_inside_non_bare_common_directory() {
    for mode in [GitMountMode::ReadOnly, GitMountMode::ReadWrite] {
        let fixture = Fixture::new();
        let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
        let inside = linked.common.join("wt");
        fixture.git(
            &linked.main,
            &[
                "worktree",
                "add",
                "-q",
                inside.to_str().unwrap(),
                "-b",
                "inside",
            ],
        );
        let inside = inside.canonicalize().unwrap();
        let (project, session) = fixture.project(&inside);
        let identity = crate::user::resolve_guest_identity(false).unwrap();
        let links = compiled_links();
        let error = prepare_mounts(
            &project,
            &session,
            identity.as_ref(),
            &links,
            None,
            mode,
            &[],
        )
        .err()
        .expect("worktree inside common is refused");
        let expected = layout_refusal(
            &inside,
            &format!(
                "{} contains one of agent-vm's own mounts",
                quoted(&linked.common)
            ),
        );
        let frames = chain(&error);
        assert_eq!(frames, vec![expected], "mode={mode:?}");
        assert!(frames[0].contains("--git-mount=off"), "{frames:?}");
        assert!(!frames[0].contains("git worktree repair"), "{frames:?}");
        assert_no_session_state(&session);
    }

    let fixture = Fixture::new();
    let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
    let inside = linked.common.join("wt");
    fixture.git(
        &linked.main,
        &[
            "worktree",
            "add",
            "-q",
            inside.to_str().unwrap(),
            "-b",
            "inside",
        ],
    );
    let inside = inside.canonicalize().unwrap();
    let (project, session) = fixture.project(&inside);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = compiled_links();
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::Off,
        &[],
    )
    .expect("off bypasses discovery");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    assert!(finalized.notices().is_empty(), "{:?}", finalized.notices());
    assert!(finalized.into_builder_parts().extra_binds.is_empty());
}

#[test]
fn prepare_skips_in_project_metadata_and_announces_writable_project() {
    for mode in [GitMountMode::ReadOnly, GitMountMode::ReadWrite] {
        let fixture = Fixture::new();
        let project_path = fixture.path().join("proj");
        fixture.worktree_with_metadata_inside_project(&project_path);
        let (project, session) = fixture.project(&project_path);
        let identity = crate::user::resolve_guest_identity(false).unwrap();
        let links = compiled_links();
        let mounts = prepare_mounts(
            &project,
            &session,
            identity.as_ref(),
            &links,
            None,
            mode,
            &[],
        )
        .expect("in-project metadata prepares");
        let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
        let notices = finalized.notices().to_vec();
        let parts = finalized.into_builder_parts();
        if mode == GitMountMode::ReadOnly {
            assert_eq!(
                notices,
                [
                    NOTICE_RO.to_string(),
                    "==> Mounts: 1".to_string(),
                    format!(
                        "==> Mounting {} (read-only)",
                        plain(&project_path.join(".git"))
                    ),
                ],
                "mode={mode:?}"
            );
            assert_eq!(
                parts.extra_binds.len(),
                1,
                "mode={mode:?} {:?}",
                parts.extra_binds
            );
            assert_eq!(&parts.extra_binds[0].guest, &project_path.join(".git"));
            assert_eq!(parts.extra_binds[0].access, ExtraBindAccess::ReadOnly);
        } else {
            assert_eq!(notices, [NOTICE_IN_PROJECT], "mode={mode:?}");
            assert!(parts.extra_binds.is_empty(), "mode={mode:?}");
        }
        assert_eq!(parts.core_binds.len(), 3);
    }
}

#[test]
fn prepare_unrelated_claim_conflict_without_automatic_requests_is_unannotated() {
    let fixture = Fixture::new();
    let project_path = fixture.path().join("proj");
    fs::create_dir_all(&project_path).unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = compiled_links();
    let cli = vec!["/a".to_string(), "/a:ro".to_string()];
    let error = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .err()
    .expect("claim conflict");
    let frames = chain(&error);
    assert_eq!(
        frames,
        vec![
            "preparing --mount".to_string(),
            "--mount guest path /a is claimed by different declarations".to_string(),
        ]
    );
    assert!(!frames.iter().any(|f| f.contains("--git-mount=off")));
    assert_no_session_state(&session);
}

#[test]
fn prepare_reports_enclosing_declaration_reachable() {
    let fixture = Fixture::new();
    let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
    let repos = fixture.home.join("repos");
    let repos_canon = repos.canonicalize().unwrap();
    let (project, session) = fixture.project(&linked.worktree);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = compiled_links();

    // (a) CLI rw parent.
    let cli = vec![format!("{}:rw", plain(&repos))];
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .expect("reachable parent prepares");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    assert_eq!(
        finalized.notices(),
        [
            NOTICE_RO.to_string(),
            "==> Mounts: 2 (--mount)".to_string(),
            format!("==> Mounting {}", plain(&repos)),
            format!(
                "==> Mounting {} (read-only)",
                plain(&linked.worktree.join(".git"))
            ),
        ]
    );
    let parts = finalized.into_builder_parts();
    assert_eq!(
        extra_access(&parts),
        vec![
            (
                repos.clone(),
                repos_canon.clone(),
                ExtraBindAccess::Writable
            ),
            (
                linked.worktree.join(".git"),
                linked.worktree.join(".git"),
                ExtraBindAccess::ReadOnly
            ),
        ]
    );

    // (b) config rw parent.
    let (config_file, user) =
        fixture.user_mounts_from(&format!("mounts = [\"{}:rw\"]\n", plain(&repos)));
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        Some(&user),
        GitMountMode::ReadOnly,
        &[],
    )
    .expect("config reachable parent prepares");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    assert_eq!(
        finalized.notices(),
        [
            NOTICE_RO.to_string(),
            format!("==> Mounts: 2 (config {})", quoted(&config_file)),
            format!("==> Mounting {}", plain(&repos)),
            format!(
                "==> Mounting {} (read-only)",
                plain(&linked.worktree.join(".git"))
            ),
        ]
    );
    let parts = finalized.into_builder_parts();
    assert_eq!(
        extra_access(&parts),
        vec![
            (
                repos.clone(),
                repos_canon.clone(),
                ExtraBindAccess::Writable
            ),
            (
                linked.worktree.join(".git"),
                linked.worktree.join(".git"),
                ExtraBindAccess::ReadOnly
            ),
        ]
    );

    // (c) `--git-mount=rw` under a declared `:ro` parent.
    let cli = vec![format!("{}:ro", plain(&repos))];
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadWrite,
        &cli,
    )
    .expect("read-only parent prepares");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    assert_eq!(
        finalized.notices(),
        [
            format!("{NOTICE_ENCLOSING}--mount; no automatic mount was added"),
            "==> Mounts: 1 (--mount)".to_string(),
            format!("==> Mounting {} (read-only)", plain(&repos)),
        ]
    );
    let parts = finalized.into_builder_parts();
    assert_eq!(
        extra_access(&parts),
        vec![(repos, repos_canon, ExtraBindAccess::ReadOnly)]
    );
}

#[test]
fn prepare_refuses_shadowed_enclosing_declaration() {
    for mode in [GitMountMode::ReadOnly, GitMountMode::ReadWrite] {
        for fork in [false, true] {
            let fixture = Fixture::new();
            let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
            let repos = fixture.home.join("repos");
            let (project, session) = fixture.project(&linked.worktree);
            let identity = crate::user::resolve_guest_identity(false).unwrap();
            let links = compiled_links();
            let elsewhere = fixture.path().join("elsewhere");
            fs::create_dir_all(&elsewhere).unwrap();
            let cli = if fork {
                vec![format!("{}:{}:fork", plain(&repos), plain(&repos))]
            } else {
                vec![format!("{}:{}:ro", plain(&elsewhere), plain(&repos))]
            };
            let error = prepare_mounts(
                &project,
                &session,
                identity.as_ref(),
                &links,
                None,
                mode,
                &cli,
            )
            .err()
            .expect("shadowed enclosing declaration refuses");
            let expected = shadowed_message(&linked.worktree, &linked.common);
            let frames = chain(&error);
            assert_eq!(frames, vec![expected], "mode={mode:?} fork={fork}");
            assert!(frames[0].contains("automatic Git metadata mount (common directory)"));
            assert!(frames[0].contains("--git-mount=off"));
            assert!(!frames[0].contains("git worktree repair"));
            assert_no_session_state(&session);
            assert_absent(&session.mount_store_dir().join("forks"));
        }
    }
}

#[test]
fn prepare_mixed_enclosing_declaration_binds_only_aliased_worktree_metadata() {
    let fixture = Fixture::new();
    let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
    let common = linked.common.clone();
    let project_path = linked.worktree.clone();
    let per_worktree = registration_of(&common, &project_path);
    let wts = fixture.home.join("wts");
    symlink(common.join("worktrees"), &wts).unwrap();
    let id = per_worktree.file_name().unwrap().to_os_string();
    let mut spelled = wts.clone();
    spelled.push(&id);
    fs::write(
        project_path.join(".git"),
        format!("gitdir: {}\n", plain(&spelled)),
    )
    .unwrap();
    fs::write(
        per_worktree.join("commondir"),
        format!("{}\n", plain(&common)),
    )
    .unwrap();
    let per_worktree_canon = per_worktree.canonicalize().unwrap();
    let repos = fixture.home.join("repos");
    let repos_canon = repos.canonicalize().unwrap();
    let (project, session) = fixture.project(&project_path);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = compiled_links();
    let cli = vec![format!("{}:rw", plain(&repos))];
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &cli,
    )
    .expect("mixed enclosing prepares");
    let finalized = finalize_mounts(mounts, &session, &links, false).expect("finalize");
    assert_eq!(
        finalized.notices(),
        [
            NOTICE_RO.to_string(),
            "==> Mounts: 3 (--mount)".to_string(),
            format!("==> Mounting {}", plain(&repos_canon)),
            format!(
                "==> Mounting {} -> {} (read-only)",
                plain(&per_worktree_canon),
                plain(&spelled)
            ),
            format!(
                "==> Mounting {} (read-only)",
                plain(&project_path.join(".git"))
            ),
        ]
    );
    let parts = finalized.into_builder_parts();
    assert_eq!(
        extra_access(&parts),
        vec![
            (repos, repos_canon, ExtraBindAccess::Writable),
            (spelled, per_worktree_canon, ExtraBindAccess::ReadOnly),
            (
                project_path.join(".git"),
                project_path.join(".git"),
                ExtraBindAccess::ReadOnly,
            ),
        ]
    );
}

#[test]
fn prepare_missing_enclosing_declaration_reports_mount_canonicalization_before_shadow() {
    for mode in [GitMountMode::ReadOnly, GitMountMode::ReadWrite] {
        let fixture = Fixture::new();
        let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
        let repos = fixture.home.join("repos");
        let (project, session) = fixture.project(&linked.worktree);
        let identity = crate::user::resolve_guest_identity(false).unwrap();
        let links = compiled_links();
        let missing = fixture.path().join("missing-source");
        let cli = vec![format!("{}:{}:ro", plain(&missing), plain(&repos))];
        let error = prepare_mounts(
            &project,
            &session,
            identity.as_ref(),
            &links,
            None,
            mode,
            &cli,
        )
        .err()
        .expect("missing enclosing source fails canonicalization");
        let frames = chain(&error);
        let expected_prefix = [
            AUTOMATIC_GIT_ANNOTATION.to_string(),
            "preparing --mount".to_string(),
            format!("canonicalizing --mount host \"{}\"", plain(&missing)),
        ];
        assert_eq!(
            &frames[..3],
            expected_prefix.as_slice(),
            "mode={mode:?} frames={frames:?}"
        );
        assert_eq!(
            error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .unwrap()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(
            !frames.iter().any(|f| f.contains("would shadow")),
            "{frames:?}"
        );
        assert_no_session_state(&session);
    }
}
