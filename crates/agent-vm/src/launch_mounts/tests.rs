use super::*;
use crate::config_mounts::{ResolvedMountList, UserMounts};
use crate::git_metadata::GitMountMode;
use crate::guest_home::GuestHomeLink;
use crate::mount::{PreparedNodeKind, PreparedVolumeSource, VolumeRole};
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

    fn bare_with_inner_worktree(&self, bare: &Path) -> PathBuf {
        fs::create_dir_all(bare.parent().unwrap()).expect("create bare parent");
        self.git(
            &self.root_path,
            &["init", "-q", "--bare", bare.to_str().unwrap()],
        );
        let seed = self.root_path.join("seed-repo");
        fs::create_dir_all(&seed).expect("create seed repo");
        self.git(&seed, &["init", "-q"]);
        self.git(&seed, &["config", "user.name", "gm"]);
        self.git(&seed, &["config", "user.email", "gm@example.invalid"]);
        fs::write(seed.join("tracked.txt"), "seed\n").expect("seed file");
        self.git(&seed, &["add", "tracked.txt"]);
        self.git(&seed, &["commit", "-q", "-m", "seed"]);
        self.git(&seed, &["push", "-q", bare.to_str().unwrap(), "HEAD:main"]);
        let inner = bare.join("other");
        self.git(
            &self.root_path,
            &[
                "--git-dir",
                bare.to_str().unwrap(),
                "worktree",
                "add",
                "-q",
                inner.to_str().unwrap(),
                "-b",
                "other",
            ],
        );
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
    assert_eq!(
        mounts.mount_notice_lines(),
        vec![
            "==> Git metadata: linked worktree, read-only (--git-mount=rw|off to change)"
                .to_string(),
            "==> Mounts: 1".to_string(),
            format!("==> Mounting {} (read-only)", plain(&linked.common)),
        ]
    );
    assert!(mounts.repo_scan_roots().is_empty());
    let mut automatic = mounts;
    let volumes = automatic.take_extra_binds();
    assert_eq!(volumes.len(), 1, "{volumes:?}");
    assert_eq!(volumes[0].guest, linked.common);
    assert_eq!(
        volumes[0].source,
        PreparedVolumeSource::ReadOnlyBind(linked.common.clone())
    );
    assert_eq!(volumes[0].node_kind, PreparedNodeKind::Directory);
    assert_eq!(volumes[0].role, VolumeRole::Explicit);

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
    assert_eq!(
        mounts.mount_notice_lines(),
        vec![
            "==> Git metadata: linked worktree, read-only (--git-mount=rw|off to change)"
                .to_string(),
            "==> Mounts: 1 (--mount)".to_string(),
            format!("==> Mounting {} (read-only)", plain(&linked.common)),
        ]
    );
    assert_eq!(mounts.repo_scan_roots().len(), 1);
    assert_eq!(
        mounts.repo_scan_roots()[0].host,
        linked.common.canonicalize().unwrap()
    );
    let mut explicit = mounts;
    let volumes = explicit.take_extra_binds();
    assert_eq!(volumes.len(), 1, "{volumes:?}");
    assert_eq!(volumes[0].guest, linked.common);
    assert_eq!(
        volumes[0].source,
        PreparedVolumeSource::ReadOnlyBind(linked.common.clone())
    );
    assert_eq!(volumes[0].node_kind, PreparedNodeKind::Directory);
    assert_eq!(volumes[0].role, VolumeRole::Explicit);

    // (c) mixed declarations: argv order then automatic metadata, with distinct
    // guests and modes. Take the binds before rendering to also pin the cached
    // notice handoff.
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
    let mut mixed = prepare_mounts(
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
        "==> Git metadata: linked worktree, read-only (--git-mount=rw|off to change)".to_string(),
        "==> Mounts: 3 (--mount)".to_string(),
        format!("==> Mounting {} -> /guest-rw", plain(&rw_canon)),
        format!("==> Mounting {} -> /guest-ro (read-only)", plain(&ro_canon)),
        format!("==> Mounting {} (read-only)", plain(&linked.common)),
    ];
    let volumes = mixed.take_extra_binds();
    assert_eq!(mixed.mount_notice_lines(), expected_lines);
    assert_eq!(mixed.mount_notice_lines(), expected_lines);
    assert_eq!(
        mixed
            .repo_scan_roots()
            .iter()
            .map(|root| root.host.clone())
            .collect::<Vec<_>>(),
        vec![rw_canon.clone(), ro_canon.clone()]
    );
    let expected_volumes = [
        (
            PathBuf::from("/guest-rw"),
            PreparedVolumeSource::WritableBind(rw_canon),
            PreparedNodeKind::Directory,
            VolumeRole::Explicit,
        ),
        (
            PathBuf::from("/guest-ro"),
            PreparedVolumeSource::ReadOnlyBind(ro_canon),
            PreparedNodeKind::Directory,
            VolumeRole::Explicit,
        ),
        (
            linked.common.clone(),
            PreparedVolumeSource::ReadOnlyBind(linked.common.clone()),
            PreparedNodeKind::Directory,
            VolumeRole::Explicit,
        ),
    ];
    assert_eq!(volumes.len(), expected_volumes.len(), "{volumes:?}");
    for (volume, (guest, source, node_kind, role)) in volumes.iter().zip(expected_volumes.iter()) {
        assert_eq!(&volume.guest, guest);
        assert_eq!(&volume.source, source);
        assert_eq!(&volume.node_kind, node_kind);
        assert_eq!(&volume.role, role);
    }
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
    let fixture = Fixture::new();
    let linked = fixture.linked_worktree_at(&fixture.path().join("wt"));
    let forksrc = fixture.path().join("forksrc");
    fs::create_dir_all(&forksrc).unwrap();
    fs::write(forksrc.join("seed"), "race-seed\n").unwrap();
    let (project, session) = fixture.project(&linked.worktree);
    let identity = crate::user::resolve_guest_identity(false).unwrap();
    let links = crate::guest_home::links(&[]);
    let cli = vec![format!("{}:/forks:fork", plain(&forksrc))];

    // Valid baseline with no fork: the read-only metadata bind is all it
    // prepares, and it must not create the mount store.
    let mounts = prepare_mounts(
        &project,
        &session,
        identity.as_ref(),
        &links,
        None,
        GitMountMode::ReadOnly,
        &[],
    )
    .expect("valid baseline");
    let volumes = {
        let mut mounts = mounts;
        mounts.take_extra_binds()
    };
    assert_eq!(volumes.len(), 1, "{volumes:?}");
    let metadata = &volumes[0];
    assert_eq!(metadata.guest, linked.common);
    assert_eq!(
        metadata.source,
        PreparedVolumeSource::ReadOnlyBind(linked.common.clone())
    );
    assert_eq!(metadata.node_kind, PreparedNodeKind::Directory);
    assert_eq!(metadata.role, VolumeRole::Explicit);
    assert_absent(&session.mount_store_dir());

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
    let root = mounts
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
    assert!(mounts.pi_home_host_root().is_none());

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
    assert_eq!(
        mounts.pi_home_host_root(),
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
    assert!(mounts.pi_home_host_root().is_none());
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
