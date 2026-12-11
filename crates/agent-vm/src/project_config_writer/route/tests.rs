//! `route::inspect`'s own suite (§1.6.2): each row is a real filesystem shape, and
//! the measured facts are asserted against the walk's own types rather than against
//! any surface's rendered sentence.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use rustix::fs::FileType;
use rustix::io::Errno;

use super::{InspectError, RouteCall, StoreDir, inspect};
use crate::project_config_writer::Level;

/// A captured route: a real `$HOME` beside a real checkout, and the store path the
/// project id names under it. Every case builds the levels it needs by hand, and
/// nothing touches the process `HOME` or the umask.
struct Fixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    project: crate::project::ProjectDir,
    config: PathBuf,
}

/// Permission fixtures are meaningless as root, where the permission bits are
/// bypassed; the gates refuse to run as root, so this guard never hides a gate run.
fn not_root() -> bool {
    crate::host_paths::current_euid() != 0
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let home = base.join("home");
        let checkout = base.join("checkout");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&checkout).unwrap();
        let project = crate::project::ProjectDir::from_path_for_tests(&checkout).unwrap();
        let config = crate::project_config::path(&home, &project);
        Self {
            _root: root,
            home,
            project,
            config,
        }
    }

    fn route(&self) -> crate::project_config::ProjectTierPaths {
        crate::project_config::ProjectTierPaths {
            config: self.config.clone(),
            route: crate::project_config::RouteAnchor::Captured {
                home: self.home.clone(),
                root: self.project.path().to_path_buf(),
                root_id: self.project.identity(),
            },
        }
    }

    fn store(&self) -> &std::path::Path {
        self.config.parent().unwrap()
    }

    fn projects(&self) -> PathBuf {
        crate::project_config::projects_dir(&self.home)
    }

    fn agent_vm(&self) -> PathBuf {
        self.projects().parent().unwrap().to_path_buf()
    }

    fn dotconfig(&self) -> PathBuf {
        self.home.join(".config")
    }

    fn inspect(&self) -> Result<Option<StoreDir>, InspectError> {
        inspect(&self.route(), crate::host_paths::current_euid(), &|path| {
            crate::one_line::quoted_path(path).to_string()
        })
    }

    /// The walk's refusal (`StoreDir` deliberately has no `Debug`, so `unwrap_err`
    /// is unavailable).
    fn refusal(&self) -> InspectError {
        match self.inspect() {
            Ok(_) => panic!("the walk must refuse"),
            Err(error) => error,
        }
    }

    fn mkdir(&self, path: &std::path::Path, mode: u32) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `$HOME/.config/agent-vm/projects/<id>` at `store_mode`, and nothing in it.
    fn store_only(&self, store_mode: u32) {
        self.mkdir(&self.dotconfig(), 0o700);
        self.mkdir(&self.agent_vm(), 0o700);
        self.mkdir(&self.projects(), 0o700);
        self.mkdir(self.store(), store_mode);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // A `0o100`/`0o300` level cannot be listed, so restore every level of the
        // route before the tempdir removes itself.
        for level in [
            &self.home,
            &self.dotconfig(),
            &self.agent_vm(),
            &self.projects(),
            self.store(),
        ] {
            let _ = fs::set_permissions(level, fs::Permissions::from_mode(0o700));
        }
    }
}

/// The `Call` fields, so each row states the syscall, the level and the entry type.
fn call(error: &InspectError) -> (Level, RouteCall, Errno, Option<FileType>) {
    match error {
        InspectError::Call {
            level,
            call,
            errno,
            entry,
        } => (*level, *call, *errno, *entry),
        other => panic!("expected a Call, got {other:?}"),
    }
}

#[test]
fn absent_levels_are_measured_and_nothing_is_created() {
    if !not_root() {
        return;
    }
    // An absent `$HOME` itself.
    let f = Fixture::new();
    fs::remove_dir(&f.home).unwrap();
    assert!(f.inspect().unwrap().is_none(), "an absent $HOME is absent");
    assert!(!f.home.exists(), "the walk creates nothing");

    // No `.config`.
    let f = Fixture::new();
    assert!(
        f.inspect().unwrap().is_none(),
        "an absent .config is absent"
    );
    assert!(!f.dotconfig().exists(), "the walk creates nothing");

    // A dangling `.config` link: a link is followed there (ADR-0040), so its
    // missing target is an absent route, not a refusal.
    let f = Fixture::new();
    std::os::unix::fs::symlink(f.home.join("nowhere"), f.dotconfig()).unwrap();
    assert!(
        f.inspect().unwrap().is_none(),
        "a dangling .config link is absent"
    );
    assert!(
        fs::symlink_metadata(f.dotconfig())
            .unwrap()
            .file_type()
            .is_symlink(),
        "the link is untouched"
    );
}

#[test]
fn a_route_level_that_cannot_be_opened_reports_its_call() {
    if !not_root() {
        return;
    }
    // `.config` is a regular file.
    let f = Fixture::new();
    fs::write(f.dotconfig(), b"not a directory").unwrap();
    let (level, call_kind, errno, entry) = call(&f.refusal());
    assert_eq!(
        (level, call_kind, errno, entry),
        (Level::Config, RouteCall::Open, Errno::NOTDIR, None)
    );

    // `.config` is a link loop.
    let f = Fixture::new();
    std::os::unix::fs::symlink(f.dotconfig(), f.dotconfig()).unwrap();
    let (level, call_kind, errno, entry) = call(&f.refusal());
    assert_eq!(
        (level, call_kind, errno, entry),
        (Level::Config, RouteCall::Open, Errno::LOOP, None)
    );

    // N1: `.config` is searchable but not readable, so opening it is the refusal
    // (HEAD only searched through it).
    let f = Fixture::new();
    f.mkdir(&f.dotconfig(), 0o100);
    let (level, call_kind, errno, entry) = call(&f.refusal());
    assert_eq!(
        (level, call_kind, errno, entry),
        (Level::Config, RouteCall::Open, Errno::ACCESS, None)
    );

    // `agent-vm` is readable but not searchable: `projects` cannot be stated.
    let f = Fixture::new();
    f.mkdir(&f.agent_vm(), 0o600);
    let (level, call_kind, errno, entry) = call(&f.refusal());
    assert_eq!(
        (level, call_kind, errno, entry),
        (Level::Projects, RouteCall::Stat, Errno::ACCESS, None)
    );
}

#[test]
fn projects_is_admitted_only_as_this_users_private_directory() {
    if !not_root() {
        return;
    }
    // `projects` is a symbolic link: `ELOOP` on Linux, `ENOTDIR` on macOS.
    let f = Fixture::new();
    let elsewhere = f.home.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    f.mkdir(&f.agent_vm(), 0o700);
    std::os::unix::fs::symlink(&elsewhere, f.projects()).unwrap();
    let (level, call_kind, errno, entry) = call(&f.refusal());
    assert_eq!(level, Level::Projects);
    assert_eq!(call_kind, RouteCall::Open);
    assert!(
        errno == Errno::LOOP || errno == Errno::NOTDIR,
        "a symlinked projects/ reports ELOOP or ENOTDIR, got {errno:?}"
    );
    assert_eq!(entry, Some(FileType::Symlink));

    // `projects` is a regular file.
    let f = Fixture::new();
    f.mkdir(&f.agent_vm(), 0o700);
    fs::write(f.projects(), b"not a directory").unwrap();
    let (level, call_kind, errno, entry) = call(&f.refusal());
    assert_eq!(
        (level, call_kind, errno, entry),
        (
            Level::Projects,
            RouteCall::Open,
            Errno::NOTDIR,
            Some(FileType::RegularFile)
        )
    );

    // `projects` is group-writable: a descriptor-measured authority refusal.
    let f = Fixture::new();
    f.mkdir(&f.projects(), 0o770);
    match f.refusal() {
        InspectError::ProjectsAuthority(refusal) => {
            assert_eq!(
                refusal,
                crate::config_authority::AuthorityRefusal::DirWritable
            );
        }
        other => panic!("expected a projects authority refusal, got {other:?}"),
    }

    // `projects` is readable but not searchable: the store cannot be stated.
    let f = Fixture::new();
    f.store_only(0o700);
    f.mkdir(&f.projects(), 0o600);
    let (level, call_kind, errno, entry) = call(&f.refusal());
    assert_eq!(
        (level, call_kind, errno, entry),
        (Level::Store, RouteCall::Stat, Errno::ACCESS, None)
    );

    // A read-only `projects/` over a missing store is an absent route, not a
    // refusal, and nothing is created (S03).
    let f = Fixture::new();
    f.store_only(0o700);
    fs::remove_dir(f.store()).unwrap();
    f.mkdir(&f.projects(), 0o500);
    assert!(f.inspect().unwrap().is_none());
    assert_eq!(
        fs::read_dir(f.projects()).unwrap().count(),
        0,
        "a read-only projects/ stays empty"
    );
}

#[test]
fn the_store_is_refused_only_when_it_cannot_be_opened_as_a_directory() {
    if !not_root() {
        return;
    }
    // The store is a symbolic link.
    let f = Fixture::new();
    f.store_only(0o700);
    let elsewhere = f.home.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    fs::remove_dir(f.store()).unwrap();
    std::os::unix::fs::symlink(&elsewhere, f.store()).unwrap();
    let (level, call_kind, _, entry) = call(&f.refusal());
    assert_eq!(
        (level, call_kind, entry),
        (Level::Store, RouteCall::Open, Some(FileType::Symlink))
    );

    // The store is a regular file.
    let f = Fixture::new();
    f.mkdir(&f.projects(), 0o700);
    fs::write(f.store(), b"not a directory").unwrap();
    let (level, call_kind, errno, entry) = call(&f.refusal());
    assert_eq!(
        (level, call_kind, errno, entry),
        (
            Level::Store,
            RouteCall::Open,
            Errno::NOTDIR,
            Some(FileType::RegularFile)
        )
    );

    // The store is searchable but not readable (N1): the open is the refusal, not
    // the store's authority.
    let f = Fixture::new();
    f.store_only(0o300);
    let (level, call_kind, errno, entry) = call(&f.refusal());
    assert_eq!(
        (level, call_kind, errno, entry),
        (
            Level::Store,
            RouteCall::Open,
            Errno::ACCESS,
            Some(FileType::Directory)
        )
    );

    // A search-only, group-writable store: the walk reports the open, not the
    // authority fault the store's facts also carry (N1 plus authority).
    let f = Fixture::new();
    f.store_only(0o120);
    let (level, call_kind, errno, entry) = call(&f.refusal());
    assert_eq!(
        (level, call_kind, errno, entry),
        (
            Level::Store,
            RouteCall::Open,
            Errno::ACCESS,
            Some(FileType::Directory)
        )
    );
}

#[test]
fn a_healthy_route_admits_the_store_by_descriptor() {
    // A read-only store still admits a readable file (S03), and the admitted
    // descriptor is the store inode the path names.
    let f = Fixture::new();
    f.store_only(0o500);
    let store = f.inspect().unwrap().expect("a trusted store is admitted");
    let facts = crate::host_paths::opened_dir_facts(&store.store_fd, &"the store").unwrap();
    let named = fs::metadata(f.store()).unwrap();
    assert_eq!(
        facts.identity(),
        (named.dev(), named.ino()),
        "the admitted descriptor is the store the route names"
    );
}

#[test]
fn an_uncaptured_tier_reaches_the_same_store() {
    // HEAD opened `projects/` by its path for a tier with no captured root, and
    // that is the only route such a tier can name.
    let f = Fixture::new();
    f.store_only(0o700);
    let route = crate::project_config::ProjectTierPaths::uncaptured(f.config.clone());
    let store = inspect(&route, crate::host_paths::current_euid(), &|path| {
        crate::one_line::quoted_path(path).to_string()
    })
    .unwrap()
    .expect("an uncaptured tier reaches its store");
    let facts = crate::host_paths::opened_dir_facts(&store.store_fd, &"the store").unwrap();
    let named = fs::metadata(f.store()).unwrap();
    assert_eq!(facts.identity(), (named.dev(), named.ino()));
}

/// The admitted store, or a panic saying why the walk refused it (`StoreDir` has
/// no `Debug`, so `expect` is unavailable).
fn admitted(f: &Fixture) -> StoreDir {
    match f.inspect() {
        Ok(Some(dir)) => dir,
        Ok(None) => panic!("the walk must admit the store"),
        Err(error) => panic!("the walk must admit the store, refused {error:?}"),
    }
}

/// §1.6.3's reader fence, statement for statement: a healthy store with a held
/// lock is anchored; `projects/` made writable is untrusted; a store renamed
/// aside and recreated, a held lock's name replaced by another file, and that
/// name made a symlink are all displaced — never absent.
#[test]
fn the_reader_fence_reports_what_head_reported() {
    use crate::config_authority::AuthorityRefusal;
    use crate::host_paths::FileIdentity;

    if !not_root() {
        return;
    }
    let f = Fixture::new();
    f.store_only(0o700);
    let lock_name = crate::config_pins::LOCK_FILE;
    let lock_path = f.store().join(lock_name);
    fs::write(&lock_path, b"").unwrap();
    fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
    let held = fs::symlink_metadata(&lock_path).unwrap();
    let held = FileIdentity {
        dev: held.dev(),
        ino: held.ino(),
    };

    // A healthy store is anchored, with and without a held lock.
    let dir = admitted(&f);
    dir.verify_store_anchored(None)
        .expect("a healthy store is anchored");
    dir.verify_store_anchored(Some((std::ffi::OsStr::new(lock_name), held)))
        .expect("a healthy store and its held lock are anchored");

    // `projects/` made writable after the walk is untrusted, not displaced: the
    // fence re-measures authority, as HEAD's did.
    fs::set_permissions(f.projects(), fs::Permissions::from_mode(0o770)).unwrap();
    assert!(
        matches!(
            dir.verify_store_anchored(None),
            Err(super::StoreFence::Untrusted(AuthorityRefusal::DirWritable))
        ),
        "a writable projects directory is untrusted"
    );
    fs::set_permissions(f.projects(), fs::Permissions::from_mode(0o700)).unwrap();
    dir.verify_store_anchored(None)
        .expect("restoring the mode re-anchors the walk");

    // The opened store made writable after the walk is untrusted for the same reason: the
    // fence re-measures the store descriptor's own authority too, not `projects/` alone.
    fs::set_permissions(f.store(), fs::Permissions::from_mode(0o770)).unwrap();
    assert!(
        matches!(
            dir.verify_store_anchored(None),
            Err(super::StoreFence::Untrusted(AuthorityRefusal::DirWritable))
        ),
        "a writable store is untrusted"
    );
    fs::set_permissions(f.store(), fs::Permissions::from_mode(0o700)).unwrap();
    dir.verify_store_anchored(None)
        .expect("restoring the store's mode re-anchors the walk");

    // A store renamed aside and recreated under the same name is displaced.
    let moved = f.home.join("moved-store");
    fs::rename(f.store(), &moved).unwrap();
    fs::create_dir(f.store()).unwrap();
    fs::set_permissions(f.store(), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(
        matches!(
            dir.verify_store_anchored(None),
            Err(super::StoreFence::Displaced)
        ),
        "a replaced store is displaced"
    );
    fs::remove_dir(f.store()).unwrap();
    fs::rename(&moved, f.store()).unwrap();
    dir.verify_store_anchored(None)
        .expect("restoring the store re-anchors the walk");

    // A held lock's name replaced by another file is displaced.
    let replacement = f.home.join("replacement.lock");
    fs::write(&replacement, b"").unwrap();
    fs::rename(&replacement, &lock_path).unwrap();
    assert!(
        matches!(
            dir.verify_store_anchored(Some((std::ffi::OsStr::new(lock_name), held))),
            Err(super::StoreFence::Displaced)
        ),
        "a replaced lock is displaced"
    );

    // ... and so is that name made a symlink, whatever it points at.
    let target = f.home.join("lock-target");
    fs::write(&target, b"").unwrap();
    fs::remove_file(&lock_path).unwrap();
    std::os::unix::fs::symlink(&target, &lock_path).unwrap();
    let linked = fs::metadata(&lock_path).unwrap();
    let linked = FileIdentity {
        dev: linked.dev(),
        ino: linked.ino(),
    };
    assert!(
        matches!(
            dir.verify_store_anchored(Some((std::ffi::OsStr::new(lock_name), linked))),
            Err(super::StoreFence::Displaced)
        ),
        "a symlinked lock is displaced even when the identity matches"
    );
}

// ── §1.6.1/§1.7.4: the writer walk's typed refusals ─────────────────────────

/// One `ProjectConfigStore` over a captured `$HOME` beside a real checkout, driven
/// through the create walk GitHub approval runs (`create_store_dir_for`).
struct WriterFixture {
    _root: tempfile::TempDir,
    home: PathBuf,
    project: crate::project::ProjectDir,
}

impl WriterFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let home = base.join("home");
        let checkout = base.join("checkout");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&checkout).unwrap();
        let project = crate::project::ProjectDir::from_path_for_tests(&checkout).unwrap();
        Self {
            _root: root,
            home,
            project,
        }
    }

    fn store(&self) -> crate::project_config_writer::ProjectConfigStore {
        crate::project_config_writer::ProjectConfigStore::for_project(&self.home, &self.project)
    }

    fn subject(&self) -> PathBuf {
        crate::project_config::path(&self.home, &self.project)
    }

    fn store_dir(&self) -> PathBuf {
        crate::project_config::project_dir(&self.home, &self.project)
    }

    fn projects(&self) -> PathBuf {
        crate::project_config::projects_dir(&self.home)
    }

    fn agent_vm(&self) -> PathBuf {
        self.projects().parent().unwrap().to_path_buf()
    }

    fn dotconfig(&self) -> PathBuf {
        self.home.join(".config")
    }

    fn mkdir(&self, path: &std::path::Path, mode: u32) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn chmod(&self, path: &std::path::Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `$HOME/.config/agent-vm/projects/`, and no store.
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

    /// The walk's refusal (`StoreDir` deliberately has no `Debug`, so `expect_err`
    /// is unavailable).
    fn refusal(&self, case: &str) -> anyhow::Error {
        match self
            .store()
            .create_store_dir_for(&self.subject(), crate::host_paths::current_euid())
        {
            Ok(_) => panic!("{case}: the writer walk must refuse"),
            Err(error) => error,
        }
    }
}

impl Drop for WriterFixture {
    fn drop(&mut self) {
        for level in [
            &self.dotconfig(),
            &self.agent_vm(),
            &self.projects(),
            &self.store_dir(),
            &self.home,
        ] {
            let _ = fs::set_permissions(level, fs::Permissions::from_mode(0o700));
        }
    }
}

/// The kind the walk attached, or a panic naming the case. A kind this test has not
/// classified as staged is a panic too, so a new variant forces the decision.
fn kind_of(case: &str, error: &anyhow::Error) -> super::RouteKind {
    let kind = error
        .downcast_ref::<super::RouteFailure>()
        .unwrap_or_else(|| {
            panic!("{case}: the walk's outermost error is not a RouteFailure: {error:#}")
        })
        .kind();
    assert!(
        staged_by_this_test(kind),
        "{case}: {kind:?} has no fixture here; classify it in `staged_by_this_test`"
    );
    kind
}

/// Which `RouteKind`s this test stages, and why the rest have no fixture. An exhaustive
/// match, so a new variant cannot be added without deciding which list it belongs to.
fn staged_by_this_test(kind: super::RouteKind) -> bool {
    use super::RouteKind;
    match kind {
        RouteKind::Authority(_)
        | RouteKind::NoOwnerSearch
        | RouteKind::ProjectRootReplaced
        | RouteKind::Unresolvable(_)
        | RouteKind::InsideProject
        | RouteKind::UncontrolledAncestry
        | RouteKind::SymbolicLink
        | RouteKind::NotADirectory
        | RouteKind::DanglingAlias
        | RouteKind::NotOwnerWritable
        | RouteKind::Io(_) => true,
        // No stable fixture, so not staged here:
        // - `ChangedWhileOpening` needs a level replaced between the walk's open and its
        //   `canonicalize`, and the only seam for that interval is inside `walk_for`,
        //   which `create_store_dir_for` drives with production seams.
        // - `AncestryUnverifiable` needs `uncontrolled_ancestor`'s own measurement to
        //   fail; no fixture can make measuring an ancestor fail.
        // - `CreatedModeWrong` is the creation repair's fence: the walk `chmod`s the name
        //   it created and re-applies the descriptor's mode, so only a filesystem whose
        //   `fchmod` silently does not apply reaches it.
        RouteKind::ChangedWhileOpening
        | RouteKind::AncestryUnverifiable
        | RouteKind::CreatedModeWrong => false,
    }
}

/// §1.6.1's kinds and §1.7.4's mapping: one fixture for every stageable kind — the
/// refusal the writer walk reaches carries its kind in the outermost error, and still
/// renders exactly as HEAD's `anyhow!`/context string did for the same fixture. The
/// expected texts are the ones HEAD's `ensure_store_dir_for` printed for these fixtures
/// (captured at `26bdf535`). Kinds this test stages and kinds it cannot are both stated
/// on [`staged_by_this_test`].
#[test]
fn every_writer_refusal_carries_its_kind() {
    use crate::config_authority::AuthorityRefusal;
    use crate::one_line::quoted_path;

    if crate::host_paths::current_euid() == 0 {
        eprintln!(
            "writer refusal fixture NOT RUN: running as root, so permission rows do not hold"
        );
        return;
    }

    // A `projects/` this user does not own exclusively: the authority refusal, still
    // in its own words.
    let f = WriterFixture::new();
    f.store_only(0o700);
    f.chmod(&f.projects(), 0o770);
    let error = f.refusal("authority");
    assert_eq!(
        kind_of("authority", &error),
        super::RouteKind::Authority(AuthorityRefusal::DirWritable)
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: the project config refuses the projects directory that is in a group- or other-writable directory; make it owned by you and not group- or other-writable",
            quoted_path(&f.subject())
        )
    );

    // The store is a symbolic link: `ELOOP` on Linux, `ENOTDIR` on macOS, and the
    // sentence is decided by a no-follow stat either way.
    let f = WriterFixture::new();
    f.route_only();
    let elsewhere = f.home.join("elsewhere");
    fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, f.store_dir()).unwrap();
    let error = f.refusal("symbolic link");
    assert_eq!(
        kind_of("symbolic link", &error),
        super::RouteKind::SymbolicLink
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: the project config store refuses the project store directory reached through a symbolic link",
            quoted_path(&f.subject())
        )
    );

    // The store is a regular file.
    let f = WriterFixture::new();
    f.route_only();
    fs::write(f.store_dir(), b"not a directory").unwrap();
    let error = f.refusal("not a directory");
    assert_eq!(
        kind_of("not a directory", &error),
        super::RouteKind::NotADirectory
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: the project store directory is not a directory, so the project config cannot be created inside it",
            quoted_path(&f.subject())
        )
    );

    // `agent-vm` is a link whose target does not exist: a slot a save must not create.
    let f = WriterFixture::new();
    f.mkdir(&f.dotconfig(), 0o700);
    std::os::unix::fs::symlink(f.home.join("nowhere"), f.agent_vm()).unwrap();
    let error = f.refusal("dangling alias");
    assert_eq!(
        kind_of("dangling alias", &error),
        super::RouteKind::DanglingAlias
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: the project config store refuses the agent-vm config directory reached through a symbolic link whose target does not exist",
            quoted_path(&f.subject())
        )
    );

    // An admitted alias whose canonical spelling lands inside the active project.
    let f = WriterFixture::new();
    let evil = f.project.path().join("evil");
    fs::create_dir_all(evil.join("projects").join(f.project.digest_hex())).unwrap();
    f.mkdir(&f.dotconfig(), 0o700);
    std::os::unix::fs::symlink(&evil, f.agent_vm()).unwrap();
    let error = f.refusal("inside the project");
    assert_eq!(
        kind_of("inside the project", &error),
        super::RouteKind::InsideProject
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: the project config refuses the agent-vm config directory that resolves inside the active project",
            quoted_path(&f.subject())
        )
    );

    // The captured project root was replaced after the capture.
    let f = WriterFixture::new();
    f.store_only(0o700);
    let captured = f.project.path().with_extension("captured");
    fs::rename(f.project.path(), &captured).unwrap();
    let error = f.refusal("project root replaced");
    assert_eq!(
        kind_of("project root replaced", &error),
        super::RouteKind::ProjectRootReplaced
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: the active project is no longer the directory this command captured, so the project config route cannot be checked; start agent-vm again from the project",
            quoted_path(&f.subject())
        )
    );
    fs::rename(&captured, f.project.path()).unwrap();

    // A `.config` alias whose parent another user may write.
    let f = WriterFixture::new();
    let shared = tempfile::tempdir().unwrap();
    let writable = shared.path().join("shared");
    let target = writable.join("config");
    fs::create_dir_all(target.join("agent-vm")).unwrap();
    fs::set_permissions(&writable, fs::Permissions::from_mode(0o777)).unwrap();
    std::os::unix::fs::symlink(&target, f.dotconfig()).unwrap();
    let error = f.refusal("uncontrolled ancestry");
    assert_eq!(
        kind_of("uncontrolled ancestry", &error),
        super::RouteKind::UncontrolledAncestry
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: the project config refuses the .config directory reached through a symbolic link inside {}, which is not a directory this user controls exclusively",
            quoted_path(&f.subject()),
            quoted_path(&shared.path().canonicalize().unwrap().join("shared"))
        )
    );

    // `agent-vm` is readable but not searchable: HEAD's walk said so in words only.
    let f = WriterFixture::new();
    f.store_only(0o700);
    f.chmod(&f.agent_vm(), 0o600);
    let error = f.refusal("no owner search");
    assert_eq!(
        kind_of("no owner search", &error),
        super::RouteKind::NoOwnerSearch
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: the agent-vm config directory has no owner search permission, so nothing inside it can be opened",
            quoted_path(&f.subject())
        )
    );

    // The store exists but its owner may not write it: nothing could be created there.
    let f = WriterFixture::new();
    f.store_only(0o500);
    let error = f.refusal("not owner-writable");
    assert_eq!(
        kind_of("not owner-writable", &error),
        super::RouteKind::NotOwnerWritable
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: the project store directory is not writable by its owner, so the project config cannot be created or replaced there",
            quoted_path(&f.subject())
        )
    );

    // `$HOME` is a file: the walk's own open fails `ENOTDIR`, which is the syscall a
    // `$HOME` replaced between the classification and the open produces (§6.7 F-4). The
    // kind carries the errno; `ENOTDIR` renders "Not a directory", which HEAD's
    // case-sensitive match left unreadable, and the text below is HEAD's (captured at
    // `26bdf535`), so this fixture also pins that the sentence did not move.
    let f = WriterFixture::new();
    fs::remove_dir(&f.home).unwrap();
    fs::write(&f.home, b"not a directory").unwrap();
    let error = f.refusal("$HOME is not a directory");
    assert_eq!(
        kind_of("$HOME is not a directory", &error),
        super::RouteKind::Io(Errno::NOTDIR)
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: opening $HOME: {}",
            quoted_path(&f.subject()),
            Errno::NOTDIR
        )
    );

    // `$HOME` does not exist: `canonicalize` fails before a descriptor is opened.
    let f = WriterFixture::new();
    fs::remove_dir(&f.home).unwrap();
    let error = f.refusal("$HOME is absent");
    assert_eq!(
        kind_of("$HOME is absent", &error),
        super::RouteKind::Unresolvable(std::io::ErrorKind::NotFound)
    );
    assert_eq!(
        format!("{:#}", error),
        format!(
            "config: {}: resolving $HOME failed ({})",
            quoted_path(&f.subject()),
            std::io::ErrorKind::NotFound
        )
    );
}
