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
