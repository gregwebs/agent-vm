//! The project Dockerfile route's private staging (ADR-0087 R19): admission of
//! agent-vm's own state route, the materialized runtime state beneath it, and the
//! one private leaf a build hands to Docker.
//!
//! One module owns the route, the leaf and the `-f` path, so no caller can reuse
//! a pathname after the check that admitted it. [`AdmittedStagingRoot`] is the
//! read-only proof a launch's consent sits behind; [`MaterializedRuntime`] is the
//! one creation point; [`ProjectStaging`] is the capability every Docker argv and
//! the publish input are rendered from. What each guarantees, and what it does
//! not (accepted gaps G2/G3), is documented on the types.
//!
//! The tests live here, not beside the importer, so a test constructor cannot
//! diverge from the production one: they are the real walk, the real
//! descriptor-relative creation, and the real consumers.

use anyhow::{Context as _, Result, anyhow, bail};
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// The project Dockerfile route's admitted staging root (ADR-0087 R19), the
/// materialized runtime state beneath it, and the one private leaf a build hands
/// to Docker.
///
/// # What admission proves
///
/// Before any consent, active write or runtime-state creation, [`Self::for_project`]
/// resolves the effective `MSB_HOME/tmp` into a symlink-free route whose spelling
/// is the one agent-vm emits, and proves exactly this (R19 (1)-(3)):
///
/// 1. **the emitted route is the walked route** — a descriptor walk from `/`,
///    one `O_NOFOLLOW` component at a time; a symlink component is followed only
///    when it and its parent are controlled, and the walk restarts along its
///    target;
/// 2. **every component is controlled** — `ancestry_controlled` on each opened
///    directory, and on macOS no extended ACL grants directory-entry rights
///    (spec S2: owner+mode alone cannot see a non-owner ACL write grant);
/// 3. **not through the checkout or context** — [`Exclusions`] proves no
///    component is an excluded root, lies under one, or is mounted from one:
///    by identity everywhere, by every APFS firmlink spelling on macOS (spec
///    S1(b)), and on Linux by the component's filesystem-relative path (from
///    `/proc/self/mountinfo`, via the descriptor's `mnt_id`) including every
///    mount reachable below an excluded root (spec S1(a)).
///
/// It claims nothing about non-bind re-exports (gap G3). A missing suffix is held
/// as its deepest existing descriptor plus validated names; only
/// [`Self::materialize_runtime_state`] creates and revalidates it, and it creates
/// *from that descriptor* rather than from a second walk by name (M11).
///
/// # Why every consumer takes a capability
///
/// Each pathname Docker is given is rendered from the held route immediately
/// before spawn, after [`ProjectStaging::revalidate`], so a repository-writable
/// component cannot substitute it between check and use. Everything after the
/// last check before `ImageTarget::publish` starts is gap G2 (#851).
pub(crate) struct AdmittedStagingRoot {
    /// The admitted route: expected component identities plus the roots that must
    /// never appear on it.
    chain: RouteChain,
    /// The components still missing when admission ran.
    missing: Vec<std::ffi::OsString>,
    /// The deepest existing component's descriptor, as admission opened it: what
    /// materialization creates relative to, so no inherited name is trusted (M11).
    held: std::os::fd::OwnedFd,
}

impl std::fmt::Debug for AdmittedStagingRoot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AdmittedStagingRoot")
            .field("emitted", &self.chain.emitted)
            .field("components", &self.chain.expected.len())
            .field("missing", &self.missing)
            .finish_non_exhaustive()
    }
}

impl AdmittedStagingRoot {
    /// R19 (1)-(3): read-only descriptor admission of the effective
    /// `MSB_HOME/tmp`, before Dockerfile consent.
    pub(crate) fn for_project(
        context: &crate::config_pins::HeldContext,
        checkout: Option<&crate::project_config::CheckoutBoundary>,
    ) -> Result<Self> {
        let target = crate::msb_install::msb_home_dir()?.join("tmp");
        Self::admit(&target, Exclusions::for_project(context, checkout)?)
    }

    /// The pure admission: `target` is the absolute `MSB_HOME/tmp` the process
    /// will emit. Never creates anything.
    fn admit(target: &Path, exclusions: Exclusions) -> Result<Self> {
        admit_route(target, exclusions)
    }

    /// R19: create the missing `MSB_HOME` components and `tmp`, one edge at a time
    /// with `mkdirat`, then run today's opt-in shared-cache step on the
    /// materialized `MSB_HOME`. Called only by `BootPlan::prepare_runtime`.
    pub(crate) fn materialize_runtime_state(&self) -> Result<MaterializedRuntime> {
        // M11/R19: create relative to the descriptor admission held, not to one
        // this process reopens by name. The walk still runs — it proves the
        // route's names, control and exclusions are what admission measured — and
        // its last component must be the descriptor about to be created in.
        let walked = self.chain.revalidate()?;
        let walked = crate::host_paths::opened_dir_facts(&walked, &"the admitted staging route")?;
        let held = crate::host_paths::opened_dir_facts(&self.held, &"the held staging route")?;
        if (walked.dev, walked.ino) != (held.dev, held.ino) {
            bail!(
                "the admitted staging route no longer names the directory admission held; run the \
                 command again so it can admit this route"
            );
        }
        let mut fd = self.held.try_clone()?;
        let mut emitted = self.chain.emitted.clone();
        let mut expected = self.chain.expected.clone();
        for name in &self.missing {
            let path = emitted.join(name);
            // M11: a name admission found missing is not the directory admission
            // proved. If it exists now it appeared after that walk, so this
            // command may neither adopt it nor create beneath it; a fresh
            // invocation admits it (or refuses it) on its own facts.
            let child = create_admitted_dir(&fd, name, &emitted)?;
            let facts = crate::host_paths::opened_dir_facts(&child, &"a materialized directory")?;
            // One entry-control and exclusion proof for a directory this command
            // just created: the same one admission and every revalidation apply.
            self.chain
                .exclusions
                .check_entry(&child, &facts, &path, self.chain.euid)?;
            if facts.mode & 0o077 != 0 {
                bail!(
                    "the materialized staging directory {} is not private to this user",
                    crate::one_line::path(&path)
                );
            }
            expected.push((
                name.clone(),
                crate::host_paths::FileIdentity {
                    dev: facts.dev,
                    ino: facts.ino,
                },
            ));
            emitted = path;
            fd = child;
        }
        // R19/V6-2: the admitted `MSB_HOME` is the directory this process's
        // spelling names. The strings may differ (this route is resolved).
        let msb_home = emitted.parent().map(Path::to_path_buf).ok_or_else(|| {
            anyhow!("internal: the admitted staging route `tmp` has no parent directory")
        })?;
        let spelled = crate::msb_install::msb_home_dir()?;
        let spelled_id = crate::host_paths::identity_of_path(&spelled)
            .with_context(|| format!("stating MSB_HOME at {}", crate::one_line::path(&spelled)))?;
        let admitted_id = crate::host_paths::identity_of_path(&msb_home).with_context(|| {
            format!(
                "stating the admitted MSB_HOME at {}",
                crate::one_line::path(&msb_home)
            )
        })?;
        if admitted_id != spelled_id {
            bail!(
                "the admitted staging route's MSB_HOME is not the directory MSB_HOME names; \
                 refusing to create runtime state through it"
            );
        }
        let tmp_path = emitted.clone();
        let chain = RouteChain {
            emitted,
            expected,
            exclusions: self.chain.exclusions.clone(),
            euid: self.chain.euid,
        };
        // M11: the *complete* created chain is proved before any consumer, and
        // the shared-cache step is a consumer: it writes into this MSB_HOME.
        let tmp = chain.revalidate()?;
        crate::msb_install::configure_shared_cache(&msb_home)?;
        Ok(MaterializedRuntime {
            chain: std::sync::Arc::new(chain),
            tmp,
            tmp_path,
        })
    }
}

/// The route's expected components and the roots that must never appear on it.
#[derive(Clone)]
struct RouteChain {
    /// The emitted, symlink-free spelling of the route's last component.
    emitted: PathBuf,
    /// `(name, identity)` from `/` down to the last existing component.
    expected: Vec<(std::ffi::OsString, crate::host_paths::FileIdentity)>,
    /// Every directory this route must never reach (R19 (3), spec S1).
    exclusions: Exclusions,
    euid: u32,
}

impl RouteChain {
    /// Re-walk the emitted route by name from `/` and prove every component is
    /// still the one admission measured. Returns the last component's descriptor.
    pub(crate) fn revalidate(&self) -> Result<std::os::fd::OwnedFd> {
        use rustix::fs::{Mode, OFlags};
        let mut fd = rustix::fs::open(
            Path::new("/"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| anyhow!("the admitted staging route could not be re-walked ({error})"))?;
        // The emitted spelling of each component is the walk's own: `expected`
        // holds the resolved names from `/` down, so accumulating them rebuilds
        // the path admission emitted (and the path the caller will hand Docker).
        let mut path = PathBuf::from("/");
        for (name, expected) in &self.expected {
            let child = rustix::fs::openat(
                &fd,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| {
                anyhow!("the admitted staging route changed; refusing to use it ({error})")
            })?;
            let facts = crate::host_paths::opened_dir_facts(&child, &"an admitted component")?;
            path.push(name);
            // H5: control (owner, mode and macOS ACLs) and exclusion are proved
            // at *every* revalidation, not only when admission first looked.
            if facts.identity() != (expected.dev, expected.ino) {
                bail!(
                    "the admitted staging route changed between admission and use; refusing to \
                     hand Docker a path this launch did not admit"
                );
            }
            self.exclusions
                .check_entry(&child, &facts, &path, self.euid)?;
            fd = child;
        }
        Ok(fd)
    }
}

/// Every directory a staging route must never reach (R19 (3), spec S1): the
/// captured checkout, every enclosing Git worktree root, and the held
/// Dockerfile context.
///
/// One set, consulted by admission, materialization and every revalidation, so
/// the three cannot disagree about what "not through the checkout or context"
/// means. Three proofs, because each sees one topology:
///
/// * **identity** — a component that *is* an excluded root. On APFS a firmlink
///   preserves `(dev, ino)`, so this is the one check no macOS alias defeats;
/// * **macOS spellings** — a component *under* an excluded root reached through
///   a firmlink, whose path never carries the root's identity (spec S1(b));
/// * **Linux positions** — a component *mounted from* an excluded subtree, whose
///   filesystem-relative path (not its mount point) starts with the root's, on
///   the same device, including a mount nested below the root on another device
///   (spec S1(a)).
#[derive(Clone)]
struct Exclusions {
    identities: Vec<crate::host_paths::FileIdentity>,
    #[cfg(target_os = "macos")]
    aliases: macos_firmlinks::Aliases,
    #[cfg(target_os = "macos")]
    spellings: Vec<PathBuf>,
    #[cfg(target_os = "linux")]
    positions: linux_mounts::ExclusionPositions,
    #[cfg(target_os = "linux")]
    mounts: linux_mounts::MountTable,
}

impl Exclusions {
    /// The exclusions one project build admits against.
    fn for_project(
        context: &crate::config_pins::HeldContext,
        checkout: Option<&crate::project_config::CheckoutBoundary>,
    ) -> Result<Self> {
        let context_identity = context_identity_of(context)?;
        let mut identities: Vec<crate::host_paths::FileIdentity> = checkout
            .map_or_else(Vec::new, |boundary| boundary.identities())
            .into_iter()
            .map(|(dev, ino)| crate::host_paths::FileIdentity { dev, ino })
            .collect();
        identities.push(context_identity);
        let mut roots: Vec<PathBuf> =
            checkout.map_or_else(Vec::new, |boundary| boundary.roots().to_vec());
        // The context's spelling as the load captured it. Its *identity* is what
        // refusal finally turns on; the spelling exists so the mounts and
        // firmlinks below it can be enumerated.
        roots.push(context.path().to_path_buf());
        Self::from_roots(identities, roots)
    }

    /// The fixture constructor: caller-supplied boundary identities and roots.
    #[cfg(test)]
    fn for_test(
        context: &crate::config_pins::HeldContext,
        boundary: Vec<(u64, u64)>,
        roots: Vec<PathBuf>,
    ) -> Result<Self> {
        let mut identities: Vec<crate::host_paths::FileIdentity> = boundary
            .into_iter()
            .map(|(dev, ino)| crate::host_paths::FileIdentity { dev, ino })
            .collect();
        identities.push(context_identity_of(context)?);
        let mut roots = roots;
        roots.push(context.path().to_path_buf());
        Self::from_roots(identities, roots)
    }

    fn from_roots(
        identities: Vec<crate::host_paths::FileIdentity>,
        roots: Vec<PathBuf>,
    ) -> Result<Self> {
        #[cfg(target_os = "macos")]
        let (aliases, spellings) = macos_firmlinks::all_spellings(&roots)?;
        #[cfg(target_os = "linux")]
        let (mounts, positions) = linux_mounts::exclusion_positions(&roots)?;
        Ok(Self {
            identities,
            #[cfg(target_os = "macos")]
            aliases,
            #[cfg(target_os = "macos")]
            spellings,
            #[cfg(target_os = "linux")]
            positions,
            #[cfg(target_os = "linux")]
            mounts,
        })
    }

    /// R19 (2)-(3) and spec S1/S2 for one opened directory: its entries are
    /// controlled by this user alone, and it is not an excluded root, under one,
    /// or mounted from one. The single decision every admission, materialization
    /// and revalidation calls.
    fn check_entry(
        &self,
        fd: &std::os::fd::OwnedFd,
        facts: &crate::host_paths::OpenedDirFacts,
        path: &Path,
        euid: u32,
    ) -> Result<()> {
        let where_ = crate::one_line::path(path);
        if !crate::project_config::ancestry_controlled(facts, euid) {
            bail!("refusing to stage under {where_}: another user can write its directory entries");
        }
        #[cfg(target_os = "macos")]
        macos_acl::refuse_acl_entry_rights(fd, path)?;
        if self
            .identities
            .iter()
            .any(|identity| (identity.dev, identity.ino) == facts.identity())
        {
            bail!(
                "refusing to stage under {where_}: the route runs through the active checkout, an \
                 enclosing Git worktree, or this Dockerfile's context directory"
            );
        }
        #[cfg(target_os = "macos")]
        self.aliases.refuse_alias(path, &self.spellings)?;
        #[cfg(target_os = "linux")]
        linux_mounts::refuse_position(&self.mounts, &self.positions, fd, path)?;
        Ok(())
    }
}

/// The context directory, measured once by the load and carried to admission.
fn context_identity_of(
    context: &crate::config_pins::HeldContext,
) -> Result<crate::host_paths::FileIdentity> {
    let facts = crate::host_paths::opened_dir_facts(
        &context.fd().try_clone_to_owned()?,
        &"the held context",
    )?;
    Ok(crate::host_paths::FileIdentity {
        dev: facts.dev,
        ino: facts.ino,
    })
}

/// Create one admitted directory: `mkdirat` 0700 from the parent descriptor, then
/// reopen it with `O_NOFOLLOW` and compare. The mode is not a promise to the
/// kernel — the reopened descriptor's facts are checked by the caller.
fn create_admitted_dir(
    parent: &std::os::fd::OwnedFd,
    name: &std::ffi::OsStr,
    parent_path: &Path,
) -> Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let path = parent_path.join(name);
    match rustix::fs::mkdirat(parent, name, Mode::from_bits_truncate(0o700)) {
        Ok(()) => {}
        // M11: admission found this name missing. A name that exists now appeared
        // since that walk, so it was never admitted — refuse rather than adopt it.
        Err(rustix::io::Errno::EXIST) => bail!(
            "the staging directory {} appeared after admission; run the command again so it can \
             be admitted on its own facts",
            crate::one_line::path(&path)
        ),
        Err(error) => {
            bail!(
                "creating the admitted staging directory {}: {error}",
                crate::one_line::path(&path)
            )
        }
    }
    rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        anyhow!(
            "the admitted staging directory {} could not be opened ({error})",
            crate::one_line::path(&parent_path.join(name))
        )
    })
}

/// The admitted route, walked once: `/` to the deepest existing component, whose
/// descriptor admission keeps for the materialization that follows.
fn admit_route(target: &Path, exclusions: Exclusions) -> Result<AdmittedStagingRoot> {
    use rustix::fs::{Mode, OFlags};
    use std::collections::VecDeque;

    if !target.is_absolute() {
        bail!(
            "refusing to stage under a relative route ({}); MSB_HOME must be absolute",
            crate::one_line::path(target)
        );
    }
    let euid = crate::host_paths::current_euid();
    let root_fd = rustix::fs::open(
        Path::new("/"),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| anyhow!("the filesystem root could not be opened for staging ({error})"))?;
    // H1: the initial descriptor is a component of the route like any other, so
    // a root that is itself the checkout, the context, or a mount of one is
    // refused here rather than admitted by omission.
    let root_facts = crate::host_paths::opened_dir_facts(&root_fd, &"the filesystem root")?;
    exclusions.check_entry(&root_fd, &root_facts, Path::new("/"), euid)?;
    let mut expected: Vec<(std::ffi::OsString, crate::host_paths::FileIdentity)> = Vec::new();
    let mut emitted = PathBuf::from("/");
    let mut fd = root_fd;
    let mut queue: VecDeque<std::ffi::OsString> = VecDeque::new();
    for component in target.components() {
        match component {
            std::path::Component::Normal(name) => queue.push_back(name.to_os_string()),
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            // M9: `..` is not a name to walk. Dropping it would admit, prompt
            // for and create a *different* route than the spelling names.
            std::path::Component::ParentDir => bail!(
                "refusing to stage under {route}: a `..` component makes the emitted route differ \
                 from the directory it names; write the effective absolute path instead",
                route = crate::one_line::path(target)
            ),
            _ => bail!(
                "refusing to stage under {}: an unusable path component",
                crate::one_line::path(target)
            ),
        }
    }
    let mut hops = 0usize;
    let mut missing: Vec<std::ffi::OsString> = Vec::new();
    while let Some(name) = queue.pop_front() {
        match rustix::fs::openat(
            &fd,
            &name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(child) => {
                let facts = crate::host_paths::opened_dir_facts(&child, &"an admitted component")?;
                let path = emitted.join(&name);
                // R19 (2)-(3): control and exclusion, the same decision every
                // later revalidation repeats for this component.
                exclusions.check_entry(&child, &facts, &path, euid)?;
                expected.push((
                    name.clone(),
                    crate::host_paths::FileIdentity {
                        dev: facts.dev,
                        ino: facts.ino,
                    },
                ));
                emitted = path;
                fd = child;
            }
            Err(rustix::io::Errno::NOENT) => {
                missing.push(name);
                missing.extend(queue.drain(..));
                break;
            }
            Err(rustix::io::Errno::LOOP) | Err(rustix::io::Errno::NOTDIR) => {
                // A symlink component: follow it only when it and its parent are
                // controlled, and restart the walk along its target so the emitted
                // spelling is the resolved one.
                let stat = rustix::fs::statat(&fd, &name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                    .map_err(|error| {
                        anyhow!(
                            "the staging route component {} could not be measured ({error})",
                            crate::one_line::path(&emitted.join(&name))
                        )
                    })?;
                if rustix::fs::FileType::from_raw_mode(stat.st_mode)
                    != rustix::fs::FileType::Symlink
                {
                    bail!(
                        "refusing to stage under {}: it is not a directory",
                        crate::one_line::path(&emitted.join(&name))
                    );
                }
                if stat.st_uid != euid && stat.st_uid != 0 {
                    bail!(
                        "refusing to follow the symbolic link {}: another user owns it",
                        crate::one_line::path(&emitted.join(&name))
                    );
                }
                hops += 1;
                if hops > 40 {
                    bail!(
                        "refusing to stage under a route with too many symbolic links ({})",
                        crate::one_line::path(target)
                    );
                }
                let link = rustix::fs::readlinkat(&fd, &name, Vec::new())
                    .map_err(|error| anyhow!("reading a staging symlink ({error})"))?;
                let link = PathBuf::from(
                    <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(link.as_bytes()),
                );
                let mut restart: VecDeque<std::ffi::OsString> = VecDeque::new();
                for component in link.components() {
                    match component {
                        std::path::Component::RootDir => {}
                        std::path::Component::Normal(part) => {
                            restart.push_back(part.to_os_string());
                        }
                        _ => bail!(
                            "refusing to stage under a route whose symbolic link target is not \
                             normalized ({})",
                            crate::one_line::path(target)
                        ),
                    }
                }
                if link.is_absolute() {
                    expected.clear();
                    emitted = PathBuf::from("/");
                    fd = rustix::fs::open(
                        Path::new("/"),
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|error| {
                        anyhow!("the filesystem root could not be reopened ({error})")
                    })?;
                }
                while let Some(part) = queue.pop_front() {
                    restart.push_back(part);
                }
                queue = restart;
            }
            Err(error) => {
                bail!(
                    "refusing to stage under {}: {} ({error})",
                    crate::one_line::path(&emitted.join(&name)),
                    "a route component that cannot be opened"
                )
            }
        }
    }
    Ok(AdmittedStagingRoot {
        chain: RouteChain {
            emitted,
            expected,
            exclusions,
            euid,
        },
        missing,
        held: fd,
    })
}

/// What one materialized runtime state hands a build: the `tmp` directory's
/// descriptor and the admitted route to it.
pub(crate) struct MaterializedRuntime {
    chain: std::sync::Arc<RouteChain>,
    tmp: std::os::fd::OwnedFd,
    tmp_path: PathBuf,
}

impl MaterializedRuntime {
    /// A private 0700 `image-*` leaf holding an empty 0600 `result.tar`, created
    /// descriptor-relatively under the materialized `tmp`.
    ///
    /// M11: the route is proved **before** anything is created in it. Every
    /// `ProjectStaging` consumer revalidates, but the first of those is the call
    /// after this one, so a `tmp` displaced since materialization would already
    /// hold a leaf by then.
    pub(crate) fn stage(&self) -> Result<ProjectStaging> {
        // M11: prove the route before creating anything in it. Every
        // `ProjectStaging` consumer revalidates too, but the first of those is
        // the call after this one — by then a `tmp` displaced since
        // materialization would already hold a leaf.
        self.chain.revalidate()?;
        ProjectStaging::create(&self.tmp, &self.tmp_path, self.chain.clone())
    }

    /// The materialized `MSB_HOME/tmp` spelling; the fixtures name it.
    #[cfg(test)]
    pub(crate) fn tmp_path(&self) -> &Path {
        &self.tmp_path
    }
}

/// The project route's private staging leaf: agent-vm's own 0700 directory
/// inside the materialized runtime state.
///
/// Every pathname Docker is given (`-f`, `--metadata-file`, and the archive
/// `publish` imports) is rendered from this leaf after the chain is revalidated,
/// and the leaf is removed on drop. The original Dockerfile path is never
/// re-read: [`Self::write_dockerfile`] stages the approved buffer once
/// (ADR-0087 §5).
pub(crate) struct ProjectStaging {
    chain: std::sync::Arc<RouteChain>,
    tmp: std::os::fd::OwnedFd,
    leaf: std::os::fd::OwnedFd,
    /// The leaf's identity, so every reopen can prove it is still this leaf and
    /// not a same-user 0700 replacement (H3/H4).
    leaf_identity: crate::host_paths::FileIdentity,
    leaf_name: std::ffi::OsString,
    leaf_path: PathBuf,
    dockerfile_path: PathBuf,
    metadata_path: PathBuf,
    archive: std::fs::File,
    archive_path: PathBuf,
    archive_identity: crate::host_paths::FileIdentity,
}

impl ProjectStaging {
    fn create(
        tmp: &std::os::fd::OwnedFd,
        tmp_path: &Path,
        chain: std::sync::Arc<RouteChain>,
    ) -> Result<Self> {
        use rustix::fs::{Mode, OFlags};
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        // L2: the fallible work that does not need the leaf happens before it is
        // created, so the rollback below has to undo less.
        let tmp = tmp.try_clone()?;
        let mut leaf = None;
        for _ in 0..64 {
            let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let name = std::ffi::OsString::from(format!("image-{}-{serial}", std::process::id()));
            match rustix::fs::mkdirat(&tmp, &name, Mode::from_bits_truncate(0o700)) {
                Ok(()) => {
                    leaf = Some(name);
                    break;
                }
                Err(rustix::io::Errno::EXIST) => continue,
                Err(error) => {
                    bail!(
                        "creating image staging under {}: {error}",
                        crate::one_line::path(tmp_path)
                    )
                }
            }
        }
        let leaf_name =
            leaf.ok_or_else(|| anyhow!("creating image staging: no unused leaf name was found"))?;
        // L2: from this instant the name exists, so a failure on any later step
        // of construction must remove it — the leaf's own entries first, once
        // there are any. The guard is disarmed only once `Self` owns everything.
        let mut guard = LeafCleanup::new(&tmp, leaf_name.clone());
        guard.install(
            rustix::fs::openat(
                &tmp,
                &leaf_name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| anyhow!("opening the image staging leaf ({error})"))?,
        );
        let facts = crate::host_paths::opened_dir_facts(guard.leaf(), &"the image staging leaf")?;
        if facts.uid != crate::host_paths::current_euid() || facts.mode & 0o077 != 0 {
            bail!("the image staging leaf is not a private directory of this user");
        }
        chain.exclusions.check_entry(
            guard.leaf(),
            &facts,
            &tmp_path.join(&leaf_name),
            chain.euid,
        )?;
        let leaf_identity = crate::host_paths::FileIdentity {
            dev: facts.dev,
            ino: facts.ino,
        };
        let leaf_path = tmp_path.join(&leaf_name);
        let archive_path = leaf_path.join("result.tar");
        let archive = rustix::fs::openat(
            guard.leaf(),
            "result.tar",
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|error| {
            anyhow!(
                "creating staged archive {}: {error}",
                crate::one_line::path(&archive_path)
            )
        })?;
        let archive = std::fs::File::from(archive);
        let archive_identity = crate::host_paths::identity_of_file(&archive)?;
        // A test-only seam for the one failure this constructor can meet only on
        // a filesystem error: it exercises the rollback of a leaf that already
        // holds `result.tar` (L2).
        #[cfg(test)]
        injected_construction_failure()?;
        // Every fallible step is done, so the name is owned from here on.
        let leaf = guard.finish();
        drop(guard);
        Ok(Self {
            chain,
            tmp,
            leaf,
            leaf_identity,
            leaf_name,
            leaf_path: leaf_path.clone(),
            dockerfile_path: leaf_path.join("Dockerfile"),
            metadata_path: leaf_path.join("metadata.json"),
            archive,
            archive_path,
            archive_identity,
        })
    }

    /// Revalidate the admitted chain and reopen this leaf, so every consumer
    /// starts from the descriptor it checked.
    fn revalidated_leaf(&self) -> Result<std::os::fd::OwnedFd> {
        revalidate_leaf(
            &self.chain,
            &self.leaf_name,
            &self.leaf_path,
            self.leaf_identity,
        )
    }

    /// The approved bytes as a 0600 file named `Dockerfile` in the leaf.
    ///
    /// Named exactly that on purpose: a per-Dockerfile `<name>.dockerignore` is
    /// therefore not found, while the context root's `.dockerignore` still
    /// applies (USAGE documents the consequence).
    pub(crate) fn write_dockerfile(&self, bytes: &[u8]) -> Result<StagedDockerfile> {
        use rustix::fs::{Mode, OFlags};
        let leaf = self.revalidated_leaf()?;
        let fd = rustix::fs::openat(
            &leaf,
            "Dockerfile",
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|error| {
            anyhow!(
                "creating the staged Dockerfile {} ({error})",
                crate::one_line::path(&self.dockerfile_path)
            )
        })?;
        let mut file = std::fs::File::from(fd);
        file.write_all(bytes).map_err(|error| {
            anyhow!(
                "writing the staged Dockerfile {} ({error})",
                crate::one_line::path(&self.dockerfile_path)
            )
        })?;
        file.flush().map_err(|error| {
            anyhow!(
                "flushing the staged Dockerfile {} ({error})",
                crate::one_line::path(&self.dockerfile_path)
            )
        })?;
        let identity = crate::host_paths::identity_of_file(&file)?;
        drop(file);
        Ok(StagedDockerfile {
            chain: self.chain.clone(),
            leaf_name: self.leaf_name.clone(),
            leaf_path: self.leaf_path.clone(),
            leaf_identity: self.leaf_identity,
            path: self.dockerfile_path.clone(),
            identity,
        })
    }

    /// The probe's `--metadata-file`: inside the leaf, so it is as private as the
    /// archive. Not created here — buildx writes it only after a successful build.
    pub(crate) fn metadata_arg(&self) -> Result<PathBuf> {
        self.revalidated_leaf()?;
        Ok(self.metadata_path.clone())
    }

    /// A duplicate of the held archive handle for the export's stdout.
    pub(crate) fn export_writer(&self) -> Result<std::fs::File> {
        self.revalidated_leaf()?;
        self.archive
            .try_clone()
            .context("duplicating the staged archive handle for Docker's stdout")
    }

    /// After the child exits. Outer `Err`: the staging chain no longer matches,
    /// which is a build error, never recoverable. Inner `Err`: only a metadata
    /// open/type/ownership/size/parse failure — the existing recoverable probe
    /// result, which makes the build export instead.
    #[allow(clippy::type_complexity)]
    pub(crate) fn read_probe_metadata(
        &self,
    ) -> Result<std::result::Result<Vec<u8>, crate::image_build::ProbeUnreported>> {
        use crate::image_build::ProbeUnreported;
        use rustix::fs::{Mode, OFlags};
        let leaf = self.revalidated_leaf()?;
        let opened = rustix::fs::openat(
            &leaf,
            "metadata.json",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        );
        let fd = match opened {
            Ok(fd) => fd,
            Err(error) => {
                return Ok(Err(ProbeUnreported::Unreadable(std::io::Error::from(
                    error,
                ))));
            }
        };
        let facts = match crate::host_paths::fd_facts(&fd, &"the probe metadata") {
            Ok(facts) => facts,
            Err(error) => {
                return Ok(Err(ProbeUnreported::Unreadable(std::io::Error::other(
                    format!("{error:#}"),
                ))));
            }
        };
        if rustix::fs::FileType::from_raw_mode(facts.mode) != rustix::fs::FileType::RegularFile
            || facts.uid != crate::host_paths::current_euid()
        {
            return Ok(Err(ProbeUnreported::Unreadable(std::io::Error::other(
                "the probe metadata is not a regular file of this user",
            ))));
        }
        if facts.size > 64 * 1024 {
            return Ok(Err(ProbeUnreported::Unreadable(std::io::Error::other(
                "the probe metadata is larger than 64 KiB",
            ))));
        }
        let mut file = std::fs::File::from(fd);
        let mut bytes = Vec::new();
        use std::io::Read as _;
        match std::io::Read::by_ref(&mut file)
            .take(64 * 1024)
            .read_to_end(&mut bytes)
        {
            Ok(_) => Ok(Ok(bytes)),
            Err(error) => Ok(Err(ProbeUnreported::Unreadable(error))),
        }
    }

    /// Revalidate the chain after a child exited, before its output is believed.
    pub(crate) fn revalidate_for_build(&self) -> Result<()> {
        self.revalidated_leaf().map(|_| ())
    }

    /// Revalidate the chain and `result.tar`'s recorded identity, then render the
    /// path `ImageTarget::publish` imports. Everything after that call starts is
    /// accepted gap G2 (#851).
    pub(crate) fn archive_for_publish(&self) -> Result<PathBuf> {
        use rustix::fs::{Mode, OFlags};
        let leaf = self.revalidated_leaf()?;
        // H4: the file `publish` will open is the *pathname* `result.tar`, not the
        // still-open output descriptor — an fd's identity is unchanged by a
        // replacement of the name. Opening it relative to the leaf that was just
        // proved, without following a link, and comparing type, owner, size and
        // identity is the last check before the importer opens it.
        let opened = rustix::fs::openat(
            &leaf,
            "result.tar",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            anyhow!(
                "the staged archive {} could not be reopened ({error}); refusing to import it",
                crate::one_line::path(&self.archive_path)
            )
        })?;
        let facts = crate::host_paths::fd_facts(&opened, &"the staged archive")?;
        let replaced = || {
            anyhow!(
                "the staged archive {} is not the file this build created; refusing to import it",
                crate::one_line::path(&self.archive_path)
            )
        };
        if rustix::fs::FileType::from_raw_mode(facts.mode) != rustix::fs::FileType::RegularFile
            || facts.uid != crate::host_paths::current_euid()
            || (facts.dev, facts.ino) != (self.archive_identity.dev, self.archive_identity.ino)
        {
            return Err(replaced());
        }
        Ok(self.archive_path.clone())
    }
}

/// Linux bind-mount exclusion (R19 (3), spec S1(a)): a component's
/// filesystem-relative path, from `/proc/self/mountinfo` via the descriptor's
/// `mnt_id`, must not equal or lie under an excluded root's filesystem-relative
/// path on the same device.
///
/// Reading the mount's `root` field (not just the mount point) is what catches a
/// bind of a checkout **descendant that is itself a nested mount**: its
/// filesystem-relative path still starts with the checkout's.
#[cfg(target_os = "linux")]
mod linux_mounts {
    use super::*;
    use std::os::fd::AsRawFd as _;

    /// One filesystem position: `(device major, device minor,
    /// filesystem-relative root)`. Two paths with the same position are the same
    /// directory however they are spelled.
    pub(super) type Position = (u32, u32, PathBuf);

    /// The positions that staging must refuse to enter.
    pub(super) type ExclusionPositions = Vec<Position>;

    /// One `/proc/self/mountinfo` line, reduced to what exclusion reads.
    #[derive(Clone)]
    struct MountEntry {
        id: u64,
        /// `major:minor`, as the `st_dev` comparison needs it.
        dev: (u32, u32),
        root: PathBuf,
        mount_point: PathBuf,
    }

    #[derive(Clone)]
    pub(super) struct MountTable {
        entries: Vec<MountEntry>,
    }

    impl MountTable {
        pub(super) fn read() -> Result<Self> {
            let text = std::fs::read("/proc/self/mountinfo").map_err(|error| {
                anyhow!(
                    "the staging route's mounts could not be read (/proc/self/mountinfo: {error}); \
                     refusing to stage under a route whose boundary cannot be established"
                )
            })?;
            Self::parse(&String::from_utf8_lossy(&text))
        }

        pub(super) fn parse(text: &str) -> Result<Self> {
            let mut entries = Vec::new();
            for line in text.lines() {
                let fields: Vec<&str> = line.split(' ').collect();
                if fields.len() < 5 {
                    continue;
                }
                let Ok(id) = fields[0].parse::<u64>() else {
                    continue;
                };
                let Some((major, minor)) = fields[2].split_once(':') else {
                    continue;
                };
                let (Ok(major), Ok(minor)) = (major.parse::<u32>(), minor.parse::<u32>()) else {
                    continue;
                };
                entries.push(MountEntry {
                    id,
                    dev: (major, minor),
                    root: PathBuf::from(unescape(fields[3])),
                    mount_point: PathBuf::from(unescape(fields[4])),
                });
            }
            if entries.is_empty() {
                bail!("/proc/self/mountinfo named no mounts; refusing to stage");
            }
            Ok(Self { entries })
        }

        /// The `(device, filesystem-relative path)` of an opened component.
        pub(super) fn position(
            &self,
            fd: &std::os::fd::OwnedFd,
            emitted: &Path,
        ) -> Result<Position> {
            let id = mount_id(fd)?;
            let entry = self.entries.iter().find(|entry| entry.id == id).ok_or_else(|| {
                anyhow!(
                    "the staging route component {} has no mount entry (mnt_id {id}); refusing to \
                     stage under a route whose boundary cannot be established",
                    crate::one_line::path(emitted)
                )
            })?;
            let rest = emitted.strip_prefix(&entry.mount_point).map_err(|_| {
                anyhow!(
                    "the staging route component {} is not below its own mount point; refusing to \
                     stage",
                    crate::one_line::path(emitted)
                )
            })?;
            Ok((entry.dev.0, entry.dev.1, entry.root.join(rest)))
        }

        /// Whether `path` is mounted at or below `root`.
        fn reachable_below(&self, path: &Path, root: &Path) -> bool {
            path == root || path.starts_with(root)
        }
    }

    /// The same position for a path that is not open (an excluded root).
    pub(super) fn position_of_path(table: &MountTable, path: &Path) -> Result<Position> {
        let mut best: Option<&MountEntry> = None;
        for entry in &table.entries {
            if path.starts_with(&entry.mount_point)
                && best.is_none_or(|best| {
                    entry.mount_point.components().count() > best.mount_point.components().count()
                })
            {
                best = Some(entry);
            }
        }
        let entry = best.ok_or_else(|| {
            anyhow!(
                "the checkout boundary {} has no mount entry; refusing to stage under a route \
                 whose boundary cannot be established",
                crate::one_line::path(path)
            )
        })?;
        let rest = path
            .strip_prefix(&entry.mount_point)
            .unwrap_or(Path::new(""));
        Ok((entry.dev.0, entry.dev.1, entry.root.join(rest)))
    }

    /// The `mnt_id` of one open descriptor.
    fn mount_id(fd: &std::os::fd::OwnedFd) -> Result<u64> {
        let path = format!("/proc/self/fdinfo/{}", fd.as_raw_fd());
        let text = std::fs::read_to_string(&path)
            .map_err(|error| anyhow!("reading {path} for the staging route's mount ({error})"))?;
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("mnt_id:")
                && let Ok(id) = value.trim().parse::<u64>()
            {
                return Ok(id);
            }
        }
        bail!(
            "{path} names no mnt_id; refusing to stage under a route whose boundary cannot be established"
        )
    }

    /// The exclusion positions of every root: the root itself, and every mount
    /// reachable below it.
    ///
    /// H1 (spec S1(a)): a directory inside a *nested* mount below a checkout or
    /// context root lives on another device with a different filesystem-relative
    /// root, so the root's own position cannot see a bind of one. Adding each
    /// such mount's own `(device, root)` position does, whatever the mount point
    /// is spelled: a nested mount is inside the excluded subtree by definition.
    pub(super) fn exclusion_positions(
        roots: &[PathBuf],
    ) -> Result<(MountTable, ExclusionPositions)> {
        let table = MountTable::read()?;
        let positions = exclusion_positions_with(&table, roots)?;
        Ok((table, positions))
    }

    /// The same positions from an already-parsed table, so the topology is
    /// testable without this host's mounts.
    pub(super) fn exclusion_positions_with(
        table: &MountTable,
        roots: &[PathBuf],
    ) -> Result<ExclusionPositions> {
        let mut positions = Vec::new();
        for root in roots {
            positions.push(position_of_path(table, root)?);
            for entry in &table.entries {
                if table.reachable_below(&entry.mount_point, root) {
                    positions.push((entry.dev.0, entry.dev.1, entry.root.clone()));
                }
            }
        }
        Ok(positions)
    }

    /// The pure decision: a component at or under an excluded position on the
    /// same device.
    pub(super) fn is_refused(component: &Position, exclusions: &[Position]) -> bool {
        let (major, minor, relative) = component;
        exclusions
            .iter()
            .any(|(excluded_major, excluded_minor, excluded)| {
                (major, minor) == (excluded_major, excluded_minor)
                    && (relative == excluded || relative.starts_with(excluded))
            })
    }

    /// Refuse a component that lies at or under an excluded position.
    pub(super) fn refuse_position(
        table: &MountTable,
        positions: &[Position],
        fd: &std::os::fd::OwnedFd,
        emitted: &Path,
    ) -> Result<()> {
        let position = table.position(fd, emitted)?;
        if is_refused(&position, positions) {
            bail!(
                "refusing to stage under {}: it is a bind mount of the active checkout, an \
                 enclosing Git worktree, or this Dockerfile's context (or a directory inside one)",
                crate::one_line::path(emitted)
            );
        }
        Ok(())
    }

    /// mountinfo escapes space, tab, newline and backslash as `\ooo`.
    fn unescape(field: &str) -> String {
        let bytes = field.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'\\'
                && index + 3 < bytes.len()
                && bytes[index + 1..index + 4].iter().all(u8::is_ascii_digit)
            {
                let octal = &field[index + 1..index + 4];
                if let Ok(value) = u8::from_str_radix(octal, 8) {
                    out.push(value);
                    index += 4;
                    continue;
                }
            }
            out.push(bytes[index]);
            index += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }
}

/// macOS APFS firmlinks (spec S1(b)): the Data volume is mounted at
/// `/System/Volumes/Data` *and* firmlinked into fixed directories of the System
/// volume, so `/Users` and `/System/Volumes/Data/Users` are one directory with
/// two spellings and one `(dev, ino)`.
///
/// Comparing identities alone catches a route that *is* an excluded root but not
/// one that reaches a **descendant** of it through a firmlink: with
/// `/System/Volumes/Data` excluded, a route under `/Users/...` never carries that
/// root's identity, yet it is inside it. So every excluded root and every route
/// component is compared in both spellings. A firmlink table that cannot be read
/// refuses the admission: exclusion that cannot be established is not established.
#[cfg(target_os = "macos")]
mod macos_firmlinks {
    use super::*;

    const DATA: &str = "/System/Volumes/Data";
    /// The kernel's firmlink table: `/mount-point<TAB>volume-relative-target`.
    const TABLE: &str = "/usr/share/firmlinks";

    #[derive(Clone)]
    pub(super) struct Aliases {
        /// `(mount point, Data-volume spelling)` per firmlink.
        pairs: Vec<(PathBuf, PathBuf)>,
    }

    impl Aliases {
        pub(super) fn read() -> Result<Self> {
            let text = std::fs::read_to_string(TABLE).map_err(|error| {
                anyhow!(
                    "{TABLE} could not be read ({error}); refusing to stage under a route whose \
                     checkout and context exclusion cannot be established across APFS firmlinks"
                )
            })?;
            let mut pairs = Vec::new();
            for line in text.lines() {
                let Some((mount_point, target)) = line.split_once('\t') else {
                    continue;
                };
                if !mount_point.starts_with('/') || target.is_empty() {
                    continue;
                }
                pairs.push((PathBuf::from(mount_point), Path::new(DATA).join(target)));
            }
            if pairs.is_empty() {
                bail!(
                    "{TABLE} named no firmlinks; refusing to stage under a route whose checkout \
                     and context exclusion cannot be established"
                );
            }
            Ok(Self { pairs })
        }

        /// Every spelling of `path`: the path itself, plus the Data-volume
        /// spelling of the same directory when the path is at or under a
        /// firmlink mount point. `/System/Volumes/Data` itself is already the
        /// Data volume's spelling.
        pub(super) fn spellings(&self, path: &Path) -> Vec<PathBuf> {
            let mut out = vec![path.to_path_buf()];
            for (mount_point, target) in &self.pairs {
                if let Ok(rest) = path.strip_prefix(mount_point) {
                    out.push(target.join(rest));
                }
            }
            out
        }
    }

    /// The firmlink table and the spellings of every excluded root, read once
    /// per admission and carried with the exclusions every revalidation repeats.
    pub(super) fn all_spellings(roots: &[PathBuf]) -> Result<(Aliases, Vec<PathBuf>)> {
        let aliases = Aliases::read()?;
        let mut out = Vec::new();
        for root in roots {
            for spelling in aliases.spellings(root) {
                if !out.contains(&spelling) {
                    out.push(spelling);
                }
            }
        }
        Ok((aliases, out))
    }

    impl Aliases {
        /// Refuse a component that is, or is under, an excluded root in any
        /// spelling.
        pub(super) fn refuse_alias(&self, path: &Path, excluded: &[PathBuf]) -> Result<()> {
            for spelling in self.spellings(path) {
                if excluded
                    .iter()
                    .any(|root| spelling == *root || spelling.starts_with(root))
                {
                    bail!(
                        "refusing to stage under {}: the route runs through the active checkout, \
                         an enclosing Git worktree, or this Dockerfile's context directory",
                        crate::one_line::path(path)
                    );
                }
            }
            Ok(())
        }
    }
}

/// macOS extended ACLs (spec S2): `ancestry_controlled` sees only uid and mode,
/// but an extended ACL can grant directory-entry rights (`add_file`,
/// `add_subdirectory`, `delete`, `delete_child`) independently of the mode bits.
///
/// Fail closed: an ACL that cannot be read, or that grants any of those rights,
/// refuses the component. This is deliberately conservative — owner-and-mode
/// alone cannot prove the invoking user or root controls a path entry.
#[cfg(target_os = "macos")]
mod macos_acl {
    use super::*;

    type AclT = *mut std::ffi::c_void;
    type AclEntryT = *mut std::ffi::c_void;
    type AclPermsetT = *mut std::ffi::c_void;

    unsafe extern "C" {
        fn acl_get_fd(fd: std::ffi::c_int) -> AclT;
        fn acl_get_entry(
            acl: AclT,
            entry_id: std::ffi::c_int,
            entry: *mut AclEntryT,
        ) -> std::ffi::c_int;
        fn acl_get_tag_type(entry: AclEntryT, tag: *mut std::ffi::c_int) -> std::ffi::c_int;
        fn acl_get_permset(entry: AclEntryT, permset: *mut AclPermsetT) -> std::ffi::c_int;
        fn acl_get_perm_np(permset: AclPermsetT, perm: std::ffi::c_int) -> std::ffi::c_int;
        fn acl_free(object: *mut std::ffi::c_void) -> std::ffi::c_int;
    }

    const ACL_FIRST_ENTRY: std::ffi::c_int = 0;
    const ACL_NEXT_ENTRY: std::ffi::c_int = -1;
    const ACL_EXTENDED_ALLOW: std::ffi::c_int = 1;
    /// `ACL_ADD_FILE`/`ACL_WRITE_DATA`, `ACL_ADD_SUBDIRECTORY`/`ACL_APPEND_DATA`,
    /// `ACL_DELETE`, `ACL_DELETE_CHILD` — one bit each, as `sys/acl.h` spells them.
    const ENTRY_RIGHTS: [std::ffi::c_int; 4] = [1 << 2, 1 << 5, 1 << 4, 1 << 6];

    /// Refuse a directory whose extended ACL grants any directory-entry right.
    pub(super) fn refuse_acl_entry_rights(fd: &std::os::fd::OwnedFd, path: &Path) -> Result<()> {
        use std::os::fd::AsRawFd as _;
        // SAFETY: `acl_get_fd` only reads the descriptor's ACL; every returned
        // object is released with `acl_free` below.
        let acl = unsafe { acl_get_fd(fd.as_raw_fd()) };
        if acl.is_null() {
            // macOS reports "this object has no extended ACL" as a null result
            // with `ENOENT`; any other errno is a read we cannot vouch for.
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
            bail!(
                "refusing to stage under {}: its extended ACL could not be read ({error}), so \
                 control of its directory entries cannot be established",
                crate::one_line::path(path)
            );
        }
        let mut entry: AclEntryT = std::ptr::null_mut();
        let mut granted = false;
        let mut failed = false;
        let mut next = ACL_FIRST_ENTRY;
        loop {
            // SAFETY: `acl` is the live object from `acl_get_fd`; `entry` is
            // written by the call and stays owned by `acl`.
            let kind = unsafe { acl_get_entry(acl, next, &mut entry) };
            // macOS returns 0 for an entry and -1 otherwise; the *only* -1 that
            // means "clean end of the list" is `EINVAL` on an `ACL_NEXT_ENTRY`
            // walk past the last entry (`man 3 acl_get_entry`). Every other -1 —
            // including the first call failing — is an ACL this process cannot
            // vouch for, and reading it as completion would accept a directory
            // whose entries another user may control (H5).
            if kind == 0 {
                // An entry was returned; read it below.
            } else if next == ACL_NEXT_ENTRY
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL)
            {
                break;
            } else {
                failed = true;
                break;
            }
            next = ACL_NEXT_ENTRY;
            let mut tag: std::ffi::c_int = 0;
            // SAFETY: `entry` is a live entry of `acl`.
            let tagged = unsafe { acl_get_tag_type(entry, &mut tag) } == 0;
            if !tagged {
                failed = true;
                break;
            }
            if tag != ACL_EXTENDED_ALLOW {
                continue;
            }
            let mut permset: AclPermsetT = std::ptr::null_mut();
            // SAFETY: as above; `permset` stays owned by the entry.
            if unsafe { acl_get_permset(entry, &mut permset) } != 0 {
                failed = true;
                break;
            }
            for perm in ENTRY_RIGHTS {
                // SAFETY: `permset` belongs to the live entry. 1 is granted, 0 is
                // not, and -1 is an error that must not read as absence.
                match unsafe { acl_get_perm_np(permset, perm) } {
                    1 => granted = true,
                    0 => {}
                    _ => {
                        failed = true;
                        break;
                    }
                }
            }
            if failed {
                break;
            }
        }
        // SAFETY: `acl` came from `acl_get_fd` and is released once.
        unsafe {
            acl_free(acl);
        }
        if failed {
            bail!(
                "refusing to stage under {}: its extended ACL could not be read, so control of its \
                 directory entries cannot be established",
                crate::one_line::path(path)
            );
        }
        if granted {
            bail!(
                "refusing to stage under {}: its extended ACL grants directory-entry rights to \
                 someone other than the mode bits decide",
                crate::one_line::path(path)
            );
        }
        Ok(())
    }
}

impl Drop for ProjectStaging {
    /// Descriptor-relative cleanup: the leaf's entries, then the leaf — and the
    /// name only while it still denotes the leaf this staging created, so a
    /// replacement at that name is never removed (H3).
    fn drop(&mut self) {
        for name in ["Dockerfile", "metadata.json", "result.tar"] {
            let _ = rustix::fs::unlinkat(&self.leaf, name, rustix::fs::AtFlags::empty());
        }
        if self.still_held() {
            let _ =
                rustix::fs::unlinkat(&self.tmp, &self.leaf_name, rustix::fs::AtFlags::REMOVEDIR);
        }
    }
}

impl ProjectStaging {
    /// Whether the leaf name still denotes the leaf this staging created.
    fn still_held(&self) -> bool {
        use rustix::fs::{Mode, OFlags};
        let Ok(opened) = rustix::fs::openat(
            &self.tmp,
            &self.leaf_name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return false;
        };
        crate::host_paths::opened_dir_facts(&opened, &"the image staging leaf").is_ok_and(|facts| {
            (facts.dev, facts.ino) == (self.leaf_identity.dev, self.leaf_identity.ino)
        })
    }
}

/// Revalidate the admitted chain and reopen the leaf by name, proving identity,
/// control and exclusion — the one check every rendered pathname starts from
/// (H3/H5). Shared by [`ProjectStaging`] and [`StagedDockerfile`], so a `-f`
/// render cannot be weaker than the archive or metadata renders.
fn revalidate_leaf(
    chain: &RouteChain,
    leaf_name: &std::ffi::OsStr,
    leaf_path: &Path,
    leaf_identity: crate::host_paths::FileIdentity,
) -> Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let tmp = chain.revalidate()?;
    let leaf = rustix::fs::openat(
        &tmp,
        leaf_name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        anyhow!(
            "the image staging leaf {} could not be reopened ({error}); refusing to use it",
            crate::one_line::path(leaf_path)
        )
    })?;
    let facts = crate::host_paths::opened_dir_facts(&leaf, &"the image staging leaf")?;
    // H3: owner and mode alone cannot tell this leaf from a same-user 0700
    // directory substituted for it, so the identity is compared as well — and a
    // mismatch is fatal, never a probe miss.
    if (facts.dev, facts.ino) != (leaf_identity.dev, leaf_identity.ino) {
        bail!(
            "the image staging leaf {} was replaced; refusing to use it",
            crate::one_line::path(leaf_path)
        );
    }
    if facts.uid != crate::host_paths::current_euid() || facts.mode & 0o077 != 0 {
        bail!("the image staging leaf is not a private directory of this user");
    }
    chain
        .exclusions
        .check_entry(&leaf, &facts, leaf_path, chain.euid)?;
    Ok(leaf)
}

/// The staged Dockerfile: the only way `-f` is ever rendered (M14/R19).
///
/// [`ProjectStaging::write_dockerfile`] writes the approved bytes once and returns
/// this; each spawn asks it for the pathname afresh, which re-proves the leaf and
/// then the entry itself — regular file, this user, the identity the write
/// recorded. A caller therefore holds a capability, not a value it could keep,
/// reorder or reuse after the staging it came from moved.
pub(crate) struct StagedDockerfile {
    chain: std::sync::Arc<RouteChain>,
    leaf_name: std::ffi::OsString,
    leaf_path: PathBuf,
    leaf_identity: crate::host_paths::FileIdentity,
    path: PathBuf,
    /// The identity of the file the staged bytes were written to.
    identity: crate::host_paths::FileIdentity,
}

impl StagedDockerfile {
    /// Re-prove the leaf and the entry, then the pathname one spawn passes to
    /// `-f`.
    pub(crate) fn render(&self) -> Result<PathBuf> {
        use rustix::fs::{Mode, OFlags};
        let leaf = revalidate_leaf(
            &self.chain,
            &self.leaf_name,
            &self.leaf_path,
            self.leaf_identity,
        )?;
        let opened = rustix::fs::openat(
            &leaf,
            "Dockerfile",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            anyhow!(
                "the staged Dockerfile {} could not be reopened ({error}); refusing to build \
                 with it",
                crate::one_line::path(&self.path)
            )
        })?;
        let facts = crate::host_paths::fd_facts(&opened, &"the staged Dockerfile")?;
        if rustix::fs::FileType::from_raw_mode(facts.mode) != rustix::fs::FileType::RegularFile
            || facts.uid != crate::host_paths::current_euid()
            || (facts.dev, facts.ino) != (self.identity.dev, self.identity.ino)
        {
            bail!(
                "the staged Dockerfile {} was replaced; refusing to build with it",
                crate::one_line::path(&self.path)
            );
        }
        Ok(self.path.clone())
    }
}

/// Remove a staging leaf whose construction did not complete (L2).
///
/// The name exists from `mkdirat` on, so any later failure must remove what this
/// construction created in it — a bare `rmdir` leaves a non-empty leaf behind —
/// and must remove the name only while it still denotes the leaf this
/// construction opened (H3). The guard owns the leaf descriptor until [`Self::finish`],
/// so it can act on exactly that directory.
struct LeafCleanup<'a> {
    tmp: &'a std::os::fd::OwnedFd,
    name: std::ffi::OsString,
    /// The leaf, once opened.
    leaf: Option<std::os::fd::OwnedFd>,
    armed: bool,
}

impl<'a> LeafCleanup<'a> {
    fn new(tmp: &'a std::os::fd::OwnedFd, name: std::ffi::OsString) -> Self {
        Self {
            tmp,
            name,
            leaf: None,
            armed: true,
        }
    }

    fn install(&mut self, leaf: std::os::fd::OwnedFd) {
        self.leaf = Some(leaf);
    }

    /// The leaf this construction owns; every later step opens relative to it.
    fn leaf(&self) -> &std::os::fd::OwnedFd {
        self.leaf
            .as_ref()
            .expect("the staging leaf is installed before it is used")
    }

    /// Hand the leaf over to the constructed value and disarm the rollback.
    fn finish(&mut self) -> std::os::fd::OwnedFd {
        self.armed = false;
        self.leaf
            .take()
            .expect("the staging leaf is installed before it is handed over")
    }

    /// Whether the name still denotes this leaf, so a replacement is never
    /// removed.
    fn still_held(&self, leaf: &std::os::fd::OwnedFd) -> bool {
        let Ok(facts) = crate::host_paths::opened_dir_facts(leaf, &"the image staging leaf") else {
            return false;
        };
        rustix::fs::statat(self.tmp, &self.name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).is_ok_and(
            |stat| {
                #[allow(clippy::useless_conversion)]
                let dev = u64::try_from(stat.st_dev).unwrap_or(0);
                (dev, stat.st_ino) == (facts.dev, facts.ino)
            },
        )
    }
}

impl Drop for LeafCleanup<'_> {
    /// Descriptor-relative rollback, mirroring [`ProjectStaging`]'s drop.
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        match &self.leaf {
            Some(leaf) => {
                // The entries this construction can have created in it. Unlinking
                // an absent name is the error this ignores, not a second failure.
                let _ = rustix::fs::unlinkat(leaf, "result.tar", rustix::fs::AtFlags::empty());
                if self.still_held(leaf) {
                    let _ =
                        rustix::fs::unlinkat(self.tmp, &self.name, rustix::fs::AtFlags::REMOVEDIR);
                }
            }
            // The leaf was never opened, so nothing was created inside it.
            None => {
                let _ = rustix::fs::unlinkat(self.tmp, &self.name, rustix::fs::AtFlags::REMOVEDIR);
            }
        }
    }
}

// Test-only: fail a construction after `result.tar` exists. The filesystem
// errors that reach that point cannot be provoked portably, and an empty-leaf
// rollback proves nothing about a non-empty one (L2). Thread-local, so no other
// test's construction can consume it.
#[cfg(test)]
thread_local! {
    static INJECT_CONSTRUCTION_FAILURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn injected_construction_failure() -> Result<()> {
    INJECT_CONSTRUCTION_FAILURE.with(|flag| {
        if flag.replace(false) {
            bail!("injected: a staging construction failed after creating the archive")
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    fn identity(path: &Path) -> crate::host_paths::FileIdentity {
        crate::host_paths::identity_of_path(path).unwrap()
    }

    /// Admit with caller-supplied fixture exclusions: no checkout boundary, and
    /// `context` as the held context.
    fn admit_with(
        target: &Path,
        context: &crate::config_pins::HeldContext,
        boundary: Vec<(u64, u64)>,
        roots: Vec<PathBuf>,
    ) -> Result<AdmittedStagingRoot> {
        AdmittedStagingRoot::admit(target, Exclusions::for_test(context, boundary, roots)?)
    }

    /// A staging leaf under `root`, created the production way: admit the route
    /// with the real walk, then create descriptor-relatively.
    fn staging_in(root: &Path, context: &crate::config_pins::HeldContext) -> ProjectStaging {
        let admitted = admit_with(root, context, Vec::new(), Vec::new()).unwrap();
        let chain = std::sync::Arc::new(admitted.chain.clone());
        let tmp = admitted.chain.revalidate().unwrap();
        ProjectStaging::create(&tmp, root, chain).unwrap()
    }

    /// The context a fixture admits against: an unrelated directory.
    fn unrelated_context(root: &Path) -> crate::config_pins::HeldContext {
        let context = root.join("context");
        std::fs::create_dir_all(&context).unwrap();
        crate::config_pins::HeldContext::new(std::fs::File::open(&context).unwrap().into(), context)
    }

    #[test]
    fn admission_emits_the_walked_route_and_admits_an_unrelated_root() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let target = root.path().join("state/msb-home/tmp");
        let admitted = admit_with(&target, &context, Vec::new(), Vec::new()).unwrap();
        // R19 (1): the emitted route is the walked one. On macOS `$TMPDIR` is
        // spelled `/var/folders/...` and walks to `/private/var/folders/...`.
        assert_eq!(admitted.chain.emitted, root.path().canonicalize().unwrap());
        #[cfg(target_os = "macos")]
        if target.starts_with("/var/") {
            assert!(
                admitted.chain.emitted.starts_with("/private/var/"),
                "the emitted route is the resolved one: {}",
                crate::one_line::path(&admitted.chain.emitted)
            );
            assert_ne!(admitted.chain.emitted, root.path());
        }
        // The unrelated route is admitted, and the missing suffix is held as
        // names rather than created.
        assert!(!root.path().join("state").exists());
        let missing: Vec<_> = admitted
            .missing
            .iter()
            .map(|name| name.to_string_lossy().into_owned())
            .collect();
        assert_eq!(missing, ["state", "msb-home", "tmp"]);
    }

    #[test]
    fn admission_refuses_a_route_through_the_checkout() {
        let root = tempfile::tempdir().unwrap();
        let checkout = root.path().join("checkout");
        std::fs::create_dir_all(&checkout).unwrap();
        let context = unrelated_context(root.path());
        let target = checkout.join("state/msb-home/tmp");
        let error = admit_with(
            &target,
            &context,
            vec![(identity(&checkout).dev, identity(&checkout).ino)],
            vec![checkout.clone()],
        )
        .unwrap_err();
        let shown = format!("{error:#}");
        assert!(
            shown.contains("runs through the active checkout"),
            "the refusal names the boundary: {shown}"
        );
    }

    #[test]
    fn admission_refuses_a_route_through_the_held_context() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let target = context.path().join("state/tmp");
        let error = admit_with(&target, &context, Vec::new(), Vec::new()).unwrap_err();
        assert!(
            format!("{error:#}").contains("runs through the active checkout"),
            "{error:#}"
        );
    }

    #[test]
    fn admission_refuses_a_directory_another_user_can_write() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let writable = root.path().join("writable");
        std::fs::create_dir(&writable).unwrap();
        std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
        let target = writable.join("state/tmp");
        let error = admit_with(&target, &context, Vec::new(), Vec::new()).unwrap_err();
        assert!(
            format!("{error:#}").contains("another user can write"),
            "{error:#}"
        );
    }

    #[test]
    fn admission_follows_a_controlled_symlink_and_emits_its_target() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let target_dir = root.path().join("real");
        std::fs::create_dir(&target_dir).unwrap();
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&target_dir, &link).unwrap();
        let admitted =
            admit_with(&link.join("msb-home/tmp"), &context, Vec::new(), Vec::new()).unwrap();
        assert_eq!(
            admitted.chain.emitted,
            target_dir.canonicalize().unwrap(),
            "the emitted route is the resolved target"
        );
        assert_eq!(admitted.missing.len(), 2, "msb-home and tmp are missing");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn admission_refuses_a_firmlink_alias_of_the_checkout() {
        // Spec S1(b): `/var/...` and `/private/var/...` are the same directories
        // by `(dev, ino)` while neither `/` nor `/var` carries
        // `/private/var`'s identity. Walking every component and comparing each
        // one's identity with the captured checkout root is what refuses this.
        let root = tempfile::tempdir().unwrap();
        let checkout = root.path().canonicalize().unwrap();
        if !checkout.starts_with("/private/var/") {
            return; // not the firmlink topology; nothing to prove here
        }
        let context = unrelated_context(&checkout);
        let spelled = Path::new("/").join(
            checkout
                .strip_prefix("/private")
                .expect("/private/var is the firmlinked spelling"),
        );
        // The same directory, spelled through the alias the kernel firmlinks.
        let target = spelled.join("state/tmp");
        let error = admit_with(
            &target,
            &context,
            vec![(identity(&checkout).dev, identity(&checkout).ino)],
            vec![checkout.clone()],
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("runs through the active checkout"),
            "the firmlink alias of the checkout must be refused: {error:#}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn admission_refuses_a_macos_acl_entry_grant_with_ordinary_owner_and_mode() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let acl = root.path().join("acl");
        std::fs::create_dir(&acl).unwrap();
        // Owner and mode look ordinary: 0700, the invoking user.
        std::fs::set_permissions(&acl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let granted = std::process::Command::new("chmod")
            .args(["+a", "group:staff allow add_file,add_subdirectory"])
            .arg(&acl)
            .status()
            .expect("chmod is available on macOS");
        assert!(granted.success(), "the fixture's ACL was added");
        let error =
            admit_with(&acl.join("state/tmp"), &context, Vec::new(), Vec::new()).unwrap_err();
        assert!(
            format!("{error:#}").contains("extended ACL grants directory-entry rights"),
            "an ACL entry grant must refuse even with ordinary owner/mode: {error:#}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_nested_bind_of_a_checkout_descendant_is_refused() {
        // Spec S1(a): the bound directory has a filesystem-relative path that
        // need not match any boundary root, so the check reads each mount's
        // `root` field rather than comparing mount points. The table carries a
        // root mount, so an unrelated path resolves instead of panicking (M13).
        let table = linux_mounts::MountTable::parse(
            "36 35 8:1 / / rw - ext4 /dev/sda1 rw\n\
             37 36 8:1 /home/u/work /work rw - ext4 /dev/sda1 rw\n\
             38 36 8:2 /sub /work/data rw - ext4 /dev/sdb1 rw\n\
             39 36 8:2 /sub/deep /stage rw - ext4 /dev/sdb1 rw\n",
        )
        .unwrap();

        // The checkout's own position and the nested mount's root are both
        // exclusions: a nested mount is inside the excluded subtree whatever
        // device it is on, so a bind of a directory inside it is refused.
        let exclusions =
            linux_mounts::exclusion_positions_with(&table, &[PathBuf::from("/work")]).unwrap();
        assert!(linux_mounts::is_refused(
            &(8, 1, PathBuf::from("/home/u/work/x")),
            &exclusions
        ));
        assert!(
            linux_mounts::is_refused(&(8, 2, PathBuf::from("/sub")), &exclusions),
            "the nested mount point itself is refused"
        );
        assert!(
            linux_mounts::is_refused(&(8, 2, PathBuf::from("/sub/deep")), &exclusions),
            "a bind of a directory inside the nested mount is refused: {exclusions:?}"
        );
        // Another device's unrelated subtree, and another path on the checkout's
        // own device, are admitted.
        assert!(!linux_mounts::is_refused(
            &(8, 3, PathBuf::from("/sub/deep")),
            &exclusions
        ));
        assert!(!linux_mounts::is_refused(
            &(8, 1, PathBuf::from("/home/u/elsewhere")),
            &exclusions
        ));

        // An unrelated root now resolves through the root mount instead of
        // panicking, and excludes nothing this route would reach.
        let unrelated =
            linux_mounts::exclusion_positions_with(&table, &[PathBuf::from("/other")]).unwrap();
        assert!(unrelated.contains(&(8, 1, PathBuf::from("/other"))));

        // The mount positions read the descriptor's mount, not its spelling.
        assert_eq!(
            linux_mounts::position_of_path(&table, Path::new("/stage")).unwrap(),
            (8, 2, PathBuf::from("/sub/deep"))
        );
        assert!(linux_mounts::position_of_path(&table, Path::new("/other")).is_ok());
    }

    /// H1: the `/` descriptor is a route component. A Dockerfile whose context is
    /// the filesystem root is refused for *every* route, rather than admitting
    /// staging because no named component ever carries the root's identity.
    #[test]
    fn admission_refuses_a_route_when_the_root_is_the_held_context() {
        let root = tempfile::tempdir().unwrap();
        let slash = crate::config_pins::HeldContext::new(
            std::fs::File::open("/").unwrap().into(),
            PathBuf::from("/"),
        );
        let target = root.path().join("state/msb-home/tmp");
        let error = admit_with(&target, &slash, Vec::new(), Vec::new()).unwrap_err();
        assert!(
            format!("{error:#}").contains("runs through the active checkout"),
            "{error:#}"
        );
    }

    /// H2 (spec S1(b)): a route under a **firmlinked** spelling of an excluded
    /// root never carries that root's identity. `/System/Volumes/Data` is the
    /// real Data-volume mount, and `$TMPDIR` walks under `/private/var`, which is
    /// the same volume through the `/private` firmlink — an ordinary symlink
    /// comparison cannot see it.
    #[cfg(target_os = "macos")]
    #[test]
    fn admission_refuses_a_firmlink_descendant_of_an_excluded_root() {
        let data = Path::new("/System/Volumes/Data");
        let data_identity = identity(data);
        assert_ne!(
            data_identity,
            identity(Path::new("/")),
            "the fixture is the real firmlink topology"
        );
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let target = root.path().join("state/msb-home/tmp");
        // The route's components are outside the Data volume's identity, so only
        // the spelling comparison refuses this.
        let error = admit_with(
            &target,
            &context,
            vec![(data_identity.dev, data_identity.ino)],
            vec![data.to_path_buf()],
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("runs through the active checkout"),
            "a descendant reached through the firmlink is refused: {error:#}"
        );
        // The control: with the Data volume not excluded the same route is
        // admitted, so the refusal is the firmlink rule and nothing else.
        admit_with(&target, &context, Vec::new(), Vec::new()).unwrap();
    }

    /// H2: every firmlink spelling names one directory, so excluding a root
    /// spelled either way excludes the other.
    #[cfg(target_os = "macos")]
    #[test]
    fn firmlink_spellings_name_one_directory_twice() {
        let aliases = macos_firmlinks::Aliases::read().unwrap();
        let spellings = aliases.spellings(Path::new("/Users"));
        assert!(
            spellings.contains(&PathBuf::from("/System/Volumes/Data/Users")),
            "{spellings:?}"
        );
        // The real filesystem agrees: both spellings are one directory.
        assert_eq!(
            identity(Path::new("/Users")),
            identity(Path::new("/System/Volumes/Data/Users"))
        );
        // A path below no firmlink has only its own spelling.
        assert_eq!(
            aliases.spellings(Path::new("/System/Volumes/Data")),
            [PathBuf::from("/System/Volumes/Data")]
        );
    }

    /// H5: control is re-established at every revalidation, not only when
    /// admission first looked — an ACL widened afterwards is refused.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_acl_added_after_admission_is_refused_at_revalidation() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let target = root.path().join("state/msb-home/tmp");
        let admitted = admit_with(&target, &context, Vec::new(), Vec::new()).unwrap();
        admitted.chain.revalidate().unwrap();
        let granted = std::process::Command::new("chmod")
            .args(["+a", "group:staff allow add_file"])
            .arg(root.path())
            .status()
            .expect("chmod is available on macOS");
        assert!(granted.success(), "the fixture's ACL was added");
        let error = admitted.chain.revalidate().unwrap_err();
        assert!(
            format!("{error:#}").contains("extended ACL grants directory-entry rights"),
            "{error:#}"
        );
    }

    /// H5: an ACL the materialized directory inherits is refused too, so a
    /// component created by agent-vm is proved the same way as one it walked.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_inherited_acl_is_refused_on_a_materialized_directory() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let inheriting = root.path().join("inheriting");
        std::fs::create_dir(&inheriting).unwrap();
        let granted = std::process::Command::new("chmod")
            .args([
                "+a",
                "group:staff allow add_file,directory_inherit,file_inherit",
            ])
            .arg(&inheriting)
            .status()
            .expect("chmod is available on macOS");
        assert!(granted.success(), "the fixture's ACL was added");
        // Admission itself refuses the inheriting directory; the child is
        // therefore refused before materialization, which is the fail-closed
        // direction for an inherited grant.
        let error = admit_with(
            &inheriting.join("state/msb-home/tmp"),
            &context,
            Vec::new(),
            Vec::new(),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("extended ACL grants directory-entry rights"),
            "{error:#}"
        );
    }

    #[test]
    fn a_materialized_runtime_state_is_private_and_touches_no_shared_cache() {
        let mut env = crate::test_env::guard();
        let root = tempfile::tempdir().unwrap();
        env.set_var("AGENT_VM_STATE_DIR", root.path());
        env.remove_var("AGENT_VM_SHARE_MSB_CACHE");
        let context = unrelated_context(root.path());
        let admitted = AdmittedStagingRoot::for_project(&context, None).unwrap();
        let runtime = admitted.materialize_runtime_state().unwrap();
        let tmp = runtime.tmp_path().to_path_buf();
        let msb_home = tmp.parent().unwrap().to_path_buf();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&msb_home), 0o700);
        assert_eq!(mode(&tmp), 0o700);
        assert!(
            !msb_home.join("config.json").exists(),
            "with the flag off the shared cache is neither read nor written"
        );

        // M11: a name admission found missing is never adopted. Calling again
        // with the *same* admission refuses, because the directories appeared
        // after that walk...
        let refused = match admitted.materialize_runtime_state() {
            Ok(_) => panic!("a name that appeared after admission is never adopted"),
            Err(error) => error,
        };
        assert!(
            format!("{refused:#}").contains("appeared after admission"),
            "{refused:#}"
        );
        // ...and a fresh invocation admits them and creates nothing.
        let readmitted = AdmittedStagingRoot::for_project(&context, None).unwrap();
        assert!(readmitted.missing.is_empty(), "the state now exists");
        let again = readmitted.materialize_runtime_state().unwrap();
        assert_eq!(again.tmp_path(), tmp);

        let staging = runtime.stage().unwrap();
        let staged = staging.write_dockerfile(b"FROM scratch\n").unwrap();
        // M14: the pathname is rendered by the capability, per spawn.
        let path = staged.render().unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"FROM scratch\n");
        // O_EXCL: the approved buffer is written once.
        assert!(staging.write_dockerfile(b"FROM scratch\n").is_err());
        // Absent metadata is the recoverable probe result, not a build error.
        assert!(matches!(
            staging.read_probe_metadata().unwrap(),
            Err(crate::image_build::ProbeUnreported::Unreadable(_))
        ));
        let archive = staging.archive_for_publish().unwrap();
        assert_eq!(archive.file_name().unwrap(), "result.tar");
        let leaf = staging.leaf_path.clone();
        assert!(leaf.exists());
        drop(staging);
        // L2: the leaf that was created is the one the assertion names, and
        // nothing is left behind in `tmp`.
        assert!(
            !leaf.exists(),
            "the staging leaf {} is removed on drop",
            crate::one_line::path(&leaf)
        );
        assert_eq!(
            std::fs::read_dir(&tmp).unwrap().count(),
            0,
            "no staging entry remains"
        );
    }

    /// M11: a `tmp` displaced after materialization fails at `stage()`, before a
    /// leaf exists, instead of at the leaf's first consumer.
    #[test]
    fn staging_into_a_displaced_runtime_state_creates_nothing() {
        let mut env = crate::test_env::guard();
        let root = tempfile::tempdir().unwrap();
        env.set_var("AGENT_VM_STATE_DIR", root.path());
        env.remove_var("AGENT_VM_SHARE_MSB_CACHE");
        let context = unrelated_context(root.path());
        let admitted = AdmittedStagingRoot::for_project(&context, None).unwrap();
        let runtime = admitted.materialize_runtime_state().unwrap();
        let tmp = runtime.tmp_path().to_path_buf();
        let moved = tmp.with_file_name("tmp.held");
        std::fs::rename(&tmp, &moved).unwrap();
        // A replacement with the same owner and mode: only the route's identity
        // tells the two directories apart.
        std::fs::create_dir(&tmp).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();

        let error = match runtime.stage() {
            Ok(_) => panic!("a displaced route stages nothing"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("changed between admission and use"),
            "the displaced route is named: {error:#}"
        );
        assert_eq!(
            std::fs::read_dir(&moved).unwrap().count(),
            0,
            "no leaf was created through the displaced descriptor"
        );
        assert_eq!(
            std::fs::read_dir(&tmp).unwrap().count(),
            0,
            "no leaf was created in the replacement"
        );
        // The control: restore the route and the same runtime stages.
        std::fs::remove_dir(&tmp).unwrap();
        std::fs::rename(&moved, &tmp).unwrap();
        runtime.stage().expect("the restored route stages");
    }

    /// L2: a construction that fails after `result.tar` exists removes the
    /// entries it created and then the leaf. A guard that only calls `rmdir`
    /// passes the empty-leaf case above and leaves this one behind.
    #[test]
    fn a_construction_that_fails_after_the_archive_creates_nothing_behind() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let tmp = root.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let admitted = admit_with(&tmp, &context, Vec::new(), Vec::new()).unwrap();
        let chain = std::sync::Arc::new(admitted.chain.clone());
        let fd = admitted.chain.revalidate().unwrap();
        INJECT_CONSTRUCTION_FAILURE.with(|flag| flag.set(true));
        let error = match ProjectStaging::create(&fd, &tmp, chain) {
            Ok(_) => panic!("the injected failure is not reported"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("failed after creating the archive"),
            "{error:#}"
        );
        assert_eq!(
            std::fs::read_dir(&tmp).unwrap().count(),
            0,
            "the failed construction left the archive and its leaf behind"
        );
        // The same construction without the injection creates the leaf, so the
        // assertion above is about the rollback and not about a constructor that
        // refuses everything.
        let admitted = admit_with(&tmp, &context, Vec::new(), Vec::new()).unwrap();
        let chain = std::sync::Arc::new(admitted.chain.clone());
        let staging = ProjectStaging::create(&fd, &tmp, chain).unwrap();
        assert!(staging.archive_path.exists());
    }

    /// H3/H4: every consumer reopens the leaf, so a same-user 0700 directory
    /// substituted for it is fatal at every one of them — never a probe miss and
    /// never an export fallback.
    #[test]
    fn a_replaced_staging_leaf_is_fatal_at_every_consumer() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let _ = context;
        let tmp = root.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let staging = staging_in(&tmp, &context);
        // Replace the leaf with a different private directory of this user: the
        // owner and mode look identical.
        let moved = tmp.join("moved-leaf");
        std::fs::rename(&staging.leaf_path, &moved).unwrap();
        std::fs::create_dir(&staging.leaf_path).unwrap();
        std::fs::set_permissions(&staging.leaf_path, std::fs::Permissions::from_mode(0o700))
            .unwrap();

        for (what, outcome) in [
            (
                "write_dockerfile",
                staging.write_dockerfile(b"FROM scratch\n").err(),
            ),
            ("metadata_arg", staging.metadata_arg().err()),
            ("export_writer", staging.export_writer().err()),
            ("read_probe_metadata", staging.read_probe_metadata().err()),
            ("revalidate_for_build", staging.revalidate_for_build().err()),
            ("archive_for_publish", staging.archive_for_publish().err()),
        ] {
            let error = outcome.unwrap_or_else(|| panic!("{what} used a replaced leaf"));
            assert!(
                format!("{error:#}").contains("was replaced"),
                "{what}: {error:#}"
            );
        }
    }

    /// M14: each render re-proves the staged entry itself, not only the leaf, so
    /// a same-user replacement of `Dockerfile` is refused for the spawn that would
    /// have read it.
    #[test]
    fn a_replaced_staged_dockerfile_is_refused_at_render() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let tmp = root.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let staging = staging_in(&tmp, &context);
        let staged = staging.write_dockerfile(b"FROM scratch\n").unwrap();
        assert_eq!(
            staged.render().unwrap(),
            staging.leaf_path.join("Dockerfile"),
            "the render re-proves the entry the write created"
        );
        // Same owner, same mode, same length: only the identity differs.
        let replacement = staging.leaf_path.join("Dockerfile.other");
        std::fs::write(&replacement, b"FROM busybox\n").unwrap();
        std::fs::rename(&replacement, staging.leaf_path.join("Dockerfile")).unwrap();
        let error = match staged.render() {
            Ok(_) => panic!("a replaced staged Dockerfile was rendered"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("was replaced"), "{error:#}");
    }

    /// H4: the archive is checked by *name*, so replacing `result.tar` after the
    /// export is caught before `publish` can import the replacement — while the
    /// archive this build wrote is still importable.
    #[test]
    fn a_replaced_archive_is_never_published() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let _ = context;
        let tmp = root.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let staging = staging_in(&tmp, &context);
        // A real (minimal) archive written through the held handle, so the
        // unchanged case is a positive control.
        use std::io::Write as _;
        let mut archive = staging.archive.try_clone().unwrap();
        archive
            .write_all(b"the export this build produced")
            .unwrap();
        archive.flush().unwrap();
        let _ = archive.set_len(28);
        assert_eq!(
            staging.archive_for_publish().unwrap(),
            staging.archive_path,
            "the archive this build wrote is importable"
        );

        // Same name, same owner, same mode, different bytes and inode.
        std::fs::remove_file(&staging.archive_path).unwrap();
        let replacement = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging.archive_path)
            .unwrap();
        let mut replacement = replacement;
        replacement.write_all(b"a different archive").unwrap();
        replacement.flush().unwrap();
        let error = staging.archive_for_publish().unwrap_err();
        assert!(
            format!("{error:#}").contains("is not the file this build created"),
            "{error:#}"
        );
    }

    /// A probe metadata file that is not a regular file of this user is the
    /// recoverable probe result: the build exports instead of trusting it.
    #[test]
    fn a_replaced_probe_metadata_is_the_recoverable_probe_result() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let _ = context;
        let tmp = root.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let staging = staging_in(&tmp, &context);
        let metadata = staging.metadata_arg().unwrap();
        // A symlink where the build's report should be is never followed.
        std::os::unix::fs::symlink("/etc/hostname", &metadata).unwrap();
        assert!(
            matches!(
                staging.read_probe_metadata().unwrap(),
                Err(crate::image_build::ProbeUnreported::Unreadable(_))
            ),
            "a metadata replacement is a recoverable probe miss"
        );
    }

    /// A prefix component renamed after admission is a chain failure before the
    /// next consumer, never a path this launch did not admit.
    #[test]
    fn a_replaced_prefix_is_fatal_before_the_next_consumer() {
        let root = tempfile::tempdir().unwrap();
        let context = unrelated_context(root.path());
        let _ = context;
        let tmp = root.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let staging = staging_in(&tmp, &context);
        std::fs::rename(&tmp, root.path().join("moved-tmp")).unwrap();
        std::fs::create_dir(&tmp).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        let error = match staging.write_dockerfile(b"FROM scratch\n") {
            Ok(_) => panic!("a replaced prefix staged a Dockerfile"),
            Err(error) => error,
        };
        assert!(
            format!("{error:#}").contains("admitted staging route changed")
                || format!("{error:#}").contains("could not be reopened"),
            "{error:#}"
        );
    }
}
