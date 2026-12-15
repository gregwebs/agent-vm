//! Pre-session mount preparation: the one place that orchestrates a launch's
//! mount declarations, automatic Git metadata, preparation, and verification.
//!
//! `LaunchMounts::prepare` is the single production caller of
//! [`crate::mount_selection::select`], [`crate::git_metadata::discover`],
//! [`crate::mount::prepare`], and [`crate::git_metadata::GitMetadataReport::verify_prepared`],
//! in that order. A caller cannot reorder, re-implement or partially skip the
//! refusal precedence:
//!
//! 1. resolve the project's state root (`launch_stores`), then the UTF-8 project
//!    host path from the session's captured `project_dir`;
//! 2. derive the project guest path, guest HOME, Pi home, and core volumes;
//! 3. select the launch's declarations, then discover automatic Git metadata for
//!    a linked worktree (seeing the selected declarations);
//! 4. hand the combined requests to `mount::prepare` and verify the prepared
//!    binds still match what discovery measured.
//!
//! Git discovery receives the canonical host sources of agent-vm's core binds
//! with `CoreBind::ProjectDir` excluded, so a metadata directory that contains
//! another checkout is refused as `ContainsCheckout` before the broader
//! `CoversCoreMount` rule can match the project bind.
//!
//! `Selection` and `MountContext` never cross this module's interface and are
//! never stored by the caller: `launch_mounts.rs` is their only production
//! caller/constructor, though both remain `pub(crate)` because their backing
//! modules exchange them across module boundaries. `GitMetadataReport` and
//! `PreparedMountPlan` stay private to the returned `PreparedMounts` until #869
//! owns notice lowering and ordering.
//!
//! # Refusal and side-effect guarantees
//!
//! Every pre-fork deterministic refusal (selection, discovery, authority-home,
//! protected-file/config-directory/core-collision/claim/plan checks, and the
//! persisted-HOME collision check) creates no new `.mounts` store, lock, stage,
//! fork, or session state; on a fresh state root those paths stay absent. A
//! fork-transaction failure inside `mount::prepare` may leave the
//! store/lock/staging and any fork published before the failing fork, with no
//! new session state. A post-prepare refusal (`verify_prepared`, `github_repos`,
//! runtime preflight/build) creates no new session state, but a READY fork
//! published during preparation may remain. No fork rollback is promised:
//! ADR-0061 §8 and #801 protect session state and ordering, not fork rollback.
//!
//! # Error decoration
//!
//! The preparation-context frame is skipped for `PersistCollision` (its own
//! sentence names the fix); every other `mount::prepare` failure gets it.
//! `GitMetadataReport::annotate` then wraps the error only when this launch
//! added automatic Git metadata requests, keeping ordinary launches
//! byte-identical.
//!
//! # Project/session/path invariant
//!
//! `LaunchProject::new` validates that the session's project path is the
//! captured project's path. The UTF-8 host path used by the remap decision and
//! notice is measured from the session's path, so a caller cannot supply a
//! mismatched project/session/project-host triple.
//!
//! # Temporary #869 seams
//!
//! `PreparedMounts::mount_notice_lines` renders the Git metadata notice and
//! mount section only when called at the unchanged post-provision emission
//! point. The first render is cached; `take_extra_binds` renders before
//! emptying the binds as a take-first fallback, so either call order yields the
//! same notice lines. `core_host_paths_mut`, `take_core_binds`, and
//! `take_extra_binds` are narrow handoffs for the caller's existing
//! canonicalization and builder loops; notice ordering/canonicalization/
//! `.patch()` lowering move to #869.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};

use crate::config;
use crate::mount;
use crate::project::ProjectDir;
use crate::protected_host_files::CoreHostSource;
use crate::session::ProjectSession;
use crate::user;

/// The one captured project and the session derived from it. Constructing this
/// pair validates the invariant the launcher used to leave to convention: the
/// session's project path is the captured project's path. The UTF-8 host path
/// used by the remap decision and notice is measured from the session's path,
/// so a caller cannot supply a mismatched project/session/project_host triple.
pub(crate) struct LaunchProject<'a> {
    project: &'a ProjectDir,
    session: &'a ProjectSession,
}

impl<'a> LaunchProject<'a> {
    pub(crate) fn new(project: &'a ProjectDir, session: &'a ProjectSession) -> Result<Self> {
        if session.project_dir != project.path() {
            bail!(
                "launch session for {} does not belong to project {}",
                crate::one_line::path(&session.project_dir),
                crate::one_line::path(project.path())
            );
        }
        Ok(Self { project, session })
    }

    fn project(&self) -> &'a ProjectDir {
        self.project
    }
    fn session(&self) -> &'a ProjectSession {
        self.session
    }

    fn host_path(&self) -> Result<&str> {
        self.session
            .project_dir
            .to_str()
            .context("project path contains non-UTF-8 bytes; not supported")
    }
}

/// One launch's mount declarations, grouped so the caller supplies facts rather
/// than sequencing the selector's choreography.
pub(crate) struct LaunchMountDeclarations<'a> {
    pub(crate) user: Option<&'a crate::config_mounts::UserMounts>,
    pub(crate) tool: &'a crate::config_mounts::ResolvedMountList,
    pub(crate) sets:
        Option<&'a crate::config_sets::scope::LaunchScope<crate::config_mounts::MountSetTable>>,
    pub(crate) config_policy: crate::mount_selection::ConfigMountPolicy,
    pub(crate) git_mode: crate::git_metadata::GitMountMode,
    pub(crate) cli: &'a [String],
}

pub(crate) struct LaunchMountInputs<'a> {
    pub(crate) project: LaunchProject<'a>,
    pub(crate) guest_identity: Option<&'a crate::user::GuestIdentity>,
    pub(crate) home_links: &'a [crate::guest_home::GuestHomeLink],
    pub(crate) declarations: LaunchMountDeclarations<'a>,
    pub(crate) trusted_sources: Vec<PathBuf>,
}

/// Only the outputs downstream stages need today. `mount::PreparedMountPlan`
/// and the notice render data are private until #869 owns lowering/ordering.
pub(crate) struct PreparedMounts {
    project_guest_path: String,
    project_host_path: String,
    remap_reason: Option<&'static str>,
    pi_home_host_root: Option<PathBuf>,
    core_volumes: Vec<crate::user::DirVolume>,
    plan: crate::mount::PreparedMountPlan,
    notices: PendingNotices,
}

/// Private until #869: what the unchanged post-provision emission point renders.
struct PendingNotices {
    git_report: crate::git_metadata::GitMetadataReport,
    sources: crate::mount_section::MountSources,
    sandbox_name: String,
    /// First render is cached so taking the extra binds first cannot silently
    /// erase the mount section.
    rendered: std::sync::OnceLock<Vec<String>>,
}

impl PreparedMounts {
    pub(crate) fn project_guest_path(&self) -> &str {
        &self.project_guest_path
    }
    /// The measured UTF-8 spelling the unchanged remap notice prints.
    pub(crate) fn project_host_path(&self) -> &str {
        &self.project_host_path
    }
    pub(crate) fn remap_reason(&self) -> Option<&'static str> {
        self.remap_reason
    }
    pub(crate) fn pi_home_host_root(&self) -> Option<&Path> {
        self.pi_home_host_root.as_deref()
    }
    pub(crate) fn repo_scan_roots(&self) -> &[crate::mount::RepoScanRoot] {
        &self.plan.repo_scan_roots
    }

    /// Temporary until #869 owns notice ordering/rendering: render the Git
    /// metadata notice and then the mount section *when called*, at the
    /// unchanged post-provision emission point. The first render is cached, and
    /// `take_extra_binds` renders before emptying the plan, so either call order
    /// produces the same lines.
    pub(crate) fn mount_notice_lines(&self) -> Vec<String> {
        self.notices
            .rendered
            .get_or_init(|| self.render_mount_notice_lines())
            .clone()
    }

    fn render_mount_notice_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(notice) = self.notices.git_report.notice() {
            lines.push(notice);
        }
        lines.extend(crate::mount_section::lines(
            &self.notices.sources,
            &self.plan,
            &self.notices.sandbox_name,
        ));
        lines
    }

    fn ensure_mount_notice_lines(&self) {
        self.notices
            .rendered
            .get_or_init(|| self.render_mount_notice_lines());
    }

    /// Temporary until #869 owns canonicalization: the only core mutation the
    /// post-provision caller loop needs, each host path with its guest path for
    /// the existing error context.
    pub(crate) fn core_host_paths_mut(
        &mut self,
    ) -> impl Iterator<Item = (&str, &mut PathBuf)> + '_ {
        self.core_volumes
            .iter_mut()
            .map(|volume| (volume.guest_path.as_str(), &mut volume.host_path))
    }

    /// Owned handoff for the builder's core-bind loop.
    pub(crate) fn take_core_binds(&mut self) -> Vec<crate::user::DirVolume> {
        std::mem::take(&mut self.core_volumes)
    }

    /// Owned handoff for the builder's extra-bind loop. Renders the notice
    /// lines first when they were not rendered yet, so taking the binds cannot
    /// erase the mount section a later `mount_notice_lines` call would read.
    pub(crate) fn take_extra_binds(&mut self) -> Vec<crate::mount::PreparedVolume> {
        self.ensure_mount_notice_lines();
        std::mem::take(&mut self.plan.volumes)
    }
}

pub(crate) struct LaunchMounts;

impl LaunchMounts {
    pub(crate) fn prepare(inputs: LaunchMountInputs<'_>) -> Result<PreparedMounts> {
        Self::prepare_with(inputs, || {})
    }

    /// Private deterministic seam for the in-process `verify_prepared` race
    /// test. Production passes a no-op closure.
    fn prepare_with(
        inputs: LaunchMountInputs<'_>,
        between_discovery_and_prepare: impl FnOnce(),
    ) -> Result<PreparedMounts> {
        let LaunchMountInputs {
            project,
            guest_identity,
            home_links,
            declarations,
            trusted_sources,
        } = inputs;
        let session = project.session();
        // State-root resolution precedes the project-path UTF-8 check, matching
        // HEAD's `for_project` (launch_plan.rs:684) before :685-688.
        let stores = launch_stores(session)?;
        let project_host = project.host_path()?;
        let (project_guest_path, remap_reason) =
            Self::resolve_project_guest_path(&session.project_dir, project_host);
        let guest_home_path = guest_identity
            .map(|identity| PathBuf::from(identity.host_home()))
            .unwrap_or_else(|| PathBuf::from("/root"));
        let pi_home_guest = guest_home_path.join(".pi");
        let mount_home = crate::user::host_home_dir();
        let core_volumes = crate::user::core_dir_volumes(
            guest_identity.map(|gi| (gi.host_home(), session.guest_home_dir())),
            &project_guest_path,
            &session.project_dir,
            &session.state_dir,
        );
        let core_guest_mounts: Vec<PathBuf> = core_volumes
            .iter()
            .map(|volume| PathBuf::from(&volume.guest_path))
            .collect();
        let core_host_sources: Vec<PathBuf> = core_volumes
            .iter()
            .filter(|volume| volume.bind != crate::protected_host_files::CoreBind::ProjectDir)
            .map(|volume| crate::git_metadata::canonical_host_source(&volume.host_path))
            .collect();
        let mount_context = launch_mount_context(
            session.mount_store_dir(),
            mount_home,
            core_guest_mounts.clone(),
            core_volumes
                .iter()
                .map(|volume| {
                    crate::protected_host_files::CoreHostSource::new(
                        volume.bind,
                        volume.host_path.clone(),
                    )
                })
                .collect(),
            crate::guest_home::PersistedHome::new(guest_home_path, home_links),
            stores,
            trusted_sources,
            project.project(),
        )?;
        let mut selection = crate::mount_selection::select(
            crate::mount_selection::AutomaticMounts {
                user: declarations.user,
                tool: declarations.tool,
                sets: declarations.sets,
            },
            declarations.config_policy,
            declarations.cli,
        )?;
        let git_metadata = crate::git_metadata::discover(
            declarations.git_mode,
            crate::git_metadata::LaunchTopology {
                project_dir: &session.project_dir,
                project_guest: Path::new(&project_guest_path),
                core_guest_mounts: &core_guest_mounts,
                core_host_sources: &core_host_sources,
                selected: selection.requests(),
            },
        )?;
        between_discovery_and_prepare();
        let preparation_context = selection.preparation_context();
        let (git_requests, git_report) = git_metadata.into_parts();
        let mut mount_requests = selection.take_requests().into_inner();
        let sources = selection.into_sources();
        mount_requests.extend(git_requests);
        let mount_plan = crate::mount::prepare(
            crate::mount::MountRequests::new(mount_requests),
            &mount_context,
        )
        .map_err(|error| {
            let error = if error.is::<crate::guest_home::PersistCollision>() {
                error
            } else {
                error.context(preparation_context)
            };
            git_report.annotate(error)
        })?;
        git_report.verify_prepared(&mount_plan)?;
        let pi_home_host_root =
            Self::pi_home_host_root(&mount_plan, &pi_home_guest).map(Path::to_path_buf);
        Ok(PreparedMounts {
            project_host_path: project_host.to_owned(),
            project_guest_path,
            remap_reason,
            pi_home_host_root,
            core_volumes,
            plan: mount_plan,
            notices: PendingNotices {
                git_report,
                sources,
                sandbox_name: session.sandbox_name.clone(),
                rendered: std::sync::OnceLock::new(),
            },
        })
    }

    fn resolve_project_guest_path(
        project_dir: &Path,
        host_path: &str,
    ) -> (String, Option<&'static str>) {
        if !crate::guest_paths::guest_path_is_safe(project_dir) {
            ("/workspace".to_string(), Some("is under a tmpfs mount"))
        } else if !crate::guest_paths::guest_path_is_mountable(host_path) {
            (
                "/workspace".to_string(),
                Some("contains control characters that can't be carried into the guest"),
            )
        } else {
            (host_path.to_string(), None)
        }
    }

    fn pi_home_host_root<'a>(
        plan: &'a crate::mount::PreparedMountPlan,
        pi_home_guest: &Path,
    ) -> Option<&'a Path> {
        plan.volumes
            .iter()
            .find(|volume| volume.guest == pi_home_guest)
            .and_then(|volume| match &volume.source {
                crate::mount::PreparedVolumeSource::WritableBind(host)
                | crate::mount::PreparedVolumeSource::Fork(host) => Some(host.as_path()),
                crate::mount::PreparedVolumeSource::ReadOnlyBind(_) => None,
            })
    }
}

// Keep home selection in the same constructor exercised by the subprocess test:
// root mode must not discard raw HOME merely because Pi requires UTF-8.
#[allow(clippy::too_many_arguments)] // the launch's own inputs, each a distinct context field
fn launch_mount_context(
    mount_store: PathBuf,
    host_home: Option<PathBuf>,
    core_guest_mounts: Vec<PathBuf>,
    core_host_sources: Vec<CoreHostSource>,
    persisted_home: crate::guest_home::PersistedHome,
    stores: Vec<crate::protected_config_dir::Store>,
    trusted_sources: Vec<PathBuf>,
    project: &ProjectDir,
) -> Result<mount::MountContext> {
    let authority_home = config::host_home_dir().context("locating the authority home")?;
    // D5/B4: the current project's pin store is *carried*, not inferred from the
    // sibling stores the guard enumerates. The captured project plus the same
    // authority HOME `config` discovery used is the one derivation, so the store
    // measured first is the store this launch's pins came from.
    let project_store = authority_home
        .as_ref()
        .map(|home| crate::project_config::project_dir(home, project));
    Ok(mount::MountContext {
        mount_store,
        host_home,
        authority_home,
        account_home: user::account_home_dir(),
        core_guest_mounts,
        core_host_sources,
        persisted_home,
        stores,
        trusted_sources,
        project_store,
    })
}

/// The host-only stores this launch writes besides the authority directory:
/// this project's `.sessions` directory and the runtime's own `MSB_HOME`
/// (ADR-0064). Both are measured *before* they exist, so a state root inside
/// the project or under a writable `--mount` is refused rather than adopted.
fn launch_stores(session: &ProjectSession) -> Result<Vec<crate::protected_config_dir::Store>> {
    use crate::protected_config_dir::{Store, StorePurpose};
    Ok(vec![
        Store::new(StorePurpose::ProjectSessions, session.sessions_dir()),
        Store::new(
            StorePurpose::RuntimeState,
            crate::msb_install::msb_home_dir()?,
        ),
    ])
}

#[cfg(test)]
mod tests;
