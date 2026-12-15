//! The image a launch boots, decided synchronously before any runtime side
//! effect (ADR-0087 D7/D9).
//!
//! `main` builds this immediately after a successful parse and before
//! `reexec_hint`, active recording, credential capture, the MSB prologue or
//! Tokio. For a project `dockerfile` that is what makes every refusal — an
//! unsafe staging route, a declined review, no terminal — happen before any
//! question, consent, state creation, source activation, herdr re-exec or
//! runtime (R13).
//!
//! The order inside [`for_launch_with`] is the authoritative one: select (which
//! reads no pin) → duplicate the load-retained context descriptor → read-only
//! admit the staging route → decide/commit Dockerfile consent → carry the
//! approval into the launch. Runtime state is created later, and only inside
//! [`BootPlan::prepare_runtime`], exactly where by-name `ensure_msb_home` runs
//! today — after the launch's mount and repository refusals.

use anyhow::{Result, anyhow};

use crate::boot_image::{BootImage, ConfiguredTiers};
use crate::config::{Catalog, ConfiguredImages, DeclaredSlot};
use crate::config_pins::prompt::{ApprovalTerminal, StdTerminal};
use crate::launch_build::{BuildRuntime, LaunchBuild};
use crate::pins_cmd;
use crate::project::ProjectDir;

/// Launch-only permission to record one already-inactive Dockerfile digest
/// (R16).
///
/// Its constructor is private to this module and runs only from
/// `ApprovedDockerfile::inactive_update()` inside [`for_launch_with`]; a setup
/// plan (`for_setup`, slice C) always stores `None`. So nothing can record an
/// active digest before runtime-state materialization, and no project build runs
/// without the `RuntimePlan` that materialization returns.
pub(crate) struct LaunchActivation(pins_cmd::DockerfileActiveUpdate);

/// What a plan builds, if anything.
///
/// One variant per *decision*, so a plan cannot carry a build and a staging root
/// that disagree, and `prepare_runtime` has no "internal" mismatch arm to fall
/// back through: a project plan always has the root admission proved.
enum PlanBuild {
    /// The selection is an image; nothing is built.
    Image,
    /// A typed `--dockerfile` (ADR-0061): by-name `ensure_msb_home`, and the
    /// capture route is its own.
    Typed(LaunchBuild),
    /// The project config's `dockerfile` (ADR-0087): the build and the admitted
    /// staging root it is handed.
    Project {
        build: LaunchBuild,
        staging: crate::image_staging::AdmittedStagingRoot,
    },
}

/// What one launch or `setup` boots, and — for a launch build — its recipe.
pub(crate) struct BootPlan {
    boot: BootImage,
    planned: PlanBuild,
    activation: Option<LaunchActivation>,
}

impl BootPlan {
    pub(crate) fn boot(&self) -> &BootImage {
        &self.boot
    }

    /// Whether this plan builds the project config's `dockerfile` (so main skips
    /// herdr re-exec and `run::launch` has a project recipe).
    pub(crate) fn is_project_dockerfile(&self) -> bool {
        matches!(self.planned, PlanBuild::Project { .. })
    }

    /// R13/R16: the one runtime-state boundary, at today's `ensure_msb_home` call
    /// sites.
    ///
    /// A project recipe materializes the admitted runtime state (and only then,
    /// launch-only and best effort, records an already-inactive Dockerfile digest
    /// active). Every other plan keeps by-name `ensure_msb_home`.
    pub(crate) fn prepare_runtime(self, warn: &mut dyn std::io::Write) -> Result<RuntimePlan> {
        let Self {
            boot,
            planned,
            activation,
        } = self;
        // One arm per decision: an ordinary plan has no staging root to
        // materialize, and a project plan always does.
        match planned {
            PlanBuild::Image => {
                crate::msb_install::ensure_msb_home(&crate::msb_install::msb_home_dir()?)?;
                Ok(RuntimePlan {
                    boot,
                    build: None,
                    runtime: BuildRuntime::Ordinary,
                })
            }
            PlanBuild::Typed(build) => {
                crate::msb_install::ensure_msb_home(&crate::msb_install::msb_home_dir()?)?;
                Ok(RuntimePlan {
                    boot,
                    build: Some(build),
                    runtime: BuildRuntime::Ordinary,
                })
            }
            PlanBuild::Project { build, staging } => {
                let runtime = staging.materialize_runtime_state()?;
                // Launch-only, after materialization, best effort: a stale or
                // reset store is the existing no-op, anything else one warning.
                if let Some(LaunchActivation(update)) = activation
                    && let Err(error) = pins_cmd::record_dockerfile_active_in(&update)
                {
                    let _ = writeln!(
                        warn,
                        "{}",
                        pins_cmd::record_dockerfile_active_warning(&error, &update)
                    );
                }
                Ok(RuntimePlan {
                    boot,
                    build: Some(build),
                    runtime: BuildRuntime::Project(runtime),
                })
            }
        }
    }
}

/// The launch's decided plan: the boot selection, the optional build, and the
/// runtime state it was materialized into.
pub(crate) struct RuntimePlan {
    boot: BootImage,
    build: Option<LaunchBuild>,
    runtime: BuildRuntime,
}

impl RuntimePlan {
    /// The image this run boots. Setup renders it and hands it to the verify
    /// create; a launch read its own copy before preparation.
    pub(crate) fn boot(&self) -> &BootImage {
        &self.boot
    }

    pub(crate) fn build(&self) -> Option<&LaunchBuild> {
        self.build.as_ref()
    }

    pub(crate) fn runtime(&self) -> &BuildRuntime {
        &self.runtime
    }
}

/// Setup's image preflight (R20): decided synchronously in `main` before the
/// MSB prologue, `ensure_db_not_ahead` or any acquisition.
///
/// It selects exactly as a launch does, but never prompts and never writes: a
/// pending Dockerfile pin refuses, an approved one is built and verified, and a
/// configuration that failed to load while its own verified document declared
/// `dockerfile` refuses instead of falling back — with or without `--image` or
/// `AGENT_VM_IMAGE_TAG`. A typed `--dockerfile` never reaches here: `setup` has
/// no such flag, so clap refuses it first.
pub(crate) fn for_setup(
    args: &crate::setup::Args,
    catalog: &Catalog,
    images: &ConfiguredImages,
    images_read: bool,
    declared: Option<&DeclaredSlot>,
    project: &ProjectDir,
) -> Result<BootPlan> {
    if declared.is_some_and(DeclaredSlot::declares_dockerfile) {
        // The carried failure is the load's, so its own sentence and its own
        // path are the refusal. `declared` is only set by a failed load, whose
        // catalog is therefore the broken one.
        let Catalog::Broken(error) = catalog else {
            return Err(anyhow!(
                "internal: a classified load failure without its broken catalog"
            ));
        };
        return Err(anyhow!("{error:#}"));
    }
    let tiers = if images_read {
        match catalog {
            Catalog::Ready(_) => ConfiguredTiers::Read(images),
            Catalog::Broken(_) => ConfiguredTiers::ReadFromBrokenCatalog(images),
        }
    } else {
        ConfiguredTiers::Unreadable
    };
    let boot = crate::image_pin::select_boot_image(args.image.requested()?, tiers, project)?;
    let Some(dockerfile) = images.selected_dockerfile(&boot)? else {
        return Ok(BootPlan {
            boot,
            planned: PlanBuild::Image,
            activation: None,
        });
    };
    // The one project preflight a launch shares, then one pin read. Setup stores
    // no `LaunchActivation`: its `prepare_runtime` materializes and records
    // nothing (R16).
    let preflight = project_preflight(boot, dockerfile, project)?;
    let approved = match dockerfile.check()? {
        crate::config_pins::dockerfile::DockerfilePin::Approved(approved) => approved,
        crate::config_pins::dockerfile::DockerfilePin::Pending(pending) => {
            return Err(pending.for_setup());
        }
    };
    let build = LaunchBuild::approved(approved, preflight.context)?;
    Ok(BootPlan {
        boot: preflight.boot,
        planned: PlanBuild::Project {
            build,
            staging: preflight.staging,
        },
        activation: None,
    })
}

/// The one project-Dockerfile preflight a launch and `setup` share (R13/R19):
/// select the internal tag from the Dockerfile the tiers carry, duplicate the
/// load-retained context, and read-only admit the staging route.
///
/// `setup` and a launch differ only in what they do with the result — a
/// launch reviews and commits consent between this preflight and its recipe,
/// setup reads the pin without prompting — so neither can reach a different
/// route or a differently-derived tag.
struct ProjectPreflight {
    boot: BootImage,
    context: crate::config_pins::HeldContext,
    staging: crate::image_staging::AdmittedStagingRoot,
}

fn project_preflight(
    boot: BootImage,
    dockerfile: &crate::config_pins::ProjectDockerfile,
    project: &ProjectDir,
) -> Result<ProjectPreflight> {
    // The one project selection constructor: the internal tag from the same
    // Dockerfile the tiers carry, so the two can never name different files.
    let boot = BootImage::project_dockerfile(
        boot.reference().clone(),
        dockerfile.path().to_path_buf(),
        dockerfile.config().to_path_buf(),
    );
    let context = dockerfile.held_context()?;
    let checkout =
        crate::project_config::CheckoutBoundary::measure(project.path(), project.identity())?;
    let staging =
        crate::image_staging::AdmittedStagingRoot::for_project(&context, Some(&checkout))?;
    Ok(ProjectPreflight {
        boot,
        context,
        staging,
    })
}

/// [`for_launch_with`] with this process's own terminal and clock.
pub(crate) fn for_launch(
    args: &crate::run::Args,
    images: &ConfiguredImages,
    project: &ProjectDir,
) -> Result<BootPlan> {
    let mut terminal = StdTerminal::detect();
    for_launch_with(
        args,
        images,
        project,
        terminal
            .as_mut()
            .map(|terminal| terminal as &mut dyn ApprovalTerminal),
        &mut std::io::stderr(),
        pins_cmd::now_ms(),
    )
}

/// The authoritative preflight (R13): typed conflict, overrides, then the project
/// Dockerfile's held context, read-only staging admission and consent.
pub(crate) fn for_launch_with(
    args: &crate::run::Args,
    images: &ConfiguredImages,
    project: &ProjectDir,
    terminal: Option<&mut dyn ApprovalTerminal>,
    render: &mut dyn std::io::Write,
    now_ms: i64,
) -> Result<BootPlan> {
    // A typed `--dockerfile` with a typed `--image` stays a status-2 usage error,
    // and a malformed override is refused here, before any side effect.
    let requested = args.image.requested()?;
    if let Some(typed) = args.launch_build()? {
        let build = LaunchBuild::resolve(typed)?;
        let boot = build
            .boot_image()
            .ok_or_else(|| anyhow!("internal: a typed launch build produced no selection"))?;
        return Ok(BootPlan {
            boot,
            planned: PlanBuild::Typed(build),
            activation: None,
        });
    }
    let boot =
        crate::image_pin::select_boot_image(requested, ConfiguredTiers::Read(images), project)?;
    let Some(dockerfile) = images.selected_dockerfile(&boot)? else {
        return Ok(BootPlan {
            boot,
            planned: PlanBuild::Image,
            activation: None,
        });
    };
    // R13: duplicate the held descriptor, then read-only admit the staging route,
    // before any consent, active write or runtime state.
    let preflight = project_preflight(boot, dockerfile, project)?;
    let consent = pins_cmd::approve_dockerfile_with(dockerfile, terminal, render, now_ms)?;
    // S5: the fresh-consent outcome is carried out of the gate, not decided from a
    // later reread: a peer may activate another approved digest between the commit
    // and any reread, so only the gate can say whether this launch still owes an
    // activation.
    let activation = consent.inactive_update().map(LaunchActivation);
    let build = LaunchBuild::approved(consent.into_approved(), preflight.context)?;
    Ok(BootPlan {
        boot: preflight.boot,
        planned: PlanBuild::Project {
            build,
            staging: preflight.staging,
        },
        activation,
    })
}
