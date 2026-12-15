//! Default-slot observation and the selection entry points that feed
//! `boot_image`'s pure precedence selector.
//!
//! `boot_image` reads no default record itself. This module owns the read of
//! the project's default and the host's retained record — through
//! [`super::project_default`] and [`super::default_selection`] — and passes the
//! resulting [`DefaultSlotObservation`] in lazily, so a higher-precedence
//! source still touches no record.

use anyhow::{Result, anyhow, bail};

use super::ImageAuthority;
use super::default_selection;
use super::project_default::DefaultSlot;
use crate::boot_image::{
    self, AdoptionOffer, BootImage, BootImageObservation, ConfiguredTiers, DefaultObservation,
    DefaultSlotObservation, EnvOverride, ImageOverride, ImageSource, ImmutableImageRef,
    ProjectDefaultObservation,
};
use crate::config::ConfiguredImages;
use crate::project::ProjectDir;

/// The default slot as one project's selection reads it. The project capture is
/// a `Result` so a higher explicit source still wins and the capture error
/// surfaces only when the default tier is actually reached.
/// The default slot as one project's selection reads it. The authority is
/// created only when the default tier is actually reached, so an explicit
/// higher source never requires a usable `$HOME`.
pub(crate) fn observe_default_slot(
    project: Result<&ProjectDir, &anyhow::Error>,
) -> Result<DefaultSlotObservation> {
    observe_default_slot_in(&ImageAuthority::host()?, project)
}

fn observe_default_slot_in(
    authority: &ImageAuthority,
    project: Result<&ProjectDir, &anyhow::Error>,
) -> Result<DefaultSlotObservation> {
    let project = project.map_err(|error| {
        anyhow!(
            "the project directory could not be determined, so its default boot image cannot \
             be selected: {error:#}"
        )
    })?;
    match authority.load_default_slot(project)? {
        DefaultSlot::Project { reference, file } => {
            Ok(DefaultSlotObservation::Project { reference, file })
        }
        DefaultSlot::Host(host) => host_slot_observation(authority, Ok(host)),
    }
}

/// The host record's slot observation: retained reference, or the initial
/// recommendation when no record exists. A missing record path is an error for
/// both because the record's location is what the selection was asked to read.
fn host_slot_observation(
    authority: &ImageAuthority,
    loaded: Result<Option<ImmutableImageRef>>,
) -> Result<DefaultSlotObservation> {
    let path = default_selection::record_path_in(authority.home_dir());
    match loaded? {
        Some(reference) => Ok(DefaultSlotObservation::Retained { reference, path }),
        None => Ok(DefaultSlotObservation::InitialRecommendation {
            recommendation: default_selection::initial_recommendation()?,
        }),
    }
}

impl ImageAuthority {
    #[allow(dead_code)] // rooted selection seam for in-process tests
    pub(crate) fn select_boot_image(
        &self,
        requested: Option<ImageOverride>,
        tiers: ConfiguredTiers<'_>,
        project: &ProjectDir,
    ) -> Result<BootImage> {
        boot_image::select(requested, tiers, || {
            observe_default_slot_in(self, Ok(project))
        })
    }

    pub(crate) fn ambient_selection(
        &self,
        configured: &ConfiguredImages,
        project: Result<&ProjectDir, &anyhow::Error>,
    ) -> Result<BootImage> {
        ambient_selection_in(self, configured, project)
    }

    #[allow(dead_code)] // rooted inspection seam for in-process tests
    pub(crate) fn inspect_selection(
        &self,
        configured: &ConfiguredImages,
        project: &Result<ProjectDir>,
    ) -> Result<String> {
        inspect_selection_in(self, configured, project)
    }

    pub(crate) fn observe_default(&self) -> DefaultObservation {
        observe_default_from(
            Ok(default_selection::record_path_in(self.home_dir())),
            default_selection::load_in(self),
        )
    }

    pub(crate) fn observe_boot_image(
        &self,
        requested: Option<ImageOverride>,
        tiers: ConfiguredTiers<'_>,
        project: Option<&ProjectDir>,
    ) -> BootImageObservation {
        observe_boot_image_in(self, requested, tiers, project)
    }

    pub(crate) fn adoption_offer(&self, selected: &BootImage) -> Result<Option<AdoptionOffer>> {
        adoption_offer_in(self, selected)
    }
}

/// The selection a launch, `setup` or `image pull` makes. The default slot is
/// observed only when every higher source is absent.
pub(crate) fn select_boot_image(
    requested: Option<ImageOverride>,
    tiers: ConfiguredTiers<'_>,
    project: &ProjectDir,
) -> Result<BootImage> {
    boot_image::select(requested, tiers, || observe_default_slot(Ok(project)))
}

/// The selection a launch *here* would make from the ambient environment:
/// `AGENT_VM_IMAGE_TAG`, then the configured tiers, then the default slot.
///
/// The typed half of [`inspect_selection`], so a caller that needs only *which*
/// image would boot — `image import`'s completion check (#385) — shares the one
/// precedence table and environment rule instead of parsing report text.
/// Read-only, like the selector it wraps; the default slot is still read only
/// when every higher source is absent.
/// The selection a launch *here* would make from the ambient environment.
pub(crate) fn ambient_selection(
    configured: &ConfiguredImages,
    project: Result<&ProjectDir, &anyhow::Error>,
) -> Result<BootImage> {
    let requested = match boot_image::read_env_override() {
        EnvOverride::Unset => None,
        EnvOverride::Present(override_) => Some(override_),
        EnvOverride::Invalid => bail!(
            "AGENT_VM_IMAGE_TAG is set but is not usable as an image override; \
             a Unicode value is required"
        ),
    };
    boot_image::select(requested, ConfiguredTiers::Read(configured), || {
        observe_default_slot(project)
    })
}

fn ambient_selection_in(
    authority: &ImageAuthority,
    configured: &ConfiguredImages,
    project: Result<&ProjectDir, &anyhow::Error>,
) -> Result<BootImage> {
    let requested = match boot_image::read_env_override() {
        EnvOverride::Unset => None,
        EnvOverride::Present(override_) => Some(override_),
        EnvOverride::Invalid => bail!(
            "AGENT_VM_IMAGE_TAG is set but is not usable as an image override; \
             a Unicode value is required"
        ),
    };
    boot_image::select(requested, ConfiguredTiers::Read(configured), || {
        observe_default_slot_in(authority, project)
    })
}

/// The explicit inspection report for `image show`.
///
/// This is the one interface that deliberately discloses the full selected
/// reference, including a private retained default: the user asked to inspect
/// it. Ordinary diagnostics keep going through [`BootImage::label`], which
/// redacts the default tier.
///
/// It shares [`boot_image::select`]'s precedence and reads the default slot
/// only on the fallback branch, so a damaged record that a higher source
/// overrides is never read, reported or repaired. Read-only: no directory,
/// lock, record, cache or runtime state is created, and nothing is acquired.
/// The explicit inspection report for `image show`.
pub(crate) fn inspect_selection(
    configured: &ConfiguredImages,
    project: &Result<ProjectDir>,
) -> Result<String> {
    let selected = ambient_selection(configured, project.as_ref())?;
    let pin = boot_image::tier_pin_observation(configured, &selected)?;
    boot_image::render_inspection(&selected, &pin)
}

fn inspect_selection_in(
    authority: &ImageAuthority,
    configured: &ConfiguredImages,
    project: &Result<ProjectDir>,
) -> Result<String> {
    let selected = ambient_selection_in(authority, configured, project.as_ref())?;
    let pin = boot_image::tier_pin_observation(configured, &selected)?;
    boot_image::render_inspection(&selected, &pin)
}

/// Map one host-record read into the observation, so the host-only path, the
/// slot path and `doctor` report errors and the recommendation identically.
fn observe_default_from(
    path: Result<std::path::PathBuf>,
    loaded: Result<Option<ImmutableImageRef>>,
) -> DefaultObservation {
    match (path, loaded) {
        (Ok(path), Ok(Some(retained))) => DefaultObservation::Retained {
            reference: retained,
            path,
        },
        (Ok(path), Ok(None)) => match default_selection::initial_recommendation() {
            Ok(recommendation) => DefaultObservation::Uninitialized {
                recommendation,
                path,
            },
            // The store's errors are already the safe adapter's output: a
            // fixed reason plus an escaped path, with no source chain. `{:#}`
            // and `{}` are therefore the same text and carry nothing unsafe.
            Err(error) => DefaultObservation::Unavailable {
                message: format!("{error:#}"),
            },
        },
        (Err(error), _) | (_, Err(error)) => DefaultObservation::Unavailable {
            message: format!("{error:#}"),
        },
    }
}

/// Observe selection without mutating anything: no directory, no lock, no
/// record. The default records are *always* read here, so `doctor` diagnoses a
/// damaged default even when a higher source wins the launch; `image show`
/// calls [`boot_image::select`] instead and reads that slot only when it must.
pub(crate) fn observe_boot_image(
    requested: Option<ImageOverride>,
    tiers: ConfiguredTiers<'_>,
    project: Option<&ProjectDir>,
) -> BootImageObservation {
    match ImageAuthority::host() {
        Ok(authority) => authority.observe_boot_image(requested, tiers, project),
        Err(error) => observe_boot_image_unavailable(requested, tiers, project, error),
    }
}

fn observe_boot_image_in(
    authority: &ImageAuthority,
    requested: Option<ImageOverride>,
    tiers: ConfiguredTiers<'_>,
    project: Option<&ProjectDir>,
) -> BootImageObservation {
    let observed = authority.observe_defaults(project);
    let (default, project_default) = match observed {
        Ok(observed) => (
            observe_default_from(
                Ok(default_selection::record_path_in(authority.home_dir())),
                observed.host,
            ),
            project.map_or(ProjectDefaultObservation::Unknown, |_| {
                match &observed.project {
                    Ok(Some(reference)) => ProjectDefaultObservation::Established {
                        reference: reference.clone(),
                        path: observed.file.clone(),
                    },
                    Ok(None) => ProjectDefaultObservation::NotEstablished,
                    // A project record that does not decode is this project's
                    // damage; the host row was read independently.
                    Err(error) => ProjectDefaultObservation::Unavailable {
                        message: format!("{error:#}"),
                    },
                }
            }),
        ),
        // One read serves both rows, and a store that cannot be read at all is
        // reported by each, so no row can claim a state the other contradicts.
        Err(error) => {
            let message = format!("{error:#}");
            (
                DefaultObservation::Unavailable {
                    message: message.clone(),
                },
                ProjectDefaultObservation::Unavailable { message },
            )
        }
    };
    let selected = boot_image::select(requested, tiers, || {
        default_slot_from_observations(&project_default, &default)
    });
    BootImageObservation {
        default,
        project_default,
        selected,
    }
}

fn observe_boot_image_unavailable(
    requested: Option<ImageOverride>,
    tiers: ConfiguredTiers<'_>,
    project: Option<&ProjectDir>,
    error: anyhow::Error,
) -> BootImageObservation {
    let message = format!("{error:#}");
    let default = DefaultObservation::Unavailable {
        message: message.clone(),
    };
    let project_default = project.map_or(ProjectDefaultObservation::Unknown, |_| {
        ProjectDefaultObservation::Unavailable {
            message: message.clone(),
        }
    });
    let selected = boot_image::select(requested, tiers, || {
        default_slot_from_observations(&project_default, &default)
    });
    BootImageObservation {
        default,
        project_default,
        selected,
    }
}

/// Select from the two already-observed rows: an established project default
/// wins; an uncapturable project is an error; otherwise the host row decides.
fn default_slot_from_observations(
    project_default: &ProjectDefaultObservation,
    default: &DefaultObservation,
) -> Result<DefaultSlotObservation> {
    match project_default {
        ProjectDefaultObservation::Established { reference, path } => {
            Ok(DefaultSlotObservation::Project {
                reference: reference.clone(),
                file: path.clone(),
            })
        }
        ProjectDefaultObservation::Unknown => Err(anyhow!(
            "the project directory could not be determined, so its default boot image \
             cannot be selected"
        )),
        ProjectDefaultObservation::NotEstablished
        | ProjectDefaultObservation::Unavailable { .. } => match default {
            DefaultObservation::Retained { reference, path } => {
                Ok(DefaultSlotObservation::Retained {
                    reference: reference.clone(),
                    path: path.clone(),
                })
            }
            DefaultObservation::Uninitialized { recommendation, .. } => {
                Ok(DefaultSlotObservation::InitialRecommendation {
                    recommendation: recommendation.clone(),
                })
            }
            DefaultObservation::Unavailable { message } => Err(anyhow!(message.clone())),
        },
    }
}

/// The host record as an offer to move `selected`, which is this project's own
/// default, or nothing.
///
/// `None` unless `selected` is the project's own default and the host keeps a
/// record: the initial recommendation initializes a host, it never moves a
/// project (D4). A damaged record is an error here, before any registry request.
pub(crate) fn adoption_offer(selected: &BootImage) -> Result<Option<AdoptionOffer>> {
    if !matches!(selected.source(), ImageSource::ProjectDefault(_)) {
        return Ok(None);
    }
    ImageAuthority::host()?.adoption_offer(selected)
}

fn adoption_offer_in(
    authority: &ImageAuthority,
    selected: &BootImage,
) -> Result<Option<AdoptionOffer>> {
    if !matches!(selected.source(), ImageSource::ProjectDefault(_)) {
        return Ok(None);
    }
    match authority.observe_default() {
        DefaultObservation::Retained { reference, path } => Ok(Some(
            AdoptionOffer::retained_default(reference, path, selected.configuration()),
        )),
        DefaultObservation::Uninitialized { .. } => Ok(None),
        DefaultObservation::Unavailable { message } => Err(anyhow!(message)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot_image::ConfiguredTiers;
    use crate::config::{ConfiguredImage, ConfiguredImages, ImageTierFixture};

    fn project() -> ProjectDir {
        ProjectDir::from_path_for_tests(&std::env::current_dir().unwrap()).unwrap()
    }

    fn retain(home: &std::path::Path, reference: &str) {
        let directory = home.join(crate::config::USER_CONFIG_DIR_RELATIVE);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("default-image.json"),
            super::default_selection::encode_snapshot(
                &ImmutableImageRef::parse(reference).unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    }

    /// The exact default SDK reference is asserted in memory, never through
    /// printed output (which redacts the default tier). With an isolated `HOME`
    /// and a record seeded from `A`, a changed recommendation `B` must not win,
    /// and neither `Display` nor `Debug` may name the record-sourced reference.
    #[test]
    fn a_retained_record_is_the_exact_default_reference() {
        const A: &str =
            "localhost:1/a@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const B: &str =
            "localhost:1/b@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        env.set_var("AGENT_VM_TEST_DEFAULT_IMAGE", B);
        retain(home.path(), A);

        let empty = ConfiguredImages::for_test(ImageTierFixture {
            user: None,
            project: None,
            ..Default::default()
        });
        let boot = select_boot_image(None, ConfiguredTiers::Read(&empty), &project()).unwrap();
        assert_eq!(
            boot.reference().as_str(),
            A,
            "the record wins over the seam"
        );
        assert!(boot.is_default());
        assert!(
            !boot.to_string().contains(A),
            "Display leaked the record: {boot}"
        );
        assert!(
            !format!("{boot:?}").contains(A),
            "Debug leaked the record: {boot:?}"
        );
        assert!(
            !boot.to_string().contains(B),
            "Display leaked the seam: {boot}"
        );
    }

    /// The *SDK input*, not merely the selector: the reference the real
    /// `SandboxConfig` is built with must be the retained record's exact digest.
    /// Asserted in memory (serialized to a `Value`, never printed), so it holds
    /// even though the default tier is display-redacted.
    #[test]
    fn a_retained_record_is_the_sdk_config_image_reference() {
        const A: &str =
            "localhost:1/a@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const B: &str =
            "localhost:1/b@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        env.set_var("AGENT_VM_TEST_DEFAULT_IMAGE", B);
        // A retained default that already names B: the selection must hand the
        // SDK exactly that digest, not the recommendation the seam offers.
        retain(home.path(), B);
        let empty = ConfiguredImages::for_test(ImageTierFixture {
            user: None,
            project: None,
            ..Default::default()
        });
        let boot = select_boot_image(None, ConfiguredTiers::Read(&empty), &project()).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let config = runtime.block_on(async {
            microsandbox::Sandbox::builder("agent-vm-test")
                .image(boot.reference().as_str())
                .replace()
                .build()
                .await
                .expect("building the test sandbox config")
        });
        let value = serde_json::to_value(&config).unwrap();
        assert_eq!(
            value["image"]["Oci"]["reference"],
            serde_json::json!(B),
            "the SDK config must carry the retained digest"
        );
        assert!(boot.reference().as_str() != A);
    }

    /// An `ALIAS:image` selection names the alias and the declaring source
    /// file, and an explicit source never establishes a project default
    /// (ADR-0074).
    #[test]
    fn an_explicit_source_never_establishes_a_project_default() {
        let configured = ConfiguredImages::for_test(ImageTierFixture {
            project: Some(ConfiguredImage::for_test_via(
                "localhost:1/repo:latest",
                "/w/app/.agent-vm/config.toml",
                "repo",
            )),
            ..Default::default()
        });
        let boot = select_boot_image(None, ConfiguredTiers::Read(&configured), &project()).unwrap();
        assert!(!boot.is_default());
        assert!(matches!(
            crate::image_pin::establishment_for_tests(&boot).unwrap(),
            crate::image_pin::DefaultAction::None
        ));
    }
}
