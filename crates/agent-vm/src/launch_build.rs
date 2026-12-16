//! A **launch build** (CONTEXT.md, ADR-0061): `--dockerfile FILE` typed on the
//! command line builds FILE and boots exactly the result, for this launch.
//!
//! ```text
//! resolve   d/Dockerfile → /home/u/p/d/Dockerfile (canonical)
//!           tag = agent-vm.invalid/dockerfile/3f9a…e1:latest   (sha256 of canonical bytes)
//!           (the project route hashes its load-validated lexical path instead
//!           and never re-resolves it: ADR-0087 R19)
//!           context = /home/u/p/d                           (typed parent, absolute)
//! probe     docker buildx build -f /home/u/p/d/Dockerfile --platform linux/arm64
//!           --provenance=false --sbom=false
//!           --output type=image,oci-mediatypes=true,store=false
//!           --metadata-file MSB_HOME/tmp/image-XXXX/probe.json /home/u/p/d
//!           stdin=/dev/null  stdout=/dev/null  stderr=inherit    exit≠0 → launcher failure, nothing re-run
//! reuse     probe.json containerimage.digest = sha256:abcd…
//!           read repo@sha256:abcd…, CachedOnly (shared barrier, released)
//!           present → BuiltImage(repo@sha256:abcd…); tag untouched; skip to "==> Boot image"
//! export    (on a miss) same argv but --output type=oci,dest=-
//!           stdout=MSB_HOME/tmp/image-XXXX/result.tar
//! publish   tag → digest sha256:abcd…   (exclusive barrier, then released)
//! read back tag, CachedOnly, digest must == sha256:abcd…  → BuiltImage(repo@sha256:abcd…)
//! ==> Boot image: --dockerfile d/Dockerfile
//! prepare   repo@sha256:abcd…, CachedOnly, shared barrier held through create
//! SDK create .image("agent-vm.invalid/dockerfile/3f9a…e1@sha256:abcd…")
//!            PullPolicy::Never, no .insecure()  (cache-only; never a registry)
//! ```

use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, anyhow, bail};

use crate::boot_image::BootImage;
use crate::boot_image::ImageLabel;
use crate::image_build::{self, BuildOptions, DockerBuild, ProbeRun, ProbeUnreported};
use crate::image_pin::{
    BuiltImage, ImageAuthority, ManifestDigest, ProbedCache, UnpinnedPublication,
};
use crate::image_publish::{PublishPurpose, ResultReference};
use crate::one_line;
use std::os::fd::AsFd as _;

const REPOSITORY: &str = "agent-vm.invalid/dockerfile";
const LAUNCH_BUILD_HINT: &str = "this needs a working Docker with buildx and a builder that \
supports both of this build's outputs: `--output type=image,oci-mediatypes=true,store=false` for the \
probe and `--output type=oci` for the export (set `BUILDX_BUILDER` to pick one); for other build \
options, build with `agent-vm image build` and launch the result with `--image`";

/// `--dockerfile` typed alongside a typed `--image`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DockerfileImageConflict;

impl std::fmt::Display for DockerfileImageConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "--dockerfile and --image cannot be used together: --dockerfile builds the image this launch boots"
        )
    }
}

impl std::error::Error for DockerfileImageConflict {}

/// Where this launch build came from, for every user-facing sentence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BuildOrigin {
    /// `--dockerfile FILE`, as typed (ADR-0061).
    Typed(PathBuf),
    /// The project config's `dockerfile` (ADR-0087).
    ProjectConfig(PathBuf),
}

impl std::fmt::Display for BuildOrigin {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Typed(typed) => write!(formatter, "--dockerfile {}", one_line::path(typed)),
            Self::ProjectConfig(path) => write!(
                formatter,
                "project config dockerfile {}",
                one_line::path(path)
            ),
        }
    }
}

/// The bytes one launch build builds, and where its context comes from.
///
/// `Typed` is ADR-0061's unchanged host-client route. `Approved` is the project
/// route: the approved buffer is staged, and the context is the **held**
/// descriptor the load admitted — never re-walked from a lexical route, never
/// derived from `dockerfile.path().parent()`.
#[allow(clippy::large_enum_variant)] // one recipe per launch; the approved arm owns the plan's
// identity, staging admission and bytes, and boxing it would separate them
pub(crate) enum Recipe {
    Typed {
        dockerfile: PathBuf,
        context: PathBuf,
    },
    Approved {
        dockerfile: crate::config_pins::ApprovedDockerfile,
        context: crate::config_pins::HeldContext,
    },
}

impl std::fmt::Debug for Recipe {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Typed {
                dockerfile,
                context,
            } => formatter
                .debug_struct("Typed")
                .field("dockerfile", dockerfile)
                .field("context", context)
                .finish(),
            Self::Approved { context, .. } => formatter
                .debug_struct("Approved")
                .field("context", context)
                .finish_non_exhaustive(),
        }
    }
}

/// One resolved launch build. Paths are absolute and lexically joined to the cwd,
/// never re-canonicalized, so Docker reads what the user named.
///
/// It is carried by `Dispatch::Launch` and consumed by `run::launch`; nothing
/// here selects, prompts or checks a pin. `boot_plan` is the single selection
/// owner for both recipes.
#[derive(Debug)]
pub(crate) struct LaunchBuild {
    origin: BuildOrigin,
    recipe: Recipe,
    result: ResultReference,
}

/// Where a build runs.
pub(crate) enum BuildRuntime {
    /// By-name `MSB_HOME/tmp` staging (`image build`, typed `--dockerfile`).
    Ordinary,
    /// The materialized runtime state, whose descriptor-relative staging a
    /// project build must use.
    Project(crate::image_staging::MaterializedRuntime),
}

impl LaunchBuild {
    pub(crate) fn resolve(typed: &Path) -> Result<Self> {
        let cwd =
            std::env::current_dir().context("reading the current directory for --dockerfile")?;
        Self::resolve_from(typed, &cwd)
    }

    /// Pure apart from the filesystem reads, so tests need no cwd change.
    ///
    /// `metadata` (which follows symlinks) answers "is this a regular file?" and
    /// turns a trailing slash on a non-directory into `ENOTDIR`, so
    /// `--dockerfile Dockerfile/` fails rather than being silently accepted —
    /// `canonicalize` alone drops that trailing slash. `canonicalize` supplies
    /// the identity bytes the internal tag is hashed from.
    fn resolve_from(typed: &Path, cwd: &Path) -> Result<Self> {
        if typed.as_os_str().is_empty() {
            bail!("--dockerfile needs a path to a Dockerfile, got an empty value");
        }
        let dockerfile = cwd.join(typed);
        let shown = one_line::path(typed);
        let metadata = std::fs::metadata(&dockerfile)
            .with_context(|| format!("resolving --dockerfile {shown}"))?;
        if !metadata.is_file() {
            bail!(
                "--dockerfile {shown} is not a regular file; pass the Dockerfile itself (e.g. --dockerfile DIR/Dockerfile)"
            );
        }
        let context = dockerfile
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| cwd.to_path_buf());
        let result = result_reference(&dockerfile)?;
        Ok(Self {
            origin: BuildOrigin::Typed(typed.to_path_buf()),
            recipe: Recipe::Typed {
                dockerfile,
                context,
            },
            result,
        })
    }

    /// The project route (ADR-0087): the approved bytes and the descriptor the
    /// load retained.
    ///
    /// It never materializes or re-walks a context route. The admitted staging
    /// root is *not* part of the recipe: the plan that admitted it carries it, so
    /// a build cannot be handed a route nothing admitted (M15).
    pub(crate) fn approved(
        dockerfile: crate::config_pins::ApprovedDockerfile,
        context: crate::config_pins::HeldContext,
    ) -> Result<Self> {
        let result = project_result_reference(dockerfile.dockerfile().path())?;
        Ok(Self {
            origin: BuildOrigin::ProjectConfig(dockerfile.dockerfile().path().to_path_buf()),
            recipe: Recipe::Approved {
                dockerfile,
                context,
            },
            result,
        })
    }

    /// The typed recipe's context directory, for tests and diagnostics.
    #[cfg(test)]
    pub(crate) fn recipe_context(&self) -> Option<&Path> {
        match &self.recipe {
            Recipe::Typed { context, .. } => Some(context),
            Recipe::Approved { .. } => None,
        }
    }

    /// The typed launch build's selection. A project recipe has no `BootImage`
    /// here: `boot_plan` creates the one project `BootImage` beside it.
    pub(crate) fn boot_image(&self) -> Option<BootImage> {
        match (&self.recipe, &self.origin) {
            (Recipe::Typed { .. }, BuildOrigin::Typed(typed)) => Some(BootImage::launch_build(
                self.result.image_ref().clone(),
                typed.clone(),
            )),
            (Recipe::Typed { .. }, BuildOrigin::ProjectConfig(path)) => Some(
                BootImage::launch_build(self.result.image_ref().clone(), path.clone()),
            ),
            (Recipe::Approved { .. }, _) => None,
        }
    }

    /// `==> Building {origin} (context {ctx})`; one line, measured paths escaped.
    /// Goes to stderr only (`LaunchNotices::to_stderr`): Docker's stdout is the
    /// archive file and nothing in this path writes to the launcher's stdout (R18).
    pub(crate) fn notice(&self) -> String {
        let context = match &self.recipe {
            Recipe::Typed { context, .. } => one_line::path(context),
            Recipe::Approved { context, .. } => one_line::path(context.path()),
        };
        format!("==> Building {} (context {context})", self.origin)
    }

    /// Docker could not be run at all.
    fn running_docker(&self) -> String {
        format!(
            "running `docker buildx build` for {}; {LAUNCH_BUILD_HINT}",
            self.origin
        )
    }

    /// Docker ran and reported failure. Never followed by an export: Docker's
    /// verdict is final (ADR-0061 §11, ADR-0071 §5).
    fn build_failed(&self, exit: i32) -> anyhow::Error {
        anyhow!(
            "docker buildx build failed (exit {exit}) for {}; nothing was booted; {LAUNCH_BUILD_HINT}",
            self.origin
        )
    }

    /// Probe → (cached: done) → export → publish → verify. Runs before the banner
    /// (ADR-0061 §8, ADR-0071).
    pub(crate) async fn build(
        &self,
        runtime: &BuildRuntime,
        label: &ImageLabel,
    ) -> Result<BuiltImage> {
        crate::msb_preflight::ensure_db_not_ahead().await?;
        let authority = ImageAuthority::host()?;
        self.build_with_authority(&authority, runtime, label).await
    }

    /// [`Self::build`] over an injected authority, so in-process tests can
    /// supply tempdir roots and an in-memory archive-exporter adapter.
    pub(crate) async fn build_with_authority(
        &self,
        authority: &ImageAuthority,
        runtime: &BuildRuntime,
        label: &ImageLabel,
    ) -> Result<BuiltImage> {
        match (&self.recipe, runtime) {
            (
                Recipe::Typed {
                    dockerfile,
                    context,
                },
                BuildRuntime::Ordinary,
            ) => {
                self.build_typed(authority, dockerfile, context, label)
                    .await
            }
            (
                Recipe::Approved {
                    dockerfile,
                    context,
                    ..
                },
                BuildRuntime::Project(runtime),
            ) => {
                self.build_approved(authority, dockerfile, context, runtime, label)
                    .await
            }
            (Recipe::Typed { .. }, BuildRuntime::Project(_)) => Err(anyhow!(
                "internal: a typed --dockerfile build cannot use the project runtime state"
            )),
            (Recipe::Approved { .. }, BuildRuntime::Ordinary) => Err(anyhow!(
                "internal: a project Dockerfile build needs the materialized runtime state"
            )),
        }
    }

    /// ADR-0061's unchanged body: by-name staging, the ordinary client.
    async fn build_typed(
        &self,
        authority: &ImageAuthority,
        dockerfile: &Path,
        context: &Path,
        label: &ImageLabel,
    ) -> Result<BuiltImage> {
        let publication = UnpinnedPublication::begin_with(authority.clone())?;
        let adapter = authority.acquisition().adapter().clone();
        let staging = publication.stage()?;
        let options = BuildOptions::default();
        let docker = DockerBuild {
            dockerfile: Some(dockerfile.as_os_str()),
            context: context.as_os_str(),
            options: &options,
        };
        let reported = match image_build::probe_with(
            adapter.as_ref(),
            &docker,
            &staging.probe_metadata_path(),
        )
        .await
        .with_context(|| self.running_docker())?
        {
            // Docker's verdict is final: a failing step is never re-run (ADR-0071 §5).
            ProbeRun::Failed(exit) => return Err(self.build_failed(exit)),
            ProbeRun::Built(reported) => reported,
        };
        let probed = match reuse(authority, &self.result, reported, label).await {
            Reuse::Cached(built) => return Ok(built), // `staging` drops here too (R18)
            Reuse::Export { probed } => probed,
        };
        let exit = image_build::export_archive_with(
            adapter.as_ref(),
            &docker,
            staging.writer()?,
            Stdio::null(),
        )
        .await
        .with_context(|| self.running_docker())?;
        if exit != 0 {
            // Never import from a command that reported failure (same rule as `image build`).
            return Err(self.build_failed(exit));
        }
        let built = publication
            .publish_unpinned(
                staging.path(),
                &self.result,
                PublishPurpose::LaunchBuild {
                    origin: &self.origin,
                },
                label,
            )
            .await?;
        self.log_probe_disagreement(probed.as_ref(), built.digest());
        Ok(built)
    }

    /// ADR-0087 §5: agent-vm hands Docker only the approved buffer and the held
    /// context. That the host's Docker consumes them faithfully is gap G1.
    ///
    /// Every pathname comes from the staging capability, which revalidates the
    /// admitted chain before rendering it and again after each child exits; a
    /// mismatch refuses the build and its output is never used (R19 (a)-(c)).
    async fn build_approved(
        &self,
        authority: &ImageAuthority,
        dockerfile: &crate::config_pins::ApprovedDockerfile,
        context: &crate::config_pins::HeldContext,
        runtime: &crate::image_staging::MaterializedRuntime,
        label: &ImageLabel,
    ) -> Result<BuiltImage> {
        let publication = UnpinnedPublication::begin_with(authority.clone())?;
        let adapter = authority.acquisition().adapter().clone();
        // Read-only admission ran before consent; materialization is the one
        // creation point, and it has already happened.
        let staging = runtime.stage()?;
        let staged = staging.write_dockerfile(dockerfile.bytes())?;
        let metadata = staging.metadata_arg()?;
        let options = BuildOptions::default();
        let context_fd = context.duplicate()?;
        let docker = image_build::HeldBuild::new(&staged, context_fd.as_fd(), &options);
        let exit = image_build::probe_held_with(adapter.as_ref(), &docker, &metadata)
            .await
            .with_context(|| self.running_docker())?;
        // The chain is checked again now that the child is gone, before its output
        // is believed.
        let reported = if exit != 0 {
            staging.revalidate_for_build()?;
            return Err(self.build_failed(exit));
        } else {
            match staging.read_probe_metadata()? {
                Ok(bytes) => image_build::reported_digest(&bytes).map_err(|reason| {
                    tracing::debug!(%reason, "project probe reported no usable digest");
                    reason
                }),
                Err(reason) => Err(reason),
            }
        };
        let probed = match reuse(authority, &self.result, reported, label).await {
            Reuse::Cached(built) => return Ok(built),
            Reuse::Export { probed } => probed,
        };
        let writer = staging.export_writer()?;
        let exit = image_build::export_held_with(adapter.as_ref(), &docker, writer)
            .await
            .with_context(|| self.running_docker())?;
        if exit != 0 {
            staging.revalidate_for_build()?;
            return Err(self.build_failed(exit));
        }
        let archive = staging.archive_for_publish()?;
        let built = publication
            .publish_unpinned(
                &archive,
                &self.result,
                PublishPurpose::LaunchBuild {
                    origin: &self.origin,
                },
                label,
            )
            .await?;
        self.log_probe_disagreement(probed.as_ref(), built.digest());
        Ok(built)
    }

    /// Keep the probe/export disagreement debug line in this module's tracing
    /// target. The publication workflow already verified the published digest.
    fn log_probe_disagreement(&self, probed: Option<&ManifestDigest>, published: &ManifestDigest) {
        if let Some(probed) = probed
            && probed != published
        {
            tracing::debug!(
                %probed,
                published = %published,
                "launch-build probe and export digests differ"
            );
        }
    }
}

/// What a successful probe lets this launch do (ADR-0071).
#[derive(Debug)]
enum Reuse {
    /// The probed result is already cached: boot it; no export, no publication.
    Cached(BuiltImage),
    /// Export and publish (ADR-0061 §7). `probed` is kept only for the debug
    /// comparison.
    Export { probed: Option<ManifestDigest> },
}

/// Decide what a successful probe allows. Never fails: every problem here is a
/// probe problem, handled by exporting (ADR-0071 §5). Docker's own verdict was
/// already taken in `LaunchBuild::build`.
async fn reuse(
    authority: &ImageAuthority,
    result: &ResultReference,
    reported: Result<ManifestDigest, ProbeUnreported>,
    label: &ImageLabel,
) -> Reuse {
    let probed = match reported {
        Ok(digest) => digest,
        Err(reason) => {
            tracing::debug!(%reason, "launch-build probe reported no usable digest; exporting");
            return Reuse::Export { probed: None };
        }
    };
    #[allow(clippy::disallowed_methods)]
    // A launch build boots its own probed result unpinned, as it boots its export (ADR-0061 §6, ADR-0071).
    let cached = authority.cached_unpinned(result, &probed, label).await;
    match cached {
        Ok(ProbedCache::Cached(built)) => {
            tracing::debug!(digest = %probed, "launch-build probe result is cached; skipping the export");
            Reuse::Cached(built)
        }
        Ok(ProbedCache::Miss) => {
            tracing::debug!(digest = %probed, "launch-build probe result is not cached; exporting");
            Reuse::Export {
                probed: Some(probed),
            }
        }
        // Handled by exporting: the export path's own reads report a cache that is
        // really broken.
        Err(error) => {
            tracing::debug!(
                digest = %probed,
                error = %format_args!("{error:#}"),
                "launch-build probe cache read failed; exporting"
            );
            Reuse::Export {
                probed: Some(probed),
            }
        }
    }
}

/// `agent-vm.invalid/dockerfile/<sha256 hex of the resolved path's bytes>:latest`
/// for the typed route.
///
/// `lexical_path` is the path `--dockerfile` named. ADR-0061's typed route reads
/// the file the name resolves to, so the reference is derived from that
/// resolution.
pub(crate) fn result_reference(lexical_path: &Path) -> Result<ResultReference> {
    let canonical = lexical_path.canonicalize().with_context(|| {
        format!(
            "resolving {} for its launch build reference",
            one_line::path(lexical_path)
        )
    })?;
    reference_of_path(&canonical)
}

/// The same internal tag for the project route (ADR-0087 R19/R13), derived from
/// the path the **load** validated.
///
/// The project route never re-reads its Dockerfile, so nothing after the load may
/// re-resolve its name either: selection and the approved recipe compute this tag
/// from the same `ProjectDockerfile`'s normalized lexical path, so a rename or a
/// swapped symlinked parent between the load, the consent and the build cannot
/// change the tag or make a held build fail.
pub(crate) fn project_result_reference(validated_path: &Path) -> Result<ResultReference> {
    debug_assert!(
        validated_path.is_absolute(),
        "a project path was normalized and made absolute by the load"
    );
    reference_of_path(validated_path)
}

fn reference_of_path(path: &Path) -> Result<ResultReference> {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::ffi::OsStrExt as _;
    let hex: String = Sha256::digest(path.as_os_str().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{REPOSITORY}/{hex}:latest").parse().map_err(|_| {
        anyhow!("internal error: the launch build reference is not a valid OCI reference")
    })
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // the caching seam under test is the ban's target
mod tests {
    use super::*;
    use crate::image_publish::test_archive;
    use crate::image_publish::{ImageTarget, PublishPurpose};
    use microsandbox::sandbox::PullPolicy;

    /// M2: the project tag is a pure function of the path the load validated, and
    /// nothing after the load re-resolves it. A rename between the load and the
    /// recipe cannot change the tag or fail a held build.
    #[test]
    fn a_project_reference_is_its_validated_lexical_path_and_a_rename_cannot_move_it() {
        let dir = tempfile::tempdir().unwrap();
        // Canonical, so the typed route's resolution below is the identity and the
        // only difference under test is what happens after a rename.
        let real = dir.path().canonicalize().unwrap().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let dockerfile = real.join("Dockerfile");
        std::fs::write(&dockerfile, b"FROM scratch\n").unwrap();

        // The typed route resolves the name it is about to read; on a path with no
        // symlink that is the same value.
        let from_load = project_result_reference(&dockerfile).unwrap();
        assert_eq!(
            from_load.as_str(),
            result_reference(&dockerfile).unwrap().as_str()
        );

        // The consent was committed for this path and the file is renamed away
        // before the recipe is built: the project tag is unchanged, and it is
        // still computable. The typed route, which reads the name, is not.
        std::fs::rename(&dockerfile, real.join("Dockerfile.moved")).unwrap();
        assert_eq!(
            project_result_reference(&dockerfile).unwrap().as_str(),
            from_load.as_str()
        );
        assert!(
            result_reference(&dockerfile).is_err(),
            "the typed route still resolves the name it reads"
        );

        // A different path is a different tag, so the two agreements above are
        // not one value that ignores its input.
        assert_ne!(
            project_result_reference(&real.join("Dockerfile.moved"))
                .unwrap()
                .as_str(),
            from_load.as_str()
        );
    }

    #[test]
    fn resolve_from_paths_contexts_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();

        let dockerfile = cwd.join("Dockerfile");
        std::fs::write(&dockerfile, b"FROM scratch\n").unwrap();

        let sub = cwd.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let sub_dockerfile = sub.join("Dockerfile");
        std::fs::write(&sub_dockerfile, b"FROM scratch\n").unwrap();

        // Relative Dockerfile in cwd
        let resolved = LaunchBuild::resolve_from(Path::new("Dockerfile"), cwd).unwrap();
        assert_eq!(
            resolved.recipe_context(),
            Some(cwd),
            "the typed context is the Dockerfile's parent"
        );
        assert_eq!(resolved.origin.to_string(), "--dockerfile Dockerfile");

        // Relative ./Dockerfile in cwd (same canonical path -> same tag)
        let resolved_dot = LaunchBuild::resolve_from(Path::new("./Dockerfile"), cwd).unwrap();
        assert_eq!(resolved_dot.result.as_str(), resolved.result.as_str());

        // Relative sub/Dockerfile
        let resolved_sub = LaunchBuild::resolve_from(Path::new("sub/Dockerfile"), cwd).unwrap();
        assert_eq!(resolved_sub.recipe_context(), Some(sub.as_path()));

        // Absolute Dockerfile
        let resolved_abs = LaunchBuild::resolve_from(&sub_dockerfile, cwd).unwrap();
        assert_eq!(
            resolved_abs.result.as_str(),
            resolved_sub.result.as_str(),
            "the same file resolved relatively and absolutely is one build"
        );
        assert_eq!(resolved_abs.recipe_context(), Some(sub.as_path()));

        // Symlink: link/Dockerfile -> ../real/Dockerfile
        let real_dir = cwd.join("real");
        std::fs::create_dir_all(&real_dir).unwrap();
        let real_dockerfile = real_dir.join("Dockerfile");
        std::fs::write(&real_dockerfile, b"FROM scratch\n").unwrap();

        let link_dir = cwd.join("link");
        std::fs::create_dir_all(&link_dir).unwrap();
        let link_dockerfile = link_dir.join("Dockerfile");
        std::os::unix::fs::symlink("../real/Dockerfile", &link_dockerfile).unwrap();

        let resolved_link = LaunchBuild::resolve_from(Path::new("link/Dockerfile"), cwd).unwrap();
        assert_eq!(resolved_link.recipe_context(), Some(link_dir.as_path())); // typed parent
        // `-f` gets the typed path, never the canonical one: Docker reads what the
        // user named, and a broken link target must fail there rather than here.
        assert_eq!(
            resolved_link.origin.to_string(),
            "--dockerfile link/Dockerfile"
        );
        let resolved_real = LaunchBuild::resolve_from(Path::new("real/Dockerfile"), cwd).unwrap();
        assert_eq!(resolved_link.result.as_str(), resolved_real.result.as_str()); // same canonical bytes -> same tag
    }

    #[test]
    fn different_files_have_different_tags_matching_format() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        let f1 = cwd.join("Dockerfile1");
        let f2 = cwd.join("Dockerfile2");
        std::fs::write(&f1, b"FROM scratch\n").unwrap();
        std::fs::write(&f2, b"FROM scratch\n").unwrap();

        let r1 = LaunchBuild::resolve_from(Path::new("Dockerfile1"), cwd).unwrap();
        let r2 = LaunchBuild::resolve_from(Path::new("Dockerfile2"), cwd).unwrap();
        assert_ne!(r1.result.as_str(), r2.result.as_str());

        let tag = r1.result.as_str();
        assert!(tag.starts_with("agent-vm.invalid/dockerfile/"));
        assert!(tag.ends_with(":latest"));
        let hex = &tag["agent-vm.invalid/dockerfile/".len()..tag.len() - ":latest".len()];
        assert_eq!(hex.len(), 64);
        assert!(hex.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn missing_directory_and_empty_paths_fail() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();

        // Empty path
        let err_empty = LaunchBuild::resolve_from(Path::new(""), cwd).unwrap_err();
        assert_eq!(
            err_empty.to_string(),
            "--dockerfile needs a path to a Dockerfile, got an empty value"
        );

        // Missing file
        let err_missing = LaunchBuild::resolve_from(Path::new("nonexistent"), cwd).unwrap_err();
        let msg = format!("{err_missing:#}");
        assert!(msg.contains("resolving --dockerfile nonexistent"));

        // Directory
        let err_dir = LaunchBuild::resolve_from(Path::new("."), cwd).unwrap_err();
        assert!(err_dir.to_string().contains("is not a regular file"));

        // Trailing slash on file
        let file = cwd.join("Dockerfile");
        std::fs::write(&file, b"FROM scratch\n").unwrap();
        let err_slash = LaunchBuild::resolve_from(Path::new("Dockerfile/"), cwd).unwrap_err();
        let msg = format!("{err_slash:#}");
        assert!(msg.contains("resolving --dockerfile Dockerfile/"));

        // Trailing slash on directory
        let sub = cwd.join("subdir");
        std::fs::create_dir_all(&sub).unwrap();
        let err_dir_slash = LaunchBuild::resolve_from(Path::new("subdir/"), cwd).unwrap_err();
        assert!(err_dir_slash.to_string().contains("is not a regular file"));
    }

    #[test]
    fn path_with_newlines_escaped_on_one_line() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        let bad_path = Path::new("test\nDockerfile");
        let err = LaunchBuild::resolve_from(bad_path, cwd).unwrap_err();
        let shown = format!("{err:#}");
        assert!(!shown.contains('\n'), "a newline must be escaped: {shown}");
        assert!(
            shown.contains("\\x0a"),
            "the newline must render as \\x0a: {shown}"
        );
    }

    /// A cache holding a fixture archive, isolated from the developer's own.
    async fn cached_fixture(marker: &str) -> (ImageTarget, ResultReference, String) {
        let target = ImageTarget::resolve().await.unwrap();
        let archive_dir = tempfile::tempdir().unwrap();
        let written = test_archive::write(
            &archive_dir.path().join("a.tar"),
            &test_archive::ArchiveSpec {
                marker: marker.to_string(),
                ..Default::default()
            },
        );
        let dir = tempfile::tempdir().unwrap();
        let dockerfile = dir.path().join("Dockerfile");
        std::fs::write(&dockerfile, b"FROM scratch\n").unwrap();
        let result = result_reference(&dockerfile).unwrap();
        let published = target
            .publish(
                &written.path,
                &result,
                PublishPurpose::LaunchBuild {
                    origin: &BuildOrigin::Typed(PathBuf::from("Dockerfile")),
                },
            )
            .await
            .unwrap();
        // The read-back is what preserves `repo@digest` metadata, which is the
        // only thing a later probe hit can find (ADR-0071 §2).
        let label = ImageLabel::for_result_reference(result.as_str());
        crate::image_pin::read_back_unpinned(&published, &label)
            .await
            .unwrap();
        (target, result, written.manifest_digest)
    }

    /// A hit is `Reuse::Cached`, and what it boots is exactly `repo@D`.
    #[tokio::test]
    async fn reuse_boots_a_cached_probe_digest() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let msb_home = tempfile::tempdir().unwrap();
        env.set_var("MSB_HOME", msb_home.path());

        let (_target, result, digest) = cached_fixture("cached").await;
        let label = ImageLabel::for_result_reference(result.as_str());
        let probed = ManifestDigest::parse(&digest).unwrap();

        let authority = ImageAuthority::host().unwrap();
        let reused = reuse(&authority, &result, Ok(probed.clone()), &label).await;
        let Reuse::Cached(built) = reused else {
            panic!("a cached probe digest must be reused, got {reused:?}");
        };
        let prepared = crate::image_pin::prepare_unpinned(&built, &label)
            .await
            .unwrap();
        let repo = result.as_str().split(':').next().unwrap();
        assert_eq!(
            prepared.sdk_reference(),
            format!("{repo}@{digest}"),
            "the hit boots the probed digest itself"
        );
        assert_eq!(prepared.pull_policy(), PullPolicy::Never);
        assert!(prepared.is_cache_only());
        assert!(!home.path().join(".config").exists());
    }

    /// A miss is `Reuse::Export`, carrying the digest only for the debug line.
    #[tokio::test]
    async fn reuse_exports_an_uncached_digest() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let msb_home = tempfile::tempdir().unwrap();
        env.set_var("MSB_HOME", msb_home.path());

        let dir = tempfile::tempdir().unwrap();
        let dockerfile = dir.path().join("Dockerfile");
        std::fs::write(&dockerfile, b"FROM scratch\n").unwrap();
        let result = result_reference(&dockerfile).unwrap();
        let label = ImageLabel::for_result_reference(result.as_str());
        let probed = ManifestDigest::parse(&format!("sha256:{}", "b".repeat(64))).unwrap();

        let authority = ImageAuthority::host().unwrap();
        match reuse(&authority, &result, Ok(probed.clone()), &label).await {
            Reuse::Export {
                probed: Some(carried),
            } => assert_eq!(carried, probed),
            other => panic!("an uncached digest must export, got {other:?}"),
        }
    }

    /// A probe problem (here: nothing reported) exports, and carries no digest.
    #[tokio::test]
    async fn reuse_exports_when_the_probe_reported_nothing() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let msb_home = tempfile::tempdir().unwrap();
        env.set_var("MSB_HOME", msb_home.path());

        let dir = tempfile::tempdir().unwrap();
        let dockerfile = dir.path().join("Dockerfile");
        std::fs::write(&dockerfile, b"FROM scratch\n").unwrap();
        let result = result_reference(&dockerfile).unwrap();
        let label = ImageLabel::for_result_reference(result.as_str());

        let authority = ImageAuthority::host().unwrap();
        match reuse(&authority, &result, Err(ProbeUnreported::NoDigest), &label).await {
            Reuse::Export { probed: None } => {}
            other => panic!("an unreported digest must export, got {other:?}"),
        }
    }

    /// A cache that cannot be read exports too: the decision never panics and
    /// never fails a launch.
    #[tokio::test]
    async fn reuse_exports_when_the_cache_cannot_be_read() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let msb_home = tempfile::tempdir().unwrap();
        env.set_var("MSB_HOME", msb_home.path());

        let target = ImageTarget::resolve().await.unwrap();
        // A cache whose shared barrier cannot be opened. The fault is undone on
        // drop for the rest of this test binary.
        let _fault = crate::image_acquire::PublicationLockFault::install(target.cache_dir());
        let dir = tempfile::tempdir().unwrap();
        let dockerfile = dir.path().join("Dockerfile");
        std::fs::write(&dockerfile, b"FROM scratch\n").unwrap();
        let result = result_reference(&dockerfile).unwrap();
        let label = ImageLabel::for_result_reference(result.as_str());
        let probed = ManifestDigest::parse(&format!("sha256:{}", "c".repeat(64))).unwrap();

        let authority = ImageAuthority::host().unwrap();
        match reuse(&authority, &result, Ok(probed.clone()), &label).await {
            Reuse::Export {
                probed: Some(carried),
            } => assert_eq!(carried, probed),
            other => panic!("a broken cache must export, got {other:?}"),
        }
    }

    #[test]
    fn boot_image_and_notice() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        let file = cwd.join("Dockerfile");
        std::fs::write(&file, b"FROM scratch\n").unwrap();

        let resolved = LaunchBuild::resolve_from(Path::new("Dockerfile"), cwd).unwrap();
        let boot = resolved
            .boot_image()
            .expect("a typed launch build has a selection");
        assert_eq!(boot.label().text(), "--dockerfile Dockerfile");
        assert!(!boot.is_default());
        assert!(!boot.label().is_redacted());

        let notice = resolved.notice();
        assert!(notice.starts_with("==> Building --dockerfile Dockerfile (context "));
    }

    /// The launch-build probe/export path through the archive-exporter adapter
    /// and explicit tempdir roots, with no Docker child process.
    #[tokio::test]
    async fn in_memory_archive_exporter_builds_a_launch_image_in_process() {
        use crate::image_acquire::test_adapter::{FixtureImage, MemoryImageAdapter};

        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let cache = root.path().join("cache");
        let work = root.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        let dockerfile = work.join("Dockerfile");
        std::fs::write(&dockerfile, b"FROM scratch\n").unwrap();
        let build = LaunchBuild::resolve_from(Path::new("Dockerfile"), &work).unwrap();
        let adapter = MemoryImageAdapter::new();
        let fixture = FixtureImage::from_marker("adapter-launch");
        adapter.set_probe_digest(&fixture.manifest_digest);
        adapter.set_tool_archive(&fixture);
        let authority = ImageAuthority::rooted(home.clone(), cache.clone(), adapter.clone());
        let built = build
            .build_with_authority(
                &authority,
                &BuildRuntime::Ordinary,
                &build.boot_image().unwrap().label(),
            )
            .await
            .unwrap();
        assert_eq!(built.digest().as_str(), fixture.manifest_digest);
        let calls = adapter.tool_log();
        assert_eq!(calls.len(), 2, "one probe then one export: {calls:?}");
        assert!(calls[0].argv.iter().any(|arg| arg.contains("type=image")));
        assert!(calls[1].argv.iter().any(|arg| arg.contains("type=oci")));
        assert!(
            !home.join(".config/agent-vm/image-pins.json").exists(),
            "a launch build writes no approval"
        );
    }
}
