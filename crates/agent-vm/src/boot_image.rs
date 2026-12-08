//! Selects the one **boot image** a session uses.
//!
//! The image is a property of the *session*, not of the launched tool: a tool
//! is a runtime declaration describing how to launch software the image already
//! contains (see CONTEXT.md → *Tool* / *Boot image*). This module owns the one
//! precedence order every verb shares —
//!
//! ```text
//! --dockerfile (launch only; exclusive with a typed --image)
//!   > --image > AGENT_VM_IMAGE_TAG (empty = unset)
//!   > project image (its own, or an ALIAS:image source selection)
//!   > user image (the :trust source) > default
//! ```
//!
//! — so `run`, `image pull`, `setup`, `doctor`, `image show` and import's completion
//! check cannot disagree about which image a session boots. `run::launch` resolves
//! `--dockerfile` first because only a launch has the flag; when it is present the
//! lower tiers are ignored, and a typed `--image` beside it is an explicit conflict
//! rather than an override.
//! The **catalog is deliberately not an input**: changing the
//! runtime tool declaration must never change the image (issue #259).
//!
//! # The default slot: a project default, then the host's starting choice
//!
//! The last slot is not a compiled-in string. In order it is the **project's own
//! default** (recorded with that project's approvals, ADR-0067), then the host's
//! **retained default** ([`default_selection`]), then the compiled-in **initial
//! recommendation**. A project's default is established write-once by its first
//! successful default-tier preparation, from whichever of the other two it
//! selected; only an explicit `image pull` moves it afterwards. A host record
//! that is absent is offered the recommendation, and only a preparation that
//! actually *acquires* that reference's content records it. A record that exists
//! but is unreadable, non-regular or invalid is a **hard error**, never a reset
//! (that would silently discard the user's choice).
//!
//! Two consequences are deliberate and load-bearing (#261):
//!
//! * selection is lazy and read-only — `help` and a launch that a higher source
//!   wins evaluate no record and write nothing; `doctor` reads the records once,
//!   *observationally*, to report them (it still creates nothing);
//! * a failed initial acquisition leaves the host record **absent**, so a later,
//!   compatible recommendation (e.g. a future multiarch release) can rescue the
//!   user instead of stranding them on bytes their host cannot boot.
//!
//! `image set-default` replaces only the host's starting choice, after native
//! success and host-platform validation; [`adoption_offer`] is the one place an
//! explicit refresh offers that choice to an established project. Neither path
//! changes overrides or running sessions.
//!
//! # The default tier is not display data
//!
//! The default reference is record-sourced (or the launcher's recommendation on
//! an uninitialized host) and may name a private registry. [`BootImage::label`]
//! is therefore the one place that turns a selection into user-facing text: an
//! explicit source is its escaped reference plus origin, but the default tier is
//! a fixed label. The actual [`ImageRef`] still goes to the SDK unchanged; only
//! *display* redacts it, and [`inspect_selection`] is the one deliberate
//! exception: `agent-vm image show` reports the selected reference and its
//! provenance because that is what the user asked to inspect.
//!
//! # Config-file images are OCI-only
//!
//! A `--image`/`AGENT_VM_IMAGE_TAG` value is passed through as-is (non-empty,
//! NUL-free), preserving today's ability to boot a local rootfs directory or a
//! disk image. A config-file `image` is stricter: it must be an OCI reference.
//! The reason is a security boundary, not a convenience — the SDK treats a
//! leading `/`, `./`, `../`, `.` or `..` as a **host rootfs bind or disk
//! image** (`ImageSource::into_rootfs_source`), so a config file with
//! `image = "/"` would otherwise boot the host root filesystem as a writable
//! guest rootfs. The config acceptance decision is
//! the contracted [`config_image_is_acceptable`] kernel; the OCI parser, the
//! SDK's path predicate and the Unicode character measurement are the trusted
//! adapters that feed it. The command-line/env pass-through has its own, smaller
//! contracted kernel, [`override_image_is_acceptable`], so that "the parse of
//! untrusted input" is machine-checked on both boundaries (ADR-0018).
//!
//! A third boundary is the **immutable reference**: every reference this module
//! *stores* or *recommends* (the retained record and the initial recommendation)
//! must be pinned by digest, so exact content — not a moving tag — is what a
//! user retains. [`immutable_image_is_acceptable`] is that contraction.

use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use vstd::prelude::*;

use crate::config::ConfiguredImages;
use crate::project::ProjectDir;

pub(crate) mod default_selection;
pub(crate) mod upgrade;

/// A boot-image reference, validated at its boundary.
///
/// The two constructors encode the two policies: [`ImageRef::from_override`]
/// is the permissive command-line/env pass-through; [`ImageRef::from_config`]
/// is the OCI-only config-file rule. The text is stored **exactly** as given —
/// never trimmed or normalized — so what the user typed is what boots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImageRef(String);

impl ImageRef {
    /// `--image` / `AGENT_VM_IMAGE_TAG`: whatever msb accepts today (an OCI
    /// reference, a local rootfs directory, or a disk image). Non-empty and
    /// NUL-free; nothing else, so a user who today boots `--image ./rootfs` is
    /// not regressed.
    pub(crate) fn from_override(raw: String) -> anyhow::Result<Self> {
        let empty = raw.is_empty();
        let facts = OverrideImageFacts {
            nonempty: !empty,
            has_nul: raw.contains('\0'),
        };
        if !override_image_is_acceptable(facts) {
            // The kernel rejected; report which measured fact failed.
            if empty {
                bail!("image reference must not be empty");
            }
            bail!("image reference must not contain NUL");
        }
        Ok(Self(raw))
    }

    /// A config-file `image`: an OCI reference only. The error is a fixed
    /// reason that names no value, because the supplied text is untrusted
    /// config input and must not be echoed (config.rs's diagnostics policy).
    pub(crate) fn from_config(raw: &str) -> Result<Self, &'static str> {
        let facts = ConfigImageFacts {
            oci_valid: raw.parse::<microsandbox_image::Reference>().is_ok(),
            sdk_local_path: microsandbox_utils::looks_like_local_path_text(raw),
            characters_ok: !raw.is_empty()
                && !raw
                    .chars()
                    .any(|character| character.is_whitespace() || character.is_control()),
        };
        if config_image_is_acceptable(facts) {
            Ok(Self(raw.to_string()))
        } else {
            Err(
                "must be an OCI image reference (e.g. ghcr.io/owner/name:tag or \
                 repo@sha256:…); a local path is not accepted here — use --image for a local \
                 rootfs",
            )
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A boot-image reference whose *identity is exact content*: an OCI reference
/// carrying a digest.
///
/// This is the type every reference agent-vm **persists or recommends** must
/// cross, so a moving tag can never be mistaken for a retention: `repo:tag`
/// names whatever the registry serves next, `repo@sha256:…` names bytes. It is
/// deliberately not constructible from a `String` — the only entry point is
/// [`ImmutableImageRef::parse`], which reuses the config-image policy and then
/// requires the OCI parser to see a digest.
///
/// It is *never* display data: `Debug` redacts the reference (only
/// [`BootImage::label`] decides what user-facing text may say).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ImmutableImageRef(ImageRef);

impl fmt::Debug for ImmutableImageRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ImmutableImageRef(<redacted reference>)")
    }
}

impl ImmutableImageRef {
    /// Parse `raw` as an immutable OCI reference, or reject it with a fixed
    /// reason that names no value (the text is untrusted input).
    ///
    /// The text is retained **exactly** as given. `repo:tag@sha256:…` is
    /// accepted because the digest still fixes identity; a tag *without* a
    /// digest is not. Digest grammar is the OCI parser's own — narrower than
    /// the permissive `microsandbox_image::Digest::from_str`.
    pub(crate) fn parse(raw: &str) -> Result<Self, &'static str> {
        let config_acceptable = ImageRef::from_config(raw).is_ok();
        let has_digest = raw
            .parse::<microsandbox_image::Reference>()
            .map(|reference| reference.digest().is_some())
            .unwrap_or(false);
        let facts = ImmutableImageFacts {
            config_acceptable,
            has_digest,
        };
        if immutable_image_is_acceptable(facts) {
            Ok(Self(ImageRef(raw.to_string())))
        } else {
            Err("must be an immutable OCI image reference pinned by digest \
                 (e.g. registry.example/name@sha256:…); a moving tag or a local path cannot be \
                 retained as a default")
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub(crate) fn into_image_ref(self) -> ImageRef {
        self.0
    }
}

/// Where the selected image came from. The file-backed variants carry the
/// declaring config path so diagnostics can name it without a second,
/// same-typed parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ImageSource {
    /// `--dockerfile FILE`, as typed. The reference is the launch build's
    /// internal tag; a launch build is never pinned (ADR-0061).
    LaunchBuild(PathBuf),
    /// `--image`.
    CommandLine,
    /// `AGENT_VM_IMAGE_TAG`.
    Environment,
    /// `image` in `$HOME/.config/agent-vm/config.toml`.
    UserConfig(PathBuf),
    /// `image` in the project's host-managed config (ADR-0073):
    /// `$HOME/.config/agent-vm/projects/<project-id>/config.toml`.
    ProjectConfig(PathBuf),
    /// `dockerfile` in the project's host-managed config (ADR-0087 D2): it
    /// occupies the project `image` slot, so it is selected in that slot's place.
    /// The reference is the launch build's internal tag (`built as …`), and
    /// `file` is the declaring project config. Selecting it reads no pin: the
    /// pin is checked by whoever acts on this selection (D7).
    ProjectDockerfile { dockerfile: PathBuf, file: PathBuf },
    /// A non-default `allow = true` source's `image`, selected as the fallback
    /// because the project config named none (ADR-0076 R4.1). Explicitly
    /// configured, so it never writes a project default.
    AllowedSource {
        alias: crate::config_sources::SourceAlias,
        file: PathBuf,
    },
    /// A source's `image`, authorized by the project config as `ALIAS:image`
    /// (ADR-0074). `file` is the declaring (sourced) file.
    SourcedConfig {
        alias: crate::config_sources::SourceAlias,
        file: PathBuf,
    },
    /// This project's established default, recorded in the approval store at
    /// this path (ADR-0067).
    ProjectDefault(PathBuf),
    /// The retained default record at this path.
    RetainedDefault(PathBuf),
    /// The compiled-in recommendation offered on a host with no record yet.
    InitialRecommendation,
}

impl ImageSource {
    /// The source as rendered after the reference, e.g. `command line`,
    /// `env AGENT_VM_IMAGE_TAG` or
    /// `user config /home/dev/.config/agent-vm/config.toml`.
    pub(crate) fn describe(&self) -> String {
        match self {
            ImageSource::LaunchBuild(file) => {
                format!("--dockerfile {}", crate::one_line::path(file))
            }
            ImageSource::CommandLine => "command line".to_string(),
            ImageSource::Environment => "env AGENT_VM_IMAGE_TAG".to_string(),
            ImageSource::UserConfig(file) => {
                format!("user config {}", crate::one_line::path(file))
            }
            ImageSource::ProjectConfig(file) => {
                format!("project config {}", crate::one_line::path(file))
            }
            ImageSource::ProjectDockerfile { dockerfile, .. } => {
                format!(
                    "project config dockerfile {}",
                    crate::one_line::path(dockerfile)
                )
            }
            ImageSource::AllowedSource { alias, .. } => {
                format!("source {alias} (allow = true)")
            }
            ImageSource::SourcedConfig { alias, file } => {
                format!("{alias}:image in {}", crate::one_line::path(file))
            }
            // All three default-tier origins stay indistinguishable here: this
            // description is ordinary diagnostic/logging text. Only
            // [`inspect_selection`] discloses which origin won.
            ImageSource::ProjectDefault(_)
            | ImageSource::RetainedDefault(_)
            | ImageSource::InitialRecommendation => "default".to_string(),
        }
    }
}

/// The configured image tiers as this command read them (ADR-0067).
///
/// Which tiers to select from and whether the command's whole configuration was
/// readable are two facts, not one: `setup` reads a report whose *catalog* could
/// not be built, so it still selects from the readable image tiers while R3
/// withholds establishment from that selection. Naming the three states keeps a
/// caller from pairing readable tiers with a readable configuration by accident.
#[derive(Clone, Copy)]
pub(crate) enum ConfiguredTiers<'a> {
    Read(&'a ConfiguredImages),
    /// Tiers read from a report whose tool configuration could not be built
    /// (`Catalog::Broken`). Selection is unchanged; it establishes nothing.
    ReadFromBrokenCatalog(&'a ConfiguredImages),
    Unreadable,
}

impl<'a> ConfiguredTiers<'a> {
    /// The configured tiers, when the command read any.
    fn images(self) -> Option<&'a ConfiguredImages> {
        match self {
            Self::Read(images) | Self::ReadFromBrokenCatalog(images) => Some(images),
            Self::Unreadable => None,
        }
    }

    /// Whether a selection made from these tiers may establish a project
    /// default. R3 keys on `Catalog::Broken`: readable image tiers inside a
    /// configuration that could not be built are still a provisional selection.
    fn configuration(self) -> ConfigurationRead {
        match self {
            Self::Read(_) => ConfigurationRead::Read,
            Self::ReadFromBrokenCatalog(_) | Self::Unreadable => ConfigurationRead::Unreadable,
        }
    }
}

/// Carried by every [`BootImage`]: whether the selection was made with the
/// configured tiers read. [`Self::Unreadable`] forbids establishing a project
/// default from the selection; it changes nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfigurationRead {
    Read,
    Unreadable,
}

/// The image selected for one session.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct BootImage {
    reference: ImageRef,
    source: ImageSource,
    configuration: ConfigurationRead,
}

impl BootImage {
    /// A launch build's selection. Only `run::launch` constructs one: no other
    /// verb has `--dockerfile`, and a launch dispatches only with a readable
    /// catalog.
    pub(crate) fn launch_build(reference: ImageRef, dockerfile: PathBuf) -> Self {
        Self {
            reference,
            source: ImageSource::LaunchBuild(dockerfile),
            configuration: ConfigurationRead::Read,
        }
    }

    /// The project config's `dockerfile` selection (ADR-0087 D2). Like a typed
    /// `--dockerfile`, the reference is the launch build's internal tag.
    pub(crate) fn project_dockerfile(
        reference: ImageRef,
        dockerfile: PathBuf,
        file: PathBuf,
    ) -> Self {
        Self {
            reference,
            source: ImageSource::ProjectDockerfile { dockerfile, file },
            configuration: ConfigurationRead::Read,
        }
    }

    pub(crate) fn reference(&self) -> &ImageRef {
        &self.reference
    }

    pub(crate) fn source(&self) -> &ImageSource {
        &self.source
    }

    /// The project Dockerfile's path and declaring config, iff one was selected.
    /// The one accessor that decides "does this selection need the Dockerfile
    /// store?", so no caller compares enum variants by hand.
    pub(crate) fn project_dockerfile_paths(&self) -> Option<(&Path, &Path)> {
        match &self.source {
            ImageSource::ProjectDockerfile { dockerfile, file } => Some((dockerfile, file)),
            _ => None,
        }
    }

    /// Whether the configured tiers could be read when this was selected.
    pub(crate) fn configuration(&self) -> ConfigurationRead {
        self.configuration
    }

    /// True when no user source chose the image.
    ///
    /// The trusted adapter around [`default_source_is_default`]: the exhaustive
    /// match is the *only* place the source enum is measured into the kernel's
    /// named facts, so an added variant cannot silently classify as default.
    /// The contract covers `retained || initial` and nothing more — which source
    /// won, its path, and how it renders stay outside the proof.
    pub(crate) fn is_default(&self) -> bool {
        let facts = match &self.source {
            ImageSource::ProjectDefault(_) => DefaultSourceFacts {
                project: true,
                retained: false,
                initial: false,
            },
            ImageSource::RetainedDefault(_) => DefaultSourceFacts {
                project: false,
                retained: true,
                initial: false,
            },
            ImageSource::InitialRecommendation => DefaultSourceFacts {
                project: false,
                retained: false,
                initial: true,
            },
            ImageSource::CommandLine
            | ImageSource::Environment
            | ImageSource::UserConfig(_)
            | ImageSource::ProjectConfig(_)
            | ImageSource::AllowedSource { .. }
            | ImageSource::SourcedConfig { .. }
            | ImageSource::LaunchBuild(_)
            | ImageSource::ProjectDockerfile { .. } => DefaultSourceFacts {
                project: false,
                retained: false,
                initial: false,
            },
        };
        default_source_is_default(facts)
    }

    /// The safe, user-facing name for this selection.
    ///
    /// An explicit source (CLI/env/user/project) is the user's own input and is
    /// rendered as its escaped reference and origin. The default tier is
    /// record- or recommendation-sourced, so it is a fixed label: this is the
    /// one seam every notice, progress line, debug dump and acquisition failure
    /// goes through, rather than each caller re-deciding. The actual reference
    /// still reaches the SDK via [`BootImage::reference`].
    ///
    /// [`inspect_selection`] is the single, deliberate exception: a user who
    /// asks `agent-vm image show` is asking for the reference itself.
    pub(crate) fn label(&self) -> ImageLabel {
        match &self.source {
            ImageSource::LaunchBuild(_) | ImageSource::ProjectDockerfile { .. } => ImageLabel {
                text: self.source.describe(),
                origin: None,
                redacted: false,
            },
            _ if self.is_default() => ImageLabel {
                text: "the default boot image".to_string(),
                origin: None,
                redacted: true,
            },
            _ => ImageLabel {
                text: crate::config::escape_str(self.reference.as_str()),
                origin: Some(self.source.describe()),
                redacted: false,
            },
        }
    }

    /// The display string passed to contract diagnostics
    /// (`image_contract::missing_program_message` and `launch_shell_spawn_diagnostic`).
    ///
    /// For a launch build (`--dockerfile`), this is:
    /// `--dockerfile <typed> (built as agent-vm.invalid/dockerfile/<hash>:latest)`.
    /// For every other source, it is the reference text unchanged.
    ///
    /// **Raw text on purpose.** Both consumers apply `config::escape_str`
    /// themselves, so pre-escaping here would double-escape: a control byte
    /// would print as `\\x0a` and a non-ASCII path would print as the byte
    /// escapes of its UTF-8 rather than as itself.
    pub(crate) fn contract_display(&self) -> String {
        match &self.source {
            ImageSource::LaunchBuild(typed) => format!(
                "--dockerfile {} (built as {})",
                typed.to_string_lossy(),
                self.reference.as_str()
            ),
            ImageSource::ProjectDockerfile { dockerfile, .. } => format!(
                "project config dockerfile {} (built as {})",
                dockerfile.to_string_lossy(),
                self.reference.as_str()
            ),
            _ => self.reference.as_str().to_string(),
        }
    }
}

impl fmt::Display for BootImage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.label())
    }
}

impl fmt::Debug for BootImage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BootImage")
            .field("label", &self.label().text())
            .field("source", &self.source.describe())
            .finish()
    }
}

/// [`ImageLabel::for_refresh_holder`]'s input: the three spellings a held mask
/// can have. A distinct type so the label is chosen by an exhaustive match on
/// the **roles held**, never from a stored or computed string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HolderRoles {
    Boot,
    Output,
    BootAndOutput,
}

/// [`BootImage::label`]'s result: the safe text plus whether the underlying
/// reference was redacted. Callers that build sanitized diagnostics (the debug
/// config dump, progress rendering, acquisition-error chains) use `redacted` to
/// decide whether to drop the reference-carrying data; the text is what a user
/// may see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ImageLabel {
    /// The reference text for an explicit source, or the fixed label for the
    /// default tier. Always safe to render on its own.
    text: String,
    /// The escaped origin, for the `"… (from …)"` form. `None` for the default
    /// tier, whose label stands alone.
    origin: Option<String>,
    redacted: bool,
}

impl fmt::Display for ImageLabel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.describe(None))
    }
}

impl ImageLabel {
    pub(crate) fn for_default_upgrade() -> Self {
        Self {
            text: "the requested default boot image".to_string(),
            origin: None,
            redacted: true,
        }
    }

    /// The reference an explicit build/import names as its own result: shown,
    /// escaped, with no origin (it is the command's own argument, not a
    /// selection tier).
    pub(crate) fn for_result_reference(reference: &str) -> Self {
        Self {
            text: crate::config::escape_str(reference),
            origin: None,
            redacted: false,
        }
    }

    /// The fixed label for a recorded Boot/Output holder refreshed because it is
    /// in use. Redacted on purpose: the report names the **role**, not a stored
    /// reference, so no record-sourced reference can reach stdout, stderr, a
    /// trace or an error chain (a deferred inventory, #609, is where references
    /// are disclosed).
    pub(crate) fn for_refresh_holder(roles: HolderRoles) -> Self {
        let text = match roles {
            HolderRoles::Boot => "the recorded boot image",
            HolderRoles::Output => "the latest output image",
            HolderRoles::BootAndOutput => "the recorded boot/output image",
        };
        Self {
            text: text.to_string(),
            origin: None,
            redacted: true,
        }
    }

    /// The reference for an explicit source or the fixed label for the default
    /// tier — without the `(from …)` origin.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// The label with one further fact sharing the origin's parentheses, or
    /// owning them alone: `ref (from command line; 512..=8192 MiB, 1..=2 vCPU)` and
    /// `ref (512..=8192 MiB, 1..=2 vCPU)`. One parenthetical group per line, so neither
    /// the origin nor the fact is silently dropped when both are shown.
    pub(crate) fn with_detail(&self, detail: &str) -> String {
        self.describe(Some(detail))
    }

    fn describe(&self, detail: Option<&str>) -> String {
        let origin = self
            .origin
            .as_deref()
            .map(|origin| format!("from {origin}"));
        let facts: Vec<String> = origin
            .into_iter()
            .chain(detail.map(str::to_owned))
            .collect();
        if facts.is_empty() {
            self.text.clone()
        } else {
            format!("{} ({})", self.text, facts.join("; "))
        }
    }

    /// A plain explicit label, for unit tests that exercise a caller's message
    /// shape without building a whole selection.
    #[cfg(test)]
    pub(crate) fn for_tests(text: &str) -> Self {
        Self {
            text: text.to_string(),
            origin: None,
            redacted: false,
        }
    }

    /// True for default-tier selection or explicit default upgrade: references
    /// must not be rendered, logged or chained into an error.
    pub(crate) fn is_redacted(&self) -> bool {
        self.redacted
    }

    /// Map an image-bearing failure to a fixed, stage-specific reason when the
    /// reference is redacted, discarding the source chain (which embeds the
    /// reference in registry URLs). `stage` names what was being attempted, so
    /// the failure stays useful without the reference. Explicit sources keep
    /// their error unchanged.
    pub(crate) fn redact_error(&self, stage: &str, error: anyhow::Error) -> anyhow::Error {
        if self.redacted {
            anyhow::anyhow!(
                "{stage} {}: the registry may be unreachable or the content unavailable",
                self.text
            )
        } else {
            error
        }
    }
}

/// An explicit per-invocation override (CLI or env), already reconciled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImageOverride {
    reference: ImageRef,
    source: OverrideSource,
}

impl ImageOverride {
    pub(crate) fn reference(&self) -> &ImageRef {
        &self.reference
    }

    #[cfg(test)]
    pub(crate) fn source(&self) -> OverrideSource {
        self.source
    }
}

/// Which per-invocation slot supplied an [`ImageOverride`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OverrideSource {
    CommandLine,
    Environment,
}

impl From<OverrideSource> for ImageSource {
    fn from(source: OverrideSource) -> Self {
        match source {
            OverrideSource::CommandLine => ImageSource::CommandLine,
            OverrideSource::Environment => ImageSource::Environment,
        }
    }
}

/// The launch/setup `--image` argument, flattened into `run::Args` and
/// `setup::Args` so the flag, its env binding and its help text exist once and
/// every *selector* agrees.
///
/// `image pull` deliberately does not flatten this type: its `--image` is a
/// filter over the in-use set, not a boot selection, and its ambient input is
/// the environment read independently (see [`crate::pull::Args`]).
#[derive(clap::Args, Debug, Default)]
pub(crate) struct ImageArgs {
    /// Boot this image instead of the configured one.
    ///
    /// Precedence: this flag (or `AGENT_VM_IMAGE_TAG`), then the user config
    /// `image`, then the project config `image`, then the default boot image.
    /// See USAGE.md → "Selecting the boot image".
    #[arg(
        long = "image",
        env = "AGENT_VM_IMAGE_TAG",
        value_name = "REF",
        help_heading = "Image"
    )]
    image: Option<String>,

    /// Filled by `cli` from clap's value source; never a command-line argument.
    #[arg(skip)]
    origin: Option<OverrideSource>,
}

impl ImageArgs {
    /// Whether `--image` was typed (not `AGENT_VM_IMAGE_TAG`). Valid after `reconcile`.
    pub(crate) fn typed_on_command_line(&self) -> bool {
        self.origin == Some(OverrideSource::CommandLine)
    }

    /// A test-only constructor for a reconciled argument, so a caller's unit
    /// tests can exercise its own preflight without building a clap parser.
    #[cfg(test)]
    pub(crate) fn for_test(image: Option<String>, origin: Option<OverrideSource>) -> Self {
        Self { image, origin }
    }

    /// Record whether the value came from the command line or the environment,
    /// and apply ADR-0028's surviving rule: an **empty** `AGENT_VM_IMAGE_TAG`
    /// counts as unset. A typed `--image ''` stays present (and fails at the
    /// override boundary), because the user wrote it.
    pub(crate) fn reconcile(&mut self, matches: &clap::ArgMatches) {
        self.origin = match matches.value_source("image") {
            Some(clap::parser::ValueSource::CommandLine) => Some(OverrideSource::CommandLine),
            Some(clap::parser::ValueSource::EnvVariable) => {
                if self.image.as_deref() == Some("") {
                    self.image = None;
                    None
                } else {
                    Some(OverrideSource::Environment)
                }
            }
            // Default value (none) or not supplied.
            _ => None,
        };
    }

    /// The override this invocation requested, if any. `Err` for a typed value
    /// that is empty or NUL-bearing, and — because the two fields are set
    /// together — for a value clap filled but `reconcile` never normalized.
    /// That last case is an internal wiring bug, and rejecting it here keeps a
    /// missing reconciliation from silently looking like an absent flag.
    pub(crate) fn requested(&self) -> anyhow::Result<Option<ImageOverride>> {
        match (&self.image, self.origin) {
            (Some(raw), Some(source)) => Ok(Some(ImageOverride {
                reference: ImageRef::from_override(raw.clone())?,
                source,
            })),
            // reconcile clears `image` together with `origin` for an empty env,
            // so this pair is the absent case.
            (None, None) => Ok(None),
            (Some(_), None) => bail!(
                "internal error: a supplied --image/AGENT_VM_IMAGE_TAG was not reconciled; \
                 refusing to drop it"
            ),
            (None, Some(_)) => bail!("internal error: an image origin has no image value"),
        }
    }
}

/// `doctor` has no `--image`; it reads the env through the same
/// empty-is-unset rule so it cannot disagree with a launch's environment slot.
pub(crate) fn env_override(value: Option<&str>) -> anyhow::Result<Option<ImageOverride>> {
    match value {
        None | Some("") => Ok(None),
        Some(raw) => Ok(Some(ImageOverride {
            reference: ImageRef::from_override(raw.to_string())?,
            source: OverrideSource::Environment,
        })),
    }
}

/// An **unset** `AGENT_VM_IMAGE_TAG` is distinct from one that is present but
/// not valid Unicode. Every other verb binds the variable through clap's
/// `String` argument and fails on a non-Unicode value; using
/// `std::env::var(..).ok()` would make the non-`--image` consumers (`doctor`,
/// `image show`) the ones that silently report an invalid override as absent
/// and then inspect a selection no launch would make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EnvOverride {
    Unset,
    Present(ImageOverride),
    Invalid,
}

/// Read `AGENT_VM_IMAGE_TAG` for the verbs that have no `--image`.
pub(crate) fn read_env_override() -> EnvOverride {
    match std::env::var("AGENT_VM_IMAGE_TAG") {
        Ok(value) => match env_override(Some(&value)) {
            Ok(Some(override_)) => EnvOverride::Present(override_),
            Ok(None) => EnvOverride::Unset,
            // A present value rejected by the override boundary (not currently
            // reachable: an env var cannot carry NUL) is still not absent.
            Err(_) => EnvOverride::Invalid,
        },
        Err(std::env::VarError::NotPresent) => EnvOverride::Unset,
        Err(std::env::VarError::NotUnicode(_)) => EnvOverride::Invalid,
    }
}

/// The sole selection owner: first present source wins. Fallible because the
/// default slot's records are host state that can be corrupt, and a fallback to
/// the initial recommendation can itself be malformed. The default slot is read
/// lazily: [`select_with`] evaluates its thunk only when every higher slot is
/// absent, so `--image`/env/user/project never touch a record.
pub(crate) fn select(
    requested: Option<ImageOverride>,
    tiers: ConfiguredTiers<'_>,
    project: &ProjectDir,
) -> Result<BootImage> {
    select_with(requested, tiers, || default_slot(Ok(project)))
}

/// [`select`] with the default slot supplied as a thunk, so the precedence
/// table is testable without touching host state. The thunk runs only on the
/// last branch; every higher-precedence branch returns `Ok` without calling it.
/// It yields the reference **and** its origin together, so no caller has to
/// re-read a record to learn which default origin won.
///
/// The configuration fact is stamped onto every value: a selection made while
/// the configured tiers were unreadable can never establish a project default
/// (R3), and that must not depend on each caller remembering it.
fn select_with(
    requested: Option<ImageOverride>,
    tiers: ConfiguredTiers<'_>,
    default: impl FnOnce() -> Result<BootImage>,
) -> Result<BootImage> {
    let configuration = tiers.configuration();
    let selected = |reference: ImageRef, source: ImageSource| BootImage {
        reference,
        source,
        configuration,
    };
    if let Some(requested) = requested {
        return Ok(selected(requested.reference, requested.source.into()));
    }
    if let Some(configured) = tiers.images() {
        // ADR-0087 D2: the project `dockerfile` occupies the project image slot.
        // Selecting it reads no pin: whoever acts on this selection checks it
        // (D7), so an overriding `--image`/env never opens the Dockerfile store.
        if let Some(dockerfile) = configured.project_dockerfile() {
            // R19: the same tag the approved recipe computes, from the path the
            // load validated, so neither side re-resolves a mutable name.
            let reference = crate::launch_build::project_result_reference(dockerfile.path())?;
            return Ok(selected(
                reference.image_ref().clone(),
                ImageSource::ProjectDockerfile {
                    dockerfile: dockerfile.path().to_path_buf(),
                    file: dockerfile.config().to_path_buf(),
                },
            ));
        }
        // ADR-0074: the project config authorizes; a `:trust` source's image is the
        // fallback when the project sets none. This reverses the pre-#734 order,
        // because an `ALIAS:image` selection has to resolve to the source's image.
        if let Some(image) = configured.project() {
            let source = match image.via() {
                None => ImageSource::ProjectConfig(image.file().to_path_buf()),
                Some(alias) => ImageSource::SourcedConfig {
                    alias: alias.clone(),
                    file: image.file().to_path_buf(),
                },
            };
            return Ok(selected(image.reference().clone(), source));
        }
        // ADR-0076 R4.1: the fallback is the first `allow = true` source in
        // `[[sources]]` order. The default user config keeps its pre-#748
        // provenance; any other source is an explicit `AllowedSource` tier, which
        // never writes a project default.
        if let Some(fallback) = configured.fallback() {
            let image = fallback.image();
            let source = if fallback.is_default_user_config() {
                ImageSource::UserConfig(image.file().to_path_buf())
            } else {
                ImageSource::AllowedSource {
                    alias: fallback.alias().clone(),
                    file: image.file().to_path_buf(),
                }
            };
            return Ok(selected(image.reference().clone(), source));
        }
    }
    // The default tier's reference must not reach lower-level (dependency)
    // tracing; arm the process-level guard before any acquisition.
    crate::image_log_guard::activate();
    let mut boot = default()?;
    boot.configuration = configuration;
    Ok(boot)
}

/// The default slot: this project's own default, else the host record, else the
/// initial recommendation. Read-only — no branch writes, so an absent record
/// stays absent until a default-tier preparation acquires content.
///
/// The project is a `Result` so a caller that could not capture it still
/// reports a *higher* explicit source; the fixed capture error surfaces only
/// when the default tier is actually reached.
fn default_slot(project: Result<&ProjectDir, &anyhow::Error>) -> Result<BootImage> {
    let project = project.map_err(|error| {
        anyhow::anyhow!(
            "the project directory could not be determined, so its default boot image cannot \
             be selected: {error:#}"
        )
    })?;
    match crate::image_pin::load_default_slot(project)? {
        crate::image_pin::DefaultSlot::Project { reference, file } => Ok(BootImage {
            reference: reference.into_image_ref(),
            source: ImageSource::ProjectDefault(file),
            configuration: ConfigurationRead::Read,
        }),
        crate::image_pin::DefaultSlot::Host(host) => {
            observe_default_from(Ok(host)).selected_image()
        }
    }
}

/// The selection a launch *here* would make from the ambient environment:
/// `AGENT_VM_IMAGE_TAG`, then the configured tiers, then the default slot.
///
/// The typed half of [`inspect_selection`], so a caller that needs only *which*
/// image would boot — `image import`'s completion check (#385) — shares this one
/// precedence table and environment rule instead of parsing the report text.
/// Read-only, like the selector it wraps; the default slot is still read only
/// when every higher source is absent.
pub(crate) fn ambient_selection(
    configured: &ConfiguredImages,
    project: Result<&ProjectDir, &anyhow::Error>,
) -> Result<BootImage> {
    let requested = match read_env_override() {
        EnvOverride::Unset => None,
        EnvOverride::Present(override_) => Some(override_),
        EnvOverride::Invalid => bail!(
            "AGENT_VM_IMAGE_TAG is set but is not usable as an image override; \
             a Unicode value is required"
        ),
    };
    select_with(requested, ConfiguredTiers::Read(configured), || {
        default_slot(project)
    })
}

/// The explicit inspection report for `image show`.
///
/// This is the one interface that deliberately discloses the full selected
/// reference, including a private retained default: the user asked to inspect
/// it. Ordinary diagnostics keep going through [`BootImage::label`], which
/// redacts the default tier.
///
/// It shares [`select`]'s precedence and reads the default slot only on the
/// fallback branch, so a damaged record that a higher source overrides is never
/// read, reported or repaired. Read-only: no directory, lock, record, cache or
/// runtime state is created, and nothing is acquired.
pub(crate) fn inspect_selection(
    configured: &ConfiguredImages,
    project: &Result<ProjectDir>,
) -> Result<String> {
    let selected = ambient_selection(configured, project.as_ref())?;
    let pin = tier_pin_observation(configured, &selected)?;
    render_inspection(&selected, &pin)
}

/// The inspection report's fixed source label and the winning file, if any.
///
/// Deliberately parallel to [`ImageSource::describe`] rather than reusing it:
/// that description is diagnostic text shared by notices, progress and debug
/// output, where the default tier must stay a single redacted label.
fn inspection_provenance(source: &ImageSource) -> Result<(String, Option<&Path>)> {
    match source {
        ImageSource::Environment => Ok(("AGENT_VM_IMAGE_TAG".to_owned(), None)),
        ImageSource::UserConfig(file) => Ok(("user config".to_owned(), Some(file))),
        ImageSource::ProjectConfig(file) => Ok(("project config".to_owned(), Some(file))),
        ImageSource::ProjectDockerfile { dockerfile, file } => Ok((
            format!(
                "project config dockerfile {}",
                crate::one_line::path(dockerfile)
            ),
            Some(file),
        )),
        // The reference is the source's; the authorization is the project
        // config's. Naming the alias keeps the two roles distinguishable, because
        // `File:` can only name one of them.
        ImageSource::AllowedSource { alias, file } => {
            Ok((format!("source {alias} (allow = true)"), Some(file)))
        }
        ImageSource::SourcedConfig { alias, file } => {
            Ok((format!("project config ({alias}:image)"), Some(file)))
        }
        ImageSource::ProjectDefault(file) => Ok(("project default".to_owned(), Some(file))),
        ImageSource::RetainedDefault(file) => Ok(("retained default".to_owned(), Some(file))),
        ImageSource::InitialRecommendation => Ok(("initial recommendation".to_owned(), None)),
        // `image show` takes no `--image`, so this interface cannot produce a
        // command-line selection; a value-free internal error, not a panic.
        ImageSource::CommandLine => {
            bail!("internal error: an image selected by --image cannot be inspected")
        }
        ImageSource::LaunchBuild(_) => {
            bail!("internal error: a launch build cannot be inspected")
        }
    }
}

/// Escape every disclosed value for display, then return the whole report.
///
/// Buffered rather than printed line by line so a caller cannot emit a partial
/// report: escaping is display-only, and the reference is used exactly as the
/// selector produced it. The `Pin:` row is the caller's [`TierPinObservation`],
/// so this renderer performs no store I/O of its own (R22).
fn render_inspection(selected: &BootImage, pin: &TierPinObservation) -> Result<String> {
    let (label, file) = inspection_provenance(selected.source())?;
    let mut report = format!(
        "Image: {}\nSource: {label}\n",
        crate::config::escape_str(selected.reference().as_str())
    );
    if let Some(file) = file {
        report.push_str(&format!("File: {}\n", crate::one_line::path(file)));
    }
    // The pin row belongs to a project that declares a Dockerfile: the selection
    // has its pin (`Selected`), or an override won and nothing was checked
    // (`Overridden`). `NoUsableSelection` means nothing is declared, so there is
    // no row to print (R22).
    if !matches!(pin, TierPinObservation::NoUsableSelection) {
        report.push_str(&pin.row());
    }
    Ok(report)
}

/// How one command observed the selected project Dockerfile's pin (R22).
///
/// `Selected` is the only variant that reads the Dockerfile store; the other two
/// are facts the caller already has, and render without any store I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TierPinObservation {
    /// The project `dockerfile` is the selection: its pin, from the one read
    /// that decided it.
    Selected(crate::config_pins::PinState),
    /// An override (`--image`/`AGENT_VM_IMAGE_TAG`) wins, so nothing is checked.
    Overridden,
    /// This command has no usable selection to check (`config show`).
    NoUsableSelection,
    /// The selected Dockerfile's pin store could not be read (`doctor` reports
    /// the damage without turning its whole section into an error).
    Unreadable,
}

impl TierPinObservation {
    /// The pure `Pin:` row. `image show`, `doctor` and `config show` all render
    /// this, so the three surfaces cannot drift.
    pub(crate) fn row(&self) -> String {
        use crate::config_pins::{PendingReason, PinState};
        match self {
            Self::Selected(PinState::Approved { hash, active: true }) => {
                format!("Pin: approved {hash}\n")
            }
            Self::Selected(PinState::Approved {
                hash,
                active: false,
            }) => format!("Pin: approved {hash} (not active)\n"),
            Self::Selected(PinState::Pending {
                hash,
                reason: PendingReason::NeverApproved,
            }) => format!("Pin: pending (never approved; current {hash})\n"),
            Self::Selected(PinState::Pending {
                hash,
                reason: PendingReason::Changed { last_active },
            }) => format!(
                "Pin: pending (differs from every approved version; current {hash}; last \
                 approved {last_active})\n"
            ),
            Self::Overridden => "Pin: not checked (overridden)\n".to_owned(),
            Self::NoUsableSelection => "Pin: not checked\n".to_owned(),
            Self::Unreadable => {
                "Pin: unreadable (the Dockerfile pin store could not be read)\n".to_owned()
            }
        }
    }
}

/// The observation for one real selection: the project Dockerfile's pin when
/// that is what won, and nothing checked otherwise.
///
/// Called by `image show` and `doctor`; `config show` passes
/// [`TierPinObservation::NoUsableSelection`] because it has no selection and must
/// never manufacture one.
pub(crate) fn tier_pin_observation(
    configured: &ConfiguredImages,
    selected: &BootImage,
) -> Result<TierPinObservation> {
    match configured.selected_dockerfile(selected)? {
        Some(dockerfile) => Ok(TierPinObservation::Selected(dockerfile.pin_state()?)),
        // A declaration this selection does not use is still a declaration: the
        // pin was not checked because an override won, not because there is none
        // (R22). Reading no store is what makes this variant free.
        None if configured.project_dockerfile().is_some() => Ok(TierPinObservation::Overridden),
        None => Ok(TierPinObservation::NoUsableSelection),
    }
}

/// The host's retained default, offered to an established project by an
/// explicit refresh (ADR-0067). Constructed only by [`adoption_offer`].
pub(crate) struct AdoptionOffer(BootImage);

impl AdoptionOffer {
    pub(crate) fn image(&self) -> &BootImage {
        &self.0
    }
}

impl fmt::Debug for AdoptionOffer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AdoptionOffer(<redacted>)")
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
    match observe_default() {
        DefaultObservation::Retained { reference, path } => Ok(Some(AdoptionOffer(BootImage {
            reference: reference.into_image_ref(),
            source: ImageSource::RetainedDefault(path),
            configuration: selected.configuration(),
        }))),
        DefaultObservation::Uninitialized { .. } => Ok(None),
        DefaultObservation::Unavailable { message } => Err(anyhow::anyhow!(message)),
    }
}

/// One read-only snapshot of the default slot, for diagnostics.
///
/// `doctor` needs both "what is retained?" and "what would be selected?" from
/// the *same* read, so a concurrent writer cannot make the two rows disagree.
///
/// `Debug` redacts the reference in [`DefaultObservation::Retained`] and
/// [`DefaultObservation::Uninitialized`]: a debug print is still an output sink.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum DefaultObservation {
    /// A valid record selects `reference`.
    Retained {
        reference: ImmutableImageRef,
        path: PathBuf,
    },
    /// No record yet; `reference` is the offered initial recommendation.
    Uninitialized {
        recommendation: ImmutableImageRef,
        path: PathBuf,
    },
    /// The record or recommendation could not be used. `message` is a safe,
    /// contextual diagnostic: a fixed reason and an escaped path, never the
    /// record's bytes or a rejected value.
    Unavailable { message: String },
}

impl fmt::Debug for DefaultObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Retained { path, .. } => formatter
                .debug_struct("Retained")
                .field("reference", &"<redacted reference>")
                .field("path", path)
                .finish(),
            Self::Uninitialized { path, .. } => formatter
                .debug_struct("Uninitialized")
                .field("recommendation", &"<redacted recommendation>")
                .field("path", path)
                .finish(),
            Self::Unavailable { message } => formatter
                .debug_struct("Unavailable")
                .field("message", message)
                .finish(),
        }
    }
}

impl DefaultObservation {
    /// The selection this snapshot represents, carrying the origin that decides
    /// disclosure. Both the reference and the source come from `self`, so a
    /// concurrent record replacement cannot pair one observation's reference
    /// with another's provenance.
    fn selected_image(&self) -> Result<BootImage> {
        match self {
            Self::Retained { reference, path } => Ok(BootImage {
                reference: reference.clone().into_image_ref(),
                source: ImageSource::RetainedDefault(path.clone()),
                configuration: ConfigurationRead::Read,
            }),
            // The record's prospective path is not this selection's provenance:
            // nothing was read from it, so no file is disclosed.
            Self::Uninitialized { recommendation, .. } => Ok(BootImage {
                reference: recommendation.clone().into_image_ref(),
                source: ImageSource::InitialRecommendation,
                configuration: ConfigurationRead::Read,
            }),
            // The store's diagnostic is already safe (fixed reason plus escaped
            // path); re-wrapping it without a source chain keeps it that way.
            Self::Unavailable { message } => Err(anyhow::anyhow!(message.clone())),
        }
    }
}

/// This project's own default, as `doctor` reports it.
///
/// `Debug` redacts like [`DefaultObservation`]: it too can be printed.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ProjectDefaultObservation {
    Established {
        reference: ImmutableImageRef,
        path: PathBuf,
    },
    NotEstablished,
    /// The command could not capture its project.
    Unknown,
    Unavailable {
        message: String,
    },
}

impl fmt::Debug for ProjectDefaultObservation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Established { path, .. } => formatter
                .debug_struct("Established")
                .field("reference", &"<redacted reference>")
                .field("path", path)
                .finish(),
            Self::NotEstablished => formatter.write_str("NotEstablished"),
            Self::Unknown => formatter.write_str("Unknown"),
            Self::Unavailable { message } => formatter
                .debug_struct("Unavailable")
                .field("message", message)
                .finish(),
        }
    }
}

impl ProjectDefaultObservation {
    fn selected_image(&self) -> Option<Result<BootImage>> {
        match self {
            Self::Established { reference, path } => Some(Ok(BootImage {
                reference: reference.clone().into_image_ref(),
                source: ImageSource::ProjectDefault(path.clone()),
                configuration: ConfigurationRead::Read,
            })),
            Self::Unknown => Some(Err(anyhow::anyhow!(
                "the project directory could not be determined, so its default boot image \
                 cannot be selected"
            ))),
            Self::NotEstablished | Self::Unavailable { .. } => None,
        }
    }
}

/// One read-only snapshot of the default slot: record path, the single content
/// read, and — only when no record exists — the recommendation.
fn observe_default() -> DefaultObservation {
    observe_default_from(default_selection::load())
}

/// Map one host-record read into the observation, so the host-only path, the
/// slot path and `doctor` report errors and the recommendation identically.
fn observe_default_from(loaded: Result<Option<ImmutableImageRef>>) -> DefaultObservation {
    let path = default_selection::record_path();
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

/// The default records plus the effective selection, from one snapshot.
#[derive(Debug)]
pub(crate) struct BootImageObservation {
    pub(crate) default: DefaultObservation,
    pub(crate) project_default: ProjectDefaultObservation,
    pub(crate) selected: Result<BootImage>,
}

/// Observe selection without mutating anything: no directory, no lock, no
/// record. The default records are *always* read here, so `doctor` diagnoses a
/// damaged default even when a higher source wins the launch; `image show`
/// calls [`select`] instead and reads that slot only when it must.
pub(crate) fn observe(
    requested: Option<ImageOverride>,
    tiers: ConfiguredTiers<'_>,
    project: Option<&ProjectDir>,
) -> BootImageObservation {
    let observed = crate::image_pin::observe_defaults(project);
    let (default, project_default) = match observed {
        Ok(observed) => (
            observe_default_from(observed.host),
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
    let selected = select_with(requested, tiers, || {
        match project_default.selected_image() {
            Some(selected) => selected,
            None => default.selected_image(),
        }
    });
    BootImageObservation {
        default,
        project_default,
        selected,
    }
}

verus! {

/// The two already-measured facts [`ImageRef::from_override`] decides on: the
/// text is non-empty and carries no NUL. Named fields rather than adjacent
/// `bool` parameters, so an argument swap cannot invert a decision.
pub(crate) struct OverrideImageFacts {
    pub(crate) nonempty: bool,
    pub(crate) has_nul: bool,
}

/// The `--image`/`AGENT_VM_IMAGE_TAG` acceptance decision, contracted
/// (ADR-0018): accept **iff** the text is non-empty and NUL-free. Total over all
/// four Boolean combinations; accepting never bypasses a check.
pub(crate) fn override_image_is_acceptable(facts: OverrideImageFacts) -> (accepted: bool)
    ensures
        accepted == (facts.nonempty && !facts.has_nul),
        accepted ==> facts.nonempty && !facts.has_nul,
{
    facts.nonempty && !facts.has_nul
}

/// The three already-measured facts [`ImageRef::from_config`] decides on. Named
/// fields rather than adjacent same-typed `bool` parameters, so an argument
/// swap cannot silently invert a security check.
pub(crate) struct ConfigImageFacts {
    pub(crate) oci_valid: bool,
    pub(crate) sdk_local_path: bool,
    pub(crate) characters_ok: bool,
}

/// The config-image acceptance decision, contracted (ADR-0018): accept **iff**
/// the OCI parser accepts the text, the SDK does not classify it as a host
/// path, and the local character policy holds. Total over all eight Boolean
/// combinations; accepting never bypasses a check.
pub(crate) fn config_image_is_acceptable(facts: ConfigImageFacts) -> (accepted: bool)
    ensures
        accepted == (facts.oci_valid && !facts.sdk_local_path && facts.characters_ok),
        accepted ==> facts.oci_valid && !facts.sdk_local_path && facts.characters_ok,
{
    facts.oci_valid && !facts.sdk_local_path && facts.characters_ok
}

/// The two already-measured facts [`ImmutableImageRef::parse`] decides on: the
/// text is acceptable as a config image and the OCI parser saw a digest. Named
/// fields rather than adjacent `bool` parameters, so an argument swap cannot
/// invert "this reference names exact content".
pub(crate) struct ImmutableImageFacts {
    pub(crate) config_acceptable: bool,
    pub(crate) has_digest: bool,
}

/// The immutable-reference acceptance decision, contracted (ADR-0018): accept
/// **iff** the text is an acceptable config image and carries a digest. Total
/// over all four Boolean combinations; accepting never bypasses a check.
pub(crate) fn immutable_image_is_acceptable(facts: ImmutableImageFacts) -> (accepted: bool)
    ensures
        accepted == (facts.config_acceptable && facts.has_digest),
        accepted ==> facts.config_acceptable && facts.has_digest,
{
    facts.config_acceptable && facts.has_digest
}

/// The three already-measured facts [`BootImage::is_default`] decides on: which
/// default-tier origin won. Named fields rather than adjacent `bool`
/// parameters, so an argument swap cannot invert a redaction decision.
pub(crate) struct DefaultSourceFacts {
    pub(crate) project: bool,
    pub(crate) retained: bool,
    pub(crate) initial: bool,
}

/// The default-tier classification decision, contracted (ADR-0018):
/// **iff** the winning origin is the project's own default, the host's retained
/// record or the initial recommendation is the selection the default tier owns —
/// the fact that makes [`BootImage::label`] redact, establishment eligible and
/// dependency tracing guarded. Total over all eight Boolean combinations.
///
/// The trusted adapter, [`BootImage::is_default`], measures the source enum into
/// these facts; that measurement, which source won, its path and every
/// redaction/establishment/tracing caller are outside this contract.
pub(crate) fn default_source_is_default(facts: DefaultSourceFacts) -> (is_default: bool)
    ensures
        is_default == (facts.project || facts.retained || facts.initial),
{
    facts.project || facts.retained || facts.initial
}

} // verus!

#[cfg(test)]
mod tests {
    use super::default_selection::initial_recommendation;
    use super::*;
    use crate::config::{ConfiguredImage, ConfiguredImages, ImageTierFixture};
    use crate::defaults;
    use proptest::prelude::*;

    fn configured_user(reference: &str) -> ConfiguredImages {
        ConfiguredImages::for_test(ImageTierFixture {
            user: Some(ConfiguredImage::for_test(
                reference,
                "/home/u/.config/agent-vm/config.toml",
            )),
            project: None,
            ..Default::default()
        })
    }

    fn override_for(reference: &str, source: OverrideSource) -> ImageOverride {
        ImageOverride {
            reference: ImageRef::from_override(reference.to_string()).unwrap(),
            source,
        }
    }

    /// The tuple table is clearer than a struct with five same-shaped fields;
    /// the type-complexity lint is not useful for a literal truth table.
    #[allow(clippy::type_complexity)]
    #[test]
    fn precedence_table_first_present_source_wins() {
        // (requested, user, project) -> (reference, source)
        let cases: Vec<(
            Option<OverrideSource>,
            Option<&str>,
            Option<&str>,
            &str,
            SourceCase,
        )> = vec![
            (
                Some(OverrideSource::CommandLine),
                Some("localhost:1/u:latest"),
                Some("localhost:1/p:latest"),
                "localhost:1/c:latest",
                SourceCase::CommandLine,
            ),
            (
                Some(OverrideSource::Environment),
                Some("localhost:1/u:latest"),
                Some("localhost:1/p:latest"),
                "localhost:1/e:latest",
                SourceCase::Environment,
            ),
            // ADR-0074 flips this row: the project config authorizes a boot
            // image, and the `:trust` source's image is only the fallback.
            (
                None,
                Some("localhost:1/u:latest"),
                Some("localhost:1/p:latest"),
                "localhost:1/p:latest",
                SourceCase::Project,
            ),
            (
                None,
                Some("localhost:1/u:latest"),
                None,
                "localhost:1/u:latest",
                SourceCase::User,
            ),
            (
                None,
                None,
                Some("localhost:1/p:latest"),
                "localhost:1/p:latest",
                SourceCase::Project,
            ),
            (
                None,
                None,
                None,
                "localhost:1/d:latest",
                SourceCase::Default,
            ),
        ];
        for (requested_source, user, project, expected, source) in cases {
            let configured = ConfiguredImages::for_test(ImageTierFixture {
                user: user.map(|r| ConfiguredImage::for_test(r, "/u/config.toml")),
                project: project.map(|r| ConfiguredImage::for_test(r, "/p/.agent-vm/config.toml")),
                ..Default::default()
            });
            let requested = requested_source.map(|s| override_for(expected, s));
            let boot = select_with(requested, ConfiguredTiers::Read(&configured), || {
                Ok(BootImage {
                    reference: ImageRef::from_override("localhost:1/d:latest".to_string()).unwrap(),
                    source: ImageSource::InitialRecommendation,
                    configuration: ConfigurationRead::Read,
                })
            })
            .unwrap();
            assert_eq!(boot.reference().as_str(), expected);
            assert_eq!(boot.configuration(), ConfigurationRead::Read);
            match source {
                SourceCase::CommandLine => assert_eq!(boot.source(), &ImageSource::CommandLine),
                SourceCase::Environment => assert_eq!(boot.source(), &ImageSource::Environment),
                SourceCase::User => assert!(matches!(boot.source(), ImageSource::UserConfig(_))),
                SourceCase::Project => {
                    assert!(matches!(boot.source(), ImageSource::ProjectConfig(_)))
                }
                SourceCase::Default => assert!(boot.is_default()),
            }
        }
    }

    /// An `ALIAS:image` selection names the alias and the declaring source file,
    /// and is never a default-tier source (ADR-0074).
    #[test]
    fn v17_an_alias_selected_image_reports_its_source_and_declaring_file() {
        let configured = ConfiguredImages::for_test(ImageTierFixture {
            project: Some(ConfiguredImage::for_test_via(
                "localhost:1/repo:latest",
                "/w/app/.agent-vm/config.toml",
                "repo",
            )),
            ..Default::default()
        });
        let boot = select_with(None, ConfiguredTiers::Read(&configured), || {
            panic!("the default slot must not run when a source image is selected")
        })
        .unwrap();
        assert_eq!(boot.reference().as_str(), "localhost:1/repo:latest");
        assert_eq!(
            boot.source(),
            &ImageSource::SourcedConfig {
                alias: crate::config_sources::SourceAlias::for_test("repo"),
                file: PathBuf::from("/w/app/.agent-vm/config.toml"),
            }
        );
        assert_eq!(
            boot.source().describe(),
            "repo:image in /w/app/.agent-vm/config.toml"
        );
        assert!(!boot.is_default());
        assert_eq!(
            render_inspection(&boot, &TierPinObservation::NoUsableSelection).unwrap(),
            "Image: localhost:1/repo:latest\nSource: project config (repo:image)\nFile: /w/app/.agent-vm/config.toml\n"
        );
        assert!(
            matches!(
                crate::image_pin::establishment_for_tests(&boot).unwrap(),
                crate::image_pin::DefaultAction::None
            ),
            "an explicit source never establishes a project default"
        );
    }

    /// An unreadable configuration knows no user or project tier: a requested
    /// override still wins, and otherwise the default slot runs and the
    /// selection is marked provisional so nothing establishes a project default
    /// from it (R3).
    #[test]
    fn an_unreadable_configuration_selects_only_the_override_or_the_default() {
        let selected = || {
            Ok(BootImage {
                reference: ImageRef::from_override("localhost:1/d:latest".to_string()).unwrap(),
                source: ImageSource::InitialRecommendation,
                configuration: ConfigurationRead::Read,
            })
        };
        let boot = select_with(
            Some(override_for(
                "localhost:1/c:latest",
                OverrideSource::CommandLine,
            )),
            ConfiguredTiers::Unreadable,
            selected,
        )
        .unwrap();
        assert_eq!(boot.reference().as_str(), "localhost:1/c:latest");
        assert_eq!(boot.source(), &ImageSource::CommandLine);
        assert_eq!(boot.configuration(), ConfigurationRead::Unreadable);
        let boot = select_with(None, ConfiguredTiers::Unreadable, selected).unwrap();
        assert_eq!(boot.reference().as_str(), "localhost:1/d:latest");
        assert!(boot.is_default());
        assert_eq!(boot.configuration(), ConfigurationRead::Unreadable);
    }

    enum SourceCase {
        CommandLine,
        Environment,
        User,
        Project,
        Default,
    }

    /// ADR-0018's erased check of the contracted default-tier classifier. The
    /// expected rows are literal, not derived from the kernel, and all eight
    /// Boolean combinations are exercised because the contract is total.
    #[test]
    fn default_source_classification_matches_truth_table() {
        let cases = [
            (false, false, false, false),
            (false, false, true, true),
            (false, true, false, true),
            (false, true, true, true),
            (true, false, false, true),
            (true, false, true, true),
            (true, true, false, true),
            (true, true, true, true),
        ];
        for (project, retained, initial, expected) in cases {
            let facts = DefaultSourceFacts {
                project,
                retained,
                initial,
            };
            assert_eq!(
                default_source_is_default(facts),
                expected,
                "project={project} retained={retained} initial={initial}"
            );
        }
    }

    /// A released build must ignore the debug-only initial-recommendation
    /// seam, and the seam is itself held to the immutable-reference rule: an
    /// unpinned value is rejected, never lossily converted.
    #[test]
    fn a_release_build_ignores_the_test_default_image_seam() {
        const SEAM: &str = "localhost:1/seam@sha256:1111111111111111111111111111111111111111111111111111111111111111";
        let mut env = crate::test_env::guard();
        env.set_var("AGENT_VM_TEST_DEFAULT_IMAGE", SEAM);
        #[cfg(debug_assertions)]
        assert_eq!(initial_recommendation().unwrap().as_str(), SEAM);
        #[cfg(not(debug_assertions))]
        assert_eq!(
            initial_recommendation().unwrap().as_str(),
            defaults::INITIAL_DEFAULT_IMAGE_REF
        );
        env.set_var("AGENT_VM_TEST_DEFAULT_IMAGE", "localhost:1/seam:latest");
        #[cfg(debug_assertions)]
        assert!(
            initial_recommendation().is_err(),
            "a tag-only seam must be rejected, not converted"
        );
        env.remove_var("AGENT_VM_TEST_DEFAULT_IMAGE");
        assert_eq!(
            initial_recommendation().unwrap().as_str(),
            defaults::INITIAL_DEFAULT_IMAGE_REF
        );
    }

    #[test]
    fn config_images_accept_oci_references() {
        for accepted in [
            "ghcr.io/gregwebs/agent-vm-standard:v0.1.3",
            "localhost:1/user:latest",
            "agent-vm-e2e-258-fixture:marker-free",
            "repo@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "docker.io/library/debian:13",
            "nginx:latest",
        ] {
            assert!(
                ImageRef::from_config(accepted).is_ok(),
                "{accepted} must be an acceptable config image"
            );
        }
    }

    #[test]
    fn config_images_reject_local_paths_and_bad_characters() {
        for rejected in [
            "/",
            "/abs/rootfs",
            "./rootfs",
            "../rootfs",
            ".",
            "..",
            "",
            " ",
            "\t",
            "localhost:1/user:la test",
            "localhost\n:1/x",
            "/tmp/img.disk",
        ] {
            let result = ImageRef::from_config(rejected);
            assert!(
                result.is_err(),
                "{rejected:?} must be rejected; the value must not be echoed"
            );
            if let Err(reason) = result {
                assert!(
                    !reason.contains(rejected) || rejected.len() <= 1,
                    "{reason}"
                );
            }
        }
    }

    #[test]
    fn immutable_references_accept_only_digest_pinned_oci_refs() {
        for accepted in [
            "localhost:1/a@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "ghcr.io/owner/name@sha256:0000000000000000000000000000000000000000000000000000000000000000",
            // `repo:tag@sha256:…` is accepted: the digest still fixes identity.
            "localhost:1/a:tag@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ] {
            assert_eq!(
                ImmutableImageRef::parse(accepted).unwrap().as_str(),
                accepted,
                "{accepted} must be an immutable reference"
            );
        }

        for rejected in [
            // tag only
            "localhost:1/a:latest",
            "ghcr.io/owner/name",
            // local path / characters (the config-image policy)
            "/",
            "./rootfs",
            "localhost:1/a:la test",
            "",
            // malformed / unsupported / short digest (the OCI parser's grammar,
            // not the permissive `Digest::from_str`)
            "localhost:1/a@sha256:00ff",
            "localhost:1/a@md5:00112233445566778899aabbccddeeff",
            "localhost:1/a@sha256:",
            "localhost:1/a@",
        ] {
            let error = ImmutableImageRef::parse(rejected).expect_err(rejected);
            assert!(
                !error.contains(rejected) || rejected.chars().count() <= 1,
                "the reason must not echo {rejected:?}: {error}"
            );
        }
    }

    /// Exact conjunction: an accepted reference implies neither the config
    /// policy nor the digest requirement was bypassed, over all four Boolean
    /// combinations (ADR-0018).
    #[test]
    fn immutable_acceptance_is_exactly_the_measured_conjunction() {
        for bits in 0u8..4 {
            let facts = ImmutableImageFacts {
                config_acceptable: bits & 1 != 0,
                has_digest: bits & 2 != 0,
            };
            let accepted = immutable_image_is_acceptable(ImmutableImageFacts {
                config_acceptable: facts.config_acceptable,
                has_digest: facts.has_digest,
            });
            assert_eq!(
                accepted,
                facts.config_acceptable && facts.has_digest,
                "bits={bits:02b}"
            );
        }
    }

    #[test]
    fn override_preserves_bytes_and_rejects_empty_or_nul() {
        assert_eq!(
            ImageRef::from_override(" local name ".to_string())
                .unwrap()
                .as_str(),
            " local name "
        );
        assert!(ImageRef::from_override(String::new()).is_err());
        assert!(ImageRef::from_override("a\0b".to_string()).is_err());
    }

    #[test]
    fn env_override_treats_empty_as_unset() {
        assert!(env_override(None).unwrap().is_none());
        assert!(env_override(Some("")).unwrap().is_none());
        let present = env_override(Some(" "))
            .unwrap()
            .expect("whitespace is present");
        assert_eq!(present.source, OverrideSource::Environment);
        assert_eq!(present.reference.as_str(), " ");
    }

    /// `doctor`'s env slot must not conflate an unset variable with one that is
    /// present but not valid Unicode; every other verb fails on such a value.
    #[test]
    fn read_env_override_distinguishes_unset_from_non_unicode() {
        let mut env = crate::test_env::guard();
        env.remove_var("AGENT_VM_IMAGE_TAG");
        assert_eq!(read_env_override(), EnvOverride::Unset);

        env.set_var("AGENT_VM_IMAGE_TAG", "localhost:1/x:latest");
        match read_env_override() {
            EnvOverride::Present(override_) => {
                assert_eq!(override_.reference.as_str(), "localhost:1/x:latest");
            }
            other => panic!("expected a present override, got {other:?}"),
        }

        env.set_var("AGENT_VM_IMAGE_TAG", "");
        assert_eq!(read_env_override(), EnvOverride::Unset);

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            env.set_var("AGENT_VM_IMAGE_TAG", std::ffi::OsStr::from_bytes(b"\xff"));
            assert_eq!(read_env_override(), EnvOverride::Invalid);
        }
    }

    /// `requested` must not silently drop a value clap filled but `reconcile`
    /// never normalized (Standards S3: an invalid state is rejected, not
    /// indistinguishable from an absent flag).
    #[test]
    fn requested_rejects_an_unreconciled_value() {
        let unreconciled = ImageArgs {
            image: Some("localhost:1/x:latest".to_string()),
            origin: None,
        };
        assert!(unreconciled.requested().is_err());
        assert!(ImageArgs::default().requested().unwrap().is_none());
    }

    /// Exact conjunction: an accepted override implies neither check was
    /// bypassed, over all four Boolean combinations.
    #[test]
    fn override_acceptance_is_exactly_the_measured_conjunction() {
        for bits in 0u8..4 {
            let facts = OverrideImageFacts {
                nonempty: bits & 1 != 0,
                has_nul: bits & 2 != 0,
            };
            let accepted = override_image_is_acceptable(OverrideImageFacts {
                nonempty: facts.nonempty,
                has_nul: facts.has_nul,
            });
            assert_eq!(
                accepted,
                facts.nonempty && !facts.has_nul,
                "bits={bits:02b}"
            );
        }
    }

    /// Exact conjunction: an accepted decision implies none of the three checks
    /// was bypassed, over all eight Boolean combinations.
    #[test]
    fn config_image_acceptance_is_exactly_the_measured_conjunction() {
        for bits in 0u8..8 {
            let facts = ConfigImageFacts {
                oci_valid: bits & 1 != 0,
                sdk_local_path: bits & 2 != 0,
                characters_ok: bits & 4 != 0,
            };
            let accepted = config_image_is_acceptable(ConfigImageFacts {
                oci_valid: facts.oci_valid,
                sdk_local_path: facts.sdk_local_path,
                characters_ok: facts.characters_ok,
            });
            assert_eq!(
                accepted,
                facts.oci_valid && !facts.sdk_local_path && facts.characters_ok,
                "bits={bits:03b}"
            );
        }
    }

    proptest! {
        /// Accepted config strings never look like SDK local paths and carry no
        /// whitespace or control characters; inserting either into a known-valid
        /// reference rejects.
        #[test]
        fn accepted_config_images_never_look_local_or_unsafe(extra in ".{1,6}") {
            prop_assume!(!extra.chars().any(|c| c.is_control() || c.is_whitespace()));
            let valid = format!("ghcr.io/owner/name:tag{}", extra);
            if let Ok(image) = ImageRef::from_config(&valid) {
                prop_assert!(!microsandbox_utils::looks_like_local_path_text(image.as_str()));
                prop_assert!(!image.as_str().chars().any(|c| c.is_whitespace() || c.is_control()));
            }
            let with_space = format!("ghcr.io/owner/name:tag {}", extra);
            let with_newline = format!("ghcr.io/owner/name:tag\n{}", extra);
            prop_assert!(ImageRef::from_config(&with_space).is_err());
            prop_assert!(ImageRef::from_config(&with_newline).is_err());
        }
    }

    /// `ConfiguredImages`/`ConfiguredImage` need a public path to file for the
    /// Seed the physical retained-default record the coordinated reader observes,
    /// so these selection tests need no approval store of their own.
    /// The selection tests need only a stable project identity: none of them
    /// writes an approval store, and a higher tier or the host record answers.
    fn project() -> ProjectDir {
        ProjectDir::from_path_for_tests(&std::env::current_dir().unwrap()).unwrap()
    }

    fn retain(home: &Path, reference: &str) {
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

    /// doctor section: the source must name the declaring file.
    #[test]
    fn user_tier_names_its_file_in_the_source() {
        let boot = select(
            None,
            ConfiguredTiers::Read(&configured_user("localhost:1/u:latest")),
            &project(),
        )
        .unwrap();
        assert_eq!(
            boot.source().describe(),
            "user config /home/u/.config/agent-vm/config.toml"
        );
        assert_eq!(
            boot.to_string(),
            "localhost:1/u:latest (from user config /home/u/.config/agent-vm/config.toml)"
        );
    }

    /// A measured config path is printed as itself (issue #420), on both the
    /// `selected` line's source and `image show`'s `File:` line. Byte escaping
    /// would put `\xd0\xbf…` where the reader expects a directory they named.
    #[test]
    fn a_config_path_with_non_ascii_is_printed_as_itself() {
        let path = PathBuf::from("/home/u/проект/.agent-vm/config.toml");

        for source in [
            ImageSource::UserConfig(path.clone()),
            ImageSource::ProjectConfig(path.clone()),
        ] {
            let described = source.describe();
            assert!(
                described.contains(&path.display().to_string()),
                "{described}"
            );
            assert!(!described.contains("\\xd0"), "byte-escaped: {described}");
        }
    }

    // --- The project config's `dockerfile` selection (ADR-0087 Phase 3) -------

    /// A `ProjectDockerfile` over a real file in a scratch checkout.
    fn project_dockerfile(dir: &Path) -> crate::config_pins::ProjectDockerfile {
        let context = dir.join("app");
        std::fs::create_dir_all(&context).unwrap();
        let path = context.join("Dockerfile");
        std::fs::write(&path, b"FROM scratch\n").unwrap();
        let facts = crate::host_paths::opened_dir_facts(
            &std::fs::File::open(&context).unwrap().into(),
            &"the context",
        )
        .unwrap();
        crate::config_pins::ProjectDockerfile::new(
            crate::config_pins::dockerfile::ProjectDockerfileParts {
                config: dir.join("config.toml"),
                store: crate::project_config::ProjectTierPaths::uncaptured(dir.join("config.toml")),
                key: crate::config_pins::PinRecordKey::dockerfile(
                    crate::config_pins::PinKey::normalized(&path)
                        .expect("a fixture path is a pin key"),
                ),
                path,
                scope: crate::config_sources::SourceScope::Checkout,
                bytes: b"FROM scratch\n".to_vec(),
                context: std::fs::File::open(&context).unwrap().into(),
                context_identity: crate::host_paths::FileIdentity {
                    dev: facts.dev,
                    ino: facts.ino,
                },
                revision: crate::config_pins::ProjectRevision::of(
                    crate::host_paths::FileIdentity { dev: 1, ino: 2 },
                    b"[project]\n",
                ),
                declared: crate::config_pins::DeclaredPinInventory::default(),
                retained_keys: Default::default(),
            },
        )
    }

    fn dockerfile_images(dir: &Path) -> ConfiguredImages {
        let dockerfile = project_dockerfile(dir);
        ConfiguredImages::for_test(ImageTierFixture {
            user: None,
            project: None,
            project_dockerfile: Some(dockerfile),
            ..Default::default()
        })
    }

    #[test]
    fn the_project_dockerfile_wins_the_project_slot_and_never_reads_a_pin() {
        let dir = tempfile::tempdir().unwrap();
        let images = dockerfile_images(dir.path());
        assert!(images.project().is_none());
        assert!(images.project_is_set());
        let boot = select(None, ConfiguredTiers::Read(&images), &project()).unwrap();
        let (dockerfile, file) = boot
            .project_dockerfile_paths()
            .expect("the dockerfile is the selection");
        assert_eq!(dockerfile, dir.path().join("app/Dockerfile"));
        assert_eq!(file, dir.path().join("config.toml"));
        // D2/R10: never the default tier, never redacted, and its reference is
        // the launch build's internal tag, not an OCI reference.
        assert!(!boot.is_default());
        assert!(!boot.label().is_redacted());
        assert_eq!(
            boot.source().describe(),
            format!(
                "project config dockerfile {}",
                crate::one_line::path(dockerfile)
            )
        );
        assert!(
            boot.reference()
                .as_str()
                .starts_with("agent-vm.invalid/dockerfile/")
        );
        // M2: the selection's tag is the load-validated lexical path's digest, the
        // same value `LaunchBuild::approved` derives, so no later resolution can
        // make the two disagree.
        assert_eq!(
            boot.reference().as_str(),
            crate::launch_build::project_result_reference(dockerfile)
                .unwrap()
                .as_str()
        );
        assert_eq!(
            boot.contract_display(),
            format!(
                "project config dockerfile {} (built as {})",
                dockerfile.display(),
                boot.reference().as_str()
            )
        );

        // An override wins the selection without opening anything for the
        // Dockerfile, and a typed --dockerfile is a different source entirely.
        let overridden = select(
            Some(override_for(
                "localhost:1/o:latest",
                OverrideSource::Environment,
            )),
            ConfiguredTiers::Read(&images),
            &project(),
        )
        .unwrap();
        assert!(overridden.project_dockerfile_paths().is_none());
    }

    #[test]
    fn selected_dockerfile_names_the_one_selection_and_refuses_another() {
        let dir = tempfile::tempdir().unwrap();
        let images = dockerfile_images(dir.path());
        let boot = select(None, ConfiguredTiers::Read(&images), &project()).unwrap();
        let selected = images
            .selected_dockerfile(&boot)
            .unwrap()
            .expect("the tiers carry the selected Dockerfile");
        assert_eq!(selected.path(), dir.path().join("app/Dockerfile"));

        // A selection that names no Dockerfile asks for none.
        let image_boot = select(
            Some(override_for(
                "localhost:1/o:latest",
                OverrideSource::Environment,
            )),
            ConfiguredTiers::Read(&images),
            &project(),
        )
        .unwrap();
        assert!(images.selected_dockerfile(&image_boot).unwrap().is_none());

        // A selection naming a Dockerfile these tiers lack is an internal error.
        let other = tempfile::tempdir().unwrap();
        let elsewhere = dockerfile_images(other.path());
        assert!(elsewhere.selected_dockerfile(&boot).is_err());
    }

    #[test]
    fn the_pin_row_is_pure_for_every_observation() {
        use crate::config_pins::{PendingReason, PinState};
        let hash = crate::config_pins::ContentHash::of(b"FROM scratch\n");
        assert_eq!(
            TierPinObservation::Selected(PinState::Approved { hash, active: true }).row(),
            format!("Pin: approved {hash}\n")
        );
        assert_eq!(
            TierPinObservation::Selected(PinState::Approved {
                hash,
                active: false
            })
            .row(),
            format!("Pin: approved {hash} (not active)\n")
        );
        assert!(
            TierPinObservation::Selected(PinState::Pending {
                hash,
                reason: PendingReason::NeverApproved
            })
            .row()
            .contains("Pin: pending")
        );
        assert_eq!(
            TierPinObservation::Overridden.row(),
            "Pin: not checked (overridden)\n"
        );
        assert_eq!(
            TierPinObservation::NoUsableSelection.row(),
            "Pin: not checked\n"
        );
        assert!(
            TierPinObservation::Unreadable
                .row()
                .contains("Pin: unreadable")
        );
    }

    /// `image show` prints the declaring file on its own `File:` line, and that
    /// path is measured like the source's (issue #420).
    #[test]
    fn image_show_prints_a_non_ascii_config_path_as_itself() {
        let file = Path::new("/home/u/проект/.agent-vm/config.toml");
        let images = ConfiguredImages::for_test(ImageTierFixture {
            user: None,
            project: Some(ConfiguredImage::for_test("localhost:1/p:latest", file)),
            ..Default::default()
        });
        let boot = select(None, ConfiguredTiers::Read(&images), &project()).unwrap();

        let report = render_inspection(&boot, &TierPinObservation::NoUsableSelection).unwrap();

        assert!(
            report.contains(&format!("File: {}", file.display())),
            "{report}"
        );
        assert!(!report.contains("\\xd0"), "byte-escaped: {report}");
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
        let boot = select(None, ConfiguredTiers::Read(&empty), &project()).unwrap();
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
        let boot = select(None, ConfiguredTiers::Read(&empty), &project()).unwrap();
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

    #[test]
    fn display_escapes_control_characters_in_the_reference() {
        let configured = ConfiguredImages::for_test(ImageTierFixture {
            user: Some(ConfiguredImage::for_test("x", "/u/config.toml")),
            project: None,
            ..Default::default()
        });
        let requested = override_for("bad\u{1b}[31mref", OverrideSource::CommandLine);
        let boot = select(
            Some(requested),
            ConfiguredTiers::Read(&configured),
            &project(),
        )
        .unwrap();
        assert!(!boot.to_string().contains('\u{1b}'), "{boot}");
    }

    /// A published result is the command's own argument, not a selection tier:
    /// it is shown (escaped) and never redacted, and carries no origin.
    #[test]
    fn a_result_reference_label_is_escaped_and_never_redacted() {
        let label = ImageLabel::for_result_reference("example.com/team/app:dev");
        assert_eq!(label.text(), "example.com/team/app:dev");
        assert!(!label.is_redacted());
        assert_eq!(label.to_string(), "example.com/team/app:dev");

        let escaped = ImageLabel::for_result_reference("example.com/team/bad\u{1b}[31m:dev");
        assert!(!escaped.text().contains('\u{1b}'));
        assert!(escaped.text().contains("\\x1b"), "{}", escaped.text());
    }

    /// `with_detail` shares the origin's parentheses and owns them when there is
    /// no origin, so one launch line can carry both the selection and the
    /// sizing it boots with (#551).
    #[test]
    fn a_label_detail_shares_the_origins_parentheses() {
        let explicit = ImageLabel {
            text: "example/app:dev".to_string(),
            origin: Some("command line".to_string()),
            redacted: false,
        };
        assert_eq!(
            explicit.with_detail("512..=8192 MiB, 1..=2 vCPU"),
            "example/app:dev (from command line; 512..=8192 MiB, 1..=2 vCPU)"
        );
        assert_eq!(explicit.to_string(), "example/app:dev (from command line)");
        let default = ImageLabel::for_tests("the default boot image");
        assert_eq!(
            default.with_detail("512..=8192 MiB, 1..=2 vCPU"),
            "the default boot image (512..=8192 MiB, 1..=2 vCPU)"
        );
        assert_eq!(default.to_string(), "the default boot image");
    }

    #[test]
    fn launch_build_selection_label_contract_display_and_inspection() {
        let reference =
            ImageRef::from_config("agent-vm.invalid/dockerfile/abcdef1234:latest").unwrap();
        let boot = BootImage::launch_build(reference.clone(), PathBuf::from("d/Dockerfile"));
        assert!(!boot.is_default());
        assert_eq!(boot.source().describe(), "--dockerfile d/Dockerfile");
        let label = boot.label();
        assert_eq!(label.text(), "--dockerfile d/Dockerfile");
        assert_eq!(label.origin.as_deref(), None);
        assert!(!label.is_redacted());
        assert_eq!(label.to_string(), "--dockerfile d/Dockerfile");
        assert_eq!(boot.to_string(), "--dockerfile d/Dockerfile");
        assert_eq!(
            boot.contract_display(),
            "--dockerfile d/Dockerfile (built as agent-vm.invalid/dockerfile/abcdef1234:latest)"
        );

        // A non-ASCII path stays readable: `contract_display` is raw text and the
        // contract diagnostic escapes exactly once.
        let non_ascii = BootImage::launch_build(
            ImageRef::from_config("agent-vm.invalid/dockerfile/abcdef1234:latest").unwrap(),
            PathBuf::from("../проект/Dockerfile"),
        );
        assert_eq!(
            non_ascii.contract_display(),
            concat!(
                "--dockerfile ../проект/Dockerfile (built as ",
                "agent-vm.invalid/dockerfile/abcdef1234:latest)"
            )
        );
        let inspection_err = inspection_provenance(boot.source()).unwrap_err();
        assert!(
            inspection_err
                .to_string()
                .contains("a launch build cannot be inspected")
        );

        // Normal source contract_display is unchanged
        let normal = BootImage {
            reference,
            source: ImageSource::CommandLine,
            configuration: ConfigurationRead::Read,
        };
        assert_eq!(
            normal.contract_display(),
            "agent-vm.invalid/dockerfile/abcdef1234:latest"
        );
    }
}
