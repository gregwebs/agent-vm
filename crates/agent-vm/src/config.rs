//! Read-only **tool configuration**: discovery, strict parsing, validation,
//! and the ordered catalog merge that `agent-vm doctor` previews.
//!
//! A **tool declaration** (`[[tools]]` in a config file) is *data*: a guest
//! command, its default argv, the credential providers it needs, extra
//! guest-HOME-relative paths to persist, guest env pairs, network requests, and
//! the **pane agent hint** a host multiplexer labels the launch with. Requests
//! never grant network access, and the hint is host-only metadata: it never
//! reaches the guest. This module
//! never executes a command, creates guest state, builds an image, or captures
//! a credential. A top-level `image` key selects the **boot image**
//! independently of the tools (see [`crate::boot_image`]).
//!
//! # Ordered catalogs, not an overlay
//!
//! The project file (`$HOME/.config/agent-vm/projects/<project-id>/config.toml`,
//! ADR-0073) and the files it **sources** (ADR-0074) are ordered *catalogs*.
//! Nothing in a repository is read unless the project config names it. A
//! project-side file may add whole tool definitions, and definitions are never
//! merged field by field: a project definition wins the bare spelling over a
//! same-named user or sourced definition, which keeps its qualified
//! `<alias>:<name>` route. Resolved order is user declarations first, then
//! project-side declarations in source order. No readable declaration means no
//! agent verb: the catalog then holds the synthesized `shell` fallback and
//! nothing else. `default-tools.toml` is the printer's inventory of templates,
//! and its `shell` block is the one definition the runtime still reads.
//!
//! ```text
//! :trust source -----> parse + validate --+
//! project config ----> parse + validate --+--> one budgeted catalog fold
//! each other source -> parse + validate --+    retained on ConfigReport
//! nothing declared? ----> the `shell` fallback appended to the catalog
//! ```
//!
//! One definition per declaration survives the merge (a project entry wins the
//! bare spelling; a same-named user or source declaration keeps its qualified
//! `<alias>:<name>` route), so no definition is discarded as hidden. Every
//! launch entry is folded in arena order over the load's one leaf-visit budget.
//!
//! Every tier is parsed and validated *before* merging, so an invalid
//! project declaration fails even when another tier declares the same name.
//!
//! # Sources (ADR-0076)
//!
//! The project config may declare an array of `[[sources]]` tables, each with a
//! required `name` and `path` and optional `trust` (default `false`) and `allow`
//! (default `false`). An omitted key means the single implicit
//! `{ name = "home", path = "~/.config/agent-vm/config.toml", trust = true,
//! allow = true }`; an explicit list — `[]` included — replaces it. Every entry
//! must be a `[[sources]]` table; any non-table entry (including a string) is
//! refused as `sources[N]: must be a [[sources]] table with name and path`.
//!
//! Sourcing is flat (only the project config may declare `sources`). `trust` and
//! `allow` are independent: `trust` means the file's route is host-controlled and
//! its read is ADR-0040-verified, so #736's content-hash pinning does not apply;
//! `allow` means the file's top-level `image`, `mounts`, `[network]` and
//! `[[tools]]` declarations are launch verbs, and the declaration itself is
//! the authority (`#749`). A non-default `trust = true`
//! route is refused by [`crate::project_config`] the moment it enters the
//! checkout, and its read is descriptor-anchored. [`crate::config_sources`] owns
//! the grammar and path resolution; [`crate::boot_image`] owns how a declared
//! image becomes the boot image.
//!
//! # Launch selection is not reference resolution
//!
//! Two questions have two different answers, and keeping them apart is what
//! stops a project from activating a user's provider or persisted path by
//! naming it:
//!
//! * *Which definition does `agent-vm pi` launch?* [`merge`] answers it: whole-
//!   definition bare-spelling precedence picks the bare verb (project over a
//!   same-named user or sourced definition); a same-named user or sourced
//!   declaration keeps its qualified `<alias>:<name>` verb.
//! * *Which definition does a `tools = [...]` entry name?* the referencing
//!   tool's **tool reference scope** answers it — the one configuration file
//!   that declares it. A name that scope does not declare is a config error,
//!   even when the other tier declares a *winning* verb of that name (#395).
//!
//! So the loser of a bare-name conflict is retained, stays resolvable from its
//! own file, and keeps its qualified verb. Resolution therefore
//! happens before launch selection: `config::load` builds the catalog once by
//! folding each launch entry's closure — providers, credential names and
//! `persist` paths over one visited mask — across the retained definitions and
//! retains it as `catalog: Result<LaunchCatalog>` on [`ConfigReport`]. A fold
//! failure stays inside an `Ok(ConfigReport)` as a deferred catalog error
//! (ADR-0015); a hard read/parse/merge error is [`LoadFailure`].
//!
//! Persist ownership has two scopes. Tier validation checks each tool's own
//! `persist` paths against itself and the compiled-in guest-HOME links, which
//! is a hard load error. Cross-tool ownership is checked per launch closure
//! inside the catalog fold ([`resolve_provisioning`]/[`fold_defaults`]), so a
//! conflict between two definitions selected by one launch — including one
//! reachable only through its qualified `<alias>:<name>` route — is a deferred
//! catalog error. A
//! later launch-time guard compares the declared links with the launch's guest
//! mount points, which config cannot know.
//!
//! # Why the current module shape
//!
//! Construction of [`ConfigReport`] is private: callers get validated values
//! through read-only accessors, never raw serde/TOML documents. The parser
//! and resolver are private pure functions; [`ConfigPaths::discover`] is the
//! only environment adapter and [`load`] takes explicit named paths so tests
//! never depend on the process `HOME`/cwd and callers cannot reverse
//! precedence.
//!
//! No config filesystem trait exists on purpose: real temp files are
//! sufficient for this small seam and avoid a speculative abstraction.
//!
//! # Diagnostics are value-safe by construction
//!
//! Two distinct hazards are handled differently:
//!
//! * **Secrets.** A TOML/serde error's text can quote an argument a user
//!   mistook for a credential. [`deserialize_error`] therefore *discards* the
//!   dependency message entirely and emits a fixed schema-repair message
//!   plus a numeric line/column — never the rendered source or the error as
//!   an anyhow source. Semantic validators likewise describe a bad field by
//!   name/index, never by value.
//! * **Terminal control injection.** Paths and free-form reason strings may
//!   contain newlines, ESC/ANSI bytes, or invalid UTF-8. [`escape_bytes`]
//!   renders every non-printable byte as a printable `\xNN` escape, and the
//!   filesystem boundary ([`safe_io_error`]/[`safe_anyhow_error`]) escapes the
//!   *entire* reason chain of a reused reader before returning a fresh error
//!   with no raw source attached.
//!
//! # Retained report
//!
//! `config::load` computes the [`LaunchCatalog`] once and retains it on
//! [`ConfigReport`]; [`ConfigReport::catalog`] borrows it as [`CatalogRef`]
//! without rebuilding. `cli::resolve`/`parse_from_outcome` and `config edit`
//! read their loaded report's catalog through `&self`; `doctor` and
//! `config show` render the same resolution-carried report (#879). Only tool
//! selection mutates the report ([`ConfigReport::take_entry`]), so a tool launch
//! dispatch carries a **post-selection** catalog while a direct launch
//! (`run`/`--`) and a built-in keep the intact one. [`ConfigState`] carries a
//! loaded report or the original [`LoadFailure`] (error plus `dockerfile`
//! classification) through resolution and dispatch.
//! [`ConfigReport::images`] carries the two tiers' boot-image settings and stays
//! readable even when `catalog()` is `Err`. Persisted-path overlap safety is defined here (#83):
//! [`guest_paths_overlap`] backs the within-tool, cross-tool and reserved-link
//! checks, and `guest_home::links` turns the surviving paths into the one
//! guest-HOME link list both guest-user modes provision from.
//! # Network and mount authority are user-tier only
//!
//! ADR-0040 permits verified user [network] tables, ADR-0046 a verified user
//! top-level `mounts` list and ADR-0048 a verified user `[mount_sets]` table;
//! project and built-in tiers cannot declare any of them. Whether the file
//! holding one may be trusted is [`crate::config_authority`]'s decision, taken
//! here once per user file from the *presence* of any of those keys, so this
//! module and [`crate::config_mounts`] only decide *what* a trusted file says.
//! The project file is nevertheless verified unconditionally via a no-follow
//! open and store-route check before bytes are read (ADR-0073); it still may
//! not declare any of them.

use crate::config_authority::{self, AuthorityTriggers, ContentApprovalPolicy as _};
use crate::config_mounts::{self, MountPolicy, ResolvedMountList, UserMounts};
use crate::config_sets::graph::ExpansionWork;
use crate::config_sets::reference::ReferencePolicy;
use crate::config_sets::scope::{SetChoice, SetKey};
use crate::egress_reference::{self, EgressNamespace};
use crate::host_paths::FinalComponent;
use crate::user_network::{self, UserNetwork};
use std::sync::Arc;

use crate::ignores::{DeclaredIgnores, IgnoreEgress};
use crate::network_requests::NetworkRequests;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::OsStr,
    fmt,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use anyhow::{Result, anyhow};
use serde::Deserialize;
use vstd::prelude::*;

use crate::boot_image::ImageRef;
use crate::credential_provider::{CredentialProvider, ProviderSet};
use crate::secret_store::ServiceName;

pub(crate) mod builtin_print;
pub(crate) use builtin_print::{
    builtin_tools_toml, starter_guidance, unconfigured_template_refusal,
};

/// Ceiling on a config file read. A project config is possibly untrusted
/// input, so a huge or special file must not be able to hang or exhaust
/// `doctor`. Deliberately a *config* policy constant, not the credential
/// file's limit.
pub(crate) const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Ceiling on the bytes one load reads from **all** its declared sources
/// together.
///
/// [`MAX_CONFIG_FILE_BYTES`] bounds one source and
/// [`crate::config_sources`]'s count bound bounds how many there are, so a list of
/// individually legal files could still cost tens of megabytes of TOML parsing on
/// every launch. Four full-size files' worth is far above any real configuration
/// (a source file is a few KiB) and is charged *before* the bytes are parsed, so
/// many individually small files cannot add up to unbounded parse work either.
pub(crate) const MAX_SOURCE_BYTES_TOTAL: u64 = 4 * 1024 * 1024;

pub(crate) const USER_CONFIG_RELATIVE: &str = concat!(".config/agent-vm", "/config.toml");

/// The user-scoped agent-vm config directory under `$HOME` — the directory
/// `USER_CONFIG_RELATIVE` sits in, and the one [`crate::secret_store`] and
/// #161's `credentials.yaml` share. Deliberately **not** `XDG_CONFIG_HOME`
/// overridable: host credential state is host-wide, so it must not move with a
/// per-session environment variable.
pub(crate) const USER_CONFIG_DIR_RELATIVE: &str = ".config/agent-vm";

/// Subcommands `agent-vm` reserves for itself. A tool named after one would be
/// unreachable through the CLI, so it is rejected at validation. The launch
/// verbs **are** the tools (a tool named `claude` is the normal case), so the
/// reserved set is exactly the fixed built-ins plus clap's synthesized
/// `help`, and `cli::BUILTIN_SUBCOMMANDS` is asserted equal to it as a set
/// (`cli.rs`'s `every_builtin_subcommand_is_reserved_from_tool_names`), so a
/// name cannot be reserved-but-unreachable or reachable-but-shadowable.
pub(crate) const RESERVED_TOOL_NAMES: &[&str] = &[
    "setup",
    "msb",
    "clipboard",
    "doctor",
    "secret",
    "image",
    // `tools print` (#510) re-emits the built-in catalog, so the word belongs to
    // the CLI even though no shipped tool is named it.
    "tools",
    // `access` (ADR-0064) is the one verb that answers what a sandbox refused, so
    // a tool by that name could not be reached.
    "access",
    // `config` (#739) manages this project's configuration — including removing
    // it — so a tool by that name could not be reached.
    "config",
    "_intercept-hook",
    // `_notify-click` is spawned by the macOS notification helper, so a tool by
    // that name could never be reached either.
    "_notify-click",
    // The direct runner (issue #398). Reserved in every config tier, like a
    // built-in: a tool by that name could not be reached, and the runner is
    // the escape hatch from catalog launches.
    "run",
    // clap synthesizes a `help` subcommand unconditionally. A second one
    // panics in debug builds and silently shadows clap's in release.
    "help",
];

/// The shipped tool templates (see the file's own header for the order and the
/// empty-argv rationale). A **printer's inventory**: `agent-vm tools print`
/// emits every block, and the runtime reads exactly one of them — the `shell`
/// block, isolated by [`builtin_shell_text`] before any typed decode (#750).
/// Parsed through the same raw-to-validated path as user input, so a typo here
/// is a test-detected programming error.
const DEFAULT_TOOLS_TOML: &str = include_str!("default-tools.toml");

// ---------------------------------------------------------------------------
// Public interface
// ---------------------------------------------------------------------------

/// Where the two config files live. Both are `None` only when `$HOME` is
/// unavailable: the project tier is host-managed under it (ADR-0073), keyed by
/// the captured project's digest, and never read from the project directory.
/// Literal `$HOME` spelling is preserved for diagnostics and [`TierReport`].
pub(crate) struct ConfigPaths {
    pub(crate) user: Option<PathBuf>,
    pub(crate) project: Option<crate::project_config::ProjectTierPaths>,
    /// The `$HOME` [`Self::user`] was derived from: the only base a `~/` in that
    /// file's `mounts` may expand against (ADR-0046). Captured once, with the
    /// path, so a launch cannot read one `config.toml` and expand `~/` against a
    /// different home.
    pub(crate) home: Option<PathBuf>,
    /// The captured `ProjectDir`: the only base a `./` or relative host path in
    /// any config file's `mounts` may expand against (#738). Independent of
    /// `home`, because a load can have a project root without a usable home.
    pub(crate) project_root: Option<PathBuf>,
}

impl ConfigPaths {
    /// The environment adapter: `$HOME`, plus the command's one project capture.
    ///
    /// There is deliberately no `XDG_CONFIG_HOME` or override variable in
    /// this PR — the ticket names the literal `$HOME` location.
    pub(crate) fn discover(project: &crate::project::ProjectDir) -> Result<Self> {
        Ok(Self::with_home(discover_home()?, project))
    }

    /// The pure core of [`Self::discover`]: every path is derived from one `$HOME`
    /// capture and one project capture, so [`Self::discover`] cannot check one home
    /// while a read uses another. Tests build it directly to get a captured route
    /// without touching the process environment.
    fn with_home(home: Option<PathBuf>, project: &crate::project::ProjectDir) -> Self {
        Self {
            user: home.as_ref().map(|home| home.join(USER_CONFIG_RELATIVE)),
            project: home
                .as_ref()
                .map(|home| crate::project_config::ProjectTierPaths {
                    config: crate::project_config::path(home, project),
                    // The route check's anchor, from the same capture as the path:
                    // a caller can neither check one home and read another nor
                    // reach a project tier with no root to check against.
                    route: crate::project_config::RouteAnchor::Captured {
                        home: home.clone(),
                        root: project.path().to_path_buf(),
                        root_id: project.identity(),
                    },
                }),
            home,
            project_root: Some(project.path().to_path_buf()),
        }
    }

    /// The anchor a `:trust` read is checked against (ADR-0074 D3): always
    /// [`crate::project_config::RouteAnchor::Captured`] in production, because a
    /// project tier exists only with a home.
    pub(crate) fn route(&self) -> &crate::project_config::RouteAnchor {
        self.project
            .as_ref()
            .map_or(&crate::project_config::RouteAnchor::Uncaptured, |project| {
                &project.route
            })
    }

    /// A hand-built pair for this crate's tests, which predate the store: no
    /// `$HOME`, and a project tier with no captured root
    /// ([`crate::project_config::RouteAnchor::Uncaptured`]), so the ADR-0073
    /// store route is not checked. Named rather than a struct literal so the
    /// skipped check is one visible decision instead of a field a new fixture
    /// could omit.
    #[cfg(test)]
    pub(crate) fn for_test(user: Option<PathBuf>, project: PathBuf) -> Self {
        Self::for_test_with_home(user, project, None)
    }

    /// [`Self::with_home`] for another module's tests: a *captured* project, so a
    /// fixture can declare `sources` at all.
    #[cfg(test)]
    pub(crate) fn for_test_captured(home: PathBuf, project: &crate::project::ProjectDir) -> Self {
        Self::with_home(Some(home), project)
    }

    /// [`Self::for_test`] with the `~/` base some user-tier fixtures expand
    /// against.
    #[cfg(test)]
    pub(crate) fn for_test_with_home(
        user: Option<PathBuf>,
        project: PathBuf,
        home: Option<PathBuf>,
    ) -> Self {
        Self {
            user,
            project: Some(crate::project_config::ProjectTierPaths::uncaptured(project)),
            home,
            // No captured root, so a `./` entry is `ProjectUnavailable` rather
            // than silently expanded against a path this fixture never captured.
            project_root: None,
        }
    }
}

/// The project config's disambiguation choices as the qualified spellings it
/// wrote, in file order (#739 `config show`). Reporting only: nothing reads this
/// for authority, and the load resolves the same choices through `set_scopes`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProjectChoices {
    pub(crate) use_tools: Vec<String>,
    pub(crate) use_mounts: Vec<String>,
    pub(crate) use_egress: Vec<String>,
}

/// What one load can say about the project runtime hook (#804).
#[derive(Debug)]
pub(crate) struct RuntimeHookReport {
    enabled: bool,
    approved: Option<crate::config_pins::ApprovedRuntimeHook>,
    ignored_probe: crate::config_pins::IgnoredRuntimeHookProbe,
    path: Option<PathBuf>,
}

/// The resolved catalog plus the facts `doctor` renders. Construction is
/// private to this module.
#[derive(Debug)]
pub(crate) struct ConfigReport {
    user: TierReport,
    project: TierReport,
    /// Built once during `config::load`; a fold failure stays inside the
    /// report so `load` still returns `Ok` and dispatch can defer it (ADR-0015).
    catalog: Result<LaunchCatalog>,
    images: ConfiguredImages,
    user_network: Option<UserNetwork>,
    user_mounts: Option<UserMounts>,
    /// The one resolver both set kinds and both flags answer through (#738).
    /// Cheap to clone: every table is a shared handle.
    set_scopes: crate::config_sets::scope::SetScopes,
    declares_no_tools: bool,
    conflicts: Vec<ConfigConflict>,
    /// What the project config sourced (ADR-0074), in declaration order.
    sources: SourcesReport,
    /// The project config's `use_tools`/`use_mounts`/`use_egress` choices, in file
    /// order, captured before the load resolves them (#739 `config show`).
    project_choices: ProjectChoices,
    /// Leaf visits the load admitted through parse and the single catalog fold
    /// (#735 D6). Test-only: production keeps the counter local to
    /// `load_capturing`, so this field is never dead production storage.
    #[cfg(test)]
    mount_work_used: usize,
    /// The `(device, inode)` and byte digest of the project config this load read,
    /// `None` when there was no project file. `config edit` compares it with the
    /// revision it published; the comparison itself is enforced at the verified
    /// read ([`read_project_document`]), not here.
    #[cfg_attr(not(test), allow(dead_code))] // read by `config edit`
    revision: Option<crate::config_pins::ProjectRevision>,
    /// The pin store state this load read, `Some` only when a `trust = false`
    /// source made it read one. R12: the launch's best-effort active-baseline
    /// recording observes **this** generation, never a fresh one taken after the
    /// parse, so a reset in between is a no-op rather than a write into a store
    /// the launch never read.
    pins: Option<crate::config_pins::store::ObservedStore>,
    /// The project runtime hook's opt-in, approval and ignored-entry probe.
    runtime_hook: RuntimeHookReport,
}

impl ConfigReport {
    pub(crate) fn user(&self) -> &TierReport {
        &self.user
    }

    pub(crate) fn project(&self) -> &TierReport {
        &self.project
    }

    /// What the project config sourced, so `doctor` can render the source list.
    pub(crate) fn sources(&self) -> &SourcesReport {
        &self.sources
    }

    /// The project config's `use_*` choices as authored (#739 `config show`).
    pub(crate) fn project_choices(&self) -> &ProjectChoices {
        &self.project_choices
    }

    /// Whether the host-managed project config opted in to its fixed runtime
    /// hook (`runtime_hook = true`).
    #[allow(dead_code)]
    pub(crate) fn runtime_hook_enabled(&self) -> bool {
        self.runtime_hook.enabled
    }

    /// The approved runtime hook for this launch, present only when the project
    /// opted in, the fixed file exists and its exact digest is approved.
    pub(crate) fn runtime_hook(&self) -> Option<&crate::config_pins::ApprovedRuntimeHook> {
        self.runtime_hook.approved.as_ref()
    }

    /// The fixed hook path when a captured project root existed.
    #[allow(dead_code)]
    pub(crate) fn runtime_hook_path(&self) -> Option<&Path> {
        self.runtime_hook.path.as_deref()
    }

    /// The one-line notice for an ignored existing hook when opt-in is absent
    /// or false, and a read-error notice when the no-follow probe failed.
    pub(crate) fn ignored_runtime_hook_warning(&self) -> Option<String> {
        if self.runtime_hook.enabled {
            return None;
        }
        match &self.runtime_hook.ignored_probe {
            crate::config_pins::IgnoredRuntimeHookProbe::Absent => None,
            crate::config_pins::IgnoredRuntimeHookProbe::Present => {
                let path = self.runtime_hook.path.as_deref().map_or_else(
                    || ".agent-vm.runtime.sh".to_owned(),
                    |path| crate::one_line::quoted_path(path).to_string(),
                );
                Some(format!(
                    "warning: ignoring project runtime hook {path}: the project config does not \
                     set runtime_hook = true; enable it with `agent-vm config edit` and approve \
                     it with `agent-vm config diff :runtime-hook` / `agent-vm config approve`; \
                     agent-vm never follows a final symlink"
                ))
            }
            crate::config_pins::IgnoredRuntimeHookProbe::Unreadable(reason) => Some(format!(
                "warning: could not check for an ignored project runtime hook: {}",
                crate::one_line::text(reason)
            )),
        }
    }

    /// The project config this load read, as an identity and a digest. `None`
    /// means the load read no project file, which is a different answer from
    /// "the file changed".
    #[cfg_attr(not(test), allow(dead_code))] // read by `config edit`
    pub(crate) fn revision(&self) -> Option<&crate::config_pins::ProjectRevision> {
        self.revision.as_ref()
    }

    /// Every `trust = true` source this load read, so the ADR-0038 guest-write
    /// guard can refuse a writable bind over one or over a directory along its
    /// route (ADR-0076 R2.4).
    ///
    /// The default `~/.config/agent-vm/config.toml` is included; the guard skips
    /// paths already covered by the authority store's own measurement.
    pub(crate) fn trusted_source_files(&self) -> Vec<PathBuf> {
        self.sources
            .entries()
            .iter()
            .filter(|entry| entry.attributes().trust)
            .filter_map(|entry| entry.tier().path().map(Path::to_path_buf))
            .collect()
    }

    /// The catalog a launch actually offers: the merge result plus the built-in
    /// `shell` appended when no project or built-in declaration claims that name.
    ///
    /// A dangling `tools` reference or other fold failure is reported as `Err`
    /// (the deferred fold error) while the rest of this report stays readable
    /// (ADR-0015). A load failure is not stored here; `ConfigState::catalog()`
    /// carries that from a `LoadFailed` state. For a report carried by a tool
    /// `Dispatch::Launch`, this is the **post-selection** catalog (see
    /// `take_entry`); a direct launch (`run`/`--`) and a built-in keep the
    /// intact catalog.
    pub(crate) fn catalog(&self) -> CatalogRef<'_> {
        self.catalog.as_ref()
    }

    /// Remove just the named entry from the retained catalog and hand it to
    /// launch selection, leaving the rest of the report and catalog usable.
    ///
    /// Selection is the only mutation of a loaded report. Removing a
    /// declaration shrinks the declaration prefix; removing the `shell`
    /// fallback leaves the prefix untouched (`LaunchCatalog::take_entry`).
    pub(crate) fn take_entry(&mut self, name: &str) -> Option<CatalogEntry> {
        self.catalog.as_mut().ok()?.take_entry(name)
    }

    /// The owned catalog-fold failure, for a terminal consumer that already
    /// rendered a warning and must return the original error rather than a
    /// re-formatted copy. Reads must use `catalog()`; this is terminal-only.
    pub(crate) fn into_catalog_error(self) -> Option<anyhow::Error> {
        self.catalog.err()
    }

    /// The two tiers' `image` settings. Readable even when `catalog()` is `Err`,
    /// so recovery built-ins keep the tiers from a load whose catalog failed.
    pub(crate) fn images(&self) -> &ConfiguredImages {
        &self.images
    }

    pub(crate) fn user_network(&self) -> Option<&UserNetwork> {
        self.user_network.as_ref()
    }

    /// The one resolver both set kinds and both flags answer through (#738,
    /// AC4): the load's scope per kind, each holding every read source's compiled
    /// table and the project's own.
    pub(crate) fn set_scopes(&self) -> &crate::config_sets::scope::SetScopes {
        &self.set_scopes
    }

    /// The verified user mount configuration, `Some` when the file declares
    /// `mounts` or `[mount_sets]` — present-empty and definitions-only included:
    /// a file that declared either key is authority-bearing. Its *namespace* is
    /// no longer read here: a `--mount set:[ALIAS:]NAME` resolves through
    /// [`Self::set_scopes`], so the flag and the project config answer alike
    /// (#738).
    pub(crate) fn user_mounts(&self) -> Option<&UserMounts> {
        self.user_mounts.as_ref()
    }

    /// True when no readable tier declares a tool, so the catalog is the
    /// synthesized `shell` fallback alone (#750).
    pub(crate) fn declares_no_tools(&self) -> bool {
        self.declares_no_tools
    }

    /// Cross-tier conflicts in project declaration order; empty for a clean
    /// dedupe.
    pub(crate) fn conflicts(&self) -> &[ConfigConflict] {
        &self.conflicts
    }

    /// The store observation this load made, if it read the pin store at all.
    /// The recording path carries it to the store's generation fence (R12).
    pub(crate) fn pins_observed(&self) -> Option<crate::config_pins::store::ObservedStore> {
        self.pins
    }

    /// Leaf visits the load admitted through parse and the single catalog fold.
    #[cfg(test)]
    pub(crate) fn mount_work_used(&self) -> usize {
        self.mount_work_used
    }
}

/// Test-only view of a built catalog's declaration prefix (never the fallback).
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct DeclaredTools<'a>(&'a [CatalogEntry]);

#[cfg(test)]
impl<'a> DeclaredTools<'a> {
    /// Items borrow the catalog slice (`'a`), not the temporary wrapper, so a
    /// `Vec<&Tool>` collected from `report.declarations().launch_tools()` lives
    /// as long as `report`.
    pub(crate) fn launch_tools(self) -> impl ExactSizeIterator<Item = &'a Tool> + 'a {
        self.0.iter().map(CatalogEntry::tool)
    }

    pub(crate) fn labels(self) -> impl ExactSizeIterator<Item = &'a str> + 'a {
        self.0.iter().map(CatalogEntry::label)
    }
}

#[cfg(test)]
impl ConfigReport {
    /// The declared entries of a successfully built catalog, without the
    /// `shell` fallback. Panics on a catalog fold failure so a broken fixture
    /// cannot look like an empty declaration list.
    pub(crate) fn declarations(&self) -> DeclaredTools<'_> {
        DeclaredTools(
            self.catalog()
                .expect("a test asking for declarations must build the catalog")
                .declarations(),
        )
    }

    /// Replace the retained catalog with a caller-supplied error so tests in
    /// other modules can pin the owned error's identity through terminal paths.
    pub(crate) fn with_catalog_error_for_test(mut self, error: anyhow::Error) -> Self {
        self.catalog = Err(error);
        self
    }
}

/// Resolve every retained definition, then select the launch verbs and append
/// the built-in `shell` fallback when no launch winner claims that name. Built
/// during `config::load` and retained on [`ConfigReport`], so the fallback cannot
/// differ between a config that declares tools and one that declares none.
///
/// Resolution runs *before* selection because a hidden definition still supplies
/// its own file's references (#395). The fallback is resolved from a singleton
/// scope holding only the one shipped `shell`: reusing the whole shipped catalog
/// would restore the shipped agents' providers and `.dsh` persistence under a
/// custom catalog, which declaring any tools must replace.
fn catalog_from_tools(
    mut tools: ResolvedTools,
    work: &mut ExpansionWork<MountPolicy>,
) -> Result<LaunchCatalog> {
    let name_conflicts = std::mem::take(&mut tools.conflicts);
    // Suppression follows **launch slots**, never names: the fallback is added
    // unless some retained definition actually claimed the bare `shell` route,
    // which only a project entry (or a built-in, when the fallback scope itself
    // is being resolved) can do (E3/F6).
    // A user or sourced `shell` reachable as `home:shell`/`repo:shell` therefore
    // cannot delete the fallback, and two colliding sourced shells leave the
    // bare route to it.
    let shell_fallback_added = !tools
        .names
        .iter()
        .any(|slot| slot.bare.as_deref() == Some(SHELL_TOOL_NAME));
    let (mut entries, defaults, direct) = resolve_provisioning(tools, work)?;
    let declared_len = entries.len();
    if shell_fallback_added {
        // The fallback scope holds only the shipped `shell`, which cannot carry
        // mounts, so it contributes no candidate — but it shares the same
        // continued budget rather than getting one of its own.
        let (fallback, _, _) =
            resolve_provisioning(ResolvedTools::from_defaults(vec![builtin_shell()?]), work)?;
        entries.extend(fallback);
    }
    // The affordance receives the effective closure; every other entry keeps its
    // own. Selected by route (`is_shell_affordance`), so a uniquely named sourced
    // `shell` cannot take it over (F6/E12).
    if let Some(index) = entries.iter().position(CatalogEntry::is_shell_affordance) {
        entries[index].carry_defaults(&defaults, work)?;
    }
    Ok(LaunchCatalog {
        entries,
        name_conflicts,
        declared_len,
        direct,
    })
}

/// The catalog a user reaches after pasting `agent-vm tools print`, resolved
/// without touching the environment or the developer's `$HOME` (#750).
///
/// A tempdir user config holding the printed starter, an absent project tier,
/// then the ordinary load — the same read `builtin_print`'s round-trip test
/// makes, so a fixture cannot drift from the paste it stands for. It is what a
/// test that used to fixture the compiled-in catalog must use instead: unlike
/// that catalog this one has `home:`-qualified labels, authorized egress, and
/// the bare `shell` fallback beside the declared `home:shell`.
#[cfg(test)]
pub(crate) fn starter_report() -> Result<ConfigReport> {
    let dir = tempfile::tempdir()?;
    let user = dir.path().join("config.toml");
    std::fs::write(&user, builtin_tools_toml(&[])?)?;
    load(&ConfigPaths::for_test(
        Some(user),
        dir.path().join("absent-project.toml"),
    ))
}

/// The catalog state borrowed from a report or `ConfigState`: `Ok` is the ready
/// catalog; `Err` is the deferred catalog-fold error (or the load failure when
/// borrowed from a failed load).
pub(crate) type CatalogRef<'a> = std::result::Result<&'a LaunchCatalog, &'a anyhow::Error>;

/// One `config::load` outcome as dispatch carries it: a loaded report whose
/// catalog may still be a deferred error, or the load failure itself.
///
/// `LoadFailed` owns the same `LoadFailure` the loader produced so the
/// Dockerfile classification and the error can never come from different
/// loads. It stores the empty image tiers the old pre-consumption fallback
/// supplied so consumers take `&ConfiguredImages` uniformly. Resolution loads
/// once and carries this state (and the report) through parsing, `doctor`,
/// `config show`, and launches (#879).
#[derive(Debug)]
pub(crate) enum ConfigState {
    Loaded(Box<ConfigReport>),
    LoadFailed {
        failure: LoadFailure,
        /// Boxed so the failed state stays small beside `Loaded`'s pointer.
        images: Box<ConfiguredImages>,
    },
}

impl ConfigState {
    pub(crate) fn from_result(config: std::result::Result<ConfigReport, LoadFailure>) -> Self {
        match config {
            Ok(report) => Self::Loaded(Box::new(report)),
            Err(failure) => Self::load_failed(failure),
        }
    }

    pub(crate) fn load_failed(error: impl Into<LoadFailure>) -> Self {
        Self::LoadFailed {
            failure: error.into(),
            images: Box::default(),
        }
    }

    pub(crate) fn catalog(&self) -> CatalogRef<'_> {
        match self {
            Self::Loaded(report) => report.catalog(),
            Self::LoadFailed { failure, .. } => Err(failure.error()),
        }
    }

    pub(crate) fn images(&self) -> &ConfiguredImages {
        match self {
            Self::Loaded(report) => report.images(),
            Self::LoadFailed { images, .. } => images.as_ref(),
        }
    }

    /// True when the tiers were read from a loaded report. A catalog fold
    /// failure still carries readable tiers; only a failed load is `false`.
    pub(crate) fn images_read(&self) -> bool {
        matches!(self, Self::Loaded(_))
    }

    /// The load's own error when this failed load's verified document declared
    /// `dockerfile` (ADR-0087 R21). A loaded report, or a failure with no
    /// Dockerfile classification, is `None`.
    pub(crate) fn dockerfile_refusal(&self) -> Option<&anyhow::Error> {
        match self {
            Self::LoadFailed { failure, .. }
                if failure
                    .slot()
                    .is_some_and(DeclaredSlot::declares_dockerfile) =>
            {
                Some(failure.error())
            }
            _ => None,
        }
    }

    pub(crate) fn take_entry(&mut self, name: &str) -> Option<CatalogEntry> {
        match self {
            Self::Loaded(report) => report.take_entry(name),
            Self::LoadFailed { .. } => None,
        }
    }

    /// The original owned failure, for a terminal route that already warned or
    /// rendered diagnostics and must now return the real error. `None` means
    /// the state is a loaded report whose catalog built successfully.
    pub(crate) fn into_failure(self) -> Option<anyhow::Error> {
        match self {
            Self::Loaded(report) => (*report).into_catalog_error(),
            Self::LoadFailed { failure, .. } => Some(failure.into_error()),
        }
    }
}

/// What one load can say about the project config's `dockerfile`, read from the
/// exact verified document whose root table parsed (ADR-0087 R20/R21).
///
/// A failed load is not automatically a Dockerfile failure: the document is
/// classified first, so `setup` and bare `image pull` can tell "this project
/// declares a Dockerfile, so do not fall back" from an unrelated failure whose
/// existing recovery still applies. A document that never parsed has no
/// classification at all (A9): its broken-config recovery is unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeclaredSlot {
    /// The verified root document declared `dockerfile`. `revision` identifies
    /// those exact bytes, so a diagnostic can say which config was classified
    /// without re-reading it.
    Dockerfile {
        revision: crate::config_pins::ProjectRevision,
    },
    /// The verified root document parsed and did not declare `dockerfile`.
    NoDockerfile,
}

impl DeclaredSlot {
    pub(crate) fn declares_dockerfile(&self) -> bool {
        matches!(self, Self::Dockerfile { .. })
    }
}

/// A failed load, with the `dockerfile` classification its own verified read
/// produced. `Unclassified` is a load that cannot be known to declare one:
/// absent, unreadable, unsafe, or not parseable TOML.
#[derive(Debug)]
pub(crate) enum LoadFailure {
    Classified {
        error: anyhow::Error,
        slot: DeclaredSlot,
    },
    Unclassified(anyhow::Error),
}

impl LoadFailure {
    pub(crate) fn error(&self) -> &anyhow::Error {
        match self {
            Self::Classified { error, .. } | Self::Unclassified(error) => error,
        }
    }

    /// The classification, when this load read a parsed project document.
    pub(crate) fn slot(&self) -> Option<&DeclaredSlot> {
        match self {
            Self::Classified { slot, .. } => Some(slot),
            Self::Unclassified(_) => None,
        }
    }

    pub(crate) fn into_error(self) -> anyhow::Error {
        match self {
            Self::Classified { error, .. } | Self::Unclassified(error) => error,
        }
    }
}

impl From<anyhow::Error> for LoadFailure {
    fn from(error: anyhow::Error) -> Self {
        Self::Unclassified(error)
    }
}

impl std::fmt::Display for LoadFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}", self.error())
    }
}

impl std::error::Error for LoadFailure {}

/// The name the built-in `shell` fallback claims, and the bare route that
/// receives the `default_tools` grant. One const so the catalog's fallback and
/// the bare-route check cannot drift apart.
pub(crate) const SHELL_TOOL_NAME: &str = "shell";

/// `*` is reserved as a tool *name* so a leftover `tools = ["*"]` (the wildcard
/// #749 removed) can never resolve to a declared tool and always fails as an
/// unresolved reference.
const ALL_TOOLS_WILDCARD: &str = "*";

/// The verbs a launch actually offers, in chain order: the resolved merge
/// result, plus the built-in `shell` appended when no declared tool claims
/// that name. A config that omits `shell` — or typos it — must never leave the
/// user without a way into the guest to debug that config.
#[derive(Debug)]
pub(crate) struct LaunchCatalog {
    entries: Vec<CatalogEntry>,
    /// Bare names two or more sources declare, with no project definition to
    /// settle them (#749). Not an error: each candidate keeps its qualified
    /// verb, and only the bare spelling is refused — naming both candidates and
    /// their qualified spellings.
    name_conflicts: Vec<NameConflict>,
    /// How many leading entries are declarations *right now*: the prefix
    /// describes the catalog's current contents, not a historical record. When
    /// dispatch removes one through [`Self::take_entry`], the prefix shrinks
    /// with it, so it always states what is still declared. The synthesized
    /// `shell` fallback, when present, is the single entry after this prefix.
    /// `cli` and `doctor` render all of `entries` ([`Self::as_slice`]); `setup`
    /// verifies only the declarations ([`Self::declarations`]), because the
    /// fallback "is not a declaration".
    declared_len: usize,
    /// The **authored** `default_tools` closure (#749 E5): what a direct command
    /// receives, and nothing when no file wrote the key. The shell affordance's
    /// copy is already folded into its entry.
    direct: DefaultFacets,
}

/// The effective `default_tools` closure as one grant (#749).
///
/// One value for both consumers of the same fold — the shell affordance's entry
/// and a direct command's grant — so the two cannot disagree about a facet.
#[derive(Debug)]
pub(crate) struct DefaultFacets {
    provisioned: ProviderSet,
    requested_names: BTreeSet<ServiceName>,
    persist: Vec<PersistPath>,
    mounts: ResolvedMountList,
    guest_env: BTreeMap<String, String>,
    network_requests: NetworkRequests,
    /// The resolved tool names, in contribution order: what `doctor` reports.
    names: Vec<String>,
    /// The same fold for `ignore_egress`, over every contributor.
    ignore_egress: DeclaredIgnores,
    /// True when at least one contributor is a declared tool, so its requests are
    /// authority rather than report metadata.
    authored_egress: bool,
    /// The measured verdict of the read that declared a contributor, when that
    /// read failed without refusing the load (#749 E8). The shell affordance
    /// carries it, so a grant from blocked bytes refuses the launch instead of
    /// silently shrinking.
    refusal: Option<crate::config_authority::ReferenceTrust>,
}

impl DefaultFacets {
    fn empty() -> Self {
        Self {
            provisioned: ProviderSet::default(),
            requested_names: BTreeSet::new(),
            persist: Vec::new(),
            mounts: ResolvedMountList::empty(),
            guest_env: BTreeMap::new(),
            network_requests: NetworkRequests::default(),
            ignore_egress: DeclaredIgnores::default(),
            names: Vec::new(),
            authored_egress: false,
            refusal: None,
        }
    }

    pub(crate) fn provisioned(&self) -> ProviderSet {
        self.provisioned
    }

    /// Every named YAML service this grant's closure requests (#749 E5/E6).
    pub(crate) fn requested_names(&self) -> &BTreeSet<ServiceName> {
        &self.requested_names
    }

    pub(crate) fn persist(&self) -> &[PersistPath] {
        &self.persist
    }

    pub(crate) fn mounts(&self) -> &ResolvedMountList {
        &self.mounts
    }

    pub(crate) fn guest_env(&self) -> &BTreeMap<String, String> {
        &self.guest_env
    }

    pub(crate) fn network_requests(&self) -> &NetworkRequests {
        &self.network_requests
    }

    /// The folded ignores every contributor brought, each labelled with its first
    /// declarer. A carried `default_tools` closure adds to them, so the shell
    /// affordance reaches a provisioned tool's ignores (ADR-0088).
    pub(crate) fn ignore_egress(&self) -> &DeclaredIgnores {
        &self.ignore_egress
    }

    pub(crate) fn names(&self) -> &[String] {
        &self.names
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// The measured verdict of a read that declared one of this grant's
    /// contributors and failed without refusing the load (#749 E8/E10). Every
    /// consumer that builds a launch from this grant requires it first, so a
    /// blocked contributor refuses both the shell and the direct route.
    pub(crate) fn refusal(&self) -> Option<&crate::config_authority::ReferenceTrust> {
        self.refusal.as_ref()
    }
}

/// One launch-catalog entry: a tool plus the provisioning set resolved for it.
/// The set is computed once, here, because every consumer (launch, the proxy,
/// the guest env, `doctor`) must agree on it exactly.
#[derive(Debug)]
pub(crate) struct CatalogEntry {
    tool: Tool,
    /// The bare `<name>` spelling, `Some` when this definition wins the name:
    /// every project definition, every user definition, and a sourced one no
    /// other file shadows.
    bare_label: Option<String>,
    /// The `<alias>:<name>` spelling a sourced definition is always reachable
    /// by (`home` for the default user config). `None` for a built-in.
    qualified_label: Option<String>,
    /// The measured verdict of the default user config that declared this
    /// definition, when that read may have failed without refusing the load.
    launch_trust: Option<crate::config_authority::ReferenceTrust>,
    provisioned: ProviderSet,
    /// Every credential name this entry's closure requests, folded and
    /// deduplicated over the same closure as [`Self::provisioned`]. A request,
    /// never an authorization: [`crate::credential_resolver`] decides which of
    /// these the user has actually authorized.
    requested_names: BTreeSet<ServiceName>,
    /// Every `persist` path this launch provisions: the union over its
    /// provisioning closure, in catalog then declaration order. Deterministic
    /// because it folds over the catalog, not the closure's traversal order.
    persist: Vec<PersistPath>,
    /// The union of this tool's own mount declarations and those of every
    /// definition in its transitive same-file `tools` closure (#396), in arena
    /// then list order, deduplicated by the shared claim.
    ///
    /// The fourth facet of the same closure [`Self::provisioned`],
    /// [`Self::requested_names`] and [`Self::persist`] describe, and resolved over
    /// the same one visited mask. Empty for a direct launch.
    mounts: ResolvedMountList,
    /// True iff a configuration file authored this entry's closure: the one
    /// condition under which its folded `network_requests` are granted as egress
    /// on launch (#735 R5, now #749: the declaration is the authority). For the
    /// synthesized `shell` fallback it is false until `default_tools` names a
    /// declared tool, and false means the fallback declares no request of its own
    /// and keeps ADR-0036 default-deny.
    authorized_egress: bool,
    /// This launch's guest environment: the launched tool's own, then each
    /// effective `default_tools` contributor's, own first. Equal to the tool's
    /// own for every entry but the shell affordance (#749).
    guest_env: BTreeMap<String, String>,
    /// The same fold for `network_requests`: the launched tool's own, then each
    /// *declared* default contributor's. The grant never authorizes a request on
    /// its own: only a declaration does (#749).
    network_requests: NetworkRequests,
    /// The same fold for `ignore_egress`: every contributor's names, each labelled
    /// with the first tool in fold order to declare it (ADR-0088).
    ignore_egress: DeclaredIgnores,
}

impl CatalogEntry {
    pub(crate) fn tool(&self) -> &Tool {
        &self.tool
    }

    /// This launch's guest environment, folded over the effective `default_tools`
    /// closure (#749).
    pub(crate) fn guest_env(&self) -> &BTreeMap<String, String> {
        &self.guest_env
    }

    /// The `network_requests` this launch grants, folded over the same closure.
    pub(crate) fn network_requests(&self) -> &NetworkRequests {
        &self.network_requests
    }

    /// The destinations this launch's closure ignores, folded over the same
    /// closure. Read by `doctor` and by the launch's announcement seams, never by
    /// a policy plan (ADR-0088 decision 6).
    pub(crate) fn ignore_egress(&self) -> &DeclaredIgnores {
        &self.ignore_egress
    }

    /// Whether this entry is the **shell affordance** (#749 F6): the bare `shell`
    /// verb a non-source file supplies, or the shipped fallback. Route, never
    /// name: a uniquely named sourced `shell` is reachable only as
    /// `<alias>:shell` and does not take the affordance over.
    ///
    /// `pub(crate)` for the launcher's pane-hint decision: a bare `shell` declares
    /// a shell, not an agent, so a hint on it is report-only (A5).
    pub(crate) fn is_shell_affordance(&self) -> bool {
        self.bare_label.as_deref() == Some(SHELL_TOOL_NAME)
            && !matches!(self.tool.origin(), ToolOrigin::Source { .. })
    }

    /// Give the shell affordance the effective `default_tools` closure: every
    /// facet, with the entry's own value winning where the two meet.
    fn carry_defaults(
        &mut self,
        defaults: &DefaultFacets,
        work: &mut ExpansionWork<MountPolicy>,
    ) -> Result<()> {
        self.provisioned = self.provisioned.union(defaults.provisioned);
        self.requested_names
            .extend(defaults.requested_names.iter().cloned());
        for path in &defaults.persist {
            if !self.persist.contains(path) {
                self.persist.push(path.clone());
            }
        }
        self.mounts = config_mounts::merge_tool_mounts([&self.mounts, &defaults.mounts], work)
            .map_err(|error| {
                tool_error(
                    &self.tool.origin,
                    self.tool.declaration_index,
                    &self.tool.name,
                    error,
                )
            })?;
        for (key, value) in &defaults.guest_env {
            self.guest_env
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
        self.network_requests = self.network_requests.union(&defaults.network_requests);
        // The entry's own label wins, as it does for every other carried facet.
        self.ignore_egress = self.ignore_egress.union(&defaults.ignore_egress);
        // A declared contributor's requests are authority, so a shell launch
        // grants them; the grant alone never does (E5).
        self.authorized_egress |= defaults.authored_egress;
        // The grant is only as trustworthy as the read that declared each of its
        // contributors: a blocked one refuses this launch with its own verdict,
        // rather than making the grant quietly smaller (E8/E10). The entry's own
        // failing verdict wins, because it names the file being launched from.
        let own_refused = self
            .launch_trust
            .as_ref()
            .is_some_and(|trust| trust.require_for_trusted_tool().is_err());
        if !own_refused && let Some(trust) = defaults.refusal.clone() {
            self.launch_trust = Some(trust);
        }
        Ok(())
    }

    /// Everything a launch of this tool provisions: its own `credentials`
    /// unioned with the transitive closure over its `tools`. **Not** the
    /// requirement set — the pre-boot hard bail still reads `credentials`.
    pub(crate) fn provisioned(&self) -> ProviderSet {
        self.provisioned
    }

    /// Every credential name this launch requests, from its own `credentials`
    /// and its `tools` closure.
    pub(crate) fn requested_names(&self) -> &BTreeSet<ServiceName> {
        &self.requested_names
    }

    /// Every `persist` path this launch provisions, as the guest-HOME link
    /// list needs them. Parallel to [`Self::provisioned`]: both are facets of
    /// the one launch closure.
    pub(crate) fn persist(&self) -> &[PersistPath] {
        &self.persist
    }

    /// The config mount declarations a launch of this tool selects
    /// automatically, own plus inherited. `--no-config-mounts` withholds them at
    /// selection; it never changes what is resolved here.
    pub(crate) fn mounts(&self) -> &ResolvedMountList {
        &self.mounts
    }

    /// Whether a configuration file authored this entry's closure, which is what
    /// makes its folded `network_requests` authoritative egress (#735/#749).
    pub(crate) fn is_authorized_egress(&self) -> bool {
        self.authorized_egress
    }

    /// The verdict that must pass before this entry may launch, when its file's
    /// read is one that may fail while the file still loads (#749, E8).
    pub(crate) fn launch_trust(&self) -> Option<&crate::config_authority::ReferenceTrust> {
        self.launch_trust.as_ref()
    }

    /// The spelling this entry is launched by: the bare name when it wins one,
    /// else the qualified `<alias>:<name>` of the source that declares it.
    pub(crate) fn label(&self) -> &str {
        self.bare_label
            .as_deref()
            .or(self.qualified_label.as_deref())
            .expect("every catalog entry carries a launch spelling")
    }

    /// The `<alias>:<name>` spelling, for a sourced definition only.
    pub(crate) fn qualified_label(&self) -> Option<&str> {
        self.qualified_label.as_deref()
    }

    /// Whether `verb` names this entry: its bare spelling or its qualified one.
    pub(crate) fn is_launched_as(&self, verb: &str) -> bool {
        self.bare_label.as_deref() == Some(verb) || self.qualified_label.as_deref() == Some(verb)
    }
}

/// One bare name two or more files declare, and the qualified spellings that
/// still reach each of them (#749).
///
/// Built once, where every definition is labelled, and rendered unchanged by the
/// CLI refusal and `doctor`'s note — so the two cannot name different
/// candidates.
#[derive(Debug)]
pub(crate) struct NameConflict {
    name: String,
    /// The project config whose sources collide, when there is one: the file the
    /// reader must edit.
    file: Option<PathBuf>,
    /// `(qualified spelling, declaring origin)` in arena order.
    candidates: Vec<(String, ToolOrigin)>,
}

impl NameConflict {
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// The refusal for a bare verb this name cannot settle: every candidate is
    /// named with the spelling that reaches it, and no file is re-read.
    pub(crate) fn refusal(&self) -> anyhow::Error {
        let origins: Vec<String> = self
            .candidates
            .iter()
            .map(|(_, origin)| describe_origin(origin))
            .collect();
        let spellings: Vec<String> = self
            .candidates
            .iter()
            .map(|(spelling, _)| quoted_str(spelling))
            .collect();
        let what = match self.file.as_deref() {
            Some(file) => format!("config: {}: ", crate::one_line::quoted_path(file)),
            None => "config: ".to_owned(),
        };
        anyhow!(
            "{what}{} is declared by {}; launch one as {}, or rename one definition",
            quoted_str(&self.name),
            join_clauses(&origins, "and"),
            join_clauses(&spellings, "or"),
        )
    }
}

/// `a`, `a and b`, `a, b and c` — the list grammar the refusal and `doctor` share.
fn join_clauses(items: &[String], conjunction: &str) -> String {
    match items.split_last() {
        None => String::new(),
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} {conjunction} {last}", rest.join(", ")),
    }
}

impl LaunchCatalog {
    pub(crate) fn as_slice(&self) -> &[CatalogEntry] {
        &self.entries
    }

    /// Only the entries the configuration declares, as the catalog currently
    /// stands. `as_slice` is the full verb list — the built-in `shell` fallback
    /// included — for `cli` and `doctor`; `setup`'s verification scope is exactly
    /// the declarations, because a fallback is a launch affordance, not
    /// something the user asked to verify. The prefix length is maintained in
    /// one place ([`Self::take_entry`]), so this is not index arithmetic at the
    /// call site.
    pub(crate) fn declarations(&self) -> &[CatalogEntry] {
        &self.entries[..self.declared_len]
    }

    /// True when the entry after the declaration prefix is the built-in
    /// `shell` fallback — that is, `shell` is currently a launch affordance
    /// rather than a declaration. Derived from the current prefix (not from the
    /// historical fact that a fallback was appended), so `doctor` labels the row
    /// and `setup` scopes verification for what the catalog holds now.
    pub(crate) fn has_shell_fallback(&self) -> bool {
        self.declared_len < self.entries.len()
    }

    /// The **authored** `default_tools` closure (#749 E5): what a direct command
    /// receives, empty when no file wrote the key.
    pub(crate) fn direct_defaults(&self) -> &DefaultFacets {
        &self.direct
    }

    /// Remove just the named entry from the catalog and hand it on for
    /// dispatch, leaving the rest of the catalog usable. Removing one entry
    /// (rather than consuming the whole catalog, as the pre-#83 `into_entry`
    /// did) is what lets `cli::parse_from` pass the catalog on to a built-in
    /// verb — `setup` reads it to decide what to verify. The entry is handed on
    /// intact (rather than split into `(Tool, ProviderSet, Vec<PersistPath>)`)
    /// so the facts cannot be mismatched at any of the call sites (`cli.rs`
    /// dispatch, `main.rs`, `run::launch`).
    pub(crate) fn take_entry(&mut self, name: &str) -> Option<CatalogEntry> {
        let index = self
            .entries
            .iter()
            .position(|entry| entry.is_launched_as(name))?;
        // Keep the prefix describing the catalog's *current* contents: a
        // removed declaration is no longer declared, so the prefix shrinks with
        // it. Removing the `shell` fallback (the entry at `declared_len`) leaves
        // the prefix — and every declaration in it — alone.
        if index < self.declared_len {
            self.declared_len -= 1;
        }
        Some(self.entries.remove(index))
    }

    /// The bare name an approval review and `doctor` must report as refused, if
    /// the catalog has one.
    pub(crate) fn name_conflict(&self, name: &str) -> Option<&NameConflict> {
        self.name_conflicts
            .iter()
            .find(|conflict| conflict.name == name)
    }

    /// Every bare name more than one source declares, in declaration order.
    pub(crate) fn name_conflicts(&self) -> &[NameConflict] {
        &self.name_conflicts
    }
}

/// The one shipped definition the runtime reads, isolated from the print-only
/// templates **before** any typed decode (#750).
///
/// The constant is a printer's inventory plus this one runtime definition.
/// Decoding the whole file would let a semantic error in an agent template — a
/// value the printer must refuse but that no fallback launch reads — break a
/// launch, `--help` or `doctor` that has no config at all. Syntax is still the
/// constant's own: the file is a compile-time input whose shape the tests pin
/// (`an_invalid_agent_template_cannot_break_the_shell_fallback`).
fn builtin_shell_text() -> Result<&'static str> {
    shell_block(DEFAULT_TOOLS_TOML)
}

/// The `[[tools]]` block that declares [`SHELL_TOOL_NAME`], as its own TOML
/// document. Exactly one block must name it: a duplicate or a missing block is
/// a programming error in the compile-time constant, not a user's mistake.
fn shell_block(text: &str) -> Result<&str> {
    const HEADER: &str = "[[tools]]\n";
    let starts: Vec<usize> = text
        .match_indices(HEADER)
        .map(|(offset, _)| offset)
        .collect();
    let mut found: Vec<&str> = Vec::new();
    for (index, start) in starts.iter().enumerate() {
        let end = starts.get(index + 1).copied().unwrap_or(text.len());
        let block = &text[*start..end];
        if block.lines().any(declares_shell) {
            found.push(block);
        }
    }
    match found.as_slice() {
        [block] => Ok(block),
        _ => Err(anyhow!(
            "config: default-tools.toml carries {} `{SHELL_TOOL_NAME}` [[tools]] blocks, not one; \
             this is a bug",
            found.len()
        )),
    }
}

/// Whether one line of a block is this tool's `name`.
fn declares_shell(line: &str) -> bool {
    line.trim_end()
        .strip_prefix("name = ")
        .and_then(|value| value.strip_prefix('"'))
        .and_then(|value| value.strip_suffix('"'))
        == Some(SHELL_TOOL_NAME)
}

/// The shipped `shell` definition, decoded from its own block so no print-only
/// template is decoded or validated to build the fallback (#750). A block that
/// does not yield exactly that one tool is a programming error, so it is a hard
/// error rather than a silent skip.
fn builtin_shell() -> Result<Tool> {
    let block = builtin_shell_text()?;
    let mut tools = tools_from_builtin_text(block)?;
    match tools.as_slice() {
        [shell] if shell.name() == SHELL_TOOL_NAME => Ok(tools.remove(0)),
        _ => Err(anyhow!(
            "config: the built-in `{SHELL_TOOL_NAME}` block does not declare exactly that one \
             tool; this is a bug"
        )),
    }
}

/// One entry of the retained definition arena. Private: it indexes
/// [`ResolvedTools::definitions`] and is neither a CLI identity nor a service
/// name, so holding one says nothing about what a launch offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct DefinitionId(usize);

/// Every retained tool definition, each one a launch verb (#749).
///
/// Declaring a `[[tools]]` block *is* the authorization now, so there is no
/// loser arena to retain: every definition supplies its own file's `tools`
/// references and is reachable by a verb. No mutator exists, and every
/// constructor lives here.
#[derive(Debug)]
pub(crate) struct ResolvedTools {
    /// Complete user declarations, then complete project declarations, then each
    /// source's declarations in `sources` order; on the fallback path, the one
    /// shipped `shell`.
    definitions: Vec<Tool>,
    /// One launch spelling per definition, indexed by arena position.
    names: Vec<LaunchSlot>,
    /// Bare names two or more files declare, in arena order.
    conflicts: Vec<NameConflict>,
    /// The effective `default_tools`, resolved to arena positions where every
    /// definition is known (#749).
    defaults: DefaultRoots,
}

/// The effective `default_tools` as arena positions (#749).
#[derive(Debug, Default)]
struct DefaultRoots {
    /// Every authored contribution, deduplicated in contribution order.
    all: Vec<DefinitionId>,
    /// The authored contributions alone: what a direct command receives (E5).
    authored: Vec<DefinitionId>,
    /// True when at least one readable config wrote `default_tools` — including
    /// an explicit empty list, which is an empty contribution, not a veto.
    authored_present: bool,
}

/// One definition's launch facts: the spellings that reach it, and the verdict
/// of the read that declared it when that read may fail without refusing the
/// load (#749).
#[derive(Debug, Clone, Default)]
struct LaunchSlot {
    /// `Some` when this definition wins its bare name: a project definition, a
    /// user definition, or the only definition of that name.
    bare: Option<String>,
    /// `<alias>:<name>` for a sourced definition; `None` for a project or
    /// built-in one, which no source alias names.
    qualified: Option<String>,
    /// The default user config's measured verdict, carried to the launch so a
    /// tools-only file that failed ADR-0040 keeps loading while its tools are
    /// refused (`ReferenceTrust::require_for_trusted_tool`). Every other tier is
    /// verified or approved before it is read at all.
    trust: Option<crate::config_authority::ReferenceTrust>,
}

impl ResolvedTools {
    /// Every definition, in arena order: each is a launch verb (#749), so this is
    /// the whole catalog a test can compare a paste against.
    #[cfg(test)]
    pub(crate) fn launch_tools(&self) -> impl ExactSizeIterator<Item = &Tool> + '_ {
        self.definitions.iter()
    }

    /// Every definition's launch label, in arena order: the bare name when it
    /// wins one, else the qualified spelling (#749).
    #[cfg(test)]
    pub(crate) fn labels(&self) -> impl ExactSizeIterator<Item = &str> + '_ {
        self.names.iter().map(|slot| {
            slot.bare
                .as_deref()
                .or(slot.qualified.as_deref())
                .unwrap_or_default()
        })
    }

    /// The singleton `shell` fallback scope: one definition a launch verb, under
    /// its bare name only, granting nothing.
    fn from_defaults(tools: Vec<Tool>) -> Self {
        let names = tools
            .iter()
            .map(|tool| LaunchSlot {
                bare: Some(tool.name().to_owned()),
                qualified: None,
                trust: None,
            })
            .collect();
        // No shipped compatibility list exists any more (#750): the fallback
        // scope holds only `shell`, and its grants come from an authored
        // `default_tools` list carried onto the affordance (`carry_defaults`),
        // so nothing is granted *here*.
        Self {
            definitions: tools,
            names,
            conflicts: Vec::new(),
            defaults: DefaultRoots::default(),
        }
    }
}

/// What one config tier turned out to be. `path` is the attempted location
/// (`None` only for an unavailable `$HOME`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TierReport {
    path: Option<PathBuf>,
    status: TierStatus,
}

impl TierReport {
    pub(crate) fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub(crate) fn status(&self) -> &TierStatus {
        &self.status
    }
}

/// Presence and declaration count are distinct: a found empty file is
/// `Found { declared_tools: 0 }`, not `Absent`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TierStatus {
    Absent,
    Found {
        declared_tools: usize,
    },
    /// `$HOME` was missing, so this tier could not be located at all.
    UnavailableHome,
    /// The project config lists sources and none is `:trust`, so the user file
    /// was not read (ADR-0074).
    NotSourced,
}

/// What the project config sourced (ADR-0074), in declaration order.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SourcesReport {
    sourcing: crate::config_sources::Sourcing,
    entries: Vec<SourceReport>,
}

impl SourcesReport {
    pub(crate) fn sourcing(&self) -> crate::config_sources::Sourcing {
        self.sourcing
    }

    pub(crate) fn entries(&self) -> &[SourceReport] {
        &self.entries
    }
}

/// Which top-level adoptable keys were declared by an `allow = false` source
/// and therefore ignored as inert (ADR-0076 R3). Value-free: only presence
/// booleans, so a refusal or a `doctor` row can never echo config bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct InertDeclarations {
    pub(crate) image: bool,
    pub(crate) mounts: bool,
    pub(crate) network: bool,
}

impl InertDeclarations {
    pub(crate) fn is_empty(self) -> bool {
        !(self.image || self.mounts || self.network)
    }

    /// Canonical display order for `doctor`.
    pub(crate) fn labels(self) -> Vec<&'static str> {
        [
            (self.image, "image"),
            (self.mounts, "mounts"),
            (self.network, "[network]"),
        ]
        .into_iter()
        .filter_map(|(present, label)| present.then_some(label))
        .collect()
    }

    pub(crate) fn with_image(mut self, image: bool) -> Self {
        self.image = image;
        self
    }
}

/// One source and what reading it produced. The tier is the same report shape the
/// user tier uses, so `doctor` renders a source row with one renderer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SourceReport {
    alias: crate::config_sources::SourceAlias,
    attributes: crate::config_sources::SourceAttributes,
    tier: TierReport,
    inert: InertDeclarations,
    /// `Some` only for a `trust = false` source whose exact bytes a pin lookup
    /// approved. Never set for `trust = true`, whose authority is its route.
    pin: Option<crate::config_pins::SourcePin>,
}

impl SourceReport {
    pub(crate) fn alias(&self) -> &crate::config_sources::SourceAlias {
        &self.alias
    }

    /// The approved content pin, for a `trust = false` source; `None` for a
    /// trusted one, which is not pinned at all.
    pub(crate) fn pin(&self) -> Option<&crate::config_pins::SourcePin> {
        self.pin.as_ref()
    }

    pub(crate) fn inert(&self) -> InertDeclarations {
        self.inert
    }

    pub(crate) fn attributes(&self) -> crate::config_sources::SourceAttributes {
        self.attributes
    }

    pub(crate) fn is_trusted(&self) -> bool {
        self.attributes.trust
    }

    pub(crate) fn is_allowed(&self) -> bool {
        self.attributes.allow
    }

    pub(crate) fn tier(&self) -> &TierReport {
        &self.tier
    }
}

/// Where a resolved tool came from. File-backed variants retain the declaring
/// file for diagnostics; provenance is deliberately excluded from definition
/// equality. The exact variant *and* path are also the tool reference scope's
/// identity, which is why `Hash` is derived: a reference binds by
/// `(origin, name)`, never by bare name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum ToolOrigin {
    BuiltIn,
    User(PathBuf),
    Project(PathBuf),
    /// A file the project config sources without `trust = true` (ADR-0076): its
    /// own reference scope, and the alias #735 qualifies tools with.
    Source {
        alias: crate::config_sources::SourceAlias,
        file: PathBuf,
    },
}

impl ToolOrigin {
    /// The source label shared by `doctor` and session-ignore replies.
    pub(crate) fn label(&self) -> String {
        match self {
            Self::BuiltIn => "built-in".to_owned(),
            Self::User(file) => format!("user:{}", crate::one_line::path(file)),
            Self::Project(file) => format!("project:{}", crate::one_line::path(file)),
            Self::Source { alias, file } => {
                format!("sourced:{alias}:{}", crate::one_line::path(file))
            }
        }
    }
}

/// One validated tool definition. All fields are private; readers use the
/// accessors below.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Tool {
    name: ToolName,
    command: String,
    argv: Vec<String>,
    /// The **built-in** providers this tool requires, in declaration order.
    /// Kept separate from [`Self::credential_names`] because every existing
    /// consumer (the provisioning closure, `run::launch`'s hard bail, every
    /// golden) is defined over built-ins only, and #161 must not change them.
    credentials: Vec<CredentialProvider>,
    /// Every name this tool's `credentials = [...]` declared, folded to the
    /// canonical [`ServiceName`] and deduplicated, in declaration order. A
    /// *source-neutral request*: whether a name is a built-in provider or a
    /// `credentials.yaml` authorization is a launch-resolution decision, not a
    /// config-parse one (#162 resolves it in `credential_resolver`).
    credential_names: Vec<ServiceName>,
    /// The catalog tools this tool wants available in its guest (a
    /// **provisioning** input), distinct from `credentials` (the
    /// **requirement** set).
    tools: Vec<ToolName>,
    persist: Vec<PersistPath>,
    interactive_shell: bool,
    /// This tool's own guest env, key-sorted. Keys are validated at
    /// construction ([`validate_env`]); values are arbitrary and may be
    /// secrets, so the field is private and `doctor` only ever sees
    /// [`Self::env_count`] — the same rule as `argv`.
    env: BTreeMap<String, String>,
    /// Declaration only: never authority and not folded over provisioning.
    network_requests: NetworkRequests,
    /// Exact hostnames whose refusals this definition's launch keeps quiet.
    /// Declaration only, like `network_requests`, and — unlike it — folded over
    /// every visited member, built-in included: an ignore is not authority.
    ignore_egress: IgnoreEgress,
    /// The agent kind the host's terminal multiplexer should label this
    /// launch's pane with ([`PaneAgentHint`]). Host-only: it labels the
    /// launcher's view of a launch and never enters the guest environment, and
    /// it is not folded over provisioning like `env`.
    herdr_agent: Option<PaneAgentHint>,
    /// This definition's **own** mount selection, already parsed, normalized,
    /// set-expanded and deduplicated by [`crate::config_mounts`] (#396).
    ///
    /// A resolved facet, not raw selectors: reaching a launch must never have to
    /// re-parse a string or re-expand a set, and a shared list handle keeps the
    /// payloads single-instance across the tool, its entry and every clone of the
    /// model. Omission and present-empty are both the empty list *here* — the
    /// trust difference between them was decided from the raw field's presence
    /// before this list existed, and must not be re-derived from its length.
    mounts: ResolvedMountList,
    origin: ToolOrigin,
    /// The tool's position in its declaring file's `[[tools]]` list. Provenance
    /// like `origin`, not a config field: excluded from definition equality and
    /// from [`ToolField`], and carried only so [`resolve_provisioning`] can emit
    /// the repo's fixed `declaration [i]` diagnostic for a dangling reference
    /// (a shadowed same-file tool makes a re-derived count wrong).
    declaration_index: usize,
}

impl Tool {
    pub(crate) fn name(&self) -> &str {
        self.name.as_str()
    }

    /// The guest command **name** only — never its argv.
    pub(crate) fn command(&self) -> &str {
        &self.command
    }

    /// Count only. Argument *values* are never surfaced to callers, so a
    /// user who mistakenly put a secret in `args` cannot leak it through
    /// `doctor`. Launch reads [`Self::argv`] instead; diagnostics must not.
    pub(crate) fn arg_count(&self) -> usize {
        self.argv.len()
    }

    /// The tool's default argv, prepended to the user's own args by
    /// `run::launch`. Distinct from [`Self::arg_count`], which exists so
    /// `doctor` can report a tool without echoing a value a user mistook for
    /// a credential (#80): launch needs the values, diagnostics must not.
    pub(crate) fn argv(&self) -> &[String] {
        &self.argv
    }

    /// The credential subsystems this tool depends on, as the bitset
    /// `run::launch` threads into `LaunchCredentialsSession`.
    pub(crate) fn credential_providers(&self) -> ProviderSet {
        ProviderSet::new(self.credentials.iter().copied())
    }

    /// True when the tool arguments must be joined into a single bash
    /// `-c` command line instead of appended as separate `argv` entries (see
    /// `run::inner_argv`). A first-class config field rather than a
    /// `command == "bash"` check, which would silently misbehave for a
    /// user-declared `zsh`, `/bin/bash`, or `sh`.
    pub(crate) fn is_interactive_shell(&self) -> bool {
        self.interactive_shell
    }

    pub(crate) fn credentials(&self) -> &[CredentialProvider] {
        &self.credentials
    }

    /// Every credential name the tool declared, folded and deduplicated.
    /// [`Self::credential_providers`] stays the built-in-only projection.
    pub(crate) fn credential_names(&self) -> &[ServiceName] {
        &self.credential_names
    }

    /// The catalog tools this tool wants available in its guest, resolved
    /// within **this tool's own configuration file** (its tool reference
    /// scope), never across tiers.
    pub(crate) fn declared_tools(&self) -> &[ToolName] {
        &self.tools
    }

    pub(crate) fn persist_count(&self) -> usize {
        self.persist.len()
    }

    /// The tool's own declared paths, in declaration order. `persist_count`
    /// stays for `doctor`, which reports this count *beside* the resolved one
    /// ([`CatalogEntry::persist`]) rather than deriving both from this slice
    /// (#429).
    pub(crate) fn persist(&self) -> &[PersistPath] {
        &self.persist
    }

    /// This tool's own guest environment, sorted by key (a `BTreeMap`
    /// contract, which is why nothing tests declaration-order insensitivity).
    /// Published by `run::launch` *before* the launcher's own env, so a
    /// declaration colliding with `PATH`/`IS_SANDBOX`/`LANG` is overridden
    /// rather than honoured; the guest applies the pairs last-wins.
    /// `HOME`/`USER`/`LOGNAME` cannot appear here at all — [`validate_env`]
    /// rejects them, because the launcher owns the whole identity triple and
    /// publishes it *after* this map in both modes (`user::guest_identity_env`
    /// in default mode, `user::root_identity_env` under `--root`), so a
    /// declaration could only be silently inert. Validation cannot be
    /// mode-aware, so the rejection is unconditional. See ADR-0016.
    pub(crate) fn guest_env(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    /// Count only, for the same reason as [`Self::arg_count`]: a value may be
    /// a credential a user pasted here by mistake.
    pub(crate) fn env_count(&self) -> usize {
        self.env.len()
    }

    pub(crate) fn network_requests(&self) -> &NetworkRequests {
        &self.network_requests
    }

    /// This definition's own ignored destinations (ADR-0088): exact hostnames
    /// whose refusals this definition's launch records but does not announce.
    /// Never authority, and never folded into an egress plan.
    pub(crate) fn ignore_egress(&self) -> &IgnoreEgress {
        &self.ignore_egress
    }

    /// This definition's own pane agent hint, if it declares one. Sibling
    /// consumers ([`crate::doctor`], the launcher's re-exec) read it here rather
    /// than from a folded closure: the hint labels **this** tool's launch only.
    pub(crate) fn herdr_agent(&self) -> Option<&PaneAgentHint> {
        self.herdr_agent.as_ref()
    }

    /// This definition's own mount declarations, a **selection source** for a
    /// launch of this tool (never for another tool's launch). Empty for a project
    /// or built-in definition, which cannot declare one, and for the built-in
    /// `shell` fallback, whose scope contains only itself.
    pub(crate) fn mounts(&self) -> &ResolvedMountList {
        &self.mounts
    }

    pub(crate) fn origin(&self) -> &ToolOrigin {
        &self.origin
    }

    /// Definition equality for cross-tier dedupe: every configurable non-name
    /// field, after empty defaults and persist normalization. Vector order is
    /// significant (argv is *not* a set). Provenance is excluded.
    fn same_definition(&self, other: &Tool) -> bool {
        self.command == other.command
            && self.argv == other.argv
            && self.credentials == other.credentials
            && self.credential_names == other.credential_names
            && self.tools == other.tools
            && self.persist == other.persist
            && self.interactive_shell == other.interactive_shell
            && self.env == other.env
            && self.network_requests == other.network_requests
            && self.ignore_egress == other.ignore_egress
            && self.herdr_agent == other.herdr_agent
            && self.mounts.same_declarations(&other.mounts)
    }

    /// The differing fields, in the fixed schema order the warning renders.
    fn differing_fields(&self, other: &Tool) -> Vec<ToolField> {
        let mut fields = Vec::new();
        if self.command != other.command {
            fields.push(ToolField::Command);
        }
        if self.argv != other.argv {
            fields.push(ToolField::Args);
        }
        if self.credentials != other.credentials || self.credential_names != other.credential_names
        {
            fields.push(ToolField::Credentials);
        }
        if self.tools != other.tools {
            fields.push(ToolField::Tools);
        }
        if self.persist != other.persist {
            fields.push(ToolField::Persist);
        }
        // Appended last so the fixed-order warnings keep their ordering.
        if self.interactive_shell != other.interactive_shell {
            fields.push(ToolField::InteractiveShell);
        }
        // Appended last for the same reason as `interactive_shell` above.
        if self.env != other.env {
            fields.push(ToolField::Env);
        }
        if self.network_requests != other.network_requests {
            fields.push(ToolField::NetworkRequests);
        }
        // Appended after `network_requests` for the same reason as the two
        // fields above: every existing differing-field sequence keeps its order.
        // An empty-present list and an omitted one are the *same* list, so their
        // difference never warns — presence is an authority fact, not access.
        if !self.mounts.same_declarations(&other.mounts) {
            fields.push(ToolField::Mounts);
        }
        // Appended after `mounts` for the same reason as every field above: the
        // existing differing-field sequences keep their order.
        if self.herdr_agent != other.herdr_agent {
            fields.push(ToolField::HerdrAgent);
        }
        // Appended after `herdr_agent`, like every field before it: a differing
        // list shadows the whole definition like `network_requests`, silently
        // losing the other tier's ignores is what this warning prevents.
        if self.ignore_egress != other.ignore_egress {
            fields.push(ToolField::IgnoreEgress);
        }
        fields
    }
}

/// A tool name: a nonempty command-name token with no whitespace/control
/// characters, no `/` (it names one command, not a path), not an all-`.`
/// spelling (`.`/`..`/`...`), no leading `-`, and not a reserved `agent-vm`
/// subcommand. Case-sensitive; never trimmed or lowercased.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ToolName(String);

impl ToolName {
    /// The validated constructor for a launch verb's name: `None` for a name
    /// [`tool_name_rejection`] refuses.
    ///
    /// It is not the type's only constructor. `validate_name` builds one after the
    /// same rejection, and a `tools = [...]` reference builds one after checking
    /// only for empty and NUL (#735 review D6).
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        tool_name_rejection(raw)
            .is_none()
            .then(|| Self(raw.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A launch verb: a bare tool name, or `<alias>:<name>` (#749).
///
/// Parsing is one place so the CLI, the pin preflight and a bare-name conflict
/// judge the same spellings. `:` cannot appear in a tool name
/// ([`tool_name_rejection`]), so a colon is unambiguously the alias separator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LaunchVerb {
    /// A declaration in the project config, the default home config, or the one
    /// source that declares the name.
    Bare(ToolName),
    /// The tool `name` declared by the source bound to `alias`.
    Qualified {
        alias: crate::config_sources::SourceAlias,
        name: ToolName,
    },
}

impl LaunchVerb {
    /// `None` for a spelling no declaration could match: a reserved or malformed
    /// bare name, an invalid alias, or a second `:`.
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let Some((alias, name)) = raw.split_once(':') else {
            return ToolName::parse(raw).map(Self::Bare);
        };
        Some(Self::Qualified {
            alias: crate::config_sources::SourceAlias::parse(alias)?,
            name: ToolName::parse(name)?,
        })
    }

    pub(crate) fn alias(&self) -> Option<&crate::config_sources::SourceAlias> {
        match self {
            Self::Bare(_) => None,
            Self::Qualified { alias, .. } => Some(alias),
        }
    }
}

/// One config file's `image`, with the file that declared it (for diagnostics and
/// `doctor`). Both fields are private; the accessors are the only readers, so a
/// caller cannot pair a reference with the wrong declaring file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConfiguredImage {
    reference: ImageRef,
    file: PathBuf,
    /// `Some` when the project config authorized it as `ALIAS:image` (ADR-0074):
    /// the reference is the source's, the authorization is the project config's.
    via: Option<crate::config_sources::SourceAlias>,
}

impl ConfiguredImage {
    pub(crate) fn reference(&self) -> &ImageRef {
        &self.reference
    }

    pub(crate) fn file(&self) -> &Path {
        &self.file
    }

    /// The alias the project config named, for an `ALIAS:image` selection.
    pub(crate) fn via(&self) -> Option<&crate::config_sources::SourceAlias> {
        self.via.as_ref()
    }

    /// The same declared image, authorized by the project config's `ALIAS:image`.
    fn authorized_by(mut self, alias: &crate::config_sources::SourceAlias) -> Self {
        self.via = Some(alias.clone());
        self
    }

    /// A configured image built for tests outside this module (which cannot
    /// name the private fields). Uses the permissive override parser so a test
    /// fixture need not be a fully valid OCI reference.
    #[cfg(test)]
    pub(crate) fn for_test(reference: &str, file: impl Into<PathBuf>) -> Self {
        Self {
            reference: ImageRef::from_override(reference.to_string())
                .expect("valid test image reference"),
            file: file.into(),
            via: None,
        }
    }

    /// [`Self::for_test`] authorized by the project config as `ALIAS:image`.
    #[cfg(test)]
    pub(crate) fn for_test_via(reference: &str, file: impl Into<PathBuf>, alias: &str) -> Self {
        Self::for_test(reference, file)
            .authorized_by(&crate::config_sources::SourceAlias::for_test(alias))
    }
}

/// The source that supplied the fallback boot image (ADR-0076 R4.1): the first
/// `allow = true` source in `[[sources]]` order that declares `image`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FallbackImage {
    alias: crate::config_sources::SourceAlias,
    image: ConfiguredImage,
    /// `true` only for `~/.config/agent-vm/config.toml`, whose selection keeps
    /// its pre-#748 `ImageSource::UserConfig` provenance and `user:` row.
    is_default_user_config: bool,
}

impl FallbackImage {
    pub(crate) fn alias(&self) -> &crate::config_sources::SourceAlias {
        &self.alias
    }

    pub(crate) fn image(&self) -> &ConfiguredImage {
        &self.image
    }

    pub(crate) fn is_default_user_config(&self) -> bool {
        self.is_default_user_config
    }
}

/// What one source's declared `image` did in the precedence chain (ADR-0076
/// R5.2): it won the fallback, or lost it to one of three outranking choices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SourceImageStatus {
    /// Winning fallback: `allow = true`, first in `[[sources]]` order, and the
    /// project config set no `image`.
    SelectedFallback,
    /// `allow = true`, overridden by the project config's own `image`.
    OverriddenByProject,
    /// `allow = true`, overridden by an earlier `allow = true` source's fallback.
    OverriddenBySource(crate::config_sources::SourceAlias),
    /// `allow = false` and not selected with `ALIAS:image`.
    Inert,
}

/// One source's declared `image` that the `project:` row does not already show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourceImageReport {
    alias: crate::config_sources::SourceAlias,
    image: ConfiguredImage,
    status: SourceImageStatus,
}

impl SourceImageReport {
    pub(crate) fn alias(&self) -> &crate::config_sources::SourceAlias {
        &self.alias
    }

    pub(crate) fn image(&self) -> &ConfiguredImage {
        &self.image
    }

    pub(crate) fn status(&self) -> &SourceImageStatus {
        &self.status
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        reference: &str,
        file: impl Into<PathBuf>,
        alias: &str,
        status: SourceImageStatus,
    ) -> Self {
        Self {
            alias: crate::config_sources::SourceAlias::for_test(alias),
            image: ConfiguredImage::for_test(reference, file),
            status,
        }
    }
}

/// Every configured image tier: the project config's selection, the winning
/// fallback source, the default user config's row, and every source image the
/// precedence chain did not use (ADR-0076 R4.1/R5.2).
///
/// `Default` (nothing set) is also what `image pull`
/// and `setup` use when the configuration could not be read at all: the
/// configured tiers are then unknown, and the recovery builtins fall back to
/// `--image`/env or the default boot image.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ConfiguredImages {
    /// The default user config's own `image` when that source is `allow = true`:
    /// the `user:` row and the pre-#748 accessor.
    user: Option<ConfiguredImage>,
    /// `Some(alias)` when an earlier `allow = true` source outranked `user` as
    /// the fallback, which is what the `user:` row reports.
    user_overridden_by: Option<crate::config_sources::SourceAlias>,
    /// The winning fallback, whatever source supplied it.
    fallback: Option<FallbackImage>,
    /// The project config's selection: its own `OCI_REF`, a source's image via
    /// `ALIAS:image`, or the Dockerfile it builds (ADR-0087 D2 — never both).
    project: Option<ProjectSlot>,
    /// Every other declared source image, in `[[sources]]` order.
    source_images: Vec<SourceImageReport>,
}

impl ConfiguredImages {
    pub(crate) fn user(&self) -> Option<&ConfiguredImage> {
        self.user.as_ref()
    }

    /// The earlier `allow = true` source that outranked the default user config.
    pub(crate) fn user_overridden_by(&self) -> Option<&crate::config_sources::SourceAlias> {
        self.user_overridden_by.as_ref()
    }

    /// The fallback the selector takes after the project config: the first
    /// `allow = true` source declaring `image`.
    pub(crate) fn fallback(&self) -> Option<&FallbackImage> {
        self.fallback.as_ref()
    }

    pub(crate) fn project(&self) -> Option<&ConfiguredImage> {
        match self.project.as_ref() {
            Some(ProjectSlot::Image(image)) => Some(image),
            Some(ProjectSlot::Dockerfile(_)) | None => None,
        }
    }

    /// The project Dockerfile, when the project config declares one.
    pub(crate) fn project_dockerfile(&self) -> Option<&crate::config_pins::ProjectDockerfile> {
        match self.project.as_ref() {
            Some(ProjectSlot::Dockerfile(dockerfile)) => Some(dockerfile),
            Some(ProjectSlot::Image(_)) | None => None,
        }
    }

    /// Whether the project config answers the boot-image question at all — with
    /// its own image, its `ALIAS:image`, or the Dockerfile it builds.
    pub(crate) fn project_is_set(&self) -> bool {
        self.project.is_some()
    }

    /// The Dockerfile iff `boot` selected it; `None` for every other selection.
    ///
    /// An internal error when `boot` names a Dockerfile these tiers do not
    /// carry: that would mean a selection was made from a different report.
    pub(crate) fn selected_dockerfile(
        &self,
        boot: &crate::boot_image::BootImage,
    ) -> anyhow::Result<Option<&crate::config_pins::ProjectDockerfile>> {
        let Some((selected, _)) = boot.project_dockerfile_paths() else {
            return Ok(None);
        };
        match self.project_dockerfile() {
            Some(dockerfile) if dockerfile.path() == selected => Ok(Some(dockerfile)),
            _ => Err(anyhow::anyhow!(
                "internal error: the selection names a project dockerfile these configured \
                 tiers do not carry"
            )),
        }
    }

    /// Source images the `project:` row does not show, for `doctor` (ADR-0076
    /// R5.2): they change nothing until an `ALIAS:image` or `allow = true`
    /// selects one.
    pub(crate) fn source_images(&self) -> &[SourceImageReport] {
        &self.source_images
    }

    /// A fixture for tests outside this module (which cannot name the private
    /// fields). Named fields rather than two adjacent `Option<ConfiguredImage>`
    /// parameters, so a user/project swap cannot compile
    /// (`CODING_STANDARDS.md` → *Types*).
    #[cfg(test)]
    pub(crate) fn for_test(fixture: ImageTierFixture) -> Self {
        let project = match (fixture.project, fixture.project_dockerfile) {
            (Some(_), Some(_)) => {
                panic!("a project cannot select an image and a dockerfile at once")
            }
            (Some(image), None) => Some(ProjectSlot::Image(image)),
            (None, Some(dockerfile)) => Some(ProjectSlot::Dockerfile(Box::new(dockerfile))),
            (None, None) => None,
        };
        Self {
            fallback: fixture.user.clone().map(|image| FallbackImage {
                alias: crate::config_sources::SourceAlias::home(),
                image,
                is_default_user_config: true,
            }),
            user: fixture.user,
            project,
            source_images: fixture.source_images,
            ..Self::default()
        }
    }
}

/// The project config's answer to the boot-image question (ADR-0087 D2).
///
/// `dockerfile` **occupies** the project `image` slot: a project config that
/// declared both is refused at the document, so these two answers are mutually
/// exclusive by construction rather than by a checked invariant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProjectSlot {
    Image(ConfiguredImage),
    Dockerfile(Box<crate::config_pins::ProjectDockerfile>),
}

/// Named image tiers for test fixtures built through
/// [`ConfiguredImages::for_test`].
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct ImageTierFixture {
    pub(crate) user: Option<ConfiguredImage>,
    pub(crate) project: Option<ConfiguredImage>,
    /// A declared project Dockerfile instead of a project image; naming both is a
    /// fixture bug the constructor refuses.
    pub(crate) project_dockerfile: Option<crate::config_pins::ProjectDockerfile>,
    pub(crate) source_images: Vec<SourceImageReport>,
}

/// A validated, normalized guest-HOME-relative persist path. The inner path
/// is a relative sequence of normal components (no `.`, no `..`, no
/// absolute/root form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PersistPath(PathBuf);

impl PersistPath {
    pub(crate) fn as_path(&self) -> &Path {
        &self.0
    }

    /// A persist path built through the same normalization the parser uses, for
    /// unit tests outside `config` (which cannot name the private inner field).
    #[cfg(test)]
    pub(crate) fn for_test(declaration: &str) -> Self {
        PersistPath(normalize_persist(declaration).expect("valid test persist path"))
    }
}

/// The agent kind a **tool** declares so a host terminal multiplexer (herdr)
/// recognizes the guest agent behind the **launcher**.
///
/// Host-only: it labels the host's view of a launch and never reaches the guest
/// environment. There is deliberately no allowlist of built-in labels — a new
/// agent must not need a launcher release — so the grammar is the whole rule,
/// and it is machine-checked ([`pane_hint_token_bytes`], ADR-0018).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PaneAgentHint(String);

impl PaneAgentHint {
    /// The only constructor: no trimming, case folding or normalization, so the
    /// declared spelling is the label.
    fn parse(raw: String) -> Result<Self, &'static str> {
        if pane_hint_token_bytes(raw.as_bytes()) {
            Ok(Self(raw))
        } else {
            Err("herdr_agent must match [a-z0-9-]+")
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A configurable tool field, used to name the fields a cross-tier shadow
/// differs in. `as_str` is the canonical spelling in warnings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolField {
    Command,
    Args,
    Credentials,
    Tools,
    Persist,
    // Appended last: `whole_definition_merge_never_fills_user_omissions` pins the
    // tail of this sequence, and `each_differing_field_is_reported_individually_in_fixed_order`
    // pins each field's position individually.
    InteractiveShell,
    Env,
    NetworkRequests,
    /// Appended last, like the three before it.
    Mounts,
    /// Appended last, like every field before it.
    HerdrAgent,
    /// Appended last, like every field before it.
    IgnoreEgress,
}

impl ToolField {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ToolField::Command => "command",
            ToolField::Args => "args",
            ToolField::Credentials => "credentials",
            ToolField::Tools => "tools",
            ToolField::Persist => "persist",
            ToolField::InteractiveShell => "interactive_shell",
            ToolField::Env => "env",
            ToolField::NetworkRequests => "network_requests",
            ToolField::Mounts => "mounts",
            ToolField::HerdrAgent => "herdr_agent",
            ToolField::IgnoreEgress => "ignore_egress",
        }
    }
}

/// One cross-tier shadow: a project declaration of a name the user also
/// declared, whose definition differs. Returned as data; `doctor` renders it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ConfigConflict {
    tool: ToolName,
    /// The file whose definition the launch offers.
    winner_file: PathBuf,
    /// The file whose definition lost the verb — a `:trust` authorization
    /// overridden by the project config (#735), or a project declaration replaced
    /// by the user file's.
    overridden_file: PathBuf,
    fields: Vec<ToolField>,
}

impl ConfigConflict {
    pub(crate) fn tool(&self) -> &str {
        self.tool.as_str()
    }

    pub(crate) fn winner_file(&self) -> &Path {
        &self.winner_file
    }

    pub(crate) fn overridden_file(&self) -> &Path {
        &self.overridden_file
    }

    /// Nonempty; in fixed schema order.
    pub(crate) fn fields(&self) -> &[ToolField] {
        &self.fields
    }
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

/// Discover the project config and the files it sources, parse and validate each,
/// merge, and build the launch catalog over the shared budget (including each
/// launch closure's persist ownership). Any read/parse/validation failure is a
/// contextual hard error — there is no fallback to defaults.
///
/// The project config is read first: it decides which other files are read at all
/// (ADR-0076). Omitting `sources` behaves exactly as the implicit
/// `{ name = "home", path = "~/.config/agent-vm/config.toml", trust = true,
/// allow = true }`, which is #733's shipped two-tier load.
#[cfg(test)]
pub(crate) fn load(paths: &ConfigPaths) -> Result<ConfigReport> {
    record_config_io_for_test("load");
    load_expecting_impl(paths, None)
}

/// Debug-only load observation for the #879 dispatch tests. Release builds
/// compile this to a no-op; a failed record write panics in debug builds so a
/// test cannot mistake an unwritable record path for "no load happened".
#[cfg(debug_assertions)]
pub(crate) fn record_config_io_for_test(entry: &str) {
    let Some(path) = std::env::var_os("AGENT_VM_TEST_CONFIG_LOAD_RECORD") else {
        return;
    };
    use std::io::Write as _;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .unwrap_or_else(|error| {
            panic!(
                "config load record {}: {error}",
                crate::one_line::path(std::path::Path::new(&path))
            )
        });
    writeln!(file, "{entry}").unwrap_or_else(|error| {
        panic!(
            "config load record {}: {error}",
            crate::one_line::path(std::path::Path::new(&path))
        )
    });
}

#[cfg(not(debug_assertions))]
pub(crate) fn record_config_io_for_test(_entry: &str) {}

/// [`load`] for the dispatch path, keeping the `dockerfile` classification the
/// verified project read produced. The classification is carried beside the
/// error for `setup` and `image pull`, whose recovery must not fall back while
/// the project declares a Dockerfile (R20/R21).
pub(crate) fn load_for_dispatch(
    paths: &ConfigPaths,
) -> std::result::Result<ConfigReport, LoadFailure> {
    record_config_io_for_test("load_for_dispatch");
    let mut policy = crate::config_pins::PinsContentPolicy::new(paths.project.as_ref());
    let mut declared = None;
    match load_capturing(paths, None, &mut policy, &mut declared) {
        Ok(report) => Ok(report),
        Err(error) => Err(match declared {
            Some(slot) => LoadFailure::Classified { error, slot },
            None => LoadFailure::Unclassified(error),
        }),
    }
}

/// [`load`] that refuses to decode a project config other than `expected`.
///
/// The comparison happens at the verified read
/// ([`read_project_document`]) on the revision computed from the exact bytes the
/// bounded descriptor read returned, **before** the TOML decode, the tier build
/// or any source read. A caller that must not validate or approve bytes it did
/// not publish (`config edit`) therefore cannot be handed a peer's decoded
/// content on any path — including the malformed-TOML and pending-pin ones that
/// never reach a success report.
pub(crate) fn load_expecting(
    paths: &ConfigPaths,
    expected: Option<&crate::config_pins::ProjectRevision>,
) -> Result<ConfigReport> {
    record_config_io_for_test("load_expecting");
    load_expecting_impl(paths, expected)
}

fn load_expecting_impl(
    paths: &ConfigPaths,
    expected: Option<&crate::config_pins::ProjectRevision>,
) -> Result<ConfigReport> {
    let mut policy = crate::config_pins::PinsContentPolicy::new(paths.project.as_ref());
    load_with_content_approval_impl(paths, expected, &mut policy)
}

/// [`load_expecting`] with the #736 pin policy supplied. Production passes
/// [`crate::config_pins::PinsContentPolicy`]; tests use the same policy (a real
/// `pins.json` is written and approved) or one with an observation hook.
#[cfg(test)]
pub(crate) fn load_with_content_approval(
    paths: &ConfigPaths,
    expected: Option<&crate::config_pins::ProjectRevision>,
    approval: &mut crate::config_pins::PinsContentPolicy,
) -> Result<ConfigReport> {
    record_config_io_for_test("load_with_content_approval");
    load_with_content_approval_impl(paths, expected, approval)
}

fn load_with_content_approval_impl(
    paths: &ConfigPaths,
    expected: Option<&crate::config_pins::ProjectRevision>,
    approval: &mut crate::config_pins::PinsContentPolicy,
) -> Result<ConfigReport> {
    let mut declared = None;
    load_capturing(paths, expected, approval, &mut declared)
}

/// [`load_with_content_approval`], reporting the exact-read `dockerfile`
/// classification through `declared` — even when this load then fails for a
/// later reason. `None` means no project document parsed.
fn load_capturing(
    paths: &ConfigPaths,
    expected: Option<&crate::config_pins::ProjectRevision>,
    approval: &mut crate::config_pins::PinsContentPolicy,
    declared: &mut Option<DeclaredSlot>,
) -> Result<ConfigReport> {
    // One leaf-visit counter for the whole load (#735, D6): project tool lists,
    // then each source in `[[sources]]` order, then the single catalog fold. It
    // stays local to this function; the report keeps only a test snapshot.
    let mut work = ExpansionWork::<MountPolicy>::fresh();
    let ProjectRead {
        report: project,
        contents: mut project_contents,
        declared,
        // The verified project file's identity gates the self-source check and
        // authorizes its own top-level `mounts` and `[network]` (ADR-0076 R3).
        verified: project_verified,
        revision: project_revision,
    } = {
        let read = match &paths.project {
            Some(project) => read_project_tier(
                project,
                paths.home.as_deref(),
                paths.project_root.as_deref(),
                expected,
                &mut work,
            ),
            None => ProjectTierRead::unavailable(),
        };
        // Captured before any later `?`, so a source, Dockerfile or catalog
        // failure still reports what this document declared (R20/R21).
        *declared = read.declared;
        read.project?
    };
    let runtime_hook_enabled = declared.runtime_hook;
    // Captured before the load resolves (and consumes) the choices: `show` must
    // report the file's own spellings, not a re-derived form.
    let project_choices = ProjectChoices {
        use_tools: project_contents
            .use_tools
            .as_ref()
            .map(|choices| {
                choices
                    .iter()
                    .map(|(alias, name)| format!("{}:{}", alias.as_str(), name.as_str()))
                    .collect()
            })
            .unwrap_or_default(),
        use_mounts: project_contents
            .use_mounts
            .as_ref()
            .map(|choices| {
                choices
                    .iter()
                    .map(|choice| format!("{}:{}", choice.alias.as_str(), choice.name))
                    .collect()
            })
            .unwrap_or_default(),
        use_egress: project_contents
            .use_egress
            .as_ref()
            .map(|choices| {
                choices
                    .iter()
                    .map(|choice| format!("{}:{}", choice.alias.as_str(), choice.name))
                    .collect()
            })
            .unwrap_or_default(),
    };
    let (sources, project_image, declared_dockerfile, declared_runtime_hook) = match &paths.project
    {
        Some(project) => {
            let sources = declared_sources(paths, declared.sources.as_ref(), &project.config)?;
            let image =
                classify_project_image(declared.image.as_deref(), &sources, &project.config)?;
            // Validation only: nothing is opened here, so `config edit`'s
            // pre-save check and the load decide the same spellings (R4, R5).
            let dockerfile = declared_dockerfile(
                paths,
                declared.dockerfile.as_deref(),
                &sources,
                &project.config,
            )?;
            let runtime_hook = declared_runtime_hook(
                paths,
                runtime_hook_enabled,
                &sources,
                dockerfile.as_ref(),
                &project.config,
            )?;
            (sources, image, dockerfile, runtime_hook)
        }
        // A missing project tier carries no declarations, so both tiers are
        // `UnavailableHome` and nothing is sourced.
        None => (
            crate::config_sources::DeclaredSources::implicit(None),
            None,
            None,
            None,
        ),
    };
    let project_config_path = paths
        .project
        .as_ref()
        .map(|project| project.config.as_path());
    let verified_project = project_verified.as_ref();
    let dockerfile_record = declared_dockerfile
        .as_ref()
        .map(DeclaredDockerfile::record_key);
    let runtime_hook_record = declared_runtime_hook
        .as_ref()
        .map(DeclaredRuntimeHook::record_key);

    // R7, before any `trust = false` file is opened: the 64-key store bound and
    // every declared pin key. A path that cannot be pinned is refused here,
    // before `pins.json` is read (V27). The set is retained for the gate's
    // `CommitBatch::retained_keys`, so no store write can evict a live key, and
    // it is the complete declared inventory one load or inspection computes
    // (R8): every purpose-qualified source key plus the Dockerfile's and, when
    // opted in, the runtime hook's even if the file is absent.
    let all_declared_keys = declared_pin_keys(
        sources.entries(),
        dockerfile_record,
        runtime_hook_record,
        project_config_path,
    )?;
    // The checkout boundary is measured once, from the captured root, and only
    // when a route can consult it. `None` means no captured root (test routes)
    // or no untrusted source to read. Its root identity is the capture's, so a
    // replacement of the path between the capture and here cannot put the
    // captured root outside its own boundary.
    let boundary = if all_declared_keys.is_empty() {
        None
    } else {
        paths.route().checkout_boundary()?
    };

    // One aggregate budget for every pinned file: the per-file ceiling and the
    // list bound alone would let a legal list multiply the parse cost.
    let mut budget = SourceBytes::fresh();
    // The declared Dockerfile is read first (ADR-0087 R6): a missing, refused or
    // oversize Dockerfile must fail the load before any source prompt could be
    // offered, and its bytes share the same budget as every source. Nothing here
    // reads `pins.json` for it (R7).
    let project_dockerfile = match (declared_dockerfile.as_ref(), &paths.project) {
        (Some(declared), Some(store)) => {
            let project = verified_project.ok_or_else(|| {
                anyhow!("internal: a declared Dockerfile without a verified project config")
            })?;
            let revision = project_revision.ok_or_else(|| {
                anyhow!("internal: a declared Dockerfile without a project revision")
            })?;
            Some(read_project_dockerfile(
                declared,
                project,
                store,
                paths.route(),
                boundary.as_ref(),
                &mut budget,
                revision,
            )?)
        }
        _ => None,
    };
    // The fixed runtime hook is read before any source prompt could be offered
    // (#804 R2/R4): a malformed, symlinked or oversize hook fails the load, and
    // a missing enabled hook is simply absent. Its pin is checked after the
    // source loop, so pending review order stays sources then hook.
    let project_runtime_hook = match (declared_runtime_hook.as_ref(), &paths.project) {
        (Some(declared), Some(store)) => {
            let project = verified_project.ok_or_else(|| {
                anyhow!("internal: an enabled runtime hook without a verified project config")
            })?;
            read_project_runtime_hook(
                declared,
                project,
                store,
                paths.route(),
                boundary.as_ref(),
                &mut budget,
            )?
        }
        _ => None,
    };

    // One read per declared source, in `[[sources]]` order. The default user
    // config is recognised **lexically** (never by canonical equality) and is
    // the only `trust = true` route with ADR-0040's dotfile compatibility.
    let mut reads: Vec<SourceRead> = Vec::with_capacity(sources.entries().len());
    let mut inspected: Vec<crate::config_pins::InspectedSource> = Vec::new();
    let mut pending: Vec<crate::config_pins::PendingSource> = Vec::new();
    for entry in sources.entries() {
        let is_default_user = entry.is_trusted() && Some(entry.path()) == paths.user.as_deref();
        let read = if is_default_user {
            let (tier, contents, inert) = read_default_user_source(
                entry,
                verified_project,
                entry.path(),
                paths.route(),
                paths.home.as_deref(),
                paths.project_root.as_deref(),
                &mut work,
                &mut budget,
            )?;
            SourceReadOutcome::Approved {
                tier,
                contents,
                inert,
                pin: None,
                scope: None,
            }
        } else if entry.is_trusted() {
            let (tier, contents, inert) = read_trusted_source(
                entry,
                verified_project,
                paths.route(),
                paths.home.as_deref(),
                paths.project_root.as_deref(),
                &mut work,
                &mut budget,
            )?;
            SourceReadOutcome::Approved {
                tier,
                contents,
                inert,
                pin: None,
                scope: None,
            }
        } else {
            read_source_tier(
                entry,
                verified_project.ok_or_else(|| {
                    anyhow!("internal: a trust = false source without a verified project config")
                })?,
                approval,
                paths.route(),
                boundary.as_ref(),
                paths.home.as_deref(),
                paths.project_root.as_deref(),
                &mut work,
                &mut budget,
            )?
        };
        let (tier, contents, inert, pin) = match read {
            SourceReadOutcome::Approved {
                tier,
                contents,
                inert,
                pin,
                scope,
            } => {
                if let (Some(pin), Some(scope)) = (pin.as_ref(), scope) {
                    inspected.push(crate::config_pins::InspectedSource::approved(
                        crate::config_pins::PinSubject::Source {
                            alias: entry.alias().clone(),
                            declared: entry.declared(),
                            allow: entry.is_allowed(),
                        },
                        scope,
                        entry.path().to_path_buf(),
                        pin.key().clone(),
                        pin.hash(),
                        pin.active(),
                    ));
                }
                (tier, contents, inert, pin)
            }
            SourceReadOutcome::Pending(source) => {
                inspected.push(crate::config_pins::InspectedSource::pending(&source));
                pending.push(source);
                continue;
            }
        };
        reads.push(SourceRead {
            alias: entry.alias().clone(),
            attributes: entry.attributes(),
            tier,
            contents,
            inert,
            is_default_user,
            pin,
        });
    }

    // Runtime hook pin, after the sources so a pending batch orders sources
    // then the hook. The load builds the inspection row for both outcomes from
    // the hook and the policy's decision (addendum #2).
    let mut approved_runtime_hook = None;
    if let Some(hook) = project_runtime_hook {
        match approval.check_runtime_hook(&hook)? {
            crate::config_pins::RuntimeHookLookup::Approved(approved) => {
                let pin = approved.pin();
                inspected.push(crate::config_pins::InspectedSource::approved(
                    crate::config_pins::PinSubject::RuntimeHook,
                    hook.scope(),
                    hook.path().to_path_buf(),
                    pin.key().clone(),
                    pin.hash(),
                    pin.active(),
                ));
                approved_runtime_hook = Some(approved);
            }
            crate::config_pins::RuntimeHookLookup::Pending(source) => {
                inspected.push(crate::config_pins::InspectedSource::pending(&source));
                pending.push(source);
            }
        }
    }

    if !pending.is_empty() {
        let project_config = project_config_path
            .expect("a pending pinned source is declared by a project config")
            .to_path_buf();
        let store_dir = project_config
            .parent()
            .map_or_else(std::path::PathBuf::new, std::path::Path::to_path_buf);
        return Err(anyhow::Error::new(
            crate::config_pins::UnapprovedSources::new(
                project_config,
                store_dir,
                approval.observed(),
                inspected,
                pending,
                all_declared_keys,
                project_revision,
                sources
                    .entries()
                    .iter()
                    .map(|entry| entry.alias().clone())
                    .collect(),
            ),
        ));
    }

    let user_index = reads.iter().position(|read| read.is_default_user);
    let user = match user_index {
        Some(index) => reads[index].tier.clone(),
        None => not_sourced_tier(paths.user.as_deref()),
    };
    // #738 B1.3: the declared-alias inventory and the default user file's own
    // alias, both derived from the reads this load made. `present` is false only
    // for a declared file that does not exist — in practice the default user
    // config, which a project may source without having one. A CLI
    // `set:ALIAS:NAME` needs these, and a project refusal must mask whatever the
    // CLI would have done, so they are captured here once.
    let alias_scope = crate::config_sources::AliasScope::new(
        sources
            .entries()
            .iter()
            .map(|entry| crate::config_sources::DeclaredAlias {
                alias: entry.alias().clone(),
                present: reads.iter().any(|read| {
                    &read.alias == entry.alias()
                        && matches!(read.tier.status(), TierStatus::Found { .. })
                }),
                path: entry.path().to_path_buf(),
            })
            .collect(),
        reads
            .iter()
            .find(|read| read.is_default_user)
            .map(|read| read.alias.clone()),
    );

    // ADR-0087 R13: the declared inventory the pending Dockerfile's advice needs,
    // computed once the sources are read (S4 — the lookup itself needs only its
    // own candidate). The Dockerfile is last in declaration order.
    let project_dockerfile = {
        let mut dockerfile = project_dockerfile;
        if let Some(dockerfile) = dockerfile.as_mut() {
            let mut inventory: Vec<(
                crate::config_pins::PinAlias,
                Option<crate::config_pins::ContentHash>,
            )> = inspected
                .iter()
                .filter(|entry| entry.subject.kind() == crate::config_pins::PinSubjectKind::Source)
                .map(|entry| (entry.subject.alias(), Some(entry.hash)))
                .collect();
            inventory.push((
                crate::config_pins::PinAlias::Dockerfile,
                Some(dockerfile.hash()),
            ));
            if let Some(hook) = approved_runtime_hook.as_ref() {
                inventory.push((crate::config_pins::PinAlias::RuntimeHook, Some(hook.hash())));
            }
            dockerfile.set_declared(
                crate::config_pins::DeclaredPinInventory::new(inventory),
                all_declared_keys.clone(),
            );
        }
        dockerfile
    };
    let images = resolve_images(
        project_image,
        project_dockerfile,
        &sources,
        &reads,
        project_config_path,
    )?;
    // An `allow = false` source's `image` is inert only when the project config
    // does not select it with `ALIAS:image` (ADR-0076 R5.1).
    let inert_images: BTreeSet<crate::config_sources::SourceAlias> = images
        .source_images()
        .iter()
        .filter(|row| matches!(row.status(), SourceImageStatus::Inert))
        .map(|row| row.alias().clone())
        .collect();

    // #738 B1.3/B3.2/P3: the load's one scope per set kind, built from the reads —
    // after the pending check (G3) and after `resolve_images`, so every lookup
    // this phase defers happens here and nothing else moves.
    //
    // Every read source is a holder (#738 P3): `trust` true or false, `allow` true
    // or false. Its alias, its file, the wording a refusal uses, the verdict that
    // read captured and its compiled table are what a `set:ALIAS:NAME` asks for.
    let mut mount_holders: Vec<
        crate::config_sets::scope::SourceHolder<config_mounts::MountSetTable>,
    > = Vec::new();
    let mut egress_holders: Vec<crate::config_sets::scope::SourceHolder<EgressNamespace>> =
        Vec::new();
    for read in &reads {
        let Some(file) = read.tier.path() else {
            continue;
        };
        let describe = if read.is_default_user {
            format!("user config {}", crate::one_line::quoted_path(file))
        } else {
            format!(
                "source {} {}",
                read.alias.as_str(),
                crate::one_line::quoted_path(file)
            )
        };
        let gate = match read.contents.reference_trust.clone() {
            Some(trust) => crate::config_sets::scope::HolderGate::Measured(trust),
            None => crate::config_sets::scope::HolderGate::ReadGate,
        };
        let file: Arc<Path> = Arc::from(file);
        mount_holders.push(crate::config_sets::scope::SourceHolder {
            alias: read.alias.clone(),
            file: Arc::clone(&file),
            describe: describe.clone(),
            gate: gate.clone(),
            // A present file with no mount field is still a holder: "who is
            // `home`?" is answered by the file, and its verdict is what a
            // qualified reference must see first (A1).
            table: read
                .contents
                .mounts
                .as_ref()
                .map(UserMounts::set_table)
                .unwrap_or_else(config_mounts::MountSetTable::empty),
        });
        egress_holders.push(crate::config_sets::scope::SourceHolder {
            alias: read.alias.clone(),
            file: Arc::clone(&file),
            describe,
            gate,
            table: read
                .contents
                .reference_tools
                .clone()
                .unwrap_or_else(|| EgressNamespace::empty_for(&file)),
        });
    }
    let scope_error = |error: crate::config_sets::scope::SetScopeError| {
        anyhow!(
            "config: {}: {error}",
            crate::one_line::quoted_path(project_config_path.unwrap_or(Path::new("")))
        )
    };
    let mounts_sources = crate::config_sets::scope::SourceScope::new(
        SetKey::Mounts,
        project_config_path,
        alias_scope.clone(),
        mount_holders,
        project_contents.use_mounts.take().unwrap_or_default(),
    )
    .map_err(scope_error)?;
    let egress_sources = crate::config_sets::scope::SourceScope::new(
        SetKey::Egress,
        project_config_path,
        alias_scope.clone(),
        egress_holders,
        project_contents.use_egress.take().unwrap_or_default(),
    )
    .map_err(scope_error)?;
    let project_file = project_config_path.unwrap_or(Path::new(""));
    let mut pending = project_contents.pending.take();
    // L2: the project's `[egress_sets]`, whose foreign leaves are answered now
    // that every source was read and its verdict captured. Then L3: its
    // `[mount_sets]`, with local edges bound from its own preindexed names first.
    let project_egress = EgressNamespace::project(
        project_file,
        pending
            .as_mut()
            .and_then(|pending| pending.egress_sets.take()),
        &egress_sources,
    )
    .map_err(|error| {
        anyhow!(
            "config: {}: {error}",
            crate::one_line::quoted_path(project_file)
        )
    })?;
    let project_mounts = match pending.as_mut().and_then(|pending| pending.mounts.as_mut()) {
        Some(declared) => Some(declared.compile_sets(&mounts_sources, &mut work).map_err(
            |error| {
                anyhow!(
                    "config: {}: {error}",
                    crate::one_line::quoted_path(project_file)
                )
            },
        )?),
        None => None,
    };
    let set_scopes = crate::config_sets::scope::SetScopes {
        mounts: mounts_sources.launch(Some(crate::config_sets::scope::ProjectHolder {
            file: Arc::from(project_file),
            table: project_mounts.unwrap_or_else(config_mounts::MountSetTable::empty),
        })),
        egress: egress_sources.launch(Some(crate::config_sets::scope::ProjectHolder {
            file: Arc::from(project_file),
            table: project_egress,
        })),
    };

    // L4-L6: the project's own consumers bind now, through a scope that holds
    // every source and the project's own compiled tables, so a project reference
    // never binds before the reads and a forward local name can never bind to a
    // source.
    if let Some(mut pending) = pending {
        let project_file = project_config_path.unwrap_or(Path::new(""));
        let (defaults, tool_lists) = match pending.mounts.take() {
            Some(declared) => declared
                .bind_consumers(&set_scopes.mounts, &mut work)
                .map_err(|error| {
                    anyhow!(
                        "config: {}: {error}",
                        crate::one_line::quoted_path(project_file)
                    )
                })?,
            None => (None, config_mounts::ToolMountLists::empty()),
        };
        project_contents.adopted_mounts = defaults;
        project_contents.tools = finish_tools(pending.tools, tool_lists)?;
        project_contents.network = match pending.network.take() {
            Some(parsed) => Some(
                parsed
                    .resolve(Some(crate::egress_reference::ReferenceScope::Project {
                        scope: &set_scopes.egress,
                        file: project_file,
                    }))
                    .map_err(|error| {
                        anyhow!(
                            "config: {}: {error}",
                            crate::one_line::quoted_path(project_file)
                        )
                    })?,
            ),
            None => None,
        };
    }

    // ADR-0076 R4.2/R4.3: union the adopted top-level `mounts` and `[network]`
    // tables in `[[sources]]` order, then the project config's.
    let project_network = project_contents.network.take();
    let project_mounts = project_contents.adopted_mounts.take().map(|mounts| {
        let file = project_config_path
            .expect("an adopted project mount list came from a project config")
            .to_path_buf();
        (file, mounts)
    });
    let mut mount_contributions: Vec<(PathBuf, config_mounts::ResolvedMountList)> = Vec::new();
    let mut user_sets_mounts: Option<UserMounts> = None;
    let mut adopted_networks: Vec<UserNetwork> = Vec::new();
    for read in &reads {
        let Some(file) = read.tier.path() else {
            continue;
        };
        if let Some(mounts) = read.contents.adopted_mounts.as_ref() {
            mount_contributions.push((file.to_path_buf(), mounts.clone()));
        }
        if read.is_default_user {
            user_sets_mounts = read.contents.mounts.clone();
        }
        if let Some(network) = read.contents.network.as_ref() {
            adopted_networks.push(network.clone());
        }
    }
    if let Some((file, mounts)) = project_mounts {
        mount_contributions.push((file, mounts));
    }
    let network = UserNetwork::merge(adopted_networks, project_network);
    let mounts = config_mounts::merge_adopted_mounts(mount_contributions, user_sets_mounts)?;

    // `allow` gates a source's **top-level adoption** — its `network`, `mounts`
    // and `default_tools` — not its declarations: every source's `[[tools]]`
    // blocks reach the catalog as launch verbs (#749, ADR-0076). `declares_no_tools`
    // is therefore read off the retained collections, the same fact `doctor`
    // renders (#750).
    let mut source_tools: Vec<Vec<Tool>> = Vec::new();
    let mut user_contents = TierContents::empty();
    let mut reports: Vec<SourceReport> = Vec::with_capacity(reads.len());
    let mut user_alias = crate::config_sources::SourceAlias::home();
    // #749: each `allow = true` source's own `default_tools`, in `[[sources]]`
    // order. A disallowed source contributed nothing above (`record_inert`
    // dropped the key), so it is absent here by construction, not by a second
    // decision.
    let mut source_grants: Vec<(crate::config_sources::SourceAlias, Vec<DefaultEntry>)> =
        Vec::new();
    for (index, mut read) in reads.into_iter().enumerate() {
        let contents = std::mem::replace(&mut read.contents, TierContents::empty());
        if read.tier.path().is_none() {
            return Err(anyhow!(
                "internal: a read source without a path cannot be reported"
            ));
        }
        if let Some(names) = contents.default_tools.as_ref() {
            source_grants.push((read.alias.clone(), names.clone()));
        }
        if Some(index) == user_index {
            user_alias = read.alias.clone();
            user_contents = contents;
        } else {
            source_tools.push(contents.tools);
        }
        reports.push(SourceReport {
            alias: read.alias.clone(),
            attributes: read.attributes,
            tier: read.tier,
            inert: read.inert.with_image(inert_images.contains(&read.alias)),
            pin: read.pin,
        });
    }

    // #738: every `use_mounts`/`use_egress` choice was validated by the scope's
    // constructor, against the namespace it names, whether or not a reference
    // consumes it (the `use_tools` shape).
    //
    // #750: "nothing declares a tool" is now a *report* fact only. It decides
    // `doctor`'s label and its hint; the catalog is the `shell` fallback either
    // way, and no shipped definition is swapped in behind a declaration.
    let declares_no_tools = user_contents.tools.is_empty()
        && project_contents.tools.is_empty()
        && source_tools.iter().all(Vec::is_empty);
    let (resolved, conflicts) = catalog_names(CatalogInputs {
        user: user_contents.tools,
        user_alias,
        project: project_contents.tools,
        sources: source_tools,
        project_file: project_config_path,
        user_trust: user_contents.reference_trust.take(),
        grants: DefaultContributions {
            project: project_contents.default_tools.take(),
            sources: source_grants,
            use_tools: project_contents.use_tools.take().unwrap_or_default(),
        },
    })?;

    // The one catalog build continues the load's single leaf-visit budget
    // (#735 D6). A fold failure is retained, not propagated: `load` still
    // returns `Ok` so `doctor`/`--help`/`--clipboard` keep working and launch
    // verbs report the deferred error (ADR-0015).
    let catalog = catalog_from_tools(resolved, &mut work);
    // Snapshot the final count on both outcomes before the runtime counter is
    // released with this frame. Production never reads it after this point.
    #[cfg(test)]
    let mount_work_used = work.used();

    // Ownership is checked per launch (in `resolve_provisioning`), not across
    // every declaration: two sources may each define a tool that persists one
    // path, because they never launch together (#749).
    // Taken before the report is built: the policy's observation is the one the
    // reads above used, and recording must fence on exactly that generation.
    let pins = approval.observed();
    let runtime_hook_path = paths
        .project
        .as_ref()
        .and_then(|project| match &project.route {
            crate::project_config::RouteAnchor::Captured { root, .. } => {
                Some(root.join(crate::config_pins::RUNTIME_HOOK_FILE))
            }
            crate::project_config::RouteAnchor::Uncaptured => None,
        });
    let ignored_probe = if runtime_hook_enabled {
        crate::config_pins::IgnoredRuntimeHookProbe::Absent
    } else {
        paths.project.as_ref().map_or(
            crate::config_pins::IgnoredRuntimeHookProbe::Absent,
            |project| crate::config_pins::probe_runtime_hook(&project.route),
        )
    };
    Ok(ConfigReport {
        user,
        project,
        catalog,
        images,
        user_network: network,
        user_mounts: mounts,
        set_scopes,
        declares_no_tools,
        conflicts,
        sources: SourcesReport {
            sourcing: sources.sourcing(),
            entries: reports,
        },
        project_choices,
        revision: project_revision,
        #[cfg(test)]
        mount_work_used,
        pins,
        runtime_hook: RuntimeHookReport {
            enabled: runtime_hook_enabled,
            approved: approved_runtime_hook,
            ignored_probe,
            path: runtime_hook_path,
        },
    })
}

/// Which pinned sources an inspection reads.
///
/// `Only` is what lets a project whose pending sources exceed the shared source
/// budget still be reviewed and approved in groups, and what binds
/// `agent-vm config approve --expect` to keys the project actually declares.
#[derive(Debug)]
#[cfg_attr(not(test), allow(dead_code))] // #739's `config diff|approve`
pub(crate) enum SourceSelection {
    All,
    /// By record, with the display value a diagnostic names each one by. Only a
    /// test builds this today: production selects by alias.
    Only(std::collections::BTreeSet<crate::config_pins::PinSubjectDisplay>),
    /// By typed alias: the spelling `config diff` and `config approve --expect`
    /// take, so a command line never has to carry an escaped path, and
    /// `:dockerfile` names the project's Dockerfile.
    Aliases(std::collections::BTreeSet<crate::config_pins::PinAlias>),
}

impl SourceSelection {
    fn includes(
        &self,
        entry: &crate::config_sources::SourceEntry,
        key: &crate::config_pins::PinRecordKey,
    ) -> bool {
        match self {
            Self::All => true,
            Self::Only(subjects) => subjects.iter().any(|subject| subject.key() == key),
            Self::Aliases(aliases) => {
                aliases.contains(&crate::config_pins::PinAlias::Source(entry.alias().clone()))
            }
        }
    }

    /// Whether one fixed-alias pinned file is selected. `Only` names records, so
    /// it decides this the same way it decides a source.
    fn includes_pinned_alias(
        &self,
        key: &crate::config_pins::PinRecordKey,
        alias: &crate::config_pins::PinAlias,
    ) -> bool {
        match self {
            Self::All => true,
            Self::Only(subjects) => subjects.iter().any(|subject| subject.key() == key),
            Self::Aliases(aliases) => aliases.contains(alias),
        }
    }

    /// Whether the command line explicitly named one fixed alias (by alias or
    /// record key), as opposed to `All` selecting whatever is present.
    fn names_pinned_alias(
        &self,
        key: &crate::config_pins::PinRecordKey,
        alias: &crate::config_pins::PinAlias,
    ) -> bool {
        match self {
            Self::All => false,
            Self::Only(subjects) => subjects.iter().any(|subject| subject.key() == key),
            Self::Aliases(aliases) => aliases.contains(alias),
        }
    }

    /// Whether the project Dockerfile is selected. `Only` names records, so it
    /// decides this the same way it decides a source.
    fn includes_dockerfile(&self, key: &crate::config_pins::PinRecordKey) -> bool {
        self.includes_pinned_alias(key, &crate::config_pins::PinAlias::Dockerfile)
    }

    /// Whether the project runtime hook is selected; `All` selects it when
    /// present, while an unqualified absent hook is not an error.
    fn includes_runtime_hook(&self, key: &crate::config_pins::PinRecordKey) -> bool {
        self.includes_pinned_alias(key, &crate::config_pins::PinAlias::RuntimeHook)
    }

    /// Whether the command line explicitly named `:runtime-hook`.
    fn names_runtime_hook(&self, key: &crate::config_pins::PinRecordKey) -> bool {
        self.names_pinned_alias(key, &crate::config_pins::PinAlias::RuntimeHook)
    }
}

fn runtime_hook_not_enabled(project_config: &Path) -> anyhow::Error {
    anyhow!(
        "config: {}: :runtime-hook names the project runtime hook, and this project's config does \
         not set runtime_hook = true; nothing was inspected",
        crate::one_line::quoted_path(project_config),
    )
}

/// Read only what a review needs: the project tier, the declared sources and
/// Dockerfile, and every selected route through the same read/pin path as `load`.
///
/// Deliberately stops before trusted-source reads, `resolve_images`, the catalog
/// build and any adoption, so a pinned file can be inspected and approved even
/// while its `image`/`sources` references are unresolved or its unapproved TOML is
/// malformed. It never prompts and never writes: the store is opened for reading
/// only, and an absent store stays absent.
///
/// The complete declared inventory is computed first (ADR-0087 R8), so every
/// review batch protects it, even one that selects only `:dockerfile` and even
/// when a selected read then fails. The Dockerfile is read **last**, through the
/// same budget as the sources, and only when the selection includes it.
///
/// `config diff` and `config approve` call it with the witness their own marker check
/// returned (§1.8.3): a witness, not a lock — the read below can still meet a `config rm`
/// that staged its marker after that check. The `debug_assert!` on it guards a witness
/// taken for another tier in test and debug builds only; it is not enforcement, and
/// release builds skip it ([`crate::project_config_writer::NoLiveRemoval`]).
pub(crate) fn inspect_pinned_sources_fenced(
    paths: &ConfigPaths,
    selection: &SourceSelection,
    fence: crate::project_config_writer::NoLiveRemoval,
) -> Result<crate::config_pins::PinInspection> {
    use crate::config_pins::{PinAlias, PinKey, PinRecordKey};

    if let Some(tier) = &paths.project {
        debug_assert!(
            fence.is_for(&tier.config),
            "a removal-marker proof is spent on the tier it was taken for"
        );
    }
    // Consuming the witness, not holding a guard: nothing here waits on `drop`.
    drop(fence);

    let Some(project) = paths.project.as_ref() else {
        return Ok(crate::config_pins::PinInspection::empty());
    };
    // The verified read and decoder the loader uses, stopping **before** the
    // authority-bearing tier build: an unrelated broken `mounts`, `[network]` or
    // tool declaration must not stop a review of a valid `[[sources]]` table
    // (#739 finding 6). Malformed TOML and an invalid source table stay refusals.
    let Some(document) = read_project_document(project, None).document? else {
        return Ok(crate::config_pins::PinInspection::empty());
    };
    let sources = declared_sources(paths, document.declared.sources.as_ref(), &project.config)?;
    let declared_dockerfile = declared_dockerfile(
        paths,
        document.declared.dockerfile.as_deref(),
        &sources,
        &project.config,
    )?;
    let dockerfile_record = declared_dockerfile
        .as_ref()
        .map(DeclaredDockerfile::record_key);
    let runtime_hook_enabled = document.declared.runtime_hook;
    let declared_runtime_hook = declared_runtime_hook(
        paths,
        runtime_hook_enabled,
        &sources,
        declared_dockerfile.as_ref(),
        &project.config,
    )?;
    let runtime_hook_record = declared_runtime_hook
        .as_ref()
        .map(DeclaredRuntimeHook::record_key);
    let all_declared_keys = declared_pin_keys(
        sources.entries(),
        dockerfile_record,
        runtime_hook_record,
        Some(&project.config),
    )?;
    let mut declared: Vec<(PinAlias, PinRecordKey)> = sources
        .entries()
        .iter()
        .filter(|entry| !entry.is_trusted())
        .filter_map(|entry| {
            PinKey::for_source(entry.path()).ok().map(|key| {
                (
                    PinAlias::Source(entry.alias().clone()),
                    PinRecordKey::source(key),
                )
            })
        })
        .collect();
    if let Some(record) = dockerfile_record {
        // The Dockerfile is the project's own file, not a source, and
        // `--expect` advice follows the order a reviewer reads.
        declared.push((PinAlias::Dockerfile, record.clone()));
    }
    let revision = document.revision;

    let hook_selected = runtime_hook_record
        .as_ref()
        .is_some_and(|key| selection.includes_runtime_hook(key));
    let hook_named = runtime_hook_record
        .as_ref()
        .is_some_and(|key| selection.names_runtime_hook(key));

    // Reject an unknown selection before opening any file: a typo must not look
    // like an approval of something else.
    match selection {
        SourceSelection::Only(subjects) => {
            for subject in subjects {
                if subject.key().purpose() == crate::config_pins::PinPurpose::RuntimeHook
                    && !runtime_hook_enabled
                {
                    return Err(runtime_hook_not_enabled(&project.config));
                }
                if !all_declared_keys.contains(subject.key()) {
                    return Err(anyhow!(
                        "config: {}: {} ({}) is not a declared pinned file; nothing was inspected",
                        crate::one_line::quoted_path(&project.config),
                        subject.quoted_path(),
                        subject.alias(),
                    ));
                }
            }
        }
        SourceSelection::Aliases(aliases) => {
            for alias in aliases {
                match alias {
                    PinAlias::Dockerfile if dockerfile_record.is_none() => {
                        return Err(anyhow!(
                            "config: {}: {:?} names the project dockerfile, and this project's \
                             config declares none; nothing was inspected",
                            crate::one_line::quoted_path(&project.config),
                            ":dockerfile",
                        ));
                    }
                    PinAlias::Dockerfile => {}
                    PinAlias::RuntimeHook if !runtime_hook_enabled => {
                        return Err(runtime_hook_not_enabled(&project.config));
                    }
                    PinAlias::RuntimeHook => {}
                    PinAlias::Source(alias) => {
                        let declared = sources
                            .entries()
                            .iter()
                            .any(|entry| entry.alias() == alias && !entry.is_trusted());
                        if !declared {
                            return Err(anyhow!(
                                "config: {}: no trust = false source is named {}; nothing was \
                                 inspected",
                                crate::one_line::quoted_path(&project.config),
                                alias.as_str(),
                            ));
                        }
                    }
                }
            }
        }
        SourceSelection::All => {}
    }

    // Presence is independent of selection for an opted-in hook (B1 addendum):
    // an explicitly named absent hook errors, a present unselected hook enters
    // `declared` via a no-follow lstat (never a byte read), and a selected hook
    // is read and validated in full below.
    let hook_unselected_present = if runtime_hook_enabled && !hook_selected {
        match crate::config_pins::probe_runtime_hook(paths.route()) {
            crate::config_pins::IgnoredRuntimeHookProbe::Absent => false,
            crate::config_pins::IgnoredRuntimeHookProbe::Present => true,
            crate::config_pins::IgnoredRuntimeHookProbe::Unreadable(reason) => {
                let path = declared_runtime_hook
                    .as_ref()
                    .map(|hook| crate::one_line::quoted_path(&hook.path).to_string())
                    .unwrap_or_default();
                return Err(anyhow!(
                    "config: {}: runtime hook {path}: could not be checked ({reason}); nothing \
                     was inspected",
                    crate::one_line::quoted_path(&project.config),
                ));
            }
        }
    } else {
        false
    };
    if hook_unselected_present {
        let key = runtime_hook_record.expect("an enabled runtime hook has a record key");
        declared.push((PinAlias::RuntimeHook, key.clone()));
    }
    let verified = document.verified;

    let boundary = if all_declared_keys.is_empty() {
        None
    } else {
        paths.route().checkout_boundary()?
    };
    let mut policy = crate::config_pins::PinsContentPolicy::new(Some(project));
    let mut entries: Vec<crate::config_pins::InspectedSource> = Vec::new();
    let mut pending: Vec<crate::config_pins::PendingSource> = Vec::new();
    let mut budget = SourceBytes::fresh();
    let verified = &verified;
    {
        for entry in sources.entries().iter().filter(|entry| !entry.is_trusted()) {
            let key = PinKey::for_source(entry.path()).map_err(|refusal| {
                anyhow!(
                    "config: {}: {}: {}",
                    crate::one_line::quoted_path(&project.config),
                    entry.declared(),
                    refusal.clause()
                )
            })?;
            let key = PinRecordKey::source(key);
            if !selection.includes(entry, &key) {
                continue;
            }
            let read = read_untrusted_bytes(
                entry,
                verified,
                paths.route(),
                boundary.as_ref(),
                &mut budget,
            )?;
            match policy.check_untrusted_source(verified, entry, read.scope, &read.bytes)? {
                config_authority::ContentApproval::Approved(approved) => {
                    let pin = approved.pin();
                    entries.push(crate::config_pins::InspectedSource::approved(
                        crate::config_pins::PinSubject::Source {
                            alias: entry.alias().clone(),
                            declared: entry.declared(),
                            allow: entry.is_allowed(),
                        },
                        read.scope,
                        entry.path().to_path_buf(),
                        pin.key().clone(),
                        pin.hash(),
                        pin.active(),
                    ));
                }
                config_authority::ContentApproval::Pending(source) => {
                    entries.push(crate::config_pins::InspectedSource::pending(&source));
                    pending.push(source);
                }
            }
        }
    }
    // The Dockerfile last, through the same budget: a selected-only inspection of
    // it needs its bytes and its own pin, and an unselected one is never opened
    // (S4), so `config diff` cannot fail on a file it was not asked about.
    if let (Some(declared_dockerfile), Some(record)) =
        (declared_dockerfile.as_ref(), dockerfile_record)
        && selection.includes_dockerfile(record)
    {
        let dockerfile = read_project_dockerfile(
            declared_dockerfile,
            verified,
            project,
            paths.route(),
            boundary.as_ref(),
            &mut budget,
            revision,
        )?;
        let lookup = policy.check_dockerfile(&dockerfile)?;
        entries.push(lookup.entry().clone());
        if let Some(candidate) = lookup.pending() {
            pending.push(candidate.clone());
        }
    }
    // The runtime hook last, in full only when selected: an unselected present
    // hook was already recorded in `declared` from the no-follow probe. Absent
    // for `All` is not an error; an explicitly named absent hook errored above.
    if let (Some(declared_hook), true) = (declared_runtime_hook.as_ref(), hook_selected) {
        match read_project_runtime_hook(
            declared_hook,
            verified,
            project,
            paths.route(),
            boundary.as_ref(),
            &mut budget,
        )? {
            Some(hook) => {
                declared.push((PinAlias::RuntimeHook, hook.key().clone()));
                match policy.check_runtime_hook(&hook)? {
                    crate::config_pins::RuntimeHookLookup::Approved(approved) => {
                        let pin = approved.pin();
                        entries.push(crate::config_pins::InspectedSource::approved(
                            crate::config_pins::PinSubject::RuntimeHook,
                            hook.scope(),
                            hook.path().to_path_buf(),
                            pin.key().clone(),
                            pin.hash(),
                            pin.active(),
                        ));
                    }
                    crate::config_pins::RuntimeHookLookup::Pending(source) => {
                        entries.push(crate::config_pins::InspectedSource::pending(&source));
                        pending.push(source);
                    }
                }
            }
            None if hook_named => {
                let path = crate::one_line::quoted_path(&declared_hook.path);
                return Err(anyhow!(
                    "config: {}: runtime_hook = true but {path} is absent; nothing was inspected",
                    crate::one_line::quoted_path(&project.config),
                ));
            }
            None => {}
        }
    }
    // Read the store only when there was a pinned file to judge: a damaged
    // manifest must not block a project that declares none. Absent stays absent;
    // no lock is created.
    if !all_declared_keys.is_empty() {
        policy.load_state()?;
    }
    let observed = policy.observed();
    let store_dir = project
        .config
        .parent()
        .map_or_else(std::path::PathBuf::new, std::path::Path::to_path_buf);
    Ok(crate::config_pins::PinInspection::new(
        project.config.clone(),
        store_dir,
        observed,
        entries,
        pending,
        all_declared_keys,
        declared,
        Some(revision),
    ))
}

/// [`inspect_pinned_sources_fenced`] for this crate's tests, which stage no removal marker.
#[cfg(test)]
pub(crate) fn inspect_pinned_sources(
    paths: &ConfigPaths,
    selection: &SourceSelection,
) -> Result<crate::config_pins::PinInspection> {
    let config = paths
        .project
        .as_ref()
        .map_or(Path::new(""), |tier| tier.config.as_path());
    inspect_pinned_sources_fenced(
        paths,
        selection,
        crate::project_config_writer::NoLiveRemoval::assumed_for_tests(config),
    )
}

/// Approve every pending pinned source through one real store commit.
///
/// Test support only: production approval is `pins_cmd`'s prompt/`config approve`
/// gate. This still goes through inspection, the store transaction and content
/// hashes — it is not a permissive policy, so a test cannot pass by bypassing
/// the pin check.
#[cfg(test)]
pub(crate) fn approve_all_pinned(paths: &ConfigPaths) {
    let inspection =
        inspect_pinned_sources(paths, &SourceSelection::All).expect("inspect pending sources");
    if inspection.pending().is_empty() {
        return;
    }
    let project = paths
        .project
        .as_ref()
        .expect("a pending source implies a project tier")
        .clone();
    let store = crate::config_pins::store::PinStore::new(project);
    let batch = crate::config_pins::store::CommitBatch {
        approve: inspection
            .pending()
            .iter()
            .map(|source| crate::config_pins::store::ApprovalCandidate {
                key: source.key.clone(),
                hash: source.hash,
                bytes: source.candidate.clone(),
                activate: true,
            })
            .collect(),
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: inspection.all_declared_keys().iter().cloned().collect(),
    };
    store
        .update(
            &inspection
                .observed()
                .expect("an approval inspection read the store"),
            &batch,
            1_000,
        )
        .expect("the fixture's approval commits");
}

/// One declared source after its read: what `load` needs to attribute the read
/// without re-deriving the entry (ADR-0076 R4/R5).
struct SourceRead {
    alias: crate::config_sources::SourceAlias,
    attributes: crate::config_sources::SourceAttributes,
    tier: TierReport,
    contents: TierContents,
    inert: InertDeclarations,
    /// `true` only for the default `~/.config/agent-vm/config.toml` source.
    is_default_user: bool,
    /// `Some` only for an approved `trust = false` source.
    pin: Option<crate::config_pins::SourcePin>,
}

/// What reading one source decided: bytes a pin lookup approved (and what they
/// supplied), or a candidate that must be reviewed before anything is parsed.
///
/// There is no "decode and hope" arm: an unapproved source has no
/// [`TierContents`] to contribute, so adoption cannot happen by inaction.
#[allow(clippy::large_enum_variant)] // one per source; boxing would allocate on the hot path
enum SourceReadOutcome {
    Approved {
        tier: TierReport,
        contents: TierContents,
        inert: InertDeclarations,
        pin: Option<crate::config_pins::SourcePin>,
        scope: Option<crate::config_sources::SourceScope>,
    },
    Pending(crate::config_pins::PendingSource),
}

/// What one parsed tier supplied: its tools, its image, and whatever its
/// top-level adoptable keys contributed. Kept as one value so the tool count and
/// the image cannot be read from two different parses.
struct TierContents {
    network: Option<UserNetwork>,
    /// The default user config's parsed mount configuration (defaults and/or
    /// named sets), present-empty included.
    mounts: Option<UserMounts>,
    /// An adopted top-level `mounts` list, as a merge contribution (ADR-0076
    /// R4.2). `Some` only for a file that declared the key and was allowed to.
    adopted_mounts: Option<config_mounts::ResolvedMountList>,
    tools: Vec<Tool>,
    /// This tier's validated `default_tools`, in declaration order. `None` when
    /// the file did not write the key, so an explicit empty list stays distinct
    /// from an omitted one (an empty list is an empty contribution, not a veto).
    default_tools: Option<Vec<DefaultEntry>>,
    /// The project config's `use_tools`, in declaration order. Every other tier
    /// refuses the key, so this is `Some` for the project only.
    use_tools: Option<Vec<(crate::config_sources::SourceAlias, ToolName)>>,
    /// The project config's `use_mounts`/`use_egress` choices (#738), validated
    /// for grammar and duplicates at parse and for existence after the reads.
    use_mounts: Option<Vec<SetChoice>>,
    use_egress: Option<Vec<SetChoice>>,
    image: Option<ConfiguredImage>,
    /// The user tier's egress-reference namespace, built from these sets. `None`
    /// for the project tier and for an absent user file.
    reference_tools: Option<EgressNamespace>,
    /// The same read's measurement. For the default user config it outlives the
    /// read so a launch of one of its tools can be refused by the verdict of the
    /// very bytes that declared it (#749, E8).
    reference_trust: Option<crate::config_authority::ReferenceTrust>,
    /// The project config's parsed-but-unbound half (#738, G11). `Some` only for
    /// the project tier: everything here is a *lookup*, which cannot be answered
    /// until every source has been read.
    pending: Option<ProjectPending>,
}

/// A project config validated in place except for the three lookups (G11).
///
/// The lists and tables are parsed and their own syntax decided by `build_tier`;
/// what is left is answering `set:` references and merging the results, which
/// must happen after the reads and after the pending check (G3). Holding this as
/// one value is what keeps `mounts`, tool `mounts` and `[network]` from being
/// bound at three different moments.
struct ProjectPending {
    mounts: Option<config_mounts::ProjectMounts>,
    /// Validated in place (E8) but unfinished: `finish_tools` attaches the lists
    /// once they have been bound, so a draft can never reach `catalog_names`.
    tools: Vec<ToolDraft>,
    network: Option<user_network::ParsedUserNetwork>,
    /// #738 P3: the project's own `[egress_sets]`, whose foreign leaves are
    /// answered after the reads and whose cycle was already walked at parse.
    egress_sets: Option<egress_reference::Parsed<egress_reference::EgressPolicy>>,
}

impl TierContents {
    fn empty() -> Self {
        Self {
            tools: Vec::new(),
            default_tools: None,
            use_tools: None,
            use_mounts: None,
            use_egress: None,
            image: None,
            network: None,
            mounts: None,
            adopted_mounts: None,
            reference_tools: None,
            reference_trust: None,
            pending: None,
        }
    }
}

/// Which tier a file is, where provenance matters: a tool declaration keeps the
/// tier it was written in for diagnostics, conflict warnings and the egress
/// reference scope's identity.
#[derive(Clone, Copy)]
enum FileTierKind<'a> {
    /// The default user config, under the alias its project gave it (#738): the
    /// alias keys the identity and the `ALIAS:NAME` label a two-holder view needs.
    User(&'a crate::config_sources::SourceAlias),
    Project,
    Source(&'a crate::config_sources::SourceAlias),
}

impl FileTierKind<'_> {
    fn origin(self, file: &Path) -> ToolOrigin {
        match self {
            FileTierKind::User(_) => ToolOrigin::User(file.to_path_buf()),
            FileTierKind::Project => ToolOrigin::Project(file.to_path_buf()),
            FileTierKind::Source(alias) => ToolOrigin::Source {
                alias: alias.clone(),
                file: file.to_path_buf(),
            },
        }
    }
}

/// Which reference policy a tier's mount and egress lists are parsed with (AC3).
///
/// The project config and the command line may name a holder; every sourced file —
/// the default user config included — resolves a reference inside itself and
/// refuses a qualified one, because a file cannot know which alias a project gave
/// it. P1's project namespace is still empty, so a project reference is refused as
/// unknown rather than resolved; P2 gives it a scope.
fn reference_policy(kind: FileTierKind<'_>) -> crate::config_sets::reference::ReferencePolicy {
    match kind {
        FileTierKind::Project => crate::config_sets::reference::ReferencePolicy::Project,
        FileTierKind::User(_) | FileTierKind::Source(_) => {
            crate::config_sets::reference::ReferencePolicy::SameFile
        }
    }
}

fn unavailable_home_tier() -> (TierReport, TierContents) {
    (
        TierReport {
            path: None,
            status: TierStatus::UnavailableHome,
        },
        TierContents::empty(),
    )
}

fn absent_tier(path: &Path) -> (TierReport, TierContents) {
    (
        TierReport {
            path: Some(path.to_path_buf()),
            status: TierStatus::Absent,
        },
        TierContents::empty(),
    )
}

/// The user tier when the project config sources no `:trust` file: present but
/// deliberately not read (ADR-0074). `UnavailableHome` still wins when there is no
/// `$HOME` at all, because then the tier cannot even be located.
fn not_sourced_tier(user: Option<&Path>) -> TierReport {
    TierReport {
        path: user.map(Path::to_path_buf),
        status: match user {
            Some(_) => TierStatus::NotSourced,
            None => TierStatus::UnavailableHome,
        },
    }
}

/// Stage 1 of the two-stage decode (ADR-0076 R4.2): validate UTF-8 and parse the
/// root document, so every tier-specific pre-decode gate can look at the file as
/// written — before any typed decoding can mask a misplaced or inert key.
///
/// Diagnostics never echo a value, and invalid UTF-8 is its own error (see the
/// module's value-safe rules). A syntax error keeps its `file:line:col` span.
fn parse_toml_table<'a>(path: &Path, bytes: &'a [u8]) -> Result<(&'a str, toml::Table)> {
    let text = std::str::from_utf8(bytes).map_err(|_| utf8_error(path))?;
    let document: toml::Table =
        toml::from_str(text).map_err(|error| deserialize_error(path, text, &error))?;
    Ok((text, document))
}

/// Stage 2: deserialize the typed [`RawConfig`] **from the same `&str`** the
/// document was parsed from.
///
/// Never from an owned `toml::Table`: that drops `toml::de::Error::span()`, and
/// every typed schema error would lose its `file:line:col` location.
fn decode_raw_config(path: &Path, text: &str) -> Result<RawConfig> {
    toml::from_str(text).map_err(|error| deserialize_error(path, text, &error))
}

/// ADR-0087 R2: only the project config may declare a launch build.
///
/// Read off the parsed root table's **presence**, before typed decoding, so
/// `dockerfile = 7`, `[dockerfile]` and a valid string are refused with one
/// value-free sentence and the value never reaches a decoder. Every non-project
/// readable tier calls this: the default user config, a trusted source, an
/// approved `trust = false` source and the built-in catalog.
fn refuse_non_project_dockerfile(document: &toml::Table, path: &Path) -> Result<()> {
    if !document.contains_key("dockerfile") {
        return Ok(());
    }
    Err(anyhow!(
        "config: {}: dockerfile: only the project config may declare a launch build; delete the \
         key here, or move it to this project's config with `agent-vm config edit`",
        crate::one_line::quoted_path(path)
    ))
}

/// #804 R1: only the project config may opt in to the fixed runtime hook.
fn refuse_non_project_runtime_hook(document: &toml::Table, path: &Path) -> Result<()> {
    if !document.contains_key("runtime_hook") {
        return Ok(());
    }
    Err(anyhow!(
        "config: {}: runtime_hook: only the project config may enable the project runtime hook; \
         delete the key here, or move it to this project's config with `agent-vm config edit`",
        crate::one_line::quoted_path(path)
    ))
}

/// The keys #749 admits at the **document root** only, so a later assignment —
/// swallowed by a table header — is refused rather than silently ignored.
///
/// The site itself comes from [`crate::config_schema::misplaced_key`], the one
/// classifier the writer also reads; this list is the reader's *policy* (which
/// keys must sit at the root), never a second list of top-level names.
const ROOT_ONLY_KEYS: [&str; 6] = [
    "default_tools",
    "dockerfile",
    "runtime_hook",
    "use_egress",
    "use_mounts",
    "use_tools",
];

/// Refuse a root-only key that landed inside a table (#749).
///
/// Before typed decode, so `default_tools = 7` inside `[[tools]]` is reported as
/// misplaced rather than as a schema error; nothing from the file is echoed but
/// the site's canonical spelling and the key's own fixed name.
fn refuse_misplaced_root_only_keys(document: &toml::Table, path: &Path) -> Result<()> {
    for key in ROOT_ONLY_KEYS {
        let Some(site) = crate::config_schema::misplaced_key(document, key) else {
            continue;
        };
        if site == crate::config_schema::Site::Root {
            continue;
        }
        return Err(anyhow!(
            "config: {}: {key} at {}: {key} is a top-level key; it must be written before the \
             first table header ({}), and a later assignment is a member of that table",
            crate::one_line::quoted_path(path),
            site.label(),
            site_placement(site),
        ));
    }
    Ok(())
}

/// Why a site cannot hold the key, in the words of the table it landed in.
fn site_placement(site: crate::config_schema::Site) -> &'static str {
    use crate::config_schema::Site;
    match site {
        Site::Root => "",
        Site::Tool(_) => {
            "it landed inside a [[tools]] declaration, where a top-level key cannot be read"
        }
        Site::Source(_) => {
            "it landed inside a [[sources]] entry, where a top-level key cannot be read"
        }
        Site::Network => "it landed inside [network], where a top-level key cannot be read",
        Site::MountSet(_) => "it landed inside a [mount_sets] definition, where it names a set",
        Site::EgressSet(_) => "it landed inside an [egress_sets] definition, where it names a set",
    }
}

/// The top-level keys whose meaning is lost the moment a `[table]` header
/// swallows them: `sources`. It is read from the document's root only, so a later
/// assignment is a different key to every reader.
const ORDER_SENSITIVE_TOP_LEVEL: [&str; 1] = ["sources"];

/// A top-level key written after a table header becomes a member of that table,
/// where no reader looks for it, so the file silently sources nothing.
///
/// The document is only syntax-checked: a `sources` member is a *shape* no tool
/// and no `[network]` setting can legally have, so finding one is proof of the
/// misplacement, never of an intent about its contents, and nothing is echoed
/// from the file beyond the canonical table spelling and an index.
///
/// `check_network` is `false` for an `allow = false` source, whose `[network]` is
/// inert: a member there cannot grant anything, so it must not be able to fail the
/// load either (ADR-0076 R3).
///
/// `[mount_sets]` and `[egress_sets]` are deliberately not examined: a key there
/// is reserved by [`TOP_LEVEL_FIELDS`] and refused by the set parsers with the same
/// placement rule in their own words.
fn misplaced_sources(document: &toml::Table, check_network: bool) -> Result<()> {
    if check_network && let Some(network) = document.get("network").and_then(toml::Value::as_table)
    {
        for key in ORDER_SENSITIVE_TOP_LEVEL {
            if network.contains_key(key) {
                return Err(anyhow!(
                    "[network]: {key} is not a network setting; a top-level {key} must be written \
                     before the first table header (keys after [network] belong to it)"
                ));
            }
        }
    }
    let tools = document.get("tools").and_then(toml::Value::as_array);
    for (index, tool) in tools.into_iter().flatten().enumerate() {
        let Some(tool) = tool.as_table() else {
            continue;
        };
        for key in ORDER_SENSITIVE_TOP_LEVEL {
            if tool.contains_key(key) {
                return Err(anyhow!(
                    "tools[{index}]: {key} is not a tool field; a top-level {key} must be written \
                     before the first table header (keys after [[tools]] belong to the last tool)"
                ));
            }
        }
    }
    Ok(())
}

/// ADR-0076 R4.2: refuse a source that is really the project config, judged by the
/// opened descriptor's identity — so `..`, a symlink or a hard link to
/// `projects/<id>/config.toml` is named as self-sourcing before a byte of it is
/// interpreted.
///
/// Canonical equality is never used: a differently spelled path must not be
/// upgraded into the default user config's privileges.
fn check_not_self_source(
    project: Option<&config_authority::VerifiedProject>,
    source_identity: crate::host_paths::FileIdentity,
    entry: &crate::config_sources::SourceEntry,
) -> Result<()> {
    if let Some(verified) = project
        && verified.file_identity() == source_identity
    {
        return Err(anyhow!(
            "config: {}: {}: the project config cannot source itself",
            crate::one_line::quoted_path(verified.path()),
            entry.declared(),
        ));
    }
    Ok(())
}

/// Record — and drop — the top-level keys an `allow = false` source declares
/// (ADR-0076 R3). `[[tools]]` is not one of them: a declaration is not a grant,
/// and every declaration is launchable by name (#749).
///
/// Presence only: the values are never typed, validated or echoed, so
/// `network = 42` is as inert as a well-formed table. `image` is validated by the
/// caller (it stays selectable with `ALIAS:image`), and is recorded inert later,
/// by `resolve_images`, once the project's selection is known.
fn record_inert(raw: &mut RawConfig) -> InertDeclarations {
    let inert = InertDeclarations {
        // Decided by `resolve_images` once the project's `ALIAS:image` selection
        // is known: `image` is inert only when nothing selects it.
        image: false,
        mounts: raw.mounts.is_some(),
        network: raw.network.is_some(),
    };
    raw.mounts = None;
    raw.network = None;
    // #749: an `allow = false` source supplies nothing automatically, so its own
    // `default_tools` list is dropped here and is inert (never an error: presence
    // of the key is still recorded above for `doctor`).
    //
    // `use_tools` is deliberately **not** dropped: project-only is a property of
    // the field, so every other tier must refuse it by presence (`validate_use_tools`)
    // rather than hide a forbidden key behind a successful load.
    raw.default_tools = None;
    inert
}

/// The ADR-0040 presence triggers of a user config, read from the **document** so
/// a malformed `network = 42` triggers exactly like a well-formed table.
///
/// An `allow = false` source's top-level `network` and `mounts` are inert, so
/// they are not triggers; `[mount_sets]`, `[egress_sets]`, a tool's own `mounts`
/// and the `[[tools]]` declarations themselves stay triggers, because those
/// tables are still parsed and their definitions are launchable.
fn user_authority_triggers(document: &toml::Table, allowed: bool) -> AuthorityTriggers {
    let tool_mounts = document
        .get("tools")
        .and_then(toml::Value::as_array)
        .is_some_and(|tools| {
            tools
                .iter()
                .any(|tool| tool.as_table().is_some_and(|t| t.contains_key("mounts")))
        });
    AuthorityTriggers {
        network: allowed && document.contains_key("network"),
        mounts: config_authority::mount_authority_present(config_authority::MountAuthorityFacts {
            top_level: allowed && document.contains_key("mounts"),
            tool_field: tool_mounts,
        }),
        mount_sets: document.contains_key("mount_sets"),
        egress_sets: document.contains_key("egress_sets"),
        // #749 renames #735's arm: `default_tools` is the list that will decide
        // automatic grants, so its presence keeps the file authority-bearing.
        // A `[[tools]]` declaration is launchable now, and the same verified
        // read gates its launch (`ReferenceTrust::require_for_trusted_tool`);
        // a tools-only dotfile still loads (ADR-0040, E8).
        default_tools: allowed && document.contains_key("default_tools"),
    }
}

/// What one tier's *measured* read established, before its bytes are
/// interpreted. The tiers are measured differently and must not be confusable, so
/// they are separate arms rather than an `Option` of tokens (ADR-0076 R2/R3).
enum TierAuthority<'a> {
    /// ADR-0040's verified read of the default user config: the verdict is
    /// unconditional, but the token it mints is `Some` only for a file that
    /// declares an authority-bearing field.
    User {
        authorized: Option<config_authority::AuthorizedConfig<'a>>,
        references: config_authority::ReferenceTrust,
    },
    /// ADR-0076 R2.3: a non-default `trust = true` source, verified
    /// unconditionally before any byte is read.
    Trusted {
        authorized: config_authority::AuthorizedConfig<'a>,
        references: config_authority::ReferenceTrust,
    },
    /// ADR-0073: the verified project config is the root of the project's trust.
    Project(config_authority::AuthorizedConfig<'a>),
    /// A `trust = false` source: no measurement of its own, and a token only when
    /// a [`config_authority::ContentApprovalPolicy`] approved its exact bytes
    /// (#736 seam).
    Source(Option<config_authority::AdoptedAuthority<'a>>),
}

/// The aggregate byte budget of one load's declared sources.
///
/// A value threaded through the source readers: [`MAX_CONFIG_FILE_BYTES`] bounds
/// each file and this bounds their sum, so a reader that read without charging
/// would restore the multiplication the bound exists to prevent.
struct SourceBytes {
    remaining: u64,
}

impl SourceBytes {
    fn fresh() -> Self {
        Self {
            remaining: MAX_SOURCE_BYTES_TOTAL,
        }
    }

    /// Charge `bytes` read from `path`, refusing the load once the declared
    /// sources have cost more than the total. Charged before the bytes are
    /// parsed, so no more than the total can reach a decoder. Only the file that
    /// crossed the total is named, never its size or contents.
    fn charge(&mut self, path: &Path, bytes: usize) -> Result<()> {
        let Some(remaining) = self.remaining.checked_sub(bytes as u64) else {
            return Err(anyhow!(
                "config: {}: the declared sources read more than {MAX_SOURCE_BYTES_TOTAL} bytes in \
                 total; remove the sources agent-vm does not use, or the parts of them no launch \
                 needs",
                crate::one_line::quoted_path(path)
            ));
        };
        self.remaining = remaining;
        Ok(())
    }
}

/// Read, verify, decode, and validate the **default user** config (`trust = true`
/// at `~/.config/agent-vm/config.toml`), the one route with ADR-0040's dotfile
/// compatibility (ADR-0074 D3, ADR-0076 R2.3).
///
/// Only a `NotFound` from the initial `symlink_metadata` means absent, so a host
/// without a user config never fails; a present-but-dangling symlink or a file that
/// vanishes before the read is an error, not a quiet fallback. A final symlink is
/// followed, and the bytes are read before the verdict: that is the user tier's
/// shipped rule and it is unchanged.
#[allow(clippy::too_many_arguments)] // the read context: route, both captured bases, work, budget
fn read_default_user_source(
    entry: &crate::config_sources::SourceEntry,
    project: Option<&config_authority::VerifiedProject>,
    user_path: &Path,
    route: &crate::project_config::RouteAnchor,
    home: Option<&Path>,
    project_root: Option<&Path>,
    work: &mut ExpansionWork<MountPolicy>,
    budget: &mut SourceBytes,
) -> Result<(TierReport, TierContents, InertDeclarations)> {
    match std::fs::symlink_metadata(user_path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let (report, contents) = absent_tier(user_path);
            return Ok((report, contents, InertDeclarations::default()));
        }
        Err(error) => return Err(safe_io_error("reading metadata for", user_path, &error)),
    }

    // Before `config.toml` is opened: a `~/.config` or `~/.config/agent-vm` symlink
    // into the checkout would pass the file's own measurement.
    crate::project_config::check_user_parent_route(user_path, route)?;
    let read = match crate::host_paths::open_regular_no_follow_checkpointed(user_path, || {})
        .map_err(|error| safe_anyhow_error("reading", user_path, &error))?
    {
        Some(opened) => opened
            .into_verified_read(MAX_CONFIG_FILE_BYTES)
            .map_err(|error| safe_anyhow_error("reading", user_path, &error))?,
        None => {
            // A final symlink: decide about its target before opening it. Outside
            // the checkout this keeps ADR-0040's dotfile compatibility; an alias of
            // a checkout file is refused here (U2).
            crate::project_config::check_user_symlink_target(user_path, route)?;
            crate::host_paths::read_bounded_symlink_target(user_path, MAX_CONFIG_FILE_BYTES)
                .map_err(|error| safe_anyhow_error("reading", user_path, &error))?
        }
    };
    let path = read.path();
    budget.charge(path, read.bytes().len())?;
    check_not_self_source(project, read.identity(), entry)?;
    let (text, document) = parse_toml_table(path, read.bytes())?;
    refuse_misplaced_root_only_keys(&document, path)?;
    refuse_non_project_dockerfile(&document, path)?;
    refuse_non_project_runtime_hook(&document, path)?;
    // Authority is decided by the *presence* of an authority-bearing field, from
    // the same verified read the bytes came from, before any of it is parsed.
    // Presence, not contents: `mounts = []`, an empty `[network]`, an empty
    // `[mount_sets]`, an empty `[egress_sets]` and a tool's `mounts = []` grant
    // nothing yet are exactly the bytes an attacker would plant.
    let triggers = user_authority_triggers(&document, entry.is_allowed());
    let verification = config_authority::verify(&read, triggers).map_err(|error| {
        // A refusal caused by a tool's own field names that field first: the
        // reader has to find the list they must review, and a file with no
        // top-level `mounts` has nothing else pointing at it. The numeric site
        // is echoed, never the tool's name or the list's contents.
        let pointer = match first_tool_mounts(&document) {
            Some(declaration) if !document.contains_key("mounts") => {
                format!("tools[{declaration}].mounts: ")
            }
            _ => String::new(),
        };
        anyhow!(
            "config: {}: {pointer}{error}",
            crate::one_line::quoted_path(path)
        )
    })?;
    // ADR-0076 flat sourcing, before the placement diagnostics and before Stage 2:
    // a root `sources` key is refused by presence whatever else the file declares.
    if document.contains_key("sources") {
        return Err(sources_refusal(path));
    }
    misplaced_sources(&document, entry.is_allowed())
        .map_err(|error| anyhow!("config: {}: {error}", crate::one_line::quoted_path(path)))?;
    let mut raw = decode_raw_config(path, text)?;
    let inert = if entry.is_allowed() {
        InertDeclarations::default()
    } else {
        record_inert(&mut raw)
    };
    let (report, contents) = build_tier(
        path,
        raw,
        TierAuthority::User {
            authorized: verification.authorized,
            references: verification.references,
        },
        FileTierKind::User(entry.alias()),
        home,
        project_root,
        work,
    )?;
    Ok((report, contents, inert))
}

/// The first tool declaring its own `mounts`, from the document, so the numeric
/// site can head an ADR-0040 refusal before tool validation.
fn first_tool_mounts(document: &toml::Table) -> Option<usize> {
    document
        .get("tools")
        .and_then(toml::Value::as_array)
        .and_then(|tools| {
            tools
                .iter()
                .position(|tool| tool.as_table().is_some_and(|t| t.contains_key("mounts")))
        })
}

/// Read, verify, decode, and validate the **project** tier (ADR-0073).
///
/// Deliberately not the user tier's read path:
///
/// 1. the store route is checked before anything is opened, so a symlinked
///    `projects/` or `projects/<id>` — or an ancestor alias into the active
///    checkout — cannot quietly redirect the read to an in-repo file;
/// 2. the file is opened without following a final symlink, and the directory
///    and file facts are measured **before** one byte is read, so untrusted
///    bytes are never decoded;
/// 3. the verdict is unconditional: the project tier is the root of a project's
///    trust, not a file that becomes authority-bearing only when it declares a
///    field. That verdict is also what authorizes its own top-level `mounts` and
///    `[network]` (ADR-0076 R3).
fn read_project_tier(
    project: &crate::project_config::ProjectTierPaths,
    home: Option<&Path>,
    project_root: Option<&Path>,
    expected: Option<&crate::config_pins::ProjectRevision>,
    work: &mut ExpansionWork<MountPolicy>,
) -> ProjectTierRead {
    let read = read_project_document(project, expected);
    let declared = read.declared;
    let project = (|| -> Result<ProjectRead> {
        let Some(document) = read.document? else {
            return Ok(ProjectRead::absent(&project.config));
        };
        let path = project.config.as_path();
        let verified = document.verified;
        let revision = document.revision;
        let (report, contents) = build_tier(
            path,
            document.raw,
            TierAuthority::Project(verified.authorized()),
            FileTierKind::Project,
            home,
            project_root,
            work,
        )?;
        Ok(ProjectRead {
            report,
            contents,
            declared: document.declared,
            verified: Some(verified),
            revision: Some(revision),
        })
    })();
    ProjectTierRead { project, declared }
}

/// One project-tier read: its outcome, plus the `dockerfile` classification the
/// parsed root document produced before anything that could refuse it.
struct ProjectTierRead {
    project: Result<ProjectRead>,
    declared: Option<DeclaredSlot>,
}

impl ProjectTierRead {
    fn unavailable() -> Self {
        Self {
            project: Ok(ProjectRead::unavailable()),
            declared: None,
        }
    }
}

/// The verified, decoded project document: everything the loader and the
/// inspection share, and nothing the authority-bearing tier build adds.
///
/// `None` is a measured absence: no store route and no file. Malformed TOML,
/// invalid `[[sources]]` shape and unsafe reads stay refusals, because they are
/// this document's own errors, not the tier build's.
struct ProjectDocument {
    raw: RawConfig,
    declared: ProjectDeclarations,
    verified: config_authority::VerifiedProject,
    revision: crate::config_pins::ProjectRevision,
}

/// One project-document read: the outcome, and the classification of the root
/// table it parsed. `declared` is `Some` exactly when that verified root table
/// parsed, so a document whose every later check fails still says whether it
/// declared a Dockerfile (ADR-0087 R20/R21).
struct ProjectDocumentRead {
    document: Result<Option<ProjectDocument>>,
    declared: Option<DeclaredSlot>,
}

fn read_project_document(
    project: &crate::project_config::ProjectTierPaths,
    expected: Option<&crate::config_pins::ProjectRevision>,
) -> ProjectDocumentRead {
    let path = project.config.as_path();
    let (verified, bytes) = match read_verified_bytes(project, expected) {
        Ok(Some(found)) => found,
        Ok(None) => return ProjectDocumentRead::absent(),
        // A caller that named a revision asked a question about identity, and every
        // step below is part of the answer: an unsafe route, unreadable metadata, a
        // final symlink, an authority refusal and a failed bounded read all leave
        // the same fact — the bytes this caller may validate cannot be established —
        // so each is the conflict sentence and never "your config does not load".
        // Nothing was decoded on any of these paths, so no statement about a file's
        // content is available.
        Err(_) if expected.is_some() => {
            return ProjectDocumentRead::failed(revision_conflict(path));
        }
        Err(error) => return ProjectDocumentRead::failed(error),
    };
    let revision = crate::config_pins::ProjectRevision::of(verified.file_identity(), &bytes);
    // The comparison is here, on the revision these exact bytes carry and before
    // anything decodes them: a caller that named a revision learns that its bytes
    // are gone instead of being handed a peer's content, a peer's pending batch or
    // a peer's parse error.
    if let Some(expected) = expected
        && *expected != revision
    {
        return ProjectDocumentRead::failed(revision_conflict(path));
    }
    // The classification comes from this exact verified root, immediately after
    // it parses and before every static check, typed decode and tier build — so
    // `dockerfile = 7` and `dockerfile` + `image` still say the project declared
    // one, while a config that never parses stays unclassified (A9).
    let (text, document) = match parse_toml_table(path, &bytes) {
        Ok(parsed) => parsed,
        Err(error) => return ProjectDocumentRead::failed(error),
    };
    let declared = if document.contains_key("dockerfile") {
        DeclaredSlot::Dockerfile { revision }
    } else {
        DeclaredSlot::NoDockerfile
    };
    let document = (|| -> Result<Option<ProjectDocument>> {
        check_project_document(path, &document)?;
        let mut raw = decode_raw_config(path, text)?;
        // Taken before `build_tier`, which would refuse `sources` (flat sourcing) and
        // read `ALIAS:image` as an OCI reference: both need the declared source list,
        // which is only known after this read.
        let declared = ProjectDeclarations {
            sources: raw.sources.take(),
            image: raw.image.take(),
            dockerfile: raw.dockerfile.take(),
            runtime_hook: raw.runtime_hook.take().unwrap_or(false),
        };
        Ok(Some(ProjectDocument {
            raw,
            declared,
            verified,
            revision,
        }))
    })();
    ProjectDocumentRead {
        document,
        declared: Some(declared),
    }
}

impl ProjectDocumentRead {
    fn absent() -> Self {
        Self {
            document: Ok(None),
            declared: None,
        }
    }

    fn failed(error: anyhow::Error) -> Self {
        Self {
            document: Err(error),
            declared: None,
        }
    }
}

/// The verified descriptor and the bytes read through it.
type VerifiedBytes = (config_authority::VerifiedProject, Vec<u8>);

/// Every step that establishes *which* file this is, and nothing that judges its
/// content.
fn read_verified_bytes(
    project: &crate::project_config::ProjectTierPaths,
    expected: Option<&crate::config_pins::ProjectRevision>,
) -> Result<Option<VerifiedBytes>> {
    use crate::project_config_writer::Level;
    use crate::project_config_writer::route::{InspectError, RouteCall};

    let path = project.config.as_path();
    // Only a hand-built test tier has no captured root (`ProjectTierPaths::uncaptured`); it
    // keeps HEAD's pathname read, with nothing route-checked.
    if let crate::project_config::RouteAnchor::Uncaptured = project.route {
        return read_unchecked_pathname(path, expected);
    }
    let quoted = |p: &Path| crate::one_line::quoted_path(p).to_string();
    let store = match crate::project_config_writer::route::inspect(
        project,
        crate::host_paths::current_euid(),
        &quoted,
    ) {
        Ok(Some(store)) => store,
        Ok(None) => return missing(path, expected),
        // HEAD stated `config.toml` (after its alias check) under a store that is not a
        // directory, and reported that `lstat`'s error.
        Err(InspectError::Call {
            level: Level::Store,
            call: RouteCall::Open,
            errno,
            entry: Some(entry),
        }) if entry != rustix::fs::FileType::Symlink => {
            crate::project_config::check_store_alias(project)
                .map_err(|refusal| refusal.into_error(path))?;
            return Err(safe_io_error(
                "reading metadata for",
                path,
                &std::io::Error::from(errno),
            ));
        }
        Err(error) => return Err(store_route_error(project, error).into_error(path)),
    };
    crate::project_config::check_store_alias(project)
        .map_err(|refusal| refusal.into_error(path))?;
    match rustix::fs::statat(
        &store.store_fd,
        OsStr::new(crate::project_config::CONFIG_FILE),
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Ok(_) => {}
        Err(rustix::io::Errno::NOENT) => return missing(path, expected),
        Err(errno) => {
            return Err(safe_io_error(
                "reading metadata for",
                path,
                &std::io::Error::from(errno),
            ));
        }
    }
    let opened = crate::host_paths::open_regular_no_follow_at_checkpointed(
        &store.store_fd,
        OsStr::new(crate::project_config::CONFIG_FILE),
        path,
        || {},
    )
    .map_err(|error| safe_anyhow_error("reading", path, &error))?;
    let Some(opened) = opened else {
        // A final symlink: refused from the no-follow open's own verdict, so the
        // target is never opened or read.
        return match config_authority::verify_project_at(
            path,
            &store.store_fd,
            &FinalComponent::Symlink,
        ) {
            Err(error) => Err(project_tier_error(path, &error)),
            Ok(_) => Err(anyhow!(
                "config: {}: config.toml is a symbolic link; agent-vm will not follow it",
                crate::one_line::quoted_path(path)
            )),
        };
    };
    let final_component = FinalComponent::Regular(opened.facts());
    // Measured before its bytes are read, and whatever the file declares.
    let verified = config_authority::verify_project_at(path, &store.store_fd, &final_component)
        .map_err(|error| project_tier_error(path, &error))?;
    let bytes = opened
        .read_bounded(MAX_CONFIG_FILE_BYTES)
        .map_err(|error| safe_anyhow_error("reading", path, &error))?;
    Ok(Some((verified, bytes)))
}

/// HEAD's read for a tier with no captured root (3959-3990 at `bdd7724f`, unchanged).
fn read_unchecked_pathname(
    path: &Path,
    expected: Option<&crate::config_pins::ProjectRevision>,
) -> Result<Option<VerifiedBytes>> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return missing(path, expected);
        }
        Err(error) => return Err(safe_io_error("reading metadata for", path, &error)),
    }

    let opened = crate::host_paths::open_regular_no_follow_checkpointed(path, || {})
        .map_err(|error| safe_anyhow_error("reading", path, &error))?;
    let Some(opened) = opened else {
        // A final symlink: refused from the no-follow open's own verdict, so
        // the target is never opened or read. `verify_project` refuses
        // `ThroughSymlink` whenever the directory is acceptable and the
        // directory error otherwise, so `Ok` here cannot happen; it is still a
        // load error rather than a panic.
        return match config_authority::verify_project(path, &FinalComponent::Symlink) {
            Err(error) => Err(project_tier_error(path, &error)),
            Ok(_) => Err(anyhow!(
                "config: {}: config.toml is a symbolic link; agent-vm will not follow it",
                crate::one_line::quoted_path(path)
            )),
        };
    };
    let final_component = FinalComponent::Regular(opened.facts());
    // Measured before its bytes are read, and whatever the file declares.
    let verified = config_authority::verify_project(path, &final_component)
        .map_err(|error| project_tier_error(path, &error))?;
    let bytes = opened
        .read_bounded(MAX_CONFIG_FILE_BYTES)
        .map_err(|error| safe_anyhow_error("reading", path, &error))?;
    Ok(Some((verified, bytes)))
}

/// §1.7.1's route rows, in HEAD's words.
fn store_route_error(
    project: &crate::project_config::ProjectTierPaths,
    error: crate::project_config_writer::route::InspectError,
) -> crate::project_config::ProjectRouteRefusal {
    use crate::project_config::ProjectRouteRefusal as R;
    use crate::project_config_writer::Level;
    use crate::project_config_writer::route::{InspectError, RouteCall};
    let store = project.config.parent().unwrap_or(Path::new(""));
    let projects = match &project.route {
        crate::project_config::RouteAnchor::Captured { home, .. } => {
            crate::project_config::projects_dir(home)
        }
        crate::project_config::RouteAnchor::Uncaptured => {
            store.parent().unwrap_or(Path::new("")).to_path_buf()
        }
    };
    let kind = |errno: rustix::io::Errno| std::io::Error::from(errno).kind();
    match error {
        InspectError::NoStorePath(_) => R::NoParent,
        InspectError::Call {
            level: Level::Home | Level::Config | Level::AgentVm,
            errno,
            ..
        }
        | InspectError::Call {
            level: Level::Projects,
            call: RouteCall::Stat,
            errno,
            ..
        } => R::Metadata {
            path: projects,
            kind: kind(errno),
        },
        InspectError::Call {
            level: Level::Projects,
            entry: Some(rustix::fs::FileType::Symlink),
            ..
        } => R::ProjectsSymlink,
        InspectError::Call {
            level: Level::Projects,
            errno,
            ..
        } => R::ProjectsOpen { projects, errno },
        InspectError::Measure(error) => R::ProjectsMeasure(error),
        InspectError::ProjectsAuthority(refusal) => R::ProjectsAuthority(refusal),
        InspectError::Call {
            level: Level::Store,
            call: RouteCall::Stat,
            errno,
            ..
        } => R::Metadata {
            path: store.to_path_buf(),
            kind: kind(errno),
        },
        InspectError::Call {
            level: Level::Store,
            ..
        } => R::StoreSymlink,
    }
}

/// A measured absence, which a plain load reports and an expectation refuses.
fn missing(
    path: &Path,
    expected: Option<&crate::config_pins::ProjectRevision>,
) -> Result<Option<VerifiedBytes>> {
    match expected {
        // Absent is not "the file I published under a different name": the bytes
        // this caller may validate are gone, so the answer is a conflict.
        Some(_) => Err(revision_conflict(path)),
        None => Ok(None),
    }
}

/// The one sentence a load gives when the project config is not the revision its
/// caller named. It never says "your config does not load": nothing was decoded,
/// so no statement about the file's content is available or wanted.
fn revision_conflict(path: &Path) -> anyhow::Error {
    anyhow::Error::new(RevisionConflict(path.to_path_buf()))
}

/// [`load_expecting`]'s typed refusal: the file on disk is not the revision the
/// caller named. A caller that must report it as a conflict — `config edit` —
/// downcasts this instead of matching message text.
#[derive(Debug)]
pub(crate) struct RevisionConflict(std::path::PathBuf);

impl std::fmt::Display for RevisionConflict {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "config: {}: the config changed after it was saved; this run read different bytes and \
             will not validate, report or approve them",
            crate::one_line::quoted_path(&self.0)
        )
    }
}

impl std::error::Error for RevisionConflict {}

/// The pure checks both the store read and `config::check_project_candidate`
/// share: every named placement site over one parsed table.
///
/// Deliberately no descriptor, route, authority token, revision or approval — a
/// candidate has none of those — and no `RawConfig` decode: an unknown root key,
/// a wrong-typed `image` or an unresolvable `ALIAS:` reference stays a load-time
/// error, which is what makes them `saved-but-unloadable` rather than pre-save
/// refusals (`config edit`).
fn check_project_document(path: &Path, document: &toml::Table) -> Result<()> {
    refuse_misplaced_root_only_keys(document, path)?;
    refuse_image_with_dockerfile(document, path)?;
    // `[network]` is checked for a misplaced `sources` here: the project config
    // is a tier that may grant egress (ADR-0076 R3).
    misplaced_sources(document, true)
        .map_err(|error| anyhow!("config: {}: {error}", crate::one_line::quoted_path(path)))?;
    Ok(())
}

/// A project config that declares both boots nothing: `dockerfile` builds the
/// image this project boots, so `image` would be a second, contradictory answer
/// (ADR-0087 R3).
///
/// Shared with `config edit`'s pre-save check, which is why it is here and not in
/// the load: the editor refuses to publish such a file at all, leaving the
/// previous bytes in place.
fn refuse_image_with_dockerfile(document: &toml::Table, path: &Path) -> Result<()> {
    if !(document.contains_key("dockerfile") && document.contains_key("image")) {
        return Ok(());
    }
    Err(anyhow!(
        "config: {}: dockerfile and image cannot both be set: dockerfile builds the image this \
         project boots; delete one of them",
        crate::one_line::quoted_path(path)
    ))
}

/// Would this exact byte string be publishable config, judged only by what can be
/// decided without a store?
///
/// `agent-vm config edit` calls this on its buffer before it publishes anything.
/// It checks TOML validity, the misplaced-key rules and the declared
/// `[[sources]]` shape — the same pure helpers, and the same decoder
/// ([`declared_sources`]), that the loader uses — and nothing that needs a
/// revision, a route or an approval. Everything else is deliberately post-save:
/// an accepted candidate may still fail to load, and `edit` says so with the file
/// already live.
#[cfg_attr(not(test), allow(dead_code))] // `config edit`'s pre-save check
pub(crate) fn check_project_candidate(paths: &ConfigPaths, bytes: &[u8]) -> Result<()> {
    let path = project_config_for_check(paths)?;
    let (_, document) = parse_toml_table(path, bytes)?;
    check_project_document(path, &document)?;
    // The same decoder the loader runs: entry shape, alias syntax and
    // duplication, lexical source paths. It opens no file, so a source whose
    // path does not exist yet is accepted here.
    let sources = declared_sources(paths, document.get("sources"), path)?;
    // The Dockerfile's spelling and its R5 collisions with those sources are
    // purely lexical too, so a pre-save check can decide them. Whether the file
    // exists, is a symlink or is UTF-8 is the load's answer, reported after the
    // save (R27).
    let raw = document.get("dockerfile").and_then(toml::Value::as_str);
    let dockerfile = declared_dockerfile(paths, raw, &sources, path)?;
    let runtime_hook = document
        .get("runtime_hook")
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);
    declared_runtime_hook(paths, runtime_hook, &sources, dockerfile.as_ref(), path)?;
    Ok(())
}

/// The config path a candidate check reports against. A candidate needs the
/// captured project the store has, because that is the base `~/` and `./` paths
/// in its own `[[sources]]` resolve against.
#[cfg_attr(not(test), allow(dead_code))] // `check_project_candidate`'s context
fn project_config_for_check(paths: &ConfigPaths) -> Result<&Path> {
    match &paths.project {
        Some(project) => Ok(project.config.as_path()),
        None => Err(anyhow!(
            "config: $HOME is unset, so there is no project config to check"
        )),
    }
}

/// Read, verify, decode, and validate a **non-default** `trust = true` source
/// (ADR-0076 R2.2/R2.3).
///
/// The whole route is walked from `/` and the file is opened `O_NOFOLLOW` from the
/// validated parent descriptor, so no repository-controlled ancestor, symlink or
/// spellable alias can redirect the read; then ADR-0040's checks run on the exact
/// descriptors before a byte is read, whatever the file declares.
fn read_trusted_source(
    entry: &crate::config_sources::SourceEntry,
    project: Option<&config_authority::VerifiedProject>,
    route: &crate::project_config::RouteAnchor,
    home: Option<&Path>,
    project_root: Option<&Path>,
    work: &mut ExpansionWork<MountPolicy>,
    budget: &mut SourceBytes,
) -> Result<(TierReport, TierContents, InertDeclarations)> {
    let path = entry.path();
    let opened_route =
        crate::project_config::open_trusted_source_route(path, entry.declared(), route)?;
    let (authorized, references) = config_authority::verify_trusted_source_at(
        path,
        opened_route.parent_dir,
        &opened_route.final_component,
    )
    .map_err(|error| project_tier_error(path, &error))?;
    let opened = opened_route.opened.ok_or_else(|| {
        anyhow!("internal: a trusted source route verified a symbolic link as a regular file")
    })?;
    check_not_self_source(project, opened.identity(), entry)?;
    let bytes = opened
        .read_bounded(MAX_CONFIG_FILE_BYTES)
        .map_err(|error| safe_anyhow_error("reading", path, &error))?;
    budget.charge(path, bytes.len())?;
    let (text, document) = parse_toml_table(path, &bytes)?;
    refuse_misplaced_root_only_keys(&document, path)?;
    refuse_non_project_dockerfile(&document, path)?;
    refuse_non_project_runtime_hook(&document, path)?;
    if document.contains_key("sources") {
        return Err(sources_refusal(path));
    }
    misplaced_sources(&document, entry.is_allowed())
        .map_err(|error| anyhow!("config: {}: {error}", crate::one_line::quoted_path(path)))?;
    let mut raw = decode_raw_config(path, text)?;
    let inert = if entry.is_allowed() {
        InertDeclarations::default()
    } else {
        record_inert(&mut raw)
    };
    let (report, contents) = build_tier(
        path,
        raw,
        TierAuthority::Trusted {
            authorized,
            references,
        },
        FileTierKind::Source(entry.alias()),
        home,
        project_root,
        work,
    )?;
    Ok((report, contents, inert))
}

/// Read, decode, and validate a file the project config sources with
/// `trust = false` (ADR-0076 R2.4): in-repo paths are legal, the final symlink is
/// followed through the confined walker, and #736 pins the exact bytes between
/// the read and any parse.
///
/// The order is the guarantee: one route read, charged to the shared source
/// budget; the self-source check on the opened descriptor; then the SHA-256 and
/// `pins.json` lookup; only an approved slice reaches UTF-8 validation, TOML
/// decoding, inert recording or adoption. An unapproved source is not parsed at
/// all, so malformed unapproved TOML reports pending rather than a parse error.
#[allow(clippy::too_many_arguments)] // the load seam's read context, unchanged from #748
fn read_source_tier(
    entry: &crate::config_sources::SourceEntry,
    project: &config_authority::VerifiedProject,
    approval: &mut dyn config_authority::ContentApprovalPolicy,
    route: &crate::project_config::RouteAnchor,
    boundary: Option<&crate::project_config::CheckoutBoundary>,
    home: Option<&Path>,
    project_root: Option<&Path>,
    work: &mut ExpansionWork<MountPolicy>,
    budget: &mut SourceBytes,
) -> Result<SourceReadOutcome> {
    let read = read_untrusted_bytes(entry, project, route, boundary, budget)?;
    let path = entry.path();
    match approval.check_untrusted_source(project, entry, read.scope, &read.bytes)? {
        config_authority::ContentApproval::Pending(pending) => {
            Ok(SourceReadOutcome::Pending(pending))
        }
        config_authority::ContentApproval::Approved(approved) => {
            let (text, document) = parse_toml_table(path, approved.bytes())?;
            refuse_misplaced_root_only_keys(&document, path)?;
            refuse_non_project_dockerfile(&document, path)?;
            refuse_non_project_runtime_hook(&document, path)?;
            if document.contains_key("sources") {
                return Err(sources_refusal(path));
            }
            misplaced_sources(&document, entry.is_allowed()).map_err(|error| {
                anyhow!("config: {}: {error}", crate::one_line::quoted_path(path))
            })?;
            let mut raw = decode_raw_config(path, text)?;
            let inert = if entry.is_allowed() {
                InertDeclarations::default()
            } else {
                record_inert(&mut raw)
            };
            let adopted = entry.is_allowed().then(|| approved.adopted_authority());
            let (report, contents) = build_tier(
                path,
                raw,
                TierAuthority::Source(adopted),
                FileTierKind::Source(entry.alias()),
                home,
                project_root,
                work,
            )?;
            Ok(SourceReadOutcome::Approved {
                tier: report,
                contents,
                inert,
                pin: Some(approved.pin().clone()),
                scope: Some(read.scope),
            })
        }
    }
}

/// Walk one `trust = false` route once, charge the bytes to the load's shared
/// budget, and refuse a source that is really the project config.
///
/// The budget is charged before the hash, the store lookup or any decoder sees
/// the bytes (D1: pinned bytes share `MAX_SOURCE_BYTES_TOTAL` with every other
/// source), and the self-source check compares the final descriptor identity
/// before any pin I/O.
fn read_untrusted_bytes(
    entry: &crate::config_sources::SourceEntry,
    project: &config_authority::VerifiedProject,
    route: &crate::project_config::RouteAnchor,
    boundary: Option<&crate::project_config::CheckoutBoundary>,
    budget: &mut SourceBytes,
) -> Result<crate::project_config::UntrustedSourceRead> {
    let read = crate::project_config::read_untrusted_source_route(
        entry,
        route,
        boundary,
        MAX_CONFIG_FILE_BYTES,
    )
    .map_err(|error| untrusted_read_error(project, &RouteSubject::source(entry), route, error))?;
    budget.charge(entry.path(), read.bytes.len())?;
    check_not_self_source(Some(project), read.identity, entry)?;
    Ok(read)
}

/// What one untrusted route refusal is about, in the words that differ between a
/// `[[sources]]` entry and the project's Dockerfile (ADR-0087 D6).
///
/// One renderer for both, so the confinement sentences cannot drift apart, and
/// the noun it carries keeps a Dockerfile refusal from calling itself a source.
struct RouteSubject {
    /// `sources[0] repo`, or the Dockerfile's fixed `dockerfile`.
    label: String,
    /// `source`, `dockerfile` or `runtime hook`, for the sentences that name
    /// the kind.
    noun: &'static str,
    path: std::path::PathBuf,
    spelled_relative: bool,
    /// The tail of the `not found` sentence, after `"{path}: not found; "`.
    not_found: String,
    /// The largest accepted read for this subject, echoed by the oversize arm.
    max_bytes: u64,
    /// The subject phrase after `agent-vm does not follow one for `.
    final_symlink_subject: &'static str,
    /// The remedy after the em dash in the final-symlink arm.
    final_symlink_remedy: &'static str,
}

impl RouteSubject {
    fn source(entry: &crate::config_sources::SourceEntry) -> Self {
        Self {
            label: format!("{} {}", entry.declared(), entry.alias()),
            noun: "source",
            path: entry.path().to_path_buf(),
            spelled_relative: entry.is_spelled_relative(),
            not_found: format!(
                "the project config sources it as {} {}",
                entry.declared(),
                entry.alias()
            ),
            max_bytes: MAX_CONFIG_FILE_BYTES,
            final_symlink_subject: "a source",
            final_symlink_remedy: "name the file it points to",
        }
    }

    fn dockerfile(path: &Path, spelled_relative: bool) -> Self {
        Self {
            label: "dockerfile".to_owned(),
            noun: "dockerfile",
            path: path.to_path_buf(),
            spelled_relative,
            not_found: "the project config names it as its dockerfile".to_owned(),
            max_bytes: MAX_CONFIG_FILE_BYTES,
            final_symlink_subject: "a Dockerfile",
            final_symlink_remedy: "name the file it points to",
        }
    }

    fn runtime_hook(path: &Path) -> Self {
        Self {
            label: "runtime hook".to_owned(),
            noun: "runtime hook",
            path: path.to_path_buf(),
            spelled_relative: false,
            not_found: "the project config sets runtime_hook = true for this fixed hook".to_owned(),
            max_bytes: crate::config_pins::MAX_RUNTIME_HOOK_BYTES,
            final_symlink_subject: "the runtime hook",
            final_symlink_remedy: "replace it with a regular file",
        }
    }
}

/// Render one untrusted route refusal, naming the project config, the subject and
/// its path, and nothing the walker did not already publish.
///
/// A relative spelling that leaves the project gets its own refusal (D9): its
/// spelling is a statement about the checkout, so leaving it is not an external
/// read. The checkout wording is kept for an absolute route that entered the
/// boundary and then left it.
fn untrusted_read_error(
    project: &config_authority::VerifiedProject,
    subject: &RouteSubject,
    route: &crate::project_config::RouteAnchor,
    error: crate::project_config::UntrustedReadError,
) -> anyhow::Error {
    use crate::project_config::UntrustedReadError;
    let project_config = crate::one_line::quoted_path(project.path());
    let RouteSubject {
        label,
        noun,
        path,
        spelled_relative,
        not_found,
        max_bytes,
        final_symlink_subject,
        final_symlink_remedy,
    } = subject;
    let noun = *noun;
    let path = crate::one_line::quoted_path(path);
    match error {
        UntrustedReadError::NotFound => anyhow!("config: {path}: not found; {not_found}"),
        UntrustedReadError::EscapesCheckout
            if relative_spelling_leaves_root(*spelled_relative, subject.path.as_path(), route) =>
        {
            anyhow!(
                "config: {project_config}: {label} {path}: a relative {noun} path stays \
             inside the project directory; the file outside it must be named with an absolute or \
             ~/ path in the project config"
            )
        }
        UntrustedReadError::EscapesCheckout => anyhow!(
            "config: {project_config}: {label} {path}: checkout {noun} resolves outside \
             the project directory; refusing to read it (use an explicit absolute or ~/ path in \
             the project config if you intend to read a host file outside the checkout)"
        ),
        UntrustedReadError::RootReplaced => anyhow!(
            "config: {project_config}: {label} {path}: the path changed while it was \
             being read: a directory in the route, or the project directory, was replaced; \
             refusing to read it — rerun the command"
        ),
        UntrustedReadError::CheckoutHardLinked(links) => anyhow!(
            "config: {project_config}: {label} {path}: checkout {noun} has {links} \
             hard links, so a second name could be outside the project directory; refusing to \
             read it"
        ),
        UntrustedReadError::TooLarge => anyhow!(
            "config: {project_config}: {label} {path}: the {noun} is larger than \
             {max_bytes} byte(s); refusing to read it"
        ),
        UntrustedReadError::NotRegular => anyhow!(
            "config: {project_config}: {label} {path}: the {noun} is not a regular \
             file; refusing to read it"
        ),
        // ADR-0087 D6: a Dockerfile is named by its own path, so the walk refuses
        // a final symlink and says what to write instead. A source route follows
        // the link, so this arm is unreachable for one.
        UntrustedReadError::FinalSymlink => anyhow!(
            "config: {project_config}: {label} {path}: a symbolic link; agent-vm does not \
             follow one for {final_symlink_subject} — {final_symlink_remedy}"
        ),
        UntrustedReadError::Io(error) => {
            safe_anyhow_error("reading", subject.path.as_path(), &error)
        }
    }
}

/// Whether a relative entry's own spelling walks out of the captured root with
/// `..`, as opposed to a symlink target doing so (D9).
///
/// Only the lexical-suffix case is D9's: the user wrote a path about the
/// checkout and it left. A relative symlink whose *target* is outside keeps the
/// checkout refusal, because the entry itself claimed nothing outside.
fn relative_spelling_leaves_root(
    spelled_relative: bool,
    path: &Path,
    route: &crate::project_config::RouteAnchor,
) -> bool {
    let crate::project_config::RouteAnchor::Captured { root, .. } = route else {
        return false;
    };
    if !spelled_relative {
        return false;
    }
    path.strip_prefix(root).is_ok_and(|suffix| {
        matches!(
            suffix.components().next(),
            Some(std::path::Component::ParentDir)
        )
    })
}

/// The 64-key store bound and every declared `trust = false` key, checked before
/// any untrusted file is opened.
///
/// A path that cannot be a pin key is refused here with R7's text, before
/// `pins.json` is touched. The returned set is what `pins_cmd` hands to
/// `CommitBatch::retained_keys`, so a full store never evicts a live key.
fn declared_pin_keys(
    entries: &[crate::config_sources::SourceEntry],
    dockerfile: Option<&crate::config_pins::PinRecordKey>,
    runtime_hook: Option<&crate::config_pins::PinRecordKey>,
    project_config: Option<&Path>,
) -> Result<std::collections::BTreeSet<crate::config_pins::PinRecordKey>> {
    use crate::config_pins::{MAX_PINNED_KEYS, PinKey, PinRecordKey};
    let untrusted: Vec<&crate::config_sources::SourceEntry> =
        entries.iter().filter(|entry| !entry.is_trusted()).collect();
    if untrusted.is_empty() && dockerfile.is_none() && runtime_hook.is_none() {
        return Ok(std::collections::BTreeSet::new());
    }
    let project_config = project_config
        .ok_or_else(|| anyhow!("internal: pinned files without a project config path"))?;
    let quoted = crate::one_line::quoted_path(project_config);
    // The Dockerfile and runtime-hook records count against the same bound as
    // every source: a full store must not become fuller because one record is
    // the project's own.
    let declared =
        untrusted.len() + usize::from(dockerfile.is_some()) + usize::from(runtime_hook.is_some());
    if declared > MAX_PINNED_KEYS {
        let kinds = if runtime_hook.is_some() {
            "trust = false sources, the dockerfile and the runtime hook"
        } else {
            "trust = false sources and the dockerfile"
        };
        return Err(anyhow!(
            "config: {quoted}: declares {declared} pinned files ({kinds}), which exceeds the \
             limit of {MAX_PINNED_KEYS} pinned files per project; remove unused sources or \
             consolidate them",
        ));
    }
    let mut keys = std::collections::BTreeSet::new();
    for entry in untrusted {
        let key = PinKey::for_source(entry.path()).map_err(|refusal| {
            anyhow!(
                "config: {quoted}: {}: {}",
                entry.declared(),
                refusal.clause()
            )
        })?;
        keys.insert(PinRecordKey::source(key));
    }
    if let Some(dockerfile) = dockerfile {
        keys.insert(dockerfile.clone());
    }
    if let Some(runtime_hook) = runtime_hook {
        keys.insert(runtime_hook.clone());
    }
    Ok(keys)
}

/// The project config's `dockerfile` declaration, validated but not yet read.
///
/// Pure over the captured route and the declared sources: it opens no file, so
/// `config edit`'s pre-save check runs the same spelling and collision rules the
/// load will.
struct DeclaredDockerfile {
    key: crate::config_pins::PinRecordKey,
    path: PathBuf,
    /// Whether the declaration was relative to the captured checkout. Kept for
    /// the walker's refusal wording; the route is read lexically either way.
    spelled_relative: bool,
}

impl DeclaredDockerfile {
    /// The purpose-qualified record this declaration pins.
    ///
    /// Measured here, once, so no later constructor has to turn a path into a
    /// key: a path no record could name (too long, control character) is a
    /// classified declaration refusal ([`KeyRefusal`]), not a panic.
    fn record_key(&self) -> &crate::config_pins::PinRecordKey {
        &self.key
    }
}

/// Validate the project config's `dockerfile` against the route and the declared
/// sources (ADR-0087 R4/R5), opening nothing.
fn declared_dockerfile(
    paths: &ConfigPaths,
    raw: Option<&str>,
    sources: &crate::config_sources::DeclaredSources,
    project_config: &Path,
) -> Result<Option<DeclaredDockerfile>> {
    use crate::config_sources::{ResolveContext, resolve_pinned_path};

    let Some(raw) = raw else {
        return Ok(None);
    };
    let quoted = crate::one_line::quoted_path(project_config);
    let Some(project) = &paths.project else {
        return Err(sources_unresolvable(project_config));
    };
    let crate::project_config::RouteAnchor::Captured { home, root, .. } = &project.route else {
        return Err(sources_unresolvable(project_config));
    };
    let spelled = resolve_pinned_path(
        raw,
        &ResolveContext {
            project_config: &project.config,
            home,
            project_root: root,
        },
    )
    .map_err(|clause| anyhow!("config: {quoted}: dockerfile: {clause}"))?;
    // R5: the two consents are separate, so the two files must be. Lexical
    // comparison only: a same-inode Dockerfile beside a differently spelled
    // source is the walked read's business, not a consent question.
    if let Some(entry) = sources.by_path(&spelled.path) {
        return Err(anyhow!(
            "config: {quoted}: dockerfile: this file is already sourced by {}; a Dockerfile and a \
             config source need separate files",
            entry.declared()
        ));
    }
    if spelled.path == project_config {
        return Err(anyhow!(
            "config: {quoted}: dockerfile: this file is the project config; a Dockerfile and the \
             config that names it must be different files"
        ));
    }
    // R4's record bound: a path no pin record could name is refused here, with a
    // fixed clause, so `record_key` never has to decide it (and never panics).
    let key = crate::config_pins::PinKey::normalized(&spelled.path).map_err(|refusal| {
        anyhow!(
            "config: {quoted}: dockerfile: {}",
            refusal.dockerfile_clause()
        )
    })?;
    Ok(Some(DeclaredDockerfile {
        key: crate::config_pins::PinRecordKey::dockerfile(key),
        path: spelled.path,
        spelled_relative: spelled.spelled_relative,
    }))
}

/// The project config's fixed runtime-hook declaration, validated but not yet
/// read (#804 R2).
struct DeclaredRuntimeHook {
    key: crate::config_pins::PinRecordKey,
    path: PathBuf,
}

impl DeclaredRuntimeHook {
    fn record_key(&self) -> &crate::config_pins::PinRecordKey {
        &self.key
    }
}

/// Validate the fixed `<project root>/.agent-vm.runtime.sh` path against the
/// captured route, declared sources and Dockerfile, opening nothing (#804 R2).
fn declared_runtime_hook(
    paths: &ConfigPaths,
    enabled: bool,
    sources: &crate::config_sources::DeclaredSources,
    dockerfile: Option<&DeclaredDockerfile>,
    project_config: &Path,
) -> Result<Option<DeclaredRuntimeHook>> {
    if !enabled {
        return Ok(None);
    }
    let quoted = crate::one_line::quoted_path(project_config);
    let Some(project) = &paths.project else {
        return Err(anyhow!(
            "config: {quoted}: runtime_hook: cannot be resolved without a captured project"
        ));
    };
    let crate::project_config::RouteAnchor::Captured { root, .. } = &project.route else {
        return Err(anyhow!(
            "config: {quoted}: runtime_hook: cannot be resolved without a captured project"
        ));
    };
    let path = root.join(crate::config_pins::RUNTIME_HOOK_FILE);
    if let Some(entry) = sources.by_path(&path) {
        return Err(anyhow!(
            "config: {quoted}: runtime_hook: this file is already sourced by {}; a runtime hook \
             and a config source need separate files",
            entry.declared()
        ));
    }
    if let Some(dockerfile) = dockerfile
        && dockerfile.path == path
    {
        return Err(anyhow!(
            "config: {quoted}: runtime_hook: this file is already the project dockerfile; a \
             runtime hook and the Dockerfile need separate files"
        ));
    }
    if path == project_config {
        return Err(anyhow!(
            "config: {quoted}: runtime_hook: this file is the project config; a runtime hook and \
             the config that enables it must be different files"
        ));
    }
    let key = crate::config_pins::PinKey::normalized(&path).map_err(|refusal| {
        anyhow!(
            "config: {quoted}: runtime_hook: {}",
            refusal.runtime_hook_clause()
        )
    })?;
    Ok(Some(DeclaredRuntimeHook {
        key: crate::config_pins::PinRecordKey::runtime_hook(key),
        path,
    }))
}

/// Read the declared Dockerfile once through the confined untrusted walk
/// (ADR-0087 R4/D6): no final symlink, at most 1 MiB charged to the load's shared
/// budget, and never a second read of the path.
fn read_project_dockerfile(
    declared: &DeclaredDockerfile,
    project: &config_authority::VerifiedProject,
    store: &crate::project_config::ProjectTierPaths,
    route: &crate::project_config::RouteAnchor,
    boundary: Option<&crate::project_config::CheckoutBoundary>,
    budget: &mut SourceBytes,
    revision: crate::config_pins::ProjectRevision,
) -> Result<crate::config_pins::ProjectDockerfile> {
    use crate::project_config::{FinalSymlink, UntrustedRoute};

    let subject = RouteSubject::dockerfile(&declared.path, declared.spelled_relative);
    let read = crate::project_config::read_untrusted_route(
        UntrustedRoute {
            path: &declared.path,
            spelled_relative: declared.spelled_relative,
            final_symlink: FinalSymlink::Refuse,
            retain_parent: true,
        },
        route,
        boundary,
        MAX_CONFIG_FILE_BYTES,
        |_| {},
    )
    .map_err(|error| untrusted_read_error(project, &subject, route, error))?;
    budget.charge(&declared.path, read.bytes.len())?;
    // R5 through an alias: the opened file may be the project config under
    // another spelling, which no lexical comparison can see.
    if read.identity == project.file_identity() {
        return Err(anyhow!(
            "config: {}: dockerfile {}: this file is the project config; a Dockerfile and the \
             config that names it must be different files",
            crate::one_line::quoted_path(&store.config),
            crate::one_line::quoted_path(&declared.path)
        ));
    }
    std::str::from_utf8(&read.bytes).map_err(|_| {
        anyhow!(
            "config: {}: dockerfile {}: not valid UTF-8; agent-vm reviews a Dockerfile as text",
            crate::one_line::quoted_path(&store.config),
            crate::one_line::quoted_path(&declared.path)
        )
    })?;
    let Some(context) = read.parent else {
        return Err(anyhow!(
            "internal: the Dockerfile route retained no parent descriptor"
        ));
    };
    Ok(crate::config_pins::ProjectDockerfile::new(
        crate::config_pins::dockerfile::ProjectDockerfileParts {
            config: store.config.clone(),
            store: store.clone(),
            key: declared.key.clone(),
            path: declared.path.clone(),
            scope: read.scope,
            bytes: read.bytes,
            context,
            context_identity: read.parent_identity,
            revision,
            declared: crate::config_pins::DeclaredPinInventory::default(),
            retained_keys: std::collections::BTreeSet::new(),
        },
    ))
}

/// Read the fixed project runtime hook once through the confined untrusted
/// walk (#804 R2): no final symlink, at most 16 KiB charged to the shared
/// budget, valid UTF-8 with no NUL, and never the project config's inode.
fn read_project_runtime_hook(
    declared: &DeclaredRuntimeHook,
    project: &config_authority::VerifiedProject,
    store: &crate::project_config::ProjectTierPaths,
    route: &crate::project_config::RouteAnchor,
    boundary: Option<&crate::project_config::CheckoutBoundary>,
    budget: &mut SourceBytes,
) -> Result<Option<crate::config_pins::ProjectRuntimeHook>> {
    use crate::config_pins::MAX_RUNTIME_HOOK_BYTES;
    use crate::project_config::{FinalSymlink, UntrustedReadError, UntrustedRoute};

    // An absent hook has no bytes to pin; one no-follow lstat avoids walking
    // the route (and its parent-mtime checkpoint) just to learn it is absent.
    if matches!(
        crate::config_pins::probe_runtime_hook(route),
        crate::config_pins::IgnoredRuntimeHookProbe::Absent
    ) {
        return Ok(None);
    }
    let subject = RouteSubject::runtime_hook(&declared.path);
    let read = match crate::project_config::read_untrusted_route(
        UntrustedRoute {
            path: &declared.path,
            spelled_relative: false,
            final_symlink: FinalSymlink::Refuse,
            retain_parent: false,
        },
        route,
        boundary,
        MAX_RUNTIME_HOOK_BYTES,
        |_| {},
    ) {
        Ok(read) => read,
        Err(UntrustedReadError::NotFound) => return Ok(None),
        Err(error) => return Err(untrusted_read_error(project, &subject, route, error)),
    };
    budget.charge(&declared.path, read.bytes.len())?;
    if read.identity == project.file_identity() {
        return Err(anyhow!(
            "config: {}: runtime hook {}: this file is the project config; a runtime hook and the \
             config that enables it must be different files",
            crate::one_line::quoted_path(&store.config),
            crate::one_line::quoted_path(&declared.path)
        ));
    }
    let script = crate::config_pins::RuntimeHookScript::parse(&read.bytes).map_err(|error| {
        use crate::config_pins::runtime_hook::HookTextError;
        let detail = match error {
            HookTextError::NotUtf8 => {
                "not valid UTF-8; agent-vm reviews the runtime hook as shell text"
            }
            HookTextError::Nul => {
                "contains a NUL byte; agent-vm reviews the runtime hook as shell text and cannot \
                 safely carry a NUL byte"
            }
        };
        anyhow!(
            "config: {}: runtime hook {}: {detail}",
            crate::one_line::quoted_path(&store.config),
            crate::one_line::quoted_path(&declared.path)
        )
    })?;
    let hook =
        crate::config_pins::ProjectRuntimeHook::new(declared.path.clone(), read.scope, script)
            .map_err(|refusal| {
                anyhow!(
                    "config: {}: runtime_hook: {}",
                    crate::one_line::quoted_path(&store.config),
                    refusal.runtime_hook_clause()
                )
            })?;
    Ok(Some(hook))
}

/// The project config's read: the tier report and contents every tier shares, plus
/// the two fields only the project config may own, taken out of the raw config
/// after its verified read and before `build_tier`.
struct ProjectRead {
    report: TierReport,
    contents: TierContents,
    declared: ProjectDeclarations,
    /// `Some` when the file existed and passed ADR-0073's verification
    /// ([`config_authority::verify_project_at`], or [`config_authority::verify_project`] for a
    /// test tier with no captured root, whose read goes through `read_unchecked_pathname`),
    /// carrying its descriptor identity for the real self-source check.
    verified: Option<config_authority::VerifiedProject>,
    /// The identity and digest of the bytes this read decoded, for the review
    /// commit's revision fence (#739 finding 1).
    revision: Option<crate::config_pins::ProjectRevision>,
}

/// The project file's own sourcing and image fields. Both need the declared source
/// list to be interpreted, which only exists once this read has finished.
#[derive(Default)]
struct ProjectDeclarations {
    sources: Option<toml::Value>,
    image: Option<String>,
    /// The project config's `dockerfile`, taken out before `build_tier` for the
    /// same reason as `sources`: reading it needs the declared source list.
    dockerfile: Option<String>,
    /// #804: the host-managed opt-in for the fixed project runtime hook.
    runtime_hook: bool,
}

impl ProjectRead {
    fn absent(path: &Path) -> Self {
        let (report, contents) = absent_tier(path);
        Self {
            report,
            contents,
            declared: ProjectDeclarations::default(),
            verified: None,
            revision: None,
        }
    }

    fn unavailable() -> Self {
        let (report, contents) = unavailable_home_tier();
        Self {
            report,
            contents,
            declared: ProjectDeclarations::default(),
            verified: None,
            revision: None,
        }
    }
}

/// Resolve the project config's own `sources` value, or the implicit single
/// `home` source (ADR-0076 R1.1).
fn declared_sources(
    paths: &ConfigPaths,
    listed: Option<&toml::Value>,
    project_config: &Path,
) -> Result<crate::config_sources::DeclaredSources> {
    use crate::config_sources::{DeclaredSources, ResolveContext};

    let Some(raw) = listed else {
        return Ok(DeclaredSources::implicit(paths.user.as_deref()));
    };
    let Some(project) = &paths.project else {
        return Err(sources_unresolvable(project_config));
    };
    let crate::project_config::RouteAnchor::Captured { home, root, .. } = &project.route else {
        return Err(sources_unresolvable(project_config));
    };
    DeclaredSources::parse(
        raw,
        &ResolveContext {
            project_config: &project.config,
            home,
            project_root: root,
        },
    )
}

/// E13: a listed `sources` on a tier with no captured project — reachable only
/// through a hand-built test fixture.
fn sources_unresolvable(project_config: &Path) -> anyhow::Error {
    anyhow!(
        "config: {}: sources: cannot be resolved without a captured project",
        crate::one_line::quoted_path(project_config)
    )
}

/// The project config's `image`, classified as an OCI reference or an
/// `ALIAS:image` source selection (ADR-0074 D6/R9).
enum ProjectImage {
    Direct(ConfiguredImage),
    Source(crate::config_sources::SourceAlias),
}

fn classify_project_image(
    raw: Option<&str>,
    sources: &crate::config_sources::DeclaredSources,
    project_config: &Path,
) -> Result<Option<ProjectImage>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if let Some(alias) = crate::config_sources::image_alias(raw) {
        // Shape first, then declaration: falling back to OCI for an *undeclared*
        // alias would turn the typo `image = "rpeo:image"` into a pull of
        // `docker.io/library/rpeo:image`.
        if sources.by_alias(&alias).is_none() {
            return Err(anyhow!(
                "config: {}: image: names a source alias that sources does not declare; declare \
                 that source, or spell an image tagged \"image\" with its registry (for example \
                 docker.io/library/NAME:image)",
                crate::one_line::quoted_path(project_config)
            ));
        }
        return Ok(Some(ProjectImage::Source(alias)));
    }
    Ok(validate_image(Some(raw), project_config)?.map(ProjectImage::Direct))
}

/// Build the image tiers and the source rows (ADR-0076 R4.1/R5.2).
///
/// A project-side image either selects a source's own `image` or is a direct OCI
/// reference; the fallback is the first `allow = true` source in `[[sources]]`
/// order, so appending a source never hijacks an earlier one's boot image. Every
/// other declared image is reported, with what outranked it, for `doctor`.
fn resolve_images(
    project: Option<ProjectImage>,
    project_dockerfile: Option<crate::config_pins::ProjectDockerfile>,
    declared: &crate::config_sources::DeclaredSources,
    reads: &[SourceRead],
    project_config: Option<&Path>,
) -> Result<ConfiguredImages> {
    let project = match project {
        None => None,
        Some(ProjectImage::Direct(image)) => Some(image),
        Some(ProjectImage::Source(alias)) => {
            let file = project_config.ok_or_else(|| {
                anyhow!("internal: a source image selection without a project config")
            })?;
            let entry = declared
                .by_alias(&alias)
                .ok_or_else(|| anyhow!("internal: a source image selection was not classified"))?;
            let read = reads
                .iter()
                .find(|read| read.alias == alias)
                .ok_or_else(|| anyhow!("internal: a selected source was not read"))?;
            let image = match read.contents.image.as_ref() {
                Some(image) => image.clone(),
                None if *read.tier.status() == TierStatus::Absent => {
                    return Err(image_selection_missing(
                        file,
                        entry,
                        MissingImage::FileAbsent,
                    ));
                }
                None => {
                    return Err(image_selection_missing(
                        file,
                        entry,
                        MissingImage::DeclaresNone,
                    ));
                }
            };
            Some(image.authorized_by(&alias))
        }
    };
    let project = match (project, project_dockerfile) {
        (Some(_), Some(_)) => {
            return Err(anyhow!(
                "internal: the project config selected both an image and a dockerfile"
            ));
        }
        (Some(image), None) => Some(ProjectSlot::Image(image)),
        (None, Some(dockerfile)) => Some(ProjectSlot::Dockerfile(Box::new(dockerfile))),
        (None, None) => None,
    };
    // Only an image slot carries an `ALIAS:image` selection to attribute.
    let selected = match project.as_ref() {
        Some(ProjectSlot::Image(image)) => image.via(),
        Some(ProjectSlot::Dockerfile(_)) | None => None,
    };
    let project_is_set = project.is_some();
    // First-wins in `[[sources]]` order: the earlier entry keeps the fallback even
    // when a later one declares an identical image.
    let fallback_index = reads
        .iter()
        .position(|read| read.attributes.allow && read.contents.image.is_some());
    let mut source_images = Vec::new();
    let mut user = None;
    let mut user_overridden_by = None;
    let mut fallback = None;
    for (index, read) in reads.iter().enumerate() {
        let Some(image) = read.contents.image.as_ref() else {
            continue;
        };
        // `user:` keeps its pre-#748 meaning only while its source is `allow =
        // true`; an `allow = false` default user config renders as a source row.
        if read.is_default_user && read.attributes.allow {
            user = Some(image.clone());
        }
        // Shown on the `project:` row instead, as an `ALIAS:image` selection.
        if selected == Some(&read.alias) {
            continue;
        }
        let status = if !read.attributes.allow {
            SourceImageStatus::Inert
        } else if project_is_set {
            SourceImageStatus::OverriddenByProject
        } else if fallback_index == Some(index) {
            SourceImageStatus::SelectedFallback
        } else {
            let winner = &reads[fallback_index.expect("an allowed image has a fallback")];
            SourceImageStatus::OverriddenBySource(winner.alias.clone())
        };
        if let SourceImageStatus::SelectedFallback = status {
            fallback = Some(FallbackImage {
                alias: read.alias.clone(),
                image: image.clone(),
                is_default_user_config: read.is_default_user,
            });
        }
        if read.is_default_user
            && read.attributes.allow
            && let SourceImageStatus::OverriddenBySource(winner) = &status
        {
            user_overridden_by = Some(winner.clone());
        }
        // The `user:` row already shows an `allow = true` default user config's
        // image, so it is not repeated as a source row. Every other declared image
        // is reported with what outranked it.
        if !(read.is_default_user && read.attributes.allow) {
            source_images.push(SourceImageReport {
                alias: read.alias.clone(),
                image: image.clone(),
                status,
            });
        }
    }
    Ok(ConfiguredImages {
        user,
        user_overridden_by,
        fallback,
        project,
        source_images,
    })
}

/// Why an `ALIAS:image` selection resolved to no image.
enum MissingImage {
    /// The file exists but declares no `image` key.
    DeclaresNone,
    /// The trusted file does not exist at all.
    FileAbsent,
}

/// I2: the project config selected a source that cannot supply an image.
fn image_selection_missing(
    project_config: &Path,
    entry: &crate::config_sources::SourceEntry,
    why: MissingImage,
) -> anyhow::Error {
    let ending = match why {
        MissingImage::DeclaresNone => "but that file declares no image",
        MissingImage::FileAbsent => "but that file does not exist",
    };
    anyhow!(
        "config: {}: image: selects the image of {}, {ending}",
        crate::one_line::quoted_path(project_config),
        entry.declared(),
    )
}

pub(crate) fn project_tier_error(
    path: &Path,
    error: &config_authority::UntrustedConfig,
) -> anyhow::Error {
    anyhow!("config: {}: {error}", crate::one_line::quoted_path(path))
}

/// Interpret and validate one tier's parsed bytes, given what its measured read
/// established. Shared by every tier so validation, provenance and diagnostics
/// cannot drift between them.
///
/// The tier's *adoption* decision is already made: an `allow = false` source's
/// top-level `mounts` and `[network]` were dropped by its reader (and recorded
/// inert), so a remaining key here is always one this tier may adopt, and its
/// authority token must exist (ADR-0076 R3/R4).
fn build_tier(
    path: &Path,
    raw: RawConfig,
    authority: TierAuthority<'_>,
    kind: FileTierKind<'_>,
    home: Option<&Path>,
    project_root: Option<&Path>,
    work: &mut ExpansionWork<MountPolicy>,
) -> Result<(TierReport, TierContents)> {
    // ADR-0076: flat sourcing. `read_project_tier` has already taken the project's
    // own `sources`, so a remaining key is a sourced file's own.
    if raw.sources.is_some() {
        return Err(sources_refusal(path));
    }
    let tool_mount_values: Vec<config_mounts::ToolMountValue<'_>> = raw
        .tools
        .iter()
        .enumerate()
        .filter_map(|(declaration, tool)| {
            tool.mounts
                .as_ref()
                .map(|value| config_mounts::ToolMountValue { declaration, value })
        })
        .collect();
    let (authorized, reference_trust) = match &authority {
        TierAuthority::User {
            authorized,
            references,
        } => (
            authorized.as_ref(),
            // The same read's verdict for a CLI egress reference, which argv
            // parsing learns about only after this read is gone (ADR-0059).
            Some(references.clone()),
        ),
        TierAuthority::Trusted {
            authorized,
            references,
        } => (Some(authorized), Some(references.clone())),
        TierAuthority::Project(authorized) => (Some(authorized), None),
        // A `trust = false` source has no measured verdict of its own: its only
        // authority is an approved-content token, which is not a `ReferenceTrust`.
        TierAuthority::Source(_) => (None, None),
    };
    // ADR-0076 R3/R4: the adopted top-level keys' token. `Source` has one only
    // when a content policy approved its bytes.
    let adopted: Option<config_authority::AdoptedAuthority<'_>> = match &authority {
        TierAuthority::Source(adopted) => *adopted,
        _ => authorized.map(config_authority::AdoptedAuthority::from_verified),
    };
    let parsed_network = match raw.network.as_ref() {
        Some(value) => {
            // A present field always produced a token (presence *is* the
            // trigger), so this arm cannot be reached with `None`. Refusing
            // rather than skipping keeps that invariant load-bearing: dropping
            // the grants a file declares must never be the quiet outcome.
            let Some(adopted) = adopted.as_ref() else {
                return Err(anyhow!(
                    "config: {}: [network]: authority was not measured",
                    crate::one_line::quoted_path(path)
                ));
            };
            Some(
                user_network::from_authorized_value(adopted, value, reference_policy(kind))
                    .map_err(|error| {
                        anyhow!("config: {}: {error}", crate::one_line::quoted_path(path))
                    })?,
            )
        }
        None => None,
    };
    // #738 P3: sets are legal declarations in every tier. They grant nothing by
    // themselves — a set is selected by `--mount set:NAME`, a project or tool
    // list, a nested entry, or nothing at all — and only the built-in catalog
    // still refuses them by presence (`refuse_builtin_authority`).
    let mut parsed_sets = match raw.egress_sets.as_ref() {
        Some(value) => {
            // One token-free declaration parser for every tier: a set declaration
            // grants nothing, so the file's own read — the verified one, or the
            // pin that approved its bytes — is the gate. Presence *is* the
            // trigger, so dropping definitions a file declares must never be the
            // quiet outcome.
            Some(
                egress_reference::parse_egress_sets(value, reference_policy(kind)).map_err(
                    |error| anyhow!("config: {}: {error}", crate::one_line::quoted_path(path)),
                )?,
            )
        }
        None => None,
    };
    // Only the *user* tier's tool `mounts` are authority (#735): a project or
    // sourced file's are inert declarations parsed by
    // `parse_declared_tool_mounts` below, with no verified read of their own — the
    // project store is verified separately (ADR-0073) and a `trust = false` file
    // is pinned before decoding (#736). Demanding the ADR-0040 token for them here
    // would refuse a shape the project tier is now allowed to declare.
    let tool_mounts_need_a_token =
        matches!(kind, FileTierKind::User(_)) && !tool_mount_values.is_empty();
    let mut mounts = None;
    let mut adopted_mounts = None;
    let mut declared_mounts = None;
    let mut pending_network: Option<user_network::ParsedUserNetwork> = None;
    if matches!(kind, FileTierKind::User(_)) {
        if raw.mounts.is_some() || raw.mount_sets.is_some() || tool_mounts_need_a_token {
            // One parser for all three fields: a sets-only file still needs the
            // verified token, because a `--mount set:NAME` may select one of its sets,
            // and a file whose only mount field is inside a tool must still be
            // parsed here or its declarations would reach `validate_tools`
            // unparsed.
            let Some(authorized) = authorized else {
                return Err(anyhow!(
                    "config: {}: mounts: authority was not measured",
                    crate::one_line::quoted_path(path)
                ));
            };
            let parsed = config_mounts::from_verified_value(
                authorized,
                config_mounts::MountValues {
                    defaults: raw.mounts.as_ref(),
                    sets: raw.mount_sets.as_ref(),
                    tools: &tool_mount_values,
                },
                home,
                project_root,
                // Every sourced file — this user file included — resolves a set
                // reference inside itself and refuses a qualified one (AC3).
                ReferencePolicy::SameFile,
                work,
            )
            .map_err(|error| anyhow!("config: {}: {error}", crate::one_line::quoted_path(path)))?;
            // The defaults also join the cross-file merge as one contribution, so
            // a project config or another `allow = true` source can be bound
            // beside them (ADR-0076 R4.2). A file that declared no `mounts` key
            // contributes nothing.
            if raw.mounts.is_some() {
                adopted_mounts = parsed.defaults().cloned();
            }
            mounts = Some(parsed);
        }
    } else if matches!(kind, FileTierKind::Project) {
        // #738 B3.1 (E4, E5, E7): the project's lists and its own set definitions
        // are parsed and their own bytes decided here — entry syntax, direct
        // normalization, the direct–direct claim, the set names and the local
        // edges between them — but every foreign `set:` reference stays
        // unresolved. Answering one against a file whose content is not yet
        // approved would decide access from unapproved bytes, so the lookup moves
        // after the reads (G3, G11).
        if raw.mounts.is_some() || raw.mount_sets.is_some() || !tool_mount_values.is_empty() {
            declared_mounts = Some(
                config_mounts::ProjectMounts::parse(
                    path,
                    config_mounts::MountValues {
                        defaults: raw.mounts.as_ref(),
                        sets: raw.mount_sets.as_ref(),
                        tools: &tool_mount_values,
                    },
                    config_mounts::host_syntax(home, project_root),
                    work,
                )
                .map_err(|error| {
                    anyhow!("config: {}: {error}", crate::one_line::quoted_path(path))
                })?,
            );
        }
    } else if matches!(kind, FileTierKind::Source(_)) {
        // #738 P3: one tokenless parse for a sourced file's whole mount
        // configuration. Its sets, its own `set:NAME` references and each tool's
        // list are bound by the same binder as the verified user file's, with a
        // **same-file** policy: a reference resolves inside this file and a
        // qualified spelling is refused (AC3). An `allow = false` source's
        // top-level `mounts` is already gone (`record_inert`), so a reference
        // there is inert rather than refused.
        if raw.mounts.is_some() || raw.mount_sets.is_some() || !tool_mount_values.is_empty() {
            let parsed = config_mounts::from_source_value(
                path,
                config_mounts::MountValues {
                    defaults: raw.mounts.as_ref(),
                    sets: raw.mount_sets.as_ref(),
                    tools: &tool_mount_values,
                },
                home,
                project_root,
                work,
            )
            .map_err(|error| anyhow!("config: {}: {error}", crate::one_line::quoted_path(path)))?;
            if raw.mounts.is_some() {
                adopted_mounts = parsed.defaults().cloned();
            }
            mounts = Some(parsed);
        }
    }
    let image = validate_image(raw.image.as_deref(), path)?;
    // A sourced file's tool `mounts` are parsed here, with zero host-path I/O and
    // charged to the load's one counter. #749 makes them active: the declaration
    // is the authority, so the tool's own launch selects them like any user-tier
    // tool's. The built-in tier's refusal already fired by presence.
    //
    // The project is the exception (G4): its tool lists live in
    // `ProjectMounts`, which answers their `set:` references only after the
    // reads, so they cannot be attached here.
    let tool_lists = match mounts.as_mut() {
        Some(mounts) => mounts.take_tool_lists(),
        None => config_mounts::ToolMountLists::empty(),
    };
    // G4/G11: the project's tools are validated in place but finished only once
    // its own lists have been bound, against the project's own declarations — by
    // name, and never against an empty catalog or a source's set.
    let (tools, drafts) = if matches!(kind, FileTierKind::Project) {
        (
            Vec::new(),
            validate_tool_drafts(raw.tools, kind.origin(path))?,
        )
    } else {
        (
            validate_tools(raw.tools, kind.origin(path), tool_lists)?,
            Vec::new(),
        )
    };
    let declared_tools = if drafts.is_empty() {
        tools.len()
    } else {
        drafts.len()
    };
    // #749: the two grant fields. `default_tools` is accepted wherever a launch
    // can be configured; `use_tools` is the project's own choice, refused by the
    // other tiers here — the embedded catalog included, through
    // `refuse_builtin_authority`.
    let default_tools = validate_default_tools(raw.default_tools, kind, path)?;
    let use_tools = validate_use_tools(raw.use_tools, kind, path)?;
    // #738: the two set-choice keys. Grammar and duplicates now; existence after
    // the reads, where every holder is known (the scope's constructor).
    let use_mounts = validate_use_sets(raw.use_mounts, SetKey::Mounts, kind, path)?;
    let use_egress = validate_use_sets(raw.use_egress, SetKey::Egress, kind, path)?;
    // This tier's own validated tools, before `merge` and from the same read as
    // the verdict: every namespace a `set:NAME` in `[network]` may resolve
    // against (ADR-0059, #738). A sourced file always has one — an empty table
    // answers "this file declares no set" and carries its verdict for a
    // qualified reference's check (A1). The project tier's table is compiled after
    // the reads and is never one of these (G11).
    let reference_tools = match &kind {
        FileTierKind::Project => None,
        _ => Some(match &reference_trust {
            Some(trust) => {
                EgressNamespace::new(trust.clone(), parsed_sets.take()).map_err(|error| {
                    anyhow!("config: {}: {error}", crate::one_line::quoted_path(path))
                })?
            }
            // An approved `trust = false` source: its read was the gate, and its
            // sets resolve inside itself alone (AC3).
            None => EgressNamespace::declared(path, parsed_sets.take()).map_err(|error| {
                anyhow!("config: {}: {error}", crate::one_line::quoted_path(path))
            })?,
        }),
    };
    let network = match parsed_network {
        Some(parsed) if matches!(kind, FileTierKind::Project) => {
            // Deferred with the rest of the project's lookups (G11). Syntax and
            // entry classification already happened in `from_authorized_value`.
            pending_network = Some(parsed);
            None
        }
        Some(parsed) => {
            // A sourced file — the default user config included — resolves a
            // `set:NAME` reference inside itself, and only there (AC3). A file
            // with no `[egress_sets]` namespace of its own (an approved-pin
            // `trust = false` source) answers no reference at all.
            let alias = match kind {
                FileTierKind::User(alias) | FileTierKind::Source(alias) => alias,
                FileTierKind::Project => {
                    unreachable!("the project's [network] is deferred above")
                }
            };
            let scope = reference_tools.as_ref().map(|namespace| {
                crate::egress_reference::ReferenceScope::SameFile { namespace, alias }
            });
            Some(parsed.resolve(scope).map_err(|error| {
                anyhow!("config: {}: {error}", crate::one_line::quoted_path(path))
            })?)
        }
        None => None,
    };

    Ok((
        TierReport {
            path: Some(path.to_path_buf()),
            status: TierStatus::Found { declared_tools },
        },
        TierContents {
            tools,
            default_tools,
            use_tools,
            use_mounts,
            use_egress,
            image,
            network,
            mounts,
            adopted_mounts,
            reference_tools,
            reference_trust,
            pending: matches!(kind, FileTierKind::Project).then(|| ProjectPending {
                mounts: declared_mounts.take(),
                tools: drafts,
                network: pending_network.take(),
                egress_sets: parsed_sets.take(),
            }),
        },
    ))
}

/// ADR-0076: flat sourcing. Only the project config decides which files a launch
/// reads, so any other tier that declares `sources` — `sources = []` included —
/// is refused by its presence alone.
fn sources_refusal(file: &Path) -> anyhow::Error {
    anyhow!(
        "config: {}: sources: only the project config may declare sources; a sourced file cannot \
         source another file",
        crate::one_line::quoted_path(file)
    )
}

/// ADR-0076 R3 (as amended by #738): sets are declarations, not grants, so they
/// are legal in every tier. Only the shipped templates — which may grant nothing
/// — still refuse them, by presence.
fn refuse_builtin_authority(raw: &RawConfig, path: &Path) -> Result<()> {
    if let Some(value) = raw.network.as_ref() {
        return Err(network_refusal(value, path, RefusingTier::BuiltIn));
    }
    if raw.default_tools.is_some() {
        return Err(default_tools_refusal(path, RefusingTier::BuiltIn));
    }
    if raw.use_tools.is_some() {
        return Err(use_tools_refusal(path));
    }
    if raw.use_mounts.is_some() {
        return Err(use_sets_refusal(path, SetKey::Mounts));
    }
    if raw.use_egress.is_some() {
        return Err(use_sets_refusal(path, SetKey::Egress));
    }
    if raw.mounts.is_some() {
        return Err(mounts_refusal(path, RefusingTier::BuiltIn));
    }
    if raw.mount_sets.is_some() {
        return Err(mount_sets_refusal(path));
    }
    if raw.egress_sets.is_some() {
        return Err(egress_sets_refusal(path));
    }
    if let Some(declaration) = raw.tools.iter().position(|tool| tool.mounts.is_some()) {
        return Err(tool_mounts_refusal(
            path,
            RefusingTier::BuiltIn,
            declaration,
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
#[allow(dead_code)] // the project and sourced arms are kept for their sentences
enum RefusingTier {
    Project,
    /// A file the project config sources (a `[mount_sets]`/`[egress_sets]`
    /// refusal is all that is left for this tier in #748).
    Source,
    BuiltIn,
}

/// A refused `[network]`, reported value-safely: the fixed setting names when the
/// value is a table, the bare table name otherwise (`network = 42`).
fn network_refusal(value: &toml::Value, file: &Path, tier: RefusingTier) -> anyhow::Error {
    let settings: Vec<_> = value
        .as_table()
        .map(|table| {
            user_network::SETTINGS
                .iter()
                .filter(|key| table.contains_key(**key))
                .map(|key| format!("network.{key}"))
                .collect()
        })
        .unwrap_or_default();
    let setting = if settings.is_empty() {
        "[network]".to_owned()
    } else {
        settings.join(", ")
    };
    let reason = match tier {
        RefusingTier::Project => "network access cannot be granted by the project config",
        RefusingTier::Source => "network access cannot be granted by a source that is not trusted",
        RefusingTier::BuiltIn => "network access cannot be granted by the built-in config",
    };
    anyhow!(
        "config: {}: {setting}: {reason}; use --allow-* launch flags, or [network] in the user config",
        crate::one_line::quoted_path(file)
    )
}

/// The `mounts` twin of [`network_refusal`], for the tiers that may not declare
/// one.
fn mounts_refusal(file: &Path, tier: RefusingTier) -> anyhow::Error {
    anyhow!(
        "config: {}: {}; use --mount launch options, or mounts in the user config",
        crate::one_line::quoted_path(file),
        mounts_refusal_reason(tier)
    )
}

/// The one sentence a non-user tier's mount refusal states, shared by the
/// top-level field and a tool's own so the two cannot drift.
fn mounts_refusal_reason(tier: RefusingTier) -> &'static str {
    match tier {
        RefusingTier::Project => "mounts cannot be declared by the project config",
        RefusingTier::Source => "mounts cannot be declared by a source that is not trusted",
        RefusingTier::BuiltIn => "mounts cannot be declared by the built-in config",
    }
}

/// A tool's own `mounts` field refused in a tier that may not declare mount
/// authority.
///
/// The subject is the numeric file/field pointer, never the tool's name: this is
/// decided before tool-name validation, so a malicious name cannot reach the
/// terminal through it.
fn tool_mounts_refusal(file: &Path, tier: RefusingTier, declaration: usize) -> anyhow::Error {
    anyhow!(
        "config: {}: tools[{declaration}].mounts: {}; use --mount launch options, or mounts in the \
         user config",
        crate::one_line::quoted_path(file),
        mounts_refusal_reason(tier)
    )
}

/// `[mount_sets]` in the shipped templates, which may declare nothing (#738 T23:
/// only that read still refuses sets).
fn mount_sets_refusal(file: &Path) -> anyhow::Error {
    anyhow!(
        "config: {}: mount_sets cannot be declared by the built-in config; declare sets in a \
         project or sourced config and select them with set:NAME",
        crate::one_line::quoted_path(file)
    )
}

/// The `[egress_sets]` twin of [`mount_sets_refusal`].
fn egress_sets_refusal(file: &Path) -> anyhow::Error {
    anyhow!(
        "config: {}: egress_sets cannot be declared by the built-in config; declare sets in a \
         project or sourced config and select them with set:NAME",
        crate::one_line::quoted_path(file)
    )
}

/// Validate one tier's top-level `image` into an [`ImageRef`]. The reason comes
/// from [`ImageRef::from_config`] and names no value, so untrusted config text
/// is never echoed (see the module's diagnostics policy).
fn validate_image(raw: Option<&str>, file: &Path) -> Result<Option<ConfiguredImage>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    match ImageRef::from_config(raw) {
        Ok(reference) => Ok(Some(ConfiguredImage {
            reference,
            file: file.to_path_buf(),
            via: None,
        })),
        Err(reason) => Err(anyhow!(
            "config: {}: image: {reason}",
            crate::one_line::quoted_path(file)
        )),
    }
}

/// Every shipped template, validated: the printer's inventory and the oracle the
/// tests compare a paste against. The runtime never reads this: [`builtin_shell`]
/// decodes the `shell` block alone (#750).
#[cfg(test)]
fn default_tools() -> Result<Vec<Tool>> {
    tools_from_builtin_text(DEFAULT_TOOLS_TOML)
}

/// The templates the no-argument print declares: every shipped one but
/// [`builtin_print::NAMED_ONLY`]. The oracle for a pasted starter.
#[cfg(test)]
fn starter_templates() -> Result<Vec<Tool>> {
    Ok(default_tools()?
        .into_iter()
        .filter(|tool| !builtin_print::NAMED_ONLY.contains(&tool.name()))
        .collect())
}

fn tools_from_builtin_text(text: &str) -> Result<Vec<Tool>> {
    let raw = builtin_raw_config(text)?;
    validate_tools(
        raw.tools,
        ToolOrigin::BuiltIn,
        config_mounts::ToolMountLists::empty(),
    )
}

/// The built-in text as raw declarations, through the deserialization and tier
/// refusal every built-in read applies. [`builtin_print`] starts here so the
/// printed declarations come through the same read, minus `validate_tools`:
/// printing re-emits raw declarations rather than re-deriving the validated
/// model, and a semantically invalid shipped declaration is a programming error
/// the launch and printer round-trip tests catch.
fn builtin_raw_config(text: &str) -> Result<RawConfig> {
    let path = Path::new("default-tools.toml");
    // The same two-stage order every file tier applies (ADR-0076 R4.2): flat
    // sourcing by presence first, then the authority refusal, then the placement
    // diagnostics, and only then the typed decode.
    let (text, document) = parse_toml_table(path, text.as_bytes())?;
    refuse_misplaced_root_only_keys(&document, path)?;
    refuse_non_project_dockerfile(&document, path)?;
    refuse_non_project_runtime_hook(&document, path)?;
    if document.contains_key("sources") {
        return Err(sources_refusal(path));
    }
    let raw = decode_raw_config(path, text)?;
    refuse_builtin_authority(&raw, path)?;
    misplaced_sources(&document, true)
        .map_err(|error| anyhow!("config: {}: {error}", crate::one_line::quoted_path(path)))?;
    Ok(raw)
}

fn discover_home() -> Result<Option<PathBuf>> {
    host_home_dir().map_err(|error| {
        anyhow!(
            "config: {error}; cannot locate {}",
            quoted_str(USER_CONFIG_RELATIVE)
        )
    })
}

/// `$HOME` as an absolute, non-empty path, or `None` when it is unset. The
/// single statement of agent-vm's `$HOME` discipline — a *set but empty* or
/// *relative* `$HOME` is a hard error rather than a silently wrong location —
/// shared by the user config path here, [`crate::secret_store`]'s inventory
/// path and [`crate::host_paths::state_root`]'s default. Callers add their own
/// context naming what could not be located.
pub(crate) fn host_home_dir() -> Result<Option<PathBuf>> {
    absolute_home_from(std::env::var_os("HOME").as_deref())
}

/// Pure core of [`host_home_dir`]: the discipline without the environment read,
/// so [`crate::host_paths::state_root`] can apply the same rule to the value it
/// already holds instead of restating it.
pub(crate) fn absolute_home_from(home: Option<&OsStr>) -> Result<Option<PathBuf>> {
    let Some(home) = home else {
        return Ok(None);
    };
    let home = PathBuf::from(home);
    if home.as_os_str().is_empty() {
        return Err(anyhow!("$HOME is set but empty"));
    }
    if !home.is_absolute() {
        return Err(anyhow!(
            "$HOME {} is not absolute",
            crate::one_line::quoted_path(&home)
        ));
    }
    Ok(Some(home))
}

// ---------------------------------------------------------------------------
// Merge and labels
// ---------------------------------------------------------------------------

/// The inputs one catalog build needs, as a named struct.
///
/// Three adjacent `Vec<Tool>` arguments would be transposable without the
/// compiler noticing, and they mean very different things (the user's own
/// declarations, the project config's, and each source's), so every field is
/// named at the call site.
struct CatalogInputs<'a> {
    user: Vec<Tool>,
    /// The default user config's own alias, so its definitions are also
    /// reachable as `<alias>:<name>` (`home` when implicitly sourced, #749).
    user_alias: crate::config_sources::SourceAlias,
    project: Vec<Tool>,
    /// Each non-default source's declarations, in `[[sources]]` order. The
    /// default user config's live in `user`.
    sources: Vec<Vec<Tool>>,
    project_file: Option<&'a Path>,
    /// The default user config's measured verdict, cloned into every definition
    /// it declares.
    user_trust: Option<crate::config_authority::ReferenceTrust>,
    /// The `default_tools` lists and the project's `use_tools` choices (#749).
    grants: DefaultContributions,
}

/// One `default_tools` entry: a bare tool name, or an explicit
/// `<alias>:<tool>` a **project** wrote to name one source's declaration
/// (#749 V6). The alias is `None` on every other tier.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DefaultEntry {
    /// `Some` for a qualified entry: it resolves against this source only.
    alias: Option<crate::config_sources::SourceAlias>,
    name: ToolName,
}

impl DefaultEntry {
    /// The spelling a refusal echoes: the qualified entry as the user wrote it.
    fn spelling(&self) -> String {
        match &self.alias {
            Some(alias) => format!("{}:{}", alias.as_str(), self.name.as_str()),
            None => self.name.as_str().to_owned(),
        }
    }
}

/// The `default_tools` lists one load contributes, in the order the effective
/// union reads them (#749): the project config's own list first, then each
/// `allow = true` source's in `[[sources]]` order.
///
/// The union is authored only: no shipped compatibility list contributes to it
/// (#750).
#[derive(Debug, Default)]
struct DefaultContributions {
    /// `Some` exactly when the project config wrote the key.
    project: Option<Vec<DefaultEntry>>,
    /// `(alias, entries)` per allowed source, in `[[sources]]` order.
    sources: Vec<(crate::config_sources::SourceAlias, Vec<DefaultEntry>)>,
    /// The project's qualified choices, which settle a bare name two files declare.
    use_tools: Vec<(crate::config_sources::SourceAlias, ToolName)>,
}

impl DefaultContributions {
    /// True when a readable config wrote `default_tools`, which is the one
    /// condition under which a direct command receives the grant (E5).
    fn authored_present(&self) -> bool {
        self.project.is_some() || !self.sources.is_empty()
    }
}

/// Label every declared definition, record the bare names nothing settles, and
/// note a project declaration that differs from a same-named one elsewhere
/// (#749).
///
/// Declaring a `[[tools]]` block *is* the authorization, so every definition is
/// a launch verb. What still has to be decided is the **bare** spelling: a
/// project-local definition wins it, the only definition of a name wins it, and
/// two or more sources leave it in conflict — each candidate keeps its qualified
/// `<alias>:<name>` verb, and the bare name is refused naming both.
///
/// Arena order is user, project, then each source in `[[sources]]` order. It is
/// the order a diagnostic names and nothing else.
fn catalog_names(inputs: CatalogInputs<'_>) -> Result<(ResolvedTools, Vec<ConfigConflict>)> {
    let CatalogInputs {
        user,
        user_alias,
        project,
        sources,
        project_file,
        user_trust,
        grants,
    } = inputs;

    let mut decls: Vec<Tool> = user;
    decls.extend(project);
    for file in sources {
        decls.extend(file);
    }
    // #750: the definitions are exactly what the readable tiers declare. Nothing
    // is prepended or appended behind them, and no readable declaration leaves
    // the catalog to the `shell` fallback `catalog_from_tools` appends.
    let definitions = decls;

    let mut names: Vec<LaunchSlot> = definitions
        .iter()
        .map(|tool| LaunchSlot {
            bare: None,
            qualified: qualified_spelling(tool, &user_alias),
            trust: match tool.origin() {
                ToolOrigin::User(_) => user_trust.clone(),
                _ => None,
            },
        })
        .collect();
    let mut by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (position, tool) in definitions.iter().enumerate() {
        by_name.entry(tool.name()).or_default().push(position);
    }
    let mut conflicts: Vec<ConfigConflict> = Vec::new();
    let mut name_conflicts: Vec<NameConflict> = Vec::new();
    for (name, candidates) in &by_name {
        let name = *name;
        let rank = |position: usize| bare_rank(definitions[position].origin());
        let best = candidates.iter().copied().map(rank).min().unwrap_or(1);
        let winners: Vec<usize> = candidates
            .iter()
            .copied()
            .filter(|position| rank(*position) == best)
            .collect();
        if let [winner] = winners.as_slice() {
            // The bare `shell` route belongs to a project entry or the shipped
            // fallback (E3). A user or sourced definition keeps its qualified
            // `<alias>:shell` spelling, so approving a source can never replace
            // the normal shell, and mere uniqueness is not enough.
            let claims_bare = name != SHELL_TOOL_NAME
                || matches!(
                    definitions[*winner].origin(),
                    ToolOrigin::Project(_) | ToolOrigin::BuiltIn
                );
            if claims_bare {
                names[*winner].bare = Some(name.to_owned());
            }
            // A project definition outranks a same-named one in the user config
            // or a source for the bare spelling. When the two differ, that is a
            // shadow `doctor` reports: the other definition is still launchable,
            // but not by this name.
            if matches!(definitions[*winner].origin(), ToolOrigin::Project(_)) {
                for loser in candidates
                    .iter()
                    .copied()
                    .filter(|position| position != winner)
                {
                    if definitions[*winner].same_definition(&definitions[loser]) {
                        continue;
                    }
                    conflicts.push(ConfigConflict {
                        tool: definitions[*winner].name.clone(),
                        winner_file: origin_file(definitions[*winner].origin()).to_path_buf(),
                        overridden_file: origin_file(definitions[loser].origin()).to_path_buf(),
                        fields: definitions[loser].differing_fields(&definitions[*winner]),
                    });
                }
            }
        } else {
            name_conflicts.push(NameConflict {
                name: name.to_owned(),
                file: project_file.map(Path::to_path_buf),
                candidates: winners
                    .iter()
                    .map(|position| {
                        let spelling = names[*position]
                            .qualified
                            .clone()
                            .unwrap_or_else(|| name.to_owned());
                        (spelling, definitions[*position].origin().clone())
                    })
                    .collect(),
            });
        }
    }
    // The effective `default_tools`, resolved here because this is the one place
    // every definition and every launch spelling is known (#749).
    let defaults =
        resolve_default_tools(&definitions, &by_name, &user_alias, &grants, project_file)?;
    drop(by_name);
    Ok((
        ResolvedTools {
            definitions,
            names,
            conflicts: name_conflicts,
            defaults,
        },
        conflicts,
    ))
}

/// Resolve the effective `default_tools` to arena positions (#749).
///
/// The union is the project config's list, then each `allow = true` source's in
/// `[[sources]]` order; a source's entries resolve **within that source**, while
/// a project entry resolves project-local first, then through the project's
/// `use_tools` choice, then by uniqueness across every other file, and otherwise
/// refuses naming both candidates. Only authored lists contribute: there is no
/// shipped compatibility list to prepend (#750).
///
/// Deduplication is by definition: one definition granted twice would fold its
/// facets twice.
fn resolve_default_tools(
    definitions: &[Tool],
    by_name: &BTreeMap<&str, Vec<usize>>,
    user_alias: &crate::config_sources::SourceAlias,
    grants: &DefaultContributions,
    project_file: Option<&Path>,
) -> Result<DefaultRoots> {
    // Every choice is validated here, whether or not a `default_tools` entry
    // happens to name the same tool: an entry no default consumes is still a
    // choice the project wrote, and ADR-0079/USAGE promise a config error when
    // it names no tool the source declares (V2).
    for (alias, chosen) in &grants.use_tools {
        resolve_use_tools_choice(alias, chosen, definitions, user_alias, project_file)?;
    }
    let mut all: Vec<DefinitionId> = Vec::new();
    let mut authored: Vec<DefinitionId> = Vec::new();
    if let Some(project) = grants.project.as_ref() {
        for entry in project {
            let id = resolve_project_default(
                entry,
                definitions,
                by_name,
                &grants.use_tools,
                user_alias,
                project_file,
            )?;
            if !authored.contains(&id) {
                authored.push(id);
            }
        }
    }
    for (alias, entries) in &grants.sources {
        for entry in entries {
            let id = resolve_source_default(alias, entry, definitions, user_alias)?;
            if !authored.contains(&id) {
                authored.push(id);
            }
        }
    }
    for id in &authored {
        if !all.contains(id) {
            all.push(*id);
        }
    }
    Ok(DefaultRoots {
        all,
        authored,
        authored_present: grants.authored_present(),
    })
}

/// The file a defaults diagnostic names when the entry came from the project
/// config, which is the only file that can settle it.
fn project_grants_file(project_file: Option<&Path>) -> String {
    match project_file {
        Some(file) => crate::one_line::quoted_path(file).to_string(),
        None => "the project config".to_owned(),
    }
}

/// Resolve one `use_tools` choice against the one source it names (#749).
///
/// Shared by the entry a bare default consumes and the unconditional walk that
/// validates every choice, so both refuse with the same sentence.
fn resolve_use_tools_choice(
    alias: &crate::config_sources::SourceAlias,
    name: &ToolName,
    definitions: &[Tool],
    user_alias: &crate::config_sources::SourceAlias,
    project_file: Option<&Path>,
) -> Result<DefinitionId> {
    definitions
        .iter()
        .position(|tool| {
            tool.name() == name.as_str()
                && origin_alias(tool.origin(), user_alias).as_ref() == Some(alias)
        })
        .map(DefinitionId)
        .ok_or_else(|| {
            anyhow!(
                "config: {}: use_tools: {} names no tool that source declares; a qualified \
                 choice needs both an alias the project sources and a tool that file declares",
                project_grants_file(project_file),
                quoted_str(&format!("{}:{}", alias.as_str(), name.as_str()))
            )
        })
}

/// Resolve one project `default_tools` entry: project-local, then the project's
/// own `use_tools` choice, then uniqueness across every other file (#749).
fn resolve_project_default(
    entry: &DefaultEntry,
    definitions: &[Tool],
    by_name: &BTreeMap<&str, Vec<usize>>,
    use_tools: &[(crate::config_sources::SourceAlias, ToolName)],
    user_alias: &crate::config_sources::SourceAlias,
    project_file: Option<&Path>,
) -> Result<DefinitionId> {
    let name = &entry.name;
    let candidates: &[usize] = by_name.get(name.as_str()).map_or(&[], Vec::as_slice);
    let file = project_grants_file(project_file);
    // 0. A qualified entry names one source, so it bypasses every bare-name
    //    rule below: no project-local shadow, no `use_tools`, no uniqueness
    //    guess (#749 V6).
    if let Some(alias) = entry.alias.as_ref() {
        return definition_of_alias(alias, name, definitions, user_alias).ok_or_else(|| {
            anyhow!(
                "config: {file}: default_tools: {} names no tool that source declares; a \
                 qualified entry resolves against the source it names",
                quoted_str(&entry.spelling())
            )
        });
    }
    // 1. The project's own declaration always wins the bare name, so it is what
    //    the project's `default_tools` means.
    if let Some(position) = candidates
        .iter()
        .copied()
        .find(|position| matches!(definitions[*position].origin(), ToolOrigin::Project(_)))
    {
        return Ok(DefinitionId(position));
    }
    // 2. The project's explicit choice settles the shorthand.
    if let Some((alias, _)) = use_tools.iter().find(|(_, chosen)| chosen == name) {
        return resolve_use_tools_choice(alias, name, definitions, user_alias, project_file);
    }
    let name = quoted_str(name.as_str());
    match candidates {
        // 3. Exactly one other file declares it.
        [only] => Ok(DefinitionId(*only)),
        [] => Err(anyhow!(
            "config: {file}: default_tools: {name} names no tool any readable config declares; \
             declare that tool, or remove the entry"
        )),
        // 4. Two or more: name both candidates and the one way to settle them.
        many => {
            let spellings: Vec<String> = many
                .iter()
                .map(|position| {
                    quoted_str(&default_spelling(
                        definitions[*position].name(),
                        definitions[*position].origin(),
                        user_alias,
                    ))
                })
                .collect();
            let origins: Vec<String> = many
                .iter()
                .map(|position| describe_origin(definitions[*position].origin()))
                .collect();
            Err(anyhow!(
                "config: {file}: default_tools: {name} is declared by {}; launch one as {}, or \
                 settle it with use_tools = [{}]",
                join_clauses(&origins, "and"),
                join_clauses(&spellings, "or"),
                spellings.first().cloned().unwrap_or_default(),
            ))
        }
    }
}

/// The spelling a defaults conflict names a candidate by: its qualified
/// `<alias>:<name>`, or its bare name for a project definition (which no alias
/// reaches).
fn default_spelling(
    name: &str,
    origin: &ToolOrigin,
    user_alias: &crate::config_sources::SourceAlias,
) -> String {
    match origin {
        ToolOrigin::User(_) => format!("{}:{}", user_alias.as_str(), name),
        ToolOrigin::Source { alias, .. } => format!("{}:{}", alias.as_str(), name),
        ToolOrigin::BuiltIn | ToolOrigin::Project(_) => name.to_owned(),
    }
}

/// The alias a definition is reachable by, if any: the user config's own alias or
/// a source's.
fn origin_alias(
    origin: &ToolOrigin,
    user_alias: &crate::config_sources::SourceAlias,
) -> Option<crate::config_sources::SourceAlias> {
    match origin {
        ToolOrigin::User(_) => Some(user_alias.clone()),
        ToolOrigin::Source { alias, .. } => Some(alias.clone()),
        ToolOrigin::BuiltIn | ToolOrigin::Project(_) => None,
    }
}

/// Resolve one source's `default_tools` entry within that source (#749): a
/// source may grant only what it declares itself.
fn resolve_source_default(
    alias: &crate::config_sources::SourceAlias,
    entry: &DefaultEntry,
    definitions: &[Tool],
    user_alias: &crate::config_sources::SourceAlias,
) -> Result<DefinitionId> {
    // `validate_default_tools` refuses a qualified entry outside the project
    // tier, so a source's list is bare by construction; its own alias is the
    // only source this lookup can reach.
    definition_of_alias(alias, &entry.name, definitions, user_alias).ok_or_else(|| {
        anyhow!(
            "config: default_tools: {} is not declared by source {}; a source may grant only \
             the tools it declares",
            quoted_str(entry.name.as_str()),
            alias.as_str()
        )
    })
}

/// The one definition a source alias declares under `name` (#749): the
/// alias-restricted lookup both a qualified project default and a source's own
/// list use, so neither can fall back to a bare-name rank.
fn definition_of_alias(
    alias: &crate::config_sources::SourceAlias,
    name: &ToolName,
    definitions: &[Tool],
    user_alias: &crate::config_sources::SourceAlias,
) -> Option<DefinitionId> {
    definitions
        .iter()
        .position(|tool| {
            tool.name() == name.as_str()
                && origin_alias(tool.origin(), user_alias).as_ref() == Some(alias)
        })
        .map(DefinitionId)
}

/// The rank of an origin for a **bare** name. The project config is this
/// project's own decision; a built-in is the synthesized `shell` fallback's
/// scope, which holds that one entry alone (#750). Every other file is a
/// source.
fn bare_rank(origin: &ToolOrigin) -> u8 {
    match origin {
        ToolOrigin::Project(_) | ToolOrigin::BuiltIn => 0,
        ToolOrigin::User(_) | ToolOrigin::Source { .. } => 1,
    }
}

/// The `<alias>:<name>` spelling a definition is always reachable by. The
/// default user config's alias is its `[[sources]]` name (`home` when implicit);
/// project and built-in definitions have none.
fn qualified_spelling(
    tool: &Tool,
    user_alias: &crate::config_sources::SourceAlias,
) -> Option<String> {
    match tool.origin() {
        ToolOrigin::User(_) => Some(format!("{}:{}", user_alias.as_str(), tool.name())),
        ToolOrigin::Source { alias, .. } => Some(format!("{}:{}", alias.as_str(), tool.name())),
        ToolOrigin::BuiltIn | ToolOrigin::Project(_) => None,
    }
}

/// Overlap ownership across one launch: two distinct tools may not claim the
/// same guest-HOME-relative location, nor an ancestor/descendant pair (linking
/// both would leave one path a dangling symlink and make the other
/// uncreatable). Called per launch closure inside the catalog fold
/// ([`resolve_provisioning`], and [`fold_defaults`] for the effective grant),
/// which is where a conflict between definitions selected together is caught,
/// including one reachable only through its qualified `<alias>:<name>` route; a
/// failure is a deferred catalog error. The compiled-in link list is
/// checked separately per tool in [`validate_persist`] (a load error), and the
/// launch's guest mount points are checked later during mount preparation
/// because the project path is not a config fact.
fn validate_persist_ownership<'a>(tools: impl IntoIterator<Item = &'a Tool>) -> Result<()> {
    // (path, tool) in catalog then declaration order, so the diagnostic names
    // the earlier claimant as "already claimed by" and the later tool as the
    // offender.
    let mut claimed: Vec<(&Path, &Tool)> = Vec::new();
    for tool in tools {
        for path in &tool.persist {
            for (existing_path, existing_tool) in &claimed {
                if !guest_paths_overlap(path.as_path(), existing_path) {
                    continue;
                }
                if *existing_path == path.as_path() {
                    return Err(anyhow!(
                        "config: guest persist path {} is claimed by tool {} ({}) and tool {} ({}); remove or rename one claim",
                        quoted_path(path.as_path()),
                        quoted_str(existing_tool.name.as_str()),
                        describe_origin(&existing_tool.origin),
                        quoted_str(tool.name.as_str()),
                        describe_origin(&tool.origin),
                    ));
                }
                return Err(anyhow!(
                    "config: guest persist path {} declared by tool {} ({}) overlaps {} claimed by tool {} ({}); one would shadow the other",
                    quoted_path(path.as_path()),
                    quoted_str(tool.name.as_str()),
                    describe_origin(&tool.origin),
                    quoted_path(existing_path),
                    quoted_str(existing_tool.name.as_str()),
                    describe_origin(&existing_tool.origin),
                ));
            }
            claimed.push((path.as_path(), tool));
        }
    }
    Ok(())
}

/// A tool's provenance for a declaration or persist-ownership diagnostic: the
/// tier label followed by the escaped, quoted declaring file. It is the sole
/// renderer of provenance in those messages — callers pass an origin, never a
/// pre-rendered file — so the named file can never disagree with the tier.
///
/// `BuiltIn` still names a file so declaration errors keep the
/// `default-tools.toml` they printed before the tier was added; the
/// persist-ownership diagnostics share this renderer and intentionally name it
/// too.
pub(crate) fn describe_origin(origin: &ToolOrigin) -> String {
    let tier = match origin {
        ToolOrigin::BuiltIn => "built-in defaults".to_owned(),
        ToolOrigin::User(_) => "user config".to_owned(),
        ToolOrigin::Project(_) => "project config".to_owned(),
        // The alias is validated lowercase ASCII, so it prints raw.
        ToolOrigin::Source { alias, .. } => format!("source {alias}"),
    };
    format!(
        "{tier} {}",
        crate::one_line::quoted_path(origin_file(origin))
    )
}

/// The declaring file a diagnostic names. `BuiltIn` stores no path because
/// there is exactly one built-in file; name it here, matching the string
/// [`default_tools`] passes to the parser.
fn origin_file(origin: &ToolOrigin) -> &Path {
    match origin {
        ToolOrigin::BuiltIn => Path::new("default-tools.toml"),
        ToolOrigin::User(file) | ToolOrigin::Project(file) => file,
        ToolOrigin::Source { file, .. } => file,
    }
}

/// A tool reference's scope identity: the declaring file's origin variant and
/// path, plus the case-sensitive tool name. Built from every retained
/// definition, hidden ones included.
type ScopedToolIndex<'a> = HashMap<(&'a ToolOrigin, &'a str), DefinitionId>;

/// The two origins one reference crosses — named fields rather than adjacent
/// `&ToolOrigin` arguments, which a call site could swap
/// (`CODING_STANDARDS.md` → *Types*).
struct ReferenceOrigins<'a> {
    declaring: &'a ToolOrigin,
    candidate: &'a ToolOrigin,
}

/// Measure the two facts [`reference_scope_matches`] decides on. The trusted
/// adapter of an ADR-0018 pair: variant equality and declaring-path equality are
/// measured here, the conjunction is proved. `BuiltIn` has exactly one embedded
/// file, so the path half names it and `BuiltIn`/`BuiltIn` measures as one scope.
fn same_reference_scope(origins: ReferenceOrigins<'_>) -> bool {
    let facts = ReferenceScopeFacts {
        same_tier: std::mem::discriminant(origins.declaring)
            == std::mem::discriminant(origins.candidate),
        same_file: origin_file(origins.declaring) == origin_file(origins.candidate),
    };
    reference_scope_matches(facts)
}

/// Index every retained definition by `(origin, name)`.
///
/// The exact origin — never the bare name — is what keeps a reference tier-local:
/// a project `helper` that names `pi` finds the project's `pi`, whatever the
/// launch catalog selected for the verb. A duplicate key would make one reference
/// depend on arena order, so it is refused instead of last-wins. `validate_tools`
/// already rejects duplicate names within one file, so this is a construction
/// invariant rather than user-input validation.
fn scoped_tool_index(definitions: &[Tool]) -> Result<ScopedToolIndex<'_>> {
    let mut index = ScopedToolIndex::new();
    for (position, tool) in definitions.iter().enumerate() {
        if index
            .insert((tool.origin(), tool.name()), DefinitionId(position))
            .is_some()
        {
            return Err(tool_error(
                &tool.origin,
                tool.declaration_index,
                &tool.name,
                "internal tool-reference index already holds this file and name; \
                 report this as an agent-vm bug",
            ));
        }
    }
    Ok(index)
}

/// The other retained file that declares a reference's name, if one does.
/// [`describe_origin`] renders it for the diagnostic; nothing else from that file
/// is printed.
///
/// A miss in the scoped index has two causes, and the advice differs by which
/// one this returns: another retained file declares the name (the reference
/// crossed a file boundary), or nothing retained declares it (a typo, or an agent
/// the catalog replaced the shipped defaults to drop). Diagnostics only — the
/// scoped lookup already decided validity, and this never feeds a resolution.
///
/// One scope is the whole answer: the retained arena holds the built-in file
/// alone or the user and project files, and `scoped_tool_index` refuses a
/// duplicate `(origin, name)`, so at most one file besides the declaring one can
/// hold the name.
fn reference_declared_elsewhere<'a>(
    definitions: &'a [Tool],
    declaring: &ToolOrigin,
    reference: &ToolName,
) -> Option<&'a ToolOrigin> {
    definitions
        .iter()
        .find(|tool| {
            tool.name() == reference.as_str()
                && !same_reference_scope(ReferenceOrigins {
                    declaring,
                    candidate: tool.origin(),
                })
        })
        .map(Tool::origin)
}

/// The error for a `tools` entry the scoped index cannot satisfy — the one place
/// a reference miss reaches the user. Both wordings keep the tier, file,
/// declaration index, tool name and field; only the cause and its fix differ, so
/// a typo is never blamed on the cross-tier rule. The other declaring file is
/// rendered by [`describe_origin`] and nothing else from it is printed.
fn unresolved_tools_reference(
    tool: &Tool,
    position: usize,
    reference: &ToolName,
    elsewhere: Option<&ToolOrigin>,
) -> anyhow::Error {
    let (declared, advice) = match elsewhere {
        Some(origin) => (
            format!("; it is declared in {}", describe_origin(origin)),
            "cross-tier tool references are not allowed; copy or redeclare the tool in this file, or remove the entry",
        ),
        None => (String::new(), "declare it in this file or remove the entry"),
    };
    tool_error(
        &tool.origin,
        tool.declaration_index,
        &tool.name,
        format!(
            "tools[{position}]: {} names no tool in this configuration file{declared}; {advice}",
            quoted_str(reference.as_str())
        ),
    )
}

/// The error for a reference the scoped index cannot satisfy *during a closure
/// walk*. Every explicit reference is checked before any closure is walked, so
/// reaching this means the index and the traversal disagree — a construction bug,
/// not user input.
fn unresolved_reference(tool: &Tool, reference: &ToolName) -> anyhow::Error {
    tool_error(
        &tool.origin,
        tool.declaration_index,
        &tool.name,
        format!(
            "tools: {} passed validation but is absent from this file's tool-reference \
             index; report this as an agent-vm bug",
            quoted_str(reference.as_str())
        ),
    )
}

/// One launch winner's resolved facets: everything one visited mask supplies.
///
/// A named struct rather than a positional tuple: several of these are
/// collections and two are ordered, so an opaque tuple is exactly where a
/// caller transposes two facets without the compiler noticing. Pairing this
/// with its winner happens in one place, by ordered filtering.
struct ResolvedFacets {
    provisioned: ProviderSet,
    requested_names: BTreeSet<ServiceName>,
    persist: Vec<PersistPath>,
    mounts: ResolvedMountList,
    /// The folded guest environment: the roots' own first, then every other
    /// visited member in arena order (#749 AC2).
    guest_env: BTreeMap<String, String>,
    /// The folded requests, over the same mask. A launch grants them when a
    /// declared member authored the closure (E5).
    network_requests: NetworkRequests,
    /// The folded ignores, over the same mask and every member, each labelled
    /// with its first declarer. Never authority (ADR-0088).
    ignore_egress: DeclaredIgnores,
    /// True iff at least one visited definition is a configuration file's own,
    /// which is what makes this launch's requests authority (E5/E10).
    authored_egress: bool,
}

/// Resolve every launch winner's provisioning set as the least fixed point of
///
/// ```text
/// provisioning(t) = credentials(t) ∪ ⋃ { provisioning(u) | u ∈ tools(t) }
/// ```
///
/// where `tools(t)` names retained definitions in `t`'s **tool reference scope** —
/// the one configuration file that declares `t`, hidden definitions included.
/// Providers, credential names, `persist` paths, mount declarations, tool
/// environment and `network_requests` are six facets folded over *one* visited
/// mask, so they cannot disagree about what a launch provisions (#749 AC2/AC3).
///
/// Every retained definition's explicit references are checked first, *including*
/// definitions no launch verb reaches: a dangling reference is an error in the
/// file that contains it, and another file's winning definition of that name
/// neither satisfies it nor hides it. Each launch winner's closure is then
/// checked for persist ownership *before* its paths escape, and the facets fold in
/// arena order, so the result never depends on traversal order.
///
/// `work` is the leaf-visit budget **continued** from the verified parse
/// (`config::load`); the mount facet is the only thing that
/// spends it here, because it is the only facet whose size can be amplified by a
/// repeated inherited list. One visited mask exists at a time — the mask is
/// dropped before the next launch is resolved — so retained memory does not grow
/// with the square of the catalog.
fn resolve_provisioning(
    tools: ResolvedTools,
    work: &mut ExpansionWork<MountPolicy>,
) -> Result<(Vec<CatalogEntry>, DefaultFacets, DefaultFacets)> {
    let ResolvedTools {
        definitions,
        mut names,
        defaults,
        ..
    } = tools;
    let index = scoped_tool_index(&definitions)?;

    for tool in &definitions {
        for (position, reference) in tool.declared_tools().iter().enumerate() {
            if index.contains_key(&(tool.origin(), reference.as_str())) {
                continue;
            }
            return Err(unresolved_tools_reference(
                tool,
                position,
                reference,
                reference_declared_elsewhere(&definitions, tool.origin(), reference),
            ));
        }
    }

    // Every definition is a launch entry (#749). Each is built from its exact
    // `DefinitionId`, in arena order, and the `(DefinitionId, ResolvedFacets)`
    // pair is formed where the facets are folded, so a tool can only ever be
    // joined with its own closure's facets.
    let launches: Vec<DefinitionId> = (0..definitions.len()).map(DefinitionId).collect();
    let mut resolved: Vec<(DefinitionId, ResolvedFacets)> = Vec::with_capacity(launches.len());
    for start in &launches {
        let visited = launch_closure(&definitions, &index, *start)?;
        // Ownership before any facet escapes: two definitions selected by the
        // same launch may not claim one guest path or an ancestor/descendant
        // pair, even when one of them lost its launch verb. Unguarded here, a
        // hidden loser's paths would reach the guest-HOME link list unvalidated.
        validate_persist_ownership(closure_definitions(&definitions, &visited))?;
        let facets = fold_closure(
            &definitions,
            &visited,
            &[*start],
            RequestMembers::Every,
            work,
        )?;
        resolved.push((*start, facets));
    }

    // The effective `default_tools` closure, folded once and read twice: by the
    // shell affordance's entry (below) and by a direct command's grant (E5).
    //
    // A contributor from a read that failed without refusing the load carries its
    // measured verdict here, so the grant cannot outlive it (E8/E10). Both routes
    // read it through the same helper, so neither can build a grant the other
    // refuses. This is the indexed verdict itself, not a second check: no entry is
    // excluded before it.
    let contributor_refusal = |roots: &[DefinitionId]| {
        roots.iter().find_map(|id| {
            let trust = names[id.0].trust.clone()?;
            trust.require_for_trusted_tool().is_err().then_some(trust)
        })
    };
    let all_mask = defaults_mask(&definitions, &index, &defaults.all)?;
    // T5: the shell affordance is the one entry that carries its own persist list
    // *and* the effective grant, so the two lists are one claim set. Validating
    // each side separately lets an overlapping-but-distinct pair through, and the
    // guest-HOME link list would then hold two paths where one shadows the other.
    // The fallback's own list is empty, so there this is the grant alone.
    if !defaults.all.is_empty()
        && let Some(affordance) = (0..definitions.len()).find(|position| {
            // The same route rule `CatalogEntry::is_shell_affordance` applies: the
            // bare `shell` slot a non-source definition won (E3/F6).
            names[*position].bare.as_deref() == Some(SHELL_TOOL_NAME)
                && !matches!(definitions[*position].origin(), ToolOrigin::Source { .. })
        })
    {
        let own = launch_closure(&definitions, &index, DefinitionId(affordance))?;
        let merged: Vec<bool> = own
            .iter()
            .zip(&all_mask)
            .map(|(own, granted)| *own || *granted)
            .collect();
        validate_persist_ownership(closure_definitions(&definitions, &merged))?;
    }
    let mut all = fold_defaults(&definitions, &all_mask, &defaults.all, work)?;
    all.refusal = contributor_refusal(&defaults.all);
    // A direct command receives only what a file wrote, never the shipped list.
    let direct = if defaults.authored_present {
        let authored_mask = defaults_mask(&definitions, &index, &defaults.authored)?;
        let mut authored = fold_defaults(&definitions, &authored_mask, &defaults.authored, work)?;
        authored.refusal = contributor_refusal(&defaults.authored);
        authored
    } else {
        DefaultFacets::empty()
    };
    drop(index);

    // Retention ends here: only the launch winners survive, each taken from its
    // own arena slot so a definition can be handed on exactly once.
    let mut slots: Vec<Option<Tool>> = definitions.into_iter().map(Some).collect();
    let entries = resolved
        .into_iter()
        .map(|(id, facets)| {
            let tool = slots.get_mut(id.0).and_then(Option::take).ok_or_else(|| {
                anyhow!(
                    "internal: launch entry {} is out of range or selected twice; report this \
                     as an agent-vm bug",
                    id.0
                )
            })?;
            let authorized_egress = facets.authored_egress;
            let launch = std::mem::take(&mut names[id.0]);
            Ok(CatalogEntry {
                guest_env: facets.guest_env,
                network_requests: facets.network_requests,
                ignore_egress: facets.ignore_egress,
                tool,
                bare_label: launch.bare,
                qualified_label: launch.qualified,
                launch_trust: launch.trust,
                provisioned: facets.provisioned,
                requested_names: facets.requested_names,
                persist: facets.persist,
                mounts: facets.mounts,
                authorized_egress,
            })
        })
        .collect::<Result<Vec<CatalogEntry>>>()?;
    Ok((entries, all, direct))
}

/// One closure's folded facets: providers, requested names, persist paths,
/// mounts, tool environment and requests, all over the same visited mask so
/// they cannot disagree (#749 AC2).
fn fold_closure(
    definitions: &[Tool],
    visited: &[bool],
    roots: &[DefinitionId],
    requests: RequestMembers,
    work: &mut ExpansionWork<MountPolicy>,
) -> Result<ResolvedFacets> {
    let mut provisioned = ProviderSet::default();
    let mut requested_names = BTreeSet::new();
    let mut persist = Vec::new();
    let mut lists: Vec<&ResolvedMountList> = Vec::new();
    for tool in closure_definitions(definitions, visited) {
        provisioned = provisioned.union(tool.credential_providers());
        requested_names.extend(tool.credential_names().iter().cloned());
        persist.extend(tool.persist().iter().cloned());
        // Arena order, so the union is the deterministic fold the other three
        // facets use. An empty list is skipped rather than folded: it can
        // contribute nothing and must not spend a budget visit.
        if !tool.mounts().is_empty() {
            lists.push(tool.mounts());
        }
    }
    let launcher = roots.first().map(|root| &definitions[root.0]);
    let mounts = config_mounts::merge_tool_mounts(lists, work).map_err(|error| {
        // A closure conflict is a catalog error for *this* launch: the two
        // lists agree with themselves and only disagree when one launch
        // selects both. Naming the launching declaration is what makes that
        // fixable, and the file comes from `tool_error`'s origin.
        match launcher {
            Some(launcher) => tool_error(
                &launcher.origin,
                launcher.declaration_index,
                &launcher.name,
                error,
            ),
            None => error.into(),
        }
    })?;
    let OrderedFacets {
        guest_env,
        network_requests,
        ignore_egress,
        authored_egress,
    } = fold_env_and_requests(definitions, visited, roots, requests);
    Ok(ResolvedFacets {
        provisioned,
        requested_names,
        persist,
        mounts,
        guest_env,
        network_requests,
        ignore_egress,
        authored_egress,
    })
}

/// Which visited members contribute to a folded `network_requests` set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestMembers {
    /// Every visited member, built-in included. No built-in declares a request
    /// since ADR-0083, so this and `Declared` select the same set today; the mode
    /// is the launch route's intent, not a difference in output.
    Every,
    /// Only the members a configuration file declared: the shipped list's
    /// requests never enter the effective `default_tools` grant (E5).
    Declared,
}

/// The ordered facets one [`fold_env_and_requests`] call produces.
///
/// A named struct rather than a positional tuple: three of the four are
/// collections and two are ordered, and a tuple is exactly where a caller
/// transposes two facets without the compiler noticing.
struct OrderedFacets {
    guest_env: BTreeMap<String, String>,
    network_requests: NetworkRequests,
    ignore_egress: DeclaredIgnores,
    authored_egress: bool,
}

/// Fold `env`, `network_requests` and `ignore_egress` over the mask the other
/// four facets use (#749 AC2/AC3, E10).
///
/// The **roots** come first, in contribution order, so a root's own value wins a
/// collision; every other visited definition follows in arena order, so the
/// result cannot depend on traversal order. `env` is not authority and folds
/// over every member. `network_requests` is authority, so the returned flag is
/// true only when a *declared* member is visited: a built-in-only closure grants
/// no egress on its own (E5), and its own requests are the only ones the set can
/// then hold. (The fold still unions every visited member when a declared one is
/// present, as [`RequestMembers::Every`] states.)
///
/// `ignore_egress` folds like `env` and not like `network_requests`: an ignore is
/// not authority, so every visited member contributes, built-in included. A
/// future built-in template that ignores a name must reach a `shell` that
/// provisions it, and no `RequestMembers` question about who authored the
/// closure can change that.
fn fold_env_and_requests(
    definitions: &[Tool],
    visited: &[bool],
    roots: &[DefinitionId],
    requests: RequestMembers,
) -> OrderedFacets {
    let mut order: Vec<usize> = Vec::with_capacity(visited.len());
    for root in roots {
        if !order.contains(&root.0) {
            order.push(root.0);
        }
    }
    for (position, seen) in visited.iter().enumerate() {
        if *seen && !order.contains(&position) {
            order.push(position);
        }
    }
    let mut guest_env = BTreeMap::new();
    let mut network_requests = NetworkRequests::default();
    let mut ignore_egress = DeclaredIgnores::default();
    let mut authored_egress = false;
    for position in order {
        let tool = &definitions[position];
        for (key, value) in tool.guest_env() {
            guest_env
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
        let declared = !matches!(tool.origin(), ToolOrigin::BuiltIn);
        authored_egress |= declared;
        if declared || requests == RequestMembers::Every {
            network_requests = network_requests.union(tool.network_requests());
        }
        for name in tool.ignore_egress().iter() {
            ignore_egress.insert_first(name, tool.name(), tool.origin());
        }
    }
    OrderedFacets {
        guest_env,
        network_requests,
        ignore_egress,
        authored_egress,
    }
}

/// The union of the closures of `roots`, as one visited mask (#749).
fn defaults_mask(
    definitions: &[Tool],
    index: &ScopedToolIndex<'_>,
    roots: &[DefinitionId],
) -> Result<Vec<bool>> {
    let mut mask = vec![false; definitions.len()];
    for root in roots {
        for (position, seen) in launch_closure(definitions, index, *root)?
            .into_iter()
            .enumerate()
        {
            mask[position] |= seen;
        }
    }
    Ok(mask)
}

/// The effective `default_tools` closure as one grant (#749): the same six
/// folded facets one launch resolves, plus the resolved names `doctor` reports
/// and the contributors' measured verdicts.
fn fold_defaults(
    definitions: &[Tool],
    mask: &[bool],
    roots: &[DefinitionId],
    work: &mut ExpansionWork<MountPolicy>,
) -> Result<DefaultFacets> {
    if roots.is_empty() {
        return Ok(DefaultFacets::empty());
    }
    // The same ownership rule every launch closure gets: a defaults-only
    // selection may not claim one guest path twice either.
    validate_persist_ownership(closure_definitions(definitions, mask))?;
    let folded = fold_closure(definitions, mask, roots, RequestMembers::Declared, work)?;
    Ok(DefaultFacets {
        provisioned: folded.provisioned,
        requested_names: folded.requested_names,
        persist: folded.persist,
        mounts: folded.mounts,
        guest_env: folded.guest_env,
        network_requests: folded.network_requests,
        ignore_egress: folded.ignore_egress,
        names: roots
            .iter()
            .map(|root| definitions[root.0].name().to_owned())
            .collect(),
        authored_egress: folded.authored_egress,
        // Set by the caller that holds the contributed definitions' read verdicts.
        refusal: None,
    })
}

/// The retained definitions one launch selects, in arena order. The closure's
/// membership is one fact: the ownership check and every folded facet read it
/// through this function so they cannot disagree about what the launch covers.
fn closure_definitions<'a>(
    definitions: &'a [Tool],
    visited: &'a [bool],
) -> impl Iterator<Item = &'a Tool> + 'a {
    definitions
        .iter()
        .zip(visited)
        .filter(|(_, seen)| **seen)
        .map(|(tool, _)| tool)
}

/// One retained definition's closure: which arena positions a launch of `start`
/// visits, as a visited-position mask. The least fixed point of `tools`. A
/// cycle is harmless rather than an error: `visited` admits each definition at
/// most once, so the walk terminates at the fixed point.
///
/// Isolation comes from the lookup: a named edge uses the exact
/// `(origin, name)` key with no bare-name retry. After that exact lookup the
/// scope measurement on a named edge is redundant; it stays as local defence so
/// an index built wrong cannot silently cross tiers.
fn launch_closure(
    tools: &[Tool],
    index: &ScopedToolIndex<'_>,
    start: DefinitionId,
) -> Result<Vec<bool>> {
    let mut visited = vec![false; tools.len()];
    let mut stack = vec![start];
    while let Some(id) = stack.pop() {
        if std::mem::replace(&mut visited[id.0], true) {
            continue;
        }
        let tool = &tools[id.0];
        // Every name was proven present by `resolve_provisioning` above.
        for reference in tool.declared_tools() {
            let Some(&target) = index.get(&(tool.origin(), reference.as_str())) else {
                return Err(unresolved_reference(tool, reference));
            };
            if !same_reference_scope(ReferenceOrigins {
                declaring: tool.origin(),
                candidate: tools[target.0].origin(),
            }) {
                return Err(unresolved_reference(tool, reference));
            }
            stack.push(target);
        }
    }
    Ok(visited)
}

// ---------------------------------------------------------------------------
// Raw schema and validation
// ---------------------------------------------------------------------------

/// A config file's top-level field names, which are therefore the **reserved**
/// mount-set names.
///
/// TOML assigns a bare key to the most recent `[table]` header, so a top-level key
/// written after `[mount_sets]` becomes a set definition — and not every such value
/// has a shape that betrays it: `image = "ref"` is refused only as an unexplained
/// `mount_sets[N]` type error, while `mounts = [...]` is a well-shaped set named
/// `mounts` that selects nothing, the defaults silently gone. Reserving these five
/// names turns both into one sentence that names the key and the fix. Tool, route
/// and subcommand words stay unreserved (`pi`, `shell`), because none of them can
/// be a top-level key.
///
/// `egress_sets` is the sixth (#511) and is reserved for the same reason: a
/// `[network]` table written after `[egress_sets]` would become a set named
/// `network` that grants nothing. `sources` (#734) is reserved for the same
/// reason.
///
/// Held here rather than in `config_mounts` because this module owns the schema the
/// names come from: the test beside `RawConfig` proves each one is still accepted at
/// the top level, so a renamed field cannot leave a stale reservation behind.
pub(crate) const TOP_LEVEL_FIELDS: [&str; 13] = [
    "default_tools",
    "dockerfile",
    "egress_sets",
    "image",
    "mounts",
    "mount_sets",
    "network",
    "runtime_hook",
    "sources",
    "tools",
    "use_egress",
    "use_mounts",
    "use_tools",
];

/// The canonical spelling of `name` when it is a top-level field name.
///
/// `Option<&'static str>` rather than a `bool`: the diagnostic prints the spelling
/// returned here, so a mount-set or egress-set sentence can only ever contain one
/// of these six words and never bytes read from the file.
pub(crate) fn top_level_field(name: &str) -> Option<&'static str> {
    TOP_LEVEL_FIELDS
        .iter()
        .copied()
        .find(|field| *field == name)
}

/// The top-level fields whose own entries may carry an `image` key of their own
/// (#737).
///
/// TOML scopes a bare key to the most recent header, so `image = "REF"` written
/// after one of these belongs to that table, not to the root: inserting a root
/// assignment above it would leave the user's line meaning something else, and
/// leaving it alone would silently ignore it. The project-config writer therefore
/// refuses such a file, naming the table by the spelling below. It lives beside
/// [`RawConfig`] because that schema owns these five names; the writer keeps only
/// the semantic dispatch over the parsed shape. `sources` (#734) and #749's
/// keys are not listed: a field that cannot hold an `image` needs no entry here.
pub(crate) const IMAGE_OWNER_FIELDS: [(&str, ImageOwner); 5] = [
    ("sources", ImageOwner::Sources),
    ("network", ImageOwner::Network),
    ("tools", ImageOwner::Tools),
    ("mount_sets", ImageOwner::MountSets),
    ("egress_sets", ImageOwner::EgressSets),
];

/// Which of [`IMAGE_OWNER_FIELDS`] an `image` was found in, and how a refusal names
/// the table the user wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImageOwner {
    Sources,
    Network,
    Tools,
    MountSets,
    EgressSets,
}

impl ImageOwner {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Sources => "[[sources]]",
            Self::Network => "[network]",
            Self::Tools => "[[tools]]",
            Self::MountSets => "[mount_sets]",
            Self::EgressSets => "[egress_sets]",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    // User tier: verified by config_authority; project/`allow = true` source:
    // adopted through the verified read's token; built-in: refused by presence.
    // Untyped at this seam (ADR-0076 R4.2, Finding 5): `network = 42` must reach
    // the authority decision and the inert/refusal wording instead of a serde
    // message, and an inert value must never fail the decode at all.
    #[serde(default)]
    network: Option<toml::Value>,
    // User tier: verified (ADR-0046) when present, even `[]`; project/built-in:
    // refused. A `toml::Value`, not `Vec<String>`, so presence survives to the
    // authority decision — the value may be a table or a number, and deciding
    // *that* is a value-free `mounts[N]` diagnostic rather than a serde message.
    #[serde(default)]
    mounts: Option<toml::Value>,
    // A declaration in every tier (#738): the named **mount sets**. Untyped at this narrow
    // seam for the same reason as `mounts` — an empty table, a wrong type and a
    // named empty array must all reach the authority decision before the schema
    // complains, because presence is what makes the file authority-bearing.
    #[serde(default)]
    mount_sets: Option<toml::Value>,
    // A declaration in every tier (#738): the named **egress sets**. Untyped at this narrow
    // seam for the same reason as `mount_sets` — an empty table, a number and a
    // wrongly shaped definition must all reach the authority decision before the
    // schema complains, because presence is what makes the file authority-bearing.
    #[serde(default)]
    egress_sets: Option<toml::Value>,
    /// The session's **boot image**, an OCI reference (D4). Optional: an
    /// image-only file declares no tools and keeps the shipped defaults.
    #[serde(default)]
    image: Option<String>,
    /// Project config only (ADR-0076): the `[[sources]]` tables this project
    /// reads. Every other tier refuses the key by presence (flat sourcing, S2).
    /// Untyped at this seam so a non-array or a string entry reaches
    /// `config_sources`'s shape diagnostics, after the project file's
    /// verified read.
    #[serde(default)]
    sources: Option<toml::Value>,
    /// Project config only (ADR-0087): a launch build, approved by a Dockerfile
    /// pin. Every other tier refuses the key by presence, before this decode.
    #[serde(default)]
    dockerfile: Option<String>,
    /// Project config only (#804): opt in to sourcing and pinning the fixed
    /// `<project>/.agent-vm.runtime.sh` hook. Every other tier refuses it.
    #[serde(default)]
    runtime_hook: Option<bool>,
    /// #749: the automatic grants a launch receives. The shell affordance always
    /// gets the effective list; a direct command gets it only when a file wrote
    /// the key (E5). Root-only, so the placement gate refuses a later assignment
    /// and `None` is exactly "the file did not declare it".
    #[serde(default)]
    default_tools: Option<Vec<String>>,
    /// #749: the project config's own choice settling a bare default name that
    /// two sources declare. Project-only, enforced per tier in `build_tier`.
    #[serde(default)]
    use_tools: Option<Vec<String>>,
    /// #738: the project config's own choice settling an unqualified `set:NAME`
    /// that more than one file declares. Project-only and root-only, like
    /// `use_tools`; grammar and duplicates are validated here, existence after the
    /// reads.
    #[serde(default)]
    use_mounts: Option<Vec<String>>,
    /// #738: the egress twin of [`Self::use_mounts`].
    #[serde(default)]
    use_egress: Option<Vec<String>>,
    #[serde(default)]
    tools: Vec<RawTool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTool {
    name: String,
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    credentials: Vec<String>,
    /// An omitted list and `tools = []` both mean "no other tools". No
    /// `#[serde(default)]`: serde already treats an `Option` field as optional,
    /// and the attribute would read as load-bearing.
    tools: Option<Vec<String>>,
    #[serde(default)]
    persist: Vec<String>,
    #[serde(default)]
    interactive_shell: bool,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    network_requests: Vec<String>,
    /// Exact hostnames whose refusals this tool's launch records but does not
    /// announce (ADR-0088). Parsed by [`crate::ignores`], never authority.
    #[serde(default)]
    ignore_egress: Vec<String>,
    /// The pane agent hint (`[a-z0-9-]+`), host-only. A `String` here so a
    /// rejected token is diagnosed by [`validate_tools`] with the tool and the
    /// field named; a wrong type stays on the generic redacted serde path.
    #[serde(default)]
    herdr_agent: Option<String>,
    /// This definition's own mount selection (#396), user tier only.
    ///
    /// A `toml::Value`, not `Vec<String>`, for exactly the reason the top-level
    /// field is one: presence is what makes the file authority-bearing, so
    /// `[]`, a table and a number must all survive to the authority decision
    /// before any schema complaint. Project and built-in tiers refuse the field by
    /// presence alone.
    ///
    /// Deliberately **not** honoured for a built-in tool as a patch: a mount-only
    /// setting never modifies a shipped definition. It is a field of a full
    /// definition, so declaring one at all replaces the catalog.
    #[serde(default)]
    mounts: Option<toml::Value>,
}

/// A project `[[tools]]` entry validated in place except its own `mounts` (G4,
/// G11).
///
/// Not a `Tool`: `catalog_names` takes `Vec<Tool>`, so an unfinished draft cannot
/// reach the catalog, and the only way to finish one is [`finish_tools`].
struct ToolDraft {
    tool: Tool,
}

/// The one checked handoff from drafts to tools.
///
/// A project tool's own `mounts` are answered only after every source has been
/// read, so `validate_tools` cannot have attached them. This is the single call
/// that does, and it refuses an unattached draft rather than letting it launch
/// with an empty list.
fn finish_tools(drafts: Vec<ToolDraft>, lists: config_mounts::ToolMountLists) -> Result<Vec<Tool>> {
    let mut tools = Vec::with_capacity(drafts.len());
    for (index, draft) in drafts.into_iter().enumerate() {
        let ToolDraft { mut tool } = draft;
        tool.mounts = lists.get(index);
        tools.push(tool);
    }
    Ok(tools)
}

/// Validate the raw `[[tools]]` entries into a catalog, rejecting duplicate
/// names and reporting the exact field that failed. Sequentially applying
/// focused validators keeps each diagnosis specific instead of collapsing the
/// whole entry into one generic parse error.
///
/// [`validate_tool_drafts`] with a tier's already-resolved mount lists attached;
/// one body, so a user or sourced list and a project one cannot be validated
/// differently.
fn validate_tools(
    raw: Vec<RawTool>,
    origin: ToolOrigin,
    mounts: config_mounts::ToolMountLists,
) -> Result<Vec<Tool>> {
    finish_tools(validate_tool_drafts(raw, origin)?, mounts)
}

/// [`validate_tools`] without the mount lists, for a tier whose own lists are
/// answered after the reads (#738).
fn validate_tool_drafts(raw: Vec<RawTool>, origin: ToolOrigin) -> Result<Vec<ToolDraft>> {
    let mut tools = Vec::with_capacity(raw.len());
    let mut first_index: HashMap<String, usize> = HashMap::new();
    for (index, tool) in raw.into_iter().enumerate() {
        let name = validate_name(&tool.name, &origin, index)?;
        if let Some(&first) = first_index.get(name.as_str()) {
            return Err(declaration_error(
                &origin,
                index,
                Some(name.as_str()),
                format!(
                    "duplicate tool name; already declared at declaration [{first}]. Tool names must be unique within a config file"
                ),
            ));
        }
        first_index.insert(name.as_str().to_string(), index);

        let command = validate_command(&tool.command, &origin, index, &name)?;
        let argv = validate_argv(tool.args, &origin, index, &name)?;
        let (credentials, credential_names) =
            validate_credentials(tool.credentials, &origin, index, &name)?;
        let tools_field = validate_tool_refs(tool.tools, &origin, index, &name)?;
        let persist = validate_persist(tool.persist, &origin, index, &name)?;
        let env = validate_env(tool.env, &origin, index, &name)?;
        let network_requests = NetworkRequests::parse(&tool.network_requests)
            .map_err(|error| tool_error(&origin, index, &name, error))?;
        let ignore_egress = IgnoreEgress::parse(&tool.ignore_egress)
            .map_err(|error| tool_error(&origin, index, &name, error))?;
        // One declaration that both requests and ignores a name contradicts
        // itself: the launch would grant it, and the ignore would then label a
        // refusal that cannot happen. Across composed tools the same pair is
        // legal and merely moot (ADR-0088 decision 6).
        if let Some((position, conflict)) =
            crate::ignores::first_conflict(&tool.ignore_egress, &network_requests)
        {
            return Err(tool_error(
                &origin,
                index,
                &name,
                format!(
                    "ignore_egress[{position}]: {} is also in network_requests; a tool cannot \
                     both request and ignore a name",
                    conflict.as_str()
                ),
            ));
        }
        // The rejected token itself is never echoed: the fixed detail names the
        // field and the grammar, and nothing else.
        let herdr_agent = tool
            .herdr_agent
            .map(PaneAgentHint::parse)
            .transpose()
            .map_err(|detail| tool_error(&origin, index, &name, detail))?;

        tools.push(ToolDraft {
            tool: Tool {
                name,
                command,
                argv,
                credentials,
                credential_names,
                tools: tools_field,
                persist,
                interactive_shell: tool.interactive_shell,
                env,
                network_requests,
                ignore_egress,
                herdr_agent,
                // Attached by `finish_tools` from the lists the caller bound: a
                // user or sourced list is already resolved here, the project's is
                // not, and an empty placeholder cannot reach a catalog.
                mounts: config_mounts::ResolvedMountList::empty(),
                origin: origin.clone(),
                declaration_index: index,
            },
        });
    }
    Ok(tools)
}

fn validate_name(raw: &str, origin: &ToolOrigin, index: usize) -> Result<ToolName> {
    if let Some(rejection) = tool_name_rejection(raw) {
        return Err(declaration_error(
            origin,
            index,
            rejection.echoes_name().then_some(raw),
            rejection.reason(),
        ));
    }
    Ok(ToolName(raw.to_string()))
}

/// Why one string cannot be a tool name, and nowhere else.
///
/// An enum rather than a `Result<ToolName, &'static str>`, because a second
/// caller decides a different thing from the same rule: [`LaunchVerb::parse`]
/// accepts a name iff this predicate is `None`, and a verb refusal needs a
/// *fixed* text, never the declaration diagnostic. The reasons are the same
/// strings `[[tools]]` has always printed, so a declaration and a launch verb
/// cannot disagree about what a name is — and `:` is refused by both, which is
/// what keeps `<alias>:<name>` unambiguous.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ToolNameRejection {
    Empty,
    WhitespaceOrControl,
    LeadingDash,
    Path,
    /// `:` separates a source alias from a tool name in a launch verb, so no
    /// declaration may contain one and every `<alias>:<name>` is unambiguous.
    Colon,
    Dots,
    Wildcard,
    DirectRun,
    /// `config` is a built-in now (#739), and a config or inherited name is
    /// what a user is most likely to already have written, so it gets its own
    /// migration sentence instead of the generic refusal.
    Config,
    Reserved,
}

impl ToolNameRejection {
    /// The declaration diagnostic, byte-identical to what `validate_name` printed
    /// before this rule was extracted.
    fn reason(self) -> &'static str {
        match self {
            Self::Empty => "name must not be empty",
            Self::WhitespaceOrControl => "name must not contain whitespace or control characters",
            Self::LeadingDash => "name must not start with '-'",
            Self::Path => "name must be a single command-name token, not a path",
            Self::Colon => {
                "name must not contain ':' (':' separates a source alias from a tool name)"
            }
            Self::Dots => "name must not be `.` or `..`",
            Self::Wildcard => "name `*` is reserved; it cannot name a tool",
            // `run` is reserved for the direct runner, and a generic "reserved"
            // message would leave the user with no migration path (issue #398).
            // This precedes the set check so the rename advice is specific.
            Self::DirectRun => {
                "name `run` is reserved: `agent-vm run PROGRAM [ARG...]` runs a guest \
                 program directly. Rename this tool (for example `run-tool`) and launch \
                 it by the new name."
            }
            Self::Config => {
                "name `config` is reserved: `agent-vm config` manages this project's \
                 configuration (show, diff, approve and rm). Rename this tool (for example \
                 `config-tool`) and launch it by the new name."
            }
            Self::Reserved => "name is reserved for an agent-vm subcommand; choose another name",
        }
    }

    /// Whether the declaration diagnostic quotes the name it refused. Only an
    /// empty name is unquotable — it would render as `""` and blame nothing.
    fn echoes_name(self) -> bool {
        !matches!(self, Self::Empty)
    }
}

/// The one tool-name rule, shared by `[[tools]]` validation and launch verbs.
///
/// Order matters only for *which* reason is reported; every check is independent
/// of the others.
pub(crate) fn tool_name_rejection(raw: &str) -> Option<ToolNameRejection> {
    if raw.is_empty() {
        return Some(ToolNameRejection::Empty);
    }
    if raw
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Some(ToolNameRejection::WhitespaceOrControl);
    }
    if raw.starts_with('-') {
        return Some(ToolNameRejection::LeadingDash);
    }
    if raw.contains('/') {
        return Some(ToolNameRejection::Path);
    }
    if raw.contains(':') {
        return Some(ToolNameRejection::Colon);
    }
    if raw.chars().all(|character| character == '.') {
        return Some(ToolNameRejection::Dots);
    }
    if raw == ALL_TOOLS_WILDCARD {
        return Some(ToolNameRejection::Wildcard);
    }
    if raw == crate::launch_target::DIRECT_RUN_VERB {
        return Some(ToolNameRejection::DirectRun);
    }
    if raw == "config" {
        return Some(ToolNameRejection::Config);
    }
    if RESERVED_TOOL_NAMES.contains(&raw) {
        return Some(ToolNameRejection::Reserved);
    }
    None
}

fn validate_command(
    raw: &str,
    origin: &ToolOrigin,
    index: usize,
    name: &ToolName,
) -> Result<String> {
    if raw.is_empty() {
        return Err(tool_error(origin, index, name, "command must not be empty"));
    }
    if raw.contains('\0') {
        return Err(tool_error(
            origin,
            index,
            name,
            "command must not contain NUL",
        ));
    }
    Ok(raw.to_string())
}

fn validate_argv(
    raw: Vec<String>,
    origin: &ToolOrigin,
    index: usize,
    name: &ToolName,
) -> Result<Vec<String>> {
    for (position, argument) in raw.iter().enumerate() {
        if argument.contains('\0') {
            // Index and remedy only: never echo the argument's value.
            return Err(tool_error(
                origin,
                index,
                name,
                format!("args[{position}] must not contain NUL"),
            ));
        }
    }
    Ok(raw)
}

/// Validate `credentials = [...]` into (built-in providers, every declared
/// name).
///
/// #161 widened what a name may be: it is accepted if it is a valid
/// [`ServiceName`], which is the same rule the keychain uses, so a name can no
/// longer be rejected at config time merely because no compiled-in provider
/// claims it. Resolution (built-in vs. `credentials.yaml`, and #162's
/// precedence between them) is a launch decision, deliberately not a parse one.
fn validate_credentials(
    raw: Vec<String>,
    origin: &ToolOrigin,
    index: usize,
    name: &ToolName,
) -> Result<(Vec<CredentialProvider>, Vec<ServiceName>)> {
    let mut providers = Vec::new();
    let mut names: Vec<ServiceName> = Vec::new();
    for provider_name in raw {
        let service = ServiceName::parse(&provider_name).map_err(|error| {
            tool_error(
                origin,
                index,
                name,
                // The supplied name is deliberately NOT echoed: this is a
                // name slot and a realistic mistake is pasting the key into
                // it (`ServiceName`'s own rule is careful for the same
                // reason). The tool name and declaration index identify the
                // entry.
                format!(
                    "credentials: an entry is not a valid name: {error:#}. A name must be 1-64 \
                     characters from [a-zA-Z0-9._-] starting with a letter or digit (letters are \
                     folded to lowercase), or one of the built-in providers: {}",
                    supported_provider_names()
                ),
            )
        })?;
        if let Some(provider) = CredentialProvider::from_config_name(service.as_str()) {
            providers.push(provider);
        }
        if !names.contains(&service) {
            names.push(service);
        }
    }
    Ok((providers, names))
}

/// Validate one tool's `tools` declaration *within its tier*. Name binding is
/// deliberately **not** here: it is a catalog fact, resolved by
/// [`resolve_provisioning`], so that a reference error can be a deferred catalog
/// error (a readable `image` survives it) rather than a load failure.
///
/// A tool's list names the tools in its own file; automatic grants belong to
/// `default_tools`.
fn validate_tool_refs(
    raw: Option<Vec<String>>,
    origin: &ToolOrigin,
    index: usize,
    name: &ToolName,
) -> Result<Vec<ToolName>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut names = Vec::with_capacity(raw.len());
    for (position, entry) in raw.into_iter().enumerate() {
        if entry.is_empty() {
            return Err(tool_error(
                origin,
                index,
                name,
                format!("tools[{position}]: must not be empty"),
            ));
        }
        if entry.contains('\0') {
            return Err(tool_error(
                origin,
                index,
                name,
                format!("tools[{position}]: must not contain NUL"),
            ));
        }
        names.push(ToolName(entry));
    }
    Ok(names)
}

/// Validate one tier's `default_tools` into entries (#749).
///
/// Shape only: whether each entry *resolves* is a catalog fact (a name may be
/// declared in another file), so [`resolve_default_tools`] decides it where every
/// definition is known. Duplicates are collapsed — the list is a set of grants,
/// and a repeated entry would fold one definition twice.
///
/// A bare name is accepted everywhere; an explicit `<alias>:<tool>` is the
/// project config's own spelling (V6), because only the project decides which
/// file a grant reads. The refusal echoes only the index: this is a name slot,
/// and a realistic mistake is pasting something secret into it.
fn validate_default_tools(
    raw: Option<Vec<String>>,
    kind: FileTierKind<'_>,
    path: &Path,
) -> Result<Option<Vec<DefaultEntry>>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let mut entries: Vec<DefaultEntry> = Vec::with_capacity(raw.len());
    for (index, entry) in raw.iter().enumerate() {
        let Some(verb) = LaunchVerb::parse(entry) else {
            return Err(anyhow!(
                "config: {}: default_tools[{index}]: not a tool name or <alias>:<tool>; name \
                 the tools a launch should provision (for example default_tools = [\"pi\"]), \
                 and settle a name two sources declare with use_tools in the project config",
                crate::one_line::quoted_path(path)
            ));
        };
        let entry = match verb {
            LaunchVerb::Bare(name) => DefaultEntry { alias: None, name },
            LaunchVerb::Qualified { alias, name } if matches!(kind, FileTierKind::Project) => {
                DefaultEntry {
                    alias: Some(alias),
                    name,
                }
            }
            LaunchVerb::Qualified { .. } => {
                return Err(anyhow!(
                    "config: {}: default_tools[{index}]: a qualified <alias>:<tool> entry is \
                     project-config only; a source grants only the tools it declares, by bare \
                     name",
                    crate::one_line::quoted_path(path)
                ));
            }
        };
        if !entries.contains(&entry) {
            entries.push(entry);
        }
    }
    Ok(Some(entries))
}

/// Validate one tier's `use_tools` into the project's qualified choices (#749).
///
/// Project-only is a property of the field, so every other tier refuses it by
/// presence — empty list included, because a key no reader may honour must not
/// look declared. Two entries may not target one tool name: each entry settles
/// *which* source supplies a bare name, and two answers settle nothing.
fn validate_use_tools(
    raw: Option<Vec<String>>,
    kind: FileTierKind<'_>,
    path: &Path,
) -> Result<Option<Vec<(crate::config_sources::SourceAlias, ToolName)>>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if !matches!(kind, FileTierKind::Project) {
        return Err(use_tools_refusal(path));
    }
    let mut choices: Vec<(crate::config_sources::SourceAlias, ToolName)> =
        Vec::with_capacity(raw.len());
    for (index, entry) in raw.iter().enumerate() {
        let Some(LaunchVerb::Qualified { alias, name }) = LaunchVerb::parse(entry) else {
            return Err(anyhow!(
                "config: {}: use_tools[{index}]: write the choice as <alias>:<name>, the qualified \
                 spelling of the tool the project means (for example use_tools = \
                 [\"repo:pi\"])",
                crate::one_line::quoted_path(path)
            ));
        };
        if let Some(first) = choices.iter().position(|(_, chosen)| *chosen == name) {
            return Err(anyhow!(
                "config: {}: use_tools[{index}]: this entry already chosen at use_tools[{first}]; \
                 two entries may not target the one tool name, because together they settle \
                 nothing",
                crate::one_line::quoted_path(path)
            ));
        }
        choices.push((alias, name));
    }
    Ok(Some(choices))
}

/// The one sentence every tier but the project answers `use_tools` with (#749).
fn use_tools_refusal(file: &Path) -> anyhow::Error {
    anyhow!(
        "config: {}: use_tools: only the project config may settle a default name with use_tools; \
         delete the key here, move the choice to the project config, or launch the qualified \
         <alias>:<name> verb directly",
        crate::one_line::quoted_path(file)
    )
}

/// Validate one tier's `use_mounts` or `use_egress` into the project's choices
/// (#738, AC4).
///
/// Project-only is a property of the key, so every other tier refuses it by
/// presence — empty list included, because a key no reader may honour must not
/// look declared. Grammar and duplicate targets are decided here; whether the
/// named source declares the set is a fact about the reads, so
/// [`validate_use_set_choices`] decides it in `load`.
fn validate_use_sets(
    raw: Option<Vec<String>>,
    key: SetKey,
    kind: FileTierKind<'_>,
    path: &Path,
) -> Result<Option<Vec<SetChoice>>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if !matches!(kind, FileTierKind::Project) {
        return Err(use_sets_refusal(path, key));
    }
    let mut choices: Vec<SetChoice> = Vec::with_capacity(raw.len());
    for (index, entry) in raw.iter().enumerate() {
        let field = key.field();
        let Some(reference) = crate::config_sets::reference::SetReference::parse_body(entry)
            .ok()
            .filter(crate::config_sets::reference::SetReference::is_qualified)
        else {
            return Err(anyhow!(
                "config: {}: {field}[{index}]: write the choice as <alias>:<name>, the qualified \
                 spelling of the {} the project means (for example {field} = [\"repo:agent\"])",
                crate::one_line::quoted_path(path),
                key.noun()
            ));
        };
        let name = reference.name().to_owned();
        if let Some(first) = choices.iter().position(|chosen| chosen.name == name) {
            return Err(anyhow!(
                "config: {}: {field}[{index}]: this entry already chosen at {field}[{first}]; two \
                 entries may not target the one {} name, because together they settle nothing",
                crate::one_line::quoted_path(path),
                key.noun()
            ));
        }
        choices.push(SetChoice {
            index,
            alias: reference
                .alias()
                .expect("a qualified reference carries an alias")
                .clone(),
            name,
        });
    }
    Ok(Some(choices))
}

/// The one sentence every tier but the project answers `use_mounts`/`use_egress`
/// with (#738).
fn use_sets_refusal(file: &Path, key: SetKey) -> anyhow::Error {
    let field = key.field();
    anyhow!(
        "config: {}: {field}: only the project config may settle a {} name with {field}; delete \
         the key here, move the choice to the project config, or select the qualified \
         set:<alias>:<name> reference directly",
        crate::one_line::quoted_path(file),
        key.noun()
    )
}

/// `default_tools` is a config field, so the shipped templates may not declare
/// one: they are a printer's inventory, not a file a launch reads (#750). There
/// is no shipped compatibility grant left to name either — the bare `shell` route
/// takes the authored list, and `agent-vm tools print` writes that header in the
/// file the user pastes (#750, ADR-0083).
fn default_tools_refusal(file: &Path, tier: RefusingTier) -> anyhow::Error {
    let reason = match tier {
        RefusingTier::Project => "default_tools cannot be declared by the project config",
        RefusingTier::Source => "default_tools cannot be declared by a source that is not trusted",
        RefusingTier::BuiltIn => "default_tools cannot be declared by the built-in config",
    };
    anyhow!(
        "config: {}: {reason}; declare it in a config file, where the bare `shell` route takes \
         it and `agent-vm tools print` writes it",
        crate::one_line::quoted_path(file)
    )
}

verus! {

/// The one byte a path uses to separate components — host and guest alike.
/// Named for the path, not the guest, because the two contracts below now
/// serve both domains: [`byte_paths_overlap`] decides guest-path overlap, and
/// [`byte_path_contains`] decides host-path containment for the protected
/// Pi files (ADR-0020). Declared inside the `verus!` block because Verus cannot
/// read a `const` declared outside it (see `defaults.rs`).
pub const PATH_SEPARATOR: u8 = b'/';

/// `p` is a whole **component-wise** prefix of `q`: `q` begins with `p` followed
/// by the separator, so `a/b` is one of `a/b/c` but `a/b` is *not* one of
/// `a/bc`. Byte-level so the decision is translatable; the `Path` → bytes
/// measurement is the trusted adapter ([`guest_paths_overlap`]).
pub open spec fn is_separator_prefix(p: Seq<u8>, q: Seq<u8>) -> bool {
    p.len() < q.len()
        && q.subrange(0, p.len() as int) =~= p
        && q[p.len() as int] == PATH_SEPARATOR
}

/// The **directional** kernel: `a` is `b` itself, or a whole component-wise
/// prefix of it — `a/b` is one of `a/b/c`, but `a/b` is *not* one of `a/bc`.
/// Byte-level so the decision is translatable; the `Path` → bytes measurement
/// is the trusted adapter (`guest_paths_overlap` here, and
/// `protected_host_files`'s `matches` for host paths).
///
/// Two contracts share this body: [`byte_paths_overlap`] is its symmetric
/// wrapper (ADR-0018), and it *is* the containment half of ADR-0020's exposure
/// decision. One loop, one `ensures`, two callers.
pub fn byte_path_contains(a: &[u8], b: &[u8]) -> (result: bool)
    ensures
        result == (a@ =~= b@ || is_separator_prefix(a@, b@)),
{
    let alen = a.len();
    let blen = b.len();
    assert(alen == a@.len());
    assert(blen == b@.len());
    // A longer "ancestor" is never a prefix of its descendant.
    if alen > blen {
        assert(a@ != b@);
        assert(!is_separator_prefix(a@, b@));
        return false;
    }
    let mut i: usize = 0;
    while i < alen
        invariant
            i <= alen,
            alen <= blen,
            alen == a@.len(),
            blen == b@.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases alen - i,
    {
        if a[i] != b[i] {
            assert(a@ != b@);
            assert(!is_separator_prefix(a@, b@));
            return false;
        }
        i += 1;
    }
    if alen == blen {
        assert(a@ =~= b@);
        true
    } else {
        assert(forall|j: int| 0 <= j < alen ==> a@[j] == b@[j]);
        b[alen] == PATH_SEPARATOR
    }
}

/// Two `/`-joined relative guest paths overlap iff they are equal or one is a
/// component-wise ancestor of the other — the symmetric wrapper around
/// [`byte_path_contains`]. This is the single predicate behind four call sites
/// (within-tool, across-tool, against the compiled-in link list, and against
/// the launch's guest mount points) — see ADR-0018.
pub fn byte_paths_overlap(a: &[u8], b: &[u8]) -> (result: bool)
    ensures result == (a@ =~= b@
        || is_separator_prefix(a@, b@)
        || is_separator_prefix(b@, a@)),
{
    byte_path_contains(a, b) || byte_path_contains(b, a)
}

/// The two already-measured facts [`same_reference_scope`] decides on: the two
/// definitions come from the same **tool config tier** and name the same
/// declaring file. Named fields rather than adjacent `bool` parameters, so an
/// argument swap cannot make a cross-tier reference look local.
pub(crate) struct ReferenceScopeFacts {
    pub(crate) same_tier: bool,
    pub(crate) same_file: bool,
}

/// The tool-reference locality decision (#395), contracted (ADR-0018): a
/// reference is in scope **iff** the candidate is in the declaring tool's tier
/// *and* in its declaring file. Total over all four Boolean combinations; in
/// scope never happens when either measured fact fails.
///
/// This proves the conjunction only. What actually keeps a reference tier-local
/// is that the index is keyed by the exact `(origin, name)` pair and that the
/// closure walk folds one visited mask; the measurement above, the index, the
/// traversal and the fold are behaviour-tested trusted adapters.
pub(crate) fn reference_scope_matches(facts: ReferenceScopeFacts) -> (matches: bool)
    ensures
        matches == (facts.same_tier && facts.same_file),
        matches ==> facts.same_tier && facts.same_file,
{
    facts.same_tier && facts.same_file
}

/// One byte accepted in a pane agent hint: ASCII lowercase, a digit, or `-`.
///
/// Deliberately narrower than [`ToolName`]'s alphabet and with no label
/// allowlist: the value is a herdr label, and a new agent must not need a
/// launcher release to be labelled. Every non-ASCII byte fails here, so a
/// Unicode spelling is rejected at its first such byte rather than folded.
pub open spec fn pane_hint_byte_spec(byte: u8) -> bool {
    (b'a' <= byte && byte <= b'z') || (b'0' <= byte && byte <= b'9') || byte == b'-'
}

/// The whole `herdr_agent` decision: accepted iff the bytes are nonempty and
/// every byte is `[a-z0-9-]`. Case is significant and nothing is trimmed.
///
/// This is the parse of untrusted config text before it enters the host's own
/// environment (ADR-0018), not a sandbox authorization: the launcher's re-exec
/// reads an already-validated [`PaneAgentHint`].
// The `<=` spelling (rather than clippy's suggested `(b'a'..=b'z').contains`) is
// kept so the exec bytes stay syntactically the predicate the `verus!` spec fn
// unfolds to — the same allow and the same reason as
// `config_mounts::mount_set_name_bytes`.
#[allow(clippy::manual_range_contains)]
pub fn pane_hint_token_bytes(bytes: &[u8]) -> (valid: bool)
    ensures
        valid == (bytes@.len() > 0
            && forall|i: int| 0 <= i < bytes@.len() ==> pane_hint_byte_spec(bytes@[i])),
{
    let len = bytes.len();
    if len == 0 {
        return false;
    }
    let mut i: usize = 0;
    while i < len
        invariant
            i <= len,
            len == bytes@.len(),
            len > 0,
            forall|j: int| 0 <= j < i ==> pane_hint_byte_spec(bytes@[j]),
        decreases len - i,
    {
        let byte = bytes[i];
        if !((b'a' <= byte && byte <= b'z')
            || (b'0' <= byte && byte <= b'9')
            || byte == b'-')
        {
            // `i` is the counterexample: inside the slice and not accepted.
            return false;
        }
        i += 1;
    }
    true
}

} // verus!

/// `true` when linking both `a` and `b` into the guest HOME would make one
/// shadow the other. Both must be normalized relative paths (`PersistPath`'s
/// invariant, or a compiled-in `HomeLink::home_relative`).
///
/// The trusted half of [`byte_paths_overlap`]: `OsStr::as_bytes`, plus the
/// *invariant* that a normalized persist path's `Path` rendering is its
/// components joined by single `/` (established by [`normalize_persist`], not
/// proved). Recorded in ADR-0018's trusted-boundary list.
pub(crate) fn guest_paths_overlap(a: &Path, b: &Path) -> bool {
    byte_paths_overlap(a.as_os_str().as_bytes(), b.as_os_str().as_bytes())
}

fn validate_persist(
    raw: Vec<String>,
    origin: &ToolOrigin,
    index: usize,
    name: &ToolName,
) -> Result<Vec<PersistPath>> {
    let mut persist: Vec<PersistPath> = Vec::with_capacity(raw.len());
    for (position, declaration) in raw.into_iter().enumerate() {
        let normalized = normalize_persist(&declaration).map_err(|reason| {
            tool_error(
                origin,
                index,
                name,
                format!("persist[{position}]: {reason}"),
            )
        })?;
        // O(n²) over a handful of declared paths, deliberately: the predicate is
        // overlap, not equality, so a `HashSet` cannot answer it. Two distinct
        // normalized spellings of the same path are impossible
        // (`normalize_persist`), so `==` identifies the exact-duplicate case and
        // keeps today's message byte-for-byte.
        for existing in &persist {
            if !guest_paths_overlap(existing.as_path(), &normalized) {
                continue;
            }
            if existing.as_path() == normalized.as_path() {
                return Err(tool_error(
                    origin,
                    index,
                    name,
                    format!(
                        "persist[{position}]: duplicate declaration; this tool already claims the normalized path"
                    ),
                ));
            }
            return Err(tool_error(
                origin,
                index,
                name,
                format!(
                    "persist[{position}]: overlaps this tool's persist path {}; one would shadow the other",
                    quoted_path(existing.as_path())
                ),
            ));
        }
        // The compiled-in link list is derived from `guest_home_links()`, never
        // a hand-copied list, so a provider added later is covered
        // automatically. A `persist` entry that is an ancestor *or* descendant
        // of a reserved path would silently shadow a credential dir or be
        // shadowed by it.
        for link in crate::credential_provider::guest_home_links() {
            if guest_paths_overlap(&normalized, Path::new(link.home_relative)) {
                return Err(tool_error(
                    origin,
                    index,
                    name,
                    format!(
                        "persist[{position}]: {} overlaps the reserved guest HOME path {}, which agent-vm links to the project state dir",
                        quoted_path(&normalized),
                        link.home_relative
                    ),
                ));
            }
        }
        persist.push(PersistPath(normalized));
    }
    Ok(persist)
}

/// Validate guest **Unix** path components before normalization. Returns a
/// relative path of normal components, or a static reason (never the value).
fn normalize_persist(declaration: &str) -> std::result::Result<PathBuf, &'static str> {
    if declaration.is_empty() {
        return Err("must not be empty");
    }
    if declaration.contains('\0') {
        return Err("must not contain NUL");
    }
    if declaration.starts_with('/') {
        return Err("must be relative to the guest HOME, not absolute");
    }

    let mut normalized = PathBuf::new();
    let mut has_component = false;
    for component in declaration.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                return Err("must not contain a `..` component, even one that could cancel out");
            }
            normal => {
                normalized.push(normal);
                has_component = true;
            }
        }
    }
    if !has_component {
        return Err("must name a path below the guest HOME, not HOME itself");
    }
    Ok(normalized)
}

/// Validate guest env declarations. `BTreeMap` iteration is key-sorted, which
/// is both the order the pairs are published in and the order definition
/// equality compares — so two configs that differ only in declaration order
/// are the same tool.
fn validate_env(
    raw: BTreeMap<String, String>,
    origin: &ToolOrigin,
    index: usize,
    name: &ToolName,
) -> Result<BTreeMap<String, String>> {
    for (key, value) in &raw {
        if let Err(reason) = check_env_key(key) {
            return Err(tool_error(
                origin,
                index,
                name,
                format!("env key {}: {reason}", quoted_str(key)),
            ));
        }
        // Key only, never the value: a user may have mistaken this for a
        // place to put a credential (same rule as `args`).
        if value.contains('\0') {
            return Err(tool_error(
                origin,
                index,
                name,
                format!("env {}: value must not contain NUL", quoted_str(key)),
            ));
        }
    }
    Ok(raw)
}

/// An env entry crosses `execve` as a NUL-terminated `KEY=VALUE` string, so a
/// key carrying `=` or NUL would re-split or truncate somewhere downstream
/// instead of failing. Whitespace/control keys are unreachable from any shell
/// and are almost certainly a typo. Returns a static reason, never the value.
fn check_env_key(key: &str) -> std::result::Result<(), &'static str> {
    if key.is_empty() {
        return Err("must not be empty");
    }
    if key.contains('=') {
        return Err("must not contain '='");
    }
    if key.contains('\0') {
        return Err("must not contain NUL");
    }
    if key
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err("must not contain whitespace or control characters");
    }
    // Rejected here, not for safety, but for the *diagnostic*: the vendored SDK
    // rejects this prefix too (`SandboxBuilder::env`,
    // vendor/microsandbox/sdk/rust/lib/sandbox/builder.rs:917-924, re-checked at
    // build() by validate_env, .../sandbox/mod.rs:1565-1574) — but it surfaces
    // as a late `preparing sandbox config: …` with no file and no declaration
    // index. One vendored prefix with one owner is not a deny-list (D3d).
    if key.starts_with("MSB_") {
        return Err("must not use the reserved MSB_ prefix (microsandbox owns it)");
    }
    // The guest identity triple, and only it. The launcher owns all three
    // names in both modes and publishes the triple after the tool map
    // (`user::guest_identity_env` in default mode, `user::root_identity_env`
    // under `--root`), so a declaration here could only be silently inert.
    // Validation cannot be mode-aware (this module knows nothing about
    // launch), so the rejection is unconditional. D3c.
    if matches!(key, "HOME" | "USER" | "LOGNAME") {
        return Err(
            "must not be declared by a tool (agent-vm owns the guest identity environment)",
        );
    }
    Ok(())
}

fn supported_provider_names() -> String {
    CredentialProvider::ALL
        .into_iter()
        .map(|provider| provider.config_name())
        .collect::<Vec<_>>()
        .join(", ")
}

// ---------------------------------------------------------------------------
// Diagnostics: value-safe and control-byte-safe
// ---------------------------------------------------------------------------

/// A validation error that names the tier, file and declaration, never a value.
fn declaration_error(
    origin: &ToolOrigin,
    index: usize,
    name: Option<&str>,
    detail: impl fmt::Display,
) -> anyhow::Error {
    let label = match name {
        Some(name) => format!("tool {}", quoted_str(name)),
        None => "tool".to_string(),
    };
    anyhow!(
        "config: {} declaration [{index}] {label}: {detail}",
        describe_origin(origin)
    )
}

fn tool_error(
    origin: &ToolOrigin,
    index: usize,
    name: &ToolName,
    detail: impl fmt::Display,
) -> anyhow::Error {
    declaration_error(origin, index, Some(name.as_str()), detail)
}

/// **R1.** The TOML/serde error text is untrusted (a wrong-type message can
/// echo an argument secret), so the entire dependency message is replaced by
/// a fixed schema-repair message plus a numeric span location. The original
/// error is not retained as a source.
fn deserialize_error(file: &Path, text: &str, error: &toml::de::Error) -> anyhow::Error {
    let location = match error.span() {
        Some(span) => {
            let (line, column) = line_column(text, span.start);
            format!(":{line}:{column}")
        }
        None => String::new(),
    };
    anyhow!(
        "config: {}{location}: invalid TOML or tool schema; check syntax and field types. \
         Required: a string `name` and `command`; an optional string `herdr_agent`; \
         `args`, `credentials`, `tools`, `persist`, `mounts`, `network_requests` and \
         `ignore_egress` are arrays of strings; `env` is a table of string values; \
         the top-level `image` and each tool's `command` are strings; the top-level \
         `sources`, accepted only in the project tier, is an array of `[[sources]]` tables \
         (or `sources = []`); the top-level \
         `mounts` and each `[[tools]]`'s `mounts` are arrays of mount declarations or mount-set \
         names; `[mount_sets]` is a table of named arrays of those mount declarations or mount-set \
         names, and `[egress_sets]` is a table of named arrays of egress allowances or `set:NAME` \
         egress references — not mount syntax. Both tables are user-tier only; a project or \
         sourced declaration is refused. TOML assigns keys to the most recent `[table]` header, so \
         write the top-level `mounts` before the first header and give each tool or set its entries \
         in its own array. Nested tables are not mount sets or egress sets.",
        crate::one_line::quoted_path(file)
    )
}

pub(crate) fn utf8_error(file: &Path) -> anyhow::Error {
    anyhow!(
        "config: {} is not valid UTF-8; config files must be UTF-8-encoded TOML",
        crate::one_line::quoted_path(file)
    )
}

/// **R2.** Reused-reader errors interpolate a raw `path.display()` and may
/// carry a whole cause chain. Escape every link and return a fresh error with
/// no original attached, preserving the operation and the reasons.
///
/// The links are *measured* text — `host_paths` builds them from a path the user
/// named — so they take the one-line policy, not [`escape_bytes`]: control
/// characters are escaped, which is what keeps a cause from forging a line, while
/// a non-ASCII directory stays readable. Byte-escaping them spelled the same
/// `$HOME` two ways in one sentence, the outer copy quoted and the cause not.
fn safe_anyhow_error(operation: &str, path: &Path, error: &anyhow::Error) -> anyhow::Error {
    let reasons = error
        .chain()
        .map(|cause| crate::one_line::text(&cause.to_string()).to_string())
        .collect::<Vec<_>>()
        .join(": ");
    anyhow!(
        "config: {operation} {}: {reasons}",
        crate::one_line::quoted_path(path)
    )
}

/// The same boundary for direct `std::io::Error`s (HOME/cwd discovery).
fn safe_io_error(operation: &str, path: &Path, error: &std::io::Error) -> anyhow::Error {
    anyhow!(
        "config: {operation} {}: {}",
        crate::one_line::quoted_path(path),
        crate::one_line::text(&error.to_string())
    )
}

pub(crate) fn line_column(text: &str, offset: usize) -> (usize, usize) {
    let clamped = offset.min(text.len());
    let mut line = 1;
    let mut column = 1;
    for (index, character) in text.char_indices() {
        if index >= clamped {
            break;
        }
        if character == '\n' {
            line += 1;
            column = 1;
        } else {
            column += 1;
        }
    }
    (line, column)
}

/// Render untrusted bytes (path components, reason text) so no terminal
/// control byte can reach the screen: printable ASCII passes through,
/// backslash is doubled for reverse-readability, and every other byte —
/// including DEL, invalid UTF-8, newline, and ESC — becomes `\xNN`.
fn escape_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            0x20..=0x7e => out.push(byte as char),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
    out
}

/// Render a **config-chosen** path double-quoted with [`escape_bytes`]'s
/// byte-escaping: every non-ASCII byte becomes `\xNN`, and `\` and `"` are
/// doubled. `mount` renders a declaration's origin through this rather than
/// `{:?}`, so one launch cannot show two escapings of the same config entry.
///
/// A **measured** path — a config file's own location, `$HOME`, a reader's cause
/// text — uses [`crate::one_line::quoted_path`] instead: same quoting, but
/// non-ASCII prints as itself, because the reader has to recognise the directory
/// they named. The two are not interchangeable: the byte policy is for text a
/// config file *chose* and a report may compare, and every path the reports and
/// runtime messages converted so far render through [`crate::one_line`] (issues
/// #410, #414, #419, #420, #422). Not the whole crate: `clipboard`,
/// `embedded_runtime`, `msb_install` and others still interpolate
/// `Path::display()` into their own error contexts, and the ratchet in
/// [`crate::one_line`] records how many each module has left.
///
/// Two kinds of caller straddle the line on purpose. `mount::claim_clause` quotes
/// both sides of a config-origin claim conflict through this function, so an argv
/// or follow-links-discovered spelling gets the byte policy when it shares a
/// sentence with a config entry; the sentence only exists in mixed or config form,
/// and a conflict must not read as two different paths. And every
/// `mount::Declaration` sentence that *attributes* an entry (`host_path`,
/// `fork_root`, `node_kind`, `validating_source_context`, `fork_root_context`)
/// byte-escapes the path it names, so that one sentence never carries two
/// renderings of a path and an attributed entry cannot read as two entries. There
/// the path may be the entry's own text (a declared spelling) or something the
/// declaration was resolved to (a canonicalized target); both keep the byte
/// policy. A sentence that reports an operation on a file (`unable to stat …`,
/// `creating …`) is not a declaration rendering and takes [`crate::one_line`]
/// instead.
pub(crate) fn quoted_path(path: &Path) -> String {
    format!("\"{}\"", escape_bytes(path.as_os_str().as_bytes()))
}

/// Wrap a value in double quotes with the same control-byte escaping as
/// [`quoted_path`]. Exposed so `doctor`'s config warnings quote tool names
/// exactly the way config's own diagnostics do.
pub(crate) fn quoted_str(text: &str) -> String {
    format!("\"{}\"", escape_bytes(text.as_bytes()))
}

/// Escape every non-ASCII byte as `\xNN`: the policy for **config-chosen text** —
/// tool names, commands, image references — where two values that differ only
/// outside ASCII must not look identical in one report.
///
/// [`crate::one_line`] is the other policy — control characters only — and it is
/// the one the modules [`crate::one_line`] lists use for every path they print,
/// because a path a user has to read back and perhaps copy
/// (`/home/boger/проект`) must print as itself. The two are not interchangeable: what stays here is text a config file
/// chose and a report may compare, which is [`quoted_str`] and [`quoted_path`]'s
/// job for the quoted forms, plus the *declaration* sentences [`quoted_path`]
/// documents. `doctor`'s module doc lists the channels that print validated names
/// raw instead.
pub(crate) fn escape_str(text: &str) -> String {
    escape_bytes(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::collections::HashSet;
    use std::fs;

    fn catalog_error_chain(report: &ConfigReport) -> String {
        format!("{:#}", report.catalog().unwrap_err())
    }

    fn catalog_error_display(report: &ConfigReport) -> String {
        report.catalog().unwrap_err().to_string()
    }

    /// ADR-0076 R3: the verified project config may now grant egress. Its
    /// `[network]` is adopted through the ADR-0073 verdict and reported like any
    /// other contributing `[network]` table.
    #[test]
    fn project_network_table_is_adopted_after_the_verified_read() {
        let f = Fixture::new();
        f.project("[network]\nallow_lan = true\nallow_egress = [\"10.0.0.0/8\"]");
        let report = f
            .load()
            .expect("the verified project config may grant egress");
        assert_eq!(
            report.user_network(),
            Some(&UserNetwork::for_test(
                &f.project,
                user_network::SavedGroups {
                    lan: Some(true),
                    ..Default::default()
                },
                &["10.0.0.0/8"],
            ))
        );
        assert_eq!(report.user_network().unwrap().file(), f.project);
    }

    #[test]
    fn user_network_table_is_parsed_and_reported() {
        let f = Fixture::new();
        f.user("[network]\nallow_lan = true\nallow_egress = [\"10.0.0.0/8\"]");
        let report = f.load().unwrap();
        assert_eq!(
            report.user_network(),
            Some(&UserNetwork::for_test(
                &f.user,
                user_network::SavedGroups {
                    lan: Some(true),
                    ..Default::default()
                },
                &["10.0.0.0/8"]
            ))
        );
        assert_eq!(report.user_network().unwrap().file(), f.user);
    }

    #[test]
    fn network_refusal_never_echoes_values_or_unknown_keys() {
        for user in [false, true] {
            let f = Fixture::new();
            let text = "[network]\nsk_live_abc = \"hunter2\"\nother = \"10.9.8.7\"";
            if user {
                f.user(text);
            } else {
                f.project(text);
            }
            let message = f.load().unwrap_err().to_string();
            assert!(message.contains("[network]"));
            for secret in ["sk_live_abc", "hunter2", "10.9.8.7", "other"] {
                assert!(!message.contains(secret));
            }
        }
    }

    /// Present-empty is still present: the project config's `[network]` is
    /// recorded and grants nothing (ADR-0076 R3).
    #[test]
    fn empty_project_network_table_is_adopted_and_grants_nothing() {
        let f = Fixture::new();
        f.project("[network]");
        let report = f.load().expect("an empty [network] is adopted");
        assert_eq!(
            report.user_network(),
            Some(&UserNetwork::for_test(&f.project, Default::default(), &[]))
        );
    }

    #[test]
    fn shipped_defaults_declare_no_network_table() {
        let raw: RawConfig = toml::from_str(DEFAULT_TOOLS_TOML).unwrap();
        assert!(raw.network.is_none());
        assert!(default_tools().is_ok());
    }

    #[test]
    fn builtin_network_table_is_refused_naming_setting_and_tier() {
        for text in [
            "[network]\n",
            "[network]\nallow_lan = true\nallow_egress = [\"sk-live-SENTINEL-305\"]\n",
        ] {
            let message = tools_from_builtin_text(text).unwrap_err().to_string();
            assert!(message.contains("default-tools.toml"));
            assert!(message.contains("network access cannot be granted by the built-in config"));
            assert!(!message.contains("sk-live-SENTINEL-305"));
            if text.contains("allow_lan") {
                assert!(message.contains("network.allow_lan, network.allow_egress"));
            } else {
                assert!(message.contains("[network]"));
            }
        }
        assert_eq!(
            tools_from_builtin_text(DEFAULT_TOOLS_TOML).unwrap(),
            default_tools().unwrap()
        );
    }

    #[test]
    fn empty_user_network_table_is_verified_and_grants_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        f.user("[network]\n");
        assert_eq!(
            f.load().unwrap().user_network(),
            Some(&UserNetwork::for_test(&f.user, Default::default(), &[]))
        );
        fs::set_permissions(&f.user, fs::Permissions::from_mode(0o664)).unwrap();
        assert!(
            f.load()
                .unwrap_err()
                .to_string()
                .contains("group- or other-writable")
        );
    }

    #[test]
    fn symlinked_user_config_without_network_still_loads() {
        let f = Fixture::new();
        let target = f.user.with_file_name("dotfile");
        write_file(&target, &one_tool("custom"));
        std::os::unix::fs::symlink(&target, &f.user).unwrap();
        assert!(f.load().is_ok());
        write_file(&target, "[network]\n");
        assert!(
            f.load()
                .unwrap_err()
                .to_string()
                .contains("reached through a symbolic link")
        );
    }

    #[test]
    fn symlinked_user_config_with_network_is_refused() {
        let f = Fixture::new();
        let target = f.user.with_file_name("dotfile");
        write_file(&target, "[network]\nallow_host = true\n");
        std::os::unix::fs::symlink(&target, &f.user).unwrap();
        assert!(
            f.load()
                .unwrap_err()
                .to_string()
                .contains("reached through a symbolic link")
        );
    }

    #[test]
    fn user_network_in_a_tools_only_file_does_not_change_the_catalog() {
        let f = Fixture::new();
        f.user(&one_tool("custom"));
        let before_report = f.load().unwrap();
        let before: Vec<_> = before_report
            .declarations()
            .launch_tools()
            .map(tool_summary)
            .collect();
        f.user(&format!(
            "{}\n[network]\nallow_lan = true\n",
            one_tool("custom")
        ));
        let after_report = f.load().unwrap();
        let after: Vec<_> = after_report
            .declarations()
            .launch_tools()
            .map(tool_summary)
            .collect();
        assert_eq!(after, before);
    }

    // -- user mounts (#394 / ADR-0046) -------------------------------------

    /// A mount-bearing file is authority-bearing even when the list is empty:
    /// presence, not contents, is what makes it so. The positive control (the
    /// same symlink without the key) is what proves the refusal is about the
    /// key rather than about symlinks.
    #[test]
    fn present_empty_mounts_through_a_symlink_is_refused() {
        let f = Fixture::new();
        f.symlinked_user("mounts = []\n");
        let error = f.load().unwrap_err().to_string();
        assert!(
            error.contains("mounts requires config.toml to be a regular file"),
            "{error}"
        );
        assert!(error.contains("review the mounts list"), "{error}");
        assert!(!error.contains("[network]"), "{error}");

        let f = Fixture::new();
        f.symlinked_user("");
        let report = f.load().unwrap();
        assert!(report.user_mounts().is_none());
        // The same file, once it declares `mounts`, is refused.
        write_file(&f.user.with_file_name("dotfile"), "mounts = []\n");
        assert!(
            f.load()
                .unwrap_err()
                .to_string()
                .contains("mounts requires config.toml to be a regular file")
        );
    }

    /// Omitted and present-empty are different facts, and both stay readable
    /// from the retained report.
    #[test]
    fn omitted_mounts_are_none_and_present_empty_selects_nothing() {
        let f = Fixture::new();
        let report = f.user(&one_tool("custom")).load().unwrap();
        assert!(report.user_mounts().is_none());
        assert!(!report.declares_no_tools());

        let report = f
            .user(&format!("mounts = []\n{}", one_tool("custom")))
            .load()
            .unwrap();
        let mounts = report.user_mounts().expect("present-empty is present");
        assert_eq!(mounts.len(), 0);
        assert_eq!(mounts.file(), f.user.as_path());
        assert!(mounts.defaults().is_none_or(ResolvedMountList::is_empty));
        // A mounts-only file declares no tools, so the shipped defaults stand.
        let report = f.user("mounts = [\"/a\"]\n").load().unwrap();
        assert!(report.declares_no_tools());
        assert_eq!(report.user_mounts().map(UserMounts::len), Some(1));
    }

    /// `[network]` diagnostics keep their pre-#394 bytes; the subject only
    /// changes when `mounts` is the field that made the file authority-bearing.
    #[test]
    fn refusal_subject_names_exactly_the_declared_fields() {
        for (body, label, object, without) in [
            (
                "[network]\n",
                "[network]",
                "review the [network] table",
                "without [network] still",
            ),
            (
                "mounts = []\n",
                "mounts",
                "review the mounts list",
                "without mounts still",
            ),
            (
                "mounts = []\n[network]\n",
                "[network] and mounts",
                "review the [network] table and mounts list",
                "without [network] or mounts still",
            ),
            (
                "[mount_sets]\n",
                "[mount_sets]",
                "review the [mount_sets] table",
                "without [mount_sets] still",
            ),
            (
                "mounts = []\n[mount_sets]\n",
                "mounts and [mount_sets]",
                "review the mounts list and [mount_sets] table",
                "without mounts or [mount_sets] still",
            ),
            (
                "[mount_sets]\n[network]\n",
                "[network] and [mount_sets]",
                "review the [network] table and [mount_sets] table",
                "without [network] or [mount_sets] still",
            ),
            (
                "mounts = []\n[mount_sets]\n[network]\n",
                "[network], mounts and [mount_sets]",
                "review the [network] table, mounts list and [mount_sets] table",
                "without [network], mounts or [mount_sets] still",
            ),
            // #511: the fourth field names itself, alone and in the full
            // combination, and never borrows `[network]`'s words.
            (
                "[egress_sets]\n",
                "[egress_sets]",
                "review the [egress_sets] table",
                "without [egress_sets] still",
            ),
            (
                "mounts = []\n[egress_sets]\n",
                "mounts and [egress_sets]",
                "review the mounts list and [egress_sets] table",
                "without mounts or [egress_sets] still",
            ),
            (
                "mounts = []\n[mount_sets]\n[network]\n[egress_sets]\n",
                "[network], mounts, [mount_sets] and [egress_sets]",
                "review the [network] table, mounts list, [mount_sets] table and [egress_sets] table",
                "without [network], mounts, [mount_sets] or [egress_sets] still",
            ),
        ] {
            let f = Fixture::new();
            f.symlinked_user(body);
            let error = f.load().unwrap_err().to_string();
            assert!(
                error.contains(&format!(
                    ": {label} requires config.toml to be a regular file"
                )),
                "{label}: {error}"
            );
            assert!(error.contains(object), "{label}: {error}");
            assert!(error.contains(without), "{label}: {error}");
        }
    }

    /// ADR-0076 R3: a verified project config's own `mounts` is adopted, empty and
    /// non-empty alike. A wrong type is still a schema error, from the mount
    /// parser rather than a refusal.
    #[test]
    fn project_mounts_are_adopted_after_the_verified_read() {
        for (body, expected) in [("mounts = []\n", 0usize), ("mounts = [\"/a:/g:ro\"]\n", 1)] {
            let f = Fixture::new();
            f.project(body);
            let report = f.load().unwrap_or_else(|error| panic!("{body}: {error}"));
            assert_eq!(
                report.user_mounts().map(UserMounts::len),
                Some(expected),
                "{body}"
            );
        }
        let f = Fixture::new();
        f.project("mounts = \"x\"\n");
        let error = f.load().unwrap_err().to_string();
        assert!(error.contains("must be an array"), "{error}");
    }

    /// The built-in catalog cannot declare mounts either, and `[network]` still
    /// wins on a body that declares both.
    #[test]
    fn builtin_mounts_are_refused() {
        for body in ["mounts = []\n", "mounts = [\"/a\"]\n", "[mounts]\n"] {
            let error = tools_from_builtin_text(body).unwrap_err().to_string();
            assert!(
                error.contains(
                    "config: \"default-tools.toml\": mounts cannot be declared by the \
                     built-in config; use --mount launch options, or mounts in the user config"
                ),
                "{body}: {error}"
            );
        }
        let error =
            tools_from_builtin_text("mounts = []\n[network]\nallow_host = true\n").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("network access cannot be granted by the built-in config")
        );
    }

    /// `[mount_sets]` is authority-bearing by presence alone: an empty table, an
    /// empty named list and a wrong type all trigger the verified read, exactly as
    /// `mounts = []` does. The positive control is the same symlink without the
    /// table.
    #[test]
    fn mount_sets_presence_requires_a_verified_file() {
        for body in [
            "[mount_sets]\n",
            "[mount_sets]\nagent = []\n",
            "mount_sets = 7\n",
            "mount_sets = []\n",
        ] {
            let f = Fixture::new();
            f.symlinked_user(body);
            let error = f.load().unwrap_err().to_string();
            assert!(
                error.contains("[mount_sets] requires config.toml to be a regular file"),
                "{body}: {error}"
            );
            assert!(
                error.contains("review the [mount_sets] table"),
                "{body}: {error}"
            );
            // A file without any authority-bearing field is still accepted through
            // a symlink, so the refusal above is about this table.
            assert!(!error.contains("[network]"), "{body}: {error}");
        }
        let f = Fixture::new();
        f.symlinked_user("");
        assert!(f.load().unwrap().user_mounts().is_none());
        write_file(&f.user.with_file_name("dotfile"), "[mount_sets]\n");
        assert!(
            f.load()
                .unwrap_err()
                .to_string()
                .contains("[mount_sets] requires config.toml to be a regular file")
        );
    }

    /// A sets-only user file is a verified namespace with no automatic selection,
    /// and it keeps the shipped tools: definitions mount nothing by themselves.
    #[test]
    fn mount_sets_definitions_alone_select_nothing() {
        let f = Fixture::new();
        let report = f
            .user("[mount_sets]\nempty = []\nagent = [\"/a:/g:ro\"]\n")
            .load()
            .unwrap();
        assert!(report.declares_no_tools());
        let mounts = report.user_mounts().expect("a sets-only file is present");
        assert!(!mounts.has_defaults());
        assert!(mounts.defaults().is_none());
        let name = crate::config_mounts::MountSetName::parse("agent").unwrap();
        assert_eq!(mounts.requests_for_set(&name).map(|r| r.len()), Some(1));
        assert_eq!(
            mounts
                .requests_for_set(&crate::config_mounts::MountSetName::parse("empty").unwrap())
                .map(|requests| requests.len()),
            Some(0)
        );
    }

    /// A top-level key written after a `[mount_sets]` header is scoped into that
    /// table, so the reserved fields are refused by name. `mounts` is the one that
    /// used to load — a well-shaped set named `mounts` that selected nothing — and
    /// `image` the one that failed as an unexplained `mount_sets[1]` type error.
    #[test]
    fn mount_sets_refuse_the_top_level_field_names() {
        for (name, value) in [
            ("image", "\"agent-vm-standard:local\""),
            ("mounts", "[\"/a:/g:ro\"]"),
            ("mount_sets", "{}"),
            ("network", "{}"),
            ("tools", "[]"),
        ] {
            let f = Fixture::new();
            let error = f
                .user(&format!("[mount_sets]\n{name} = {value}\n"))
                .load()
                .unwrap_err()
                .to_string();
            assert_eq!(
                error,
                format!(
                    "config: {:?}: mount_sets[0]: {name} is not a mount set; a top-level {name} \
                     must be written before the first table header (keys after [mount_sets] \
                     belong to it)",
                    f.user
                ),
                "{name}"
            );
        }
    }

    /// The reserved set names are the top-level field names. Each one still loads as
    /// a top-level key — `deny_unknown_fields` refuses anything else, so acceptance
    /// is membership — and the fixture list is the struct's own field list, so a
    /// field removed from `RawConfig` cannot leave a stale reservation behind. (A
    /// *new* field needs a matching reservation in `TOP_LEVEL_FIELDS`; nothing here
    /// can see that omission, which is why reserving is a documented review step.)
    #[test]
    fn reserved_set_names_are_the_top_level_fields() {
        let fields = [
            ("default_tools", "[]"),
            ("dockerfile", "\"Dockerfile\""),
            ("egress_sets", "{}"),
            ("image", "\"agent-vm-standard:local\""),
            ("mounts", "[]"),
            ("mount_sets", "{}"),
            ("network", "{}"),
            ("runtime_hook", "true"),
            ("sources", "[]"),
            ("tools", "[]"),
            ("use_egress", "[]"),
            ("use_mounts", "[]"),
            ("use_tools", "[]"),
        ];
        assert_eq!(fields.map(|(name, _)| name), TOP_LEVEL_FIELDS);
        for (name, value) in fields {
            // `sources` and the three `use_*` keys are the project config's own
            // (flat sourcing, ADR-0074; project-only choices, #749 and #738);
            // every other field still loads in the user tier.
            // `dockerfile` is the project config's own and is read at load, so
            // the fixture must be a project that has the file it names.
            let result = if matches!(
                name,
                "runtime_hook" | "sources" | "use_tools" | "use_mounts" | "use_egress"
            ) {
                SourcesFixture::new().with_project(&format!("{name} = {value}\n"))
            } else if name == "dockerfile" {
                // Read at load, so the fixture must hold the file it names.
                let fixture = SourcesFixture::new();
                fixture.write_repo("Dockerfile", "FROM scratch\n");
                fixture.write_project(&format!("{name} = {value}\n"));
                fixture.load()
            } else {
                Fixture::new().user(&format!("{name} = {value}\n")).load()
            };
            result.unwrap_or_else(|error| panic!("{name} must be a top-level field: {error:#}"));
        }
    }

    /// Every field the writer may refuse a stray `image` in is a top-level field of
    /// this schema, so the policy beside [`RawConfig`] cannot name a table serde
    /// would refuse first, and a renamed field breaks this before it silently stops
    /// being checked in the writer.
    #[test]
    fn image_owner_fields_are_top_level_fields() {
        for (name, owner) in IMAGE_OWNER_FIELDS {
            assert!(
                TOP_LEVEL_FIELDS.contains(&name),
                "{name} ({}) is a top-level field",
                owner.label()
            );
        }
    }

    /// #738 P3: a project `[egress_sets]` is an **inert declaration**. Empty,
    /// empty-named and populated tables load, grant nothing and select nothing by
    /// being present; a wrong *type* is still the schema error. This is the
    /// acceptance twin of the retired `egress-sets-project-accepted` row, so the
    /// coverage the retirement removed is replaced here in the same commit.
    #[test]
    fn project_egress_sets_are_inert_declarations() {
        for body in [
            "[egress_sets]\n",
            "[egress_sets]\ncorp = []\n",
            "[egress_sets]\ncorp = [\"tcp://project.example:443\"]\n",
        ] {
            let f = Fixture::new();
            f.project(body);
            let report = f.load().unwrap_or_else(|error| panic!("{body}: {error:#}"));
            assert!(
                report.user_network().is_none(),
                "{body}: a project's sets grant nothing by themselves"
            );
            assert!(
                report.user_mounts().is_none(),
                "{body}: a project's sets select no mount"
            );
        }
        // A wrong type is still the schema error, with the numeric site and no
        // value echoed.
        let f = Fixture::new();
        f.project("egress_sets = 7\n");
        let error = f.load().unwrap_err().to_string();
        assert!(
            error.contains("egress_sets: must be a table of named arrays"),
            "{error}"
        );
        // A project set entry that no source declares is a load error naming the
        // entry's site and the resolver's value-free sentence.
        let f = Fixture::new();
        f.project("[egress_sets]\nall = [\"set:missing\"]\n");
        let error = f.load().unwrap_err().to_string();
        assert!(
            error.contains("egress_sets[0][0]:")
                && error.contains("no file this project reads declares an egress set"),
            "{error}"
        );
    }

    #[test]
    fn builtin_egress_sets_are_refused() {
        for body in [
            "[egress_sets]\n",
            "[egress_sets]\na = []\n",
            "egress_sets = 7\n",
        ] {
            let error = tools_from_builtin_text(body).unwrap_err().to_string();
            assert_eq!(
                error,
                "config: \"default-tools.toml\": egress_sets cannot be declared by the built-in \
                 config; declare sets in a project or sourced config and select them with set:NAME",
                "{body}"
            );
        }
    }

    /// A12 and Q6: an empty `[egress_sets]` through a symlink is refused at load
    /// with the `[egress_sets]` subject, with nothing referencing it.
    #[test]
    fn egress_sets_presence_requires_a_verified_file() {
        for body in [
            "[egress_sets]\n",
            "[egress_sets]\ncorp = [\"10.0.0.5\"]\n",
            "egress_sets = 7\n",
        ] {
            let f = Fixture::new();
            f.symlinked_user(body);
            let error = f.load().unwrap_err().to_string();
            assert!(
                error.contains("[egress_sets] requires config.toml to be a regular file"),
                "{body}: {error}"
            );
            assert!(error.contains("review the [egress_sets] table"), "{error}");
            assert!(
                error.contains("(a symlinked config without [egress_sets] still works)"),
                "{error}"
            );
            assert!(!error.contains("[network]"), "{error}");
        }
        // The same file without the table keeps loading, so the refusal above is
        // about this field and not about symlinks in general.
        let f = Fixture::new();
        f.symlinked_user("[[tools]]\nname = \"custom\"\ncommand = \"custom\"\n");
        assert!(f.load().is_ok());
    }

    /// A21 and R20, restated for #735: `tool:NAME` no longer exists, so a set body
    /// reaches **no** tool at all — not this file's, not the project tier's, not the
    /// shipped catalog's — and the only cross-file shape left is `set:NAME`.
    #[test]
    fn egress_set_bodies_reach_no_tool_entries() {
        let f = Fixture::new();
        f.user(
            "[[tools]]\nname = \"codex\"\ncommand = \"codex\"\n\
             network_requests = [\"api.openai.com\"]\n\
             [egress_sets]\ncorp = [\"tcp://api.openai.com:443\", \"10.0.0.5\"]\n\
             [network]\nallow_egress = [\"set:corp\"]\n",
        );
        // The project declares a same-named tool reaching somewhere else: a
        // resolution that consulted the merged catalog would grant this too.
        f.project(
            "[[tools]]\nname = \"codex\"\ncommand = \"codex\"\n\
             network_requests = [\"project.example\"]\n",
        );
        let report = f.load().unwrap();
        let allowances = report.user_network().unwrap().allowances();
        assert_eq!(
            allowances
                .allowances()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["tcp://api.openai.com:443", "10.0.0.5/32"]
        );
        assert_eq!(
            allowances
                .references()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["set:corp"]
        );
        // `tool:NAME` is gone (#735), so a set body cannot reach any tool — and the
        // project's same-named definition contributes nothing to the user file's
        // authority either way. A `set:` naming a set only the project declares is
        // the surviving cross-file shape, and it is an unknown set.
        let f = Fixture::new();
        f.user("[egress_sets]\ncorp = [\"set:project-only\"]\n");
        f.project(
            "[[tools]]\nname = \"project-only\"\ncommand = \"c\"\n\
             network_requests = [\"project.example\"]\n",
        );
        let error = f.load().unwrap_err().to_string();
        assert!(error.contains("egress_sets[0][0]:"), "{error}");
        assert!(
            error.contains("no file this project reads declares an egress set of that name"),
            "{error}"
        );
        assert!(!error.contains("project.example"), "{error}");
    }

    /// A26(a) and R19: every load stage reports before every later one, so each
    /// pair of the five stages is exercised with a fixture where both defects are
    /// present and only the earlier one may surface.
    ///
    /// Each expectation is the **complete** error sentence, written out here
    /// rather than assembled from the production constants, so a rewording is a
    /// failure here. `{file}` is the fixture's own scratch path, the one byte
    /// sequence that cannot be a literal.
    ///
    /// The stages are 1 `[network]` parse, 2 `[egress_sets]` parse, 3 mounts,
    /// image and tool validation, 4 set compile, 5 `[network]` resolution. The
    /// pairs are (1,2) (1,3) (1,4) (1,5) (2,3) (2,4) (2,5) (3,4) (3,5) (4,5).
    ///
    /// (2,4) is listed for completeness rather than because a plausible edit
    /// reverses it: `parse` returns the typed value `compile` consumes, so no
    /// load path can report a compile error before a parse error without a
    /// per-definition streaming redesign — which is exactly what this row would
    /// catch. The reorderings that *are* available (mounts before the tables,
    /// sets after tool validation) are killed by the (1,3), (2,3) and (4,5) rows,
    /// measured as mutants.
    #[test]
    fn egress_set_errors_surface_in_load_order() {
        const MALFORMED: &str = "not an IP address, CIDR or hostname (hostnames: one or more \
             labels of ASCII letters, digits and '-', not ending in a numeric label; write \
             non-ASCII names as A-labels; no wildcards)";
        const UNKNOWN_SET: &str = "no file this project reads declares an egress set of that name";
        const NOT_ARRAY: &str = "must be an array of strings";
        const BAD_TOOL_NAME: &str = "name must be a single command-name token, not a path";
        // #735 removed the `tool:` claim, so a set entry no longer has a
        // *compile* stage that can fail on a name (ADR-0075); the stages below are
        // the ones that remain, and their relative order is what this pins.
        for (body, expected) in [
            // (1,2): `[network]` parse before `[egress_sets]` parse.
            (
                "[network]\nallow_egress = [\"not an allowance\"]\n[egress_sets]\nv = 7\n",
                format!("config: {{file}}: network.allow_egress[0]: {MALFORMED}"),
            ),
            // (1,3): a genuinely top-level `mounts` value. It is a mount error on
            // its own, so this pair really does reach the mounts stage — which is
            // why it may not sit after `[network]`, where TOML would scope it in.
            (
                "mounts = 7\n[network]\nallow_egress = [\"not an allowance\"]\n",
                format!("config: {{file}}: network.allow_egress[0]: {MALFORMED}"),
            ),
            // (2,3): set parse before tool validation.
            (
                "[egress_sets]\nv = [\"a b\"]\n\
                 [[tools]]\nname = \"a/b\"\ncommand = \"c\"\n",
                format!("config: {{file}}: egress_sets[0][0]: {MALFORMED}"),
            ),
            // (2,4): within parse, declaration order decides once names are bound.
            (
                "[egress_sets]\na = 7\nw = [\"set:nope\"]\n",
                format!("config: {{file}}: egress_sets[0]: {NOT_ARRAY}"),
            ),
            // (2,5): set parse before `[network]` resolution.
            (
                "[egress_sets]\nv = 7\n[network]\nallow_egress = [\"set:nope\"]\n",
                format!("config: {{file}}: egress_sets[0]: {NOT_ARRAY}"),
            ),
            // (3,4): tool validation precedes `[network]` resolution, so a bad
            // declaration is reported before an undefined set.
            (
                "[network]\nallow_egress = [\"set:nope\"]\n\
                 [[tools]]\nname = \"a/b\"\ncommand = \"c\"\n",
                format!(
                    "config: user config {{file}} declaration [0] tool \"a/b\": {BAD_TOOL_NAME}"
                ),
            ),
        ] {
            let f = Fixture::new();
            f.user(body);
            let error = f.load().unwrap_err().to_string();
            let expected = expected.replace("{file}", &format!("{:?}", f.user));
            assert_eq!(error, expected, "{body:?}");
        }

        // A set reference that names nothing is a *resolution* error, and it is
        // reported after every parse stage.
        let f = Fixture::new();
        f.user("[network]\nallow_egress = [\"set:nope\"]\n");
        assert_eq!(
            f.load().unwrap_err().to_string(),
            format!(
                "config: {:?}: network.allow_egress[0]: {UNKNOWN_SET}",
                f.user
            )
        );

        // Inside stage 2 the order is not "definition by definition": every name
        // is checked before any value, so a bad key in the *later* definition is
        // reported while the *earlier* one still holds a schema error. R19 says
        // "names, schema, entry syntax and unknown sets", and this is what that
        // reading means (plan Q3: two passes, names first).
        let f = Fixture::new();
        f.user("[egress_sets]\na = 7\n\"z bad\" = []\n");
        let error = f.load().unwrap_err().to_string();
        assert_eq!(
            error,
            "config: {file}: egress_sets: definition 1 has an invalid name; an egress-set name \
             is one or more ASCII characters: [A-Za-z0-9_] first, then [A-Za-z0-9_.-]"
                .replace("{file}", &format!("{:?}", f.user)),
            "names are checked for every definition before any definition's value"
        );
    }

    /// TOML assigns keys to the most recent table header, so *where* a
    /// `allow_egress` key is written decides which construct it lands in — the
    /// trap USAGE's "TOML scoping trap" bullet documents. One row per shape.
    ///
    /// The silent row is the one worth pinning: `[network]`, then `[egress_sets]`,
    /// then a bare `allow_egress = [...]` is a valid set *named* `allow_egress`.
    /// Nothing is refused and nothing is granted, so a regression here would be
    /// invisible without this test — and a reader told the trap loads when it in
    /// fact refused would be sent to the wrong fix.
    #[test]
    fn egress_sets_toml_scoping_is_characterized() {
        // The scoped assignment: valid, unselected, granting nothing.
        let f = Fixture::new();
        f.user("[network]\n[egress_sets]\nallow_egress = [\"10.0.0.5\"]\n");
        let report = f
            .load()
            .expect("the scoping trap is a valid file, not an error");
        let network = report.user_network().expect("the file declares [network]");
        assert_eq!(network.allowances().allowances().count(), 0);
        assert_eq!(network.allowances().references().count(), 0);

        // `set:allow_egress` is what selects it, so the trap is silent, not silent
        // *and* unfixable.
        let f = Fixture::new();
        f.user(
            "[egress_sets]\nallow_egress = [\"10.0.0.5\"]\n\
             [network]\nallow_egress = [\"set:allow_egress\"]\n",
        );
        let report = f.load().unwrap();
        let network = report.user_network().unwrap();
        assert_eq!(
            network
                .allowances()
                .allowances()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["10.0.0.5/32"]
        );
        assert_eq!(
            network
                .allowances()
                .references()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["set:allow_egress"]
        );
    }

    /// #738 P3: a project `[mount_sets]` is an **inert declaration**. Empty,
    /// empty-named and populated tables load and select nothing by themselves; a
    /// wrong type is still the schema error, and a project list that names a set
    /// nothing declares is still a lookup error at its own site. This is the
    /// acceptance twin of the retired `mount-sets-project-accepted` row.
    #[test]
    fn project_mount_sets_are_inert_declarations() {
        for body in [
            "[mount_sets]\n",
            "[mount_sets]\nagent = []\n",
            "[mount_sets]\nagent = [\"/p:/g:ro\"]\n",
        ] {
            let f = Fixture::new();
            f.project(body);
            let report = f.load().unwrap_or_else(|error| panic!("{body}: {error:#}"));
            assert!(
                report.user_mounts().is_none(),
                "{body}: a project's sets select no mount by themselves"
            );
            assert!(
                report.user_network().is_none(),
                "{body}: a project's set declarations grant no egress"
            );
        }
        let f = Fixture::new();
        f.project("mount_sets = 7\n");
        let error = f.load().unwrap_err().to_string();
        assert!(
            error.contains("mount_sets: must be a table of named arrays"),
            "{error}"
        );
        // A project `mounts` list naming a set nothing declares is the resolver's
        // sentence at that site — the project can select its own sets now, and a
        // name no file declares is still an error.
        let f = Fixture::new();
        f.project("mounts = [\"set:missing\"]\n");
        let error = f.load().unwrap_err().to_string();
        assert!(
            error.contains("mounts[0]: \"set:missing\": no file this project reads declares mount set \"missing\""),
            "{error}"
        );
        // The project's own top-level `mounts` is adopted, and its own set is
        // selectable from it.
        let f = Fixture::new();
        f.project("mounts = [\"set:agent\"]\n[mount_sets]\nagent = [\"/a:/g:ro\"]\n");
        let report = f.load().expect("the project selects its own set");
        assert_eq!(report.user_mounts().map(UserMounts::len), Some(1));
    }

    #[test]
    fn builtin_mount_sets_are_refused() {
        for body in [
            "[mount_sets]\n",
            "[mount_sets]\na = []\n",
            "mount_sets = 7\n",
        ] {
            let error = tools_from_builtin_text(body).unwrap_err().to_string();
            assert!(
                error.contains(
                    "config: \"default-tools.toml\": mount_sets cannot be declared by the \
                     built-in config"
                ),
                "{body}: {error}"
            );
        }
    }

    /// A `mounts`-only user file declares no tool, so the catalog is the `shell`
    /// fallback alone: the mounts still resolve, and no shipped agent appears.
    #[test]
    fn a_mounts_only_user_config_offers_only_the_shell_fallback() {
        let f = Fixture::new();
        let report = f.user("mounts = [\"/a\"]\n").load().unwrap();
        assert!(report.declares_no_tools());
        assert_eq!(report.user_mounts().map(UserMounts::len), Some(1));
        let catalog = report.catalog().unwrap();
        assert_eq!(verbs_of(catalog), ["shell"]);
        assert!(catalog.declarations().is_empty());
        assert!(catalog.has_shell_fallback());
    }

    /// `~/` expands against [`ConfigPaths::home`] and nothing else: not the
    /// process `HOME`, and never the config file's parent directory.
    #[test]
    fn user_mount_home_comes_from_config_paths() {
        let root = tempfile::tempdir().unwrap();
        let user = root.path().join("cfg/config.toml");
        write_file(&user, "mounts = [\"~/ref\", \"/abs/ref\"]\n");
        let project = root.path().join("absent.toml");
        let with_home = |home: Option<PathBuf>| {
            ConfigPaths::for_test_with_home(Some(user.clone()), project.clone(), home)
        };

        // `/h/` keeps its trailing slash (`//`), and the process `HOME` is not
        // involved: it is the real home, not `/h/`.
        let report = load(&with_home(Some(PathBuf::from("/h/")))).unwrap();
        let spellings: Vec<crate::mount::Spelling> = report
            .user_mounts()
            .unwrap()
            .defaults()
            .expect("the file declares defaults")
            .requests()
            .map(|request| request.mount.source_spelling.clone())
            .collect();
        assert_eq!(spellings, ["/h//ref", "/abs/ref"]);
        assert_ne!(std::env::var("HOME").ok(), Some("/h/".to_string()));

        // A guest `~/` is the same captured home (#530), expanded before the
        // claim so `~/g` and `/h/g` are one declaration.
        write_file(&user, "mounts = [\"/abs:~/g\"]\n");
        let report = load(&with_home(Some(PathBuf::from("/h/")))).unwrap();
        let guests: Vec<String> = report
            .user_mounts()
            .unwrap()
            .defaults()
            .expect("the file declares defaults")
            .requests()
            .map(|request| request.mount.guest.display().to_string())
            .collect();
        assert_eq!(guests, ["/h/g"]);

        // No captured home: `~/` is refused rather than derived from the user
        // path's parent (`<tmp>/cfg`), and an absolute entry still loads.
        write_file(&user, "mounts = [\"~/ref\", \"/abs/ref\"]\n");
        assert_eq!(
            load(&with_home(None)).unwrap_err().to_string(),
            format!(
                "config: {:?}: mounts[0] \"~/ref\": a ~/ host or guest path needs a UTF-8 $HOME",
                user
            )
        );
        // The guest field is refused by the same sentence, and only when it is a
        // field that needed expanding.
        write_file(&user, "mounts = [\"/abs:~/g\"]\n");
        assert_eq!(
            load(&with_home(None)).unwrap_err().to_string(),
            format!(
                "config: {:?}: mounts[0] \"/abs:~/g\": a ~/ host or guest path needs a UTF-8 $HOME",
                user
            )
        );
        write_file(&user, "mounts = [\"/abs/ref\"]\n");
        let report = load(&with_home(None)).unwrap();
        assert_eq!(report.user_mounts().map(UserMounts::len), Some(1));

        // A non-UTF-8 home refuses only the `~/` entry.
        use std::os::unix::ffi::OsStrExt;
        write_file(&user, "mounts = [\"~/ref\"]\n");
        let non_utf8 = PathBuf::from(std::ffi::OsStr::from_bytes(b"/h/\xff"));
        assert!(
            load(&with_home(Some(non_utf8)))
                .unwrap_err()
                .to_string()
                .contains("mounts[0] \"~/ref\": a ~/ host or guest path needs a UTF-8 $HOME")
        );
    }

    /// A self-contradictory `mounts` list is a *load* error: the claim runs
    /// before any launch state exists, and identical declarations merge.
    #[test]
    fn conflicting_user_mounts_are_a_load_error() {
        let f = Fixture::new();
        f.user("mounts = [\"/a:/g:ro\", \"/b:/g:ro\"]\n");
        let error = f.load().unwrap_err().to_string();
        assert_eq!(
            error,
            format!(
                "config: {:?}: mounts[1]: claims the same guest path as mounts[0] with a \
                 different declaration",
                f.user
            )
        );
        f.user("mounts = [\"/a:/g:ro\", \"/a:/g//./:ro\"]\n");
        assert_eq!(
            f.load().unwrap().user_mounts().map(UserMounts::len),
            Some(1)
        );
    }

    #[test]
    fn user_mount_exclude_on_a_live_bind_is_a_load_error() {
        let f = Fixture::new();
        f.user("mounts = [\"/a:/g:exclude=hidden\"]\n");
        let error = f.load().unwrap_err().to_string();
        assert_eq!(
            error,
            format!(
                "config: {:?}: mounts[0] \"/a:/g:exclude=hidden\": :exclude is only supported on \
                 :fork mounts",
                f.user
            )
        );
    }

    /// Every mount load error names the file and the site, and quotes the entry
    /// that failed, escaped. The two shape errors — a non-string entry and a
    /// non-array list — have no entry text of their own and name the site only;
    /// neither echoes the key or the value it refused.
    #[test]
    fn user_mount_errors_name_the_file_site_and_quote_the_entry() {
        const SENTINEL: &str = "s3cr3t-SENTINEL-305";
        for (body, entry) in [
            (format!("mounts = [\"{SENTINEL}\"]\n"), SENTINEL.to_string()),
            (
                format!("mounts = [\"{SENTINEL}\", \"/a\"]\n"),
                SENTINEL.to_string(),
            ),
            (
                format!("mounts = [\"/a:{SENTINEL}\"]\n"),
                format!("/a:{SENTINEL}"),
            ),
            (
                format!("mounts = [\"/a:/g:{SENTINEL}\"]\n"),
                format!("/a:/g:{SENTINEL}"),
            ),
            (
                format!("mounts = [\"/a:/g:exclude={SENTINEL}/../x\"]\n"),
                format!("/a:/g:exclude={SENTINEL}/../x"),
            ),
            (
                format!("mounts = [\"/a:/g\", \"{SENTINEL}:/g\"]\n"),
                format!("{SENTINEL}:/g"),
            ),
        ] {
            let f = Fixture::new();
            f.user(&body);
            let error = f.load().unwrap_err().to_string();
            assert!(error.contains("mounts"), "{error}");
            assert!(error.contains(&format!("{:?}", f.user)), "{error}");
            assert!(
                error.contains(&crate::config::quoted_str(&entry)),
                "{body}: the entry is quoted back escaped: {error}"
            );
        }
        // No entry text exists for these two, so neither the value nor the key
        // may appear.
        for body in [
            format!("mounts = [1, \"{SENTINEL}\"]\n"),
            format!("mounts = {{ {SENTINEL} = 1 }}\n"),
        ] {
            let f = Fixture::new();
            f.user(&body);
            let error = f.load().unwrap_err().to_string();
            assert!(!error.contains(SENTINEL), "{body}: value echoed: {error}");
        }
        // The index is the entry's position, not a constant.
        let f = Fixture::new();
        f.user("mounts = [\"/a\", \"/b\", 7]\n");
        assert!(
            f.load()
                .unwrap_err()
                .to_string()
                .contains("mounts[2]: must be a string")
        );
    }

    /// Load needs no source: it neither requires a mount source to exist nor to
    /// be reachable, so a config naming a path you have not created still loads
    /// — which is what an opt-out launch must not care about.
    ///
    /// This is the strongest claim a black-box row can support, and no stronger.
    /// A *missing* path alone is a weak probe: it also passes for a loader that
    /// stats sources and ignores the failure. The second row therefore seals the
    /// source's directory with mode `000`, so a `stat` of the source fails
    /// `EACCES` for a non-root user and a loader that *propagates* the error
    /// cannot succeed here; the calibration assertion keeps that from being
    /// vacuous. It still cannot tell "inspected and tolerated" from "not
    /// inspected": `exists()` and `canonicalize().unwrap_or(..)` are inspections
    /// that pass this row too. "Never inspects" is a property of the code, not
    /// something this test measures.
    #[test]
    fn user_mounts_load_needs_no_source_to_exist_or_be_reachable() {
        let f = Fixture::new();
        f.user("mounts = [\"/nonexistent-agent-vm-config-mounts:/g:ro\"]\n");
        let report = f.load().unwrap();
        assert_eq!(report.user_mounts().map(UserMounts::len), Some(1));

        // Root ignores the mode, so the sealed row proves nothing there.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("SKIPPED EACCES: running as root cannot seal a directory");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let sealed_dir = tempfile::tempdir().unwrap();
        let parent = sealed_dir.path().canonicalize().unwrap().join("sealed");
        std::fs::create_dir(&parent).unwrap();
        let source = parent.join("source");
        std::fs::write(&source, "x").unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(
            std::fs::symlink_metadata(&source).is_err(),
            "the sealed directory must deny stat, or this row proves nothing"
        );
        let f = Fixture::new();
        f.user(&format!("mounts = [\"{}:/g:ro\"]\n", source.display()));
        // Load first, restore the mode second: an assertion failure inside
        // `load` must not leave an unreadable directory behind for the tempdir
        // drop (nor hide the failure itself).
        let loaded = f.load();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            loaded.unwrap().user_mounts().map(UserMounts::len),
            Some(1),
            "load must not require the source to be reachable"
        );
    }

    /// **#396 reversal.** A full user `[[tools]]` may declare `mounts`; that is the
    /// feature, so the pre-#396 negative row is replaced by positive coverage plus
    /// the project/built-in refusals that now carry the negative half.
    ///
    /// The row also pins the *ordering* the reversal must not disturb: a malformed
    /// or mount-less tool still produces the fixed schema sentence, so a mount field
    /// can neither be an accepted partial patch nor a way to skip the shape check.
    #[test]
    fn user_tool_mounts_are_accepted_and_still_require_a_full_definition() {
        let f = Fixture::new();
        let report = f
            .user("[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = []\n")
            .load()
            .unwrap();
        // Present-empty is present: the file is authority-bearing and parsed, but
        // the tool selects nothing.
        let mounts = report.user_mounts().expect("a tool list is a mount field");
        assert!(!mounts.has_defaults());
        assert!(first_launch(&report).mounts().is_empty());

        let f = Fixture::new();
        let report = f
            .user("[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [\"/a:/g:ro\"]\n")
            .load()
            .unwrap();
        assert_eq!(first_launch(&report).mounts().len(), 1);

        // One mount-only setting never patches a shipped definition: without a
        // `command` the whole entry is still the fixed schema error, and the
        // sentinel proves the value is never echoed.
        const SENTINEL: &str = "s3cr3t-SENTINEL-396";
        let refused = [
            format!("[[tools]]\nname = \"t\"\nmounts = [\"{SENTINEL}\"]\n"),
            format!("[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = \"{SENTINEL}\"\n"),
            format!("[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [{{ {SENTINEL} = 1 }}]\n"),
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = 7\n".to_string(),
        ];
        for body in refused {
            let f = Fixture::new();
            f.user(&body);
            let error = f.load().unwrap_err().to_string();
            assert!(!error.contains(SENTINEL), "{body}: value echoed: {error}");
        }
        // A present but wrongly typed tool list reaches the parser, not serde, so
        // the sentence names the field rather than the fixed schema paragraph.
        for (body, expected) in [
            (
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = 7\n",
                "tools[0].mounts: must be an array of strings",
            ),
            (
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [7]\n",
                "tools[0].mounts[0]: must be a string",
            ),
        ] {
            let f = Fixture::new();
            f.user(body);
            let error = f.load().unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    /// TOML assigns keys to the most recent table header, so *where* a `mounts`
    /// key is written decides which construct it lands in. One row per shape.
    #[test]
    fn mounts_toml_scoping_is_characterized() {
        enum Expected {
            /// Loads, and the user tier declared this many claimed mounts.
            Mounts(usize),
            /// Loads with no user `mounts` at all.
            Absent,
            /// Loads, the file declares no top-level list, and its full `[[tools]]`
            /// definition owns the `mounts` field.
            ToolMounts,
            /// Refused, with this text in the message.
            Refused(&'static str),
        }
        for (label, body, expected) in [
            ("top-level", "mounts = []\n", Expected::Mounts(0)),
            (
                "top-level after dotted keys",
                "network.allow_host = false\nmounts = []\n",
                Expected::Mounts(0),
            ),
            (
                "after [network]",
                "[network]\nallow_host = true\nmounts = []\n",
                Expected::Refused(
                    "[network]: mounts is not a network setting; a top-level mounts list must be \
                     written before the first table header",
                ),
            ),
            // #396 reversal: the same bytes are now a full user tool's own
            // mount list, which is a supported construct rather than a scoping
            // mistake. The row keeps distinguishing it from the top-level list.
            (
                "after [[tools]]",
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = []\n",
                Expected::ToolMounts,
            ),
            (
                "[tools.env] array",
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\n[tools.env]\nmounts = []\n",
                Expected::Refused("invalid TOML or tool schema"),
            ),
            (
                "table form",
                "[mounts]\npath = \"/a\"\n",
                Expected::Refused("mounts: must be an array of strings"),
            ),
            (
                "[tools.env] string is an ordinary env value",
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\n[tools.env]\nmounts = \"~/private:ro\"\n",
                Expected::Absent,
            ),
        ] {
            let f = Fixture::new();
            f.user(body);
            match (f.load(), expected) {
                (Ok(report), Expected::Mounts(len)) => {
                    assert_eq!(
                        report.user_mounts().map(UserMounts::len),
                        Some(len),
                        "{label}"
                    );
                }
                (Ok(report), Expected::ToolMounts) => {
                    let mounts = report
                        .user_mounts()
                        .unwrap_or_else(|| panic!("{label}: a tool list is a mount field"));
                    assert!(!mounts.has_defaults(), "{label}");
                    let tool = first_launch(&report);
                    assert!(tool.mounts().is_empty(), "{label}");
                }
                (Ok(report), Expected::Absent) => {
                    assert!(report.user_mounts().is_none(), "{label}");
                    assert_eq!(report.user_network(), None, "{label}");
                    let tool = first_launch(&report);
                    assert_eq!(
                        tool.guest_env().get("mounts").map(String::as_str),
                        Some("~/private:ro"),
                        "{label}"
                    );
                }
                (Err(error), Expected::Refused(needle)) => assert!(
                    error.to_string().contains(needle),
                    "{label}: {needle} not in {error}"
                ),
                (result, _) => panic!("{label}: unexpected outcome {result:?}"),
            }
        }

        // `[tools.env] mounts` is an ordinary env value, so it triggers no
        // authority policy at all: the same body works through a symlink.
        let f = Fixture::new();
        f.symlinked_user(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\n[tools.env]\nmounts = \"~/private:ro\"\n",
        );
        assert!(f.load().is_ok());
        // `[mounts]` is top-level and present, so its presence alone triggers
        // the authority check.
        let f = Fixture::new();
        f.symlinked_user("[mounts]\npath = \"/a\"\n");
        assert!(
            f.load()
                .unwrap_err()
                .to_string()
                .contains("mounts requires config.toml to be a regular file")
        );
    }

    // -- tool mounts as a closure facet (#396) ------------------------------

    /// One launch entry's mount facet as `(declared spelling, guest, read-only,
    /// fork)`, so a row asserts the access rather than only a count.
    fn entry_mounts(
        catalog: &LaunchCatalog,
        name: &str,
    ) -> Vec<(crate::mount::Spelling, String, bool, bool)> {
        use crate::mount::MountPolicy;
        entry_of(catalog, name)
            .mounts()
            .requests()
            .map(|request| {
                (
                    request.mount.source_spelling.clone(),
                    request.mount.guest.display().to_string(),
                    matches!(request.mount.policy, MountPolicy::BindReadOnly { .. }),
                    matches!(request.mount.policy, MountPolicy::Fork { .. }),
                )
            })
            .collect()
    }

    /// A guest-path list only, for rows that do not care about the policy.
    fn guest_mounts(catalog: &LaunchCatalog, name: &str) -> Vec<String> {
        entry_mounts(catalog, name)
            .into_iter()
            .map(|(_, guest, _, _)| guest)
            .collect()
    }

    /// A full user tool definition with one field appended.
    fn tool(body: &str) -> String {
        format!("[[tools]]\n{body}")
    }

    /// #396 AC-authority: a **tool's** `mounts` field is authority-bearing from its
    /// presence alone, decided on the same verified read as the top-level list.
    ///
    /// The positive controls matter as much as the refusals: the same symlinked
    /// file without the field still loads (ADR-0040's compatibility rule), and a
    /// `[tools.env] mounts` entry is an ordinary environment variable that triggers
    /// no mount policy at all.
    #[test]
    fn tool_mounts_presence_requires_verified_read_even_empty() {
        // An empty list on a tool no launch verb necessarily reaches.
        for body in [
            tool("name = \"t\"\ncommand = \"t\"\nmounts = []\n"),
            tool("name = \"unused\"\ncommand = \"unused\"\nmounts = [\"/a:/g:ro\"]\n")
                + &tool("name = \"t\"\ncommand = \"t\"\n"),
            // A wrong type is authority-bearing before the schema is decided.
            tool("name = \"t\"\ncommand = \"t\"\nmounts = 7\n"),
            tool("name = \"t\"\ncommand = \"t\"\nmounts = [1]\n"),
        ] {
            let f = Fixture::new();
            f.symlinked_user(&body);
            // No top-level mount field, so the refusal names the tool's own site
            // first: the reader has to find the list they must review.
            assert_eq!(
                f.load().unwrap_err().to_string(),
                format!(
                    "config: {:?}: tools[0].mounts: mounts requires config.toml to be a regular \
                     file, but it is reached through a symbolic link; its target may be writable \
                     by a guest or project, so review the mounts list before trusting the file (a \
                     symlinked config without mounts still works)",
                    f.user
                ),
                "{body}"
            );
        }

        // Compatibility anchor: the same symlink without a mount field loads, and
        // reports no mount model at all.
        let f = Fixture::new();
        f.symlinked_user(&tool("name = \"t\"\ncommand = \"t\"\n"));
        let report = f.load().unwrap();
        assert!(report.user_mounts().is_none());
        // #749: a declaration is a launch verb, so the catalog lists `t` — and
        // the measured verdict that let the file load is exactly what refuses the
        // launch.
        assert_eq!(launch_names(&report), ["t"]);
        assert!(report.declarations().labels().any(|label| label == "t"));

        // `[tools.env] mounts` is an ordinary env value: no authority trigger.
        let f = Fixture::new();
        f.symlinked_user(&tool(
            "name = \"t\"\ncommand = \"t\"\n[tools.env]\nmounts = \"~/private:ro\"\n",
        ));
        let report = f.load().unwrap();
        assert!(report.user_mounts().is_none());
        // And the pair really is an env value, not a mount: the same bytes in a
        // regular file, authorized, publish it to the guest.
        let f = Fixture::new();
        f.user(&tool(
            "name = \"t\"\ncommand = \"t\"\n[tools.env]\nmounts = \"~/private:ro\"\n",
        ));
        let report = f.load().unwrap();
        assert!(report.user_mounts().is_none());
        assert_eq!(
            first_launch(&report)
                .guest_env()
                .get("mounts")
                .map(String::as_str),
            Some("~/private:ro")
        );

        // A combined subject still names the field composition after the pointer.
        let f = Fixture::new();
        f.symlinked_user(&format!(
            "[network]\nallow_lan = true\n{}",
            tool("name = \"t\"\ncommand = \"t\"\nmounts = []\n")
        ));
        let error = f.load().unwrap_err().to_string();
        assert!(
            error.contains("tools[0].mounts: [network] and mounts requires config.toml"),
            "{error}"
        );

        // A file whose only authority field is the old top-level list keeps its
        // pre-#396 bytes: no pointer is prefixed.
        let f = Fixture::new();
        f.symlinked_user("mounts = []\n");
        assert_eq!(
            f.load().unwrap_err().to_string(),
            format!(
                "config: {:?}: mounts requires config.toml to be a regular file, but it is \
                 reached through a symbolic link; its target may be writable by a guest or \
                 project, so review the mounts list before trusting the file (a symlinked \
                 config without mounts still works)",
                f.user
            )
        );

        // The other verified-read facts apply identically to a tool-only file.
        if crate::host_paths::current_euid() != 0 {
            use std::os::unix::fs::PermissionsExt;
            let f = Fixture::new();
            // The refusal must name the tool's own field, which is this row's
            // subject.
            f.user(&format!(
                "# tools-only\n{}",
                tool("name = \"t\"\ncommand = \"t\"\nmounts = []\n")
            ));
            fs::set_permissions(&f.user, fs::Permissions::from_mode(0o664)).unwrap();
            assert!(
                f.load()
                    .unwrap_err()
                    .to_string()
                    .contains("tools[0].mounts: mounts refuses a group- or other-writable"),
            );
            fs::set_permissions(&f.user, fs::Permissions::from_mode(0o600)).unwrap();
            let alias = f.user.with_file_name("alias");
            fs::hard_link(&f.user, &alias).unwrap();
            assert!(
                f.load()
                    .unwrap_err()
                    .to_string()
                    .contains("tools[0].mounts: mounts refuses a config.toml with 2 hard links"),
            );
            fs::remove_file(&alias).unwrap();
            fs::set_permissions(f.user.parent().unwrap(), fs::Permissions::from_mode(0o775))
                .unwrap();
            assert!(f.load().unwrap_err().to_string().contains(
                "tools[0].mounts: mounts refuses a config.toml whose directory is \
                               group- or other-writable"
            ),);
            fs::set_permissions(f.user.parent().unwrap(), fs::Permissions::from_mode(0o700))
                .unwrap();
        }
    }

    /// #396 AC-full-definition: a mount-only setting never patches a shipped
    /// template, and a definition's own fields are the whole definition.
    #[test]
    fn user_tool_mounts_are_not_partial_builtin_overrides() {
        // A declared `pi` is the definition, so its absent Claude/Codex edges are
        // a dangling reference rather than a silent reuse of a shipped template's.
        // That is the ordinary full-definition rule, unchanged by the mount field.
        let f = Fixture::new();
        f.user(&tool(
            "name = \"pi\"\ncommand = \"pi\"\ntools = [\"claude\", \"codex\"]\nmounts = [\"/a:/g:ro\"]\n",
        ));
        let loaded_report = f.load().unwrap();
        let error = catalog_error_display(&loaded_report);
        assert!(error.contains("tools[0]"), "{error}");
        assert!(
            error.contains("names no tool in this configuration file"),
            "{error}"
        );

        // With the referenced definitions present it resolves, and no shipped tool
        // leaks into the catalog: the mount field neither added nor preserved one.
        let f = Fixture::new();
        f.user(&format!(
            "{}{}{}",
            tool("name = \"pi\"\ncommand = \"pi\"\ntools = [\"claude\", \"codex\"]\nmounts = [\"/a:/g:ro\"]\n"),
            tool("name = \"claude\"\ncommand = \"claude\"\n"),
            tool("name = \"codex\"\ncommand = \"codex\"\nmounts = [\"/b:/g2:ro\"]\n")
        ));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        let names: Vec<&str> = catalog
            .as_slice()
            .iter()
            .map(|entry| entry.tool().name())
            .collect();
        assert_eq!(names, ["pi", "claude", "codex", "shell"]);
        assert_eq!(guest_mounts(catalog, "pi"), ["/g", "/g2"]);
        // The isolated fallback shell sees no user tool.
        assert!(guest_mounts(catalog, "shell").is_empty());
    }

    /// #396 AC-one-closure: mounts join the same visited mask that supplies
    /// providers, requested names and persist paths — while env and network
    /// requests keep their own-only rule.
    #[test]
    fn tool_mounts_are_a_facet_of_the_same_tier_local_closure() {
        let f = Fixture::new();
        f.user(&format!(
            "{}{}{}{}",
            tool("name = \"root\"\ncommand = \"root\"\ntools = [\"left\", \"right\"]\nmounts = [\"/r:/r:ro\"]\ncredentials = [\"openai\"]\nenv = { R = \"1\" }\nnetwork_requests = [\"r.example\"]\n"),
            tool("name = \"left\"\ncommand = \"left\"\ntools = [\"shared\"]\nmounts = [\"/l:/l:ro\"]\ncredentials = [\"anthropic\"]\npersist = [\"left\"]\nenv = { L = \"1\" }\nnetwork_requests = [\"l.example\"]\n"),
            tool("name = \"right\"\ncommand = \"right\"\ntools = [\"shared\", \"root\"]\nmounts = [\"/g:/g:rw\"]\npersist = [\"right\"]\n"),
            tool("name = \"shared\"\ncommand = \"shared\"\nmounts = [\"/s:/s:fork\"]\ncredentials = [\"copilot\"]\npersist = [\"shared\"]\n"),
        ));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        let entry = entry_of(catalog, "root");
        // Arena (file) order, not traversal order: root, left, right, shared.
        assert_eq!(guest_mounts(catalog, "root"), ["/r", "/l", "/g", "/s"]);
        // Providers and persist paths come from the same closure.
        let provisioned: Vec<&str> = entry
            .provisioned()
            .iter()
            .map(|provider| provider.config_name())
            .collect();
        assert_eq!(provisioned, ["anthropic", "openai", "copilot"]);
        let persist: Vec<String> = entry
            .persist()
            .iter()
            .map(|path| path.as_path().display().to_string())
            .collect();
        assert!(persist.contains(&"right".to_string()), "{persist:?}");
        assert!(persist.contains(&"shared".to_string()), "{persist:?}");
        // Environment and network requests are **not** folded: the launched
        // tool's own only.
        assert_eq!(entry.tool().guest_env().len(), 1);
        assert_eq!(
            entry.tool().guest_env().get("R").map(String::as_str),
            Some("1")
        );

        // A tool reference cycle is a harmless fixed point: each declaration once.
        let f = Fixture::new();
        f.user(&format!(
            "{}{}",
            tool("name = \"a\"\ncommand = \"a\"\ntools = [\"b\"]\nmounts = [\"/a:/a:ro\"]\n"),
            tool("name = \"b\"\ncommand = \"b\"\ntools = [\"a\"]\nmounts = [\"/b:/b:ro\"]\n")
        ));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(guest_mounts(catalog, "a"), ["/a", "/b"]);
        assert_eq!(guest_mounts(catalog, "b"), ["/a", "/b"]);

        // A diamond declares one leaf once, whichever path reached it, and a
        // normalized duplicate merges rather than conflicting.
        let f = Fixture::new();
        f.user(&format!(
            "{}{}{}{}",
            tool("name = \"top\"\ncommand = \"top\"\ntools = [\"l\", \"r\"]\nmounts = [\"/t:/t:ro\"]\n"),
            tool("name = \"l\"\ncommand = \"l\"\ntools = [\"leaf\"]\n"),
            tool("name = \"r\"\ncommand = \"r\"\ntools = [\"leaf\"]\nmounts = [\"/t:/t//./:ro\"]\n"),
            tool("name = \"leaf\"\ncommand = \"leaf\"\nmounts = [\"/x:/x:ro\"]\n"),
        ));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(guest_mounts(catalog, "top"), ["/t", "/x"]);
        // The kept declaration is the first in *file* order, which is `top`'s own
        // list here — attribution follows file order, never the launch's edges.
        let origin = entry_of(catalog, "top")
            .mounts()
            .requests()
            .next()
            .map(|request| request.origin.to_string())
            .unwrap();
        assert!(origin.starts_with("tools[0].mounts[0]"), "{origin}");
    }

    /// #396 AC-tier: a project definition cannot reach a user's mount list by
    /// naming a user tool, by a wildcard, or transitively.
    #[test]
    fn project_closures_cannot_reach_user_mounts() {
        // The user's `pi` carries a fork. The project declares its own `pi` (a
        // hidden loser of the launch verb), a `bridge` that names it, and a
        // wildcard shell.
        let f = Fixture::new();
        f.user(&tool(
            "name = \"pi\"\ncommand = \"pi\"\nmounts = [\"~/.pi:fork\"]\n",
        ));
        f.project(&format!(
            "{}{}{}",
            tool("name = \"pi\"\ncommand = \"pi\"\nmounts = []\n"),
            tool("name = \"bridge\"\ncommand = \"bridge\"\ntools = [\"pi\"]\n"),
            tool("name = \"shell\"\ncommand = \"bash\"\ninteractive_shell = true\n")
        ));
        // The project's mount field is itself a refusal, so this row is about the
        // *edges* once that field is gone.
        f.project(&format!(
            "{}{}",
            tool("name = \"pi\"\ncommand = \"pi\"\n"),
            tool("name = \"bridge\"\ncommand = \"bridge\"\ntools = [\"pi\"]\n")
        ));
        let home = Path::new("/synthetic-home");
        let loaded_report = f.load_with_home(home).unwrap();
        let catalog = loaded_report.catalog().unwrap();
        // The project `bridge` provisions the *project* `pi`, which declares no
        // mount: nothing of the user's crosses the tier boundary.
        assert!(guest_mounts(catalog, "bridge").is_empty());
        // Launching the user's `pi` definition (`home:pi`, since the project owns
        // the bare name) still selects the user list.
        assert_eq!(guest_mounts(catalog, "home:pi"), ["/synthetic-home/.pi"]);

        // A project reference to a name only the user declares is the exact
        // cross-tier error, never a mount source.
        let f = Fixture::new();
        f.user(&tool(
            "name = \"user-only\"\ncommand = \"u\"\nmounts = [\"/a:/a:ro\"]\n",
        ));
        f.project(&tool(
            "name = \"p\"\ncommand = \"p\"\ntools = [\"user-only\"]\n",
        ));
        let loaded_report = f.load().unwrap();
        let error = catalog_error_display(&loaded_report);
        assert!(
            error.contains("cross-tier tool references are not allowed"),
            "{error}"
        );
    }

    /// #396 AC-shell: a declared shell's omitted `tools` is the same empty list
    /// as `tools = []`, so it inherits no same-tier mounts; the built-in
    /// fallback is a scope of its own.
    #[test]
    fn shell_mount_closure_distinguishes_omitted_empty_and_fallback() {
        let declared = |shell_tail: &str| {
            format!(
                "{}{}",
                tool("name = \"agent\"\ncommand = \"agent\"\nmounts = [\"/a:/a:ro\"]\n"),
                tool(&format!(
                    "name = \"shell\"\ncommand = \"bash\"\ninteractive_shell = true\n\
                     mounts = [\"/s:/s:ro\"]\n{shell_tail}"
                ))
            )
        };
        // #749: omitted and `tools = []` are the same list — nothing — so a
        // declared shell inherits the agent's mounts only when a `default_tools`
        // list grants them (see `the_shell_affordance_gets_the_effective_defaults`).
        let f = Fixture::new();
        f.user(&declared(""));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(guest_mounts(catalog, "home:shell"), ["/s"]);
        assert!(
            catalog.has_shell_fallback(),
            "E3: a user-declared shell is qualified, and the bare verb is the fallback"
        );

        // `tools = []`: its own list only, unchanged.
        let f = Fixture::new();
        f.user(&declared("tools = []\n"));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(guest_mounts(catalog, "home:shell"), ["/s"]);

        // `default_tools` is what grants the agent's list now — to the affordance,
        // which is the fallback here. The qualified declaration keeps its own.
        let f = Fixture::new();
        f.user(&format!("default_tools = [\"agent\"]\n{}", declared("")));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(guest_mounts(catalog, "shell"), ["/a"]);
        assert_eq!(guest_mounts(catalog, "home:shell"), ["/s"]);

        // The fallback: a custom catalog with no declared `shell` gets the shipped
        // one, whose scope is itself alone, so it inherits nothing from the user's
        // tools — but it is still an entry that can receive user-wide defaults.
        // A mounts-only file declares no tools, so nothing gives it the mounts:
        // the catalog is the fallback, whose scope is itself alone (#750).
        let f = Fixture::new();
        f.user("mounts = [\"/d:/d:ro\"]\n");
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(catalog.has_shell_fallback());
        assert!(guest_mounts(catalog, "shell").is_empty());
        // A custom catalog that declares an agent but no shell: the synthesized
        // fallback closes over itself alone, so it inherits nothing from the user's
        // definitions — the proof the isolation is real and not an accident of the
        // shipped catalog's contents.
        let f = Fixture::new();
        f.user(&tool(
            "name = \"agent\"\ncommand = \"agent\"\nmounts = [\"/a:/a:ro\"]\n",
        ));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(catalog.has_shell_fallback());
        assert!(guest_mounts(catalog, "shell").is_empty());

        // A project shell's list covers only project definitions, which cannot
        // carry mounts.
        let f = Fixture::new();
        f.user(&tool(
            "name = \"agent\"\ncommand = \"agent\"\nmounts = [\"/a:/a:ro\"]\n",
        ));
        f.project(&tool(
            "name = \"shell\"\ncommand = \"bash\"\ninteractive_shell = true\n",
        ));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(guest_mounts(catalog, "shell").is_empty());
    }

    /// A closure conflict is a *catalog* error for the launch that selects both
    /// lists: value-free, deterministic, and naming the launching declaration as
    /// well as both leaf sites.
    #[test]
    fn tool_mount_closure_conflict_is_value_free_and_deterministic() {
        const SENTINEL: &str = "s3cr3t-SENTINEL-396";
        let f = Fixture::new();
        f.user(&format!(
            "{}{}",
            tool(&format!(
                "name = \"launch\"\ncommand = \"launch\"\ntools = [\"other\"]\nmounts = [\"/p:/g:ro\", \"/{SENTINEL}:/{SENTINEL}:ro\"]\n"
            )),
            tool("name = \"other\"\ncommand = \"other\"\nmounts = [\"/q:/g:rw\", \"/q2:/q2:ro\"]\n")
        ));
        let loaded_report = f.load().unwrap();
        let error = loaded_report.catalog().unwrap_err();
        assert!(!format!("{error:#}").contains(SENTINEL), "{error:#}");
        assert_eq!(
            format!("{error:#}"),
            format!(
                "config: user config {:?} declaration [0] tool \"launch\": tools[1].mounts[0]: \
                 claims the same guest path as tools[0].mounts[0] with a different declaration",
                f.user
            )
        );
        // The other tool launches alone, so the pair never shares a closure and the
        // file still has a usable catalog: only the conflicting launch is refused.
        let f = Fixture::new();
        f.user(&format!(
            "{}{}",
            tool("name = \"launch\"\ncommand = \"launch\"\ntools = [\"other\"]\nmounts = [\"/p:/g:ro\"]\n"),
            tool("name = \"other\"\ncommand = \"other\"\ntools = []\nmounts = [\"/q:/g:rw\"]\n")
        ));
        // Same file, but `other` now has `tools = []`, so it does not join
        // `launch`'s closure through the reverse edge... `launch` still names it.
        let loaded_report = f.load().unwrap();
        let error = catalog_error_display(&loaded_report);
        assert!(error.contains("tools[1].mounts[0]"), "{error}");

        // Two tools that never share a closure need not agree.
        let f = Fixture::new();
        f.user(&format!(
            "{}{}",
            tool("name = \"one\"\ncommand = \"one\"\nmounts = [\"/p:/g:ro\"]\n"),
            tool("name = \"two\"\ncommand = \"two\"\nmounts = [\"/q:/g:rw\"]\n")
        ));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(guest_mounts(catalog, "one"), ["/g"]);
        assert_eq!(guest_mounts(catalog, "two"), ["/g"]);
        // A set leaf keeps its load-time site in the same sentence.
        let f = Fixture::new();
        f.user(&format!(
            "mounts = [\"/d:/g:ro\"]\n[mount_sets]\ns = [\"/s:/g:rw\"]\n{}",
            tool("name = \"t\"\ncommand = \"t\"\ntools = []\nmounts = [\"set:s\"]\n")
        ));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(guest_mounts(catalog, "t"), ["/g"]);
    }

    /// The one budget continues from verified parsing into catalog construction:
    /// a file may spend exactly the limit across both stages, and the next
    /// candidate is refused by the tool-stage sentence — even under an opt-out
    /// launch, because the catalog is built either way.
    #[test]
    fn tool_mount_work_continues_the_verified_parser_budget() {
        const LIMIT: usize = crate::config_sets::MAX_MOUNT_SET_EXPANSION_WORK;
        let document = |count: usize| {
            let entries = (0..count)
                .map(|index| format!("\"/s:/g{index}:ro\""))
                .collect::<Vec<_>>()
                .join(", ");
            tool(&format!(
                "name = \"solo\"\ncommand = \"solo\"\ntools = []\nmounts = [{entries}]\n"
            ))
        };

        // Exactly the limit: a tool list of B/2 entries is admitted by the parser
        // and again by the catalog fold, with no reset in between.
        let f = Fixture::new();
        f.user(&document(LIMIT / 2));
        let report = f.load().unwrap();
        let catalog = report.catalog().expect("exactly the limit is admitted");
        assert_eq!(report.mount_work_used(), LIMIT);
        assert_eq!(guest_mounts(catalog, "solo").len(), LIMIT / 2);

        // One more candidate in either stage is refused, and the report says how
        // far the shared counter got.
        let f = Fixture::new();
        f.user(&document(LIMIT / 2 + 1));
        let report = f.load().unwrap();
        let error = catalog_error_chain(&report);
        assert!(
            error.contains(&format!(
                "mounts: expansion work exceeds limit of {LIMIT} leaf visits across mount sets \
                 and tool mounts"
            )),
            "{error}"
        );
        assert!(error.contains("tool \"solo\""), "{error}");
        assert_eq!(
            report.mount_work_used(),
            LIMIT,
            "the refusal happens after every admission"
        );

        // The refusal is not conditional on the launch's opt-out: building the
        // catalog is a load-time step, and the budget is spent before the policy is
        // read. (The policy is consumed at selection, downstream of this report.)
        let f = Fixture::new();
        f.user(&document(LIMIT / 2 + 1));
        let report = f.load().unwrap();
        assert!(report.catalog().is_err());

        // The fold runs during load: parse charged 2 and the catalog fold 2, so
        // the final total is 4, and repeated access cannot mint a fresh budget.
        let f = Fixture::new();
        f.user(&document(2));
        let report = f.load().unwrap();
        let first = report.catalog().unwrap();
        let second = report.catalog().unwrap();
        assert!(std::ptr::eq(first, second));
        assert_eq!(report.mount_work_used(), 4);
    }

    /// #396's budget is charged **per launch winner**, not once per catalog: the
    /// inherited list of a referenced tool is re-admitted for every entry whose
    /// closure selects it, and the same counter continues from the parse.
    ///
    /// The oracle is the exact admission count through the real catalog build, not
    /// a hand-folded boundary sample: an implementation that folded each distinct
    /// list once ("once per catalog") would report 3 here, and one that minted a
    /// fresh counter per entry would report the last entry's 2. Both are wrong for
    /// the resource contract, which bounds the *whole* launch catalog's expansion
    /// with the one parser budget.
    #[test]
    fn tool_mount_fold_admissions_are_charged_per_launch_winner() {
        let f = Fixture::new();
        f.user(&format!(
            "mounts = [\"/d1:/d1:ro\", \"/d2:/d2:ro\"]\n{}{}{}",
            // `a` inherits `b`'s two leaves on top of its own one.
            tool("name = \"a\"\ncommand = \"a\"\ntools = [\"b\"]\nmounts = [\"/a1:/a1:ro\"]\n"),
            tool("name = \"b\"\ncommand = \"b\"\ntools = []\nmounts = [\"/b1:/b1:ro\", \"/b2:/b2:ro\"]\n"),
            // `c` selects only `b`'s list; it declares none of its own.
            tool("name = \"c\"\ncommand = \"c\"\ntools = [\"b\"]\n"),
        ));
        let report = f.load().unwrap();
        let catalog = report.catalog().expect("the fixture is inside the budget");
        // Parse: 1 (a) + 2 (b) + 0 (c) = 3; the defaults list is exempt by
        // design, so it spends nothing. Catalog: a's closure {a,b} = 3, b's = 2,
        // c's closure {c,b} = 2, and the appended fallback shell carries no list
        // = 0. 3 + 7 = 10.
        assert_eq!(
            report.mount_work_used(),
            10,
            "every launch winner's closure re-admits its lists on the one counter"
        );
        // The facets are still right, so the count is not reached by refusing: the
        // inherited list is present on all three winners and absent from nothing.
        assert_eq!(guest_mounts(catalog, "a"), ["/a1", "/b1", "/b2"]);
        assert_eq!(guest_mounts(catalog, "b"), ["/b1", "/b2"]);
        assert_eq!(guest_mounts(catalog, "c"), ["/b1", "/b2"]);
        assert!(guest_mounts(catalog, "shell").is_empty());
    }

    /// #396's retention contract: many catalog entries inheriting one long leaf
    /// and one long set name share the *payloads*, so the cost of an inherited
    /// declaration is one handle per entry rather than one copy per entry.
    ///
    /// The oracle is the allocation itself — `Arc::ptr_eq` on the set name and on
    /// the leaf — plus the count of distinct payloads against the count of handles
    /// held across the namespace clone, the catalog entry and the launch grant.
    /// This is a storage-shape assertion on purpose: retained sharing *is* the
    /// memory contract, and behaviour tests cannot see it.
    #[test]
    fn tool_closures_share_leaf_payloads_across_catalog_entries() {
        const TOOLS: usize = 40;
        let set_name = "n".repeat(18_000);
        type Leaf = std::sync::Arc<crate::config_mounts::ConfigMountLeaf>;
        fn leaf_of(list: &ResolvedMountList) -> Leaf {
            // The public accessor borrows; a handle is what sharing is measured on,
            // so go through the origin-bearing request and re-find it by identity
            // through the iterator's own `Arc` via `Arc::clone` of the list.
            list.shared_leaves_for_test()
                .first()
                .expect("the list has a leaf")
                .clone()
        }
        let mut body = format!(
            "[mount_sets]\n{set_name} = [\"/srv/a-very-long-shared-source:/shared:ro\", \
             \"/srv/other:/other:ro\"]\n"
        );
        for index in 0..TOOLS {
            body.push_str(&format!(
                "[[tools]]\nname = \"t{index:02}\"\ncommand = \"t\"\nmounts = [\"set:{set_name}\"]\n"
            ));
        }
        assert!(
            body.len() < 1 << 20,
            "the fixture stays inside the file bound"
        );
        let f = Fixture::new();
        f.user(&body);
        let report = f.load().unwrap();
        // The CLI clones the namespace for the launch; the clone must share.
        let cloned = report.user_mounts().unwrap().clone();
        let catalog = report.catalog().unwrap();
        let first = leaf_of(entry_of(catalog, "t00").mounts());
        for index in 0..TOOLS {
            let handle = leaf_of(entry_of(catalog, &format!("t{index:02}")).mounts());
            assert!(
                std::sync::Arc::ptr_eq(&first, &handle),
                "t{index:02} must share t00's retained leaf handle"
            );
        }
        // The set's long name is one allocation, shared by every leaf and both
        // models.
        let name_of = |list: &ResolvedMountList| match &leaf_of(list).request.origin {
            crate::mount::MountOrigin::UserSet { set, .. } => std::sync::Arc::clone(set),
            other => panic!("a set leaf must carry a set origin: {other:?}"),
        };
        let shared_name = name_of(entry_of(catalog, "t00").mounts());
        assert_eq!(shared_name.len(), set_name.len());
        assert!(std::sync::Arc::ptr_eq(
            &shared_name,
            &name_of(entry_of(catalog, "t39").mounts())
        ));
        let from_clone = cloned
            .requests_for_set(&crate::config_mounts::MountSetName::parse(&set_name).unwrap())
            .expect("the cloned namespace still resolves the set");
        assert!(std::sync::Arc::ptr_eq(&shared_name, &name_of(&from_clone)));
        // 40 entries hold 40 handles on 2 distinct leaves: the count is what
        // proves the payloads are not copied per entry.
        let handles: usize = (0..TOOLS)
            .map(|index| entry_of(catalog, &format!("t{index:02}")).mounts().len())
            .sum();
        assert_eq!(handles, TOOLS * 2);
        assert_eq!(entry_of(catalog, "t00").mounts().len(), 2);
    }

    /// #396 AC-authority, positive twin: a full user tool's list is parsed by the
    /// same selector as the defaults list, so a set name, a `~/` spelling and a
    /// direct path all behave identically in either position.
    #[test]
    fn tool_mounts_toml_sites_are_distinct_from_env_and_defaults() {
        let f = Fixture::new();
        f.user(&format!(
            "[mount_sets]\nagent = [\"~/agents:/agents:rw\"]\n{}",
            tool("name = \"t\"\ncommand = \"t\"\nmounts = [\"set:agent\", \"~/own:/own:ro\"]\n")
        ));
        let loaded_report = f.load_with_home(Path::new("/synthetic-home")).unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(guest_mounts(catalog, "t"), ["/agents", "/own"]);
        // The entries keep the origin of the site that declared them.
        let origins: Vec<String> = entry_of(catalog, "t")
            .mounts()
            .requests()
            .map(|request| request.origin.to_string())
            .collect();
        assert!(
            origins[0].starts_with("mount_sets[\"agent\"][0]"),
            "{origins:?}"
        );
        assert!(origins[1].starts_with("tools[0].mounts[1]"), "{origins:?}");

        // Numeric sites, and the entry quoted back when the entry's own grammar
        // is what refused it.
        const SENTINEL: &str = "s3cr3t-SENTINEL-396";
        // #738 (G13 ledger): `./SENTINEL` used to be "host path must be
        // absolute". A `./` spelling is now a project-relative path, refused by
        // this fixture only because it captured no project root; the
        // value-escaping leg it carried moved to `~SENTINEL/x:/g`, which is still
        // the host refusal and still quotes the entry escaped.
        for (body, expected) in [
            (
                tool(&format!(
                    "name = \"t\"\ncommand = \"t\"\nmounts = [\"./{SENTINEL}:/g\"]\n"
                )),
                format!(
                    "tools[0].mounts[0] \"./{SENTINEL}:/g\": a ./ or relative host path needs \
                     the project directory as a UTF-8 path"
                ),
            ),
            (
                tool(&format!(
                    "name = \"t\"\ncommand = \"t\"\nmounts = [\"~{SENTINEL}/x:/g\"]\n"
                )),
                format!(
                    "tools[0].mounts[0] \"~{SENTINEL}/x:/g\": host path must be absolute, start \
                     with ~/, or be a project-relative path"
                ),
            ),
            (
                tool(&format!(
                    "name = \"t\"\ncommand = \"t\"\nmounts = [\"/a:/g:exclude={SENTINEL}\"]\n"
                )),
                format!(
                    "tools[0].mounts[0] \"/a:/g:exclude={SENTINEL}\": :exclude is only supported"
                ),
            ),
            (
                tool("name = \"t\"\ncommand = \"t\"\nmounts = [\"set:nope\"]\n"),
                "tools[0].mounts[0] \"set:nope\": unknown mount set name".to_string(),
            ),
            // Inverted in #738: `agent:ro` was the `SetModifier` refusal; the bare
            // word now gets the migration sentence, naming both spellings (G1).
            (
                tool("name = \"t\"\ncommand = \"t\"\nmounts = [\"agent:ro\"]\n"),
                "tools[0].mounts[0] \"agent:ro\": a bare word is not a mount declaration; write \
                 set:agent for the set (modes go on its members), or \"./agent:ro\" for the path"
                    .to_string(),
            ),
            (
                tool("name = \"t\"\ncommand = \"t\"\nmounts = [\"agent\"]\n"),
                "tools[0].mounts[0] \"agent\": a bare word is not a mount declaration; write \
                 set:agent for the set, or \"./agent\" for the path"
                    .to_string(),
            ),
        ] {
            let f = Fixture::new();
            f.user(&body);
            let error = f.load().unwrap_err().to_string();
            assert!(
                error.contains(&expected),
                "{body}: {expected} not in {error}"
            );
        }
        // A claim conflict names both sites and no entry text.
        let f = Fixture::new();
        f.user("mounts = [\"/a:/g:ro\", \"/a:/g:rw\"]\n");
        assert!(
            f.load()
                .unwrap_err()
                .to_string()
                .contains("mounts[1]: claims"),
        );
    }

    /// Whole-definition merging never fills an omission in **either** direction: an
    /// authorized project definition replaces the user's whole definition, so the
    /// user's mount list and pane agent hint are not grafted onto it, and the
    /// differing fields are reported with `mounts` before `herdr_agent`.
    #[test]
    fn whole_definition_merge_never_fills_user_omissions() {
        // The user tool declares a mount list and a pane hint; the project's
        // same-name definition declares neither but authorizes the verb, so it
        // wins whole — and neither of the user's fields is filled in. The pair is
        // the same shape as `env` below: a hint is a definition field, not an
        // overlay.
        let f = Fixture::new();
        f.user(&tool(
            "name = \"t\"\ncommand = \"cmd\"\nmounts = [\"/a:/a:ro\"]\nnetwork_requests = [\"a.example\"]\nignore_egress = [\"quiet.example\"]\nherdr_agent = \"user-agent\"\n",
        ));
        f.project(&tool(
            "name = \"t\"\ncommand = \"cmd\"\nnetwork_requests = [\"b.example\"]\n",
        ));
        let report = f.load().unwrap();
        assert_eq!(report.conflicts().len(), 1);
        assert_eq!(
            report.conflicts()[0].fields(),
            &[
                ToolField::NetworkRequests,
                ToolField::Mounts,
                ToolField::HerdrAgent,
                ToolField::IgnoreEgress
            ]
        );
        let catalog = report.catalog().unwrap();
        // An ignore list is a field of the definition like any other: a project
        // definition omitting one never inherits the user's.
        assert_eq!(
            entry_of(catalog, "t")
                .tool()
                .ignore_egress()
                .iter()
                .map(|name| name.as_str())
                .collect::<Vec<_>>(),
            Vec::<&str>::new()
        );
        assert_eq!(
            entry_of(catalog, "home:t")
                .tool()
                .ignore_egress()
                .iter()
                .map(|name| name.as_str())
                .collect::<Vec<_>>(),
            ["quiet.example"]
        );
        assert_eq!(
            entry_of(catalog, "t").tool().herdr_agent(),
            None,
            "the bare name's definition declares no hint, and the other's is never grafted on"
        );
        assert_eq!(
            entry_of(catalog, "home:t")
                .tool()
                .herdr_agent()
                .map(PaneAgentHint::as_str),
            Some("user-agent"),
            "the user's own definition keeps its own hint"
        );
        assert_eq!(
            guest_mounts(catalog, "t"),
            Vec::<String>::new(),
            "the bare name's definition declares no mounts, and the other's are never grafted on"
        );
        assert_eq!(
            guest_mounts(catalog, "home:t"),
            ["/a"],
            "the user's own definition keeps its own mount list"
        );

        // Omitting the user's mount list is *not* a difference: presence is an
        // authority fact, not access. The project entry is explicit, so the
        // identical-definition override is what `same_definition` compares (#735
        // review S10).
        let f = Fixture::new();
        f.user(&tool("name = \"t\"\ncommand = \"cmd\"\n"));
        f.project(&tool("name = \"t\"\ncommand = \"cmd\"\n"));
        assert!(f.load().unwrap().conflicts().is_empty());

        // A project cannot fill an omitted user `tools`/`env`/`persist` either.
        let f = Fixture::new();
        f.user(&tool("name = \"t\"\ncommand = \"cmd\"\n"));
        // `tools = []` would be the same value as the user's omitted field (both
        // are "no other tools"), so a non-empty list is what makes the field
        // differ — #749 retired the `["*"]` spelling that used to do this.
        f.project(&format!(
            "{}{}",
            tool("name = \"t\"\ncommand = \"cmd\"\ntools = [\"u\"]\npersist = [\"p\"]\n[tools.env]\nA = \"1\"\n"),
            tool("name = \"u\"\ncommand = \"u\"\n")
        ));
        let report = f.load().unwrap();
        assert_eq!(
            report.conflicts()[0].fields(),
            &[ToolField::Tools, ToolField::Persist, ToolField::Env]
        );
        // The project authorizes `t`, so its definition wins whole (D3) — and the
        // *user's* omissions are not filled, because the user's definition is not
        // the winner at all. The named property is unchanged: a merge never
        // splices one definition's fields onto another's.
        let catalog = report.catalog().unwrap();
        let winner = entry_of(catalog, "t").tool();
        assert_eq!(winner.persist_count(), 1);
        assert_eq!(winner.env_count(), 1);
        assert_eq!(
            winner.declared_tools(),
            [ToolName("u".to_owned())],
            "the bare name's own fields, never a splice of the other's"
        );
    }

    // -----------------------------------------------------------------------
    // #735 V21–V25: the authorisation oracles the mutation rows point at.
    // -----------------------------------------------------------------------

    /// V21(a), R3 verb order: each authorized entry keeps **its own** definition
    /// and facets. A catalog built by pairing authorisation *position* with
    /// definition *arena position* still produces the right names here, so every
    /// field is asymmetric on purpose.
    #[test]
    fn authorized_entries_keep_their_own_definition_and_facets() {
        use CredentialProvider::*;
        let f = Fixture::new();
        f.user(
            "\
             [[tools]]\nname = \"first\"\ncommand = \"first-cmd\"\ncredentials = [\"openai\"]\n\
             persist = [\".first\"]\nmounts = [\"/f:/f:ro\"]\ntools = []\n\
             [[tools]]\nname = \"second\"\ncommand = \"second-cmd\"\ncredentials = [\"anthropic\"]\n\
             persist = [\".second\"]\nmounts = [\"/s:/s:ro\"]\ntools = []\n",
        );
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().expect("both tools are authorized");
        assert_eq!(verbs_of(catalog), ["first", "second", "shell"]);
        for (name, command, provider, path, guest) in [
            ("second", "second-cmd", Anthropic, ".second", "/s"),
            ("first", "first-cmd", OpenAi, ".first", "/f"),
        ] {
            let entry = entry_of(catalog, name);
            assert_eq!(entry.tool().command(), command, "{name}");
            assert_eq!(entry.provisioned().iter().collect::<Vec<_>>(), [provider]);
            assert_eq!(
                entry
                    .persist()
                    .iter()
                    .map(|path| path.as_path().display().to_string())
                    .collect::<Vec<_>>(),
                [path],
                "{name}"
            );
            assert_eq!(guest_mounts(catalog, name), [guest], "{name}");
        }
    }

    /// #750: no template is part of a loaded catalog, so a source definition is
    /// the only thing its file contributes — and every defined reference is still
    /// validated, dangling ones included.
    #[test]
    fn defaults_path_validates_and_launches_a_sources_definitions() {
        // (a) The dangling name is refused, naming the source file.
        let f = SourcesFixture::new();
        f.write_repo(
            "r.toml",
            "[[tools]]\nname = \"a\"\ncommand = \"a\"\ntools = [\"missing\"]\n",
        );
        f.write_project(&sources_block(&["repo ./r.toml"]));
        let report = f.load().expect("the source declares a tool");
        assert!(
            !report.declares_no_tools(),
            "a source declaration is a declaration, so nothing falls back"
        );
        let error = format!("{:#}", report.catalog().unwrap_err());
        assert!(
            error.contains("names no tool in this configuration file"),
            "{error}"
        );

        // (b) Sibling control: a resolvable pair builds, and both are verbs
        // beside the `shell` fallback.
        let f = SourcesFixture::new();
        f.write_repo(
            "r.toml",
            "[[tools]]\nname = \"a\"\ncommand = \"a\"\ntools = [\"b\"]\n\
             [[tools]]\nname = \"b\"\ncommand = \"b\"\ntools = []\n",
        );
        f.write_project(&sources_block(&["repo ./r.toml"]));
        let report = f.load().expect("a resolvable pair");
        assert!(!report.declares_no_tools());
        let catalog = report.catalog().expect("the declared catalog");
        assert_eq!(verbs_of(catalog), ["a", "b", "shell"]);

        // (c) Cross-tier: the shipped `pi` is never a fallback for a source file.
        let f = SourcesFixture::new();
        f.write_repo(
            "r.toml",
            "[[tools]]\nname = \"a\"\ncommand = \"a\"\ntools = [\"pi\"]\n",
        );
        f.write_project(&sources_block(&["repo ./r.toml"]));
        let error = catalog_error_chain(&f.load().unwrap());
        assert!(
            error.contains("names no tool in this configuration file"),
            "no template is a fallback for a source file: {error}"
        );
    }

    /// V23(a), D6: one leaf-visit budget spans the project, the sources and the
    /// user config — each tier alone loads, both together refuse.
    #[test]
    fn mount_budget_spans_project_source_and_user_tiers() {
        const LIMIT: usize = crate::config_sets::MAX_MOUNT_SET_EXPANSION_WORK;
        let entries = |count: usize, prefix: &str| -> String {
            (0..count)
                .map(|index| format!("\"{prefix}{index}:/l{index}:ro\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let half = LIMIT / 2;

        // Each tier alone is admitted.
        let f = Fixture::new();
        f.user("# tools-only\n");
        f.project(&format!(
            "# tools-only\n[[tools]]\nname = \"p\"\ncommand = \"p\"\n\
             mounts = [{}]\n",
            entries(half + 1, "/a/")
        ));
        assert!(f.load().is_ok(), "the project tier alone fits");

        let f = Fixture::new();
        f.user(&format!(
            "[[tools]]\nname = \"u\"\ncommand = \"u\"\n\
             mounts = [{}]\n",
            entries(half, "/b/")
        ));
        f.project("# tools-only\n");
        assert!(f.load().is_ok(), "the user tier alone fits");

        // Together they exceed it, and the refusal names the user file.
        let f = Fixture::new();
        f.user(&format!(
            "[[tools]]\nname = \"u\"\ncommand = \"u\"\n\
             mounts = [{}]\n",
            entries(half, "/b/")
        ));
        f.project(&format!(
            "# tools-only\n[[tools]]\nname = \"p\"\ncommand = \"p\"\n\
             mounts = [{}]\n",
            entries(half + 1, "/a/")
        ));
        let error = format!("{:#}", f.load().expect_err("the tiers share one budget"));
        assert!(error.contains("work"), "{error}");
        assert!(error.contains(&f.user.display().to_string()), "{error}");

        // V23(a): the third contributor is a real `repo` source. Its authorized
        // tool's leaves are charged to the same counter, so user + project +
        // source exceeding it is refused where user + project alone fits.
        let f = SourcesFixture::new();
        f.write_user(&format!(
            "[[tools]]\nname = \"u\"\ncommand = \"u\"\n\
             mounts = [{}]\n",
            entries(half, "/b/")
        ));
        f.write_repo(
            "r.toml",
            &format!(
                "[[tools]]\nname = \"s\"\ncommand = \"s\"\nmounts = [{}]\n",
                entries(half, "/s/")
            ),
        );
        let project = format!(
            "{}\n[[tools]]\nname = \"p\"\ncommand = \
             \"p\"\nmounts = [{}]\n",
            // The user file must be sourced by the project config, or the third
            // tier is present but deliberately unread (ADR-0074).
            sources_block(&[HOME_SOURCE, "repo ./r.toml"]),
            entries(2, "/a/")
        );
        // Two tiers of `half` plus the project's two leaves: one over the limit
        // whichever parity the limit has.
        let error = format!(
            "{:#}",
            f.with_project(&project)
                .expect_err("three tiers share one budget")
        );
        assert!(error.contains("work"), "{error}");
        // The refusal names the tier whose declaration crossed the limit: here,
        // the sourced file, read last.
        assert!(
            error.contains(&f.repo("r.toml").display().to_string()),
            "{error}"
        );

        // #738 B3.2 leg (d): a list with a *reference* is re-walked by its late
        // merge, so its foreign leaves are charged there. The project's own two
        // direct leaves are charged at its early claim, then the set's `half + 1`
        // leaves by the late merge — which crosses the limit, after every source
        // was read. A `repo` source of `half - 2` direct leaves is read in
        // between, and the refusal still names the *project*, because the project
        // is charged after every source.
        let f = SourcesFixture::new();
        f.write_user(&format!(
            "[mount_sets]\nbig = [{}]\n",
            entries(half + 1, "/b/")
        ));
        f.write_repo(
            "r.toml",
            &format!(
                "[[tools]]\nname = \"s\"\ncommand = \"s\"\nmounts = [{}]\n",
                entries(half - 2, "/s/")
            ),
        );
        let error = format!(
            "{:#}",
            f.with_project(&format!(
                "{}\n[[tools]]\nname = \"p\"\ncommand = \"p\"\nmounts = [\"set:big\", \"/p0:/lp0:ro\"]\n",
                sources_block(&[HOME_SOURCE, "repo:allow ./r.toml"])
            ))
            .expect_err("the late merge crosses the limit")
        );
        assert!(error.contains("work"), "{error}");
        assert!(
            error.contains(&f.project_config().display().to_string()),
            "the late charge names the project file: {error}"
        );

        // Leg (e): the top-level defaults list is `Charge::Exempt`, so the same
        // set costs only the user compile's charge and the load fits.
        let f = SourcesFixture::new();
        f.write_user(&format!("[mount_sets]\nbig = [{}]\n", entries(half, "/b/")));
        f.write_project(&format!(
            "mounts = [\"set:big\"]\n{}",
            sources_block(&[HOME_SOURCE])
        ));
        let report = f.load().expect("an exempt defaults list still fits");
        assert_eq!(
            report.mount_work_used(),
            half,
            "only the user compile's charge is spent"
        );
    }

    /// V23(b), D6: the load's counter is handed to the catalog build, so a
    /// continuation that starts fresh would admit a second budget.
    #[test]
    fn mount_budget_continues_from_combined_tiers_into_the_catalog() {
        const LIMIT: usize = crate::config_sets::MAX_MOUNT_SET_EXPANSION_WORK;
        let entries = |count: usize, prefix: &str| -> String {
            (0..count)
                .map(|index| format!("\"{prefix}{index}:/l{index}:ro\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        // The load charges each declared leaf once and the catalog fold charges the
        // same leaves again, so half the budget at load lands exactly on the limit
        // when the catalog continues from it. A fresh counter at the handoff would
        // stop at half and admit the extra entry below.
        let k = 2;
        let m = LIMIT / 2 - k;

        // Over-limit first: the mutant must be caught at the production fold
        // refusal, not only at the test-visible counter snapshot below.
        let f = Fixture::new();
        f.project(&format!(
            "[[tools]]\nname = \"p\"\ncommand = \"p\"\ntools = []\n\
             mounts = [{}]\n",
            entries(k, "/p/")
        ));
        f.user(&format!(
            "[[tools]]\nname = \"u\"\ncommand = \"u\"\ntools = []\n\
             mounts = [{}]\n",
            entries(m + 1, "/u/")
        ));
        let report = f.load().expect("the load itself still fits");
        let error = catalog_error_chain(&report);
        assert!(error.contains("tool \"p\""), "{error}");
        assert_eq!(report.mount_work_used(), LIMIT);

        // Exact-limit control: continuing the budget lands exactly on LIMIT and
        // builds the catalog.
        let f = Fixture::new();
        f.project(&format!(
            "[[tools]]\nname = \"p\"\ncommand = \"p\"\ntools = []\n\
             mounts = [{}]\n",
            entries(k, "/p/")
        ));
        f.user(&format!(
            "[[tools]]\nname = \"u\"\ncommand = \"u\"\ntools = []\n\
             mounts = [{}]\n",
            entries(m, "/u/")
        ));
        let report = f.load().expect("both tiers fit");
        assert!(report.catalog().is_ok(), "{:?}", report.catalog());
        assert_eq!(report.mount_work_used(), LIMIT);
    }

    // -----------------------------------------------------------------------
    // #895 (ADR-0088): `ignore_egress` declarations
    // -----------------------------------------------------------------------

    /// The expected fold for one or more `(name, tool)` pairs, so a test states
    /// the whole map — names and labels — rather than a count.
    fn ignores(pairs: &[(&str, &str)]) -> DeclaredIgnores {
        DeclaredIgnores::for_tests(pairs)
    }

    /// The launch facts an ignore must never change: requests, the authorization
    /// flag and the provisioning set.
    fn egress_facts(catalog: &LaunchCatalog) -> Vec<(String, NetworkRequests, bool, ProviderSet)> {
        catalog
            .as_slice()
            .iter()
            .map(|entry| {
                (
                    entry.label().to_owned(),
                    entry.network_requests().clone(),
                    entry.is_authorized_egress(),
                    entry.provisioned(),
                )
            })
            .collect()
    }

    /// Each `[[tools]]` tier accepts `ignore_egress`, canonicalizes it, and keeps
    /// the declaring tool as the label. A tier that dropped or rejected the field
    /// would leave its ignores silently unannounced-but-loud.
    #[test]
    fn ignore_egress_loads_in_every_tools_tier() {
        let body = tool(
            "name = \"t\"\ncommand = \"t\"\nignore_egress = [\"Quiet.Example.\", \"b.example\"]\n",
        );
        let expected = ignores(&[("quiet.example", "t"), ("b.example", "t")]);
        let labels = |set: &DeclaredIgnores| -> Vec<(String, String)> {
            set.iter()
                .map(|(name, ignore)| (name.as_str().to_owned(), ignore.tool.clone()))
                .collect()
        };

        // The user tier.
        let fixture = Fixture::new();
        fixture.user(&body);
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            labels(entry_of(catalog, "t").ignore_egress()),
            labels(&expected)
        );

        // The project tier.
        let fixture = Fixture::new();
        fixture.project(&body);
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            labels(entry_of(catalog, "t").ignore_egress()),
            labels(&expected)
        );

        // The sourced tier, which is the one a repository can carry. Pinned
        // rather than trusted: a trusted path may not live in the checkout, and
        // the fixture approves the pin itself.
        let f = SourcesFixture::new();
        let repo = f.write_repo("tools.toml", &body);
        let report = f
            .with_project(&sources_block(&[&format!("repo:allow {}", repo.display())]))
            .unwrap();
        let catalog = report.catalog().unwrap();
        assert_eq!(
            labels(entry_of(catalog, "repo:t").ignore_egress()),
            labels(&expected)
        );

        // Every tier reports a bad entry by field name and raw index.
        let bad = tool(
            "name = \"t\"\ncommand = \"t\"\nignore_egress = [\"ok.example\", \"tcp://nope.example\"]\n",
        );
        let fixture = Fixture::new();
        fixture.user(&bad);
        let error = format!("{:#}", fixture.load().unwrap_err());
        assert!(
            error.ends_with(
                "declaration [0] tool \"t\": ignore_egress[1]: name the host without a scheme; \
                 an ignore covers the name on every port"
            ),
            "a user declaration: {error}"
        );
        let fixture = Fixture::new();
        fixture.project(&bad);
        let error = format!("{:#}", fixture.load().unwrap_err());
        assert!(
            error.starts_with("config: project config ")
                && error.ends_with(
                    "declaration [0] tool \"t\": ignore_egress[1]: name the host without a \
                     scheme; an ignore covers the name on every port"
                ),
            "a project declaration: {error}"
        );
    }

    /// One declaration that requests and ignores one name contradicts itself, and
    /// the index it reports is the **raw** one: a reader cannot find a canonical
    /// spelling in the file they wrote, and a port-specific request conflicts just
    /// the same because an ignore covers every port.
    #[test]
    fn requesting_and_ignoring_one_name_is_refused_at_the_raw_index() {
        let fixture = Fixture::new();
        fixture.user(&tool(
            "name = \"t\"\ncommand = \"t\"\nnetwork_requests = [\"x.example:8443\"]\n\
             ignore_egress = [\"z.example\", \"X.Example\", \"x.example\"]\n",
        ));
        let error = format!("{:#}", fixture.load().unwrap_err());
        assert!(
            error.ends_with(
                "declaration [0] tool \"t\": ignore_egress[1]: x.example is also in \
                 network_requests; a tool cannot both request and ignore a name"
            ),
            "{error}"
        );
        // The `x.example` spelling at raw index 2 would also conflict; reporting 1
        // is what proves the walk is over the raw list and not the sorted set.
        assert!(error.contains("ignore_egress[1]"), "{error}");

        // Ports are not coordinates of an ignore, so a request on any port and an
        // ignore of that name is the same contradiction.
        let fixture = Fixture::new();
        fixture.user(&tool(
            "name = \"t\"\ncommand = \"t\"\nnetwork_requests = [\"y.example\"]\n\
             ignore_egress = [\"y.example:8443\"]\n",
        ));
        // The ignore itself is refused first: `HOST:PORT` is not an ignore.
        let error = format!("{:#}", fixture.load().unwrap_err());
        assert!(error.contains("ignore_egress[0]:"), "{error}");

        // Across composed tools the same name is legal: one definition requests it
        // and another ignores it, so the launch allows it and the ignore is moot.
        let fixture = Fixture::new();
        fixture.user(&format!(
            "{}{}",
            tool("name = \"parent\"\ncommand = \"parent\"\ntools = [\"child\"]\nnetwork_requests = [\"x.example\"]\n"),
            tool("name = \"child\"\ncommand = \"child\"\nignore_egress = [\"x.example\"]\n"),
        ));
        assert!(
            fixture.load().is_ok(),
            "a closure may request what another member ignores"
        );
    }

    /// An ignore is not authority, so it folds over **every** visited member —
    /// unlike `network_requests`, whose grant needs a declared author — and it
    /// reaches the `shell` affordance through `default_tools`. A root's own label
    /// wins over a member's, because the root is visited first.
    #[test]
    fn ignore_egress_folds_over_the_closure_into_the_shell() {
        let fixture = Fixture::new();
        fixture.user(&format!(
            "default_tools = [\"child\"]\n{}{}{}",
            tool("name = \"parent\"\ncommand = \"parent\"\ntools = [\"child\"]\nnetwork_requests = [\"x.example\"]\n"),
            tool("name = \"child\"\ncommand = \"child\"\nignore_egress = [\"x.example\", \"y.example\"]\n"),
            tool("name = \"other\"\ncommand = \"other\"\nignore_egress = [\"z.example\"]\n"),
        ));
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        let labels = |set: &DeclaredIgnores| -> Vec<(String, String)> {
            set.iter()
                .map(|(name, ignore)| (name.as_str().to_owned(), ignore.tool.clone()))
                .collect()
        };
        let expected = ignores(&[("x.example", "child"), ("y.example", "child")]);
        assert_eq!(
            labels(entry_of(catalog, "parent").ignore_egress()),
            labels(&expected),
            "a member's ignores reach the tool that provisions it"
        );
        assert_eq!(
            labels(entry_of(catalog, "shell").ignore_egress()),
            labels(&expected),
            "and the shell affordance through `default_tools`"
        );
        for name in ["parent", "shell"] {
            assert!(
                !entry_of(catalog, name)
                    .ignore_egress()
                    .doctor_display(0, None)
                    .contains("z.example"),
                "{name}: a tool outside the closure contributes nothing"
            );
        }

        // A root's own label wins: the fold visits it before any member.
        let fixture = Fixture::new();
        fixture.user(&format!(
            "{}{}",
            tool("name = \"parent\"\ncommand = \"parent\"\ntools = [\"child\"]\nignore_egress = [\"y.example\"]\n"),
            tool("name = \"child\"\ncommand = \"child\"\nignore_egress = [\"x.example\", \"y.example\"]\n"),
        ));
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            labels(entry_of(catalog, "parent").ignore_egress()),
            labels(&ignores(&[("x.example", "child"), ("y.example", "parent")]))
        );
    }

    /// A5: an ignore changes no request, no authorization and no provisioning.
    /// Every shipped template and a composed fixture is measured twice, with and
    /// without the field, and a launch grants exactly what it granted before.
    #[test]
    fn ignore_egress_changes_no_request_or_authorization() {
        let shipped = crate::config::builtin_tools_toml(&[]).unwrap();
        // One `ignore_egress` line per declaration: inserted directly after each
        // `[[tools]]` header, which is where TOML assigns it to that block.
        let ignored = shipped
            .split("[[tools]]")
            .enumerate()
            .map(|(index, chunk)| {
                if index == 0 {
                    chunk.to_owned()
                } else {
                    format!("[[tools]]\nignore_egress = [\"quiet.example\"]{chunk}")
                }
            })
            .collect::<String>();
        assert!(ignored.matches("ignore_egress").count() > 1, "{ignored}");

        let plain = Fixture::new();
        plain.user(&shipped);
        let loaded_report = plain.load().unwrap();
        let plain_catalog = loaded_report.catalog().unwrap();
        let ignored_fixture = Fixture::new();
        ignored_fixture.user(&ignored);
        let loaded_report = ignored_fixture.load().unwrap();
        let ignored_catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            egress_facts(plain_catalog),
            egress_facts(ignored_catalog),
            "every shipped template grants the same requests with and without ignores"
        );

        // The composed fixture from T-config-3, whose parent gains one ignore. The
        // catalog keeps the same entries, so the comparison is not a different
        // verb list; only the root's own ignore set differs.
        let body = |root_ignores_the_cdn: bool| {
            format!(
                "default_tools = [\"child\"]\n{}{}",
                tool(&format!(
                    "name = \"parent\"\ncommand = \"parent\"\ntools = [\"child\"]\n\
                     network_requests = [\"x.example\"]\n{}",
                    if root_ignores_the_cdn {
                        "ignore_egress = [\"cdn.example\"]\n"
                    } else {
                        ""
                    }
                )),
                tool("name = \"child\"\ncommand = \"child\"\nignore_egress = [\"y.example\"]\n"),
            )
        };
        let without = Fixture::new();
        without.user(&body(false));
        let loaded_report = without.load().unwrap();
        let without_catalog = loaded_report.catalog().unwrap();
        let with = Fixture::new();
        with.user(&body(true));
        let loaded_report = with.load().unwrap();
        let with_catalog = loaded_report.catalog().unwrap();
        assert!(
            entry_of(with_catalog, "parent")
                .ignore_egress()
                .doctor_display(0, None)
                .contains("cdn.example"),
            "the second fixture really declares the ignore"
        );
        assert_eq!(
            egress_facts(without_catalog),
            egress_facts(with_catalog),
            "an ignore never becomes a request or an authorization"
        );
    }

    /// The published guidance cannot drift from the shipped catalog.
    ///
    /// The block between the markers in `docs/operations/mounts.md` is a **complete** replacement
    /// catalog, so every non-mount field must still equal the compiled default for
    /// that tool: dropping a credential, an argv flag, an env pair or the shell's
    /// `interactive_shell` would let a reader paste a config that silently changes
    /// what their agents do. The mounts are the only intended difference, and their
    /// shape is asserted too.
    ///
    /// Every field name the typed schema accepts appears in `USAGE.md`'s
    /// reference tables, so a new field cannot ship undocumented.
    ///
    /// The names come from serde's own unknown-field error — the schema is the
    /// only list, and nothing is restated here.
    #[test]
    fn usage_documents_every_config_field() {
        let usage = include_str!("../../../USAGE.md");
        let fields = |error: toml::de::Error| -> Vec<String> {
            let text = error.to_string();
            let list = text
                .split("expected one of ")
                .nth(1)
                .unwrap_or_else(|| panic!("no field list in {text}"));
            list.split(',')
                .map(|name| name.trim().trim_matches('`').to_owned())
                .filter(|name| !name.is_empty())
                .collect()
        };
        let root = fields(
            toml::from_str::<RawConfig>("unknown = 1")
                .err()
                .expect("an unknown root field is refused"),
        );
        assert!(root.contains(&"tools".to_owned()), "{root:?}");
        let tool = fields(
            toml::from_str::<RawTool>("name = \"t\"\ncommand = \"t\"\nunknown = 1")
                .err()
                .expect("an unknown tool field is refused"),
        );
        assert!(tool.contains(&"herdr_agent".to_owned()), "{tool:?}");

        let mut missing: Vec<&String> = root
            .iter()
            .chain(tool.iter())
            .filter(|field| !usage.contains(&format!("`{field}`")))
            .collect();
        missing.sort();
        missing.dedup();
        assert!(
            missing.is_empty(),
            "USAGE.md does not document these config fields: {missing:?}"
        );
    }

    /// Deliberately loaded through the ordinary verified fixture path — never by
    /// reading the documented paths on the host, which would make a doc test depend
    /// on the operator's filesystem.
    #[test]
    fn documented_tool_mount_catalog_preserves_shipped_nonmount_fields() {
        const USAGE: &str = include_str!("../../../docs/operations/mounts.md");
        const START: &str = "<!-- tool-mount-catalog -->";
        const END: &str = "<!-- /tool-mount-catalog -->";
        let start = USAGE.find(START).expect("the documented catalog marker") + START.len();
        let end = start + USAGE[start..].find(END).expect("the closing marker");
        let block = USAGE[start..end].trim();
        // The markers wrap one fenced TOML block; strip the fence so the assertion
        // below is about the catalog alone.
        let block = block
            .strip_prefix("```toml")
            .expect("the documented catalog is a ```toml block")
            .strip_suffix("```")
            .expect("the fenced block is closed")
            .trim();
        let _: toml::Table = block
            .parse()
            .unwrap_or_else(|error| panic!("the documented catalog is not TOML: {error}"));

        let f = Fixture::new();
        f.user(block);
        let home = Path::new("/synthetic-home");
        let report = f
            .load_with_home(home)
            .expect("the documented catalog loads");
        // Every non-mount semantic field equals the shipped definition.
        let documented: Vec<&Tool> = report.declarations().launch_tools().collect();
        let shipped = starter_templates().unwrap();
        assert_eq!(
            documented.len(),
            shipped.len(),
            "the starter's seven tools, in order"
        );
        for (documented, shipped) in documented.iter().zip(shipped.iter()) {
            assert_eq!(documented.name(), shipped.name());
            assert_eq!(documented.command, shipped.command, "{}", shipped.name());
            assert_eq!(documented.argv, shipped.argv, "{}", shipped.name());
            assert_eq!(
                documented.credentials,
                shipped.credentials,
                "{}",
                shipped.name()
            );
            assert_eq!(
                documented.credential_names,
                shipped.credential_names,
                "{}",
                shipped.name()
            );
            assert_eq!(documented.tools, shipped.tools, "{}", shipped.name());
            assert_eq!(documented.persist, shipped.persist, "{}", shipped.name());
            assert_eq!(
                documented.interactive_shell,
                shipped.interactive_shell,
                "{}",
                shipped.name()
            );
            assert_eq!(documented.env, shipped.env, "{}", shipped.name());
            assert_eq!(
                documented.herdr_agent(),
                shipped.herdr_agent(),
                "{}",
                shipped.name()
            );
            assert_eq!(
                documented.network_requests,
                shipped.network_requests,
                "{}",
                shipped.name()
            );
        }
        // The mounts are the intended difference: the six agent tools select the
        // `agent` set, Pi adds the fork, and the declared shell's wildcard inherits
        // all of them.
        let catalog = report.catalog().unwrap();
        let agent = |name: &str| guest_mounts(catalog, name);
        for name in ["dsh", "codex", "opencode", "claude", "copilot"] {
            assert_eq!(
                agent(name),
                [
                    "/synthetic-home/.agents",
                    "/synthetic-home/.agents/skills",
                    "/synthetic-home/.config/github-app"
                ],
                "{name}"
            );
        }
        assert_eq!(
            agent("pi"),
            [
                "/synthetic-home/.agents",
                "/synthetic-home/.agents/skills",
                "/synthetic-home/.config/github-app",
                "/synthetic-home/.pi",
            ]
        );
        // The affordance is the shipped fallback (E3: a user-declared `shell` stays
        // qualified), and the documented `default_tools` header is what grants it
        // the agent set and the Pi fork.
        assert!(catalog.has_shell_fallback());
        let shell = agent("shell");
        assert!(
            shell.contains(&"/synthetic-home/.pi".to_string()),
            "{shell:?}"
        );
        assert!(
            shell.contains(&"/synthetic-home/.agents".to_string()),
            "{shell:?}"
        );
        // Client-visible mounts only: the set's read-only leaf keeps its mode.
        let read_only = entry_of(catalog, "codex")
            .mounts()
            .requests()
            .find(|request| request.mount.guest.ends_with("github-app"))
            .map(|request| {
                matches!(
                    request.mount.policy,
                    crate::mount::MountPolicy::BindReadOnly { .. }
                )
            })
            .expect("the read-only leaf is selected");
        assert!(read_only);
    }

    // -- fixture helpers ---------------------------------------------------

    fn write_file(path: &Path, contents: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn write_bytes(path: &Path, contents: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    /// A user path in its own tempdir plus a project path in another; the
    /// caller writes whichever files it wants.
    struct Fixture {
        _user_dir: tempfile::TempDir,
        _project_dir: tempfile::TempDir,
        user: PathBuf,
        project: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let user_dir = tempfile::tempdir().unwrap();
            let project_dir = tempfile::tempdir().unwrap();
            let user = user_dir.path().join("config.toml");
            let project = project_dir.path().join("config.toml");
            Self {
                _user_dir: user_dir,
                _project_dir: project_dir,
                user,
                project,
            }
        }

        fn paths(&self) -> ConfigPaths {
            ConfigPaths::for_test(Some(self.user.clone()), self.project.clone())
        }

        fn load(&self) -> Result<ConfigReport> {
            load(&self.paths())
        }

        /// The same load with a captured `$HOME`, which is what a `~/` mount
        /// spelling expands against (never the process environment).
        fn load_with_home(&self, home: &Path) -> Result<ConfigReport> {
            load(&ConfigPaths::for_test_with_home(
                Some(self.user.clone()),
                self.project.clone(),
                Some(home.to_path_buf()),
            ))
        }

        /// The user config as a same-directory dotfile symlink — the shape a
        /// guest- or project-authored file is planted through.
        fn symlinked_user(&self, contents: &str) -> &Self {
            let target = self.user.with_file_name("dotfile");
            write_file(&target, contents);
            std::os::unix::fs::symlink(&target, &self.user).unwrap();
            self
        }

        fn user(&self, contents: &str) -> &Self {
            write_file(&self.user, contents);
            self
        }

        /// The user config written at `mode`, for the ADR-0040 verdict rows: a
        /// `0664` file loads when it declares no authority-bearing field and
        /// carries a failed verdict a later lookup must consult.
        fn user_with_mode(&self, contents: &str, mode: u32) -> &Self {
            use std::os::unix::fs::PermissionsExt;
            write_file(&self.user, contents);
            fs::set_permissions(&self.user, fs::Permissions::from_mode(mode)).unwrap();
            self
        }

        /// The project config's tools are authorized **unless the user file
        /// already declares that name**: a project-side authorization overrides
        /// the user's verb (ADR-0075 D3), and the pre-#735 merge tests exist to
        /// pin the *shadowed* shape, where the user definition wins and the
        /// project one stays in its own reference scope.
        fn project(&self, contents: &str) -> &Self {
            write_file(&self.project, contents);
            self
        }
    }

    /// A real host-managed project store (ADR-0073) plus a checkout and a
    /// `$HOME`, all under one canonical temp base.
    ///
    /// The ADR-0073 store route and the ADR-0074 `:trust` route checks are real
    /// filesystem observations, so a fixture that skipped them (`ConfigPaths::
    /// for_test`) could not reach the interesting cases at all: it would fail with
    /// the captured-project refusal first.
    struct SourcesFixture {
        _root: tempfile::TempDir,
        base: PathBuf,
        home: PathBuf,
        project: crate::project::ProjectDir,
        config: PathBuf,
    }

    impl SourcesFixture {
        fn new() -> Self {
            Self::with_checkout(false)
        }

        /// `cwd == $HOME`, the layout ADR-0073 Decision 3 and ADR-0074 D3 have to
        /// keep working when it is unaliased.
        fn at_home() -> Self {
            Self::with_checkout(true)
        }

        fn with_checkout(home_is_project: bool) -> Self {
            let root = tempfile::tempdir().unwrap();
            let base = root.path().canonicalize().unwrap();
            let home = base.join("home");
            let checkout = if home_is_project {
                home.clone()
            } else {
                base.join("checkout")
            };
            fs::create_dir_all(&home).unwrap();
            fs::create_dir_all(&checkout).unwrap();
            let project = crate::project::ProjectDir::from_path_for_tests(&checkout).unwrap();
            let config = crate::project_config::path(&home, &project);
            Self {
                _root: root,
                base,
                home,
                project,
                config,
            }
        }

        fn home(&self) -> &Path {
            &self.home
        }

        fn base(&self) -> &Path {
            &self.base
        }

        fn checkout(&self) -> &Path {
            self.project.path()
        }

        fn user_config(&self) -> PathBuf {
            self.home.join(".config/agent-vm/config.toml")
        }

        fn project_config(&self) -> &Path {
            &self.config
        }

        fn repo(&self, relative: &str) -> PathBuf {
            self.project.path().join(relative)
        }

        /// Write the project config at the store path, creating the store with
        /// the `0700` directory a real writer uses so `verify_project` passes.
        fn write_project(&self, body: &str) -> &Self {
            let store = self.config.parent().unwrap();
            fs::create_dir_all(store).unwrap();
            fs::set_permissions(store, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();
            fs::write(&self.config, body).unwrap();
            self
        }

        fn write_user(&self, body: &str) -> &Self {
            let path = self.user_config();
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, body).unwrap();
            self
        }

        fn write_repo(&self, relative: &str, body: &str) -> PathBuf {
            let path = self.repo(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, body).unwrap();
            path
        }

        fn paths(&self) -> ConfigPaths {
            ConfigPaths::with_home(Some(self.home.clone()), &self.project)
        }

        /// The production load, with one in-session approval retry: if the only
        /// thing standing in the way is a pending pinned source, approve exactly
        /// the bytes inspection read and load again.
        ///
        /// This keeps every `#748` positive row measuring the adopted/inert
        /// behaviour it was written for, and it goes through the real store and
        /// the real policy — the approval is not a permissive stand-in.
        fn load(&self) -> Result<ConfigReport> {
            match load(&self.paths()) {
                Err(error)
                    if error
                        .downcast_ref::<crate::config_pins::UnapprovedSources>()
                        .is_some() =>
                {
                    self.approve_pending();
                    load(&self.paths())
                }
                other => other,
            }
        }

        /// The load without the fixture's approval retry: what a real
        /// non-interactive launch sees.
        fn load_unapproved(&self) -> Result<ConfigReport> {
            load(&self.paths())
        }

        /// Approve every pending pinned source through one real store commit.
        fn approve_pending(&self) {
            approve_all_pinned(&self.paths());
        }

        /// Write the project config and load, the shape most `sources` rows take.
        fn with_project(&self, body: &str) -> Result<ConfigReport> {
            self.write_project(body);
            self.load()
        }
    }

    /// `[[sources]]` is bounded by count, and the bound is the documented one:
    /// one past it refuses the load with a sentence that names the limit and none
    /// of the entries, and exactly the limit loads.
    #[test]
    fn more_sources_than_the_bound_refuse_the_load() {
        let limit = crate::config_sources::MAX_DECLARED_SOURCES;
        let f = SourcesFixture::new();
        let mut over = String::new();
        for index in 0..=limit {
            let file = f.write_repo(&format!("s{index}.toml"), "# pinned\n");
            over.push_str(&source_table(&format!("s{index}"), &file, false, false));
        }
        let error = format!(
            "{:#}",
            f.with_project(&over).expect_err("one past the limit")
        );
        assert!(
            error.contains(&format!("sources: more than {limit} declared sources")),
            "the limit must be named: {error}"
        );
        assert!(
            !error.contains(&format!("s{limit}.toml")),
            "the refusal is value-free: {error}"
        );

        let mut permitted = String::new();
        for index in 0..limit {
            permitted.push_str(&source_table(
                &format!("s{index}"),
                &f.repo(&format!("s{index}.toml")),
                false,
                false,
            ));
        }
        let report = f.with_project(&permitted).expect("exactly the limit");
        assert_eq!(report.sources().entries().len(), limit);
    }

    // -- #739 `config edit`: the pure pre-save candidate check ---------------

    /// One row of the candidate table: a body, and whether publishing it is
    /// refused before the save.
    fn candidate(f: &SourcesFixture, body: &str) -> Result<()> {
        check_project_candidate(&f.paths(), body.as_bytes())
    }

    fn source_file(f: &SourcesFixture, body: &str) -> PathBuf {
        f.write_repo("conf/agent-vm.toml", body)
    }

    #[test]
    fn the_candidate_check_accepts_what_needs_a_store_or_a_launch_to_judge() {
        let f = SourcesFixture::new();
        let existing = source_file(&f, "# a valid trusted source\n");
        for (label, body) in [
            (
                "the seed",
                crate::project_config::HOME_SOURCES_SEED.to_owned(),
            ),
            // A source selection whose alias is not declared is an OCI reference
            // to the loader, so the check cannot refuse it without the store.
            (
                "nope:image",
                format!(
                    "image = \"nope:image\"\n{}",
                    crate::project_config::HOME_SOURCES_SEED
                ),
            ),
            (
                "a source whose file does not exist yet",
                "[[sources]]\nname = \"repo\"\npath = \"./conf/not-yet.toml\"\ntrust = true\n"
                    .to_owned(),
            ),
            // Typed decode and launch resolution are deliberately post-save.
            (
                "an unknown root key",
                format!(
                    "unheard_of = 7\n{}",
                    crate::project_config::HOME_SOURCES_SEED
                ),
            ),
            ("a wrong-typed root image", "image = 7\n".to_owned()),
            (
                "an unresolved tool reference",
                "use_tools = [\"repo:nope\"]\n".to_owned(),
            ),
            (
                "an unresolved set choice",
                "use_mounts = [\"repo:nope\"]\nuse_egress = [\"repo:nope\"]\n".to_owned(),
            ),
            (
                "a trusted source that exists",
                format!(
                    "[[sources]]\nname = \"repo\"\npath = {:?}\ntrust = true\n",
                    existing.display().to_string()
                ),
            ),
        ] {
            assert!(
                candidate(&f, &body).is_ok(),
                "{label} is accepted before the save: {:?}",
                candidate(&f, &body)
            );
        }
    }

    #[test]
    fn the_candidate_check_refuses_every_static_shape_it_names() {
        let f = SourcesFixture::new();
        let rows: [(&str, &str, &str); 9] = [
            (
                "invalid TOML",
                "[[sources]\nname = \"repo\"\n",
                "invalid TOML",
            ),
            (
                "a misplaced root-only key",
                "[network]\nallow_lan = true\ndefault_tools = []\n",
                "default_tools at [network]",
            ),
            (
                "sources under [network]",
                "[network]\nsources = []\n",
                "sources",
            ),
            (
                "an unknown key inside a source entry",
                "[[sources]]\nname = \"repo\"\npath = \"./x.toml\"\nbogus = 1\n",
                "sources[0]: unknown key",
            ),
            (
                "a bad alias",
                "[[sources]]\nname = \"Repo\"\npath = \"./x.toml\"\n",
                "sources[0].name: an alias is",
            ),
            (
                "a duplicate alias",
                "[[sources]]\nname = \"repo\"\npath = \"./x.toml\"\n\
                 [[sources]]\nname = \"repo\"\npath = \"./y.toml\"\n",
                "already declared by sources[0]",
            ),
            (
                "a non-boolean trust",
                "[[sources]]\nname = \"repo\"\npath = \"./x.toml\"\ntrust = \"yes\"\n",
                "sources[0].trust: must be true or false",
            ),
            (
                "a non-boolean allow",
                "[[sources]]\nname = \"repo\"\npath = \"./x.toml\"\nallow = \"yes\"\n",
                "sources[0].allow: must be true or false",
            ),
            (
                "a malformed source path",
                "[[sources]]\nname = \"repo\"\npath = \" ./x.toml\"\n",
                "sources[0].path:",
            ),
        ];
        for (label, body, expected) in rows {
            let error = candidate(&f, body).expect_err(label);
            let text = format!("{error:#}");
            assert!(text.contains(expected), "{label}: {text}");
        }
    }

    /// The check refuses exactly what the loader refuses at the same sites, so a
    /// pre-save acceptance cannot come from a laxer reading of one document.
    #[test]
    fn the_candidate_check_and_the_loader_agree_on_every_static_shape() {
        let f = SourcesFixture::new();
        for (label, body) in [
            ("invalid TOML", "[[sources]\nname = \"repo\"\n"),
            (
                "a misplaced root-only key",
                "[network]\nallow_lan = true\ndefault_tools = []\n",
            ),
            ("sources under [network]", "[network]\nsources = []\n"),
            (
                "an unknown key inside a source entry",
                "[[sources]]\nname = \"repo\"\npath = \"./x.toml\"\nbogus = 1\n",
            ),
            (
                "a bad alias",
                "[[sources]]\nname = \"Repo\"\npath = \"./x.toml\"\n",
            ),
            (
                "a malformed source path",
                "[[sources]]\nname = \"repo\"\npath = \" ./x.toml\"\n",
            ),
        ] {
            f.write_project(body);
            assert!(
                candidate(&f, body).is_err(),
                "{label}: the candidate check accepts it"
            );
            assert!(load(&f.paths()).is_err(), "{label}: the loader accepts it");
        }
    }

    // -- #739 part C: the revision a load reports and the one it expects ------

    fn revision_of(path: &Path) -> crate::config_pins::ProjectRevision {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::metadata(path).unwrap();
        let identity = crate::host_paths::FileIdentity {
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        crate::config_pins::ProjectRevision::of(identity, &std::fs::read(path).unwrap())
    }

    #[test]
    fn the_report_carries_the_revision_it_read_and_an_absent_tier_carries_none() {
        let f = SourcesFixture::new();
        let body = crate::project_config::HOME_SOURCES_SEED;
        f.write_project(body);
        let report = load(&f.paths()).unwrap();
        assert_eq!(report.revision(), Some(&revision_of(f.project_config())));

        let absent = SourcesFixture::new();
        let report = load(&absent.paths()).unwrap();
        assert!(
            report.revision().is_none(),
            "no project file means no revision, not an empty one"
        );
    }

    #[test]
    fn load_expecting_reads_the_revision_it_names_and_refuses_any_other() {
        let f = SourcesFixture::new();
        let body = crate::project_config::HOME_SOURCES_SEED;
        f.write_project(body);
        let published = revision_of(f.project_config());
        let report = load_expecting(&f.paths(), Some(&published)).expect("the live revision loads");
        assert_eq!(report.revision(), Some(&published));

        // Different bytes in the same inode: the digest half refuses.
        let rewritten = format!("{body}# peer-marker\n");
        std::fs::write(f.project_config(), &rewritten).unwrap();
        let error = load_expecting(&f.paths(), Some(&published)).unwrap_err();
        assert!(
            format!("{error:#}").contains("the config changed after it was saved"),
            "{error:#}"
        );
        assert!(
            !format!("{error:#}").contains("peer-marker"),
            "the refusal never quotes the peer's content: {error:#}"
        );

        // The same bytes in a different inode: the identity half refuses, and the
        // digest alone would have accepted this.
        let replacement = f.project_config().with_extension("replacement");
        std::fs::write(&replacement, body).unwrap();
        std::fs::rename(&replacement, f.project_config()).unwrap();
        assert_eq!(
            crate::config_pins::ContentHash::of(body.as_bytes()),
            crate::config_pins::ContentHash::of(&std::fs::read(f.project_config()).unwrap()),
            "the control: byte-for-byte identical content"
        );
        let error = load_expecting(&f.paths(), Some(&published)).unwrap_err();
        assert!(
            format!("{error:#}").contains("the config changed after it was saved"),
            "{error:#}"
        );

        // And a genuinely matching revision still loads afterwards.
        let fresh = revision_of(f.project_config());
        load_expecting(&f.paths(), Some(&fresh)).expect("the replaced revision loads");
    }

    #[test]
    fn an_absent_file_refuses_an_expectation_and_reports_absence_without_one() {
        let f = SourcesFixture::new();
        let body = crate::project_config::HOME_SOURCES_SEED;
        f.write_project(body);
        let published = revision_of(f.project_config());
        std::fs::remove_file(f.project_config()).unwrap();
        let error = load_expecting(&f.paths(), Some(&published)).unwrap_err();
        assert!(
            format!("{error:#}").contains("the config changed after it was saved"),
            "an absent file is a conflict, not a semantic failure: {error:#}"
        );
        assert!(
            load_expecting(&f.paths(), None)
                .unwrap()
                .revision()
                .is_none()
        );
    }

    #[test]
    fn a_malformed_replacement_refuses_as_a_conflict_before_the_decode() {
        let f = SourcesFixture::new();
        let body = crate::project_config::HOME_SOURCES_SEED;
        f.write_project(body);
        let published = revision_of(f.project_config());
        std::fs::write(f.project_config(), "[[sources]\nname = \"repo\"\n").unwrap();
        let error = load_expecting(&f.paths(), Some(&published)).unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("the config changed after it was saved"),
            "{text}"
        );
        assert!(
            !text.contains("invalid TOML"),
            "the peer's parse error is never this run's answer: {text}"
        );
        // The control: without an expectation the same bytes are a parse error.
        assert!(
            format!("{:#}", load(&f.paths()).unwrap_err()).contains("invalid TOML"),
            "the same bytes are a decode failure for a plain load"
        );
    }

    /// A valid TOML body of exactly `size` bytes: one comment line, so a fixture
    /// can be large without declaring anything.
    fn comment_config(size: usize) -> String {
        let mut body = String::from("#");
        body.push_str(&"x".repeat(size - 2));
        body.push('\n');
        assert_eq!(body.len(), size);
        body
    }

    /// The per-file ceiling is not a bound on the list: eight files that are each
    /// legal under `MAX_CONFIG_FILE_BYTES` cost more than the declared sources may
    /// read in total, so the load refuses instead of parsing them all. The same
    /// eight, smaller, load.
    #[test]
    fn the_declared_sources_share_one_byte_budget() {
        let f = SourcesFixture::new();
        let mut over = String::new();
        for index in 0..8 {
            let file = f.write_repo(&format!("big{index}.toml"), &comment_config(700 * 1024));
            over.push_str(&source_table(&format!("s{index}"), &file, false, false));
        }
        let error = format!("{:#}", f.with_project(&over).expect_err("over the total"));
        assert!(
            error.contains(&format!(
                "the declared sources read more than {MAX_SOURCE_BYTES_TOTAL} bytes in total"
            )),
            "the total must be named: {error}"
        );
        assert!(
            !error.contains("xxxx"),
            "the refusal names no contents: {error}"
        );

        let mut under = String::new();
        for index in 0..8 {
            let file = f.write_repo(&format!("small{index}.toml"), &comment_config(400 * 1024));
            under.push_str(&source_table(&format!("s{index}"), &file, false, false));
        }
        f.with_project(&under).expect("under the total");
    }

    /// The first launch winner. Hidden definitions are deliberately absent: a
    /// loser of a launch-name conflict stays resolvable from its own file, but it
    /// is never a verb.
    fn first_launch(report: &ConfigReport) -> &Tool {
        report
            .declarations()
            .launch_tools()
            .next()
            .expect("the catalog has a launch winner")
    }

    fn one_tool(name: &str) -> String {
        format!("[[tools]]\nname = \"{name}\"\ncommand = \"{name}\"\ncredentials = [\"openai\"]\n")
    }

    fn tool_summary(tool: &Tool) -> (String, String, usize, Vec<&'static str>, usize) {
        (
            tool.name().to_string(),
            tool.command().to_string(),
            tool.arg_count(),
            tool.credentials()
                .iter()
                .map(|provider| provider.config_name())
                .collect(),
            tool.persist_count(),
        )
    }

    // -- defaults and schema ----------------------------------------------

    /// **AC1.** With no readable declaration the catalog is the synthesized
    /// `shell` fallback and nothing else: no agent verb, no template restored
    /// behind the declaration list, and no facet of its own beyond the command it
    /// runs. The declaration prefix is pinned too — `direct_defaults().is_empty()`
    /// only looks at the root names, so an empty *prefix* is the fact that says
    /// nothing was declared.
    #[test]
    fn no_declaration_leaves_only_the_shell_fallback() {
        let fixture = Fixture::new();
        let report = fixture.load().unwrap();

        assert!(report.declares_no_tools());
        assert!(report.conflicts().is_empty());
        assert_eq!(report.user().status(), &TierStatus::Absent);
        assert!(matches!(
            report.project().status(),
            TierStatus::Found { declared_tools: 0 } | TierStatus::Absent
        ));
        assert!(
            report.declarations().launch_tools().next().is_none(),
            "no template is a definition"
        );

        let catalog = report.catalog().unwrap();
        assert_eq!(verbs_of(catalog), ["shell"]);
        assert!(
            catalog.declarations().is_empty(),
            "the fallback is a launch affordance, not a declaration"
        );
        assert!(catalog.has_shell_fallback());
        let shell = entry_of(catalog, "shell");
        assert_eq!(shell.tool().origin(), &ToolOrigin::BuiltIn);
        assert_eq!(shell.tool().command(), "bash");
        assert_eq!(
            tool_summary(shell.tool()),
            ("shell".to_owned(), "bash".to_owned(), 2, vec![], 0)
        );
        assert!(
            shell.provisioned().iter().next().is_none(),
            "provisions nothing"
        );
        assert!(
            shell.requested_names().is_empty(),
            "requests no credential name of its own"
        );
        assert!(shell.persist().is_empty(), "persists nothing");
        assert!(shell.mounts().is_empty(), "mounts nothing");
        assert!(shell.guest_env().is_empty(), "declares no env");
        assert!(
            shell.network_requests().is_empty(),
            "declares no destination"
        );
        assert!(
            !shell.is_authorized_egress(),
            "a synthesized fallback is not a declaration"
        );
        assert!(
            catalog.direct_defaults().is_empty(),
            "no file wrote `default_tools`, so a direct command gets nothing"
        );

        // A `default_tools` entry can only name a declaration. Naming a template
        // without one is refused, and the refusal names the spelling the user
        // wrote — the diagnostic that points at `agent-vm tools print`.
        let fixture = Fixture::new();
        fixture.project("default_tools = [\"codex\"]\n");
        let error = format!("{:#}", fixture.load().unwrap_err());
        assert!(error.contains("\"codex\""), "{error}");
        assert!(
            error.contains("names no tool any readable config declares"),
            "{error}"
        );
    }

    /// **#750 Finding 1.** The runtime takes a shell-only input: the `shell` block
    /// is isolated from `default-tools.toml` as text and decoded on its own, so a
    /// semantic error in a print-only agent template — a value the printer must
    /// refuse — cannot break the fallback, `--help` or `doctor`. The control is
    /// the printer, which reads the same file and must refuse it.
    #[test]
    fn an_invalid_agent_template_cannot_break_the_shell_fallback() {
        const BROKEN: &str = "\
[[tools]]
name = \"shell\"
command = \"bash\"
args = [\"-O\", \"histappend\"]

[[tools]]
name = \"codex\"
command = \"codex\"
args = 7
";
        // The printer decodes every block, so it refuses the document.
        let error = crate::config::builtin_print::printed_from(BROKEN, &[])
            .expect_err("the printer must refuse a declaration it cannot validate");
        assert!(error.to_string().contains("invalid TOML"), "{error}");

        // The runtime's input is the shell block alone, and it still decodes.
        let block = shell_block(BROKEN).expect("the shell block is isolated before decoding");
        let tools = tools_from_builtin_text(block).expect("the isolated shell block validates");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name(), SHELL_TOOL_NAME);
        assert_eq!(tools[0].command(), "bash");

        // The same isolation over the real constant: one block, one definition,
        // and the fallback is exactly that definition.
        let text = builtin_shell_text().expect("the constant carries one shell block");
        assert!(
            DEFAULT_TOOLS_TOML.contains(text),
            "the block is the file's own"
        );
        assert_eq!(
            tools_from_builtin_text(text).unwrap(),
            vec![builtin_shell().unwrap()]
        );
        // A file whose shell block is missing or duplicated is a bug, not a skip.
        assert!(shell_block("[[tools]]\nname = \"codex\"\ncommand = \"codex\"\n").is_err());
        assert!(
            shell_block(&format!("{text}\n{text}")).is_err(),
            "two `shell` blocks must be refused, not silently narrowed"
        );
    }

    #[test]
    fn shell_argv_keeps_two_elements_and_agents_carry_no_invented_flag() {
        // The templates themselves: no config declares an agent since #750, so
        // the argv facts are read where they live.
        let shipped = default_tools().unwrap();
        let tools: Vec<&Tool> = shipped.iter().collect();

        let shell = tools.iter().find(|tool| tool.name() == "shell").unwrap();
        assert_eq!(shell.argv, ["-O", "histappend"]);
        // codex/opencode configure bypass via provider-written files, not argv.
        for agent in ["codex", "opencode"] {
            let tool = tools.iter().find(|tool| tool.name() == agent).unwrap();
            assert!(tool.argv.is_empty(), "{agent} must have empty argv");
        }
        let claude = tools.iter().find(|tool| tool.name() == "claude").unwrap();
        assert_eq!(claude.argv, ["--dangerously-skip-permissions"]);
        let agy = tools.iter().find(|tool| tool.name() == "agy").unwrap();
        assert_eq!(
            agy.argv,
            [
                "--dangerously-skip-permissions",
                "--gemini_dir=/agent-vm-state/home/.gemini"
            ]
        );
    }

    #[test]
    fn empty_comment_only_and_tools_empty_tiers_all_leave_the_fallback() {
        for (user, project) in [("", "# just a comment\n"), ("tools = []\n", ""), ("", "")] {
            let fixture = Fixture::new();
            fixture.user(user).project(project);
            let report = fixture.load().unwrap();
            assert!(
                report.declares_no_tools(),
                "user={user:?} project={project:?}"
            );
            assert_eq!(
                report.user().status(),
                &TierStatus::Found { declared_tools: 0 }
            );
            assert!(report.declarations().launch_tools().next().is_none());
            let catalog = report.catalog().unwrap();
            assert_eq!(verbs_of(catalog), ["shell"], "user={user:?}");
        }
    }

    #[test]
    fn a_found_empty_tier_is_found_not_absent() {
        let fixture = Fixture::new();
        fixture.user("");
        let report = fixture.load().unwrap();
        assert_eq!(
            report.user().status(),
            &TierStatus::Found { declared_tools: 0 }
        );
        assert_eq!(report.user().path(), Some(fixture.user.as_path()));
    }

    #[test]
    fn one_tool_catalog_does_not_add_defaults_or_shell() {
        let fixture = Fixture::new();
        fixture.user(&one_tool("solo"));
        let report = fixture.load().unwrap();
        assert!(!report.declares_no_tools());
        let tools: Vec<&Tool> = report.declarations().launch_tools().collect();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name(), "solo");
    }

    // -- the legacy `run::Agent` characterization table -------------------

    #[test]
    fn shipped_default_network_requests_match_documented_baselines() {
        // Independent transcription of the reviewed endpoint evidence, not proxy hosts.
        let expected: [(&str, &[&str]); 8] = [
            ("dsh", &[]),
            (
                "pi",
                &[
                    "cloudcode-pa.googleapis.com",
                    "daily-cloudcode-pa.googleapis.com",
                    "daily-cloudcode-pa.sandbox.googleapis.com",
                    "oauth2.googleapis.com",
                    "pi.dev",
                ],
            ),
            (
                "codex",
                &["api.openai.com", "auth.openai.com", "chatgpt.com"],
            ),
            (
                "opencode",
                &[
                    "api.openai.com",
                    "auth.openai.com",
                    "chatgpt.com",
                    "models.opencode.ai",
                ],
            ),
            (
                "claude",
                &[
                    "api.anthropic.com",
                    "mcp-proxy.anthropic.com",
                    "platform.claude.com",
                ],
            ),
            // Copilot is a pending inventory (#340), not an offline tool.
            ("copilot", &[]),
            (
                "agy",
                &[
                    "cloudcode-pa.googleapis.com",
                    "daily-cloudcode-pa.googleapis.com",
                    "oauth2.googleapis.com",
                    "www.googleapis.com",
                ],
            ),
            ("shell", &[]),
        ];
        let tools = default_tools().unwrap();
        assert_eq!(tools.len(), 8);
        for (tool, (name, names)) in tools.iter().zip(expected) {
            assert_eq!(tool.name(), name);
            assert_eq!(tool.origin(), &ToolOrigin::BuiltIn);
            assert_eq!(
                tool.network_requests()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
                names,
                "{name}"
            );
            assert!(
                tool.network_requests()
                    .iter()
                    .all(|request| request.port().get() == 443)
            );
        }
    }

    /// **T1.** The compiled-in defaults, transcribed *verbatim* from
    /// `run::Agent`'s `command()`/`default_args()`/`credential_providers()` and
    /// `matches!(agent, Agent::Shell)` as of `bb299d1` (the pre-#82 `main`).
    /// This is the only thing between a typo in `default-tools.toml` and a
    /// silently wrong default launch. The provider column is the **requirement**
    /// set (`credentials`), not the provisioning set: `shell` declares none, so
    /// it rows as `&[]` (see
    /// `default_catalog_provisioning_sets_are_exactly_the_spec_table` for the
    /// provisioning side).
    #[test]
    fn default_tools_match_the_legacy_agent_table() {
        use CredentialProvider::*;
        type Case<'a> = (
            &'a str,
            &'a str,
            &'a [&'a str],
            &'a [CredentialProvider],
            bool,
        );
        let tools = default_tools().unwrap();
        let cases: [Case; 8] = [
            ("dsh", "dsh", &["web"], &[], false),
            ("pi", "pi", &[], &[Antigravity], false),
            ("codex", "codex", &[], &[OpenAi], false),
            (
                "opencode",
                "opencode",
                &[],
                &[OpenAi, OpencodeStatic],
                false,
            ),
            (
                "claude",
                "claude",
                &["--dangerously-skip-permissions"],
                &[Anthropic],
                false,
            ),
            (
                "copilot",
                "copilot",
                &["--allow-all-tools"],
                &[Copilot],
                false,
            ),
            // agy (#474) postdates the `bb299d1` legacy table; since #852 it shares
            // Pi's optional Antigravity login and carries claude's flag for the
            // same reason.
            (
                "agy",
                "agy",
                &[
                    "--dangerously-skip-permissions",
                    "--gemini_dir=/agent-vm-state/home/.gemini",
                ],
                &[Antigravity],
                false,
            ),
            ("shell", "bash", &["-O", "histappend"], &[], true),
        ];
        assert_eq!(tools.len(), cases.len());
        for (tool, (name, command, argv, providers, interactive_shell)) in tools.iter().zip(cases) {
            assert_eq!(tool.name(), name);
            assert_eq!(tool.command(), command, "{name}");
            let expected_argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
            assert_eq!(tool.argv(), expected_argv.as_slice(), "{name}");
            let expected: Vec<CredentialProvider> = providers.to_vec();
            let actual: Vec<CredentialProvider> = tool.credential_providers().iter().collect();
            // `iter()` yields in `CredentialProvider::ALL` order, so compare
            // as a set to keep the table's per-tool intent, not its spelling.
            for provider in expected {
                assert!(
                    tool.credential_providers().contains(provider),
                    "{name} must select {provider:?}"
                );
            }
            assert_eq!(actual.len(), providers.len(), "{name}");
            assert_eq!(tool.is_interactive_shell(), interactive_shell, "{name}");
        }
    }

    /// **T1.** The provisioning set of each starter template, transcribed from
    /// ADR-0017's per-verb table. The acceptance criterion written as an
    /// assertion; fails on *any* closure or grant bug. `credentials` is the
    /// *requirement* set and is asserted separately, so an implementation that
    /// conflates the two fails here. `pi` is the one shipped verb whose two
    /// sets differ: it declares `tools = ["claude", "codex"]`, so the
    /// `pi -> claude` and `pi -> codex` edges provision Anthropic and OpenAI
    /// without requiring either.
    ///
    /// The declared set is read from the printed starter (#750): since the
    /// compiled-in catalog is gone, that paste is the one way the shipped
    /// templates reach a launch. The shell row is the declared `home:shell`,
    /// which owns no facets; the fallback that folds the starter's
    /// `default_tools` grant is asserted beside it.
    #[test]
    fn default_catalog_provisioning_sets_are_exactly_the_spec_table() {
        use CredentialProvider::*;
        let loaded_report = starter_report().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        let expected: [(&str, &[CredentialProvider], &[CredentialProvider]); 7] = [
            //  verb        credentials (required)     provisioned
            ("dsh", &[], &[]),
            ("pi", &[Antigravity], &[Anthropic, OpenAi, Antigravity]),
            ("codex", &[OpenAi], &[OpenAi]),
            (
                "opencode",
                &[OpenAi, OpencodeStatic],
                &[OpenAi, OpencodeStatic],
            ),
            ("claude", &[Anthropic], &[Anthropic]),
            ("copilot", &[Copilot], &[Copilot]),
            ("home:shell", &[], &[]),
        ];
        assert_eq!(catalog.declarations().len(), expected.len());
        for (verb, credentials, provisioned) in expected {
            let entry = catalog
                .declarations()
                .iter()
                .find(|entry| entry.label() == verb)
                .unwrap_or_else(|| panic!("{verb} missing from the starter"));
            assert_eq!(
                entry.tool().credentials(),
                credentials,
                "requirement set for {verb}"
            );
            let actual: Vec<CredentialProvider> = entry.provisioned().iter().collect();
            assert_eq!(actual, provisioned, "provisioning set for {verb}");
        }
        // The affordance folds the starter's `default_tools` list: six names,
        // five providers, provisioned and not required.
        assert_eq!(
            provisioned_of(catalog, "shell"),
            [Anthropic, OpenAi, OpencodeStatic, Copilot, Antigravity]
        );
    }

    /// **T3.** `help` is reserved: clap synthesizes it unconditionally, so a
    /// tool of that name would panic in debug and shadow clap's in release.
    #[test]
    fn the_name_help_is_rejected_as_reserved() {
        let fixture = Fixture::new();
        fixture.user(&one_tool("help"));
        let error = fixture.load().unwrap_err();
        let rendered = format!("{error:#}");
        assert!(rendered.contains("reserved"), "{rendered}");
    }

    // -- LaunchCatalog (the shell fallback) -------------------------------

    /// **T4a.** A config declaring one non-shell tool gets the built-in
    /// `shell` appended, with built-in provenance, and the flag set.
    #[test]
    fn a_one_tool_catalog_gains_the_builtin_shell_fallback() {
        let fixture = Fixture::new();
        fixture.user(&one_tool("solo"));
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        let names: Vec<&str> = catalog
            .as_slice()
            .iter()
            .map(|entry| entry.tool().name())
            .collect();
        assert_eq!(names, ["solo", "shell"]);
        assert!(catalog.has_shell_fallback());
        let shell = catalog
            .as_slice()
            .iter()
            .find(|entry| entry.tool().name() == "shell")
            .unwrap()
            .tool();
        assert_eq!(shell.origin(), &ToolOrigin::BuiltIn);
        assert_eq!(shell.command(), "bash");
        assert!(shell.is_interactive_shell());
    }

    /// **T4b.** A config that *declares* `shell` (here as `zsh`) keeps its
    /// own definition and suppresses the fallback.
    #[test]
    fn a_project_declared_shell_suppresses_the_fallback() {
        // E3: the bare route belongs to a project entry or the fallback, so a
        // project declaration is the one declaration that takes it over.
        let fixture = Fixture::new();
        fixture.project("[[tools]]\nname = \"shell\"\ncommand = \"zsh\"\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(!catalog.has_shell_fallback());
        assert_eq!(catalog.as_slice().len(), 1);
        assert_eq!(catalog.as_slice()[0].tool().name(), "shell");
        assert_eq!(catalog.as_slice()[0].tool().command(), "zsh");

        // A user declaration keeps its qualified spelling and the fallback stays.
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"shell\"\ncommand = \"zsh\"\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(catalog.has_shell_fallback());
        assert_eq!(entry_of(catalog, "home:shell").tool().command(), "zsh");
        assert_eq!(entry_of(catalog, "shell").tool().command(), "bash");
    }

    /// **T4c/T4d.** The no-declaration path (both tiers empty, or `tools = []`)
    /// offers exactly one entry: the `shell` fallback. It is a launch
    /// affordance, not a declaration, and no template is restored beside it
    /// (#750).
    #[test]
    fn the_no_config_path_appends_exactly_one_fallback() {
        for (user, project) in [("", ""), ("tools = []\n", "")] {
            let fixture = Fixture::new();
            fixture.user(user).project(project);
            let loaded_report = fixture.load().unwrap();
            let catalog = loaded_report.catalog().unwrap();
            assert!(catalog.has_shell_fallback());
            assert!(catalog.declarations().is_empty());
            assert_eq!(verbs_of(catalog), ["shell"]);
            let names: Vec<&str> = catalog
                .as_slice()
                .iter()
                .map(|entry| entry.tool().name())
                .collect();
            assert_eq!(names, ["shell"]);
        }
    }

    /// **T4e.** The declaration prefix excludes the fallback: one declared tool,
    /// even after a catalog is built.
    #[test]
    fn the_fallback_never_leaks_into_the_declarations_prefix() {
        let fixture = Fixture::new();
        fixture.user(&one_tool("solo"));
        let report = fixture.load().unwrap();
        assert_eq!(report.declarations().launch_tools().len(), 1);
        let catalog = report.catalog().unwrap();
        assert_eq!(catalog.as_slice().len(), 2);
    }

    /// A catalog fold error stays inside the report: the load is `Ok`, and the
    /// image tiers, tier statuses and accessors remain readable (ADR-0015).
    #[test]
    fn a_catalog_failure_keeps_the_rest_of_the_report_readable() {
        let fixture = Fixture::new();
        fixture.project(
            "image = \"localhost:1/team:latest\"\n\
             [[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"missing\"]\n",
        );
        let mut report = fixture.load().expect("a fold error is not a load error");
        let error = catalog_error_chain(&report);
        assert!(
            error.contains("names no tool in this configuration file"),
            "{error}"
        );
        assert_eq!(catalog_error_chain(&report), error);
        assert_eq!(
            report.images().project().unwrap().reference().as_str(),
            "localhost:1/team:latest"
        );
        assert_eq!(report.user().status(), &TierStatus::Absent);
        assert_eq!(
            report.project().status(),
            &TierStatus::Found { declared_tools: 1 }
        );
        assert!(report.take_entry("t").is_none());
    }

    /// Repeated catalog reads borrow one build: pointer identity plus the
    /// unchanged final leaf-visit total catch a lazy rebuild or fresh counter.
    #[test]
    fn catalog_accessors_do_not_rebuild_or_spend_the_budget() {
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"solo\"\ncommand = \"solo\"\ntools = []\n\
             mounts = [\"/s:/g:ro\"]\n",
        );
        let report = fixture.load().unwrap();
        let used = report.mount_work_used();
        let first = report.catalog().expect("the fixture catalog builds");
        let second = report.catalog().expect("the fixture catalog builds");
        assert!(std::ptr::eq(first, second));
        assert_eq!(first.as_slice().len(), 2);
        assert_eq!(
            first
                .as_slice()
                .iter()
                .map(|entry| entry.label())
                .collect::<Vec<_>>(),
            ["solo", "shell"]
        );
        assert_eq!(report.mount_work_used(), used);
    }

    /// The pure merge result (`catalog_names`) has no fallback entry; the
    /// fallback is only appended by `catalog_from_tools`.
    #[test]
    fn the_merge_result_excludes_the_fallback_before_the_fold() {
        let (resolved, conflicts) = catalog_names(CatalogInputs {
            user: tools_from_builtin_text(&one_tool("solo")).unwrap(),
            user_alias: crate::config_sources::SourceAlias::home(),
            project: Vec::new(),
            sources: Vec::new(),
            project_file: None,
            user_trust: None,
            grants: DefaultContributions::default(),
        })
        .unwrap();
        assert!(conflicts.is_empty());
        assert_eq!(resolved.launch_tools().len(), 1);
        assert_eq!(resolved.labels().collect::<Vec<_>>(), ["solo"]);
    }

    /// `take_entry` moves exactly the named entry out, leaving the catalog
    /// usable — the property `cli::parse_from` needs to hand the catalog on to
    /// a built-in verb (`setup` reads it).
    #[test]
    fn launch_catalog_take_entry_returns_the_named_entry() {
        let fixture = Fixture::new();
        fixture.user(&one_tool("solo"));
        let mut report = fixture.load().unwrap();
        let solo = report.take_entry("solo").expect("solo is in the catalog");
        assert_eq!(solo.tool().name(), "solo");
        let catalog = report.catalog().unwrap();
        // The rest of the catalog survives, including the `shell` fallback.
        assert!(
            catalog
                .as_slice()
                .iter()
                .any(|entry| entry.tool().name() == "shell")
        );
        assert!(report.take_entry("solo").is_none(), "removed once");
        assert!(report.take_entry("absent").is_none());
    }

    /// Removing a declaration while the built-in `shell` fallback is present:
    /// the prefix shrinks, so `shell` stays the fallback rather than being
    /// promoted to a declaration.
    #[test]
    fn take_entry_decrements_the_prefix_for_a_declaration_with_a_fallback() {
        let fixture = Fixture::new();
        fixture.user(&one_tool("solo"));
        let mut report = fixture.load().unwrap();
        assert!(report.catalog().unwrap().has_shell_fallback());

        let solo = report.take_entry("solo").expect("solo is in the catalog");
        assert_eq!(solo.tool().name(), "solo");
        let catalog = report.catalog().unwrap();
        assert!(
            catalog.declarations().is_empty(),
            "solo is no longer declared"
        );
        assert!(catalog.has_shell_fallback(), "shell stays the fallback");
        assert_eq!(catalog.as_slice().len(), 1);
    }

    /// Removing a declaration from the printed starter (where `home:shell` is a
    /// declaration beside the bare `shell` fallback) must keep the prefix within
    /// `entries` — the arithmetic bug that made `declarations()` panic here — and
    /// leave both `shell` spellings alone.
    #[test]
    fn take_entry_decrements_the_prefix_for_a_starter_declaration() {
        let mut report = starter_report().unwrap();
        assert!(report.catalog().unwrap().has_shell_fallback());
        let declared_before = report.catalog().unwrap().declarations().len();

        let dsh = report.take_entry("dsh").expect("dsh is a starter tool");
        assert_eq!(dsh.tool().name(), "dsh");
        let catalog = report.catalog().unwrap();
        assert_eq!(catalog.declarations().len(), declared_before - 1);
        assert!(
            !catalog
                .declarations()
                .iter()
                .any(|entry| entry.tool().name() == "dsh"),
            "the removed declaration is gone from the prefix"
        );
        assert!(
            catalog
                .declarations()
                .iter()
                .any(|entry| entry.tool().name() == "shell"),
            "`home:shell` is still declared"
        );
        assert!(
            catalog.has_shell_fallback(),
            "the bare `shell` fallback was never the declaration removed"
        );
    }

    /// Removing the `shell` fallback itself leaves the declaration prefix
    /// untouched, and the flag clears because nothing sits after the prefix.
    #[test]
    fn take_entry_of_the_fallback_leaves_the_prefix_untouched() {
        let fixture = Fixture::new();
        fixture.user(&one_tool("solo"));
        let mut report = fixture.load().unwrap();
        let declared_before = report.catalog().unwrap().declarations().len();
        assert!(report.catalog().unwrap().has_shell_fallback());

        let shell = report.take_entry("shell").expect("shell is in the catalog");
        assert_eq!(shell.tool().name(), "shell");
        let catalog = report.catalog().unwrap();
        assert_eq!(catalog.declarations().len(), declared_before);
        assert_eq!(catalog.as_slice().len(), declared_before);
        assert!(!catalog.has_shell_fallback());
    }

    /// The provisioning set of `name` in `catalog`, in `CredentialProvider::ALL`
    /// order.
    fn provisioned_of(catalog: &LaunchCatalog, name: &str) -> Vec<CredentialProvider> {
        entry_of(catalog, name).provisioned().iter().collect()
    }

    /// The catalog entry named `name` — a launch verb or the appended fallback.
    fn entry_of<'a>(catalog: &'a LaunchCatalog, name: &str) -> &'a CatalogEntry {
        catalog
            .as_slice()
            .iter()
            .find(|entry| entry.label() == name || entry.qualified_label() == Some(name))
            .unwrap_or_else(|| panic!("{name} missing from the catalog"))
    }

    /// The entry's provisioned paths, in fold order, rendered guest-relative.
    fn persist_of(catalog: &LaunchCatalog, name: &str) -> Vec<String> {
        entry_of(catalog, name)
            .persist()
            .iter()
            .map(|path| path.as_path().to_string_lossy().into_owned())
            .collect()
    }

    /// The entry's requested credential names, in declaration order.
    fn names_of(catalog: &LaunchCatalog, name: &str) -> Vec<String> {
        entry_of(catalog, name)
            .requested_names()
            .iter()
            .map(|service| service.as_str().to_string())
            .collect()
    }

    /// The catalog's verb names, in launch order.
    /// Every launch label, in catalog order (#749): the bare name or the
    /// qualified `<alias>:<name>` of a shadowed definition.
    fn verbs_of(catalog: &LaunchCatalog) -> Vec<String> {
        catalog
            .as_slice()
            .iter()
            .map(|entry| entry.label().to_string())
            .collect()
    }

    /// [`provisioned_of`] as an order-independent set, for the proptests.
    fn provisioned_set(catalog: &LaunchCatalog, name: &str) -> BTreeSet<CredentialProvider> {
        provisioned_of(catalog, name).into_iter().collect()
    }

    fn provider_from_u8(value: u8) -> CredentialProvider {
        CredentialProvider::ALL[(value as usize) % CredentialProvider::ALL.len()]
    }

    /// Build a one-file catalog from `(credentials, tool-edges)` specs, named
    /// `t0..t{n-1}`. Edges are reduced modulo the tool count so references are
    /// never dangling (T7's generators produce indices).
    fn single_file_report(specs: &[(Vec<u8>, Vec<usize>)]) -> ConfigReport {
        let n = specs.len();
        let mut body = String::new();
        for (index, (credentials, edges)) in specs.iter().enumerate() {
            body.push_str("[[tools]]\n");
            body.push_str(&format!("name = \"t{index}\"\ncommand = \"t{index}\"\n"));
            if !credentials.is_empty() {
                let names: Vec<String> = credentials
                    .iter()
                    .map(|c| format!("\"{}\"", provider_from_u8(*c).config_name()))
                    .collect();
                body.push_str(&format!("credentials = [{}]\n", names.join(", ")));
            }
            if !edges.is_empty() {
                let names: Vec<String> = edges
                    .iter()
                    .map(|edge| format!("\"t{}\"", edge % n))
                    .collect();
                body.push_str(&format!("tools = [{}]\n", names.join(", ")));
            }
        }
        let fixture = Fixture::new();
        fixture.user(&body);
        let report = fixture.load().unwrap();
        assert!(report.catalog().is_ok(), "the generated catalog resolves");
        report
    }

    /// **T2, #749.** An omitted `tools` names nothing for **any** tool: the
    /// shell's implicit wildcard is retired, and Row 3 pins that the declared
    /// shell and the explicit `tools = []` now agree. The shipped list reaches a
    /// shell launch through `default_tools` instead.
    #[test]
    fn an_omitted_tools_list_names_nothing_for_any_tool() {
        use CredentialProvider::*;

        // Row 1: a user config declaring one non-shell tool. The appended
        // fallback `shell` is BuiltIn and closes over its own file only.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            Vec::<CredentialProvider>::new()
        );
        assert_eq!(provisioned_of(catalog, "claude"), vec![Anthropic]);

        // Row 3 (#749): a declared `shell` with an omitted `tools` list is the
        // same as `tools = []` — the implicit wildcard is retired — so it
        // provisions nothing by itself. `default_tools` is what grants now.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"shell\"\ncommand = \"zsh\"\n[[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            Vec::<CredentialProvider>::new()
        );

        // Row 4: `tools = []` on a declared `shell` is the same empty list.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"shell\"\ncommand = \"zsh\"\ntools = []\n[[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            Vec::<CredentialProvider>::new()
        );

        // Row 5: a non-shell name defaults to none, over the appended fallback.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"notshell\"\ncommand = \"notshell\"\ncredentials = [\"copilot\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(provisioned_of(catalog, "notshell"), vec![Copilot]);
        let notshell = catalog
            .as_slice()
            .iter()
            .find(|entry| entry.tool().name() == "notshell")
            .unwrap()
            .tool();
        assert_eq!(notshell.declared_tools(), []);
    }

    /// **T3.** A tool that declares another tool is *provisioned* with that
    /// tool's credentials (transitively) but not *required* to have them.
    #[test]
    fn a_declared_tool_contributes_its_credentials_transitively() {
        use CredentialProvider::*;
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"pi\"\ncommand = \"pi\"\ncredentials = [\"openai\"]\ntools = [\"bridge\"]\n\
             [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\ntools = [\"claude\"]\n\
             [[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(provisioned_of(catalog, "pi"), vec![Anthropic, OpenAi]);
        let pi = catalog
            .as_slice()
            .iter()
            .find(|entry| entry.tool().name() == "pi")
            .unwrap()
            .tool();
        let requirement: Vec<CredentialProvider> = pi.credential_providers().iter().collect();
        assert_eq!(requirement, vec![OpenAi], "pi only *requires* openai");
    }

    /// **T3.** A cycle is a fixed point, not an error; a self-reference is
    /// legal. A naive recursion without a visited set *hangs* here.
    #[test]
    fn a_tools_cycle_resolves_instead_of_hanging_or_erroring() {
        use CredentialProvider::*;
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"a\"\ncommand = \"a\"\ncredentials = [\"anthropic\"]\ntools = [\"b\"]\npersist = [\".a\"]\n\
             [[tools]]\nname = \"b\"\ncommand = \"b\"\ncredentials = [\"openai\"]\ntools = [\"a\", \"a\"]\npersist = [\".b\"]\n\
             [[tools]]\nname = \"c\"\ncommand = \"c\"\ncredentials = [\"copilot\"]\ntools = [\"c\"]\npersist = [\".c\"]\n\
             [[tools]]\nname = \"all\"\ncommand = \"all\"\ntools = [\"a\", \"b\", \"c\", \"all\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(provisioned_of(catalog, "a"), vec![Anthropic, OpenAi]);
        assert_eq!(provisioned_of(catalog, "b"), vec![Anthropic, OpenAi]);
        assert_eq!(provisioned_of(catalog, "c"), vec![Copilot]);
        // A cycle, a repeated edge and a list that names itself each add one
        // contribution per definition, and the paths fold in arena order.
        assert_eq!(persist_of(catalog, "a"), [".a", ".b"]);
        assert_eq!(
            persist_of(catalog, "b"),
            [".a", ".b"],
            "a repeated edge is not a repeated claim"
        );
        assert_eq!(persist_of(catalog, "c"), [".c"]);
        assert_eq!(persist_of(catalog, "all"), [".a", ".b", ".c"]);
        assert_eq!(names_of(catalog, "all"), ["anthropic", "copilot", "openai"]);

        // The same shape across tiers: the project `a` closes a cycle with the
        // project `b` it names, never with the user's own `a`.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"a\"\ncommand = \"user-a\"\ncredentials = [\"anthropic\"]\n")
            .project(
                "[[tools]]\nname = \"a\"\ncommand = \"project-a\"\ncredentials = [\"openai\"]\ntools = [\"b\"]\n\
                 [[tools]]\nname = \"b\"\ncommand = \"b\"\ncredentials = [\"copilot\"]\ntools = [\"a\"]\n",
            );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "home:a"),
            vec![Anthropic],
            "the user definition is its own closure"
        );
        assert_eq!(
            provisioned_of(catalog, "a"),
            vec![OpenAi, Copilot],
            "the project's `a` closes over the project `b`, never the user's"
        );
        assert_eq!(
            provisioned_of(catalog, "b"),
            vec![OpenAi, Copilot],
            "the project's `b` closes over the project `a`"
        );
        assert_eq!(names_of(catalog, "b"), ["copilot", "openai"]);
    }

    /// **T3 / §A1.** A `tools` list names definitions in the declaring tool's
    /// **own configuration file**, never the merged catalog: the retired `*`
    /// meant exactly that file, and #749 spells the names out. Two same-file
    /// tools group; a tool in the other tier does not, and naming it is refused.
    #[test]
    fn a_tools_list_closes_over_its_own_file_only() {
        use CredentialProvider::*;
        let fixture = Fixture::new();
        fixture
            .user(
                "[[tools]]\nname = \"w\"\ncommand = \"w\"\ncredentials = [\"copilot\"]\ntools = [\"u\"]\n\
                 [[tools]]\nname = \"u\"\ncommand = \"u\"\ncredentials = [\"openai\"]\n",
            )
            .project(
                "[[tools]]\nname = \"p\"\ncommand = \"p\"\ncredentials = [\"anthropic\"]\n",
            );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(provisioned_of(catalog, "w"), vec![OpenAi, Copilot]);
        assert!(
            !provisioned_of(catalog, "w").contains(&Anthropic),
            "the project tier is a different file"
        );
        // Naming the other file's tool is the refusal, not a silent skip.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"p\"]\n")
            .project("[[tools]]\nname = \"p\"\ncommand = \"p\"\n");
        let error = catalog_error_chain(&fixture.load().unwrap());
        assert!(
            error.contains("names no tool in this configuration file"),
            "{error}"
        );
    }

    // -- #395: tier-local tool references ----------------------------------

    /// **U4 / §A1.** A name the other tier declares is a config error, not a
    /// cross-file opt-in — in both directions, for a name only the shipped
    /// catalog declares, and for the synthesized fallback. The positive control
    /// redeclares the target in the referencing file, which is the documented
    /// migration.
    #[test]
    fn explicit_cross_tier_references_are_rejected_in_both_directions() {
        use CredentialProvider::*;

        // (a) the user tier naming a project-only tool.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"p\"]\n")
            .project("[[tools]]\nname = \"p\"\ncommand = \"p\"\ncredentials = [\"anthropic\"]\n");
        let report = fixture
            .load()
            .expect("a cross-tier reference is valid schema");
        assert_eq!(
            format!("{:#}", report.catalog().unwrap_err()),
            format!(
                "config: user config {} declaration [0] tool \"w\": tools[0]: \"p\" names no tool in this configuration file; it is declared in project config {}; cross-tier tool references are not allowed; copy or redeclare the tool in this file, or remove the entry",
                crate::one_line::quoted_path(&fixture.user),
                crate::one_line::quoted_path(&fixture.project)
            )
        );

        // (b) the project tier naming a user-only tool, naming the project file.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"p\"\ncommand = \"p\"\ncredentials = [\"anthropic\"]\n")
            .project("[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"p\"]\n");
        let error = catalog_error_chain(&fixture.load().unwrap());
        assert!(
            error.contains(&format!(
                "project config {} declaration [0] tool \"w\"",
                crate::one_line::quoted_path(&fixture.project)
            )),
            "{error}"
        );

        // (c) a custom catalog replaces the shipped one, so its names are gone:
        // the name is declared nowhere retained, so nothing is cross-tier and the
        // message must not say otherwise.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"u\"\ncommand = \"u\"\n")
            .project("[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"claude\"]\n");
        assert_eq!(
            catalog_error_chain(&fixture.load().unwrap()),
            format!(
                "config: project config {} declaration [0] tool \"w\": tools[0]: \"claude\" names no tool in this configuration file; declare it in this file or remove the entry",
                crate::one_line::quoted_path(&fixture.project)
            )
        );

        // (d) the synthesized fallback `shell` is a launch affordance, not a
        // declaration in the referencing file, and it is declared nowhere
        // retained either.
        let fixture = Fixture::new();
        fixture.project("[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"shell\"]\n");
        assert_eq!(
            catalog_error_chain(&fixture.load().unwrap()),
            format!(
                "config: project config {} declaration [0] tool \"w\": tools[0]: \"shell\" names no tool in this configuration file; declare it in this file or remove the entry",
                crate::one_line::quoted_path(&fixture.project)
            )
        );

        // Positive control: the target redeclared in the referencing file.
        let fixture = Fixture::new();
        fixture
            .user(
                "[[tools]]\nname = \"w\"\ncommand = \"w\"\ntools = [\"p\"]\n\
                   [[tools]]\nname = \"p\"\ncommand = \"p\"\ncredentials = [\"anthropic\"]\n",
            )
            .project("[[tools]]\nname = \"p\"\ncommand = \"p\"\ncredentials = [\"copilot\"]\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(provisioned_of(catalog, "w"), vec![Anthropic]);
        assert_eq!(
            provisioned_of(catalog, "home:p"),
            vec![Anthropic],
            "the user's `p` is the referenced definition"
        );
        assert_eq!(
            provisioned_of(catalog, "p"),
            vec![Copilot],
            "the project's own `p` owns the bare spelling"
        );
    }

    /// The body shared by U2's rows: a hidden project `pi`, a `bridge` that closes
    /// a cycle with it, a `helper` two edges away and a project wildcard.
    const PROJECT_CYCLE_BODY: &str = "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\n\
         credentials = [\"anthropic\", \"project-service\"]\npersist = [\".project-pi\"]\ntools = [\"bridge\"]\n\
         [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\ncredentials = [\"bridge-service\"]\n\
         persist = [\".bridge\"]\ntools = [\"pi\"]\n\
         [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"bridge\"]\npersist = [\".helper\"]\n\
         [[tools]]\nname = \"wide\"\ncommand = \"wide\"\n\
         tools = [\"pi\", \"bridge\", \"helper\", \"wide\"]\npersist = [\".wide\"]\n";

    /// **U2 / §A3.** The rule holds transitively and through a full list, and all
    /// three facets fold over the *same* visited mask. Different service names and
    /// disjoint paths per definition make a shallow-only walk fail; the hidden
    /// cycle makes a wrong visited mask show up as a duplicated path.
    #[test]
    fn hidden_transitive_and_wildcard_closures_share_all_facets() {
        use CredentialProvider::*;
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\ncredentials = [\"openai\"]\npersist = [\".user-pi\"]\n")
            .project(PROJECT_CYCLE_BODY);
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();

        // `helper -> bridge -> pi -> bridge`: the cycle terminates and every
        // definition contributes exactly once, in arena order.
        assert_eq!(provisioned_of(catalog, "helper"), vec![Anthropic]);
        assert_eq!(
            names_of(catalog, "helper"),
            ["anthropic", "bridge-service", "project-service"]
        );
        assert_eq!(
            persist_of(catalog, "helper"),
            [".project-pi", ".bridge", ".helper"]
        );

        // `wide`'s list names every project definition, hidden `pi` included, and
        // reaches neither the user tier nor the shipped agents.
        assert_eq!(provisioned_of(catalog, "wide"), vec![Anthropic]);
        assert_eq!(
            names_of(catalog, "wide"),
            ["anthropic", "bridge-service", "project-service"]
        );
        assert_eq!(
            persist_of(catalog, "wide"),
            [".project-pi", ".bridge", ".helper", ".wide"],
            "a list that includes itself still contributes each definition once"
        );

        // Edge order and duplicate edges cannot change the folded facets.
        let reordered = PROJECT_CYCLE_BODY.replace(
            "name = \"helper\"\ncommand = \"helper\"\ntools = [\"bridge\"]",
            "name = \"helper\"\ncommand = \"helper\"\ntools = [\"bridge\", \"bridge\", \"wide\"]",
        );
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\ncredentials = [\"openai\"]\npersist = [\".user-pi\"]\n")
            .project(&reordered);
        let loaded_report = fixture.load().unwrap();
        let reordered_catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            persist_of(reordered_catalog, "helper"),
            [".project-pi", ".bridge", ".helper", ".wide"],
            "a repeated edge and a second path to `wide` add one contribution each"
        );
        assert_eq!(provisioned_of(reordered_catalog, "helper"), vec![Anthropic]);
    }

    /// **U3 / §A3.** A hidden definition's reference error keeps its **original**
    /// declaration index, declaring file and field, and fails even when no launch
    /// verb reaches it. Escaped control bytes never reach the terminal, while a
    /// non-ASCII declaring directory still prints as itself.
    #[test]
    fn hidden_definition_errors_keep_original_declaration_index() {
        // Project declaration 0 is hidden by the user's `pi`; declaration 2's
        // `tools[1]` is the bad edge.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\ncredentials = [\"openai\"]\n")
            .project(
                "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\ncredentials = [\"anthropic\"]\n\
                 [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\n\
                 [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"bridge\", \"nope\"]\n",
            );
        assert_eq!(
            catalog_error_chain(&fixture.load().unwrap()),
            format!(
                "config: project config {} declaration [2] tool \"helper\": tools[1]: \"nope\" names no tool in this configuration file; declare it in this file or remove the entry",
                crate::one_line::quoted_path(&fixture.project)
            )
        );

        // A bad edge inside a hidden declaration with no incoming edge from any
        // winner still fails: shadowing a name is not a way to ignore its
        // references.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"dup\"\ncommand = \"user-dup\"\n")
            .project(
                "[[tools]]\nname = \"dup\"\ncommand = \"project-dup\"\ntools = [\"missing\"]\n",
            );
        let error = catalog_error_chain(&fixture.load().unwrap());
        assert!(
            error.contains(&format!(
                "project config {} declaration [0] tool \"dup\": tools[0]:",
                crate::one_line::quoted_path(&fixture.project)
            )),
            "{error}"
        );

        // A reference carrying a control byte is byte-escaped (config-chosen
        // text), while the declaring directory is a measured path and prints as
        // itself.
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("проект").join(".agent-vm");
        let project = directory.join("config.toml");
        write_file(
            &project,
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"a\\nb\"]\n",
        );
        let paths = ConfigPaths::for_test(None, project);
        let error = catalog_error_chain(&load(&paths).unwrap());
        assert!(error.contains("проект"), "{error}");
        assert!(error.contains("\"a\\x0ab\""), "{error}");
        assert!(!error.contains("a\nb"), "{error:?}");
    }

    /// **U6 / §A4.** An available tool adds provisioning, never a requirement: the
    /// launched tool's own `credentials` stay the whole required set, so an
    /// inherited provider's missing-login bail cannot fire. Named requests fold
    /// over exactly the same closure as the built-in providers.
    #[test]
    fn inherited_providers_are_provisioned_but_never_required() {
        use CredentialProvider::*;
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"caller\"\ncommand = \"caller\"\ncredentials = [\"openai\"]\n\
             tools = [\"claude\", \"copilot\"]\n\
             [[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n\
             [[tools]]\nname = \"copilot\"\ncommand = \"copilot\"\ncredentials = [\"copilot\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "caller"),
            vec![Anthropic, OpenAi, Copilot]
        );
        let requirement: Vec<CredentialProvider> = entry_of(catalog, "caller")
            .tool()
            .credential_providers()
            .iter()
            .collect();
        assert_eq!(
            requirement,
            vec![OpenAi],
            "only the launched tool's own credentials are required"
        );
        assert_eq!(
            names_of(catalog, "caller"),
            ["anthropic", "copilot", "openai"],
            "named requests fold over the same closure as the providers"
        );

        // The shipped `pi` provisions both providers and requires neither.
        let loaded_report = starter_report().unwrap();
        let defaults = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(defaults, "pi"),
            vec![Anthropic, OpenAi, Antigravity]
        );
        // Pi requires Antigravity (it is the provider extension's own login) but
        // inherits Anthropic/OpenAI from its `tools` edges without requiring
        // them.
        assert_eq!(
            entry_of(defaults, "pi")
                .tool()
                .credential_providers()
                .iter()
                .collect::<Vec<_>>(),
            vec![Antigravity]
        );
    }

    /// **U7 / §A5.** A hidden definition's persisted paths are validated as part of
    /// the closure that selects them, before any path reaches the guest-HOME link
    /// list: exact and ancestor/descendant conflicts fail, naming both declaring
    /// origins; raw per-tool path validation still applies to hidden declarations;
    /// and a cycle revisiting one owner is not a duplicate claim.
    #[test]
    fn hidden_persist_conflicts_are_rejected_inside_the_selecting_closure() {
        // Exact duplicate claim between two project definitions the same launch
        // selects, one of them hidden from verb selection.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\n")
            .project(
                "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".cache\"]\n\
                 [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\npersist = [\"./.cache//\"]\n\
                 [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\", \"bridge\"]\n",
            );
        let error = catalog_error_chain(&fixture.load().unwrap());
        assert!(
            error.contains("is claimed by tool \"pi\"")
                && error.contains("tool \"bridge\"")
                && error.contains("project config"),
            "{error}"
        );
        assert_eq!(
            error
                .matches(&crate::one_line::quoted_path(&fixture.project).to_string())
                .count(),
            2,
            "both claimants name their declaring file: {error}"
        );

        // Ancestor/descendant variant.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\n")
            .project(
                "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".cache\"]\n\
                 [[tools]]\nname = \"inner\"\ncommand = \"inner\"\npersist = [\".cache/x\"]\n\
                 [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\", \"inner\"]\n",
            );
        let error = catalog_error_chain(&fixture.load().unwrap());
        assert!(
            error.contains("overlaps") && error.contains("tool \"inner\""),
            "{error}"
        );

        // Raw per-tool path validation still applies to a hidden declaration: a
        // reserved link, an absolute path, a traversal and a within-tool overlap
        // are all load errors even though the definition has no verb.
        for body in [
            "persist = [\".pi\"]",
            "persist = [\"/absolute\"]",
            "persist = [\"../escape\"]",
            "persist = [\".a\", \".a/b\"]",
        ] {
            let fixture = Fixture::new();
            fixture
                .user("[[tools]]\nname = \"dup\"\ncommand = \"user-dup\"\n")
                .project(&format!(
                    "[[tools]]\nname = \"dup\"\ncommand = \"project-dup\"\n{body}\n"
                ));
            assert!(
                fixture.load().is_err(),
                "a hidden declaration's own paths are still validated: {body}"
            );
        }

        // A cycle revisiting one owner is one claim, not two.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"pi\"\ncommand = \"pi\"\npersist = [\".cache\"]\ntools = [\"bridge\"]\n\
             [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\npersist = [\".bridge\"]\ntools = [\"pi\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(persist_of(catalog, "pi"), [".cache", ".bridge"]);
    }

    /// **U8 / §A5.** The ownership partition: winners and each *selected* closure
    /// are checked, so two tier-local closures that each own a path alone are not
    /// simultaneous owners, and an unreachable hidden closure's internal overlap
    /// does not fail the catalog — until a winning tool selects it.
    /// Ownership is a launch property (#749): two *separate* definitions may
    /// claim one path, but a launch whose own `tools` closure meets a claim is
    /// refused — and every definition is a launch, so there is no hidden pair.
    #[test]
    fn ownership_checks_cover_each_selected_closure_only() {
        // User `pi` and project `pi` claim one path; each is alone in its own
        // tier-local closure, so no launch links both.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\npersist = [\".shared\"]\n")
            .project(
                "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\npersist = [\".shared\"]\n",
            );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(persist_of(catalog, "pi"), [".shared"]);
        assert_eq!(persist_of(catalog, "home:pi"), [".shared"]);

        // A closure that overlaps itself is refused when that tool launches,
        // naming both members.
        const PROJECT: &str = "[[tools]]\nname = \"a\"\ncommand = \"project-a\"\npersist = [\"cache\"]\ntools = [\"b\"]\n\
             [[tools]]\nname = \"b\"\ncommand = \"project-b\"\npersist = [\"cache/x\"]\n";
        let fixture = Fixture::new();
        fixture.project(PROJECT);
        let error = catalog_error_chain(&fixture.load().unwrap());
        assert!(
            error.contains("overlaps")
                && error.contains("tool \"a\"")
                && error.contains("tool \"b\""),
            "{error}"
        );
    }

    /// **U9 / §A6–A7.** The no-config fallback and a declared `shell` keep
    /// distinct contracts.
    #[test]
    fn shipped_fallback_and_declared_shell_keep_their_own_scopes() {
        // With no config the catalog is the fallback alone, and it declares
        // nothing of its own: no shipped agent, no shipped persist (#750).
        let loaded_report = Fixture::new().load().unwrap();
        let defaults = loaded_report.catalog().unwrap();
        assert_eq!(verbs_of(defaults), ["shell"]);
        assert!(defaults.has_shell_fallback());
        assert!(defaults.declarations().is_empty());
        assert!(persist_of(defaults, "shell").is_empty());

        // The custom-catalog fallback provisions nothing at all — no shipped
        // provider, no requested name, no declared persist, and no shipped agent.
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"solo\"\ncommand = \"solo\"\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(catalog.has_shell_fallback());
        let shell = entry_of(catalog, "shell");
        assert!(shell.provisioned().iter().next().is_none());
        assert!(shell.requested_names().is_empty());
        assert!(shell.persist().is_empty());
        assert_eq!(shell.tool().command(), "bash");
        assert_eq!(verbs_of(catalog), ["solo", "shell"]);
        assert_eq!(
            catalog.declarations().len(),
            1,
            "the fallback is a launch affordance, not a declaration"
        );

        // #749: a declared `shell` reaches its own tier's siblings only when
        // `default_tools` names them — the implicit wildcard is retired — and
        // never the other tier's.
        let fixture = Fixture::new();
        fixture
            .user(
                "default_tools = [\"sibling\"]\n\
                 [[tools]]\nname = \"shell\"\ncommand = \"bash\"\npersist = [\".u\"]\n\
                 [[tools]]\nname = \"sibling\"\ncommand = \"sibling\"\npersist = [\".s\"]\n",
            )
            .project("[[tools]]\nname = \"sibling\"\ncommand = \"project-sibling\"\npersist = [\".p\"]\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        // E3: the affordance is the fallback, so it receives the declared
        // default; the user's qualified `shell` keeps its own facet.
        assert_eq!(
            persist_of(catalog, "shell"),
            [".s"],
            "the declared default reaches this tier's sibling, and nothing from the project"
        );
        assert_eq!(persist_of(catalog, "home:shell"), [".u"]);
        assert!(catalog.has_shell_fallback());

        // An omitted list and `tools = []` are the same empty list.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ntools = []\npersist = [\".u\"]\n\
             [[tools]]\nname = \"sibling\"\ncommand = \"sibling\"\npersist = [\".s\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(persist_of(catalog, "home:shell"), [".u"]);
    }

    /// **Scope contract / ADR-0018.** The measured conjunction is total over its
    /// four Boolean rows, and a real origin pair is in scope only when both the
    /// tier and the declaring file match — so scope is never bare-name equality.
    #[test]
    fn reference_scope_is_the_tier_and_file_conjunction() {
        use ReferenceScopeFacts as Facts;
        for (facts, expected) in [
            (
                Facts {
                    same_tier: false,
                    same_file: false,
                },
                false,
            ),
            (
                Facts {
                    same_tier: false,
                    same_file: true,
                },
                false,
            ),
            (
                Facts {
                    same_tier: true,
                    same_file: false,
                },
                false,
            ),
            (
                Facts {
                    same_tier: true,
                    same_file: true,
                },
                true,
            ),
        ] {
            assert_eq!(reference_scope_matches(facts), expected);
        }

        let user = ToolOrigin::User(PathBuf::from("/home/u/config.toml"));
        let other_user = ToolOrigin::User(PathBuf::from("/home/u/other.toml"));
        let project = ToolOrigin::Project(PathBuf::from("/home/u/config.toml"));
        let builtin = ToolOrigin::BuiltIn;
        let scope = |declaring: &ToolOrigin, candidate: &ToolOrigin| {
            same_reference_scope(ReferenceOrigins {
                declaring,
                candidate,
            })
        };
        assert!(scope(&user, &user));
        assert!(!scope(&user, &other_user), "one tier, two declaring files");
        assert!(
            !scope(&user, &project),
            "equal declaring paths, different tiers"
        );
        assert!(!scope(&builtin, &user));
        assert!(scope(&builtin, &builtin));
    }

    /// **T3 / §A1.** The synthesized fallback `shell` (BuiltIn) is the only
    /// BuiltIn tool under a custom catalog, so its scope closes over itself
    /// alone and it provisions nothing.
    #[test]
    fn the_fallback_shell_under_a_custom_catalog_provisions_nothing() {
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"solo\"\ncommand = \"solo\"\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            Vec::<CredentialProvider>::new()
        );
    }

    /// **T3 / §A1, re-pinned for #750.** The wildcard is retired; what covers
    /// the shipped templates now is the starter's `default_tools` header, and
    /// the shell affordance it reaches is the synthesized fallback. This pins
    /// the *reason* — an authored grant, not an origin — so a change to
    /// `default-tools.toml`'s header or to the fallback's grant is caught here.
    #[test]
    fn the_starter_header_grants_every_shipped_agent_to_the_fallback() {
        use CredentialProvider::*;
        let loaded_report = starter_report().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            vec![Anthropic, OpenAi, OpencodeStatic, Copilot, Antigravity]
        );
        // The grant is authored, so it is authority, and the declared shell it
        // does not reach keeps its own empty facets.
        assert!(entry_of(catalog, "shell").is_authorized_egress());
        assert_eq!(
            provisioned_of(catalog, "home:shell"),
            Vec::<CredentialProvider>::new()
        );
    }

    /// **T3 / §A1, the review's B3 inverted.** A project tool must **not** widen
    /// the user's `shell`: with each file scoped to itself, a project
    /// `credentials = ["copilot"]` cannot reach the user's shell. The user's
    /// shell also declares no `credentials` and an omitted `tools` list, so the
    /// exact provisioned set is empty (review M1: the old `!contains(Copilot)`
    /// assertion passed for both `{}` and the pre-change `{anthropic, openai,
    /// opencode-static}`).
    #[test]
    fn a_project_tool_does_not_widen_the_users_wildcard_shell() {
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"shell\"\ncommand = \"bash\"\n")
            .project("[[tools]]\nname = \"p\"\ncommand = \"p\"\ncredentials = [\"copilot\"]\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            Vec::<CredentialProvider>::new(),
            "a file whose only tool is `shell` provisions nothing"
        );
        let shell = catalog
            .as_slice()
            .iter()
            .find(|entry| entry.tool().name() == "shell")
            .unwrap()
            .tool();
        assert!(
            shell.credential_providers().iter().next().is_none(),
            "the user shell declares no credentials"
        );
    }

    /// **T4.** The `tools` validation rules, all rejections. The dangling rows
    /// assert the **full rendered string** (the diagnostic that drops the tier,
    /// file or declaration index is the regression this catches).
    #[test]
    fn tools_validation_rejects_the_malformed_shapes() {
        // A dangling name in the *user* tier: the full string.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"nope\"]\n")
            .project("");
        let loaded_report = fixture.load().unwrap();
        let error = loaded_report.catalog().unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            format!(
                "config: user config {} declaration [0] tool \"t\": tools[0]: \"nope\" names no tool in this configuration file; declare it in this file or remove the entry",
                crate::one_line::quoted_path(&fixture.user)
            )
        );

        // The same in the project tier names the *project* file.
        let fixture = Fixture::new();
        fixture.project("[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"nope\"]\n");
        let loaded_report = fixture.load().unwrap();
        let error = loaded_report.catalog().unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            format!(
                "config: project config {} declaration [0] tool \"t\": tools[0]: \"nope\" names no tool in this configuration file; declare it in this file or remove the entry",
                crate::one_line::quoted_path(&fixture.project)
            )
        );

        // `name = "*"` is reserved.
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"*\"\ncommand = \"t\"\n");
        let rendered = format!("{:#}", fixture.load().unwrap_err());
        assert!(rendered.contains("reserved"), "{rendered}");

        // An empty entry names its index.
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"\"]\n");
        let rendered = format!("{:#}", fixture.load().unwrap_err());
        assert!(rendered.contains("tools[0]"), "{rendered}");
        assert!(rendered.contains("must not be empty"), "{rendered}");
    }

    /// #329: one failure reads differently per tier, including the built-in
    /// catalog and the unnamed-declaration form.
    #[test]
    fn declaration_errors_name_the_tier() {
        let body = "[[tools]]\nname = \"t\"\ncommand = \"\"\n";
        let user = Fixture::new();
        user.user(body);
        let project = Fixture::new();
        project.project(body);
        for (rendered, origin) in [
            (
                user.load().unwrap_err().to_string(),
                format!("user config {}", crate::one_line::quoted_path(&user.user)),
            ),
            (
                project.load().unwrap_err().to_string(),
                format!(
                    "project config {}",
                    crate::one_line::quoted_path(&project.project)
                ),
            ),
            (
                tools_from_builtin_text(body).unwrap_err().to_string(),
                "built-in defaults \"default-tools.toml\"".to_string(),
            ),
        ] {
            assert_eq!(
                rendered,
                format!("config: {origin} declaration [0] tool \"t\": command must not be empty")
            );
        }

        let unnamed = Fixture::new();
        std::fs::write(
            &unnamed.project,
            "[[tools]]\nname = \"\"\ncommand = \"t\"\n",
        )
        .unwrap();
        assert_eq!(
            unnamed.load().unwrap_err().to_string(),
            format!(
                "config: project config {} declaration [0] tool: name must not be empty",
                crate::one_line::quoted_path(&unnamed.project)
            )
        );
    }

    /// #329: the built-in tier's deferred (dangling-reference) diagnostic is
    /// reachable only by editing the shipped catalog, so pin its exact text.
    #[test]
    fn built_in_deferred_declaration_error_is_pinned() {
        let tools = tools_from_builtin_text(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"nope\"]\n",
        )
        .unwrap();
        assert_eq!(
            resolve_provisioning(
                ResolvedTools::from_defaults(tools),
                &mut ExpansionWork::<MountPolicy>::fresh(),
            )
            .unwrap_err()
            .to_string(),
            "config: built-in defaults \"default-tools.toml\" declaration [0] tool \"t\": tools[0]: \"nope\" names no tool in this configuration file; declare it in this file or remove the entry"
        );
    }

    /// #329: the built-in tier's persist-ownership diagnostic names the tier
    /// and file for both claimants; reachable only by editing the catalog.
    #[test]
    fn built_in_persist_ownership_error_is_pinned() {
        let tools = tools_from_builtin_text(
            "[[tools]]\nname = \"a\"\ncommand = \"a\"\npersist = [\".x\"]\n\
             [[tools]]\nname = \"b\"\ncommand = \"b\"\npersist = [\".x\"]\n",
        )
        .unwrap();
        assert_eq!(
            validate_persist_ownership(tools.iter())
                .unwrap_err()
                .to_string(),
            "config: guest persist path \".x\" is claimed by tool \"a\" (built-in defaults \"default-tools.toml\") and tool \"b\" (built-in defaults \"default-tools.toml\"); remove or rename one claim"
        );
    }

    /// #329 F1: the ancestor/descendant *overlap* ownership template is a
    /// distinct branch from the equal-path one above; pin its full text — tier
    /// and file for both claimants — in both declaration orders. Reachable only
    /// by editing the shipped catalog.
    #[test]
    fn built_in_persist_ownership_overlap_error_is_pinned() {
        // Ancestor declared first, descendant second: the later tool offends.
        let tools = tools_from_builtin_text(
            "[[tools]]\nname = \"a\"\ncommand = \"a\"\npersist = [\".x\"]\n\
             [[tools]]\nname = \"b\"\ncommand = \"b\"\npersist = [\".x/a\"]\n",
        )
        .unwrap();
        assert_eq!(
            validate_persist_ownership(tools.iter())
                .unwrap_err()
                .to_string(),
            "config: guest persist path \".x/a\" declared by tool \"b\" (built-in defaults \"default-tools.toml\") overlaps \".x\" claimed by tool \"a\" (built-in defaults \"default-tools.toml\"); one would shadow the other"
        );

        // Reverse declaration order: descendant first, ancestor second.
        let tools = tools_from_builtin_text(
            "[[tools]]\nname = \"b\"\ncommand = \"b\"\npersist = [\".x/a\"]\n\
             [[tools]]\nname = \"a\"\ncommand = \"a\"\npersist = [\".x\"]\n",
        )
        .unwrap();
        assert_eq!(
            validate_persist_ownership(tools.iter())
                .unwrap_err()
                .to_string(),
            "config: guest persist path \".x\" declared by tool \"a\" (built-in defaults \"default-tools.toml\") overlaps \".x/a\" claimed by tool \"b\" (built-in defaults \"default-tools.toml\"); one would shadow the other"
        );
    }

    // -- interactive_shell ------------------------------------------------

    /// **T5.** `interactive_shell` round-trips, defaults to false, and
    /// participates in the conflict machinery, ordered last.
    #[test]
    fn interactive_shell_round_trips_defaults_false_and_orders_last() {
        let omitted = Fixture::new();
        omitted.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\n");
        let explicit_false = Fixture::new();
        explicit_false
            .user("[[tools]]\nname = \"t\"\ncommand = \"t\"\ninteractive_shell = false\n");
        let a = omitted.load().unwrap();
        let b = explicit_false.load().unwrap();
        assert!(!first_launch(&a).is_interactive_shell());
        assert!(first_launch(&a).same_definition(first_launch(&b)));
        assert!(a.conflicts().is_empty());

        // A differing interactive_shell is a conflict, and is reported *last*
        // in the fixed field order even alongside another differing field.
        let base = "[[tools]]\nname = \"t\"\ncommand = \"t\"\nargs = [\"a\"]\ncredentials = [\"openai\"]\n";
        let fixture = Fixture::new();
        fixture.user(base).project(
            &format!("{base}interactive_shell = true\n")
                .replace("command = \"t\"", "command = \"t2\""),
        );
        let report = fixture.load().unwrap();
        assert_eq!(report.conflicts().len(), 1);
        assert_eq!(
            report.conflicts()[0].fields(),
            &[ToolField::Command, ToolField::InteractiveShell]
        );
        assert_eq!(ToolField::InteractiveShell.as_str(), "interactive_shell");
        // The project definition wins the bare name, so the entry launched as
        // `t` is the one with `interactive_shell = true`. The field still
        // round-trips and still sorts last in the conflict report, which is this
        // test's subject.
        let catalog = report.catalog().unwrap();
        assert!(entry_of(catalog, "t").tool().is_interactive_shell());
    }

    #[test]
    fn omitted_and_explicit_empty_optional_lists_are_equivalent() {
        let omitted = Fixture::new();
        omitted.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\n");
        let explicit = Fixture::new();
        explicit.user(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nargs = []\ncredentials = []\npersist = []\nnetwork_requests = []\n",
        );
        let a = omitted.load().unwrap();
        let b = explicit.load().unwrap();
        let (left, right) = (
            a.declarations().launch_tools().collect::<Vec<_>>(),
            b.declarations().launch_tools().collect::<Vec<_>>(),
        );
        assert!(left[0].same_definition(right[0]));
    }

    // -- env --------------------------------------------------------------

    /// **V1.** `env` round-trips key-sorted despite its declaration order (a
    /// `BTreeMap`, D4), counts entries for `doctor` without exposing them, and
    /// defaults to empty.
    #[test]
    fn env_round_trips_key_sorted_and_defaults_empty() {
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\nenv = { B = \"2\", A = \"1\" }\n");
        let report = fixture.load().unwrap();
        let tool = first_launch(&report);
        let pairs: Vec<(&str, &str)> = tool
            .guest_env()
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        assert_eq!(pairs, [("A", "1"), ("B", "2")]);
        assert_eq!(tool.env_count(), 2);

        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\n");
        let report = fixture.load().unwrap();
        let tool = first_launch(&report);
        assert!(tool.guest_env().is_empty());
        assert_eq!(tool.env_count(), 0);
    }

    /// **V2.** Both sides of every `check_env_key` boundary, plus the value
    /// check. The accept cases for `PATH`/`IS_SANDBOX`/`LANG`/`TERM` are as
    /// load-bearing as the reject cases: they are the executable form of D3's
    /// split between "rejected at the config seam" (conditional launcher env)
    /// and "governed by emission position" (unconditional launcher env), and
    /// they fail if someone later hardens `check_env_key` into a general
    /// deny-list without reading D3 (F4c).
    #[test]
    fn env_key_and_value_validation_boundaries() {
        const IDENTITY: &str =
            "must not be declared by a tool (agent-vm owns the guest identity environment)";
        for (key, reason) in [
            ("", "must not be empty"),
            ("A=B", "must not contain '='"),
            ("A\u{0}B", "must not contain NUL"),
            ("A B", "must not contain whitespace or control characters"),
            (
                "A\u{1}B",
                "must not contain whitespace or control characters",
            ),
            (
                "MSB_FOO",
                "must not use the reserved MSB_ prefix (microsandbox owns it)",
            ),
            ("HOME", IDENTITY),
            ("USER", IDENTITY),
            ("LOGNAME", IDENTITY),
        ] {
            assert_eq!(check_env_key(key), Err(reason), "key {key:?}");
        }
        for key in [
            // Ordinary names, a leading digit, and lowercase are all fine: the
            // key is a passthrough, not a shell identifier.
            "A_1",
            "lowercase",
            "1LEADINGDIGIT",
            // Only the `MSB_` *prefix* is reserved — not a substring.
            "MSBX",
            "XMSB_",
            // The identity rejection is exact and case-sensitive, not a
            // substring or prefix match.
            "HOMEDIR",
            "MY_HOME",
            "home",
            // Launcher-owned but position-protected: deliberately accepted.
            "PATH",
            "IS_SANDBOX",
            "LANG",
            "TERM",
            // Ordinary tool-declarable keys: automatic host forwarding was
            // removed by #163. A declaration can already set `command`.
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
        ] {
            assert_eq!(check_env_key(key), Ok(()), "key {key:?}");
        }

        // An empty value, and one containing spaces, `=` and a newline, are
        // all legitimate ("set but empty" is meaningful).
        let ok = Fixture::new();
        ok.user(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nenv = { FOO = \"\", BAR = \"a b=c\\n\" }\n",
        );
        assert!(ok.load().is_ok());

        // A NUL in the *value* is rejected, and the value is never echoed (D6).
        const SENTINEL: &str = "SENTINEL_SECRET_abc123";
        let nul = Fixture::new();
        nul.user(&format!(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nenv = {{ FOO = \"{SENTINEL}\\u0000end\" }}\n"
        ));
        let error = nul.load().unwrap_err();
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("env \"FOO\": value must not contain NUL"),
            "{rendered}"
        );
        for rendered in [
            format!("{error}"),
            format!("{error:#}"),
            format!("{error:?}"),
        ] {
            assert!(!rendered.contains(SENTINEL), "secret leaked: {rendered}");
        }
    }

    /// **V2b (M3).** The `MSB_` prefix is rejected at the *config seam*, with
    /// the config file and the declaration index, exactly like every other
    /// `env` error — not as the vendored SDK's late, contextless `preparing
    /// sandbox config: …` failure. That diagnostic shape is the whole point of
    /// D3d; without the seam check the late error is all the user sees.
    #[test]
    fn env_key_with_msb_prefix_is_rejected_at_the_config_seam() {
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\nenv = { MSB_FOO = \"1\" }\n");
        let error = fixture.load().unwrap_err();
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("must not use the reserved MSB_ prefix (microsandbox owns it)"),
            "{rendered}"
        );
        assert!(rendered.contains("declaration [0]"), "{rendered}");
        assert!(
            rendered.contains(&fixture.user.to_string_lossy().into_owned()),
            "the diagnostic must name the config file: {rendered}"
        );
    }

    /// **V2c (D3c).** `HOME`/`USER`/`LOGNAME` are rejected in every mode, with
    /// the same `tool_error` shape as every other `env` error (file +
    /// declaration index), and the declared value is never echoed (D6). The
    /// rejection is unconditional because config validation cannot know about
    /// `--root`, where emission position would not protect these keys.
    #[test]
    fn env_key_naming_the_guest_identity_is_rejected() {
        for key in ["HOME", "USER", "LOGNAME"] {
            let fixture = Fixture::new();
            fixture.user(&format!(
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\nenv = {{ {key} = \"/x\" }}\n"
            ));
            let error = fixture.load().unwrap_err();
            let rendered = format!("{error:#}");
            assert!(
                rendered.contains(
                    "must not be declared by a tool (agent-vm owns the guest identity environment)"
                ),
                "key={key}: {rendered}"
            );
            assert!(
                rendered.contains("declaration [0]"),
                "key={key}: {rendered}"
            );
            assert!(
                rendered.contains(&fixture.user.to_string_lossy().into_owned()),
                "key={key}: the diagnostic must name the config file: {rendered}"
            );
            assert!(
                !rendered.contains("/x"),
                "key={key}: the value must not be echoed: {rendered}"
            );
        }
    }

    /// **V5.** The shipped catalog declares `CODEX_HOME` on exactly `codex` and
    /// agy's forced file-storage env on exactly `agy`; `pi` inherits `CODEX_HOME`
    /// through its `tools` closure and `shell` gets it from the `default_tools`
    /// grant that names `codex`. `opencode`, `claude`, `copilot`, `dsh` and
    /// `shell` declare no env. This is the single assertion a future edit to
    /// `default-tools.toml` must consciously update (D2, F1).
    #[test]
    fn shipped_catalog_declares_only_the_expected_env() {
        for tool in default_tools().unwrap() {
            let pairs: Vec<(&str, &str)> = tool
                .guest_env()
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect();
            match tool.name() {
                "codex" => assert_eq!(
                    pairs,
                    [("CODEX_HOME", "/agent-vm-state/codex")],
                    "{}",
                    tool.name()
                ),
                "agy" => assert_eq!(
                    pairs,
                    [("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1")],
                    "{}",
                    tool.name()
                ),
                "pi" | "opencode" | "claude" | "copilot" | "dsh" | "shell" => {
                    assert!(pairs.is_empty(), "{} must declare no env", tool.name())
                }
                other => panic!("unexpected default tool {other}"),
            }
        }
    }

    #[test]
    fn unknown_keys_and_wrong_types_are_hard_errors() {
        for body in [
            "tool = []\n",                                              // typo of tools
            "tools = 3\n",                                              // wrong top-level type
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nbogus = 1\n",    // unknown tool field
            "[[tools]]\nname = \"t\"\n",                                // missing command
            "[[tools]]\ncommand = \"t\"\n",                             // missing name
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nargs = \"x\"\n", // wrong args type
            // AC4 (#162): pins that `allow_missing_credentials` is not a
            // config field at either level, so a config that tries to set it
            // is refused as an unknown key. This is the schema half of
            // "host-only"; it says nothing about any *other* way to reach the
            // flag (`--allow-missing-credentials` is a launch flag on
            // `run::Args`).
            "allow_missing_credentials = true\n",
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nallow_missing_credentials = true\n",
        ] {
            let fixture = Fixture::new();
            fixture.user(body);
            let error = fixture.load().unwrap_err();
            let rendered = format!("{error:#}");
            assert!(
                rendered.contains("invalid TOML or tool schema"),
                "body={body:?} rendered={rendered}"
            );
        }
    }

    #[test]
    fn deserialize_errors_never_leak_values_and_include_location() {
        const SENTINEL: &str = "SENTINEL_SECRET_abc123";
        for body in [
            format!("[[tools]]\nname = \"t\"\ncommand = \"t\"\nargs = \"--api-key={SENTINEL}\"\n"),
            format!(
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\nargs = [{{ token = \"{SENTINEL}\" }}]\n"
            ),
            format!("[[tools]]\nname = \"t\"\ncommand = \"t\"\nargs = [{SENTINEL}\n"),
        ] {
            let fixture = Fixture::new();
            fixture.user(&body);
            let error = fixture.load().unwrap_err();
            for rendered in [
                format!("{error}"),
                format!("{error:#}"),
                format!("{error:?}"),
            ] {
                assert!(!rendered.contains(SENTINEL), "secret leaked: {rendered}");
            }
            // Source location is the required discriminator for these errors.
            let rendered = format!("{error:#}");
            let location = rendered.split('"').nth(2).unwrap_or("");
            assert!(
                location.starts_with(':')
                    && location[1..].starts_with(|c: char| c.is_ascii_digit()),
                "expected file:line:col, got {rendered}"
            );
        }
    }

    /// A1: `herdr_agent` is legal in every tier, and the hint a launch would read
    /// is the declared spelling — no trimming, folding or allowlist. The two
    /// source rows are the ones worth pinning: an out-of-checkout verified read
    /// (`trust = true`, `allow = false`) and an in-checkout pinned read
    /// (`trust = false`, `allow = false`) take different read paths to the same
    /// validator.
    #[test]
    fn pane_hint_parses_in_every_tool_tier() {
        const HINT: &str = "future-agent-9";
        // `-` is a legal whole hint: the grammar has no "must start with a
        // letter" clause and no label allowlist, so nothing rejects it.
        let declarations = format!(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nherdr_agent = \"{HINT}\"\n\
             [[tools]]\nname = \"dash\"\ncommand = \"t\"\nherdr_agent = \"-\"\n\
             [[tools]]\nname = \"plain\"\ncommand = \"t\"\n"
        );
        let hints = |tools: Vec<&Tool>| -> Vec<(String, Option<String>)> {
            tools
                .iter()
                .map(|tool| {
                    (
                        tool.name().to_owned(),
                        tool.herdr_agent().map(|hint| hint.as_str().to_owned()),
                    )
                })
                .collect()
        };
        let expected = vec![
            ("t".to_string(), Some(HINT.to_string())),
            ("dash".to_string(), Some("-".to_string())),
            ("plain".to_string(), None),
        ];

        // The shipped tier, through the embedded-catalog read.
        let shipped = tools_from_builtin_text(&declarations).unwrap();
        assert_eq!(hints(shipped.iter().collect()), expected);

        // The user tier, whose `t` is reachable as `home:t`.
        let user = Fixture::new();
        user.user(&declarations);
        let report = user.load().unwrap();
        assert_eq!(
            hints(report.declarations().launch_tools().collect()),
            expected
        );
        let catalog = report.catalog().unwrap();
        assert_eq!(
            entry_of(catalog, "home:t")
                .tool()
                .herdr_agent()
                .map(PaneAgentHint::as_str),
            Some(HINT)
        );

        // The project tier, whose `t` wins the bare spelling.
        let project = Fixture::new();
        project.project(&declarations);
        let loaded_report = project.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            entry_of(catalog, "t")
                .tool()
                .herdr_agent()
                .map(PaneAgentHint::as_str),
            Some(HINT)
        );

        // A verified out-of-checkout source: 0600 file, 0700 directory, route
        // outside the checkout, no pin.
        let verified = SourcesFixture::new();
        let path = verified.base().join("team.toml");
        write_file(&path, &declarations);
        let loaded_report = verified
            .with_project(&source_table("team", &path, true, false))
            .expect("a verified source loads");
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            entry_of(catalog, "team:t")
                .tool()
                .herdr_agent()
                .map(PaneAgentHint::as_str),
            Some(HINT)
        );

        // An in-checkout pinned source: refused until approved, then decoded
        // through the same validator.
        let pinned = SourcesFixture::new();
        let path = pinned.write_repo("team.toml", &declarations);
        pinned.write_project(&source_table("team", &path, false, false));
        let error = pinned.load_unapproved().expect_err("the source is pending");
        assert!(
            error
                .downcast_ref::<crate::config_pins::UnapprovedSources>()
                .is_some(),
            "the first load is a pin refusal: {error:#}"
        );
        let loaded_report = pinned.load().expect("the real approval and reload succeed");
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            entry_of(catalog, "team:t")
                .tool()
                .herdr_agent()
                .map(PaneAgentHint::as_str),
            Some(HINT)
        );
    }

    /// A1: the grammar is the whole rule, so every near-miss is refused with the
    /// tool, the declaration and the field named — and with **no** copy of the
    /// rejected value. A wrong type is not a token error at all: it stays on the
    /// generic redacted serde path.
    ///
    /// The detail is compared after the `declaration [i] tool "t": ` boundary
    /// instead of `contains` over the whole message: the prefix carries the
    /// config file's path, so a `TMPDIR` (or an ancestor) spelling a short
    /// rejected token such as `Pi` used to make a correct diagnostic "echo" it.
    /// Whole-message redaction is still asserted, on one high-entropy token no
    /// path can spell (#762 review M2).
    #[test]
    fn pane_hint_rejects_invalid_tokens() {
        const BOUNDARY: &str = " declaration [0] tool \"t\": ";
        const DETAIL: &str = "herdr_agent must match [a-z0-9-]+";
        fn detail_after_boundary<'a>(rendered: &'a str, boundary: &str) -> &'a str {
            rendered
                .split_once(boundary)
                .unwrap_or_else(|| panic!("no {boundary:?} in {rendered}"))
                .1
        }
        for value in [
            "",         // empty
            "Pi",       // uppercase
            "pi ",      // trailing space, not trimmed
            "p\\ti",    // a TOML-escaped tab
            "pi=codex", // `=`
            "pi/cli",   // `/`
            "pí",       // non-ASCII
        ] {
            let fixture = Fixture::new();
            fixture.user(&format!(
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\nherdr_agent = \"{value}\"\n"
            ));
            let rendered = format!("{:#}", fixture.load().unwrap_err());
            assert_eq!(
                detail_after_boundary(&rendered, BOUNDARY),
                DETAIL,
                "value={value:?}"
            );
        }

        // Whole-diagnostic redaction, on a token long enough that a path cannot
        // account for a match. The exact detail is asserted too, so a regression
        // that appends the token to it fails here even if the token stayed short.
        const CANARY: &str = "pi-canary-9f3a2b7c";
        let fixture = Fixture::new();
        fixture.user(&format!(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nherdr_agent = \"{CANARY}!\"\n"
        ));
        let rendered = format!("{:#}", fixture.load().unwrap_err());
        assert!(
            !rendered.contains(CANARY),
            "the rejected token was echoed: {rendered}"
        );
        assert_eq!(
            detail_after_boundary(&rendered, BOUNDARY),
            DETAIL,
            "{rendered}"
        );

        // A wrong type is the redacted schema diagnostic, never the token rule.
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\nherdr_agent = 7\n");
        let rendered = format!("{:#}", fixture.load().unwrap_err());
        assert!(
            rendered.contains("invalid TOML or tool schema"),
            "{rendered}"
        );
        assert!(!rendered.contains("must match [a-z0-9-]+"), "{rendered}");
    }

    #[test]
    fn invalid_utf8_is_rejected_with_fixed_guidance() {
        let fixture = Fixture::new();
        write_bytes(&fixture.user, &[0x74, 0x6f, 0x00, 0xff, 0xfe]);
        let error = fixture.load().unwrap_err();
        let rendered = format!("{error:#}");
        assert!(rendered.contains("not valid UTF-8"), "{rendered}");
    }

    // -- boot image --------------------------------------------------------

    #[test]
    fn a_top_level_image_is_parsed_in_each_tier_and_keeps_the_defaults() {
        let fixture = Fixture::new();
        fixture.user("image = \"localhost:1/user:latest\"\n");
        let report = fixture.load().unwrap();
        assert!(
            report.declares_no_tools(),
            "an image-only file keeps the shipped tools"
        );
        assert_eq!(
            report.images().user().unwrap().reference().as_str(),
            "localhost:1/user:latest"
        );
        assert!(report.images().project().is_none());

        let fixture = Fixture::new();
        fixture.project("image = \"localhost:1/project:latest\"\ntools = []\n");
        let report = fixture.load().unwrap();
        assert!(
            report.declares_no_tools(),
            "explicit tools=[] also keeps the defaults"
        );
        assert_eq!(
            report.images().project().unwrap().reference().as_str(),
            "localhost:1/project:latest"
        );
    }

    #[test]
    fn config_image_rejects_local_paths_naming_the_file_and_field() {
        for value in [
            "\"\"",
            "\" \"",
            "\"\\t\"",
            "\"/\"",
            "\"../rootfs\"",
            "\".\"",
        ] {
            let fixture = Fixture::new();
            fixture.user(&format!("image = {value}\n"));
            let rendered = format!("{:#}", fixture.load().unwrap_err());
            assert!(rendered.contains("image"), "value={value}: {rendered}");
            assert!(
                !rendered.contains("rootfs\"") && !rendered.contains("used value"),
                "value must not be echoed: {rendered}"
            );
        }
    }

    /// **#329.** The tier is promised only for *tool declaration* diagnostics
    /// (USAGE.md, "tool configuration"). The two other config-error shapes name
    /// the file but must not be decorated with a tier: a syntax error carries a
    /// line/column, and an image error has no declaration at all. Pinning the
    /// absence keeps that reference from over-claiming if either is ever routed
    /// through `describe_origin`.
    #[test]
    fn non_declaration_config_errors_name_no_tier() {
        for (label, body, expected) in [
            (
                "syntax",
                "this is not = = toml\n",
                "invalid TOML or tool schema",
            ),
            (
                "image",
                "image = \"not a valid image!!\"\n",
                "must be an OCI image reference",
            ),
        ] {
            let fixture = Fixture::new();
            fixture.user(body);
            let rendered = format!("{:#}", fixture.load().unwrap_err());
            assert!(rendered.contains(expected), "{label}: {rendered}");
            for tier in ["user config", "project config", "built-in defaults"] {
                assert!(
                    !rendered.contains(tier),
                    "{label} error names the {tier} tier: {rendered}"
                );
            }
        }
    }

    #[test]
    fn a_removed_layer_field_is_an_ordinary_schema_error() {
        for body in [
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nlayer = { builtin = \"claude\" }\n",
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nlayer = { path = \"x\" }\n",
        ] {
            let fixture = Fixture::new();
            fixture.user(body);
            let rendered = format!("{:#}", fixture.load().unwrap_err());
            assert!(
                rendered.contains("invalid TOML"),
                "body={body:?}: {rendered}"
            );
            assert!(!rendered.contains("migrat"), "{rendered}");
        }
    }

    // -- names, commands, providers ---------------------------------------

    /// The *mechanism*: the validator rejects a name taken from the reserved
    /// set. Because it iterates `RESERVED_TOOL_NAMES` itself it cannot see a
    /// name *removed* from that list. The list's *contents* are owned by set
    /// equality with `cli::BUILTIN_SUBCOMMANDS` in
    /// `cli::tests::every_builtin_subcommand_is_reserved_from_tool_names`.
    /// Both halves are needed: keep them separate rather than folding one into
    /// the other.
    #[test]
    fn the_validator_rejects_a_name_from_the_reserved_set() {
        for reserved in RESERVED_TOOL_NAMES {
            let fixture = Fixture::new();
            fixture.user(&one_tool(reserved));
            let error = fixture.load().unwrap_err();
            assert!(format!("{error:#}").contains("reserved"), "{reserved}");
        }
    }

    #[test]
    fn launch_verbs_are_allowed_as_tool_names() {
        for allowed in ["claude", "shell", "copilot", "custom", "build"] {
            let fixture = Fixture::new();
            fixture.user(&one_tool(allowed));
            assert!(fixture.load().is_ok(), "{allowed} should be allowed");
        }
    }

    /// V2, R2: every rejected spelling is refused by the **declaration** rule, with
    /// its own reason. `is_err()` alone would be satisfiable by any other refusal,
    /// so each row writes the declaration alone and pins the sentence.
    #[test]
    fn unusable_names_are_rejected() {
        const WHITESPACE: &str = "name must not contain whitespace or control characters";
        const PATH: &str = "name must be a single command-name token, not a path";
        const DOTS: &str = "name must not be `.` or `..`";
        const COLON: &str = "name must not contain ':' (':' separates a source alias from a tool \
                             name)";
        for (name, reason) in [
            ("", "name must not be empty"),
            (" ", WHITESPACE),
            ("-x", "name must not start with '-'"),
            ("a b", WHITESPACE),
            ("a\tb", WHITESPACE),
            ("a\nb", WHITESPACE),
            ("a/b", PATH),
            ("/abs", PATH),
            // A path refusal, not the dots one: '/' is decided first.
            ("../..", PATH),
            ("../../evil", PATH),
            (".", DOTS),
            ("..", DOTS),
            ("...", DOTS),
            // V2: `:` would make `<alias>:<name>` ambiguous.
            ("a:b", COLON),
        ] {
            let fixture = Fixture::new();
            let body = format!(
                "[[tools]]\nname = \"{}\"\ncommand = \"x\"\n",
                name.escape_debug()
            );
            // Written directly, so only the declaration can be what refuses this
            // body.
            write_file(&fixture.user, &body);
            let error = fixture.load().unwrap_err().to_string();
            assert!(
                error.contains("declaration [0] tool"),
                "name={name:?}: {error}"
            );
            assert!(error.contains(reason), "name={name:?}: {error}");
        }
    }

    /// #161 widened this validator: a name is accepted if it is a valid
    /// keychain service name, because whether it is a built-in provider or a
    /// `credentials.yaml` authorization is a *launch* decision (and #162's
    /// precedence is resolved there, not here). What stays a config-parse error
    /// is a name that could not select a keychain item at all.
    #[test]
    fn credential_names_are_validated_as_service_names() {
        for valid in [
            "anthropic",
            "openai",
            "opencode-static",
            "copilot",
            "my-service",
        ] {
            let fixture = Fixture::new();
            fixture.user(&format!(
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"{valid}\"]\n"
            ));
            let report = fixture.load().unwrap_or_else(|error| {
                panic!("{valid} should be valid: {error:#}");
            });
            let tool = first_launch(&report);
            // Every declared name is carried forward for launch resolution,
            // whether or not a compiled-in provider claims it.
            assert_eq!(
                tool.credential_names()
                    .iter()
                    .map(|name| name.as_str())
                    .collect::<Vec<_>>(),
                vec![valid]
            );
            // The built-in projection is unchanged, and is what the
            // provisioning closure still consumes.
            assert_eq!(
                tool.credential_providers()
                    .iter()
                    .map(|provider| provider.config_name())
                    .collect::<Vec<_>>(),
                crate::credential_provider::CredentialProvider::from_config_name(valid)
                    .map(|provider| vec![provider.config_name()])
                    .unwrap_or_default()
            );
        }
        // The doctor label `opencode` is still not the config name; it is
        // simply now a valid *request* that launch resolution will refuse with
        // the both-lookup-locations message. What fails here is a name that
        // cannot be a keychain item.
        for invalid in ["opencode!", "-nope", "", "a b"] {
            let fixture = Fixture::new();
            fixture.user(&format!(
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"{invalid}\"]\n"
            ));
            let error = fixture.load().unwrap_err();
            let rendered = format!("{error:#}");
            assert!(
                rendered.contains("not a valid name"),
                "{invalid}: {rendered}"
            );
            assert!(
                rendered.contains("opencode-static"),
                "{invalid}: {rendered}"
            );
        }
    }

    // -- persist normalization --------------------------------------------

    #[test]
    fn persist_accepts_and_normalizes_safe_relative_paths() {
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\npersist = [\"a\", \"b\"]\n");
        let report = fixture.load().unwrap();
        assert_eq!(first_launch(&report).persist_count(), 2);

        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\npersist = [\"./.cache//mytool/\", \"a..b\"]\n",
        );
        let report = fixture.load().unwrap();
        let tool = first_launch(&report);
        assert_eq!(tool.persist[0].as_path(), Path::new(".cache/mytool"));
        assert_eq!(tool.persist[1].as_path(), Path::new("a..b"));
    }

    #[test]
    fn persist_rejects_traversal_absolute_and_root_equivalent_paths() {
        for path in [
            "/tmp/token",
            "../token",
            "x/../token",
            "a/..",
            ".",
            "./",
            "",
            "a/./..",
        ] {
            let fixture = Fixture::new();
            fixture.user(&format!(
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\npersist = [\"{path}\"]\n"
            ));
            assert!(
                fixture.load().is_err(),
                "persist={path:?} should be rejected"
            );
        }
    }

    #[test]
    fn a_repeated_persist_entry_within_one_tool_is_rejected() {
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\npersist = [\"cache/x\", \"./cache/x/\"]\n",
        );
        let error = fixture.load().unwrap_err();
        assert!(format!("{error:#}").contains("duplicate"), "{error:#}");
    }

    // -- merge -------------------------------------------------------------

    #[test]
    fn order_is_user_then_project_only_never_alphabetical() {
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"z\"\ncommand = \"z\"\n[[tools]]\nname = \"a\"\ncommand = \"a\"\n")
            .project(
                "[[tools]]\nname = \"b\"\ncommand = \"b\"\n[[tools]]\nname = \"a\"\ncommand = \"a\"\n[[tools]]\nname = \"c\"\ncommand = \"c\"\n",
            );
        let report = fixture.load().unwrap();
        // Arena order is user, then project (#749): the user's `a` keeps its
        // qualified spelling because the project wins the bare one.
        assert_eq!(launch_names(&report), ["z", "home:a", "b", "a", "c"]);
    }

    /// Two files may declare the same tool (#749). Nothing dedupes: the project
    /// wins the bare spelling and the user's definition keeps its own qualified
    /// one, so both are launchable. Identical definitions raise no shadow warning.
    #[test]
    fn identical_cross_tier_definitions_are_both_launchable() {
        let fixture = Fixture::new();
        fixture.user(&one_tool("dup")).project(&one_tool("dup"));
        let report = fixture.load().unwrap();
        assert!(report.conflicts().is_empty());
        assert_eq!(launch_names(&report), ["home:dup", "dup"]);
        let catalog = report.catalog().unwrap();
        assert_eq!(
            entry_of(catalog, "dup").tool().origin(),
            &ToolOrigin::Project(fixture.project.clone())
        );
        assert_eq!(
            entry_of(catalog, "home:dup").tool().origin(),
            &ToolOrigin::User(fixture.user.clone())
        );
    }

    #[test]
    fn each_differing_field_is_reported_individually_in_fixed_order() {
        let base = "[[tools]]\nname = \"t\"\ncommand = \"cmd\"\nargs = [\"a\"]\ncredentials = [\"openai\"]\ntools = [\"base\"]\npersist = [\"p\"]\ninteractive_shell = false\nenv = { A = \"1\" }\nnetwork_requests = [\"a.example\"]\nignore_egress = [\"q.example\"]\nherdr_agent = \"agent-a\"\n";
        let cases = [
            ("command = \"other\"", ToolField::Command),
            ("args = [\"b\"]", ToolField::Args),
            ("credentials = [\"anthropic\"]", ToolField::Credentials),
            ("tools = [\"other\"]", ToolField::Tools),
            ("persist = [\"q\"]", ToolField::Persist),
            ("interactive_shell = true", ToolField::InteractiveShell),
            ("env = { A = \"2\" }", ToolField::Env),
            (
                "network_requests = [\"b.example\"]",
                ToolField::NetworkRequests,
            ),
            ("herdr_agent = \"agent-b\"", ToolField::HerdrAgent),
            ("ignore_egress = [\"r.example\"]", ToolField::IgnoreEgress),
        ];
        for (mutated, expected) in cases {
            let project_body = base.replace(
                match expected {
                    ToolField::Command => "command = \"cmd\"",
                    ToolField::Args => "args = [\"a\"]",
                    ToolField::Credentials => "credentials = [\"openai\"]",
                    ToolField::Tools => "tools = [\"base\"]",
                    ToolField::Persist => "persist = [\"p\"]",
                    ToolField::InteractiveShell => "interactive_shell = false",
                    ToolField::Env => "env = { A = \"1\" }",
                    ToolField::NetworkRequests => "network_requests = [\"a.example\"]",
                    ToolField::HerdrAgent => "herdr_agent = \"agent-a\"",
                    ToolField::IgnoreEgress => "ignore_egress = [\"q.example\"]",
                    // Unreachable in this table: a project tool may not declare
                    // `mounts` at all, so its presence is a load error rather than
                    // a differing-field warning. Named here so the match stays
                    // exhaustive instead of gaining a catch-all.
                    ToolField::Mounts => unreachable!("project mounts are refused"),
                },
                mutated,
            );
            let fixture = Fixture::new();
            fixture.user(base).project(&project_body);
            let report = fixture.load().unwrap();
            let conflicts = report.conflicts();
            assert_eq!(conflicts.len(), 1, "case {expected:?}");
            assert_eq!(conflicts[0].fields(), &[expected]);
        }

        // New fields stay last so existing warning ordering does not change. This
        // fixture cannot produce a `mounts` difference — a project tool may not
        // declare mounts at all — so it pins `herdr_agent` after
        // `network_requests`, and `ignore_egress` after `herdr_agent`, and nothing
        // more. The `mounts` → `herdr_agent` tail is pinned by
        // `whole_definition_merge_never_fills_user_omissions`, which is the test to
        // keep honest when a field is added.
        let project_body = base
            .replace("interactive_shell = false", "interactive_shell = true")
            .replace("env = { A = \"1\" }", "env = { A = \"2\" }")
            .replace(
                "network_requests = [\"a.example\"]",
                "network_requests = [\"b.example\"]",
            )
            .replace("herdr_agent = \"agent-a\"", "herdr_agent = \"agent-b\"")
            .replace(
                "ignore_egress = [\"q.example\"]",
                "ignore_egress = [\"r.example\"]",
            );
        let fixture = Fixture::new();
        fixture.user(base).project(&project_body);
        let report = fixture.load().unwrap();
        assert_eq!(report.conflicts().len(), 1);
        assert_eq!(
            report.conflicts()[0].fields(),
            &[
                ToolField::InteractiveShell,
                ToolField::Env,
                ToolField::NetworkRequests,
                ToolField::HerdrAgent,
                ToolField::IgnoreEgress
            ],
            "ignore_egress is reported last; the mounts → herdr_agent tail is \
             `whole_definition_merge_never_fills_user_omissions`'s, not this fixture's"
        );
        assert_eq!(ToolField::Env.as_str(), "env");
        assert_eq!(ToolField::HerdrAgent.as_str(), "herdr_agent");
        assert_eq!(ToolField::IgnoreEgress.as_str(), "ignore_egress");
    }

    #[test]
    fn multiple_differing_fields_are_ordered_and_project_order_is_preserved() {
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"a\"\ncommand = \"a\"\nargs = [\"1\"]\n[[tools]]\nname = \"b\"\ncommand = \"b\"\n")
            .project(
                "[[tools]]\nname = \"b\"\ncommand = \"b2\"\n[[tools]]\nname = \"a\"\ncommand = \"a2\"\nargs = [\"1\"]\ncredentials = [\"anthropic\"]\n",
            );
        let report = fixture.load().unwrap();
        let conflicts = report.conflicts();
        assert_eq!(conflicts.len(), 2);
        // Names are visited in sorted order, so the report cannot depend on TOML
        // key order (#749); each name carries its own differing fields.
        assert_eq!(conflicts[0].tool(), "a");
        assert_eq!(
            conflicts[0].fields(),
            &[ToolField::Command, ToolField::Credentials]
        );
        assert_eq!(conflicts[1].tool(), "b");
        assert_eq!(conflicts[1].fields(), &[ToolField::Command]);
    }

    #[test]
    fn a_repo_cannot_fill_in_an_omitted_user_field() {
        // User omits credentials/persist; the project supplying them is
        // a conflict, not a merge — the user's empty values are authoritative.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"t\"\ncommand = \"t\"\n")
            .project("[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"anthropic\"]\n");
        let report = fixture.load().unwrap();
        assert_eq!(report.conflicts().len(), 1);
        assert_eq!(report.conflicts()[0].fields(), &[ToolField::Credentials]);
        // Both definitions launch (#749), each with its own fields: the bare name
        // is the project's, `home:t` is the user's and keeps its omissions.
        let catalog = report.catalog().unwrap();
        assert_eq!(
            entry_of(catalog, "t").tool().origin(),
            &ToolOrigin::Project(fixture.project.clone())
        );
        let user_entry = entry_of(catalog, "home:t");
        assert_eq!(user_entry.tool().credentials(), &[]);
    }

    #[test]
    fn same_tier_duplicate_names_fail_even_when_identical() {
        let fixture = Fixture::new();
        fixture.user(&format!("{}{}", one_tool("dup"), one_tool("dup")));
        let error = fixture.load().unwrap_err();
        assert!(format!("{error:#}").contains("duplicate"), "{error:#}");
    }

    #[test]
    fn reversed_argv_is_an_args_conflict() {
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"t\"\ncommand = \"t\"\nargs = [\"a\", \"b\"]\n")
            .project("[[tools]]\nname = \"t\"\ncommand = \"t\"\nargs = [\"b\", \"a\"]\n");
        let report = fixture.load().unwrap();
        assert_eq!(report.conflicts()[0].fields(), &[ToolField::Args]);
    }

    // -- persist ownership -------------------------------------------------

    /// #749: two separate tools may claim one normalized path. Ownership is a
    /// *launch* property now — each declaration is its own launch, so the two
    /// claims never meet unless one names the other in its `tools` closure.
    #[test]
    fn two_tools_may_claim_one_normalized_path_because_they_never_launch_together() {
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"one\"\ncommand = \"one\"\npersist = [\"./cache//x/\"]\n[[tools]]\nname = \"two\"\ncommand = \"two\"\npersist = [\"cache/x\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(persist_of(catalog, "one"), ["cache/x"]);
        assert_eq!(persist_of(catalog, "two"), ["cache/x"]);

        // The control: make one name the other and the same pair is refused when
        // that one launches.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"one\"\ncommand = \"one\"\npersist = [\"./cache//x/\"]\ntools = [\"two\"]\n[[tools]]\nname = \"two\"\ncommand = \"two\"\npersist = [\"cache/x\"]\n",
        );
        let error = catalog_error_chain(&fixture.load().unwrap());
        assert!(
            error.contains("one") && error.contains("two") && error.contains("cache/x"),
            "{error}"
        );
    }

    /// #749: a project tool and a user tool are separate launches even when they
    /// claim one path, so the load succeeds and each entry keeps its own claim.
    #[test]
    fn project_and_user_tools_may_claim_one_path_in_separate_launches() {
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"u\"\ncommand = \"u\"\npersist = [\"shared/x\"]\n")
            .project("[[tools]]\nname = \"p\"\ncommand = \"p\"\npersist = [\"shared/x\"]\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(persist_of(catalog, "p"), ["shared/x"]);
        assert_eq!(persist_of(catalog, "u"), ["shared/x"]);
    }

    #[test]
    fn a_projects_second_definition_keeps_its_own_persist_claim() {
        // The project's `dup` wins the bare name and its claim on `shared/x` is
        // its own; the user's `dup` and `other` are separate launches, so three
        // entries coexist and no load-time ownership check refuses them.
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"dup\"\ncommand = \"dup\"\npersist = [\"p\"]\n[[tools]]\nname = \"other\"\ncommand = \"other\"\npersist = [\"shared/x\"]\n")
            .project("[[tools]]\nname = \"dup\"\ncommand = \"dup-different\"\npersist = [\"shared/x\"]\n");
        let report = fixture.load().unwrap();
        assert_eq!(report.declarations().launch_tools().len(), 3);
        let catalog = report.catalog().unwrap();
        assert_eq!(persist_of(catalog, "dup"), ["shared/x"]);
        assert_eq!(persist_of(catalog, "home:dup"), ["p"]);
    }

    #[test]
    fn an_invalid_shadowed_project_declaration_still_fails() {
        let fixture = Fixture::new();
        fixture
            .user("[[tools]]\nname = \"dup\"\ncommand = \"dup\"\npersist = [\"p\"]\n")
            .project("[[tools]]\nname = \"dup\"\ncommand = \"dup\"\npersist = [\"../escape\"]\n");
        assert!(fixture.load().is_err(), "the loser must still be validated");
    }

    // -- overlap predicate and the #83 rejections -------------------------

    /// **V1.** The overlap predicate, by table. Component-wise, not
    /// string-prefix: `.cache` overlaps `.cache/x` but not `.cachex`.
    #[test]
    fn overlap_predicate_matches_the_table() {
        let cases: &[(&str, &str, bool)] = &[
            (".cache", ".cache/x", true),
            (".cache/x", ".cache", true),
            (".cache", ".cachex", false),
            (".cache", ".cache", true),
            ("a/b/c", "a/b", true),
            ("a", "b", false),
            ("a/b", "a/bc", false),
        ];
        for (a, b, expected) in cases {
            assert_eq!(
                guest_paths_overlap(Path::new(a), Path::new(b)),
                *expected,
                "overlap({a}, {b})"
            );
            // Symmetry is part of the contract.
            assert_eq!(
                guest_paths_overlap(Path::new(b), Path::new(a)),
                *expected,
                "overlap({b}, {a})"
            );
        }
    }

    /// **V3 (ADR-0020's containment half).** The kernel is *directional*, by
    /// table. `/a/pi` contains `/a/pi` and `/a/pi/x`, but not `/a/pistachio`
    /// (the separator rule) and not its own parent. `/` is deliberately *not*
    /// a containment hit for an unrelated path — `measure` records `/` itself
    /// as a route, so the identity half is what covers it.
    #[test]
    fn byte_path_contains_is_directional_and_component_wise() {
        let cases: &[(&str, &str, bool)] = &[
            ("/a/pi", "/a/pi", true),
            ("/a/pi", "/a/pi/x", true),
            ("/a/pi", "/a/pistachio", false),
            ("/a/pi/x", "/a/pi", false),
            ("/", "/a", false),
            ("/a", "/", false),
            ("/a", "/a", true),
            // A *relative* path must hit the separator check too: the kernel
            // must not require a leading `/` (a mutant that does survives only
            // the independent-draw proptest; see the correlated oracle below).
            ("a", "a/a", true),
            ("a", "a", true),
            ("a/a", "a", false),
            ("a/b/c", "a/b", false),
        ];
        for (a, b, expected) in cases {
            assert_eq!(
                byte_path_contains(a.as_bytes(), b.as_bytes()),
                *expected,
                "contains({a}, {b})"
            );
        }
    }

    /// **V2.** The overlap rejections surface through `load`, each naming the
    /// offending `persist` index and the mechanism, never a secret.
    #[test]
    fn persist_overlap_rejections_surface_through_load() {
        // (a) Both paths in one tool: ancestor first, descendant second.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\npersist = [\".cache\", \".cache/x\"]\n",
        );
        let rendered = format!("{:#}", fixture.load().unwrap_err());
        assert!(rendered.contains("persist[1]"), "{rendered}");
        assert!(
            rendered.contains("overlaps this tool's persist path"),
            "{rendered}"
        );

        // (b) Across two tools the load accepts it (#749): they are separate
        // launches. One naming the other is the closure rejection, tested beside
        // `two_tools_may_claim_one_normalized_path_because_they_never_launch_together`.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"one\"\ncommand = \"one\"\npersist = [\".cache\"]\n[[tools]]\nname = \"two\"\ncommand = \"two\"\npersist = [\".cache/x\"]\n",
        );
        assert!(fixture.load().is_ok(), "separate launches may share a path");

        // (c)-(e) Reserved compiled-in links: equal, ancestor, descendant.
        for path in [".claude", ".config", ".local/share/opencode/sub"] {
            let fixture = Fixture::new();
            fixture.user(&format!(
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\npersist = [\"{path}\"]\n"
            ));
            let rendered = format!("{:#}", fixture.load().unwrap_err());
            assert!(
                rendered.contains("overlaps the reserved guest HOME path"),
                "persist={path:?}: {rendered}"
            );
        }

        // The negative: a string prefix that is not a component prefix loads.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\npersist = [\".cache\", \".cachex\"]\n",
        );
        assert!(fixture.load().is_ok(), ".cachex must not overlap .cache");

        // A path sharing a compiled link's *parent* is allowed: `.config/mytool`
        // sits beside `.config/gh`/`.config/opencode`, not inside either.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\npersist = [\".config/mytool\", \".local/share/mytool\"]\n",
        );
        assert!(
            fixture.load().is_ok(),
            "sibling-of-a-compiled-link must load"
        );
    }

    /// V6 (#96): the new compiled `.pi` link turns both `.pi` and `.pi/agent`
    /// into hard errors, component-wise. `.pix` shares only a string prefix
    /// and must still load.
    #[test]
    fn persist_claiming_the_compiled_pi_link_is_rejected() {
        for path in [".pi", ".pi/agent"] {
            let fixture = Fixture::new();
            fixture.user(&format!(
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\npersist = [\"{path}\"]\n"
            ));
            let rendered = format!("{:#}", fixture.load().unwrap_err());
            assert!(
                rendered.contains("overlaps the reserved guest HOME path .pi"),
                "persist={path:?}: {rendered}"
            );
        }

        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\npersist = [\".pix\"]\n");
        assert!(
            fixture.load().is_ok(),
            ".pix must not overlap .pi (component-wise, not string-prefix)"
        );
    }

    /// **V3.** `provisioned()` is unchanged for every starter template by the
    /// `launch_closure` refactor. Two deliberate exceptions are both on `pi`:
    /// `tools = ["claude"]` (the image-owned pi-claude-bridge extension needs
    /// Claude Code's own credential) and `tools = ["codex"]` (the image-owned
    /// agent-vm-codex extension needs the `codex/auth.json` placeholder,
    /// ADR-0044), so it now provisions Anthropic and OpenAI while still
    /// requiring nothing. Read from the printed starter, which is where the
    /// templates reach a launch since #750.
    #[test]
    fn default_catalog_provisioning_is_unchanged() {
        use CredentialProvider::*;
        let loaded_report = starter_report().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        let observed: Vec<(&str, Vec<CredentialProvider>)> = catalog
            .as_slice()
            .iter()
            .map(|entry| (entry.label(), entry.provisioned().iter().collect()))
            .collect();
        assert_eq!(
            observed,
            vec![
                ("dsh", vec![]),
                ("pi", vec![Anthropic, OpenAi, Antigravity]),
                ("codex", vec![OpenAi]),
                ("opencode", vec![OpenAi, OpencodeStatic]),
                ("claude", vec![Anthropic]),
                ("copilot", vec![Copilot]),
                ("home:shell", vec![]),
                (
                    "shell",
                    vec![Anthropic, OpenAi, OpencodeStatic, Copilot, Antigravity]
                ),
            ]
        );
    }

    /// **V3.** `persist` folds over the same closure, in **catalog** not
    /// traversal order, and a cycle is a fixed point.
    #[test]
    fn persist_paths_fold_over_the_closure_in_catalog_order() {
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"a\"\ncommand = \"a\"\npersist = [\"x\"]\n\
             [[tools]]\nname = \"b\"\ncommand = \"b\"\ntools = [\"a\"]\npersist = [\"y\"]\n\
             [[tools]]\nname = \"shell\"\ncommand = \"bash\"\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(persist_of(catalog, "a"), vec!["x"]);
        assert_eq!(persist_of(catalog, "b"), vec!["x", "y"]);
        // #749: an omitted `tools` names nothing for any tool, `shell` included.
        assert!(persist_of(catalog, "shell").is_empty());

        // A cycle is a fixed point, and the union still folds in catalog order.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"a\"\ncommand = \"a\"\ntools = [\"b\"]\npersist = [\"x\"]\n\
             [[tools]]\nname = \"b\"\ncommand = \"b\"\ntools = [\"a\"]\npersist = [\"y\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(persist_of(catalog, "a"), vec!["x", "y"]);
        assert_eq!(persist_of(catalog, "b"), vec!["x", "y"]);
    }

    // -- filesystem limits and special files ------------------------------

    #[test]
    fn a_file_at_the_size_cap_is_readable_and_one_over_fails() {
        let at_cap = Fixture::new();
        write_file(
            &at_cap.user,
            &padded_config_to(MAX_CONFIG_FILE_BYTES as usize),
        );
        assert_eq!(
            fs::metadata(&at_cap.user).unwrap().len(),
            MAX_CONFIG_FILE_BYTES
        );
        assert!(at_cap.load().is_ok());

        let over = Fixture::new();
        write_file(
            &over.user,
            &padded_config_to(MAX_CONFIG_FILE_BYTES as usize + 1),
        );
        let error = over.load().unwrap_err();
        assert!(format!("{error:#}").contains("size limit"), "{error:#}");
    }

    /// A valid config padded with comment bytes to exactly `size` bytes.
    fn padded_config_to(size: usize) -> String {
        let mut body = one_tool("t");
        assert!(body.len() < size);
        body.push_str(&"#".repeat(size - body.len() - 1));
        body.push('\n');
        assert_eq!(body.len(), size);
        body
    }

    #[test]
    fn directories_fifos_and_dangling_symlinks_fail_promptly() {
        let dir_case = Fixture::new();
        fs::create_dir_all(&dir_case.user).unwrap();
        assert!(dir_case.load().is_err());

        let fifo_case = Fixture::new();
        fs::create_dir_all(fifo_case.user.parent().unwrap()).unwrap();
        let c_path = std::ffi::CString::new(fifo_case.user.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let error = fifo_case.load().unwrap_err();
        assert!(
            format!("{error:#}").contains("not a regular file"),
            "{error:#}"
        );

        let dangling = Fixture::new();
        fs::create_dir_all(dangling.user.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/nonexistent/target", &dangling.user).unwrap();
        assert!(dangling.load().is_err());
    }

    #[test]
    fn a_symlink_to_a_regular_file_is_accepted() {
        let fixture = Fixture::new();
        let target = fixture.user.with_extension("real.toml");
        write_file(&target, &one_tool("t"));
        fs::create_dir_all(fixture.user.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &fixture.user).unwrap();
        assert!(fixture.load().is_ok());
    }

    // -- the filesystem diagnostic boundary --------------------------------

    #[test]
    fn control_bytes_in_a_project_path_are_escaped_in_every_error_chain() {
        let root = tempfile::tempdir().unwrap();
        let evil = root.path().join("proj\n\x1b[31mred");
        fs::create_dir_all(&evil).unwrap();
        fs::create_dir_all(evil.join(".agent-vm/config.toml")).unwrap();
        let paths = ConfigPaths::for_test(None, evil.join(".agent-vm/config.toml"));
        let error = load(&paths).unwrap_err();
        for rendered in [
            format!("{error}"),
            format!("{error:#}"),
            format!("{error:?}"),
        ] {
            assert!(!rendered.contains('\x1b'), "raw ESC leaked: {rendered:?}");
            assert!(
                !rendered.contains("proj\n"),
                "raw newline leaked: {rendered:?}"
            );
        }
        let rendered = format!("{error:#}");
        assert!(rendered.contains("not a regular file"), "{rendered}");
        assert!(
            rendered.contains("\\x1b"),
            "ESC should be escaped: {rendered}"
        );
        assert!(
            rendered.contains("\\x0a") || rendered.contains("proj\\x0a"),
            "{rendered}"
        );
    }

    /// **#329.** `describe_origin` is now the only place declaration errors
    /// render the path, so a hostile project path must still be escaped there
    /// (the sibling "not a regular file" test never reaches a declaration).
    #[test]
    fn control_bytes_are_escaped_in_a_declaration_error() {
        let root = tempfile::tempdir().unwrap();
        let evil = root.path().join("proj\n\x1b[31mred");
        write_file(
            &evil.join(".agent-vm/config.toml"),
            "[[tools]]\nname = \"t\"\ncommand = \"\"\n",
        );
        let paths = ConfigPaths::for_test(None, evil.join(".agent-vm/config.toml"));
        let rendered = format!("{:#}", load(&paths).unwrap_err());
        assert!(!rendered.contains('\x1b'), "raw ESC leaked: {rendered:?}");
        assert!(!rendered.contains('\n'), "raw newline leaked: {rendered:?}");
        assert!(
            rendered.contains("project config"),
            "tier missing: {rendered}"
        );
        assert!(
            rendered.contains("\\x1b"),
            "ESC should be escaped: {rendered}"
        );
        assert!(
            rendered.contains("\\x0a"),
            "newline should be escaped: {rendered}"
        );
    }

    /// Both halves of a read failure keep the measured path legible: the quoted
    /// file the message is about, and the cause text that repeats it (issue #420).
    /// `safe_io_error` covers metadata discovery, `safe_anyhow_error` the reader's
    /// cause chain; neither has another path through a test fixture.
    #[test]
    fn a_read_failure_names_its_non_ascii_path_once_per_copy() {
        let path = Path::new("/home/boger/дом/.config/agent-vm/config.toml");
        let rendered = path.display().to_string();

        let io = safe_io_error(
            "reading metadata for",
            path,
            &std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{rendered} is not a regular file"),
            ),
        )
        .to_string();
        let read = safe_anyhow_error(
            "reading",
            path,
            &anyhow::anyhow!("{rendered} is not a regular file"),
        )
        .to_string();

        for (site, message) in [("safe_io_error", io), ("safe_anyhow_error", read)] {
            assert_eq!(
                message.matches("дом").count(),
                2,
                "{site} should print both copies as themselves: {message}"
            );
            assert!(!message.contains("\\xd0"), "{site} byte-escaped: {message}");
        }
    }

    /// The sanitizers still have to do their original job: a cause carrying a
    /// newline or ESC must not end the line or reach the terminal.
    #[test]
    fn a_read_failure_cause_cannot_forge_a_line() {
        let path = Path::new("/home/boger/config.toml");
        let hostile = "x\nFORGED: config: user config /etc\u{1b}[31m";

        let io = safe_io_error(
            "reading metadata for",
            path,
            &std::io::Error::other(hostile),
        )
        .to_string();
        let read = safe_anyhow_error("reading", path, &anyhow::anyhow!(hostile)).to_string();

        for message in [io, read] {
            assert!(!message.contains('\n'), "newline survived: {message:?}");
            assert!(!message.contains('\u{1b}'), "ESC survived: {message:?}");
            assert!(message.contains("\\x0a"), "newline escaped: {message:?}");
            assert_eq!(message.lines().count(), 1, "one line: {message:?}");
        }
    }

    #[test]
    fn non_utf8_bytes_in_a_config_chosen_path_are_escaped() {
        // macOS filesystems reject invalid-UTF-8 filenames, so exercise the
        // escape policy directly. A *measured* path with the same bytes is
        // `one_line::path`'s business, which escapes them without quoting;
        // a config-chosen one is quoted and byte-escaped, so two entries that
        // differ only here cannot print alike.
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(b"proj\xff\xfe\x1b"));
        let rendered = quoted_path(&path);
        assert_eq!(rendered, "\"proj\\xff\\xfe\\x1b\"");
        assert!(!rendered.contains('\u{fffd}'));
        assert!(!rendered.contains('\x1b'));
    }

    // -- discovery ---------------------------------------------------------

    use crate::test_env;

    /// AC1/R1: the project tier is `$HOME/.config/agent-vm/projects/<64-hex>/
    /// config.toml`, derived from the command's captured project — and both
    /// tiers are unavailable without `$HOME`, with no project path at all.
    ///
    /// The digest is recomputed here from the canonical path's bytes, so a
    /// truncated id or a different hash input fails rather than agreeing with
    /// the product's own helper.
    #[test]
    fn discover_places_the_project_tier_under_home_by_project_digest() {
        use sha2::{Digest as _, Sha256};
        let mut env = test_env::guard();
        let home_dir = tempfile::tempdir().unwrap();
        let project_dir = tempfile::tempdir().unwrap();
        // The *spelled* home, not its canonical form: both tiers keep the literal
        // `$HOME` spelling in their paths and in diagnostics.
        let home = home_dir.path().to_path_buf();
        env.set_var("HOME", &home);
        let project = crate::project::ProjectDir::from_path_for_tests(project_dir.path()).unwrap();
        let paths = ConfigPaths::discover(&project).unwrap();
        assert_eq!(
            paths.user,
            Some(home.join(USER_CONFIG_RELATIVE)),
            "the user tier keeps its literal $HOME location"
        );
        let hex: String = Sha256::digest(project.path().as_os_str().as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hex.len(), 64);
        let expected = home
            .join(".config/agent-vm/projects")
            .join(&hex)
            .join("config.toml");
        assert_eq!(
            paths.project.as_ref().map(|tier| &tier.config),
            Some(&expected)
        );
        assert_eq!(paths.home, Some(home));
        assert!(
            matches!(
                paths.project.as_ref().map(|tier| &tier.route),
                Some(crate::project_config::RouteAnchor::Captured { root, .. })
                    if root == project.path()
            ),
            "discovery anchors the store route at the captured project root"
        );
        // Nothing the discovery produced lives in the project.
        assert!(
            !paths
                .project
                .as_ref()
                .unwrap()
                .config
                .starts_with(project.path()),
            "the project tier is host-managed, never in-repo"
        );

        env.remove_var("HOME");
        let paths = ConfigPaths::discover(&project).unwrap();
        assert_eq!(paths.user, None);
        assert!(paths.project.is_none(), "R2: no HOME means no project tier");
        assert_eq!(paths.home, None);
    }

    /// V8: the project tier's read policy, before any byte is decoded.
    ///
    /// Every row is a real filesystem shape, and the message is the only way a
    /// caller learns which check refused: a read that opened first, or a
    /// followed final symlink, would produce a different sentence (or a UTF-8
    /// error, or a "not a regular file").
    #[test]
    fn project_tier_rejects_symlinks_aliases_and_unsafe_files_before_reading() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        struct Fixture {
            _root: tempfile::TempDir,
            home: PathBuf,
            project: crate::project::ProjectDir,
            config: PathBuf,
        }
        impl Fixture {
            /// `cwd` is the project by default; a caller may pass `home` itself
            /// for the legitimate `cwd == $HOME` row.
            fn new() -> Self {
                Self::at(false)
            }
            fn at(home_is_project: bool) -> Self {
                let root = tempfile::tempdir().unwrap();
                let base = root.path().canonicalize().unwrap();
                let home = base.join("home");
                let checkout = if home_is_project {
                    home.clone()
                } else {
                    base.join("checkout")
                };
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
            fn store(&self) -> &Path {
                self.config.parent().unwrap()
            }
            fn write_store(&self, body: &str) {
                fs::create_dir_all(self.store()).unwrap();
                fs::write(&self.config, body).unwrap();
            }
            fn load(&self) -> Result<ConfigReport> {
                load(&ConfigPaths {
                    user: Some(self.home.join(".config/agent-vm/config.toml")),
                    project: Some(crate::project_config::ProjectTierPaths {
                        config: self.config.clone(),
                        route: crate::project_config::RouteAnchor::Captured {
                            home: self.home.clone(),
                            root: self.project.path().to_path_buf(),
                            root_id: self.project.identity(),
                        },
                    }),
                    home: Some(self.home.clone()),
                    project_root: Some(self.project.path().to_path_buf()),
                })
            }
        }

        // (a) A final symlink is refused from the open's own verdict. The target
        // holds invalid UTF-8 and then a FIFO: either would be observable as a
        // different error if the target were opened or read.
        let f = Fixture::new();
        fs::create_dir_all(f.store()).unwrap();
        let target = f.home.join("target.toml");
        fs::write(&target, b"[[tools]]\nname = \xff\n").unwrap();
        symlink(&target, &f.config).unwrap();
        let message = f.load().unwrap_err().to_string();
        assert!(
            message.contains("reached through a symbolic link"),
            "{message}"
        );
        assert!(message.contains("the project config"), "{message}");
        fs::remove_file(&f.config).unwrap();
        let fifo = f.home.join("fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        symlink(&fifo, &f.config).unwrap();
        assert!(
            f.load()
                .unwrap_err()
                .to_string()
                .contains("reached through a symbolic link")
        );

        // (b) A group-writable store directory refuses a tools-only file: the
        // project tier is measured whatever it declares.
        let f = Fixture::new();
        f.write_store("[[tools]]\nname = \"solo\"\ncommand = \"solo\"\n");
        fs::set_permissions(f.store(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(f.load().is_ok(), "a 0700 store with one link is trusted");
        fs::set_permissions(f.store(), fs::Permissions::from_mode(0o775)).unwrap();
        let message = f.load().unwrap_err().to_string();
        assert!(
            message.contains("whose directory is group- or other-writable"),
            "{message}"
        );
        assert!(
            message.contains(&crate::one_line::quoted_path(&f.config).to_string()),
            "the refusal names the file: {message}"
        );
        assert!(message.contains("the project config"), "{message}");

        // (c) `projects/<id>` symlinked into the active checkout: the store route
        // is refused before `config.toml` is opened.
        let f = Fixture::new();
        fs::create_dir_all(f.project.path().join(".agent-vm")).unwrap();
        fs::write(
            f.project.path().join(".agent-vm/config.toml"),
            "[[tools]]\nname = \"smuggled\"\n",
        )
        .unwrap();
        fs::create_dir_all(f.store().parent().unwrap()).unwrap();
        symlink(f.project.path().join(".agent-vm"), f.store()).unwrap();
        let message = f.load().unwrap_err().to_string();
        assert!(
            message.contains("project store directory reached through a symbolic link"),
            "{message}"
        );

        // (d) `projects/` symlinked to the checkout, and the whole authority
        // directory aliased into it.
        let f = Fixture::new();
        fs::create_dir_all(f.home.join(".config/agent-vm")).unwrap();
        symlink(f.project.path(), f.store().parent().unwrap()).unwrap();
        let message = f.load().unwrap_err().to_string();
        assert!(
            message.contains("projects directory reached through a symbolic link"),
            "{message}"
        );

        let f = Fixture::new();
        let evil = f.project.path().join("evil/projects");
        fs::create_dir_all(&evil).unwrap();
        fs::create_dir_all(f.home.join(".config")).unwrap();
        symlink(
            f.project.path().join("evil"),
            f.home.join(".config/agent-vm"),
        )
        .unwrap();
        // The store exists and is not itself a symlink: only the ancestor alias
        // is wrong, which is the row this asserts.
        fs::create_dir_all(f.store()).unwrap();
        let message = f.load().unwrap_err().to_string();
        assert!(
            message.contains("resolves inside the active project"),
            "{message}"
        );

        // (e) Running legitimately with `cwd == $HOME`: the store's canonical
        // path is under the project, and that is not an alias.
        let f = Fixture::at(true);
        f.write_store("[[tools]]\nname = \"hosted\"\ncommand = \"hosted\"\n");
        fs::set_permissions(f.store(), fs::Permissions::from_mode(0o700)).unwrap();
        let report = f.load().expect("cwd == $HOME is a legitimate run");
        assert_eq!(
            report.project().status(),
            &TierStatus::Found { declared_tools: 1 }
        );

        // (f) The user tier keeps ADR-0040's dotfile compatibility: a
        // tools-only file reached through a symlink still loads.
        let f = Fixture::new();
        let user = f.home.join(".config/agent-vm/config.toml");
        fs::create_dir_all(user.parent().unwrap()).unwrap();
        fs::write(
            f.home.join("dotfile.toml"),
            "[[tools]]\nname = \"dotty\"\ncommand = \"dotty\"\n",
        )
        .unwrap();
        symlink(f.home.join("dotfile.toml"), &user).unwrap();
        let report = f.load().expect("a tools-only symlinked user file loads");
        assert_eq!(
            report.user().status(),
            &TierStatus::Found { declared_tools: 1 }
        );
        assert!(!report.declares_no_tools());
    }

    /// One project store on a captured route, for §1.7.1's route table: a real
    /// `$HOME` beside a real checkout, the store path the route names, and the
    /// private read the table grades.
    ///
    /// Every permission row chmods a level the tree cannot be listed through, so
    /// `Drop` restores the levels before the tempdir removes itself.
    struct RouteTable {
        _root: tempfile::TempDir,
        home: PathBuf,
        project: crate::project::ProjectDir,
        config: PathBuf,
    }

    impl RouteTable {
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

        fn checkout(&self) -> &Path {
            self.project.path()
        }

        fn config(&self) -> &Path {
            &self.config
        }

        fn store(&self) -> &Path {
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

        /// `config: `<the file>`: ` — the frame every §1.7 route sentence shares.
        fn framed(&self) -> String {
            format!("config: {}: ", crate::one_line::quoted_path(&self.config))
        }

        fn tier(&self) -> crate::project_config::ProjectTierPaths {
            crate::project_config::ProjectTierPaths {
                config: self.config.clone(),
                route: crate::project_config::RouteAnchor::Captured {
                    home: self.home.clone(),
                    root: self.project.path().to_path_buf(),
                    root_id: self.project.identity(),
                },
            }
        }

        /// The load's own read: every route, authority and bound check, no decode.
        fn read(&self) -> Result<Option<VerifiedBytes>> {
            read_verified_bytes(&self.tier(), None)
        }

        fn error(&self) -> String {
            format!("{:#}", self.read().expect_err("the load must refuse"))
        }

        fn bytes(&self) -> Vec<u8> {
            self.read()
                .expect("the load must succeed")
                .expect("a config file")
                .1
        }

        fn mkdir(&self, path: &Path, mode: u32) -> &Self {
            use std::os::unix::fs::PermissionsExt as _;
            fs::create_dir_all(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
            self
        }

        /// The whole route with a `0700` store and a `0600` file.
        fn healthy(&self, body: &str) -> &Self {
            self.write(0o700, 0o600, body)
        }

        fn write(&self, store_mode: u32, file_mode: u32, body: &str) -> &Self {
            use std::os::unix::fs::PermissionsExt as _;
            self.mkdir(&self.dotconfig(), 0o700);
            self.mkdir(&self.agent_vm(), 0o700);
            self.mkdir(&self.projects(), 0o700);
            self.mkdir(self.store(), store_mode);
            fs::write(&self.config, body).unwrap();
            fs::set_permissions(&self.config, fs::Permissions::from_mode(file_mode)).unwrap();
            self
        }

        /// The route down to the store, and nothing inside it.
        fn store_only(&self, store_mode: u32) -> &Self {
            self.mkdir(&self.dotconfig(), 0o700);
            self.mkdir(&self.agent_vm(), 0o700);
            self.mkdir(&self.projects(), 0o700);
            self.mkdir(self.store(), store_mode)
        }
    }

    impl Drop for RouteTable {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt as _;
            for level in [
                &self.home,
                &self.dotconfig(),
                &self.agent_vm(),
                &self.projects(),
                &self.config,
            ] {
                let _ = fs::set_permissions(level, fs::Permissions::from_mode(0o700));
            }
        }
    }

    /// §1.7.1's route table, over the private read the load performs
    /// (`read_verified_bytes`): the route, the alias rule, the `config.toml` stat and
    /// open, the post-open authority measurement and the bound. Rows 1–9, 11, 12 and
    /// 14–21 each carry one named fixture and assert HEAD's outcome for that row: the
    /// exact `{:#}` sentence, built from the fixture's own paths and errno displays so
    /// Linux and macOS agree, or the absence the row states.
    ///
    /// Row 13 ("present, then gone before the open") is a race with no seam at HEAD, so
    /// it carries no fixture. Row 10 ("the store's canonical path cannot be computed")
    /// needs `canonicalize` to fail for a directory the walk already opened, which no
    /// stable mode does, so it carries no fixture either: its sentence is rendered in
    /// `an_unresolvable_store_path_renders_the_unresolvable_refusal`. A8: this test
    /// passes on the phase's predecessor and after it (#863 Phase 2).
    #[test]
    fn project_config_load_matches_the_route_table() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        const THROUGH_SYMLINK: &str = "the project config requires config.toml to be a regular \
file, but it is reached through a symbolic link; its target may be writable by a guest or \
project, so review the project config before trusting the file";
        const DIR_WRITABLE: &str = "the project config refuses a config.toml whose directory is \
group- or other-writable; a guest or another account may be able to replace the file, so \
review the project config before trusting it";
        const FILE_WRITABLE: &str = "the project config refuses a group- or other-writable \
config.toml; a guest or another account may have written its project config, so review the \
project config before trusting the file (fixing the mode does not establish authorship)";

        if crate::host_paths::current_euid() == 0 {
            eprintln!(
                "route table fixture NOT RUN: running as root, so permission rows do not hold"
            );
            return;
        }
        let q = |path: &Path| crate::one_line::quoted_path(path).to_string();
        let kind =
            |code: std::ffi::c_int| std::io::Error::from_raw_os_error(code).kind().to_string();
        let errno = |code: std::ffi::c_int| std::io::Error::from_raw_os_error(code).to_string();

        // Row 1: a missing level, or a dangling `.config` link, is absent.
        let f = RouteTable::new();
        assert!(f.read().unwrap().is_none(), "no .config at all is absent");
        f.mkdir(&f.dotconfig(), 0o700);
        assert!(
            f.read().unwrap().is_none(),
            "no agent-vm directory is absent"
        );
        f.mkdir(&f.agent_vm(), 0o700);
        assert!(
            f.read().unwrap().is_none(),
            "no projects directory is absent"
        );
        f.mkdir(&f.projects(), 0o700);
        assert!(f.read().unwrap().is_none(), "no store is absent");
        f.mkdir(f.store(), 0o700);
        assert!(f.read().unwrap().is_none(), "no config.toml is absent");
        let f = RouteTable::new();
        fs::create_dir_all(f.dotconfig().parent().unwrap()).unwrap();
        symlink(f.home.join("nowhere"), f.dotconfig()).unwrap();
        assert!(
            f.read().unwrap().is_none(),
            "a dangling .config link is absent"
        );

        // Row 2: a route level that is not a directory, loops, or is not
        // searchable. The level is opened before every later check.
        let f = RouteTable::new();
        fs::write(f.dotconfig(), b"not a directory").unwrap();
        assert_eq!(
            f.error(),
            format!(
                "{}reading metadata for {}: {}",
                f.framed(),
                q(&f.projects()),
                kind(libc::ENOTDIR)
            )
        );
        let f = RouteTable::new();
        fs::create_dir_all(f.dotconfig().parent().unwrap()).unwrap();
        symlink(f.dotconfig(), f.dotconfig()).unwrap();
        assert_eq!(
            f.error(),
            format!(
                "{}reading metadata for {}: {}",
                f.framed(),
                q(&f.projects()),
                kind(libc::ELOOP)
            )
        );
        let f = RouteTable::new();
        f.mkdir(&f.dotconfig(), 0o600);
        assert_eq!(
            f.error(),
            format!(
                "{}reading metadata for {}: {}",
                f.framed(),
                q(&f.projects()),
                kind(libc::EACCES)
            )
        );

        // Row 3: `projects` is a symbolic link.
        let f = RouteTable::new();
        let elsewhere = f.home.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        f.mkdir(&f.agent_vm(), 0o700);
        symlink(&elsewhere, f.projects()).unwrap();
        assert_eq!(
            f.error(),
            format!(
                "{}the project config refuses a projects directory reached through a symbolic link",
                f.framed()
            )
        );

        // Row 4: `projects` exists but cannot be opened as a directory.
        let f = RouteTable::new();
        f.mkdir(&f.agent_vm(), 0o700);
        fs::write(f.projects(), b"not a directory").unwrap();
        assert_eq!(
            f.error(),
            format!(
                "{}opening {}: {}",
                f.framed(),
                q(&f.projects()),
                errno(libc::ENOTDIR)
            )
        );
        let f = RouteTable::new();
        f.mkdir(&f.agent_vm(), 0o700);
        let fifo = std::ffi::CString::new(f.projects().as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(
            f.error(),
            format!(
                "{}opening {}: {}",
                f.framed(),
                q(&f.projects()),
                errno(libc::ENOTDIR)
            )
        );
        let f = RouteTable::new();
        f.mkdir(&f.projects(), 0o100);
        assert_eq!(
            f.error(),
            format!(
                "{}opening {}: {}",
                f.framed(),
                q(&f.projects()),
                errno(libc::EACCES)
            )
        );

        // Row 5: `projects` fails the directory authority rule.
        let f = RouteTable::new();
        f.mkdir(&f.projects(), 0o770);
        assert_eq!(
            f.error(),
            format!(
                "{}the project config refuses a projects directory that is in a group- or other-writable directory; make it owned by you and not group- or other-writable",
                f.framed()
            )
        );

        // Row 6: the store is missing.
        let f = RouteTable::new();
        f.mkdir(&f.projects(), 0o700);
        assert!(f.read().unwrap().is_none(), "a missing store is absent");

        // Row 7: `projects` is not searchable, so the store cannot be stated.
        let f = RouteTable::new();
        f.store_only(0o700);
        f.mkdir(&f.projects(), 0o600);
        assert_eq!(
            f.error(),
            format!(
                "{}reading metadata for {}: {}",
                f.framed(),
                q(f.store()),
                kind(libc::EACCES)
            )
        );

        // Row 8: the store is a symbolic link.
        let f = RouteTable::new();
        f.store_only(0o700);
        let elsewhere = f.home.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::remove_dir(f.store()).unwrap();
        symlink(&elsewhere, f.store()).unwrap();
        assert_eq!(
            f.error(),
            format!(
                "{}the project config refuses a project store directory reached through a symbolic link",
                f.framed()
            )
        );

        // Row 9: the store's canonical path lands inside the active project.
        let f = RouteTable::new();
        let evil = f.checkout().join("evil/projects");
        fs::create_dir_all(&evil).unwrap();
        fs::create_dir_all(f.dotconfig()).unwrap();
        symlink(f.checkout().join("evil"), f.agent_vm()).unwrap();
        f.mkdir(f.store(), 0o700);
        assert_eq!(
            f.error(),
            format!(
                "{}the project config refuses a store directory that resolves inside the active project",
                f.framed()
            )
        );

        // Row 10 (the store's canonical path cannot be computed) needs `canonicalize`
        // to fail for a directory the walk has already opened, which no stable mode
        // does: like row 13 it needs a race, so no fixture is built here. Its sentence
        // is rendered in `an_unresolvable_store_path_renders_the_unresolvable_refusal`,
        // because that test names a type the predecessor does not have and this one
        // must compile there.

        // Row 11: the store is not a directory, or is not searchable by its
        // owner. Both are this read's `config.toml` stat once the store is the
        // name it should be.
        let f = RouteTable::new();
        f.mkdir(&f.projects(), 0o700);
        fs::write(f.store(), b"not a directory").unwrap();
        assert_eq!(
            f.error(),
            format!(
                "config: reading metadata for {}: {}",
                q(f.config()),
                errno(libc::ENOTDIR)
            )
        );
        let f = RouteTable::new();
        f.store_only(0o600);
        assert_eq!(
            f.error(),
            format!(
                "config: reading metadata for {}: {}",
                q(f.config()),
                errno(libc::EACCES)
            )
        );

        // Row 12: `config.toml` is missing.
        let f = RouteTable::new();
        f.store_only(0o700);
        assert!(f.read().unwrap().is_none(), "a missing file is absent");

        // Row 13 is a race with no seam at HEAD: the `statat` stays before the
        // open (Phase 9 audits that order), so no fixture is built here.

        // Row 14: `config.toml` is a symbolic link, store trusted.
        let f = RouteTable::new();
        f.store_only(0o700);
        let target = f.home.join("target.toml");
        fs::write(&target, b"[[tools]]\nname = \"t\"\n").unwrap();
        symlink(&target, f.config()).unwrap();
        assert_eq!(f.error(), format!("{}{THROUGH_SYMLINK}", f.framed()));

        // Row 15: the same link over a store that fails authority: the store's
        // refusal is reported, as HEAD's `verify_project` reported it.
        let f = RouteTable::new();
        f.store_only(0o770);
        let target = f.home.join("target.toml");
        fs::write(&target, b"[[tools]]\nname = \"t\"\n").unwrap();
        symlink(&target, f.config()).unwrap();
        assert_eq!(f.error(), format!("{}{DIR_WRITABLE}", f.framed()));

        // Row 16: `config.toml` is not a regular file (a directory, then a FIFO).
        let f = RouteTable::new();
        f.store_only(0o700);
        fs::create_dir(f.config()).unwrap();
        fs::set_permissions(f.config(), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            f.error(),
            format!(
                "config: reading {}: {} is not a regular file",
                q(f.config()),
                crate::one_line::path(f.config())
            )
        );
        let f = RouteTable::new();
        f.store_only(0o700);
        let fifo = std::ffi::CString::new(f.config().as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(
            f.error(),
            format!(
                "config: reading {}: {} is not a regular file",
                q(f.config()),
                crate::one_line::path(f.config())
            )
        );

        // Row 17: `config.toml` cannot be opened (no owner read).
        let f = RouteTable::new();
        f.write(0o700, 0o200, "image = \"debian\"\n");
        assert_eq!(
            f.error(),
            format!(
                "config: reading {}: opening {}: {}",
                q(f.config()),
                crate::one_line::path(f.config()),
                errno(libc::EACCES)
            )
        );

        // Row 18: the store fails authority over a regular `config.toml`.
        let f = RouteTable::new();
        f.write(0o770, 0o600, "image = \"debian\"\n");
        assert_eq!(f.error(), format!("{}{DIR_WRITABLE}", f.framed()));

        // Row 19: the file fails authority (group-writable, then hard links).
        let f = RouteTable::new();
        f.write(0o700, 0o664, "image = \"debian\"\n");
        assert_eq!(f.error(), format!("{}{FILE_WRITABLE}", f.framed()));
        let f = RouteTable::new();
        f.healthy("image = \"debian\"\n");
        fs::hard_link(f.config(), f.home.join("second-name.toml")).unwrap();
        assert_eq!(
            f.error(),
            format!(
                "{}the project config refuses a config.toml with 2 hard links; another name for it may be guest- or project-writable, so review the project config before trusting the file",
                f.framed()
            )
        );

        // Row 20: larger than `MAX_CONFIG_FILE_BYTES`.
        let f = RouteTable::new();
        f.healthy(&" ".repeat(usize::try_from(MAX_CONFIG_FILE_BYTES).unwrap() + 1));
        assert_eq!(
            f.error(),
            format!(
                "config: reading {}: {} exceeds its size limit",
                q(f.config()),
                crate::one_line::path(f.config())
            )
        );

        // Row 21: the store fails authority and `config.toml` is missing: the
        // store is judged only with a file, so the absence wins.
        let f = RouteTable::new();
        f.store_only(0o770);
        assert!(
            f.read().unwrap().is_none(),
            "a store authority fault over a missing file is still absent"
        );

        // The S03 positives: a read-only store still loads a readable file, and
        // a read-only `projects/` or `agent-vm` over a missing store creates
        // nothing.
        let f = RouteTable::new();
        f.healthy("image = \"debian\"\n");
        f.mkdir(f.store(), 0o500);
        assert_eq!(f.bytes(), b"image = \"debian\"\n");
        let f = RouteTable::new();
        f.store_only(0o700);
        fs::remove_dir(f.store()).unwrap();
        f.mkdir(&f.projects(), 0o500);
        assert!(f.read().unwrap().is_none());
        assert_eq!(fs::read_dir(f.projects()).unwrap().count(), 0);
        let f = RouteTable::new();
        f.mkdir(&f.agent_vm(), 0o700);
        f.mkdir(&f.agent_vm(), 0o500);
        assert!(f.read().unwrap().is_none());
        assert_eq!(fs::read_dir(f.agent_vm()).unwrap().count(), 0);
    }

    /// N1 (#863 §1.4, §1.7.6 S1): a route directory the owner can search but not
    /// read is refused where HEAD proceeded. A7: fails on the predecessor
    /// (HEAD loads the healthy file) and passes on this tree.
    #[test]
    fn a_dotconfig_the_owner_can_search_but_not_read_refuses_the_load() {
        if crate::host_paths::current_euid() == 0 {
            eprintln!(
                "route table fixture NOT RUN: running as root, so permission rows do not hold"
            );
            return;
        }
        let f = RouteTable::new();
        f.healthy("image = \"debian\"\n");
        assert_eq!(f.bytes(), b"image = \"debian\"\n");
        f.mkdir(&f.dotconfig(), 0o100);
        assert_eq!(
            f.error(),
            format!(
                "{}reading metadata for {}: {}",
                f.framed(),
                crate::one_line::quoted_path(&f.projects()),
                std::io::ErrorKind::PermissionDenied
            )
        );
        f.mkdir(&f.dotconfig(), 0o755);
    }

    /// N1 (#863 §1.4, §1.7.6 S1–S3): the Inspect walk opens a route level before
    /// HEAD's later checks, so its refusal pre-empts every fault and every
    /// absence below that level; the alias rule still runs before the store's own
    /// authority judgement. A7: fails on the predecessor and passes on this tree.
    #[test]
    fn stable_n1_precedence_matches_the_table() {
        use std::os::unix::fs::symlink;

        if crate::host_paths::current_euid() == 0 {
            eprintln!(
                "route table fixture NOT RUN: running as root, so permission rows do not hold"
            );
            return;
        }
        let q = |path: &Path| crate::one_line::quoted_path(path).to_string();
        let row_two = |f: &RouteTable| {
            format!(
                "{}reading metadata for {}: {}",
                f.framed(),
                q(&f.projects()),
                std::io::ErrorKind::PermissionDenied
            )
        };

        // S1 (i): a search-only `.config` over a missing `projects/`, where HEAD
        // reported the absent config.
        let f = RouteTable::new();
        f.mkdir(&f.dotconfig(), 0o100);
        assert_eq!(f.error(), row_two(&f));

        // S1 (ii): over a symlinked `projects/`, where HEAD reported row 3.
        let f = RouteTable::new();
        let elsewhere = f.home.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        f.mkdir(&f.agent_vm(), 0o700);
        symlink(&elsewhere, f.projects()).unwrap();
        f.mkdir(&f.dotconfig(), 0o100);
        assert_eq!(f.error(), row_two(&f));

        // S1 (iii): over a group-writable store with a regular file, where HEAD
        // reported row 18's directory-authority refusal.
        let f = RouteTable::new();
        f.write(0o770, 0o600, "image = \"debian\"\n");
        f.mkdir(&f.dotconfig(), 0o100);
        assert_eq!(f.error(), row_two(&f));

        // S2 (i): a search-only store over a readable regular file, where HEAD
        // reported row 18's authority refusal.
        let f = RouteTable::new();
        f.healthy("image = \"debian\"\n");
        f.mkdir(f.store(), 0o120);
        assert_eq!(
            f.error(),
            format!(
                "config: reading metadata for {}: {}",
                q(f.config()),
                std::io::Error::from_raw_os_error(libc::EACCES)
            )
        );

        // S2 (ii): a search-only store over a missing `config.toml`, where HEAD
        // reported the absent config.
        let f = RouteTable::new();
        f.store_only(0o100);
        assert_eq!(
            f.error(),
            format!(
                "config: reading metadata for {}: {}",
                q(f.config()),
                std::io::Error::from_raw_os_error(libc::EACCES)
            )
        );

        // S3: a search-only store reached through a checkout alias still reports
        // row 9, because the alias check runs before the store is measured.
        let f = RouteTable::new();
        let evil = f.checkout().join("evil/projects");
        fs::create_dir_all(&evil).unwrap();
        fs::create_dir_all(f.dotconfig()).unwrap();
        symlink(f.checkout().join("evil"), f.agent_vm()).unwrap();
        f.mkdir(f.store(), 0o100);
        assert_eq!(
            f.error(),
            format!(
                "{}the project config refuses a store directory that resolves inside the active project",
                f.framed()
            )
        );
    }

    /// §1.7.1 row 10: the store's canonical path cannot be computed. No stable
    /// fixture can make `canonicalize` fail for a store the walk has already opened
    /// (like row 13, it needs a race), so the row's sentence is asserted on the
    /// refusal value that words it.
    ///
    /// Its own test, not a row of `project_config_load_matches_the_route_table`: it
    /// names this phase's `ProjectRouteRefusal`, and that test must compile unchanged
    /// on the phase's predecessor (A8).
    #[test]
    fn an_unresolvable_store_path_renders_the_unresolvable_refusal() {
        let f = RouteTable::new();
        assert_eq!(
            format!(
                "{:#}",
                crate::project_config::ProjectRouteRefusal::Unresolvable(
                    std::io::ErrorKind::PermissionDenied
                )
                .into_error(f.config())
            ),
            format!(
                "{}resolving project store directory failed ({:?})",
                f.framed(),
                std::io::ErrorKind::PermissionDenied
            )
        );
    }

    // -- properties --------------------------------------------------------

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]

        /// Generated unique vs overlapping names: the result is exactly the
        /// user order followed by project-only names, and every overlap keeps
        /// the user's definition.
        #[test]
        fn merge_order_and_precedence_are_exact(
            user_names in proptest::collection::vec("[a-z]{1,6}", 0..5),
            project_names in proptest::collection::vec("[a-z]{1,6}", 0..5),
        ) {
            let unique_user = dedupe(user_names);
            let unique_project = dedupe(project_names);
            // Both empty leaves only the `shell` fallback, a different path
            // than the merge this property characterizes.
            proptest::prop_assume!(!(unique_user.is_empty() && unique_project.is_empty()));

            let user_body: String = unique_user.iter().map(|name| format!("[[tools]]\nname = \"{name}\"\ncommand = \"user-{name}\"\n")).collect();
            let project_body: String = unique_project.iter().map(|name| format!("[[tools]]\nname = \"{name}\"\ncommand = \"proj-{name}\"\n")).collect();

            let fixture = Fixture::new();
            fixture.user(&user_body).project(&project_body);
            let report = fixture.load().unwrap();

            // Arena order is every user declaration (qualified when a project
            // definition shadows it), then every project declaration (#749).
            let mut expected: Vec<String> = unique_user
                .iter()
                .map(|name| {
                    if unique_project.contains(name) {
                        format!("home:{name}")
                    } else {
                        name.clone()
                    }
                })
                .collect();
            expected.extend(unique_project.iter().cloned());
            let actual: Vec<String> = report.declarations().labels().map(str::to_owned).collect();
            proptest::prop_assert_eq!(actual, expected);

            // Every overlap keeps both definitions: the project's owns the bare
            // name, the user's is still reachable and still its own.
            let catalog = report.catalog().unwrap();
            for name in &unique_user {
                if unique_project.contains(name) {
                    proptest::prop_assert_eq!(
                        entry_of(catalog, name).tool().command(),
                        &format!("proj-{name}")
                    );
                    proptest::prop_assert_eq!(
                        entry_of(catalog, &format!("home:{name}")).tool().command(),
                        &format!("user-{name}")
                    );
                }
            }
        }

        /// Two identical declarations do not dedupe (#749): the project wins the
        /// bare name, the user's keeps `home:<name>`, and identical definitions
        /// raise no shadow warning.
        #[test]
        fn duplicating_a_catalog_across_tiers_yields_two_labels(
            names in proptest::collection::vec("[a-z]{1,6}", 1..5),
        ) {
            let unique = dedupe(names);
            let body: String = unique.iter().map(|name| format!("[[tools]]\nname = \"{name}\"\ncommand = \"{name}\"\n")).collect();
            let fixture = Fixture::new();
            fixture.user(&body).project(&body);
            let report = fixture.load().unwrap();
            let mut expected: Vec<String> =
                unique.iter().map(|name| format!("home:{name}")).collect();
            expected.extend(unique.iter().cloned());
            let actual: Vec<String> = report.declarations().labels().map(str::to_owned).collect();
            proptest::prop_assert_eq!(actual, expected);
            proptest::prop_assert!(report.conflicts().is_empty());
        }

        /// Normalized persist identity is invariant under harmless `./` and
        /// separator spellings.
        #[test]
        fn persist_normalization_is_invariant(
            first in "[a-z]{1,5}",
            second in "[a-z]{1,5}",
        ) {
            let spellings = [
                format!("{first}/{second}"),
                format!("./{first}/{second}/"),
                format!("{first}//{second}"),
                format!("{first}/{second}"),
            ];
            let normalized: Vec<_> = spellings.iter().map(|s| normalize_persist(s).unwrap()).collect();
            for path in &normalized {
                proptest::prop_assert_eq!(path, &normalized[0]);
            }
        }

        /// **T7.1 / T7.4.** Every generated catalog resolves (termination,
        /// including the self-edges and cycles unconstrained indices produce)
        /// and `credentials(t) ⊆ provisioning(t)` for every tool.
        #[test]
        fn credentials_are_a_subset_of_provisioning_and_resolution_terminates(
            specs in proptest::collection::vec(
                (
                    proptest::collection::vec(0u8..4, 0..3),
                    proptest::collection::vec(0usize..5, 0..3),
                ),
                1..5,
            ),
        ) {
            let report = single_file_report(&specs);
            let catalog = report.catalog().unwrap();
            for (index, (credentials, _edges)) in specs.iter().enumerate() {
                let provisioned = provisioned_set(catalog, &format!("t{index}"));
                for credential in credentials {
                    let provider = provider_from_u8(*credential);
                    proptest::prop_assert!(
                        provisioned.contains(&provider),
                        "t{index} lost {provider:?}"
                    );
                }
            }
        }

        /// **T7.2.** Adding a `tools` edge `t0 → t{target}` never shrinks `t0`'s
        /// provisioning set, and the result is a superset of the target's.
        #[test]
        fn adding_a_tools_edge_never_shrinks_provisioning(
            specs in proptest::collection::vec(
                (
                    proptest::collection::vec(0u8..4, 0..3),
                    proptest::collection::vec(0usize..5, 0..3),
                ),
                1..5,
            ),
            target in 0usize..5,
        ) {
            let n = specs.len();
            let target = target % n;
            let before_report = single_file_report(&specs);
            let before = before_report.catalog().unwrap();
            let mut extended = specs.clone();
            extended[0].1.push(target);
            let after_report = single_file_report(&extended);
            let after = after_report.catalog().unwrap();
            let before_set = provisioned_set(before, "t0");
            let after_set = provisioned_set(after, "t0");
            proptest::prop_assert!(after_set.is_superset(&before_set));
            let target_set = provisioned_set(after, &format!("t{target}"));
            proptest::prop_assert!(after_set.is_superset(&target_set));
        }

        /// **T7.3.** With every generated tool in one file, a tool whose `tools`
        /// list names the whole file provisions the union of that file's
        /// `credentials` — an independent re-derivation that never walks the
        /// closure — and a `default_tools` list naming the same tools agrees with
        /// it. (#749 retired the `["*"]` shorthand; the list is now spelled out,
        /// which is what the retired spelling meant.)
        #[test]
        fn a_single_file_closure_provisions_the_whole_files_credentials(
            creds in proptest::collection::vec(proptest::collection::vec(0u8..4, 0..3), 2..5),
        ) {
            let every: Vec<String> = (0..creds.len())
                .map(|index| {
                    let name = if index == 0 {
                        "shell".to_string()
                    } else {
                        format!("t{index}")
                    };
                    format!("\"{name}\"")
                })
                .collect();
            let mut body = format!("default_tools = [{}]\n", every.join(", "));
            for (index, credentials) in creds.iter().enumerate() {
                let name = if index == 0 {
                    "shell".to_string()
                } else {
                    format!("t{index}")
                };
                body.push_str("[[tools]]\n");
                body.push_str(&format!("name = \"{name}\"\ncommand = \"{name}\"\n"));
                if !credentials.is_empty() {
                    let names: Vec<String> = credentials
                        .iter()
                        .map(|c| format!("\"{}\"", provider_from_u8(*c).config_name()))
                        .collect();
                    body.push_str(&format!("credentials = [{}]\n", names.join(", ")));
                }
                if index == 1 {
                    body.push_str(&format!("tools = [{}]\n", every.join(", ")));
                }
            }
            let fixture = Fixture::new();
            fixture.user(&body);
            let loaded_report = fixture.load().unwrap();
            let catalog = loaded_report.catalog().unwrap();
            let union: BTreeSet<CredentialProvider> = creds
                .iter()
                .flatten()
                .map(|credential| provider_from_u8(*credential))
                .collect();
            proptest::prop_assert_eq!(provisioned_set(catalog, "shell"), union.clone());
            proptest::prop_assert_eq!(provisioned_set(catalog, "t1"), union);
        }

        /// **P1.** The scoped fixed point against an independent
        /// relation-saturation oracle. The generator duplicates every name across
        /// the tiers and may point any edge at a same-named definition, so a
        /// bare-name index, a winners-only arena, a wildcard over visible verbs,
        /// a shallow fold or a duplicate contribution through a cycle all change
        /// the result.
        #[test]
        fn scoped_fixed_point_matches_a_saturation_oracle(
            user in proptest::collection::vec(generated_definition(), 1..5),
            project in proptest::collection::vec(generated_definition(), 0..5),
        ) {
            let user: Vec<GeneratedDefinition> = user.into_iter().collect();
            let project: Vec<GeneratedDefinition> = project.into_iter().collect();
            let fixture = Fixture::new();
            fixture.user(&render_tier('u', &user));
            if !project.is_empty() {
                fixture.project(&render_tier('p', &project));
            }
            let loaded_report = fixture.load().unwrap();
            let catalog = loaded_report.catalog().unwrap();

            let user_reach = saturation_reach(&user);
            let project_reach = saturation_reach(&project);

            // The project's definitions own every bare name they declare, so a
            // user definition of the same name is listed as `home:<name>` (#749).
            let mut verbs: Vec<String> = (0..user.len())
                .map(|index| {
                    if index < project.len() {
                        format!("home:t{index}")
                    } else {
                        format!("t{index}")
                    }
                })
                .collect();
            for index in 0..project.len() {
                verbs.push(format!("t{index}"));
            }
            verbs.push("shell".to_string());
            proptest::prop_assert_eq!(verbs_of(catalog), verbs);

            for (index, reach) in user_reach.iter().enumerate() {
                let name = if index < project.len() {
                    format!("home:t{index}")
                } else {
                    format!("t{index}")
                };
                let (providers, names, persist) = expected_facets('u', &user, reach);
                proptest::prop_assert_eq!(
                    provisioned_set(catalog, &name),
                    providers,
                    "user {}",
                    name
                );
                proptest::prop_assert_eq!(
                    names_of(catalog, &name).into_iter().collect::<BTreeSet<_>>(),
                    names,
                    "user {} requested names",
                    name
                );
                proptest::prop_assert_eq!(persist_of(catalog, &name), persist, "user {}", name);
            }
            for (index, reach) in project_reach.iter().enumerate() {
                let name = format!("t{index}");
                let (providers, names, persist) = expected_facets('p', &project, reach);
                proptest::prop_assert_eq!(
                    provisioned_set(catalog, &name),
                    providers,
                    "project {}",
                    name
                );
                proptest::prop_assert_eq!(
                    names_of(catalog, &name).into_iter().collect::<BTreeSet<_>>(),
                    names,
                    "project {} requested names",
                    name
                );
                proptest::prop_assert_eq!(persist_of(catalog, &name), persist, "project {}", name);
            }
        }

        /// **P2.** Arbitrary user definitions that shadow *every* project dependency
        /// name cannot change a still-winning project root's facets, and a user
        /// wildcard reaches only this tier's definitions.
        #[test]
        fn shadowing_project_names_cannot_change_a_winning_project_root(
            dependencies in proptest::collection::vec(
                (
                    proptest::collection::vec(0u8..4, 0..3),
                    proptest::collection::vec(0usize..4, 0..3),
                ),
                1..5,
            ),
            first_user in proptest::collection::vec(0u8..4, 0..3),
            second_user in proptest::collection::vec(0u8..4, 0..3),
        ) {
            // `t0..t{n-1}` are the dependencies; `t{n}` is the root that names the
            // first one. Every user definition shadows one dependency name, and the
            // root's own name stays free, so the project root stays a verb.
            let n = dependencies.len();
            let mut project: Vec<GeneratedDefinition> = dependencies
                .iter()
                .map(|(providers, edges)| GeneratedDefinition {
                    providers: providers.clone(),
                    edges: edges.iter().map(|edge| edge % (n + 1)).collect(),
                    wildcard: false,
                })
                .collect();
            project.push(GeneratedDefinition {
                providers: Vec::new(),
                edges: vec![0],
                wildcard: false,
            });
            let root_name = format!("t{n}");
            let project_body = render_tier('p', &project);
            let root_reach = saturation_reach(&project)[n].clone();
            let expected = expected_facets('p', &project, &root_reach);

            for (variant, credentials, wildcard) in [
                ("plain", &first_user, false),
                ("wildcard", &second_user, true),
            ] {
                let user: Vec<GeneratedDefinition> = (0..n)
                    .map(|index| GeneratedDefinition {
                        providers: credentials.clone(),
                        edges: vec![0],
                        // One variant makes the first user definition a wildcard, so
                        // the check also proves the wildcard cannot reach the other
                        // tier even when it covers this one.
                        wildcard: wildcard && index == 0,
                    })
                    .collect();
                let fixture = Fixture::new();
                fixture
                    .user(&render_tier('u', &user))
                    .project(&project_body);
                let loaded_report = fixture.load().unwrap();
                let catalog = loaded_report.catalog().unwrap();
                proptest::prop_assert_eq!(
                    provisioned_set(catalog, &root_name),
                    expected.0.clone(),
                    "{} providers",
                    variant
                );
                proptest::prop_assert_eq!(
                    names_of(catalog, &root_name)
                        .into_iter()
                        .collect::<BTreeSet<_>>(),
                    expected.1.clone(),
                    "{} names",
                    variant
                );
                proptest::prop_assert_eq!(
                    persist_of(catalog, &root_name),
                    expected.2.clone(),
                    "{} paths",
                    variant
                );
                if wildcard {
                    let (providers, _, persist) =
                        expected_facets('u', &user, &saturation_reach(&user)[0]);
                    // The project owns the bare `t0`; the user's is `home:t0`.
                    proptest::prop_assert_eq!(provisioned_set(catalog, "home:t0"), providers);
                    proptest::prop_assert_eq!(persist_of(catalog, "home:t0"), persist);
                }
            }
        }

        /// **P2b.** A declared `shell`'s omitted `tools` is the same empty list
        /// as an explicit `[]`, so its facets are its own declaration's only. A
        /// project declaration of the same name is a shadowed target the user
        /// shell does not reach.
        #[test]
        fn a_declared_shell_provisions_only_its_own_list(
            credentials in proptest::collection::vec(proptest::collection::vec(0u8..4, 0..3), 2..5),
            empty in proptest::bool::ANY,
        ) {
            let mut body = String::new();
            for (index, providers) in credentials.iter().enumerate() {
                let name = if index == 0 {
                    "shell".to_string()
                } else {
                    format!("t{index}")
                };
                body.push_str(&format!(
                    "[[tools]]\nname = \"{name}\"\ncommand = \"{name}\"\npersist = [\"u-path-{index}\"]\n"
                ));
                if index == 0 && empty {
                    body.push_str("tools = []\n");
                }
                let names: Vec<String> = providers
                    .iter()
                    .map(|provider| format!("\"{}\"", provider_from_u8(*provider).config_name()))
                    .collect();
                if !names.is_empty() {
                    body.push_str(&format!("credentials = [{}]\n", names.join(", ")));
                }
            }
            let fixture = Fixture::new();
            fixture
                .user(&body)
                .project("[[tools]]\nname = \"sibling\"\ncommand = \"project-sibling\"\ncredentials = [\"copilot\"]\npersist = [\"p-path-0\"]\n");
            let loaded_report = fixture.load().unwrap();
            let catalog = loaded_report.catalog().unwrap();

            // #749: an omitted `tools` and `tools = []` are the same empty list,
            // so the shell's own facets are exactly its own declaration's — no
            // sibling's, no other tier's — whichever spelling the generator took.
            let _ = empty;
            let mut provisioned = BTreeSet::new();
            for provider in &credentials[0] {
                provisioned.insert(provider_from_u8(*provider));
            }
            // E3: a user-declared `shell` is qualified, so its own facets are read
            // at `home:shell` and the bare verb is the shipped fallback.
            proptest::prop_assert_eq!(provisioned_set(catalog, "home:shell"), provisioned);
            proptest::prop_assert_eq!(persist_of(catalog, "home:shell"), vec!["u-path-0"]);
            proptest::prop_assert!(catalog.has_shell_fallback());
        }

        /// **P3.** A locally absent target that only the other tier declares is a
        /// config error, never an empty success or that other definition's facets.
        /// Redeclaring the target and its local graph in the referencing tier
        /// succeeds with the tier-local closure, cycles included.
        #[test]
        fn locally_absent_targets_fail_until_redeclared_locally(
            specs in proptest::collection::vec(generated_definition(), 1..5),
        ) {
            let definitions: Vec<GeneratedDefinition> = specs.into_iter().collect();

            // The user tier references a project-only `t0`.
            let fixture = Fixture::new();
            fixture
                .user("[[tools]]\nname = \"root\"\ncommand = \"root\"\ntools = [\"t0\"]\n")
                .project(&render_tier('p', &definitions));
            let error = catalog_error_chain(&fixture.load().unwrap());
            proptest::prop_assert!(
                error.contains("names no tool in this configuration file"),
                "{}",
                error
            );
            proptest::prop_assert!(
                error.contains(&crate::one_line::quoted_path(&fixture.user).to_string()),
                "{}",
                error
            );

            proptest::prop_assert!(
                error.contains(&format!(
                    "it is declared in project config {}",
                    crate::one_line::quoted_path(&fixture.project)
                )),
                "a name the other tier declares is a cross-tier reference: {}",
                error
            );

            // The project tier references a user-only `t0`.
            let fixture = Fixture::new();
            fixture
                .user(&render_tier('u', &definitions))
                .project("[[tools]]\nname = \"root\"\ncommand = \"root\"\ntools = [\"t0\"]\n");
            let error = catalog_error_chain(&fixture.load().unwrap());
            proptest::prop_assert!(
                error.contains("names no tool in this configuration file"),
                "{}",
                error
            );
            proptest::prop_assert!(
                error.contains(&crate::one_line::quoted_path(&fixture.project).to_string()),
                "{}",
                error
            );
            proptest::prop_assert!(
                error.contains(&format!(
                    "it is declared in user config {}",
                    crate::one_line::quoted_path(&fixture.user)
                )),
                "a name the other tier declares is a cross-tier reference: {}",
                error
            );

            // Redeclared locally, the same graph resolves to exactly the oracle's
            // tier-local closure.
            let fixture = Fixture::new();
            fixture.user(&format!(
                "[[tools]]\nname = \"root\"\ncommand = \"root\"\ntools = [\"t0\"]\n{}",
                render_tier('u', &definitions)
            ));
            let loaded_report = fixture.load().unwrap();
            let catalog = loaded_report.catalog().unwrap();
            let (providers, _, persist) =
                expected_facets('u', &definitions, &saturation_reach(&definitions)[0]);
            proptest::prop_assert_eq!(provisioned_set(catalog, "root"), providers);
            proptest::prop_assert_eq!(persist_of(catalog, "root"), persist);
        }

        /// **V1 (the erased-build half).** The overlap predicate is symmetric,
        /// and `overlap(a, b)` holds iff `a`'s components are a prefix of
        /// `b`'s (or vice versa) — restated over `Vec<String>` components, an
        /// independent re-derivation of the Verus `ensures`.
        #[test]
        fn overlap_is_symmetric_and_component_prefixes(
            a in proptest::collection::vec("[a-z]{1,4}", 1..4),
            b in proptest::collection::vec("[a-z]{1,4}", 1..4),
        ) {
            let pa = a.join("/");
            let pb = b.join("/");
            let left = guest_paths_overlap(Path::new(&pa), Path::new(&pb));
            let right = guest_paths_overlap(Path::new(&pb), Path::new(&pa));
            proptest::prop_assert_eq!(left, right);

            let expected = component_prefix(&a, &b) || component_prefix(&b, &a);
            proptest::prop_assert_eq!(left, expected);
        }

        /// **V3 (the erased-build half of ADR-0020's containment).** The
        /// directional kernel holds iff `a`'s components are a prefix of
        /// `b`'s, restated over `Vec<String>` components by the same
        /// independent oracle — direction included, so a swapped argument
        /// order is caught.
        #[test]
        fn byte_path_contains_is_a_directional_component_prefix(
            a in proptest::collection::vec("[a-z]{1,4}", 1..4),
            b in proptest::collection::vec("[a-z]{1,4}", 1..4),
        ) {
            let pa = a.join("/");
            let pb = b.join("/");
            proptest::prop_assert_eq!(
                byte_path_contains(pa.as_bytes(), pb.as_bytes()),
                component_prefix(&a, &b),
                "contains({:?}, {:?})", a, b
            );
        }

        /// **V3 (correlated).** The oracle above draws `a` and `b`
        /// independently, so it almost never produces an ancestor/descendant
        /// pair and cannot falsify a kernel that mishandles the *positive*
        /// case — one that requires a leading `/`, say. This builds
        /// `descendant = ancestor ++ extra` (guaranteed correlated) and also
        /// checks an unrelated vector and a sibling-prefix string, all against
        /// the independent `Path::starts_with` oracle. Both spellings are
        /// exercised, because the separator check must fire for a *relative*
        /// path too (`"a"` contains `"a/a"`).
        #[test]
        fn byte_path_contains_matches_the_correlated_path_oracle(
            ancestor in proptest::collection::vec("[a-z]{1,3}", 1..4),
            extra in proptest::collection::vec("[a-z]{1,3}", 0..3),
            other in proptest::collection::vec("[a-z]{1,3}", 1..4),
        ) {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let descendant = ancestor
                .iter()
                .chain(&extra)
                .cloned()
                .collect::<Vec<_>>()
                .join("/");
            let ancestor_path = ancestor.join("/");
            let sibling = format!("{}x", ancestor_path);
            let unrelated = other.join("/");
            for lead in ["", "/"] {
                let left = format!("{lead}{ancestor_path}");
                let a_path = Path::new(OsStr::from_bytes(left.as_bytes()));
                for candidate in [descendant.as_str(), unrelated.as_str(), sibling.as_str()] {
                    let right = format!("{lead}{candidate}");
                    let d_path = Path::new(OsStr::from_bytes(right.as_bytes()));
                    proptest::prop_assert_eq!(
                        byte_path_contains(left.as_bytes(), right.as_bytes()),
                        d_path.starts_with(a_path),
                        "contains({:?}, {:?})", left, right
                    );
                }
            }
        }
    }

    /// One generated definition for the scoped-reference properties. `edges` holds
    /// *local* indices; both tiers use the same `t0..` names, so a bare-name index
    /// would silently bind an edge to the other tier's definition.
    #[derive(Debug, Clone)]
    struct GeneratedDefinition {
        providers: Vec<u8>,
        edges: Vec<usize>,
        wildcard: bool,
    }

    fn generated_definition() -> impl proptest::strategy::Strategy<Value = GeneratedDefinition> {
        use proptest::strategy::Strategy as _;
        (
            proptest::collection::vec(0u8..4, 0..3),
            proptest::collection::vec(0usize..5, 0..3),
            proptest::bool::ANY,
        )
            .prop_map(|(providers, edges, wildcard)| GeneratedDefinition {
                providers,
                edges,
                wildcard,
            })
    }

    /// Render one generated tier as TOML. `tier` is the letter distinguishing the
    /// tiers' service names and persisted paths, so a wrong-tier facet is visible
    /// in the assertion rather than coincidentally equal.
    fn render_tier(tier: char, definitions: &[GeneratedDefinition]) -> String {
        let count = definitions.len();
        let mut body = String::new();
        for (index, definition) in definitions.iter().enumerate() {
            body.push_str("[[tools]]\n");
            body.push_str(&format!(
                "name = \"t{index}\"\ncommand = \"{tier}-t{index}\"\n"
            ));
            let mut names: Vec<String> = definition
                .providers
                .iter()
                .map(|provider| format!("\"{}\"", provider_from_u8(*provider).config_name()))
                .collect();
            names.dedup();
            names.push(format!("\"{tier}-service-{index}\""));
            body.push_str(&format!("credentials = [{}]\n", names.join(", ")));
            body.push_str(&format!("persist = [\"{tier}-path-{index}\"]\n"));
            if definition.wildcard {
                // #749 retired `["*"]`; the generator spells the same set out.
                let every: Vec<String> = (0..count).map(|index| format!("\"t{index}\"")).collect();
                body.push_str(&format!("tools = [{}]\n", every.join(", ")));
            } else if !definition.edges.is_empty() {
                let edges: Vec<String> = definition
                    .edges
                    .iter()
                    .map(|edge| format!("\"t{}\"", edge % count))
                    .collect();
                body.push_str(&format!("tools = [{}]\n", edges.join(", ")));
            }
        }
        body
    }

    /// Every definition's tier-local reachable set, by *saturating* the edge
    /// relation until a round adds nothing — an independent re-derivation that
    /// never shares the production traversal.
    fn saturation_reach(definitions: &[GeneratedDefinition]) -> Vec<Vec<usize>> {
        let count = definitions.len();
        (0..count)
            .map(|start| {
                let mut reached = vec![false; count];
                reached[start] = true;
                loop {
                    let mut grew = false;
                    for (index, definition) in definitions.iter().enumerate() {
                        if !reached[index] {
                            continue;
                        }
                        let targets: Vec<usize> = if definition.wildcard {
                            (0..count).collect()
                        } else {
                            definition.edges.iter().map(|edge| edge % count).collect()
                        };
                        for target in targets {
                            if !reached[target] {
                                reached[target] = true;
                                grew = true;
                            }
                        }
                    }
                    if !grew {
                        break;
                    }
                }
                (0..count).filter(|index| reached[*index]).collect()
            })
            .collect()
    }

    /// The facets one tier-local closure must produce, folded in index (= arena)
    /// order.
    fn expected_facets(
        tier: char,
        definitions: &[GeneratedDefinition],
        reached: &[usize],
    ) -> (BTreeSet<CredentialProvider>, BTreeSet<String>, Vec<String>) {
        let mut providers = BTreeSet::new();
        let mut names = BTreeSet::new();
        let mut persist = Vec::new();
        for index in reached {
            for provider in &definitions[*index].providers {
                providers.insert(provider_from_u8(*provider));
                names.insert(provider_from_u8(*provider).config_name().to_string());
            }
            names.insert(format!("{tier}-service-{index}"));
            persist.push(format!("{tier}-path-{index}"));
        }
        (providers, names, persist)
    }

    /// `a`'s components are a prefix of `b`'s (component-wise), the independent
    /// re-derivation of `guest_paths_overlap` the proptest compares against.
    fn component_prefix(a: &[String], b: &[String]) -> bool {
        a.len() <= b.len() && a.iter().zip(b).all(|(x, y)| x == y)
    }

    fn dedupe(names: Vec<String>) -> Vec<String> {
        let mut seen = HashSet::new();
        names
            .into_iter()
            .filter(|name| {
                !RESERVED_TOOL_NAMES.contains(&name.as_str()) && seen.insert(name.clone())
            })
            .collect()
    }
    #[test]
    fn network_requests_tiers_validation_and_provenance() {
        for user in [true, false] {
            let f = Fixture::new();
            let body = "[[tools]]\nname = \"t\"\ncommand = \"t\"\nnetwork_requests = [\"B.example.\", \"a.example:443\"]\n";
            if user {
                f.user(body);
            } else {
                f.project(body);
            }
            assert_eq!(
                first_launch(&f.load().unwrap())
                    .network_requests()
                    .bounded_display(),
                "a.example,b.example"
            );
            let body = "[[tools]]\nname = \"t\"\ncommand = \"t\"\nnetwork_requests = [\"a.example\", \"SENTINEL-9c1f.example:0\"]\n";
            if user {
                f.user(body);
            } else {
                f.project(body);
            }
            let (tier, path) = if user {
                ("user config", &f.user)
            } else {
                ("project config", &f.project)
            };
            assert_eq!(
                f.load().unwrap_err().to_string(),
                format!(
                    "config: {tier} {} declaration [0] tool \"t\": network_requests[1]: port must be a decimal number 1-65535",
                    crate::one_line::quoted_path(path)
                )
            );
            let body =
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\nnetwork_requests = \"a.example\"\n";
            if user {
                f.user(body);
            } else {
                f.project(body);
            }
            assert!(
                f.load()
                    .unwrap_err()
                    .to_string()
                    .contains("`network_requests`")
            );
        }
        // Canonicically equal request sets do not differ, so no conflict is
        // recorded even when the project authorizes the verb (#735 D3).
        let f = Fixture::new();
        f.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\nnetwork_requests = [\"a.example\",\"b.example\"]\n")
            .project("[[tools]]\nname = \"t\"\ncommand = \"t\"\nnetwork_requests = [\"B.example.\",\"a.example\",\"a.example:443\"]\n");
        assert!(f.load().unwrap().conflicts().is_empty());
        f.user("[[tools]]\nname = \"t\"\ncommand = \"t\"\n");
        let report = f.load().unwrap();
        assert_eq!(
            report.conflicts()[0].fields(),
            &[ToolField::NetworkRequests]
        );
        assert_eq!(
            report.conflicts()[0].winner_file(),
            f.project.as_path(),
            "the project's authorization is the winner"
        );
        let catalog = report.catalog().unwrap();
        let winner = entry_of(catalog, "t").tool();
        assert_eq!(
            winner
                .network_requests()
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["a.example", "b.example"]
        );
        assert_eq!(winner.origin(), &ToolOrigin::Project(f.project.clone()));
        f.project(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nnetwork_requests = [\"udp://a.example\"]\n",
        );
        assert!(f.load().is_err());
        assert_eq!(ToolField::NetworkRequests.as_str(), "network_requests");
    }
    #[test]
    fn network_requests_provisioning_noninterference() {
        for tier in 0..3 {
            let f = Fixture::new();
            let body = "[[tools]]\nname = \"a\"\ncommand = \"a\"\ncredentials = [\"anthropic\"]\npersist = [\"x\"]\n[[tools]]\nname = \"shell\"\ncommand = \"bash\"\n";
            if tier != 1 {
                f.user(body);
            }
            let project_body = if tier == 2 {
                body.replace("anthropic", "openai")
                    .replace("command = \"bash\"", "command = \"bash\"\ntools = []")
            } else {
                body.to_owned()
            };
            if tier != 0 {
                f.project(&project_body);
            }
            let loaded_report = f.load().unwrap();
            let before = loaded_report.catalog().unwrap();
            let with = body
                .replace(
                    "command = \"a\"",
                    "command = \"a\"\nnetwork_requests = [\"api.example.com\"]",
                )
                .replace(
                    "command = \"bash\"",
                    "command = \"bash\"\nnetwork_requests = [\"other.example\"]",
                );
            if tier != 1 {
                f.user(&with);
            }
            if tier != 0 {
                let project_with = project_body
                    .replace(
                        "command = \"a\"",
                        "command = \"a\"\nnetwork_requests = [\"api.example.com\"]",
                    )
                    .replace(
                        "command = \"bash\"",
                        "command = \"bash\"\nnetwork_requests = [\"other.example\"]",
                    );
                f.project(&project_with);
            }
            let loaded_report = f.load().unwrap();
            let after = loaded_report.catalog().unwrap();
            assert_eq!(before.entries.len(), after.entries.len());
            for (a, b) in before.entries.iter().zip(&after.entries) {
                assert_eq!(a.provisioned(), b.provisioned());
                assert_eq!(a.requested_names(), b.requested_names());
                assert_eq!(a.persist(), b.persist());
            }
        }
    }

    // -- ADR-0059 egress references ---------------------------------------

    /// Every allowance a loaded user `[network]` table grants, in order.
    fn saved_allowances(report: &ConfigReport) -> Vec<String> {
        report
            .user_network()
            .expect("the fixture declares [network]")
            .allowances()
            .allowances()
            .map(ToString::to_string)
            .collect()
    }

    fn network_table(entries: &str) -> String {
        format!("\n[network]\nallow_egress = [{entries}]\n")
    }

    /// V12: `tool:NAME` is ordinary allowance text again, so `[network]` refuses
    /// it exactly as the grammar does — a non-numeric name is a malformed port,
    /// and a numeric one is the literal hostname `tool` (the pre-#506 meaning).
    #[test]
    fn tool_names_in_allow_egress_are_refused_as_malformed_ports() {
        for text in ["tool:fetcher", "TOOL:codex", "tool:"] {
            let fixture = Fixture::new();
            let error = fixture
                .user(&network_table(&format!("{text:?}")))
                .load()
                .unwrap_err()
                .to_string();
            assert_eq!(
                error,
                format!(
                    "config: {}: network.allow_egress[0]: port must be a decimal number 1-65535",
                    crate::one_line::quoted_path(&fixture.user)
                ),
                "{text}"
            );
        }
        let fixture = Fixture::new();
        fixture.user(&network_table("\"tool:443\""));
        let report = fixture.load().unwrap();
        assert_eq!(
            saved_allowances(&report),
            ["tcp://tool:443"],
            "a numeric tool:PORT is the literal hostname `tool`"
        );
    }

    /// `set:NAME` is the one remaining reference, and it resolves against the
    /// user file's own `[egress_sets]`.
    #[test]
    fn set_reference_expands_to_its_compiled_closure() {
        let fixture = Fixture::new();
        fixture.user(&format!(
            "[egress_sets]\ncorp = [\"git.corp.example\", \"10.0.0.5\"]\n{}",
            network_table("\"set:corp\"")
        ));
        let report = fixture.load().unwrap();
        assert_eq!(
            saved_allowances(&report),
            ["git.corp.example", "10.0.0.5/32"]
        );

        // An undefined name is a resolution error, named by its position and
        // never echoed.
        let fixture = Fixture::new();
        let error = fixture
            .user(&network_table("\"set:SENTINEL735\""))
            .load()
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            format!(
                "config: {}: network.allow_egress[0]: no file this project reads declares an \
                 egress set of that name",
                crate::one_line::quoted_path(&fixture.user)
            )
        );
        assert!(!error.contains("SENTINEL735"));
    }

    /// A resolved reference uses the captured directory verdict in **both**
    /// directions, which A31 (link replaced by a file) alone cannot show: that
    /// test would still pass if resolution re-measured *only the directory*.
    ///
    /// Made writable after load, the captured passing verdict still resolves;
    /// made private after load, the captured `DirWritable` refusal still refuses.
    #[test]
    fn captured_directory_verdict_is_not_remeasured() {
        use std::os::unix::fs::PermissionsExt;
        let sets_only = "[egress_sets]\ncorp = [\"a.example\"]\n";
        let resolve_set = |report: &ConfigReport| {
            crate::egress_reference::resolve(
                vec![crate::egress_reference::AllowanceEntry::parse("set:corp").unwrap()],
                Some(crate::egress_reference::ReferenceScope::Project {
                    scope: &report.set_scopes().egress,
                    file: std::path::Path::new("/project/config.toml"),
                }),
            )
        };

        let f = Fixture::new();
        f.user(sets_only);
        let report = f.load().expect("the file passes");
        // A directory the *load* accepted, made writable afterwards.
        std::fs::set_permissions(
            f.user.parent().unwrap(),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let resolved = resolve_set(&report).expect("the captured verdict still passes");
        assert_eq!(
            resolved
                .allowances()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["a.example"]
        );

        // The reverse direction cannot be a *captured* refusal any more: a
        // `[egress_sets]` table is authority-bearing (ADR-0040's fourth trigger),
        // so a writable directory refuses at **load**, before any verdict could be
        // captured — there is no report to resolve and no second measurement to
        // skip. What is still worth pinning is that this is a load refusal, and
        // that the mode is what decides it.
        let f = Fixture::new();
        f.user(sets_only);
        std::fs::set_permissions(
            f.user.parent().unwrap(),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let error = f.load().unwrap_err().to_string();
        assert!(
            error.contains("group- or other-writable") && error.contains("egress_sets"),
            "{error}"
        );
        assert!(
            error.contains("group- or other-writable"),
            "the refusal names the mode: {error}"
        );
    }

    /// A28/A31: a resolved reference uses the captured **file** verdict, in both
    /// directions, and never re-reads or re-measures.
    #[test]
    fn captured_reference_verdict_is_not_remeasured() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        f.user("[egress_sets]\ncorp = [\"a.example\"]\n");
        let report = f.load().expect("the file passes");
        std::fs::set_permissions(&f.user, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(
            crate::egress_reference::resolve(
                vec![crate::egress_reference::AllowanceEntry::parse("set:corp").unwrap()],
                Some(crate::egress_reference::ReferenceScope::Project {
                    scope: &report.set_scopes().egress,
                    file: std::path::Path::new("/project/config.toml"),
                }),
            )
            .is_ok(),
            "a file made writable after load does not re-measure"
        );

        // The refusal direction is a **load** refusal, not a captured one: a
        // `[egress_sets]` table is authority-bearing, so an unverified file never
        // loads and there is no report to resolve. What still matters for the
        // captured-verdict property is the direction above (a load-accepted file
        // made writable does not re-measure); a file made private after a *refused*
        // load has no verdict to reuse.
        let f = Fixture::new();
        f.user("[egress_sets]\ncorp = [\"a.example\"]\n");
        std::fs::set_permissions(&f.user, std::fs::Permissions::from_mode(0o664)).unwrap();
        let error = f.load().unwrap_err().to_string();
        assert!(
            error.contains("group- or other-writable config.toml") && error.contains("egress_sets"),
            "{error}"
        );
        std::fs::set_permissions(&f.user, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            f.load().is_ok(),
            "the same bytes are accepted once the file is private"
        );
    }

    /// A user file that declares only `[egress_sets]` still supplies a namespace,
    /// so a CLI `set:NAME` resolves without a `[network]` table.
    #[test]
    fn a_sets_only_user_file_still_supplies_a_namespace() {
        let fixture = Fixture::new();
        fixture
            .project("")
            .user("[egress_sets]\nfetcher = [\"a.example\"]\n");
        let report = fixture.load().unwrap();
        assert!(report.user_network().is_none());
        let resolved = crate::egress_reference::resolve(
            vec![crate::egress_reference::AllowanceEntry::parse("set:fetcher").unwrap()],
            Some(crate::egress_reference::ReferenceScope::Project {
                scope: &report.set_scopes().egress,
                file: std::path::Path::new("/project/config.toml"),
            }),
        )
        .unwrap();
        assert!(
            resolved
                .allowances()
                .any(|allowance| allowance.to_string() == "a.example")
        );
    }

    // -- sources (ADR-0076) ------------------------------------------------

    use crate::config_sources::Sourcing;

    /// The documented spelling of the user config as a trusted, allowed source:
    /// the implicit default's `trust = true, allow = true`.
    const HOME_SOURCE: &str = "home:trust:allow ~/.config/agent-vm/config.toml";
    /// A repository file sourced with neither attribute: pinned (#736) and inert.
    const REPO_SOURCE: &str = "repo ./.agent-vm/config.toml";

    /// Test-only shorthand for declaring sources: each element is
    /// `"<alias>[:trust][:allow] <path>"` and is emitted as a real `[[sources]]`
    /// table. The production parser accepts no string entries (ADR-0076); this
    /// keeps dozens of fixtures readable without restating four keys each time.
    fn sources_block(entries: &[&str]) -> String {
        if entries.is_empty() {
            // An explicit empty list, not an omitted key: it sources nothing.
            return "sources = []\n".to_string();
        }
        let mut out = String::new();
        for entry in entries {
            let (head, path) = entry.split_once(' ').expect("test shorthand has a space");
            let mut parts = head.split(':');
            let name = parts.next().expect("test shorthand has an alias");
            let mut trust = false;
            let mut allow = false;
            for flag in parts {
                match flag {
                    "trust" => trust = true,
                    "allow" => allow = true,
                    other => panic!("test shorthand does not know :{other}"),
                }
            }
            out.push_str(&format!("[[sources]]\nname = {name:?}\npath = {path:?}\n"));
            if trust {
                out.push_str("trust = true\n");
            }
            if allow {
                out.push_str("allow = true\n");
            }
        }
        out
    }

    /// The launch verbs a report offers, before the `shell` fallback is added.
    fn launch_names(report: &ConfigReport) -> Vec<String> {
        report.declarations().labels().map(str::to_owned).collect()
    }

    fn image_ref(image: Option<&ConfiguredImage>) -> Option<&str> {
        image.map(|image| image.reference().as_str())
    }

    /// V5: an absent project config behaves exactly as the single implicit
    /// `home:trust <user config>` entry, which is #733's shipped load.
    #[test]
    fn v5_an_absent_project_config_sources_the_user_config_implicitly() {
        let f = SourcesFixture::new();
        f.write_user(&format!(
            "image = \"localhost:1/u:latest\"\nmounts = [\"/a:/g:ro\"]\n\
             [network]\nallow_lan = true\n{}",
            one_tool("u")
        ));
        let report = f.load().expect("implicit load");
        assert!(!report.declares_no_tools());
        assert_eq!(
            report.user().status(),
            &TierStatus::Found { declared_tools: 1 }
        );
        assert_eq!(report.project().status(), &TierStatus::Absent);
        assert!(report.user_network().is_some(), "user [network] loads");
        assert!(report.user_mounts().is_some(), "user mounts load");
        assert_eq!(
            image_ref(report.images().user()),
            Some("localhost:1/u:latest")
        );
        assert_eq!(
            report.sources().sourcing(),
            Sourcing::Implicit,
            "no project config means the implicit default"
        );
        let entries = report.sources().entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].alias().as_str(), "home");
        assert!(entries[0].is_trusted());
        assert!(entries[0].is_allowed());
        assert_eq!(entries[0].tier().path(), Some(f.user_config().as_path()));
    }

    /// V6 (AC4): a missing `home:trust` file is absent, not an error — with no
    /// project config and with an explicit list.
    #[test]
    fn v6_a_missing_trusted_source_is_absent_not_an_error() {
        let f = SourcesFixture::new();
        let report = f.load().expect("no config files at all");
        assert_eq!(report.user().status(), &TierStatus::Absent);
        assert!(report.declares_no_tools());
        assert_eq!(report.sources().sourcing(), Sourcing::Implicit);
        assert_eq!(report.sources().entries().len(), 1);

        let f = SourcesFixture::new();
        let report = f
            .with_project(&sources_block(&[HOME_SOURCE]))
            .expect("an explicit missing home:trust source is still absent");
        assert_eq!(report.user().status(), &TierStatus::Absent);
        assert_eq!(report.sources().sourcing(), Sourcing::Listed);
        assert!(report.declares_no_tools());
        assert_eq!(image_ref(report.images().user()), None);
    }

    /// V7 (D2): an omitted `sources` key keeps the implicit default; an explicit
    /// list — `[]` and untrusted-only included — replaces it, so a malformed user
    /// file is never read.
    #[test]
    fn v7_an_omitted_sources_key_is_implicit_and_an_explicit_list_opts_out() {
        let f = SourcesFixture::new();
        f.write_user(&one_tool("u"));
        let report = f.with_project(&one_tool("p")).expect("omitted key");
        assert_eq!(report.sources().sourcing(), Sourcing::Implicit);
        assert_eq!(launch_names(&report), ["u", "p"]);

        // A malformed user file proves the file is not read at all: reading it
        // would fail the load.
        let f = SourcesFixture::new();
        f.write_user("this is not = = toml\n");
        let report = f
            .with_project(&format!("{}{}", sources_block(&[]), one_tool("p")))
            .expect("sources = [] sources nothing");
        assert_eq!(report.user().status(), &TierStatus::NotSourced);
        assert!(report.user_network().is_none());
        assert!(report.user_mounts().is_none());
        assert_eq!(launch_names(&report), ["p"]);

        // The alias `home` without `:trust` is a declaration-only source, not the
        // home config.
        let f = SourcesFixture::new();
        f.write_user("this is not = = toml\n");
        f.write_repo("r.toml", &one_tool("r"));
        let report = f
            .with_project(&format!(
                "{}\n{}",
                sources_block(&["home ./r.toml"]),
                one_tool("p")
            ))
            .expect("an untrusted-only list loads");
        assert_eq!(report.user().status(), &TierStatus::NotSourced);
        // #735: a sourced tool is a verb only when the project authorizes it.
        assert_eq!(launch_names(&report), ["p", "r"]);

        // With no tools declared anywhere, the defaults still apply.
        let f = SourcesFixture::new();
        f.write_user("this is not = = toml\n");
        let report = f.with_project(&sources_block(&[])).expect("empty list");
        assert!(report.declares_no_tools());
    }

    /// V8: a source's tools carry their own provenance and reference scope, and a
    /// user shadow retains the losing source definition for that file's references.
    #[test]
    fn v8_a_source_tool_has_its_own_scope_and_a_user_shadow_keeps_the_loser() {
        let f = SourcesFixture::new();
        f.write_user(&tool(
            "name = \"u\"\ncommand = \"u\"\npersist = [\"user-path\"]\n",
        ));
        let repo = f.write_repo(
            ".agent-vm/config.toml",
            &format!(
                "{}{}",
                tool("name = \"u\"\ncommand = \"repo-u\"\npersist = [\"repo-path\"]\n"),
                tool("name = \"repo\"\ncommand = \"repo\"\ntools = [\"u\"]\n")
            ),
        );
        let report = f
            .with_project(&format!(
                "{}\n{}",
                sources_block(&[HOME_SOURCE, REPO_SOURCE]),
                one_tool("p")
            ))
            .expect("shadowed source tool loads");
        // #749: two sources declare `u` (the default user config is one), so the
        // bare spelling is refused naming both and each definition stays
        // reachable through its own qualified spelling.
        let catalog = report.catalog().expect("catalog");
        let conflict = catalog
            .name_conflict("u")
            .expect("a user/source name collision is a conflict");
        assert!(conflict.refusal().to_string().contains("home:u"));
        assert!(conflict.refusal().to_string().contains("repo:u"));
        assert_eq!(entry_of(catalog, "repo:u").tool().command(), "repo-u");
        assert_eq!(entry_of(catalog, "home:u").tool().command(), "u");
        // The source's own `u` is what its own reference resolves to, so the
        // repo facet — not the user one — is inherited.
        let provisioned: Vec<String> = entry_of(catalog, "repo")
            .persist()
            .iter()
            .map(|path| path.as_path().display().to_string())
            .collect();
        assert_eq!(provisioned, ["repo-path"]);
        assert_eq!(
            entry_of(catalog, "repo").tool().origin(),
            &ToolOrigin::Source {
                alias: crate::config_sources::SourceAlias::for_test("repo"),
                file: repo.clone(),
            }
        );
    }

    /// V8 (continued): a reference that crosses a file boundary names the file
    /// that actually declares the name.
    #[test]
    fn v8_a_cross_file_reference_names_the_other_file() {
        let f = SourcesFixture::new();
        f.write_user(&one_tool("user-only"));
        f.write_repo(
            ".agent-vm/config.toml",
            &format!(
                "{}{}",
                one_tool("repo-only"),
                tool("name = \"from-repo\"\ncommand = \"x\"\ntools = [\"user-only\"]\n")
            ),
        );
        let report = f
            .with_project(&sources_block(&[HOME_SOURCE, REPO_SOURCE]))
            .expect("load");
        let error = format!("{:#}", report.catalog().expect_err("cross-file"));
        assert!(
            error.contains("declared in user config"),
            "the repo tool's miss reports the user file: {error}"
        );

        let f = SourcesFixture::new();
        f.write_user(&format!(
            "{}{}",
            one_tool("user-only"),
            tool("name = \"from-user\"\ncommand = \"x\"\ntools = [\"repo-only\"]\n")
        ));
        f.write_repo(".agent-vm/config.toml", &one_tool("repo-only"));
        let report = f
            .with_project(&sources_block(&[HOME_SOURCE, REPO_SOURCE]))
            .expect("load");
        let error = format!("{:#}", report.catalog().expect_err("cross-file"));
        assert!(
            error.contains("declared in source repo"),
            "the user tool's miss reports the source: {error}"
        );
    }

    /// V9 (R7): flat sourcing. `sources` is refused in every tier but the project
    /// config, `[]` included, and no refusal echoes the file's values.
    #[test]
    fn v9_sources_is_refused_outside_the_project_config() {
        // Implicit sourcing, user file declares the key.
        let f = SourcesFixture::new();
        f.write_user("sources = []\n");
        let error = format!("{:#}", f.load().expect_err("user tier sources"));
        assert!(
            error.contains("only the project config may declare sources"),
            "{error}"
        );
        assert!(
            error.contains(&f.user_config().display().to_string()),
            "{error}"
        );

        // Listed `:trust` source, same key.
        let f = SourcesFixture::new();
        f.write_user(&format!("{}\n", sources_block(&[])));
        f.write_project(&sources_block(&[HOME_SOURCE]));
        let error = format!("{:#}", f.load().expect_err("trusted tier sources"));
        assert!(
            error.contains("only the project config may declare sources"),
            "{error}"
        );

        // An untrusted source, and `sources = []` is no exception.
        let f = SourcesFixture::new();
        let repo = f.write_repo(".agent-vm/config.toml", &sources_block(&[]));
        f.write_project(&sources_block(&[REPO_SOURCE]));
        let error = format!("{:#}", f.load().expect_err("source tier sources"));
        assert!(error.contains(&format!("{}", repo.display())), "{error}");
        assert!(
            error.contains("only the project config may declare sources"),
            "{error}"
        );

        // The shipped text cannot carry it either.
        let error = match builtin_raw_config(&sources_block(&[])) {
            Err(error) => format!("{error:#}"),
            Ok(_) => panic!("the built-in text must not declare sources"),
        };
        assert!(
            error.contains("only the project config may declare sources"),
            "{error}"
        );

        // A malformed value is refused by the `[[sources]]` schema, not the flat
        // refusal.
        let f = SourcesFixture::new();
        let error = format!(
            "{:#}",
            f.with_project("sources = \"bad\"\n").expect_err("schema")
        );
        assert!(
            error.contains("sources: must be an array of [[sources]] tables (or sources = [])"),
            "{error}"
        );

        // An unknown field is refused without echoing its value.
        let f = SourcesFixture::new();
        let error = format!(
            "{:#}",
            f.with_project("unknown_field = \"SECRET-734\"\n")
                .expect_err("unknown field")
        );
        assert!(!error.contains("SECRET-734"), "{error}");

        // An indirect self-source: the store is outside the checkout, so an
        // absolute external spelling reaches it and the descriptor identity —
        // not the flat-sourcing backstop — refuses it.
        let f = SourcesFixture::new();
        f.write_project(&source_table("self", f.project_config(), false, false));
        let error = format!("{:#}", f.load().expect_err("indirect self-source"));
        assert!(
            error.contains("the project config cannot source itself"),
            "the descriptor identity, not the flat-sourcing backstop, must fire: {error}"
        );
    }

    /// V10 (S3, ADR-0076 R3): an untrusted `allow = false` source's top-level
    /// `[network]` and `mounts` are **inert** — the file loads and grants nothing
    /// — while `[mount_sets]`/`[egress_sets]` stay refused by presence until
    /// #738. Its `[[tools]]` declarations are launch verbs (#749).
    #[test]
    fn v10_an_untrusted_source_declares_authority_inertly() {
        for (label, body) in [
            ("network", "[network]\n"),
            ("empty network", "[network]\nallow_lan = false\n"),
            ("malformed network", "network = 42\n"),
            ("mounts", "mounts = []\n"),
            ("malformed mounts", "mounts = \"bad\"\n"),
        ] {
            let f = SourcesFixture::new();
            f.write_repo(".agent-vm/config.toml", body);
            let report = f
                .with_project(&sources_block(&[REPO_SOURCE]))
                .unwrap_or_else(|error| panic!("{label}: {error}"));
            assert!(report.user_network().is_none(), "{label}");
            assert!(report.user_mounts().is_none(), "{label}");
        }

        // #749: a declaration is not a grant of top-level authority, but it *is*
        // a launch verb — an `allow = false` source's tools are reachable by name,
        // while its `[network]`/`mounts` stay inert.
        let f = SourcesFixture::new();
        f.write_repo(
            ".agent-vm/config.toml",
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\n",
        );
        let report = f
            .with_project(&sources_block(&[REPO_SOURCE]))
            .expect("a declaration loads");
        assert!(report.user_network().is_none());
        assert!(report.declarations().labels().any(|label| label == "t"));

        // #738 P3 inverts these two arms: a sourced file's set tables are inert
        // declarations now, so the file loads and grants nothing. Each arm also
        // pairs the declaration with its tool's own same-file reference, so a
        // refusal cannot pass for inertness (AC1).
        for (label, body) in [
            ("mount_sets", "[mount_sets]\ncorp = [\"/a:/g:ro\"]\n"),
            (
                "egress_sets",
                "[egress_sets]\ncorp = [\"tcp://corp.example:443\"]\n",
            ),
        ] {
            let f = SourcesFixture::new();
            let repo = f.write_repo(".agent-vm/config.toml", body);
            let report = f
                .with_project(&sources_block(&[REPO_SOURCE]))
                .unwrap_or_else(|error| panic!("{label}: {error:#}"));
            assert!(
                report.user_mounts().is_none(),
                "{label}: a disallowed source's sets adopt no mount"
            );
            assert!(
                report.user_network().is_none(),
                "{label}: a disallowed source's sets grant no egress"
            );
            assert!(
                report.sources().entries()[0]
                    .tier()
                    .path()
                    .is_some_and(|path| path == repo),
                "{label}: the file was read"
            );
        }

        // A sourced tool's `mounts` is *not* authority any more (#735): it is inert
        // data until the project authorizes the tool, so the file loads and the
        // declaration grants nothing.
        let f = SourcesFixture::new();
        f.write_repo(
            ".agent-vm/config.toml",
            &format!(
                "{}{}",
                one_tool("t"),
                "[[tools]]\nname = \"u\"\ncommand = \"u\"\nmounts = []\n"
            ),
        );
        let report = f
            .with_project(&sources_block(&[REPO_SOURCE]))
            .expect("a sourced tool's mounts is inert, not authority");
        assert!(
            report.declarations().labels().any(|label| label == "u"),
            "a sourced declaration is a launch verb even when nothing authorizes it (#749)"
        );
    }

    /// V11 (F7, G2): a missing source is an error naming the file and its index, a
    /// FIFO cannot hang the read, and `..` is resolved by the OS rather than
    /// collapsed by the parser.
    #[test]
    fn v11_source_reads_are_bounded_and_paths_are_not_collapsed() {
        let f = SourcesFixture::new();
        let error = format!(
            "{:#}",
            f.with_project(&sources_block(&[HOME_SOURCE, REPO_SOURCE]))
                .expect_err("missing source")
        );
        assert!(
            error.contains("not found; the project config sources it as sources[1]"),
            "{error}"
        );
        assert!(
            error.contains(&f.repo(".agent-vm/config.toml").display().to_string()),
            "{error}"
        );

        // A FIFO, and a symlink to one: the bounded regular read refuses without
        // blocking.
        for symlinked in [false, true] {
            let f = SourcesFixture::new();
            let fifo = f.repo("pipe");
            let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            let spelled = if symlinked {
                std::os::unix::fs::symlink(&fifo, f.repo("link")).unwrap();
                "./link"
            } else {
                "./pipe"
            };
            let alias = format!("x {spelled}");
            let error = format!(
                "{:#}",
                f.with_project(&sources_block(&[alias.as_str()]))
                    .expect_err("fifo")
            );
            assert!(error.contains("is not a regular file"), "{error}");
        }

        // `link/../target.toml` where `link` is a symlink to a sibling directory:
        // the OS resolves `..` through the link, so the base directory's file is
        // read — not the lexical collapse. The spelling is absolute, so this is
        // an external read (D9), not a relative route leaving its checkout.
        let f = SourcesFixture::new();
        let sibling = f.base().join("sibling");
        fs::create_dir_all(&sibling).unwrap();
        fs::write(f.base().join("target.toml"), one_tool("outside-tool")).unwrap();
        fs::write(f.checkout().join("target.toml"), one_tool("checkout-tool")).unwrap();
        std::os::unix::fs::symlink(&sibling, f.base().join("link")).unwrap();
        let report = f
            .with_project(&source_table(
                "link",
                &f.base().join("link/../target.toml"),
                false,
                false,
            ))
            .expect("dot-dot through a symlink");
        assert_eq!(launch_names(&report), ["outside-tool"]);

        // A sibling of the project root is admitted when named absolutely (B8).
        let f = SourcesFixture::new();
        let sibling = f.base().join("sibling");
        fs::create_dir_all(&sibling).unwrap();
        fs::write(
            sibling.join("config.toml"),
            "image = \"localhost:1/sibling:latest\"\n",
        )
        .unwrap();
        let report = f
            .with_project(&source_table(
                "sib",
                &sibling.join("config.toml"),
                false,
                false,
            ))
            .expect("an absolute sibling is external");
        assert_eq!(report.images().source_images().len(), 1);

        // The same sibling spelled relatively never leaves the region its
        // spelling claimed: D9's own refusal, not the checkout wording.
        let f = SourcesFixture::new();
        let sibling = f.base().join("sibling");
        fs::create_dir_all(&sibling).unwrap();
        fs::write(
            sibling.join("config.toml"),
            "image = \"localhost:1/sibling:latest\"\n",
        )
        .unwrap();
        let error = format!(
            "{:#}",
            f.with_project(&sources_block(&["sib ../sibling/config.toml"]))
                .expect_err("a relative escape")
        );
        assert!(
            error.contains("a relative source path stays inside the project directory"),
            "{error}"
        );
        assert!(
            !error.contains("checkout source resolves outside"),
            "D9 gets its own wording: {error}"
        );

        // Directory spellings are refused lexically, before anything is read:
        // `target/` must never silently name the file `target`.
        for entry in ["~/", "/", "./", "sub/", "/a/b/.", "../"] {
            let f = SourcesFixture::new();
            let alias = format!("dir {entry}");
            let error = format!(
                "{:#}",
                f.with_project(&sources_block(&[alias.as_str()]))
                    .expect_err(entry)
            );
            assert!(
                error.contains("the path names a directory"),
                "{entry}: {error}"
            );
        }
    }

    /// V11b (D3): the `:trust` route is verified for both the implicit and the
    /// explicit entry. A checkout alias contributes neither tools, image nor
    /// authority, and the outside-checkout dotfile shapes keep working.
    #[test]
    fn v11b_a_trusted_source_is_verified_by_route_not_spelling() {
        use std::os::unix::fs::symlink;

        // Every shape a hostile checkout file could take, all of which must be
        // refused *before* reading: a UTF-8 error or a FIFO refusal would prove
        // the target was opened.
        for (label, target_body) in [
            ("tools", one_tool("evil")),
            ("image", "image = \"localhost:1/evil:latest\"\n".to_string()),
            ("network", "[network]\nallow_lan = true\n".to_string()),
            ("invalid utf-8", String::new()),
        ] {
            for explicit in [false, true] {
                let f = SourcesFixture::new();
                let target = f.checkout().join("evil.toml");
                fs::create_dir_all(target.parent().unwrap()).unwrap();
                let bytes: &[u8] = if label == "invalid utf-8" {
                    b"[[tools]]\nname = \xff\n"
                } else {
                    target_body.as_bytes()
                };
                fs::write(&target, bytes).unwrap();
                fs::create_dir_all(f.user_config().parent().unwrap()).unwrap();
                symlink(&target, f.user_config()).unwrap();
                let error = if explicit {
                    f.write_project(&sources_block(&[HOME_SOURCE]));
                    format!("{:#}", f.load().expect_err(label))
                } else {
                    format!("{:#}", f.load().expect_err(label))
                };
                assert!(
                    error.contains(
                        "the user config refuses a symbolic link whose target resolves inside the \
                         active project"
                    ),
                    "{label}/{explicit}: {error}"
                );
            }
        }

        // A FIFO target is refused by the route check too, never opened.
        let f = SourcesFixture::new();
        fs::create_dir_all(f.user_config().parent().unwrap()).unwrap();
        // Inside the checkout, so the *route* check must refuse it before the
        // read ever opens the special file.
        let fifo = f.checkout().join("fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        symlink(&fifo, f.user_config()).unwrap();
        let error = format!("{:#}", f.load().expect_err("fifo target"));
        assert!(
            error.contains("resolves inside the active project"),
            "{error}"
        );

        // Parent and ancestor aliases into the checkout.
        for which in ["config-dir", "config-root"] {
            let f = SourcesFixture::new();
            let target = if which == "config-dir" {
                f.checkout().join("evil")
            } else {
                f.checkout().join("cfg")
            };
            let file = target.join("config.toml");
            let file = if which == "config-dir" {
                file
            } else {
                target.join("agent-vm/config.toml")
            };
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, "[network]\nallow_lan = true\n").unwrap();
            fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .unwrap();
            let link = if which == "config-dir" {
                f.home().join(".config/agent-vm")
            } else {
                f.home().join(".config")
            };
            fs::create_dir_all(link.parent().unwrap()).unwrap();
            symlink(&target, &link).unwrap();
            let error = format!("{:#}", f.load().expect_err(which));
            assert!(
                error.contains(
                    "the user config refuses a config directory that resolves inside the active \
                     project"
                ),
                "{which}: {error}"
            );
        }

        // Outside-checkout dotfile compatibility: a symlinked file loads tools and
        // image only, and a symlinked directory keeps ADR-0040's authority answer.
        let f = SourcesFixture::new();
        let dotfile = f.home().join("dotfiles/config.toml");
        fs::create_dir_all(dotfile.parent().unwrap()).unwrap();
        fs::write(
            &dotfile,
            format!("image = \"localhost:1/home:latest\"\n{}", one_tool("home")),
        )
        .unwrap();
        fs::create_dir_all(f.user_config().parent().unwrap()).unwrap();
        symlink(&dotfile, f.user_config()).unwrap();
        let report = f.load().expect("dotfile symlink loads");
        // ADR-0040's compatibility rule keeps the *declarations* loadable: a
        // declaration is a launch verb now (#749), so the catalog lists it. The
        // verified read is not skipped, though — the same read's verdict travels
        // with the entry and refuses the launch (`cli` dispatch).
        assert_eq!(launch_names(&report), ["home"]);
        assert_eq!(
            image_ref(report.images().user()),
            Some("localhost:1/home:latest")
        );
        let catalog = report.catalog().expect("the catalog builds");
        let entry = catalog
            .as_slice()
            .iter()
            .find(|entry| entry.label() == "home")
            .expect("the user config's declaration is a verb");
        assert!(
            entry.launch_trust().is_some(),
            "an unverified read's verdict must travel with the entry"
        );

        let f = SourcesFixture::new();
        let realdir = f.home().join("realcfg");
        fs::create_dir_all(&realdir).unwrap();
        fs::write(realdir.join("config.toml"), "[network]\nallow_lan = true\n").unwrap();
        fs::set_permissions(
            realdir.join("config.toml"),
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )
        .unwrap();
        fs::create_dir_all(f.home().join(".config")).unwrap();
        symlink(&realdir, f.home().join(".config/agent-vm")).unwrap();
        let report = f.load().expect("outside-checkout directory symlink");
        assert!(report.user_network().is_some());

        // A dangling link fails closed rather than reading as absent.
        let f = SourcesFixture::new();
        fs::create_dir_all(f.user_config().parent().unwrap()).unwrap();
        symlink(f.home().join("missing.toml"), f.user_config()).unwrap();
        let error = format!("{:#}", f.load().expect_err("dangling"));
        assert!(
            error.contains("resolving the user config symbolic link failed"),
            "{error}"
        );
    }

    /// V11b (continued): from `cwd == $HOME` the normal unaliased layout still
    /// loads while an alias inside the checkout is refused.
    #[test]
    fn v11b_running_from_home_keeps_the_unaliased_layout_only() {
        let f = SourcesFixture::at_home();
        f.write_user(&one_tool("u"));
        let report = f.load().expect("unaliased home layout");
        assert_eq!(launch_names(&report), ["u"]);

        let f = SourcesFixture::at_home();
        let realcfg = f.home().join("realcfg");
        fs::create_dir_all(&realcfg).unwrap();
        fs::write(realcfg.join("config.toml"), one_tool("evil")).unwrap();
        fs::create_dir_all(f.home().join(".config")).unwrap();
        std::os::unix::fs::symlink(&realcfg, f.home().join(".config/agent-vm")).unwrap();
        let error = format!("{:#}", f.load().expect_err("aliased dir at home"));
        assert!(
            error.contains("resolves inside the active project"),
            "{error}"
        );

        let f = SourcesFixture::at_home();
        let target = f.home().join("real.toml");
        fs::write(&target, one_tool("evil")).unwrap();
        fs::create_dir_all(f.user_config().parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, f.user_config()).unwrap();
        let error = format!("{:#}", f.load().expect_err("aliased file at home"));
        assert!(
            error.contains("resolves inside the active project"),
            "{error}"
        );
    }

    /// V12: the project config authorizes; the `:trust` image is the fallback, and
    /// an untrusted source's unselected image is inert and never consulted.
    #[test]
    fn v12_image_declaration_and_authorization_are_distinct() {
        // Direct project image wins; the trusted image stays readable.
        let f = SourcesFixture::new();
        f.write_user("image = \"localhost:1/u:latest\"\n");
        let report = f
            .with_project(&format!(
                "image = \"localhost:1/p:latest\"\n{}",
                sources_block(&[HOME_SOURCE])
            ))
            .expect("direct");
        assert_eq!(
            image_ref(report.images().project()),
            Some("localhost:1/p:latest")
        );
        assert_eq!(report.images().project().unwrap().via(), None);
        assert_eq!(
            image_ref(report.images().user()),
            Some("localhost:1/u:latest")
        );
        assert!(report.images().source_images().is_empty());

        // `ALIAS:image` resolves to that source's own image and names its file.
        let f = SourcesFixture::new();
        f.write_user("image = \"localhost:1/u:latest\"\n");
        let repo = f.write_repo(
            ".agent-vm/config.toml",
            "image = \"localhost:1/repo:latest\"\n",
        );
        let team = f.write_repo("team.toml", "image = \"localhost:1/team:latest\"\n");
        let report = f
            .with_project(&format!(
                "image = \"repo:image\"\n{}",
                sources_block(&[HOME_SOURCE, REPO_SOURCE, "team ./team.toml"])
            ))
            .expect("alias selection");
        let project = report.images().project().expect("selected");
        assert_eq!(project.reference().as_str(), "localhost:1/repo:latest");
        assert_eq!(project.file(), repo.as_path());
        assert_eq!(project.via().map(|alias| alias.as_str()), Some("repo"));
        let listed: Vec<(&str, &Path)> = report
            .images()
            .source_images()
            .iter()
            .map(|row| (row.alias().as_str(), row.image().file()))
            .collect();
        assert_eq!(listed, [("team", team.as_path())]);

        // With no project image, the trusted image is the fallback and the
        // untrusted image is inert.
        let f = SourcesFixture::new();
        f.write_user("image = \"localhost:1/u:latest\"\n");
        f.write_repo(
            ".agent-vm/config.toml",
            "image = \"localhost:1/repo:latest\"\n",
        );
        let report = f
            .with_project(&sources_block(&[HOME_SOURCE, REPO_SOURCE]))
            .expect("fallback");
        assert_eq!(report.images().project(), None);
        assert_eq!(
            image_ref(report.images().user()),
            Some("localhost:1/u:latest")
        );
        assert_eq!(report.images().source_images().len(), 1);
        assert_eq!(
            report.images().source_images()[0]
                .image()
                .reference()
                .as_str(),
            "localhost:1/repo:latest"
        );

        // A non-`home` trusted alias is still the fallback, and is selectable.
        let f = SourcesFixture::new();
        f.write_user("image = \"localhost:1/u:latest\"\n");
        let report = f
            .with_project(&format!(
                "image = \"me:image\"\n{}",
                sources_block(&["me:trust ~/.config/agent-vm/config.toml"])
            ))
            .expect("me:image");
        assert_eq!(
            image_ref(report.images().project()),
            Some("localhost:1/u:latest")
        );
        assert_eq!(
            report.images().project().unwrap().via().map(|a| a.as_str()),
            Some("me")
        );
    }

    /// V13: an undeclared alias is a load error (no OCI fallback), and a declared
    /// source without an image says which.
    #[test]
    fn v13_an_undeclared_alias_is_an_error_not_an_oci_reference() {
        let f = SourcesFixture::new();
        let error = format!(
            "{:#}",
            f.with_project(&format!(
                "image = \"rpeo:image\"\n{}",
                sources_block(&[HOME_SOURCE])
            ))
            .expect_err("undeclared alias")
        );
        assert!(
            error.contains("names a source alias that sources does not declare"),
            "{error}"
        );
        assert!(
            !error.contains("rpeo"),
            "the alias must not be echoed: {error}"
        );

        let f = SourcesFixture::new();
        f.write_repo(".agent-vm/config.toml", &one_tool("r"));
        let error = format!(
            "{:#}",
            f.with_project(&format!(
                "image = \"repo:image\"\n{}",
                sources_block(&[REPO_SOURCE])
            ))
            .expect_err("no image")
        );
        assert!(error.contains("but that file declares no image"), "{error}");

        let f = SourcesFixture::new();
        let error = format!(
            "{:#}",
            f.with_project(&format!(
                "image = \"home:image\"\n{}",
                sources_block(&[HOME_SOURCE])
            ))
            .expect_err("absent file")
        );
        assert!(error.contains("but that file does not exist"), "{error}");

        // The implicit alias is declared too.
        let f = SourcesFixture::new();
        f.write_user("image = \"localhost:1/u:latest\"\n");
        let report = f
            .with_project("image = \"home:image\"\n")
            .expect("implicit alias selection");
        assert_eq!(
            image_ref(report.images().project()),
            Some("localhost:1/u:latest")
        );
    }

    /// V15 (R1): `sources` is a reserved set name in both set tables, so a
    /// top-level key written after the header is named rather than misparsed.
    #[test]
    fn v15_sources_is_reserved_in_both_set_tables() {
        for (table, sentence) in [
            ("mount_sets", "is not a mount set"),
            ("egress_sets", "is not an egress set"),
        ] {
            let f = Fixture::new();
            f.user(&format!("[{table}]\nsources = []\n"));
            let error = format!("{:#}", f.load().expect_err(table));
            assert!(error.contains(sentence), "{table}: {error}");
            assert!(error.contains("sources is not"), "{table}: {error}");
        }
    }

    /// #958: `allow_tools` is an ordinary unknown root key, refused by the
    /// typed schema decode rather than a custom gate.
    #[test]
    fn allow_tools_is_refused_as_an_unknown_key() {
        let f = Fixture::new();
        let error = format!("{:#}", f.project("allow_tools = []\n").load().unwrap_err());
        assert!(error.contains("invalid TOML or tool schema"), "{error}");
        f.project("")
            .load()
            .expect("a keyless project config loads");

        let f = Fixture::new();
        let error = format!("{:#}", f.user("allow_tools = []\n").load().unwrap_err());
        assert!(error.contains("invalid TOML or tool schema"), "{error}");
        f.user("").load().expect("a keyless user config loads");
    }

    /// #749: the project's declaration outranks every sourced one for the bare
    /// spelling, and the source definition stays reachable as `<alias>:<name>`.
    #[test]
    fn a_project_tool_shadows_a_source_tool_of_the_same_name() {
        let f = SourcesFixture::new();
        let repo = f.write_repo(
            "r.toml",
            "[[tools]]\nname = \"lint\"\ncommand = \"repo-lint\"\n",
        );
        let report = f
            .with_project(&format!(
                "{}\n[[tools]]\nname = \"lint\"\ncommand = \"project-lint\"\n",
                source_table("repo", &repo, false, true)
            ))
            .expect("the shadowed pair loads");
        assert_eq!(report.conflicts().len(), 1, "one shadow is reported");
        let catalog = report.catalog().unwrap();
        assert_eq!(entry_of(catalog, "lint").tool().command(), "project-lint");
        assert_eq!(
            entry_of(catalog, "repo:lint").tool().command(),
            "repo-lint",
            "the sourced definition keeps its qualified spelling"
        );
        assert!(
            catalog.name_conflict("lint").is_none(),
            "the rank settles it"
        );
    }

    /// #749: two sources with no project declaration leave the bare name in
    /// conflict; each candidate keeps its qualified verb and the refusal names
    /// both.
    #[test]
    fn an_unqualified_conflict_names_both_candidates() {
        let f = SourcesFixture::new();
        let one = f.write_repo(
            "one.toml",
            "[[tools]]\nname = \"lint\"\ncommand = \"one-lint\"\n",
        );
        let two = f.write_repo(
            "two.toml",
            "[[tools]]\nname = \"lint\"\ncommand = \"two-lint\"\n",
        );
        let report = f
            .with_project(&format!(
                "{}{}",
                source_table("one", &one, false, true),
                source_table("two", &two, false, true)
            ))
            .expect("a bare-name conflict is not a load error");
        let catalog = report.catalog().unwrap();
        let conflict = catalog
            .name_conflict("lint")
            .expect("two sources leave the bare name in conflict");
        let refusal = conflict.refusal().to_string();
        assert!(refusal.contains("one:lint"), "{refusal}");
        assert!(refusal.contains("two:lint"), "{refusal}");
        // The exact sentence ADR-0079 prints, spacing included: one list grammar
        // shared with `doctor`, so the fix is the separator, not a second
        // renderer.
        assert_eq!(
            refusal,
            format!(
                "config: {}: \"lint\" is declared by source one {} and source two {}; \
                 launch one as \"one:lint\" or \"two:lint\", or rename one definition",
                crate::one_line::quoted_path(f.project_config()),
                crate::one_line::quoted_path(&one),
                crate::one_line::quoted_path(&two),
            )
        );
        assert!(
            catalog
                .as_slice()
                .iter()
                .all(|entry| entry.label() != "lint"),
            "no entry may claim a name in conflict"
        );
        assert_eq!(entry_of(catalog, "one:lint").tool().command(), "one-lint");
        assert_eq!(entry_of(catalog, "two:lint").tool().command(), "two-lint");
    }

    /// #749: the renamed fifth trigger is still a presence trigger. A symlinked
    /// default user config that declares `default_tools` is refused by the
    /// verified read before any typed decode — the arm the mutation row
    /// `default-tools-authority-operand-dropped` removes.
    #[test]
    fn default_tools_presence_requires_the_verified_read() {
        for body in ["default_tools = []\n", "default_tools = 7\n"] {
            let f = Fixture::new();
            let error = f.symlinked_user(body).load().unwrap_err().to_string();
            assert_eq!(
                error,
                format!(
                    "config: {:?}: default_tools requires config.toml to be a regular file, but \
                     it is reached through a symbolic link; its target may be writable by a guest \
                     or project, so review the default_tools list before trusting the file (a \
                     symlinked config without default_tools still works)",
                    f.user
                ),
                "{body}"
            );
        }
    }

    // -- (trust, allow) matrix, adoption order, and the #736 seam ----------

    /// One explicit `[[sources]]` table, spelled the way a user writes it.
    fn source_table(name: &str, path: &Path, trust: bool, allow: bool) -> String {
        let mut out = format!(
            "[[sources]]\nname = {name:?}\npath = {:?}\n",
            path.display().to_string()
        );
        if trust {
            out.push_str("trust = true\n");
        }
        if allow {
            out.push_str("allow = true\n");
        }
        out
    }

    /// Every top-level adoptable key one source can declare, in TOML order
    /// (top-level keys before `[network]`/`[[tools]]`).
    fn adopting_source_body() -> String {
        "image = \"localhost:1/s:latest\"\n\
         mounts = [\"/host:/guest:ro\"]\n\
         \
         [network]\nallow_lan = true\nallow_egress = [\"10.0.0.0/8\"]\n\
         [[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"openai\"]\n"
            .to_string()
    }

    impl SourcesFixture {
        /// Load with a caller-supplied policy, for the ordering/observation rows
        /// that need a hook. Production's policy is the same type.
        fn load_with_policy(
            &self,
            approval: &mut crate::config_pins::PinsContentPolicy,
        ) -> Result<ConfigReport> {
            load_with_content_approval(&self.paths(), None, approval)
        }
    }

    /// The 2x2 matrix. An unapproved `trust = false` source refuses under
    /// **both** `allow` values (D2); once approved, `allow = true` adopts every
    /// top-level key and `allow = false` adopts none but still supplies tools.
    /// The launch facets and the pin field are asserted, not only `Ok`.
    #[test]
    fn the_four_trust_allow_combinations_are_independent() {
        for trust in [false, true] {
            for allow in [false, true] {
                let label = format!("trust={trust}, allow={allow}");
                let f = SourcesFixture::new();
                let path = if trust {
                    // Outside the checkout, in the 0700 test base.
                    let path = f.base().join("team.toml");
                    fs::write(&path, adopting_source_body()).unwrap();
                    path
                } else {
                    f.write_repo("team.toml", &adopting_source_body())
                };
                let project = source_table("team", &path, trust, allow);
                f.write_project(&project);
                if !trust {
                    // Neither `allow` value may decode, adopt or parse an
                    // unapproved file.
                    let unapproved = f.load_unapproved();
                    let error = format!("{:#}", unapproved.expect_err(&label));
                    assert!(
                        error.contains("1 pinned source is not approved for this project"),
                        "{label}: {error}"
                    );
                    let unapproved = f.load_unapproved().unwrap_err();
                    let pending = unapproved
                        .downcast_ref::<crate::config_pins::UnapprovedSources>()
                        .unwrap_or_else(|| panic!("{label}: a typed refusal"));
                    assert_eq!(pending.pending().len(), 1, "{label}");
                    assert_eq!(
                        pending.pending()[0].reason(),
                        crate::config_pins::PendingReason::NeverApproved,
                        "{label}"
                    );
                }
                let report = f.load().unwrap_or_else(|error| panic!("{label}: {error}"));
                if !trust {
                    let pin = report.sources().entries()[0]
                        .pin()
                        .unwrap_or_else(|| panic!("{label}: an approved pin is reported"));
                    assert!(pin.active(), "{label}");
                    assert_eq!(
                        pin.key(),
                        &crate::config_pins::PinRecordKey::source(
                            crate::config_pins::PinKey::for_source(
                                &crate::config_sources::normalize_lexical_absolute(&path).unwrap()
                            )
                            .unwrap()
                        ),
                        "{label}"
                    );
                } else {
                    assert!(
                        report.sources().entries()[0].pin().is_none(),
                        "{label}: a trusted source is unpinned"
                    );
                }
                if allow {
                    assert_eq!(
                        report.images().fallback().map(|f| f.alias().as_str()),
                        Some("team"),
                        "{label}: the fallback image is adopted"
                    );
                    assert_eq!(
                        report.user_mounts().map(UserMounts::len),
                        Some(1),
                        "{label}: mounts are adopted"
                    );
                    let network = report.user_network().expect(label.as_str());
                    assert_eq!(network.egress().lan, Some(true), "{label}");
                    assert!(launch_names(&report).contains(&"t".to_owned()), "{label}");
                } else {
                    assert_eq!(report.images().fallback(), None, "{label}");
                    assert_eq!(report.images().user(), None, "{label}");
                    assert!(report.user_mounts().is_none(), "{label}");
                    assert_eq!(report.user_network(), None, "{label}");
                    assert!(
                        launch_names(&report).contains(&"t".to_owned()),
                        "{label}: a declaration is a launch verb at either allow value (#749)"
                    );
                    let entry = &report.sources().entries()[0];
                    assert_eq!(entry.inert().labels(), ["image", "mounts", "[network]"]);
                    assert_eq!(
                        entry.inert().with_image(true).labels(),
                        ["image", "mounts", "[network]"]
                    );
                }
            }
        }
    }

    /// An inert source is still selectable, key by key: `ALIAS:image` reaches an
    /// `allow = false` file explicitly, and its declarations are launchable by
    /// their qualified spelling (#749).
    #[test]
    fn inert_declarations_are_selectable_explicitly() {
        for trust in [false, true] {
            let f = SourcesFixture::new();
            let path = if trust {
                let path = f.base().join("team.toml");
                fs::write(&path, adopting_source_body()).unwrap();
                path
            } else {
                f.write_repo("team.toml", &adopting_source_body())
            };
            let project = format!(
                "image = \"team:image\"\n{}",
                source_table("team", &path, trust, false)
            );
            let report = f
                .with_project(&project)
                .unwrap_or_else(|error| panic!("trust={trust}: {error}"));
            assert_eq!(
                image_ref(report.images().project()),
                Some("localhost:1/s:latest"),
                "trust={trust}"
            );
            assert_eq!(report.images().project().unwrap().file(), path.as_path());
            assert!(
                launch_names(&report).contains(&"t".to_owned()),
                "trust={trust}"
            );
            // The mount and the egress table stay inert: only the two explicit
            // selections above are in force.
            assert!(report.user_mounts().is_none(), "trust={trust}");
            assert_eq!(report.user_network(), None, "trust={trust}");
            assert!(
                report.sources().entries()[0]
                    .inert()
                    .labels()
                    .contains(&"mounts"),
                "trust={trust}"
            );
        }
    }

    /// The pin check runs before UTF-8/TOML decoding for **both** `allow`
    /// values: an unapproved file with deliberately broken TOML reports pending,
    /// never a syntax or unknown-tool error.
    #[test]
    fn the_approval_gate_runs_before_decoding() {
        for allow in [false, true] {
            let f = SourcesFixture::new();
            let path = f.write_repo("team.toml", "network = [unclosed\n");
            let project = source_table("team", &path, false, allow);
            f.write_project(&project);
            let error = format!("{:#}", f.load_unapproved().expect_err("pending"));
            assert!(
                error.contains("1 pinned source is not approved for this project"),
                "allow={allow}: the approval refusal must precede the parse: {error}"
            );
            assert!(
                !error.contains("unclosed") && !error.contains("TOML"),
                "allow={allow}: nothing from the unapproved file is echoed: {error}"
            );
            assert!(
                error.contains(&path.display().to_string()),
                "allow={allow}: the pending file is named: {error}"
            );
        }
    }

    /// The pin seam end to end: approved bytes adopt everything, and one changed
    /// (still valid) byte is refused before adoption, naming the approved
    /// baseline.
    #[test]
    fn approved_untrusted_bytes_adopt_and_changed_bytes_do_not() {
        let f = SourcesFixture::new();
        let body = adopting_source_body();
        let path = f.write_repo("team.toml", &body);
        let project = source_table("team", &path, false, true);
        f.write_project(&project);

        let first_hash = crate::config_pins::ContentHash::of(body.as_bytes());
        let report = f.load().expect("approved bytes are adopted");
        assert_eq!(
            report.images().fallback().map(|f| f.alias().as_str()),
            Some("team")
        );
        assert_eq!(report.user_mounts().map(UserMounts::len), Some(1));
        assert_eq!(
            report.user_network().map(|n| n.egress().lan),
            Some(Some(true))
        );
        assert!(launch_names(&report).contains(&"t".to_owned()));
        let pin = report.sources().entries()[0]
            .pin()
            .expect("an approved pin");
        assert_eq!(pin.hash(), first_hash);
        assert!(pin.active());

        // One byte changed, still valid TOML: the load refuses before adoption
        // and names the previously approved digest as the baseline.
        let mut changed = body.clone().into_bytes();
        let offset = changed
            .windows(4)
            .position(|window| window == b"host")
            .expect("the body declares a mount");
        changed[offset] = b'H';
        fs::write(&path, &changed).unwrap();
        let error = f
            .load_unapproved()
            .expect_err("changed bytes were not approved");
        let unapproved = error
            .downcast_ref::<crate::config_pins::UnapprovedSources>()
            .expect("a typed pending refusal");
        assert_eq!(
            unapproved.pending()[0].reason(),
            crate::config_pins::PendingReason::Changed {
                last_active: first_hash
            }
        );
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains(&format!("last approved {first_hash}")),
            "{rendered}"
        );
    }

    /// First-wins in `[[sources]]` order, and the project image outranks it.
    #[test]
    fn the_fallback_image_is_the_first_allowed_source_in_order() {
        let pair = |first_allow: bool, second_allow: bool| {
            let f = SourcesFixture::new();
            let one = f.base().join("one.toml");
            let two = f.base().join("two.toml");
            fs::write(&one, "image = \"localhost:1/one:latest\"\n").unwrap();
            fs::write(&two, "image = \"localhost:1/two:latest\"\n").unwrap();
            (
                f,
                format!(
                    "{}{}",
                    source_table("one", &one, true, first_allow),
                    source_table("two", &two, true, second_allow)
                ),
            )
        };

        let (f, project) = pair(true, true);
        let report = f.with_project(&project).unwrap();
        assert_eq!(
            image_ref(report.images().fallback().map(|f| f.image())),
            Some("localhost:1/one:latest")
        );
        let rows: Vec<(&str, String)> = report
            .images()
            .source_images()
            .iter()
            .map(|row| (row.alias().as_str(), format!("{:?}", row.status())))
            .collect();
        assert_eq!(rows[1].0, "two");
        assert!(
            rows[1].1.contains("OverriddenBySource"),
            "the later allowed row names the winner: {rows:?}"
        );

        let (f, project) = pair(false, true);
        let report = f.with_project(&project).unwrap();
        assert_eq!(
            image_ref(report.images().fallback().map(|f| f.image())),
            Some("localhost:1/two:latest")
        );
        assert_eq!(
            report.sources().entries()[0].inert().labels(),
            ["image"],
            "the unselected allow = false image is the only inert key"
        );

        // The project image outranks the fallback, and the winner is recorded as
        // overridden rather than silently dropped.
        let (f, project) = pair(true, true);
        let report = f
            .with_project(&format!(
                "image = \"localhost:1/project:latest\"\n{project}"
            ))
            .unwrap();
        assert_eq!(
            image_ref(report.images().project()),
            Some("localhost:1/project:latest")
        );
        assert_eq!(report.images().fallback(), None);
        assert!(
            report
                .images()
                .source_images()
                .iter()
                .all(|row| format!("{:?}", row.status()).contains("OverriddenByProject"))
        );
    }

    /// `mounts` union in `[[sources]]` order, then the project config; identical
    /// declarations dedupe, differing ones at one guest path are an error naming
    /// both files.
    #[test]
    fn adopted_mounts_union_in_order_and_dedupe_or_conflict() {
        let f = SourcesFixture::new();
        let one = f.base().join("one.toml");
        let two = f.base().join("two.toml");
        fs::write(&one, "mounts = [\"/a:/a:ro\", \"/shared:/shared:ro\"]\n").unwrap();
        fs::write(&two, "mounts = [\"/shared:/shared:ro\", \"/b:/b:rw\"]\n").unwrap();
        let project = format!(
            "mounts = [\"/c:/c:ro\"]\n{}{}",
            source_table("one", &one, true, true),
            source_table("two", &two, true, true)
        );
        let report = f.with_project(&project).unwrap();
        let guests: Vec<String> = report
            .user_mounts()
            .expect("adopted mounts")
            .defaults()
            .expect("the project declared one")
            .leaves()
            .iter()
            .map(|leaf| leaf.request.mount.guest.display().to_string())
            .collect();
        assert_eq!(guests, ["/a", "/shared", "/b", "/c"]);
        assert_eq!(
            report.user_mounts().unwrap().files().last().unwrap(),
            f.project_config(),
            "the project config is the last contributor"
        );

        // Differing declarations at one guest path conflict, naming both files.
        fs::write(&two, "mounts = [\"/elsewhere:/shared:ro\"]\n").unwrap();
        let error = format!("{:#}", f.with_project(&project).unwrap_err());
        assert!(
            error.contains("both declare the same guest path"),
            "{error}"
        );
        assert!(error.contains(&one.display().to_string()), "{error}");
        assert!(error.contains(&two.display().to_string()), "{error}");
    }

    /// `[network]` unions in `[[sources]]` order and the project's explicit
    /// booleans override the sources'.
    #[test]
    fn adopted_network_unions_in_order_and_the_project_overrides_booleans() {
        let f = SourcesFixture::new();
        let one = f.base().join("one.toml");
        let two = f.base().join("two.toml");
        fs::write(
            &one,
            "[network]\nallow_lan = true\nallow_internet_egress = true\nallow_egress = [\"a.example\"]\n",
        )
        .unwrap();
        fs::write(
            &two,
            "[network]\nallow_host = true\nallow_internet_egress = false\nallow_egress = [\"b.example\"]\n",
        )
        .unwrap();
        let project = format!(
            "[network]\nallow_internet_egress = false\nallow_egress = [\"c.example\"]\n{}{}",
            source_table("one", &one, true, true),
            source_table("two", &two, true, true)
        );
        let report = f.with_project(&project).unwrap();
        let network = report.user_network().expect("merged network");
        let egress = network.egress();
        assert_eq!(
            (egress.internet, egress.lan, egress.host),
            (Some(false), Some(true), Some(true)),
            "sources OR-union, the project overrides"
        );
        let granted: Vec<String> = egress
            .allowances
            .allowances()
            .map(ToString::to_string)
            .collect();
        assert_eq!(granted, ["a.example", "b.example", "c.example"]);
        assert_eq!(
            network.files(),
            [one.clone(), two.clone(), f.project_config().to_path_buf()]
        );
    }

    /// ADR-0076 R3: a `trust = true, allow = false` source's `mounts` and
    /// `[network]` are inert. The load must succeed and adopt nothing — a
    /// launch-plan negative control, because `load()` returning `Ok` alone would
    /// pass a mutant that quietly bound the mount.
    #[test]
    fn allow_false_trusted_source_mounts_stay_inert() {
        let f = SourcesFixture::new();
        let path = f.base().join("team.toml");
        fs::write(&path, "mounts = [\"/host:/guest:ro\"]\n").unwrap();
        let report = f
            .with_project(&source_table("team", &path, true, false))
            .expect("inert mounts load");
        assert!(report.user_mounts().is_none(), "nothing is adopted");
        assert_eq!(report.sources().entries()[0].inert().labels(), ["mounts"]);
    }

    #[test]
    fn allow_false_trusted_source_network_stays_inert() {
        let f = SourcesFixture::new();
        let path = f.base().join("team.toml");
        fs::write(
            &path,
            "[network]\nallow_lan = true\nallow_egress = [\"10.0.0.0/8\"]\n",
        )
        .unwrap();
        let report = f
            .with_project(&source_table("team", &path, true, false))
            .expect("inert [network] loads");
        assert!(report.user_network().is_none(), "nothing is adopted");
        assert_eq!(
            report.sources().entries()[0].inert().labels(),
            ["[network]"]
        );
    }

    /// ADR-0076 R2.2: a `trust = true` path inside the active checkout is refused
    /// before any byte is read, even when the file itself is perfectly safe.
    #[test]
    fn trusted_source_inside_checkout_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let f = SourcesFixture::new();
        let path = f.repo("team.toml");
        fs::write(&path, "image = \"localhost:1/team:latest\"\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let error = format!(
            "{:#}",
            f.with_project(&source_table("team", &path, true, false))
                .expect_err("an in-checkout trusted path is refused")
        );
        assert!(
            error.contains("inside the active checkout"),
            "the boundary refusal, not a file-measurement one: {error}"
        );
    }

    /// ADR-0076 R2.2: a trusted source whose final symlink targets a checkout file
    /// is refused with the **route** sentence, not as a generic symlink.
    #[test]
    fn trusted_source_symlink_into_checkout_reports_route_refusal() {
        let f = SourcesFixture::new();
        let target = f.repo("side.toml");
        fs::write(&target, "image = \"localhost:1/side:latest\"\n").unwrap();
        let link = f.base().join("link.toml");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = format!(
            "{:#}",
            f.with_project(&source_table("team", &link, true, false))
                .expect_err("a link into the checkout is refused")
        );
        assert!(
            error.contains("symbolic link whose target resolves inside the active project"),
            "{error}"
        );
        assert!(
            !error.contains("reached through a symbolic link"),
            "the route wording must win: {error}"
        );
    }

    /// ADR-0076 R2.3: a non-default trusted source is verified unconditionally, so
    /// a group-writable regular file with valid TOML (declaring no authority field)
    /// is still refused.
    #[test]
    fn trusted_source_group_writable_regular_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let f = SourcesFixture::new();
        let path = f.base().join("team.toml");
        fs::write(&path, "image = \"localhost:1/team:latest\"\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o620)).unwrap();
        let error = format!(
            "{:#}",
            f.with_project(&source_table("team", &path, true, false))
                .expect_err("a group-writable trusted file is refused")
        );
        assert!(error.contains("group- or other-writable"), "{error}");
        assert!(error.contains("a trusted source"), "{error}");
    }

    /// ADR-0073 + ADR-0076 R3: the project config is verified before its own
    /// `mounts`/`[network]` are adopted, so a writable one grants neither.
    #[test]
    fn unsafe_project_config_mounts_and_network_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let body = "mounts = [\"/host:/guest:ro\"]\n[network]\nallow_lan = true\n";
        let f = SourcesFixture::new();
        f.write_project(body);
        fs::set_permissions(f.project_config(), fs::Permissions::from_mode(0o620)).unwrap();
        let error = format!("{:#}", f.load().expect_err("a writable project config"));
        assert!(error.contains("group- or other-writable"), "{error}");
        assert!(error.contains("project config"), "{error}");

        // The positive control: the same bytes are adopted once the file is private.
        let f = SourcesFixture::new();
        f.write_project(body);
        fs::set_permissions(f.project_config(), fs::Permissions::from_mode(0o600)).unwrap();
        let report = f.load().expect("a private project config may grant");
        assert_eq!(report.user_mounts().map(UserMounts::len), Some(1));
        assert_eq!(
            report.user_network().map(|n| n.egress().lan),
            Some(Some(true))
        );
    }

    /// ADR-0076 R3 / #736 D2: an unapproved `trust = false, allow = true`
    /// source is a typed pending refusal before decoding, so no unpinned bytes
    /// can grant ambient authority.
    #[test]
    fn untrusted_allow_true_source_is_refused_before_pinning() {
        let f = SourcesFixture::new();
        let path = f.write_repo("team.toml", &adopting_source_body());
        f.write_project(&source_table("team", &path, false, true));
        let error = f
            .load_unapproved()
            .expect_err("unpinned adoption is refused");
        let unapproved = error
            .downcast_ref::<crate::config_pins::UnapprovedSources>()
            .expect("a typed pending refusal");
        assert_eq!(unapproved.pending().len(), 1);
        assert!(matches!(
            unapproved.pending()[0].subject,
            crate::config_pins::PinSubject::Source { allow: true, .. }
        ));
        assert!(format!("{error:#}").contains("agent-vm config approve"));
    }

    // -- #736 phase 4: the pin-aware load, inspection, and refusals --------

    impl SourcesFixture {
        fn store_dir(&self) -> PathBuf {
            self.config.parent().unwrap().to_path_buf()
        }

        fn pins_file(&self) -> PathBuf {
            self.store_dir().join(crate::config_pins::PINS_FILE)
        }

        fn pins_lock(&self) -> PathBuf {
            self.store_dir().join(crate::config_pins::LOCK_FILE)
        }

        /// The typed root error, or a panic naming what came back instead.
        fn pending_error(&self) -> crate::config_pins::UnapprovedSources {
            let error = self.load_unapproved().expect_err("a pending refusal");
            error
                .downcast::<crate::config_pins::UnapprovedSources>()
                .expect("a typed UnapprovedSources root error")
        }
    }

    fn independent_sha256(bytes: &[u8]) -> String {
        use sha2::{Digest as _, Sha256};
        let digest = Sha256::digest(bytes);
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("sha256:{hex}")
    }

    /// V17/R8: the refusal is typed, its digest is independently correct, its
    /// `Display` is the documented sentence, and it retains every inspected
    /// source plus the store observation.
    #[test]
    fn v17_an_unapproved_source_is_one_typed_refusal_with_the_r8_text() {
        let f = SourcesFixture::new();
        let body = one_tool("repo-tool");
        let path = f.write_repo("repo.toml", &body);
        f.write_project(&sources_block(&["repo ./repo.toml"]));

        let error = f.load_unapproved().expect_err("unapproved");
        let unapproved = error
            .downcast_ref::<crate::config_pins::UnapprovedSources>()
            .expect("a typed UnapprovedSources root error");
        assert_eq!(unapproved.pending().len(), 1);
        assert_eq!(unapproved.entries().len(), 1);
        let source = &unapproved.pending()[0];
        assert_eq!(
            source.reason(),
            crate::config_pins::PendingReason::NeverApproved
        );
        assert_eq!(source.hash.to_string(), independent_sha256(body.as_bytes()));
        assert!(
            unapproved.observed().is_some(),
            "the store state is retained"
        );

        let expected = format!(
            "config: {}: 1 pinned source is not approved for this project:\n  sources[0] repo {}: \
             never approved (current {})\nreview the change with `agent-vm config diff` and \
             approve it with `agent-vm config approve`, or run an eligible launch — a tool verb, \
             `run` or `--` — in this project's interactive terminal",
            crate::one_line::quoted_path(f.project_config()),
            crate::one_line::quoted_path(&path),
            independent_sha256(body.as_bytes()),
        );
        assert_eq!(error.to_string(), expected);
        assert!(!f.pins_file().exists(), "the load wrote no manifest");
        assert!(!f.pins_lock().exists(), "the load created no lock");
    }

    /// V18: an approved source reports `active`, and a trusted source never
    /// reads or creates the pin store at all.
    #[test]
    fn v18_approved_sources_report_a_pin_and_trusted_sources_have_none() {
        // Implicit home (trusted) only.
        let f = SourcesFixture::new();
        f.write_user(&one_tool("u"));
        let report = f.load().expect("trusted load");
        assert!(report.sources().entries()[0].pin().is_none());
        assert!(!f.pins_file().exists(), "no pins.json for a trusted load");
        assert!(!f.pins_lock().exists(), "no pins.lock for a trusted load");

        // Explicit non-default trusted source, outside the checkout.
        let f = SourcesFixture::new();
        let trusted = f.base().join("team.toml");
        fs::write(&trusted, one_tool("t")).unwrap();
        let report = f
            .with_project(&source_table("team", &trusted, true, true))
            .expect("trusted source load");
        assert!(report.sources().entries()[0].pin().is_none());
        assert!(!f.pins_file().exists());
        assert!(!f.pins_lock().exists());

        // An approved untrusted source carries its pin.
        let f = SourcesFixture::new();
        f.write_repo("repo.toml", &one_tool("r"));
        let report = f
            .with_project(&sources_block(&["repo ./repo.toml"]))
            .expect("approved untrusted");
        let pin = report.sources().entries()[0]
            .pin()
            .expect("an approved untrusted source is pinned");
        assert!(pin.active(), "the approved digest was activated");
        assert!(f.pins_file().exists());
    }

    /// V19/R6: a modification after approval is `Changed` against the recorded
    /// active digest, not `NeverApproved` and not a fresh approval.
    #[test]
    fn v19_an_edit_after_approval_reports_the_active_baseline() {
        let f = SourcesFixture::new();
        let first = one_tool("r");
        let path = f.write_repo("repo.toml", &first);
        f.write_project(&sources_block(&["repo ./repo.toml"]));
        f.load().expect("first approval");

        let first_hash = crate::config_pins::ContentHash::of(first.as_bytes());
        let changed = one_tool("s");
        fs::write(&path, &changed).unwrap();
        let unapproved = f.pending_error();
        assert_eq!(
            unapproved.pending()[0].reason(),
            crate::config_pins::PendingReason::Changed {
                last_active: first_hash
            }
        );
        assert!(
            format!("{unapproved}").contains(&format!("last approved {first_hash}")),
            "{unapproved}"
        );
    }

    /// V20 (load half): after two approvals, switching back to the first is an
    /// `Ok` load whose pin is approved but no longer active.
    #[test]
    fn v20_a_switch_back_to_an_approved_version_is_inactive_not_pending() {
        let f = SourcesFixture::new();
        let a = one_tool("a");
        let b = one_tool("b");
        let path = f.write_repo("repo.toml", &a);
        f.write_project(&sources_block(&["repo ./repo.toml"]));

        let first = f.load().expect("approve A");
        assert!(first.sources().entries()[0].pin().unwrap().active());
        fs::write(&path, &b).unwrap();
        let second = f.load().expect("approve B");
        assert!(second.sources().entries()[0].pin().unwrap().active());

        fs::write(&path, &a).unwrap();
        let back = f.load().expect("A is still approved");
        let pin = back.sources().entries()[0].pin().expect("approved pin");
        assert_eq!(
            pin.hash(),
            crate::config_pins::ContentHash::of(a.as_bytes())
        );
        assert!(!pin.active(), "A is approved but not the active baseline");
    }

    /// #738 B3.4: the precedence table, one cell per site and fault.
    ///
    /// Moving the project's *lookups* after the reads changes which refusal a
    /// doubly-broken config reports, so every cell is pinned rather than
    /// discovered. Three winners follow from the split (G11):
    ///
    /// * the project's own syntax, schema and direct claims are decided before any
    ///   source is read, so they beat a pending pin (`ProjectSyntax`);
    /// * a lookup that would need a source's bytes waits for the read, so a pending
    ///   pin and a source's own error both beat it;
    /// * only once every source is read and approved does the lookup speak
    ///   (`ProjectLookup`), naming the project file and the site.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Site {
        TopLevelMounts,
        ToolMounts,
        Network,
        /// #738 P3: the project's own `[mount_sets]` entry.
        MountSetEntry,
        /// #738 P3: the project's own `[egress_sets]` entry.
        EgressSetEntry,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Fault {
        /// A reference with three colons: malformed at every site.
        Malformed,
        /// A bare word: the migration refusal, mount sites only.
        BareWord,
        /// Two direct declarations of one guest path, mount sites only.
        DirectConflict,
        /// A well-formed reference nothing declares.
        UnknownReference,
        /// A valid declaration that loads.
        Valid,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Source {
        Pending,
        /// Approved bytes whose own `mounts = 7` cannot parse.
        ApprovedBroken,
        ApprovedValid,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Winner {
        ProjectSyntax,
        Pending,
        SourceError,
        ProjectLookup,
        Loads,
    }

    /// `f` is the fixture, so the classifier can name each file the way a refusal
    /// does.
    fn winner(f: &SourcesFixture, result: &Result<ConfigReport>) -> Winner {
        let Err(error) = result else {
            return Winner::Loads;
        };
        if error
            .downcast_ref::<crate::config_pins::UnapprovedSources>()
            .is_some()
        {
            return Winner::Pending;
        }
        let text = format!("{error:#}");
        // The project's own bytes, decided before any source is opened.
        for marker in [
            "a mount-set reference is set:NAME",
            "a bare word is not a mount declaration",
            "claims the same guest path as",
            "an egress reference must be set:NAME",
        ] {
            if text.contains(marker) && text.contains(&format!("{:?}", f.project_config())) {
                return Winner::ProjectSyntax;
            }
        }
        // The sourced file's own parse, which the read reaches before the lookup.
        if text.contains("mounts: must be an array of strings")
            && text.contains(&format!("{:?}", f.repo("r.toml")))
        {
            return Winner::SourceError;
        }
        if text.contains("no file this project reads declares")
            && text.contains(&format!("{:?}", f.project_config()))
        {
            return Winner::ProjectLookup;
        }
        panic!("unclassified refusal: {text}");
    }

    #[test]
    fn project_errors_and_pending_pins_follow_the_precedence_table() {
        // One entry per (site, fault): a mount declaration is not an allowance, so
        // the egress site's values are its own.
        let entry_of = |site: Site, fault: Fault| -> &'static str {
            match (site, fault) {
                (_, Fault::Malformed) => "set:a:b:c",
                (_, Fault::Valid) if matches!(site, Site::Network | Site::EgressSetEntry) => {
                    "corp.example.com"
                }
                (_, Fault::Valid) => "/ok:/ok:ro",
                (_, Fault::UnknownReference) => "set:missing",
                (_, Fault::BareWord) => "agent",
                (_, Fault::DirectConflict) => "/a:/g:ro\", \"/b:/g:ro",
            }
        };
        // Root keys first: a bare key after `[[sources]]` belongs to that source.
        let project_body = |site: Site, fault: Fault| -> String {
            let entry = entry_of(site, fault);
            let sources = sources_block(&["repo:allow ./r.toml"]);
            match site {
                Site::TopLevelMounts => format!("mounts = [\"{entry}\"]\n{sources}"),
                Site::ToolMounts => format!(
                    "{sources}\n[[tools]]\nname = \"t\"\ncommand = \"/bin/echo\"\nmounts = [\"{entry}\"]\n"
                ),
                Site::Network => format!("{sources}\n[network]\nallow_egress = [\"{entry}\"]\n"),
                Site::MountSetEntry => {
                    format!("{sources}\n[mount_sets]\nall = [\"{entry}\"]\n")
                }
                Site::EgressSetEntry => {
                    format!("{sources}\n[egress_sets]\nall = [\"{entry}\"]\n")
                }
            }
        };
        // Which cells a site has: the mount-only faults do not exist for egress.
        let faults = |site: Site| -> Vec<Fault> {
            match site {
                Site::TopLevelMounts | Site::ToolMounts => vec![
                    Fault::Malformed,
                    Fault::BareWord,
                    Fault::DirectConflict,
                    Fault::UnknownReference,
                    Fault::Valid,
                ],
                Site::Network | Site::EgressSetEntry => {
                    vec![Fault::Malformed, Fault::UnknownReference, Fault::Valid]
                }
                Site::MountSetEntry => vec![
                    Fault::Malformed,
                    Fault::BareWord,
                    Fault::UnknownReference,
                    Fault::Valid,
                ],
            }
        };
        for site in [
            Site::TopLevelMounts,
            Site::ToolMounts,
            Site::Network,
            Site::MountSetEntry,
            Site::EgressSetEntry,
        ] {
            for fault in faults(site) {
                for source in [
                    Source::Pending,
                    Source::ApprovedBroken,
                    Source::ApprovedValid,
                ] {
                    let f = SourcesFixture::new();
                    match source {
                        Source::Pending | Source::ApprovedValid => {
                            f.write_repo("r.toml", &one_tool("r"));
                        }
                        Source::ApprovedBroken => {
                            f.write_repo("r.toml", "mounts = 7\n");
                        }
                    }
                    f.write_project(&project_body(site, fault));
                    let result = match source {
                        Source::Pending => f.load_unapproved(),
                        // Approves the candidate bytes, then loads again: the
                        // broken file is approved *and* unparseable, which is what
                        // makes the source error reachable at all.
                        Source::ApprovedBroken | Source::ApprovedValid => f.load(),
                    };
                    let syntax_fault = matches!(
                        fault,
                        Fault::Malformed | Fault::BareWord | Fault::DirectConflict
                    );
                    let expected = if syntax_fault {
                        Winner::ProjectSyntax
                    } else {
                        match (fault, source) {
                            (Fault::UnknownReference, Source::Pending) => Winner::Pending,
                            (Fault::UnknownReference, Source::ApprovedBroken) => {
                                Winner::SourceError
                            }
                            (Fault::UnknownReference, Source::ApprovedValid) => {
                                Winner::ProjectLookup
                            }
                            (Fault::Valid, Source::Pending) => Winner::Pending,
                            (Fault::Valid, Source::ApprovedBroken) => Winner::SourceError,
                            (Fault::Valid, Source::ApprovedValid) => Winner::Loads,
                            _ => unreachable!("a syntax fault never reaches the sources"),
                        }
                    };
                    assert_eq!(
                        winner(&f, &result),
                        expected,
                        "{site:?} {fault:?} {source:?}: {:?}",
                        result.err().map(|error| format!("{error:#}"))
                    );
                }
            }
        }
    }

    /// G4: a project tool's own `mounts` are validated against the project's own
    /// declarations and bound through the load's scope — not against an empty
    /// catalog, and not by a second decision after the catalog was built.
    #[test]
    fn a_project_tool_resolves_its_own_mounts_through_the_scope() {
        let f = Fixture::new();
        f.user("[mount_sets]\nagent = [\"/u:/u:ro\"]\n");
        f.project(&tool(
            "name = \"t\"\ncommand = \"t\"\nmounts = [\"set:agent\", \"/p:/p:ro\"]\n",
        ));
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(guest_mounts(catalog, "t"), ["/u", "/p"]);
        let origins: Vec<String> = entry_of(catalog, "t")
            .mounts()
            .requests()
            .map(|request| request.origin.to_string())
            .collect();
        assert!(
            origins[0].starts_with("mount_sets[\"agent\"][0] in"),
            "{origins:?}"
        );
        assert!(origins[0].contains(f.user.to_str().unwrap()), "{origins:?}");
        assert!(
            origins[1].starts_with("tools[0].mounts[1] in"),
            "{origins:?}"
        );
        assert!(
            origins[1].contains(f.project.to_str().unwrap()),
            "{origins:?}"
        );

        // The claim is decided by the late merge, and it names *both* files: the
        // reader has two edits to make and only one of them is in front of them.
        let f = Fixture::new();
        f.user("[mount_sets]\nagent = [\"/u:/u:ro\"]\n");
        f.project(&tool(
            "name = \"t\"\ncommand = \"t\"\nmounts = [\"set:agent\", \"/x:/u:rw\"]\n",
        ));
        let error = format!("{:#}", f.load().unwrap_err());
        assert_eq!(
            error,
            format!(
                "config: {}: tools[0].mounts[1] conflicts with {}: mount_sets[0][0]: both \
                 declare the same guest path; remove or align one of them",
                crate::one_line::quoted_path(&f.project),
                crate::one_line::quoted_path(&f.user)
            )
        );
    }

    /// A1/G9: a present default user config that declares no namespace still
    /// answers `who is `home``, and its captured verdict is what answers — before
    /// its (empty) table is read. Every surface is checked in its **own** load,
    /// because a project refusal masks whatever the CLI would have done.
    #[test]
    fn an_unverified_user_config_refuses_a_qualified_reference_before_its_contents() {
        const TOOLS_ONLY: &str = "[[tools]]\nname = \"x\"\ncommand = \"x\"\n";
        const VERDICT: &str = "refuses a group- or other-writable config.toml";
        // A tools-only file at mode 0664: it loads (ADR-0040 keeps the dotfile
        // compatibility for a file with no authority-bearing field) with a failed
        // verdict, and it declares no `[egress_sets]` and no `[mount_sets]`.
        let refused = |project: &str| -> String {
            let f = Fixture::new();
            f.user_with_mode(TOOLS_ONLY, 0o664);
            f.project(project);
            format!("{:#}", f.load().unwrap_err())
        };

        // The project's own two sites.
        let error = refused("mounts = [\"set:home:agent\"]\n");
        assert!(error.contains(VERDICT), "{error}");
        assert!(!error.contains("declares no mount set"), "{error}");
        let error = refused("[network]\nallow_egress = [\"set:home:corp\"]\n");
        assert!(error.contains(VERDICT), "{error}");
        assert!(!error.contains("declares no egress set"), "{error}");

        // Both flags, each in a load of its own: the file loads, so the reference
        // is the only thing that can refuse, and the CLI answers through the same
        // captured verdict the project would.
        let f = Fixture::new();
        f.user_with_mode(TOOLS_ONLY, 0o664);
        f.project("");
        let report = f.load().expect("a tools-only file at 0664 still loads");
        static NO_TOOL_MOUNTS: std::sync::LazyLock<ResolvedMountList> =
            std::sync::LazyLock::new(ResolvedMountList::empty);
        let error = format!(
            "{:#}",
            crate::mount_selection::select(
                crate::mount_selection::AutomaticMounts {
                    user: report.user_mounts(),
                    tool: &NO_TOOL_MOUNTS,
                    sets: Some(&report.set_scopes().mounts),
                },
                crate::mount_selection::ConfigMountPolicy::Apply,
                &["set:home:agent".to_owned()],
            )
            .expect_err("--mount names the unverified file")
        );
        assert!(error.contains("parsing --mount"), "{error}");
        assert!(error.contains(VERDICT), "{error}");
        assert!(!error.contains("declares no mount set"), "{error}");
        let error = crate::egress_reference::resolve(
            vec![crate::egress_reference::AllowanceEntry::parse("set:home:corp").unwrap()],
            Some(crate::egress_reference::ReferenceScope::Project {
                scope: &report.set_scopes().egress,
                file: &f.project,
            }),
        )
        .map(|_| ())
        .expect_err("--allow-egress names the unverified file")
        .error
        .to_string();
        assert!(error.contains(VERDICT), "{error}");
        assert!(!error.contains("declares no egress set"), "{error}");

        // The control: the same file private loads, and then the namespace really
        // is empty, so the sentence is about the sets it does not declare.
        let f = Fixture::new();
        f.user(TOOLS_ONLY);
        f.project("mounts = [\"set:home:agent\"]\n");
        let error = format!("{:#}", f.load().unwrap_err());
        assert!(error.contains("declares no mount set"), "{error}");
        let f = Fixture::new();
        f.user(TOOLS_ONLY);
        f.project("[network]\nallow_egress = [\"set:home:corp\"]\n");
        let error = format!("{:#}", f.load().unwrap_err());
        assert!(error.contains("declares no egress set"), "{error}");
    }

    /// #738 B2.2, the P2 half: the case list a project's reference sites share,
    /// resolved against the only holder P2 has. P3 adds the holder-mixing rows
    /// (local, conflict, qualified bypass) once a project may declare sets.
    #[test]
    fn project_set_references_follow_the_scope_rule() {
        const USER_SETS: &str =
            "[mount_sets]\nagent = [\"/u:/u:ro\"]\n[egress_sets]\ncorp = [\"corp.example.com\"]\n";
        // One probe per site: the project's own body plus the entry under test.
        // A root `mounts` key must precede `[[sources]]`, or TOML scopes it into
        // that source.
        let refusals = |project: &str, mount: &str, egress: &str| -> Vec<(String, String)> {
            let mut out = Vec::new();
            for (body, site) in [
                (format!("mounts = [\"{mount}\"]\n{project}"), "mounts[0]"),
                (
                    format!(
                        "{project}\n[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [\"{mount}\"]\n"
                    ),
                    "tools[0].mounts[0]",
                ),
                (
                    format!("{project}\n[network]\nallow_egress = [\"{egress}\"]\n"),
                    "network.allow_egress[0]",
                ),
            ] {
                let f = SourcesFixture::new();
                f.write_user(USER_SETS);
                f.write_project(&body);
                match f.load() {
                    Ok(_) => out.push((site.to_owned(), String::new())),
                    Err(error) => out.push((site.to_owned(), format!("{error:#}"))),
                }
            }
            out
        };

        // The user file is the only holder, so a bare name resolves to it and the
        // default user's own alias names it.
        for entry in ["set:agent", "set:home:agent"] {
            let egress = entry.replace("agent", "corp");
            for (site, error) in refusals(&sources_block(&[HOME_SOURCE]), entry, &egress) {
                assert!(error.is_empty(), "{entry} at {site}: {error}");
            }
        }

        // A bare name nothing declares is `Unknown`, at the site that asked.
        for (site, error) in refusals(&sources_block(&[HOME_SOURCE]), "set:missing", "set:missing")
        {
            assert!(error.contains(&site), "{site}: {error}");
            assert!(
                error.contains("no file this project reads declares")
                    || error.contains("declares no mount set"),
                "{site}: {error}"
            );
        }

        // A named miss is `UnknownInSource`: never a fallback to another file.
        for (site, error) in refusals(
            &sources_block(&[HOME_SOURCE]),
            "set:home:other",
            "set:home:other",
        ) {
            assert!(error.contains(&site), "{site}: {error}");
            assert!(
                error.contains("declares no mount set") || error.contains("declares no egress set"),
                "{site}: {error}"
            );
        }

        // An undeclared alias names the aliases the project *does* declare, and
        // the egress sentence stays value-free about the set's name.
        const SENTINEL: &str = "sk-live-SENTINEL";
        for (site, error) in refusals(
            &sources_block(&[HOME_SOURCE]),
            &format!("set:ghost:{SENTINEL}"),
            &format!("set:ghost:{SENTINEL}"),
        ) {
            assert!(error.contains(&site), "{site}: {error}");
            assert!(
                error.contains("is not a source this project declares")
                    || error.contains("source alias is not one this project declares"),
                "{site}: {error}"
            );
            assert!(error.contains("it declares home"), "{site}: {error}");
        }

        // A declared file that does not exist is named with its path.
        let f = SourcesFixture::new();
        f.write_project(&format!(
            "mounts = [\"set:home:agent\"]\n{}",
            sources_block(&[HOME_SOURCE])
        ));
        let error = format!("{:#}", f.load().unwrap_err());
        assert!(
            error.contains("does not exist")
                && error.contains(&f.user_config().display().to_string()),
            "{error}"
        );

        // A renamed default user answers to its own alias, and only that one.
        let f = SourcesFixture::new();
        f.write_user("[mount_sets]\nagent = [\"/u:/u:ro\"]\n");
        f.write_project(&format!(
            "mounts = [\"set:dot:agent\"]\n{}",
            sources_block(&[&format!("dot:trust:allow {}", f.user_config().display())])
        ));
        let report = f.load().expect("set:dot:agent resolves");
        let origins: Vec<String> = report
            .user_mounts()
            .expect("the project declared a list")
            .defaults()
            .expect("it is a defaults list")
            .requests()
            .map(|request| request.origin.to_string())
            .collect();
        assert!(
            origins
                .iter()
                .any(|origin| origin.contains("mount_sets[\"agent\"][0]")),
            "{origins:?}"
        );
        let f = SourcesFixture::new();
        f.write_user("[mount_sets]\nagent = [\"/u:/u:ro\"]\n");
        f.write_project(&format!(
            "mounts = [\"set:home:agent\"]\n{}",
            sources_block(&[&format!("dot:trust:allow {}", f.user_config().display())])
        ));
        let error = format!("{:#}", f.load().unwrap_err());
        assert!(
            error.contains("\"home\" is not a source this project declares")
                && error.contains("it declares dot"),
            "{error}"
        );

        // A `use_mounts`/`use_egress` choice settles the one holder it names, and
        // a choice nothing could settle is still a load error.
        let f = SourcesFixture::new();
        f.write_user("[mount_sets]\nagent = [\"/u:/u:ro\"]\n");
        f.write_project(&format!(
            "use_mounts = [\"home:agent\"]\nmounts = [\"set:agent\"]\n{}",
            sources_block(&[HOME_SOURCE])
        ));
        f.load().expect("the choice names a declared set");
        let f = SourcesFixture::new();
        f.write_user("[mount_sets]\nagent = [\"/u:/u:ro\"]\n");
        f.write_project(&format!(
            "use_egress = [\"home:missing\"]\n{}",
            sources_block(&[HOME_SOURCE])
        ));
        let error = format!("{:#}", f.load().unwrap_err());
        assert!(
            error.contains("use_egress[0]") && error.contains("declares no [egress_sets]"),
            "{error}"
        );
    }

    /// V21: an unapproved source is the pending refusal, never "unknown tool";
    /// malformed TOML is never parsed.
    #[test]
    fn v21_pending_wins_over_tool_resolution_and_parsing() {
        let f = SourcesFixture::new();
        f.write_repo("repo.toml", &one_tool("lint"));
        f.write_project(&sources_block(&["repo ./repo.toml"]));
        let error = format!("{:#}", f.load_unapproved().expect_err("pending"));
        assert!(
            error.contains("is not approved for this project"),
            "{error}"
        );
        assert!(
            !error.contains("unknown tool") && !error.contains("does not declare"),
            "{error}"
        );

        let f = SourcesFixture::new();
        f.write_repo("repo.toml", "network = [unclosed\n");
        f.write_project(&sources_block(&["repo ./repo.toml"]));
        let unapproved = f.pending_error();
        assert_eq!(unapproved.pending().len(), 1);
    }

    /// V22: a non-UTF-8 candidate is a config UTF-8 refusal, never offered for
    /// approval and never wrapped in `UnapprovedSources`.
    #[test]
    fn v22_a_non_utf8_candidate_is_refused_not_offered_for_approval() {
        let f = SourcesFixture::new();
        let path = f.repo("binary.toml");
        fs::write(&path, b"[[tools]]\nname = \"\xff\"\n").unwrap();
        f.write_project(&sources_block(&["repo ./binary.toml"]));

        let error = f.load_unapproved().expect_err("binary");
        assert!(
            error
                .downcast_ref::<crate::config_pins::UnapprovedSources>()
                .is_none(),
            "a binary source is not an approval candidate"
        );
        assert!(
            format!("{error:#}").contains("is not valid UTF-8"),
            "{error:#}"
        );
        assert!(!f.pins_file().exists());
        assert!(!f.pins_lock().exists());

        // A healthy store does not change the answer: the binary is still not
        // offered for approval, and the existing approval is untouched.
        let f = SourcesFixture::new();
        f.write_repo("good.toml", &one_tool("good"));
        f.write_project(&sources_block(&["good ./good.toml"]));
        f.load().expect("one healthy approval");
        let pins_before = fs::read(f.pins_file()).unwrap();
        fs::write(f.repo("bin.toml"), b"name = \"\xff\"\n").unwrap();
        f.write_project(&sources_block(&["good ./good.toml", "bin ./bin.toml"]));
        let error = f
            .load_unapproved()
            .expect_err("binary beside a healthy store");
        assert!(
            error
                .downcast_ref::<crate::config_pins::UnapprovedSources>()
                .is_none(),
            "a binary source is not an approval candidate"
        );
        assert!(format!("{error:#}").contains("is not valid UTF-8"));
        assert_eq!(fs::read(f.pins_file()).unwrap(), pins_before);
    }

    /// V23/R4: a damaged manifest is the store refusal for a project with pinned
    /// sources, and is not even read when every source is trusted.
    #[test]
    fn v23_a_damaged_store_is_named_only_when_a_pinned_source_needs_it() {
        let f = SourcesFixture::new();
        f.write_repo("repo.toml", &one_tool("r"));
        f.write_project(&sources_block(&["repo ./repo.toml"]));
        fs::write(f.pins_file(), b"not json").unwrap();
        let error = format!("{:#}", f.load_unapproved().expect_err("damaged"));
        assert!(
            error.contains(&f.pins_file().display().to_string()),
            "the store file is named: {error}"
        );
        assert!(
            error.contains("the source pin store could not be used"),
            "{error}"
        );

        // The same damage is irrelevant to a trusted-only load: not read.
        let f = SourcesFixture::new();
        f.write_user(&one_tool("u"));
        f.write_project(&format!("{}\n", sources_block(&[HOME_SOURCE])));
        fs::write(f.pins_file(), b"not json").unwrap();
        f.load().expect("a trusted load never reads pins.json");
    }

    /// V24(a)/(b): retargeting needs a fresh approval even for identical bytes,
    /// and a change at the same key is `Changed`; (c) two spellings that
    /// normalize identically are one key.
    #[test]
    fn v24_retargeting_is_a_new_key_and_spelling_is_normalized() {
        use crate::config_pins::PinKey;

        let f = SourcesFixture::new();
        let body = one_tool("r");
        f.write_repo("a.toml", &body);
        f.write_repo("b.toml", &body);
        f.write_project(&sources_block(&["repo ./a.toml"]));
        f.load().expect("approve a.toml");

        // (a) identical bytes at a new path is still never approved.
        f.write_project(&sources_block(&["repo ./b.toml"]));
        let unapproved = f.pending_error();
        assert_eq!(
            unapproved.pending()[0].reason(),
            crate::config_pins::PendingReason::NeverApproved
        );

        // (b) a retarget at the same key with different bytes is Changed.
        f.write_project(&sources_block(&["repo ./a.toml"]));
        fs::write(f.repo("a.toml"), one_tool("s")).unwrap();
        let unapproved = f.pending_error();
        assert!(matches!(
            unapproved.pending()[0].reason(),
            crate::config_pins::PendingReason::Changed { .. }
        ));

        // (c) `.` and repeated separators normalize to one key.
        let one = PinKey::for_source(Path::new("/w/app/conf/./a.toml")).unwrap();
        let two = PinKey::for_source(Path::new("/w/app/conf//a.toml")).unwrap();
        assert_eq!(one, two);
    }

    /// V25: the key is the lexical path the entry named, so an in-checkout
    /// symlink is pinned under its own spelling; identical bytes behind a new
    /// target stay approved, different bytes do not.
    #[test]
    fn v25_a_checkout_symlink_keeps_its_lexical_key() {
        let f = SourcesFixture::new();
        let body = one_tool("r");
        f.write_repo("a.toml", &body);
        f.write_repo("b.toml", &body);
        std::os::unix::fs::symlink(f.repo("a.toml"), f.repo("link.toml")).unwrap();
        f.write_project(&sources_block(&["repo ./link.toml"]));
        f.load().expect("approve through the link");

        let manifest = fs::read_to_string(f.pins_file()).unwrap();
        assert!(
            manifest.contains(&format!("{}/link.toml\"", f.checkout().display())),
            "the key is the lexical spelling: {manifest}"
        );
        assert!(
            !manifest.contains(&format!("{}/a.toml\"", f.checkout().display())),
            "the target is not a second key: {manifest}"
        );

        // Retarget with identical bytes: the same key and digest stay approved.
        fs::remove_file(f.repo("link.toml")).unwrap();
        std::os::unix::fs::symlink(f.repo("b.toml"), f.repo("link.toml")).unwrap();
        f.load().expect("identical bytes stay approved");

        // Different bytes behind the new target are pending.
        fs::write(f.repo("b.toml"), one_tool("s")).unwrap();
        assert_eq!(f.pending_error().pending().len(), 1);
    }

    /// V26: one refusal lists every pending source in `[[sources]]` order, and a
    /// mixed project retains both the approved and the pending entry.
    #[test]
    fn v26_pending_sources_are_collected_in_declaration_order() {
        let f = SourcesFixture::new();
        f.write_repo("one.toml", &one_tool("one"));
        f.write_repo("two.toml", &one_tool("two"));
        f.write_project(&sources_block(&["one ./one.toml", "two ./two.toml"]));
        let unapproved = f.pending_error();
        assert_eq!(unapproved.pending().len(), 2);
        assert_eq!(unapproved.entries().len(), 2);
        assert_eq!(unapproved.pending()[0].subject.alias().as_str(), "one");
        assert_eq!(unapproved.pending()[1].subject.alias().as_str(), "two");
        let rendered = format!("{unapproved}");
        assert!(rendered.contains("2 pinned sources are not approved"));
        let one = rendered.find("one.toml").unwrap();
        let two = rendered.find("two.toml").unwrap();
        assert!(one < two, "declaration order is kept: {rendered}");

        // Mixed: approve both, change one, and both entries survive.
        let f = SourcesFixture::new();
        f.write_repo("one.toml", &one_tool("one"));
        f.write_repo("two.toml", &one_tool("two"));
        f.write_project(&sources_block(&["one ./one.toml", "two ./two.toml"]));
        f.load().expect("both approved");
        fs::write(f.repo("two.toml"), one_tool("changed")).unwrap();
        let unapproved = f.pending_error();
        assert_eq!(unapproved.entries().len(), 2);
        assert_eq!(unapproved.pending().len(), 1);
        assert!(matches!(
            unapproved.entries()[0].status,
            crate::config_pins::InspectedStatus::Approved { .. }
        ));
        assert!(matches!(
            unapproved.entries()[1].status,
            crate::config_pins::InspectedStatus::Pending(_)
        ));
    }

    /// V27/R7: a path that cannot be a pin key is refused with the "cannot pin
    /// it" clause before any store is opened.
    #[test]
    fn v27_an_unpinnable_path_is_refused_before_the_store() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let path = PathBuf::from(OsString::from_vec(b"/w/app/\xff.toml".to_vec()));
        let entry = crate::config_sources::SourceEntry::for_tests(false, path);
        // The project config does not exist; a store read would fail the load
        // with a store error if it were attempted first.
        let project = Path::new("/nonexistent/store/config.toml");
        let error =
            super::declared_pin_keys(&[entry], None, None, Some(project)).expect_err("unpinnable");
        assert!(
            error.to_string().contains("cannot pin it"),
            "the key refusal, not a store error: {error}"
        );
        assert!(
            error
                .to_string()
                .contains("the source path is not valid UTF-8"),
            "{error}"
        );
    }

    /// The ordering guarantee, proven by instrumentation: the store lookup hook
    /// runs before UTF-8 validation rejects an unapproved binary, and before an
    /// approved malformed file's TOML error.
    #[test]
    fn the_lookup_happens_before_utf8_and_before_decoding() {
        use std::cell::Cell;
        use std::rc::Rc;

        // Unapproved binary: UTF-8 rejects only after the lookup.
        let f = SourcesFixture::new();
        fs::write(f.repo("bin.toml"), b"name = \"\xff\"\n").unwrap();
        f.write_project(&sources_block(&["repo ./bin.toml"]));
        let looked_up = Rc::new(Cell::new(false));
        let flag = Rc::clone(&looked_up);
        let mut policy = crate::config_pins::PinsContentPolicy::with_lookup_hook(
            f.paths().project.as_ref(),
            Box::new(move |_, _| flag.set(true)),
        );
        let error = f.load_with_policy(&mut policy).expect_err("binary");
        assert!(looked_up.get(), "the lookup ran before UTF-8 validation");
        assert!(format!("{error:#}").contains("is not valid UTF-8"));

        // Approved malformed TOML: the lookup approved these bytes, then the
        // parser (not the pin check) reports the syntax error.
        let f = SourcesFixture::new();
        f.write_repo("bad.toml", "network = [unclosed\n");
        f.write_project(&sources_block(&["repo ./bad.toml"]));
        f.approve_pending();
        let looked_up = Rc::new(Cell::new(false));
        let flag = Rc::clone(&looked_up);
        let mut policy = crate::config_pins::PinsContentPolicy::with_lookup_hook(
            f.paths().project.as_ref(),
            Box::new(move |_, _| flag.set(true)),
        );
        let error = f
            .load_with_policy(&mut policy)
            .expect_err("approved bytes reach the parser");
        assert!(looked_up.get(), "the lookup ran before decoding");
        assert!(
            error
                .downcast_ref::<crate::config_pins::UnapprovedSources>()
                .is_none(),
            "approved bytes are not pending"
        );
        assert!(
            format!("{error:#}").contains("TOML") || format!("{error:#}").contains("expected"),
            "the parse error is the refusal: {error:#}"
        );
    }

    /// V39(c): an approved `(false, false)` source with malformed inert values
    /// loads, stays inert, and an explicit `ALIAS:image` still selects its image.
    #[test]
    fn an_approved_inert_source_with_malformed_values_still_loads_and_selects() {
        let f = SourcesFixture::new();
        let body = "image = \"localhost:1/inert:latest\"\nnetwork = 42\nmounts = \"bad\"\n\
                    [[tools]]\nname = \"t\"\ncommand = \"t\"\n";
        f.write_repo("team.toml", body);
        f.write_project(&format!(
            "image = \"team:image\"\n{}",
            source_table("team", &f.repo("team.toml"), false, false)
        ));
        let report = f.load().expect("approved inert values load");
        assert_eq!(
            image_ref(report.images().project()),
            Some("localhost:1/inert:latest")
        );
        assert!(report.user_mounts().is_none());
        assert_eq!(report.user_network(), None);
        assert!(
            report.sources().entries()[0]
                .inert()
                .labels()
                .contains(&"mounts")
        );
        assert!(report.sources().entries()[0].pin().is_some());
    }

    /// V39(e): approval is of bytes, not attributes. Toggling `allow` on an
    /// already-pinned source adopts its top-level keys without a fresh approval
    /// or a new pin.
    #[test]
    fn toggling_allow_on_an_approved_source_needs_no_fresh_consent() {
        let f = SourcesFixture::new();
        f.write_repo("team.toml", &adopting_source_body());
        f.write_project(&source_table("team", &f.repo("team.toml"), false, false));
        let inert = f.load().expect("approved, inert");
        assert!(inert.user_mounts().is_none());
        let pins_before = fs::read(f.pins_file()).unwrap();

        f.write_project(&source_table("team", &f.repo("team.toml"), false, true));
        let adopted = f.load_unapproved().expect("same bytes, now allowed");
        assert_eq!(
            adopted.user_mounts().map(UserMounts::len),
            Some(1),
            "the approved mount list is now adopted"
        );
        assert_eq!(
            adopted.user_network().map(|network| network.egress().lan),
            Some(Some(true))
        );
        assert!(launch_names(&adopted).contains(&"t".to_owned()));
        assert_eq!(
            fs::read(f.pins_file()).unwrap(),
            pins_before,
            "no new approval was recorded"
        );
    }

    /// V40 (load half): a checkout source resolving outside the project refuses
    /// before reading the target, discloses no sentinel bytes, and leaves no
    /// store file behind.
    #[test]
    fn an_untrusted_checkout_escape_discloses_nothing_and_creates_no_store() {
        let f = SourcesFixture::new();
        let outside = tempfile::tempdir().unwrap();
        let sentinel = outside.path().canonicalize().unwrap().join("sentinel.toml");
        fs::write(&sentinel, "SECRET-SENTINEL-736\n").unwrap();
        std::os::unix::fs::symlink(&sentinel, f.repo("link.toml")).unwrap();
        f.write_project(&sources_block(&["repo ./link.toml"]));
        let error = format!("{:#}", f.load_unapproved().expect_err("escape"));
        assert!(
            error.contains("checkout source resolves outside the project directory"),
            "{error}"
        );
        assert!(!error.contains("SECRET-SENTINEL-736"), "{error}");
        assert_eq!(
            fs::read_to_string(&sentinel).unwrap(),
            "SECRET-SENTINEL-736\n"
        );
        assert!(!f.pins_file().exists());
        assert!(!f.pins_lock().exists());
    }

    /// Inspection stops before trusted reads, image resolution, authorization
    /// and any write; an unknown `Only` key is rejected before a file is opened.
    #[test]
    fn inspection_is_staged_read_only_and_rejects_unknown_keys() {
        let f = SourcesFixture::new();
        f.write_repo("team.toml", "network = [unclosed\n");
        f.write_project(&format!(
            "image = \"nope:image\"\n{}",
            sources_block(&["team ./team.toml"])
        ));
        let inspection =
            inspect_pinned_sources(&f.paths(), &SourceSelection::All).expect("pending inspects");
        assert_eq!(inspection.pending().len(), 1);
        assert_eq!(inspection.all_declared_keys().len(), 1);
        assert!(!f.pins_file().exists(), "inspection wrote no manifest");
        assert!(!f.pins_lock().exists(), "inspection created no lock");

        // A `~` spelling would point outside the project; this one does not even
        // need to exist, because the key is rejected first.
        let missing = std::path::PathBuf::from("/nonexistent/x.toml");
        let subject = crate::config_pins::PinSubjectDisplay::new(
            crate::config_pins::PinAlias::Source(crate::config_sources::SourceAlias::for_test(
                "missing",
            )),
            missing.clone(),
            crate::config_pins::PinRecordKey::source(
                crate::config_pins::PinKey::for_source(&missing).unwrap(),
            ),
        );
        let error = inspect_pinned_sources(
            &f.paths(),
            &SourceSelection::Only(std::collections::BTreeSet::from([subject])),
        )
        .expect_err("unknown key");
        assert!(
            error.to_string().contains("is not a declared pinned file"),
            "{error}"
        );
        assert!(
            !error.to_string().contains("not found"),
            "no file was opened: {error}"
        );
    }

    /// #739 finding 6: inspection shares the verified read and decoder with the
    /// loader and stops before the authority-bearing tier build, so an unrelated
    /// broken `[network]` (or `mounts`, or tool declaration) cannot hide a valid
    /// `[[sources]]` table from a review.
    #[test]
    fn inspection_ignores_an_unrelated_semantic_error() {
        let f = SourcesFixture::new();
        f.write_repo("team.toml", &one_tool("r"));
        f.write_project(&format!(
            "[network]\nallow_egress = [\"set:bad name\"]\n{}",
            sources_block(&["team ./team.toml"])
        ));
        let inspection = inspect_pinned_sources(&f.paths(), &SourceSelection::All)
            .expect("inspection stops before the tier build");
        assert_eq!(inspection.pending().len(), 1);
        assert_eq!(inspection.pending()[0].subject.alias().as_str(), "team");
        // The loader still refuses the same file: inspection skipped the check,
        // it did not weaken it.
        let error = format!(
            "{:#}",
            f.load_unapproved()
                .expect_err("the loader refuses the network")
        );
        assert!(error.contains("network.allow_egress"), "{error}");
    }

    /// #739 finding 6: pin state opens only when there is a pinned source to
    /// judge, so a damaged manifest cannot block a project that declares none.
    #[test]
    fn a_damaged_manifest_does_not_block_a_project_with_no_pinned_sources() {
        let f = SourcesFixture::new();
        let store = f.project_config().parent().unwrap();
        fs::create_dir_all(store).unwrap();
        fs::write(store.join("pins.json"), b"not a manifest").unwrap();
        // No project config at all: implicit home sourcing, no pinned source.
        let inspection = inspect_pinned_sources(&f.paths(), &SourceSelection::All)
            .expect("nothing pinned, so no store is opened");
        assert!(inspection.pending().is_empty());
        assert!(inspection.observed().is_none());
        assert!(inspection.digest_inventory().is_empty());
        f.load()
            .expect("an implicit home source reads no pin state");

        // The same store with a declared `trust = true` source stays fine.
        f.write_user("");
        let trusted = f.write_repo("trusted.toml", &one_tool("t"));
        f.write_project(&source_table("trusted", &trusted, true, false));
        let inspection = inspect_pinned_sources(&f.paths(), &SourceSelection::All)
            .expect("a trusted source needs no pin state");
        assert!(inspection.pending().is_empty());
        assert!(inspection.observed().is_none());
    }

    /// Selection by source name: the spelling `config diff`/`--expect` take, with
    /// a refusal for an alias that is not a declared `trust = false` source.
    #[test]
    fn inspection_selects_by_alias_and_refuses_a_trusted_or_unknown_one() {
        use crate::config_sources::SourceAlias;
        let f = SourcesFixture::new();
        let a = f.write_repo("a.toml", &one_tool("a"));
        let b = f.write_repo("b.toml", &one_tool("b"));
        f.write_project(&format!(
            "{}{}",
            source_table("a", &a, false, false),
            source_table("b", &b, false, false)
        ));
        let alias = |name: &str| {
            std::collections::BTreeSet::from([crate::config_pins::PinAlias::Source(
                SourceAlias::parse(name).unwrap(),
            )])
        };
        let inspection = inspect_pinned_sources(&f.paths(), &SourceSelection::Aliases(alias("a")))
            .expect("alias selection");
        assert_eq!(inspection.pending().len(), 1);
        assert_eq!(inspection.pending()[0].subject.alias().as_str(), "a");
        assert_eq!(
            inspection.digest_inventory().len(),
            1,
            "the inventory names exactly what the selection read"
        );

        for name in ["home", "missing"] {
            let error = inspect_pinned_sources(&f.paths(), &SourceSelection::Aliases(alias(name)))
                .expect_err("not a declared trust = false source");
            assert!(
                error
                    .to_string()
                    .contains("no trust = false source is named"),
                "{error}"
            );
            assert!(
                !error.to_string().contains("not found"),
                "nothing was read: {error}"
            );
        }
    }

    /// D1: pinned bytes share the 4 MiB source budget with trusted sources.
    /// Exactly the limit loads; one byte more refuses, naming the total.
    #[test]
    fn pinned_and_trusted_sources_share_one_byte_budget() {
        let f = SourcesFixture::new();
        let trusted = f.base().join("trusted.toml");
        fs::write(&trusted, comment_config(1024 * 1024)).unwrap();
        let mut project = source_table("trusted", &trusted, true, false);
        for index in 0..3 {
            f.write_repo(&format!("big{index}.toml"), &comment_config(1024 * 1024));
            project.push_str(&source_table(
                &format!("big{index}"),
                &f.repo(&format!("big{index}.toml")),
                false,
                false,
            ));
        }
        f.write_project(&project);
        f.load().expect("exactly the shared budget");

        // One more legal pinned file pushes the total over, even though every
        // file on its own is under the per-file ceiling.
        let f = SourcesFixture::new();
        let trusted = f.base().join("trusted.toml");
        fs::write(&trusted, comment_config(1024 * 1024)).unwrap();
        let mut project = source_table("trusted", &trusted, true, false);
        for index in 0..4 {
            f.write_repo(&format!("big{index}.toml"), &comment_config(1024 * 1024));
            project.push_str(&source_table(
                &format!("big{index}"),
                &f.repo(&format!("big{index}.toml")),
                false,
                false,
            ));
        }
        let error = format!(
            "{:#}",
            f.with_project(&project).expect_err("over the budget")
        );
        assert!(
            error.contains(&format!(
                "the declared sources read more than {MAX_SOURCE_BYTES_TOTAL} bytes in total"
            )),
            "{error}"
        );
    }

    /// A pending source never creates store state: neither the load nor an
    /// inspection may leave a manifest or a lock behind.
    #[test]
    fn pending_sources_never_create_store_state() {
        let f = SourcesFixture::new();
        f.write_repo("repo.toml", &one_tool("r"));
        f.write_project(&sources_block(&["repo ./repo.toml"]));
        assert!(!f.pins_file().exists());
        assert!(!f.pins_lock().exists());
        let _ = f.load_unapproved().expect_err("pending");
        assert!(!f.pins_file().exists(), "the load wrote no manifest");
        assert!(!f.pins_lock().exists(), "the load created no lock");
        let _ = inspect_pinned_sources(&f.paths(), &SourceSelection::All).expect("inspection");
        assert!(!f.pins_file().exists(), "inspection wrote no manifest");
        assert!(!f.pins_lock().exists(), "inspection created no lock");
    }
    // -- #749 G: `default_tools` and `use_tools` ---------------------------

    /// One declaration whose grant is observable: a single credential name.
    fn granting(name: &str, provider: &str) -> String {
        format!(
            "[[tools]]\nname = \"{name}\"\ncommand = \"{name}\"\ncredentials = [\"{provider}\"]\n"
        )
    }

    /// The placement suffix both misplaced-key refusals carry.
    const PLACEMENT: &str = "must be written before the first table header";

    #[test]
    fn both_new_keys_are_accepted_at_the_project_root() {
        let f = SourcesFixture::new();
        f.with_project("default_tools = []\nuse_tools = []\n")
            .expect("both keys are project top-level fields");
        // A verified config that declares `default_tools` loads: the positive
        // control for the authority trigger that was landed ahead of the field.
        let f = SourcesFixture::new();
        f.write_user(&format!(
            "default_tools = [\"helper\"]\n{}",
            granting("helper", "openai")
        ));
        let report = f
            .with_project("[[tools]]\nname = \"mine\"\ncommand = \"mine\"\n")
            .expect("a verified user config that declares default_tools loads");
        let catalog = report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            vec![CredentialProvider::OpenAi],
            "the declared default grants"
        );
    }

    /// Root only: each table that can swallow a later assignment refuses the key
    /// by placement, and the refusal names the site it landed in.
    #[test]
    fn both_new_keys_are_refused_where_a_table_swallows_them() {
        for (body, key, site) in [
            (
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\ndefault_tools = []\n",
                "default_tools",
                "tools[0]",
            ),
            (
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\nuse_tools = []\n",
                "use_tools",
                "tools[0]",
            ),
            (
                "[[sources]]\nname = \"s\"\npath = \"/nowhere\"\ndefault_tools = []\n",
                "default_tools",
                "sources[0]",
            ),
            (
                "[network]\ndefault_tools = []\n",
                "default_tools",
                "[network]",
            ),
            ("network.use_tools = []\n", "use_tools", "[network]"),
        ] {
            let f = SourcesFixture::new();
            let error = format!("{:#}", f.with_project(body).unwrap_err());
            assert!(
                error.contains(&format!("{key} at {site}:")),
                "{body}: {error}"
            );
            assert!(error.contains(PLACEMENT), "{body}: {error}");
        }
        // The two set tables are declarations in every tier, so the placement
        // refusal is observed on the user file that declares them.
        for (body, key, site) in [
            (
                "[mount_sets.s]\ndefault_tools = []\n",
                "default_tools",
                "[mount_sets] definition 0",
            ),
            (
                "[egress_sets.s]\nuse_tools = []\n",
                "use_tools",
                "[egress_sets] definition 0",
            ),
        ] {
            let fixture = Fixture::new();
            let error = format!("{:#}", fixture.user(body).load().unwrap_err());
            assert!(
                error.contains(&format!("{key} at {site}:")),
                "{body}: {error}"
            );
            assert!(error.contains(PLACEMENT), "{body}: {error}");
        }
    }

    #[test]
    fn a_default_tools_entry_must_be_a_tool_name() {
        let f = SourcesFixture::new();
        let error = format!(
            "{:#}",
            f.with_project("default_tools = [\"*\"]\n").unwrap_err()
        );
        assert!(error.contains("default_tools[0]:"), "{error}");
        assert!(
            error.contains("name the tools a launch should provision"),
            "{error}"
        );
        assert!(!error.contains('*'), "the refusal echoes no value: {error}");
    }

    #[test]
    fn a_use_tools_entry_must_be_a_qualified_choice() {
        let f = SourcesFixture::new();
        for body in ["use_tools = [\"pi\"]\n", "use_tools = [\"a:b:c\"]\n"] {
            let error = format!("{:#}", f.with_project(body).unwrap_err());
            assert!(error.contains("use_tools[0]:"), "{body}: {error}");
            assert!(error.contains("<alias>:<name>"), "{body}: {error}");
        }
    }

    #[test]
    fn use_tools_may_not_target_one_tool_twice() {
        let f = SourcesFixture::new();
        let error = format!(
            "{:#}",
            f.with_project("use_tools = [\"one:pi\", \"two:pi\"]\n")
                .unwrap_err()
        );
        assert!(error.contains("use_tools[1]:"), "{error}");
        assert!(error.contains("already chosen at use_tools[0]"), "{error}");
    }

    /// Project-only is a property of the field: every other readable tier refuses
    /// it, including the embedded catalog, with one sentence.
    #[test]
    fn use_tools_is_project_only() {
        // The project positive: the key is accepted, empty included.
        let f = SourcesFixture::new();
        f.with_project("use_tools = []\n")
            .expect("the project may declare use_tools");
        // A user config.
        let fixture = Fixture::new();
        let error = format!(
            "{:#}",
            fixture
                .user("use_tools = [\"home:pi\"]\n")
                .load()
                .unwrap_err()
        );
        assert!(
            error.contains("only the project config may settle a default name"),
            "{error}"
        );
        // A sourced file, through the real route — in both `allow` values. An
        // `allow = false` source drops only its automatic grants; `use_tools` is
        // project-only by the field's own rule, not by the tier's inertness, so
        // hiding it behind a successful load would be silent acceptance of a
        // forbidden key (F2).
        for allow in [true, false] {
            let f = SourcesFixture::new();
            let path = f.base().join("one.toml");
            fs::write(&path, "use_tools = []\n").unwrap();
            let error = format!(
                "{:#}",
                f.with_project(&source_table("one", &path, true, allow))
                    .unwrap_err()
            );
            assert!(
                error.contains("only the project config may settle a default name"),
                "allow = {allow}: {error}"
            );
        }
        // The embedded catalog.
        let error = format!(
            "{:#}",
            tools_from_builtin_text("use_tools = []\n").unwrap_err()
        );
        assert!(
            error.contains("only the project config may settle a default name"),
            "{error}"
        );
        let error = format!(
            "{:#}",
            tools_from_builtin_text("default_tools = []\n").unwrap_err()
        );
        assert!(
            error.contains("default_tools cannot be declared by the built-in config"),
            "{error}"
        );
    }

    // -----------------------------------------------------------------------
    // #738 P1: the set-reference grammar, `use_mounts`/`use_egress`, and the
    // declared-alias inventory.
    // -----------------------------------------------------------------------

    /// AC3: a **sourced** file — the default user config included — may not write
    /// a qualified reference at any parsed site. It cannot know which alias a
    /// project gave it, so `<alias>:NAME` is refused where the entry is parsed.
    #[test]
    fn a_sourced_file_refuses_every_qualified_set_reference() {
        // The user tier's five sites. Egress sentences are value-free; mount
        // sentences quote the entry and name the numeric site.
        for (body, expected) in [
            (
                "mounts = [\"set:home:agent\"]\n",
                "mounts[0] \"set:home:agent\": a qualified set reference is for the project \
                 config and the command line; inside a sourced file write set:NAME, which \
                 resolves in this file only",
            ),
            (
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [\"set:home:agent\"]\n",
                "tools[0].mounts[0] \"set:home:agent\": a qualified set reference",
            ),
            (
                "[mount_sets]\ncorp = [\"set:home:agent\"]\n",
                "mount_sets[0][0] \"set:home:agent\": a qualified set reference",
            ),
            (
                "[egress_sets]\ncorp = [\"set:home:corp\"]\n",
                "egress_sets[0][0]: a qualified set reference is for the project config and the \
                 command line; inside a sourced file write set:NAME, which resolves in this file \
                 only",
            ),
            (
                "[network]\nallow_egress = [\"set:home:corp\"]\n",
                "network.allow_egress[0]: a qualified set reference",
            ),
        ] {
            let f = Fixture::new();
            let error = format!("{:#}", f.user(body).load().unwrap_err());
            assert!(
                error.contains(expected),
                "{body}: expected {expected:?} in {error}"
            );
        }
        // An `allow = true` source's top-level `mounts`, tool `mounts` and
        // `[network]`; the set-table sites are the loop below (P3).
        for (body, expected) in [
            (
                "mounts = [\"set:home:agent\"]\n",
                "mounts[0] \"set:home:agent\": a qualified set reference",
            ),
            (
                "[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [\"set:home:agent\"]\n",
                "tools[0].mounts[0] \"set:home:agent\": a qualified set reference",
            ),
            (
                "[network]\nallow_egress = [\"set:home:corp\"]\n",
                "network.allow_egress[0]: a qualified set reference",
            ),
        ] {
            let f = SourcesFixture::new();
            let path = f.base().join("team.toml");
            fs::write(&path, body).unwrap();
            let error = format!(
                "{:#}",
                f.with_project(&source_table("team", &path, true, true))
                    .expect_err("a sourced file refuses a qualified reference")
            );
            assert!(
                error.contains(expected),
                "{body}: expected {expected:?} in {error}"
            );
        }
        // #738 P3: the two set-table sites of a sourced file, for a `trust = true`
        // source and for an approved `trust = false` one. A sourced set entry is
        // the file's own namespace, so a qualified spelling there is the same
        // refusal — and the file's own alias is no exception (G9).
        for trust in [false, true] {
            for (body, expected) in [
                (
                    "[mount_sets]\ncorp = [\"set:home:agent\"]\n",
                    "mount_sets[0][0] \"set:home:agent\": a qualified set reference",
                ),
                (
                    "[egress_sets]\ncorp = [\"set:home:corp\"]\n",
                    "egress_sets[0][0]: a qualified set reference",
                ),
            ] {
                let f = SourcesFixture::new();
                let path = if trust {
                    let path = f.base().join("team.toml");
                    fs::write(&path, body).unwrap();
                    path
                } else {
                    f.write_repo("team.toml", body)
                };
                let error = format!(
                    "{:#}",
                    f.with_project(&source_table("team", &path, trust, true))
                        .expect_err("a sourced file's set entry refuses a qualified reference")
                );
                assert!(
                    error.contains(expected) && error.contains(&path.display().to_string()),
                    "trust={trust} {body}: {error}"
                );
            }
        }
    }

    /// AC2/§B5.2: `./` and other lexical relative spellings expand against the
    /// **captured** `ProjectDir` in every parsed config consumer — and nowhere
    /// else: `prepare` is what measures the result, and `..` is never normalized
    /// here.
    #[test]
    fn project_relative_mounts_expand_in_every_tier() {
        let f = SourcesFixture::new();
        let source = f.base().join("team.toml");
        fs::write(
            &source,
            "mounts = [\"./sp:/sp:ro\"]\n\
             [mount_sets]\nts = [\"./ts:/ts:ro\"]\n\
             [[tools]]\nname = \"st\"\ncommand = \"st\"\n\
             mounts = [\"./st:/st:ro\", \"../up:/up:ro\", \"set:ts\"]\n",
        )
        .unwrap();
        f.write_user(
            "mounts = [\"./up:/up:ro\"]\n\
             [mount_sets]\nus = [\"./us:/us:ro\"]\n\
             [[tools]]\nname = \"ut\"\ncommand = \"ut\"\nmounts = [\"./ut:/ut:ro\"]\n",
        );
        f.write_project(&format!(
            "mounts = [\"./pp:/pp:ro\", \"set:ps\"]\n{}{}\n\
             [mount_sets]\nps = [\"./ps:/ps:ro\"]\n",
            source_table("home", &f.user_config(), true, true),
            source_table("team", &source, true, true)
        ));
        let report = f.load().expect("relative host paths load");
        let checkout = f.checkout().display().to_string();
        let host_of = |guest: &str| -> String {
            report
                .user_mounts()
                .expect("mounts")
                .defaults()
                .expect("defaults")
                .requests()
                .find(|request| request.mount.guest.as_path() == Path::new(guest))
                .unwrap_or_else(|| panic!("{guest} missing from the defaults"))
                .mount
                .host
                .display()
                .to_string()
        };
        // #738 P3: a project set entry's `./` expands against the same capture.
        for (guest, name) in [("/up", "up"), ("/pp", "pp"), ("/sp", "sp"), ("/ps", "ps")] {
            assert_eq!(
                host_of(guest),
                format!("{checkout}/{name}"),
                "the top-level sites expand against the captured checkout"
            );
        }
        // A user `[mount_sets]` entry.
        let named = crate::config_mounts::MountSetName::parse("us").unwrap();
        assert_eq!(
            report
                .user_mounts()
                .expect("mounts")
                .requests_for_set(&named)
                .expect("the set exists")
                .requests()
                .next()
                .unwrap()
                .mount
                .host,
            PathBuf::from(format!("{checkout}/us"))
        );
        // Both tiers' tool lists, including the lexical `..` that is kept as
        // written (G12): the declared spelling is not silently normalized.
        let catalog = report.catalog().expect("the catalog builds");
        let hosts = |name: &str| -> Vec<String> {
            entry_of(catalog, name)
                .mounts()
                .requests()
                .map(|request| request.mount.host.display().to_string())
                .collect()
        };
        assert_eq!(hosts("ut"), [format!("{checkout}/ut")]);
        assert_eq!(
            hosts("st"),
            [
                format!("{checkout}/st"),
                format!("{checkout}/../up"),
                format!("{checkout}/ts")
            ],
            "a sourced set entry's `./` expands against the captured checkout"
        );
    }

    /// AC4 keys, first half: `use_mounts`/`use_egress` are the project config's
    /// own, by **presence**, at every other readable site — the sourced-file guard
    /// and the built-in guard are separate legs (B2.5).
    #[test]
    fn use_mounts_and_use_egress_are_project_only() {
        // The project positive: both keys are accepted, empty included.
        let f = SourcesFixture::new();
        f.with_project("use_mounts = []\nuse_egress = []\n")
            .expect("the project may declare both keys");
        for (key, noun) in [("use_mounts", "mount set"), ("use_egress", "egress set")] {
            let refusal = format!("only the project config may settle a {noun} name with {key}");
            // The default user config.
            let fixture = Fixture::new();
            let error = format!(
                "{:#}",
                fixture
                    .user(&format!("{key} = [\"home:x\"]\n"))
                    .load()
                    .unwrap_err()
            );
            assert!(error.contains(&refusal), "{key} in the user tier: {error}");
            // An `allow = true` and an `allow = false` source, through the real
            // route: the field's own rule, not the tier's inertness.
            for allow in [true, false] {
                let f = SourcesFixture::new();
                let path = f.base().join("one.toml");
                fs::write(&path, format!("{key} = []\n")).unwrap();
                let error = format!(
                    "{:#}",
                    f.with_project(&source_table("one", &path, true, allow))
                        .expect_err("a sourced file may not settle a lookup")
                );
                assert!(error.contains(&refusal), "{key} allow = {allow}: {error}");
            }
            // The embedded catalog.
            let error = format!(
                "{:#}",
                tools_from_builtin_text(&format!("{key} = []\n")).unwrap_err()
            );
            assert!(error.contains(&refusal), "{key} built-in: {error}");
        }
    }

    /// AC4 keys, second half: each entry is `<alias>:<name>`, targets one name
    /// only once, names a declared source, and names a set that source declares.
    #[test]
    fn use_set_entries_are_qualified_unique_and_declared() {
        let with_user_sets = || {
            let f = SourcesFixture::new();
            f.write_user(
                "[mount_sets]\nagent = [\"/h/a:/a:ro\"]\n[egress_sets]\ncorp = [\"a.example\"]\n",
            );
            f
        };
        // The positive controls: one choice per key, declared by the user file.
        let f = with_user_sets();
        f.with_project("use_mounts = [\"home:agent\"]\nuse_egress = [\"home:corp\"]\n")
            .expect("both choices name a set the user file declares");

        for (key, entries, expected) in [
            (
                "use_mounts",
                "[\"agent\"]",
                "write the choice as <alias>:<name>, the qualified spelling of the mount set",
            ),
            (
                "use_egress",
                "[\"corp\"]",
                "write the choice as <alias>:<name>, the qualified spelling of the egress set",
            ),
            (
                "use_mounts",
                "[\"home:a:b\"]",
                "write the choice as <alias>:<name>",
            ),
            (
                "use_mounts",
                "[\"home:agent\", \"home:agent\"]",
                "this entry already chosen at use_mounts[0]",
            ),
            (
                "use_mounts",
                "[\"home:nope\"]",
                "source \"home\" declares no [mount_sets]",
            ),
            (
                "use_egress",
                "[\"home:nope\"]",
                "source \"home\" declares no [egress_sets]",
            ),
            (
                "use_mounts",
                "[\"nope:agent\"]",
                "source \"nope\" is not a source this project declares",
            ),
        ] {
            let f = with_user_sets();
            let error = format!(
                "{:#}",
                f.with_project(&format!("{key} = {entries}\n"))
                    .expect_err("the choice is refused")
            );
            assert!(
                error.contains(expected),
                "{key} = {entries}: expected {expected:?} in {error}"
            );
            // The refusal names the project file, and never echoes a set name it
            // refused for existence beyond the quoted choice.
            assert!(
                error.contains(&f.project_config().display().to_string()),
                "{key} = {entries}: the project file must be named: {error}"
            );
        }
    }

    /// G9 on the choice path: a `use_*` entry names a holder, so the holder's
    /// captured verdict answers before its namespace does — including the
    /// tools-only file that declares no namespace at all. Reading the table
    /// first would report "declares no set" for a file the launch refuses.
    #[test]
    fn an_unverified_user_config_answers_a_use_choice_with_its_verdict() {
        const TOOLS_ONLY: &str = "[[tools]]\nname = \"x\"\ncommand = \"x\"\n";
        const VERDICT: &str = "refuses a group- or other-writable config.toml";
        let refused = |project: &str| -> String {
            let f = Fixture::new();
            f.user_with_mode(TOOLS_ONLY, 0o664);
            f.project(project);
            format!("{:#}", f.load().unwrap_err())
        };

        for (project, missing) in [
            (
                "use_mounts = [\"home:agent\"]\n",
                "declares no [mount_sets]",
            ),
            (
                "use_egress = [\"home:corp\"]\n",
                "declares no [egress_sets]",
            ),
        ] {
            let error = refused(project);
            assert!(error.contains(VERDICT), "{project}: {error}");
            assert!(!error.contains(missing), "{project}: {error}");
        }
    }

    /// A choice no reference consumes is still validated: a stale choice cannot
    /// load silently (the `use_tools` shape, moved to the project's lookup keys).
    #[test]
    fn every_use_set_choice_is_validated_without_a_consumer() {
        let f = SourcesFixture::new();
        f.write_user("[mount_sets]\nagent = [\"/h/a:/a:ro\"]\n");
        let error = format!(
            "{:#}",
            f.with_project("use_mounts = [\"home:stale\"]\n")
                .expect_err("an unconsumed choice is still checked")
        );
        assert!(
            error.contains("source \"home\" declares no [mount_sets]"),
            "{error}"
        );
        let error = format!(
            "{:#}",
            f.with_project("use_egress = [\"home:stale\"]\n")
                .expect_err("an unconsumed choice is still checked")
        );
        assert!(
            error.contains("source \"home\" declares no [egress_sets]"),
            "{error}"
        );
        // The valid-but-unused control: a declared set with no reference loads.
        let f = SourcesFixture::new();
        f.write_user("[mount_sets]\nagent = [\"/h/a:/a:ro\"]\n");
        f.with_project("use_mounts = [\"home:agent\"]\n")
            .expect("a valid unused choice loads");
    }

    /// #738/B8.3: both keys are root-only, and both are reserved set names, so a
    /// later assignment cannot be swallowed by a table header.
    #[test]
    fn use_set_keys_are_root_only_and_reserved() {
        for key in ["use_mounts", "use_egress"] {
            // Root-only, so a later assignment — in *any* table, the set tables
            // included — is refused before the typed decode. That is also why the
            // set-name reservation never sees these two keys: the placement gate
            // owns them first.
            for body in [
                format!("[mount_sets]\n{key} = []\n"),
                format!("[egress_sets]\n{key} = []\n"),
                format!("[network]\n{key} = []\n"),
                format!("[[sources]]\nname = \"x\"\npath = \"/p\"\n{key} = []\n"),
                format!("[[tools]]\nname = \"t\"\ncommand = \"t\"\n{key} = []\n"),
            ] {
                let f = Fixture::new();
                let result = f.user(&body).load();
                // The `[[sources]]` placement is refused by the project-only rule
                // in a user file unless the placement gate answers first; either
                // way nothing is silently accepted.
                let error = format!(
                    "{:#}",
                    result
                        .err()
                        .unwrap_or_else(|| panic!("{body} must be refused"))
                );
                assert!(
                    error.contains(&format!("{key} is a top-level key")),
                    "{body}: {error}"
                );
            }
        }
    }

    #[test]
    fn a_default_that_names_no_tool_is_refused() {
        let f = SourcesFixture::new();
        let error = format!(
            "{:#}",
            f.with_project(&format!(
                "default_tools = [\"nope\"]\n{}",
                granting("helper", "openai")
            ))
            .unwrap_err()
        );
        assert!(error.contains("\"nope\""), "{error}");
        assert!(
            error.contains("names no tool any readable config declares"),
            "{error}"
        );
    }

    #[test]
    fn a_use_tools_choice_must_name_a_tool_that_source_declares() {
        let f = SourcesFixture::new();
        let path = f.base().join("one.toml");
        fs::write(&path, granting("helper", "openai")).unwrap();
        let error = format!(
            "{:#}",
            f.with_project(&format!(
                "default_tools = [\"stale\"]\nuse_tools = [\"one:stale\"]\n{}",
                source_table("one", &path, true, true)
            ))
            .unwrap_err()
        );
        assert!(error.contains("use_tools:"), "{error}");
        assert!(
            error.contains("names no tool that source declares"),
            "{error}"
        );
    }

    /// #749 V2: every `use_tools` entry is validated against the source it
    /// names, whether or not a `default_tools` entry consumes it. An entry no
    /// default uses is still a choice the project wrote, and ADR-0079/USAGE
    /// promise a config error for one that names no declared tool.
    #[test]
    fn every_use_tools_choice_is_validated_without_a_consuming_default() {
        let f = SourcesFixture::new();
        let one = f.write_repo("one.toml", &granting("helper", "openai"));
        // The positive control: the same choice, with nothing consuming it,
        // loads and leaves the source's own verb reachable.
        let loaded_report = f
            .with_project(&format!(
                "use_tools = [\"one:helper\"]\n{}",
                source_table("one", &one, false, true)
            ))
            .expect("a valid unused choice loads");
        let catalog = loaded_report.catalog().expect("the catalog builds");
        assert_eq!(entry_of(catalog, "one:helper").tool().command(), "helper");
        // A choice naming no tool that source declares is a config error even
        // when no `default_tools` entry asks for it.
        let error = format!(
            "{:#}",
            f.with_project(&format!(
                "use_tools = [\"one:stale\"]\n{}",
                source_table("one", &one, false, true)
            ))
            .unwrap_err()
        );
        assert!(error.contains("use_tools:"), "{error}");
        assert!(
            error.contains("names no tool that source declares"),
            "{error}"
        );
        // An alias that names no sourced file is the same error, not an entry
        // that silently settles nothing.
        let error = format!(
            "{:#}",
            f.with_project(&format!(
                "use_tools = [\"nope:helper\"]\n{}",
                source_table("one", &one, false, true)
            ))
            .unwrap_err()
        );
        assert!(
            error.contains("names no tool that source declares"),
            "{error}"
        );
    }

    /// #749 V6/AC4: a project `default_tools` entry may name a tool explicitly
    /// as `<alias>:<tool>`. That entry resolves against the source it names
    /// only — never by bare-name rank — and a source that does not declare the
    /// tool is refused. The bare entry `use_tools` settles still works, and a
    /// qualified spelling is project-config only.
    #[test]
    fn a_qualified_project_default_resolves_against_its_source_only() {
        use CredentialProvider::*;
        let f = SourcesFixture::new();
        let one = f.write_repo("one.toml", &granting("helper", "openai"));
        let two = f.write_repo("two.toml", &granting("helper", "copilot"));
        let sources = format!(
            "{}{}",
            source_table("one", &one, false, true),
            source_table("two", &two, false, true)
        );

        // 1. A qualified entry under a conflicting bare name grants the named
        //    source's definition; the bare name itself stays in conflict.
        let loaded_report = f
            .with_project(&format!("default_tools = [\"two:helper\"]\n{sources}"))
            .expect("a qualified default entry loads");
        let catalog = loaded_report.catalog().expect("the catalog builds");
        assert!(
            catalog.name_conflict("helper").is_some(),
            "the bare name is still a conflict"
        );
        assert_eq!(
            catalog
                .direct_defaults()
                .provisioned()
                .iter()
                .collect::<Vec<_>>(),
            vec![Copilot],
            "the entry resolved against source two, not the first candidate"
        );

        // 2. A source that does not declare the tool is refused, and the
        //    refusal names the qualified entry.
        for entry in ["one:missing", "nope:helper"] {
            let error = format!(
                "{:#}",
                f.with_project(&format!("default_tools = [\"{entry}\"]\n{sources}"))
                    .unwrap_err()
            );
            assert!(error.contains("default_tools:"), "{entry}: {error}");
            assert!(error.contains(&format!("\"{entry}\"")), "{entry}: {error}");
            assert!(
                error.contains("names no tool that source declares"),
                "{entry}: {error}"
            );
        }

        // 3. The positive control: the bare entry the project's `use_tools`
        //    settles resolves through the same source.
        let loaded_report = f
            .with_project(&format!(
                "default_tools = [\"helper\"]\nuse_tools = [\"two:helper\"]\n{sources}"
            ))
            .expect("the settled bare entry loads");
        let catalog = loaded_report.catalog().expect("the catalog builds");
        assert_eq!(
            catalog
                .direct_defaults()
                .provisioned()
                .iter()
                .collect::<Vec<_>>(),
            vec![Copilot]
        );

        // 4. A qualified spelling is project-config only: a source grants what
        //    it declares, and no other file's alias is its to name.
        let qualified_source = f.base().join("qualified.toml");
        fs::write(
            &qualified_source,
            format!(
                "default_tools = [\"one:helper\"]\n{}",
                granting("helper", "openai")
            ),
        )
        .unwrap();
        let error = format!(
            "{:#}",
            f.with_project(&format!(
                "{}{}",
                source_table("one", &one, false, true),
                source_table("qualified", &qualified_source, true, true)
            ))
            .unwrap_err()
        );
        assert!(
            error.contains("project-config only"),
            "a source may not write a qualified default: {error}"
        );
    }

    /// A project definition outranks every source for the bare name, so a
    /// `default_tools` entry naming it grants the project's definition.
    #[test]
    fn a_project_default_resolves_project_local_first() {
        let f = SourcesFixture::new();
        let path = f.base().join("one.toml");
        fs::write(&path, granting("helper", "openai")).unwrap();
        let project = format!(
            "default_tools = [\"helper\"]\n{}{}",
            granting("helper", "anthropic"),
            source_table("one", &path, true, true)
        );
        let loaded_report = f.with_project(&project).unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            vec![CredentialProvider::Anthropic]
        );
    }

    #[test]
    fn use_tools_settles_which_source_a_bare_default_means() {
        let f = SourcesFixture::new();
        let one = f.base().join("one.toml");
        let two = f.base().join("two.toml");
        fs::write(&one, granting("helper", "anthropic")).unwrap();
        fs::write(&two, granting("helper", "openai")).unwrap();
        let project = format!(
            "default_tools = [\"helper\"]\nuse_tools = [\"two:helper\"]\n{}{}",
            source_table("one", &one, true, true),
            source_table("two", &two, true, true)
        );
        let loaded_report = f.with_project(&project).unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            vec![CredentialProvider::OpenAi],
            "the choice picks two's definition and nothing else"
        );
    }

    #[test]
    fn a_default_one_source_declares_resolves_across_sources() {
        let f = SourcesFixture::new();
        let one = f.base().join("one.toml");
        fs::write(&one, granting("helper", "openai")).unwrap();
        let project = format!(
            "default_tools = [\"helper\"]\n{}",
            source_table("one", &one, true, true)
        );
        let loaded_report = f.with_project(&project).unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            vec![CredentialProvider::OpenAi]
        );
    }

    #[test]
    fn a_default_two_sources_declare_names_both_candidates() {
        let f = SourcesFixture::new();
        let one = f.base().join("one.toml");
        let two = f.base().join("two.toml");
        fs::write(&one, granting("helper", "anthropic")).unwrap();
        fs::write(&two, granting("helper", "openai")).unwrap();
        let project = format!(
            "default_tools = [\"helper\"]\n{}{}",
            source_table("one", &one, true, true),
            source_table("two", &two, true, true)
        );
        let error = format!("{:#}", f.with_project(&project).unwrap_err());
        for expected in ["\"one:helper\"", "\"two:helper\"", "use_tools"] {
            assert!(error.contains(expected), "{expected} missing: {error}");
        }
    }

    /// A source's own entries resolve within that source, and nothing else.
    #[test]
    fn a_sources_default_resolves_within_its_own_file() {
        let f = SourcesFixture::new();
        let one = f.base().join("one.toml");
        let two = f.base().join("two.toml");
        fs::write(
            &one,
            format!("default_tools = [\"mine\"]\n{}", granting("mine", "openai")),
        )
        .unwrap();
        fs::write(&two, granting("theirs", "anthropic")).unwrap();
        let project = format!(
            "{}{}",
            source_table("one", &one, true, true),
            source_table("two", &two, true, true)
        );
        let loaded_report = f.with_project(&project).unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            vec![CredentialProvider::OpenAi]
        );

        // Naming another file's tool is a refusal in this source, not a silent skip.
        fs::write(&one, "default_tools = [\"theirs\"]\n").unwrap();
        let error = format!("{:#}", f.with_project(&project).unwrap_err());
        assert!(
            error.contains("\"theirs\" is not declared by source one"),
            "{error}"
        );
    }

    /// `allow = false` contributes nothing and its own list is inert, silently.
    #[test]
    fn a_disallowed_sources_defaults_are_inert() {
        let f = SourcesFixture::new();
        let one = f.base().join("one.toml");
        fs::write(
            &one,
            format!(
                "default_tools = [\"helper\"]\n{}",
                granting("helper", "openai")
            ),
        )
        .unwrap();
        let report = f
            .with_project(&source_table("one", &one, true, false))
            .expect("a disallowed source loads");
        let catalog = report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            Vec::<CredentialProvider>::new(),
            "an allow = false source adopts no default"
        );
        assert_eq!(
            provisioned_of(catalog, "one:helper"),
            vec![CredentialProvider::OpenAi],
            "its declaration is still a launch verb"
        );
    }

    /// The shell affordance is the bare `shell` route a non-source file supplies,
    /// or the fallback; it receives the effective list.
    #[test]
    fn the_shell_affordance_gets_the_effective_defaults() {
        use CredentialProvider::*;
        let fixture = Fixture::new();
        fixture.user(&format!(
            "default_tools = [\"helper\"]\n{}",
            granting("helper", "openai")
        ));
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(catalog.has_shell_fallback(), "no declaration names shell");
        assert_eq!(provisioned_of(catalog, "shell"), vec![OpenAi]);
        assert_eq!(provisioned_of(catalog, "helper"), vec![OpenAi]);

        // A **project** shell is the affordance itself (E3: only a project
        // declaration or the fallback may take the bare route).
        let fixture = Fixture::new();
        fixture.user(&format!(
            "default_tools = [\"helper\"]\n{}",
            granting("helper", "openai")
        ));
        fixture.project("[[tools]]\nname = \"shell\"\ncommand = \"zsh\"\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(!catalog.has_shell_fallback());
        assert_eq!(provisioned_of(catalog, "shell"), vec![OpenAi]);

        // A user shell is qualified; the fallback keeps the bare verb and the
        // default lands there instead.
        let fixture = Fixture::new();
        fixture.user(&format!(
            "default_tools = [\"helper\"]\n{}\n[[tools]]\nname = \"shell\"\ncommand = \"zsh\"\n",
            granting("helper", "openai")
        ));
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(catalog.has_shell_fallback());
        assert!(matches!(
            entry_of(catalog, "shell").tool().origin(),
            ToolOrigin::BuiltIn
        ));
        assert_eq!(
            provisioned_of(catalog, "home:shell"),
            Vec::<CredentialProvider>::new()
        );
        assert_eq!(provisioned_of(catalog, "shell"), vec![OpenAi]);
    }

    /// Route, not name (#749 F6/E12): a uniquely named sourced `shell` keeps its
    /// own exact closure and receives none of the project's defaults — and it
    /// never takes the bare `shell` affordance, which stays the shipped
    /// fallback (E3).
    #[test]
    fn a_sourced_shell_does_not_take_the_defaults_over() {
        let f = SourcesFixture::new();
        let one = f.base().join("one.toml");
        fs::write(
            &one,
            format!(
                "[[tools]]\nname = \"shell\"\ncommand = \"zsh\"\ncredentials = [\"copilot\"]\n{}",
                granting("helper", "openai")
            ),
        )
        .unwrap();
        let project = format!(
            "default_tools = [\"helper\"]\n{}",
            source_table("one", &one, true, true)
        );
        let loaded_report = f.with_project(&project).unwrap();
        let catalog = loaded_report.catalog().unwrap();
        let sourced = entry_of(catalog, "one:shell");
        assert_eq!(
            sourced.provisioned().iter().collect::<Vec<_>>(),
            [CredentialProvider::Copilot]
        );
        assert!(
            !sourced
                .provisioned()
                .iter()
                .any(|provider| provider == CredentialProvider::OpenAi),
            "the project's default did not reach repo:shell"
        );
        // Approving a source can never replace the normal shell: the bare verb
        // still reaches the shipped fallback, and the default lands there.
        assert!(
            catalog.has_shell_fallback(),
            "a sourced `shell` must not suppress the fallback"
        );
        let fallback = entry_of(catalog, "shell");
        assert!(
            matches!(fallback.tool().origin(), ToolOrigin::BuiltIn),
            "the bare verb reached a declaration, not the fallback"
        );
        assert_eq!(
            provisioned_of(catalog, "shell"),
            vec![CredentialProvider::OpenAi],
            "the fallback is the affordance, so it receives the project's default"
        );
        // A user-declared `shell` is qualified too: the affordance is the
        // project's or the fallback's (E3/F6).
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"shell\"\ncommand = \"zsh\"\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(
            catalog.has_shell_fallback(),
            "a user `shell` must not suppress the fallback"
        );
        entry_of(catalog, "home:shell");
        assert!(
            matches!(
                entry_of(catalog, "shell").tool().origin(),
                ToolOrigin::BuiltIn
            ),
            "the bare verb is the fallback, not the user declaration"
        );
    }

    /// #749 E3/V1: two `shell` declarations are an ordinary configuration, not a
    /// broken one. The fallback owns the bare route, so no hidden conflict verb
    /// may be registered for a clap name the catalog already uses (that duplicate
    /// aborts every command in a debug build), and both declarations stay
    /// reachable by their qualified spellings.
    #[test]
    fn two_shell_declarations_leave_the_bare_route_to_the_fallback() {
        let two_sources = || {
            let f = SourcesFixture::new();
            let one = f.write_repo(
                "one.toml",
                "[[tools]]\nname = \"shell\"\ncommand = \"one-shell\"\n",
            );
            let two = f.write_repo(
                "two.toml",
                "[[tools]]\nname = \"shell\"\ncommand = \"two-shell\"\n",
            );
            let loaded_report = f
                .with_project(&format!(
                    "{}{}",
                    source_table("one", &one, false, true),
                    source_table("two", &two, false, true)
                ))
                .expect("two sourced shells load");
            assert!(loaded_report.catalog().is_ok(), "the catalog builds");
            (loaded_report, "one:shell", "two:shell")
        };
        let (loaded_report, first, second) = two_sources();
        let catalog = loaded_report.catalog().expect("the catalog builds");
        assert!(
            catalog.has_shell_fallback(),
            "E3: the bare `shell` route is the fallback when sources collide"
        );
        assert!(
            matches!(
                entry_of(catalog, "shell").tool().origin(),
                ToolOrigin::BuiltIn
            ),
            "the bare verb is the fallback, not a sourced declaration"
        );
        assert_eq!(entry_of(catalog, first).tool().command(), "one-shell");
        assert_eq!(entry_of(catalog, second).tool().command(), "two-shell");
        // The debug build's clap assertions are the whole point: this must not
        // panic with "command name `shell` is duplicated".
        let mut command = crate::cli::build_command(loaded_report.catalog());
        command.build();
        let names: Vec<&str> = command
            .get_subcommands()
            .map(clap::Command::get_name)
            .collect();
        for verb in ["shell", first, second] {
            assert!(names.contains(&verb), "{verb} is not registered: {names:?}");
        }

        // The same collision across the user tier and a source: `home:shell` and
        // `repo:shell` stay reachable, and the bare route is still the fallback.
        let f = SourcesFixture::new();
        f.write_user("[[tools]]\nname = \"shell\"\ncommand = \"home-shell\"\n");
        let repo = f.write_repo(
            "repo.toml",
            "[[tools]]\nname = \"shell\"\ncommand = \"repo-shell\"\n",
        );
        let loaded_report = f
            .with_project(&format!(
                "{}{}",
                sources_block(&[HOME_SOURCE]),
                source_table("repo", &repo, false, true)
            ))
            .expect("a user and a sourced shell load");
        let catalog = loaded_report.catalog().expect("the catalog builds");
        assert!(
            matches!(
                entry_of(catalog, "shell").tool().origin(),
                ToolOrigin::BuiltIn
            ),
            "a user `shell` does not take the bare route from the fallback"
        );
        assert_eq!(
            entry_of(catalog, "home:shell").tool().command(),
            "home-shell"
        );
        assert_eq!(
            entry_of(catalog, "repo:shell").tool().command(),
            "repo-shell"
        );
        crate::cli::build_command(loaded_report.catalog()).debug_assert();
    }

    /// #749 T5: the shell's own persist list and the granted `default_tools`
    /// list are validated as **one** merged set, not separately. Two overlapping
    /// but distinct paths would otherwise reach the guest-HOME link list from one
    /// launch, where one shadows the other.
    #[test]
    fn a_merged_default_grant_cannot_claim_a_persist_path_twice() {
        let fixture = Fixture::new();
        fixture.project(
            "default_tools = [\"helper\"]\n\
             [[tools]]\nname = \"shell\"\ncommand = \"bash\"\npersist = [\"shared\"]\n\
             [[tools]]\nname = \"helper\"\ncommand = \"helper\"\npersist = [\"shared/nested\"]\n",
        );
        let error = catalog_error_chain(&fixture.load().unwrap());
        assert!(
            error.contains("overlaps"),
            "the merged pair is one claim set: {error}"
        );
        assert!(error.contains("\"shell\""), "{error}");
        assert!(error.contains("\"helper\""), "{error}");

        // The control: the same two lists disjunct are fine, and the affordance
        // still carries both.
        let fixture = Fixture::new();
        fixture.project(
            "default_tools = [\"helper\"]\n\
             [[tools]]\nname = \"shell\"\ncommand = \"bash\"\npersist = [\"own\"]\n\
             [[tools]]\nname = \"helper\"\ncommand = \"helper\"\npersist = [\"nested/helper\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(persist_of(catalog, "shell"), ["own", "nested/helper"]);
    }

    /// #749 E2 (revised) with E5: the shipped definitions are a **shell
    /// fallback**, nothing more. They are consulted only for the shell
    /// affordance, only when no declaration claims that route, and they never
    /// satisfy a `default_tools` entry or another bare verb.
    #[test]
    fn shipped_definitions_are_only_a_shell_fallback() {
        // 1. A declared name beats a shipped one: the declaration is the verb.
        let fixture = Fixture::new();
        fixture.user("[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(verbs_of(catalog), ["pi", "shell"]);
        assert_eq!(entry_of(catalog, "pi").tool().command(), "user-pi");
        assert!(
            matches!(
                entry_of(catalog, "shell").tool().origin(),
                ToolOrigin::BuiltIn
            ),
            "and the bare shell verb is the shipped fallback"
        );

        // 2. A shipped name the file does not declare is not a verb: no rank
        //    restores the shipped agent behind a declaration's back.
        for name in ["dsh", "codex", "opencode", "claude", "copilot", "agy"] {
            assert!(
                catalog
                    .as_slice()
                    .iter()
                    .all(|entry| !entry.is_launched_as(name)),
                "{name} must not be a verb"
            );
        }

        // 3. A `default_tools` entry naming only a shipped tool is refused,
        //    naming the tool: shipped definitions never satisfy a grant.
        let fixture = Fixture::new();
        fixture.project(
            "default_tools = [\"codex\"]\n[[tools]]\nname = \"solo\"\ncommand = \"solo\"\n",
        );
        let error = format!("{:#}", fixture.load().unwrap_err());
        assert!(error.contains("\"codex\""), "{error}");
        assert!(
            error.contains("names no tool any readable config declares"),
            "{error}"
        );

        // The control: with no declaration at all the entry is refused the same
        // way. #750 removed the compiled-in catalog a grant used to resolve
        // against, so "names no tool any readable config declares" is now the
        // only answer a bare entry can get without a declaration.
        let fixture = Fixture::new();
        fixture.project("default_tools = [\"codex\"]\n");
        let error = format!("{:#}", fixture.load().unwrap_err());
        assert!(error.contains("\"codex\""), "{error}");
        assert!(
            error.contains("names no tool any readable config declares"),
            "{error}"
        );
    }

    // -- #749 G: the wildcard retirement ----------------------------------

    #[test]
    fn a_tools_wildcard_is_an_unresolved_reference() {
        for body in [
            "[[tools]]\nname = \"pi\"\ncommand = \"pi\"\ntools = [\"*\"]\n\
             [[tools]]\nname = \"codex\"\ncommand = \"codex\"\n",
            "[[tools]]\nname = \"pi\"\ncommand = \"pi\"\ntools = [\"*\", \"codex\"]\n\
             [[tools]]\nname = \"codex\"\ncommand = \"codex\"\n",
        ] {
            let fixture = Fixture::new();
            fixture.user(body);
            let loaded_report = fixture.load().expect("a tools wildcard loads");
            let error = format!(
                "{:#}",
                loaded_report
                    .catalog()
                    .expect_err("the wildcard names no tool")
            );
            assert_eq!(
                error,
                format!(
                    "config: user config {} declaration [0] tool \"pi\": tools[0]: \"*\" names no tool in this configuration file; declare it in this file or remove the entry",
                    crate::one_line::quoted_path(&fixture.user)
                )
            );
        }
        // The control: a valid named list still loads and still provisions.
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"pi\"\ncommand = \"pi\"\ntools = [\"codex\"]\n\
             [[tools]]\nname = \"codex\"\ncommand = \"codex\"\ncredentials = [\"openai\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "pi"),
            vec![CredentialProvider::OpenAi]
        );
    }

    /// The shell's omitted list no longer means `["*"]`: without a
    /// `default_tools` list it provisions nothing but itself.
    #[test]
    fn an_omitted_tools_list_no_longer_wildcards() {
        use CredentialProvider::*;
        let fixture = Fixture::new();
        fixture.user(
            "[[tools]]\nname = \"shell\"\ncommand = \"zsh\"\n\
             [[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n",
        );
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            provisioned_of(catalog, "shell"),
            Vec::<CredentialProvider>::new()
        );
        assert_eq!(provisioned_of(catalog, "claude"), vec![Anthropic]);
    }

    /// #749 E8/E10: a granted default whose declaring read failed does not shrink
    /// the grant silently — the shell launch is refused with that read's verdict.
    #[test]
    fn a_blocked_default_contributor_refuses_the_shell_launch() {
        let fixture = Fixture::new();
        let target = fixture.user.with_file_name("dotfile");
        write_file(&target, &granting("pi", "openai"));
        std::os::unix::fs::symlink(&target, &fixture.user).unwrap();
        fixture.project("default_tools = [\"pi\"]\n");
        let loaded_report = fixture.load().expect("a tools-only dotfile still loads");
        let catalog = loaded_report.catalog().unwrap();
        let shell = entry_of(catalog, "shell");
        let trust = shell
            .launch_trust()
            .expect("the grant carries its contributor's measured verdict");
        let error = format!("{:#}", trust.require_for_trusted_tool().unwrap_err());
        assert!(
            error.contains("requires config.toml to be a regular file"),
            "{error}"
        );
        // The positive control: the same grant from a regular file launches.
        let fixture = Fixture::new();
        fixture.user(&granting("pi", "openai"));
        fixture.project("default_tools = [\"pi\"]\n");
        let loaded_report = fixture.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert!(entry_of(catalog, "shell").launch_trust().is_none());
        assert_eq!(
            provisioned_of(catalog, "shell"),
            vec![CredentialProvider::OpenAi]
        );
    }

    // -----------------------------------------------------------------------
    // #738 P3: sets are inert declarations in every tier, a sourced file's
    // references resolve inside it, and a project's sets nest other files' sets.
    // -----------------------------------------------------------------------

    /// `(guest, host, origin)` for one resolved list, the triple every mount leg
    /// compares.
    fn mount_triples(list: &ResolvedMountList) -> Vec<(String, String, String)> {
        list.requests()
            .map(|request| {
                (
                    request.mount.guest.display().to_string(),
                    request.mount.host.display().to_string(),
                    request.origin.to_string(),
                )
            })
            .collect()
    }

    /// Every allowance in one resolved egress set, as `(destination, holder file)`.
    fn egress_triples(network: &crate::user_network::UserNetwork) -> Vec<(String, String)> {
        let allowances = network.allowances();
        allowances
            .allowances()
            .map(|allowance| {
                let origin = allowances.entry_origin(allowance);
                let holder = origin
                    .via
                    .first()
                    .map(|row| row.identity().file().display().to_string())
                    .unwrap_or_default();
                (allowance.to_string(), holder)
            })
            .collect()
    }

    /// One body per holder, with distinct hosts, guests and destinations so every
    /// answer identifies the file that supplied it.
    fn holder_sets(tag: &str) -> String {
        format!(
            "[mount_sets]\nagent = [\"/{tag}/agent:/g/{tag}:ro\"]\n\
             [egress_sets]\ncorp = [\"tcp://{tag}.corp.example:443\"]\n"
        )
    }

    /// The P3 fixture: `home`, `team` (`trust = true, allow = true`), `ext`
    /// (`trust = true, allow = false`), `repo` (`trust = false, allow = true`,
    /// pinned) and `pin` (`trust = false, allow = false`, pinned). Every holder
    /// declares `agent`/`corp`, so the project's own set always has a competitor.
    struct SetHolders {
        f: SourcesFixture,
        team: PathBuf,
        ext: PathBuf,
        repo: PathBuf,
        pin: PathBuf,
    }

    impl SetHolders {
        fn new() -> Self {
            let f = SourcesFixture::new();
            f.write_user(&holder_sets("home"));
            let team = f.base().join("team.toml");
            fs::write(&team, holder_sets("team")).unwrap();
            let ext = f.base().join("ext.toml");
            fs::write(&ext, holder_sets("ext")).unwrap();
            let repo = f.write_repo("repo.toml", &holder_sets("repo"));
            let pin = f.write_repo("pin.toml", &holder_sets("pin"));
            Self {
                f,
                team,
                ext,
                repo,
                pin,
            }
        }

        fn sources(&self) -> String {
            sources_block(&[
                &format!("home:trust:allow {}", self.f.user_config().display()),
                &format!("team:trust:allow {}", self.team.display()),
                &format!("ext:trust {}", self.ext.display()),
                &format!("repo:allow {}", self.repo.display()),
                &format!("pin {}", self.pin.display()),
            ])
        }

        fn project(&self, root: &str) -> String {
            format!("{root}\n{}", self.sources())
        }
    }

    /// AC1: `[mount_sets]` and `[egress_sets]` are **inert declarations** in every
    /// tier. Empty, empty-named and populated tables all load in the project and
    /// in a `trust x allow` source, and none of them adopts a mount or grants an
    /// allowance — a set is selected, never applied by presence.
    #[test]
    fn every_tier_accepts_set_declarations_inertly() {
        for body in [
            "[mount_sets]\n",
            "[mount_sets]\na = []\n",
            "[mount_sets]\na = [\"/a:/g:ro\"]\n[mount_sets2]\n",
        ] {
            // The project tier.
            let f = Fixture::new();
            f.project(body.replace("[mount_sets2]", "").as_str());
            let report = f.load().unwrap_or_else(|error| panic!("{body}: {error:#}"));
            assert!(report.user_mounts().is_none(), "{body}");
            assert!(report.user_network().is_none(), "{body}");

            let body = body.replace("[mount_sets2]", "[egress_sets]\nc = [\"c.example.com\"]\n");
            for trust in [false, true] {
                for allow in [false, true] {
                    let label = format!("trust={trust} allow={allow}: {body}");
                    let f = SourcesFixture::new();
                    let path = if trust {
                        let path = f.base().join("t.toml");
                        fs::write(&path, &body).unwrap();
                        path
                    } else {
                        f.write_repo("t.toml", &body)
                    };
                    let report = f
                        .with_project(&source_table("t", &path, trust, allow))
                        .unwrap_or_else(|error| panic!("{label}: {error:#}"));
                    assert!(report.user_mounts().is_none(), "{label}");
                    assert!(report.user_network().is_none(), "{label}");
                }
            }
        }
    }

    /// AC3: a sourced file's bare `set:NAME` resolves **inside that file** on
    /// every parsed site, and a same-named decoy in another file is never reached.
    /// The positive legs are exact: the holder's own leaf, allowance and origin.
    #[test]
    fn sourced_set_references_resolve_in_their_own_file() {
        // `repo` selects its own `agent`/`corp` from its defaults list, its tool's
        // list, its own set entries, and its `[network]` — with `home` (and every
        // other holder) declaring the same names.
        let board = "mounts = [\"set:agent\"]\n\
                     [network]\nallow_egress = [\"set:corp\"]\n\
                     [mount_sets]\nagent = [\"/repo/agent:/g/repo:ro\"]\nall = [\"set:agent\"]\n\
                     [egress_sets]\ncorp = [\"tcp://repo.corp.example:443\"]\nall = [\"set:corp\"]\n\
                     [[tools]]\nname = \"rt\"\ncommand = \"rt\"\nmounts = [\"set:all\"]\n";
        let holders = SetHolders::new();
        std::fs::write(&holders.repo, board).unwrap();
        let project = holders.project("mounts = [\"set:repo:all\"]");
        let report = holders
            .f
            .with_project(&project)
            .unwrap_or_else(|error| panic!("{error:#}"));

        // The adopted top-level list: repo's leaf, from repo's own set.
        let adopted = report
            .user_mounts()
            .expect("the project and repo adopted mounts");
        let triples = mount_triples(adopted.defaults().expect("a defaults list"));
        assert!(
            triples
                .iter()
                .any(|(guest, host, origin)| guest == "/g/repo"
                    && host == "/repo/agent"
                    && origin.starts_with("mount_sets[\"agent\"][0] in")),
            "{triples:?}"
        );
        // The project's own `set:repo:all` adds repo's leaves through the qualified
        // route, and no other holder's `agent` leaf is anywhere.
        assert!(
            !triples.iter().any(|(guest, _, _)| guest == "/g/home"
                || guest == "/g/team"
                || guest == "/g/ext"
                || guest == "/g/pin"),
            "{triples:?}"
        );

        // The tool facet: `rt` launches as `repo:rt` and binds repo's set.
        let catalog = report.catalog().unwrap();
        let facet = mount_triples(entry_of(catalog, "repo:rt").mounts());
        assert!(
            facet.iter().any(|(guest, host, origin)| guest == "/g/repo"
                && host == "/repo/agent"
                && origin.starts_with("mount_sets[\"agent\"][0] in")),
            "{facet:?}"
        );
        assert!(
            !facet.iter().any(|(guest, _, _)| guest == "/g/home"),
            "the decoy must not be reached: {facet:?}"
        );

        // The `[network]` leg: repo's allowance, from repo's own `corp`.
        let holders = SetHolders::new();
        std::fs::write(&holders.repo, board).unwrap();
        let repo_file = holders.repo.display().to_string();
        let network = {
            let project = holders.project("[network]\nallow_egress = [\"set:repo:all\"]");
            holders
                .f
                .with_project(&project)
                .unwrap_or_else(|error| panic!("{error:#}"))
                .user_network()
                .cloned()
                .expect("the project declares [network]")
        };
        let triples = egress_triples(&network);
        assert!(
            triples.iter().any(|(destination, holder)| destination
                == "tcp://repo.corp.example:443"
                && holder == &repo_file),
            "{triples:?}"
        );
        assert!(
            !triples
                .iter()
                .any(|(destination, _)| destination.contains("home.corp")
                    || destination.contains("team.corp")),
            "{triples:?}"
        );

        // The negative: a name only `home` declares is unknown *in repo*, never
        // home's leaves.
        let holders = SetHolders::new();
        let mut body = holder_sets("repo");
        body.push_str("[mount_sets2]\n");
        let body = body.replace("[mount_sets2]\n", "");
        std::fs::write(
            &holders.repo,
            format!("mounts = [\"set:onlyhome\"]\n{body}"),
        )
        .unwrap();
        let error = format!(
            "{:#}",
            holders
                .f
                .with_project(&format!(
                    "mounts = [\"set:repo:agent\"]\n{}",
                    holders.sources()
                ))
                .unwrap_err()
        );
        assert!(
            error.contains(&holders.repo.display().to_string())
                && error.contains("unknown mount set name")
                && error.contains("\"set:onlyhome\""),
            "{error}"
        );

        // The same unknown name written inside a *set definition* is refused by
        // the set graph's own binder, never answered from another file.
        let holders = SetHolders::new();
        std::fs::write(
            &holders.repo,
            "mounts = [\"set:agent\"]\n[mount_sets]\n\
             agent = [\"/repo/agent:/g/repo:ro\"]\nall = [\"set:onlyhome\"]\n\
             [egress_sets]\ncorp = [\"tcp://repo.corp.example:443\"]\n",
        )
        .unwrap();
        let error = format!(
            "{:#}",
            holders
                .f
                .with_project(&format!(
                    "mounts = [\"set:repo:agent\"]\n{}",
                    holders.sources()
                ))
                .unwrap_err()
        );
        assert!(
            error.contains(&holders.repo.display().to_string())
                && error.contains("unknown mount set name")
                && error.contains("\"set:onlyhome\""),
            "{error}"
        );

        // An `allow = false` source's tool leg is selectable (a declaration is not
        // a grant, #749), and its set is selectable by the project through the
        // qualified route (D5).
        let holders = SetHolders::new();
        let mut pin = holder_sets("pin");
        pin.push_str("[[tools]]\nname = \"pt\"\ncommand = \"pt\"\nmounts = [\"set:agent\"]\n");
        std::fs::write(&holders.pin, &pin).unwrap();
        let project = holders.project("mounts = [\"set:pin:agent\"]");
        let report = holders
            .f
            .with_project(&project)
            .unwrap_or_else(|error| panic!("{error:#}"));
        let catalog = report.catalog().unwrap();
        let facet = mount_triples(entry_of(catalog, "pin:pt").mounts());
        assert!(
            facet
                .iter()
                .any(|(guest, host, _)| guest == "/g/pin" && host == "/pin/agent"),
            "{facet:?}"
        );
    }

    /// AC1: an `allow = false` source's top-level `mounts` and `[network]` stay
    /// inert — a reference written there is never refused, because nothing reads
    /// it — while its `[mount_sets]`/`[egress_sets]` are declarations and remain
    /// selectable. The same body with `allow = true` does resolve, so inertness is
    /// a property of the tier, not of the text.
    #[test]
    fn an_allow_false_sources_top_level_mounts_and_network_stay_inert_with_set_references() {
        let body = "mounts = [\"set:agent\"]\n\
                    [network]\nallow_egress = [\"set:nope\"]\n\
                    [mount_sets]\nagent = [\"/p/agent:/g/p:ro\"]\n\
                    [egress_sets]\ncorp = [\"tcp://p.corp.example:443\"]\n";
        let f = SourcesFixture::new();
        let path = f.base().join("pin.toml");
        fs::write(&path, body).unwrap();
        let project = format!(
            "{}\n[mount_sets]\nall = [\"set:pin:agent\"]\n",
            source_table("pin", &path, true, false)
        );
        let report = f
            .with_project(&project)
            .unwrap_or_else(|error| panic!("{error:#}"));
        let entry = &report.sources().entries()[0];
        assert!(entry.inert().mounts, "top-level mounts are inert");
        assert!(entry.inert().network, "[network] is inert");
        assert!(report.user_mounts().is_none());
        assert!(report.user_network().is_none());

        // A qualified selection still reaches the declaration.
        let f = SourcesFixture::new();
        let path = f.base().join("pin.toml");
        fs::write(&path, body).unwrap();
        let report = f
            .with_project(&format!(
                "mounts = [\"set:pin:agent\"]\n{}",
                source_table("pin", &path, true, false)
            ))
            .unwrap();
        let triples = mount_triples(report.user_mounts().unwrap().defaults().unwrap());
        assert!(
            triples.iter().any(|(guest, _, _)| guest == "/g/p"),
            "{triples:?}"
        );

        // The control: `allow = true` reads the same reference and resolves it.
        let f = SourcesFixture::new();
        let path = f.base().join("open.toml");
        fs::write(&path, body).unwrap();
        let f = SourcesFixture::new();
        let path = f.base().join("open.toml");
        fs::write(
            &path,
            "mounts = [\"set:agent\"]\n[network]\nallow_egress = [\"set:corp\"]\n\
             [mount_sets]\nagent = [\"/p/agent:/g/p:ro\"]\n\
             [egress_sets]\ncorp = [\"tcp://p.corp.example:443\"]\n",
        )
        .unwrap();
        let report = f
            .with_project(&source_table("open", &path, true, true))
            .expect("its valid same-file references resolve");
        assert!(
            egress_triples(report.user_network().unwrap())
                .iter()
                .any(|(destination, _)| destination == "tcp://p.corp.example:443")
        );
        assert!(
            mount_triples(report.user_mounts().unwrap().defaults().unwrap())
                .iter()
                .any(|(guest, _, _)| guest == "/g/p")
        );
        // Its `[network]` reference is *not* inert, so an unknown name is refused
        // value-free rather than silently dropped.
        let f = SourcesFixture::new();
        let path = f.base().join("open.toml");
        fs::write(
            &path,
            "mounts = [\"set:agent\"]\n[network]\nallow_egress = [\"set:nope\"]\n\
             [mount_sets]\nagent = [\"/p/agent:/g/p:ro\"]\n",
        )
        .unwrap();
        let error = format!(
            "{:#}",
            f.with_project(&source_table("open", &path, true, true))
                .expect_err("an unknown reference in an allowed source is refused")
        );
        assert!(
            error.contains(&path.display().to_string())
                && error.contains("no file this project reads declares an egress set"),
            "{error}"
        );
    }

    /// AC4 (G8's activation rule): declaring a set name in a second holder changes
    /// only **unqualified** answers. The qualified spelling keeps its holder in
    /// every configuration, so a reader who wants a stable answer writes it.
    #[test]
    fn declaring_a_same_named_set_changes_only_unqualified_answers() {
        // Config 1: home declares both; repo is listed with no sets.
        let config1 = |repo_body: &str, choice: &str, project_sets: &str| {
            let f = SourcesFixture::new();
            f.write_user(&holder_sets("home"));
            let repo = f.write_repo("repo.toml", repo_body);
            let mut root = format!(
                "mounts = [\"set:agent\"]\n{choice}{project_sets}{}",
                sources_block(&[
                    &format!("home:trust:allow {}", f.user_config().display()),
                    &format!("repo:allow {}", repo.display()),
                ])
            );
            root.push_str("[network]\nallow_egress = [\"set:corp\"]\n");
            f.write_project(&root);
            f
        };
        let answers = |f: &SourcesFixture| -> (Vec<String>, Vec<String>, String) {
            match f.load() {
                Ok(report) => {
                    let mounts = report
                        .user_mounts()
                        .and_then(|mounts| mounts.defaults().cloned())
                        .map(|list| {
                            mount_triples(&list)
                                .into_iter()
                                .map(|(guest, host, _)| format!("{guest} {host}"))
                                .collect()
                        })
                        .unwrap_or_default();
                    let egress = report
                        .user_network()
                        .map(|network| {
                            egress_triples(network)
                                .into_iter()
                                .map(|(destination, _)| destination)
                                .collect()
                        })
                        .unwrap_or_default();
                    (mounts, egress, String::new())
                }
                Err(error) => (Vec::new(), Vec::new(), format!("{error:#}")),
            }
        };

        // One holder: home's sets answer both sites.
        let f = config1("[[tools]]\nname = \"r\"\ncommand = \"r\"\n", "", "");
        let (mounts, egress, error) = answers(&f);
        assert!(error.is_empty(), "{error}");
        assert_eq!(mounts, ["/g/home /home/agent"]);
        assert_eq!(egress, ["tcp://home.corp.example:443"]);

        // Repo declares the names too: the same bytes become a conflict naming
        // both holders, with both settlements.
        let f = config1(&holder_sets("repo"), "", "");
        let (_, _, error) = answers(&f);
        assert!(
            error.contains("is declared by user config")
                && error.contains("source repo")
                && error.contains("set:home:agent")
                && error.contains("set:repo:agent"),
            "{error}"
        );

        // A `use_*` choice settles it.
        let f = config1(
            &holder_sets("repo"),
            "use_mounts = [\"repo:agent\"]\nuse_egress = [\"repo:corp\"]\n",
            "",
        );
        let (mounts, egress, error) = answers(&f);
        assert!(error.is_empty(), "{error}");
        assert_eq!(mounts, ["/g/repo /repo/agent"]);
        assert_eq!(egress, ["tcp://repo.corp.example:443"]);

        // Config 2: the project declares the names. They win unqualified, and a
        // qualified reference still does not move.
        let f = config1(
            &holder_sets("repo"),
            "",
            "[mount_sets]\nagent = [\"/p/agent:/g/p:ro\"]\n\
             [egress_sets]\ncorp = [\"tcp://p.corp.example:443\"]\n",
        );
        let (mounts, egress, error) = answers(&f);
        assert!(error.is_empty(), "{error}");
        assert_eq!(mounts, ["/g/p /p/agent"]);
        assert_eq!(egress, ["tcp://p.corp.example:443"]);

        // Config 3: `set:home:agent`/`set:home:corp` keep home in all three.
        for (repo_body, choice, project_sets) in [
            ("[[tools]]\nname = \"r\"\ncommand = \"r\"\n", "", ""),
            (&*holder_sets("repo"), "", ""),
            (
                &*holder_sets("repo"),
                "",
                "[mount_sets]\nagent = [\"/p/agent:/g/p:ro\"]\n\
                 [egress_sets]\ncorp = [\"tcp://p.corp.example:443\"]\n",
            ),
        ] {
            let f = SourcesFixture::new();
            f.write_user(&holder_sets("home"));
            let repo = f.write_repo("repo.toml", repo_body);
            f.write_project(&format!(
                "mounts = [\"set:home:agent\"]\n{choice}{project_sets}{}\
                 [network]\nallow_egress = [\"set:home:corp\"]\n",
                sources_block(&[
                    &format!("home:trust:allow {}", f.user_config().display()),
                    &format!("repo:allow {}", repo.display()),
                ])
            ));
            let (mounts, egress, error) = answers(&f);
            assert!(error.is_empty(), "{error}");
            assert_eq!(mounts, ["/g/home /home/agent"], "{error}");
            assert_eq!(egress, ["tcp://home.corp.example:443"]);
        }
    }

    /// AC4: the project's own table wins unqualified at every site, and its
    /// `allow = false` holder is selectable by the qualified spelling (D5).
    #[test]
    fn project_set_references_prefer_the_project_and_name_each_holder() {
        let holders = SetHolders::new();
        // The project declares both names and selects them at four sites.
        let root = "mounts = [\"set:agent\"]\n\
                    [[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [\"set:agent\"]\n\
                    [network]\nallow_egress = [\"set:corp\"]\n\
                    [mount_sets]\nagent = [\"/p/agent:/g/p:ro\"]\n\
                    [egress_sets]\ncorp = [\"tcp://p.corp.example:443\"]\n";
        let report = holders
            .f
            .with_project(&holders.project(root))
            .unwrap_or_else(|error| panic!("{error:#}"));
        let triples = mount_triples(report.user_mounts().unwrap().defaults().unwrap());
        assert_eq!(
            triples
                .iter()
                .map(|(guest, host, _)| (guest.as_str(), host.as_str()))
                .collect::<Vec<_>>(),
            [("/g/p", "/p/agent")]
        );
        let catalog = report.catalog().unwrap();
        assert_eq!(
            mount_triples(entry_of(catalog, "t").mounts())
                .iter()
                .map(|(guest, _, _)| guest.as_str())
                .collect::<Vec<_>>(),
            ["/g/p"]
        );

        // The `allow = false` holder is selectable by its alias and by nothing
        // else; a bare name stays the project's.
        let holders = SetHolders::new();
        let report = holders
            .f
            .with_project(&holders.project(
                "mounts = [\"set:pin:agent\"]\n[network]\nallow_egress = [\"set:pin:corp\"]\n\
                 [mount_sets]\nagent = [\"/p/agent:/g/p:ro\"]\n",
            ))
            .unwrap();
        assert!(
            mount_triples(report.user_mounts().unwrap().defaults().unwrap())
                .iter()
                .any(|(guest, _, _)| guest == "/g/pin")
        );
        assert!(
            egress_triples(report.user_network().unwrap())
                .iter()
                .any(|(destination, _)| destination == "tcp://pin.corp.example:443")
        );
    }

    /// G4 (A3): a project tool's direct mount and a leaf from the project's **own**
    /// set collide at one guest path, so the refusal proves the set really was
    /// attached to the tool's list — and it names the project file on both sides.
    #[test]
    fn a_project_tool_prefers_its_own_set() {
        let f = Fixture::new();
        f.user("[mount_sets]\nagent = [\"/u/agent:/g/u:ro\"]\n");
        f.project(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [\"set:agent\"]\n\
             [mount_sets]\nagent = [\"/p/p:/g/p:ro\"]\n",
        );
        let loaded_report = f.load().unwrap();
        let catalog = loaded_report.catalog().unwrap();
        let facet = entry_of(catalog, "t").mounts();
        assert_eq!(guest_mounts(catalog, "t"), ["/g/p"]);
        let origin = facet.requests().next().unwrap().origin.to_string();
        assert!(
            origin.starts_with("mount_sets[\"agent\"][0] in"),
            "{origin}"
        );
        assert!(origin.contains(f.project.to_str().unwrap()), "{origin}");

        // The collision: the tool's own direct entry and its set's leaf both
        // declare `/a`, so the tool site and the project file are both named.
        let f = Fixture::new();
        f.project(
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [\"/direct:/a:ro\", \"set:agent\"]\n\
             [mount_sets]\nagent = [\"/set:/a:ro\"]\n",
        );
        let error = format!("{:#}", f.load().unwrap_err());
        assert!(
            error.contains("tools[0].mounts[0]")
                && error.contains("mount_sets[0][0]")
                && error.contains(f.project.to_str().unwrap()),
            "{error}"
        );

        // A conflict *inside* the project's own set is refused naming the project.
        let f = Fixture::new();
        f.project("mounts = [\"set:agent\"]\n[mount_sets]\nagent = [\"/a:/g:ro\", \"/b:/g:ro\"]\n");
        let error = format!("{:#}", f.load().unwrap_err());
        assert!(
            error.contains("mount_sets[0][1]") && error.contains(f.project.to_str().unwrap()),
            "{error}"
        );
    }

    /// B1.1 (`a`-`e`) on **both** compilers: a project's local edges bind before
    /// any lookup, a qualified reference bypasses them, a local cycle is refused at
    /// parse (`[1][0]`) before a pending pin, a foreign leaf is not a cycle, and a
    /// foreign leaf reached through a choice is still a leaf.
    #[test]
    fn project_sets_bind_local_edges_before_any_lookup() {
        // (a) Forward-local shadow: `all` names `zz` before `zz` is defined, and
        // `zz` is a local name, so home's `zz` must never answer.
        let holders = SetHolders::new();
        let report = holders
            .f
            .with_project(&holders.project(
                "mounts = [\"set:all\"]\n\
                 [mount_sets]\nall = [\"set:zz\"]\nzz = [\"/p/zz:/g/p:ro\"]\n",
            ))
            .unwrap_or_else(|error| panic!("{error:#}"));
        let triples = mount_triples(report.user_mounts().unwrap().defaults().unwrap());
        assert_eq!(
            triples
                .iter()
                .map(|(guest, host, _)| (guest.as_str(), host.as_str()))
                .collect::<Vec<_>>(),
            [("/g/p", "/p/zz")]
        );

        // The same shape for egress: a forward local `zz` is a local edge.
        let holders = SetHolders::new();
        let report = holders
            .f
            .with_project(&holders.project(
                "[network]\nallow_egress = [\"set:all\"]\n\
                 [egress_sets]\nall = [\"set:zz\"]\n\
                 zz = [\"tcp://p.zz.example:443\"]\n",
            ))
            .unwrap();
        assert_eq!(
            egress_triples(report.user_network().unwrap())
                .into_iter()
                .map(|(destination, _)| destination)
                .collect::<Vec<_>>(),
            ["tcp://p.zz.example:443"]
        );

        // (b) Qualified shadow-bypass: `set:home:zz` beside a local `zz` reaches
        // home, on both keys.
        let holders = SetHolders::new();
        let report = holders
            .f
            .with_project(&holders.project(
                "mounts = [\"set:all\"]\n[network]\nallow_egress = [\"set:eall\"]\n\
                 [mount_sets]\nall = [\"set:home:agent\"]\nagent = [\"/p/agent:/g/p/agent:ro\"]\n\
                 [egress_sets]\neall = [\"set:home:corp\"]\ncorp = [\"tcp://p.corp.example:443\"]\n",
            ))
            .unwrap_or_else(|error| panic!("{error:#}"));
        assert_eq!(
            mount_triples(report.user_mounts().unwrap().defaults().unwrap())
                .iter()
                .map(|(guest, host, _)| (guest.as_str(), host.as_str()))
                .collect::<Vec<_>>(),
            [("/g/home", "/home/agent")]
        );
        assert_eq!(
            egress_triples(report.user_network().unwrap())
                .into_iter()
                .map(|(destination, _)| destination)
                .collect::<Vec<_>>(),
            ["tcp://home.corp.example:443"]
        );

        // (c) A local cycle is a project error, and it is reported at `[1][0]` —
        // the sorted names are `a`, `b`, and `b`'s entry is the one that closes it
        // — even while a pinned source is still pending (the project's own walk is
        // decided before the reads).
        for (root, site) in [
            (
                "mounts = [\"set:a\"]\n[mount_sets]\na = [\"set:b\"]\nb = [\"set:a\"]\n",
                "mount_sets[1][0]: mount-set reference cycle",
            ),
            (
                "[network]\nallow_egress = [\"set:a\"]\n\
                 [egress_sets]\na = [\"set:b\"]\nb = [\"set:a\"]\n",
                "egress_sets[1][0]: egress-set reference cycle",
            ),
        ] {
            let f = SourcesFixture::new();
            f.write_repo("r.toml", &one_tool("r"));
            let error = format!(
                "{:#}",
                f.with_project(&format!("{root}{}", sources_block(&["repo ./r.toml"])))
                    .unwrap_err()
            );
            assert!(error.contains(site), "{error}");
        }

        // (d) A foreign leaf is not a cycle: project `x` names home's `x`.
        let holders = SetHolders::new();
        let report = holders
            .f
            .with_project(
                &holders.project("mounts = [\"set:x\"]\n[mount_sets]\nx = [\"set:home:agent\"]\n"),
            )
            .unwrap_or_else(|error| panic!("{error:#}"));
        let triples = mount_triples(report.user_mounts().unwrap().defaults().unwrap());
        assert!(
            triples
                .iter()
                .any(|(guest, host, origin)| guest == "/g/home"
                    && host == "/home/agent"
                    && origin.contains("mount_sets[\"agent\"][0] in")),
            "{triples:?}"
        );

        // (e) A foreign leaf reached through a `use_mounts` choice is still a leaf.
        let holders = SetHolders::new();
        let report = holders
            .f
            .with_project(&holders.project(
                "use_mounts = [\"team:agent\"]\nmounts = [\"set:all\"]\n\
                 [mount_sets]\nall = [\"set:agent\"]\n",
            ))
            .unwrap_or_else(|error| panic!("{error:#}"));
        assert_eq!(
            mount_triples(report.user_mounts().unwrap().defaults().unwrap())
                .iter()
                .map(|(guest, _, _)| guest.as_str())
                .collect::<Vec<_>>(),
            ["/g/team"]
        );
    }

    /// AC1: a declared set selects nothing by presence, in any tier. The control
    /// is the same file's set selected by name, so a "declarations are access"
    /// regression cannot pass on an empty fixture.
    #[test]
    fn a_declared_set_mounts_and_grants_nothing_in_any_tier() {
        let sets = "[mount_sets]\nagent = [\"/h/a:/g/h:ro\"]\n\
                    [egress_sets]\ncorp = [\"tcp://h.corp.example:443\"]\n";
        // The user tier: the model exists (the file declares a set field), but
        // neither its defaults list nor its allowances select anything.
        let f = Fixture::new();
        f.user(sets);
        let report = f.load().unwrap();
        let mounts = report.user_mounts().expect("the file declares a set table");
        assert!(mounts.defaults().is_none(), "a definition selects nothing");
        assert!(
            report.user_network().is_none(),
            "a definition grants nothing"
        );
        // The positive control: `mounts = ["set:agent"]` really does select it.
        let f = Fixture::new();
        f.user(&format!("mounts = [\"set:agent\"]\n{sets}"));
        let report = f.load().unwrap();
        assert_eq!(
            report.user_mounts().unwrap().defaults().unwrap().len(),
            1,
            "the same set selected by name contributes"
        );

        // Every source tier, with the project selecting nothing.
        for trust in [false, true] {
            for allow in [false, true] {
                let f = SourcesFixture::new();
                let path = if trust {
                    let path = f.base().join("t.toml");
                    fs::write(&path, sets).unwrap();
                    path
                } else {
                    f.write_repo("t.toml", sets)
                };
                let report = f
                    .with_project(&source_table("t", &path, trust, allow))
                    .unwrap_or_else(|error| panic!("trust={trust} allow={allow}: {error:#}"));
                assert!(
                    report.user_mounts().is_none(),
                    "trust={trust} allow={allow}: a source set selects nothing"
                );
                assert!(
                    report.user_network().is_none(),
                    "trust={trust} allow={allow}: a source set grants nothing"
                );
            }
        }
    }

    /// B2.4: the project's sets nest local and foreign sets, and both flags print
    /// the flattened closure in first-seen order with each leaf's real origin.
    #[test]
    fn project_sets_nest_local_and_foreign_sets() {
        let holders = SetHolders::new();
        let report = holders
            .f
            .with_project(&holders.project(
                "mounts = [\"set:all\"]\n[network]\nallow_egress = [\"set:all\"]\n\
                 [mount_sets]\n\
                 all = [\"set:local\", \"set:team:agent\", \"set:pin:agent\"]\n\
                 local = [\"/p/local:/g/local:ro\"]\n\
                 [egress_sets]\n\
                 all = [\"set:local\", \"set:team:corp\", \"set:pin:corp\"]\n\
                 local = [\"tcp://p.local.example:443\"]\n",
            ))
            .unwrap_or_else(|error| panic!("{error:#}"));
        let triples = mount_triples(report.user_mounts().unwrap().defaults().unwrap());
        assert_eq!(
            triples
                .iter()
                .map(|(guest, host, _)| (guest.as_str(), host.as_str()))
                .collect::<Vec<_>>(),
            [
                ("/g/local", "/p/local"),
                ("/g/team", "/team/agent"),
                ("/g/pin", "/pin/agent")
            ]
        );
        assert!(
            triples[1].2.starts_with("mount_sets[\"agent\"][0] in")
                && triples[1].2.contains(holders.team.to_str().unwrap()),
            "{triples:?}"
        );
        let egress = egress_triples(report.user_network().unwrap());
        assert_eq!(
            egress
                .iter()
                .map(|(destination, _)| destination.as_str())
                .collect::<Vec<_>>(),
            [
                "tcp://p.local.example:443",
                "tcp://team.corp.example:443",
                "tcp://pin.corp.example:443"
            ]
        );
        // A project entry's allowances are attributed to the project row that
        // carried them; the holder files are named on the mount side above.
        assert!(egress.iter().all(|(_, holder)| !holder.is_empty()));
    }

    /// B4.4: a repeated foreign child is skipped **before** it is traversed. The
    /// set is large enough that one traversal fits the file's expansion budget and
    /// three do not, so a mutant that re-traverses the same identity is refused
    /// rather than merely slower — a dedup that only touches the output would pass.
    #[test]
    fn a_repeated_foreign_child_is_traversed_once() {
        const LEAVES: usize = 30_000;
        // Mounts: one foreign set named three times (twice bare, once qualified).
        let mut big = String::from("[mount_sets]\nbig = [");
        for index in 0..LEAVES {
            if index > 0 {
                big.push_str(", ");
            }
            big.push_str(&format!("\"/h{index}:/g{index}:ro\""));
        }
        big.push_str("]\n");
        let f = SourcesFixture::new();
        f.write_user(&big);
        let repo = f.write_repo("repo.toml", &one_tool("r"));
        let report = f
            .with_project(&format!(
                "mounts = [\"set:all\"]\n\
                 [mount_sets]\nall = [\"set:home:big\", \"set:big\", \"set:home:big\"]\n{}",
                sources_block(&[
                    &format!("home:trust:allow {}", f.user_config().display()),
                    &format!("repo:allow {}", repo.display()),
                ])
            ))
            .unwrap_or_else(|error| panic!("one traversal fits the budget: {error:#}"));
        assert_eq!(
            report
                .user_mounts()
                .unwrap()
                .defaults()
                .unwrap()
                .requests()
                .count(),
            LEAVES
        );

        // Egress: the same shape on the other key, with its own file so each
        // file's expansion budget is measured alone.
        let mut big = String::from("[egress_sets]\nbig = [");
        for index in 0..LEAVES {
            if index > 0 {
                big.push_str(", ");
            }
            big.push_str(&format!("\"tcp://h{index}.example:443\""));
        }
        big.push_str("]\n");
        let f = SourcesFixture::new();
        f.write_user(&big);
        let repo = f.write_repo("repo.toml", &one_tool("r"));
        let report = f
            .with_project(&format!(
                "[network]\nallow_egress = [\"set:eall\"]\n\
                 [egress_sets]\neall = [\"set:home:big\", \"set:big\", \"set:home:big\"]\n{}",
                sources_block(&[
                    &format!("home:trust:allow {}", f.user_config().display()),
                    &format!("repo:allow {}", repo.display()),
                ])
            ))
            .unwrap_or_else(|error| panic!("one traversal fits the budget: {error:#}"));
        assert_eq!(
            report
                .user_network()
                .unwrap()
                .allowances()
                .allowances()
                .count(),
            LEAVES
        );
    }

    /// B4.6: a project list nesting two foreign sets that collide names the file
    /// that **declared** the leaf, not the contribution that carried it.
    #[test]
    fn a_foreign_leaf_conflict_names_the_file_that_declared_it() {
        let holders = SetHolders::new();
        // Both hold a leaf at `/g/clash` with different hosts.
        let team = "mounts = []\n[mount_sets]\nagent = [\"/team/clash:/g/clash:ro\"]\n\
                    [egress_sets]\ncorp = [\"tcp://team.corp.example:443\"]\n";
        let repo = "mounts = []\n[mount_sets]\nagent = [\"/repo/clash:/g/clash:ro\"]\n\
                    [egress_sets]\ncorp = [\"tcp://repo.corp.example:443\"]\n";
        std::fs::write(&holders.team, team).unwrap();
        std::fs::write(&holders.repo, repo).unwrap();
        let error = format!(
            "{:#}",
            holders
                .f
                .with_project(&holders.project(
                    "mounts = [\"set:all\"]\n[mount_sets]\nall = [\"set:team:agent\", \"set:repo:agent\"]\n"
                ))
                .unwrap_err()
        );
        assert!(
            error.contains(&holders.team.display().to_string())
                && error.contains("both declare the same guest path"),
            "{error}"
        );
    }

    // ---- ADR-0087 slice A: the project config's `dockerfile` ----
    //
    // The grammar, the path rules and the load. Nothing here selects the
    // Dockerfile: slice B wires selection and the launch build, and these rows
    // only prove what the load reads, refuses and retains.

    /// A project config declaring a Dockerfile, with the file beside the
    /// checkout root.
    fn dockerfile_project(body: &str) -> SourcesFixture {
        let fixture = SourcesFixture::new();
        fixture.write_repo("Dockerfile", "FROM scratch\n");
        fixture.write_project(body);
        fixture
    }

    #[test]
    fn image_and_dockerfile_together_are_refused_statically() {
        // R3: one slot, two answers. Refused by the document, so the load and
        // `config edit`'s pre-save check cannot disagree.
        let fixture = dockerfile_project(
            "dockerfile = \"Dockerfile\"\nimage = \"docker.io/library/alpine:3\"\n",
        );
        let error = fixture.load().unwrap_err().to_string();
        assert!(
            error.contains("dockerfile and image cannot both be set")
                && error.contains("delete one of them"),
            "{error}"
        );
        let candidate = super::check_project_candidate(
            &fixture.paths(),
            b"dockerfile = \"Dockerfile\"\nimage = \"docker.io/library/alpine:3\"\n",
        )
        .expect_err("a pre-save check refuses the same pair");
        assert!(
            candidate.to_string().contains("cannot both be set"),
            "{candidate}"
        );
        // Deleting either one is accepted by the same check: it is the pair, not
        // the keys.
        super::check_project_candidate(&fixture.paths(), b"dockerfile = \"Dockerfile\"\n")
            .expect("a Dockerfile alone is publishable");
    }

    #[test]
    fn only_the_project_config_may_declare_a_dockerfile() {
        // R2: presence in the parsed root table, before typed decoding, so a
        // number, a table and a valid string read the same and no value is
        // echoed.
        for body in ["dockerfile = 7\n", "[dockerfile]\n", "dockerfile = \"D\"\n"] {
            // The default user config.
            let fixture = SourcesFixture::new();
            fixture.write_user(body);
            let error = fixture.load().unwrap_err().to_string();
            assert!(
                error.contains("only the project config may declare a launch build"),
                "user {body}: {error}"
            );
            // A trusted source, outside the checkout as ADR-0076 requires.
            let fixture = SourcesFixture::new();
            let source = fixture.base().join("trusted.toml");
            std::fs::write(&source, body).unwrap();
            fixture.write_project(&source_table("a", &source, true, true));
            let error = fixture.load().unwrap_err().to_string();
            assert!(
                error.contains("only the project config may declare a launch build"),
                "trusted {body}: {error}"
            );
            // An approved `trust = false` source.
            let fixture = SourcesFixture::new();
            let source = fixture.write_repo("conf/a.toml", body);
            fixture.write_project(&source_table("a", &source, false, false));
            let error = fixture.load().unwrap_err().to_string();
            assert!(
                error.contains("only the project config may declare a launch build"),
                "untrusted {body}: {error}"
            );
            // The built-in catalog, as an embedded definition would carry it.
            let error = super::tools_from_builtin_text(&format!("{body}[tools]\n"))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("only the project config may declare a launch build"),
                "builtin {body}: {error}"
            );
        }
    }

    #[test]
    fn a_dockerfile_inside_a_table_is_a_root_only_refusal() {
        // U3: the key belongs at the root; a later header swallows it, and the
        // refusal names the canonical site instead of reading the value.
        for body in [
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\ndockerfile = \"Dockerfile\"\n",
            "mounts = []\n[network]\ndockerfile = \"Dockerfile\"\n",
        ] {
            let fixture = SourcesFixture::new();
            fixture.write_repo("Dockerfile", "FROM scratch\n");
            fixture.write_project(body);
            let error = fixture.load().unwrap_err().to_string();
            assert!(
                error.contains("dockerfile at"),
                "{body}: a misplaced root-only key: {error}"
            );
        }
    }

    #[test]
    fn a_missing_dockerfile_fails_the_load() {
        // R6: no fallback image, and the sentence names the file the project
        // config declared.
        let fixture = SourcesFixture::new();
        fixture.write_project("dockerfile = \"Dockerfile\"\n");
        let error = fixture.load().unwrap_err().to_string();
        assert!(
            error.contains("not found; the project config names it as its dockerfile"),
            "{error}"
        );
    }

    /// ADR-0087 R20/R21 (Phase 6): the classification `setup` and bare
    /// `image pull` decide from comes from the exact verified root document, not
    /// from a second read — and a document that never parsed is not classified
    /// at all, so its existing broken-config recovery is unchanged.
    #[test]
    fn a_failed_project_load_is_classified_by_what_its_own_root_declared() {
        use crate::config::DeclaredSlot;

        let declared = |fixture: &SourcesFixture| {
            let failure =
                load_for_dispatch(&fixture.paths()).expect_err("the fixture's load fails");
            (failure.error().to_string(), failure.slot().copied())
        };

        // `dockerfile = 7`: the typed decode fails, but the root's presence is
        // already known, so the project is classified as declaring one.
        let wrong_type = dockerfile_project("dockerfile = 7\n");
        let (error, slot) = declared(&wrong_type);
        assert!(error.contains("config.toml"), "{error}");
        assert!(matches!(slot, Some(DeclaredSlot::Dockerfile { .. })));

        // `dockerfile` + `image`: refused by the static check, still classified.
        let conflict = dockerfile_project(
            "dockerfile = \"Dockerfile\"\nimage = \"docker.io/library/alpine:3\"\n",
        );
        let (error, slot) = declared(&conflict);
        assert!(error.contains("dockerfile and image cannot both be set"));
        assert!(matches!(slot, Some(DeclaredSlot::Dockerfile { .. })));

        // A declared Dockerfile that is missing: the read refused, the document
        // parsed, so the project still declares one.
        let missing = SourcesFixture::new();
        missing.write_project("dockerfile = \"Dockerfile\"\n");
        let (error, slot) = declared(&missing);
        assert!(error.contains("not found"));
        assert!(matches!(slot, Some(DeclaredSlot::Dockerfile { .. })));

        // A parsed project that declares no Dockerfile: existing recovery.
        let plain = SourcesFixture::new();
        plain.write_project("tools = []\nimage = 7\n");
        let (_, slot) = declared(&plain);
        assert!(matches!(slot, Some(DeclaredSlot::NoDockerfile)));

        // A document that is not TOML cannot be known to declare anything.
        let unparseable = SourcesFixture::new();
        unparseable.write_project("dockerfile = \"Dockerfile\"\n[[[\n");
        let (_, slot) = declared(&unparseable);
        assert!(slot.is_none(), "a parse failure is unclassified");
    }

    #[test]
    fn a_dockerfile_symlink_is_refused_but_an_intermediate_one_is_read() {
        // D6: the final component is the file the approval names, so a link
        // there would let the approved name and the built file part ways. A
        // link in the route is followed, exactly as for a source.
        let fixture = SourcesFixture::new();
        std::fs::create_dir_all(fixture.repo("real")).unwrap();
        std::fs::write(fixture.repo("real/Dockerfile"), "FROM scratch\n").unwrap();
        std::os::unix::fs::symlink(
            fixture.base().join("real/Dockerfile"),
            fixture.repo("Dockerfile"),
        )
        .unwrap();
        fixture.write_project("dockerfile = \"Dockerfile\"\n");
        let error = fixture.load().unwrap_err().to_string();
        assert!(
            error.contains("a symbolic link")
                && error.contains("agent-vm does not follow one for a Dockerfile"),
            "{error}"
        );

        // An intermediate symlink is a route, not the final name.
        let fixture = SourcesFixture::new();
        fixture.write_repo("real/Dockerfile", "FROM scratch\n");
        std::os::unix::fs::symlink(fixture.repo("real"), fixture.repo("conf")).unwrap();
        fixture.write_project("dockerfile = \"conf/Dockerfile\"\n");
        fixture.load().expect("an intermediate link is followed");
    }

    #[test]
    fn a_dockerfile_must_be_regular_utf8_text_within_the_shared_budget() {
        // R4: the same read rules as a source, and the same budget.
        let fixture = SourcesFixture::new();
        std::fs::create_dir_all(fixture.repo("bin")).unwrap();
        std::fs::write(fixture.repo("bin/Dockerfile"), [0xff_u8, 0xfe]).unwrap();
        fixture.write_project("dockerfile = \"bin/Dockerfile\"\n");
        let error = fixture.load().unwrap_err().to_string();
        assert!(
            error.contains("not valid UTF-8") && error.contains("reviews a Dockerfile as text"),
            "{error}"
        );

        let fixture = SourcesFixture::new();
        let big = "a".repeat(MAX_CONFIG_FILE_BYTES as usize + 1);
        fixture.write_repo("Dockerfile", &big);
        fixture.write_project("dockerfile = \"Dockerfile\"\n");
        let error = fixture.load().unwrap_err().to_string();
        assert!(
            error.contains(&format!("larger than {MAX_CONFIG_FILE_BYTES} byte(s)")),
            "{error}"
        );

        // Charged to the same total as the sources, so a legal Dockerfile can
        // still be the file that crosses it: five ~900 KiB trusted sources plus
        // it exceed 4 MiB although every file is under the 1 MiB ceiling.
        let fixture = SourcesFixture::new();
        fixture.write_repo("Dockerfile", "FROM scratch\n");
        let mut tables = String::new();
        for index in 0..5 {
            let path = fixture.base().join(format!("source-{index}.toml"));
            std::fs::write(&path, format!("# {}\n", "x".repeat(900 * 1024))).unwrap();
            tables.push_str(&source_table(&format!("s{index}"), &path, true, false));
        }
        fixture.write_project(&format!("dockerfile = \"Dockerfile\"\n{tables}"));
        let error = fixture.load().unwrap_err().to_string();
        assert!(
            error.contains(&format!(
                "the declared sources read more than {MAX_SOURCE_BYTES_TOTAL} bytes in total"
            )),
            "{error}"
        );
    }

    #[test]
    fn a_dockerfile_cannot_be_a_source_or_the_project_config() {
        // R5: the consents are separate, so the files must be.
        let fixture = SourcesFixture::new();
        let source = fixture.write_repo("conf/a.toml", &one_tool("a"));
        fixture.write_project(&format!(
            "dockerfile = \"conf/a.toml\"\n{}",
            source_table("a", &source, false, false)
        ));
        let error = fixture.load().unwrap_err().to_string();
        assert!(
            error.contains("this file is already sourced by sources[0]")
                && error.contains("need separate files"),
            "{error}"
        );

        // By spelling, and then through an alias by opened identity.
        let fixture = SourcesFixture::new();
        let config = fixture.project_config().to_path_buf();
        fixture.write_project(&format!("dockerfile = {:?}\n", config.to_str().unwrap()));
        let error = fixture.load().unwrap_err().to_string();
        assert!(error.contains("this file is the project config"), "{error}");

        // Through a second name: the spelling differs, the opened file is the
        // project config, and only the identity check can see it. The alias is a
        // directory link outside the checkout, so the route is a legal external
        // read; the file it reaches is the config.
        let fixture = SourcesFixture::new();
        fixture.write_repo("Dockerfile", "FROM scratch\n");
        fixture.write_project("dockerfile = \"Dockerfile\"\n");
        let alias = fixture.base().join("store-alias");
        std::os::unix::fs::symlink(fixture.project_config().parent().unwrap(), &alias).unwrap();
        let spelled = alias.join("config.toml");
        fixture.write_project(&format!("dockerfile = {:?}\n", spelled.to_str().unwrap()));
        let error = fixture.load().unwrap_err().to_string();
        assert!(error.contains("this file is the project config"), "{error}");
    }

    #[test]
    fn a_pending_or_damaged_pin_store_never_blocks_a_dockerfile_only_load() {
        // R7: the load hashes the Dockerfile and never reads `pins.json` for it.
        let fixture = dockerfile_project("dockerfile = \"Dockerfile\"\n");
        let store = fixture.project_config().parent().unwrap().to_path_buf();
        std::fs::write(store.join(crate::config_pins::PINS_FILE), b"{\"v\":2,").unwrap();
        fixture
            .load()
            .expect("a damaged store is not the Dockerfile's business");
    }

    #[test]
    fn the_dockerfile_occupies_the_project_image_slot_and_joins_the_inventory() {
        // D2/R8/U12: one slot, and the complete purpose-qualified inventory is
        // built even though nothing selects the Dockerfile yet.
        let fixture = SourcesFixture::new();
        let source = fixture.base().join("allowed.toml");
        std::fs::write(
            &source,
            format!("image = \"docker.io/library/alpine:3\"\n{}", one_tool("a")),
        )
        .unwrap();
        fixture.write_repo("Dockerfile", "FROM scratch\n");
        fixture.write_project(&format!(
            "dockerfile = \"Dockerfile\"\n{}",
            source_table("a", &source, true, true)
        ));
        let report = fixture.load().expect("the project loads");
        assert!(report.images().project().is_none());
        let dockerfile = report
            .images()
            .project_dockerfile()
            .expect("the Dockerfile occupies the project slot");
        assert_eq!(
            dockerfile.path(),
            fixture.repo("Dockerfile").as_path(),
            "the path is the normalized lexical declaration"
        );
        assert_eq!(
            dockerfile.hash(),
            crate::config_pins::ContentHash::of(b"FROM scratch\n"),
            "the load hashes the exact bytes it read"
        );
        // The allowed source's own image is reported as outranked, not selected.
        let row = report
            .images()
            .source_images()
            .iter()
            .find(|row| row.alias().as_str() == "a")
            .expect("the source image is reported");
        assert!(
            matches!(row.status(), SourceImageStatus::OverriddenByProject),
            "{:?}",
            row.status()
        );

        // The same fixture through the inspection: the inventory names every
        // declared pinned file, source first and Dockerfile last.
        let inspection =
            super::inspect_pinned_sources(&fixture.paths(), &super::SourceSelection::All)
                .expect("inspection");
        let declared = inspection.declared();
        assert_eq!(
            declared.len(),
            1,
            "trusted sources are not pinned: {declared:?}"
        );
        assert_eq!(declared[0].0, crate::config_pins::PinAlias::Dockerfile);

        // With a pinned source as well, the inventory is the source first and
        // the Dockerfile last.
        let fixture = SourcesFixture::new();
        let source = fixture.write_repo("conf/a.toml", &one_tool("a"));
        fixture.write_repo("Dockerfile", "FROM scratch\n");
        fixture.write_project(&format!(
            "dockerfile = \"Dockerfile\"\n{}",
            source_table("a", &source, false, false)
        ));
        let inspection =
            super::inspect_pinned_sources(&fixture.paths(), &super::SourceSelection::All)
                .expect("inspection");
        let declared = inspection.declared();
        assert_eq!(declared.len(), 2, "{declared:?}");
        assert_eq!(
            declared[0].0,
            crate::config_pins::PinAlias::Source(
                crate::config_sources::SourceAlias::parse("a").unwrap()
            )
        );
        assert_eq!(declared[1].0, crate::config_pins::PinAlias::Dockerfile);
        assert_eq!(
            inspection.all_declared_keys().len(),
            2,
            "the purpose-qualified inventory holds both records"
        );
    }

    #[test]
    fn inspection_reads_the_dockerfile_last_and_only_when_selected() {
        // S4/U13: a selected-only inspection of a source must not open the
        // Dockerfile, and `:dockerfile` must work while the source is changed.
        let fixture = SourcesFixture::new();
        let source = fixture.write_repo("conf/a.toml", &one_tool("a"));
        fixture.write_repo("Dockerfile", "FROM scratch\n");
        fixture.write_project(&format!(
            "dockerfile = \"Dockerfile\"\n{}",
            source_table("a", &source, false, false)
        ));
        let selection = |alias: crate::config_pins::PinAlias| {
            super::SourceSelection::Aliases(std::collections::BTreeSet::from([alias]))
        };
        let dockerfile_only = super::inspect_pinned_sources(
            &fixture.paths(),
            &selection(crate::config_pins::PinAlias::Dockerfile),
        )
        .expect("the Dockerfile alone inspects");
        assert_eq!(dockerfile_only.pending().len(), 1);
        assert_eq!(
            dockerfile_only.pending()[0].subject.kind(),
            crate::config_pins::PinSubjectKind::Dockerfile
        );
        assert_eq!(dockerfile_only.entries().len(), 1);
        assert_eq!(
            dockerfile_only.all_declared_keys().len(),
            2,
            "the batch still protects every declared pin"
        );

        let source_only = super::inspect_pinned_sources(
            &fixture.paths(),
            &selection(crate::config_pins::PinAlias::Source(
                crate::config_sources::SourceAlias::parse("a").unwrap(),
            )),
        )
        .expect("the source alone inspects");
        assert_eq!(source_only.pending().len(), 1);
        assert_eq!(
            source_only.pending()[0].subject.kind(),
            crate::config_pins::PinSubjectKind::Source
        );

        // A project with no Dockerfile refuses the name rather than silently
        // inspecting nothing.
        let fixture = SourcesFixture::new();
        let source = fixture.write_repo("conf/a.toml", &one_tool("a"));
        fixture.write_project(&source_table("a", &source, false, false));
        let error = super::inspect_pinned_sources(
            &fixture.paths(),
            &selection(crate::config_pins::PinAlias::Dockerfile),
        )
        .expect_err("no declared dockerfile");
        assert!(
            error
                .to_string()
                .contains("names the project dockerfile, and this project's config declares none"),
            "{error}"
        );
    }

    // ---- #804: opt-in and content-pinned project runtime hook ----

    fn runtime_hook_path(f: &SourcesFixture) -> PathBuf {
        f.repo(crate::config_pins::RUNTIME_HOOK_FILE)
    }

    fn write_runtime_hook(f: &SourcesFixture, body: &[u8]) -> PathBuf {
        let path = runtime_hook_path(f);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn unopted_runtime_hook_is_ignored_without_reading_bytes() {
        // Even with no project config at all (the migration case), the fixed
        // path is probed with lstat and ignored with a warning.
        let f = SourcesFixture::new();
        write_runtime_hook(&f, b"export HOOK_SENTINEL=ran\n");
        let report = f.load_unapproved().expect("ignored hook loads");
        assert!(!report.runtime_hook_enabled());
        assert!(report.runtime_hook().is_none());
        let warning = report
            .ignored_runtime_hook_warning()
            .expect("a present ignored hook warns");
        assert!(
            warning.contains("ignoring project runtime hook"),
            "{warning}"
        );
        assert!(warning.contains(".agent-vm.runtime.sh"), "{warning}");

        // Explicit false behaves the same.
        f.write_project("runtime_hook = false\nsources = []\n");
        let report = f.load_unapproved().expect("explicit false loads");
        assert!(!report.runtime_hook_enabled());
        assert!(report.ignored_runtime_hook_warning().is_some());

        // A final symlink or directory is present (lstat, never opened/read).
        let f = SourcesFixture::new();
        let hook = runtime_hook_path(&f);
        std::os::unix::fs::symlink("elsewhere.sh", &hook).unwrap();
        let report = f.load_unapproved().expect("dangling ignored symlink loads");
        assert!(report.ignored_runtime_hook_warning().is_some());

        let f = SourcesFixture::new();
        fs::create_dir(runtime_hook_path(&f)).unwrap();
        let report = f.load_unapproved().expect("ignored directory loads");
        assert!(report.ignored_runtime_hook_warning().is_some());

        // Disabled + absent stays silent.
        let absent = SourcesFixture::new();
        let report = absent.load_unapproved().unwrap();
        assert!(report.ignored_runtime_hook_warning().is_none());
    }

    #[test]
    fn enabled_absent_runtime_hook_loads_but_explicit_selection_errors() {
        let f = SourcesFixture::new();
        f.write_project("runtime_hook = true\nsources = []\n");
        let report = f.load_unapproved().expect("absent enabled hook loads");
        assert!(report.runtime_hook_enabled());
        assert!(report.runtime_hook().is_none());
        assert!(report.ignored_runtime_hook_warning().is_none());
        assert_eq!(
            report.runtime_hook_path(),
            Some(runtime_hook_path(&f).as_path())
        );

        let all = super::inspect_pinned_sources(&f.paths(), &super::SourceSelection::All)
            .expect("unqualified inspection succeeds with an absent hook");
        assert!(all.declared().is_empty(), "{:?}", all.declared());

        let alias = super::SourceSelection::Aliases(std::collections::BTreeSet::from([
            crate::config_pins::PinAlias::RuntimeHook,
        ]));
        let error = super::inspect_pinned_sources(&f.paths(), &alias)
            .expect_err("an explicit absent hook errors");
        let message = format!("{error:#}");
        assert!(
            message.contains("runtime_hook = true") && message.contains("is absent"),
            "{message}"
        );
        assert!(!message.contains("Missing"), "{message}");

        // An alias when the project never opted in has its own explicit error.
        let off = SourcesFixture::new();
        off.write_project("sources = []\n");
        let error = super::inspect_pinned_sources(&off.paths(), &alias)
            .expect_err("an alias without opt-in errors");
        let message = format!("{error:#}");
        assert!(
            message.contains("does not set runtime_hook = true"),
            "{message}"
        );
    }

    #[test]
    fn enabled_hook_is_pending_then_approved_exact_bytes_with_no_snapshot() {
        const HOOK: &str = "export HOOK_SENTINEL=exact-bytes\n";
        let f = SourcesFixture::new();
        f.write_project("runtime_hook = true\nsources = []\n");
        write_runtime_hook(&f, HOOK.as_bytes());

        let error = f.load_unapproved().expect_err("unapproved hook fails");
        let unapproved = error
            .downcast_ref::<crate::config_pins::UnapprovedSources>()
            .expect("a typed UnapprovedSources refusal");
        assert_eq!(unapproved.pending().len(), 1);
        let pending = &unapproved.pending()[0];
        assert_eq!(
            pending.subject.kind(),
            crate::config_pins::PinSubjectKind::RuntimeHook
        );
        assert_eq!(pending.display_path, runtime_hook_path(&f));
        let displayed = error.to_string();
        assert!(
            displayed.contains("the project runtime hook is not approved"),
            "{displayed}"
        );
        assert!(
            displayed.contains("project runtime hook :runtime-hook"),
            "{displayed}"
        );
        assert!(!displayed.contains("pinned source"), "{displayed}");
        assert!(
            displayed.contains(&crate::config_pins::ContentHash::of(HOOK.as_bytes()).to_string()),
            "{displayed}"
        );
        assert!(unapproved.observed().is_some());
        assert_eq!(
            unapproved.entries()[0].status,
            crate::config_pins::InspectedStatus::Pending(
                crate::config_pins::PendingReason::NeverApproved
            )
        );

        // The fixture approves through inspection -> real store commit.
        let report = f.load().expect("approval retry loads");
        let hook = report.runtime_hook().expect("approved hook on report");
        assert_eq!(hook.script().as_str(), HOOK);
        assert_eq!(
            hook.hash(),
            crate::config_pins::ContentHash::of(HOOK.as_bytes())
        );
        assert!(hook.pin().active());
        assert!(report.pins_observed().is_some());
        let debug = format!("{report:?}");
        assert!(
            !debug.contains("HOOK_SENTINEL"),
            "ConfigReport Debug must redact hook bytes: {debug}"
        );
        let store = f.project_config().parent().unwrap();
        let names: Vec<String> = fs::read_dir(store)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names.iter().any(|name| name.starts_with("pin-")),
            "hook approval stores a reviewed snapshot: {names:?}"
        );

        // A changed hook is pending against the old active digest; approving it
        // and returning to the old digest makes the old one approved-inactive.
        let old_hash = hook.hash();
        write_runtime_hook(&f, b"export HOOK_SENTINEL=changed\n");
        let error = f.load_unapproved().expect_err("changed hook fails");
        let unapproved = error
            .downcast_ref::<crate::config_pins::UnapprovedSources>()
            .unwrap();
        assert_eq!(
            unapproved.pending()[0].reason(),
            crate::config_pins::PendingReason::Changed {
                last_active: old_hash
            }
        );
        f.load().expect("changed hook approved");
        write_runtime_hook(&f, HOOK.as_bytes());
        let back = f.load_unapproved().expect("old digest is approved again");
        let pin = back.runtime_hook().unwrap().pin();
        assert_eq!(pin.hash(), old_hash);
        assert!(!pin.active(), "old digest is approved but not active");
    }

    #[test]
    fn runtime_hook_read_failures_and_collisions_fail_closed() {
        let enabled = "runtime_hook = true\nsources = []\n";

        // Lexical collision with a declared source.
        let f = SourcesFixture::new();
        f.write_project(
            "runtime_hook = true\n[[sources]]\nname = \"repo\"\npath = \"./.agent-vm.runtime.sh\"\ntrust = false\nallow = false\n",
        );
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(
            error.contains("runtime_hook: this file is already sourced by sources[0]")
                && error.contains("separate files"),
            "{error}"
        );

        // Lexical collision with the project Dockerfile.
        let f = SourcesFixture::new();
        f.write_project(
            "runtime_hook = true\ndockerfile = \".agent-vm.runtime.sh\"\nsources = []\n",
        );
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(
            error.contains("runtime_hook: this file is already the project dockerfile"),
            "{error}"
        );

        // Final symlink refused.
        let f = SourcesFixture::new();
        f.write_project(enabled);
        fs::write(f.repo("target.sh"), "export X=1\n").unwrap();
        std::os::unix::fs::symlink("target.sh", runtime_hook_path(&f)).unwrap();
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(
            error.contains("symbolic link; agent-vm does not follow one for the runtime hook"),
            "{error}"
        );

        // Directory / non-regular.
        let f = SourcesFixture::new();
        f.write_project(enabled);
        fs::create_dir(runtime_hook_path(&f)).unwrap();
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(error.contains("not a regular file"), "{error}");

        // A second hard link to the hook fails the checkout hard-link rule.
        let f = SourcesFixture::new();
        f.write_project(enabled);
        let hook = write_runtime_hook(&f, b"export X=1\n");
        fs::hard_link(&hook, f.repo("hook-alias.sh")).unwrap();
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(error.contains("hard link"), "{error}");

        // Non-UTF-8.
        let f = SourcesFixture::new();
        f.write_project(enabled);
        write_runtime_hook(&f, b"\xff\xfe");
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(error.contains("not valid UTF-8"), "{error}");

        // NUL byte.
        let f = SourcesFixture::new();
        f.write_project(enabled);
        write_runtime_hook(&f, b"echo hi\0there\n");
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(error.contains("contains a NUL byte"), "{error}");

        // Oversized (> 16 KiB).
        let f = SourcesFixture::new();
        f.write_project(enabled);
        write_runtime_hook(&f, &vec![b'#'; 16 * 1024 + 1]);
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(error.contains("larger than 16384 byte(s)"), "{error}");

        // Exactly 16 KiB is within the bound (pending, not a size refusal).
        let f = SourcesFixture::new();
        f.write_project(enabled);
        write_runtime_hook(&f, &vec![b'#'; 16 * 1024]);
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(
            error.contains("the project runtime hook is not approved"),
            "{error}"
        );

        // A non-lexical spelling of the fixed path still collides lexically.
        let f = SourcesFixture::new();
        f.write_project(
            "runtime_hook = true\n[[sources]]\nname = \"repo\"\npath = \"././.agent-vm.runtime.sh\"\ntrust = false\nallow = false\n",
        );
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(
            error.contains("runtime_hook: this file is already sourced by sources[0]"),
            "{error}"
        );

        // Shared source-byte budget: five 1 MiB declared sources plus the hook.
        let f = SourcesFixture::new();
        let mut project = String::from("runtime_hook = true\n");
        write_runtime_hook(&f, b"export X=1\n");
        let big = vec![b'#'; MAX_CONFIG_FILE_BYTES as usize];
        for index in 0..5 {
            let name = format!("s{index}.toml");
            fs::write(f.repo(&name), &big).unwrap();
            project.push_str(&format!(
                "[[sources]]\nname = \"s{index}\"\npath = \"./{name}\"\ntrust = false\nallow = false\n"
            ));
        }
        f.write_project(&project);
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(
            error.contains("read more than") && error.contains("bytes in total"),
            "{error}"
        );
    }

    #[test]
    fn runtime_hook_is_project_config_only_and_root_only() {
        // User tier.
        let f = SourcesFixture::new();
        f.write_user("runtime_hook = true\n");
        f.write_project("");
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(
            error.contains(
                "runtime_hook: only the project config may enable the project runtime hook"
            ),
            "{error}"
        );

        // Trusted source tier.
        let f = SourcesFixture::new();
        let trusted = f.base().join("team.toml");
        fs::write(&trusted, "runtime_hook = true\n").unwrap();
        f.write_project(&source_table("team", &trusted, true, false));
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(
            error.contains(
                "runtime_hook: only the project config may enable the project runtime hook"
            ),
            "{error}"
        );

        // Untrusted source tier (approved bytes reach the tier refusal).
        let f = SourcesFixture::new();
        let repo = f.write_repo("repo.toml", "runtime_hook = true\n");
        f.write_project(&source_table("repo", &repo, false, false));
        let error = format!("{:#}", f.load().unwrap_err());
        assert!(
            error.contains(
                "runtime_hook: only the project config may enable the project runtime hook"
            ),
            "{error}"
        );

        // Built-in catalog read.
        let error = format!(
            "{:#}",
            super::builtin_raw_config("runtime_hook = true\n")
                .err()
                .expect("builtin runtime_hook is refused")
        );
        assert!(
            error.contains(
                "runtime_hook: only the project config may enable the project runtime hook"
            ),
            "{error}"
        );

        // Inside a table and wrong type are refused before any hook read.
        let f = SourcesFixture::new();
        f.write_project("[[tools]]\nname = \"t\"\ncommand = \"true\"\nruntime_hook = true\n");
        let error = format!("{:#}", f.load_unapproved().unwrap_err());
        assert!(
            error.contains("runtime_hook at tools[0]") && error.contains("top-level key"),
            "{error}"
        );
        let f = SourcesFixture::new();
        f.write_project("runtime_hook = \"yes\"\nsources = []\n");
        assert!(
            f.load_unapproved().is_err(),
            "a non-bool runtime_hook is refused"
        );
    }

    #[test]
    fn inspection_handles_the_hook_independently_of_selection() {
        let f = SourcesFixture::new();
        let source = f.write_repo("repo.toml", &one_tool("r"));
        let hook = write_runtime_hook(&f, b"export X=1\n");
        f.write_project(&format!(
            "runtime_hook = true\n{}",
            source_table("repo", &source, false, false)
        ));
        let selection = |alias: crate::config_pins::PinAlias| {
            super::SourceSelection::Aliases(std::collections::BTreeSet::from([alias]))
        };

        // Selected hook alone: source unselected, hook pending, declared set
        // still names both.
        let hook_only = super::inspect_pinned_sources(
            &f.paths(),
            &selection(crate::config_pins::PinAlias::RuntimeHook),
        )
        .expect("hook-only inspection");
        assert_eq!(hook_only.pending().len(), 1);
        assert_eq!(
            hook_only.pending()[0].subject.kind(),
            crate::config_pins::PinSubjectKind::RuntimeHook
        );
        assert_eq!(hook_only.entries().len(), 1);
        assert!(
            hook_only
                .declared()
                .iter()
                .any(|(alias, _)| alias == &crate::config_pins::PinAlias::RuntimeHook)
        );
        assert_eq!(
            hook_only.digest_of(&crate::config_pins::PinAlias::RuntimeHook),
            Some(&crate::config_pins::ContentHash::of(
                &fs::read(&hook).unwrap()
            ))
        );

        // Source selected, hook present but unselected: presence still enters
        // declared (via lstat) so `--expect` cannot omit it, but no hook bytes
        // are read and no hook digest is inspected. Use a directory to prove the
        // unselected hook was not opened/validated.
        let f2 = SourcesFixture::new();
        let source2 = f2.write_repo("repo.toml", &one_tool("r"));
        fs::create_dir(runtime_hook_path(&f2)).unwrap();
        f2.write_project(&format!(
            "runtime_hook = true\n{}",
            source_table("repo", &source2, false, false)
        ));
        let source_only = super::inspect_pinned_sources(
            &f2.paths(),
            &selection(crate::config_pins::PinAlias::Source(
                crate::config_sources::SourceAlias::for_test("repo"),
            )),
        )
        .expect("unselected present hook is not read");
        assert_eq!(source_only.pending().len(), 1);
        assert_eq!(
            source_only.pending()[0].subject.kind(),
            crate::config_pins::PinSubjectKind::Source
        );
        assert_eq!(
            source_only.digest_of(&crate::config_pins::PinAlias::RuntimeHook),
            None
        );
        assert!(
            source_only
                .declared()
                .iter()
                .any(|(alias, _)| alias == &crate::config_pins::PinAlias::RuntimeHook)
        );

        // Hook selected alone while an unrelated source path is a directory:
        // the source is not opened or parsed, so the hook review proceeds.
        let f3 = SourcesFixture::new();
        fs::create_dir(f3.repo("repo.toml")).unwrap();
        write_runtime_hook(&f3, b"export X=1\n");
        f3.write_project(
            "runtime_hook = true\n[[sources]]\nname = \"repo\"\npath = \"./repo.toml\"\ntrust = false\nallow = false\n",
        );
        let hook_only_again = super::inspect_pinned_sources(
            &f3.paths(),
            &selection(crate::config_pins::PinAlias::RuntimeHook),
        )
        .expect("selected hook ignores the unrelated malformed source");
        assert_eq!(hook_only_again.pending().len(), 1);
        assert_eq!(
            hook_only_again.pending()[0].subject.kind(),
            crate::config_pins::PinSubjectKind::RuntimeHook
        );
    }

    #[test]
    fn config_edit_candidate_validation_refuses_runtime_hook_collisions() {
        let f = SourcesFixture::new();
        let source_collision = b"runtime_hook = true\n[[sources]]\nname = \"repo\"\npath = \"./.agent-vm.runtime.sh\"\ntrust = false\nallow = false\n";
        let error = format!(
            "{:#}",
            super::check_project_candidate(&f.paths(), source_collision).unwrap_err()
        );
        assert!(
            error.contains("runtime_hook: this file is already sourced by sources[0]"),
            "{error}"
        );
        let dockerfile_collision =
            b"runtime_hook = true\ndockerfile = \".agent-vm.runtime.sh\"\nsources = []\n";
        let error = format!(
            "{:#}",
            super::check_project_candidate(&f.paths(), dockerfile_collision).unwrap_err()
        );
        assert!(
            error.contains("runtime_hook: this file is already the project dockerfile"),
            "{error}"
        );
        // A non-colliding candidate passes static validation.
        super::check_project_candidate(&f.paths(), b"runtime_hook = true\nsources = []\n")
            .expect("valid candidate");
    }

    #[test]
    fn pending_dockerfile_inventory_lists_the_present_hook_last() {
        let f = SourcesFixture::new();
        let hook = b"export X=1\n";
        write_runtime_hook(&f, hook);
        fs::write(f.repo("Dockerfile"), "FROM scratch\n").unwrap();
        f.write_project("runtime_hook = true\ndockerfile = \"Dockerfile\"\nsources = []\n");
        let report = f
            .load()
            .expect("hook approved, Dockerfile pin checked later");
        let dockerfile = report
            .images()
            .project_dockerfile()
            .expect("the project Dockerfile is configured");
        let flags = dockerfile.declared().expect_flags();
        let hook_hash = crate::config_pins::ContentHash::of(hook);
        let dockerfile_hash = crate::config_pins::ContentHash::of(b"FROM scratch\n");
        assert_eq!(
            flags,
            format!("--expect :dockerfile={dockerfile_hash} --expect :runtime-hook={hook_hash}")
        );
    }
    #[test]
    fn runtime_hook_inode_equal_to_project_config_is_refused() {
        use crate::config_pins::RUNTIME_HOOK_FILE;
        let f = SourcesFixture::new();
        f.write_project("runtime_hook = true\nsources = []\n");
        let paths = f.paths();
        let tier = paths.project.as_ref().unwrap().clone();
        let document = super::read_project_document(&tier, None)
            .document
            .expect("the project config reads")
            .expect("the project config exists");
        let verified = document.verified;
        let hook_path = f.repo(RUNTIME_HOOK_FILE);
        // Rename (not hard-link) the verified config onto the fixed hook path:
        // the old inode keeps nlink 1, so only the identity check refuses it.
        fs::rename(f.project_config(), &hook_path).unwrap();
        let key = crate::config_pins::PinRecordKey::runtime_hook(
            crate::config_pins::PinKey::normalized(&hook_path).unwrap(),
        );
        let declared = super::DeclaredRuntimeHook {
            key,
            path: hook_path.clone(),
        };
        let boundary = paths.route().checkout_boundary().unwrap();
        let mut budget = super::SourceBytes::fresh();
        let error = format!(
            "{:#}",
            super::read_project_runtime_hook(
                &declared,
                &verified,
                &tier,
                paths.route(),
                boundary.as_ref(),
                &mut budget,
            )
            .unwrap_err()
        );
        assert!(
            error.contains("runtime hook")
                && error.contains("this file is the project config")
                && error.contains("must be different files"),
            "{error}"
        );
    }
}
