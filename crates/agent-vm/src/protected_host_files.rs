//! The host credential files agent-vm must keep out of every guest mount, and
//! the decision that says whether a mount would hand one over.
//!
//! Agent-vm shields host credentials by keeping them **host-side** and giving
//! the guest placeholders (ADR-0020, extended to every store by ADR-0091). A
//! mount that put a real host credential file in front of the guest would
//! defeat that, so this module owns the whole of "which host files must never
//! reach the guest, and is this mount one of the ways they would". The table
//! covers Pi and every other host credential store the launcher shields:
//! Claude, Codex, OpenCode, GitHub CLI, and Copilot.
//!
//! A caller hands in a path or an `fstat` result and gets a verdict; it never
//! sees `dev`/`ino`, the route set, or the host's on-disk layout.
//! [`ProtectedHostFiles::measure`] is the trusted adapter (all the I/O);
//! [`exposing_index`] and `config::byte_path_contains` are the pure decisions,
//! machine-checked per ADR-0018.
//!
//! **Why not `host_paths.rs`** (which the issue lists): that module is the
//! `GuestStateDir`/`atomic_write` primitive for *state* files. Credential path
//! knowledge there would couple unrelated concerns.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use vstd::prelude::*;

use crate::mount::Declaration;
use crate::one_line::path as one_line_path;

/// `$HOME`-relative directory Pi calls its home.
const PI_HOME_NAME: &str = ".pi";

/// The credential store a protected file belongs to, keyed so severity
/// statting, remedy scope, and directory spellings use one closed set rather
/// than repeated path strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CredentialStore {
    Pi,
    Claude,
    Codex,
    OpenCode,
    GitHubCli,
    Copilot,
}

impl CredentialStore {
    pub(crate) const ALL: [CredentialStore; 6] = [
        Self::Pi,
        Self::Claude,
        Self::Codex,
        Self::OpenCode,
        Self::GitHubCli,
        Self::Copilot,
    ];

    /// `$HOME`-relative directory whose existence makes a live bind dangerous
    /// and whose `:fork` is the narrow safe remedy.
    pub(crate) fn dir_relative(self) -> &'static str {
        match self {
            // `~/.pi` rather than `~/.pi/agent`: preserves the pre-existing
            // conservative refusal for a newly created Pi home without an
            // `agent` directory yet.
            Self::Pi => ".pi",
            Self::Claude => ".claude",
            Self::Codex => ".codex",
            Self::OpenCode => ".local/share/opencode",
            Self::GitHubCli => ".config/gh",
            Self::Copilot => ".cache/claude-vm",
        }
    }
}

/// A host file whose bytes must never be reachable from a guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProtectedFile {
    /// `~/.pi/agent/auth.json` — the provider credential material.
    PiAuth,
    /// `~/.pi/agent/models.json` — the provider/endpoint configuration.
    PiModels,
    /// `~/.pi/agent/antigravity-accounts.json` — `pi-antigravity`'s multi-account
    /// store: a live access token and a long-lived refresh token per account.
    /// Not a provider *configuration* file: every value in `accounts` is
    /// credential material (#508).
    PiAntigravityAccounts,
    ClaudeCredentials,
    CodexAuth,
    OpencodeAuth,
    GhHosts,
    CopilotToken,
}

impl ProtectedFile {
    pub(crate) const ALL: [ProtectedFile; 8] = [
        Self::PiAuth,
        Self::PiModels,
        Self::PiAntigravityAccounts,
        Self::ClaudeCredentials,
        Self::CodexAuth,
        Self::OpencodeAuth,
        Self::GhHosts,
        Self::CopilotToken,
    ];

    /// The single source of truth for these paths. The guest-side Pi scanner
    /// keeps its own closed `PiFile` literals, pinned to this table by a test;
    /// the four non-Pi `host_credential` constants are reused here so
    /// credential capture and mount protection cannot drift.
    pub(crate) fn home_relative(self) -> &'static str {
        match self {
            // Pi literals stay independent of the provider-specific
            // ANTIGRAVITY_HOST_CREDENTIAL_FILE constant, which could move.
            Self::PiAuth => ".pi/agent/auth.json",
            Self::PiModels => ".pi/agent/models.json",
            Self::PiAntigravityAccounts => ".pi/agent/antigravity-accounts.json",
            Self::ClaudeCredentials => crate::host_credential::ANTHROPIC_HOST_CREDENTIAL_FILE,
            Self::CodexAuth => crate::host_credential::OPENAI_HOST_CREDENTIAL_FILE,
            Self::OpencodeAuth => crate::host_credential::OPENCODE_HOST_CREDENTIAL_FILE,
            Self::GhHosts => ".config/gh/hosts.yml",
            Self::CopilotToken => crate::host_credential::COPILOT_HOST_CREDENTIAL_FILE,
        }
    }

    pub(crate) fn store(self) -> CredentialStore {
        match self {
            Self::PiAuth | Self::PiModels | Self::PiAntigravityAccounts => CredentialStore::Pi,
            Self::ClaudeCredentials => CredentialStore::Claude,
            Self::CodexAuth => CredentialStore::Codex,
            Self::OpencodeAuth => CredentialStore::OpenCode,
            Self::GhHosts => CredentialStore::GitHubCli,
            Self::CopilotToken => CredentialStore::Copilot,
        }
    }

    /// For operator-facing messages.
    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::PiAuth => "host Pi credential file",
            Self::PiModels => "host Pi provider-configuration file",
            Self::PiAntigravityAccounts => "host Pi Antigravity account store",
            Self::ClaudeCredentials => "host Claude credential file",
            Self::CodexAuth => "host Codex credential file",
            Self::OpencodeAuth => "host OpenCode credential file",
            Self::GhHosts => "host GitHub CLI credential file",
            Self::CopilotToken => "host Copilot token file",
        }
    }
}

/// How bad an exposure is, decided once per snapshot by whether **any**
/// protected credential directory exists.
///
/// Severity is snapshot-wide, not per store: a host with any credential store
/// (for example `~/.claude`) refuses a live bind of a broad ancestor such as
/// `~/.config`, whose own credential directory may be absent, because a host
/// login can create a credential during boot. With no credential directory
/// present the same route only advises. Per-store severity was rejected
/// (ADR-0091).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Severity {
    /// Any protected credential directory exists: refuse the launch, whatever
    /// the protected files' own existence. A live bind is a window onto bytes
    /// written *after* boot, and a host login can create the credential inside
    /// it.
    Refuse,
    /// No protected credential directory exists: a named, narrow residual
    /// risk, not a leak.
    Advise,
}

/// One measured route: a real directory that physically contains a protected
/// file — or the file itself — and where the file sits inside it.
#[derive(Clone, Debug)]
struct Route {
    dev: u64,
    ino: u64,
    canonical: PathBuf,
    file: ProtectedFile,
    relative: PathBuf,
    /// Whether the protected file itself existed at measurement: existing
    /// routes outrank missing-path routes when several files match one root.
    file_exists: bool,
}

/// One protected file's named and resolved spellings for static fork omission.
#[derive(Clone, Debug)]
struct ProtectedPath {
    file: ProtectedFile,
    /// Canonical-home spelling of the protected file.
    named_path: PathBuf,
    /// Deepest resolved spelling including any not-yet-existing remainder.
    resolved_path: Option<PathBuf>,
}

/// One credential directory's named and resolved spellings, measured once per
/// store (not once per file) for remedy scope.
#[derive(Clone, Debug)]
struct CredentialDir {
    store: CredentialStore,
    /// Canonical-home spelling of the credential directory.
    named: PathBuf,
    /// Canonicalised credential directory when it resolves.
    resolved: Option<PathBuf>,
    /// `(dev, ino)` of the resolved credential directory, so a firmlink or
    /// bind-mount spelling of the store in a route chain is recognised as the
    /// same directory even when its pathname is disjoint from `named` and
    /// `resolved`.
    identity: Option<(u64, u64)>,
}

/// One of agent-vm's own binds: *which* bind it is. The role is load-bearing
/// for the refusal text, not decoration — agent-vm makes three core binds
/// (guest home, project, state) and only one of them is the project, so a
/// broad `AGENT_VM_STATE_DIR` must not be reported as "the project directory"
/// or get the cwd-specific remedy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CoreBind {
    /// The project bind: the canonicalized cwd.
    ProjectDir,
    /// The `<state dir> -> /agent-vm-state` bind.
    StateDir,
    /// The guest-`$HOME` bind, whose source is agent-vm's own state directory.
    GuestHome,
}

impl CoreBind {
    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::ProjectDir => "project directory",
            Self::StateDir => "state directory",
            Self::GuestHome => "guest home bind",
        }
    }

    /// The remedy for an *exposure* of this bind, in the terms the user
    /// actually controls (the cwd for the project bind, `AGENT_VM_STATE_DIR`
    /// for state). `root` is the bind root's physical spelling compared
    /// against `home` and `protected_path`: refusals pass the matched route's
    /// physical path (canonical, or the route's canonical spelling when a
    /// firmlink/bind alias made the spellings disjoint) while the refusal
    /// keeps the supplied source spelling for display. `root_identity` and
    /// `home_identity` compare a project bind against `$HOME` by physical
    /// identity across such aliases. `protected_path` is the actually exposed
    /// resolved path (credential directory or its target, or a symlinked
    /// credential file's target), so the advice works for symlinked stores
    /// and files.
    fn remedy(
        self,
        root: &Path,
        root_identity: Option<(u64, u64)>,
        home: Option<&Path>,
        home_identity: Option<(u64, u64)>,
        protected_path: Option<&Path>,
    ) -> String {
        let at_home = match (root_identity, home_identity) {
            (Some(root_id), Some(home_id)) => root_id == home_id,
            _ => home == Some(root),
        };
        match (self, protected_path) {
            // Project bind source is the canonicalized cwd; compare to canonical
            // HOME, not the credential directory's parent (nested stores!).
            (Self::ProjectDir, Some(_)) if at_home => {
                "run agent-vm from a project directory instead of $HOME".to_string()
            }
            (Self::ProjectDir, Some(dir)) if contains_dir(root, dir) => format!(
                "run agent-vm from a project directory that does not contain {}",
                one_line_path(dir)
            ),
            (Self::ProjectDir, Some(dir)) => format!(
                "run agent-vm from a project directory outside {}",
                one_line_path(dir)
            ),
            (Self::StateDir, Some(dir)) if contains_dir(root, dir) => format!(
                "point AGENT_VM_STATE_DIR somewhere that does not contain {}",
                one_line_path(dir)
            ),
            (Self::StateDir, Some(dir)) => {
                format!("point AGENT_VM_STATE_DIR outside {}", one_line_path(dir))
            }
            (Self::GuestHome, Some(dir)) if contains_dir(root, dir) => format!(
                "move agent-vm's state directory somewhere that does not contain {}",
                one_line_path(dir)
            ),
            (Self::GuestHome, Some(dir)) => format!(
                "move agent-vm's state directory outside {}",
                one_line_path(dir)
            ),
            (_, None) => "run agent-vm from a directory that does not contain it".to_string(),
        }
    }
}

/// Whether `source` is a strict ancestor of `dir`: mounting it contains the
/// credential directory rather than sitting inside or beside it.
fn contains_dir(source: &Path, dir: &Path) -> bool {
    dir.starts_with(source) && dir != source
}

/// One of agent-vm's own binds: the role, and the host directory it exposes.
#[derive(Clone, Debug)]
pub(crate) struct CoreHostSource {
    pub(crate) bind: CoreBind,
    pub(crate) path: PathBuf,
}

impl CoreHostSource {
    pub(crate) fn new(bind: CoreBind, path: PathBuf) -> Self {
        Self { bind, path }
    }
}

/// The measured physical route set of every protected file, plus Pi's home.
#[derive(Debug)]
pub(crate) struct ProtectedHostFiles {
    /// The home this measurement was taken from, so the fork copier can
    /// re-measure under its lock without being handed the path a second time.
    /// Kept raw (not canonicalized): `measure` canonicalizes it itself.
    host_home: Option<PathBuf>,
    /// `canonicalize($HOME)/.pi` — where the Pi home is *named*. `None` only
    /// when neither `$HOME` nor the account record could name a home, which is
    /// what [`Self::require_home`] refuses on.
    pi_home: Option<PathBuf>,
    /// `(dev, ino)` of the measured home directory, so a project bind spelled
    /// through a disjoint firmlink/bind alias still compares equal to `$HOME`.
    home_identity: Option<(u64, u64)>,
    /// Where that name *resolves*, when `~/.pi` is itself a symlink. One
    /// `canonicalize` of one measurement, not an enumeration of spellings
    /// (R4.4.5). The configured spelling above and this one answer two
    /// different questions, each with its own signal-isolating test (§7.7.3):
    /// a `:fork:follow-links` materializes the *named* `.pi/…` spelling, while
    /// a fork root spelled through the target needs the resolved one.
    resolved_pi_home: Option<PathBuf>,
    /// Per-file named/resolved spellings for static fork omission.
    /// Fresh-wins on `union`, like routes and Pi-home paths.
    paths: Vec<ProtectedPath>,
    /// Per-store named/resolved credential directories for remedy scope.
    /// Fresh-wins on `union`, like routes and Pi-home paths.
    dirs: Vec<CredentialDir>,
    severity: Severity,
    routes: Vec<Route>,
    /// `(dev, ino)` of the protected files themselves (not their ancestors),
    /// parallel to [`Self::identity_files`] so the copy engine's per-node
    /// lookup needs no temporary allocation. ADR-0018's contract is stated
    /// over this slice.
    identity_ids: Vec<(u64, u64)>,
    identity_files: Vec<ProtectedFile>,
}

/// What a mount root would expose.
#[derive(Debug)]
pub(crate) struct Exposure {
    pub(crate) file: ProtectedFile,
    /// The protected file's own **canonical** path, for the message.
    pub(crate) host_path: PathBuf,
    /// The root's canonical path. Printed, so a `--mount /tmp/…` spelling on
    /// macOS does not read as a different directory from the canonical file
    /// path beside it.
    pub(crate) root: PathBuf,
    /// The root spelling used for physical containment in remedies: the
    /// matched route's canonical path when the root hit only by identity
    /// across a disjoint firmlink/bind alias, otherwise `root`. Kept separate
    /// from the printed `root` so the supplied alias spelling is not mistaken
    /// for a lexically disjoint directory in the remedy.
    physical_root: PathBuf,
    /// `(dev, ino)` of the root, for physical `$HOME` equality across aliases.
    root_dev: u64,
    root_ino: u64,
    /// Its path inside this mount root (`""` = the root *is* the file).
    pub(crate) relative: PathBuf,
    /// Whether the root is a regular file. A file root has **no** `:fork`
    /// remedy: `:fork` sources must be directories.
    pub(crate) is_file: bool,
    pub(crate) severity: Severity,
}

/// A fork root as the copier resolved it, at the point it is about to open it:
/// one `canonicalize` and one `metadata` of the result. `resolve` is the only
/// constructor, so the omission signal can never be derived from a declaration
/// spelling — the unbounded-alias problem four rounds of spelling enumeration
/// failed to close (ADR-0020).
///
/// It proves that resolution **succeeded at that instant**. It does not pin the
/// directory, its identity, or its relationship to Pi's home for any later
/// instant; the `(dev, ino, is_file)` are the root's values *at resolve time*
/// and are stale the moment anything changes. `Clone` is deliberately not
/// derived: a clone would copy "this was canonicalized once", not existence or
/// freshness. See R3.1 for the ordering this participates in.
pub(crate) struct ResolvedRoot {
    path: PathBuf,
    dev: u64,
    ino: u64,
    is_file: bool,
}

impl ResolvedRoot {
    /// The only constructor: one `canonicalize` plus one `metadata` of the
    /// result, at the point the copier is about to open the root. The
    /// `canonicalize` message matches `copy_root`'s pre-existing one, so a root
    /// that vanishes between the source-kind check and the copy keeps failing
    /// closed with the same error.
    ///
    /// `declaration` decides how the root is named: an argv `--mount` keeps its
    /// bare path, while a config entry names itself as `mounts[N] in "<file>"`
    /// and escapes the path, which at this point is the *expanded* spelling and
    /// carries whatever bytes the entry held.
    pub(crate) fn resolve(source: &Path, declaration: Declaration<'_>) -> Result<Self> {
        let path = source
            .canonicalize()
            .with_context(|| format!("resolving fork root {}", declaration.fork_root(source)))?;
        let metadata = fs::metadata(&path)
            .with_context(|| format!("resolving fork root {}", declaration.fork_root(&path)))?;
        Ok(Self {
            path,
            dev: metadata.dev(),
            ino: metadata.ino(),
            is_file: metadata.is_file(),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl ProtectedHostFiles {
    /// Measure from the host `$HOME`. Fails closed on an undecidable ancestor.
    ///
    /// The route set is the **ancestor chain of each protected file's resolved
    /// path**, deepest first: a directory physically contains the file exactly
    /// when it is an ancestor of the path the file's `$HOME`-relative spelling
    /// resolves to. Resolving as the walk descends is what makes
    /// `~/.pi -> /Volumes/ext/pi` protected at the target *and* at the
    /// target's parents, while correctly **not** recording `$HOME`: the guest
    /// resolves a `~/.pi` symlink in guest space, where it dangles.
    pub(crate) fn measure(host_home: Option<&Path>) -> Result<Self> {
        let Some(home) = host_home else {
            return Ok(Self {
                host_home: None,
                pi_home: None,
                home_identity: None,
                resolved_pi_home: None,
                paths: Vec::new(),
                dirs: Vec::new(),
                severity: Severity::Advise,
                routes: Vec::new(),
                identity_ids: Vec::new(),
                identity_files: Vec::new(),
            });
        };
        let base = match fs::canonicalize(home) {
            Ok(path) => path,
            // A `$HOME` that does not exist (or cannot resolve through a
            // non-directory) cannot contain protected credential files.
            // Treated as an empty route set, not an error: `require_home` is
            // about `$HOME` being *unset*, and a nonexistent source is already
            // rejected by the pre-existing "validating --mount source" check.
            Err(error) if is_absent(&error) => home.to_path_buf(),
            Err(error) => {
                return Err(error).context(cannot_determine(home));
            }
        };
        let home_identity = match fs::metadata(&base) {
            Ok(metadata) => Some((metadata.dev(), metadata.ino())),
            Err(error) if is_absent(&error) => None,
            Err(error) => return Err(error).context(cannot_determine(&base)),
        };
        let pi_home = base.join(PI_HOME_NAME);
        // Where that name resolves, when `~/.pi` is itself a symlink. One
        // `canonicalize` of one measurement; not a spelling enumeration. It is
        // not a substitute for the configured spelling (the route set is the
        // resolver's job); it exists so the *remedy* and the advisories
        // recognise the target spelling too, and so a fork root spelled
        // through the target still gets the static signal.
        let resolved_pi_home = pi_home.canonicalize().ok();
        let mut severity = Severity::Advise;
        let mut dirs = Vec::new();
        for store in CredentialStore::ALL {
            let named = base.join(store.dir_relative());
            // Existence of the *files* is irrelevant: the credential directory
            // is what makes a live window dangerous (see `Severity`). Do not
            // short-circuit after `Refuse`; an unreadable other credential
            // directory must still fail closed.
            let resolved = match fs::symlink_metadata(&named) {
                Ok(_) => {
                    severity = Severity::Refuse;
                    // Best-effort resolved spelling, mirroring
                    // `resolved_pi_home`; only used to recognise a remedy's
                    // target spelling, never to decide protection.
                    named.canonicalize().ok()
                }
                Err(error) if is_absent(&error) => None,
                Err(error) => return Err(error).context(cannot_determine(&named)),
            };
            let identity = fs::metadata(&named)
                .ok()
                .filter(|metadata| metadata.is_dir())
                .map(|metadata| (metadata.dev(), metadata.ino()));
            dirs.push(CredentialDir {
                store,
                named,
                resolved,
                identity,
            });
        }
        let mut routes = Vec::new();
        let mut paths = Vec::new();
        for file in ProtectedFile::ALL {
            let measured = measure_file(&base, file)?;
            routes.extend(measured.routes);
            paths.push(ProtectedPath {
                file,
                named_path: base.join(file.home_relative()),
                resolved_path: measured.resolved_path,
            });
        }
        let mut identity_ids = Vec::new();
        let mut identity_files = Vec::new();
        for route in routes
            .iter()
            .filter(|route| route.relative.as_os_str().is_empty())
        {
            let identity = (route.dev, route.ino);
            if identity_ids.contains(&identity) {
                continue;
            }
            identity_ids.push(identity);
            identity_files.push(route.file);
        }
        Ok(Self {
            host_home: Some(home.to_path_buf()),
            pi_home: Some(pi_home),
            home_identity,
            resolved_pi_home,
            paths,
            dirs,
            severity,
            routes,
            identity_ids,
            identity_files,
        })
    }

    /// Re-measure the host state and union it with this snapshot (see
    /// [`Self::union`]). The fork copier takes this under the per-fork lock, so
    /// a root or credential created since the launch's first measurement is
    /// seen. Retention is **identity-only**: a positively identified inode is
    /// never forgotten, but the routes, the configured Pi home and the resolved
    /// Pi home come from the fresh measurement, so a historical *pathname* is
    /// deliberately not retained (R3.5).
    pub(crate) fn refreshed(&self) -> Result<Self> {
        Ok(self.union(&Self::measure(self.host_home.as_deref())?))
    }

    /// The union of two measurements, for the fork copier. `measure` is a
    /// snapshot, and host state can change between two of them: an atomic
    /// credential replacement can make a later snapshot *forget* an inode an
    /// earlier one positively identified (a surviving hardlink still holds the
    /// old credential bytes). Omission is a safety property, so the copier keeps
    /// every **identity** either snapshot saw (R1, R3.5).
    ///
    /// Identities are deduplicated by `(dev, ino, file)`, which is their key.
    ///
    /// The routes, static paths, credential directories, the configured Pi
    /// home and the resolved Pi home are **fresh-wins** — `other`'s
    /// (`refreshed` measures the copy point last) (R3.5). A historical
    /// *pathname* is deliberately never retained: a positively identified inode
    /// is omitted wherever it appears, but a path that named a credential
    /// earlier in the same launch is not omitted by that history alone, so a
    /// new unrelated inode at a former credential path is copied (the drop
    /// ruling's cost, pinned in §7.7.4).
    pub(crate) fn union(&self, other: &Self) -> Self {
        let mut identity_ids = self.identity_ids.clone();
        let mut identity_files = self.identity_files.clone();
        for (identity, file) in other.identity_ids.iter().zip(&other.identity_files) {
            if !identity_ids.contains(identity) {
                identity_ids.push(*identity);
                identity_files.push(*file);
            }
        }
        Self {
            // `refreshed` re-measures from *this* snapshot's home, so both
            // agree here; the first is what `refreshed` handed to `measure`.
            host_home: self.host_home.clone().or_else(|| other.host_home.clone()),
            // Fresh-wins (R3.5): the copy point's measurement describes the
            // world the copy is about to read.
            pi_home: other.pi_home.clone(),
            home_identity: other.home_identity.or(self.home_identity),
            resolved_pi_home: other.resolved_pi_home.clone(),
            paths: other.paths.clone(),
            dirs: other.dirs.clone(),
            // The more protective verdict wins; a credential directory present
            // in either snapshot is enough to make a live window dangerous.
            severity: if self.severity == Severity::Refuse || other.severity == Severity::Refuse {
                Severity::Refuse
            } else {
                Severity::Advise
            },
            routes: other.routes.clone(),
            identity_ids,
            identity_files,
        }
    }

    /// Fail closed when a launch declares mounts we cannot reason about:
    /// without a home we cannot locate any host credential store (they may
    /// still exist on disk under a daemon or CI), so we cannot decide.
    ///
    /// This is the **fallback** path only. `run.rs` resolves the launch's home
    /// as `$HOME`, or the account record's `pw_dir` when `$HOME` is unset, so
    /// an `env -i`/daemon/CI launch still gets a real home and this refusal is
    /// reached only when *both* sources fail (no passwd entry for the uid).
    pub(crate) fn require_home(&self, mount_count: usize) -> Result<()> {
        if self.pi_home.is_none() && mount_count > 0 {
            bail!(
                "neither $HOME nor the account record could name your home directory, so agent-vm \
                 cannot tell whether a --mount would expose host credential files. Set HOME, \
                 or drop --mount."
            );
        }
        Ok(())
    }

    /// Would binding `root` expose a protected file? Deepest route wins.
    pub(crate) fn exposure(&self, root: &Path) -> Result<Option<Exposure>> {
        Ok(self.matches(root)?.into_iter().next())
    }

    /// Every protected file's path relative to the copier's resolved `root`,
    /// including files that do not exist yet — the fork copier's second signal.
    /// A protected file this root cannot reach is absent.
    ///
    /// Two independent sources, unioned: the **measured routes** (which catch a
    /// symlink target, a hardlink, a mount alias, or any branch the `$HOME`
    /// spelling does not name) and the **static path table** relative to
    /// `root`. The route half is also the only one that can fold an *aliased*
    /// root spelling, because a route is a hit by canonical containment **or**
    /// by `(dev, ino)` identity (R4.3). The static table is pure pathname
    /// arithmetic and deliberately makes no identity claim: it keeps omission
    /// effective when no measurement saw `root` (a fork root renamed away and
    /// recreated leaves the route set with no entry for it, while the identity
    /// set sees only the inode that is there now).
    ///
    /// No syscalls: a reviewed property of this body and its callees
    /// ([`Self::matches_at`], [`Self::static_relatives`], [`push_relative`]),
    /// pinned by the `relatives_under_does_not_re_resolve_the_captured_root`
    /// test (R4.5) — **not** enforced by the `Vec` return type.
    pub(crate) fn relatives_under(&self, root: &ResolvedRoot) -> Vec<(PathBuf, ProtectedFile)> {
        let mut relatives: Vec<(PathBuf, ProtectedFile)> = Vec::new();
        for exposure in self.matches_at(root.path(), root.dev, root.ino, root.is_file) {
            push_relative(&mut relatives, exposure.relative, exposure.file);
        }
        for (relative, file) in self.static_relatives(root.path()) {
            push_relative(&mut relatives, relative, file);
        }
        relatives
    }

    /// The static half of [`Self::relatives_under`]: where each protected file
    /// *would* sit under `root`, from the per-file named and resolved spellings
    /// alone. It reads no measured route and no `(dev, ino)`, so it holds for a
    /// root no measurement saw, a file created after measurement, or a fork
    /// root recreated or renamed after measurement. It is a *supplement*: a
    /// hardlink or an arbitrary symlink target the table cannot name is still
    /// covered only by the measured identity, and an *aliased* root spelling is
    /// folded by `matches_at`'s identity arm, never here (R4.3, S6′).
    fn static_relatives(&self, root: &Path) -> Vec<(PathBuf, ProtectedFile)> {
        let mut relatives = Vec::new();
        for path in &self.paths {
            for candidate in [Some(&path.named_path), path.resolved_path.as_ref()]
                .into_iter()
                .flatten()
            {
                if let Ok(relative) = candidate.strip_prefix(root) {
                    push_relative(&mut relatives, relative.to_path_buf(), path.file);
                }
            }
        }
        relatives
    }

    /// Is the exposure root at/inside this protected file's credential
    /// directory (or its resolved symlink target)? Scopes the `:fork` remedy
    /// to stores the user can safely fork. Besides the named and resolved
    /// spellings, a route in the store's physical path family (one with the
    /// credential directory's `(dev, ino)`) folds a credential-file symlink
    /// target that crossed a firmlink/bind alias into the same comparison.
    fn inside_credential_dir(&self, exposure: &Exposure) -> bool {
        let root = &exposure.physical_root;
        self.dirs
            .iter()
            .filter(|dir| dir.store == exposure.file.store())
            .any(|dir| {
                if root.starts_with(&dir.named)
                    || dir
                        .resolved
                        .as_deref()
                        .is_some_and(|resolved| root.starts_with(resolved))
                {
                    return true;
                }
                let Some(identity) = dir.identity else {
                    return false;
                };
                (exposure.root_dev, exposure.root_ino) == identity
                    || self.routes.iter().any(|route| {
                        (route.dev, route.ino) == identity && root.starts_with(&route.canonical)
                    })
            })
    }

    /// The resolved path a core-bind remedy should name for this exposure.
    /// Use the exposed credential directory (its resolved symlink target when
    /// the store is a symlink) while the exposed file sits under it; otherwise
    /// use the exposed file's own resolved path, because a credential file
    /// symlinked to an external target cannot be avoided by naming the store
    /// directory alone.
    fn remedy_scope<'a>(&'a self, exposure: &'a Exposure) -> Option<&'a Path> {
        if let Some(dir) = self
            .dirs
            .iter()
            .find(|dir| dir.store == exposure.file.store())
        {
            if let Some(resolved) = dir.resolved.as_deref()
                && exposure.host_path.starts_with(resolved)
            {
                return Some(resolved);
            }
            if exposure.host_path.starts_with(&dir.named) {
                return Some(dir.named.as_path());
            }
            if let Some(identity) = dir.identity
                && let Some(store_route) = self.routes.iter().find(|route| {
                    (route.dev, route.ino) == identity
                        && exposure.host_path.starts_with(&route.canonical)
                })
            {
                return Some(store_route.canonical.as_path());
            }
        }
        Some(exposure.host_path.as_path())
    }

    /// Canonical `$HOME` (parent of the canonical `~/.pi` spelling).
    fn canonical_home(&self) -> Option<&Path> {
        self.pi_home.as_deref().and_then(Path::parent)
    }

    /// Advisory-only: is `root` at/inside the host Pi home? Recognises the two
    /// Pi-home spellings of one measurement (`~/.pi` and, when it is a symlink,
    /// its canonical target). Path-based, so an alias reached any other way may
    /// miss a *warning*; it is never a refusal.
    /// `Path::starts_with` is true for equal paths, so the Pi home itself is
    /// covered without a separate equality test.
    pub(crate) fn inside_pi_home(&self, root: &Path) -> bool {
        [self.pi_home.as_deref(), self.resolved_pi_home.as_deref()]
            .into_iter()
            .flatten()
            .any(|pi_home| root.starts_with(pi_home))
    }

    /// The identity set the fork copier consults per `fstat`ed node.
    pub(crate) fn identities(&self) -> ProtectedIdentities<'_> {
        ProtectedIdentities {
            ids: &self.identity_ids,
            files: &self.identity_files,
        }
    }

    pub(crate) fn pi_home(&self) -> Option<&Path> {
        self.pi_home.as_deref()
    }

    /// Human-readable refusal for an explicit or `follow-links`-discovered
    /// live bind. One place, so tests assert one string.
    ///
    /// `subject` is how the offending *declaration* is named: `--mount` for
    /// argv, and the config entry's own `mounts[N] in "<file>"` for a verified
    /// user `mounts` entry, so a launch-time refusal names the field the author
    /// has to edit. The remedy below stays `--mount`-shaped: it is advice about
    /// a format, and the config spelling is the same grammar.
    ///
    /// `discovered_by` is the *rendered* provenance of a discovered bind
    /// (e.g. ``--mount ~/code:follow-links``), not a spelling to wrap: two
    /// `:follow-links` declarations can discover one bind, and the caller is
    /// the only place that knows whether the attribution is unambiguous.
    pub(crate) fn message(
        &self,
        subject: &str,
        source_spelling: &str,
        exposure: &Exposure,
        discovered_by: Option<&str>,
    ) -> String {
        if exposure.severity == Severity::Advise {
            return format!(
                "==> {source_spelling} would expose host credential files if you create a \
                 host login; no protected credential directory exists today"
            );
        }
        let discovered = match discovered_by {
            Some(from) => format!(" (discovered by {from})"),
            None => String::new(),
        };
        format!(
            "{subject} {source_spelling} would expose the {} {}{}{discovered}\n\
             agent-vm keeps host credentials host-side and gives the guest placeholders.\n\
             {}",
            exposure.file.description(),
            one_line_path(&exposure.host_path),
            inside(exposure),
            self.remedy(source_spelling, exposure),
        )
    }

    /// The remedy sentence for one exposure, **conditional on the root**.
    ///
    /// A blind `:fork` recommendation is harmful or impossible for two common
    /// roots: forking `$HOME` copies every *other* secret in it into project
    /// state (a worse exposure than the live bind being refused), and a
    /// regular file cannot be forked at all — `:fork` sources must be
    /// directories. `:fork` is exactly right at or inside that protected
    /// file's credential directory.
    fn remedy(&self, source_spelling: &str, exposure: &Exposure) -> String {
        if exposure.is_file {
            return "Mount a different source instead: this file cannot be mounted at all."
                .to_string();
        }
        if self.inside_credential_dir(exposure) {
            return format!(
                "Use `--mount {source_spelling}:fork` (a fork copies the source once and omits \
                 that file), or mount a path that does not contain it."
            );
        }
        // Broad (an ancestor *above* the credential directory: `$HOME`, `/`)
        // or an unrelated branch (a symlinked store's target parent). Forking it
        // would copy everything under the source — including every other
        // secret there — into writable project state.
        format!(
            "Mount a narrower path that does not contain it. `--mount {source_spelling}:fork` is \
             not a substitute here: it copies everything under {source_spelling} into project \
             state."
        )
    }

    /// Human-readable refusal for one of agent-vm's own binds. Names the bind's
    /// role (project / state / guest home) and the remedy in the terms the user
    /// controls, because the project bind is the canonicalized cwd while the
    /// other two come from agent-vm's own state directory.
    pub(crate) fn core_message(&self, source: &CoreHostSource, exposure: &Exposure) -> String {
        format!(
            "agent-vm's {} {} contains the {} {}{}; {}",
            source.bind.description(),
            one_line_path(&source.path),
            exposure.file.description(),
            one_line_path(&exposure.host_path),
            inside(exposure),
            source.bind.remedy(
                &exposure.physical_root,
                Some((exposure.root_dev, exposure.root_ino)),
                self.canonical_home(),
                self.home_identity,
                self.remedy_scope(exposure),
            ),
        )
    }

    /// The advisories for a `--mount` declaration at/inside the Pi home:
    /// `live_bind` adds the `:fork` recommendation (a fork's *content* is
    /// already handled by the copy engine, so it needs only the
    /// platform-artifact warning). Advisory-only — never a refusal.
    pub(crate) fn mount_advisories(
        &self,
        declaration: &Path,
        source_spelling: &str,
        live_bind: bool,
    ) -> Vec<String> {
        if !self.inside_pi_home(declaration) {
            return Vec::new();
        }
        let mut advisories = Vec::new();
        if live_bind {
            advisories.push(format!(
                "==> {source_spelling} is a live bind of host Pi state; :fork is recommended so \
                 the guest cannot write host Pi state and host changes cannot leak in"
            ));
        }
        advisories.extend(self.platform_artifact_advisories());
        advisories
    }

    /// The advisories for one of agent-vm's own binds at/inside the Pi home.
    /// `~/.pi/extensions` as the *project* bind is a writable live window onto
    /// host Pi state with no `--mount` at all, which is exactly the case #90's
    /// warning deliverable is about.
    pub(crate) fn core_advisories(&self, source: &CoreHostSource) -> Vec<String> {
        if !self.inside_pi_home(&source.path) {
            return Vec::new();
        }
        let mut advisories = vec![format!(
            "==> agent-vm's {} {} is a live bind of host Pi state; {} so the guest cannot write \
             host Pi state and host changes cannot leak in",
            source.bind.description(),
            one_line_path(&source.path),
            source.bind.remedy(
                &source.path,
                None,
                self.canonical_home(),
                self.home_identity,
                self.pi_home(),
            ),
        )];
        advisories.extend(self.platform_artifact_advisories());
        advisories
    }

    /// Host Pi artifacts may be built for this host's OS/arch. Fires for every
    /// mount or core bind at/inside the Pi home, on every launch — including a
    /// reused fork, whose `host` `preflight_forks` has repointed at committed
    /// data.
    fn platform_artifact_advisories(&self) -> Vec<String> {
        self.pi_home()
            .map(|pi_home| {
                vec![format!(
                    "==> Host Pi extensions and installed packages under {} may be built for this \
                     host's OS/arch and may not run in the Linux guest",
                    one_line_path(pi_home)
                )]
            })
            .unwrap_or_default()
    }

    /// Every route `root` hits, existing protected files first, then deepest
    /// resolved canonical route first — the live-bind path (advisories,
    /// refusals, [`Self::exposure`]). Stats and canonicalizes the caller's
    /// spelling, then delegates to [`Self::matches_at`].
    fn matches(&self, root: &Path) -> Result<Vec<Exposure>> {
        let metadata = match fs::metadata(root) {
            Ok(metadata) => metadata,
            // The pre-existing "validating --mount source" check reports a
            // missing source; this is not an exposure.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => {
                return Err(error).context(cannot_determine(root));
            }
        };
        let canonical = fs::canonicalize(root).context(cannot_determine(root))?;
        Ok(self.matches_at(
            &canonical,
            metadata.dev(),
            metadata.ino(),
            metadata.is_file(),
        ))
    }

    /// The pure decision: every measured route a root described by its
    /// canonical pathname and `(dev, ino, is_file)` hits, routes whose
    /// protected file exists first, then deepest resolved canonical route
    /// first. No syscalls — the copier's path calls this with the values
    /// [`ResolvedRoot::resolve`] captured, and no body here re-resolves.
    fn matches_at(&self, canonical: &Path, dev: u64, ino: u64, is_file: bool) -> Vec<Exposure> {
        let mut hits: Vec<(bool, usize, Exposure)> = Vec::new();
        for route in &self.routes {
            // Identity folds aliases paths cannot: `canonicalize` does not fold
            // macOS firmlinks or Linux host bind mounts, so an aliased root
            // spelling shares `(dev, ino)` with a route while neither pathname
            // is a prefix of the other (R4.3). Containment decides the ordinary
            // case, and the case a root's canonical path equals a route's while
            // `(dev, ino)` differ — see ADR-0020.
            let identity = route.dev == dev && route.ino == ino;
            let contained = crate::config::byte_path_contains(
                canonical.as_os_str().as_bytes(),
                route.canonical.as_os_str().as_bytes(),
            );
            if !identity && !contained {
                continue;
            }
            // The `unwrap_or` is load-bearing behaviour, not a defensive
            // default: a firmlink-spelled root shares `(dev, ino)` with a route
            // while its canonical pathname is disjoint, so `strip_prefix`
            // fails for every route the identity arm just matched. Falling back
            // to the empty prefix uses the route's own remainder
            // (`agent/auth.json`) directly, which is what names both protected
            // files under the aliased root. Early-`continue` here would
            // silently drop firmlink/bind protection while every
            // canonical-spelling test stayed green (ADR-0020).
            let relative = relative_from(
                route
                    .canonical
                    .strip_prefix(canonical)
                    .unwrap_or(Path::new("")),
                &route.relative,
            );
            // The route's canonical path is a physical spelling of the same
            // directory when identity matched a disjoint alias; using it for
            // remedy containment keeps the comparison in the same path family
            // as the protected path and resolved store target.
            let physical_root = if identity {
                route.canonical.clone()
            } else {
                canonical.to_path_buf()
            };
            hits.push((
                route.file_exists,
                route.canonical.components().count(),
                Exposure {
                    file: route.file,
                    host_path: relative_from(&route.canonical, &route.relative),
                    root: canonical.to_path_buf(),
                    physical_root,
                    root_dev: dev,
                    root_ino: ino,
                    relative,
                    is_file,
                    severity: self.severity,
                },
            ));
        }
        // Existing protected files first, then deepest resolved canonical
        // route; stable sort keeps `ProtectedFile::ALL` order for ties.
        hits.sort_by_key(|(exists, depth, _)| {
            (std::cmp::Reverse(*exists), std::cmp::Reverse(*depth))
        });
        hits.into_iter().map(|(_, _, exposure)| exposure).collect()
    }
}

struct MeasuredFile {
    routes: Vec<Route>,
    resolved_path: Option<PathBuf>,
}

/// The traversal half of `measure`: the ancestor chain of one protected file's
/// resolved path, deepest first, plus that deepest resolved spelling.
fn measure_file(base: &Path, file: ProtectedFile) -> Result<MeasuredFile> {
    let relative = Path::new(file.home_relative());
    let components: Vec<OsString> = relative.iter().map(|part| part.to_os_string()).collect();
    let mut resolved = fs::canonicalize(base).ok();
    let mut consumed = 0usize;
    let mut cursor = base.to_path_buf();
    for (index, component) in components.iter().enumerate() {
        // `cursor` is canonical at every step after the first, so the only
        // symlink this can cross is a new one at the last component — and
        // `canonicalize` restarts the ancestor chain at its target.
        let candidate = cursor.join(component);
        match fs::symlink_metadata(&candidate) {
            Ok(_) => match candidate.canonicalize() {
                Ok(target) => {
                    cursor = target;
                    resolved = Some(cursor.clone());
                    consumed = index + 1;
                }
                // A **dangling** symlink, or one whose target crosses a
                // regular-file ancestor (`ENOENT`/`ENOTDIR`): there is nothing
                // at the target to protect. Stop descending exactly as for an
                // absent component — the last resolvable ancestor keeps the
                // literal remainder, and it is that ancestor (not the link's
                // target) a mount could still expose. Any other resolution
                // error (`EACCES`, `ELOOP`) stays a hard failure.
                Err(error) if is_absent(&error) => break,
                Err(error) => {
                    return Err(error).context(cannot_determine(&candidate));
                }
            },
            // The file does not exist yet: the last existing ancestor carries
            // the literal remainder. This is what protects a Pi home whose
            // `auth.json` appears only later (`pi auth login` during a boot).
            Err(error) if is_absent(&error) => break,
            Err(error) => {
                return Err(error).context(cannot_determine(&candidate));
            }
        }
    }
    let Some(mut node) = resolved else {
        return Ok(MeasuredFile {
            routes: Vec::new(),
            resolved_path: None,
        });
    };
    let file_exists = consumed == components.len();
    let mut remainder: PathBuf = components[consumed..].iter().collect();
    let resolved_path = Some(relative_from(&node, &remainder));
    let mut routes = Vec::new();
    loop {
        let metadata = fs::symlink_metadata(&node).context(cannot_determine(&node))?;
        // Every canonical ancestor is a real directory; the file itself is
        // recorded even when it is not, because it carries the empty remainder.
        if metadata.is_dir() || remainder.as_os_str().is_empty() {
            routes.push(Route {
                dev: metadata.dev(),
                ino: metadata.ino(),
                canonical: node.clone(),
                file,
                relative: remainder.clone(),
                file_exists,
            });
        }
        let Some(parent) = node.parent() else { break };
        match node.file_name() {
            // `Path::join` with an empty tail would add a trailing separator,
            // which must never reach a `relative` compared against a
            // copier-built path.
            Some(name) if remainder.as_os_str().is_empty() => {
                remainder = PathBuf::from(name);
            }
            Some(name) => remainder = Path::new(name).join(&remainder),
            None => break,
        }
        node = parent.to_path_buf();
    }
    Ok(MeasuredFile {
        routes,
        resolved_path,
    })
}

/// `ENOENT` and `ENOTDIR` both mean the path does not exist: under a
/// non-directory ancestor (for example a `~/.config` file, or a symlink target
/// crossing one) no protected file can exist, so it is treated as absent
/// rather than undecidable.
fn is_absent(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

fn cannot_determine(path: &Path) -> String {
    format!(
        "cannot determine whether a mount would expose {}",
        one_line_path(path)
    )
}

/// Append `(relative, file)` unless an identical pair is already present — the
/// two sources of [`ProtectedHostFiles::relatives_under`] deliberately overlap.
fn push_relative(
    relatives: &mut Vec<(PathBuf, ProtectedFile)>,
    relative: PathBuf,
    file: ProtectedFile,
) {
    let entry = (relative, file);
    if !relatives.contains(&entry) {
        relatives.push(entry);
    }
}

/// `base` extended by `remaining`, without `Path::join`'s trailing separator
/// when `remaining` is empty — a `relative` is compared against copier-built
/// paths, where `.pi/agent/auth.json/` and `.pi/agent/auth.json` differ.
fn relative_from(base: &Path, remaining: &Path) -> PathBuf {
    if remaining.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(remaining)
    }
}

/// `--mount {src} would expose … (as {relative} inside {root})`. The root is
/// printed **canonically**, so on macOS a `--mount /tmp/…` spelling (whose real
/// path is `/private/tmp/…`) does not read as a different directory from the
/// canonical file path beside it.
fn inside(exposure: &Exposure) -> String {
    if exposure.relative.as_os_str().is_empty() {
        String::new()
    } else {
        format!(
            " (as {} inside {})",
            one_line_path(&exposure.relative),
            one_line_path(&exposure.root)
        )
    }
}

/// Copy-engine view: identity membership only — no paths, no I/O.
pub(crate) struct ProtectedIdentities<'a> {
    ids: &'a [(u64, u64)],
    files: &'a [ProtectedFile],
}

impl ProtectedIdentities<'_> {
    pub(crate) fn matched(&self, dev: u64, ino: u64) -> Option<ProtectedFile> {
        if self.is_empty() {
            return None;
        }
        exposing_index(dev, ino, self.ids).map(|index| self.files[index])
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }
}

verus! {

/// The index of the first entry in `ids` whose `(dev, ino)` identity matches —
/// the identity half of "would this mount root expose a protected file".
/// Stated plainly: what is proved is that the decision **is** that comparison
/// (no false negative, and the returned index is the *first*, i.e. most
/// specific, match), not that a root's identity means what the caller thinks.
pub fn exposing_index(dev: u64, ino: u64, ids: &[(u64, u64)]) -> (result: Option<usize>)
    ensures
        match result {
            None => forall|j: int| 0 <= j < ids@.len() ==> ids@[j] != (dev, ino),
            Some(i) => i < ids@.len()
                && ids@[i as int] == (dev, ino)
                && forall|j: int| 0 <= j < i as int ==> ids@[j] != (dev, ino),
        },
{
    let mut i: usize = 0;
    while i < ids.len()
        invariant
            i <= ids.len(),
            forall|j: int| 0 <= j < i ==> ids@[j] != (dev, ino),
        decreases ids.len() - i,
    {
        if ids[i] == (dev, ino) {
            return Some(i);
        }
        i += 1;
    }
    None
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    /// A `$HOME` tempdir plus the canonical path to point assertions at (macOS
    /// resolves `/var` → `/private/var`).
    fn home() -> (tempfile::TempDir, PathBuf) {
        let home = tempfile::tempdir().unwrap();
        let canonical = home.path().canonicalize().unwrap();
        (home, canonical)
    }

    fn write(path: &Path, body: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn relative_of(exposure: &Option<Exposure>) -> String {
        exposure
            .as_ref()
            .expect("expected an exposure")
            .relative
            .display()
            .to_string()
    }

    #[test]
    fn measure_records_routes_deepest_first() {
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/auth.json"), "{\"token\":\"t\"}");
        write(&home.join(".pi/agent/models.json"), "{}");
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        assert_eq!(
            relative_of(&protected.exposure(&home).unwrap()),
            ".pi/agent/auth.json"
        );
        assert_eq!(
            relative_of(&protected.exposure(&home.join(".pi")).unwrap()),
            "agent/auth.json"
        );
        assert_eq!(
            relative_of(&protected.exposure(&home.join(".pi/agent")).unwrap()),
            "auth.json"
        );
        assert_eq!(
            relative_of(
                &protected
                    .exposure(&home.join(".pi/agent/auth.json"))
                    .unwrap()
            ),
            ""
        );
        // Both files, not just the first route that happens to match.
        let relatives = protected.relatives_under(&resolve_root(&home.join(".pi")));
        assert!(relatives.contains(&(PathBuf::from("agent/models.json"), ProtectedFile::PiModels)));
        assert!(relatives.contains(&(PathBuf::from("agent/auth.json"), ProtectedFile::PiAuth)));
    }

    /// M13: a fork root that did not exist when the route set was measured
    /// still gets a relative-path signal. The `$HOME` spelling's last existing
    /// ancestor is `$HOME` itself, so the measured routes can only name
    /// `.pi/agent/auth.json` (relative to `$HOME`) — never `agent/auth.json`,
    /// which is what a copier of `~/.pi` sees. The static table answers for the
    /// recreated root, for **both** protected files.
    #[test]
    fn relatives_under_names_protected_files_the_measurement_never_saw() {
        let (_home, home) = self::home();
        // No `~/.pi` at measurement time: the route set ends at `$HOME`.
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        // A host writer recreates the Pi home with a credential *after*
        // measurement and before the copy.
        write(&home.join(".pi/agent/auth.json"), "{\"token\":\"t\"}");
        write(&home.join(".pi/agent/models.json"), "{}");

        let relatives = protected.relatives_under(&resolve_root(&home.join(".pi")));
        assert!(
            relatives.contains(&(PathBuf::from("agent/auth.json"), ProtectedFile::PiAuth)),
            "{relatives:?}"
        );
        assert!(
            relatives.contains(&(PathBuf::from("agent/models.json"), ProtectedFile::PiModels)),
            "{relatives:?}"
        );
    }

    /// The static half must stay component-wise: an unrelated root and a
    /// sibling whose name is a byte prefix of the Pi home get no signal.
    #[test]
    fn relatives_under_static_signal_respects_component_boundaries() {
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/auth.json"), "{\"token\":\"t\"}");
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        let unrelated = tempfile::tempdir().unwrap();
        let unrelated = unrelated.path().canonicalize().unwrap();
        assert!(
            protected
                .relatives_under(&resolve_root(&unrelated))
                .is_empty()
        );

        // `$HOME/.pistachio` is a byte prefix of `$HOME/.pi/agent/auth.json`
        // but not a component prefix of it.
        let sibling = home.join(".pistachio");
        fs::create_dir(&sibling).unwrap();
        assert!(
            protected
                .relatives_under(&resolve_root(&sibling))
                .is_empty()
        );
    }

    /// R1/R3.5: `union` keeps every **identity** either snapshot saw (so an
    /// atomic credential replacement cannot make the copier forget an inode a
    /// hardlink still holds), while the **routes, `pi_home` and
    /// `resolved_pi_home` come from the copy point** — the historical route a
    /// launch measured is deliberately *not* retained, because a new unrelated
    /// inode at a former credential path must be copied (the drop ruling's
    /// cost, §7.7.4).
    #[test]
    fn union_keeps_every_identity_and_takes_the_fresh_measurement() {
        let self_route = Route {
            dev: 1,
            ino: 2,
            canonical: PathBuf::from("/alias/pi"),
            file: ProtectedFile::PiAuth,
            relative: PathBuf::from("agent/auth.json"),
            file_exists: true,
        };
        let fresh_route = Route {
            dev: 3,
            ino: 4,
            canonical: PathBuf::from("/host-bind/pi"),
            file: ProtectedFile::PiModels,
            relative: PathBuf::from("agent/models.json"),
            file_exists: true,
        };
        let self_path = ProtectedPath {
            file: ProtectedFile::PiAuth,
            named_path: PathBuf::from("/home/.pi/agent/auth.json"),
            resolved_path: None,
        };
        let fresh_path = ProtectedPath {
            file: ProtectedFile::PiModels,
            named_path: PathBuf::from("/home/.pi/agent/models.json"),
            resolved_path: None,
        };
        let self_dir = CredentialDir {
            store: CredentialStore::Pi,
            named: PathBuf::from("/home/.pi"),
            resolved: Some(PathBuf::from("/ext/pi")),
            identity: Some((9, 10)),
        };
        let fresh_dir = CredentialDir {
            store: CredentialStore::Pi,
            named: PathBuf::from("/home/.pi"),
            resolved: Some(PathBuf::from("/other/pi")),
            identity: Some((11, 12)),
        };
        let self_snapshot = ProtectedHostFiles {
            host_home: Some(PathBuf::from("/home")),
            pi_home: Some(PathBuf::from("/home/.pi")),
            home_identity: Some((5, 6)),
            resolved_pi_home: Some(PathBuf::from("/ext/pi")),
            paths: vec![self_path],
            dirs: vec![self_dir],
            severity: Severity::Advise,
            routes: vec![self_route],
            identity_ids: vec![(1, 2)],
            identity_files: vec![ProtectedFile::PiAuth],
        };
        let fresh = ProtectedHostFiles {
            host_home: Some(PathBuf::from("/home")),
            pi_home: Some(PathBuf::from("/home/.pi")),
            home_identity: Some((7, 8)),
            resolved_pi_home: Some(PathBuf::from("/other/pi")),
            paths: vec![fresh_path],
            dirs: vec![fresh_dir],
            severity: Severity::Refuse,
            routes: vec![fresh_route],
            identity_ids: vec![(3, 4)],
            identity_files: vec![ProtectedFile::PiModels],
        };

        let unioned = self_snapshot.union(&fresh);
        // Identities are additive, both halves survive.
        assert_eq!(unioned.identity_ids, vec![(1, 2), (3, 4)]);
        assert_eq!(
            unioned.identity_files,
            vec![ProtectedFile::PiAuth, ProtectedFile::PiModels]
        );
        // Fresh-wins: exactly the copy point's single route — the launch-only
        // `/alias/pi` route is not retained.
        assert_eq!(
            unioned.routes.len(),
            1,
            "the launch-only route must be dropped"
        );
        assert_eq!(unioned.routes[0].canonical, PathBuf::from("/host-bind/pi"));
        assert_eq!(unioned.pi_home(), Some(Path::new("/home/.pi")));
        assert_eq!(unioned.home_identity, Some((7, 8)));
        assert_eq!(
            unioned.resolved_pi_home.as_deref(),
            Some(Path::new("/other/pi"))
        );
        // Static paths and credential directories are fresh-wins too.
        assert_eq!(unioned.paths.len(), 1);
        assert_eq!(unioned.paths[0].file, ProtectedFile::PiModels);
        assert_eq!(unioned.dirs.len(), 1);
        assert_eq!(
            unioned.dirs[0].resolved.as_deref(),
            Some(Path::new("/other/pi"))
        );
        assert_eq!(unioned.dirs[0].identity, Some((11, 12)));
        assert_eq!(unioned.severity, Severity::Refuse);
    }

    /// Anti-over-omission control (§7.7.4): 50 `refreshed` rounds over
    /// unchanged host state must leave the relative set bounded and unchanged.
    ///
    /// This pins boundedness, not freshness. Because the host state does not
    /// change, a union that accumulated routes or Pi-home spellings would
    /// re-add *identical* values, which dedup by whole-value equality — the
    /// set would stay identical and this test would still pass. The fresh-wins
    /// property is pinned instead by the `union` unit test
    /// (`union_keeps_every_identity_and_takes_the_fresh_measurement`) and by
    /// the S3-B / S4 / S5 mutation kills for `resolved_pi_home`, `pi_home` and
    /// the routes (§7.7.5).
    #[test]
    fn refreshes_do_not_grow_the_relative_set() {
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/auth.json"), "{}");
        let root = resolve_root(&home.join(".pi"));
        let mut snapshot = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let first = snapshot.relatives_under(&root);
        assert!(!first.is_empty(), "the fixture must name the credential");
        for _ in 0..50 {
            snapshot = snapshot.refreshed().unwrap();
        }
        assert_eq!(
            snapshot.relatives_under(&root),
            first,
            "refreshed grew the relative set"
        );
    }

    /// Construct a genuine [`ResolvedRoot`] through its only constructor
    /// against a real directory (R3.3: never a struct literal).
    fn resolve_root(path: &Path) -> ResolvedRoot {
        ResolvedRoot::resolve(path, Declaration::Argv).unwrap()
    }

    fn identity_alias_route(
        dev: u64,
        ino: u64,
        canonical: &str,
        file: ProtectedFile,
        relative: &str,
    ) -> Route {
        Route {
            dev,
            ino,
            canonical: PathBuf::from(canonical),
            file,
            relative: PathBuf::from(relative),
            file_exists: true,
        }
    }

    /// A snapshot whose routes and resolved credential directory live under
    /// `home` on one physical spelling; the test supplies a disjoint canonical
    /// alias path with the same `(dev, ino)` to `matches_at`, as a macOS
    /// firmlink or Linux bind mount produces.
    type ResolvedDirSpec<'a> = (CredentialStore, &'a str, Option<(u64, u64)>);

    fn identity_alias_snapshot(
        home: &str,
        home_identity: Option<(u64, u64)>,
        routes: Vec<Route>,
        resolved_dirs: &[ResolvedDirSpec<'_>],
    ) -> ProtectedHostFiles {
        let base = PathBuf::from(home);
        let dirs = CredentialStore::ALL
            .into_iter()
            .map(|store| {
                let resolved = resolved_dirs.iter().find(|(s, _, _)| *s == store);
                CredentialDir {
                    store,
                    named: base.join(store.dir_relative()),
                    resolved: resolved.map(|(_, path, _)| PathBuf::from(path)),
                    identity: resolved.and_then(|(_, _, identity)| *identity),
                }
            })
            .collect();
        ProtectedHostFiles {
            host_home: Some(base.clone()),
            pi_home: Some(base.join(PI_HOME_NAME)),
            home_identity,
            resolved_pi_home: None,
            paths: Vec::new(),
            dirs,
            severity: Severity::Refuse,
            routes,
            identity_ids: Vec::new(),
            identity_files: Vec::new(),
        }
    }

    /// A config entry's fork root is named and escaped, so a newline in the
    /// spelling cannot forge a second diagnostic line. This is the resolve step
    /// `mount::prepare` reaches on the copy path, i.e. after every load-time
    /// check has already accepted the entry, so it is the last place a config
    /// spelling can reach a message.
    #[test]
    fn a_config_fork_root_cannot_forge_a_line() {
        let home = tempfile::tempdir().unwrap();
        let missing = home.path().join("dang\nFORGED-LINE");
        let file = home.path().join("config.toml");
        let declaration = Declaration::UserConfig {
            file: &file,
            index: 2,
        };
        let error = match ResolvedRoot::resolve(&missing, declaration) {
            Ok(_) => panic!("a missing fork root must not resolve"),
            Err(error) => error,
        };
        let rendered = format!("{error:#}");
        assert_eq!(
            rendered.lines().count(),
            1,
            "one line, and never a forged second: {rendered}"
        );
        assert!(rendered.contains("mounts[2] in"), "{rendered}");
        assert!(rendered.contains("dang\\x0aFORGED-LINE"), "{rendered}");
        assert!(
            !rendered.lines().any(|line| line.trim() == "FORGED-LINE"),
            "the spelling is escaped, not printed as a line: {rendered}"
        );
    }

    /// The refusal names the protected file by paths this module *measured*: the
    /// canonical file path, the root, and the file's path inside it. None of them
    /// came from config text, and all of them can carry a newline when a
    /// directory in the path does, so each is escaped for the same reason the
    /// declared spelling is.
    #[test]
    fn a_measured_exposure_path_cannot_forge_a_line() {
        let root = tempfile::tempdir().unwrap();
        // The bind root sits *above* the home, so the exposure is broad and the
        // newline lands in both the canonical file path and the relative one.
        let home = root.path().join("d\nFORGED4");
        write(&home.join(".pi/agent/auth.json"), "{\"token\":\"t\"}");
        let home = home.canonicalize().unwrap();
        let root = root.path().canonicalize().unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let exposure = protected.exposure(&root).unwrap().unwrap();

        let message = protected.message("--mount", &root.display().to_string(), &exposure, None);
        assert_eq!(
            message.lines().count(),
            3,
            "the refusal is its three own lines, and no forged one: {message}"
        );
        assert!(message.contains("d\\x0aFORGED4"), "{message}");
        assert!(
            !message
                .lines()
                .any(|line| line.trim_start().starts_with("FORGED4")),
            "a measured directory name forged a line: {message}"
        );
    }

    /// The TOCTOU-defeating case: an implementation that measured only existing
    /// *files* would pass every other test and fail this one.
    #[test]
    fn missing_pi_files_still_protect_their_ancestors() {
        let (_home, home) = self::home();
        fs::create_dir(home.join(".pi")).unwrap();
        assert!(!home.join(".pi/agent").exists());
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        for root in [home.clone(), home.join(".pi")] {
            let exposure = protected
                .exposure(&root)
                .unwrap()
                .unwrap_or_else(|| panic!("{} must expose a protected file", root.display()));
            assert_eq!(exposure.severity, Severity::Refuse);
        }
        assert_eq!(
            relative_of(&protected.exposure(&home).unwrap()),
            ".pi/agent/auth.json"
        );
        assert_eq!(
            relative_of(&protected.exposure(&home.join(".pi")).unwrap()),
            "agent/auth.json"
        );
    }

    /// Asymmetric pair with `measure_records_routes_deepest_first`: the guest
    /// resolves a `~/.pi` symlink in guest space, where it dangles, so the
    /// route set is the *target's* branch — the ancestor chain, not `$HOME`.
    #[test]
    fn symlinked_pi_home_is_protected_at_its_target_not_at_home() {
        let (_home, home) = self::home();
        let target_root = tempfile::tempdir().unwrap();
        let target_canonical = target_root.path().canonicalize().unwrap();
        fs::create_dir(target_canonical.join("pi")).unwrap();
        std::os::unix::fs::symlink(target_canonical.join("pi"), home.join(".pi")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        // `$HOME` has routes for the missing non-Pi credential paths, but no
        // Pi route: the Pi chain restarts at the link target.
        let home_matches = protected.matches(&home).unwrap();
        assert!(
            home_matches
                .iter()
                .all(|exposure| exposure.file.store() != CredentialStore::Pi),
            "$HOME must not expose Pi files through a dangling link: {home_matches:?}"
        );
        assert!(
            protected
                .exposure(&target_canonical.join("pi"))
                .unwrap()
                .is_some()
        );
        assert!(protected.exposure(&target_canonical).unwrap().is_some());
    }

    #[test]
    fn symlinked_credential_file_out_of_home_is_protected_at_its_target() {
        let (_home, home) = self::home();
        let secrets = tempfile::tempdir().unwrap();
        let secrets_canonical = secrets.path().canonicalize().unwrap();
        write(&secrets_canonical.join("auth.json"), "{\"token\":\"t\"}");
        fs::create_dir_all(home.join(".pi/agent")).unwrap();
        std::os::unix::fs::symlink(
            secrets_canonical.join("auth.json"),
            home.join(".pi/agent/auth.json"),
        )
        .unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        let exposure = protected.exposure(&secrets_canonical).unwrap().unwrap();
        assert_eq!(exposure.file, ProtectedFile::PiAuth);
        assert_eq!(exposure.severity, Severity::Refuse);
    }

    #[test]
    fn hardlink_and_symlink_aliases_hit_by_identity() {
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/auth.json"), "{\"token\":\"t\"}");
        // A hardlink under an unrelated name, and a symlink alias to the Pi
        // home. Neither alias path is a string prefix of the real path, so a
        // purely lexical check would miss both.
        fs::create_dir(home.join("backup")).unwrap();
        fs::hard_link(
            home.join(".pi/agent/auth.json"),
            home.join("backup/copy.json"),
        )
        .unwrap();
        std::os::unix::fs::symlink(home.join(".pi"), home.join("pi-link")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        for alias in [home.join("backup/copy.json"), home.join("pi-link")] {
            let exposure = protected
                .exposure(&alias)
                .unwrap()
                .unwrap_or_else(|| panic!("{} must expose by identity", alias.display()));
            assert_eq!(exposure.file, ProtectedFile::PiAuth);
            assert!(
                !exposure.host_path.starts_with(&alias),
                "a lexical check would have missed {}",
                alias.display()
            );
        }
        // The accepted residual gap (ADR-0020): a hardlink *inside* an
        // otherwise-unrelated live bind is not detectable at the root level —
        // catching it would need an unbounded walk of every bind root. The
        // fork copier's per-node `fstat` does catch it.
        assert!(protected.exposure(&home.join("backup")).unwrap().is_none());
    }

    /// One assertion for the whole refusal text: `mount.rs` has no message of
    /// its own, and this is the string a test elsewhere can rely on.
    #[test]
    fn refusal_message_names_the_file_and_the_fork_remedy() {
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/auth.json"), "{\"token\":\"t\"}");
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let exposure = protected.exposure(&home.join(".pi")).unwrap().unwrap();

        // The Pi home itself: `:fork` is exactly the remedy (a fork omits the
        // protected files and copies everything else).
        assert_eq!(
            protected.message("--mount", "~/.pi", &exposure, None),
            format!(
                "--mount ~/.pi would expose the host Pi credential file {home}/.pi/agent/auth.json \
                 (as agent/auth.json inside {home}/.pi)\n\
                 agent-vm keeps host credentials host-side and gives the guest placeholders.\n\
                 Use `--mount ~/.pi:fork` (a fork copies the source once and omits that file), \
                 or mount a path that does not contain it.",
                home = home.display()
            )
        );
        // A discovered bind names the declaration it came from.
        assert!(
            protected
                .message(
                    "--mount",
                    "~/.pi",
                    &exposure,
                    Some("--mount ~/code:follow-links")
                )
                .contains("(discovered by --mount ~/code:follow-links)")
        );

        // A root *above* the Pi home ($HOME, `/`, …): forking it would copy
        // every other secret under it into project state, so the message must
        // lead with a narrower path and must not present `:fork` as the fix.
        let broad = protected.exposure(&home).unwrap().unwrap();
        let message = protected.message("--mount", &home.display().to_string(), &broad, None);
        assert!(message.contains("Mount a narrower path"), "{message}");
        assert!(
            !message.contains(&format!("Use `--mount {}:fork`", home.display())),
            "a broad root must not recommend forking itself: {message}"
        );
        assert!(
            message.contains(&format!(
                "it copies everything under {} into project state",
                home.display()
            )),
            "{message}"
        );

        // A root that *is* the credential file: `:fork` is impossible (a
        // `:fork` source must be a directory), so it must not be mentioned.
        let file = protected
            .exposure(&home.join(".pi/agent/auth.json"))
            .unwrap()
            .unwrap();
        let message = protected.message("--mount", "~/.pi/agent/auth.json", &file, None);
        assert!(message.contains("cannot be mounted at all"), "{message}");
        assert!(!message.contains(":fork"), "{message}");
    }

    /// A dangling link is not an undecidable ancestor: it resolves nowhere, so
    /// there is nothing at the target to protect, and the last *resolvable*
    /// ancestor is what a mount could still expose. Reporting it as "cannot
    /// determine" would fail every launch with a `--mount` for a user whose
    /// credential lives on a volume that is not mounted today.
    #[test]
    fn dangling_symlink_stops_the_descent_without_an_error() {
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/other.json"), "{}");
        let missing = home.join("nowhere/auth.json");
        std::os::unix::fs::symlink(&missing, home.join(".pi/agent/auth.json")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        // The link's own directory and every ancestor above it are still routes.
        assert!(protected.exposure(&home).unwrap().is_some());
        assert_eq!(
            relative_of(&protected.exposure(&home.join(".pi")).unwrap()),
            "agent/auth.json"
        );
        // Resolving the link itself finds nothing, so it exposes nothing.
        assert!(
            protected
                .exposure(&home.join(".pi/agent/auth.json"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn sibling_prefix_is_not_a_hit() {
        // Guard the naive `starts_with` byte-prefix version of containment.
        assert!(!crate::config::byte_path_contains(
            b"/a/pi",
            b"/a/pistachio"
        ));
        assert!(crate::config::byte_path_contains(b"/a/pi", b"/a/pi"));
        assert!(crate::config::byte_path_contains(b"/a/pi", b"/a/pi/x"));

        // The `exposure` half needs a root that a naive byte-prefix
        // implementation would actually get wrong. `exposure(~/pistachio)`
        // cannot be that case: every route is an ancestor of the *file*, so a
        // plain sibling under `$HOME` is either longer than the route or
        // mismatches before the separator. A route whose canonical path merely
        // *begins with* the root's bytes has to be constructed: make `~/.pi` a
        // symlink to `<tmp>/pistachio/pi` and mount the sibling `<tmp>/pi`.
        let (_home, home) = self::home();
        let target_root = tempfile::tempdir().unwrap();
        let target = target_root.path().canonicalize().unwrap();
        write(&target.join("pistachio/pi/agent/auth.json"), "{}");
        std::os::unix::fs::symlink(target.join("pistachio/pi"), home.join(".pi")).unwrap();
        fs::create_dir(target.join("pi")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        assert!(
            protected
                .exposure(&target.join("pistachio/pi"))
                .unwrap()
                .is_some(),
            "the symlink target itself is the Pi home"
        );
        assert!(
            protected.exposure(&target.join("pi")).unwrap().is_none(),
            "<tmp>/pi is a byte prefix of <tmp>/pistachio but not a containing component"
        );
    }

    #[test]
    fn unreadable_ancestor_fails_closed() {
        if unsafe { libc::geteuid() } == 0 {
            return; // mode 0 is not restrictive for root
        }
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/auth.json"), "{\"token\":\"t\"}");
        use std::os::unix::fs::PermissionsExt;
        let agent = home.join(".pi/agent");
        fs::set_permissions(&agent, fs::Permissions::from_mode(0o000)).unwrap();

        let error = ProtectedHostFiles::measure(Some(&home))
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot determine"), "{error}");
        assert!(error.contains(&agent.display().to_string()), "{error}");
    }

    #[test]
    fn absent_pi_home_downgrades_to_advice() {
        let (_home, home) = self::home();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        let exposure = protected.exposure(&home).unwrap().unwrap();
        assert_eq!(exposure.severity, Severity::Advise);
        // The other side of the boundary: once `~/.pi` exists the same route
        // is a hard refusal, and the two files need not exist.
        fs::create_dir(home.join(".pi")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        assert_eq!(
            protected.exposure(&home).unwrap().unwrap().severity,
            Severity::Refuse
        );
    }

    #[test]
    fn no_home_is_inert_until_a_mount_is_declared() {
        let protected = ProtectedHostFiles::measure(None).unwrap();
        assert!(protected.require_home(0).is_ok());
        let error = protected.require_home(1).unwrap_err().to_string();
        assert!(
            error.contains("neither $HOME nor the account record"),
            "{error}"
        );
        assert!(protected.exposure(Path::new("/")).unwrap().is_none());
        assert!(!protected.inside_pi_home(Path::new("/.pi")));
    }

    #[test]
    fn models_json_is_protected_independently() {
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/models.json"), "{}");
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        let exposure = protected
            .exposure(&home.join(".pi/agent/models.json"))
            .unwrap()
            .unwrap();
        assert_eq!(exposure.file, ProtectedFile::PiModels);
        assert_eq!(exposure.relative, PathBuf::new());
        assert_eq!(exposure.severity, Severity::Refuse);
    }

    /// A refusal of one of agent-vm's own binds names *that* bind's role and
    /// remedy, not "the project directory" for all three. A broad
    /// `AGENT_VM_STATE_DIR` is the case that made this a defect: the project
    /// bind's cwd remedy would be useless advice for it.
    #[test]
    fn core_refusals_name_the_bind_role_and_its_own_remedy() {
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/auth.json"), "{\"token\":\"t\"}");
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let exposure = protected.exposure(&home.join(".pi")).unwrap().unwrap();

        let state = CoreHostSource::new(CoreBind::StateDir, home.join(".pi"));
        let message = protected.core_message(&state, &exposure);
        assert!(message.contains("state directory"), "{message}");
        assert!(message.contains("AGENT_VM_STATE_DIR"), "{message}");
        assert!(!message.contains("project directory"), "{message}");

        let guest_home = CoreHostSource::new(CoreBind::GuestHome, home.join(".pi"));
        let message = protected.core_message(&guest_home, &exposure);
        assert!(message.contains("guest home bind"), "{message}");
        assert!(message.contains("outside"), "{message}");

        // The advisories use the same role vocabulary, for the binds that
        // expose no protected file.
        let advisories = protected.core_advisories(&guest_home).join("\n");
        assert!(advisories.contains("guest home bind"), "{advisories}");
        assert!(
            advisories.contains("Host Pi extensions and installed packages"),
            "{advisories}"
        );
    }

    /// S2 (unit): the **configured** `pi_home` static entry names the protected
    /// files when the root is an ancestor of `~/.pi` even though the route
    /// chain restarted at the link target, so **no measured route** is under
    /// `$HOME`. Nothing else can answer: the identity of `$HOME` matches no
    /// route, containment is false, and `resolved_pi_home` does not strip under
    /// `$HOME`.
    #[test]
    fn static_relatives_names_the_configured_pi_home_for_a_root_above_it() {
        let (_home, home) = self::home();
        let ext = tempfile::tempdir().unwrap();
        let ext = ext.path().canonicalize().unwrap();
        // `~/.pi -> /ext/pi`: a real directory, no credential.
        fs::create_dir(ext.join("pi")).unwrap();
        std::os::unix::fs::symlink(ext.join("pi"), home.join(".pi")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        let root = resolve_root(&home);
        assert!(
            protected
                .matches_at(root.path(), root.dev, root.ino, root.is_file)
                .iter()
                .all(|exposure| exposure.file.store() != CredentialStore::Pi),
            "measure restarts the chain at the link target: no Pi route is under $HOME"
        );
        for file in ProtectedFile::ALL {
            let relative = PathBuf::from(file.home_relative());
            assert!(
                protected
                    .static_relatives(&home)
                    .contains(&(relative.clone(), file)),
                "the configured named path names {relative:?}"
            );
            assert!(
                protected.relatives_under(&root).contains(&(relative, file)),
                "it reaches relatives_under through the static half"
            );
        }
    }

    /// S6′ (unit): the pure `matches_at` folds a root that is **identity-equal**
    /// to a route while its canonical pathname is disjoint — the shape of a
    /// macOS firmlink or a Linux host bind. Both protected files come back with
    /// the route's own remainder, and the static half is silent for that
    /// disjoint pathname, so the identity arm is demonstrably the only answer
    /// (R4.3, must-fix 1). Portable: no privileges, no platform alias, and no
    /// forged `ResolvedRoot` — the `(dev, ino)` came from a real directory.
    #[test]
    fn matches_at_folds_a_root_that_is_identity_equal_to_a_route() {
        let (_home, home) = self::home();
        let ext = tempfile::tempdir().unwrap();
        let ext = ext.path().canonicalize().unwrap();
        fs::create_dir(ext.join("pi")).unwrap();
        std::os::unix::fs::symlink(ext.join("pi"), home.join(".pi")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        let metadata = fs::metadata(ext.join("pi")).unwrap();
        // A *different, disjoint* canonical pathname with the same (dev, ino).
        let alias = Path::new("/System/Volumes/Data/disjoint/pi");
        let relatives: Vec<(PathBuf, ProtectedFile)> = protected
            .matches_at(alias, metadata.dev(), metadata.ino(), metadata.is_file())
            .into_iter()
            .map(|exposure| (exposure.relative, exposure.file))
            .collect();
        assert!(
            relatives.contains(&(PathBuf::from("agent/auth.json"), ProtectedFile::PiAuth)),
            "{relatives:?}"
        );
        assert!(
            relatives.contains(&(PathBuf::from("agent/models.json"), ProtectedFile::PiModels)),
            "{relatives:?}"
        );
        assert!(
            protected.static_relatives(alias).is_empty(),
            "the static half names nothing under a disjoint alias"
        );
    }

    /// S7: [`ProtectedHostFiles::relatives_under`] performs no I/O. A body that
    /// re-stats or re-canonicalizes the captured root and falls back to an
    /// empty set fails the second assertion. The `Vec` return type does not
    /// enforce this; the test does (R4.5).
    #[test]
    fn relatives_under_does_not_re_resolve_the_captured_root() {
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/auth.json"), "{}");
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let root = resolve_root(&home.join(".pi/agent"));
        let first = protected.relatives_under(&root);
        assert!(!first.is_empty(), "the fixture must name the credential");

        // Make the root's pathname unavailable while retaining the captured
        // `ResolvedRoot` (its `(dev, ino)` are T1's values).
        fs::rename(home.join(".pi/agent"), home.join(".pi/gone")).unwrap();
        assert!(root.path().canonicalize().is_err());
        let second = protected.relatives_under(&root);
        assert_eq!(
            second, first,
            "relatives_under re-resolved the captured root"
        );
    }

    /// The macOS firmlink pin (R4.1–R4.3): a root spelled through the data
    /// volume's firmlink canonicalizes to a string **different** from the
    /// canonical route path while sharing `(dev, ino)`, so containment is false
    /// and the identity fold is the only thing that names the files. Exercises
    /// the real [`ProtectedHostFiles::matches`] and [`ProtectedHostFiles::matches_at`].
    /// Skipped where the firmlink does not exist (Linux/CI).
    #[test]
    fn a_firmlink_spelled_root_names_both_files_through_the_real_matches() {
        let firmlink_root = Path::new("/System/Volumes/Data");
        if !firmlink_root.exists() {
            return;
        }
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/auth.json"), "{\"token\":\"t\"}");
        write(&home.join(".pi/agent/models.json"), "{}");
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();

        // The firmlink spelling of `$HOME`: same directory, different string.
        let alias_home = firmlink_root.join(home.strip_prefix("/").unwrap());
        let canonical = home.canonicalize().unwrap();
        let alias_canonical = alias_home.canonicalize().unwrap();
        assert_ne!(
            alias_canonical, canonical,
            "the firmlink spelling must canonicalize differently"
        );
        let canonical_stat = fs::metadata(&canonical).unwrap();
        let alias_stat = fs::metadata(&alias_canonical).unwrap();
        assert_eq!(
            (canonical_stat.dev(), canonical_stat.ino()),
            (alias_stat.dev(), alias_stat.ino()),
            "the firmlink shares (dev, ino) with the canonical path"
        );

        // The live-bind adapter (`matches`) and the copier's pure `matches_at`
        // both name both protected files through the aliased root. Containment
        // is false (the strings are disjoint); only identity can answer.
        for hits in [
            protected.matches(&alias_home).unwrap(),
            protected.matches_at(
                &alias_canonical,
                alias_stat.dev(),
                alias_stat.ino(),
                alias_stat.is_file(),
            ),
        ] {
            let relatives: Vec<(PathBuf, ProtectedFile)> = hits
                .into_iter()
                .map(|exposure| (exposure.relative, exposure.file))
                .collect();
            assert!(
                relatives.contains(&(PathBuf::from(".pi/agent/auth.json"), ProtectedFile::PiAuth)),
                "{relatives:?}"
            );
            assert!(
                relatives.contains(&(
                    PathBuf::from(".pi/agent/models.json"),
                    ProtectedFile::PiModels
                )),
                "{relatives:?}"
            );
        }
        // The static half is silent for the disjoint alias, so the identity
        // arm is demonstrably what answers.
        assert!(protected.static_relatives(&alias_canonical).is_empty());
    }

    /// The five non-Pi credential stores, in table order. `store`, `file`,
    /// `home_relative`, credential directory, and `description`.
    const NEW_STORES: [(CredentialStore, ProtectedFile, &str, &str, &str); 5] = [
        (
            CredentialStore::Claude,
            ProtectedFile::ClaudeCredentials,
            ".claude/.credentials.json",
            ".claude",
            "host Claude credential file",
        ),
        (
            CredentialStore::Codex,
            ProtectedFile::CodexAuth,
            ".codex/auth.json",
            ".codex",
            "host Codex credential file",
        ),
        (
            CredentialStore::OpenCode,
            ProtectedFile::OpencodeAuth,
            ".local/share/opencode/auth.json",
            ".local/share/opencode",
            "host OpenCode credential file",
        ),
        (
            CredentialStore::GitHubCli,
            ProtectedFile::GhHosts,
            ".config/gh/hosts.yml",
            ".config/gh",
            "host GitHub CLI credential file",
        ),
        (
            CredentialStore::Copilot,
            ProtectedFile::CopilotToken,
            ".cache/claude-vm/copilot-token.json",
            ".cache/claude-vm",
            "host Copilot token file",
        ),
    ];

    /// Non-tautological literal agreement: expected literals, not the constant
    /// each arm happens to return, so table and constant drift both fail.
    #[test]
    fn every_protected_file_has_expected_path_and_description() {
        let expected = [
            (
                ProtectedFile::PiAuth,
                ".pi/agent/auth.json",
                ".pi",
                "host Pi credential file",
            ),
            (
                ProtectedFile::PiModels,
                ".pi/agent/models.json",
                ".pi",
                "host Pi provider-configuration file",
            ),
            (
                ProtectedFile::PiAntigravityAccounts,
                ".pi/agent/antigravity-accounts.json",
                ".pi",
                "host Pi Antigravity account store",
            ),
            (
                ProtectedFile::ClaudeCredentials,
                ".claude/.credentials.json",
                ".claude",
                "host Claude credential file",
            ),
            (
                ProtectedFile::CodexAuth,
                ".codex/auth.json",
                ".codex",
                "host Codex credential file",
            ),
            (
                ProtectedFile::OpencodeAuth,
                ".local/share/opencode/auth.json",
                ".local/share/opencode",
                "host OpenCode credential file",
            ),
            (
                ProtectedFile::GhHosts,
                ".config/gh/hosts.yml",
                ".config/gh",
                "host GitHub CLI credential file",
            ),
            (
                ProtectedFile::CopilotToken,
                ".cache/claude-vm/copilot-token.json",
                ".cache/claude-vm",
                "host Copilot token file",
            ),
        ];
        assert_eq!(ProtectedFile::ALL.len(), 8);
        for (file, relative, dir, description) in expected {
            assert_eq!(file.home_relative(), relative, "{file:?} home_relative");
            assert_eq!(
                file.store().dir_relative(),
                dir,
                "{file:?} credential directory"
            );
            assert_eq!(file.description(), description, "{file:?} description");
            assert!(
                Path::new(relative).starts_with(dir),
                "{relative} must sit under {dir}"
            );
        }
        // The four non-Pi constants are reused through the table; pin the
        // literal spellings too so a constant change cannot silently move them.
        assert_eq!(
            crate::host_credential::ANTHROPIC_HOST_CREDENTIAL_FILE,
            ".claude/.credentials.json"
        );
        assert_eq!(
            crate::host_credential::OPENAI_HOST_CREDENTIAL_FILE,
            ".codex/auth.json"
        );
        assert_eq!(
            crate::host_credential::OPENCODE_HOST_CREDENTIAL_FILE,
            ".local/share/opencode/auth.json"
        );
        assert_eq!(
            crate::host_credential::COPILOT_HOST_CREDENTIAL_FILE,
            ".cache/claude-vm/copilot-token.json"
        );
        assert_eq!(
            ProtectedFile::ClaudeCredentials.home_relative(),
            ".claude/.credentials.json"
        );
        assert_eq!(ProtectedFile::CodexAuth.home_relative(), ".codex/auth.json");
        assert_eq!(
            ProtectedFile::OpencodeAuth.home_relative(),
            ".local/share/opencode/auth.json"
        );
        assert_eq!(
            ProtectedFile::CopilotToken.home_relative(),
            ".cache/claude-vm/copilot-token.json"
        );
        assert_eq!(
            CredentialStore::ALL.map(CredentialStore::dir_relative),
            [
                ".pi",
                ".claude",
                ".codex",
                ".local/share/opencode",
                ".config/gh",
                ".cache/claude-vm",
            ]
        );
        // Pi stores share one credential directory; every other file maps to
        // its own store.
        for file in ProtectedFile::ALL {
            assert!(CredentialStore::ALL.contains(&file.store()), "{file:?}");
        }
    }

    #[test]
    fn any_credential_directory_existence_refuses() {
        // A bare home advises; each new store's directory alone refuses,
        // without `~/.pi` and without the file itself.
        let (_home, home) = self::home();
        assert_eq!(
            ProtectedHostFiles::measure(Some(&home)).unwrap().severity,
            Severity::Advise
        );
        for (_, _, _, dir, _) in NEW_STORES {
            let (_home, home) = self::home();
            fs::create_dir_all(home.join(dir)).unwrap();
            assert_eq!(
                ProtectedHostFiles::measure(Some(&home)).unwrap().severity,
                Severity::Refuse,
                "{dir} must refuse"
            );
            fs::remove_dir_all(home.join(dir)).unwrap();
            assert_eq!(
                ProtectedHostFiles::measure(Some(&home)).unwrap().severity,
                Severity::Advise,
                "{dir} removal must advise"
            );
        }

        // `~/.config/agent-vm` is not a protected credential directory.
        let (_home, home) = self::home();
        fs::create_dir_all(home.join(".config/agent-vm")).unwrap();
        assert_eq!(
            ProtectedHostFiles::measure(Some(&home)).unwrap().severity,
            Severity::Advise
        );

        // Snapshot-wide consequence: any credential directory refuses a broad
        // ancestor even when that mount's own credential directory is absent.
        for (_, _, _, present_dir, _) in NEW_STORES {
            let (_home, home) = self::home();
            fs::create_dir_all(home.join(present_dir)).unwrap();
            fs::create_dir_all(home.join(".config")).unwrap();
            fs::create_dir_all(home.join(".cache")).unwrap();
            fs::create_dir_all(home.join(".local/share")).unwrap();
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            assert_eq!(protected.severity, Severity::Refuse, "{present_dir}");
            let config = protected.exposure(&home.join(".config")).unwrap();
            let config = config.unwrap_or_else(|| panic!("~/.config: {present_dir}"));
            assert_eq!(config.file, ProtectedFile::GhHosts);
            assert_eq!(config.severity, Severity::Refuse);
            let cache = protected
                .exposure(&home.join(".cache"))
                .unwrap()
                .unwrap_or_else(|| panic!("~/.cache: {present_dir}"));
            assert_eq!(cache.file, ProtectedFile::CopilotToken);
            assert_eq!(cache.severity, Severity::Refuse);
            let share = protected
                .exposure(&home.join(".local/share"))
                .unwrap()
                .unwrap_or_else(|| panic!("~/.local/share: {present_dir}"));
            assert_eq!(share.file, ProtectedFile::OpencodeAuth);
            assert_eq!(share.severity, Severity::Refuse);
            let local = protected
                .exposure(&home.join(".local"))
                .unwrap()
                .unwrap_or_else(|| panic!("~/.local: {present_dir}"));
            assert_eq!(local.file, ProtectedFile::OpencodeAuth);
            assert_eq!(local.severity, Severity::Refuse);
        }
    }

    #[test]
    fn empty_home_advises_broad_mount_with_generic_text() {
        let (_home, home) = self::home();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let exposure = protected.exposure(&home).unwrap().unwrap();
        assert_eq!(exposure.file, ProtectedFile::PiAuth);
        assert_eq!(exposure.severity, Severity::Advise);
        let message = protected.message("--mount", &home.display().to_string(), &exposure, None);
        assert!(
            message.contains("would expose host credential files if you create a host login"),
            "{message}"
        );
        assert!(!message.contains("~/.pi"), "{message}");

        fs::create_dir(home.join(".claude")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let exposure = protected.exposure(&home).unwrap().unwrap();
        assert_eq!(exposure.file, ProtectedFile::ClaudeCredentials);
        assert_eq!(exposure.severity, Severity::Refuse);
    }

    #[test]
    fn exposure_names_deepest_existing_route_across_files() {
        for (store, file, relative, _, _) in NEW_STORES {
            let (_home, home) = self::home();
            write(&home.join(file.home_relative()), "secret");
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            let exposure = protected.exposure(&home).unwrap().unwrap();
            assert_eq!(
                exposure.file, file,
                "{store:?}: deepest existing route must win"
            );
            assert_eq!(exposure.relative, PathBuf::from(relative));
        }

        // Existing Pi file is deeper than the Claude file, preserving the
        // historical Pi-first ordering.
        let (_home, home) = self::home();
        write(&home.join(".pi/agent/auth.json"), "{}");
        write(&home.join(".claude/.credentials.json"), "{}");
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        assert_eq!(
            protected.exposure(&home).unwrap().unwrap().file,
            ProtectedFile::PiAuth
        );
    }

    /// S1 supersedance: a route whose protected file exists outranks a deeper
    /// route for a missing file, even when both tie on ancestor depth (the
    /// empty-store shapes from the review probes).
    #[test]
    fn existing_protected_file_outranks_empty_store_directories() {
        // Empty `~/.pi/agent` plus existing Claude credential: Claude wins
        // over the missing PiAuth route.
        let (_home, home) = self::home();
        fs::create_dir_all(home.join(".pi/agent")).unwrap();
        write(&home.join(".claude/.credentials.json"), "secret");
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let exposure = protected.exposure(&home).unwrap().unwrap();
        assert_eq!(exposure.file, ProtectedFile::ClaudeCredentials);
        assert_eq!(
            exposure.relative,
            PathBuf::from(".claude/.credentials.json")
        );

        // Existing Claude credential plus empty `~/.local/share/opencode`:
        // Claude wins over the missing OpenCode route.
        let (_home, home) = self::home();
        write(&home.join(".claude/.credentials.json"), "secret");
        fs::create_dir_all(home.join(".local/share/opencode")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let exposure = protected.exposure(&home).unwrap().unwrap();
        assert_eq!(exposure.file, ProtectedFile::ClaudeCredentials);
    }

    /// A regular-file ancestor cannot contain a protected file: `ENOTDIR` is
    /// treated like absence, so `measure` succeeds and only advises.
    #[test]
    fn regular_file_ancestor_is_treated_as_absent() {
        let (_home, home) = self::home();
        write(&home.join(".config"), "not a directory");
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        assert_eq!(protected.severity, Severity::Advise);
        let exposure = protected.exposure(&home).unwrap().unwrap();
        assert_eq!(exposure.severity, Severity::Advise);
        let unrelated = tempfile::tempdir().unwrap();
        assert!(
            protected
                .exposure(&unrelated.path().canonicalize().unwrap())
                .unwrap()
                .is_none()
        );
    }

    /// S2: `ENOTDIR` is also treated as absent when a symlink's target cannot
    /// resolve through a regular file, for both a credential-directory
    /// symlink and a credential-file symlink. `EACCES`/`ELOOP` stay fail-closed.
    #[test]
    fn symlink_target_through_regular_file_is_treated_as_absent() {
        for (store, file, relative, dir, _) in NEW_STORES {
            let blocker_root = tempfile::tempdir().unwrap();
            let blocker_root = blocker_root.path().canonicalize().unwrap();
            let blocker = blocker_root.join("regular-file");
            fs::write(&blocker, "not a directory").unwrap();

            // Credential directory symlink -> regular-file/child.
            let (_home, home) = self::home();
            if let Some(parent) = home.join(dir).parent() {
                fs::create_dir_all(parent).unwrap();
            }
            std::os::unix::fs::symlink(blocker.join("child"), home.join(dir)).unwrap();
            let protected = ProtectedHostFiles::measure(Some(&home))
                .unwrap_or_else(|error| panic!("{store:?} dir symlink ENOTDIR: {error}"));
            assert_eq!(
                protected.severity,
                Severity::Refuse,
                "{store:?}: the credential directory symlink itself exists"
            );
            assert!(
                protected
                    .matches(&home)
                    .unwrap()
                    .iter()
                    .any(|exposure| exposure.file == file),
                "{store:?}: last resolvable ancestor keeps the literal remainder"
            );

            // Credential file symlink -> regular-file/child.
            let (_home, home) = self::home();
            fs::create_dir_all(home.join(dir)).unwrap();
            std::os::unix::fs::symlink(blocker.join("child"), home.join(relative)).unwrap();
            let protected = ProtectedHostFiles::measure(Some(&home))
                .unwrap_or_else(|error| panic!("{store:?} file symlink ENOTDIR: {error}"));
            assert_eq!(protected.severity, Severity::Refuse, "{store:?}");
            let exposure = protected
                .exposure(&home.join(dir))
                .unwrap()
                .unwrap_or_else(|| panic!("{store:?}: credential dir must expose its file"));
            assert_eq!(exposure.file, file, "{store:?}");
        }

        // A symlink loop is ELOOP, not absence: fail closed.
        let (_home, home) = self::home();
        std::os::unix::fs::symlink(home.join(".claude-target"), home.join(".claude")).unwrap();
        std::os::unix::fs::symlink(home.join(".claude"), home.join(".claude-target")).unwrap();
        let error = match ProtectedHostFiles::measure(Some(&home)) {
            Ok(_) => panic!("ELOOP must fail closed"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("cannot determine"), "{error}");
    }

    /// Ordering combines live and dangling symlinks with equal-depth existing
    /// files: a live file symlink counts as existing and ties by `ALL` order
    /// with equal-depth regular files; a deeper dangling symlink route does
    /// not outrank existing protected files.
    #[test]
    fn exposure_ordering_combines_live_dangling_symlinks_and_equal_depth_files() {
        let (_home, home) = self::home();
        write(&home.join(".claude/.credentials.json"), "secret");
        write(&home.join(".codex/auth.json"), "secret");
        write(&home.join("deep/target"), "secret");
        fs::create_dir_all(home.join(".config/gh")).unwrap();
        std::os::unix::fs::symlink(home.join("deep/target"), home.join(".config/gh/hosts.yml"))
            .unwrap();
        fs::create_dir_all(home.join(".local/share/opencode")).unwrap();
        std::os::unix::fs::symlink(
            home.join("missing-target"),
            home.join(".local/share/opencode/auth.json"),
        )
        .unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let files: Vec<ProtectedFile> = protected
            .matches(&home)
            .unwrap()
            .into_iter()
            .map(|exposure| exposure.file)
            .collect();
        assert_eq!(
            &files[..3],
            &[
                ProtectedFile::ClaudeCredentials,
                ProtectedFile::CodexAuth,
                ProtectedFile::GhHosts,
            ],
            "{files:?}"
        );
        let gh_at = files
            .iter()
            .position(|file| *file == ProtectedFile::GhHosts)
            .unwrap();
        let opencode_at = files
            .iter()
            .position(|file| *file == ProtectedFile::OpencodeAuth)
            .expect("the dangling OpenCode symlink still has a route");
        assert!(
            gh_at < opencode_at,
            "dangling deeper route outranked a live equal-depth file: {files:?}"
        );
    }

    /// S3: a project bind that is a strict ancestor of a nested credential
    /// directory must say "does not contain <dir>", not "outside <dir>".
    #[test]
    fn project_bind_ancestor_of_nested_store_names_the_contained_directory() {
        let cases = [
            (
                ".claude",
                ".config",
                ".config/gh",
                "run agent-vm from a project directory that does not contain",
            ),
            (
                ".claude",
                ".local",
                ".local/share/opencode",
                "run agent-vm from a project directory that does not contain",
            ),
            (
                ".claude",
                ".local/share",
                ".local/share/opencode",
                "run agent-vm from a project directory that does not contain",
            ),
            (
                ".claude",
                ".cache",
                ".cache/claude-vm",
                "run agent-vm from a project directory that does not contain",
            ),
            (
                ".claude",
                "",
                ".claude",
                "run agent-vm from a project directory instead of $HOME",
            ),
        ];
        for (present, cwd_relative, credential_dir, expected) in cases {
            let (_home, home) = self::home();
            fs::create_dir_all(home.join(present)).unwrap();
            let source_path = if cwd_relative.is_empty() {
                home.clone()
            } else {
                fs::create_dir_all(home.join(cwd_relative)).unwrap();
                home.join(cwd_relative)
            };
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            let exposure = protected
                .exposure(&source_path)
                .unwrap()
                .unwrap_or_else(|| panic!("{cwd_relative:?} must expose a credential"));
            let source = CoreHostSource::new(CoreBind::ProjectDir, source_path.clone());
            let message = protected.core_message(&source, &exposure);
            assert!(message.contains(expected), "{cwd_relative:?}: {message}");
            if expected.contains("does not contain") {
                let dir_display = home.join(credential_dir).display().to_string();
                assert!(
                    message.contains(&dir_display),
                    "{cwd_relative:?}: {message}"
                );
                assert!(
                    !message.contains(&format!("outside {dir_display}")),
                    "{cwd_relative:?}: {message}"
                );
            }
        }
    }

    #[test]
    fn ancestor_and_symlink_routes_cover_new_stores() {
        let ancestors: [(CredentialStore, &[&str]); 5] = [
            (CredentialStore::Claude, &[".claude", ""]),
            (CredentialStore::Codex, &[".codex", ""]),
            (
                CredentialStore::OpenCode,
                &[".local", ".local/share", ".local/share/opencode", ""],
            ),
            (CredentialStore::GitHubCli, &[".config", ".config/gh", ""]),
            (
                CredentialStore::Copilot,
                &[".cache", ".cache/claude-vm", ""],
            ),
        ];
        for ((store, file, relative, dir, _), (_, dirs)) in NEW_STORES.into_iter().zip(ancestors) {
            assert_eq!(store, file.store());
            // Ancestors, including `$HOME`.
            let (_home, home) = self::home();
            write(&home.join(relative), "secret");
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            for ancestor in dirs {
                let root = if ancestor.is_empty() {
                    home.clone()
                } else {
                    home.join(ancestor)
                };
                let exposure = protected
                    .exposure(&root)
                    .unwrap()
                    .unwrap_or_else(|| panic!("{store:?}: {ancestor} must expose"));
                assert_eq!(exposure.file, file, "{store:?}: {ancestor}");
                assert_eq!(exposure.severity, Severity::Refuse, "{store:?}");
            }
            assert_eq!(dir, file.store().dir_relative());

            // Credential directory symlinked outside `$HOME`: protected at
            // both spellings and the static table names both.
            let (_home, home) = self::home();
            let ext = tempfile::tempdir().unwrap();
            let ext = ext.path().canonicalize().unwrap();
            let target = ext.join("store");
            let inside = Path::new(relative).strip_prefix(dir).unwrap().to_path_buf();
            write(&target.join(&inside), "secret");
            if let Some(parent) = home.join(dir).parent() {
                fs::create_dir_all(parent).unwrap();
            }
            std::os::unix::fs::symlink(&target, home.join(dir)).unwrap();
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            for root in [home.join(dir), target.clone()] {
                let exposure = protected.exposure(&root).unwrap();
                assert_eq!(
                    exposure
                        .unwrap_or_else(|| panic!("{store:?}: {} must expose", root.display()))
                        .file,
                    file
                );
            }
            assert!(
                protected
                    .static_relatives(&home)
                    .contains(&(PathBuf::from(relative), file)),
                "{store:?}: named spelling"
            );
            assert!(
                protected
                    .static_relatives(&target)
                    .contains(&(inside, file)),
                "{store:?}: resolved spelling"
            );

            // Credential file symlinked outside `$HOME`: the target and its
            // directory expose it, and the file itself is an exposure.
            let (_home, home) = self::home();
            let ext = tempfile::tempdir().unwrap();
            let ext = ext.path().canonicalize().unwrap();
            let elsewhere = ext.join("elsewhere");
            write(&elsewhere.join("secret"), "secret");
            fs::create_dir_all(home.join(dir)).unwrap();
            std::os::unix::fs::symlink(elsewhere.join("secret"), home.join(relative)).unwrap();
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            for root in [
                home.join(relative),
                elsewhere.clone(),
                elsewhere.join("secret"),
            ] {
                let exposure = protected.exposure(&root).unwrap();
                assert_eq!(
                    exposure
                        .unwrap_or_else(|| panic!("{store:?}: {} must expose", root.display()))
                        .file,
                    file
                );
            }

            // Dangling credential symlink stops descent without error.
            let (_home, home) = self::home();
            fs::create_dir_all(home.join(dir)).unwrap();
            std::os::unix::fs::symlink(home.join("nowhere"), home.join(relative)).unwrap();
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            assert!(protected.exposure(&home.join(relative)).unwrap().is_none());
            assert_eq!(
                protected.exposure(&home.join(dir)).unwrap().unwrap().file,
                file
            );
        }
    }

    #[test]
    fn unreadable_non_pi_ancestor_fails_closed() {
        if unsafe { libc::geteuid() } == 0 {
            return; // mode 0 is not restrictive for root
        }
        use std::os::unix::fs::PermissionsExt;
        for (dir, unreadable) in [
            (".cache/claude-vm", ".cache"),
            (".local/share/opencode", ".local"),
        ] {
            let (_home, home) = self::home();
            fs::create_dir_all(home.join(dir)).unwrap();
            let blocked = home.join(unreadable);
            fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000)).unwrap();
            let error = ProtectedHostFiles::measure(Some(&home))
                .unwrap_err()
                .to_string();
            fs::set_permissions(&blocked, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(error.contains("cannot determine"), "{error}");
            assert!(
                error.contains(&home.join(dir).display().to_string()),
                "{error}"
            );
        }
    }

    #[test]
    fn remedy_uses_credential_directory_per_file() {
        for (store, file, relative, dir, _) in NEW_STORES {
            let (_home, home) = self::home();
            write(&home.join(relative), "secret");
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            let dir_path = home.join(dir);

            // At/inside the credential directory: `:fork` is the remedy.
            let dir_exposure = protected.exposure(&dir_path).unwrap().unwrap();
            let dir_message = protected.message("--mount", dir, &dir_exposure, None);
            assert!(
                dir_message.contains(&format!("Use `--mount {dir}:fork`")),
                "{store:?}: {dir_message}"
            );

            // `$HOME`: forking it would copy every other secret.
            let home_exposure = protected.exposure(&home).unwrap().unwrap();
            let home_message =
                protected.message("--mount", &home.display().to_string(), &home_exposure, None);
            assert!(
                home_message.contains("Mount a narrower path"),
                "{home_message}"
            );
            assert!(
                !home_message.contains(&format!("Use `--mount {}:fork`", home.display())),
                "{home_message}"
            );

            // The file itself cannot be mounted.
            let file_exposure = protected.exposure(&home.join(relative)).unwrap().unwrap();
            assert_eq!(file_exposure.file, file);
            let file_message = protected.message("--mount", relative, &file_exposure, None);
            assert!(
                file_message.contains("cannot be mounted at all"),
                "{file_message}"
            );
            assert!(!file_message.contains(":fork"), "{file_message}");

            // Core binds name this exposure's credential directory even for
            // nested stores.
            let dir_display = dir_path.display().to_string();
            for (bind, expected) in [
                (CoreBind::ProjectDir, format!("outside {dir_display}")),
                (
                    CoreBind::StateDir,
                    format!("AGENT_VM_STATE_DIR outside {dir_display}"),
                ),
                (
                    CoreBind::GuestHome,
                    format!("state directory outside {dir_display}"),
                ),
            ] {
                let source = CoreHostSource::new(bind, dir_path.clone());
                let message = protected.core_message(&source, &dir_exposure);
                assert!(message.contains(&expected), "{store:?}: {message}");
            }
        }

        // A project bind that *is* `$HOME` still says "instead of $HOME" for
        // nested stores (credential-dir parent is not `$HOME`).
        for (store, file, relative, _, _) in NEW_STORES.into_iter().filter(|(store, _, _, _, _)| {
            matches!(
                store,
                CredentialStore::OpenCode | CredentialStore::GitHubCli | CredentialStore::Copilot
            )
        }) {
            let (_home, home) = self::home();
            write(&home.join(relative), "secret");
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            let exposure = protected.exposure(&home).unwrap().unwrap();
            assert_eq!(exposure.file, file, "{store:?}");
            let source = CoreHostSource::new(CoreBind::ProjectDir, home.clone());
            let message = protected.core_message(&source, &exposure);
            assert!(
                message.contains("run agent-vm from a project directory instead of $HOME"),
                "{store:?}: {message}"
            );
        }
    }

    /// S3 resolved paths: core-bind remedies use the actually exposed resolved
    /// target for symlinked stores and files, and distinguish strict ancestors
    /// ("does not contain <target>") from equal/inside targets ("outside
    /// <target>").
    #[test]
    fn core_remedies_follow_the_resolved_exposed_target() {
        fn assert_remedies(
            protected: &ProtectedHostFiles,
            root: &Path,
            source: &Path,
            contains: bool,
            target: &Path,
        ) {
            let exposure = protected
                .exposure(root)
                .unwrap()
                .unwrap_or_else(|| panic!("{} must expose a credential", root.display()));
            let target = target.display().to_string();
            let expected = if contains {
                [
                    format!("run agent-vm from a project directory that does not contain {target}"),
                    format!("point AGENT_VM_STATE_DIR somewhere that does not contain {target}"),
                    format!(
                        "move agent-vm's state directory somewhere that does not contain {target}"
                    ),
                ]
            } else {
                [
                    format!("run agent-vm from a project directory outside {target}"),
                    format!("point AGENT_VM_STATE_DIR outside {target}"),
                    format!("move agent-vm's state directory outside {target}"),
                ]
            };
            for (bind, expected) in [
                (CoreBind::ProjectDir, &expected[0]),
                (CoreBind::StateDir, &expected[1]),
                (CoreBind::GuestHome, &expected[2]),
            ] {
                let source = CoreHostSource::new(bind, source.to_path_buf());
                let message = protected.core_message(&source, &exposure);
                assert!(
                    message.contains(expected.as_str()),
                    "{bind:?} for {}: expected {expected:?} in {message}",
                    root.display()
                );
            }
        }

        for (store, file, relative, dir, _) in NEW_STORES {
            let ext_root = tempfile::tempdir().unwrap();
            let ext = ext_root.path().canonicalize().unwrap();

            // Credential directory symlinked to an external target.
            let (_home, home) = self::home();
            let target = ext.join("store");
            let inside = Path::new(relative).strip_prefix(dir).unwrap();
            write(&target.join(inside), "secret");
            if let Some(parent) = home.join(dir).parent() {
                fs::create_dir_all(parent).unwrap();
            }
            std::os::unix::fs::symlink(&target, home.join(dir)).unwrap();
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            assert_eq!(protected.exposure(&ext).unwrap().unwrap().file, file);
            assert_remedies(&protected, &ext, &ext, true, &target);
            assert_remedies(&protected, &target, &target, false, &target);
            let exposure = protected.exposure(&ext).unwrap().unwrap();
            let source = CoreHostSource::new(CoreBind::ProjectDir, ext.clone());
            let message = protected.core_message(&source, &exposure);
            assert!(
                !message.contains(&home.join(dir).display().to_string()),
                "{store:?}: remedy named the link spelling instead of the target: {message}"
            );

            // Credential file symlinked to an external target.
            let (_home, home) = self::home();
            fs::create_dir_all(home.join(dir)).unwrap();
            let target_file = ext.join("elsewhere/secret");
            write(&target_file, "secret");
            std::os::unix::fs::symlink(&target_file, home.join(relative)).unwrap();
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            assert_eq!(protected.exposure(&ext).unwrap().unwrap().file, file);
            assert_remedies(&protected, &ext, &ext, true, &target_file);
            let exposure = protected.exposure(&ext).unwrap().unwrap();
            let source = CoreHostSource::new(CoreBind::ProjectDir, ext.clone());
            let message = protected.core_message(&source, &exposure);
            assert!(
                !message.contains(&home.join(dir).display().to_string()),
                "{store:?}: file-symlink remedy named only the store directory: {message}"
            );
        }

        // Inside a symlinked credential directory target (Pi nests `agent/`):
        // source inside the target says "outside <target>", not "does not
        // contain".
        let (_home, home) = self::home();
        let ext_root = tempfile::tempdir().unwrap();
        let ext = ext_root.path().canonicalize().unwrap();
        let target = ext.join("store");
        write(&target.join("agent/auth.json"), "{}");
        std::os::unix::fs::symlink(&target, home.join(".pi")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let source = target.join("agent");
        assert_eq!(
            protected.exposure(&source).unwrap().unwrap().file,
            ProtectedFile::PiAuth
        );
        assert_remedies(&protected, &source, &source, false, &target);

        // The special `$HOME` wording is preserved with a symlinked target.
        let (_home, home) = self::home();
        let target = home.join("real-claude");
        write(&target.join(".credentials.json"), "secret");
        std::os::unix::fs::symlink(&target, home.join(".claude")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let exposure = protected.exposure(&home).unwrap().unwrap();
        assert_eq!(exposure.file, ProtectedFile::ClaudeCredentials);
        let source = CoreHostSource::new(CoreBind::ProjectDir, home.clone());
        let message = protected.core_message(&source, &exposure);
        assert!(
            message.contains("run agent-vm from a project directory instead of $HOME"),
            "{message}"
        );
    }

    /// S3 symlinked state root: containment is decided on the canonical
    /// exposure root, while the refusal still prints the supplied
    /// `AGENT_VM_STATE_DIR` spelling.
    #[test]
    fn symlinked_state_root_compares_canonical_exposure_root_for_core_remedies() {
        fn assert_remedy(
            protected: &ProtectedHostFiles,
            bind: CoreBind,
            source: &Path,
            file: ProtectedFile,
            expected: &str,
        ) {
            let exposure = protected
                .exposure(source)
                .unwrap()
                .unwrap_or_else(|| panic!("{} must expose a credential", source.display()));
            assert_eq!(exposure.file, file, "{bind:?} {}", source.display());
            let source = CoreHostSource::new(bind, source.to_path_buf());
            let message = protected.core_message(&source, &exposure);
            assert!(
                message.contains(expected),
                "{bind:?} {}: expected {expected:?} in {message}",
                source.path.display()
            );
            assert!(
                message.contains(&source.path.display().to_string()),
                "{bind:?}: remedy lost the supplied spelling: {message}"
            );
        }

        for (_store, file, relative, dir, _) in NEW_STORES {
            let (_home, home) = self::home();
            let real_root = tempfile::tempdir().unwrap();
            let real_dir = real_root.path().canonicalize().unwrap();
            let alias_root = tempfile::tempdir().unwrap();
            let alias = alias_root.path().canonicalize().unwrap().join("state");
            std::os::unix::fs::symlink(&real_dir, &alias).unwrap();

            // The resolved store target sits under the real state root's guest
            // home, so both core state binds are strict ancestors when spelled
            // through the symlinked state root.
            let target = real_dir.join("abc123/home/store");
            let inside = Path::new(relative).strip_prefix(dir).unwrap();
            write(&target.join(inside), "secret");
            if let Some(parent) = home.join(dir).parent() {
                fs::create_dir_all(parent).unwrap();
            }
            std::os::unix::fs::symlink(&target, home.join(dir)).unwrap();
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            let target_display = target.display().to_string();

            let alias_state = alias.join("abc123");
            let alias_home = alias_state.join("home");
            let alias_target = alias_home.join("store");
            let alias_inside = alias_target.join(inside);

            let ancestor_cases = [
                (
                    CoreBind::StateDir,
                    alias_state.as_path(),
                    format!(
                        "point AGENT_VM_STATE_DIR somewhere that does not contain {target_display}"
                    ),
                ),
                (
                    CoreBind::GuestHome,
                    alias_home.as_path(),
                    format!(
                        "move agent-vm's state directory somewhere that does not contain \
                         {target_display}"
                    ),
                ),
            ];
            for (bind, source, expected) in ancestor_cases {
                assert_remedy(&protected, bind, source, file, &expected);
            }

            for (bind, expected_prefix) in [
                (CoreBind::StateDir, "point AGENT_VM_STATE_DIR outside"),
                (
                    CoreBind::GuestHome,
                    "move agent-vm's state directory outside",
                ),
            ] {
                let expected = format!("{expected_prefix} {target_display}");
                // Equal to the resolved store target.
                assert_remedy(&protected, bind, &alias_target, file, &expected);
                // Inside the resolved store target.
                assert_remedy(&protected, bind, &alias_inside, file, &expected);
            }
        }

        // Inside a symlinked credential directory target (Pi nests `agent/`):
        // the canonical exposure root is inside the resolved store, so the
        // remedy says "outside <target>", not "does not contain".
        let (_home, home) = self::home();
        let real_root = tempfile::tempdir().unwrap();
        let real_dir = real_root.path().canonicalize().unwrap();
        let alias_root = tempfile::tempdir().unwrap();
        let alias = alias_root.path().canonicalize().unwrap().join("state");
        std::os::unix::fs::symlink(&real_dir, &alias).unwrap();
        let target = real_dir.join("abc123/home/store");
        write(&target.join("agent/auth.json"), "{\"token\":\"t\"}");
        std::os::unix::fs::symlink(&target, home.join(".pi")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let inside_alias = alias.join("abc123/home/store/agent");
        for bind in [CoreBind::StateDir, CoreBind::GuestHome] {
            let expected = format!(
                "{} outside {}",
                if bind == CoreBind::StateDir {
                    "point AGENT_VM_STATE_DIR"
                } else {
                    "move agent-vm's state directory"
                },
                target.display()
            );
            assert_remedy(
                &protected,
                bind,
                &inside_alias,
                ProtectedFile::PiAuth,
                &expected,
            );
        }
    }

    /// Identity aliases (macOS firmlink / Linux bind): canonical spellings are
    /// disjoint while `(dev, ino)` match. Core-bind remedies compare the
    /// matched physical route path, not the disjoint canonical root spelling,
    /// and keep the supplied `AGENT_VM_STATE_DIR` spelling for display.
    #[test]
    fn identity_aliased_state_root_compares_physical_path_for_core_remedies() {
        fn assert_alias_remedy(
            protected: &ProtectedHostFiles,
            bind: CoreBind,
            alias: &Path,
            identity: (u64, u64, bool, ProtectedFile),
            expected: &str,
        ) {
            let (dev, ino, is_file, file) = identity;
            let exposure = protected
                .matches_at(alias, dev, ino, is_file)
                .into_iter()
                .next()
                .unwrap_or_else(|| panic!("{} must expose by identity", alias.display()));
            assert_eq!(exposure.file, file, "{bind:?} {}", alias.display());
            let source = CoreHostSource::new(bind, alias.to_path_buf());
            let message = protected.core_message(&source, &exposure);
            assert!(
                message.contains(expected),
                "{bind:?} {}: expected {expected:?} in {message}",
                alias.display()
            );
            assert!(
                message.contains(&alias.display().to_string()),
                "{bind:?}: remedy lost the supplied spelling: {message}"
            );
        }

        for (_store, file, relative, dir, _) in NEW_STORES {
            let physical_state = "/Users/me/.state/abc123";
            let physical_guest = "/Users/me/.state/abc123/home";
            let physical_target = "/Users/me/.state/abc123/home/store";
            let alias_prefix = "/System/Volumes/Data/Users/me/.state/abc123";
            let inside = Path::new(relative).strip_prefix(dir).unwrap();
            let inside = inside.display().to_string();
            let physical_file = format!("{physical_target}/{inside}");
            let routes = vec![
                identity_alias_route(
                    101,
                    1,
                    physical_state,
                    file,
                    &format!("home/store/{inside}"),
                ),
                identity_alias_route(101, 2, physical_guest, file, &format!("store/{inside}")),
                identity_alias_route(101, 3, physical_target, file, &inside),
                identity_alias_route(101, 4, &physical_file, file, ""),
            ];
            let protected = identity_alias_snapshot(
                "/Users/me",
                Some((100, 0)),
                routes,
                &[(file.store(), physical_target, Some((101, 3)))],
            );

            assert_alias_remedy(
                &protected,
                CoreBind::StateDir,
                Path::new(alias_prefix),
                (101, 1, false, file),
                &format!(
                    "point AGENT_VM_STATE_DIR somewhere that does not contain {physical_target}"
                ),
            );
            let guest_alias = format!("{alias_prefix}/home");
            assert_alias_remedy(
                &protected,
                CoreBind::GuestHome,
                Path::new(&guest_alias),
                (101, 2, false, file),
                &format!(
                    "move agent-vm's state directory somewhere that does not contain {physical_target}"
                ),
            );

            let store_alias = format!("{alias_prefix}/home/store");
            let file_alias = format!("{store_alias}/{inside}");
            for (bind, prefix) in [
                (CoreBind::StateDir, "point AGENT_VM_STATE_DIR outside"),
                (
                    CoreBind::GuestHome,
                    "move agent-vm's state directory outside",
                ),
            ] {
                let expected = format!("{prefix} {physical_target}");
                assert_alias_remedy(
                    &protected,
                    bind,
                    Path::new(&store_alias),
                    (101, 3, false, file),
                    &expected,
                );
                assert_alias_remedy(
                    &protected,
                    bind,
                    Path::new(&file_alias),
                    (101, 4, true, file),
                    &expected,
                );
            }

            // The live-bind remedy also sees the physical credential directory
            // through the alias, so it recommends `:fork` with the supplied
            // alias spelling.
            let exposure = protected
                .matches_at(Path::new(&store_alias), 101, 3, false)
                .into_iter()
                .next()
                .expect("aliased store root must expose by identity");
            let live = protected.message("--mount", &store_alias, &exposure, None);
            assert!(
                live.contains(&format!("Use `--mount {store_alias}:fork`")),
                "{live}"
            );
        }

        // Pi nests `agent/` under its store target: an aliased root inside the
        // resolved store says "outside <target>", not "does not contain".
        let physical_pi = "/Users/me/.state/abc123/home/pi-store";
        let physical_inside = "/Users/me/.state/abc123/home/pi-store/agent";
        let alias_inside = "/System/Volumes/Data/Users/me/.state/abc123/home/pi-store/agent";
        let protected = identity_alias_snapshot(
            "/Users/me",
            Some((100, 0)),
            vec![identity_alias_route(
                102,
                1,
                physical_inside,
                ProtectedFile::PiAuth,
                "auth.json",
            )],
            &[(CredentialStore::Pi, physical_pi, Some((102, 0)))],
        );
        for (bind, prefix) in [
            (CoreBind::StateDir, "point AGENT_VM_STATE_DIR"),
            (CoreBind::GuestHome, "move agent-vm's state directory"),
        ] {
            let expected = format!("{prefix} outside {physical_pi}");
            assert_alias_remedy(
                &protected,
                bind,
                Path::new(alias_inside),
                (102, 1, false, ProtectedFile::PiAuth),
                &expected,
            );
        }
    }

    /// Identity aliases for `$HOME` and the project cwd: the project bind must
    /// still say "instead of `$HOME`" when the two canonical spellings are
    /// disjoint but physically the same directory, in either spelling direction.
    #[test]
    fn identity_aliased_home_matches_project_cwd_for_home_remedy() {
        for (physical_home, alias_home) in [
            ("/Users/me", "/System/Volumes/Data/Users/me"),
            ("/System/Volumes/Data/Users/me", "/Users/me"),
        ] {
            for (_store, file, relative, dir, _) in NEW_STORES {
                let physical_dir = format!("{physical_home}/{dir}");
                let protected = identity_alias_snapshot(
                    physical_home,
                    Some((200, 7)),
                    vec![identity_alias_route(200, 7, physical_home, file, relative)],
                    &[(file.store(), physical_dir.as_str(), Some((200, 8)))],
                );
                let exposure = protected
                    .matches_at(Path::new(alias_home), 200, 7, false)
                    .into_iter()
                    .next()
                    .expect("aliased cwd must expose $HOME's store by identity");
                assert_eq!(exposure.file, file);
                let source = CoreHostSource::new(CoreBind::ProjectDir, PathBuf::from(alias_home));
                let message = protected.core_message(&source, &exposure);
                assert!(
                    message.contains("run agent-vm from a project directory instead of $HOME"),
                    "{physical_home} -> {alias_home}: {message}"
                );
                assert!(message.contains(alias_home), "{message}");
            }
        }
    }

    /// Mixed credential-file symlink + identity alias: the file's target
    /// resolves in a disjoint firmlink/bind path family from the store's
    /// named/resolved spelling. Store containment and remedy scope must still
    /// recognise the store by physical directory identity and prefer the
    /// store-scoped `:fork` recommendation, while external targets and broad
    /// roots keep their non-fork remedies.
    #[test]
    fn mixed_file_symlink_and_identity_alias_keeps_store_scoped_remedies() {
        fn exposure_at(
            protected: &ProtectedHostFiles,
            root: &str,
            dev: u64,
            ino: u64,
            is_file: bool,
            file: ProtectedFile,
        ) -> Exposure {
            protected
                .matches_at(Path::new(root), dev, ino, is_file)
                .into_iter()
                .next()
                .unwrap_or_else(|| panic!("{root} must expose {file:?}"))
        }

        for (_store, file, _relative, dir, _) in NEW_STORES {
            let named_home = "/Users/me";
            let alias_home = "/System/Volumes/Data/Users/me";
            let named_store = format!("{named_home}/{dir}");
            let alias_store = format!("{alias_home}/{dir}");
            let named_sub = format!("{named_store}/sub");
            let alias_sub = format!("{alias_store}/sub");
            let alias_file = format!("{alias_sub}/real");
            let routes = vec![
                identity_alias_route(300, 9, alias_home, file, &format!("{dir}/sub/real")),
                identity_alias_route(300, 10, &alias_store, file, "sub/real"),
                identity_alias_route(300, 11, &alias_sub, file, "real"),
                identity_alias_route(300, 12, &alias_file, file, ""),
            ];
            let protected = identity_alias_snapshot(
                named_home,
                Some((300, 9)),
                routes,
                &[(file.store(), &named_store, Some((300, 10)))],
            );

            // Store root spelled in the named family, matched by identity to
            // the target-family store route: `:fork` is still the remedy.
            let store_exposure = exposure_at(&protected, &named_store, 300, 10, false, file);
            assert_eq!(store_exposure.host_path, PathBuf::from(&alias_file));
            let store_message = protected.message("--mount", &named_store, &store_exposure, None);
            assert!(
                store_message.contains(&format!("Use `--mount {named_store}:fork`")),
                "{store_message}"
            );

            // A real directory inside the store gets the store-scoped fork too.
            let sub_exposure = exposure_at(&protected, &named_sub, 300, 11, false, file);
            assert_eq!(sub_exposure.host_path, PathBuf::from(&alias_file));
            let sub_message = protected.message("--mount", &named_sub, &sub_exposure, None);
            assert!(
                sub_message.contains(&format!("Use `--mount {named_sub}:fork`")),
                "{sub_message}"
            );

            // Core binds at or inside the store name the store's physical
            // route spelling and keep the supplied source spelling.
            for (root, exposure) in [(&named_store, &store_exposure), (&named_sub, &sub_exposure)] {
                for (bind, expected) in [
                    (
                        CoreBind::ProjectDir,
                        format!("run agent-vm from a project directory outside {alias_store}"),
                    ),
                    (
                        CoreBind::StateDir,
                        format!("point AGENT_VM_STATE_DIR outside {alias_store}"),
                    ),
                    (
                        CoreBind::GuestHome,
                        format!("move agent-vm's state directory outside {alias_store}"),
                    ),
                ] {
                    let source = CoreHostSource::new(bind, PathBuf::from(root));
                    let message = protected.core_message(&source, exposure);
                    assert!(
                        message.contains(&expected),
                        "{bind:?} {root}: expected {expected:?} in {message}"
                    );
                    assert!(message.contains(root), "{bind:?}: {message}");
                }
            }

            // Regular file root still cannot be mounted.
            let file_exposure = exposure_at(&protected, &alias_file, 300, 12, true, file);
            let file_message = protected.message("--mount", &alias_file, &file_exposure, None);
            assert!(
                file_message.contains("cannot be mounted at all"),
                "{file_message}"
            );
            assert!(!file_message.contains(":fork"), "{file_message}");

            // Broad root above the store is refused without recommending fork.
            let broad_exposure = exposure_at(&protected, named_home, 300, 9, false, file);
            let broad_message = protected.message("--mount", named_home, &broad_exposure, None);
            assert!(
                broad_message.contains("Mount a narrower path"),
                "{broad_message}"
            );
            assert!(
                !broad_message.contains(&format!("Use `--mount {named_home}:fork`")),
                "{broad_message}"
            );

            // External credential-file symlink target control: no store
            // identity in the route chain, so no store-scoped fork and the
            // core-bind remedy names the exposed target, not the store.
            let external_root = "/tmp/ext-file";
            let external_sub = "/tmp/ext-file/sub";
            let external_file = "/tmp/ext-file/sub/secret";
            let external_routes = vec![
                identity_alias_route(400, 0, external_root, file, "sub/secret"),
                identity_alias_route(400, 1, external_sub, file, "secret"),
                identity_alias_route(400, 2, external_file, file, ""),
            ];
            let external = identity_alias_snapshot(
                named_home,
                Some((300, 9)),
                external_routes,
                &[(file.store(), &named_store, Some((300, 10)))],
            );
            let external_exposure = exposure_at(&external, external_sub, 400, 1, false, file);
            assert_eq!(external_exposure.host_path, PathBuf::from(external_file));
            let external_message =
                external.message("--mount", external_sub, &external_exposure, None);
            assert!(
                external_message.contains("Mount a narrower path"),
                "{external_message}"
            );
            assert!(
                !external_message.contains("Use `--mount"),
                "external target must not get a store-scoped fork: {external_message}"
            );
            let external_ancestor = exposure_at(&external, external_root, 400, 0, false, file);
            for (bind, expected) in [
                (
                    CoreBind::ProjectDir,
                    format!(
                        "run agent-vm from a project directory that does not contain {external_file}"
                    ),
                ),
                (
                    CoreBind::StateDir,
                    format!(
                        "point AGENT_VM_STATE_DIR somewhere that does not contain {external_file}"
                    ),
                ),
                (
                    CoreBind::GuestHome,
                    format!(
                        "move agent-vm's state directory somewhere that does not contain {external_file}"
                    ),
                ),
            ] {
                let source = CoreHostSource::new(bind, PathBuf::from(external_root));
                let message = external.core_message(&source, &external_ancestor);
                assert!(
                    message.contains(&expected),
                    "{bind:?}: expected {expected:?} in {message}"
                );
                assert!(!message.contains(&named_store), "{bind:?}: {message}");
            }
        }
    }

    #[test]
    fn static_relatives_include_every_protected_file() {
        // `$HOME` names all eight files, including ones absent at measurement.
        let (_home, home) = self::home();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let home_root = resolve_root(&home);
        let home_relatives = protected.relatives_under(&home_root);
        for file in ProtectedFile::ALL {
            assert!(
                home_relatives.contains(&(PathBuf::from(file.home_relative()), file)),
                "{file:?}: {home_relatives:?}"
            );
        }

        // Each credential directory names its file even when the directory and
        // file are created after measurement.
        for (store, file, relative, dir, _) in NEW_STORES {
            let (_home, home) = self::home();
            let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
            let dir_path = home.join(dir);
            fs::create_dir_all(&dir_path).unwrap();
            let root = resolve_root(&dir_path);
            let inside = Path::new(relative).strip_prefix(dir).unwrap().to_path_buf();
            let relatives = protected.relatives_under(&root);
            assert!(
                relatives.contains(&(inside.clone(), file)),
                "{store:?}: {relatives:?}"
            );
            // Creating the file afterwards does not change the static signal.
            write(&home.join(relative), "secret");
            assert!(protected.relatives_under(&root).contains(&(inside, file)));
        }

        // A symlinked credential directory's target names the resolved path.
        let (_home, home) = self::home();
        let ext = tempfile::tempdir().unwrap();
        let ext = ext.path().canonicalize().unwrap();
        let target = ext.join("claude");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, home.join(".claude")).unwrap();
        let protected = ProtectedHostFiles::measure(Some(&home)).unwrap();
        let relatives = protected.relatives_under(&resolve_root(&target));
        assert!(
            relatives.contains(&(
                PathBuf::from(".credentials.json"),
                ProtectedFile::ClaudeCredentials
            )),
            "{relatives:?}"
        );
    }

    proptest::proptest! {
        #[test]
        fn exposing_index_matches_naive_position(
            ids in proptest::collection::vec((0u64..8, 0u64..8), 0..8),
            dev in 0u64..8,
            ino in 0u64..8,
        ) {
            let naive = ids.iter().position(|entry| *entry == (dev, ino));
            proptest::prop_assert_eq!(exposing_index(dev, ino, &ids), naive);
        }
    }
}
