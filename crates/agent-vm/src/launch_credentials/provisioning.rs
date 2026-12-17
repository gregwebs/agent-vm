//! Launch-time credential provisioning: capture, bypass ordering, notices.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::credential_provider::{
    COPILOT_TOKEN_PLACEHOLDER, CredentialProvider, GH_TOKEN_PLACEHOLDER, OpencodeApiProvider,
    ProviderSet,
};
use crate::host_environment::HostEnvironment;
use crate::host_identity::{HostCredsSnapshot, HostGitIdentity};
use crate::host_paths::GuestStateDir;
use crate::secrets::{
    CredentialProvisioning, OpencodeRefresh, PiHome, ProjectLock, REFRESH_LOCK_ANTHROPIC,
    REFRESH_LOCK_ANTIGRAVITY, REFRESH_LOCK_OPENAI, REFRESH_LOCK_PROJECT,
    clear_unwired_placeholders, host_secret_dir_path, opencode_oauth_entry,
    opencode_openai_token_path, place_agy_antigravity_placeholder,
    place_pi_antigravity_placeholder, read_guest_json_object, refresh_anthropic,
    refresh_antigravity_with_host, refresh_copilot, refresh_gh, refresh_openai,
    refresh_opencode_with_host, with_provider_lock,
};

/// Result of [`capture`]. `*_token_file` paths only exist if the host
/// credential file was found and parsed successfully.
///
/// `opencode_openai_access_token_file` shares the same on-disk file as
/// `openai_token_file` (both substitute to the same real OpenAI access
/// token) — it's `Some` whenever the launcher should register a
/// proxy-substitution entry for OpenCode's synthetic-JWT placeholder.
#[derive(Debug, Default, Clone)]
pub(super) struct CredsState {
    pub(super) anthropic_token_file: Option<PathBuf>,
    pub(super) openai_token_file: Option<PathBuf>,
    // OpenCode receives a distinct placeholder, but the proxy reads the
    // same host-only OpenAI bearer file as Codex. `capture()` also writes
    // guest placeholder auth.json so the first OpenCode launch skips its
    // interactive wizard.
    pub(super) opencode_openai_access_token_file: Option<PathBuf>,
    pub(super) opencode_api_token_files: Vec<(OpencodeApiProvider, PathBuf)>,
    /// File holding the host's `gh auth token` (a GitHub user OAuth
    /// token). The proxy substitutes `GH_TOKEN_PLACEHOLDER` for this
    /// on outbound traffic to GitHub. Only `Some` when the user has
    /// `gh` logged in *and* `--no-git` was not passed.
    pub(super) gh_token_file: Option<PathBuf>,
    /// File holding the host's GitHub Copilot token (a GitHub OAuth
    /// token with Copilot access). The proxy substitutes
    /// `COPILOT_TOKEN_PLACEHOLDER` for this on outbound traffic to the
    /// Copilot API hosts. Sourced from the original Bash agent-vm's
    /// device-flow cache (`~/.cache/claude-vm/copilot-token.json`) if
    /// present, else falls back to the captured `gh auth token` (a gh
    /// login with the Copilot scope works against the Copilot API).
    ///
    /// `Some` whenever a usable token was found **and** this launch captures
    /// Copilot (provisioned, and not replaced by a same-named authorization;
    /// see [`CredentialProvisioning::captures`]). Crucially
    /// this is NOT gated on `--no-git` for a Copilot launch: the Copilot
    /// API is not repo-scoped, so `agent-vm copilot` must work even in a
    /// non-GitHub project.
    ///
    /// **Known limitation (no in-session refresh):** unlike the
    /// Anthropic/OpenAI access tokens, the Copilot token is not
    /// round-tripped through `intercept_hook`'s OAuth-refresh path. If
    /// the captured token expires mid-session, the proxy keeps
    /// substituting the stale value and Copilot requests start failing
    /// with 401 until the next `agent-vm` launch re-captures from the
    /// host. gh user tokens are typically long-lived, so the practical
    /// impact is low; re-launch to recover.
    pub(super) copilot_token_file: Option<PathBuf>,
    /// File holding the host's Antigravity (Google Cloud Code Assist) access
    /// token. The proxy substitutes `ANTIGRAVITY_ACCESS_PLACEHOLDER` for this
    /// on the four static Antigravity hosts and, for a launch whose declared
    /// requests include `www.googleapis.com:443`, also on that host. `Some`
    /// whenever this launch captured it (provisioned, not replaced, and the
    /// host Pi is signed in to Antigravity); absence is not an error — a user
    /// with no Google login simply has no Antigravity models.
    pub(super) antigravity_token_file: Option<PathBuf>,
    pub(super) snapshot: Option<HostCredsSnapshot>,
}

impl CredsState {
    /// The host-only file the proxy re-reads for `provider`, if this launch
    /// captured one. `gh_token_file` is deliberately absent: GitHub egress is
    /// orthogonal to the tool (see `--no-git`), so it is not a provider.
    ///
    /// The mapping is intentionally not uniform:
    /// - `OpencodeStatic` maps to `opencode_openai_access_token_file`, **not**
    ///   `openai_token_file`. They share the same on-disk file, but the OpenCode
    ///   one is only `Some` when OpenCode wiring actually succeeded; mapping it
    ///   to `openai_token_file` would register the OpenCode placeholder for
    ///   launches that never wired OpenCode.
    /// - `opencode_api_token_files` (the BYO-API-key rows) is a `Vec`, a
    ///   different concept, and is deliberately unreachable through here.
    pub(super) fn token_file(&self, provider: CredentialProvider) -> Option<&Path> {
        match provider {
            CredentialProvider::Anthropic => self.anthropic_token_file.as_deref(),
            CredentialProvider::OpenAi => self.openai_token_file.as_deref(),
            CredentialProvider::OpencodeStatic => self.opencode_openai_access_token_file.as_deref(),
            CredentialProvider::Copilot => self.copilot_token_file.as_deref(),
            CredentialProvider::Antigravity => self.antigravity_token_file.as_deref(),
        }
    }

    /// The providers whose host credential this launch actually captured —
    /// exactly the ones [`Self::token_file`] answers `Some` for, in
    /// `CredentialProvider::ALL` order. The single source of the placeholder
    /// invariant's "wired" half: `wired ⊆ provisioned` by construction (capture
    /// is gated on membership), and the guest-env gate conjoins both anyway so
    /// a future capture path cannot leak a placeholder into a guest that never
    /// declared the provider.
    pub(super) fn wired(&self) -> ProviderSet {
        ProviderSet::new(
            CredentialProvider::ALL
                .into_iter()
                .filter(|provider| self.token_file(*provider).is_some()),
        )
    }
}

/// Read host credentials, write the token file (atomically, 0600) and
/// the guest-side placeholder credentials document. Returns the paths to the
/// written token files so the launcher can plumb them into microsandbox's
/// `SecretSource::File` config.
///
/// `pi_home` is `Some` only when the launch mounts the host's `~/.pi` as a
/// `:fork`; then the guest's Pi home is that fork's data directory, not
/// `<state>/pi`, and a placeholder written to `<state>/pi` would be shadowed by
/// the mount. `None` means the ordinary state-dir home.
pub(super) fn capture(
    state_dir: &Path,
    project_guest_path: &str,
    provisioning: &CredentialProvisioning,
    pi_home: Option<&Path>,
    host: &dyn HostEnvironment,
) -> Result<CredsState> {
    let _lock = ProjectLock::acquire(state_dir, REFRESH_LOCK_PROJECT)
        .context("acquiring per-project refresh lock")?;
    // The token files hold the host's *real* access tokens, so their
    // directory must never be bind-mounted into the guest. Create it
    // 0700 in the host-only sibling location (see `host_secret_dir`).
    let secret_dir = host_secret_dir_path(state_dir);
    std::fs::create_dir_all(&secret_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret_dir, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 700 {}", secret_dir.display()))?;
    }
    let guest = GuestStateDir::open(state_dir)?;
    for legacy in [Path::new("tokens/anthropic"), Path::new("tokens/openai")] {
        if let Err(error) = guest.remove_file(legacy) {
            tracing::warn!(path = %legacy.display(), error = %error, "leaving unsafe legacy guest entry");
        }
    }
    if let Err(error) = guest.remove_empty_dir(Path::new("tokens")) {
        tracing::warn!(error = %error, "leaving non-empty legacy guest token directory");
    }

    // First-run bypasses, run for every provisioned provider regardless of
    // whether the user has host credentials for it. Without these the in-VM
    // agent blocks on a terminal-style wizard at first launch. Copilot's
    // config is not written here: it carries the proxy placeholder and is
    // written after capture (see below).
    let bypass_ctx = BypassContext { project_guest_path };
    write_bypass_configs(&guest, &bypass_ctx, provisioning.provisioned)?;

    let anthropic_token_file = if provisioning.captures(CredentialProvider::Anthropic) {
        with_provider_lock(state_dir, REFRESH_LOCK_ANTHROPIC, || {
            refresh_anthropic(state_dir, &guest, host)
        })
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "anthropic credential refresh failed; skipping");
            None
        })
    } else {
        None
    };
    let openai_token_file = if provisioning.captures(CredentialProvider::OpenAi) {
        with_provider_lock(state_dir, REFRESH_LOCK_OPENAI, || {
            refresh_openai(state_dir, &guest, host)
        })
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "openai credential refresh failed; skipping");
            None
        })
    } else {
        None
    };
    // OpenCode auths against OpenAI like Codex does. If the user has
    // host Codex/OpenAI credentials, we synthesize an OpenCode-shaped
    // `auth.json` whose `access` field is a placeholder JWT — the
    // proxy substitutes that placeholder for the same real OpenAI
    // access token on outbound traffic. So OpenCode shares the
    // `openai_token_file` with Codex.
    let capture_opencode = provisioning.captures(CredentialProvider::OpencodeStatic);
    let opencode_oauth = if capture_opencode && openai_token_file.is_some() {
        match opencode_oauth_entry(host) {
            Ok(entry) => entry,
            Err(error) => {
                // Static OpenCode credentials remain independently usable.
                tracing::warn!(error = %error, "OpenCode OAuth credential refresh failed; skipping");
                None
            }
        }
    } else {
        None
    };

    // Phase 6: capture the user's `gh auth token` (if any and not
    // suppressed via `--no-git`). The launcher sets `github_egress=false`
    // when the user opted out or when no GitHub remote was found and no
    // `--repo` overrides were given.
    let gh_token_file = if provisioning.github_egress {
        refresh_gh(state_dir).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "gh credential capture failed; skipping");
            None
        })
    } else {
        None
    };

    // D1: the Copilot API is reached with a GitHub OAuth token, but it is not
    // repo-scoped the way `api.github.com` push is — so capture follows the
    // provisioning set only, never `github_egress`. The former
    // `WhenSelectedOrGithubEgress` disjunction existed so an existing `gh`
    // login "still flowed through"; nothing consumed it (no substitution
    // entry, no `copilot/config.json`, no `COPILOT_GITHUB_TOKEN`), so it only
    // made `creds_notice` claim a provider the guest could not use.
    let copilot_token_file = if provisioning.captures(CredentialProvider::Copilot) {
        refresh_copilot(state_dir, gh_token_file.as_deref(), host).unwrap_or_else(|e| {
            tracing::warn!(error = %e, "copilot credential capture failed; skipping");
            None
        })
    } else {
        None
    };
    // Copilot's `copilot/config.json` is written here, after capture, in two
    // halves because the two have different gates (AC2): the non-secret
    // `trusted_folders` is written whenever the launch needs the CLI to boot
    // unprompted — a captured token *or* a same-named authorization that
    // replaced the provider — while the `github_token` placeholder is written
    // only when the proxy actually captured a token to substitute it with
    // (ADR-0017). Writing `trusted_folders` unconditionally instead would breach
    // AC2's "without a YAML match, built-in behavior remains unchanged": a
    // launch with no `credentials.yaml` whose Copilot capture fails would create
    // the file where it previously wrote nothing.
    if copilot_token_file.is_some() || provisioning.replaced.contains(CredentialProvider::Copilot) {
        write_copilot_bypass(&guest)?;
    }
    if copilot_token_file.is_some() {
        write_copilot_guest_token(&guest)?;
    }

    // The Pi home this launch's guest reads `auth.json` from: `<state>/pi` as a
    // rule, or the `:fork` data directory when the host's `~/.pi` is mounted.
    let pi_home = match pi_home {
        Some(path) => PiHome::Host(path.to_path_buf()),
        None => PiHome::State,
    };
    let antigravity_token_file = if provisioning.captures(CredentialProvider::Antigravity) {
        with_provider_lock(state_dir, REFRESH_LOCK_ANTIGRAVITY, || {
            refresh_antigravity_with_host(
                host,
                state_dir,
                &guest,
                &pi_home,
                place_pi_antigravity_placeholder,
                place_agy_antigravity_placeholder,
            )
        })
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "antigravity credential refresh failed; skipping");
            None
        })
    } else {
        None
    };

    // SHA-256 snapshot of host credential files for post-run mutation
    // detection. Phase 4's refresh hook *legitimately* rewrites these;
    // anything else doing so is a bug to investigate. See
    // `verify_snapshot`.
    let snapshot = Some(host.snapshot_host_creds());

    let opencode_refresh = refresh_opencode_with_host(
        host,
        state_dir,
        &guest,
        // Still *called* with `capture_opencode`, even when the provider was
        // replaced: this function is also OpenCode's own stale-row clearer
        // (`clear_unwired_placeholders` is a deliberate no-op for OpenCode), so
        // skipping it would leave our synthetic `openai` row and the BYO host
        // token files behind (ADR-0017).
        capture_opencode,
        opencode_oauth,
    )
    .unwrap_or_else(|error| {
        tracing::warn!(error = %error, "OpenCode credential refresh failed; skipping");
        OpencodeRefresh::default()
    });
    let opencode_openai_access_token_file = opencode_refresh
        .openai_wired
        .then(|| opencode_openai_token_path(state_dir));
    let opencode_api_token_files = opencode_refresh.api_providers;
    // The gate is `provisioned`, not `captures`: a stale `model` pin written by
    // an earlier un-replaced launch must still be retired. The *argument*
    // conjoins capture, because both of its operands are capture results — a
    // replaced provider wired no OpenAI credential, so pinning
    // `openai/gpt-5.5` would assert a provider the guest has no key for
    // (agent-vm #162, AC2).
    if provisioning
        .provisioned
        .contains(CredentialProvider::OpencodeStatic)
    {
        let pin_openai_model = capture_opencode
            && (opencode_openai_access_token_file.is_some() || opencode_api_token_files.is_empty());
        write_opencode_model_default(&guest, pin_openai_model)?;
    }

    // Build the state first, then ask it which providers it actually wired
    // (`wired()` is the single owner of that mapping). If a fifth provider is
    // ever added, `token_file` and `wired` gain one match arm together instead
    // of this clearer silently clearing the wrong file and the guest-env gate
    // silently exporting another.
    let creds = CredsState {
        anthropic_token_file,
        openai_token_file,
        opencode_openai_access_token_file,
        opencode_api_token_files,
        gh_token_file,
        copilot_token_file,
        antigravity_token_file,
        snapshot,
    };
    clear_unwired_placeholders(&guest, creds.wired(), &pi_home);
    Ok(creds)
}

/// Write the first-run bypass configs for the **provisioned** providers, then
/// the generic `bash_history` seed. Idempotent across launches; merges instead
/// of overwriting so user tweaks survive.
///
/// This is the provider **configuration** path (AC2): it is gated on
/// `provisioned`, never on capture, so a provider whose credential handling a
/// same-named authorization replaced still gets its onboarding files. Copilot
/// is deliberately absent: its `copilot/config.json` carries both the
/// `github_token` placeholder and `trusted_folders`, and *neither* may be
/// written for every provisioned launch. Both halves are written post-capture
/// by [`capture`] via [`write_copilot_bypass`] / [`write_copilot_guest_token`].
/// Do **not** "fix" this by reordering the whole function:
/// `write_opencode_model_default` (post-capture) deliberately disagrees with
/// `write_opencode_bypass` (pre-capture) about
/// `opencode-config/opencode.json`.
pub(super) fn write_bypass_configs(
    guest: &GuestStateDir,
    ctx: &BypassContext<'_>,
    provisioned: ProviderSet,
) -> Result<()> {
    for provider in CredentialProvider::ALL {
        if !provisioned.contains(provider) {
            continue;
        }
        match provider {
            CredentialProvider::Anthropic => write_anthropic_bypass(guest, ctx)?,
            CredentialProvider::OpenAi => write_openai_bypass(guest)?,
            CredentialProvider::OpencodeStatic => write_opencode_bypass(guest)?,
            CredentialProvider::Copilot => {}
            // Antigravity has no first-run bypass: the `pi-antigravity` provider
            // registers its catalog offline and only needs the credential, which
            // is written post-capture (see the module doc table).
            CredentialProvider::Antigravity => {}
        }
    }
    // Generic: pairs with the `.bash_history` link in `GENERIC_HOME_LINKS`.
    // Run last, matching the historical relative position.
    let _ = guest.create(Path::new("bash_history"), b"", 0o600)?;
    Ok(())
}

/// Inputs the bypass writers need that are neither provider- nor selection-
/// specific.
pub(super) struct BypassContext<'a> {
    pub(super) project_guest_path: &'a str,
}

fn write_anthropic_bypass(guest: &GuestStateDir, ctx: &BypassContext<'_>) -> Result<()> {
    let mut settings = read_guest_json_object(guest, Path::new("claude/settings.json"));
    settings
        .entry("theme")
        .or_insert(Value::String("dark".into()));
    settings.insert("hasCompletedOnboarding".into(), Value::Bool(true));
    settings.insert(
        "skipDangerousModePermissionPrompt".into(),
        Value::Bool(true),
    );
    settings
        .entry("effortLevel")
        .or_insert(Value::String("xhigh".into()));
    guest.atomic_write(
        Path::new("claude/settings.json"),
        &serde_json::to_vec(&Value::Object(settings))?,
        0o644,
    )?;

    let mut root = read_guest_json_object(guest, Path::new("claude.json"));
    root.insert("hasCompletedOnboarding".into(), Value::Bool(true));
    root.insert("bypassPermissionsModeAccepted".into(), Value::Bool(true));
    let projects = root
        .entry("projects")
        .or_insert_with(|| serde_json::json!({}));
    let projects = projects
        .as_object_mut()
        .context("guest claude projects is not an object")?;
    let project = projects
        .entry(ctx.project_guest_path.to_owned())
        .or_insert_with(|| serde_json::json!({}));
    let project = project
        .as_object_mut()
        .context("guest claude project is not an object")?;
    project.insert("hasTrustDialogAccepted".into(), Value::Bool(true));
    project.insert("hasCompletedProjectOnboarding".into(), Value::Bool(true));
    project
        .entry("history")
        .or_insert_with(|| serde_json::json!([]));
    guest.atomic_write(
        Path::new("claude.json"),
        &serde_json::to_vec(&Value::Object(root))?,
        0o644,
    )?;
    Ok(())
}

fn write_openai_bypass(guest: &GuestStateDir) -> Result<()> {
    let codex = b"sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n";
    let _ = guest.create(Path::new("codex/config.toml"), codex, 0o644)?;
    Ok(())
}

fn write_opencode_bypass(guest: &GuestStateDir) -> Result<()> {
    let mut opencode = read_guest_json_object(guest, Path::new("opencode-config/opencode.json"));
    opencode
        .entry("$schema")
        .or_insert(Value::String("https://opencode.ai/config.json".into()));
    opencode
        .entry("model")
        .or_insert(Value::String("openai/gpt-5.5".into()));
    opencode.entry("autoupdate").or_insert(Value::Bool(false));
    guest.atomic_write(
        Path::new("opencode-config/opencode.json"),
        &serde_json::to_vec(&Value::Object(opencode))?,
        0o644,
    )?;
    Ok(())
}

/// Write the GitHub Copilot CLI's non-secret first-run trust configuration.
/// Carries no placeholder, so it is written for a *provisioned* Copilot even
/// when a same-named credential authorization replaced it (#162, AC2). Called
/// from [`capture`] **after** capture, but only when the token was captured
/// *or* the provider was replaced.
pub(super) fn write_copilot_bypass(guest: &GuestStateDir) -> Result<()> {
    let mut copilot = read_guest_json_object(guest, Path::new("copilot/config.json"));
    copilot.insert("trusted_folders".into(), serde_json::json!(["/"]));
    guest.atomic_write(
        Path::new("copilot/config.json"),
        &serde_json::to_vec(&Value::Object(copilot))?,
        0o600,
    )?;
    Ok(())
}

/// Write the GitHub Copilot CLI's `github_token` placeholder. Called only when
/// the Copilot token was captured this launch (ADR-0017).
pub(super) fn write_copilot_guest_token(guest: &GuestStateDir) -> Result<()> {
    let mut copilot = read_guest_json_object(guest, Path::new("copilot/config.json"));
    copilot.insert(
        "github_token".into(),
        Value::String(COPILOT_TOKEN_PLACEHOLDER.into()),
    );
    guest.atomic_write(
        Path::new("copilot/config.json"),
        &serde_json::to_vec(&Value::Object(copilot))?,
        0o600,
    )?;
    Ok(())
}

// The first-run bypass writers live above in this module, keyed by provider.
// `write_opencode_model_default` below is deliberately **not** one of them:
// both touch
// `opencode-config/opencode.json`, but this one runs *after* capture and
// removes the `model` key when the launch ended up wired to a non-OpenAI
// OpenCode provider, whereas the bypass writer seeds it *before* capture.
// Do not merge them.
fn write_opencode_model_default(guest: &GuestStateDir, pin_openai_model: bool) -> Result<()> {
    let relative = Path::new("opencode-config/opencode.json");
    let mut config = read_guest_json_object(guest, relative);
    if pin_openai_model {
        config
            .entry("model")
            .or_insert(Value::String("openai/gpt-5.5".into()));
    } else if config.get("model").and_then(Value::as_str) == Some("openai/gpt-5.5") {
        config.remove("model");
    }
    guest.atomic_write(
        relative,
        &serde_json::to_vec(&Value::Object(config))?,
        0o644,
    )
}

/// Phase 6/9: write the guest's gitconfig and (if `has_gh_token`)
/// gh/git credential plumbing. Always called so the
/// `safe.directory = *` line is in place — without it, git inside the
/// guest fails with "fatal: detected dubious ownership in repository"
/// because the host-owned bind-mounted project is read by the guest's
/// root user (different UID).
///
/// Files land under `state_dir` so they're available inside the guest
/// via the existing bind mount + symlinks (see `PreparedMounts::finalize_for_session`
/// in `launch_mounts.rs`).
///
/// - `<state>/gitconfig` → symlinked to `/root/.gitconfig` in the
///   guest. Always contains `safe.directory = *`. When `identity` is
///   `Some`, also contains a `[user]` section so in-VM commits carry
///   the host's real author. When the host has gh auth, also contains
///   a `credential.helper` that echoes `username=x-access-token` /
///   `password=<placeholder>` so `git push` to GitHub goes out as
///   `Authorization: Basic base64(x-access-token:placeholder)`, which
///   the proxy substitutes on the wire.
/// - `<state>/gh-config/hosts.yml` → symlinked to `/root/.config/gh`
///   in the guest. Only written when `has_gh_token`; the placeholder
///   is what gh CLI sends and the proxy substitutes outbound to
///   api.github.com.
///
/// Omitting `[user]` when `identity` is `None` is deliberate: git
/// will refuse to commit with "Please tell me who you are", which is
/// strictly better than silently committing as `agent-vm`.
pub(super) fn write_guest_gh_config(
    state_dir: &Path,
    has_gh_token: bool,
    identity: Option<&HostGitIdentity>,
) -> Result<()> {
    let _lock = ProjectLock::acquire(state_dir, REFRESH_LOCK_PROJECT)?;
    let guest = GuestStateDir::open(state_dir)?;
    let mut gitconfig = String::from("[safe]\n\tdirectory = *\n");
    if let Some(id) = identity {
        gitconfig.push_str(&format!(
            "[user]\n\tname = {}\n\temail = {}\n",
            id.name, id.email
        ));
    }
    if has_gh_token {
        gitconfig.push_str(&format!(
            "[credential \"https://github.com\"]\n\thelper = \"!f() {{ test \\\"$1\\\" = get && echo username=x-access-token && echo password={}; }}; f\"\n[credential \"https://gist.github.com\"]\n\thelper = \"!f() {{ test \\\"$1\\\" = get && echo username=x-access-token && echo password={}; }}; f\"\n[url \"https://github.com/\"]\n\tinsteadOf = git@github.com:\n", GH_TOKEN_PLACEHOLDER, GH_TOKEN_PLACEHOLDER));
    }
    guest.atomic_write(Path::new("gitconfig"), gitconfig.as_bytes(), 0o600)?;
    if has_gh_token {
        let gh_user = identity
            .and_then(|id| id.gh_login.as_deref())
            .unwrap_or("agent-vm");
        let hosts = format!(
            "github.com:\n  user: {gh_user}\n  oauth_token: {GH_TOKEN_PLACEHOLDER}\n  git_protocol: https\n"
        );
        guest.atomic_write(Path::new("gh-config/hosts.yml"), hosts.as_bytes(), 0o600)?;
    }
    Ok(())
}

/// RAII guard so the Phase-5 host-cred mutation check runs on every exit path.
pub(super) struct SnapshotGuard {
    snapshot: Option<HostCredsSnapshot>,
    #[cfg(test)]
    on_drop: Option<Box<dyn FnOnce()>>,
}

impl SnapshotGuard {
    pub(super) fn new(snapshot: Option<HostCredsSnapshot>) -> Self {
        Self {
            snapshot,
            #[cfg(test)]
            on_drop: None,
        }
    }

    #[cfg(test)]
    pub(super) fn with_on_drop(mut self, hook: impl FnOnce() + 'static) -> Self {
        self.on_drop = Some(Box::new(hook));
        self
    }
}

impl Drop for SnapshotGuard {
    fn drop(&mut self) {
        #[cfg(test)]
        if let Some(hook) = self.on_drop.take() {
            hook();
        }
        if let Some(snap) = self.snapshot.take() {
            crate::secrets::verify_snapshot(&snap);
        }
    }
}

/// `==> Agent credentials: claude, codex, gh` /
/// `==> Agent credentials: <none> (no host logins found)`
///
/// Order is fixed (not `CredsState` field order) so the line is stable across
/// launches.
pub(super) fn creds_notice(creds: &CredsState) -> String {
    let mut found: Vec<String> = Vec::new();
    for (present, label) in [
        (creds.anthropic_token_file.is_some(), "claude"),
        (creds.openai_token_file.is_some(), "codex"),
        (
            creds.opencode_openai_access_token_file.is_some(),
            "opencode",
        ),
        (creds.gh_token_file.is_some(), "gh"),
        (creds.copilot_token_file.is_some(), "copilot"),
        (creds.antigravity_token_file.is_some(), "antigravity"),
    ] {
        if present {
            found.push(label.to_string());
        }
    }
    if !creds.opencode_api_token_files.is_empty() {
        found.push(format!(
            "opencode-api x{}",
            creds.opencode_api_token_files.len()
        ));
    }
    if found.is_empty() {
        "==> Agent credentials: <none> (no host logins found)".to_string()
    } else {
        format!("==> Agent credentials: {}", found.join(", "))
    }
}

/// `==> Git author identity: Ada <ada@x> (gh:ada)` /
/// `==> Git author identity: Ada <ada@x>` /
/// `==> Git author identity: <none> (...)`
pub(super) fn git_identity_notice(identity: Option<&HostGitIdentity>) -> String {
    match identity {
        Some(id) => format!(
            "==> Git author identity: {} <{}>{}",
            id.name,
            id.email,
            id.gh_login
                .as_deref()
                .map(|l| format!(" (gh:{l})"))
                .unwrap_or_default(),
        ),
        None => "==> Git author identity: <none> (gh not logged in and no host gitconfig \
                  user.name/email; in-VM `git commit` will refuse until you set one)"
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use serde_json::Value;

    use super::*;
    use crate::credential_provider::CredentialProvider;
    use crate::host_environment::{HostEnvironment, InMemoryHost, SingleLocationProvider};
    use crate::host_identity::{HostCredsSnapshot, HostGitIdentity};
    use crate::host_paths::GuestStateDir;
    use crate::secrets::*;

    /// Build a [`CredentialProvisioning`] for tests.
    fn provisioning(provisioned: ProviderSet, github_egress: bool) -> CredentialProvisioning {
        provisioning_with_replaced(provisioned, ProviderSet::default(), github_egress)
    }

    /// [`provisioning`] with same-named replacements (#162). A sibling rather
    /// than a changed signature, so the ten existing call sites stay untouched.
    fn provisioning_with_replaced(
        provisioned: ProviderSet,
        replaced: ProviderSet,
        github_egress: bool,
    ) -> CredentialProvisioning {
        CredentialProvisioning {
            provisioned,
            replaced,
            github_egress,
        }
    }

    fn guest() -> (tempfile::TempDir, GuestStateDir) {
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        (state, guest)
    }
    /// Count regular files under `root`, recursively.
    fn count_files(root: &Path) -> usize {
        let mut total = 0;
        for entry in std::fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                total += count_files(&entry.path());
            } else {
                total += 1;
            }
        }
        total
    }

    fn owned_state_dir() -> (tempfile::TempDir, PathBuf) {
        let owner = tempfile::tempdir().unwrap();
        let state = owner.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        (owner, state)
    }

    fn in_memory_all_provider_host() -> InMemoryHost {
        InMemoryHost::new()
            .with_anthropic_file(
                br#"{"claudeAiOauth":{"accessToken":"ANTHROPIC-IN-MEMORY","expiresAt":4102444800000}}"#
                    .to_vec(),
            )
            .with_host_credential(
                SingleLocationProvider::OpenAi,
                br#"{"tokens":{"access_token":"OPENAI-IN-MEMORY","refresh_token":"OPENAI-REFRESH-IN-MEMORY","id_token":"OPENAI-ID-IN-MEMORY"}}"#
                    .to_vec(),
            )
            .with_host_credential(
                SingleLocationProvider::OpencodeStatic,
                br#"{"zai":{"type":"api","key":"OPENCODE-BYO-IN-MEMORY"}}"#.to_vec(),
            )
            .with_host_credential(
                SingleLocationProvider::Copilot,
                br#"{"access_token":"COPILOT-IN-MEMORY"}"#.to_vec(),
            )
            .with_host_credential(
                SingleLocationProvider::Antigravity,
                br#"{"antigravity":{"type":"oauth","access":"ANTIGRAVITY-IN-MEMORY","expires":4102444800000}}"#
                    .to_vec(),
            )
    }

    /// A state dir with an owning parent so `<state>.secrets` is cleaned up.
    struct RefreshedState {
        _owner: tempfile::TempDir,
        state: PathBuf,
    }

    impl RefreshedState {
        fn path(&self) -> &Path {
            &self.state
        }
    }

    /// One `capture` against a fresh state dir with the given provisioning and
    /// replacement sets.
    struct Refreshed {
        state: RefreshedState,
        creds: CredsState,
    }

    fn refresh_into_fresh_state(provisioned: ProviderSet, replaced: ProviderSet) -> Refreshed {
        refresh_into_fresh_state_with_host(
            &in_memory_all_provider_host(),
            provisioned,
            replaced,
            false,
        )
    }

    fn refresh_into_fresh_state_with_host(
        host: &dyn HostEnvironment,
        provisioned: ProviderSet,
        replaced: ProviderSet,
        github_egress: bool,
    ) -> Refreshed {
        let (owner, state) = owned_state_dir();
        let creds = capture(
            &state,
            "/workspace/p",
            &provisioning_with_replaced(provisioned, replaced, github_egress),
            None,
            host,
        )
        .unwrap();
        Refreshed {
            state: RefreshedState {
                _owner: owner,
                state,
            },
            creds,
        }
    }

    /// The files whose *configuration* content the bypass writers decide, and
    /// their exact bytes (absent ⇒ `None`), so a replacement must leave every
    /// one of them untouched: `write_bypass_configs` (pre-capture) for the
    /// generic onboarding files, and `write_copilot_bypass` (post-capture, from
    /// `capture`) for Copilot's `trusted_folders`.
    ///
    /// `copilot/config.json` is split: `write_copilot_bypass` writes its
    /// non-secret `trusted_folders`, while capture writes the `github_token`
    /// placeholder. Only the configuration half belongs to this comparison, so
    /// the placeholder key is removed here; `github_token` is pinned directly
    /// by `a_replaced_copilot_still_gets_its_trust_configuration` and
    /// `a_replaced_copilot_keeps_trust_and_drops_a_stale_token`.
    fn configuration_files(state: &Path) -> std::collections::BTreeMap<String, Option<String>> {
        let mut files = std::collections::BTreeMap::new();
        for relative in [
            "claude/settings.json",
            "claude.json",
            "codex/config.toml",
            "opencode-config/opencode.json",
            "copilot/config.json",
            "bash_history",
        ] {
            let text = std::fs::read(state.join(relative))
                .ok()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned());
            let text = match (relative, text) {
                ("copilot/config.json", Some(raw)) => {
                    let mut value: Value = serde_json::from_str(&raw).unwrap();
                    value
                        .as_object_mut()
                        .expect("copilot config is an object")
                        .remove("github_token");
                    Some(value.to_string())
                }
                (_, text) => text,
            };
            files.insert(relative.to_owned(), text);
        }
        files
    }

    fn opencode_model_value(guest: &GuestStateDir) -> Value {
        serde_json::from_slice(
            &guest
                .read(Path::new("opencode-config/opencode.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }

    /// **S1 / the invariant.** A guest-visible placeholder exists only if this
    /// launch registered a substitution entry for it.
    fn assert_placeholder_invariant(state_dir: &Path, creds: &CredsState) {
        let guest = GuestStateDir::open(state_dir).unwrap();
        // The Anthropic and OpenAI arms are *content*-scoped, mirroring the
        // production clearers: the invariant is *our placeholder* ⇔ wired, not
        // *a file at the path* ⇔ wired. A guest-authored credential (a real
        // in-guest `claude`/`codex` login) is not our placeholder and must not
        // be counted as one.
        assert_eq!(
            guest_json_holds(
                &guest,
                Path::new("claude/.credentials.json"),
                "/claudeAiOauth/accessToken",
                ANTHROPIC_ACCESS_PLACEHOLDER,
            ),
            creds.anthropic_token_file.is_some(),
            "claude placeholder vs wired"
        );
        assert_eq!(
            guest_json_holds(
                &guest,
                Path::new("codex/auth.json"),
                "/tokens/access_token",
                OPENAI_ACCESS_PLACEHOLDER,
            ) || guest_json_holds(
                &guest,
                Path::new("codex/auth.json"),
                "/OPENAI_API_KEY",
                OPENAI_ACCESS_PLACEHOLDER,
            ),
            creds.openai_token_file.is_some(),
            "codex placeholder vs wired"
        );
        let copilot = guest
            .read(Path::new("copilot/config.json"))
            .unwrap()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|value| value.get("github_token").cloned());
        assert_eq!(
            copilot.is_some(),
            creds.copilot_token_file.is_some(),
            "copilot placeholder vs wired"
        );
        let opencode = guest
            .read(Path::new("opencode/auth.json"))
            .unwrap()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|value| value.get("openai").cloned());
        assert_eq!(
            opencode.is_some(),
            creds.opencode_openai_access_token_file.is_some(),
            "opencode placeholder vs wired"
        );
        assert_eq!(
            guest_json_holds(
                &guest,
                Path::new(AGY_GUEST_TOKEN_PATH),
                "/access_token",
                ANTIGRAVITY_ACCESS_PLACEHOLDER,
            ),
            creds.antigravity_token_file.is_some(),
            "agy placeholder vs wired"
        );
    }

    struct RecordingHost {
        inner: InMemoryHost,
        snapshot_result: HostCredsSnapshot,
        snapshot_calls: std::sync::atomic::AtomicUsize,
        anthropic_reads: std::sync::atomic::AtomicUsize,
        single_location_reads: std::sync::Mutex<Vec<SingleLocationProvider>>,
    }

    impl RecordingHost {
        fn new(inner: InMemoryHost) -> Self {
            Self {
                inner,
                snapshot_result: HostCredsSnapshot::default(),
                snapshot_calls: std::sync::atomic::AtomicUsize::new(0),
                anthropic_reads: std::sync::atomic::AtomicUsize::new(0),
                single_location_reads: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn with_snapshot(mut self, snapshot: HostCredsSnapshot) -> Self {
            self.snapshot_result = snapshot;
            self
        }

        fn snapshot_calls(&self) -> usize {
            self.snapshot_calls
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        fn anthropic_reads(&self) -> usize {
            self.anthropic_reads
                .load(std::sync::atomic::Ordering::SeqCst)
        }

        fn single_location_reads(&self) -> Vec<SingleLocationProvider> {
            self.single_location_reads.lock().unwrap().clone()
        }
    }

    impl HostEnvironment for RecordingHost {
        fn secret_store_source(
            &self,
        ) -> Result<std::sync::Arc<dyn crate::credential_resolver::CredentialSource>> {
            self.inner.secret_store_source()
        }

        fn anthropic_host_credential(
            &self,
            budget: crate::host_credential::ReadBudget,
        ) -> crate::host_credential::AnthropicHostRead {
            self.anthropic_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.anthropic_host_credential(budget)
        }

        fn read_single_location_host_credential(
            &self,
            provider: SingleLocationProvider,
        ) -> crate::host_environment::HostCredentialRead {
            self.single_location_reads.lock().unwrap().push(provider);
            self.inner.read_single_location_host_credential(provider)
        }

        fn host_git_identity(&self) -> Option<HostGitIdentity> {
            self.inner.host_git_identity()
        }

        fn snapshot_host_creds(&self) -> HostCredsSnapshot {
            self.snapshot_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.snapshot_result.clone()
        }
    }

    #[test]
    fn opencode_static_capture_keeps_canaries_host_only_and_reconciles() {
        let (_state_owner, state_dir) = owned_state_dir();
        let host = tempfile::NamedTempFile::new().unwrap();
        let mut entries = serde_json::Map::new();
        for provider in OPENCODE_API_PROVIDERS {
            entries.insert(
                provider.id.into(),
                serde_json::json!({"type":"api", "key":format!("CANARY_{}", provider.id)}),
            );
        }
        entries.insert(
            "openrouter".into(),
            serde_json::json!({"type":"api", "key":"guest-managed"}),
        );
        std::fs::write(
            host.path(),
            serde_json::to_vec(&Value::Object(entries)).unwrap(),
        )
        .unwrap();
        let guest = GuestStateDir::open(&state_dir).unwrap();
        guest
            .atomic_write(
                Path::new("opencode/auth.json"),
                br#"{"openrouter":{"type":"api","key":"guest-managed"}}"#,
                0o600,
            )
            .unwrap();
        let installed =
            refresh_opencode_with_paths(&state_dir, &guest, true, Some(host.path()), None)
                .unwrap()
                .api_providers;
        assert_eq!(installed.len(), OPENCODE_API_PROVIDERS.len());
        let guest_auth: Value = serde_json::from_slice(
            &guest
                .read(Path::new("opencode/auth.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(guest_auth["openrouter"]["key"], "guest-managed");
        let guest_text = guest_auth.to_string();
        for provider in OPENCODE_API_PROVIDERS {
            let path = opencode_api_token_path(&state_dir, provider);
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                format!("CANARY_{}", provider.id)
            );
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(guest_auth[provider.id]["key"], provider.placeholder);
            assert!(!guest_text.contains("CANARY_"));
        }
        let absent =
            refresh_opencode_with_paths(&state_dir, &guest, false, Some(host.path()), None)
                .unwrap()
                .api_providers;
        assert!(absent.is_empty());
        for provider in OPENCODE_API_PROVIDERS {
            assert!(!opencode_api_token_path(&state_dir, provider).exists());
        }
    }

    fn capture_with_host(
        state_dir: &Path,
        project_guest_path: &str,
        provisioning: &CredentialProvisioning,
        host: &dyn HostEnvironment,
    ) -> Result<CredsState> {
        capture(state_dir, project_guest_path, provisioning, None, host)
    }

    /// Capture against an `InMemoryHost` with no configured secrets or host
    /// credentials (not `SystemHost`; no process environment is read).
    fn capture_with_empty_host(
        state_dir: &Path,
        project_guest_path: &str,
        provisioning: &CredentialProvisioning,
    ) -> Result<CredsState> {
        capture(
            state_dir,
            project_guest_path,
            provisioning,
            None,
            &InMemoryHost::new(),
        )
    }

    /// D1 regression guard for the per-agent Copilot gating (review
    /// finding #5). With neither GitHub egress nor the Copilot provider
    /// selected, capture must not capture a Copilot token.
    #[test]
    fn copilot_token_not_captured_without_use_github_or_want_copilot() {
        let dir = tempfile::tempdir().unwrap();
        let sd = dir.path();
        let creds = capture_with_host(
            sd,
            "/workspace/p",
            &provisioning(ProviderSet::default(), false),
            &InMemoryHost::new().with_host_credential(
                SingleLocationProvider::Copilot,
                br#"{"access_token":"gho_canary_copilot"}"#.to_vec(),
            ),
        )
        .unwrap();
        assert!(
            creds.copilot_token_file.is_none(),
            "copilot token captured despite not provisioning Copilot"
        );
        let cp = copilot_token_path(sd);
        assert!(
            !cp.starts_with(sd),
            "copilot token path {} must not be inside the bind-mounted state dir {}",
            cp.display(),
            sd.display(),
        );
        assert_eq!(cp.parent().unwrap().parent(), sd.parent());
    }

    /// #492 case 6. Capture uses the fresher host credential location: the
    /// keychain bearer lands in the 0600 host-only token file and the keychain
    /// `expiresAt` in the guest placeholder.
    #[test]
    fn capture_takes_the_fresher_keychain_credential() {
        let host = InMemoryHost::new()
            .with_anthropic_file(
                br#"{"claudeAiOauth":{"accessToken":"FILE_STALE","expiresAt":1000}}"#.to_vec(),
            )
            .with_anthropic_keychain(
                br#"{"claudeAiOauth":{"accessToken":"KEYCHAIN_FRESH","expiresAt":9999999999000,"scopes":["user:inference"],"subscriptionType":"pro"}}"#.to_vec(),
            );
        let (_state_owner, state) = owned_state_dir();
        let creds = capture_with_host(
            &state,
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Anthropic]), false),
            &host,
        )
        .unwrap();

        let token = anthropic_token_path(&state);
        assert_eq!(creds.anthropic_token_file.as_deref(), Some(token.as_path()));
        assert_eq!(std::fs::read_to_string(&token).unwrap(), "KEYCHAIN_FRESH");
        assert_eq!(
            std::fs::metadata(&token).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            !token.starts_with(&state),
            "the real token must stay outside the guest-visible state dir"
        );

        let placeholder: Value =
            serde_json::from_slice(&std::fs::read(state.join("claude/.credentials.json")).unwrap())
                .unwrap();
        let oauth = &placeholder["claudeAiOauth"];
        assert_eq!(oauth["accessToken"], ANTHROPIC_ACCESS_PLACEHOLDER);
        assert_eq!(oauth["expiresAt"], 9_999_999_999_000i64);
        assert_eq!(oauth["subscriptionType"], "pro");
    }

    /// The mirror of the case above: a file that is fresher still wins, and its
    /// `expiresAt` is the one the guest placeholder carries.
    #[test]
    fn capture_keeps_a_fresher_file_over_the_keychain() {
        let file_expiry = 9_999_999_999_000i64;
        let host = InMemoryHost::new()
            .with_anthropic_file(
                format!(
                    r#"{{"claudeAiOauth":{{"accessToken":"FILE_FRESH","expiresAt":{file_expiry}}}}}"#
                )
                .into_bytes(),
            )
            .with_anthropic_keychain(
                br#"{"claudeAiOauth":{"accessToken":"KEYCHAIN_STALE","expiresAt":2000}}"#
                    .to_vec(),
            );
        let (_state_owner, state) = owned_state_dir();
        capture_with_host(
            &state,
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Anthropic]), false),
            &host,
        )
        .unwrap();

        assert_eq!(
            std::fs::read_to_string(anthropic_token_path(&state)).unwrap(),
            "FILE_FRESH"
        );
        let placeholder: Value =
            serde_json::from_slice(&std::fs::read(state.join("claude/.credentials.json")).unwrap())
                .unwrap();
        assert_eq!(placeholder["claudeAiOauth"]["expiresAt"], file_expiry);
    }

    /// **S4.** `github_egress` no longer feeds Copilot capture.
    ///
    /// Explicit R6 exception: this legacy capture test exercises the real
    /// `gh auth token` subprocess seam (a #871 non-goal), so it installs a fake
    /// `gh` on `PATH`. The session tests are the in-process R6 set.
    #[test]
    fn github_egress_no_longer_captures_copilot() {
        let mut env = crate::test_env::guard();
        // A fake `gh auth token` so the GitHub-egress capture is decisive.
        let bin = tempfile::tempdir().unwrap();
        let fake_gh = bin.path().join("gh");
        crate::test_fixtures::write_executable(&fake_gh, "#!/bin/sh\necho gho_fake_gh_token\n");
        let path = format!(
            "{}:{}",
            bin.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        env.set_var("PATH", path);
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::Copilot,
            br#"{"access_token":"gho_canary_copilot"}"#.to_vec(),
        );

        let creds = capture_with_host(
            &state,
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::OpenAi]), true),
            &host,
        )
        .unwrap();
        assert!(
            creds.gh_token_file.is_some(),
            "the fake gh must produce a token, or this test asserts nothing"
        );
        assert!(
            creds.copilot_token_file.is_none(),
            "GitHub egress must no longer capture a Copilot token"
        );
    }

    /// **S2.** A launch that wires nothing removes every stale guest
    /// placeholder — including Copilot's config key — while leaving
    /// user-authored rows (OpenCode's `zai`) alone. The Anthropic and OpenAI
    /// fixtures are the bodies `refresh_anthropic`/`refresh_openai` actually
    /// write (review B1), not arbitrary JSON, so the removal is proven to be
    /// *content-scoped* rather than path-scoped.
    #[test]
    fn the_stale_clearer_covers_every_provider_and_spares_user_rows() {
        let (_state_owner, state_dir) = owned_state_dir();
        let guest = GuestStateDir::open(&state_dir).unwrap();
        guest
            .atomic_write(
                Path::new("claude/.credentials.json"),
                format!(
                    r#"{{"claudeAiOauth":{{"accessToken":"{ANTHROPIC_ACCESS_PLACEHOLDER}"}}}}"#
                )
                .as_bytes(),
                0o600,
            )
            .unwrap();
        guest
            .atomic_write(
                Path::new("codex/auth.json"),
                format!(r#"{{"tokens":{{"access_token":"{OPENAI_ACCESS_PLACEHOLDER}"}}}}"#)
                    .as_bytes(),
                0o600,
            )
            .unwrap();
        guest
            .atomic_write(
                Path::new("copilot/config.json"),
                br#"{"trusted_folders":["/"],"github_token":"msb-copilot-placeholder-v2"}"#,
                0o600,
            )
            .unwrap();
        guest
            .atomic_write(
                Path::new("opencode/auth.json"),
                format!(
                    r#"{{"openai":{{"type":"oauth","access":"{OPENCODE_OPENAI_ACCESS_PLACEHOLDER}"}},"zai":{{"type":"api","key":"user"}}}}"#
                )
                .as_bytes(),
                0o600,
            )
            .unwrap();
        // Pi's merged provider document: our own entry, plus a row the user
        // authored in the guest — only ours may be removed.
        guest
            .atomic_write(
                Path::new("pi/agent/auth.json"),
                format!(
                    r#"{{"antigravity":{{"type":"oauth","access":"{ANTIGRAVITY_ACCESS_PLACEHOLDER}"}},"deepseek":{{"type":"api","key":"user"}}}}"#
                )
                .as_bytes(),
                0o600,
            )
            .unwrap();
        guest
            .atomic_write(
                Path::new(AGY_GUEST_TOKEN_PATH),
                br#"{"access_token":"msb-antigravity-placeholder-a-v1","refresh_token":"msb-antigravity-placeholder-r-v1","token_type":"Bearer","auth_method":"oauth-personal"}"#,
                0o600,
            )
            .unwrap();

        let creds = capture_with_empty_host(
            &state_dir,
            "/workspace/p",
            &provisioning(ProviderSet::default(), false),
        )
        .unwrap();

        assert!(
            !&state_dir.join("claude/.credentials.json").exists(),
            "stale Anthropic placeholder survived"
        );
        assert!(
            !&state_dir.join("codex/auth.json").exists(),
            "stale OpenAI placeholder survived"
        );
        let copilot: Value = serde_json::from_slice(
            &guest
                .read(Path::new("copilot/config.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(copilot.get("github_token").is_none(), "{copilot}");
        assert_eq!(copilot["trusted_folders"], serde_json::json!(["/"]));
        let opencode: Value = serde_json::from_slice(
            &guest
                .read(Path::new("opencode/auth.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(
            opencode.get("openai").is_none(),
            "our synthetic row survived"
        );
        assert_eq!(
            opencode["zai"],
            serde_json::json!({"type": "api", "key": "user"}),
            "a user-authored OpenCode row must be preserved"
        );
        let pi_auth: Value = serde_json::from_slice(
            &guest
                .read(Path::new("pi/agent/auth.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(
            pi_auth.get("antigravity").is_none(),
            "our Antigravity entry survived: {pi_auth}"
        );
        assert_eq!(
            pi_auth["deepseek"],
            serde_json::json!({"type": "api", "key": "user"}),
            "a user-authored Pi provider row must be preserved"
        );
        assert!(
            !&state_dir.join(AGY_GUEST_TOKEN_PATH).exists(),
            "stale agy placeholder survived"
        );
        assert_placeholder_invariant(&state_dir, &creds);
    }

    /// **S2b (review B1).** The clearer is content-scoped, not path-scoped: a
    /// **real** credential an in-guest login wrote into the writable state
    /// mount (`codex login`, a Claude OAuth flow) survives a launch that wires
    /// nothing. Before the B1 fix both files were deleted unconditionally, so
    /// this test failed.
    #[test]
    fn the_stale_clearer_spares_a_guest_authored_credential() {
        let (_state_owner, state_dir) = owned_state_dir();
        let guest = GuestStateDir::open(&state_dir).unwrap();
        guest
            .atomic_write(
                Path::new("claude/.credentials.json"),
                br#"{"claudeAiOauth":{"accessToken":"sk-ant-real-canary"}}"#,
                0o600,
            )
            .unwrap();
        guest
            .atomic_write(
                Path::new("codex/auth.json"),
                br#"{"tokens":{"access_token":"real-canary-token"}}"#,
                0o600,
            )
            .unwrap();
        guest
            .atomic_write(
                Path::new(AGY_GUEST_TOKEN_PATH),
                br#"{"access_token":"real-guest-agy-token","refresh_token":"real-guest-refresh","token_type":"Bearer","auth_method":"oauth-personal"}"#,
                0o600,
            )
            .unwrap();

        let creds = capture_with_empty_host(
            &state_dir,
            "/workspace/p",
            &provisioning(ProviderSet::default(), false),
        )
        .unwrap();
        assert!(creds.wired() == ProviderSet::default());

        let anthropic: Value = serde_json::from_slice(
            &guest
                .read(Path::new("claude/.credentials.json"))
                .unwrap()
                .expect("a guest-authored Claude credential must survive"),
        )
        .unwrap();
        assert_eq!(
            anthropic["claudeAiOauth"]["accessToken"],
            "sk-ant-real-canary"
        );
        let openai: Value = serde_json::from_slice(
            &guest
                .read(Path::new("codex/auth.json"))
                .unwrap()
                .expect("a guest-authored Codex credential must survive"),
        )
        .unwrap();
        assert_eq!(openai["tokens"]["access_token"], "real-canary-token");
        let agy: Value = serde_json::from_slice(
            &guest
                .read(Path::new(AGY_GUEST_TOKEN_PATH))
                .unwrap()
                .expect("a guest-authored agy token must survive"),
        )
        .unwrap();
        assert_eq!(agy["access_token"], "real-guest-agy-token");
        // The real credential is present (above) *and* no placeholder is: the
        // content-scoped helper now admits this scenario, where it previously
        // had to be skipped because file-presence read as "placeholder".
        assert_placeholder_invariant(&state_dir, &creds);
    }

    /// **S3.** A `shell`-shaped launch (all four provisioned) whose Copilot
    /// capture fails (no device-flow cache, `--no-git`) does not bail and
    /// exports no `COPILOT_GITHUB_TOKEN` — the invariant’s named scenario.
    #[test]
    fn a_shell_shaped_launch_whose_copilot_capture_fails_exports_nothing() {
        let (_state_owner, state_dir) = owned_state_dir();
        let all = ProviderSet::new(CredentialProvider::ALL);
        let creds =
            capture_with_empty_host(&state_dir, "/workspace/p", &provisioning(all, false)).unwrap();
        assert!(creds.copilot_token_file.is_none());
        let guest = GuestStateDir::open(&state_dir).unwrap();
        let copilot = guest.read(Path::new("copilot/config.json")).unwrap();
        if let Some(bytes) = copilot {
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert!(value.get("github_token").is_none(), "{value}");
        }
        let pairs = crate::credential_provider::provider_guest_env(
            crate::credential_provider::LaunchProviders {
                provisioned: all,
                wired: creds.wired(),
            },
        );
        assert!(pairs.is_empty(), "{pairs:?}");
        // Copilot is provisioned, not required: no hard bail.
        assert!(
            crate::credential_provider::missing_credential_error(CredentialProvider::Copilot)
                .is_some()
        );
        assert_placeholder_invariant(&state_dir, &creds);
    }

    /// **S5.** A `{OpencodeStatic}`-only launch does not bail, but does not
    /// produce an OpenCode sign-in either: `opencode-static`'s wiring needs
    /// `openai`'s capture, and neither is provisioned here. The prerequisite is
    /// explicit (ADR-0017) and pinned here.
    #[test]
    fn opencode_static_alone_needs_openai_and_does_not_bail() {
        let (_state_owner, state) = owned_state_dir();
        // An OpenAI-capable host, so a launch that *did* gate OpenAi capture
        // would wire OpenCode.
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::OpenAi,
            br#"{"tokens":{"access_token":"fake"}}"#.to_vec(),
        );
        let opencode_only = ProviderSet::new([CredentialProvider::OpencodeStatic]);
        let creds = capture_with_host(
            &state,
            "/workspace/p",
            &provisioning(opencode_only, false),
            &host,
        )
        .unwrap();
        assert!(creds.openai_token_file.is_none());
        assert!(
            creds.opencode_openai_access_token_file.is_none(),
            "opencode-static without OpenAi must not wire a sign-in"
        );
        // No hard bail exists for opencode-static.
        assert!(
            crate::credential_provider::missing_credential_error(
                CredentialProvider::OpencodeStatic
            )
            .is_none()
        );
        // The bypass file still exists (U1's `{OpencodeStatic}` row).
        assert!(state.join("opencode-config/opencode.json").exists());
        assert_placeholder_invariant(&state, &creds);
    }

    /// **S5b (#162).** Replacing a provider suppresses its *credential* facets
    /// and nothing else: the same provisioning set with and without
    /// `replaced = {provider}`, against one identical host fixture, differs in
    /// capture only.
    #[test]
    fn replacing_a_provider_suppresses_only_its_credential_facets() {
        for provider in CredentialProvider::ALL {
            let provisioned = ProviderSet::new([provider]);
            let plain = refresh_into_fresh_state(provisioned, ProviderSet::default());
            let replaced = refresh_into_fresh_state(provisioned, provisioned);

            assert!(
                replaced.creds.token_file(provider).is_none(),
                "{provider:?}"
            );
            assert!(!replaced.creds.wired().contains(provider), "{provider:?}");
            if provider == CredentialProvider::OpencodeStatic {
                assert!(
                    replaced.creds.opencode_api_token_files.is_empty(),
                    "a replaced opencode-static must drop its BYO rows"
                );
            }
            match provider {
                CredentialProvider::Anthropic => {
                    assert!(plain.creds.anthropic_token_file.is_some())
                }
                CredentialProvider::OpenAi => assert!(plain.creds.openai_token_file.is_some()),
                CredentialProvider::OpencodeStatic => {
                    assert!(!plain.creds.opencode_api_token_files.is_empty())
                }
                CredentialProvider::Copilot => assert!(plain.creds.copilot_token_file.is_some()),
                CredentialProvider::Antigravity => {
                    assert!(plain.creds.antigravity_token_file.is_some())
                }
            }
            assert_eq!(
                configuration_files(replaced.state.path()),
                configuration_files(plain.state.path()),
                "a replacement changed a configuration file: {provider:?}"
            );
        }
    }

    /// D11, fresh state dir: a replaced Copilot still gets its first-run trust
    /// configuration but no `github_token` placeholder.
    #[test]
    fn a_replaced_copilot_still_gets_its_trust_configuration() {
        let copilot = ProviderSet::new([CredentialProvider::Copilot]);
        let Refreshed { state, creds } = refresh_into_fresh_state(copilot, copilot);
        assert!(creds.copilot_token_file.is_none());
        let config: Value = serde_json::from_slice(
            &std::fs::read(state.path().join("copilot/config.json"))
                .expect("the trust config must be written"),
        )
        .unwrap();
        assert_eq!(config["trusted_folders"], serde_json::json!(["/"]));
        assert!(config.get("github_token").is_none(), "{config}");
    }

    /// D11, stale state dir: the placeholder an earlier un-replaced launch left
    /// is cleared while `trusted_folders` survives.
    #[test]
    fn a_replaced_copilot_keeps_trust_and_drops_a_stale_token() {
        let copilot = ProviderSet::new([CredentialProvider::Copilot]);
        let (_state_owner, state) = owned_state_dir();
        GuestStateDir::open(&state)
            .unwrap()
            .atomic_write(
                Path::new("copilot/config.json"),
                br#"{"trusted_folders":["/"],"github_token":"msb-copilot-placeholder-v2"}"#,
                0o600,
            )
            .unwrap();
        let creds = capture_with_host(
            &state,
            "/workspace/p",
            &provisioning_with_replaced(copilot, copilot, false),
            &in_memory_all_provider_host(),
        )
        .unwrap();
        assert!(creds.copilot_token_file.is_none());
        let config: Value =
            serde_json::from_slice(&std::fs::read(state.join("copilot/config.json")).unwrap())
                .unwrap();
        assert_eq!(config["trusted_folders"], serde_json::json!(["/"]));
        assert!(config.get("github_token").is_none(), "{config}");
    }

    /// D12: replacing `opencode-static` retires the OpenAI model pin instead of
    /// asserting one. With a BYO-only host the un-replaced launch already
    /// retires it, so the two files are byte-identical.
    #[test]
    fn a_replaced_opencode_retires_the_model_pin() {
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::OpencodeStatic,
            br#"{"zai":{"type":"api","key":"user-key"}}"#.to_vec(),
        );
        let opencode = ProviderSet::new([CredentialProvider::OpencodeStatic]);
        let plain =
            refresh_into_fresh_state_with_host(&host, opencode, ProviderSet::default(), false);
        let replaced = refresh_into_fresh_state_with_host(&host, opencode, opencode, false);

        let model_of = |state: &Path| {
            let text = std::fs::read_to_string(state.join("opencode-config/opencode.json"))
                .expect("the bypass config exists");
            serde_json::from_str::<Value>(&text).unwrap()
        };
        let plain_config = model_of(plain.state.path());
        let replaced_config = model_of(replaced.state.path());
        assert!(
            replaced_config.get("model").is_none(),
            "a replaced provider must retire the pin: {replaced_config}"
        );
        assert_eq!(replaced_config["autoupdate"], serde_json::json!(false));
        assert!(replaced_config.get("$schema").is_some());
        assert_eq!(plain_config, replaced_config, "the pin is the only facet");

        let guest = GuestStateDir::open(replaced.state.path()).unwrap();
        let auth: Value = serde_json::from_slice(
            &guest
                .read(Path::new("opencode/auth.json"))
                .unwrap()
                .unwrap_or_else(|| b"{}".to_vec()),
        )
        .unwrap();
        assert!(auth.get("openai").is_none(), "{auth}");
        assert!(replaced.creds.opencode_api_token_files.is_empty());
        for provider in OPENCODE_API_PROVIDERS {
            assert!(
                !opencode_api_token_path(replaced.state.path(), provider).exists(),
                "{}",
                provider.id
            );
        }
        assert!(!plain.creds.opencode_api_token_files.is_empty());
    }

    /// **N7/R2.** The same retirement, on the fixture that separates the two
    /// halves: an OpenAI-capable host, where the un-replaced launch pins
    /// `openai/gpt-5.5` and the replaced one does not.
    #[test]
    fn a_replaced_opencode_retires_the_pin_an_openai_capable_host_would_set() {
        let host = InMemoryHost::new()
            .with_host_credential(
                SingleLocationProvider::OpenAi,
                br#"{"tokens":{"access_token":"fake"}}"#.to_vec(),
            )
            .with_host_credential(SingleLocationProvider::OpencodeStatic, b"{}".to_vec());

        let provisioned = ProviderSet::new([
            CredentialProvider::OpenAi,
            CredentialProvider::OpencodeStatic,
        ]);
        let plain =
            refresh_into_fresh_state_with_host(&host, provisioned, ProviderSet::default(), false);
        let replaced = refresh_into_fresh_state_with_host(
            &host,
            provisioned,
            ProviderSet::new([CredentialProvider::OpencodeStatic]),
            false,
        );

        let model_of = |state: &Path| {
            serde_json::from_str::<Value>(
                &std::fs::read_to_string(state.join("opencode-config/opencode.json")).unwrap(),
            )
            .unwrap()
        };
        assert_eq!(
            model_of(plain.state.path())["model"],
            serde_json::json!("openai/gpt-5.5"),
            "the un-replaced launch must pin the model"
        );
        assert!(
            model_of(replaced.state.path()).get("model").is_none(),
            "a replaced provider must retire the pin even when the host has an OpenAI credential"
        );
    }

    /// D13: the OpenCode synthetic `openai` row is derived from the same
    /// captured host token as `openai` itself, so replacing `openai` drops it.
    #[test]
    fn a_replaced_openai_also_drops_opencodes_openai_row() {
        let provisioned = ProviderSet::new([
            CredentialProvider::OpenAi,
            CredentialProvider::OpencodeStatic,
        ]);
        let replaced = ProviderSet::new([CredentialProvider::OpenAi]);
        let Refreshed { state, creds } = refresh_into_fresh_state(provisioned, replaced);
        assert!(creds.openai_token_file.is_none());
        assert!(
            creds.opencode_openai_access_token_file.is_none(),
            "the synthetic OpenCode row needs the OpenAI capture"
        );
        let guest = GuestStateDir::open(state.path()).unwrap();
        let auth: Value = serde_json::from_slice(
            &guest
                .read(Path::new("opencode/auth.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(
            auth.get("openai").is_none(),
            "the OpenCode OpenAI row must follow the OpenAI capture: {auth}"
        );
    }

    /// **S6.** `clear_unwired_placeholders` is idempotent and creates nothing.
    #[test]
    fn clear_unwired_placeholders_is_idempotent_and_creates_nothing() {
        let (_state_owner, state) = owned_state_dir();
        for _ in 0..2 {
            let _ = capture_with_host(
                &state,
                "/workspace/p",
                &provisioning(ProviderSet::default(), false),
                &InMemoryHost::new(),
            )
            .unwrap();
        }
        assert!(!state.join("copilot/config.json").exists());
        assert!(!state.join("claude/.credentials.json").exists());
        assert!(!state.join("codex/auth.json").exists());
        let guest = GuestStateDir::open(&state).unwrap();
        let opencode: Value = serde_json::from_slice(
            &guest
                .read(Path::new("opencode/auth.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(opencode, serde_json::json!({}), "{opencode}");
    }

    /// **S7.** `snapshot_host_creds()` runs even when the provisioning set is
    /// empty.
    #[test]
    fn snapshot_host_creds_runs_with_an_empty_provisioning_set() {
        let snapshot = HostCredsSnapshot {
            claude: Some((PathBuf::from("/anchor"), "distinctive-hash".into())),
            ..HostCredsSnapshot::default()
        };
        let host = RecordingHost::new(InMemoryHost::new()).with_snapshot(snapshot);
        let (_state_owner, state) = owned_state_dir();
        let creds = capture_with_host(
            &state,
            "/workspace/p",
            &provisioning(ProviderSet::default(), false),
            &host,
        )
        .unwrap();
        assert_eq!(host.snapshot_calls(), 1);
        let snapshot = creds.snapshot.expect("the host snapshot must always run");
        assert!(
            snapshot.claude.is_some(),
            "the hash-only host snapshot is deliberately outside the provisioning gate"
        );
        assert!(!state.join("claude/.credentials.json").exists());
    }

    /// Every guest-visible placeholder keeps mode 0600 and the host secret dir
    /// stays 0700.
    #[test]
    fn captured_placeholders_are_mode_0600_and_the_secret_dir_is_0700() {
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let host = InMemoryHost::new()
            .with_anthropic_file(br#"{"claudeAiOauth":{"accessToken":"fake"}}"#.to_vec())
            .with_host_credential(
                SingleLocationProvider::OpenAi,
                br#"{"tokens":{"access_token":"fake"}}"#.to_vec(),
            )
            .with_host_credential(
                SingleLocationProvider::Copilot,
                br#"{"access_token":"fake"}"#.to_vec(),
            );
        let (_state_owner, state) = owned_state_dir();
        let all = ProviderSet::new(CredentialProvider::ALL);
        let creds =
            capture_with_host(&state, "/workspace/p", &provisioning(all, false), &host).unwrap();

        for relative in [
            "claude/.credentials.json",
            "codex/auth.json",
            "copilot/config.json",
            "opencode/auth.json",
        ] {
            assert_eq!(mode(&state.join(relative)), 0o600, "{relative}");
        }
        let secrets = host_secret_dir_path(&state);
        assert_eq!(mode(&secrets), 0o700, "host secret dir");
        for provider in ["anthropic", "openai", "copilot"] {
            assert_eq!(
                mode(&secrets.join(provider)),
                0o600,
                "host {provider} token"
            );
        }
        assert_placeholder_invariant(&state, &creds);
    }

    #[test]
    fn opencode_model_default_pins_when_requested_on_first_write() {
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        write_opencode_model_default(&guest, true).unwrap();
        assert_eq!(opencode_model_value(&guest)["model"], "openai/gpt-5.5");
    }

    #[test]
    fn opencode_model_default_preserves_user_override_while_pinning() {
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        guest
            .atomic_write(
                Path::new("opencode-config/opencode.json"),
                br#"{"model":"openai/gpt-5-turbo","extra":"user-data"}"#,
                0o644,
            )
            .unwrap();
        write_opencode_model_default(&guest, true).unwrap();
        let config = opencode_model_value(&guest);
        assert_eq!(
            config["model"], "openai/gpt-5-turbo",
            "user override survived"
        );
        assert_eq!(config["extra"], "user-data", "user-set field preserved");
    }

    #[test]
    fn opencode_model_default_retires_only_the_exact_stale_pin() {
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        guest
            .atomic_write(
                Path::new("opencode-config/opencode.json"),
                br#"{"model":"openai/gpt-5.5"}"#,
                0o644,
            )
            .unwrap();
        // Static GLM/Kimi keys are the only OpenCode credential wired
        // this launch: pin_openai_model=false must retire the stale
        // agent-vm default so OpenCode's own default takes over.
        write_opencode_model_default(&guest, false).unwrap();
        assert!(opencode_model_value(&guest).get("model").is_none());
    }

    #[test]
    fn opencode_model_default_preserves_non_stale_value_when_not_pinning() {
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        guest
            .atomic_write(
                Path::new("opencode-config/opencode.json"),
                br#"{"model":"anthropic/claude"}"#,
                0o644,
            )
            .unwrap();
        write_opencode_model_default(&guest, false).unwrap();
        assert_eq!(opencode_model_value(&guest)["model"], "anthropic/claude");
    }

    #[test]
    fn write_guest_gh_config_omits_user_section_when_identity_none() {
        let dir = tempfile::tempdir().unwrap();
        write_guest_gh_config(dir.path(), false, None).unwrap();
        let cfg = std::fs::read_to_string(dir.path().join("gitconfig")).unwrap();
        assert!(cfg.contains("[safe]"));
        assert!(
            !cfg.contains("[user]"),
            "no identity means no [user] section, so git refuses to commit \
             rather than mis-attribute (got: {cfg:?})"
        );
        // Make sure the legacy placeholder is *not* written anywhere.
        assert!(!cfg.contains("agent-vm@msb.local"));
    }

    #[test]
    fn write_guest_gh_config_writes_user_section_from_identity() {
        let dir = tempfile::tempdir().unwrap();
        let id = HostGitIdentity {
            name: "Evgeny Boger".into(),
            email: "boger@example.com".into(),
            gh_login: Some("evgeny-boger".into()),
        };
        write_guest_gh_config(dir.path(), true, Some(&id)).unwrap();
        let cfg = std::fs::read_to_string(dir.path().join("gitconfig")).unwrap();
        assert!(cfg.contains("name = Evgeny Boger"), "got: {cfg:?}");
        assert!(cfg.contains("email = boger@example.com"), "got: {cfg:?}");
        // Credential helper still wired up when has_gh_token=true.
        assert!(cfg.contains("credential \"https://github.com\""));

        let hosts = std::fs::read_to_string(dir.path().join("gh-config/hosts.yml")).unwrap();
        assert!(
            hosts.contains("user: evgeny-boger"),
            "hosts.yml user: should be the gh login, not the display name (got: {hosts:?})"
        );
    }

    #[test]
    fn write_guest_gh_config_hosts_yml_uses_placeholder_user_without_login() {
        // Host gitconfig fallback path: identity has no gh_login.
        // hosts.yml is only written when has_gh_token=true, so this
        // pairing is rare in practice but still legitimate.
        let dir = tempfile::tempdir().unwrap();
        let id = HostGitIdentity {
            name: "Some User".into(),
            email: "u@example.com".into(),
            gh_login: None,
        };
        write_guest_gh_config(dir.path(), true, Some(&id)).unwrap();
        let hosts = std::fs::read_to_string(dir.path().join("gh-config/hosts.yml")).unwrap();
        assert!(hosts.contains("user: agent-vm"), "got: {hosts:?}");
    }

    /// #507: capture writes the placeholder document into the Pi home the guest
    /// actually reads — the `:fork` data directory when one is mounted.
    #[test]
    fn antigravity_capture_writes_into_the_given_pi_home() {
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::Antigravity,
            br#"{"antigravity":{"type":"oauth","access":"fake","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#
                .to_vec(),
        );
        let (_state_owner, state) = owned_state_dir();
        let fork = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(fork.path().join("agent")).unwrap();
        std::fs::write(
            fork.path().join("agent/auth.json"),
            br#"{"deepseek":{"type":"api","key":"user"}}"#,
        )
        .unwrap();

        let creds = capture(
            &state,
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Antigravity]), false),
            Some(fork.path()),
            &host,
        )
        .unwrap();

        let token_file = creds
            .antigravity_token_file
            .as_ref()
            .expect("capture wrote a token file");
        assert_eq!(std::fs::read_to_string(token_file).unwrap(), "fake");
        assert!(token_file.starts_with(host_secret_dir_path(&state)));

        let written: Value =
            serde_json::from_slice(&std::fs::read(fork.path().join("agent/auth.json")).unwrap())
                .unwrap();
        assert_eq!(
            written["antigravity"]["access"], ANTIGRAVITY_ACCESS_PLACEHOLDER,
            "{written}"
        );
        assert_eq!(
            written["antigravity"]["refresh"], ANTIGRAVITY_REFRESH_PLACEHOLDER,
            "{written}"
        );
        assert_eq!(written["antigravity"]["expires"], 4102444800000i64);
        assert_eq!(written["antigravity"]["projectId"], "fake-project");
        assert_eq!(written["antigravity"]["type"], "oauth");
        assert_eq!(
            written["deepseek"],
            serde_json::json!({"type": "api", "key": "user"}),
            "the user's own provider row must survive"
        );
        assert!(!state.join("pi/agent/auth.json").exists());
        assert_placeholder_invariant(&state, &creds);

        let agy_path = state.join(AGY_GUEST_TOKEN_PATH);
        let agy_meta = std::fs::metadata(&agy_path).expect("agy placeholder exists");
        assert_eq!(agy_meta.permissions().mode() & 0o777, 0o600);
        let agy: Value = serde_json::from_slice(&std::fs::read(&agy_path).unwrap()).unwrap();
        assert_eq!(agy["access_token"], ANTIGRAVITY_ACCESS_PLACEHOLDER);
        assert_eq!(agy["refresh_token"], ANTIGRAVITY_REFRESH_PLACEHOLDER);
        assert_eq!(agy["token_type"], "Bearer");
        assert_eq!(agy["auth_method"], "oauth-personal");
        assert_eq!(agy["expiry"], "2100-01-01T00:00:00Z");
        assert!(agy.get("projectId").is_none(), "{agy}");
        assert!(agy.get("email").is_none(), "{agy}");
        assert_eq!(agy.as_object().unwrap().len(), 5);
    }

    #[test]
    fn antigravity_capture_omits_non_integer_host_expiry_and_metadata() {
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::Antigravity,
            br#"{"antigravity":{"type":"oauth","access":"fake","refresh":"fake-refresh","expires":"4102444800000","projectId":"fake-project","email":"user@example.com"}}"#
                .to_vec(),
        );
        let (_state_owner, state) = owned_state_dir();
        let creds = capture_with_host(
            &state,
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Antigravity]), false),
            &host,
        )
        .unwrap();
        assert!(creds.antigravity_token_file.is_some());
        let agy: Value =
            serde_json::from_slice(&std::fs::read(state.join(AGY_GUEST_TOKEN_PATH)).unwrap())
                .unwrap();
        assert!(agy.get("expiry").is_none(), "non-integer expiry: {agy}");
        assert!(agy.get("projectId").is_none(), "{agy}");
        assert!(agy.get("email").is_none(), "{agy}");
    }

    #[test]
    fn fork_pi_placeholder_io_refuses_symlinked_agent_and_agy_still_places() {
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::Antigravity,
            br#"{"antigravity":{"type":"oauth","access":"fake","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#
                .to_vec(),
        );
        let (_state_owner, state) = owned_state_dir();
        let fork = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let original = br#"{"deepseek":{"type":"api","key":"fork-keep-me"}}"#;
        std::fs::write(outside.path().join("auth.json"), original).unwrap();
        std::os::unix::fs::symlink(outside.path(), fork.path().join("agent")).unwrap();
        let creds = capture(
            &state,
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Antigravity]), false),
            Some(fork.path()),
            &host,
        )
        .unwrap();
        assert!(creds.antigravity_token_file.is_some());
        assert_eq!(
            std::fs::read(outside.path().join("auth.json")).unwrap(),
            original
        );
        assert_eq!(
            std::fs::read_to_string(antigravity_token_path(&state)).unwrap(),
            "fake"
        );
        assert_eq!(
            std::fs::read(state.join(AGY_GUEST_TOKEN_PATH))
                .ok()
                .map(
                    |bytes| serde_json::from_slice::<Value>(&bytes).unwrap()["access_token"]
                        .clone()
                ),
            Some(Value::String(ANTIGRAVITY_ACCESS_PLACEHOLDER.into()))
        );
    }

    #[test]
    fn replacing_antigravity_clears_preseeded_pi_and_agy_placeholders() {
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::Antigravity,
            br#"{"antigravity":{"type":"oauth","access":"fake","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#
                .to_vec(),
        );
        let (_state_owner, state) = owned_state_dir();
        let antigravity = ProviderSet::new([CredentialProvider::Antigravity]);
        let first = capture_with_host(
            &state,
            "/workspace/p",
            &provisioning_with_replaced(antigravity, ProviderSet::default(), false),
            &host,
        )
        .unwrap();
        assert!(first.antigravity_token_file.is_some());
        assert!(state.join(AGY_GUEST_TOKEN_PATH).exists());
        assert!(state.join("pi/agent/auth.json").exists());

        let replaced = capture_with_host(
            &state,
            "/workspace/p",
            &provisioning_with_replaced(antigravity, antigravity, false),
            &host,
        )
        .unwrap();
        assert!(replaced.antigravity_token_file.is_none());
        assert!(
            !state.join(AGY_GUEST_TOKEN_PATH).exists(),
            "preseeded agy placeholder must be cleared"
        );
        assert!(
            !state.join("pi/agent/auth.json").exists(),
            "preseeded Pi placeholder must be cleared"
        );
    }

    #[test]
    fn capture_from_in_memory_host_gets_every_provider_placeholder() {
        let (_state_owner, state) = owned_state_dir();
        let host = in_memory_all_provider_host();
        let all = ProviderSet::new(CredentialProvider::ALL);
        let creds = capture(
            &state,
            "/workspace/p",
            &provisioning(all, false),
            None,
            &host,
        )
        .unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        let mut token_paths = std::collections::BTreeSet::new();
        for (path, expected) in [
            (anthropic_token_path(&state), "ANTHROPIC-IN-MEMORY"),
            (openai_token_path(&state), "OPENAI-IN-MEMORY"),
            (copilot_token_path(&state), "COPILOT-IN-MEMORY"),
            (antigravity_token_path(&state), "ANTIGRAVITY-IN-MEMORY"),
        ] {
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                expected,
                "{}",
                path.display()
            );
            assert_eq!(mode(&path), 0o600, "{}", path.display());
            assert!(!path.starts_with(&state), "{}", path.display());
            token_paths.insert(path);
        }
        let openai_shared = creds
            .opencode_openai_access_token_file
            .as_ref()
            .expect("OpenCode OAuth row is wired");
        assert_eq!(
            openai_shared,
            &opencode_openai_token_path(&state),
            "OpenCode shares the OpenAI host token file"
        );
        token_paths.insert(openai_shared.clone());
        assert_eq!(creds.opencode_api_token_files.len(), 1);
        let (opencode_provider, opencode_path) = &creds.opencode_api_token_files[0];
        assert_eq!(opencode_provider.id, "zai");
        assert_eq!(
            std::fs::read_to_string(opencode_path).unwrap(),
            "OPENCODE-BYO-IN-MEMORY"
        );
        assert_eq!(mode(opencode_path), 0o600);
        assert!(!opencode_path.starts_with(&state));
        token_paths.insert(opencode_path.clone());
        assert_eq!(token_paths.len(), 5, "host token paths are distinct");
        assert_eq!(creds.wired(), all);

        for relative in [
            "claude/.credentials.json",
            "codex/auth.json",
            "copilot/config.json",
            "pi/agent/auth.json",
            "opencode/auth.json",
        ] {
            assert!(
                state.join(relative).exists(),
                "guest placeholder {relative} exists"
            );
        }
        assert!(state.join(AGY_GUEST_TOKEN_PATH).exists());

        let guest_json = |relative: &str| -> Value {
            serde_json::from_slice(&std::fs::read(state.join(relative)).unwrap()).unwrap()
        };
        let claude = guest_json("claude/.credentials.json");
        assert_eq!(
            claude["claudeAiOauth"]["accessToken"],
            ANTHROPIC_ACCESS_PLACEHOLDER
        );
        assert_eq!(
            claude["claudeAiOauth"]["refreshToken"],
            ANTHROPIC_REFRESH_PLACEHOLDER
        );
        assert_eq!(claude["claudeAiOauth"]["expiresAt"], 4_102_444_800_000i64);

        let codex = guest_json("codex/auth.json");
        assert_eq!(codex["tokens"]["access_token"], OPENAI_ACCESS_PLACEHOLDER);
        assert_eq!(codex["tokens"]["refresh_token"], OPENAI_REFRESH_PLACEHOLDER);
        assert_eq!(codex["tokens"]["id_token"], OPENAI_ID_PLACEHOLDER);

        let copilot = guest_json("copilot/config.json");
        assert_eq!(copilot["github_token"], COPILOT_TOKEN_PLACEHOLDER);

        let pi = guest_json("pi/agent/auth.json");
        assert_eq!(pi["antigravity"]["access"], ANTIGRAVITY_ACCESS_PLACEHOLDER);
        assert_eq!(
            pi["antigravity"]["refresh"],
            ANTIGRAVITY_REFRESH_PLACEHOLDER
        );
        assert_eq!(pi["antigravity"]["expires"], 4_102_444_800_000i64);

        let agy = guest_json(AGY_GUEST_TOKEN_PATH);
        assert_eq!(agy["access_token"], ANTIGRAVITY_ACCESS_PLACEHOLDER);
        assert_eq!(agy["refresh_token"], ANTIGRAVITY_REFRESH_PLACEHOLDER);

        let opencode = guest_json("opencode/auth.json");
        assert_eq!(
            opencode["openai"]["access"],
            OPENCODE_OPENAI_ACCESS_PLACEHOLDER
        );
        assert_eq!(opencode["zai"]["key"], opencode_provider.placeholder);

        let forbidden = [
            "ANTHROPIC-IN-MEMORY",
            "OPENAI-IN-MEMORY",
            "OPENAI-REFRESH-IN-MEMORY",
            "OPENAI-ID-IN-MEMORY",
            "OPENCODE-BYO-IN-MEMORY",
            "COPILOT-IN-MEMORY",
            "ANTIGRAVITY-IN-MEMORY",
        ];
        fn assert_tree_lacks(dir: &Path, needles: &[&str]) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    assert_tree_lacks(&path, needles);
                } else {
                    let bytes = std::fs::read(&path).unwrap();
                    let text = String::from_utf8_lossy(&bytes);
                    for needle in needles {
                        assert!(
                            !text.contains(needle),
                            "{} leaked host token bytes {needle}",
                            path.display()
                        );
                    }
                }
            }
        }
        assert_tree_lacks(&state, &forbidden);
    }

    #[test]
    fn capture_selects_the_fresher_anthropic_location_from_memory() {
        let host = InMemoryHost::new()
            .with_anthropic_file(
                br#"{"claudeAiOauth":{"accessToken":"FILE-STALE","expiresAt":1000}}"#.to_vec(),
            )
            .with_anthropic_keychain(
                br#"{"claudeAiOauth":{"accessToken":"KEYCHAIN-FRESH","expiresAt":9999999999000}}"#
                    .to_vec(),
            );
        let (_state_owner, state) = owned_state_dir();
        let creds = capture(
            &state,
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Anthropic]), false),
            None,
            &host,
        )
        .unwrap();
        let token = anthropic_token_path(&state);
        assert_eq!(creds.anthropic_token_file.as_deref(), Some(token.as_path()));
        assert_eq!(std::fs::read_to_string(&token).unwrap(), "KEYCHAIN-FRESH");
        let placeholder: Value =
            serde_json::from_slice(&std::fs::read(state.join("claude/.credentials.json")).unwrap())
                .unwrap();
        assert_eq!(
            placeholder["claudeAiOauth"]["accessToken"],
            ANTHROPIC_ACCESS_PLACEHOLDER
        );
        assert_eq!(
            placeholder["claudeAiOauth"]["expiresAt"],
            9_999_999_999_000i64
        );
    }

    #[test]
    fn capture_from_empty_in_memory_host_captures_nothing() {
        let host = InMemoryHost::new();
        let (_state_owner, state) = owned_state_dir();
        let all = ProviderSet::new(CredentialProvider::ALL);
        let creds = capture(
            &state,
            "/workspace/p",
            &provisioning(all, false),
            None,
            &host,
        )
        .unwrap();
        assert_eq!(creds.wired(), ProviderSet::default());
        for provider in CredentialProvider::ALL {
            assert!(creds.token_file(provider).is_none(), "{provider:?}");
        }
        assert!(creds.opencode_api_token_files.is_empty());
        for path in [
            anthropic_token_path(&state),
            openai_token_path(&state),
            gh_token_path(&state),
            copilot_token_path(&state),
            antigravity_token_path(&state),
        ] {
            assert!(!path.exists(), "{}", path.display());
        }
        for provider in OPENCODE_API_PROVIDERS {
            let path = opencode_api_token_path(&state, provider);
            assert!(!path.exists(), "{}", path.display());
        }
        let snapshot = creds.snapshot.expect("snapshot hook always runs");
        assert!(snapshot.claude.is_none());
        assert!(snapshot.codex.is_none());
        assert!(snapshot.opencode.is_none());

        for relative in [
            "claude/settings.json",
            "claude.json",
            "codex/config.toml",
            "opencode-config/opencode.json",
            "bash_history",
        ] {
            assert!(state.join(relative).exists(), "bypass config {relative}");
        }
        let guest = GuestStateDir::open(&state).unwrap();
        let auth: Value = serde_json::from_slice(
            &guest
                .read(Path::new("opencode/auth.json"))
                .unwrap()
                .expect("OpenCode auth.json is written unconditionally"),
        )
        .unwrap();
        assert_eq!(auth, serde_json::json!({}));
        for relative in [
            "claude/.credentials.json",
            "codex/auth.json",
            "copilot/config.json",
            "pi/agent/auth.json",
        ] {
            assert!(
                !state.join(relative).exists(),
                "managed placeholder {relative} must be absent"
            );
        }
        assert!(!state.join(AGY_GUEST_TOKEN_PATH).exists());
    }

    #[test]
    fn capture_records_exactly_one_snapshot_call_even_with_empty_provisioning() {
        let anchor = tempfile::tempdir().unwrap();
        let anchor_path = anchor.path().join("snapshot-anchor");
        let snapshot = HostCredsSnapshot {
            claude: Some((anchor_path.clone(), "distinctive-hash".into())),
            ..HostCredsSnapshot::default()
        };
        let host = RecordingHost::new(InMemoryHost::new()).with_snapshot(snapshot);
        let (_state_owner, state) = owned_state_dir();
        let creds = capture(
            &state,
            "/workspace/p",
            &provisioning(ProviderSet::default(), false),
            None,
            &host,
        )
        .unwrap();
        assert_eq!(host.snapshot_calls(), 1);
        assert_eq!(host.anthropic_reads(), 0);
        assert!(host.single_location_reads().is_empty());
        let recorded = creds.snapshot.expect("snapshot hook result is preserved");
        let (path, hash) = recorded.claude.expect("distinctive snapshot anchor");
        assert_eq!(path, anchor_path);
        assert_eq!(hash, "distinctive-hash");
    }

    #[test]
    fn capture_skips_capture_read_for_replaced_provider_but_keeps_bypass_config() {
        for provider in CredentialProvider::ALL {
            let host = RecordingHost::new(in_memory_all_provider_host());
            let (_state_owner, state) = owned_state_dir();
            let provisioned = ProviderSet::new([provider]);
            let creds = capture(
                &state,
                "/workspace/p",
                &provisioning_with_replaced(provisioned, provisioned, false),
                None,
                &host,
            )
            .unwrap();
            match provider {
                CredentialProvider::Anthropic => {
                    assert_eq!(host.anthropic_reads(), 0, "anthropic read skipped");
                    assert!(!anthropic_token_path(&state).exists());
                }
                CredentialProvider::OpenAi => {
                    assert!(
                        !host
                            .single_location_reads()
                            .contains(&SingleLocationProvider::OpenAi)
                    );
                    assert!(!openai_token_path(&state).exists());
                }
                CredentialProvider::OpencodeStatic => {
                    assert!(
                        !host
                            .single_location_reads()
                            .contains(&SingleLocationProvider::OpencodeStatic)
                    );
                    assert!(creds.opencode_api_token_files.is_empty());
                    for byo in OPENCODE_API_PROVIDERS {
                        let path = opencode_api_token_path(&state, byo);
                        assert!(!path.exists(), "{}", path.display());
                    }
                }
                CredentialProvider::Copilot => {
                    assert!(
                        !host
                            .single_location_reads()
                            .contains(&SingleLocationProvider::Copilot)
                    );
                    assert!(!copilot_token_path(&state).exists());
                }
                CredentialProvider::Antigravity => {
                    assert!(
                        !host
                            .single_location_reads()
                            .contains(&SingleLocationProvider::Antigravity)
                    );
                    assert!(!antigravity_token_path(&state).exists());
                }
            }
            assert!(creds.token_file(provider).is_none(), "{provider:?}");
            assert!(
                state.join("bash_history").exists(),
                "generic bypass remains for {provider:?}"
            );
            match provider {
                CredentialProvider::Anthropic => {
                    assert!(state.join("claude/settings.json").exists())
                }
                CredentialProvider::OpenAi => {
                    assert!(state.join("codex/config.toml").exists())
                }
                CredentialProvider::OpencodeStatic => {
                    assert!(state.join("opencode-config/opencode.json").exists())
                }
                CredentialProvider::Copilot => {
                    let config: Value = serde_json::from_slice(
                        &std::fs::read(state.join("copilot/config.json"))
                            .expect("copilot trust config remains"),
                    )
                    .unwrap();
                    assert_eq!(config["trusted_folders"], serde_json::json!(["/"]));
                    assert!(config.get("github_token").is_none(), "{config}");
                }
                CredentialProvider::Antigravity => {
                    assert!(!state.join("pi/agent/auth.json").exists());
                    assert!(!state.join(AGY_GUEST_TOKEN_PATH).exists());
                }
            }
        }
    }

    #[test]
    fn refresh_copilot_falls_back_to_a_temp_gh_token_file_without_subprocess() {
        let bin = tempfile::tempdir().unwrap();
        let gh_file = bin.path().join("gh-token");
        std::fs::write(&gh_file, "gho_temp_gh_token\n").unwrap();

        let (_state_owner, state) = owned_state_dir();
        std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
        let token_file = refresh_copilot(&state, Some(&gh_file), &InMemoryHost::new())
            .unwrap()
            .expect("absent in-memory cache falls back to the gh token file");
        assert_eq!(token_file, copilot_token_path(&state));
        assert_eq!(
            std::fs::read_to_string(&token_file).unwrap(),
            "gho_temp_gh_token"
        );

        let (_state_owner, state) = owned_state_dir();
        std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
        let host = InMemoryHost::new()
            .with_host_credential(SingleLocationProvider::Copilot, b"not valid json".to_vec());
        let token_file = refresh_copilot(&state, Some(&gh_file), &host)
            .unwrap()
            .expect("malformed in-memory cache falls back to the gh token file");
        assert_eq!(
            std::fs::read_to_string(&token_file).unwrap(),
            "gho_temp_gh_token"
        );
    }

    /// **U1.** `write_bypass_configs` writes exactly the bypass configs for
    /// the **provisioned** providers (plus the generic `bash_history`), and
    /// nothing else. The empty row proves the gate closes; the Copilot-owning
    /// row proves Copilot is deliberately absent: *both* halves of
    /// `copilot/config.json` (the `github_token` placeholder and the non-secret
    /// `trusted_folders`) are post-capture in [`capture`], so
    /// this pre-capture pass writes that file for no provisioning set.
    #[test]
    fn write_bypass_configs_follows_the_provisioning_set() {
        use CredentialProvider::*;
        let ctx = BypassContext {
            project_guest_path: "/workspace/p",
        };
        let claude_settings: (&str, Vec<u8>, u32) = (
            "claude/settings.json",
            br#"{"theme":"dark","hasCompletedOnboarding":true,"skipDangerousModePermissionPrompt":true,"effortLevel":"xhigh"}"#.to_vec(),
            0o644,
        );
        let claude_json: (&str, Vec<u8>, u32) = (
            "claude.json",
            br#"{"hasCompletedOnboarding":true,"bypassPermissionsModeAccepted":true,"projects":{"/workspace/p":{"hasTrustDialogAccepted":true,"hasCompletedProjectOnboarding":true,"history":[]}}}"#.to_vec(),
            0o644,
        );
        let codex_config: (&str, Vec<u8>, u32) = (
            "codex/config.toml",
            b"sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n".to_vec(),
            0o644,
        );
        let opencode_config: (&str, Vec<u8>, u32) = (
            "opencode-config/opencode.json",
            br#"{"$schema":"https://opencode.ai/config.json","model":"openai/gpt-5.5","autoupdate":false}"#.to_vec(),
            0o644,
        );
        // Type alias keeps the nested tuple out of clippy's `type_complexity`
        // lint, which the `--all-targets -D warnings` gate turns into an error.
        type GoldenFile = (&'static str, Vec<u8>, u32);
        let cases: [(Vec<CredentialProvider>, Vec<GoldenFile>); 5] = [
            (vec![], vec![]),
            (vec![OpenAi], vec![codex_config.clone()]),
            (
                vec![Anthropic],
                vec![claude_settings.clone(), claude_json.clone()],
            ),
            (vec![OpencodeStatic], vec![opencode_config.clone()]),
            (
                vec![Anthropic, OpenAi, OpencodeStatic, Copilot],
                vec![
                    claude_settings.clone(),
                    claude_json.clone(),
                    codex_config.clone(),
                    opencode_config.clone(),
                ],
            ),
        ];
        for (provisioned, files) in cases {
            let (state, guest) = guest();
            write_bypass_configs(&guest, &ctx, ProviderSet::new(provisioned.clone())).unwrap();
            let mut expected = files;
            expected.push(("bash_history", b"".to_vec(), 0o600));
            for (relative, bytes, mode) in &expected {
                let actual = guest
                    .read(Path::new(relative))
                    .unwrap()
                    .unwrap_or_else(|| panic!("{relative} must be written for {provisioned:?}"));
                assert_eq!(
                    &actual, bytes,
                    "bytes for {relative} changed ({provisioned:?})"
                );
                assert_eq!(
                    std::fs::metadata(state.path().join(relative))
                        .unwrap()
                        .permissions()
                        .mode()
                        & 0o777,
                    *mode,
                    "mode for {relative} changed ({provisioned:?})"
                );
            }
            assert_eq!(
                count_files(state.path()),
                expected.len(),
                "an unexpected file was written for {provisioned:?}"
            );
            // Copilot is deliberately absent from the pre-capture pass for
            // every provisioning set: neither half of `copilot/config.json` may
            // appear before capture is known, so a provisioned-but-uncaptured
            // (and unreplaced) Copilot writes nothing at all.
            assert!(
                !state.path().join("copilot/config.json").exists(),
                "write_bypass_configs must not write copilot/config.json for {provisioned:?}"
            );
        }
    }

    /// **U2.** Copilot's guest config is written by the trust-config writer
    /// ([`write_copilot_bypass`]) plus the placeholder writer
    /// ([`write_copilot_guest_token`]), carries the placeholder at 0600, and
    /// its placeholder is removed again when a later launch does not wire
    /// Copilot — without disturbing keys we do not own.
    #[test]
    fn copilot_guest_config_round_trips_and_clears_only_our_placeholder() {
        let (state, guest) = guest();
        write_copilot_bypass(&guest).unwrap();
        write_copilot_guest_token(&guest).unwrap();
        let bytes = guest
            .read(Path::new("copilot/config.json"))
            .unwrap()
            .expect("copilot/config.json must be written");
        assert_eq!(
            bytes,
            br#"{"trusted_folders":["/"],"github_token":"msb-copilot-placeholder-v2"}"#
        );
        assert_eq!(
            std::fs::metadata(state.path().join("copilot/config.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        crate::secrets::clear_copilot_guest_token(&guest).unwrap();
        let config: serde_json::Value = serde_json::from_slice(
            &guest
                .read(Path::new("copilot/config.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(config.get("github_token").is_none(), "{config}");
        assert_eq!(config["trusted_folders"], serde_json::json!(["/"]));

        // Idempotent.
        crate::secrets::clear_copilot_guest_token(&guest).unwrap();

        // A fresh guest creates nothing.
        let (fresh_state, fresh_guest) = self::guest();
        crate::secrets::clear_copilot_guest_token(&fresh_guest).unwrap();
        assert!(!fresh_state.path().join("copilot").exists());

        // Asymmetric boundary: a real user value is left untouched.
        let (_seed_state, seeded) = self::guest();
        seeded
            .atomic_write(
                Path::new("copilot/config.json"),
                br#"{"github_token":"ghu_real_user_value"}"#,
                0o600,
            )
            .unwrap();
        crate::secrets::clear_copilot_guest_token(&seeded).unwrap();
        let config: serde_json::Value = serde_json::from_slice(
            &seeded
                .read(Path::new("copilot/config.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(config["github_token"], "ghu_real_user_value");
    }

    #[test]
    fn notice_git_identity_renders_login_suffix_or_none() {
        assert_eq!(
            git_identity_notice(Some(&crate::secrets::HostGitIdentity {
                name: "Ada".to_string(),
                email: "ada@x".to_string(),
                gh_login: Some("ada".to_string()),
            })),
            "==> Git author identity: Ada <ada@x> (gh:ada)"
        );
        assert_eq!(
            git_identity_notice(Some(&crate::secrets::HostGitIdentity {
                name: "Ada".to_string(),
                email: "ada@x".to_string(),
                gh_login: None,
            })),
            "==> Git author identity: Ada <ada@x>"
        );
        assert_eq!(
            git_identity_notice(None),
            "==> Git author identity: <none> (gh not logged in and no host gitconfig \
             user.name/email; in-VM `git commit` will refuse until you set one)"
        );
    }

    #[test]
    fn notice_creds_lists_captured_providers_or_reports_none() {
        use std::path::PathBuf;

        assert_eq!(
            creds_notice(&CredsState::default()),
            "==> Agent credentials: <none> (no host logins found)"
        );
        // Order is the fixed display order, not the order the fields were
        // populated in, so the line reads the same launch to launch.
        assert_eq!(
            creds_notice(&CredsState {
                gh_token_file: Some(PathBuf::from("/s/gh")),
                anthropic_token_file: Some(PathBuf::from("/s/anthropic")),
                ..CredsState::default()
            }),
            "==> Agent credentials: claude, gh"
        );
    }
}
