//! Shared host-rooted credential primitives: paths and locks, placeholder
//! kernels, and low-level per-provider capture helpers. The launch transaction
//! that orders them (bypass configs, capture, notices, snapshot guard) lives in
//! `launch_credentials::provisioning`.
//!
//! Placeholder and host constants are re-exported from `credential_provider`,
//! the single source of provider metadata; they remain stable per-version so
//! credentials JSON written by a prior invocation is still valid for the
//! current one. The same host-only token files are rewritten by the hook's
//! private OAuth-refresh module when an in-VM agent refreshes.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::Value;
use vstd::prelude::*;

use crate::credential_provider::{CredentialProvider, ProviderSet};
use crate::defaults::CHROME_MCP_WRAPPER_PATH;
use crate::host_credential;
#[cfg(test)]
use crate::host_environment::InMemoryHost;
#[cfg(test)]
use crate::host_environment::SystemHost;
use crate::host_environment::{
    HostCredentialLocation, HostCredentialReadError, HostEnvironment, SingleLocationProvider,
};
pub use crate::host_identity::{HostGitIdentity, verify_snapshot};
#[cfg(test)]
use crate::host_identity::{hash_file, is_config_safe, is_valid_gh_login, parse_gh_user_json};
use crate::host_paths::{
    GuestStateDir, MAX_HOST_CREDENTIAL_FILE_BYTES, atomic_write, read_bounded_regular_file,
};

// Re-exported from `credential_provider`, the single source of provider metadata.
pub use crate::credential_provider::{
    ANTHROPIC_ACCESS_PLACEHOLDER, ANTHROPIC_REFRESH_PLACEHOLDER, ANTIGRAVITY_ACCESS_PLACEHOLDER,
    ANTIGRAVITY_REFRESH_PLACEHOLDER, ANTIGRAVITY_WEB_HOST, COPILOT_TOKEN_PLACEHOLDER,
    GH_TOKEN_PLACEHOLDER, GITHUB_API_HOST, GITHUB_CODELOAD_HOST, GITHUB_HOST, GITHUB_OBJECTS_HOST,
    GITHUB_RAW_HOST, OPENAI_ACCESS_PLACEHOLDER, OPENAI_ID_PLACEHOLDER, OPENAI_REFRESH_PLACEHOLDER,
    OPENCODE_API_PROVIDERS, OPENCODE_OPENAI_ACCESS_PLACEHOLDER,
    OPENCODE_OPENAI_REFRESH_PLACEHOLDER, OpencodeApiProvider,
};
#[cfg(test)]
pub use crate::credential_provider::{
    ANTHROPIC_OAUTH_HOST, ANTHROPIC_OAUTH_TOKEN_PATH, ANTIGRAVITY_OAUTH_HOST,
    ANTIGRAVITY_OAUTH_TOKEN_PATH, OPENAI_OAUTH_HOST, OPENAI_OAUTH_TOKEN_PATH,
};

pub const ALL_PLACEHOLDERS: &[&str] = &[
    ANTHROPIC_ACCESS_PLACEHOLDER,
    ANTHROPIC_REFRESH_PLACEHOLDER,
    OPENAI_ACCESS_PLACEHOLDER,
    OPENAI_REFRESH_PLACEHOLDER,
    OPENAI_ID_PLACEHOLDER,
    OPENCODE_OPENAI_ACCESS_PLACEHOLDER,
    OPENCODE_OPENAI_REFRESH_PLACEHOLDER,
    GH_TOKEN_PLACEHOLDER,
    COPILOT_TOKEN_PLACEHOLDER,
    ANTIGRAVITY_ACCESS_PLACEHOLDER,
    ANTIGRAVITY_REFRESH_PLACEHOLDER,
    // The #161 credential sentinel: a guest tool that saves what agent-vm put
    // in its owned variable must not be reported as an unshielded credential.
    // Reused from its one definition rather than re-spelled.
    crate::credential_yaml::SENTINEL_ENV_VALUE,
    "msb-zai-placeholder-k-v1",
    "msb-zai-coding-placeholder-k-v1",
    "msb-zhipuai-placeholder-k-v1",
    "msb-zhipuai-coding-placeholder-k-v1",
    "msb-kimi-coding-placeholder-k-v1",
    "msb-moonshot-placeholder-k-v1",
    "msb-moonshot-cn-placeholder-k-v1",
];

verus! {

/// The exact-placeholder kernel: whole-value byte equality, and nothing else.
///
/// A copied placeholder is not a secret, so it may stay quiet; a prefix,
/// suffix, substring, or placeholder-embedded value is *not* equal and
/// therefore is not treated as a placeholder. Byte-level because that is the
/// pure decision; the `&str` → bytes measurement is the trusted adapter
/// ([`is_known_placeholder`]).
pub(crate) fn exact_bytes_equal(a: &[u8], b: &[u8]) -> (result: bool)
    ensures result == (a@ =~= b@),
{
    let alen = a.len();
    let blen = b.len();
    assert(alen == a@.len());
    assert(blen == b@.len());
    if alen != blen {
        assert(a@ != b@);
        return false;
    }
    let mut i: usize = 0;
    while i < alen
        invariant
            i <= alen,
            alen == blen,
            alen == a@.len(),
            blen == b@.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases alen - i,
    {
        if a[i] != b[i] {
            assert(a@ != b@);
            return false;
        }
        i += 1;
    }
    assert(forall|j: int| 0 <= j < alen ==> a@[j] == b@[j]);
    assert(a@ =~= b@);
    true
}

/// The capture decision: agent-vm acquires a provider's host credential iff
/// this launch provisions it and no same-named YAML authorization replaced it
/// (#162). Stated as bools so the proof is about the decision, not the bitset.
///
/// The second `ensures` clause is the one that matters: *a replaced provider is
/// never captured*, which is what keeps the ADR-0017 placeholder invariant true
/// (no placeholder without a substitution entry, and no substitution entry
/// without a captured token).
///
/// Stated plainly, as ADR-0018's *verified surface* does for its
/// restated-comparison rows: the exec body restates this spec, so what is proved
/// is that the decision **is** `provisioned && !replaced` — **not** that the
/// facets downstream of capture are wired correctly. Those rest on
/// the session's wired state (`launch_credentials::provisioning::CredsState`)
/// being derived from `token_file(p).is_some()`, on
/// [`clear_unwired_placeholders`], on `launch_credentials::injection::Plan::new`'s
/// `(proxy_secret, token_file)` match and on `provider_guest_env`, none of which
/// is verified. The contract is real but narrow: it pins the capture gate, and
/// the facets are trusted.
pub(crate) fn capture_decision(provisioned: bool, replaced: bool) -> (capture: bool)
    ensures
        capture == (provisioned && !replaced),
        replaced ==> !capture,
        !provisioned ==> !capture,
{
    provisioned && !replaced
}

} // verus!

/// Whether `value` is *exactly* one of agent-vm's known placeholder constants
/// — whole-value equality, never a prefix/substring/reg-exp match, and never a
/// lookup in a live substitution set. A copied known placeholder is not a
/// secret even when it is not wired into this launch, so quiet reporting here
/// does not assert that requests authenticate.
///
/// Trusted adapter for [`exact_bytes_equal`]: the `&str` → bytes measurement
/// and the inventory iteration are outside the proof.
pub(crate) fn is_known_placeholder(value: &str) -> bool {
    ALL_PLACEHOLDERS
        .iter()
        .any(|placeholder| exact_bytes_equal(value.as_bytes(), placeholder.as_bytes()))
}

/// Guest-visible agy file-storage token, relative to the state root. The
/// shipped template passes `--gemini_dir=/agent-vm-state/home/.gemini`, which
/// maps agy's token directory back to this same host path in both modes.
pub(crate) const AGY_GUEST_TOKEN_PATH: &str =
    "home/.gemini/antigravity-cli/antigravity-oauth-token";
const AGY_AUTH_METHOD_PERSONAL: &str = "oauth-personal";
const AGY_TOKEN_TYPE_BEARER: &str = "Bearer";

/// Pi `auth.json` beneath the opened guest state root (`<state>/pi`).
const PI_GUEST_AUTH_PATH: &str = "pi/agent/auth.json";
/// Pi `auth.json` beneath an admitted fork/writable Pi-home root.
const PI_HOST_AUTH_PATH: &str = "agent/auth.json";

/// Host-only directory holding the real access-token files the proxy
/// re-reads via `SecretSource::File`.
///
/// **Must live outside `state_dir`.** The launcher bind-mounts
/// `state_dir` into the guest at `/agent-vm-state` (a single mount, to
/// stay under libkrun's virtio-IRQ cap), so anything written *under*
/// `state_dir` is readable from inside the VM — a `cat
/// /agent-vm-state/tokens/anthropic` would hand the in-VM agent the
/// host's real token and defeat the entire point of Phase 3/4. The
/// microsandbox proxy reads these files on the *host* side, so they
/// never need to be mounted; we keep them in a sibling `<hash>.secrets/`
/// directory that is never bind-mounted anywhere.
pub(crate) fn host_secret_dir_path(state_dir: &Path) -> PathBuf {
    let name = state_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("default");
    let parent = state_dir.parent().unwrap_or(state_dir);
    parent.join(format!("{name}.secrets"))
}

pub(crate) fn ensure_host_secret_dir(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("host secret path has no parent"))?;
    std::fs::create_dir_all(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(crate) fn attempt_stamp_path_for(state_dir: &Path, provider: &str) -> PathBuf {
    host_secret_dir_path(state_dir).join(format!(".refresh.{provider}.stamp"))
}

/// Per-project location of the token file the proxy re-reads. Lives in
/// the host-only [`host_secret_dir_path`], never inside the guest mount.
pub fn anthropic_token_path(state_dir: &Path) -> PathBuf {
    host_secret_dir_path(state_dir).join("anthropic")
}

pub fn openai_token_path(state_dir: &Path) -> PathBuf {
    host_secret_dir_path(state_dir).join("openai")
}

pub fn antigravity_token_path(state_dir: &Path) -> PathBuf {
    host_secret_dir_path(state_dir).join("antigravity")
}

pub fn gh_token_path(state_dir: &Path) -> PathBuf {
    host_secret_dir_path(state_dir).join("gh")
}

/// Per-provider advisory lock file serializing host-side OAuth refreshes
/// for one provider within a single project. The in-VM agent's
/// `_intercept-hook` acquires an exclusive `flock` on this path before
/// spawning a host `claude -p` / `codex exec` to drive a token rotation,
/// so two racing in-guest refreshes of the *same* provider don't each
/// launch their own host CLI.
///
/// Keyed per provider (`name` is e.g. [`REFRESH_LOCK_ANTHROPIC`]) so a
/// concurrent Anthropic and OpenAI in-guest refresh don't serialize
/// against each other — they rotate independent host credential files
/// and write distinct token files, so there is no shared state to guard
/// across providers. Lives in the host-only [`host_secret_dir_path`] (never
/// bind-mounted into the guest), alongside the token files the refresh
/// rewrites.
///
/// Note: the launcher's `launch_credentials::provisioning::capture` uses a *different*, single shared
/// lock ([`ProjectLock`] with [`REFRESH_LOCK_PROJECT`]) because it does
/// read-modify-write on per-project state files shared across all
/// providers (`claude.json`, `claude/settings.json`,
/// `opencode-config/opencode.json`), so its critical section genuinely
/// spans every provider.
pub fn refresh_lock_path_for(state_dir: &Path, name: &str) -> PathBuf {
    host_secret_dir_path(state_dir).join(name)
}

/// Lock basename for the Anthropic in-guest refresh single-flight.
pub const REFRESH_LOCK_ANTHROPIC: &str = ".refresh.anthropic.lock";
/// Lock basename for the OpenAI in-guest refresh single-flight.
pub const REFRESH_LOCK_OPENAI: &str = ".refresh.openai.lock";
/// Lock basename for the Antigravity in-guest refresh single-flight.
pub const REFRESH_LOCK_ANTIGRAVITY: &str = ".refresh.antigravity.lock";
/// Lock basename for the launcher's per-project guest-state read-modify-write
/// transactions (see `launch_credentials::provisioning::capture`).
pub(crate) const REFRESH_LOCK_PROJECT: &str = ".refresh.project.lock";

pub(crate) fn with_provider_lock<T>(
    state_dir: &Path,
    name: &str,
    work: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let _lock = ProjectLock::acquire(state_dir, name)?;
    work()
}

#[cfg(test)]
mod refresh_lock_tests {
    use super::*;

    #[test]
    fn per_provider_lock_paths_are_distinct_and_in_secret_dir() {
        let state = Path::new("/home/u/.cache/agent-vm/abc123");
        let anthropic = refresh_lock_path_for(state, REFRESH_LOCK_ANTHROPIC);
        let openai = refresh_lock_path_for(state, REFRESH_LOCK_OPENAI);
        // Two providers must not share a lock file.
        assert_ne!(anthropic, openai);
        // Expected concrete paths in the sibling `<name>.secrets/` dir.
        assert_eq!(
            anthropic,
            Path::new("/home/u/.cache/agent-vm/abc123.secrets/.refresh.anthropic.lock")
        );
        assert_eq!(
            openai,
            Path::new("/home/u/.cache/agent-vm/abc123.secrets/.refresh.openai.lock")
        );
        // Both live in the host-only secrets dir, never under state_dir
        // (which is bind-mounted into the guest).
        assert_eq!(anthropic.parent(), anthropic_token_path(state).parent());
        assert_eq!(openai.parent(), anthropic_token_path(state).parent());
        assert!(!anthropic.starts_with(state));
        assert!(!openai.starts_with(state));
    }
}

/// Per-project location of the Copilot token file the proxy re-reads.
/// Lives in the host-only [`host_secret_dir_path`], never inside the guest
/// mount (it holds the real GitHub OAuth token).
pub fn copilot_token_path(state_dir: &Path) -> PathBuf {
    host_secret_dir_path(state_dir).join("copilot")
}

/// OpenCode reuses the same OpenAI access token file: both Codex and
/// OpenCode hit api.openai.com / chatgpt.com and the proxy substitutes
/// each provider's distinct placeholder string for the same real
/// bearer. Same file, two registered placeholders.
pub fn opencode_openai_token_path(state_dir: &Path) -> PathBuf {
    openai_token_path(state_dir)
}

/// What this launch provisions. `github_egress` is orthogonal to the tool
/// (`--no-git` / detected repos) and deliberately does not feed capture.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CredentialProvisioning {
    pub(crate) provisioned: ProviderSet,
    /// Built-ins a same-named `credentials.yaml` authorization replaced for
    /// this launch (#162). Subtracted from **capture** only: the bypass
    /// configs, the guest-HOME links and the eager state dirs are this
    /// provider's *configuration and persistence*, which a credential
    /// authorization does not speak for (AC2).
    ///
    /// `replaced ⊆ provisioned` by construction (`config.rs:300-327`).
    pub(crate) replaced: ProviderSet,
    pub(crate) github_egress: bool,
}

impl CredentialProvisioning {
    /// Whether this launch acquires `provider`'s host credential. The one
    /// predicate every capture gate reads. Trusted adapter for the verified
    /// [`capture_decision`] below: the two `ProviderSet::contains` measurements
    /// are outside the proof (ADR-0018 §"extract the decision, not the I/O").
    pub(crate) fn captures(&self, provider: CredentialProvider) -> bool {
        capture_decision(
            self.provisioned.contains(provider),
            self.replaced.contains(provider),
        )
    }
}

/// Test-only default entry point using [`SystemHost`]. Production passes its
/// [`HostEnvironment`] through [`discover_host_git_identity_with`].
#[cfg(test)]
pub fn discover_host_git_identity() -> Option<HostGitIdentity> {
    discover_host_git_identity_with(&SystemHost)
}

/// Discover the host git identity with the host facts supplied by `host`.
/// The no-argument `discover_host_git_identity` wrapper is test-only.
pub fn discover_host_git_identity_with(host: &dyn HostEnvironment) -> Option<HostGitIdentity> {
    host.host_git_identity()
}

/// Capture `gh auth token` from the host into a 0600 file under
/// `<state>.secrets/gh`. Returns `None` if `gh` isn't installed or the
/// user isn't logged in. The proxy substitutes `GH_TOKEN_PLACEHOLDER`
/// for this file's content on outbound GitHub traffic.
pub(crate) fn refresh_gh(state_dir: &Path) -> Result<Option<PathBuf>> {
    let out = std::process::Command::new("gh")
        .args(["auth", "token"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output();
    let out = match out {
        Ok(o) => o,
        // gh not on PATH — fine, just skip
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("running `gh auth token`"),
    };
    if !out.status.success() {
        // Most likely "not logged in" — non-fatal.
        return Ok(None);
    }
    let token = String::from_utf8(out.stdout).context("`gh auth token` output is not UTF-8")?;
    let token = token.trim();
    if token.is_empty() {
        return Ok(None);
    }
    let token_file = gh_token_path(state_dir);
    atomic_write(&token_file, token.as_bytes(), 0o600)?;
    Ok(Some(token_file))
}

/// Parse the original Bash agent-vm's Copilot token cache file. The
/// cache is JSON `{"access_token": "<gho_…>"}` (see
/// `copilot_token.py`); return the non-empty `access_token` string.
/// Split out so it can be unit-tested without touching `$HOME`.
fn extract_copilot_token(raw: &str) -> Option<String> {
    let json: Value = serde_json::from_str(raw).ok()?;
    let tok = json.get("access_token").and_then(|v| v.as_str())?.trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

/// Capture the host's GitHub Copilot token into a 0600 file under
/// `<state>.secrets/copilot`. The proxy substitutes
/// [`COPILOT_TOKEN_PLACEHOLDER`] for this file's content on outbound
/// traffic to the Copilot API.
///
/// Two sources, in priority order:
///  1. The device-flow cache the original Bash agent-vm wrote at
///     `~/.cache/claude-vm/copilot-token.json` (JSON
///     `{"access_token": …}`). Reusing it means an existing host
///     Copilot login is honoured without re-running the OAuth device
///     flow inside this Rust launcher.
///  2. The `gh auth token` we already captured this launch
///     (`gh_token_file`). A gh user OAuth token carries the Copilot
///     scope for accounts with a Copilot seat, so it works against
///     `api.githubcopilot.com`.
///
/// Returns `None` (non-fatal) when neither source yields a token —
/// Copilot is then simply unavailable in the guest, same as the
/// original's "could not obtain Copilot token" warning.
pub(crate) fn refresh_copilot(
    state_dir: &Path,
    gh_token_file: Option<&Path>,
    host: &dyn HostEnvironment,
) -> Result<Option<PathBuf>> {
    // 1. Device-flow cache from the original Bash agent-vm.
    let read = host.read_single_location_host_credential(SingleLocationProvider::Copilot);
    let location = read.location;
    let cache_outcome: Result<Option<String>> = match read.outcome {
        Ok(bytes) => String::from_utf8(bytes)
            .context("Copilot cache is not UTF-8")
            .map(|raw| extract_copilot_token(&raw)),
        Err(HostCredentialReadError::NoLocation | HostCredentialReadError::FailedGone(_)) => {
            Ok(None)
        }
        Err(HostCredentialReadError::Failed(error)) => Err(error),
    };
    match cache_outcome {
        Ok(Some(token)) => {
            let token_file = copilot_token_path(state_dir);
            atomic_write(&token_file, token.as_bytes(), 0o600)?;
            return Ok(Some(token_file));
        }
        // Present but unparseable/empty, or no cache location → gh.
        Ok(None) => {}
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", location_display(&location)));
        }
    }

    // 2. Fall back to the gh token captured this launch.
    if let Some(gh_file) = gh_token_file {
        let token = String::from_utf8(read_bounded_regular_file(
            gh_file,
            MAX_HOST_CREDENTIAL_FILE_BYTES,
        )?)
        .with_context(|| format!("reading {}", gh_file.display()))?;
        let token = token.trim();
        if !token.is_empty() {
            let token_file = copilot_token_path(state_dir);
            atomic_write(&token_file, token.as_bytes(), 0o600)?;
            return Ok(Some(token_file));
        }
    }

    Ok(None)
}

fn location_display(location: &HostCredentialLocation) -> String {
    match location {
        HostCredentialLocation::Path(path) => path.display().to_string(),
        HostCredentialLocation::Unnamed(label) => (*label).to_owned(),
    }
}

fn location_one_line(location: &HostCredentialLocation) -> String {
    match location {
        HostCredentialLocation::Path(path) => crate::one_line::path(path).to_string(),
        HostCredentialLocation::Unnamed(label) => (*label).to_owned(),
    }
}

/// Drop a `github_token` placeholder left by an earlier launch that *did* wire
/// Copilot, when this launch did not. The guest state dir persists across
/// launches; the proxy's substitution entry does not, so leaving it would send
/// `Bearer msb-copilot-placeholder-v2` verbatim to the Copilot API.
///
/// Only *our* placeholder is removed, and only that key — a user may have
/// added keys, and `trusted_folders` is harmless furniture (same rule as
/// OpenCode's user-authored `auth.json` rows).
pub(crate) fn clear_copilot_guest_token(guest: &GuestStateDir) -> Result<()> {
    let relative = Path::new("copilot/config.json");
    let mut config = read_guest_json_object(guest, relative);
    if config.get("github_token").and_then(Value::as_str) != Some(COPILOT_TOKEN_PLACEHOLDER) {
        return Ok(());
    }
    config.remove("github_token");
    guest.atomic_write(
        relative,
        &serde_json::to_vec(&Value::Object(config))?,
        0o600,
    )
}

/// True when guest JSON at `relative` holds `placeholder` at `pointer`.
/// Unreadable, absent, non-JSON, or differently-shaped content is *not* ours.
pub(crate) fn guest_json_holds(
    guest: &GuestStateDir,
    relative: &Path,
    pointer: &str,
    placeholder: &str,
) -> bool {
    let Ok(Some(raw)) = guest.read(relative) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<Value>(&raw) else {
        return false;
    };
    value.pointer(pointer).and_then(Value::as_str) == Some(placeholder)
}

/// Remove `claude/.credentials.json` only when it holds *our* placeholder.
///
/// The state dir is bind-mounted writable into the guest and persists across
/// launches, so an in-guest Claude OAuth login can leave a **real** credential
/// at this path. A launch that does not wire Anthropic must not delete it —
/// only the body [`refresh_anthropic`] authored is cleared, exactly as the
/// Copilot and OpenCode clearers scope on their own placeholder.
fn clear_stale_anthropic_placeholder(guest: &GuestStateDir) -> Result<()> {
    let relative = Path::new("claude/.credentials.json");
    if guest_json_holds(
        guest,
        relative,
        "/claudeAiOauth/accessToken",
        ANTHROPIC_ACCESS_PLACEHOLDER,
    ) {
        guest.remove_file(relative)?;
    }
    Ok(())
}

/// Remove `codex/auth.json` only when it holds *our* placeholder.
///
/// Same hazard and same rule as [`clear_stale_anthropic_placeholder`]: an
/// in-guest `codex login` writes a real credential to `$CODEX_HOME/auth.json`
/// (which lives in the writable state mount), and it must survive a launch that
/// wires no OpenAI. [`refresh_openai`] writes the placeholder either into
/// `tokens.access_token` (the ChatGPT OAuth shape) or at `OPENAI_API_KEY` (the
/// API-key shape), so both are checked.
fn clear_stale_openai_placeholder(guest: &GuestStateDir) -> Result<()> {
    let relative = Path::new("codex/auth.json");
    let ours = guest_json_holds(
        guest,
        relative,
        "/tokens/access_token",
        OPENAI_ACCESS_PLACEHOLDER,
    ) || guest_json_holds(
        guest,
        relative,
        "/OPENAI_API_KEY",
        OPENAI_ACCESS_PLACEHOLDER,
    );
    if ours {
        guest.remove_file(relative)?;
    }
    Ok(())
}

/// Remove every guest-visible placeholder this launch did not wire.
///
/// The guest state dir persists across launches, but the proxy's substitution
/// entry does not: it is rebuilt per launch from the session's private
/// `CredsState`. A stale
/// placeholder plus an unwired provider therefore means the guest sends the
/// literal placeholder as a bearer — the in-guest agent looks signed in until
/// every request 401s, and the obvious next move (`/login` in the guest) is
/// itself refused by the OAuth hook. Removing it makes the guest *visibly*
/// signed out and lets `run::launch` fail with an actionable message instead.
///
/// **Only our own placeholder is removed, never a guest-authored credential.**
/// Every arm is content-scoped: the Anthropic and OpenAI arms check the value
/// [`refresh_anthropic`]/[`refresh_openai`] wrote, the Copilot arm checks
/// `github_token`, the Antigravity arm clears its Pi row and its agy token file
/// through two independent content-scoped clearers, and OpenCode's
/// `opencode/auth.json` is deliberately **not** handled here at all — it is a
/// merged document holding user-authored provider entries, and
/// `refresh_opencode_with_paths` already removes exactly our own synthetic
/// `openai` row when OpenCode is not wired. (It also writes that file on every
/// launch even when OpenCode is not provisioned — a pre-existing behaviour the
/// invariant must know, or the “file absent” intuition misleads.)
///
/// Best-effort: a removal failure is logged, not fatal — a launch that needs
/// the provider is about to bail anyway, and a launch that does not must not
/// be blocked by a stray file. Antigravity's two guest documents are cleared
/// independently: either client's failure is logged with its owner and never
/// stops the other clearer.
pub(crate) fn clear_unwired_placeholders(
    guest: &GuestStateDir,
    wired: ProviderSet,
    pi_home: &PiHome,
) {
    for provider in CredentialProvider::ALL {
        if wired.contains(provider) {
            continue;
        }
        let result = match provider {
            CredentialProvider::Anthropic => clear_stale_anthropic_placeholder(guest),
            CredentialProvider::OpenAi => clear_stale_openai_placeholder(guest),
            // OpenCode's merged `auth.json` is handled by its own capture path.
            CredentialProvider::OpencodeStatic => Ok(()),
            CredentialProvider::Copilot => clear_copilot_guest_token(guest),
            CredentialProvider::Antigravity => {
                for (owner, error) in clear_antigravity_placeholders(guest, pi_home) {
                    tracing::warn!(
                        provider = ?provider,
                        owner,
                        error = %error,
                        "leaving stale guest placeholder"
                    );
                }
                Ok(())
            }
        };
        if let Err(error) = result {
            tracing::warn!(provider = ?provider, error = %error, "leaving stale guest placeholder");
        }
    }
}

pub(crate) fn refresh_anthropic(
    state_dir: &Path,
    guest: &GuestStateDir,
    host: &dyn HostEnvironment,
) -> Result<Option<PathBuf>> {
    // Both host credential locations, freshest wins (#492): a macOS login that
    // Claude Code keeps in the keychain would otherwise lose to the stale file
    // it never rewrites.
    let credential = match host
        .anthropic_host_credential(host_credential::ReadBudget::Launch)
        .into_chosen()
    {
        Ok(credential) => credential,
        // `$HOME` unset: no file location exists. Preserved as "capture
        // skipped", not an error, exactly as before.
        Err(host_credential::Unusable::HostPathUnavailable) => return Ok(None),
        Err(unusable) => return Err(unusable).context("reading the Anthropic host credential"),
    };
    let oauth = &credential.oauth;

    let token_file = anthropic_token_path(state_dir);
    atomic_write(&token_file, credential.access_token.as_bytes(), 0o600)?;

    let placeholder = serde_json::json!({
        "claudeAiOauth": {
            "accessToken": ANTHROPIC_ACCESS_PLACEHOLDER,
            "refreshToken": ANTHROPIC_REFRESH_PLACEHOLDER,
            "expiresAt": oauth.get("expiresAt"),
            "scopes": oauth.get("scopes"),
            "subscriptionType": oauth.get("subscriptionType"),
            "rateLimitTier": oauth.get("rateLimitTier"),
        }
    });
    if let Err(error) = guest.atomic_write(
        Path::new("claude/.credentials.json"),
        &serde_json::to_vec(&placeholder)?,
        0o600,
    ) {
        let _ = std::fs::remove_file(&token_file);
        return Err(error).context("writing Anthropic guest placeholder");
    }

    Ok(Some(token_file))
}

/// Write `<state>/opencode/auth.json` shaped for OpenCode's OAuth
/// flow, but with placeholder strings everywhere. The `openai.access`
/// field carries our synthetic JWT placeholder; the proxy substitutes
/// it with the real OpenAI access token (from the file shared with
/// Codex) on outbound traffic. `accountId` is derived from the host
/// Codex JWT when available, so OpenCode picks the right account
/// without us hard-coding anything user-specific.
///
/// Requires that `refresh_openai` has already run (so a host codex
/// auth file existed and was parseable). Returns `None` if not.
pub(crate) fn opencode_oauth_entry(host: &dyn HostEnvironment) -> Result<Option<Value>> {
    let read = host.read_single_location_host_credential(SingleLocationProvider::OpenAi);
    let location = read.location;
    let raw = match read.outcome {
        Ok(bytes) => bytes,
        Err(HostCredentialReadError::NoLocation) => return Ok(None),
        Err(
            HostCredentialReadError::Failed(error) | HostCredentialReadError::FailedGone(error),
        ) => {
            return Err(error);
        }
    };
    let raw = String::from_utf8(raw)
        .with_context(|| format!("reading {}", location_display(&location)))?;
    let json: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing {}", location_display(&location)))?;

    // account_id: from tokens.account_id directly when present,
    // otherwise pull from the id_token JWT's `chatgpt_account_id`.
    let account_id = json
        .pointer("/tokens/account_id")
        .and_then(|v| v.as_str())
        .map(String::from)
        .or_else(|| decode_id_token_account(&json))
        .unwrap_or_else(|| "00000000-0000-0000-0000-000000000000".into());

    // Far-future expires_in (ms); OpenCode treats this as a hint of
    // when to refresh. The proxy substitution is always live anyway,
    // so a long expiry just suppresses opencode's own refresh
    // attempts (which would fail against our synthetic JWT).
    let expires_ms: u64 = 9_999_999_999_000;

    Ok(Some(serde_json::json!({
        "type": "oauth",
        "refresh": OPENCODE_OPENAI_REFRESH_PLACEHOLDER,
        "access": OPENCODE_OPENAI_ACCESS_PLACEHOLDER,
        "expires": expires_ms,
        "accountId": account_id,
    })))
}

#[derive(Default)]
pub(crate) struct OpencodeRefresh {
    pub(crate) openai_wired: bool,
    pub(crate) api_providers: Vec<(OpencodeApiProvider, PathBuf)>,
}

pub(crate) fn opencode_api_token_path(state_dir: &Path, provider: OpencodeApiProvider) -> PathBuf {
    host_secret_dir_path(state_dir).join(format!("opencode-{}", provider.id))
}

/// Read a guest JSON state file into an object map, logging and replacing it
/// with an empty map when absent, unreadable, or not a JSON object. Generic
/// guest-state handling, not provider knowledge — shared with
/// [`crate::credential_provider`]'s bypass writers.
pub(crate) fn read_guest_json_object(
    guest: &GuestStateDir,
    relative: &Path,
) -> serde_json::Map<String, Value> {
    match guest.read(relative) {
        Ok(Some(raw)) => match serde_json::from_slice::<Value>(&raw)
            .ok()
            .and_then(|value| value.as_object().cloned())
        {
            Some(object) => object,
            None => {
                tracing::warn!(path = %relative.display(), "guest JSON is not an object; replacing managed entries");
                serde_json::Map::new()
            }
        },
        Ok(None) => serde_json::Map::new(),
        Err(error) => {
            tracing::warn!(path = %relative.display(), error = %error, "guest JSON is unreadable; replacing managed entries");
            serde_json::Map::new()
        }
    }
}

pub(crate) fn refresh_opencode_with_host(
    host: &dyn HostEnvironment,
    state_dir: &Path,
    guest: &GuestStateDir,
    want_opencode: bool,
    openai_entry: Option<Value>,
) -> Result<OpencodeRefresh> {
    let host_auth = if want_opencode {
        match host
            .read_single_location_host_credential(SingleLocationProvider::OpencodeStatic)
            .outcome
        {
            Ok(bytes) => serde_json::from_slice::<Value>(&bytes).ok(),
            Err(_) => None,
        }
    } else {
        None
    };
    let mut installed = Vec::new();
    if let Some(host_auth) = host_auth.and_then(|value| value.as_object().cloned()) {
        for provider in OPENCODE_API_PROVIDERS {
            let key = host_auth
                .get(provider.id)
                .and_then(Value::as_object)
                .filter(|entry| {
                    entry.len() == 2 && entry.get("type").and_then(Value::as_str) == Some("api")
                })
                .and_then(|entry| entry.get("key").and_then(Value::as_str))
                .filter(|key| !key.is_empty());
            if let Some(key) = key {
                let path = opencode_api_token_path(state_dir, provider);
                if ensure_host_secret_dir(&path).is_ok()
                    && atomic_write(&path, key.as_bytes(), 0o600).is_ok()
                {
                    installed.push((provider, path));
                }
            }
        }
    }
    let relative = Path::new("opencode/auth.json");
    let mut auth = read_guest_json_object(guest, relative);
    // Only remove our own synthetic OpenAI entry. A user-managed `openai`
    // provider must survive exactly like a user-managed static provider.
    if auth.get("openai").is_some_and(is_agent_vm_openai_entry) {
        auth.remove("openai");
    }
    let openai_wired = openai_entry.is_some();
    if let Some(entry) = openai_entry {
        auth.insert("openai".into(), entry);
    }
    for provider in OPENCODE_API_PROVIDERS {
        let guest_managed = auth
            .get(provider.id)
            .and_then(Value::as_object)
            .and_then(|entry| entry.get("key"))
            .and_then(Value::as_str)
            .is_some_and(|key| {
                !OPENCODE_API_PROVIDERS
                    .iter()
                    .any(|managed| managed.placeholder == key)
            });
        if guest_managed {
            // A real value in guest state is deliberately not ours to replace.
            // It cannot be paired with a host file, so remove the candidate.
            let path = opencode_api_token_path(state_dir, provider);
            if let Err(error) = std::fs::remove_file(&path)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(
                    provider = provider.id,
                    "failed to remove unmanaged OpenCode host token"
                );
            }
            installed.retain(|(installed_provider, _)| installed_provider.id != provider.id);
            continue;
        }
        if auth
            .get(provider.id)
            .and_then(Value::as_object)
            .and_then(|entry| entry.get("key"))
            .and_then(Value::as_str)
            .is_some_and(|key| {
                OPENCODE_API_PROVIDERS
                    .iter()
                    .any(|managed| managed.placeholder == key)
            })
        {
            auth.remove(provider.id);
        }
        let path = opencode_api_token_path(state_dir, provider);
        if installed
            .iter()
            .any(|(installed_provider, _)| installed_provider.id == provider.id)
        {
            auth.insert(
                provider.id.to_owned(),
                serde_json::json!({"type":"api", "key": provider.placeholder}),
            );
        } else if let Err(error) = std::fs::remove_file(&path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                provider = provider.id,
                "failed to remove stale OpenCode host token"
            );
        }
    }
    if let Err(error) =
        guest.atomic_write(relative, &serde_json::to_vec(&Value::Object(auth))?, 0o600)
    {
        for (_, path) in &installed {
            let _ = std::fs::remove_file(path);
        }
        return Err(error).context("writing placeholder OpenCode auth");
    }
    Ok(OpencodeRefresh {
        openai_wired,
        api_providers: installed,
    })
}

/// Test-only compatibility wrapper: loads the supplied fixture path into an
/// in-memory host and runs the same [`refresh_opencode_with_host`] implementation.
#[cfg(test)]
pub(crate) fn refresh_opencode_with_paths(
    state_dir: &Path,
    guest: &GuestStateDir,
    want_opencode: bool,
    host_opencode_path: Option<&Path>,
    openai_entry: Option<Value>,
) -> Result<OpencodeRefresh> {
    let host = match (want_opencode, host_opencode_path) {
        (true, Some(path)) => {
            match read_bounded_regular_file(path, MAX_HOST_CREDENTIAL_FILE_BYTES) {
                Ok(bytes) => InMemoryHost::new()
                    .with_host_credential(SingleLocationProvider::OpencodeStatic, bytes),
                Err(_) => InMemoryHost::new(),
            }
        }
        _ => InMemoryHost::new(),
    };
    refresh_opencode_with_host(&host, state_dir, guest, want_opencode, openai_entry)
}

fn is_agent_vm_openai_entry(entry: &Value) -> bool {
    entry
        .get("access")
        .and_then(Value::as_str)
        .is_some_and(|access| access == OPENCODE_OPENAI_ACCESS_PLACEHOLDER)
}

/// Decode an OpenAI id_token JWT (alg=RS256, but we don't verify) and
/// pull the `chatgpt_account_id` out of its payload's
/// `https://api.openai.com/auth` claim. Used as a fallback when the
/// codex auth.json doesn't carry `tokens.account_id` directly.
fn decode_id_token_account(json: &Value) -> Option<String> {
    let id_token = json.pointer("/tokens/id_token").and_then(|v| v.as_str())?;
    let payload_b64 = id_token.split('.').nth(1)?;
    use base64::Engine as _;
    // JWT spec says base64url *without* padding. Use URL_SAFE_NO_PAD
    // first (the conformant variant); fall back to STANDARD (some
    // libraries emit JWTs with '+'/'/' instead of '-'/'_') — review
    // finding #14.
    let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64.as_bytes())
        .or_else(|_| {
            let padded = format!(
                "{}{}",
                payload_b64.replace('-', "+").replace('_', "/"),
                "=".repeat((4 - payload_b64.len() % 4) % 4)
            );
            base64::engine::general_purpose::STANDARD.decode(padded.as_bytes())
        })
        .ok()?;
    let payload: Value = serde_json::from_slice(&payload_bytes).ok()?;
    payload
        .pointer("/https:~1~1api.openai.com~1auth/chatgpt_account_id")
        .and_then(|v| v.as_str())
        .map(String::from)
}

pub(crate) fn refresh_openai(
    state_dir: &Path,
    guest: &GuestStateDir,
    host: &dyn HostEnvironment,
) -> Result<Option<PathBuf>> {
    let read = host.read_single_location_host_credential(SingleLocationProvider::OpenAi);
    let location = read.location;
    let raw = match read.outcome {
        Ok(bytes) => bytes,
        Err(HostCredentialReadError::NoLocation) => return Ok(None),
        Err(
            HostCredentialReadError::Failed(error) | HostCredentialReadError::FailedGone(error),
        ) => {
            return Err(error);
        }
    };
    let raw = String::from_utf8(raw)
        .with_context(|| format!("reading {}", location_display(&location)))?;
    let mut json: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing {}", location_display(&location)))?;

    // Either ChatGPT OAuth (`tokens.access_token`) or an API key
    // (`OPENAI_API_KEY`). Both end up as Bearer in outgoing requests.
    let access_token = json
        .pointer("/tokens/access_token")
        .and_then(|v| v.as_str())
        .or_else(|| json.get("OPENAI_API_KEY").and_then(|v| v.as_str()))
        .context("host codex auth missing tokens.access_token or OPENAI_API_KEY")?
        .to_string();
    let token_file = openai_token_path(state_dir);
    atomic_write(&token_file, access_token.as_bytes(), 0o600)?;

    // Replace the real value in-place with the placeholder, preserving
    // every other field (account_id, last_refresh, etc.) so the in-VM
    // codex sees a valid-looking auth.json shape.
    if let Some(tokens) = json.get_mut("tokens").and_then(|v| v.as_object_mut()) {
        if tokens.contains_key("access_token") {
            tokens.insert(
                "access_token".into(),
                Value::String(OPENAI_ACCESS_PLACEHOLDER.into()),
            );
        }
        if tokens.contains_key("refresh_token") {
            tokens.insert(
                "refresh_token".into(),
                Value::String(OPENAI_REFRESH_PLACEHOLDER.into()),
            );
        }
        // The ChatGPT auth flow also stores an `id_token` JWT — it
        // carries the user's email, org list, plan type, etc. and is
        // itself a credential at OIDC-protected endpoints. Leaving it
        // verbatim would leak that into the guest's auth.json; the
        // refresh hook already uses OPENAI_ID_PLACEHOLDER for the
        // synthesized response, so do the same on initial snapshot.
        if tokens.contains_key("id_token") {
            tokens.insert(
                "id_token".into(),
                Value::String(OPENAI_ID_PLACEHOLDER.into()),
            );
        }
    }
    if json.get("OPENAI_API_KEY").is_some() {
        json["OPENAI_API_KEY"] = Value::String(OPENAI_ACCESS_PLACEHOLDER.into());
    }

    if let Err(error) = guest.atomic_write(
        Path::new("codex/auth.json"),
        &serde_json::to_vec(&json)?,
        0o600,
    ) {
        let _ = std::fs::remove_file(&token_file);
        return Err(error).context("writing Codex guest placeholder");
    }

    Ok(Some(token_file))
}

/// The Pi home root a Pi placeholder operation is confined to. `State` uses
/// the already-opened guest state root (`<state>/pi`); `Host` is an admitted
/// fork/writable Pi-home root opened no-follow before relative operations.
#[derive(Clone, Debug)]
pub(crate) enum PiHome {
    State,
    Host(PathBuf),
}

fn with_pi_home_root<T>(
    guest: &GuestStateDir,
    pi_home: &PiHome,
    op: impl FnOnce(&GuestStateDir, &Path) -> Result<T>,
) -> Result<T> {
    match pi_home {
        PiHome::State => op(guest, Path::new(PI_GUEST_AUTH_PATH)),
        PiHome::Host(root) => {
            let opened = GuestStateDir::open(root).with_context(|| {
                format!("opening the Pi home root {}", crate::one_line::path(root))
            })?;
            op(&opened, Path::new(PI_HOST_AUTH_PATH))
        }
    }
}

/// Read Pi's merged auth document from the descriptor-relative root. A missing
/// file yields an empty map; an unsafe or failed read is an error (never
/// mistaken for absence), and malformed/non-object content is replaced like
/// [`read_guest_json_object`].
fn read_pi_auth_object(
    root: &GuestStateDir,
    relative: &Path,
) -> Result<serde_json::Map<String, Value>> {
    let Some(raw) = root.read(relative)? else {
        return Ok(serde_json::Map::new());
    };
    match serde_json::from_slice::<Value>(&raw) {
        Ok(Value::Object(object)) => Ok(object),
        _ => {
            tracing::warn!(
                path = %relative.display(),
                "guest Pi auth document is not an object; replacing managed entries"
            );
            Ok(serde_json::Map::new())
        }
    }
}

/// agy's file-storage token document. The `expiry` field is a Go `time.Time`
/// RFC3339 string; absent, non-integer, or out-of-range host expiry omits it,
/// while an in-range past instant is emitted so agy refreshes through the hook.
fn agy_placeholder_token(expiry_ms: Option<i64>) -> Value {
    let mut token = serde_json::Map::new();
    token.insert(
        "access_token".into(),
        Value::String(ANTIGRAVITY_ACCESS_PLACEHOLDER.into()),
    );
    token.insert(
        "refresh_token".into(),
        Value::String(ANTIGRAVITY_REFRESH_PLACEHOLDER.into()),
    );
    token.insert(
        "token_type".into(),
        Value::String(AGY_TOKEN_TYPE_BEARER.into()),
    );
    token.insert(
        "auth_method".into(),
        Value::String(AGY_AUTH_METHOD_PERSONAL.into()),
    );
    if let Some(expiry) = expiry_ms.and_then(crate::utc::rfc3339_utc_ms) {
        token.insert("expiry".into(), Value::String(expiry));
    }
    Value::Object(token)
}

pub(crate) fn place_pi_antigravity_placeholder(
    guest: &GuestStateDir,
    pi_home: &PiHome,
    placeholder: &serde_json::Map<String, Value>,
) -> Result<()> {
    with_pi_home_root(guest, pi_home, |root, relative| {
        let mut document = read_pi_auth_object(root, relative)?;
        document.insert("antigravity".into(), Value::Object(placeholder.clone()));
        let bytes = serde_json::to_vec(&Value::Object(document))?;
        root.atomic_write(relative, &bytes, 0o600)
            .context("writing the Antigravity Pi placeholder")
    })
}

pub(crate) fn place_agy_antigravity_placeholder(
    guest: &GuestStateDir,
    token: &Value,
) -> Result<()> {
    guest
        .atomic_write(
            Path::new(AGY_GUEST_TOKEN_PATH),
            &serde_json::to_vec(token)?,
            0o600,
        )
        .context("writing the Antigravity agy placeholder")
}

/// Test-only compatibility wrapper over [`refresh_antigravity_with_host`] with
/// the production host defaults.
#[cfg(test)]
fn refresh_antigravity(
    state_dir: &Path,
    guest: &GuestStateDir,
    pi_home: &PiHome,
) -> Result<Option<PathBuf>> {
    refresh_antigravity_with_host(
        &SystemHost,
        state_dir,
        guest,
        pi_home,
        place_pi_antigravity_placeholder,
        place_agy_antigravity_placeholder,
    )
}

/// Test-only compatibility wrapper over [`refresh_antigravity_with_host`].
#[cfg(test)]
fn refresh_antigravity_with<P, A>(
    state_dir: &Path,
    guest: &GuestStateDir,
    pi_home: &PiHome,
    place_pi: P,
    place_agy: A,
) -> Result<Option<PathBuf>>
where
    P: FnOnce(&GuestStateDir, &PiHome, &serde_json::Map<String, Value>) -> Result<()>,
    A: FnOnce(&GuestStateDir, &Value) -> Result<()>,
{
    refresh_antigravity_with_host(&SystemHost, state_dir, guest, pi_home, place_pi, place_agy)
}

/// Capture the host's Antigravity (Google Cloud Code Assist) login and write
/// independent guest placeholders for Pi (`<pi_home>/agent/auth.json`) and agy
/// (`<state>/home/.gemini/antigravity-cli/antigravity-oauth-token`).
///
/// The image-owned `pi-antigravity` provider reads
/// `{type, email, access, refresh, expires, projectId}` from
/// `<agent dir>/auth.json`; that file is a [`ProtectedFile`] here, so the `:fork`
/// seed omits it and the guest starts signed out. This writes the *placeholder*
/// version — `access`/`refresh` are ours, `projectId`/`email` are not secrets,
/// and `expires` is the host's own expiry so the provider's refresh becomes the
/// rotation signal (see `intercept_hook::oauth_refresh`).
///
/// The two guest documents have independent placement outcomes: a failed write
/// for one client never deletes the other's placement or the host token file.
/// The new host token is staged beside the published path and renamed over it
/// only when at least one placement succeeds; when both fail, only the staged
/// copy is discarded, preserving any prior session's published token.
///
/// Absence of a host login is **not** an error: many users have no Google
/// account configured, and Antigravity carries no `missing_credential_error`.
pub(crate) fn refresh_antigravity_with_host<P, A>(
    host: &dyn HostEnvironment,
    state_dir: &Path,
    guest: &GuestStateDir,
    pi_home: &PiHome,
    place_pi: P,
    place_agy: A,
) -> Result<Option<PathBuf>>
where
    P: FnOnce(&GuestStateDir, &PiHome, &serde_json::Map<String, Value>) -> Result<()>,
    A: FnOnce(&GuestStateDir, &Value) -> Result<()>,
{
    let read = host.read_single_location_host_credential(SingleLocationProvider::Antigravity);
    let location = read.location;
    let raw = match read.outcome {
        Ok(bytes) => bytes,
        Err(HostCredentialReadError::NoLocation) => return Ok(None),
        Err(HostCredentialReadError::Failed(_) | HostCredentialReadError::FailedGone(_)) => {
            tracing::debug!("no host Antigravity credential");
            return Ok(None);
        }
    };
    let json: Value = serde_json::from_slice(&raw)
        .with_context(|| format!("parsing {}", location_one_line(&location)))?;
    let expiry_ms = host_credential::antigravity_expiry(&json);
    let Some(entry) = json.get("antigravity").and_then(Value::as_object) else {
        return Ok(None);
    };
    let Some(access) = entry
        .get("access")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    else {
        tracing::debug!("host Antigravity entry has no access token");
        return Ok(None);
    };

    let token_file = antigravity_token_path(state_dir);
    let staged_token = stage_antigravity_token(state_dir, access)?;

    let mut placeholder = serde_json::Map::new();
    placeholder.insert("type".into(), Value::String("oauth".into()));
    placeholder.insert(
        "access".into(),
        Value::String(ANTIGRAVITY_ACCESS_PLACEHOLDER.into()),
    );
    placeholder.insert(
        "refresh".into(),
        Value::String(ANTIGRAVITY_REFRESH_PLACEHOLDER.into()),
    );
    // `expires` (epoch millis) and `projectId`/`email` are the host's: the first
    // is what makes the provider ask for a refresh at the right moment, and the
    // others are not credential material (a project id and an account label).
    for key in ["expires", "projectId", "email"] {
        if let Some(value) = entry.get(key).filter(|value| !value.is_null()) {
            placeholder.insert(key.into(), value.clone());
        }
    }

    let pi_outcome = place_pi(guest, pi_home, &placeholder);
    let agy_outcome = place_agy(guest, &agy_placeholder_token(expiry_ms));
    let placements = match (pi_outcome, agy_outcome) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) => {
            tracing::warn!(
                owner = "pi",
                error = %error,
                "antigravity guest placement failed; the other client remains wired"
            );
            Ok(())
        }
        (Ok(()), Err(error)) => {
            tracing::warn!(
                owner = "agy",
                error = %error,
                "antigravity guest placement failed; the other client remains wired"
            );
            Ok(())
        }
        (Err(pi_error), Err(agy_error)) => Err(anyhow::anyhow!(
            "pi placement: {pi_error:#}; agy placement: {agy_error:#}"
        )),
    };
    match placements {
        Ok(()) => match publish_staged_antigravity_token(&staged_token, &token_file) {
            Ok(()) => Ok(Some(token_file)),
            Err(error) => {
                discard_staged_antigravity_token(&staged_token);
                Err(error)
            }
        },
        Err(error) => {
            discard_staged_antigravity_token(&staged_token);
            Err(error).context("both Antigravity guest placements failed")
        }
    }
}

static ANTIGRAVITY_STAGE_SEQUENCE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

fn stage_antigravity_token(state_dir: &Path, access: &str) -> Result<PathBuf> {
    let sequence = ANTIGRAVITY_STAGE_SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let staged = host_secret_dir_path(state_dir).join(format!(
        ".antigravity.stage.{}.{}.{}",
        std::process::id(),
        nanos,
        sequence
    ));
    atomic_write(&staged, access.as_bytes(), 0o600)
        .context("staging the Antigravity host token")?;
    Ok(staged)
}

fn publish_staged_antigravity_token(staged: &Path, token_file: &Path) -> Result<()> {
    std::fs::rename(staged, token_file).with_context(|| {
        format!(
            "publishing the Antigravity host token {}",
            crate::one_line::path(token_file)
        )
    })
}

fn discard_staged_antigravity_token(staged: &Path) {
    if let Err(error) = std::fs::remove_file(staged)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(
            error = %error,
            "could not discard the staged Antigravity host token"
        );
    }
}

/// Remove the `antigravity` entry from the guest's Pi `auth.json` when (and
/// only when) it holds *our* placeholder.
///
/// Same hazard and same rule as [`clear_stale_anthropic_placeholder`]: the Pi
/// home persists across launches, and an in-guest `/login antigravity` (or any
/// guest-authored document) must survive a launch that wires no Antigravity.
/// The entry is removed rather than the file, because the file is a merged
/// document owned by Pi.
fn clear_antigravity_placeholders(
    guest: &GuestStateDir,
    pi_home: &PiHome,
) -> Vec<(&'static str, anyhow::Error)> {
    collect_antigravity_clear_failures(
        || clear_stale_antigravity_placeholder(guest, pi_home),
        || clear_stale_agy_placeholder(guest),
    )
}

/// Run both content-scoped Antigravity clearers unconditionally so one client's
/// cleanup failure never leaves the other client's stale placeholder in place.
fn collect_antigravity_clear_failures(
    clear_pi: impl FnOnce() -> Result<()>,
    clear_agy: impl FnOnce() -> Result<()>,
) -> Vec<(&'static str, anyhow::Error)> {
    let mut failures = Vec::new();
    if let Err(error) = clear_pi() {
        failures.push(("pi", error));
    }
    if let Err(error) = clear_agy() {
        failures.push(("agy", error));
    }
    failures
}

/// Remove the agy token file only when it still holds *our* classified
/// placeholder bytes and the entry still has the identity that was classified.
/// A guest-authored real token, malformed document, a file replaced with a
/// different inode, or a same-inode rewrite with different content survives.
/// A same-content rewrite and a writer racing after the check are not
/// detected: cleanup is best-effort against concurrent guest writers.
fn clear_stale_agy_placeholder(guest: &GuestStateDir) -> Result<()> {
    clear_stale_agy_placeholder_with(guest, || {})
}

fn clear_stale_agy_placeholder_with(
    guest: &GuestStateDir,
    before_identity_check: impl FnOnce(),
) -> Result<()> {
    let relative = Path::new(AGY_GUEST_TOKEN_PATH);
    let Some((raw, identity)) = guest.read_with_identity(relative)? else {
        return Ok(());
    };
    let Ok(value) = serde_json::from_slice::<Value>(&raw) else {
        return Ok(());
    };
    if value.get("access_token").and_then(Value::as_str) == Some(ANTIGRAVITY_ACCESS_PLACEHOLDER) {
        guest.remove_file_matching_identity_with_checkpoint(
            relative,
            identity,
            &raw,
            before_identity_check,
        )?;
    }
    Ok(())
}

fn clear_stale_antigravity_placeholder(guest: &GuestStateDir, pi_home: &PiHome) -> Result<()> {
    with_pi_home_root(guest, pi_home, |root, relative| {
        let mut document = read_pi_auth_object(root, relative)?;
        let ours = document
            .get("antigravity")
            .and_then(|entry| entry.get("access"))
            .and_then(Value::as_str)
            == Some(ANTIGRAVITY_ACCESS_PLACEHOLDER);
        if !ours {
            return Ok(());
        }
        document.remove("antigravity");
        if document.is_empty() {
            root.remove_file(relative)?;
            return Ok(());
        }
        let bytes = serde_json::to_vec(&Value::Object(document))?;
        root.atomic_write(relative, &bytes, 0o600)
    })
}

/// Synchronize the launcher-owned Chrome MCP entry without changing user MCPs.
pub fn sync_chrome_mcp(state_dir: &Path, enabled: bool) -> Result<()> {
    let _lock = ProjectLock::acquire(state_dir, REFRESH_LOCK_PROJECT)
        .context("acquiring per-project refresh lock for Chrome MCP")?;
    let guest = GuestStateDir::open(state_dir)?;
    let relative = Path::new("claude.json");
    let mut state = Value::Object(read_guest_json_object(&guest, relative));
    let root = state
        .as_object_mut()
        .context("guest claude root is not an object")?;
    sync_chrome_mcp_value(root, enabled);
    guest.atomic_write(relative, &serde_json::to_vec(&state)?, 0o644)
}

fn chrome_mcp_entry() -> Value {
    serde_json::json!({
        "command": CHROME_MCP_WRAPPER_PATH,
        "args": ["npx", "-y", "chrome-devtools-mcp@1.0.1", "--headless=true", "--isolated=true"],
        "env": {"CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS": "1"},
    })
}

fn sync_chrome_mcp_value(root: &mut serde_json::Map<String, Value>, enabled: bool) {
    if enabled {
        let entry = root
            .entry("mcpServers")
            .or_insert_with(|| serde_json::json!({}));
        if !entry.is_object() {
            tracing::warn!("replacing invalid mcpServers value while enabling Chrome MCP");
            *entry = serde_json::json!({});
        }
        entry
            .as_object_mut()
            .expect("object set above")
            .insert("chrome-devtools".into(), chrome_mcp_entry());
        return;
    }
    let Some(entry) = root.get_mut("mcpServers") else {
        return;
    };
    let Some(servers) = entry.as_object_mut() else {
        tracing::warn!("leaving non-object mcpServers untouched while disabling Chrome MCP");
        return;
    };
    servers.remove("chrome-devtools");
    if servers.is_empty() {
        root.remove("mcpServers");
    }
}

/// Advisory, host-only project lock: an exclusive `flock(2)` on
/// `<state>.secrets/<basename>`, blocking until it is available.
///
/// The lock file lives in the sibling `<state>.secrets/` directory, which is
/// never bind-mounted into the guest, so a guest can neither delete nor
/// replace the synchronization point. The lock is released when the returned
/// guard is dropped — or by the kernel on process death — so a crashed
/// launcher cannot wedge a project.
///
/// One primitive serves all three callers: `launch_credentials::provisioning::capture` /
/// [`sync_chrome_mcp`] (guest-state read-modify-write, [`REFRESH_LOCK_PROJECT`]),
/// the per-provider refresh single-flight ([`with_provider_lock`], the
/// `REFRESH_LOCK_*` basenames), and the one-shot #96 Pi-home migration.
pub(crate) struct ProjectLock {
    file: std::fs::File,
}

impl ProjectLock {
    /// Acquire the exclusive project lock named `basename` for `state_dir`,
    /// creating the host-only secrets directory if needed.
    pub(crate) fn acquire(state_dir: &Path, basename: &str) -> Result<Self> {
        let lock_path = refresh_lock_path_for(state_dir, basename);
        ensure_host_secret_dir(&lock_path)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("opening {}", lock_path.display()))?;
        // LOCK_EX blocks until exclusive ownership is acquired. Loop on EINTR
        // (signal during the wait). No timeout — a peer that truly hangs
        // inside the locked section is a bug we want surfaced as a stuck
        // launcher, not silently bypassed.
        loop {
            match rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive) {
                Ok(()) => break,
                Err(rustix::io::Errno::INTR) => continue,
                Err(error) => {
                    return Err(anyhow::anyhow!(error))
                        .context(format!("flock(LOCK_EX) on {}", lock_path.display()));
                }
            }
        }
        Ok(Self { file })
    }
}

impl Drop for ProjectLock {
    fn drop(&mut self) {
        // Best-effort unlock; closing the fd on Drop releases the lock anyway.
        let _ = rustix::fs::flock(&self.file, rustix::fs::FlockOperation::Unlock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Security invariant: the real-token files must never live under
    /// `state_dir`, because the launcher bind-mounts `state_dir` into the
    /// guest at `/agent-vm-state`. A token file under that path would be
    /// readable by the in-VM agent (`cat /agent-vm-state/tokens/...`),
    /// defeating the whole "real tokens never enter the VM" design.
    #[test]
    fn all_placeholders_are_unique_and_non_overlapping() {
        for (index, placeholder) in ALL_PLACEHOLDERS.iter().enumerate() {
            assert!(!placeholder.is_empty());
            for other in ALL_PLACEHOLDERS.iter().skip(index + 1) {
                assert_ne!(placeholder, other);
                assert!(!placeholder.contains(other));
                assert!(!other.contains(placeholder));
            }
        }
        assert_eq!(OPENCODE_API_PROVIDERS.len(), 7);
    }

    /// Every OpenCode provider placeholder must be present in the shared
    /// inventory the exact-placeholder predicate reads — otherwise a wired
    /// placeholder would be reported as a guest-managed credential once the
    /// scanner consumes the inventory (see `pi_credential_inspection`).
    #[test]
    fn all_placeholders_include_every_opencode_provider_placeholder() {
        for provider in OPENCODE_API_PROVIDERS {
            assert!(
                is_known_placeholder(provider.placeholder),
                "{} placeholder {} missing from ALL_PLACEHOLDERS",
                provider.id,
                provider.placeholder,
            );
        }
    }

    /// The #161 sentinel must be in the scanner's known-placeholder set, or a
    /// guest tool that saved what agent-vm put in its owned variable produces a
    /// false unshielded-credential finding. Equality stays whole-value: a
    /// prefix or embedded sentinel is not a placeholder (agent-vm #161 review,
    /// m3).
    #[test]
    fn the_credential_sentinel_is_a_known_placeholder_whole_value_only() {
        let sentinel = crate::credential_yaml::SENTINEL_ENV_VALUE;
        assert!(is_known_placeholder(sentinel), "{sentinel}");
        for near in [
            format!("{sentinel}-suffix"),
            format!("prefix-{sentinel}"),
            sentinel.to_uppercase(),
        ] {
            assert!(
                !is_known_placeholder(&near),
                "{near} must not read as a known placeholder"
            );
        }
    }

    #[test]
    fn opencode_merge_preserves_known_guest_provider_and_unknown_entries() {
        let state = tempfile::tempdir().unwrap();
        let host = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            host.path(),
            br#"{"zai":{"type":"api","key":"HOST_CANARY"}}"#,
        )
        .unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        guest
            .atomic_write(
                Path::new("opencode/auth.json"),
                br#"{"zai":{"type":"api","key":"guest-managed"},"unknown":{"key":"keep"}}"#,
                0o600,
            )
            .unwrap();
        let result = refresh_opencode_with_paths(
            state.path(),
            &guest,
            true,
            Some(host.path()),
            Some(serde_json::json!({
                "type": "oauth",
                "access": OPENCODE_OPENAI_ACCESS_PLACEHOLDER,
            })),
        )
        .unwrap();
        assert!(result.api_providers.is_empty());
        assert!(result.openai_wired);
        assert!(!opencode_api_token_path(state.path(), OPENCODE_API_PROVIDERS[0]).exists());
        let auth: Value = serde_json::from_slice(
            &guest
                .read(Path::new("opencode/auth.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(auth["zai"]["key"], "guest-managed");
        assert_eq!(auth["unknown"]["key"], "keep");
        assert_eq!(auth["openai"]["access"], OPENCODE_OPENAI_ACCESS_PLACEHOLDER);
        assert!(!auth.to_string().contains("HOST_CANARY"));
    }

    #[test]
    fn token_files_live_outside_the_guest_mount() {
        let state_dir = Path::new("/home/u/.local/state/agent-vm/abc123");
        for token in [
            anthropic_token_path(state_dir),
            openai_token_path(state_dir),
            gh_token_path(state_dir),
            opencode_openai_token_path(state_dir),
        ] {
            assert!(
                !token.starts_with(state_dir),
                "{} must not be under the bind-mounted state dir {}",
                token.display(),
                state_dir.display(),
            );
            // ...but still derivable from it (same parent) so the launcher
            // and the refresh hook agree on the path.
            assert_eq!(token.parent().unwrap().parent(), state_dir.parent());
        }
    }

    /// The per-project refresh lock must serialize: a second
    /// `LOCK_EX` against the same lock file (via a *different* fd,
    /// because flock is per-fd on Linux) must fail with `EWOULDBLOCK`
    /// while the first guard is alive. This is the property that
    /// prevents concurrent launchers from interleaving RMW on
    /// `claude.json` / `settings.json` (see review finding #2).
    #[test]
    fn project_refresh_lock_blocks_second_acquire() {
        use std::os::unix::io::AsRawFd;
        let dir = tempfile::tempdir().expect("tempdir");
        let guard = ProjectLock::acquire(dir.path(), REFRESH_LOCK_PROJECT).expect("first acquire");
        // Open a second fd on the lock file from a different File
        // (same process, but flock(2) on Linux is per-open-file-
        // description, so this is the right way to model a second
        // launcher). LOCK_NB returns EWOULDBLOCK if the lock can't be
        // taken immediately — that's what we want to observe.
        let other = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(host_secret_dir_path(dir.path()).join(".refresh.project.lock"))
            .expect("open second handle");
        let rc = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        let err = std::io::Error::last_os_error();
        assert_eq!(rc, -1, "second flock should fail while guard is alive");
        assert_eq!(
            err.raw_os_error(),
            Some(libc::EWOULDBLOCK),
            "expected EWOULDBLOCK, got {err:?}"
        );
        // Releasing the first guard makes the second acquire succeed.
        drop(guard);
        let rc = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(rc, 0, "second flock should succeed after guard drop");
        let _ = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_UN) };
    }

    /// Trailing-slash state_dir was flagged in code review as a
    /// possible edge case where the secrets dir might land inside the
    /// mount. Verify it doesn't.
    #[test]
    fn host_secret_dir_safe_for_trailing_slash_state_dir() {
        // Path::file_name() strips trailing slashes — verify the
        // sibling-secrets pattern still works.
        for sd in [
            "/home/u/.local/state/agent-vm/abc123",
            "/home/u/.local/state/agent-vm/abc123/",
            "/tmp/agent-vm-state",
        ] {
            let sdp = Path::new(sd);
            let secret = host_secret_dir_path(sdp);
            assert!(
                !secret.starts_with(sdp.canonicalize().unwrap_or(sdp.to_path_buf())),
                "{} must not be inside {}",
                secret.display(),
                sdp.display(),
            );
        }
    }

    /// **Placeholder distinctness**. If one placeholder were a
    /// substring of another, the secret-substitution proxy would
    /// swap the wrong token on outbound bytes — silently corrupting
    /// requests. Verify no placeholder is a substring of any other.
    #[test]
    fn placeholders_are_pairwise_distinct() {
        let all: &[(&str, &str)] = &[
            ("ANTHROPIC_ACCESS", ANTHROPIC_ACCESS_PLACEHOLDER),
            ("ANTHROPIC_REFRESH", ANTHROPIC_REFRESH_PLACEHOLDER),
            ("OPENAI_ACCESS", OPENAI_ACCESS_PLACEHOLDER),
            ("OPENAI_REFRESH", OPENAI_REFRESH_PLACEHOLDER),
            ("OPENAI_ID", OPENAI_ID_PLACEHOLDER),
            ("OPENCODE_ACCESS", OPENCODE_OPENAI_ACCESS_PLACEHOLDER),
            ("OPENCODE_REFRESH", OPENCODE_OPENAI_REFRESH_PLACEHOLDER),
            ("GH_TOKEN", GH_TOKEN_PLACEHOLDER),
        ];
        for (a_name, a) in all {
            for (b_name, b) in all {
                if a_name == b_name {
                    continue;
                }
                assert!(
                    !a.contains(b) && !b.contains(a),
                    "placeholder {a_name:?} ({a:?}) and {b_name:?} ({b:?}) overlap as substrings — substitution would swap the wrong token"
                );
            }
        }
    }

    // ── hash_file ─────────────────────────────────────────────────

    #[test]
    fn hash_file_returns_none_for_missing_path() {
        let missing = Path::new("/this/path/very/definitely/does/not/exist/anywhere");
        assert_eq!(hash_file(missing), None);
    }

    #[test]
    fn hash_file_is_deterministic_for_known_input() {
        use std::io::Write as _;
        let tmpdir = std::env::temp_dir().join(format!(
            "agent-vm-hash-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        ));
        std::fs::create_dir_all(&tmpdir).unwrap();
        let path = tmpdir.join("known");
        let mut f = std::fs::File::create(&path).unwrap();
        // Capital T is the famous one (`d7a8fbb...`).
        f.write_all(b"The quick brown fox jumps over the lazy dog")
            .unwrap();
        drop(f);
        let h = hash_file(&path).unwrap();
        assert_eq!(
            h,
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
        std::fs::remove_dir_all(&tmpdir).ok();
    }

    // ── decode_id_token_account ───────────────────────────────────

    fn make_jwt(
        payload_json: &str,
        alphabet: base64::engine::general_purpose::GeneralPurpose,
    ) -> String {
        use base64::Engine as _;
        // Header doesn't matter; payload is what we test.
        let header = alphabet.encode(b"{\"alg\":\"none\",\"typ\":\"JWT\"}");
        let payload = alphabet.encode(payload_json.as_bytes());
        // Trim padding when present — JWTs are unpadded.
        let h = header.trim_end_matches('=');
        let p = payload.trim_end_matches('=');
        format!("{h}.{p}.sig")
    }

    #[test]
    fn decode_id_token_account_urlsafe_jwt() {
        let payload = r#"{"https://api.openai.com/auth":{"chatgpt_account_id":"abc-123"}}"#;
        let jwt = make_jwt(payload, base64::engine::general_purpose::URL_SAFE_NO_PAD);
        let json = serde_json::json!({"tokens": {"id_token": jwt}});
        assert_eq!(decode_id_token_account(&json).as_deref(), Some("abc-123"),);
    }

    #[test]
    fn decode_id_token_account_standard_alphabet_falls_back() {
        // Some libraries emit JWTs with standard-alphabet base64
        // (`+`/`/`) instead of URL-safe (`-`/`_`). The decoder must
        // try STANDARD as a fallback. Construct a payload whose
        // base64 encoding includes a `+` or `/` — most easily by
        // embedding bytes that base64 to those chars.
        let payload = r#"{"https://api.openai.com/auth":{"chatgpt_account_id":"acct?+/"}}"#;
        let jwt = make_jwt(payload, base64::engine::general_purpose::STANDARD);
        let json = serde_json::json!({"tokens": {"id_token": jwt}});
        assert_eq!(decode_id_token_account(&json).as_deref(), Some("acct?+/"),);
    }

    #[test]
    fn decode_id_token_account_returns_none_for_missing_fields() {
        // No tokens.id_token at all.
        assert_eq!(decode_id_token_account(&serde_json::json!({})), None);
        // tokens present but id_token missing.
        assert_eq!(
            decode_id_token_account(&serde_json::json!({"tokens": {}})),
            None
        );
        // id_token present but malformed (no `.`).
        assert_eq!(
            decode_id_token_account(&serde_json::json!({"tokens": {"id_token": "garbage"}})),
            None
        );
        // id_token decodes but the OpenAI-auth claim is missing.
        let payload = r#"{"something": "else"}"#;
        let jwt = make_jwt(payload, base64::engine::general_purpose::URL_SAFE_NO_PAD);
        let json = serde_json::json!({"tokens": {"id_token": jwt}});
        assert_eq!(decode_id_token_account(&json), None);
    }

    // ── OpenCode reconciliation edge cases (code review follow-up) ──

    #[test]
    fn opencode_malformed_host_json_does_not_disable_independent_openai_leg() {
        let state = tempfile::tempdir().unwrap();
        let host = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(host.path(), b"not valid json {{{").unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        let result = refresh_opencode_with_paths(
            state.path(),
            &guest,
            true,
            Some(host.path()),
            Some(serde_json::json!({
                "type": "oauth",
                "access": OPENCODE_OPENAI_ACCESS_PLACEHOLDER,
            })),
        )
        .unwrap();
        assert!(
            result.api_providers.is_empty(),
            "malformed host JSON must not yield any static provider"
        );
        assert!(
            result.openai_wired,
            "the independently-supplied OpenAI OAuth leg must survive malformed static host JSON"
        );
        let auth: Value = serde_json::from_slice(
            &guest
                .read(Path::new("opencode/auth.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(auth["openai"]["access"], OPENCODE_OPENAI_ACCESS_PLACEHOLDER);
    }

    #[test]
    fn opencode_partial_host_write_failure_yields_consistent_successful_subset() {
        let state = tempfile::tempdir().unwrap();
        let host = tempfile::NamedTempFile::new().unwrap();
        let mut entries = serde_json::Map::new();
        for provider in OPENCODE_API_PROVIDERS {
            entries.insert(
                provider.id.into(),
                serde_json::json!({"type":"api", "key":format!("CANARY_{}", provider.id)}),
            );
        }
        std::fs::write(
            host.path(),
            serde_json::to_vec(&Value::Object(entries)).unwrap(),
        )
        .unwrap();
        // Pre-occupy one provider's host token path with a directory so
        // the final `renameat` onto it fails (EISDIR/ENOTDIR) while every
        // other provider's independent write still succeeds.
        let failing = OPENCODE_API_PROVIDERS[0];
        std::fs::create_dir_all(opencode_api_token_path(state.path(), failing)).unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        let result =
            refresh_opencode_with_paths(state.path(), &guest, true, Some(host.path()), None)
                .unwrap();
        assert_eq!(result.api_providers.len(), OPENCODE_API_PROVIDERS.len() - 1);
        assert!(!result.api_providers.iter().any(|(p, _)| p.id == failing.id));
        let auth: Value = serde_json::from_slice(
            &guest
                .read(Path::new("opencode/auth.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert!(
            auth.get(failing.id).is_none(),
            "a provider whose host write failed must not get a guest placeholder"
        );
        for provider in OPENCODE_API_PROVIDERS
            .iter()
            .filter(|provider| provider.id != failing.id)
        {
            assert_eq!(auth[provider.id]["key"], provider.placeholder);
        }
    }

    #[test]
    fn opencode_final_guest_merge_failure_registers_no_providers_and_cleans_up_host_files() {
        let state = tempfile::tempdir().unwrap();
        let host = tempfile::NamedTempFile::new().unwrap();
        let mut entries = serde_json::Map::new();
        for provider in OPENCODE_API_PROVIDERS {
            entries.insert(
                provider.id.into(),
                serde_json::json!({"type":"api", "key":format!("CANARY_{}", provider.id)}),
            );
        }
        std::fs::write(
            host.path(),
            serde_json::to_vec(&Value::Object(entries)).unwrap(),
        )
        .unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        // Occupy the "opencode" parent as a regular file so the final
        // merge write to "opencode/auth.json" fails closed.
        guest
            .create(Path::new("opencode"), b"not-a-directory", 0o600)
            .unwrap();
        let result =
            refresh_opencode_with_paths(state.path(), &guest, true, Some(host.path()), None);
        assert!(result.is_err());
        for provider in OPENCODE_API_PROVIDERS {
            assert!(
                !opencode_api_token_path(state.path(), provider).exists(),
                "host token for {} must be removed best-effort after guest merge failure",
                provider.id
            );
        }
    }

    // ── sync_chrome_mcp ──────────────────────────────────────────

    #[test]
    fn sync_chrome_mcp_adds_exact_owned_entry_and_preserves_user_state() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("claude.json"),
            r#"{"other":true,"mcpServers":{"user":{"command":"mine"}}}"#,
        )
        .unwrap();
        sync_chrome_mcp(dir.path(), true).unwrap();
        let state: Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("claude.json")).unwrap())
                .unwrap();
        let chrome = &state["mcpServers"]["chrome-devtools"];
        assert_eq!(chrome["command"], "/usr/local/bin/agent-vm-chrome-mcp");
        assert_eq!(
            chrome["args"],
            serde_json::json!([
                "npx",
                "-y",
                "chrome-devtools-mcp@1.0.1",
                "--headless=true",
                "--isolated=true"
            ])
        );
        assert_eq!(
            chrome["env"]["CHROME_DEVTOOLS_MCP_NO_USAGE_STATISTICS"],
            "1"
        );
        assert_eq!(state["mcpServers"]["user"]["command"], "mine");
        assert_eq!(state["other"], true);
    }

    #[test]
    fn sync_chrome_mcp_removes_only_owned_entry() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("claude.json"),
            r#"{"other":true,"mcpServers":{"chrome-devtools":{"command":"stale"},"user":{"command":"mine"}}}"#,
        )
        .unwrap();
        sync_chrome_mcp(dir.path(), false).unwrap();
        let state: Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("claude.json")).unwrap())
                .unwrap();
        assert!(state["mcpServers"].get("chrome-devtools").is_none());
        assert_eq!(state["mcpServers"]["user"]["command"], "mine");
        assert_eq!(state["other"], true);
    }

    #[test]
    fn disabling_preserves_non_object_user_value() {
        for value in ["null", "\"text\"", "[]", "1", "true"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("claude.json"),
                format!(r#"{{"mcpServers":{value}}}"#),
            )
            .unwrap();
            sync_chrome_mcp(dir.path(), false).unwrap();
            let state: Value =
                serde_json::from_slice(&std::fs::read(dir.path().join("claude.json")).unwrap())
                    .unwrap();
            assert_eq!(
                state["mcpServers"],
                serde_json::from_str::<Value>(value).unwrap()
            );
        }
    }

    #[test]
    fn enabling_replaces_invalid_mcp_servers_value() {
        for value in ["null", "\"text\"", "[]", "1", "true"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("claude.json"),
                format!(r#"{{"mcpServers":{value}}}"#),
            )
            .unwrap();
            sync_chrome_mcp(dir.path(), true).unwrap();
            let state: Value =
                serde_json::from_slice(&std::fs::read(dir.path().join("claude.json")).unwrap())
                    .unwrap();
            assert!(state["mcpServers"]["chrome-devtools"].is_object());
        }
    }

    // ── parse_gh_user_json ────────────────────────────────────────

    #[test]
    fn parse_gh_user_json_public_email_path() {
        // The common case: user has a public email — use it verbatim.
        let payload = br#"{"login":"evgeny-boger","id":1755320,"name":"Evgeny Boger","email":"boger@wirenboard.com"}"#;
        let id = parse_gh_user_json(payload).expect("parse");
        assert_eq!(id.name, "Evgeny Boger");
        assert_eq!(id.email, "boger@wirenboard.com");
        assert_eq!(id.gh_login.as_deref(), Some("evgeny-boger"));
    }

    #[test]
    fn parse_gh_user_json_hidden_email_falls_back_to_noreply() {
        // Email privacy on → `email: null`. We synthesize the noreply
        // form GitHub itself recommends so commits still attribute
        // correctly without leaking the user's real address.
        let payload = br#"{"login":"octocat","id":583231,"name":"The Octocat","email":null}"#;
        let id = parse_gh_user_json(payload).expect("parse");
        assert_eq!(id.name, "The Octocat");
        assert_eq!(id.email, "583231+octocat@users.noreply.github.com");
        assert_eq!(id.gh_login.as_deref(), Some("octocat"));
    }

    #[test]
    fn parse_gh_user_json_missing_name_falls_back_to_login() {
        // `name` is optional on GitHub profiles; commits should still
        // get a sensible attribution rather than `null`.
        let payload = br#"{"login":"ghost","id":10137,"name":null,"email":null}"#;
        let id = parse_gh_user_json(payload).expect("parse");
        assert_eq!(id.name, "ghost");
        assert_eq!(id.email, "10137+ghost@users.noreply.github.com");
    }

    #[test]
    fn parse_gh_user_json_rejects_empty_login() {
        // Defensive: an empty login would produce a structurally
        // valid but useless identity. Treat as no-identity.
        let payload = br#"{"login":"","id":1,"name":"X","email":"x@example.com"}"#;
        assert!(parse_gh_user_json(payload).is_none());
    }

    #[test]
    fn parse_gh_user_json_rejects_garbage() {
        assert!(parse_gh_user_json(b"not json").is_none());
        assert!(parse_gh_user_json(b"{}").is_none());
        assert!(parse_gh_user_json(b"").is_none());
    }

    #[test]
    fn parse_gh_user_json_hidden_email_without_id_yields_none() {
        // If both email and id are missing/null, we have no usable
        // address — return None so the caller can fall back further.
        let payload = br#"{"login":"weird","name":"Weird","email":null}"#;
        assert!(parse_gh_user_json(payload).is_none());
    }

    // ── injection guards ──────────────────────────────────────────

    #[test]
    fn parse_gh_user_json_rejects_newline_in_name() {
        // The exact attack we're guarding against: a display name
        // containing `\n[core]\n\tpager = …` would inject a [core]
        // section into the guest gitconfig. is_config_safe rejects
        // any ASCII control byte, so parse_gh_user_json returns None
        // and the caller falls through to the host gitconfig.
        let payload = br#"{"login":"x","id":1,"name":"Foo\n[core]\n\tpager = bad","email":"a@b"}"#;
        assert!(parse_gh_user_json(payload).is_none());
    }

    #[test]
    fn parse_gh_user_json_rejects_newline_in_email() {
        let payload = br#"{"login":"x","id":1,"name":"OK","email":"a@b\n[user]\nname=evil"}"#;
        assert!(parse_gh_user_json(payload).is_none());
    }

    #[test]
    fn parse_gh_user_json_rejects_invalid_login() {
        // Colon, slash, leading dash, length > 39 — all rejected so
        // hosts.yml interpolation can't smuggle in extra YAML fields
        // (`user: foo\n  oauth_token: stolen`).
        for bad in [
            r#"{"login":"foo:bar","id":1,"name":"X","email":"x@y"}"#,
            r#"{"login":"-leading","id":1,"name":"X","email":"x@y"}"#,
            r#"{"login":"trailing-","id":1,"name":"X","email":"x@y"}"#,
            r#"{"login":"a/b","id":1,"name":"X","email":"x@y"}"#,
            // 40 chars (max is 39)
            r#"{"login":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","id":1,"name":"X","email":"x@y"}"#,
        ] {
            assert!(
                parse_gh_user_json(bad.as_bytes()).is_none(),
                "expected None for: {bad}"
            );
        }
    }

    #[test]
    fn parse_gh_user_json_accepts_unicode_name() {
        // Non-ASCII printable chars are fine — only control bytes
        // are rejected.
        let payload = "{\"login\":\"u\",\"id\":1,\"name\":\"Évgeny Бoger 你好\",\"email\":\"a@b\"}";
        let id = parse_gh_user_json(payload.as_bytes()).expect("parse");
        assert_eq!(id.name, "Évgeny Бoger 你好");
    }

    #[test]
    fn parse_gh_user_json_handles_large_user_id() {
        // u64 user ids above i64::MAX would have been silently
        // dropped by the old `as_i64` path; the noreply fallback
        // must still work.
        let payload = br#"{"login":"big","id":18446744073709551610,"name":null,"email":null}"#;
        let id = parse_gh_user_json(payload).expect("parse");
        assert_eq!(
            id.email,
            "18446744073709551610+big@users.noreply.github.com"
        );
    }

    #[test]
    fn is_config_safe_classifications() {
        // Accept printable ASCII, common symbols, unicode.
        assert!(is_config_safe("Evgeny Boger"));
        assert!(is_config_safe("a@b.com"));
        assert!(is_config_safe("Foo [Bar] = baz"));
        assert!(is_config_safe("Évgeny 你好"));
        // Reject ASCII controls.
        assert!(!is_config_safe(""));
        assert!(!is_config_safe("a\nb"));
        assert!(!is_config_safe("a\rb"));
        assert!(!is_config_safe("a\tb"));
        assert!(!is_config_safe("a\0b"));
        assert!(!is_config_safe("a\x7fb")); // DEL
    }

    #[test]
    fn is_valid_gh_login_classifications() {
        assert!(is_valid_gh_login("evgeny-boger"));
        assert!(is_valid_gh_login("octocat"));
        assert!(is_valid_gh_login("a"));
        assert!(is_valid_gh_login(&"a".repeat(39)));
        // Length cap.
        assert!(!is_valid_gh_login(&"a".repeat(40)));
        // Disallowed chars / positions.
        assert!(!is_valid_gh_login(""));
        assert!(!is_valid_gh_login("-leading"));
        assert!(!is_valid_gh_login("trailing-"));
        assert!(!is_valid_gh_login("has space"));
        assert!(!is_valid_gh_login("has:colon"));
        assert!(!is_valid_gh_login("has/slash"));
        assert!(!is_valid_gh_login("has\nnewline"));
    }

    #[test]
    fn agy_placeholder_token_uses_checked_expiry_rules() {
        let value = agy_placeholder_token(Some(4_102_444_800_000));
        assert_eq!(
            value,
            serde_json::json!({
                "access_token": ANTIGRAVITY_ACCESS_PLACEHOLDER,
                "refresh_token": ANTIGRAVITY_REFRESH_PLACEHOLDER,
                "token_type": "Bearer",
                "auth_method": "oauth-personal",
                "expiry": "2100-01-01T00:00:00Z",
            })
        );
        // Past but representable stays emitted so agy refreshes through the hook.
        assert_eq!(
            agy_placeholder_token(Some(0))["expiry"],
            "1970-01-01T00:00:00Z"
        );
        // Absent and out-of-range values omit `expiry` instead of failing.
        for expiry in [None, Some(253_402_300_800_000), Some(i64::MAX)] {
            let value = agy_placeholder_token(expiry);
            assert!(value.get("expiry").is_none(), "{value}");
            assert_eq!(value.as_object().unwrap().len(), 4);
        }
    }

    #[test]
    fn agy_placement_failure_leaves_pi_placement_and_token_file() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(host_secret_dir_path(state.path())).unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        let fork = tempfile::tempdir().unwrap();

        let fork_home = PiHome::Host(fork.path().to_path_buf());
        let result = refresh_antigravity_with(
            state.path(),
            &guest,
            &fork_home,
            place_pi_antigravity_placeholder,
            |_, _| Err(anyhow::anyhow!("injected agy placement failure")),
        );
        let token_file = result
            .expect("a single placement failure keeps the provider wired")
            .expect("token file returned");
        assert_eq!(std::fs::read_to_string(&token_file).unwrap(), "fake");
        let pi: Value =
            serde_json::from_slice(&std::fs::read(fork.path().join("agent/auth.json")).unwrap())
                .unwrap();
        assert_eq!(pi["antigravity"]["access"], ANTIGRAVITY_ACCESS_PLACEHOLDER);
        assert!(!state.path().join(AGY_GUEST_TOKEN_PATH).exists());
    }

    #[test]
    fn pi_placement_failure_preserves_guest_auth_and_writes_agy() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(host_secret_dir_path(state.path())).unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        let fork = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(fork.path().join("agent")).unwrap();
        let original = br#"{"antigravity":{"type":"oauth","access":"guest-authored-real"}}"#;
        std::fs::write(fork.path().join("agent/auth.json"), original).unwrap();

        let fork_home = PiHome::Host(fork.path().to_path_buf());
        let result = refresh_antigravity_with(
            state.path(),
            &guest,
            &fork_home,
            |_, _, _| Err(anyhow::anyhow!("injected pi placement failure")),
            place_agy_antigravity_placeholder,
        );
        let token_file = result
            .expect("a single placement failure keeps the provider wired")
            .expect("token file returned");
        assert_eq!(std::fs::read_to_string(&token_file).unwrap(), "fake");
        assert_eq!(
            std::fs::read(fork.path().join("agent/auth.json")).unwrap(),
            original,
            "a failed Pi placement must leave the guest-authored document intact"
        );
        let agy: Value = serde_json::from_slice(
            &std::fs::read(state.path().join(AGY_GUEST_TOKEN_PATH)).unwrap(),
        )
        .unwrap();
        assert_eq!(agy["access_token"], ANTIGRAVITY_ACCESS_PLACEHOLDER);
    }

    fn no_staged_antigravity_token_left(state: &Path) {
        let staged: Vec<String> = std::fs::read_dir(host_secret_dir_path(state))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".antigravity.stage."))
            .collect();
        assert!(staged.is_empty(), "staged token files left: {staged:?}");
    }

    #[test]
    fn both_antigravity_placements_failing_keeps_a_previous_token_and_discards_staged() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(host_secret_dir_path(state.path())).unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        let fork = tempfile::tempdir().unwrap();
        let fork_home = PiHome::Host(fork.path().to_path_buf());

        // Fresh state: both fail -> no published token file and no staged leftover.
        let result = refresh_antigravity_with(
            state.path(),
            &guest,
            &fork_home,
            |_, _, _| Err(anyhow::anyhow!("injected pi placement failure")),
            |_, _| Err(anyhow::anyhow!("injected agy placement failure")),
        );
        assert!(
            result.is_err(),
            "both failed placements must unwire capture"
        );
        assert!(!antigravity_token_path(state.path()).exists());
        assert!(!state.path().join(AGY_GUEST_TOKEN_PATH).exists());
        assert!(!fork.path().join("agent/auth.json").exists());
        no_staged_antigravity_token_left(state.path());

        // Seeded previous session token: both fail -> exact prior bytes survive.
        let token_file = antigravity_token_path(state.path());
        std::fs::write(&token_file, "previous-session-token").unwrap();
        let result = refresh_antigravity_with(
            state.path(),
            &guest,
            &fork_home,
            |_, _, _| Err(anyhow::anyhow!("injected pi placement failure")),
            |_, _| Err(anyhow::anyhow!("injected agy placement failure")),
        );
        assert!(result.is_err());
        assert_eq!(
            std::fs::read_to_string(&token_file).unwrap(),
            "previous-session-token",
            "a failed launch must not delete the published host token"
        );
        no_staged_antigravity_token_left(state.path());
    }

    #[test]
    fn antigravity_clears_continue_independently_and_report_each_owner() {
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        let pi_home = PiHome::State;
        guest
            .atomic_write(
                Path::new(AGY_GUEST_TOKEN_PATH),
                agy_placeholder_token(Some(4_102_444_800_000))
                    .to_string()
                    .as_bytes(),
                0o600,
            )
            .unwrap();
        guest
            .atomic_write(
                Path::new(PI_GUEST_AUTH_PATH),
                format!(
                    r#"{{"antigravity":{{"type":"oauth","access":"{ANTIGRAVITY_ACCESS_PLACEHOLDER}"}}}}"#
                )
                .as_bytes(),
                0o600,
            )
            .unwrap();

        // Pi cleanup fails: the real agy clearer still removes our file.
        let failures = collect_antigravity_clear_failures(
            || Err(anyhow::anyhow!("injected pi clear failure")),
            || clear_stale_agy_placeholder(&guest),
        );
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].0, "pi");
        assert!(!state.path().join(AGY_GUEST_TOKEN_PATH).exists());

        // Symmetric: agy cleanup fails, the real Pi clearer still removes ours.
        guest
            .atomic_write(
                Path::new(AGY_GUEST_TOKEN_PATH),
                agy_placeholder_token(None).to_string().as_bytes(),
                0o600,
            )
            .unwrap();
        let failures = collect_antigravity_clear_failures(
            || clear_stale_antigravity_placeholder(&guest, &pi_home),
            || Err(anyhow::anyhow!("injected agy clear failure")),
        );
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].0, "agy");
        let pi = guest.read(Path::new(PI_GUEST_AUTH_PATH)).unwrap();
        assert!(pi.is_none(), "the Pi placeholder file should be removed");

        // Both clearers failing reports both owner labels independently.
        let failures = collect_antigravity_clear_failures(
            || Err(anyhow::anyhow!("pi failure")),
            || Err(anyhow::anyhow!("agy failure")),
        );
        let owners: Vec<&str> = failures.iter().map(|(owner, _)| *owner).collect();
        assert_eq!(owners, ["pi", "agy"]);
    }

    #[test]
    fn agy_clear_preserves_a_login_replaced_between_read_and_clear() {
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        let relative = Path::new(AGY_GUEST_TOKEN_PATH);
        guest
            .atomic_write(
                relative,
                agy_placeholder_token(Some(4_102_444_800_000))
                    .to_string()
                    .as_bytes(),
                0o600,
            )
            .unwrap();
        let replacement = br#"{"access_token":"guest-fresh-login","refresh_token":"fresh-refresh","token_type":"Bearer","auth_method":"oauth-personal"}"#;
        clear_stale_agy_placeholder_with(&guest, || {
            guest.remove_file(relative).unwrap();
            guest.atomic_write(relative, replacement, 0o600).unwrap();
        })
        .unwrap();
        assert_eq!(
            guest.read(relative).unwrap().unwrap(),
            replacement,
            "a login replaced after classification must survive cleanup"
        );
    }

    #[test]
    fn agy_clear_preserves_an_in_place_rewrite_between_read_and_clear() {
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        let relative = Path::new(AGY_GUEST_TOKEN_PATH);
        guest
            .atomic_write(
                relative,
                agy_placeholder_token(Some(4_102_444_800_000))
                    .to_string()
                    .as_bytes(),
                0o600,
            )
            .unwrap();
        let replacement = br#"{"access_token":"guest-fresh-login","refresh_token":"fresh-refresh","token_type":"Bearer","auth_method":"oauth-personal"}"#;
        clear_stale_agy_placeholder_with(&guest, || {
            std::fs::write(state.path().join(AGY_GUEST_TOKEN_PATH), replacement).unwrap();
        })
        .unwrap();
        assert_eq!(
            guest.read(relative).unwrap().unwrap(),
            replacement,
            "a same-inode login rewrite after classification must survive cleanup"
        );
    }

    #[test]
    fn pi_placeholder_io_refuses_symlinked_and_oversized_auth_and_agy_still_places() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(host_secret_dir_path(state.path())).unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        let pi_home = PiHome::State;

        // A guest-planted symlink in the state Pi home must fail the Pi read
        // and write without touching the target; agy still places.
        let outside = tempfile::tempdir().unwrap();
        let original = br#"{"deepseek":{"type":"api","key":"keep-me"}}"#;
        std::fs::write(outside.path().join("auth.json"), original).unwrap();
        std::fs::create_dir_all(state.path().join("pi")).unwrap();
        std::os::unix::fs::symlink(outside.path(), state.path().join("pi/agent")).unwrap();
        let token_file = refresh_antigravity(state.path(), &guest, &pi_home)
            .expect("agy placement keeps the provider wired")
            .expect("token file returned");
        assert_eq!(std::fs::read_to_string(&token_file).unwrap(), "fake");
        assert_eq!(
            std::fs::read(outside.path().join("auth.json")).unwrap(),
            original,
            "the Pi placement must not read or rewrite through a symlinked root"
        );
        let agy: Value = serde_json::from_slice(
            &std::fs::read(state.path().join(AGY_GUEST_TOKEN_PATH)).unwrap(),
        )
        .unwrap();
        assert_eq!(agy["access_token"], ANTIGRAVITY_ACCESS_PLACEHOLDER);

        // An oversized Pi auth document is refused by the bounded read; the
        // existing bytes stay and agy still places.
        std::fs::remove_file(state.path().join("pi/agent")).unwrap();
        let oversized = vec![b'x'; 8 * 1024 * 1024 + 1];
        guest.remove_file(Path::new(AGY_GUEST_TOKEN_PATH)).unwrap();
        std::fs::create_dir_all(state.path().join("pi/agent")).unwrap();
        std::fs::write(state.path().join("pi/agent/auth.json"), &oversized).unwrap();
        let token_file = refresh_antigravity(state.path(), &guest, &pi_home)
            .expect("agy placement keeps the provider wired")
            .expect("token file returned");
        assert_eq!(std::fs::read_to_string(&token_file).unwrap(), "fake");
        assert_eq!(
            std::fs::read(state.path().join("pi/agent/auth.json")).unwrap(),
            oversized
        );
        assert!(state.path().join(AGY_GUEST_TOKEN_PATH).exists());
    }

    #[test]
    fn agy_clear_spares_real_and_malformed_tokens_and_creates_nothing() {
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
        // Missing path: ok and no directory created.
        clear_stale_agy_placeholder(&guest).unwrap();
        assert!(!state.path().join(AGY_GUEST_TOKEN_PATH).exists());

        for body in [
            &br#"{"access_token":"real-guest-token","refresh_token":"r"}"#[..],
            &br#"not json"#[..],
            &br#"{"access_token":"msb-antigravity-placeholder-a-v1-extra"}"#[..],
        ] {
            guest
                .atomic_write(Path::new(AGY_GUEST_TOKEN_PATH), body, 0o600)
                .unwrap();
            clear_stale_agy_placeholder(&guest).unwrap();
            assert_eq!(
                guest
                    .read(Path::new(AGY_GUEST_TOKEN_PATH))
                    .unwrap()
                    .unwrap(),
                body,
                "a non-placeholder agy token must survive"
            );
        }
    }

    // ── #871 host-environment seam ────────────────────────────────

    #[test]
    fn discover_host_git_identity_with_reads_the_in_memory_identity() {
        let host = InMemoryHost::new().with_git_identity(HostGitIdentity {
            name: "Test User".into(),
            email: "test@example.com".into(),
            gh_login: Some("test-user".into()),
        });
        let found = discover_host_git_identity_with(&host).expect("configured identity");
        assert_eq!(found.name, "Test User");
        assert_eq!(found.email, "test@example.com");
        assert_eq!(found.gh_login.as_deref(), Some("test-user"));
        assert!(discover_host_git_identity_with(&InMemoryHost::new()).is_none());
    }

    fn owned_state_dir() -> (tempfile::TempDir, PathBuf) {
        let owner = tempfile::tempdir().unwrap();
        let state = owner.path().join("state");
        std::fs::create_dir_all(&state).unwrap();
        (owner, state)
    }

    /// Seed one `$HOME` with a usable host credential for every provider, plus
    /// a BYO-only OpenCode `auth.json` (no synthetic `openai` row). The BYO-only
    /// shape keeps the un-replaced and replaced halves of
    /// `a_replaced_opencode_retires_the_model_pin` comparable.
    fn seed_host_credentials(home: &Path) {
        for (relative, bytes) in [
            (
                ".claude/.credentials.json",
                &br#"{"claudeAiOauth":{"accessToken":"fake"}}"#[..],
            ),
            (
                ".codex/auth.json",
                &br#"{"tokens":{"access_token":"fake"}}"#[..],
            ),
            (
                ".cache/claude-vm/copilot-token.json",
                &br#"{"access_token":"fake"}"#[..],
            ),
            (
                ".local/share/opencode/auth.json",
                &br#"{"zai":{"type":"api","key":"user-key"}}"#[..],
            ),
            (
                ".pi/agent/auth.json",
                &br#"{"antigravity":{"type":"oauth","access":"fake","refresh":"fake-refresh","expires":4102444800000,"projectId":"fake-project"}}"#[..],
            ),
        ] {
            let path = home.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
    }

    #[derive(Clone, Copy)]
    enum HostFileFixture {
        Missing,
        Bytes(&'static [u8]),
        Directory,
        Oversized,
    }

    fn seed_host_file(path: &Path, fixture: &HostFileFixture) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        match fixture {
            HostFileFixture::Missing => {}
            HostFileFixture::Bytes(bytes) => {
                std::fs::write(path, bytes).unwrap();
            }
            HostFileFixture::Directory => {
                std::fs::create_dir_all(path).unwrap();
            }
            HostFileFixture::Oversized => {
                let oversized = vec![b'x'; MAX_HOST_CREDENTIAL_FILE_BYTES as usize + 1];
                std::fs::write(path, oversized).unwrap();
            }
        }
    }

    #[test]
    fn copilot_gone_at_recheck_falls_back_and_present_failure_errors() {
        let bin = tempfile::tempdir().unwrap();
        let gh_file = bin.path().join("gh-token");
        std::fs::write(&gh_file, "gho_temp_gh_token\n").unwrap();

        let (_owner, state) = owned_state_dir();
        std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
        let gone = InMemoryHost::new()
            .with_host_credential_gone_at_recheck(SingleLocationProvider::Copilot);
        let token_file = refresh_copilot(&state, Some(&gh_file), &gone)
            .unwrap()
            .expect("gone-at-recheck falls through to the gh token");
        assert_eq!(token_file, copilot_token_path(&state));
        assert_eq!(
            std::fs::read_to_string(&token_file).unwrap(),
            "gho_temp_gh_token"
        );

        let (_owner, state) = owned_state_dir();
        std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
        let failed = InMemoryHost::new()
            .with_host_credential_failed_at_recheck(SingleLocationProvider::Copilot);
        let error = refresh_copilot(&state, Some(&gh_file), &failed).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("reading copilot"), "{text}");
        assert!(!copilot_token_path(&state).exists());
    }

    #[test]
    fn production_openai_and_opencode_read_parity() {
        const INVALID_UTF8: &[u8] = &[0xff, 0xfe];
        let mut env = crate::test_env::guard();
        let (_state_owner, state) = owned_state_dir();
        let guest = GuestStateDir::open(&state).unwrap();
        for (name, fixture) in [
            ("missing", HostFileFixture::Missing),
            ("malformed", HostFileFixture::Bytes(br#"not valid json"#)),
            ("invalid_utf8", HostFileFixture::Bytes(INVALID_UTF8)),
            ("directory", HostFileFixture::Directory),
            ("oversized", HostFileFixture::Oversized),
        ] {
            let home = tempfile::tempdir().unwrap();
            env.set_var("HOME", home.path());
            let openai_path = home.path().join(".codex/auth.json");
            let opencode_path = home.path().join(".local/share/opencode/auth.json");
            seed_host_file(&openai_path, &fixture);
            seed_host_file(&opencode_path, &fixture);

            let openai_error = refresh_openai(&state, &guest, &SystemHost).unwrap_err();
            let openai_text = format!("{openai_error:#}");
            let oauth_error = opencode_oauth_entry(&SystemHost).unwrap_err();
            let oauth_text = format!("{oauth_error:#}");
            for (label, text) in [
                ("refresh_openai", &openai_text),
                ("opencode_oauth_entry", &oauth_text),
            ] {
                let path = openai_path.display().to_string();
                match fixture {
                    HostFileFixture::Missing => assert!(
                        text.contains(&format!("opening {path}")),
                        "{name} {label}: {text}"
                    ),
                    HostFileFixture::Bytes(bytes) if std::str::from_utf8(bytes).is_err() => {
                        assert!(
                            text.contains(&format!("reading {path}")),
                            "{name} {label}: {text}"
                        )
                    }
                    HostFileFixture::Bytes(_) => assert!(
                        text.contains(&format!("parsing {path}")),
                        "{name} {label}: {text}"
                    ),
                    HostFileFixture::Directory => assert!(
                        text.contains("not a regular file") && text.contains(&path),
                        "{name} {label}: {text}"
                    ),
                    HostFileFixture::Oversized => assert!(
                        text.contains("exceeds its size limit") && text.contains(&path),
                        "{name} {label}: {text}"
                    ),
                }
            }
            assert!(!openai_token_path(&state).exists(), "{name}");

            let skipped =
                refresh_opencode_with_host(&SystemHost, &state, &guest, true, None).unwrap();
            assert!(
                skipped.api_providers.is_empty(),
                "{name}: OpenCode BYO read must skip failures"
            );
        }
        env.remove_var("HOME");
        assert!(
            refresh_openai(&state, &guest, &SystemHost)
                .unwrap()
                .is_none()
        );
        assert!(opencode_oauth_entry(&SystemHost).unwrap().is_none());
        assert!(
            refresh_opencode_with_host(&SystemHost, &state, &guest, true, None)
                .unwrap()
                .api_providers
                .is_empty()
        );
    }

    #[test]
    fn production_copilot_read_parity_and_fallback() {
        let mut env = crate::test_env::guard();
        let gh_dir = tempfile::tempdir().unwrap();
        let gh_file = gh_dir.path().join("gh");
        std::fs::write(&gh_file, "gho_temp_gh_token\n").unwrap();

        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let cache = home.path().join(".cache/claude-vm/copilot-token.json");
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, br#"{"access_token":"gho_cache_token"}"#).unwrap();
        let (_state_owner, state) = owned_state_dir();
        std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
        let token = refresh_copilot(&state, Some(&gh_file), &SystemHost)
            .unwrap()
            .expect("valid cache token wins");
        assert_eq!(std::fs::read_to_string(&token).unwrap(), "gho_cache_token");

        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let cache = home.path().join(".cache/claude-vm/copilot-token.json");
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, b"not valid json").unwrap();
        let (_state_owner, state) = owned_state_dir();
        std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
        let token = refresh_copilot(&state, Some(&gh_file), &SystemHost)
            .unwrap()
            .expect("malformed cache falls through to the gh token");
        assert_eq!(
            std::fs::read_to_string(&token).unwrap(),
            "gho_temp_gh_token"
        );

        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let (_state_owner, state) = owned_state_dir();
        std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
        let token = refresh_copilot(&state, Some(&gh_file), &SystemHost)
            .unwrap()
            .expect("missing cache falls through to the gh token");
        assert_eq!(
            std::fs::read_to_string(&token).unwrap(),
            "gho_temp_gh_token"
        );

        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let cache = home.path().join(".cache/claude-vm/copilot-token.json");
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, [0xffu8, 0xfe]).unwrap();
        let (_state_owner, state) = owned_state_dir();
        std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
        let error = refresh_copilot(&state, Some(&gh_file), &SystemHost).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("Copilot cache is not UTF-8"), "{text}");
        assert!(
            text.contains(&format!("reading {}", cache.display())),
            "{text}"
        );
        assert!(!copilot_token_path(&state).exists());

        for fixture in [HostFileFixture::Directory, HostFileFixture::Oversized] {
            let home = tempfile::tempdir().unwrap();
            env.set_var("HOME", home.path());
            let cache = home.path().join(".cache/claude-vm/copilot-token.json");
            seed_host_file(&cache, &fixture);
            let (_state_owner, state) = owned_state_dir();
            std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
            let error = refresh_copilot(&state, Some(&gh_file), &SystemHost).unwrap_err();
            let text = format!("{error:#}");
            assert!(
                text.contains(&format!("reading {}", cache.display())),
                "{text}"
            );
            assert!(!copilot_token_path(&state).exists());
        }

        env.remove_var("HOME");
        let (_state_owner, state) = owned_state_dir();
        std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
        let token = refresh_copilot(&state, Some(&gh_file), &SystemHost)
            .unwrap()
            .expect("unset HOME falls through to the gh token");
        assert_eq!(
            std::fs::read_to_string(&token).unwrap(),
            "gho_temp_gh_token"
        );
    }

    #[test]
    fn production_antigravity_read_parity() {
        let mut env = crate::test_env::guard();
        let (_state_owner, state) = owned_state_dir();
        let guest = GuestStateDir::open(&state).unwrap();
        let pi_home = PiHome::State;

        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        assert!(
            refresh_antigravity_with_host(
                &SystemHost,
                &state,
                &guest,
                &pi_home,
                place_pi_antigravity_placeholder,
                place_agy_antigravity_placeholder,
            )
            .unwrap()
            .is_none()
        );

        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let auth_path = home.path().join(".pi/agent/auth.json");
        seed_host_file(&auth_path, &HostFileFixture::Bytes(b"not valid json"));
        let error = refresh_antigravity_with_host(
            &SystemHost,
            &state,
            &guest,
            &pi_home,
            place_pi_antigravity_placeholder,
            place_agy_antigravity_placeholder,
        )
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains(&format!("parsing {}", auth_path.display())),
            "{text}"
        );

        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let auth_path = home.path().join(".pi/agent/auth.json");
        seed_host_file(&auth_path, &HostFileFixture::Bytes(&[0xff, 0xfe]));
        let error = refresh_antigravity_with_host(
            &SystemHost,
            &state,
            &guest,
            &pi_home,
            place_pi_antigravity_placeholder,
            place_agy_antigravity_placeholder,
        )
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains(&format!("parsing {}", auth_path.display())),
            "{text}"
        );

        for fixture in [HostFileFixture::Directory, HostFileFixture::Oversized] {
            let home = tempfile::tempdir().unwrap();
            env.set_var("HOME", home.path());
            let auth_path = home.path().join(".pi/agent/auth.json");
            seed_host_file(&auth_path, &fixture);
            assert!(
                refresh_antigravity_with_host(
                    &SystemHost,
                    &state,
                    &guest,
                    &pi_home,
                    place_pi_antigravity_placeholder,
                    place_agy_antigravity_placeholder,
                )
                .unwrap()
                .is_none()
            );
        }

        env.remove_var("HOME");
        assert!(
            refresh_antigravity_with_host(
                &SystemHost,
                &state,
                &guest,
                &pi_home,
                place_pi_antigravity_placeholder,
                place_agy_antigravity_placeholder,
            )
            .unwrap()
            .is_none()
        );
        assert!(!antigravity_token_path(&state).exists());
        assert!(!state.join("pi/agent/auth.json").exists());
        assert!(!state.join(AGY_GUEST_TOKEN_PATH).exists());
    }

    fn assert_production_diagnostic_path_rendering(home: &Path) {
        let (_state_owner, state) = owned_state_dir();
        let guest = GuestStateDir::open(&state).unwrap();

        let openai_path = home.join(".codex/auth.json");
        std::fs::create_dir_all(openai_path.parent().unwrap()).unwrap();
        std::fs::write(&openai_path, b"not valid json").unwrap();
        for (label, error) in [
            (
                "refresh_openai parse",
                refresh_openai(&state, &guest, &SystemHost).unwrap_err(),
            ),
            (
                "opencode_oauth_entry parse",
                opencode_oauth_entry(&SystemHost).unwrap_err(),
            ),
        ] {
            let text = format!("{error:#}");
            assert!(
                text.contains(&format!("parsing {}", openai_path.display())),
                "{label}: {text}"
            );
        }

        std::fs::write(&openai_path, [0xffu8, 0xfe]).unwrap();
        for (label, error) in [
            (
                "refresh_openai utf8",
                refresh_openai(&state, &guest, &SystemHost).unwrap_err(),
            ),
            (
                "opencode_oauth_entry utf8",
                opencode_oauth_entry(&SystemHost).unwrap_err(),
            ),
        ] {
            let text = format!("{error:#}");
            assert!(
                text.contains(&format!("reading {}", openai_path.display())),
                "{label}: {text}"
            );
        }

        std::fs::remove_file(&openai_path).unwrap();
        let error = refresh_openai(&state, &guest, &SystemHost).unwrap_err();
        let text = format!("{error:#}");
        let escaped_openai = crate::one_line::path(&openai_path).to_string();
        assert!(
            text.contains(&format!("opening {escaped_openai}")),
            "bounded reader error must escape the path: {text}"
        );
        assert!(
            !text.contains(&format!("opening {}", openai_path.display())),
            "bounded reader error must not use raw display: {text}"
        );

        let cache = home.join(".cache/claude-vm/copilot-token.json");
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, [0xffu8, 0xfe]).unwrap();
        std::fs::create_dir_all(host_secret_dir_path(&state)).unwrap();
        let error = refresh_copilot(&state, None, &SystemHost).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("Copilot cache is not UTF-8"), "{text}");
        assert!(
            text.contains(&format!("reading {}", cache.display())),
            "Copilot outer context must keep legacy display rendering: {text}"
        );

        let auth_path = home.join(".pi/agent/auth.json");
        std::fs::create_dir_all(auth_path.parent().unwrap()).unwrap();
        std::fs::write(&auth_path, b"not valid json").unwrap();
        let error = refresh_antigravity_with_host(
            &SystemHost,
            &state,
            &guest,
            &PiHome::State,
            place_pi_antigravity_placeholder,
            place_agy_antigravity_placeholder,
        )
        .unwrap_err();
        let text = format!("{error:#}");
        let escaped_auth = crate::one_line::path(&auth_path).to_string();
        assert!(
            text.contains(&format!("parsing {escaped_auth}")),
            "Antigravity parse context must escape the path: {text}"
        );
        assert!(
            !text.contains(&format!("parsing {}", auth_path.display())),
            "Antigravity parse context must not use raw display: {text}"
        );
    }

    #[test]
    fn production_diagnostic_path_rendering_with_control_byte_home() {
        let mut env = crate::test_env::guard();
        let owner = tempfile::tempdir().unwrap();
        let home = owner.path().join("home\nline");
        std::fs::create_dir_all(&home).unwrap();
        env.set_var("HOME", &home);
        assert_production_diagnostic_path_rendering(&home);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn production_diagnostic_path_rendering_with_non_utf8_home() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt as _;

        let mut env = crate::test_env::guard();
        let owner = tempfile::tempdir().unwrap();
        let mut name = b"home".to_vec();
        name.push(0xff);
        let home = owner.path().join(OsString::from_vec(name));
        std::fs::create_dir_all(&home).unwrap();
        env.set_var("HOME", &home);
        assert_production_diagnostic_path_rendering(&home);
    }

    #[test]
    fn antigravity_debug_event_is_silent_without_home_and_emitted_for_known_read_failure() {
        const CHILD: &str = "AGENT_VM_TEST_ANTIGRAVITY_DEBUG_CHILD";
        if std::env::var_os(CHILD).is_some() {
            #[derive(Clone, Default)]
            struct CaptureWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
            impl std::io::Write for CaptureWriter {
                fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                    self.0.lock().unwrap().extend_from_slice(bytes);
                    Ok(bytes.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
                type Writer = CaptureWriter;
                fn make_writer(&'a self) -> Self::Writer {
                    self.clone()
                }
            }

            let writer = CaptureWriter::default();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .with_writer(writer.clone())
                .finish();
            let _default = tracing::subscriber::set_default(subscriber);
            tracing::callsite::rebuild_interest_cache();
            let logs = || String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();

            let mut env = crate::test_env::guard();
            env.remove_var("HOME");
            let (_state_owner, state) = owned_state_dir();
            let guest = GuestStateDir::open(&state).unwrap();
            let pi_home = PiHome::State;
            assert!(
                refresh_antigravity_with_host(
                    &SystemHost,
                    &state,
                    &guest,
                    &pi_home,
                    place_pi_antigravity_placeholder,
                    place_agy_antigravity_placeholder,
                )
                .unwrap()
                .is_none()
            );
            assert!(
                !logs().contains("no host Antigravity credential"),
                "unset HOME must be silent: {}",
                logs()
            );

            writer.0.lock().unwrap().clear();
            let home = tempfile::tempdir().unwrap();
            env.set_var("HOME", home.path());
            assert!(
                refresh_antigravity_with_host(
                    &SystemHost,
                    &state,
                    &guest,
                    &pi_home,
                    place_pi_antigravity_placeholder,
                    place_agy_antigravity_placeholder,
                )
                .unwrap()
                .is_none()
            );
            let text = logs();
            assert!(
                text.contains("no host Antigravity credential"),
                "failed read at a known path must emit the debug event: {text}"
            );
            return;
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "secrets::tests::antigravity_debug_event_is_silent_without_home_and_emitted_for_known_read_failure",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "child failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("test result: ok. 1 passed; 0 failed"),
            "child must run the exact test once\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    #[test]
    fn default_git_identity_uses_fresh_cache_real_git_config_fallback_and_placeholder_rejection() {
        let mut env = crate::test_env::guard();
        let owner = tempfile::tempdir().unwrap();
        let home = owner.path().join("home");
        let state_root = owner.path().join("state-root");
        let xdg_config = owner.path().join("xdg-config");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&state_root).unwrap();
        std::fs::create_dir_all(&xdg_config).unwrap();
        env.set_var("HOME", &home);
        env.set_var("AGENT_VM_STATE_DIR", &state_root);
        env.set_var("XDG_CONFIG_HOME", &xdg_config);
        env.remove_var("XDG_STATE_HOME");
        env.remove_var("GIT_CONFIG_GLOBAL");

        let original_path = std::env::var_os("PATH").unwrap_or_default();
        let mut path_without_gh: Vec<PathBuf> = std::env::split_paths(&original_path)
            .filter(|dir| !dir.join("gh").exists())
            .collect();
        if !path_without_gh.iter().any(|dir| dir.join("git").is_file()) {
            let git = std::env::split_paths(&original_path)
                .map(|dir| dir.join("git"))
                .find(|path| path.is_file())
                .expect("git must be on PATH for the fallback check");
            let bin = owner.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            std::os::unix::fs::symlink(git, bin.join("git")).unwrap();
            path_without_gh.insert(0, bin);
        }
        assert!(
            !path_without_gh.iter().any(|dir| dir.join("gh").exists()),
            "the isolated PATH must not contain gh"
        );
        env.set_var(
            "PATH",
            std::env::join_paths(&path_without_gh).expect("valid isolated PATH"),
        );
        assert!(
            std::process::Command::new("gh").output().is_err(),
            "gh must be unavailable for the fallback check"
        );

        let gitconfig = home.join(".gitconfig");
        std::fs::write(
            &gitconfig,
            "[user]\n\tname = \"Quoted Git User\"\n\temail = git-config@example.com\n",
        )
        .unwrap();

        let cache = state_root.join("cache/host-git-identity");
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(&cache, "Cached User\ncached@example.com\ncached-login\n").unwrap();
        let cached = discover_host_git_identity().expect("fresh cache wins");
        assert_eq!(cached.name, "Cached User");
        assert_eq!(cached.email, "cached@example.com");
        assert_eq!(cached.gh_login.as_deref(), Some("cached-login"));

        let stale = std::time::SystemTime::now() - std::time::Duration::from_secs(25 * 60 * 60);
        let cache_file = std::fs::OpenOptions::new()
            .write(true)
            .open(&cache)
            .unwrap();
        cache_file
            .set_times(std::fs::FileTimes::new().set_modified(stale))
            .unwrap();
        drop(cache_file);

        let fallback = discover_host_git_identity().expect("stale cache falls back to git config");
        assert_eq!(fallback.name, "Quoted Git User");
        assert_eq!(fallback.email, "git-config@example.com");
        assert!(fallback.gh_login.is_none());

        std::fs::remove_file(&cache).unwrap();
        std::fs::write(
            &gitconfig,
            "[user]\n\tname = agent-vm\n\temail = agent-vm@msb.local\n",
        )
        .unwrap();
        assert!(
            discover_host_git_identity().is_none(),
            "the nested-agent-vm placeholder identity must be rejected"
        );
    }
}
