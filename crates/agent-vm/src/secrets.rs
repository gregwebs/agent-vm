//! Host-rooted credentials.
//!
//! At launch we snapshot the host's Claude / Codex credential files,
//! write placeholder credentials into the guest-side state directory,
//! and return the per-project token-file *paths* to the launcher. The
//! launcher registers them as microsandbox `SecretSource::File`
//! entries; the microsandbox proxy re-reads the file on every TLS-intercepted
//! connection so a host-side rotation is picked up on the next request.
//!
//! The same token files are rewritten by the hook's private OAuth-refresh
//! module when an in-VM agent's OAuth refresh attempt fires.
//!
//! Placeholders are stable per-version so credentials JSON written by
//! a prior invocation is still valid for the current one.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::Value;
use vstd::prelude::*;

use crate::credential_provider::{self, CredentialProvider, ProviderSet};
use crate::defaults::CHROME_MCP_WRAPPER_PATH;
use crate::host_credential;
#[cfg(test)]
use crate::host_environment::InMemoryHost;
use crate::host_environment::{
    HostCredentialLocation, HostCredentialReadError, HostEnvironment, SingleLocationProvider,
    SystemHost,
};
pub use crate::host_identity::{HostCredsSnapshot, HostGitIdentity, verify_snapshot};
#[cfg(test)]
use crate::host_identity::{hash_file, is_config_safe, is_valid_gh_login, parse_gh_user_json};
use crate::host_paths::{
    GuestStateDir, MAX_HOST_CREDENTIAL_FILE_BYTES, atomic_write, read_bounded_regular_file,
};

// ---------------------------------------------------------------------------
// Placeholder strings the guest sees instead of real tokens. Substituted
// for the real value at the network layer on the way out, and forged
// into OAuth refresh responses by `intercept_hook`.

pub const ANTHROPIC_ACCESS_PLACEHOLDER: &str = "msb-anthropic-placeholder-a-v2";
pub const ANTHROPIC_REFRESH_PLACEHOLDER: &str = "msb-anthropic-placeholder-r-v2";
// The image-owned `agent-vm-codex` Pi extension (agent-vm-images) matches these
// two values literally to decide whether to register its provider, so renaming
// either needs a coordinated image release (ADR-0044).
pub const OPENAI_ACCESS_PLACEHOLDER: &str = "msb-openai-placeholder-a-v2";
pub const OPENAI_REFRESH_PLACEHOLDER: &str = "msb-openai-placeholder-r-v2";
/// Synthetic JWT (alg:none) carrying only placeholder fields. Codex
/// parses `tokens.id_token` client-side at startup, so the placeholder
/// has to be structurally a JWT or codex refuses to load — but it has
/// no real PII. `email`, `chatgpt_account_id`, `chatgpt_plan_type`,
/// `chatgpt_subscription_active_until`, `chatgpt_user_id` are the
/// fields codex reads from the payload; values here are clearly-fake
/// so they're obvious in logs.
///
/// header  = base64url('{"alg":"none","typ":"JWT"}')
/// payload = base64url('{"email":"placeholder@msb.local","exp":9999999999,"iat":1700000000,
///                       "https://api.openai.com/auth":{"chatgpt_account_id":"00000000-0000-0000-0000-000000000000",
///                       "chatgpt_plan_type":"placeholder","chatgpt_subscription_active_until":"9999-12-31T00:00:00+00:00",
///                       "chatgpt_user_id":"user-placeholder"},"sub":"placeholder|0"}')
/// sig     = "msb-openai-placeholder-id-v2". Keep this marker
///           non-token-shaped: Claude/Anthropic may reset requests that
///           contain token-looking sentinel values copied from shell output
///           into a transcript.
pub const OPENAI_ID_PLACEHOLDER: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJlbWFpbCI6InBsYWNlaG9sZGVyQG1zYi5sb2NhbCIsImV4cCI6OTk5OTk5OTk5OSwiaWF0IjoxNzAwMDAwMDAwLCJodHRwczovL2FwaS5vcGVuYWkuY29tL2F1dGgiOnsiY2hhdGdwdF9hY2NvdW50X2lkIjoiMDAwMDAwMDAtMDAwMC0wMDAwLTAwMDAtMDAwMDAwMDAwMDAwIiwiY2hhdGdwdF9wbGFuX3R5cGUiOiJwbGFjZWhvbGRlciIsImNoYXRncHRfc3Vic2NyaXB0aW9uX2FjdGl2ZV91bnRpbCI6Ijk5OTktMTItMzFUMDA6MDA6MDArMDA6MDAiLCJjaGF0Z3B0X3VzZXJfaWQiOiJ1c2VyLXBsYWNlaG9sZGVyIn0sInN1YiI6InBsYWNlaG9sZGVyfDAifQ.msb-openai-placeholder-id-v2";
/// Synthetic JWT used as the placeholder for OpenCode's OAuth `access`
/// field. OpenCode sends `Authorization: Bearer <access>` to
/// api.openai.com, so this string is the exact byte sequence the proxy
/// scans for and substitutes with the real OpenAI access token (kept
/// in the same host-only token file as Codex uses). Must be distinct
/// from `OPENAI_ID_PLACEHOLDER` so that substituting one doesn't
/// accidentally substitute the other in unrelated request bytes.
///
/// header  = base64url('{"alg":"none","typ":"JWT"}')
/// payload = base64url('{"exp":9999999999,
///                       "chatgpt_account_id":"00000000-0000-0000-0000-000000000000"}')
/// sig     = "msb-opencode-placeholder-av2"  (28 chars; non-token-
///           shaped to match the rest of the placeholder family; see
///           the warning on `OPENAI_ID_PLACEHOLDER`). Length is
///           deliberately ≡ 0 mod 4 so the segment is still a valid
///           unpadded base64url string — strict JWT parsers
///           (`jose` v6 in strict mode, `jsonwebtoken`) reject the
///           29-char `…-a-v2` form with "invalid base64" because
///           `len % 4 == 1` is structurally impossible. OpenCode's
///           current parser is lax and tolerates that, but the
///           defensive length is one char away.
///
/// **Kept short on purpose:** an earlier ~480-char payload (with
/// iss/aud/scp/email/sub claims) triggered upstream issue #8 — long
/// placeholders fail sandbox boot with `handshake read id_offset:
/// timed out before relay sent bytes`. Add fields here only if
/// OpenCode actually parses them and chokes on absence.
pub const OPENCODE_OPENAI_ACCESS_PLACEHOLDER: &str = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJleHAiOjk5OTk5OTk5OTksImNoYXRncHRfYWNjb3VudF9pZCI6IjAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMCJ9.msb-opencode-placeholder-av2";
pub const OPENCODE_OPENAI_REFRESH_PLACEHOLDER: &str = "msb-opencode-placeholder-r-v2";
/// Placeholder for the host's `gh auth token`. The in-guest `gh` /
/// git credential helper sees this string; the proxy substitutes the
/// real bearer on outbound traffic to GitHub.
pub const GH_TOKEN_PLACEHOLDER: &str = "msb-gh-placeholder-v2";
/// Placeholder for the host's GitHub Copilot token. The in-guest
/// Copilot CLI sees this string (exported as `COPILOT_GITHUB_TOKEN`
/// via `/etc/profile.d` and stored in `~/.copilot/config.json`); the
/// proxy substitutes the real GitHub OAuth token on outbound traffic
/// to the Copilot API. Kept distinct from `GH_TOKEN_PLACEHOLDER` so
/// substituting one can't accidentally rewrite the other in unrelated
/// request bytes — even though both happen to resolve to the same
/// host gh token, they're registered against different allow-host
/// sets (GitHub API vs Copilot API). Mirrors the original Bash
/// agent-vm's `placeholder-copilot-token-injected-by-proxy`.
pub const COPILOT_TOKEN_PLACEHOLDER: &str = "msb-copilot-placeholder-v2";

/// Antigravity (Google Cloud Code Assist) placeholders. The image-owned
/// `pi-antigravity` provider extension reads both values back out of
/// `~/.pi/agent/auth.json` and posts the access one as a bearer, so they are
/// shaped like the Google tokens they stand in for (`ya29.…`-style opaque
/// strings) and kept distinct from every other provider's, exactly as the
/// substitution entries require.
pub const ANTIGRAVITY_ACCESS_PLACEHOLDER: &str = "msb-antigravity-placeholder-a-v1";
pub const ANTIGRAVITY_REFRESH_PLACEHOLDER: &str = "msb-antigravity-placeholder-r-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpencodeApiProvider {
    pub id: &'static str,
    pub placeholder: &'static str,
    pub host: &'static str,
}

impl OpencodeApiProvider {
    pub fn env_var(self) -> String {
        format!(
            "MSB_AGENT_VM_OPENCODE_{}_UNUSED",
            self.id.to_ascii_uppercase().replace('-', "_")
        )
    }
}

pub const OPENCODE_API_PROVIDERS: [OpencodeApiProvider; 7] = [
    OpencodeApiProvider {
        id: "zai",
        placeholder: "msb-zai-placeholder-k-v1",
        host: "api.z.ai",
    },
    OpencodeApiProvider {
        id: "zai-coding-plan",
        placeholder: "msb-zai-coding-placeholder-k-v1",
        host: "api.z.ai",
    },
    OpencodeApiProvider {
        id: "zhipuai",
        placeholder: "msb-zhipuai-placeholder-k-v1",
        host: "open.bigmodel.cn",
    },
    OpencodeApiProvider {
        id: "zhipuai-coding-plan",
        placeholder: "msb-zhipuai-coding-placeholder-k-v1",
        host: "open.bigmodel.cn",
    },
    OpencodeApiProvider {
        id: "kimi-for-coding",
        placeholder: "msb-kimi-coding-placeholder-k-v1",
        host: "api.kimi.com",
    },
    OpencodeApiProvider {
        id: "moonshotai",
        placeholder: "msb-moonshot-placeholder-k-v1",
        host: "api.moonshot.ai",
    },
    OpencodeApiProvider {
        id: "moonshotai-cn",
        placeholder: "msb-moonshot-cn-placeholder-k-v1",
        host: "api.moonshot.cn",
    },
];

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
/// [`CredsState::wired`] being derived from `token_file(p).is_some()`, on
/// [`clear_unwired_placeholders`], on `credential_injection::Plan::new`'s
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

// Hostnames the secret-substitution proxy + interceptor key off. Kept
// here so the launcher (`run.rs`), the hook (`intercept_hook`), and any
// docs stay in lockstep.

pub const ANTHROPIC_API_HOST: &str = "api.anthropic.com";
pub const ANTHROPIC_OAUTH_HOST: &str = "platform.claude.com";
/// Claude Code's MCP relay endpoint. Claude Code's HTTP client sends
/// the same Anthropic access token here, so the secret substitution
/// has to allow this destination too — otherwise the placeholder
/// trips the violation scan and the conn gets dropped, breaking MCP.
pub const ANTHROPIC_MCP_PROXY_HOST: &str = "mcp-proxy.anthropic.com";
pub const OPENAI_API_HOST: &str = "api.openai.com";
pub const OPENAI_CHATGPT_HOST: &str = "chatgpt.com";
pub const OPENAI_OAUTH_HOST: &str = "auth.openai.com";

/// Antigravity reaches Google Cloud Code Assist. The provider prefers
/// `daily-cloudcode-pa` and falls back to these, so every candidate is a
/// substitution host: a placeholder bearer arriving on an unlisted one is a
/// violation, and the guest's own `ANTIGRAVITY_BASE_URL` may name any of them.
pub const ANTIGRAVITY_API_HOST: &str = "cloudcode-pa.googleapis.com";
pub const ANTIGRAVITY_DAILY_API_HOST: &str = "daily-cloudcode-pa.googleapis.com";
pub const ANTIGRAVITY_SANDBOX_API_HOST: &str = "daily-cloudcode-pa.sandbox.googleapis.com";
/// Google's token endpoint: the guest's refresh request lands here and
/// `intercept_hook::oauth_refresh` answers it with placeholders after rotating
/// the host credential.
pub const ANTIGRAVITY_OAUTH_HOST: &str = "oauth2.googleapis.com";
/// Google userinfo host. Not a static provider host: `credential_injection`
/// appends it per launch only when that launch's declared tool requests include
/// `www.googleapis.com:443`, because agy asks userinfo for the substituted
/// bearer while Pi never does.
pub const ANTIGRAVITY_WEB_HOST: &str = "www.googleapis.com";

/// Guest-visible agy file-storage token, relative to the state root. The
/// shipped template passes `--gemini_dir=/agent-vm-state/home/.gemini`, which
/// maps agy's token directory back to this same host path in both modes.
const AGY_GUEST_TOKEN_PATH: &str = "home/.gemini/antigravity-cli/antigravity-oauth-token";
const AGY_AUTH_METHOD_PERSONAL: &str = "oauth-personal";
const AGY_TOKEN_TYPE_BEARER: &str = "Bearer";

/// Pi `auth.json` beneath the opened guest state root (`<state>/pi`).
const PI_GUEST_AUTH_PATH: &str = "pi/agent/auth.json";
/// Pi `auth.json` beneath an admitted fork/writable Pi-home root.
const PI_HOST_AUTH_PATH: &str = "agent/auth.json";

pub const GITHUB_API_HOST: &str = "api.github.com";
pub const GITHUB_HOST: &str = "github.com";
pub const GITHUB_CODELOAD_HOST: &str = "codeload.github.com";
pub const GITHUB_RAW_HOST: &str = "raw.githubusercontent.com";
pub const GITHUB_OBJECTS_HOST: &str = "objects.githubusercontent.com";

/// GitHub Copilot API endpoints. The Copilot CLI sends
/// `Authorization: Bearer <token>` to these; the proxy substitutes
/// [`COPILOT_TOKEN_PLACEHOLDER`] for the real GitHub OAuth token.
/// Both are needed: `api.githubcopilot.com` for business/enterprise
/// seats and `api.individual.githubcopilot.com` for individual ones.
/// Mirrors the original Bash agent-vm's credential-proxy domains.
#[allow(dead_code)] // see the Phase 6 note above ANTHROPIC_API_HOST
pub const COPILOT_API_HOST: &str = "api.githubcopilot.com";
#[allow(dead_code)] // see the Phase 6 note above ANTHROPIC_API_HOST
pub const COPILOT_API_INDIVIDUAL_HOST: &str = "api.individual.githubcopilot.com";

#[allow(dead_code)] // see the Phase 6 note above ANTHROPIC_API_HOST
pub const ANTIGRAVITY_OAUTH_TOKEN_PATH: &str = "/token";

#[allow(dead_code)] // see the Phase 6 note above ANTHROPIC_API_HOST
pub const ANTHROPIC_OAUTH_TOKEN_PATH: &str = "/v1/oauth/token";
#[allow(dead_code)] // see the Phase 6 note above ANTHROPIC_API_HOST
pub const OPENAI_OAUTH_TOKEN_PATH: &str = "/oauth/token";

/// Result of [`refresh`]. `*_token_file` paths only exist if the host
/// credential file was found and parsed successfully.
///
/// `opencode_openai_access_token_file` shares the same on-disk file as
/// `openai_token_file` (both substitute to the same real OpenAI access
/// token) — it's `Some` whenever the launcher should register a
/// proxy-substitution entry for OpenCode's synthetic-JWT placeholder.
#[derive(Debug, Default, Clone)]
pub struct CredsState {
    pub anthropic_token_file: Option<PathBuf>,
    pub openai_token_file: Option<PathBuf>,
    // OpenCode receives a distinct placeholder, but the proxy reads the
    // same host-only OpenAI bearer file as Codex. `refresh()` also writes
    // guest placeholder auth.json so the first OpenCode launch skips its
    // interactive wizard.
    pub opencode_openai_access_token_file: Option<PathBuf>,
    pub opencode_api_token_files: Vec<(OpencodeApiProvider, PathBuf)>,
    /// File holding the host's `gh auth token` (a GitHub user OAuth
    /// token). The proxy substitutes `GH_TOKEN_PLACEHOLDER` for this
    /// on outbound traffic to GitHub. Only `Some` when the user has
    /// `gh` logged in *and* `--no-git` was not passed.
    pub gh_token_file: Option<PathBuf>,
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
    pub copilot_token_file: Option<PathBuf>,
    /// File holding the host's Antigravity (Google Cloud Code Assist) access
    /// token. The proxy substitutes [`ANTIGRAVITY_ACCESS_PLACEHOLDER`] for this
    /// on the four static Antigravity hosts and, for a launch whose declared
    /// requests include `www.googleapis.com:443`, also on that host. `Some`
    /// whenever this launch captured it (provisioned, not replaced, and the
    /// host Pi is signed in to Antigravity); absence is not an error — a user
    /// with no Google login simply has no Antigravity models.
    pub antigravity_token_file: Option<PathBuf>,
    pub snapshot: Option<HostCredsSnapshot>,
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
    pub fn token_file(&self, provider: CredentialProvider) -> Option<&Path> {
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
    pub(crate) fn wired(&self) -> ProviderSet {
        ProviderSet::new(
            CredentialProvider::ALL
                .into_iter()
                .filter(|provider| self.token_file(*provider).is_some()),
        )
    }
}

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
/// the host-only [`host_secret_dir`], never inside the guest mount.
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
/// across providers. Lives in the host-only [`host_secret_dir`] (never
/// bind-mounted into the guest), alongside the token files the refresh
/// rewrites.
///
/// Note: the launcher's [`refresh`] uses a *different*, single shared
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
/// transactions (see [`refresh`]).
pub(crate) const REFRESH_LOCK_PROJECT: &str = ".refresh.project.lock";

fn with_provider_lock<T>(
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
/// Lives in the host-only [`host_secret_dir`], never inside the guest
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
pub struct CredentialProvisioning {
    pub provisioned: ProviderSet,
    /// Built-ins a same-named `credentials.yaml` authorization replaced for
    /// this launch (#162). Subtracted from **capture** only: the bypass
    /// configs, the guest-HOME links and the eager state dirs are this
    /// provider's *configuration and persistence*, which a credential
    /// authorization does not speak for (AC2).
    ///
    /// `replaced ⊆ provisioned` by construction (`config.rs:300-327`).
    pub replaced: ProviderSet,
    pub github_egress: bool,
}

impl CredentialProvisioning {
    /// Whether this launch acquires `provider`'s host credential. The one
    /// predicate every capture gate reads. Trusted adapter for the verified
    /// [`capture_decision`] below: the two `ProviderSet::contains` measurements
    /// are outside the proof (ADR-0018 §"extract the decision, not the I/O").
    fn captures(&self, provider: CredentialProvider) -> bool {
        capture_decision(
            self.provisioned.contains(provider),
            self.replaced.contains(provider),
        )
    }
}

/// Read host credentials, write the token file (atomically, 0600) and
/// the guest-side placeholder credentials document. Returns the paths to
/// the written token files so the launcher can plumb them into
/// microsandbox's SecretSource::File config.
///
/// `pi_home` is `Some` only when the launch mounts the host's `~/.pi` as a
/// `:fork`; then the guest's Pi home is that fork's data directory, not
/// `<state>/pi`, and a placeholder written to `<state>/pi` would be shadowed by
/// the mount. `None` means the ordinary state-dir home.
///
/// [`refresh_with`] is the same capture with the host facts supplied through
/// [`HostEnvironment`]; this default entry point uses [`SystemHost`].
pub fn refresh(
    state_dir: &Path,
    project_guest_path: &str,
    provisioning: &CredentialProvisioning,
    pi_home: Option<&Path>,
) -> Result<CredsState> {
    refresh_with(
        state_dir,
        project_guest_path,
        provisioning,
        pi_home,
        &SystemHost,
    )
}

/// [`refresh`] with the host facts supplied by `host`.
pub fn refresh_with(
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
    let bypass_ctx = credential_provider::BypassContext { project_guest_path };
    credential_provider::write_bypass_configs(&guest, &bypass_ctx, provisioning.provisioned)?;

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
        credential_provider::write_copilot_bypass(&guest)?;
    }
    if copilot_token_file.is_some() {
        credential_provider::write_copilot_guest_token(&guest)?;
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

/// Test-only convenience: the ordinary `<state>/pi` Pi home, i.e. no `:fork`
/// mount. Production's one caller always passes the resolved root, because a
/// `:fork` of `~/.pi` would otherwise shadow the placeholder.
#[cfg(test)]
fn refresh_default_home(
    state_dir: &Path,
    project_guest_path: &str,
    provisioning: &CredentialProvisioning,
) -> Result<CredsState> {
    refresh(state_dir, project_guest_path, provisioning, None)
}

/// Best-effort discovery of the user's git author identity *from the
/// host*. [`discover_host_git_identity_with`] supplies it through the host
/// interface; this default entry point uses [`SystemHost`], preserving the
/// existing cache, `gh api user` and `git config` production behaviour.
pub fn discover_host_git_identity() -> Option<HostGitIdentity> {
    discover_host_git_identity_with(&SystemHost)
}

/// [`discover_host_git_identity`] with the host facts supplied by `host`.
pub fn discover_host_git_identity_with(host: &dyn HostEnvironment) -> Option<HostGitIdentity> {
    host.host_git_identity()
}

/// Capture `gh auth token` from the host into a 0600 file under
/// `<state>.secrets/gh`. Returns `None` if `gh` isn't installed or the
/// user isn't logged in. The proxy substitutes `GH_TOKEN_PLACEHOLDER`
/// for this file's content on outbound GitHub traffic.
fn refresh_gh(state_dir: &Path) -> Result<Option<PathBuf>> {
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
fn refresh_copilot(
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
        Err(HostCredentialReadError::NoLocation) => Ok(None),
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
        Err(_error) if location.path().is_some_and(|path| !path.exists()) => {}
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

// The first-run bypass writers now live in `credential_provider`
// (`write_bypass_configs`), keyed by provider. `write_opencode_model_default`
// below is deliberately **not** one of them: both touch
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
fn guest_json_holds(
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
/// entry does not: it is rebuilt per launch from [`CredsState`]. A stale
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
/// [`refresh_opencode_with_paths`] already removes exactly our own synthetic
/// `openai` row when OpenCode is not wired. (It also writes that file on every
/// launch even when OpenCode is not provisioned — a pre-existing behaviour the
/// invariant must know, or the “file absent” intuition misleads.)
///
/// Best-effort: a removal failure is logged, not fatal — a launch that needs
/// the provider is about to bail anyway, and a launch that does not must not
/// be blocked by a stray file. Antigravity's two guest documents are cleared
/// independently: either client's failure is logged with its owner and never
/// stops the other clearer.
fn clear_unwired_placeholders(guest: &GuestStateDir, wired: ProviderSet, pi_home: &PiHome) {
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

fn refresh_anthropic(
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
fn opencode_oauth_entry(host: &dyn HostEnvironment) -> Result<Option<Value>> {
    let read = host.read_single_location_host_credential(SingleLocationProvider::OpenAi);
    let location = read.location;
    let raw = match read.outcome {
        Ok(bytes) => bytes,
        Err(HostCredentialReadError::NoLocation) => return Ok(None),
        Err(HostCredentialReadError::Failed(error)) => return Err(error),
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
struct OpencodeRefresh {
    openai_wired: bool,
    api_providers: Vec<(OpencodeApiProvider, PathBuf)>,
}

fn opencode_api_token_path(state_dir: &Path, provider: OpencodeApiProvider) -> PathBuf {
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

fn refresh_opencode_with_host(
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
fn refresh_opencode_with_paths(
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

fn refresh_openai(
    state_dir: &Path,
    guest: &GuestStateDir,
    host: &dyn HostEnvironment,
) -> Result<Option<PathBuf>> {
    let read = host.read_single_location_host_credential(SingleLocationProvider::OpenAi);
    let location = read.location;
    let raw = match read.outcome {
        Ok(bytes) => bytes,
        Err(HostCredentialReadError::NoLocation) => return Ok(None),
        Err(HostCredentialReadError::Failed(error)) => return Err(error),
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
enum PiHome {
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

fn place_pi_antigravity_placeholder(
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

fn place_agy_antigravity_placeholder(guest: &GuestStateDir, token: &Value) -> Result<()> {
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
fn refresh_antigravity_with_host<P, A>(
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
        Err(HostCredentialReadError::Failed(_)) => {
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
pub fn write_guest_gh_config(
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

/// Advisory, host-only project lock: an exclusive `flock(2)` on
/// `<state>.secrets/<basename>`, blocking until it is available.
///
/// The lock file lives in the sibling `<state>.secrets/` directory, which is
/// never bind-mounted into the guest, so a guest can neither delete nor
/// replace the synchronization point. The lock is released when the returned
/// guard is dropped — or by the kernel on process death — so a crashed
/// launcher cannot wedge a project.
///
/// One primitive serves all three callers: [`refresh`] /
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
    use std::os::unix::fs::PermissionsExt as _;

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
    fn opencode_static_capture_keeps_canaries_host_only_and_reconciles() {
        let state = tempfile::tempdir().unwrap();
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
        let guest = GuestStateDir::open(state.path()).unwrap();
        guest
            .atomic_write(
                Path::new("opencode/auth.json"),
                br#"{"openrouter":{"type":"api","key":"guest-managed"}}"#,
                0o600,
            )
            .unwrap();
        let installed =
            refresh_opencode_with_paths(state.path(), &guest, true, Some(host.path()), None)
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
            let path = opencode_api_token_path(state.path(), provider);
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
            refresh_opencode_with_paths(state.path(), &guest, false, Some(host.path()), None)
                .unwrap()
                .api_providers;
        assert!(absent.is_empty());
        for provider in OPENCODE_API_PROVIDERS {
            assert!(!opencode_api_token_path(state.path(), provider).exists());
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

    /// D1 regression guard for the per-agent Copilot gating (review
    /// finding #5). With neither GitHub egress nor the Copilot provider
    /// selected, `refresh` must not capture a Copilot token — both capture
    /// conditions are off, so `copilot_token_file` is `None` by
    /// construction, independent of any host/`$HOME`/gh state (this
    /// combination skips both `refresh_gh` and `refresh_copilot`). Also
    /// re-asserts the security-critical property that the copilot token
    /// *path* lives *outside* the guest-bind-mounted state dir, same as the
    /// other token files.
    #[test]
    fn copilot_token_not_captured_without_use_github_or_want_copilot() {
        let dir = tempfile::tempdir().unwrap();
        let sd = dir.path();
        let creds = super::refresh_default_home(
            sd,
            "/workspace/p",
            &provisioning(ProviderSet::default(), false),
        )
        .unwrap();
        assert!(
            creds.copilot_token_file.is_none(),
            "copilot token captured despite not provisioning Copilot"
        );
        // Independent of capture: the path the proxy would re-read must
        // never be under the guest mount (threat-model invariant).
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
    /// `expiresAt` in the guest placeholder, while the host file — the location
    /// Claude Code never rewrote — stays byte-identical, because agent-vm writes
    /// neither location.
    #[cfg(target_os = "macos")]
    #[test]
    fn capture_takes_the_fresher_keychain_credential() {
        use std::os::unix::fs::PermissionsExt as _;
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        let claude = home.path().join(".claude");
        std::fs::create_dir_all(&claude).unwrap();
        let host_file = claude.join(".credentials.json");
        let stale = format!(
            r#"{{"claudeAiOauth":{{"accessToken":"FILE_STALE","expiresAt":{}}}}}"#,
            1_000
        );
        std::fs::write(&host_file, &stale).unwrap();
        let bin = tempfile::tempdir().unwrap();
        let security = bin.path().join("security");
        let keychain_expiry = 9_999_999_999_000i64;
        crate::test_fixtures::write_executable(
            &security,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' '{{\"claudeAiOauth\":{{\"accessToken\":\"KEYCHAIN_FRESH\",\"expiresAt\":{keychain_expiry},\"scopes\":[\"user:inference\"],\"subscriptionType\":\"pro\"}}}}'\n"
            ),
        );
        env.set_var("HOME", home.path());
        env.set_var("AGENT_VM_TEST_SECURITY", &security);
        env.set_var("USER", "agentvm-test-user");
        let state = tempfile::tempdir().unwrap();

        let creds = super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Anthropic]), false),
        )
        .unwrap();

        let token = anthropic_token_path(state.path());
        assert_eq!(creds.anthropic_token_file.as_deref(), Some(token.as_path()));
        assert_eq!(std::fs::read_to_string(&token).unwrap(), "KEYCHAIN_FRESH");
        assert_eq!(
            std::fs::metadata(&token).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(
            !token.starts_with(state.path()),
            "the real token must stay outside the guest-visible state dir"
        );

        let placeholder: Value = serde_json::from_slice(
            &std::fs::read(state.path().join("claude/.credentials.json")).unwrap(),
        )
        .unwrap();
        let oauth = &placeholder["claudeAiOauth"];
        assert_eq!(oauth["accessToken"], ANTHROPIC_ACCESS_PLACEHOLDER);
        assert_eq!(oauth["expiresAt"], keychain_expiry);
        assert_eq!(oauth["subscriptionType"], "pro");
        assert_eq!(
            std::fs::read_to_string(&host_file).unwrap(),
            stale,
            "agent-vm must never write the host credential file"
        );
    }

    /// The mirror of the case above: a file that is fresher still wins, and its
    /// `expiresAt` is the one the guest placeholder carries. Without this, an
    /// accidental "the keychain always wins" would pass the test above.
    #[cfg(target_os = "macos")]
    #[test]
    fn capture_keeps_a_fresher_file_over_the_keychain() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        let claude = home.path().join(".claude");
        std::fs::create_dir_all(&claude).unwrap();
        let file_expiry = 9_999_999_999_000i64;
        std::fs::write(
            claude.join(".credentials.json"),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"FILE_FRESH","expiresAt":{file_expiry}}}}}"#
            ),
        )
        .unwrap();
        let bin = tempfile::tempdir().unwrap();
        let security = bin.path().join("security");
        crate::test_fixtures::write_executable(
            &security,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' '{{\"claudeAiOauth\":{{\"accessToken\":\"KEYCHAIN_STALE\",\"expiresAt\":{}}}}}'\n",
                2_000
            ),
        );
        env.set_var("HOME", home.path());
        env.set_var("AGENT_VM_TEST_SECURITY", &security);
        env.set_var("USER", "agentvm-test-user");
        let state = tempfile::tempdir().unwrap();

        super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Anthropic]), false),
        )
        .unwrap();

        assert_eq!(
            std::fs::read_to_string(anthropic_token_path(state.path())).unwrap(),
            "FILE_FRESH"
        );
        let placeholder: Value = serde_json::from_slice(
            &std::fs::read(state.path().join("claude/.credentials.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(placeholder["claudeAiOauth"]["expiresAt"], file_expiry);
    }

    /// **S4.** `github_egress` no longer feeds Copilot capture, and nothing
    /// else detects the return of the deleted `WhenSelectedOrGithubEgress`
    /// disjunction. A **fake `gh`** is put on `PATH` under the shared env guard
    /// so `gh_token_file` is genuinely `Some` and the assertion can fail for the
    /// reason the test exists — not because `gh` happens to be absent here.
    #[test]
    fn github_egress_no_longer_captures_copilot() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".cache/claude-vm")).unwrap();
        // The device-flow cache is present too, so Copilot capture would
        // succeed if the deleted disjunction still ran.
        std::fs::write(
            home.path().join(".cache/claude-vm/copilot-token.json"),
            br#"{"access_token":"gho_canary_copilot"}"#,
        )
        .unwrap();
        // A fake `gh auth token` so the GitHub-egress capture is decisive.
        let bin = tempfile::tempdir().unwrap();
        let fake_gh = bin.path().join("gh");
        crate::test_fixtures::write_executable(&fake_gh, "#!/bin/sh\necho gho_fake_gh_token\n");
        env.set_var("HOME", home.path());
        // Prepend (do not replace) so a concurrent test that spawns `git` still
        // resolves it; the fake `gh` still wins the lookup.
        let path = format!(
            "{}:{}",
            bin.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        env.set_var("PATH", path);
        let state = tempfile::tempdir().unwrap();

        let creds = super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::OpenAi]), true),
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

    // ── write_opencode_model_default pin/retire/preserve semantics ──
    //
    // Exercises the real production entry point (through
    // `GuestStateDir`), not a parallel plain-filesystem implementation:
    // passing tests must prove the actual pin/retire rule in
    // `write_opencode_model_default`.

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

    /// **S2.** A launch that wires nothing removes every stale guest
    /// placeholder — including Copilot's config key — while leaving
    /// user-authored rows (OpenCode's `zai`) alone. The Anthropic and OpenAI
    /// fixtures are the bodies `refresh_anthropic`/`refresh_openai` actually
    /// write (review B1), not arbitrary JSON, so the removal is proven to be
    /// *content-scoped* rather than path-scoped.
    #[test]
    fn the_stale_clearer_covers_every_provider_and_spares_user_rows() {
        let mut env = crate::test_env::guard();
        // A HOME with no host credentials, so this launch captures nothing.
        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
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

        let creds = super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning(ProviderSet::default(), false),
        )
        .unwrap();

        assert!(
            !state.path().join("claude/.credentials.json").exists(),
            "stale Anthropic placeholder survived"
        );
        assert!(
            !state.path().join("codex/auth.json").exists(),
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
            !state.path().join(AGY_GUEST_TOKEN_PATH).exists(),
            "stale agy placeholder survived"
        );
        assert_placeholder_invariant(state.path(), &creds);
    }

    /// **S2b (review B1).** The clearer is content-scoped, not path-scoped: a
    /// **real** credential an in-guest login wrote into the writable state
    /// mount (`codex login`, a Claude OAuth flow) survives a launch that wires
    /// nothing. Before the B1 fix both files were deleted unconditionally, so
    /// this test failed.
    #[test]
    fn the_stale_clearer_spares_a_guest_authored_credential() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap(); // no host credentials
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(state.path()).unwrap();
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

        let creds = super::refresh_default_home(
            state.path(),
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
        assert_placeholder_invariant(state.path(), &creds);
    }

    /// **S3.** A `shell`-shaped launch (all four provisioned) whose Copilot
    /// capture fails (no device-flow cache, `--no-git`) does not bail and
    /// exports no `COPILOT_GITHUB_TOKEN` — the invariant’s named scenario.
    #[test]
    fn a_shell_shaped_launch_whose_copilot_capture_fails_exports_nothing() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap(); // no cache, no gh
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        let all = ProviderSet::new(CredentialProvider::ALL);
        let creds =
            super::refresh_default_home(state.path(), "/workspace/p", &provisioning(all, false))
                .unwrap();
        assert!(creds.copilot_token_file.is_none());
        let guest = GuestStateDir::open(state.path()).unwrap();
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
            credential_provider::missing_credential_error(CredentialProvider::Copilot).is_some()
        );
        assert_placeholder_invariant(state.path(), &creds);
    }

    /// **S5.** A `{OpencodeStatic}`-only launch does not bail, but does not
    /// produce an OpenCode sign-in either: `opencode-static`'s wiring needs
    /// `openai`'s capture, and neither is provisioned here. The prerequisite is
    /// explicit (ADR-0017) and pinned here.
    #[test]
    fn opencode_static_alone_needs_openai_and_does_not_bail() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        // A `HOME` with OpenAI host creds only, so a launch that *did* gate
        // OpenAi capture would wire OpenCode.
        std::fs::create_dir_all(home.path().join(".codex")).unwrap();
        std::fs::write(
            home.path().join(".codex/auth.json"),
            br#"{"tokens":{"access_token":"fake"}}"#,
        )
        .unwrap();
        let opencode_only = ProviderSet::new([CredentialProvider::OpencodeStatic]);
        let creds = super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning(opencode_only, false),
        )
        .unwrap();
        assert!(creds.openai_token_file.is_none());
        assert!(
            creds.opencode_openai_access_token_file.is_none(),
            "opencode-static without OpenAi must not wire a sign-in"
        );
        // No hard bail exists for opencode-static.
        assert!(
            credential_provider::missing_credential_error(CredentialProvider::OpencodeStatic)
                .is_none()
        );
        // The bypass file still exists (U1's `{OpencodeStatic}` row).
        assert!(state.path().join("opencode-config/opencode.json").exists());
        assert_placeholder_invariant(state.path(), &creds);
    }

    /// **S5b (#162).** Replacing a provider suppresses its *credential* facets
    /// and nothing else: the same provisioning set with and without
    /// `replaced = {provider}`, against one identical host fixture, differs in
    /// capture only. Parameterised over `CredentialProvider::ALL` so the whole
    /// seam is covered cheaply, and a new provider cannot skip it.
    #[test]
    fn replacing_a_provider_suppresses_only_its_credential_facets() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());

        for provider in CredentialProvider::ALL {
            let provisioned = ProviderSet::new([provider]);
            let plain = refresh_into_fresh_state(provisioned, ProviderSet::default());
            let replaced = refresh_into_fresh_state(provisioned, provisioned);

            // AC1: no capture, hence no token file and no wiring.
            assert!(
                replaced.creds.token_file(provider).is_none(),
                "{provider:?}"
            );
            assert!(!replaced.creds.wired().contains(provider), "{provider:?}");
            // BYO rows belong to `opencode-static` alone; asserting the empty
            // list for the other three would be trivially true, since the list
            // is only ever populated with OpenCode provisioned.
            if provider == CredentialProvider::OpencodeStatic {
                assert!(
                    replaced.creds.opencode_api_token_files.is_empty(),
                    "a replaced opencode-static must drop its BYO rows"
                );
            }
            // Positive control: the un-replaced half really did capture *this
            // provider's own* facet, so the silence above is not vacuous.
            // Provider-specific rather than a disjunction — an `opencode-static`
            // half with no BYO rows must not be rescued by a `token_file` that
            // legitimately needs `OpenAi` too.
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
            // AC2: every file `configuration_files` compares is byte-identical.
            assert_eq!(
                configuration_files(replaced.state.path()),
                configuration_files(plain.state.path()),
                "a replacement changed a configuration file: {provider:?}"
            );
        }
    }

    /// D11, fresh state dir: a replaced Copilot still gets its first-run trust
    /// configuration but no `github_token` placeholder. On a *stale* dir the
    /// file survives anyway (the clearer removes only the token), so only a
    /// fresh dir exposes a regression here.
    #[test]
    fn a_replaced_copilot_still_gets_its_trust_configuration() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());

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
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());

        let copilot = ProviderSet::new([CredentialProvider::Copilot]);
        let state = tempfile::tempdir().unwrap();
        GuestStateDir::open(state.path())
            .unwrap()
            .atomic_write(
                Path::new("copilot/config.json"),
                br#"{"trusted_folders":["/"],"github_token":"msb-copilot-placeholder-v2"}"#,
                0o600,
            )
            .unwrap();
        let creds = super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning_with_replaced(copilot, copilot, false),
        )
        .unwrap();
        assert!(creds.copilot_token_file.is_none());
        let config: Value = serde_json::from_slice(
            &std::fs::read(state.path().join("copilot/config.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(config["trusted_folders"], serde_json::json!(["/"]));
        assert!(config.get("github_token").is_none(), "{config}");
    }

    /// D12: replacing `opencode-static` retires the OpenAI model pin instead of
    /// asserting one. With a BYO-only host the un-replaced launch already
    /// retires it, so the two files are byte-identical — the whole AC2 property
    /// for this facet.
    #[test]
    fn a_replaced_opencode_retires_the_model_pin() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        // A BYO-only OpenCode host: no OpenAI credential at all.
        let auth = home.path().join(".local/share/opencode/auth.json");
        std::fs::create_dir_all(auth.parent().unwrap()).unwrap();
        std::fs::write(&auth, br#"{"zai":{"type":"api","key":"user-key"}}"#).unwrap();
        env.set_var("HOME", home.path());

        let opencode = ProviderSet::new([CredentialProvider::OpencodeStatic]);
        let plain = refresh_into_fresh_state(opencode, ProviderSet::default());
        let replaced = refresh_into_fresh_state(opencode, opencode);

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

        // No managed OpenCode row and no host token file survives.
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
        // Positive control: the un-replaced half did install the BYO row.
        assert!(!plain.creds.opencode_api_token_files.is_empty());
    }

    /// **N7/R2.** The same retirement, on the fixture that *separates* the two
    /// halves: an OpenAI-capable host, where the un-replaced launch pins
    /// `openai/gpt-5.5` and the replaced one does not. The BYO-only fixture
    /// above cannot show that difference — both halves end with no `model` key
    /// there — so this is the case that actually pins the capture gate.
    #[test]
    fn a_replaced_opencode_retires_the_pin_an_openai_capable_host_would_set() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        // An OpenAI-capable host (Codex auth) and no OpenCode BYO rows.
        let codex = home.path().join(".codex/auth.json");
        std::fs::create_dir_all(codex.parent().unwrap()).unwrap();
        std::fs::write(&codex, br#"{"tokens":{"access_token":"fake"}}"#).unwrap();
        let auth = home.path().join(".local/share/opencode/auth.json");
        std::fs::create_dir_all(auth.parent().unwrap()).unwrap();
        std::fs::write(&auth, b"{}").unwrap();
        env.set_var("HOME", home.path());

        let provisioned = ProviderSet::new([
            CredentialProvider::OpenAi,
            CredentialProvider::OpencodeStatic,
        ]);
        let plain = refresh_into_fresh_state(provisioned, ProviderSet::default());
        let replaced = refresh_into_fresh_state(
            provisioned,
            ProviderSet::new([CredentialProvider::OpencodeStatic]),
        );

        let model_of = |state: &Path| {
            serde_json::from_str::<Value>(
                &std::fs::read_to_string(state.join("opencode-config/opencode.json")).unwrap(),
            )
            .unwrap()
        };
        // Positive control: the un-replaced launch really does pin, so the
        // replaced assertion is not vacuous.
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

    /// D13: the OpenCode synthetic `openai` row is derived from the *same*
    /// captured host token as `openai` itself, so replacing `openai` drops it
    /// even though `opencode-static` was not replaced. One credential, one
    /// handling.
    #[test]
    fn a_replaced_openai_also_drops_opencodes_openai_row() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());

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

    /// One `refresh` against a fresh state dir with the given provisioning and
    /// replacement sets. Named fields so a call site cannot swap the two halves
    /// of the pair.
    struct Refreshed {
        state: tempfile::TempDir,
        creds: CredsState,
    }

    fn refresh_into_fresh_state(provisioned: ProviderSet, replaced: ProviderSet) -> Refreshed {
        let state = tempfile::tempdir().unwrap();
        let creds = super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning_with_replaced(provisioned, replaced, false),
        )
        .unwrap();
        Refreshed { state, creds }
    }

    /// The files whose *configuration* content the bypass writers decide, and
    /// their exact bytes (absent ⇒ `None`), so a replacement must leave every
    /// one of them untouched: `write_bypass_configs` (pre-capture) for the
    /// generic onboarding files, and `write_copilot_bypass` (post-capture, from
    /// `secrets::refresh`) for Copilot's `trusted_folders`.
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

    /// **S6.** `clear_unwired_placeholders` is idempotent and creates nothing:
    /// the natural wrong implementation (read `{}` for the absent file, write
    /// it back) creates the very file it means to remove.
    #[test]
    fn clear_unwired_placeholders_is_idempotent_and_creates_nothing() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        for _ in 0..2 {
            let _ = super::refresh_default_home(
                state.path(),
                "/workspace/p",
                &provisioning(ProviderSet::default(), false),
            )
            .unwrap();
        }
        assert!(!state.path().join("copilot/config.json").exists());
        assert!(!state.path().join("claude/.credentials.json").exists());
        assert!(!state.path().join("codex/auth.json").exists());
        // OpenCode's writer is unconditional: the file exists and is empty.
        let guest = GuestStateDir::open(state.path()).unwrap();
        let opencode: Value = serde_json::from_slice(
            &guest
                .read(Path::new("opencode/auth.json"))
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(opencode, serde_json::json!({}), "{opencode}");
    }

    /// **S7.** The rule has a documented hash-only host exception:
    /// `snapshot_host_creds()` runs even when the provisioning set is empty.
    /// This is where a future “gate everything” edit trips.
    #[test]
    fn snapshot_host_creds_runs_with_an_empty_provisioning_set() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".claude")).unwrap();
        std::fs::write(
            home.path().join(".claude/.credentials.json"),
            br#"{"claudeAiOauth":{"accessToken":"fake"}}"#,
        )
        .unwrap();
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        let creds = super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning(ProviderSet::default(), false),
        )
        .unwrap();
        let snapshot = creds.snapshot.expect("the host snapshot must always run");
        assert!(
            snapshot.claude.is_some(),
            "the hash-only host snapshot is deliberately outside the provisioning gate"
        );
        // And the guest still gets no Anthropic placeholder (nothing was wired).
        assert!(!state.path().join("claude/.credentials.json").exists());
    }

    /// Every guest-visible placeholder keeps mode 0600 and the host secret dir
    /// stays 0700 after the capture gating and the Copilot write reorder (#118).
    /// The *set* of files written changed, so the modes are re-pinned here
    /// rather than inferred from the writers that were left alone.
    #[test]
    fn captured_placeholders_are_mode_0600_and_the_secret_dir_is_0700() {
        use std::os::unix::fs::PermissionsExt;

        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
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
        ] {
            let path = home.path().join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        let all = ProviderSet::new(CredentialProvider::ALL);
        let creds =
            super::refresh_default_home(state.path(), "/workspace/p", &provisioning(all, false))
                .unwrap();

        for relative in [
            "claude/.credentials.json",
            "codex/auth.json",
            "copilot/config.json",
            "opencode/auth.json",
        ] {
            assert_eq!(mode(&state.path().join(relative)), 0o600, "{relative}");
        }
        let secrets = host_secret_dir_path(state.path());
        assert_eq!(mode(&secrets), 0o700, "host secret dir");
        for provider in ["anthropic", "openai", "copilot"] {
            assert_eq!(
                mode(&secrets.join(provider)),
                0o600,
                "host {provider} token"
            );
        }
        assert_placeholder_invariant(state.path(), &creds);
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

    // ── write_guest_gh_config identity wiring ─────────────────────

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

    /// #507: capture writes the placeholder document into the Pi home the guest
    /// actually reads — the `:fork` data directory when one is mounted — and the
    /// real access token only into the host-only secret dir. The host's `expires`
    /// is copied so the provider's own refresh is the rotation signal.
    #[test]
    fn antigravity_capture_writes_into_the_given_pi_home() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());

        let state = tempfile::tempdir().unwrap();
        let fork = tempfile::tempdir().unwrap();
        // A pre-existing document the user owns: it must survive the merge.
        std::fs::create_dir_all(fork.path().join("agent")).unwrap();
        std::fs::write(
            fork.path().join("agent/auth.json"),
            br#"{"deepseek":{"type":"api","key":"user"}}"#,
        )
        .unwrap();

        let creds = super::refresh(
            state.path(),
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Antigravity]), false),
            Some(fork.path()),
        )
        .unwrap();

        let token_file = creds
            .antigravity_token_file
            .as_ref()
            .expect("capture wrote a token file");
        assert_eq!(
            std::fs::read_to_string(token_file).unwrap(),
            "fake",
            "the host-only file holds the real access token"
        );
        assert!(
            token_file.starts_with(host_secret_dir_path(state.path())),
            "the real token must never live under the guest-visible state dir"
        );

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
        // The state-dir Pi home is shadowed by the fork, so nothing may be
        // written there.
        assert!(!state.path().join("pi/agent/auth.json").exists());
        assert_placeholder_invariant(state.path(), &creds);

        let agy_path = state.path().join(AGY_GUEST_TOKEN_PATH);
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
    fn antigravity_capture_omits_non_integer_host_expiry_and_metadata() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".pi/agent")).unwrap();
        std::fs::write(
            home.path().join(".pi/agent/auth.json"),
            br#"{"antigravity":{"type":"oauth","access":"fake","refresh":"fake-refresh","expires":"4102444800000","projectId":"fake-project","email":"user@example.com"}}"#,
        )
        .unwrap();
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        let creds = super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Antigravity]), false),
        )
        .unwrap();
        assert!(creds.antigravity_token_file.is_some());
        let agy: Value = serde_json::from_slice(
            &std::fs::read(state.path().join(AGY_GUEST_TOKEN_PATH)).unwrap(),
        )
        .unwrap();
        assert!(agy.get("expiry").is_none(), "non-integer expiry: {agy}");
        assert!(agy.get("projectId").is_none(), "{agy}");
        assert!(agy.get("email").is_none(), "{agy}");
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
    fn fork_pi_placeholder_io_refuses_symlinked_agent_and_agy_still_places() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(host_secret_dir_path(state.path())).unwrap();
        let fork = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let original = br#"{"deepseek":{"type":"api","key":"fork-keep-me"}}"#;
        std::fs::write(outside.path().join("auth.json"), original).unwrap();
        std::os::unix::fs::symlink(outside.path(), fork.path().join("agent")).unwrap();
        let creds = super::refresh(
            state.path(),
            "/workspace/p",
            &provisioning(ProviderSet::new([CredentialProvider::Antigravity]), false),
            Some(fork.path()),
        )
        .unwrap();
        assert!(creds.antigravity_token_file.is_some());
        assert_eq!(
            std::fs::read(outside.path().join("auth.json")).unwrap(),
            original
        );
        assert_eq!(
            std::fs::read_to_string(antigravity_token_path(state.path())).unwrap(),
            "fake"
        );
        assert_eq!(
            std::fs::read(state.path().join(AGY_GUEST_TOKEN_PATH))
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
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        seed_host_credentials(home.path());
        env.set_var("HOME", home.path());
        let state = tempfile::tempdir().unwrap();
        let antigravity = ProviderSet::new([CredentialProvider::Antigravity]);
        let first = super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning_with_replaced(antigravity, ProviderSet::default(), false),
        )
        .unwrap();
        assert!(first.antigravity_token_file.is_some());
        assert!(state.path().join(AGY_GUEST_TOKEN_PATH).exists());
        assert!(state.path().join("pi/agent/auth.json").exists());

        let replaced = super::refresh_default_home(
            state.path(),
            "/workspace/p",
            &provisioning_with_replaced(antigravity, antigravity, false),
        )
        .unwrap();
        assert!(replaced.antigravity_token_file.is_none());
        assert!(
            !state.path().join(AGY_GUEST_TOKEN_PATH).exists(),
            "preseeded agy placeholder must be cleared"
        );
        assert!(
            !state.path().join("pi/agent/auth.json").exists(),
            "preseeded Pi placeholder must be cleared"
        );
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

    #[test]
    fn refresh_with_captures_every_provider_from_the_in_memory_host() {
        let (_state_owner, state) = owned_state_dir();
        let host = in_memory_all_provider_host();
        let all = ProviderSet::new(CredentialProvider::ALL);
        let creds = refresh_with(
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
    fn refresh_with_selects_the_fresher_anthropic_location_from_memory() {
        let host = InMemoryHost::new()
            .with_anthropic_file(
                br#"{"claudeAiOauth":{"accessToken":"FILE-STALE","expiresAt":1000}}"#.to_vec(),
            )
            .with_anthropic_keychain(
                br#"{"claudeAiOauth":{"accessToken":"KEYCHAIN-FRESH","expiresAt":9999999999000}}"#
                    .to_vec(),
            );
        let (_state_owner, state) = owned_state_dir();
        let creds = refresh_with(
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
    fn refresh_with_default_in_memory_host_captures_nothing() {
        let host = InMemoryHost::new();
        let (_state_owner, state) = owned_state_dir();
        let all = ProviderSet::new(CredentialProvider::ALL);
        let creds = refresh_with(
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
    fn refresh_with_records_exactly_one_snapshot_call_even_with_empty_provisioning() {
        let anchor = tempfile::tempdir().unwrap();
        let anchor_path = anchor.path().join("snapshot-anchor");
        let snapshot = HostCredsSnapshot {
            claude: Some((anchor_path.clone(), "distinctive-hash".into())),
            ..HostCredsSnapshot::default()
        };
        let host = RecordingHost::new(InMemoryHost::new()).with_snapshot(snapshot);
        let (_state_owner, state) = owned_state_dir();
        let creds = refresh_with(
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
    fn refresh_with_skips_capture_read_for_replaced_provider_but_keeps_bypass_config() {
        for provider in CredentialProvider::ALL {
            let host = RecordingHost::new(in_memory_all_provider_host());
            let (_state_owner, state) = owned_state_dir();
            let provisioned = ProviderSet::new([provider]);
            let creds = refresh_with(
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
