//! Credential providers: the compiled-in credential subsystems a tool can
//! depend on.
//!
//! A **credential provider** is the unit of "what a tool needs in order to be
//! signed in".
//! The set of variants is a *code* fact (each needs Rust to capture / rotate /
//! inject); which tool uses which is configuration (#80/#82). Do not confuse
//! this with [`OpencodeApiProvider`] — that is a *dynamic*,
//! user-populated BYO-API-key row inside OpenCode's `auth.json`, a different
//! concept that deliberately stays untouched.
//!
//! # One gating rule
//!
//! Every provider-owned facet a launch can reach — host credential capture,
//! the guest placeholder files, the proxy secret and its intercept route, the
//! first-run bypass configs, and the provider guest env — is gated on one
//! predicate: membership in the launch's **provisioning set**
//! (`config::CatalogEntry::provisioned`, the transitive closure of the tool's
//! `tools` over the catalog, unioned with each visited tool's `credentials`).
//! A `"*"` entry closes over the declaring tool's **own configuration file**
//! (origin equality — `ToolOrigin`), never the merged catalog, so one file's
//! tools cannot widen another file's tool. There is deliberately no per-facet
//! `Scope` field any more: one rule needs no table.
//!
//! **Invariant: a placeholder is never provisioned into the guest unless this
//! launch registers its substitution entry.** For Anthropic/OpenAI/
//! OpenCode-static/Antigravity this holds by construction — their placeholders
//! live in files written *by* capture (Antigravity's Pi row and agy token file
//! are placed independently, and the provider is wired only while at least one
//! placement succeeds). Copilot is the exception (its placeholder lives in
//! `copilot/config.json`, a *config* file), which is why the placeholder is
//! written **after** capture and its non-secret `trusted_folders` once capture
//! is known — and why
//! `COPILOT_GITHUB_TOKEN` is gated on wiring as well as membership. See
//! ADR-0017.
//!
//! # Replaced providers (#162)
//!
//! A tool's `credentials = [...]` name that matches a `credentials.yaml`
//! authorization **replaces** the same-named built-in's credential handling for
//! that launch ([`crate::credential_resolver`]). The suppression is applied at
//! the *capture* gate in launch-credential provisioning, not here: everything on this page
//! is the provider's *configuration and persistence*, which a credential
//! authorization does not speak for (AC2). So a replaced provider keeps its
//! bypass files, its guest-HOME links, its eager state dirs and Copilot's
//! `trusted_folders` — and loses only the captured token, the guest
//! placeholder, the proxy substitution entry and the OAuth route.
//!
//! | Facet | Anthropic | OpenAI | OpenCode-static | Copilot | Antigravity |
//! |---|---|---|---|---|---|
//! | guest home symlinks | always | n/a (the codex tool's `env`) | always | always | n/a (the generic `.pi` link) |
//! | eager state dir (`ensure_dirs`) | `claude` | `codex` | `opencode` | — | — |
//! | guest env | — | — | — | `COPILOT_GITHUB_TOKEN` when provisioned **and** wired | — |
//! | proxy secret registered | when token present | when token present | when token present | when token present **and** provisioned | when token present |
//! | missing-credential hard bail | yes | no | no | yes | no |
//!
//! Antigravity owns two guest placeholder documents: Pi's `auth.json`, whose Pi
//! home a `:fork` mount of `~/.pi` can move (so provisioning takes that
//! root as an argument), and agy's token file under `<state>/home/.gemini`,
//! written at its template's `--gemini_dir` path. Placement and clearing are
//! independent per client.
//!
//! The remaining `always` rows (guest home links, eager state dirs) are
//! **furniture, not capability** — the whole state dir is already bind-mounted
//! at `/agent-vm-state`, so they are deliberately not gated. See ADR-0017.
//!
//! # Names
//!
//! `config_name` (`anthropic` / `openai` / `opencode-static` / `copilot` /
//! `antigravity`) is
//! **not** the `doctor_label` (`claude` / `codex` / `opencode` / `copilot`).
//! The doctor label names the host *CLI that owns the file*, retained
//! verbatim so `agent-vm doctor` output stays byte-identical. A user who reads
//! `opencode` out of `agent-vm doctor` and writes `credentials = ["opencode"]`
//! will be rejected by #80's validator — the config name is `opencode-static`.

use std::path::PathBuf;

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

/// Header fields for a secret whose clients authenticate with `Authorization`.
///
/// Every built-in secret names its fields: substituting in any header lets a
/// guest move the real value into one the hook does not strip or the upstream
/// echoes. The SDK reads an empty list as "every field".
pub(crate) const AUTHORIZATION_ONLY: &[&str] = &["authorization"];

/// For Anthropic-protocol providers, whose clients send an API key in
/// `x-api-key`.
const ANTHROPIC_API_KEY_HEADERS: &[&str] = &["authorization", "x-api-key"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpencodeApiProvider {
    pub id: &'static str,
    pub placeholder: &'static str,
    pub host: &'static str,
    pub header_fields: &'static [&'static str],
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
        header_fields: AUTHORIZATION_ONLY,
    },
    OpencodeApiProvider {
        id: "zai-coding-plan",
        placeholder: "msb-zai-coding-placeholder-k-v1",
        host: "api.z.ai",
        header_fields: AUTHORIZATION_ONLY,
    },
    OpencodeApiProvider {
        id: "zhipuai",
        placeholder: "msb-zhipuai-placeholder-k-v1",
        host: "open.bigmodel.cn",
        header_fields: AUTHORIZATION_ONLY,
    },
    OpencodeApiProvider {
        id: "zhipuai-coding-plan",
        placeholder: "msb-zhipuai-coding-placeholder-k-v1",
        host: "open.bigmodel.cn",
        header_fields: AUTHORIZATION_ONLY,
    },
    OpencodeApiProvider {
        id: "kimi-for-coding",
        placeholder: "msb-kimi-coding-placeholder-k-v1",
        host: "api.kimi.com",
        header_fields: ANTHROPIC_API_KEY_HEADERS,
    },
    OpencodeApiProvider {
        id: "moonshotai",
        placeholder: "msb-moonshot-placeholder-k-v1",
        host: "api.moonshot.ai",
        header_fields: AUTHORIZATION_ONLY,
    },
    OpencodeApiProvider {
        id: "moonshotai-cn",
        placeholder: "msb-moonshot-cn-placeholder-k-v1",
        host: "api.moonshot.cn",
        header_fields: AUTHORIZATION_ONLY,
    },
];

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
/// Google userinfo host. Not a static provider host: `launch_credentials::injection`
/// appends it per launch only when that launch's declared tool requests include
/// `www.googleapis.com:443`, because agy asks userinfo for the substituted
/// bearer while Pi never does.
pub const ANTIGRAVITY_WEB_HOST: &str = "www.googleapis.com";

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

/// A compiled-in credential subsystem a tool can depend on. The set of
/// variants is a *code* fact (each needs Rust to capture/rotate/inject);
/// which tool uses which is configuration (#80/#82).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialProvider {
    Anthropic,
    OpenAi,
    OpencodeStatic,
    Copilot,
    Antigravity,
}

// `ProviderSet` is a `u8` bitset; a sixth compiled-in provider is a deliberate
// change, not an accident.
const _: () = assert!(CredentialProvider::ALL.len() <= 8);

impl CredentialProvider {
    pub const ALL: [CredentialProvider; 5] = [
        CredentialProvider::Anthropic,
        CredentialProvider::OpenAi,
        CredentialProvider::OpencodeStatic,
        CredentialProvider::Copilot,
        CredentialProvider::Antigravity,
    ];

    /// The single-row-per-provider knowledge table. Kept private: callers get
    /// accessor functions, never the struct, so an unused field cannot
    /// accumulate unnoticed.
    fn spec(self) -> &'static ProviderSpec {
        &SPECS[self as usize]
    }

    /// Stable name used in `credentials = [...]` (#80) and diagnostics.
    /// Consumed by `config::validate_credentials` on the config parse path;
    /// the inverse below is used by tests and future config printing.
    pub fn config_name(self) -> &'static str {
        self.spec().config_name
    }

    /// Inverse of [`Self::config_name`]. Unknown names are rejected.
    pub fn from_config_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.config_name() == name)
    }

    /// `$HOME`-anchored file this provider captures from. `None` only when
    /// `$HOME` is unset (preserved legacy behaviour: capture is skipped, not
    /// a hard error).
    ///
    /// Still the *file* location, not the credential location as a whole: this
    /// is what `doctor` prints and what `snapshot_host_creds` hashes, and a
    /// keychain item has no path to print or hash.
    pub fn host_credential_path(self) -> Option<PathBuf> {
        crate::host_credential::host_home_credential_path(self.spec().host_credential.file)
    }

    /// The generic-password service this provider's CLI keeps its macOS login
    /// under, when it keeps one there at all. Only Anthropic does (#492).
    pub(crate) fn host_keychain_service(self) -> Option<&'static str> {
        self.spec().host_credential.mac_keychain
    }

    /// Retained verbatim so `agent-vm doctor`'s output is byte-identical; it
    /// names the *CLI that owns the host file*, not the provider.
    pub(crate) fn doctor_label(self) -> &'static str {
        self.spec().doctor_label
    }

    fn oauth_rotation(self) -> Option<&'static OAuthRotation> {
        self.spec().oauth_rotation.as_ref()
    }
}

/// The providers a single launched tool depends on. Copy + set semantics so
/// it can be threaded through launch without lifetimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProviderSet(u8);

impl ProviderSet {
    pub fn new(providers: impl IntoIterator<Item = CredentialProvider>) -> Self {
        let mut bits = 0u8;
        for provider in providers {
            bits |= 1 << (provider as u8);
        }
        Self(bits)
    }

    pub fn contains(self, provider: CredentialProvider) -> bool {
        self.0 & (1 << (provider as u8)) != 0
    }

    pub(crate) fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Always yields in `CredentialProvider::ALL` order — determinism matters
    /// for error ordering and for the guest-env/link ordering tests.
    pub fn iter(self) -> impl Iterator<Item = CredentialProvider> {
        CredentialProvider::ALL
            .into_iter()
            .filter(move |p| self.contains(*p))
    }
}

/// Guest-HOME dotfile → state-dir-entry mapping. Replaces the bare
/// `(&str, &str)` tuple so the two same-typed halves can't be swapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HomeLink {
    pub home_relative: &'static str,
    pub state_relative: &'static str,
}

/// Links that are not owned by any provider (`.gitconfig`, `.config/gh`,
/// `.bash_history`, `.pi`) — unconditional, and deliberately kept apart from
/// the tool-specific ones (#81 acceptance criterion).
///
/// `.pi` is here rather than on a provider because the `pi` tool declares no
/// `credentials` (Pi enrols providers in-session), so there is no
/// `ProviderSpec` to hang it off. Unconditional like the rest of this list,
/// because a bare `pi` typed into `agent-vm shell` must persist too. Issue
/// #96; see `docs/adr/0021-project-scoped-pi-home-and-wrapper-parity.md`, and
/// [`crate::session::ProjectSession::migrate_legacy_pi_home`] for the one-shot
/// upgrade from the pre-#96 real directory.
pub const GENERIC_HOME_LINKS: &[HomeLink] = &[
    // gh/git config: launch-credential provisioning writes both into the
    // state dir; these symlinks expose them at the standard paths. The
    // `gh-config` link dangles when no gh token was captured — nothing
    // references it in that case.
    HomeLink {
        home_relative: ".gitconfig",
        state_relative: "gitconfig",
    },
    HomeLink {
        home_relative: ".config/gh",
        state_relative: "gh-config",
    },
    // Persistent per-project bash history. Launch-credential provisioning
    // touches `<state>/bash_history` so the symlink target exists on first
    // launch.
    HomeLink {
        home_relative: ".bash_history",
        state_relative: "bash_history",
    },
    // Pi's user-scoped home (#96). Pi reads project resources from `<cwd>/.pi`
    // and user state from `~/.pi/agent` -- two different resolvers, two
    // different mounts, so this link cannot shadow the checkout's `.pi/`.
    HomeLink {
        home_relative: ".pi",
        state_relative: "pi",
    },
];

/// Every link provisioned into the guest HOME, provider links first (in
/// `ALL` order) then generic. Unconditional: see the module-level "always-on
/// is preserved" note.
///
/// Shared source-of-truth for both guest-user modes, so they cannot drift:
/// root mode bakes these as `/root/<home_relative> ->
/// /agent-vm-state/<state_relative>` rootfs symlinks via the patches lowered by
/// `PreparedMounts::finalize_for_session` in `launch_mounts.rs`, and non-root
/// mode wires the *same* mapping up host-side
/// in [`crate::session::ProjectSession::provision_guest_home`] (its HOME
/// lives under the `/agent-vm-state` runtime bind mount, which shadows
/// anything `.patch()` bakes at that path). See ADR-0002.
pub fn guest_home_links() -> Vec<HomeLink> {
    let mut links = Vec::new();
    for provider in CredentialProvider::ALL {
        links.extend_from_slice(provider.spec().home_links);
    }
    links.extend_from_slice(GENERIC_HOME_LINKS);
    links
}

/// Eager state dirs owned by no provider. `<state>/pi` is here because Pi
/// does `mkdir -p ~/.pi/agent` on startup, and `mkdir` through a DANGLING
/// symlink fails with EEXIST rather than creating the target -- `ensure_dirs`
/// otherwise creates only a link target's *parent*.
///
/// `<state>/home` is the guest HOME state directory. Non-root mode already
/// creates it through `provision_guest_home`; root mode needs it so agy's
/// `--gemini_dir=/agent-vm-state/home/.gemini` resolves there too.
pub const GENERIC_EAGER_STATE_DIRS: &[&str] = &["pi", "home"];

/// Directories created under the per-project state dir before boot.
pub fn eager_state_dirs() -> Vec<&'static str> {
    let mut dirs = Vec::new();
    for provider in CredentialProvider::ALL {
        dirs.extend_from_slice(provider.spec().eager_state_dirs);
    }
    dirs.extend_from_slice(GENERIC_EAGER_STATE_DIRS);
    dirs
}

/// The two per-launch provider sets the gating reads. Two separate
/// `ProviderSet` parameters would be swappable at the call site.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LaunchProviders {
    /// Everything this launch provisions (the tool's `tools` closure).
    pub(crate) provisioned: ProviderSet,
    /// Those whose host credential was captured, so the proxy holds a
    /// substitution entry. `wired ⊆ provisioned` by construction.
    pub(crate) wired: ProviderSet,
}

/// The guest env pairs owned by the providers this launch both provisions and
/// wired. A tool's own env is not here — it is config
/// ([`crate::config::Tool::guest_env`]), published earlier by `run::launch`.
///
/// Membership alone is not enough: `shell` provisions Copilot without
/// requiring it, so a failed Copilot capture would otherwise export an
/// unsubstituted placeholder bearer.
pub fn provider_guest_env(launch: LaunchProviders) -> Vec<(&'static str, &'static str)> {
    let mut env = Vec::new();
    for provider in CredentialProvider::ALL {
        if !(launch.provisioned.contains(provider) && launch.wired.contains(provider)) {
            continue;
        }
        for &(key, value) in provider.spec().guest_env {
            env.push((key, value));
        }
    }
    env
}

/// The hard-stop message when a **required** provider produced no usable
/// credential, or `None` if this provider degrades gracefully.
pub fn missing_credential_error(provider: CredentialProvider) -> Option<&'static str> {
    provider.spec().missing_credential_error
}

/// What the substituting proxy must register for `provider` — `None` when the
/// provider has no proxied secret of its own.
pub(crate) fn proxy_secret(provider: CredentialProvider) -> Option<ProxySecret> {
    provider.spec().proxy.clone()
}

/// Whether an OAuth-rotatable provider accepts a refresh placeholder, plus the
/// host-side facts the interception hook needs. Sourced from the shared table
/// so `intercept_hook::oauth_refresh` holds no second copy.
pub(crate) fn oauth_rotation(provider: CredentialProvider) -> Option<&'static OAuthRotation> {
    provider.oauth_rotation()
}

/// A proxy-substitution entry: the env var it is registered under, the
/// placeholder the guest sees, the exact hosts and header fields it may
/// substitute in, and an optional OAuth token route.
#[derive(Debug, Clone)]
pub(crate) struct ProxySecret {
    pub(crate) env_var: &'static str,
    pub(crate) placeholder: &'static str,
    pub(crate) hosts: &'static [&'static str],
    pub(crate) header_fields: &'static [&'static str],
    pub(crate) oauth_token_route: Option<(&'static str, &'static str)>,
}

/// The host-side facts the OAuth-refresh interception hook needs for a
/// provider whose access token agent-vm can rotate by re-running the vendor
/// CLI.
#[derive(Debug)]
pub(crate) struct OAuthRotation {
    /// SNI/Host the guest's refresh request arrives on.
    pub(crate) sni_host: &'static str,
    pub(crate) token_path: &'static str,
    /// Refresh-token placeholders accepted on this host. OpenAI accepts two
    /// because OpenCode's synthesized entry reuses the same OAuth host with
    /// its own placeholder (see `OPENCODE_OPENAI_REFRESH_PLACEHOLDER`).
    pub(crate) accepted_refresh_placeholders: &'static [&'static str],
    /// Shown in the 503 body: what the user runs *on the host* to recover.
    pub(crate) host_login_hint: &'static str,
}

/// Where a provider's host login lives (#492, ADR-0056).
struct HostCredentialSpec {
    /// `$HOME`-relative file: what `doctor` prints and
    /// `snapshot_host_creds` hashes.
    file: &'static str,
    /// The generic-password service a macOS CLI keeps its login under, when it
    /// keeps one there at all.
    mac_keychain: Option<&'static str>,
}

/// One row of the knowledge table: every fact about one provider in one place
/// to read. Private; the public surface is the accessor functions above.
struct ProviderSpec {
    config_name: &'static str,
    /// Retained verbatim so `agent-vm doctor`'s output is byte-identical.
    doctor_label: &'static str,
    host_credential: HostCredentialSpec,
    /// Created by `ProjectSession::ensure_dirs` before boot.
    eager_state_dirs: &'static [&'static str],
    home_links: &'static [HomeLink],
    guest_env: &'static [(&'static str, &'static str)],
    proxy: Option<ProxySecret>,
    missing_credential_error: Option<&'static str>,
    oauth_rotation: Option<OAuthRotation>,
}

#[cfg(not(target_os = "macos"))]
const ANTHROPIC_MISSING: &str = "no usable Claude credential found on the host at \
~/.claude/.credentials.json. Sign in *on the host* with \
`claude login`, then retry — you cannot `/login` from inside \
the VM, which only ever sees placeholder tokens. Run \
`agent-vm doctor` to see what was found.";

/// macOS reads a second host credential location, so its bail has to name it:
/// an operator whose login lives only in the keychain would otherwise be told
/// to check a file that was never the problem. The first clause is shared with
/// the other platforms' text because integration tests pin it.
#[cfg(target_os = "macos")]
const ANTHROPIC_MISSING: &str = "no usable Claude credential found on the host at \
~/.claude/.credentials.json or in the macOS keychain item `Claude Code-credentials`. \
Sign in *on the host* with `claude login`, then retry — you cannot `/login` from inside \
the VM, which only ever sees placeholder tokens. Run `agent-vm doctor` to see what \
was found.";

const COPILOT_MISSING: &str = "no GitHub Copilot token found on the host. Sign in on the host \
(e.g. `gh auth login` with a Copilot seat, or run the Copilot \
device-flow login that writes ~/.cache/claude-vm/copilot-token.json) \
and retry, or pick another agent.";

const SPECS: [ProviderSpec; 5] = [
    // Anthropic
    ProviderSpec {
        config_name: "anthropic",
        doctor_label: "claude",
        host_credential: HostCredentialSpec {
            file: crate::host_credential::ANTHROPIC_HOST_CREDENTIAL_FILE,
            mac_keychain: Some(crate::host_credential::CLAUDE_KEYCHAIN_SERVICE),
        },
        eager_state_dirs: &["claude"],
        home_links: &[
            HomeLink {
                home_relative: ".claude",
                state_relative: "claude",
            },
            // Onboarding-state file lives at $HOME root, not in .claude/.
            // Without persistence the in-VM Claude re-runs the theme picker
            // every launch.
            HomeLink {
                home_relative: ".claude.json",
                state_relative: "claude.json",
            },
        ],
        guest_env: &[],
        proxy: Some(ProxySecret {
            env_var: "MSB_AGENT_VM_ANTHROPIC_UNUSED",
            placeholder: ANTHROPIC_ACCESS_PLACEHOLDER,
            hosts: &[
                ANTHROPIC_API_HOST,
                ANTHROPIC_OAUTH_HOST,
                ANTHROPIC_MCP_PROXY_HOST,
            ],
            header_fields: AUTHORIZATION_ONLY,
            oauth_token_route: Some((ANTHROPIC_OAUTH_HOST, ANTHROPIC_OAUTH_TOKEN_PATH)),
        }),
        missing_credential_error: Some(ANTHROPIC_MISSING),
        oauth_rotation: Some(OAuthRotation {
            sni_host: ANTHROPIC_OAUTH_HOST,
            token_path: ANTHROPIC_OAUTH_TOKEN_PATH,
            accepted_refresh_placeholders: &[ANTHROPIC_REFRESH_PLACEHOLDER],
            host_login_hint: "claude login",
        }),
    },
    // OpenAi (Codex)
    ProviderSpec {
        config_name: "openai",
        doctor_label: "codex",
        host_credential: HostCredentialSpec {
            file: crate::host_credential::OPENAI_HOST_CREDENTIAL_FILE,
            mac_keychain: None,
        },
        eager_state_dirs: &["codex"],
        // Codex is deliberately absent from the dotfile links: it locates its
        // config via the `CODEX_HOME` env var, which the *codex tool* declares
        // in config (`config::Tool::guest_env`), not this provider.
        home_links: &[],
        guest_env: &[],
        proxy: Some(ProxySecret {
            env_var: "MSB_AGENT_VM_OPENAI_UNUSED",
            placeholder: OPENAI_ACCESS_PLACEHOLDER,
            hosts: &[OPENAI_API_HOST, OPENAI_CHATGPT_HOST, OPENAI_OAUTH_HOST],
            header_fields: AUTHORIZATION_ONLY,
            oauth_token_route: Some((OPENAI_OAUTH_HOST, OPENAI_OAUTH_TOKEN_PATH)),
        }),
        missing_credential_error: None,
        oauth_rotation: Some(OAuthRotation {
            sni_host: OPENAI_OAUTH_HOST,
            token_path: OPENAI_OAUTH_TOKEN_PATH,
            accepted_refresh_placeholders: &[
                OPENAI_REFRESH_PLACEHOLDER,
                OPENCODE_OPENAI_REFRESH_PLACEHOLDER,
            ],
            host_login_hint: "codex login",
        }),
    },
    // OpencodeStatic
    ProviderSpec {
        config_name: "opencode-static",
        doctor_label: "opencode",
        host_credential: HostCredentialSpec {
            file: crate::host_credential::OPENCODE_HOST_CREDENTIAL_FILE,
            mac_keychain: None,
        },
        eager_state_dirs: &["opencode"],
        home_links: &[
            HomeLink {
                home_relative: ".local/share/opencode",
                state_relative: "opencode",
            },
            // OpenCode reads its config from $XDG_CONFIG_HOME/opencode/
            // (=~/.config/opencode/), file opencode.json. Distinct from the
            // data dir above — wired separately.
            HomeLink {
                home_relative: ".config/opencode",
                state_relative: "opencode-config",
            },
        ],
        guest_env: &[],
        proxy: Some(ProxySecret {
            env_var: "MSB_AGENT_VM_OPENCODE_OPENAI_UNUSED",
            placeholder: OPENCODE_OPENAI_ACCESS_PLACEHOLDER,
            hosts: &[OPENAI_API_HOST, OPENAI_CHATGPT_HOST],
            header_fields: AUTHORIZATION_ONLY,
            oauth_token_route: None,
        }),
        missing_credential_error: None,
        oauth_rotation: None,
    },
    // Copilot
    ProviderSpec {
        config_name: "copilot",
        doctor_label: "copilot",
        host_credential: HostCredentialSpec {
            file: crate::host_credential::COPILOT_HOST_CREDENTIAL_FILE,
            mac_keychain: None,
        },
        // Deliberately empty even though the provider owns `copilot/`:
        // `ensure_dirs` does not create it today, and an empty `<state>/copilot`
        // would turn a dangling `.copilot` symlink into a real empty directory
        // for non-copilot launches. The field name says "eagerly created before
        // boot", not "all dirs this provider owns".
        eager_state_dirs: &[],
        // D1: GitHub Copilot CLI reads/writes ~/.copilot/ (config.json with
        // trusted_folders + the placeholder token, plus its session state).
        home_links: &[HomeLink {
            home_relative: ".copilot",
            state_relative: "copilot",
        }],
        // Set via env (not just `~/.copilot/config.json`) because `attach()`'s
        // execve never sources `/etc/profile.d`, unlike the original Bash
        // agent-vm. The value is the placeholder; the proxy substitutes the
        // real GitHub OAuth token on the wire. The pair is emitted last
        // (`provider_guest_env`, published after `GUEST_ALWAYS_ENV`); see the
        // module doc for why exporting it to a non-Copilot guest would be a
        // proxy/substitution violation.
        guest_env: &[("COPILOT_GITHUB_TOKEN", COPILOT_TOKEN_PLACEHOLDER)],
        proxy: Some(ProxySecret {
            env_var: "MSB_AGENT_VM_COPILOT_UNUSED",
            placeholder: COPILOT_TOKEN_PLACEHOLDER,
            hosts: &[COPILOT_API_HOST, COPILOT_API_INDIVIDUAL_HOST],
            header_fields: AUTHORIZATION_ONLY,
            oauth_token_route: None,
        }),
        missing_credential_error: Some(COPILOT_MISSING),
        oauth_rotation: None,
    },
    // Antigravity (Google Cloud Code Assist): the host source and rotation are
    // Pi's `antigravity` login; the provider writes placeholders for both Pi and
    // agy. The static hosts are the four Pi uses; `launch_credentials::injection` appends
    // www.googleapis.com per launch only when declared tool requests include it.
    ProviderSpec {
        config_name: "antigravity",
        // The host CLI that owns the file is Pi itself, so the label names Pi.
        doctor_label: "pi",
        host_credential: HostCredentialSpec {
            // Pi's provider credential document. Capture reads only the
            // `antigravity` entry out of it (see the capture helpers).
            file: crate::host_credential::ANTIGRAVITY_HOST_CREDENTIAL_FILE,
            mac_keychain: None,
        },
        // The generic `pi` eager dir and the generic `.pi` home link already
        // cover the state-dir Pi home; this provider adds no furniture of its
        // own. It owns two guest placeholder documents: Pi's `auth.json` row
        // and agy's `<gemini_dir>/antigravity-cli/antigravity-oauth-token`.
        // The host source and rotation remain Pi's.
        eager_state_dirs: &[],
        home_links: &[],
        guest_env: &[],
        proxy: Some(ProxySecret {
            env_var: "MSB_AGENT_VM_ANTIGRAVITY_UNUSED",
            placeholder: ANTIGRAVITY_ACCESS_PLACEHOLDER,
            hosts: &[
                ANTIGRAVITY_API_HOST,
                ANTIGRAVITY_DAILY_API_HOST,
                ANTIGRAVITY_SANDBOX_API_HOST,
                ANTIGRAVITY_OAUTH_HOST,
            ],
            header_fields: AUTHORIZATION_ONLY,
            oauth_token_route: Some((ANTIGRAVITY_OAUTH_HOST, ANTIGRAVITY_OAUTH_TOKEN_PATH)),
        }),
        // No Google login is a normal state (not every user has one), and the
        // tool degrades to "no Antigravity models" rather than a signed-out
        // provider holding an unsubstituted placeholder.
        missing_credential_error: None,
        oauth_rotation: Some(OAuthRotation {
            sni_host: ANTIGRAVITY_OAUTH_HOST,
            token_path: ANTIGRAVITY_OAUTH_TOKEN_PATH,
            accepted_refresh_placeholders: &[ANTIGRAVITY_REFRESH_PLACEHOLDER],
            // There is no Antigravity CLI: the host rotation re-runs Pi itself,
            // the same one-shot the interception hook runs.
            host_login_hint: "pi -p hi --model antigravity/gemini-3.8-flash",
        }),
    },
];

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// V2: the exact guest-HOME link set, in order. Reordering or dropping a
    /// link silently loses a user's session state on the next launch. Golden
    /// transcribed from the pre-refactor `session::GUEST_HOME_LINKS`.
    #[test]
    fn guest_home_links_match_legacy_list() {
        let golden = [
            HomeLink {
                home_relative: ".claude",
                state_relative: "claude",
            },
            HomeLink {
                home_relative: ".claude.json",
                state_relative: "claude.json",
            },
            HomeLink {
                home_relative: ".local/share/opencode",
                state_relative: "opencode",
            },
            HomeLink {
                home_relative: ".config/opencode",
                state_relative: "opencode-config",
            },
            HomeLink {
                home_relative: ".copilot",
                state_relative: "copilot",
            },
            HomeLink {
                home_relative: ".gitconfig",
                state_relative: "gitconfig",
            },
            HomeLink {
                home_relative: ".config/gh",
                state_relative: "gh-config",
            },
            HomeLink {
                home_relative: ".bash_history",
                state_relative: "bash_history",
            },
            HomeLink {
                home_relative: ".pi",
                state_relative: "pi",
            },
        ];
        assert_eq!(guest_home_links().as_slice(), golden);
    }

    /// #96: no two compiled links may overlap component-wise, and no generic
    /// eager state dir may collide with a provider's eager dir or with a
    /// *different* link's state entry. Catches a future `.pi/agent` link that
    /// would shadow or alias `~/.pi`.
    #[test]
    fn compiled_links_and_eager_dirs_do_not_collide() {
        let links = guest_home_links();
        for (position, link) in links.iter().enumerate() {
            for other in &links[position + 1..] {
                assert!(
                    !crate::config::guest_paths_overlap(
                        Path::new(link.home_relative),
                        Path::new(other.home_relative)
                    ),
                    "{} overlaps {}",
                    link.home_relative,
                    other.home_relative
                );
            }
        }

        let provider_eager: Vec<&str> = CredentialProvider::ALL
            .iter()
            .flat_map(|provider| provider.spec().eager_state_dirs.iter().copied())
            .collect();
        for generic in GENERIC_EAGER_STATE_DIRS {
            assert!(
                !provider_eager.contains(generic),
                "generic eager dir {generic} collides with a provider's"
            );
            // Except for `<state>/home` (the guest HOME state directory, not a
            // link target), the eager dir must be backed by exactly one
            // compiled link -- otherwise `ensure_dirs` creates a directory
            // nothing maps to, or a second link aliases it -- and no *other*
            // link's state entry may nest under it or contain it. This is the
            // check that fails for a future `.pi/agent` link.
            let backing = links
                .iter()
                .filter(|link| link.state_relative == *generic)
                .count();
            // `<state>/home` is the guest HOME state directory itself (the
            // non-root HOME bind source), not a link target.
            let expected_backing = usize::from(*generic != "home");
            assert_eq!(
                backing, expected_backing,
                "generic eager dir {generic} must be backed by exactly one link, found {backing}"
            );
            for link in &links {
                if link.state_relative == *generic {
                    continue;
                }
                assert!(
                    !crate::config::guest_paths_overlap(
                        Path::new(link.state_relative),
                        Path::new(generic)
                    ),
                    "generic eager dir {generic} overlaps link {}'s state entry {}",
                    link.home_relative,
                    link.state_relative
                );
            }
        }
    }

    /// V12: the three per-tool state subdirectories plus the generic `pi` and
    /// `home` dirs are eagerly created (the state root itself is created
    /// separately by `ensure_dirs`).
    #[test]
    fn eager_state_dirs_match_legacy() {
        assert_eq!(
            eager_state_dirs(),
            vec!["claude", "codex", "opencode", "pi", "home"]
        );
    }

    /// V3: the four host credential paths, transcribed from the pre-refactor
    /// source. A typo in any literal makes the in-guest agent silently signed
    /// out.
    #[test]
    fn host_credential_paths_match_legacy() {
        let mut env = crate::test_env::guard();
        env.set_var("HOME", "/home/legacy");
        assert_eq!(
            CredentialProvider::Anthropic.host_credential_path(),
            Some(PathBuf::from("/home/legacy/.claude/.credentials.json"))
        );
        assert_eq!(
            CredentialProvider::OpenAi.host_credential_path(),
            Some(PathBuf::from("/home/legacy/.codex/auth.json"))
        );
        assert_eq!(
            CredentialProvider::OpencodeStatic.host_credential_path(),
            Some(PathBuf::from(
                "/home/legacy/.local/share/opencode/auth.json"
            ))
        );
        assert_eq!(
            CredentialProvider::Copilot.host_credential_path(),
            Some(PathBuf::from(
                "/home/legacy/.cache/claude-vm/copilot-token.json"
            ))
        );
        assert_eq!(
            CredentialProvider::Antigravity.host_credential_path(),
            Some(PathBuf::from("/home/legacy/.pi/agent/auth.json"))
        );
        // `$HOME` unset ⇒ `None` (capture skipped, not a hard error).
        env.remove_var("HOME");
        assert_eq!(CredentialProvider::Anthropic.host_credential_path(), None);
    }

    /// #492: exactly one provider has a second host credential location. A
    /// keychain service on another row would silently change that provider's
    /// behaviour on macOS, which the ticket rules out.
    #[test]
    fn only_anthropic_names_a_keychain_service() {
        let with_service: Vec<&str> = CredentialProvider::ALL
            .into_iter()
            .filter(|provider| provider.host_keychain_service().is_some())
            .map(CredentialProvider::config_name)
            .collect();
        assert_eq!(with_service, vec!["anthropic"]);
        assert_eq!(
            CredentialProvider::Anthropic.host_keychain_service(),
            Some("Claude Code-credentials")
        );
    }

    /// The `CredentialProvider::ALL` order is load-bearing: `doctor.rs` maps
    /// over it to build the host-credential table, and the ticket's AC is that
    /// `agent-vm doctor`'s output stays byte-identical. `ALL` must therefore be
    /// claude, codex, opencode, copilot (transcribed from
    /// `a8fa246:crates/agent-vm/src/doctor.rs:145-161`), and only claude's row
    /// is read through the two-location path. `provider_table_is_internally_consistent`
    /// only checks *uniqueness*, so a reorder would slip past it; this pins the
    /// order.
    #[test]
    fn all_order_and_doctor_labels_match_historical_output() {
        assert_eq!(
            CredentialProvider::ALL.map(|p| p.doctor_label()),
            ["claude", "codex", "opencode", "copilot", "pi"],
            "doctor host-credential table order changed"
        );
        // #492/F02: the second *location* is what makes the claude row the
        // two-location one. It used to be pinned through `doctor_parses_expiry`
        // — display metadata that doctor no longer consults for acquisition — so
        // the same fact is pinned on the field that now decides it.
        assert_eq!(
            CredentialProvider::ALL.map(|p| p.host_keychain_service().is_some()),
            [true, false, false, false, false],
            "which doctor rows have a second host credential location changed"
        );
        assert_eq!(
            CredentialProvider::ALL.map(|p| p.config_name()),
            [
                "anthropic",
                "openai",
                "opencode-static",
                "copilot",
                "antigravity"
            ],
            "config names or their order changed"
        );
    }

    /// **U3.** `provider_guest_env` is membership in the **provisioning set**
    /// **times** wiring: only Copilot contributes a pair, and only when this
    /// launch both provisions it and captured its token. Exporting the Copilot
    /// placeholder into a non-Copilot guest — or after a failed capture — would
    /// make the guest send an unsubstituted bearer to the Copilot API.
    /// `CODEX_HOME` must never appear here — it moved onto the codex tool's
    /// config `env` (#119), so the tool owns that emission, not a provider.
    #[test]
    fn provider_guest_env_is_membership_times_wiring() {
        use CredentialProvider::*;
        const COPILOT: [(&str, &str); 1] = [("COPILOT_GITHUB_TOKEN", "msb-copilot-placeholder-v2")];
        // Type alias keeps the nested tuple out of clippy's `type_complexity`
        // lint, which the `--all-targets -D warnings` gate turns into an error.
        type Case = (
            &'static [CredentialProvider],
            &'static [CredentialProvider],
            &'static [(&'static str, &'static str)],
        );
        let all: &'static [CredentialProvider] = &[Anthropic, OpenAi, OpencodeStatic, Copilot];
        let cases: [Case; 6] = [
            (&[], &[], &[]),
            // The load-bearing row: provisioned but not wired.
            (&[Copilot], &[], &[]),
            // Defence in depth (unreachable by construction: `wired ⊆ provisioned`).
            (&[], &[Copilot], &[]),
            (&[Copilot], &[Copilot], &COPILOT),
            (all, all, &COPILOT),
            (
                &[Anthropic, OpenAi, OpencodeStatic],
                &[Anthropic, OpenAi, OpencodeStatic],
                &[],
            ),
        ];
        for (provisioned, wired, expected) in cases {
            let launch = LaunchProviders {
                provisioned: ProviderSet::new(provisioned.iter().copied()),
                wired: ProviderSet::new(wired.iter().copied()),
            };
            let pairs = provider_guest_env(launch);
            // Before the exact-set assertion on purpose: on an ownership
            // regression this fires first with the "ownership moved" message,
            // rather than an opaque `left == right` diff that also happens to
            // name the offender.
            assert!(
                !pairs.iter().any(|(key, _)| *key == "CODEX_HOME"),
                "the tool owns CODEX_HOME now, not a provider ({provisioned:?})"
            );
            assert_eq!(
                pairs, expected,
                "for provisioned={provisioned:?} wired={wired:?}"
            );
        }
    }

    /// **U4.** The legacy scope machinery is deleted, not merely unused:
    /// `Scope`, `CaptureScope` and `proxy_requires_selection` no longer exist.
    /// This scans the **definitions** only — historical mentions in doc
    /// comments are legitimate (they are how ADR-0017 records why the enums
    /// went away). The compiler plus the deleted behaviour are the real guard;
    /// this is a cheap tripwire.
    #[test]
    fn the_legacy_scope_machinery_is_absent_from_the_source() {
        let src = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/credential_provider.rs"
        ));
        // The needles are assembled so this very test's source does not contain
        // them contiguously (an `include_str!` self-reference would always hit).
        for banned in [
            ["enum", " Scope"].concat(),
            ["enum", " CaptureScope"].concat(),
            ["fn ", "proxy_requires_selection"].concat(),
        ] {
            assert!(!src.contains(&banned), "{banned} came back");
        }
    }

    /// V11: config-name round trip; unknown names rejected.
    #[test]
    fn config_name_round_trips() {
        for provider in CredentialProvider::ALL {
            assert_eq!(
                CredentialProvider::from_config_name(provider.config_name()),
                Some(provider)
            );
        }
        assert_eq!(CredentialProvider::from_config_name("opencode"), None);
        assert_eq!(CredentialProvider::from_config_name(""), None);
    }

    /// V10: property-style internal consistency of the table. Catches a
    /// copy-paste error when a fifth provider is added later.
    #[test]
    fn provider_table_is_internally_consistent() {
        let mut config_names = Vec::new();
        let mut doctor_labels = Vec::new();
        let mut proxy_env_vars = Vec::new();
        let mut state_dirs = Vec::new();
        let mut home_relatives = Vec::new();
        let mut placeholders: Vec<(&str, &str)> = Vec::new();
        for provider in CredentialProvider::ALL {
            let spec = provider.spec();
            config_names.push(spec.config_name);
            doctor_labels.push(spec.doctor_label);
            for dir in spec.eager_state_dirs {
                state_dirs.push(*dir);
            }
            for link in spec.home_links {
                home_relatives.push(link.home_relative);
                assert!(
                    !Path::new(link.home_relative).is_absolute()
                        && !link
                            .home_relative
                            .split('/')
                            .any(|component| component == ".."),
                    "{:?} is not a safe relative home path",
                    link.home_relative
                );
            }
            if let Some(secret) = &spec.proxy {
                proxy_env_vars.push(secret.env_var);
                placeholders.push((secret.env_var, secret.placeholder));
            }
        }
        assert_eq!(
            config_names.len(),
            config_names
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            "config names must be unique"
        );
        assert_eq!(
            doctor_labels.len(),
            doctor_labels
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            "doctor labels must be unique"
        );
        assert_eq!(
            proxy_env_vars.len(),
            proxy_env_vars
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            "proxy env vars must be unique"
        );
        // Placeholders must be pairwise non-substring (see
        // `placeholders_are_pairwise_distinct` for the full set).
        for (a_name, a) in &placeholders {
            for (b_name, b) in &placeholders {
                if a_name == b_name {
                    continue;
                }
                assert!(
                    !a.contains(b) && !b.contains(a),
                    "{a_name} and {b_name} placeholders overlap"
                );
            }
        }
        // No two providers claim the same eager state dir or home link.
        for values in [&state_dirs, &home_relatives] {
            assert_eq!(
                values.len(),
                values
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                "duplicate claim in {values:?}"
            );
        }
        for name in config_names {
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c == '-' || c.is_ascii_digit()),
                "{name} is not lowercase-kebab"
            );
        }
    }

    /// Every `ProxySecret`/`OAuthRotation` field is read by an accessor so an
    /// unused field can't accumulate (see the module doc's "guardrails").
    #[test]
    fn table_fields_are_all_reachable() {
        for provider in CredentialProvider::ALL {
            assert!(!provider.config_name().is_empty());
            assert!(!provider.doctor_label().is_empty());
            let _ = provider.host_credential_path();
            let _ = provider.host_keychain_service();
            let _ = oauth_rotation(provider);
            if let Some(secret) = proxy_secret(provider) {
                assert!(!secret.env_var.is_empty());
                assert!(!secret.placeholder.is_empty());
                assert!(!secret.hosts.is_empty());
                let _ = secret.oauth_token_route;
            }
            if let Some(rotation) = oauth_rotation(provider) {
                assert!(!rotation.sni_host.is_empty());
                assert!(rotation.token_path.starts_with('/'));
                assert!(!rotation.accepted_refresh_placeholders.is_empty());
                assert!(!rotation.host_login_hint.is_empty());
            }
        }
    }

    /// The `missing_credential_error` loop only ever fires for Anthropic and
    /// Copilot, and their texts are the two pre-refactor
    /// `anyhow::bail!` literals **verbatim**. The legacy literals are inlined
    /// here (copied from `a8fa246:crates/agent-vm/src/run.rs`, the two bail
    /// blocks around lines 1245-1271) rather than compared against the table's
    /// own consts, so a future edit to `ANTHROPIC_MISSING`/`COPILOT_MISSING`
    /// actually fails this test.
    ///
    /// macOS carries a different Anthropic literal (#492) because it must name
    /// the keychain item too; the Copilot literal is shared by every platform.
    #[test]
    fn missing_credential_errors_are_exactly_the_two_legacy_bails() {
        // `\`-newline continuation strips the newline and the next line's
        // leading indentation, so this is byte-identical to the legacy `bail!`.
        let legacy_copilot = "no GitHub Copilot token found on the host. Sign in on the host \
             (e.g. `gh auth login` with a Copilot seat, or run the Copilot \
             device-flow login that writes ~/.cache/claude-vm/copilot-token.json) \
             and retry, or pick another agent.";
        #[cfg(not(target_os = "macos"))]
        let expected_anthropic = "no usable Claude credential found on the host at \
             ~/.claude/.credentials.json. Sign in *on the host* with \
             `claude login`, then retry — you cannot `/login` from inside \
             the VM, which only ever sees placeholder tokens. Run \
             `agent-vm doctor` to see what was found.";
        #[cfg(target_os = "macos")]
        let expected_anthropic = "no usable Claude credential found on the host at \
             ~/.claude/.credentials.json or in the macOS keychain item `Claude Code-credentials`. \
             Sign in *on the host* with `claude login`, then retry — you cannot `/login` from inside \
             the VM, which only ever sees placeholder tokens. Run `agent-vm doctor` to see what \
             was found.";
        assert_eq!(
            missing_credential_error(CredentialProvider::Anthropic),
            Some(expected_anthropic)
        );
        // The prefix every integration test asserts, on every platform.
        assert!(
            missing_credential_error(CredentialProvider::Anthropic)
                .unwrap()
                .starts_with("no usable Claude credential found on the host")
        );
        assert_eq!(
            missing_credential_error(CredentialProvider::Copilot),
            Some(legacy_copilot)
        );
        assert_eq!(missing_credential_error(CredentialProvider::OpenAi), None);
        assert_eq!(
            missing_credential_error(CredentialProvider::OpencodeStatic),
            None
        );
    }
}
