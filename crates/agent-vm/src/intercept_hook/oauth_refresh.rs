use std::{
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use serde::{
    Deserialize,
    de::{self, MapAccess, Visitor},
};

use super::http;
use crate::{
    credential_provider::{self, CredentialProvider, OAuthRotation},
    host_cli::{self, POLL_OVERSHOOT},
    host_credential::{self, AnthropicHostRead, ReadBudget, Unusable, expires_at_ms},
    secret_bytes::SecretBytes,
    secrets,
};
use vstd::prelude::*;

pub(super) fn handle(
    raw_request: &[u8],
    provider_sni: &str,
    state_dir: &Path,
) -> Result<http::Response> {
    handle_with(raw_request, provider_sni, |validated| {
        refresh(state_dir, validated)
    })
}

fn handle_with<A>(raw_request: &[u8], provider_sni: &str, action: A) -> Result<http::Response>
where
    A: FnOnce(ValidatedRefresh) -> PublicReply,
{
    let validated = match validate(raw_request, provider_sni) {
        Ok(validated) => validated,
        Err(rejection) => return http::Response::error(rejection.status, &rejection.message),
    };
    response(action(validated))
}

fn response(reply: PublicReply) -> Result<http::Response> {
    match reply {
        PublicReply::AnthropicSuccess { expires_in, scope } => http::Response::json(
            200,
            "OK",
            &serde_json::json!({
                "access_token": secrets::ANTHROPIC_ACCESS_PLACEHOLDER,
                "refresh_token": secrets::ANTHROPIC_REFRESH_PLACEHOLDER,
                "expires_in": expires_in.0,
                "token_type": "Bearer", "scope": scope.0,
            }),
        ),
        PublicReply::OpenAiSuccess { expires_in } => http::Response::json(
            200,
            "OK",
            &serde_json::json!({
                "access_token": secrets::OPENAI_ACCESS_PLACEHOLDER,
                "refresh_token": secrets::OPENAI_REFRESH_PLACEHOLDER,
                "id_token": secrets::OPENAI_ID_PLACEHOLDER,
                "expires_in": expires_in.0, "token_type": "Bearer",
            }),
        ),
        PublicReply::AntigravitySuccess { expires_in } => http::Response::json(
            200,
            "OK",
            &serde_json::json!({
                "access_token": secrets::ANTIGRAVITY_ACCESS_PLACEHOLDER,
                // agy replaces its stored token from this reply, so omitting
                // the refresh placeholder would drop agy's next refresh grant.
                "refresh_token": secrets::ANTIGRAVITY_REFRESH_PLACEHOLDER,
                "expires_in": expires_in.0,
                "scope": "https://www.googleapis.com/auth/cloud-platform",
                "token_type": "Bearer",
            }),
        ),
        PublicReply::TemporarilyUnavailable { provider, reason } => {
            tracing::debug!(provider = ?provider, reason = ?reason, "OAuth refresh temporarily unavailable");
            let command = provider.rotation().host_login_hint;
            http::Response::json(
                503,
                "Service Unavailable",
                &serde_json::json!({
                    "error": "temporarily_unavailable",
                    "error_description": "host credential is temporarily unavailable",
                    "message": format!("retry later or run `{command}` on the host"),
                }),
            )
        }
    }
}

/// The providers whose access tokens agent-vm can rotate on the host by
/// re-running the vendor CLI. A strict subset of
/// [`crate::credential_provider::CredentialProvider`]; kept as its own enum so
/// `refresh()`'s match stays exhaustive without `unreachable!()` arms for the
/// two providers that have no rotation (a runtime panic path in the
/// security-sensitive interception hook would be worse than a compile-time
/// guarantee). Every string it needs is sourced from the shared provider
/// table; `rotatable_providers_are_exactly_the_oauth_ones` guards the subset
/// relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RotatableProvider {
    Anthropic,
    OpenAi,
    Antigravity,
}

impl RotatableProvider {
    fn credential(self) -> CredentialProvider {
        match self {
            RotatableProvider::Anthropic => CredentialProvider::Anthropic,
            RotatableProvider::OpenAi => CredentialProvider::OpenAi,
            RotatableProvider::Antigravity => CredentialProvider::Antigravity,
        }
    }

    /// The shared rotation facts (SNI host, token path, accepted refresh
    /// placeholders, host login hint) from the provider table.
    fn rotation(self) -> &'static OAuthRotation {
        credential_provider::oauth_rotation(self.credential())
            .expect("rotatable providers always carry OAuthRotation facts")
    }

    /// Match the request's SNI/Host against the shared table, case-insensitively
    /// (matching the hook's historical behaviour).
    fn from_sni(sni: &str) -> Option<Self> {
        [
            RotatableProvider::Anthropic,
            RotatableProvider::OpenAi,
            RotatableProvider::Antigravity,
        ]
        .into_iter()
        .find(|provider| sni.eq_ignore_ascii_case(provider.rotation().sni_host))
    }
}

struct ValidatedRefresh {
    provider: RotatableProvider,
}

struct ExpiresIn(i64);
impl ExpiresIn {
    fn from_expiry_ms(expiry_ms: i64, now_ms: i64, floor: i64) -> Option<Self> {
        let remaining = expiry_ms.checked_sub(now_ms)?.checked_div(1000)?;
        (remaining > floor).then_some(Self(remaining))
    }
    #[cfg(test)]
    fn from_remaining_seconds(remaining: i64, floor: i64) -> Option<Self> {
        (remaining > floor).then_some(Self(remaining))
    }
    fn openai_unknown() -> Self {
        Self(OPENAI_UNKNOWN_EXPIRY_SECS)
    }
}

struct OAuthScope(String);
impl OAuthScope {
    fn from_host(value: Option<&serde_json::Value>) -> Self {
        const MAX_SCOPE_TOKENS: usize = 64;
        const MAX_SCOPE_BYTES: usize = 4096;
        let mut words = Vec::new();
        let mut append = |text: &str| {
            for word in text.split_whitespace() {
                if words.len() >= MAX_SCOPE_TOKENS
                    || !word.bytes().all(is_scope_token_byte)
                    || words.iter().any(|seen: &String| seen == word)
                {
                    continue;
                }
                let prospective =
                    words.iter().map(String::len).sum::<usize>() + words.len() + word.len();
                if prospective <= MAX_SCOPE_BYTES {
                    words.push(word.to_owned());
                }
            }
        };
        match value {
            Some(serde_json::Value::String(text)) => append(text),
            Some(serde_json::Value::Array(values)) => {
                for value in values {
                    if let Some(text) = value.as_str() {
                        append(text);
                    }
                }
            }
            _ => {}
        }
        if !words.iter().any(|word| word == "user:inference") {
            words = vec!["user:inference".into(), "user:profile".into()];
        }
        Self(words.join(" "))
    }
}
fn is_scope_token_byte(byte: u8) -> bool {
    byte == 0x21 || (0x23..=0x5b).contains(&byte) || (0x5d..=0x7e).contains(&byte)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnusableReason {
    HostPathUnavailable,
    HostCredentialUnreadable,
    HostCredentialMalformed,
    MissingBearer,
    InvalidExpiry,
    ExpiredOrExpiring,
    RefreshLockUnavailable,
    RotationDidNotProduceUsableCredential,
    TokenInstallFailed,
}

enum PublicReply {
    AnthropicSuccess {
        expires_in: ExpiresIn,
        scope: OAuthScope,
    },
    OpenAiSuccess {
        expires_in: ExpiresIn,
    },
    AntigravitySuccess {
        expires_in: ExpiresIn,
    },
    TemporarilyUnavailable {
        provider: RotatableProvider,
        reason: UnusableReason,
    },
}

/// The one bearer a reply installs, owned by a wiping buffer until install.
///
/// No `Debug`: the installed bytes are a token, and the release path is the only
/// consumer.
struct Bearer(SecretBytes);
impl Bearer {
    fn install(self, path: &Path) -> std::result::Result<(), UnusableReason> {
        secrets::ensure_host_secret_dir(path).map_err(|_| UnusableReason::TokenInstallFailed)?;
        crate::host_paths::atomic_write(path, self.0.as_bytes(), 0o600)
            .map_err(|_| UnusableReason::TokenInstallFailed)
    }
}

struct OAuthRejection {
    status: u16,
    message: String,
}
impl OAuthRejection {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: 400,
            message: message.into(),
        }
    }
    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: 403,
            message: message.into(),
        }
    }
}

fn validate(
    raw_request: &[u8],
    provider_sni: &str,
) -> std::result::Result<ValidatedRefresh, OAuthRejection> {
    let provider = RotatableProvider::from_sni(provider_sni)
        .ok_or_else(|| OAuthRejection::forbidden("OAuth refresh SNI is not allowed"))?;
    let request = http::Request::parse(raw_request)
        .map_err(|_| OAuthRejection::bad_request("malformed OAuth refresh request"))?;
    let host = exactly_one_header(&request, "host")?;
    if !host.eq_ignore_ascii_case(provider_sni) {
        return Err(OAuthRejection::forbidden(
            "OAuth refresh Host does not match SNI",
        ));
    }
    if request.method() != "POST" {
        return Err(OAuthRejection::forbidden("OAuth refresh requires POST"));
    }
    let expected_path = provider.rotation().token_path;
    if validated_target(request.target(), provider_sni)? != expected_path {
        return Err(OAuthRejection::forbidden(
            "OAuth refresh path is not allowed",
        ));
    }
    let content_types: Vec<_> = request.header_values("content-type").collect();
    if content_types.len() != 1
        || request.headers().iter().any(|(name, value)| {
            (name.eq_ignore_ascii_case("transfer-encoding")
                || name.eq_ignore_ascii_case("content-encoding"))
                && !value.eq_ignore_ascii_case("identity")
        })
    {
        return Err(OAuthRejection::bad_request(
            "OAuth refresh has unsupported HTTP encoding",
        ));
    }
    let lengths: Vec<_> = request.header_values("content-length").collect();
    if lengths.len() != 1 || lengths[0].parse::<usize>().ok() != Some(request.body().len()) {
        return Err(OAuthRejection::bad_request(
            "OAuth refresh has invalid content length",
        ));
    }
    let content_type = content_types[0].split(';').next().unwrap_or("").trim();
    let (grant_ok, token_ok) = if content_type.eq_ignore_ascii_case("application/json") {
        let body: JsonRefresh = serde_json::from_slice(request.body())
            .map_err(|_| OAuthRejection::bad_request("OAuth refresh JSON body is invalid"))?;
        (
            body.grant_type == "refresh_token",
            refresh_placeholder_matches(provider, &body.refresh_token),
        )
    } else if content_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        let values = parse_form(request.body())
            .ok_or_else(|| OAuthRejection::bad_request("OAuth refresh form body is invalid"))?;
        let grants: Vec<_> = values
            .iter()
            .filter(|(key, _)| key == "grant_type")
            .collect();
        let tokens: Vec<_> = values
            .iter()
            .filter(|(key, _)| key == "refresh_token")
            .collect();
        (
            grants.len() == 1 && grants[0].1 == "refresh_token",
            tokens.len() == 1 && refresh_placeholder_matches(provider, &tokens[0].1),
        )
    } else {
        return Err(OAuthRejection::bad_request(
            "OAuth refresh content type is not supported",
        ));
    };
    if !grant_ok || !token_ok {
        return Err(OAuthRejection::forbidden(
            "OAuth refresh grant or refresh token is not allowed",
        ));
    }
    Ok(ValidatedRefresh { provider })
}

fn exactly_one_header<'a>(
    request: &'a http::Request,
    name: &str,
) -> std::result::Result<&'a str, OAuthRejection> {
    let values: Vec<_> = request.header_values(name).collect();
    if values.len() != 1 || values[0].is_empty() {
        return Err(OAuthRejection::bad_request(format!(
            "OAuth refresh requires exactly one {name} header"
        )));
    }
    Ok(values[0])
}

verus! {

/// The pure kernel of `validated_target`: everything it proves about a path.
/// URL parsing and the authority checks are trusted and live outside.
pub(super) fn path_is_exact(bytes: &[u8]) -> (ok: bool)
    ensures
        ok ==> forall|i: int| 0 <= i < bytes@.len()
            ==> bytes@[i] != 0x3f && bytes@[i] != 0x23 && bytes@[i] != 0x5c,
        ok ==> forall|i: int| !http::escape_at(bytes@, i),
{
    let mut index = 0;
    while index < bytes.len()
        invariant
            index <= bytes.len(),
            forall|j: int| 0 <= j < index
                ==> bytes@[j] != 0x3f && bytes@[j] != 0x23 && bytes@[j] != 0x5c,
        decreases bytes.len() - index,
    {
        // 0x3f '?', 0x23 '#', 0x5c '\'
        let b = bytes[index];
        if b == 0x3f || b == 0x23 || b == 0x5c {
            return false;
        }
        index += 1;
    }
    !http::contains_escaped_path_escape_bytes(bytes)
}

} // verus!

fn validated_target(target: &str, sni: &str) -> std::result::Result<String, OAuthRejection> {
    if target.starts_with('/') {
        if !path_is_exact(target.as_bytes()) {
            return Err(OAuthRejection::forbidden(
                "OAuth refresh target is not exact",
            ));
        }
        return Ok(target.to_string());
    }
    let url = url::Url::parse(target)
        .map_err(|_| OAuthRejection::bad_request("OAuth refresh target is invalid"))?;
    if !url.scheme().eq_ignore_ascii_case("https")
        || !url
            .host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case(sni))
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(OAuthRejection::forbidden(
            "OAuth refresh authority does not match SNI",
        ));
    }
    // `path_is_exact` rejects `?` and `#` as well as escapes and `\`, which the
    // old `contains_escaped_path_escape(..) || contains('\\')` pair did not.
    // That is strictly narrower, never wider: `Url::parse` routes `?`/`#` into
    // the query/fragment, and the authority check above already rejects any
    // target carrying one.
    if !path_is_exact(url.path().as_bytes()) {
        return Err(OAuthRejection::forbidden(
            "OAuth refresh target is not exact",
        ));
    }
    Ok(url.path().to_string())
}

fn parse_form(body: &[u8]) -> Option<Vec<(std::borrow::Cow<'_, str>, std::borrow::Cow<'_, str>)>> {
    std::str::from_utf8(body).ok()?;
    for (index, byte) in body.iter().enumerate() {
        if *byte == b'%'
            && !body
                .get(index + 1..index + 3)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
        {
            return None;
        }
    }
    Some(url::form_urlencoded::parse(body).collect())
}

struct JsonRefresh {
    grant_type: String,
    refresh_token: String,
}

impl<'de> Deserialize<'de> for JsonRefresh {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct JsonRefreshVisitor;
        impl<'de> Visitor<'de> for JsonRefreshVisitor {
            type Value = JsonRefresh;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("an OAuth refresh object")
            }

            fn visit_map<M>(self, mut map: M) -> std::result::Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut grant_type = None;
                let mut refresh_token = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "grant_type" if grant_type.is_none() => {
                            grant_type = Some(map.next_value()?)
                        }
                        "refresh_token" if refresh_token.is_none() => {
                            refresh_token = Some(map.next_value()?)
                        }
                        "grant_type" | "refresh_token" => {
                            return Err(de::Error::custom(format!("duplicate {key}")));
                        }
                        _ => {
                            let _: de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Ok(JsonRefresh {
                    grant_type: grant_type.ok_or_else(|| de::Error::missing_field("grant_type"))?,
                    refresh_token: refresh_token
                        .ok_or_else(|| de::Error::missing_field("refresh_token"))?,
                })
            }
        }
        deserializer.deserialize_map(JsonRefreshVisitor)
    }
}

fn refresh_placeholder_matches(provider: RotatableProvider, token: &str) -> bool {
    provider
        .rotation()
        .accepted_refresh_placeholders
        .contains(&token)
}

const SERVING_FLOOR_SECS: i64 = 300;
const ROTATION_MARGIN_SECS: i64 = 600;
const OPENAI_UNKNOWN_EXPIRY_SECS: i64 = 3600;
const LOCK_CEILING: Duration = Duration::from_secs(20);
const ANTHROPIC_CLI_TIMEOUT: Duration = Duration::from_secs(45);
const OPENAI_CLI_TIMEOUT: Duration = Duration::from_secs(60);
/// A host Pi start-up is slower than either vendor CLI's one-shot.
const ANTIGRAVITY_CLI_TIMEOUT: Duration = Duration::from_secs(90);
const ATTEMPT_STAMP_SECS: Duration = Duration::from_secs(30);

fn refresh(state_dir: &Path, validated: ValidatedRefresh) -> PublicReply {
    let now = match now_ms() {
        Ok(now) => now,
        Err(_) => return unavailable(validated.provider, UnusableReason::InvalidExpiry),
    };
    match validated.provider {
        RotatableProvider::Anthropic => {
            anthropic_refresh(state_dir, now, |cmd, args, cwd, timeout| {
                run_host_cli(cmd, args, cwd, timeout)
            })
        }
        RotatableProvider::OpenAi => openai_refresh(state_dir, now, |cmd, args, cwd, timeout| {
            run_host_cli(cmd, args, cwd, timeout)
        }),
        RotatableProvider::Antigravity => {
            antigravity_refresh(state_dir, now, |cmd, args, cwd, timeout| {
                run_host_cli(cmd, args, cwd, timeout)
            })
        }
    }
}
fn unavailable(provider: RotatableProvider, reason: UnusableReason) -> PublicReply {
    PublicReply::TemporarilyUnavailable { provider, reason }
}
fn now_ms() -> Result<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("clock before epoch")?
        .as_millis()
        .try_into()
        .context("clock out of range")
}

enum AnthropicInspection {
    Serve {
        bearer: Bearer,
        expires_in: ExpiresIn,
        scope: OAuthScope,
        above_margin: bool,
    },
    Rotate,
    Unavailable(UnusableReason),
}
impl From<Unusable> for UnusableReason {
    fn from(unusable: Unusable) -> Self {
        match unusable {
            Unusable::HostPathUnavailable => UnusableReason::HostPathUnavailable,
            // A keychain failure reaches here only when no location was usable
            // at all, and `select` reports the file's reason then. Mapped rather
            // than panicked: a panic path in the hook is worse than a slightly
            // less specific reason.
            Unusable::Absent | Unusable::HostCredentialUnreadable { .. } => {
                UnusableReason::HostCredentialUnreadable
            }
            #[cfg(any(target_os = "macos", test))]
            Unusable::KeychainUnreadable(_) => UnusableReason::HostCredentialUnreadable,
            Unusable::HostCredentialMalformed { .. } => UnusableReason::HostCredentialMalformed,
            Unusable::MissingBearer => UnusableReason::MissingBearer,
        }
    }
}

fn inspect_anthropic(read: AnthropicHostRead, now: i64, floor: i64) -> AnthropicInspection {
    let credential = match read.into_chosen() {
        Ok(credential) => credential,
        Err(unusable) => return AnthropicInspection::Unavailable(UnusableReason::from(unusable)),
    };
    let Some(expiry) = credential.expires_at_ms else {
        return AnthropicInspection::Rotate;
    };
    let Some(expires_in) = ExpiresIn::from_expiry_ms(expiry, now, floor) else {
        return AnthropicInspection::Rotate;
    };
    AnthropicInspection::Serve {
        bearer: Bearer(credential.access_token),
        expires_in,
        scope: OAuthScope::from_host(credential.oauth.get("scopes")),
        above_margin: expiry.saturating_sub(now) / 1000 > ROTATION_MARGIN_SECS,
    }
}
fn anth_reply(state_dir: &Path, state: AnthropicInspection) -> PublicReply {
    match state {
        AnthropicInspection::Serve {
            bearer,
            expires_in,
            scope,
            ..
        } => match bearer.install(&secrets::anthropic_token_path(state_dir)) {
            Ok(()) => PublicReply::AnthropicSuccess { expires_in, scope },
            Err(reason) => unavailable(RotatableProvider::Anthropic, reason),
        },
        AnthropicInspection::Unavailable(reason) => {
            unavailable(RotatableProvider::Anthropic, reason)
        }
        AnthropicInspection::Rotate => unavailable(
            RotatableProvider::Anthropic,
            UnusableReason::ExpiredOrExpiring,
        ),
    }
}
fn anthropic_refresh<F>(state_dir: &Path, now: i64, runner: F) -> PublicReply
where
    F: Fn(&str, &[&str], &Path, Duration) -> Result<()>,
{
    let initial = inspect_anthropic(anthropic_host_read(), now, SERVING_FLOOR_SECS);
    if matches!(
        &initial,
        AnthropicInspection::Serve {
            above_margin: true,
            ..
        }
    ) {
        return anth_reply(state_dir, initial);
    }
    if matches!(&initial, AnthropicInspection::Unavailable(_)) {
        return anth_reply(state_dir, initial);
    }
    let lock = match RefreshLock::acquire(state_dir, secrets::REFRESH_LOCK_ANTHROPIC, LOCK_CEILING)
    {
        Ok(lock) => lock,
        Err(_) => {
            let Ok(now) = now_ms() else {
                return unavailable(RotatableProvider::Anthropic, UnusableReason::InvalidExpiry);
            };
            return match inspect_anthropic(anthropic_host_read(), now, SERVING_FLOOR_SECS) {
                ready @ AnthropicInspection::Serve { .. } => anth_reply(state_dir, ready),
                _ => unavailable(
                    RotatableProvider::Anthropic,
                    UnusableReason::RefreshLockUnavailable,
                ),
            };
        }
    };
    let Ok(now) = now_ms() else {
        return unavailable(RotatableProvider::Anthropic, UnusableReason::InvalidExpiry);
    };
    let reread = inspect_anthropic(anthropic_host_read(), now, SERVING_FLOOR_SECS);
    if matches!(
        &reread,
        AnthropicInspection::Serve {
            above_margin: true,
            ..
        }
    ) {
        return anth_reply(state_dir, reread);
    }
    if matches!(&reread, AnthropicInspection::Unavailable(_)) {
        return anth_reply(state_dir, reread);
    }
    if !stamp_is_fresh(
        &secrets::attempt_stamp_path_for(state_dir, "anthropic"),
        now,
    ) {
        let _ = write_stamp(state_dir, "anthropic", now);
        let cwd = match isolated_work_dir(state_dir) {
            Ok(dir) => dir,
            Err(_) => {
                return unavailable(
                    RotatableProvider::Anthropic,
                    UnusableReason::TokenInstallFailed,
                );
            }
        };
        let _ = runner(
            "claude",
            &["-p", "hi", "--model", "sonnet"],
            cwd.path(),
            ANTHROPIC_CLI_TIMEOUT,
        );
    }
    let Ok(now) = now_ms() else {
        return unavailable(RotatableProvider::Anthropic, UnusableReason::InvalidExpiry);
    };
    // Keep the provider lock through installation so a launcher cannot
    // overwrite a just-rotated credential with an older host snapshot.
    let _lock = lock;
    // Both locations are re-read here, which is the whole fix: when the host CLI
    // refreshed the keychain item rather than the file, this is the only read
    // that can see it.
    anth_reply(
        state_dir,
        inspect_anthropic(anthropic_host_read(), now, SERVING_FLOOR_SECS),
    )
}

/// Both Anthropic host credential locations, under the one budget a proxied
/// request can afford.
fn anthropic_host_read() -> AnthropicHostRead {
    host_credential::read_anthropic(ReadBudget::Hook)
}

enum AccessTokenKind {
    Jwt { exp_ms: i64 },
    Opaque,
    MalformedJwt,
}
fn classify_access_token(token: &str) -> AccessTokenKind {
    if !token.contains('.') {
        return AccessTokenKind::Opaque;
    }
    let segments: Vec<_> = token.split('.').collect();
    if segments.len() != 3 {
        return AccessTokenKind::MalformedJwt;
    }
    use base64::Engine as _;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segments[1])
        .or_else(|_| {
            let translated = segments[1].replace('-', "+").replace('_', "/");
            let padded = format!(
                "{}{}",
                translated,
                "=".repeat((4 - translated.len() % 4) % 4)
            );
            base64::engine::general_purpose::STANDARD.decode(padded)
        });
    let Ok(payload) = payload else {
        return AccessTokenKind::MalformedJwt;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&payload) else {
        return AccessTokenKind::MalformedJwt;
    };
    let Some(exp) = expires_at_ms(value.get("exp")) else {
        return AccessTokenKind::MalformedJwt;
    };
    AccessTokenKind::Jwt {
        // JWT `exp` is seconds. Saturation preserves a valid far-future
        // timestamp instead of misclassifying it as malformed.
        exp_ms: exp.saturating_mul(1000),
    }
}
enum OpenAiInspection {
    Serve {
        bearer: Bearer,
        expires_in: ExpiresIn,
        above_margin: bool,
    },
    Rotate,
    Unavailable(UnusableReason),
}
fn inspect_openai(path: Option<&Path>, now: i64) -> OpenAiInspection {
    inspect_openai_with(
        path,
        now,
        #[cfg(test)]
        None,
    )
}

/// [`inspect_openai`] with a test-only observer forwarded to the extraction, so
/// the classifier's own choice and its drop of the candidate it did not serve
/// are observed on the real path.
fn inspect_openai_with(
    path: Option<&Path>,
    now: i64,
    #[cfg(test)] tap: Option<&mut host_credential::AdoptionTap>,
) -> OpenAiInspection {
    let Some(path) = path else {
        return OpenAiInspection::Unavailable(UnusableReason::HostPathUnavailable);
    };
    let raw = match host_credential::read_secret_file(path) {
        Ok(raw) => raw,
        Err(_) => return OpenAiInspection::Unavailable(UnusableReason::HostCredentialUnreadable),
    };
    let fields = match host_credential::openai(
        raw.as_bytes(),
        #[cfg(test)]
        tap,
    ) {
        Ok(fields) => fields,
        Err(_) => return OpenAiInspection::Unavailable(UnusableReason::HostCredentialMalformed),
    };
    // Both candidates are already owned here, before either is chosen, so the
    // priority below moves one and drops (wipes) the other.
    let api_key = fields.api_key;
    let api_serve = |api_key: SecretBytes| OpenAiInspection::Serve {
        bearer: Bearer(api_key),
        expires_in: ExpiresIn::openai_unknown(),
        above_margin: true,
    };
    match fields.access {
        Some(access) => match std::str::from_utf8(access.as_bytes()).map(classify_access_token) {
            // The adopted string came from JSON, so it is UTF-8; a defect here
            // is reported as malformed rather than served as bytes.
            Err(_) => OpenAiInspection::Unavailable(UnusableReason::HostCredentialMalformed),
            Ok(AccessTokenKind::Opaque) => OpenAiInspection::Serve {
                bearer: Bearer(access),
                expires_in: ExpiresIn::openai_unknown(),
                above_margin: true,
            },
            Ok(AccessTokenKind::Jwt { exp_ms }) => {
                match ExpiresIn::from_expiry_ms(exp_ms, now, SERVING_FLOOR_SECS) {
                    Some(expires_in) => OpenAiInspection::Serve {
                        above_margin: exp_ms.saturating_sub(now) / 1000 > ROTATION_MARGIN_SECS,
                        bearer: Bearer(access),
                        expires_in,
                    },
                    None => match api_key {
                        Some(api_key) => api_serve(api_key),
                        None => OpenAiInspection::Rotate,
                    },
                }
            }
            Ok(AccessTokenKind::MalformedJwt) => match api_key {
                Some(api_key) => api_serve(api_key),
                None => OpenAiInspection::Rotate,
            },
        },
        None => match api_key {
            Some(api_key) => api_serve(api_key),
            None => OpenAiInspection::Unavailable(UnusableReason::MissingBearer),
        },
    }
}
fn openai_reply(state_dir: &Path, state: OpenAiInspection) -> PublicReply {
    match state {
        OpenAiInspection::Serve {
            bearer, expires_in, ..
        } => match bearer.install(&secrets::openai_token_path(state_dir)) {
            Ok(()) => PublicReply::OpenAiSuccess { expires_in },
            Err(reason) => unavailable(RotatableProvider::OpenAi, reason),
        },
        OpenAiInspection::Unavailable(reason) => unavailable(RotatableProvider::OpenAi, reason),
        OpenAiInspection::Rotate => unavailable(
            RotatableProvider::OpenAi,
            UnusableReason::RotationDidNotProduceUsableCredential,
        ),
    }
}
fn openai_refresh<F>(state_dir: &Path, now: i64, runner: F) -> PublicReply
where
    F: Fn(&str, &[&str], &Path, Duration) -> Result<()>,
{
    let path = RotatableProvider::OpenAi
        .credential()
        .host_credential_path();
    let initial = inspect_openai(path.as_deref(), now);
    if matches!(
        &initial,
        OpenAiInspection::Serve {
            above_margin: true,
            ..
        }
    ) || matches!(&initial, OpenAiInspection::Unavailable(_))
    {
        return openai_reply(state_dir, initial);
    }
    let lock = match RefreshLock::acquire(state_dir, secrets::REFRESH_LOCK_OPENAI, LOCK_CEILING) {
        Ok(lock) => lock,
        Err(_) => {
            let Ok(now) = now_ms() else {
                return unavailable(RotatableProvider::OpenAi, UnusableReason::InvalidExpiry);
            };
            return match inspect_openai(path.as_deref(), now) {
                ready @ OpenAiInspection::Serve { .. } => openai_reply(state_dir, ready),
                _ => unavailable(
                    RotatableProvider::OpenAi,
                    UnusableReason::RefreshLockUnavailable,
                ),
            };
        }
    };
    let Ok(now) = now_ms() else {
        return unavailable(RotatableProvider::OpenAi, UnusableReason::InvalidExpiry);
    };
    let reread = inspect_openai(path.as_deref(), now);
    if matches!(
        &reread,
        OpenAiInspection::Serve {
            above_margin: true,
            ..
        }
    ) {
        return openai_reply(state_dir, reread);
    }
    if matches!(&reread, OpenAiInspection::Unavailable(_)) {
        return openai_reply(state_dir, reread);
    }
    if !stamp_is_fresh(&secrets::attempt_stamp_path_for(state_dir, "openai"), now) {
        let _ = write_stamp(state_dir, "openai", now);
        let cwd = match isolated_work_dir(state_dir) {
            Ok(dir) => dir,
            Err(_) => {
                return unavailable(
                    RotatableProvider::OpenAi,
                    UnusableReason::TokenInstallFailed,
                );
            }
        };
        let _ = runner(
            "codex",
            &["exec", "--skip-git-repo-check", "Reply with OK"],
            cwd.path(),
            OPENAI_CLI_TIMEOUT,
        );
    }
    let Ok(now) = now_ms() else {
        return unavailable(RotatableProvider::OpenAi, UnusableReason::InvalidExpiry);
    };
    // Hold the same provider lock until the re-read credential is installed.
    let _lock = lock;
    openai_reply(state_dir, inspect_openai(path.as_deref(), now))
}

struct RefreshLock(std::fs::File);

enum AntigravityInspection {
    Serve {
        bearer: Bearer,
        expires_in: ExpiresIn,
        above_margin: bool,
    },
    Rotate,
    Unavailable(UnusableReason),
}

/// Read the host's Antigravity login out of Pi's provider credential document:
/// `antigravity.access` plus `antigravity.expires` (epoch millis). The provider
/// extension refreshes at the same expiry, so the guest's refresh request is
/// exactly the moment the host credential needs rotating.
fn inspect_antigravity(path: Option<&Path>, now: i64) -> AntigravityInspection {
    let Some(path) = path else {
        return AntigravityInspection::Unavailable(UnusableReason::HostPathUnavailable);
    };
    let raw = match host_credential::read_secret_file(path) {
        Ok(raw) => raw,
        Err(_) => {
            return AntigravityInspection::Unavailable(UnusableReason::HostCredentialUnreadable);
        }
    };
    let fields = match host_credential::antigravity(raw.as_bytes()) {
        Ok(fields) => fields,
        Err(_) => {
            return AntigravityInspection::Unavailable(UnusableReason::HostCredentialMalformed);
        }
    };
    let Some(access) = fields.access else {
        return AntigravityInspection::Unavailable(UnusableReason::MissingBearer);
    };
    let Some(expiry) = fields.expiry else {
        // No expiry recorded: serve it and let the vendor answer 401 if it is
        // stale, rather than rotating on every single refresh request.
        return AntigravityInspection::Serve {
            bearer: Bearer(access),
            expires_in: ExpiresIn::openai_unknown(),
            above_margin: true,
        };
    };
    match ExpiresIn::from_expiry_ms(expiry, now, SERVING_FLOOR_SECS) {
        Some(expires_in) => AntigravityInspection::Serve {
            above_margin: expiry.saturating_sub(now) / 1000 > ROTATION_MARGIN_SECS,
            bearer: Bearer(access),
            expires_in,
        },
        None => AntigravityInspection::Rotate,
    }
}

fn antigravity_reply(state_dir: &Path, state: AntigravityInspection) -> PublicReply {
    match state {
        AntigravityInspection::Serve {
            bearer, expires_in, ..
        } => match bearer.install(&secrets::antigravity_token_path(state_dir)) {
            Ok(()) => PublicReply::AntigravitySuccess { expires_in },
            Err(reason) => unavailable(RotatableProvider::Antigravity, reason),
        },
        AntigravityInspection::Unavailable(reason) => {
            unavailable(RotatableProvider::Antigravity, reason)
        }
        AntigravityInspection::Rotate => unavailable(
            RotatableProvider::Antigravity,
            UnusableReason::RotationDidNotProduceUsableCredential,
        ),
    }
}

/// Rotate the host's Google credential by re-running the host CLI that owns it.
///
/// There is no Antigravity CLI: the host owner of the credential is Pi itself,
/// so the one-shot is a host Pi prompt against a cheap Antigravity model, which
/// makes `pi-antigravity` refresh the token it stores in `~/.pi/agent/auth.json`.
/// Same shape as the Anthropic and OpenAI siblings: single-flight per provider,
/// a 30 s attempt stamp, then a re-read.
fn antigravity_refresh<F>(state_dir: &Path, now: i64, runner: F) -> PublicReply
where
    F: Fn(&str, &[&str], &Path, Duration) -> Result<()>,
{
    let path = RotatableProvider::Antigravity
        .credential()
        .host_credential_path();
    let initial = inspect_antigravity(path.as_deref(), now);
    if matches!(
        &initial,
        AntigravityInspection::Serve {
            above_margin: true,
            ..
        }
    ) || matches!(&initial, AntigravityInspection::Unavailable(_))
    {
        return antigravity_reply(state_dir, initial);
    }
    let lock =
        match RefreshLock::acquire(state_dir, secrets::REFRESH_LOCK_ANTIGRAVITY, LOCK_CEILING) {
            Ok(lock) => lock,
            Err(_) => {
                let Ok(now) = now_ms() else {
                    return unavailable(
                        RotatableProvider::Antigravity,
                        UnusableReason::InvalidExpiry,
                    );
                };
                return match inspect_antigravity(path.as_deref(), now) {
                    ready @ AntigravityInspection::Serve { .. } => {
                        antigravity_reply(state_dir, ready)
                    }
                    _ => unavailable(
                        RotatableProvider::Antigravity,
                        UnusableReason::RefreshLockUnavailable,
                    ),
                };
            }
        };
    let Ok(now) = now_ms() else {
        return unavailable(
            RotatableProvider::Antigravity,
            UnusableReason::InvalidExpiry,
        );
    };
    let reread = inspect_antigravity(path.as_deref(), now);
    if matches!(
        &reread,
        AntigravityInspection::Serve {
            above_margin: true,
            ..
        }
    ) || matches!(&reread, AntigravityInspection::Unavailable(_))
    {
        return antigravity_reply(state_dir, reread);
    }
    if !stamp_is_fresh(
        &secrets::attempt_stamp_path_for(state_dir, "antigravity"),
        now,
    ) {
        let _ = write_stamp(state_dir, "antigravity", now);
        let cwd = match isolated_work_dir(state_dir) {
            Ok(dir) => dir,
            Err(_) => {
                return unavailable(
                    RotatableProvider::Antigravity,
                    UnusableReason::TokenInstallFailed,
                );
            }
        };
        let _ = runner(
            "pi",
            &["-p", "hi", "--model", "antigravity/gemini-3.8-flash"],
            cwd.path(),
            ANTIGRAVITY_CLI_TIMEOUT,
        );
    }
    let Ok(now) = now_ms() else {
        return unavailable(
            RotatableProvider::Antigravity,
            UnusableReason::InvalidExpiry,
        );
    };
    // Hold the provider lock until the re-read credential is installed.
    let _lock = lock;
    antigravity_reply(state_dir, inspect_antigravity(path.as_deref(), now))
}

impl RefreshLock {
    fn acquire(state_dir: &Path, name: &str, ceiling: Duration) -> Result<Self> {
        let path = secrets::refresh_lock_path_for(state_dir, name);
        secrets::ensure_host_secret_dir(&path)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        use std::os::fd::AsRawFd;
        let start = Instant::now();
        loop {
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Self(file));
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EWOULDBLOCK)
                || start.elapsed() >= ceiling
            {
                anyhow::bail!("refresh lock unavailable");
            }
            std::thread::sleep(POLL_OVERSHOOT);
        }
    }
}
impl Drop for RefreshLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
fn write_stamp(state_dir: &Path, provider: &str, now: i64) -> Result<()> {
    let path = secrets::attempt_stamp_path_for(state_dir, provider);
    secrets::ensure_host_secret_dir(&path)?;
    crate::host_paths::atomic_write(&path, now.to_string().as_bytes(), 0o600)
}
fn stamp_is_fresh(path: &Path, now: i64) -> bool {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .is_some_and(|stamp| {
            now.saturating_sub(stamp) >= 0
                && now.saturating_sub(stamp) < ATTEMPT_STAMP_SECS.as_millis() as i64
        })
}
fn isolated_work_dir(state_dir: &Path) -> Result<tempfile::TempDir> {
    let directory = secrets::host_secret_dir_path(state_dir);
    std::fs::create_dir_all(&directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
    }
    tempfile::Builder::new()
        .prefix("oauth-")
        .tempdir_in(directory)
        .context("creating isolated OAuth work directory")
}
fn run_host_cli(cmd: &str, args: &[&str], cwd: &Path, timeout: Duration) -> Result<()> {
    host_cli::run_discarding_stdout(cmd, args, cwd, timeout).map_err(|failure| match failure {
        host_cli::Failure::TimedOut => anyhow::anyhow!("host {cmd} timed out"),
        host_cli::Failure::Spawn(kind) => anyhow::anyhow!("spawning host {cmd}: {kind}"),
        _ => anyhow::anyhow!("host {cmd} failed"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_cli::{REAP_CEILING, STDERR_GRACE};
    use crate::secret_bytes::assert_wipes_on_drop;

    /// V8: the rotatable set is exactly the providers carrying OAuth-rotation
    /// facts, `from_sni` round-trips each SNI (case-insensitively), and an
    /// unknown SNI is rejected. Guards the two enums against drifting apart.
    #[test]
    fn rotatable_providers_are_exactly_the_oauth_ones() {
        let rotatable: Vec<CredentialProvider> = CredentialProvider::ALL
            .into_iter()
            .filter(|p| credential_provider::oauth_rotation(*p).is_some())
            .collect();
        assert_eq!(
            rotatable,
            vec![
                CredentialProvider::Anthropic,
                CredentialProvider::OpenAi,
                CredentialProvider::Antigravity
            ]
        );
        for provider in [
            RotatableProvider::Anthropic,
            RotatableProvider::OpenAi,
            RotatableProvider::Antigravity,
        ] {
            let sni = provider.rotation().sni_host;
            assert_eq!(RotatableProvider::from_sni(sni), Some(provider));
            assert_eq!(
                RotatableProvider::from_sni(&sni.to_ascii_uppercase()),
                Some(provider)
            );
        }
        assert_eq!(RotatableProvider::from_sni("evil.example.com"), None);
        assert_eq!(RotatableProvider::from_sni(""), None);
        // The two SNIs are distinct: a request can only map to one provider.
        assert_ne!(
            RotatableProvider::Anthropic.rotation().sni_host,
            RotatableProvider::OpenAi.rotation().sni_host
        );
    }

    /// V9: OpenAI accepts both its own and OpenCode's refresh placeholder;
    /// Anthropic accepts neither the OpenAI nor the OpenCode one. This gates
    /// which refresh requests the hook will serve.
    #[test]
    fn openai_rotation_accepts_opencode_refresh_placeholder() {
        let openai = RotatableProvider::OpenAi;
        assert!(refresh_placeholder_matches(
            openai,
            secrets::OPENAI_REFRESH_PLACEHOLDER
        ));
        assert!(refresh_placeholder_matches(
            openai,
            secrets::OPENCODE_OPENAI_REFRESH_PLACEHOLDER
        ));
        let anthropic = RotatableProvider::Anthropic;
        assert!(refresh_placeholder_matches(
            anthropic,
            secrets::ANTHROPIC_REFRESH_PLACEHOLDER
        ));
        assert!(!refresh_placeholder_matches(
            anthropic,
            secrets::OPENCODE_OPENAI_REFRESH_PLACEHOLDER
        ));
        assert!(!refresh_placeholder_matches(
            anthropic,
            secrets::OPENAI_REFRESH_PLACEHOLDER
        ));
    }

    /// #507: the Antigravity arm accepts its own refresh placeholder on
    /// Google's token endpoint and nothing else, and a validated refresh is
    /// framed with the placeholder access token, never the host's.
    #[test]
    fn antigravity_refresh_is_served_with_a_placeholder() {
        let provider = RotatableProvider::Antigravity;
        assert_eq!(
            provider.rotation().sni_host,
            secrets::ANTIGRAVITY_OAUTH_HOST
        );
        assert_eq!(
            provider.rotation().token_path,
            secrets::ANTIGRAVITY_OAUTH_TOKEN_PATH
        );
        assert!(refresh_placeholder_matches(
            provider,
            secrets::ANTIGRAVITY_REFRESH_PLACEHOLDER
        ));
        for other in [
            secrets::ANTHROPIC_REFRESH_PLACEHOLDER,
            secrets::OPENAI_REFRESH_PLACEHOLDER,
            secrets::OPENCODE_OPENAI_REFRESH_PLACEHOLDER,
        ] {
            assert!(!refresh_placeholder_matches(provider, other));
        }

        let body = format!(
            "grant_type=refresh_token&refresh_token={}",
            secrets::ANTIGRAVITY_REFRESH_PLACEHOLDER
        );
        let valid = request(
            secrets::ANTIGRAVITY_OAUTH_HOST,
            secrets::ANTIGRAVITY_OAUTH_TOKEN_PATH,
            "application/x-www-form-urlencoded",
            &body,
        );
        let response = handle_with(&valid, secrets::ANTIGRAVITY_OAUTH_HOST, |_| {
            PublicReply::AntigravitySuccess {
                expires_in: ExpiresIn::openai_unknown(),
            }
        })
        .unwrap();
        let text = std::str::from_utf8(response.as_bytes()).unwrap();
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        assert!(
            text.contains(secrets::ANTIGRAVITY_ACCESS_PLACEHOLDER),
            "{text}"
        );
        assert!(
            text.contains(secrets::ANTIGRAVITY_REFRESH_PLACEHOLDER),
            "agy must keep its refresh placeholder after a refresh: {text}"
        );

        // agy sends a JSON refresh grant; the same reply must carry both
        // placeholders.
        let json_body = serde_json::json!(
            {
                "grant_type": "refresh_token",
                "refresh_token": secrets::ANTIGRAVITY_REFRESH_PLACEHOLDER,
            }
        )
        .to_string();
        let json_response = handle_with(
            &request(
                secrets::ANTIGRAVITY_OAUTH_HOST,
                secrets::ANTIGRAVITY_OAUTH_TOKEN_PATH,
                "application/json",
                &json_body,
            ),
            secrets::ANTIGRAVITY_OAUTH_HOST,
            |_| PublicReply::AntigravitySuccess {
                expires_in: ExpiresIn::openai_unknown(),
            },
        )
        .unwrap();
        let json_text = std::str::from_utf8(json_response.as_bytes()).unwrap();
        assert!(json_text.starts_with("HTTP/1.1 200"), "{json_text}");
        assert!(
            json_text.contains(secrets::ANTIGRAVITY_ACCESS_PLACEHOLDER)
                && json_text.contains(secrets::ANTIGRAVITY_REFRESH_PLACEHOLDER),
            "{json_text}"
        );

        // The OpenAI placeholder on the Google endpoint is refused outright.
        let wrong = format!(
            "grant_type=refresh_token&refresh_token={}",
            secrets::OPENAI_REFRESH_PLACEHOLDER
        );
        let refused = handle_with(
            &request(
                secrets::ANTIGRAVITY_OAUTH_HOST,
                secrets::ANTIGRAVITY_OAUTH_TOKEN_PATH,
                "application/x-www-form-urlencoded",
                &wrong,
            ),
            secrets::ANTIGRAVITY_OAUTH_HOST,
            |_| panic!("a foreign placeholder must not reach the action"),
        )
        .unwrap();
        assert!(
            std::str::from_utf8(refused.as_bytes())
                .unwrap()
                .starts_with("HTTP/1.1 403")
        );
    }

    fn request(sni: &str, path: &str, ct: &str, body: &str) -> Vec<u8> {
        format!("POST {path} HTTP/1.1\r\nHost: {sni}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n{body}",body.len()).into_bytes()
    }
    fn openai_request() -> Vec<u8> {
        let b = format!(
            "grant_type=refresh_token&refresh_token={}",
            secrets::OPENAI_REFRESH_PLACEHOLDER
        );
        request(
            secrets::OPENAI_OAUTH_HOST,
            secrets::OPENAI_OAUTH_TOKEN_PATH,
            "application/x-www-form-urlencoded",
            &b,
        )
    }
    #[test]
    fn validation_precedes_action_and_valid_action_is_framed() {
        let calls = std::cell::Cell::new(0);
        let invalid = handle_with(b"bad", secrets::OPENAI_OAUTH_HOST, |_| {
            calls.set(1);
            unavailable(RotatableProvider::OpenAi, UnusableReason::MissingBearer)
        })
        .unwrap();
        assert_eq!(calls.get(), 0);
        assert!(
            std::str::from_utf8(invalid.as_bytes())
                .unwrap()
                .starts_with("HTTP/1.1 400")
        );
        let valid = handle_with(&openai_request(), secrets::OPENAI_OAUTH_HOST, |_| {
            calls.set(2);
            PublicReply::OpenAiSuccess {
                expires_in: ExpiresIn::openai_unknown(),
            }
        })
        .unwrap();
        assert_eq!(calls.get(), 2);
        assert!(
            std::str::from_utf8(valid.as_bytes())
                .unwrap()
                .contains(secrets::OPENAI_ACCESS_PLACEHOLDER)
        );
    }
    #[test]
    fn scope_is_bounded_and_always_has_inference() {
        let scope =
            OAuthScope::from_host(Some(&serde_json::json!(["foo  foo", "bad space", "bar"])));
        assert_eq!(scope.0, "user:inference user:profile");
        let scope = OAuthScope::from_host(Some(&serde_json::json!("user:inference foo foo")));
        assert_eq!(scope.0, "user:inference foo");
    }
    #[test]
    fn expiry_and_jwt_classifier_are_strict() {
        assert!(ExpiresIn::from_expiry_ms(301_000, 0, 300).is_some());
        assert!(ExpiresIn::from_remaining_seconds(301, 300).is_some());
        assert!(ExpiresIn::from_expiry_ms(300_000, 0, 300).is_none());
        assert!(matches!(
            classify_access_token("opaque"),
            AccessTokenKind::Opaque
        ));
        assert!(matches!(
            classify_access_token("a.b"),
            AccessTokenKind::MalformedJwt
        ));
        use base64::Engine as _;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!(r#"{{"exp":{}}}"#, i64::MAX));
        assert!(matches!(
            classify_access_token(&format!("header.{payload}.signature")),
            AccessTokenKind::Jwt { exp_ms } if exp_ms == i64::MAX
        ));
        assert!(expires_at_ms(Some(&serde_json::json!(f64::INFINITY))).is_none());
    }
    #[test]
    fn failed_valid_operation_is_credential_free_503() {
        let response = handle_with(&openai_request(), secrets::OPENAI_OAUTH_HOST, |_| {
            unavailable(
                RotatableProvider::OpenAi,
                UnusableReason::HostCredentialMalformed,
            )
        })
        .unwrap();
        let text = std::str::from_utf8(response.as_bytes()).unwrap();
        assert!(text.starts_with("HTTP/1.1 503"));
        assert!(!text.contains("CANARY"));
    }
    // ── run_host_cli fake-executable contract ──────────────────────

    fn write_executable_script(path: &Path, body: &str) {
        crate::test_fixtures::write_executable(path, body);
    }

    #[test]
    fn run_host_cli_captures_argv_isolates_cwd_and_excludes_non_allowlisted_env() {
        let dir = tempfile::tempdir().unwrap();
        let capture = dir.path().join("capture.txt");
        let script = dir.path().join("fake-cli");
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '{cap}'\nprintf 'CWD:%s\\n' \"$(pwd)\" >> '{cap}'\nenv | sort >> '{cap}'\nexit 0\n",
                cap = capture.display(),
            ),
        );
        let cwd = dir.path().join("work");
        std::fs::create_dir(&cwd).unwrap();
        let mut env = crate::test_env::guard();
        env.set_var("AGENT_VM_TEST_OAUTH_CANARY", "must-not-be-inherited");
        run_host_cli(
            script.to_str().unwrap(),
            &["exec", "--skip-git-repo-check", "Reply with OK"],
            &cwd,
            Duration::from_secs(5),
        )
        .unwrap();
        let captured = std::fs::read_to_string(&capture).unwrap();
        assert!(
            captured.starts_with("exec\n--skip-git-repo-check\nReply with OK\n"),
            "got: {captured}"
        );
        assert!(!captured.contains("--dangerously-bypass-approvals-and-sandbox"));
        let cwd_line = format!("CWD:{}\n", cwd.canonicalize().unwrap().display());
        assert!(captured.contains(&cwd_line), "got: {captured}");
        assert!(
            !captured.contains("AGENT_VM_TEST_OAUTH_CANARY"),
            "non-allow-listed host env vars must not reach the CLI: {captured}"
        );
        assert!(captured.contains("HOME="), "HOME must be on the allow-list");
    }

    #[test]
    fn run_host_cli_kills_the_process_group_on_timeout_within_reap_ceiling() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("finished");
        let script = dir.path().join("slow-cli");
        // The grandchild touches its marker after a short, real sleep (not
        // the parent's 30s stall) so this test can actually distinguish a
        // working group-kill from a broken one: we kill well before 1s and
        // then wait past it. If SIGKILL only reached the parent (leaving the
        // detached grandchild alive), the marker would still appear once
        // that 1s elapses; if the whole process group was killed, it never
        // will.
        write_executable_script(
            &script,
            &format!(
                "#!/bin/sh\n(sleep 1; touch '{marker}') &\nsleep 30\n",
                marker = marker.display(),
            ),
        );
        let start = Instant::now();
        let err = run_host_cli(
            script.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_millis(200),
        )
        .unwrap_err();
        let elapsed = start.elapsed();
        assert!(err.to_string().contains("timed out"));
        assert!(
            elapsed < Duration::from_secs(5),
            "kill/reap must complete well within the hook timeout budget, took {elapsed:?}"
        );
        // Sleep past the grandchild's 1s mark (accounting for the ~200ms
        // already elapsed above) before checking it never ran.
        std::thread::sleep(
            Duration::from_secs(1).saturating_sub(elapsed) + Duration::from_millis(500),
        );
        assert!(
            !marker.exists(),
            "SIGKILL to the whole process group must also reach the backgrounded grandchild"
        );
    }

    #[test]
    fn run_host_cli_drains_noisy_stderr_without_leaking_it_into_errors() {
        let dir = tempfile::tempdir().unwrap();
        let noisy = dir.path().join("noisy-cli");
        write_executable_script(
            &noisy,
            "#!/bin/sh\nfor i in $(seq 1 5000); do echo \"line $i noisy-stderr-canary\" >&2; done\nexit 0\n",
        );
        run_host_cli(
            noisy.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
        )
        .expect("noisy stderr must not block success or the drain thread");

        let failing = dir.path().join("failing-cli");
        write_executable_script(
            &failing,
            "#!/bin/sh\necho 'SECRET-STDERR-CONTENT' >&2\nexit 1\n",
        );
        let err = run_host_cli(
            failing.to_str().unwrap(),
            &[],
            dir.path(),
            Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(
            !format!("{err:?}").contains("SECRET-STDERR-CONTENT"),
            "operational errors must never include child stderr"
        );
    }

    // ── shared provider-lock coordination ───────────────────────────

    #[test]
    fn refresh_lock_shares_exclusion_with_a_launcher_style_holder() {
        // `secrets::with_provider_lock` (launch capture) and
        // `RefreshLock` (this hook) must lock the exact same path so a
        // launcher cannot race a hook-driven rotation and overwrite a
        // just-installed token with a stale re-read. Model the
        // launcher side directly with `flock` (its actual
        // implementation) rather than depending on `secrets`'s private
        // helper.
        use std::os::fd::AsRawFd as _;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let dir = tempfile::tempdir().unwrap();
        let path = secrets::refresh_lock_path_for(dir.path(), secrets::REFRESH_LOCK_ANTHROPIC);
        secrets::ensure_host_secret_dir(&path).unwrap();
        let launcher_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(launcher_file.as_raw_fd(), libc::LOCK_EX) },
            0,
            "launcher-style holder acquires the lock first"
        );

        let acquired = Arc::new(AtomicBool::new(false));
        let acquired_writer = Arc::clone(&acquired);
        let state_dir = dir.path().to_path_buf();
        let handle = std::thread::spawn(move || {
            let lock = RefreshLock::acquire(
                &state_dir,
                secrets::REFRESH_LOCK_ANTHROPIC,
                Duration::from_secs(2),
            )
            .expect("hook lock eventually acquires once the launcher-style holder releases");
            acquired_writer.store(true, Ordering::SeqCst);
            drop(lock);
        });
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            !acquired.load(Ordering::SeqCst),
            "hook lock must block while the launcher-style holder is alive"
        );
        unsafe {
            libc::flock(launcher_file.as_raw_fd(), libc::LOCK_UN);
        }
        handle.join().unwrap();
        assert!(acquired.load(Ordering::SeqCst));
    }

    #[test]
    fn hook_timeout_contract_has_headroom() {
        let handler = include_str!(
            "../../../../vendor/microsandbox/crates/network/lib/engine/intercept/handler.rs"
        );
        assert!(handler.contains("Duration::from_secs(90)"));
        assert!(
            LOCK_CEILING
                + OPENAI_CLI_TIMEOUT
                + POLL_OVERSHOOT
                + REAP_CEILING
                + STDERR_GRACE
                + Duration::from_secs(5)
                < Duration::from_secs(90)
        );
    }

    /// Anthropic consults the keychain at most three times on one path: the
    /// initial read, the read under the lock, and the read after the CLI. (The
    /// lock-failed path reads twice.)
    ///
    /// This asserts a **polling/wait budget**, not an absolute deadline: each
    /// read spends its share of the deadline plus the bounded kill/reap and
    /// collector grace that follow every exit path (F01). Process spawn and OS
    /// scheduling are outside the arithmetic, and the runner keeps a late-but-
    /// successful answer, so this proves the handler budget has headroom under
    /// stated assumptions rather than a hard real-time bound.
    #[test]
    fn anthropic_hook_budget_covers_three_keychain_reads() {
        assert!(
            LOCK_CEILING
                + ANTHROPIC_CLI_TIMEOUT
                + POLL_OVERSHOOT
                + REAP_CEILING
                + STDERR_GRACE
                + crate::host_credential::HOOK_KEYCHAIN_NOMINAL_COST * 3
                + Duration::from_secs(5)
                < Duration::from_secs(90)
        );
    }

    // ── #809: the selected bearer is installed and then wiped ─────

    /// The Anthropic `Serve` -> install path: the selected `Bearer` is installed
    /// byte-exactly, and the same owner is what install consumed and the drop
    /// cleared.
    #[test]
    fn anthropic_serve_installs_and_wipes_selected_bearer() {
        let dir = tempfile::tempdir().unwrap();

        let state_dir = dir.path().join("anthropic");
        let mut token = SecretBytes::try_copy(b"ANTHROPIC-809").unwrap();
        assert_wipes_on_drop(&token);
        let wipe = token.watch_wipe();
        let reply = anth_reply(
            &state_dir,
            AnthropicInspection::Serve {
                bearer: Bearer(token),
                expires_in: ExpiresIn::from_remaining_seconds(60, 0).unwrap(),
                scope: OAuthScope::from_host(None),
                above_margin: true,
            },
        );
        assert!(matches!(reply, PublicReply::AnthropicSuccess { .. }));
        assert_eq!(
            std::fs::read(secrets::anthropic_token_path(&state_dir)).unwrap(),
            b"ANTHROPIC-809"
        );
        assert_eq!(wipe.try_recv(), Ok(true));
    }

    /// The OpenAI `Serve` -> install path with the bearer the real inspection
    /// produced from a host file: exact installed bytes and the same owner
    /// wiped.
    #[test]
    fn openai_serve_installs_and_wipes_the_inspected_bearer() {
        let dir = tempfile::tempdir().unwrap();
        let now = 1_700_000_000_000_i64;
        let host = write_host_file(
            &dir.path().join("openai/auth.json"),
            br#"{"tokens":{"access_token":"OPENAI-FILE-809"}}"#,
        );
        let state_dir = dir.path().join("openai-state");
        let OpenAiInspection::Serve { bearer, .. } = inspect_openai(Some(&host), now) else {
            panic!("an opaque access token is served");
        };
        assert_eq!(bearer.0.as_bytes(), b"OPENAI-FILE-809");
        let mut bearer = bearer;
        let wipe = bearer.0.watch_wipe();
        let reply = openai_reply(
            &state_dir,
            OpenAiInspection::Serve {
                bearer,
                expires_in: ExpiresIn::openai_unknown(),
                above_margin: true,
            },
        );
        assert!(matches!(reply, PublicReply::OpenAiSuccess { .. }));
        assert_eq!(
            std::fs::read(secrets::openai_token_path(&state_dir)).unwrap(),
            b"OPENAI-FILE-809"
        );
        assert_eq!(wipe.try_recv(), Ok(true));
    }

    /// The API-key fallback, observed end to end on the real path: a host file
    /// whose access token the classifier will not serve, the real inspection
    /// choosing the API key, and the real reply installing exactly those bytes
    /// from the adopted allocation before wiping it.
    #[test]
    fn openai_api_key_fallback_installs_and_wipes_from_a_host_file() {
        let dir = tempfile::tempdir().unwrap();
        let now = 1_700_000_000_000_i64;
        let host = write_host_file(
            &dir.path().join("openai/auth.json"),
            format!(
                r#"{{"tokens":{{"access_token":"{}"}},"OPENAI_API_KEY":"OPENAI-KEY-FILE-809"}}"#,
                jwt_with_exp(now / 1000 - 3600)
            )
            .as_bytes(),
        );
        let state_dir = dir.path().join("openai-fallback-state");
        let mut tap = host_credential::AdoptionTap::new();
        let (adopted, wipe) = tap.channels();
        let OpenAiInspection::Serve { bearer, .. } =
            inspect_openai_with(Some(&host), now, Some(&mut tap))
        else {
            panic!("an expired access token falls back to the API key");
        };
        // Record one is the rejected access token, record two the API key the
        // classifier then serves.
        let rejected = adopted.recv_timeout(Duration::from_secs(5)).unwrap();
        let key = adopted.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(bearer.0.as_bytes(), b"OPENAI-KEY-FILE-809");
        assert_eq!(key.len, b"OPENAI-KEY-FILE-809".len());
        assert_eq!(
            key.guard_pointer,
            bearer.0.as_bytes().as_ptr() as usize,
            "the fallback must serve the adopted allocation, not a copy"
        );
        assert_eq!(
            wipe.recv_timeout(Duration::from_secs(5))
                .unwrap()
                .recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "the access token the fallback rejects wipes"
        );
        assert_ne!(rejected.guard_pointer, key.guard_pointer);
        let key_wipe = wipe.recv_timeout(Duration::from_secs(5)).unwrap();
        let reply = openai_reply(
            &state_dir,
            OpenAiInspection::Serve {
                bearer,
                expires_in: ExpiresIn::openai_unknown(),
                above_margin: true,
            },
        );
        assert!(matches!(reply, PublicReply::OpenAiSuccess { .. }));
        assert_eq!(
            std::fs::read(secrets::openai_token_path(&state_dir)).unwrap(),
            b"OPENAI-KEY-FILE-809"
        );
        assert_eq!(key_wipe.try_recv(), Ok(true));
    }

    /// The real both-present inspection drops the candidate it does not serve,
    /// and that drop is the adopted allocation's wipe. The earlier check took
    /// `.access` by hand and dropped the fields, so it never touched this arm.
    #[test]
    fn openai_both_present_inspection_wipes_the_unchosen_candidate() {
        let dir = tempfile::tempdir().unwrap();
        let now = 1_700_000_000_000_i64;
        let host = write_host_file(
            &dir.path().join("openai/auth.json"),
            br#"{"tokens":{"access_token":"OPENAI-CHOSEN-809"},"OPENAI_API_KEY":"OPENAI-LOSER-809"}"#,
        );
        let mut tap = host_credential::AdoptionTap::new();
        let (adopted, wipe) = tap.channels();
        let OpenAiInspection::Serve { bearer, .. } =
            inspect_openai_with(Some(&host), now, Some(&mut tap))
        else {
            panic!("an opaque access token is served");
        };
        let chosen = adopted.recv_timeout(Duration::from_secs(5)).unwrap();
        let loser = adopted.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(chosen.guard_pointer, bearer.0.as_bytes().as_ptr() as usize);
        assert_eq!(loser.len, b"OPENAI-LOSER-809".len());
        assert_ne!(loser.guard_pointer, chosen.guard_pointer);
        let chosen_wipe = wipe.recv_timeout(Duration::from_secs(5)).unwrap();
        let loser_wipe = wipe.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(
            loser_wipe.try_recv(),
            Ok(true),
            "the unchosen candidate's allocation wipes when the inspection returns"
        );
        drop(bearer);
        assert_eq!(chosen_wipe.try_recv(), Ok(true));
    }

    /// The Antigravity `Serve` -> install path, driven the same way: a synthetic
    /// host document, the real inspection, then the reply that installs it.
    #[test]
    fn antigravity_serve_installs_and_wipes_the_inspected_bearer() {
        let dir = tempfile::tempdir().unwrap();
        let now = 1_700_000_000_000_i64;
        let host = write_host_file(
            &dir.path().join("pi/auth.json"),
            format!(
                r#"{{"antigravity":{{"access":"ANTIGRAVITY-FILE-809","expires":{}}}}}"#,
                now + 3_600_000
            )
            .as_bytes(),
        );
        let state_dir = dir.path().join("antigravity-state");
        let AntigravityInspection::Serve { bearer, .. } = inspect_antigravity(Some(&host), now)
        else {
            panic!("a fresh Antigravity credential is served");
        };
        assert_eq!(bearer.0.as_bytes(), b"ANTIGRAVITY-FILE-809");
        let mut bearer = bearer;
        let wipe = bearer.0.watch_wipe();
        let reply = antigravity_reply(
            &state_dir,
            AntigravityInspection::Serve {
                bearer,
                expires_in: ExpiresIn::from_remaining_seconds(3600, 0).unwrap(),
                above_margin: true,
            },
        );
        assert!(matches!(reply, PublicReply::AntigravitySuccess { .. }));
        assert_eq!(
            std::fs::read(secrets::antigravity_token_path(&state_dir)).unwrap(),
            b"ANTIGRAVITY-FILE-809"
        );
        assert_eq!(wipe.try_recv(), Ok(true));
    }

    /// A refused install is `TokenInstallFailed` with no token file — and the
    /// bearer it refused to write is still wiped locally.
    #[test]
    fn a_refused_install_fails_without_writing_and_wipes() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("project");
        std::fs::create_dir(&state_dir).unwrap();
        // A file where the secret *directory* must go makes
        // `ensure_host_secret_dir` fail before any write.
        std::fs::write(dir.path().join("project.secrets"), b"not a directory").unwrap();
        let mut token = SecretBytes::try_copy(b"REFUSED-809").unwrap();
        let wipe = token.watch_wipe();
        let reply = anth_reply(
            &state_dir,
            AnthropicInspection::Serve {
                bearer: Bearer(token),
                expires_in: ExpiresIn::from_remaining_seconds(60, 0).unwrap(),
                scope: OAuthScope::from_host(None),
                above_margin: true,
            },
        );
        assert!(matches!(
            reply,
            PublicReply::TemporarilyUnavailable {
                provider: RotatableProvider::Anthropic,
                reason: UnusableReason::TokenInstallFailed,
            }
        ));
        assert!(!secrets::anthropic_token_path(&state_dir).exists());
        assert_eq!(wipe.try_recv(), Ok(true));
    }

    // ── #809: the inspectors' branches over owned bytes ───────────

    fn openai_served(state: OpenAiInspection) -> Vec<u8> {
        match state {
            OpenAiInspection::Serve { bearer, .. } => bearer.0.as_bytes().to_vec(),
            OpenAiInspection::Rotate => panic!("expected a serve, got rotate"),
            OpenAiInspection::Unavailable(reason) => panic!("expected a serve, got {reason:?}"),
        }
    }

    fn jwt_with_exp(exp_seconds: i64) -> String {
        use base64::Engine as _;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!(r#"{{"exp":{exp_seconds}}}"#));
        format!("header.{payload}.signature")
    }

    fn write_host_file(path: &Path, body: &[u8]) -> std::path::PathBuf {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        path.to_path_buf()
    }

    #[test]
    fn openai_inspection_keeps_the_priority_and_expiry_rules() {
        let dir = tempfile::tempdir().unwrap();
        let now = 1_700_000_000_000_i64;
        let cases: [(&str, &str, &str); 5] = [
            // Opaque access beats the API key.
            ("OPAQUE-809", "API-809", "OPAQUE-809"),
            // An expired JWT falls back to the API key.
            ("expired", "API-809", "API-809"),
            // A malformed JWT falls back to the API key.
            ("a.b", "API-809", "API-809"),
            // No access token: the API key.
            ("", "API-809", "API-809"),
            // A valid JWT is served and its expiry kept.
            ("fresh", "API-809", "FRESH-JWT"),
        ];
        for (index, (access, api_key, expected)) in cases.iter().enumerate() {
            let access = match *access {
                "expired" => jwt_with_exp(now / 1000 - 3600),
                "fresh" => jwt_with_exp(now / 1000 + 3600),
                other => other.to_string(),
            };
            let expected = if *expected == "FRESH-JWT" {
                access.clone()
            } else {
                (*expected).to_string()
            };
            let body = format!(
                r#"{{"tokens":{{"access_token":"{access}"}},"OPENAI_API_KEY":"{api_key}"}}"#
            );
            let path = dir.path().join(format!("auth-{index}.json"));
            std::fs::write(&path, body).unwrap();
            assert_eq!(
                openai_served(inspect_openai(Some(&path), now)),
                expected.as_bytes(),
                "case {index}"
            );
        }

        // An expired JWT with no API key rotates; no candidates is MissingBearer.
        let expired = jwt_with_exp(now / 1000 - 3600);
        let path = dir.path().join("expired-only.json");
        std::fs::write(
            &path,
            format!(r#"{{"tokens":{{"access_token":"{expired}"}}}}"#),
        )
        .unwrap();
        assert!(matches!(
            inspect_openai(Some(&path), now),
            OpenAiInspection::Rotate
        ));
        let path = dir.path().join("empty.json");
        std::fs::write(&path, br#"{"tokens":{}}"#).unwrap();
        assert!(matches!(
            inspect_openai(Some(&path), now),
            OpenAiInspection::Unavailable(UnusableReason::MissingBearer)
        ));

        // A valid JWT keeps its own expiry in the reply.
        let fresh = jwt_with_exp(now / 1000 + 3600);
        let path = dir.path().join("fresh.json");
        std::fs::write(
            &path,
            format!(r#"{{"tokens":{{"access_token":"{fresh}"}}}}"#),
        )
        .unwrap();
        match inspect_openai(Some(&path), now) {
            OpenAiInspection::Serve { expires_in, .. } => {
                assert_eq!(expires_in.0, 3600, "the JWT's remaining seconds")
            }
            _ => panic!("a fresh JWT is served"),
        }
    }

    #[test]
    fn antigravity_inspection_keeps_the_expiry_rules() {
        let dir = tempfile::tempdir().unwrap();
        let now = 1_700_000_000_000_i64;
        let served = |body: &str| {
            let path = dir.path().join(format!("pi-{}.json", body.len()));
            std::fs::write(&path, body).unwrap();
            inspect_antigravity(Some(&path), now)
        };
        match served(r#"{"antigravity":{"access":"AG-809","expires":1700003600000}}"#) {
            AntigravityInspection::Serve { bearer, .. } => {
                assert_eq!(bearer.0.as_bytes(), b"AG-809")
            }
            _ => panic!("a future expiry is served"),
        }
        match served(r#"{"antigravity":{"access":"AG-809"}}"#) {
            AntigravityInspection::Serve { expires_in, .. } => {
                assert_eq!(
                    expires_in.0, OPENAI_UNKNOWN_EXPIRY_SECS,
                    "no expiry recorded"
                )
            }
            _ => panic!("no expiry is still served"),
        }
        assert!(matches!(
            served(r#"{"antigravity":{"access":"AG-809","expires":1}}"#),
            AntigravityInspection::Rotate
        ));
        assert!(matches!(
            served(r#"{"antigravity":{}}"#),
            AntigravityInspection::Unavailable(UnusableReason::MissingBearer)
        ));
    }

    /// The selected Anthropic bearer travels from the host file through the
    /// inspector into the installed token file, and the same owner wipes.
    #[test]
    fn anthropic_file_bearer_installs_and_wipes() {
        let mut env = crate::test_env::guard();
        let dir = tempfile::tempdir().unwrap();
        env.set_var("HOME", dir.path());
        let now = 1_700_000_000_000_i64;
        write_host_file(
            &dir.path().join(".claude/.credentials.json"),
            format!(
                r#"{{"claudeAiOauth":{{"accessToken":"ANTH-FILE-809","expiresAt":{},"scopes":["user:inference"]}}}}"#,
                now + 3_600_000
            )
            .as_bytes(),
        );
        let state_dir = dir.path().join("state");
        let inspection = inspect_anthropic(anthropic_host_read(), now, 0);
        let AnthropicInspection::Serve { bearer, .. } = inspection else {
            panic!("a fresh file credential is served");
        };
        assert_eq!(bearer.0.as_bytes(), b"ANTH-FILE-809");
        let mut bearer = bearer;
        let wipe = bearer.0.watch_wipe();
        let reply = anth_reply(
            &state_dir,
            AnthropicInspection::Serve {
                bearer,
                expires_in: ExpiresIn::from_remaining_seconds(3600, 0).unwrap(),
                scope: OAuthScope::from_host(None),
                above_margin: true,
            },
        );
        assert!(matches!(reply, PublicReply::AnthropicSuccess { .. }));
        assert_eq!(
            std::fs::read(secrets::anthropic_token_path(&state_dir)).unwrap(),
            b"ANTH-FILE-809"
        );
        assert_eq!(wipe.try_recv(), Ok(true));
    }
}
