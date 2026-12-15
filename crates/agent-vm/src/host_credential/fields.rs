//! Move the named credential fields out of a parsed JSON tree (#809).
//!
//! Why a `Value` and not a mutating deserializer: the tree is the same serde
//! parser, with the same syntax, number and private-key handling, in every build
//! graph. A visitor of our own would have to reproduce `$serde_json::private::*`
//! dispatch and its end-of-input checks, and would then be a second parser to
//! keep in step. The trade-off is stated where it matters, in [`super`]'s module
//! doc: the tree's unknown fields and the parser's own scratch are residuals.
//! What this module guarantees is narrower and checkable — the allocation of each
//! selected non-empty string is **moved** into a wiping owner, so the bytes that
//! are retained are the bytes that are wiped.

use serde_json::{Map, Value};

use crate::secret_bytes::SecretBytes;

/// Anthropic's `claudeAiOauth`, projected to the fields its callers read.
pub(crate) struct AnthropicFields {
    /// Whether `claudeAiOauth` was present at all: absent is a different
    /// diagnostic from present-without-a-bearer.
    pub(crate) oauth_present: bool,
    pub(crate) access: Option<SecretBytes>,
    /// The projected object: `expiresAt` and the three passthrough fields, moved
    /// by `Value::take` so an absent key stays absent and an explicit `null`
    /// stays `null`. Everything else, the refresh token included, stays in the
    /// tree and is dropped with it.
    pub(crate) oauth: Value,
}

/// OpenAI's `auth.json`: `/tokens/access_token` and the API-key fallback.
pub(crate) struct OpenAiFields {
    pub(crate) access: Option<SecretBytes>,
    pub(crate) api_key: Option<SecretBytes>,
}

/// Pi's `antigravity` entry: the bearer and its epoch-milliseconds expiry.
pub(crate) struct AntigravityFields {
    pub(crate) access: Option<SecretBytes>,
    pub(crate) expiry: Option<i64>,
}

pub(crate) fn anthropic(bytes: &[u8]) -> serde_json::Result<AnthropicFields> {
    anthropic_with(
        bytes,
        #[cfg(test)]
        None,
    )
}

pub(crate) fn openai(
    bytes: &[u8],
    #[cfg(test)] tap: Option<&mut AdoptionTap>,
) -> serde_json::Result<OpenAiFields> {
    openai_with(
        bytes,
        #[cfg(test)]
        tap,
    )
}

pub(crate) fn antigravity(bytes: &[u8]) -> serde_json::Result<AntigravityFields> {
    antigravity_with(
        bytes,
        #[cfg(test)]
        None,
    )
}

pub(crate) fn anthropic_with(
    bytes: &[u8],
    #[cfg(test)] mut tap: Option<&mut AdoptionTap>,
) -> serde_json::Result<AnthropicFields> {
    let mut value: Value = serde_json::from_slice(bytes)?;
    let Some(slot) = value.get_mut("claudeAiOauth") else {
        return Ok(AnthropicFields {
            oauth_present: false,
            access: None,
            oauth: Value::Object(Map::new()),
        });
    };
    // A present but non-object `claudeAiOauth` keeps today's outcome: eligible
    // for the "no bearer" reason, never a new error. Its value is still returned
    // so `oauth.get("scopes")` keeps answering `None`.
    let Some(object) = slot.as_object_mut() else {
        let oauth = std::mem::take(slot);
        return Ok(AnthropicFields {
            oauth_present: true,
            access: None,
            oauth,
        });
    };
    let access = take_text(
        object.get_mut("accessToken"),
        #[cfg(test)]
        &mut tap,
    );
    let mut oauth = Map::new();
    for key in ["expiresAt", "scopes", "subscriptionType", "rateLimitTier"] {
        if let Some(projected) = object.remove(key) {
            oauth.insert(key.to_string(), projected);
        }
    }
    Ok(AnthropicFields {
        oauth_present: true,
        access,
        oauth: Value::Object(oauth),
    })
}

pub(crate) fn openai_with(
    bytes: &[u8],
    #[cfg(test)] mut tap: Option<&mut AdoptionTap>,
) -> serde_json::Result<OpenAiFields> {
    let mut value: Value = serde_json::from_slice(bytes)?;
    // A wrong root or nested type finds nothing, which is the selection rule
    // already: a wrong type yields no candidate, not a classification error.
    let access = take_text(
        value.pointer_mut("/tokens/access_token"),
        #[cfg(test)]
        &mut tap,
    );
    let api_key = take_text(
        value.get_mut("OPENAI_API_KEY"),
        #[cfg(test)]
        &mut tap,
    );
    Ok(OpenAiFields { access, api_key })
}

pub(crate) fn antigravity_with(
    bytes: &[u8],
    #[cfg(test)] mut tap: Option<&mut AdoptionTap>,
) -> serde_json::Result<AntigravityFields> {
    let mut value: Value = serde_json::from_slice(bytes)?;
    let access = take_text(
        value.pointer_mut("/antigravity/access"),
        #[cfg(test)]
        &mut tap,
    );
    let expiry = antigravity_expiry(&value);
    Ok(AntigravityFields { access, expiry })
}

/// The one expiry rule for the host Pi `antigravity` entry: an integer epoch
/// in milliseconds. Shared with guest placeholder capture so host and guest
/// interpretations cannot drift.
pub(crate) fn antigravity_expiry(value: &Value) -> Option<i64> {
    value.pointer("/antigravity/expires")?.as_i64()
}

/// Take a non-empty string out of `slot`, retaining its allocation.
///
/// `Value::take` leaves `Null` behind and hands over the whole `String`, so
/// [`SecretBytes::from_string`] adopts that one allocation instead of copying it.
/// A wrong type or an empty string yields nothing; the taken value is dropped
/// where it stood, which is a parser residual like any other (§4.1).
fn take_text(
    slot: Option<&mut Value>,
    #[cfg(test)] tap: &mut Option<&mut AdoptionTap>,
) -> Option<SecretBytes> {
    let Value::String(text) = slot?.take() else {
        return None;
    };
    if text.is_empty() {
        return None;
    }
    #[cfg(test)]
    let adopted_from = text.as_ptr() as usize;
    let owner = SecretBytes::from_string(text);
    #[cfg(test)]
    let mut owner = owner;
    #[cfg(test)]
    if let Some(tap) = tap.as_mut() {
        tap.adopted(adopted_from, &mut owner);
    }
    Some(owner)
}

/// Test-only observation of the adoption step (#809 §8.2, §8.3).
///
/// It records where the parsed `String` lived and where the adopted guard's
/// slice lives, so a mutant that copies instead of adopting is caught by pointer
/// identity while the original allocation is still alive. It also arms the
/// guard's own wipe probe; nothing here decides a production result.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct AdoptionTap {
    adopted: Option<std::sync::mpsc::Sender<Adoption>>,
    wipe: Option<std::sync::mpsc::Sender<std::sync::mpsc::Receiver<bool>>>,
}

#[cfg(test)]
pub(crate) struct Adoption {
    pub(crate) text_pointer: usize,
    pub(crate) guard_pointer: usize,
    pub(crate) len: usize,
}

#[cfg(test)]
impl AdoptionTap {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn adopted(&mut self, text_pointer: usize, guard: &mut SecretBytes) {
        if let Some(send) = self.adopted.as_ref() {
            let _ = send.send(Adoption {
                text_pointer,
                guard_pointer: guard.as_bytes().as_ptr() as usize,
                len: guard.as_bytes().len(),
            });
        }
        if let Some(send) = self.wipe.as_ref() {
            let _ = send.send(guard.watch_wipe());
        }
    }

    /// Channel for the adoption record and the guard's wipe observation.
    pub(crate) fn channels(
        &mut self,
    ) -> (
        std::sync::mpsc::Receiver<Adoption>,
        std::sync::mpsc::Receiver<std::sync::mpsc::Receiver<bool>>,
    ) {
        let (adopted, adopted_rx) = std::sync::mpsc::channel();
        let (wipe, wipe_rx) = std::sync::mpsc::channel();
        self.adopted = Some(adopted);
        self.wipe = Some(wipe);
        (adopted_rx, wipe_rx)
    }
}
