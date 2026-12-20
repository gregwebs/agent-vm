//! Where the Anthropic host credential is, and what it says (#492, ADR-0056).
//!
//! Anthropic has two **host credential locations**: the file
//! `~/.claude/.credentials.json`, and — on macOS — the generic-password item
//! Claude Code keeps its login under. Both are read, the later `expiresAt`
//! wins, and an exact tie keeps the file, so a host whose Claude Code writes
//! only the file observes no change at all. agent-vm never writes either
//! location: the login path it depends on stays the vendor CLI's to own.
//!
//! Selection is a *freshness* heuristic, not a validity check. A later
//! `expiresAt` does not prove a bearer is still accepted, nor that it belongs
//! to the account the user meant. It is the only ordering two opaque blobs
//! offer, and it is right in the case that matters: the location the host CLI
//! refreshed most recently.
//!
//! This module is also the one parser for the credential shape, so a shape
//! change is one edit and one test. Its callers keep their own policy: what to
//! install ([`crate::secrets`]), what to serve
//! (`oauth_refresh`), what to render
//! ([`crate::doctor`]).
//!
//! # Owned buffers and their residuals (#809)
//!
//! Every credential buffer these paths retain is one owner, [`SecretBytes`], and
//! each owner is cleared when that owner drops — never earlier: the read that
//! filled it returns the owner intact. [`crate::secret_bytes`] states the storage
//! rule. That clear covers the owner's own allocation, so two amounts stay
//! outside it: an adopted `String`'s spare capacity past its length, and every
//! parser allocation that was never handed over (below). Two ways in, and the difference matters for
//! what can be promised: a **reserved** owner allocates and
//! initialises its whole storage before the first byte arrives, while an **adopted**
//! owner takes over the allocation of a `String` serde had already made — the
//! selected field is adopted from the parsed `String` without a copy, so earlier
//! parser allocations are residuals and nothing was initialised in advance for it.
//! Other host credential reads in this crate (the launcher's, `src/secrets.rs` and
//! `src/launch_credentials/provisioning.rs`) are
//! outside this boundary entirely.
//!
//! What this boundary owns, by name:
//!
//! * the bytes of each host credential **file** read for this ticket, including
//!   doctor's three single-file inspections, growth accepted up to the cap and
//!   the refused `cap + 1` fill;
//! * the hook's `gh` **file bytes**, trimmed margins included, and the installed
//!   `oauth_refresh` `Bearer`;
//! * the raw keychain **stdout** capture, its post-sentinel drain tail, the raw
//!   item's decoded-away presentation **LF** and the hex **text** it was
//!   presented as;
//! * the partial and complete **hex-decoded** item;
//! * each **adopted** selected field: Anthropic `accessToken`, OpenAI
//!   `/tokens/access_token` and `OPENAI_API_KEY`, Antigravity `access`;
//! * the Authorization **substituted literal** text and the **substituted decoded
//!   Basic** text, and the three final header outputs — literal, Basic and bearer
//!   fallback. The decode named here is the one after substitution; the guest's
//!   pre-substitution decode is a local `Vec` in `substitute_with_basic_size`, not
//!   this owner.
//!
//! What it does not reach, stated so no reader assumes more:
//!
//! * **Parser residuals.** The JSON parser's own scratch — escape and key
//!   buffers, numeric lexemes — and the tree's ordinary storage for unknown
//!   fields (Anthropic `refreshToken` included), wrong types, displaced duplicate
//!   keys and values discarded during syntax, EOF, data errors or the final
//!   trailing-input check. A credential may have existed in them before
//!   extraction.
//! * `serde_json` boxes a `Box<RawValue>` of a private-key string and reparses
//!   it even when extraction succeeds; that box is dependency-owned.
//! * **Projected metadata.** [`Parsed::oauth`] keeps the projected
//!   metadata ([`anthropic`] moves `expiresAt`, `scopes`, `subscriptionType` and
//!   `rateLimitTier`); the projection is a policy, not a redaction, so a
//!   malformed or vendor-mutated metadata value may still hold a secret and
//!   passthrough copies it again.
//! * **The detached stdout worker.** Its named bytes stay live until the
//!   worker's guard drops or its result is dropped after transfer. Existing
//!   bounded waits neither join nor cancel a reader a writer outside the killed
//!   group holds open, so there is no wipe-before-caller-return claim.
//! * **OpenAI JWT classification** payload decode and normalization buffers and
//!   its JSON claims tree: not the signed bearer, but claims may be sensitive.
//! * **Transport and copies.** `HeaderValue` and downstream compression,
//!   serialization and TLS, stack and register copies, the keychain reader's
//!   stderr `BufReader`, subprocesses and kernel pipes. Sensitivity changes
//!   formatting and compression behaviour, not storage erasure.
//! * **Outside this process.** Explicitly installed token files, guest state,
//!   unrelated launcher reads, and OS swap, core dumps and live inspection.
//!
//! The hook, launcher and doctor paths that share this read inherit these
//! boundaries.

use std::path::{Path, PathBuf};
// Only the keychain deadlines below need it, and those are compiled out off
// macOS.
#[cfg(any(target_os = "macos", test))]
use std::time::Duration;

use crate::host_paths::{MAX_HOST_CREDENTIAL_FILE_BYTES, read_bounded_secret_file};

#[cfg(test)]
use crate::host_paths::read_bounded_regular_file;

#[cfg(test)]
pub(crate) use fields::AdoptionTap;
pub(crate) use fields::{anthropic, antigravity, antigravity_expiry, openai};

use crate::secret_bytes::SecretBytes;

mod fields;

/// The generic-password service Claude Code keeps its login under. Claude Code
/// appends a config-dir hash and an environment suffix to this when
/// `CLAUDE_CONFIG_DIR` (or a non-production environment) is in play; agent-vm
/// reads the default item only, the same limitation its hard-coded
/// `~/.claude/.credentials.json` already has.
pub(crate) const CLAUDE_KEYCHAIN_SERVICE: &str = "Claude Code-credentials";

/// `$HOME`-relative locations of the host credential files shared by launch
/// capture, snapshots, the provider table, and `protected_host_files` (which
/// reuses the four non-Pi constants so credential capture and mount protection
/// cannot drift).
pub(crate) const ANTHROPIC_HOST_CREDENTIAL_FILE: &str = ".claude/.credentials.json";
pub(crate) const OPENAI_HOST_CREDENTIAL_FILE: &str = ".codex/auth.json";
pub(crate) const OPENCODE_HOST_CREDENTIAL_FILE: &str = ".local/share/opencode/auth.json";
pub(crate) const COPILOT_HOST_CREDENTIAL_FILE: &str = ".cache/claude-vm/copilot-token.json";
pub(crate) const ANTIGRAVITY_HOST_CREDENTIAL_FILE: &str = ".pi/agent/auth.json";

/// Shared `$HOME` join for host credential files; exact existing `$HOME`
/// behaviour (`std::env::var_os("HOME")?`, then join).
pub(crate) fn host_home_credential_path(relative: &str) -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(relative))
}

#[cfg(any(target_os = "macos", test))]
mod mac_keychain;
#[cfg(any(target_os = "macos", test))]
pub(crate) use mac_keychain::KeychainFailure;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Location {
    File(PathBuf),
    /// `account` is the `-a` that matched; `None` when only the bare query did.
    #[cfg(any(target_os = "macos", test))]
    MacKeychain {
        service: &'static str,
        account: Option<String>,
    },
}

impl Location {
    pub(crate) fn is_file(&self) -> bool {
        matches!(self, Location::File(_))
    }

    /// The file location when `$HOME` is unset: the attempt names no path at
    /// all. Nothing renders a loser's path (`doctor` knows the only optional
    /// location is the keychain), and a credential is never built from an
    /// `Err`, so this empty path cannot reach output.
    fn unresolved_file() -> Self {
        Location::File(PathBuf::new())
    }
}

/// How long a keychain read may take: a launch can wait, a proxied request
/// cannot.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ReadBudget {
    Launch,
    Hook,
}

#[cfg(any(target_os = "macos", test))]
pub(crate) const LAUNCH_KEYCHAIN_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(any(target_os = "macos", test))]
pub(crate) const HOOK_KEYCHAIN_TIMEOUT: Duration = Duration::from_secs(2);
/// What one hook keychain read nominally spends: the polling deadline plus the
/// kill/reap and collector grace that follow it.
///
/// It is a *polling/wait budget*, not an absolute wall-clock maximum, and the
/// difference is deliberate. Spawn and OS scheduling are outside it, the runner
/// polls at `POLL_OVERSHOOT` granularity, and it checks for a successful exit
/// before it consults the elapsed time — so a read that answers late but
/// answers is kept rather than discarded to defend a boundary. Two attempts on
/// one request share one deadline, and each attempt still pays its own cleanup:
/// the collectors get one `STDERR_GRACE` each in `finalize`, and the success
/// branch spends one more waiting for stdout before it. Worst case over the two
/// attempts is therefore the deadline, one reap ceiling, four graces (two per
/// attempt) and two poll overshoots (the last poll before the outcome, and the
/// reap loop's own overshoot past `REAP_CEILING`).
/// Test-only because the *budget* is what a caller needs, not this derivation.
#[cfg(test)]
pub(crate) const HOOK_KEYCHAIN_NOMINAL_COST: Duration = HOOK_KEYCHAIN_TIMEOUT
    .saturating_add(crate::host_cli::REAP_CEILING)
    .saturating_add(crate::host_cli::STDERR_GRACE.saturating_mul(4))
    .saturating_add(crate::host_cli::POLL_OVERSHOOT.saturating_mul(2));

/// Why one location yielded no eligible credential.
///
/// `Display` **is** the wording `agent-vm doctor` prints after `UNUSABLE - `,
/// byte-identical to the pre-#492 strings, except for the keychain clause which
/// doctor prefixes itself. No variant can hold a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unusable {
    /// `$HOME` is unset, so the file location does not exist.
    HostPathUnavailable,
    Absent,
    HostCredentialUnreadable {
        why: String,
    },
    HostCredentialMalformed {
        why: String,
    },
    MissingBearer,
    #[cfg(any(target_os = "macos", test))]
    KeychainUnreadable(KeychainFailure),
}

impl std::fmt::Display for Unusable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unusable::HostPathUnavailable => formatter.write_str("no $HOME"),
            Unusable::Absent => formatter.write_str("absent"),
            Unusable::HostCredentialUnreadable { why }
            | Unusable::HostCredentialMalformed { why } => formatter.write_str(why),
            Unusable::MissingBearer => formatter.write_str("claudeAiOauth has no accessToken"),
            #[cfg(any(target_os = "macos", test))]
            Unusable::KeychainUnreadable(failure) => failure.fmt(formatter),
        }
    }
}

impl std::error::Error for Unusable {}

/// What one location's bytes say, before it becomes a credential with a
/// provenance. Both locations share this shape, and this is its only parser.
pub(crate) struct Parsed {
    pub(crate) access_token: SecretBytes,
    pub(crate) expires_at_ms: Option<i64>,
    /// The **projected** `claudeAiOauth` object: `expiresAt` and the three
    /// passthrough fields the callers read. It no longer holds the refresh
    /// token, but it is still potentially sensitive metadata, so the redacting
    /// `Debug` below is not made redundant by the projection.
    pub(crate) oauth: serde_json::Value,
}

impl Parsed {
    fn into_credential(self, location: Location) -> AnthropicHostCredential {
        AnthropicHostCredential {
            access_token: self.access_token,
            expires_at_ms: self.expires_at_ms,
            oauth: self.oauth,
            location,
        }
    }
}

pub(crate) struct AnthropicHostCredential {
    pub(crate) access_token: SecretBytes,
    pub(crate) expires_at_ms: Option<i64>,
    pub(crate) oauth: serde_json::Value,
    pub(crate) location: Location,
}

// Hand-written: `access_token` is a bearer and `oauth` still carries
// potentially sensitive metadata, and neither may reach a log. `location` and
// the expiry are what a diagnostic needs.
impl std::fmt::Debug for AnthropicHostCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AnthropicHostCredential")
            .field("location", &self.location)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

/// What capture, rotation and doctor all consume. Built only by [`select`], so
/// the impossible "chosen failed but the loser parsed" cannot be constructed.
pub(crate) struct AnthropicHostRead {
    chosen: Result<AnthropicHostCredential, Unusable>,
    file: Result<Option<i64>, Unusable>,
    loser: Option<(Location, Result<Option<i64>, Unusable>)>,
}

impl AnthropicHostRead {
    pub(crate) fn chosen(&self) -> Result<&AnthropicHostCredential, &Unusable> {
        self.chosen.as_ref()
    }

    pub(crate) fn into_chosen(self) -> Result<AnthropicHostCredential, Unusable> {
        self.chosen
    }

    /// The **file** location's own outcome, whichever location won. `doctor`
    /// renders its row from this so one report can never name a winner it also
    /// calls older: both come from one read.
    pub(crate) fn file_outcome(&self) -> &Result<Option<i64>, Unusable> {
        &self.file
    }

    /// The other location's outcome. `Some` exactly when a keychain item exists
    /// — which is also `doctor`'s trigger for appending a source clause.
    pub(crate) fn loser(&self) -> Option<(&Location, &Result<Option<i64>, Unusable>)> {
        self.loser
            .as_ref()
            .map(|(location, outcome)| (location, outcome))
    }
}

/// One location's attempt.
struct Candidate {
    location: Location,
    outcome: Result<Parsed, Unusable>,
}

impl Candidate {
    fn summary(&self) -> Result<Option<i64>, Unusable> {
        self.outcome
            .as_ref()
            .map(|parsed| parsed.expires_at_ms)
            .map_err(Clone::clone)
    }

    fn into_credential(self) -> Result<AnthropicHostCredential, Unusable> {
        self.outcome
            .map(|parsed| parsed.into_credential(self.location))
    }
}

/// Both locations, freshest wins. The only Anthropic host-credential reader;
/// there is deliberately no file-only variant, because a caller that read the
/// file alone would answer with a credential the fresher location contradicts.
pub(crate) fn read_anthropic(budget: ReadBudget) -> AnthropicHostRead {
    let keychain = keychain_candidate(CLAUDE_KEYCHAIN_SERVICE, budget);
    select(
        file_candidate(host_home_credential_path(ANTHROPIC_HOST_CREDENTIAL_FILE)),
        keychain,
    )
}

/// Build a two-location Anthropic read from borrowed fixture bytes.
///
/// Test seam for `host_environment::InMemoryHost`; production's only reader is
/// [`read_anthropic`]. It applies the same parser and `select` rule.
#[cfg(test)]
pub(crate) fn anthropic_read_from_parts(
    file: Result<&[u8], Unusable>,
    keychain: Option<Result<&[u8], Unusable>>,
) -> AnthropicHostRead {
    let file_candidate = Candidate {
        location: Location::File(PathBuf::from("<in-memory>/.claude/.credentials.json")),
        outcome: file.and_then(parse_anthropic),
    };
    let keychain_candidate = keychain.map(|outcome| Candidate {
        location: Location::MacKeychain {
            service: CLAUDE_KEYCHAIN_SERVICE,
            account: None,
        },
        outcome: outcome.and_then(parse_anthropic),
    });
    select(file_candidate, keychain_candidate)
}

#[cfg(target_os = "macos")]
fn keychain_candidate(service: &'static str, budget: ReadBudget) -> Option<Candidate> {
    mac_keychain::read(service, budget)
}

/// Off macOS the keychain location does not exist, so [`read_anthropic`]
/// degenerates to the file read.
#[cfg(not(target_os = "macos"))]
fn keychain_candidate(_service: &'static str, _budget: ReadBudget) -> Option<Candidate> {
    None
}

fn file_candidate(path: Option<PathBuf>) -> Candidate {
    let Some(path) = path else {
        return Candidate {
            location: Location::unresolved_file(),
            outcome: Err(Unusable::HostPathUnavailable),
        };
    };
    let outcome = read_secret_file(&path).and_then(|bytes| parse_anthropic(bytes.as_bytes()));
    Candidate {
        location: Location::File(path),
        outcome,
    }
}

fn select(file: Candidate, keychain: Option<Candidate>) -> AnthropicHostRead {
    let file_outcome = file.summary();
    let Some(keychain) = keychain else {
        return AnthropicHostRead {
            chosen: file.into_credential(),
            file: file_outcome,
            loser: None,
        };
    };
    let keychain_outcome = keychain.summary();
    let (chosen, loser) = if keychain_beats(&file_outcome, &keychain_outcome) {
        (
            keychain.into_credential(),
            (file.location.clone(), file_outcome.clone()),
        )
    } else {
        (
            file.into_credential(),
            (keychain.location.clone(), keychain_outcome),
        )
    };
    AnthropicHostRead {
        chosen,
        file: file_outcome,
        loser: Some(loser),
    }
}

/// Eligibility first, then freshness. A failed keychain never displaces a file
/// that parsed, and when neither parses the file's reason is the one reported —
/// that keeps the hook's 503 vocabulary exactly today's on a macOS host whose
/// keychain merely fails.
fn keychain_beats(
    file: &Result<Option<i64>, Unusable>,
    keychain: &Result<Option<i64>, Unusable>,
) -> bool {
    match (file, keychain) {
        (_, Err(_)) => false,
        (Err(_), Ok(_)) => true,
        // Strict: an exact tie keeps the file, so a host that parses both today
        // and gains nothing from the keychain keeps today's answer.
        (Ok(file), Ok(keychain)) => freshness(*keychain) > freshness(*file),
    }
}

/// An absent — or unparsable — expiry is the oldest possible credential.
fn freshness(expires_at_ms: Option<i64>) -> i64 {
    expires_at_ms.unwrap_or(i64::MIN)
}

/// `symlink_metadata` first so "absent" stays distinct from "unreadable":
/// `doctor` has always rendered those two differently.
//
// The plain reader remains only as the shared-policy comparison in this
// module's tests; production credential readers must use [`read_secret_file`].
#[cfg(test)]
pub(crate) fn read_file(path: &Path) -> Result<Vec<u8>, Unusable> {
    read_candidate_file(path, |path| {
        read_bounded_regular_file(path, MAX_HOST_CREDENTIAL_FILE_BYTES)
    })
}

/// A candidate file's bytes in a wiping owner (#809).
///
/// Same cap, descriptor checks and absence/error policy as [`read_file`]; only
/// the storage rule differs. The caller need not be Anthropic for that rule to
/// make sense, so the hook's other host credential files use it too.
pub(crate) fn read_secret_file(path: &Path) -> Result<SecretBytes, Unusable> {
    read_candidate_file(path, |path| {
        read_bounded_secret_file(path, MAX_HOST_CREDENTIAL_FILE_BYTES)
    })
}

/// The shared absence/error policy of a candidate file read.
fn read_candidate_file<T>(
    path: &Path,
    read: impl FnOnce(&Path) -> anyhow::Result<T>,
) -> Result<T, Unusable> {
    if std::fs::symlink_metadata(path).is_err() {
        return Err(Unusable::Absent);
    }
    read(path).map_err(|error| Unusable::HostCredentialUnreadable {
        why: format!("{error:#}"),
    })
}

/// A candidate is eligible when its bytes parse **and**
/// `claudeAiOauth.accessToken` is a non-empty string. An expired token is still
/// eligible: expiry only orders candidates, and the hook decides serve, rotate
/// or fail from the chosen one, as it always has.
pub(crate) fn parse_anthropic(bytes: &[u8]) -> Result<Parsed, Unusable> {
    let fields = anthropic(bytes).map_err(|error| Unusable::HostCredentialMalformed {
        // A serde *data* error can name the offending text, which may be the
        // credential itself (`src/secret_store.rs:1547-1552`). Syntax and EOF
        // errors are positional and keep serde's own text.
        why: if error.is_data() {
            "not valid JSON: unsupported credential data".to_string()
        } else {
            format!("not valid JSON: {error}")
        },
    })?;
    if !fields.oauth_present {
        return Err(Unusable::HostCredentialMalformed {
            why: "missing claudeAiOauth (API-key-only login?)".into(),
        });
    }
    let Some(access_token) = fields.access else {
        return Err(Unusable::MissingBearer);
    };
    Ok(Parsed {
        access_token,
        expires_at_ms: expires_at_ms(fields.oauth.get("expiresAt")),
        oauth: fields.oauth,
    })
}

/// Epoch milliseconds from a JSON number, if it is a positive one.
///
/// Shared with OpenAI's JWT `exp`, so it must accept the shapes a hand-written
/// producer emits: an unsigned integer above `i64::MAX` (which serde cannot
/// report through `as_i64`), a float, a far-future value. Anything unusable — a
/// string, an array, zero, a negative, NaN/infinity, an overflow — is "no
/// expiry" rather than an error, because every caller already has a policy for a
/// missing one and none of them can do better with a reason.
pub(crate) fn expires_at_ms(value: Option<&serde_json::Value>) -> Option<i64> {
    match value? {
        serde_json::Value::Number(value) => value
            .as_i64()
            .filter(|n| *n > 0)
            .or_else(|| {
                value
                    .as_u64()
                    .and_then(|n| i64::try_from(n).ok())
                    .filter(|n| *n > 0)
            })
            .or_else(|| {
                value
                    .as_f64()
                    .filter(|n| n.is_finite() && *n > 0.0 && *n <= i64::MAX as f64)
                    .map(|n| n as i64)
            }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    use crate::secret_bytes::assert_wipes_on_drop;

    fn file_location() -> Location {
        Location::File(PathBuf::from("/h/.claude/.credentials.json"))
    }

    fn keychain_location() -> Location {
        Location::MacKeychain {
            service: CLAUDE_KEYCHAIN_SERVICE,
            account: Some("claude".into()),
        }
    }

    fn candidate(location: Location, access_token: &str, expires_at_ms: Option<i64>) -> Candidate {
        Candidate {
            location,
            outcome: Ok(Parsed {
                access_token: SecretBytes::try_copy(access_token.as_bytes()).unwrap(),
                expires_at_ms,
                oauth: serde_json::json!({}),
            }),
        }
    }

    /// `Result::unwrap_err` would need `Debug` on [`Parsed`], which holds a
    /// bearer and deliberately has none.
    fn parse_error(bytes: &[u8]) -> Unusable {
        parse_anthropic(bytes)
            .err()
            .expect("the fixture is not a usable credential")
    }

    fn failed(location: Location, reason: Unusable) -> Candidate {
        Candidate {
            location,
            outcome: Err(reason),
        }
    }

    fn chosen_token(read: &AnthropicHostRead) -> String {
        String::from_utf8(
            read.chosen()
                .expect("the fixture chose an eligible credential")
                .access_token
                .as_bytes()
                .to_vec(),
        )
        .expect("the fixture token is ASCII")
    }

    /// T1: the §3 selection table. Freshness orders candidates, a tie keeps the
    /// file, and a failed keychain never displaces a file that parsed.
    #[test]
    fn freshest_wins_and_a_tie_keeps_the_file() {
        // No keychain item: the file, and no loser to render.
        let read = select(candidate(file_location(), "FILE", Some(10)), None);
        assert_eq!(read.chosen().unwrap().location, file_location());
        assert_wipes_on_drop(&read.chosen().unwrap().access_token);
        assert_eq!(chosen_token(&read), "FILE");
        assert!(read.loser().is_none());

        // Keychain later: keychain wins, file (with its expiry) is the loser.
        let read = select(
            candidate(file_location(), "FILE", Some(10)),
            Some(candidate(keychain_location(), "KEYCHAIN", Some(20))),
        );
        assert_eq!(chosen_token(&read), "KEYCHAIN");
        assert_eq!(read.chosen().unwrap().location, keychain_location());
        assert_eq!(read.file_outcome(), &Ok(Some(10)));
        assert_eq!(read.loser().unwrap().1, &Ok(Some(10)));

        // File later: file wins. Guards the "keychain always wins" mistake.
        let read = select(
            candidate(file_location(), "FILE", Some(20)),
            Some(candidate(keychain_location(), "KEYCHAIN", Some(10))),
        );
        assert_eq!(chosen_token(&read), "FILE");
        assert_eq!(read.loser().unwrap().1, &Ok(Some(10)));

        // Exact tie keeps the file.
        let read = select(
            candidate(file_location(), "FILE", Some(10)),
            Some(candidate(keychain_location(), "KEYCHAIN", Some(10))),
        );
        assert_eq!(chosen_token(&read), "FILE");

        // An unparsable expiry sorts as `i64::MIN`, both ways.
        let read = select(
            candidate(file_location(), "FILE", None),
            Some(candidate(keychain_location(), "KEYCHAIN", Some(1))),
        );
        assert_eq!(chosen_token(&read), "KEYCHAIN");
        assert_eq!(read.file_outcome(), &Ok(None));
        let read = select(
            candidate(file_location(), "FILE", Some(1)),
            Some(candidate(keychain_location(), "KEYCHAIN", None)),
        );
        assert_eq!(chosen_token(&read), "FILE");

        // An expired-but-parseable file is still eligible, so it loses only on
        // freshness — never on expiry.
        let read = select(
            candidate(file_location(), "FILE", Some(1)),
            Some(candidate(keychain_location(), "KEYCHAIN", Some(2))),
        );
        assert_eq!(chosen_token(&read), "KEYCHAIN");

        // A readable keychain beats an unusable file.
        let read = select(
            failed(file_location(), Unusable::Absent),
            Some(candidate(keychain_location(), "KEYCHAIN", Some(5))),
        );
        assert_eq!(chosen_token(&read), "KEYCHAIN");
        assert_eq!(read.file_outcome(), &Err(Unusable::Absent));

        // A failed keychain leaves the file alone, and the failure is rendered
        // rather than swallowed.
        let read = select(
            candidate(file_location(), "FILE", Some(5)),
            Some(failed(
                keychain_location(),
                Unusable::KeychainUnreadable(KeychainFailure::TimedOut(HOOK_KEYCHAIN_TIMEOUT)),
            )),
        );
        assert_eq!(chosen_token(&read), "FILE");
        assert!(matches!(
            read.loser().unwrap().1,
            Err(Unusable::KeychainUnreadable(_))
        ));

        // Neither usable: the file's reason is the one reported.
        let read = select(
            failed(file_location(), Unusable::Absent),
            Some(failed(
                keychain_location(),
                Unusable::KeychainUnreadable(KeychainFailure::Oversized),
            )),
        );
        assert_eq!(read.chosen().unwrap_err(), &Unusable::Absent);
        assert_eq!(read.file_outcome(), &Err(Unusable::Absent));
    }

    /// The selection rule restated in the test's own terms, deliberately without
    /// calling the production `freshness` helper: a shared wrong mapping (say,
    /// ranking `None` below `Some(i64::MIN)`) would otherwise pass on both sides
    /// and prove nothing. `None` ranks *equal* to `Some(i64::MIN)`, and a strict
    /// `>` keeps the file on any tie.
    fn expected_token(file: Option<i64>, keychain: Option<i64>) -> &'static str {
        match (file, keychain) {
            (Some(file), Some(keychain)) if keychain > file => "KEYCHAIN",
            (None, Some(keychain)) if keychain > i64::MIN => "KEYCHAIN",
            _ => "FILE",
        }
    }

    /// `None` and `Some(i64::MIN)` must be indistinguishable to the ordering, in
    /// every combination, including the extreme values and both tie directions.
    #[test]
    fn an_unknown_expiry_ranks_with_i64_min_and_ties_keep_the_file() {
        let cases: [(Option<i64>, Option<i64>, &str); 10] = [
            (None, None, "FILE"),
            (None, Some(i64::MIN), "FILE"),
            (Some(i64::MIN), None, "FILE"),
            (Some(i64::MIN), Some(i64::MIN), "FILE"),
            (None, Some(i64::MIN + 1), "KEYCHAIN"),
            (Some(i64::MIN), Some(i64::MIN + 1), "KEYCHAIN"),
            (Some(i64::MAX), None, "FILE"),
            (None, Some(i64::MAX), "KEYCHAIN"),
            (Some(i64::MAX), Some(i64::MAX), "FILE"),
            (Some(i64::MAX - 1), Some(i64::MAX), "KEYCHAIN"),
        ];
        for (file, keychain, expected) in cases {
            let read = select(
                candidate(file_location(), "FILE", file),
                Some(candidate(keychain_location(), "KEYCHAIN", keychain)),
            );
            assert_eq!(chosen_token(&read), expected, "{file:?} vs {keychain:?}");
            // The file's own outcome is the file's, whichever location won.
            assert_eq!(read.file_outcome(), &Ok(file));
            let (loser_location, loser) = read.loser().unwrap();
            let loser = *loser.as_ref().expect("both candidates parsed");
            assert_eq!(loser, if expected == "FILE" { keychain } else { file });
            let expected_loser = if expected == "FILE" {
                keychain_location()
            } else {
                file_location()
            };
            assert_eq!(loser_location, &expected_loser);
            // The rule from the other side: swapping which expiry sits in which
            // location swaps the winner too, so the outcome follows the expiry
            // rather than the location. On a tie the file wins both ways, which
            // is the tie rule itself.
            let swapped = select(
                candidate(file_location(), "FILE", keychain),
                Some(candidate(keychain_location(), "KEYCHAIN", file)),
            );
            assert_eq!(
                chosen_token(&swapped),
                expected_token(keychain, file),
                "swapped {file:?} vs {keychain:?}"
            );
        }
    }

    // T2 (11a): over arbitrary expiries — including the unknown one — the chosen
    // identity matches the rule restated above, the chosen credential is never
    // older than the loser, and the loss is exactly the other candidate.
    proptest! {
        #[test]
        fn the_chosen_credential_is_never_older_than_the_loser(
            file_expiry in prop_oneof![Just(None), any::<i64>().prop_map(Some)],
            keychain_expiry in prop_oneof![Just(None), any::<i64>().prop_map(Some)],
        ) {
            let read = select(
                candidate(file_location(), "FILE", file_expiry),
                Some(candidate(keychain_location(), "KEYCHAIN", keychain_expiry)),
            );
            let expected = expected_token(file_expiry, keychain_expiry);
            prop_assert_eq!(chosen_token(&read), expected);
            let (_, loser) = read.loser().unwrap();
            let loser = *loser.as_ref().expect("both candidates parsed");
            prop_assert_eq!(loser, if expected == "FILE" { keychain_expiry } else { file_expiry });
            prop_assert_eq!(read.chosen().unwrap().expires_at_ms, if expected == "FILE" { file_expiry } else { keychain_expiry });
            prop_assert_eq!(read.file_outcome(), &Ok(file_expiry));
            // "Never older", stated without the production ranking helper.
            match (read.chosen().unwrap().expires_at_ms, loser) {
                (Some(chosen), Some(loser)) => prop_assert!(chosen >= loser),
                (Some(_), None) => prop_assert!(true),
                // An unknown chosen expiry can only be "not older" than a loser
                // that is itself the minimum.
                (None, Some(loser)) => prop_assert_eq!(loser, i64::MIN),
                (None, None) => prop_assert!(true),
            }
        }
    }

    /// T3: each rejected shape carries the exact wording doctor prints, which is
    /// why `Display` is the doctor string and not a paraphrase.
    #[test]
    fn parse_rejects_each_shape_with_the_doctor_wording() {
        let malformed = parse_error(b"not valid json {{{");
        assert!(
            matches!(&malformed, Unusable::HostCredentialMalformed { why } if why.starts_with("not valid JSON: ")),
            "{malformed:?}"
        );
        assert_eq!(
            parse_error(br#"{"other":1}"#).to_string(),
            "missing claudeAiOauth (API-key-only login?)"
        );
        for bytes in [
            br#"{"claudeAiOauth":{}}"#.as_slice(),
            br#"{"claudeAiOauth":{"accessToken":""}}"#.as_slice(),
            br#"{"claudeAiOauth":{"accessToken":42}}"#.as_slice(),
        ] {
            assert_eq!(
                parse_error(bytes),
                Unusable::MissingBearer,
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }
        assert_eq!(
            Unusable::MissingBearer.to_string(),
            "claudeAiOauth has no accessToken"
        );
        assert_eq!(Unusable::Absent.to_string(), "absent");
        assert_eq!(Unusable::HostPathUnavailable.to_string(), "no $HOME");

        let parsed = parse_anthropic(
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":99,"scopes":["user:inference"]}}"#,
        )
        .unwrap();
        assert_wipes_on_drop(&parsed.access_token);
        assert_eq!(parsed.access_token.as_bytes(), b"TOKEN");
        assert_eq!(parsed.expires_at_ms, Some(99));
        assert_eq!(parsed.oauth.get("scopes").unwrap()[0], "user:inference");
    }

    /// T4: the expiry reader, moved here unchanged from the hook.
    #[test]
    fn expiry_parse_is_unchanged() {
        // Unsigned above `i64::MAX` arrives as a float or `as_u64`.
        assert_eq!(
            expires_at_ms(Some(&serde_json::json!(1_700_000_000_000u64))),
            Some(1_700_000_000_000)
        );
        assert_eq!(expires_at_ms(Some(&serde_json::json!(1.9))), Some(1));
        assert_eq!(expires_at_ms(Some(&serde_json::json!(0))), None);
        assert_eq!(expires_at_ms(Some(&serde_json::json!(-5))), None);
        assert_eq!(expires_at_ms(Some(&serde_json::json!(f64::INFINITY))), None);
        assert_eq!(expires_at_ms(Some(&serde_json::json!("99"))), None);
        assert_eq!(expires_at_ms(None), None);
        assert_eq!(expires_at_ms(Some(&serde_json::json!(u64::MAX))), None);
    }

    #[test]
    fn in_memory_anthropic_read_applies_freshness_and_tie_rules() {
        let file_stale = br#"{"claudeAiOauth":{"accessToken":"FILE-STALE","expiresAt":1000}}"#;
        let file_fresh =
            br#"{"claudeAiOauth":{"accessToken":"FILE-FRESH","expiresAt":9999999999000}}"#;
        let keychain_stale =
            br#"{"claudeAiOauth":{"accessToken":"KEYCHAIN-STALE","expiresAt":1000}}"#;
        let keychain_fresh =
            br#"{"claudeAiOauth":{"accessToken":"KEYCHAIN-FRESH","expiresAt":9999999999000}}"#;

        let read = anthropic_read_from_parts(Ok(file_stale), Some(Ok(keychain_fresh)));
        assert_eq!(chosen_token(&read), "KEYCHAIN-FRESH");
        assert!(!read.chosen().unwrap().location.is_file());

        let read = anthropic_read_from_parts(Ok(file_fresh), Some(Ok(keychain_stale)));
        assert_eq!(chosen_token(&read), "FILE-FRESH");
        assert!(read.chosen().unwrap().location.is_file());

        let read = anthropic_read_from_parts(Ok(file_stale), Some(Ok(keychain_stale)));
        assert_eq!(chosen_token(&read), "FILE-STALE");
        assert!(read.chosen().unwrap().location.is_file());
    }

    /// T8: neither a bearer nor a refresh token may reach a log.
    #[test]
    fn credential_debug_redacts_tokens() {
        let parsed = parse_anthropic(
            br#"{"claudeAiOauth":{"accessToken":"ACCESS-CANARY","refreshToken":"REFRESH-CANARY","expiresAt":7}}"#,
        )
        .unwrap();
        let printed = format!("{:?}", parsed.into_credential(file_location()));
        assert!(!printed.contains("ACCESS-CANARY"), "{printed}");
        assert!(!printed.contains("REFRESH-CANARY"), "{printed}");
        assert!(printed.contains("expires_at_ms: Some(7)"), "{printed}");
    }

    /// The file location's three readable outcomes, and the unreadable one,
    /// against a real filesystem.
    #[test]
    fn candidate_readers_distinguish_absent_from_unreadable() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent");
        for result in [
            read_file(&missing).map(|_| ()),
            read_secret_file(&missing).map(|_| ()),
        ] {
            assert_eq!(result.unwrap_err(), Unusable::Absent);
        }
        // A directory is present but not a regular file: `unreadable`, which is
        // the distinction `doctor` renders. The text is the same too: doctor
        // prints it after `UNUSABLE - `.
        let plain = read_file(dir.path()).unwrap_err();
        let secret = read_secret_file(dir.path()).unwrap_err();
        assert!(matches!(plain, Unusable::HostCredentialUnreadable { .. }));
        assert_eq!(secret.to_string(), plain.to_string());
        let present = dir.path().join("present");
        std::fs::write(&present, b"{}").unwrap();
        assert_eq!(read_file(&present).unwrap(), b"{}");
        assert_eq!(read_secret_file(&present).unwrap().as_bytes(), b"{}");
    }

    /// T9/R10: off macOS the keychain is never consulted, whatever `PATH` says.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_keychain_is_never_consulted_off_macos() {
        let mut env = crate::test_env::guard();
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("security-was-run");
        let fake = dir.path().join("security");
        crate::test_fixtures::write_executable(
            &fake,
            &format!("#!/bin/sh\ntouch '{}'\nexit 44\n", marker.display()),
        );
        env.set_var("HOME", dir.path());
        env.set_var("AGENT_VM_TEST_SECURITY", &fake);
        env.set_var("USER", "agentvm-test-user");
        let read = read_anthropic(ReadBudget::Launch);
        assert!(read.chosen().is_err(), "no credential file exists here");
        assert!(read.loser().is_none(), "no keychain location off macOS");
        assert!(!marker.exists(), "the keychain must never be consulted");
    }

    // ── #809: ownership of the Anthropic read ─────────────────────

    #[test]
    fn read_secret_file_wipes_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("creds");
        let body = br#"{"claudeAiOauth":{"accessToken":"FILE-TOKEN"}}"#;
        std::fs::write(&path, body).unwrap();
        let mut bytes = read_secret_file(&path).unwrap();
        assert_eq!(bytes.as_bytes(), body, "the exact file bytes");
        assert_wipes_on_drop(&bytes);
        let wiped = bytes.watch_wipe();
        drop(bytes);
        assert_eq!(wiped.try_recv(), Ok(true));
    }

    #[test]
    fn an_adopted_access_token_is_the_parsed_allocation_and_wipes() {
        use super::fields::{self, AdoptionTap};
        use std::time::Duration;

        // Ordinary and escaped text, through the real `anthropic` extractor.
        for (input, expected) in [
            (
                br#"{"claudeAiOauth":{"accessToken":"ORDINARY-809"}}"#.as_slice(),
                b"ORDINARY-809".as_slice(),
            ),
            (
                br#"{"claudeAiOauth":{"accessToken":"ESC\u0041PED-809"}}"#.as_slice(),
                b"ESCAPED-809".as_slice(),
            ),
        ] {
            let mut tap = AdoptionTap::new();
            let (adopted, wipe) = tap.channels();
            let mut fields = fields::anthropic_with(input, Some(&mut tap)).unwrap();
            let access = fields.access.take().expect("a bearer was selected");
            assert_eq!(access.as_bytes(), expected);
            let record = adopted.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(record.len, expected.len());
            assert_eq!(
                record.text_pointer, record.guard_pointer,
                "the parsed String's allocation must be the adopted guard's"
            );
            assert_eq!(record.guard_pointer, access.as_bytes().as_ptr() as usize);
            let wiped = wipe.recv_timeout(Duration::from_secs(5)).unwrap();
            drop(access);
            assert_eq!(wiped.recv_timeout(Duration::from_secs(5)), Ok(true));
        }
    }

    /// The OpenAI and Antigravity extractors adopt, not copy: each named field
    /// is the parsed `String`'s allocation, and each one wipes.
    ///
    /// The Anthropic rows above drive `fields::anthropic`; these drive the two
    /// other provider paths their real inspections use, so a mutant in either is
    /// observed.
    #[test]
    fn openai_and_antigravity_adoptions_are_the_parsed_allocation_and_wipe() {
        use super::fields::{self, AdoptionTap};
        use std::time::Duration;

        // OpenAI with both candidates present: access token and API key are each
        // adopted from this one document, in extraction order.
        let openai =
            br#"{"tokens":{"access_token":"OPENAI-ACCESS-809"},"OPENAI_API_KEY":"OPENAI-KEY-809"}"#;
        let mut tap = AdoptionTap::new();
        let (adopted, wipe) = tap.channels();
        let mut extracted = fields::openai_with(openai, Some(&mut tap)).unwrap();
        for (owner, expected) in [
            (
                extracted.access.take().unwrap(),
                b"OPENAI-ACCESS-809".as_slice(),
            ),
            (
                extracted.api_key.take().unwrap(),
                b"OPENAI-KEY-809".as_slice(),
            ),
        ] {
            assert_eq!(owner.as_bytes(), expected);
            let record = adopted.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(record.len, expected.len());
            assert_eq!(
                record.text_pointer, record.guard_pointer,
                "the parsed String's allocation must be the adopted guard's"
            );
            assert_eq!(record.guard_pointer, owner.as_bytes().as_ptr() as usize);
            let wiped = wipe.recv_timeout(Duration::from_secs(5)).unwrap();
            drop(owner);
            assert_eq!(wiped.recv_timeout(Duration::from_secs(5)), Ok(true));
        }

        // Antigravity, through its own extractor.
        let antigravity = br#"{"antigravity":{"access":"ANTIGRAVITY-809","expires":1}}"#;
        let mut tap = AdoptionTap::new();
        let (adopted, wipe) = tap.channels();
        let mut extracted = fields::antigravity_with(antigravity, Some(&mut tap)).unwrap();
        let owner = extracted.access.take().unwrap();
        assert_eq!(owner.as_bytes(), b"ANTIGRAVITY-809");
        let record = adopted.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(record.text_pointer, record.guard_pointer);
        assert_eq!(record.guard_pointer, owner.as_bytes().as_ptr() as usize);
        let wiped = wipe.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(owner);
        assert_eq!(wiped.recv_timeout(Duration::from_secs(5)), Ok(true));
    }

    /// Last-key-wins is serde's ordinary rule, not ours: the first
    /// `accessToken` is displaced inside the tree and only the winner reaches
    /// adoption. The companion single-key fixture proves the earlier marker
    /// would have been visible had it survived.
    #[test]
    fn credential_json_keeps_only_the_winning_duplicate() {
        use super::fields::{self, AdoptionTap};
        use std::time::Duration;

        let duplicate =
            br#"{"claudeAiOauth":{"accessToken":"DISPLACED-A-809","accessToken":"WINNER-B-809"}}"#;
        let mut tap = AdoptionTap::new();
        let (adopted, wipe) = tap.channels();
        let mut fields = fields::anthropic_with(duplicate, Some(&mut tap)).unwrap();
        let access = fields.access.take().unwrap();
        assert_eq!(access.as_bytes(), b"WINNER-B-809");
        let record = adopted.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(record.len, b"WINNER-B-809".len());
        assert_eq!(
            record.text_pointer, record.guard_pointer,
            "the winner must be the adopted allocation, not a copy of it"
        );
        let wiped = wipe.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(access);
        assert_eq!(wiped.recv_timeout(Duration::from_secs(5)), Ok(true));

        // Single key: the same tap sees the marker, so the assertion above is
        // about the duplicate rule rather than about the tap never firing.
        let single = br#"{"claudeAiOauth":{"accessToken":"DISPLACED-A-809"}}"#;
        let mut tap = AdoptionTap::new();
        let (adopted, _wipe) = tap.channels();
        let mut fields = fields::anthropic_with(single, Some(&mut tap)).unwrap();
        assert_eq!(fields.access.take().unwrap().as_bytes(), b"DISPLACED-A-809");
        assert_eq!(
            adopted.recv_timeout(Duration::from_secs(5)).unwrap().len,
            15
        );
    }

    #[test]
    fn a_wrong_type_last_duplicate_is_no_bearer() {
        let bytes = br#"{"claudeAiOauth":{"accessToken":"FIRST","accessToken":42}}"#;
        assert_eq!(parse_error(bytes), Unusable::MissingBearer);
    }

    #[test]
    fn truncation_and_trailing_input_extract_nothing() {
        for (bytes, expected) in [
            (
                br#"{"claudeAiOauth":{"accessToken":"TOKEN""#.as_slice(),
                None,
            ),
            (
                br#"{"claudeAiOauth":{"accessToken":"TOKEN"}} trailing"#.as_slice(),
                Some("trailing characters at line 1 column 43"),
            ),
        ] {
            let unusable = parse_error(bytes);
            let Unusable::HostCredentialMalformed { why } = unusable else {
                panic!("a non-document must be malformed");
            };
            assert!(why.starts_with("not valid JSON: "), "{why}");
            if let Some(expected) = expected {
                assert_eq!(why, format!("not valid JSON: {expected}"));
            }
            // No owner exists to install: the parse returned an error instead.
        }
    }

    #[test]
    fn a_serde_data_error_carries_the_fixed_redacted_text() {
        // A private RawValue whose payload is not a string is a serde *data*
        // error, and its own text quotes the offending value. The extractor must
        // not pass that through.
        let unusable = parse_error(br#"{"$serde_json::private::RawValue":5}"#);
        assert_eq!(
            unusable,
            Unusable::HostCredentialMalformed {
                why: "not valid JSON: unsupported credential data".into()
            }
        );
    }

    // ── #809 §8.4: interpretation parity with the old `Value` lookups ──

    /// What the pre-#809 lookups made of a document, in test-local terms: the
    /// oracle is written from the old code, not from the new helpers.
    #[derive(Debug, PartialEq, Eq)]
    enum Anthro {
        Missing,
        NoBearer,
        Malformed,
        Ok(Vec<u8>, Option<i64>),
    }

    fn old_anthropic(bytes: &[u8]) -> Anthro {
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
            return Anthro::Malformed;
        };
        let Some(oauth) = value.get("claudeAiOauth") else {
            return Anthro::Missing;
        };
        let Some(token) = oauth
            .get("accessToken")
            .and_then(serde_json::Value::as_str)
            .filter(|token| !token.is_empty())
        else {
            return Anthro::NoBearer;
        };
        Anthro::Ok(
            token.as_bytes().to_vec(),
            expires_at_ms(oauth.get("expiresAt")),
        )
    }

    fn new_anthropic(bytes: &[u8]) -> Anthro {
        match parse_anthropic(bytes) {
            Ok(parsed) => Anthro::Ok(
                parsed.access_token.as_bytes().to_vec(),
                parsed.expires_at_ms,
            ),
            Err(Unusable::MissingBearer) => Anthro::NoBearer,
            Err(Unusable::HostCredentialMalformed { why })
                if why == "missing claudeAiOauth (API-key-only login?)" =>
            {
                Anthro::Missing
            }
            Err(Unusable::HostCredentialMalformed { .. }) => Anthro::Malformed,
            Err(other) => panic!("unexpected outcome {other}"),
        }
    }

    /// Every shape the two graphs can disagree about is compared **per graph**
    /// against the old lookups, so this pins interpretation without hardcoding a
    /// feature's answer. Only the Anthropic data-error text is intentionally
    /// different, and it is a separate assertion above.
    #[test]
    fn credential_json_parity_for_anthropic() {
        let fixtures: [&[u8]; 30] = [
            br#"{"claudeAiOauth":{"accessToken":"TOKEN"}}"#,
            // A real `\u0041` escape, so the escaped path is exercised
            // rather than a plain literal that merely looks escaped.
            br#"{"claudeAiOauth":{"accessToken":"\u0041ESCAPED"}}"#,
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":1700000000000}}"#,
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":1700000000000.5}}"#,
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":1e300}}"#,
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":1huge}}"#,
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":99999999999999999999}}"#,
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":-1}}"#,
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":"x"}}"#,
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":null}}"#,
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","scopes":["a"],"extra":1.5}}"#,
            br#"{"claudeAiOauth":{"accessToken":""}}"#,
            br#"{"claudeAiOauth":{"accessToken":null}}"#,
            br#"{"claudeAiOauth":{"accessToken":42}}"#,
            br#"{"claudeAiOauth":{"accessToken":true}}"#,
            br#"{"claudeAiOauth":{}}"#,
            br#"{"claudeAiOauth":null}"#,
            br#"{"claudeAiOauth":5}"#,
            br#"{"claudeAiOauth":["accessToken"]}"#,
            br#"{"other":1}"#,
            br#"[1,2,3]"#,
            br#""TOKEN""#,
            br#"{"claudeAiOauth":{"accessToken":"FIRST","accessToken":"SECOND"}}"#,
            br#"{"claudeAiOauth":{"accessToken":"FIRST","accessToken":null}}"#,
            // A later private `RawValue` key is an ordinary key: valid JSON in
            // its own right, so the pair is about dispatch, not malformedness.
            br#"{"claudeAiOauth":{"accessToken":"TOKEN"},"$serde_json::private::RawValue":"{\"claudeAiOauth\":{\"accessToken\":\"RAW\"}}"}"#,
            // A valid first-key `RawValue` wrapping a whole credential document.
            br#"{"$serde_json::private::RawValue":"{\"claudeAiOauth\":{\"accessToken\":\"RAW-809\"}}"}"#,
            // First-key `Number` + a credential: `arbitrary_precision` reads the
            // private map and rejects the neighbour; the plain graph reads two
            // ordinary keys.
            br#"{"$serde_json::private::Number":"1","claudeAiOauth":{"accessToken":"NUMBER-SIDE-809"}}"#,
            // The same key later in an ordinary object: ordinary in both graphs.
            br#"{"claudeAiOauth":{"accessToken":"TOKEN"},"$serde_json::private::Number":"1"}"#,
            // The discriminating fixture under an ignored key, so skipped
            // content cannot silently accept it.
            br#"{"ignored":{"$serde_json::private::Number":"1","claudeAiOauth":{"accessToken":"NUMBER-SIDE-809"}},"claudeAiOauth":{"accessToken":"TOKEN"}}"#,
            b"\xff\xfe",
        ];
        for (index, bytes) in fixtures.iter().enumerate() {
            assert_eq!(
                new_anthropic(bytes),
                old_anthropic(bytes),
                "fixture {index}: {}",
                String::from_utf8_lossy(bytes)
            );
        }
    }

    #[test]
    fn credential_json_parity_for_openai_and_antigravity() {
        let openai: [&[u8]; 12] = [
            br#"{"tokens":{"access_token":"ACCESS"}}"#,
            br#"{"tokens":{"access_token":"ACCESS"},"OPENAI_API_KEY":"API"}"#,
            br#"{"OPENAI_API_KEY":"API"}"#,
            br#"{"OPENAI_API_KEY":""}"#,
            br#"{"OPENAI_API_KEY":42}"#,
            br#"{"tokens":{"access_token":""},"OPENAI_API_KEY":"API"}"#,
            br#"{"tokens":[1,2],"OPENAI_API_KEY":"API"}"#,
            br#"{"tokens":{"access_token":"a.b.c"},"OPENAI_API_KEY":"API"}"#,
            br#"{"tokens":{"access_token":"ACCESS","access_token":"WINNER"}}"#,
            br#"{"tokens":{"access_token":"\u0041ESCAPED"}}"#,
            br#"{"tokens":null}"#,
            b"{",
        ];
        for (index, bytes) in openai.iter().enumerate() {
            let old = serde_json::from_slice::<serde_json::Value>(bytes)
                .map(|value| old_openai_fields(&value))
                .ok();
            let new = crate::host_credential::openai(bytes, None)
                .ok()
                .map(|fields| {
                    (
                        fields.access.map(|owner| owner.as_bytes().to_vec()),
                        fields.api_key.map(|owner| owner.as_bytes().to_vec()),
                    )
                });
            assert_eq!(
                new,
                old,
                "openai fixture {index}: {}",
                String::from_utf8_lossy(bytes)
            );
        }

        let antigravity: [&[u8]; 10] = [
            br#"{"antigravity":{"access":"A"}}"#,
            br#"{"antigravity":{"access":"A","expires":1700000000000}}"#,
            br#"{"antigravity":{"access":"A","expires":1700000000000.5}}"#,
            br#"{"antigravity":{"access":"A","expires":"1700000000000"}}"#,
            br#"{"antigravity":{"access":"","expires":1}}"#,
            br#"{"antigravity":{"access":42,"expires":1}}"#,
            br#"{"antigravity":null}"#,
            br#"{"antigravity":[1]}"#,
            br#"{"antigravity":{"access":"\u0041ESCAPED"}}"#,
            br#"{}"#,
        ];
        for (index, bytes) in antigravity.iter().enumerate() {
            let old = serde_json::from_slice::<serde_json::Value>(bytes)
                .map(|value| old_antigravity_fields(&value))
                .ok();
            let new = crate::host_credential::antigravity(bytes)
                .ok()
                .map(|fields| {
                    (
                        fields.access.map(|owner| owner.as_bytes().to_vec()),
                        fields.expiry,
                    )
                });
            assert_eq!(
                new,
                old,
                "antigravity fixture {index}: {}",
                String::from_utf8_lossy(bytes)
            );
        }
    }

    /// The private-key fixtures that separate the two build graphs, each with an
    /// explicit answer.
    ///
    /// `$serde_json::private::Number` is a private map to a graph with
    /// `arbitrary_precision` and an ordinary key to one without. The expected
    /// answer is branched on the old `Value` parse — not on a `cfg` for a
    /// dependency feature — so each graph's exact outcome is pinned.
    #[test]
    fn credential_json_private_keys_have_exact_answers_per_graph() {
        // First-key Number beside a credential: the token without the feature,
        // a syntax error with it. Either way this fixture does not merely agree
        // on an error in both graphs.
        let number_first = br#"{"$serde_json::private::Number":"1","claudeAiOauth":{"accessToken":"NUMBER-SIDE-809"}}"#;
        let expected = match serde_json::from_slice::<serde_json::Value>(number_first) {
            Ok(serde_json::Value::Object(_)) => Anthro::Ok(b"NUMBER-SIDE-809".to_vec(), None),
            _ => Anthro::Malformed,
        };
        assert_eq!(new_anthropic(number_first), expected);

        // Under an ignored key it still decides the whole document: the top-level
        // token without the feature, a syntax error with it.
        let number_ignored = br#"{"ignored":{"$serde_json::private::Number":"1","claudeAiOauth":{"accessToken":"NUMBER-SIDE-809"}},"claudeAiOauth":{"accessToken":"TOKEN"}}"#;
        let expected = match serde_json::from_slice::<serde_json::Value>(number_ignored) {
            Ok(_) => Anthro::Ok(b"TOKEN".to_vec(), None),
            Err(_) => Anthro::Malformed,
        };
        assert_eq!(new_anthropic(number_ignored), expected);

        // Later key: ordinary in both graphs, and the credential is what the
        // ordinary object says.
        assert_eq!(
            new_anthropic(
                br#"{"claudeAiOauth":{"accessToken":"TOKEN"},"$serde_json::private::Number":"1"}"#
            ),
            Anthro::Ok(b"TOKEN".to_vec(), None)
        );

        // At 320 digits, WIDE_NUMBER and 1e400 overflow f64: plain rejects,
        // while arbitrary precision keeps a private Number map for selection.
        const WIDE_NUMBER: &str = concat!(
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
            "99999999999999999999",
        );

        // A wide ignored number separates native overflow from private-Number
        // dispatch, while the unified graph still selects the top-level token.
        let wide_ignored =
            format!(r#"{{"ignored":{WIDE_NUMBER},"claudeAiOauth":{{"accessToken":"TOKEN"}}}}"#);
        let expected = match serde_json::from_slice::<serde_json::Value>(wide_ignored.as_bytes()) {
            Ok(_) => Anthro::Ok(b"TOKEN".to_vec(), None),
            Err(_) => Anthro::Malformed,
        };
        assert_eq!(new_anthropic(wide_ignored.as_bytes()), expected);

        // The huge ignored exponent uses the overflow split above.
        let huge_ignored = br#"{"ignored":1e400,"claudeAiOauth":{"accessToken":"TOKEN"}}"#;
        let expected = match serde_json::from_slice::<serde_json::Value>(huge_ignored) {
            Ok(_) => Anthro::Ok(b"TOKEN".to_vec(), None),
            Err(_) => Anthro::Malformed,
        };
        assert_eq!(new_anthropic(huge_ignored), expected);

        // A decimal at the selected access token reaches private-Number dispatch
        // in the unified graph but is still not a bearer.
        let decimal_at_access_token = br#"{"claudeAiOauth":{"accessToken":1.5}}"#;
        let expected = match serde_json::from_slice::<serde_json::Value>(decimal_at_access_token) {
            Ok(serde_json::Value::Object(_)) => Anthro::NoBearer,
            _ => Anthro::Malformed,
        };
        assert_eq!(new_anthropic(decimal_at_access_token), expected);

        // A wide selected Anthropic expiry separates native overflow from
        // private-Number dispatch while retaining the old `Value` answer.
        let wide_anthropic_expiry =
            format!(r#"{{"claudeAiOauth":{{"accessToken":"TOKEN","expiresAt":{WIDE_NUMBER}}}}}"#);
        let expected =
            match serde_json::from_slice::<serde_json::Value>(wide_anthropic_expiry.as_bytes()) {
                Ok(_) => Anthro::Ok(b"TOKEN".to_vec(), None),
                Err(_) => Anthro::Malformed,
            };
        assert_eq!(new_anthropic(wide_anthropic_expiry.as_bytes()), expected);

        // The huge selected Anthropic expiry uses the overflow split above.
        let huge_anthropic_expiry =
            br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":1e400}}"#;
        let expected = match serde_json::from_slice::<serde_json::Value>(huge_anthropic_expiry) {
            Ok(_) => Anthro::Ok(b"TOKEN".to_vec(), None),
            Err(_) => Anthro::Malformed,
        };
        assert_eq!(new_anthropic(huge_anthropic_expiry), expected);

        // A wide selected Antigravity expiry separates native overflow from
        // private-Number dispatch while retaining the old `Value` answer.
        let wide_antigravity_expiry =
            format!(r#"{{"antigravity":{{"access":"A","expires":{WIDE_NUMBER}}}}}"#);
        let expected =
            match serde_json::from_slice::<serde_json::Value>(wide_antigravity_expiry.as_bytes()) {
                Ok(_) => Some((Some(b"A".to_vec()), None)),
                Err(_) => None,
            };
        let new = crate::host_credential::antigravity(wide_antigravity_expiry.as_bytes())
            .ok()
            .map(|fields| {
                (
                    fields.access.map(|owner| owner.as_bytes().to_vec()),
                    fields.expiry,
                )
            });
        assert_eq!(new, expected);

        // The huge selected Antigravity expiry uses the overflow split above.
        let huge_antigravity_expiry = br#"{"antigravity":{"access":"A","expires":1e400}}"#;
        let expected = match serde_json::from_slice::<serde_json::Value>(huge_antigravity_expiry) {
            Ok(_) => Some((Some(b"A".to_vec()), None)),
            Err(_) => None,
        };
        let new = crate::host_credential::antigravity(huge_antigravity_expiry)
            .ok()
            .map(|fields| {
                (
                    fields.access.map(|owner| owner.as_bytes().to_vec()),
                    fields.expiry,
                )
            });
        assert_eq!(new, expected);

        // A first-key Number object at Antigravity's `expires` is a number only
        // in the `arbitrary_precision` graph.
        let number_at_expires =
            br#"{"antigravity":{"access":"A","expires":{"$serde_json::private::Number":"1"}}}"#;
        let tree: serde_json::Value = serde_json::from_slice(number_at_expires).unwrap();
        let expiry_is_a_number = matches!(
            tree.pointer("/antigravity/expires"),
            Some(serde_json::Value::Number(_))
        );
        let fields = crate::host_credential::antigravity(number_at_expires).unwrap();
        assert_eq!(fields.expiry, expiry_is_a_number.then_some(1));
        assert_eq!(fields.access.unwrap().as_bytes(), b"A");

        // A valid first-key RawValue selects exactly the token it wraps.
        assert_eq!(
            new_anthropic(
                br#"{"$serde_json::private::RawValue":"{\"claudeAiOauth\":{\"accessToken\":\"RAW-809\"}}"}"#
            ),
            Anthro::Ok(b"RAW-809".to_vec(), None)
        );

        // An invalid inner document is a serde data error, and the extractor
        // reports it with the fixed redacted text rather than serde's own.
        assert_eq!(
            parse_error(br#"{"$serde_json::private::RawValue":"{not json"}"#),
            Unusable::HostCredentialMalformed {
                why: "not valid JSON: unsupported credential data".into()
            }
        );
    }

    /// Expiry conversion pinned by literal values, so the expectation does not
    /// come from the shared `expires_at_ms` helper under test.
    #[test]
    fn credential_json_expiry_values_are_pinned_by_literal() {
        let anthropic = |bytes: &[u8]| match new_anthropic(bytes) {
            Anthro::Ok(_, expiry) => expiry,
            other => panic!("expected a credential, got {other:?}"),
        };
        let antigravity = |bytes: &[u8]| crate::host_credential::antigravity(bytes).unwrap().expiry;

        // An in-range integer is an integer expiry for both providers.
        assert_eq!(
            anthropic(br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":1700000000000}}"#),
            Some(1700000000000)
        );
        assert_eq!(
            antigravity(br#"{"antigravity":{"access":"A","expires":1700000000000}}"#),
            Some(1700000000000)
        );

        // A decimal truncates under Anthropic's existing float rule and supplies
        // no Antigravity expiry at all.
        assert_eq!(
            anthropic(br#"{"claudeAiOauth":{"accessToken":"TOKEN","expiresAt":1700000000000.5}}"#),
            Some(1700000000000)
        );
        assert_eq!(
            antigravity(br#"{"antigravity":{"access":"A","expires":1700000000000.5}}"#),
            None
        );
    }

    fn old_openai_fields(value: &serde_json::Value) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let access = value
            .pointer("/tokens/access_token")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .map(|text| text.as_bytes().to_vec());
        let api_key = value
            .get("OPENAI_API_KEY")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .map(|text| text.as_bytes().to_vec());
        (access, api_key)
    }

    fn old_antigravity_fields(value: &serde_json::Value) -> (Option<Vec<u8>>, Option<i64>) {
        let entry = value.get("antigravity");
        let access = entry
            .and_then(|entry| entry.get("access"))
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .map(|text| text.as_bytes().to_vec());
        let expiry = entry
            .and_then(|entry| entry.get("expires"))
            .and_then(serde_json::Value::as_i64);
        (access, expiry)
    }
}
