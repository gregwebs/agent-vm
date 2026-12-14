//! The read half every JSON authority manifest shares (#863).
//!
//! `allowances.json`, `pins.json` and `github-repos.json` are all authority
//! manifests opened through a descriptor: each one measures the file, retries a
//! descriptor that lost its name, decides trust before version, decides version
//! before size, and probes the version of a file too large to read whole. Those
//! decisions and their sentences were three copies; this module is the one copy,
//! and each store keeps only the parts that are genuinely its own — its policy
//! (bound, probe shape, readable versions, growth verdict), its decoder, and its
//! own `Damage`/`Problem`/`WriteError` wording, which differ per store and are
//! frozen by the ticket's compatibility rule. Nothing here opens a path or takes
//! a lock. The pin store's legacy version-window probe remains explicit because
//! its verdict protects newer manifests from removal.

use std::ops::RangeInclusive;

pub(crate) use crate::config_authority::AuthorityRefusal;
use crate::config_authority::{DirFacts, FileFacts, Reached, authority_refusal, raw_mode_u32};
use crate::host_paths::{HostFileFacts, OpenedDirFacts, OpenedRegularFile, ReadBoundedError};

/// Open attempts in all while the opened descriptor has `nlink == 0`.
///
/// A rename is instant, so one retry covers the race; repeated `nlink == 0`
/// means sustained churn, and a fourth attempt would only make the launch wait
/// longer for the same answer.
pub(crate) const READ_ATTEMPTS: usize = 3;
/// The strict probe's prefix: how much of a file too large to read whole
/// [`leading_version`] reads.
///
/// The schema puts the version field first (ADR-0065 P1, ADR-0087 R11), so this
/// covers every file this or a later release writes. It is a bound on *reading*,
/// not on the file: a newer file bigger than its store's own bound is still
/// `Newer`, because a later release writing a larger body must not be told to
/// move its file aside as damaged. A file that large whose version is not in
/// this prefix is classified as damage — the conservative direction, since it
/// applies nothing either way (see [`leading_version`]).
pub(crate) const VERSION_PROBE_BYTES: usize = 4096;
/// The pin store's probe window, which is deliberately *not*
/// [`VERSION_PROBE_BYTES`] nor the strict key.
///
/// The pin store has always classified an oversized manifest by the first `"v"`
/// anywhere in a short UTF-8 window, and that classification decides whether
/// `config rm` may treat the manifest as damage it can delete. Making it strict
/// would move a manifest the window calls newer into the deletable class, so the
/// loose probe stays (#863 C9, B14).
pub(crate) const PINS_VERSION_WINDOW_BYTES: usize = 64;
pub(crate) const KEY_V: &[u8] = b"\"v\"";
pub(crate) const KEY_VERSION: &[u8] = b"\"version\"";

/// The kernel's verdict in this crate's own words. One row per
/// [`AuthorityRefusal`], so a new verdict fails to compile until it has a clause.
pub(crate) fn refusal_clause(refusal: &AuthorityRefusal) -> String {
    use crate::config_authority::AuthorityRefusal::*;
    match refusal {
        FileOwner => "is owned by another user".to_owned(),
        FileWritable => "is group- or other-writable".to_owned(),
        FileLinks(nlinks) => format!("has {nlinks} hard links"),
        ThroughSymlink => "is a symbolic link".to_owned(),
        DirOwner => "is in a directory owned by another user".to_owned(),
        DirWritable => "is in a group- or other-writable directory".to_owned(),
        DirNotDirectory => "is not in a directory".to_owned(),
    }
}

/// What a bounded prefix of an oversized file proves about its version.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum VersionProbe {
    /// A complete, valid JSON integer for the leading version key, in `u32`.
    Known(u32),
    /// The prefix proves the leading version value is *not* this schema's
    /// version: a non-integer token (`2.5`), a number that runs into an
    /// identifier (`2abc`), a leading zero (`02`), or digits that do not fit
    /// `u32`.
    Malformed,
    /// The prefix does not decide it: no leading version key, or the key, the
    /// number or its terminating delimiter lies beyond the probe.
    Undecided,
}

/// The version field of a file too large to decode whole, read from a bounded
/// prefix, under the key the store's schema puts first.
///
/// # What the bound can and cannot prove
///
/// The schema puts the version first (ADR-0065 P1, ADR-0087 R11), so the probe
/// reads only the document's leading key and its number. It accepts that number
/// only when it is a *whole, valid* JSON integer followed by the object's
/// structure — the delimiter after the digits and the `,` or `}` after them —
/// because a digit run alone is not a version: `"v":10` cut after the `1` would
/// otherwise read as version 1, and `"v":2.5` or `"v":02` would read as 2. A
/// leading zero is refused (JSON has no such number), as are digits that do not
/// fit `u32`.
///
/// So [`VersionProbe::Known`] is a proof, and everything else is the absence of
/// one: a file whose version field is reordered, padded beyond
/// [`VERSION_PROBE_BYTES`], or cut inside the number is
/// [`VersionProbe::Undecided`] and is classified as damage. That is the
/// conservative direction — damage applies nothing — and the only honest
/// message the reader has, because the body was never read. What the bound costs
/// is a message: an oversized file whose version is this build's own, or that
/// the bound cannot decide, says "larger than N bytes" rather than "not a JSON
/// document this build reads". Both write nothing and both tell the user to move
/// the file aside; the size is the one claim the reader established.
pub(crate) fn leading_version(prefix: &[u8], key: &[u8]) -> VersionProbe {
    /// Leading JSON whitespace: the only four bytes it can be.
    fn skip_space(mut bytes: &[u8]) -> &[u8] {
        while let [b' ' | b'\t' | b'\r' | b'\n', rest @ ..] = bytes {
            bytes = rest;
        }
        bytes
    }
    let Some(rest) = skip_space(prefix).strip_prefix(&b"{"[..]) else {
        return VersionProbe::Undecided;
    };
    let Some(rest) = skip_space(rest).strip_prefix(key) else {
        return VersionProbe::Undecided;
    };
    let Some(rest) = skip_space(rest).strip_prefix(&b":"[..]) else {
        return VersionProbe::Undecided;
    };
    let rest = skip_space(rest);
    let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    if digits == 0 {
        // Nothing after the colon inside the probe: it may still be cut.
        return if rest.is_empty() {
            VersionProbe::Undecided
        } else {
            VersionProbe::Malformed
        };
    }
    let after = &rest[digits..];
    match after.first() {
        // The prefix ended inside the digits: their value is unknown.
        None => return VersionProbe::Undecided,
        Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b'}') => {}
        // `.`, a letter, a non-ASCII byte: not an integer this schema reads.
        Some(_) => return VersionProbe::Malformed,
    }
    if digits > 1 && rest[0] == b'0' {
        return VersionProbe::Malformed;
    }
    // The object's next structural character must be where it belongs, or the
    // number is not the whole value the document would have (`{"v":2` alone).
    match skip_space(after).first() {
        Some(b',' | b'}') => {}
        // Cut before the delimiter: no proof either way.
        _ => return VersionProbe::Undecided,
    }
    // Every byte is an ASCII digit, so this parse cannot fail on encoding.
    match std::str::from_utf8(&rest[..digits])
        .ok()
        .and_then(|digits| digits.parse::<u32>().ok())
    {
        Some(v) => VersionProbe::Known(v),
        // Digits that do not fit `u32` are not this schema's version either.
        None => VersionProbe::Malformed,
    }
}

/// The pin store's loose probe: the first `"v"` anywhere in a UTF-8 window, then
/// `:` and digits.
///
/// Kept rather than replaced by [`leading_version`] because the pin store's
/// version classification is also the destructive-fence classification: a
/// manifest this calls newer must stay protected from `config rm` (#863 C9).
pub(crate) fn leading_version_in_window(bytes: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(bytes).ok()?;
    let index = text.find("\"v\"")?;
    let rest = text[index + 3..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// What the shared read itself can conclude about a manifest.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ManifestDamage {
    TooLarge,
    Undecodable,
    OlderVersion(u32),
}

impl ManifestDamage {
    /// The clause inside each store's `could not be used (<this>)`.
    pub(crate) fn clause(&self, max_bytes: u64) -> String {
        match self {
            Self::TooLarge => format!("larger than {max_bytes} byte(s)"),
            Self::Undecodable => "not a JSON document this build reads".to_owned(),
            Self::OlderVersion(v) => format!("version {v}, which this build cannot read"),
        }
    }
}

/// The clause for a manifest-shaped name that is not a regular file.
pub(crate) fn not_a_file_clause(is_dir: bool) -> String {
    if is_dir {
        "a directory".to_owned()
    } else {
        "not a regular file".to_owned()
    }
}

/// Why an opened manifest is not in force. Each store converts this into its own
/// `Problem`, whose sentences are frozen per store.
#[derive(Debug)]
pub(crate) enum ManifestProblem {
    Untrusted(AuthorityRefusal),
    Damaged(ManifestDamage),
    /// One line: the operation and its cause, spelled by the store's own
    /// escaping policy.
    Unreadable(String),
}

/// What the shared read measured.
#[derive(Debug)]
pub(crate) enum Measured {
    /// Within the bound: the bytes, plus the descriptor's facts for the store's
    /// decoder.
    Bytes {
        bytes: Vec<u8>,
        facts: HostFileFacts,
    },
    /// Too large to read, and its own version says a later release wrote it.
    OversizedNewer { v: u32 },
}

/// One attempt's outcome: an unlinked descriptor is retried, anything else is
/// final.
pub(crate) enum Attempt<T> {
    Retry,
    Done(T),
}

impl<T> Attempt<T> {
    pub(crate) fn map<U>(self, f: impl FnOnce(T) -> U) -> Attempt<U> {
        match self {
            Self::Retry => Attempt::Retry,
            Self::Done(value) => Attempt::Done(f(value)),
        }
    }
}

/// How an oversized manifest's version is probed.
#[derive(Clone, Copy)]
pub(crate) enum Probe {
    Strict { key: &'static [u8] },
    PinsWindow,
}

/// How a manifest that grew past its bound between measurement and read is
/// reported. Allowances say unreadable, as at HEAD; the pin and GitHub stores
/// call it damage.
#[derive(Clone, Copy)]
pub(crate) enum Growth {
    Damaged,
    Unreadable,
}

/// One store's manifest policy: everything that differs between the three
/// readers, and nothing else.
pub(crate) struct ManifestPolicy {
    pub(crate) max_bytes: u64,
    pub(crate) probe: Probe,
    pub(crate) versions: RangeInclusive<u32>,
    pub(crate) growth: Growth,
    pub(crate) unreadable: fn(&dyn std::fmt::Display) -> String,
}

/// The after-open half every reader shares, in HEAD's order. `dir` runs only
/// after the `nlink` check, so an unlinked descriptor never measures its
/// directory.
pub(crate) fn classify_opened(
    opened: OpenedRegularFile,
    dir: impl FnOnce() -> Result<DirFacts, ManifestProblem>,
    euid: u32,
    policy: &ManifestPolicy,
) -> Attempt<Result<Measured, ManifestProblem>> {
    let facts = opened.facts();
    if facts.nlink == 0 {
        return Attempt::Retry;
    }
    Attempt::Done(classify_linked(opened, facts, dir, euid, policy))
}

fn classify_linked(
    opened: OpenedRegularFile,
    facts: HostFileFacts,
    dir: impl FnOnce() -> Result<DirFacts, ManifestProblem>,
    euid: u32,
    policy: &ManifestPolicy,
) -> Result<Measured, ManifestProblem> {
    let dir = dir()?;
    if let Some(refusal) = authority_refusal(Reached::Direct(file_facts(&facts)), dir, euid) {
        return Err(ManifestProblem::Untrusted(refusal));
    }
    // A later release's file is classified by what it says it is, not by how big
    // it grew: a newer file bigger than this build reads is `Newer` (nothing
    // applied), never damage whose remedy is "move it aside".
    if facts.size > policy.max_bytes {
        let window = match policy.probe {
            Probe::Strict { .. } => VERSION_PROBE_BYTES,
            Probe::PinsWindow => PINS_VERSION_WINDOW_BYTES,
        };
        let prefix = opened
            .prefix(window)
            .map_err(|error| ManifestProblem::Unreadable((policy.unreadable)(&error)))?;
        let probe = match policy.probe {
            Probe::Strict { key } => leading_version(&prefix, key),
            Probe::PinsWindow => leading_version_in_window(&prefix)
                .map_or(VersionProbe::Undecided, VersionProbe::Known),
        };
        return match probe {
            VersionProbe::Known(v) if v > *policy.versions.end() => {
                Ok(Measured::OversizedNewer { v })
            }
            VersionProbe::Known(v) if v < *policy.versions.start() => {
                Err(ManifestProblem::Damaged(ManifestDamage::OlderVersion(v)))
            }
            // A version this build reads, and a size it does not.
            VersionProbe::Known(_) | VersionProbe::Undecided => {
                Err(ManifestProblem::Damaged(ManifestDamage::TooLarge))
            }
            // The bytes are not this schema's version field at all: a non-integer
            // value, a leading zero, a digit run inside an identifier.
            VersionProbe::Malformed => Err(ManifestProblem::Damaged(ManifestDamage::Undecodable)),
        };
    }
    let bytes = match policy.growth {
        Growth::Damaged => match opened.read_bounded_classified(policy.max_bytes) {
            Ok(bytes) => bytes,
            Err(ReadBoundedError::TooLarge) => {
                return Err(ManifestProblem::Damaged(ManifestDamage::TooLarge));
            }
            Err(ReadBoundedError::Io(error)) => {
                return Err(ManifestProblem::Unreadable((policy.unreadable)(&error)));
            }
        },
        Growth::Unreadable => opened
            .read_bounded(policy.max_bytes)
            .map_err(|error| ManifestProblem::Unreadable((policy.unreadable)(&error)))?,
    };
    Ok(Measured::Bytes { bytes, facts })
}

/// Runs `attempt` up to [`READ_ATTEMPTS`] times while it asks for a retry;
/// `None` is "unsettled", which each store reports in its own words.
pub(crate) fn read_settled<T>(mut attempt: impl FnMut() -> Attempt<T>) -> Option<T> {
    for _ in 0..READ_ATTEMPTS {
        if let Attempt::Done(done) = attempt() {
            return Some(done);
        }
    }
    None
}

/// An opened directory descriptor's facts, as the proved kernel takes them.
pub(crate) fn dir_facts(facts: &OpenedDirFacts) -> DirFacts {
    DirFacts {
        is_dir: true,
        uid: facts.uid,
        mode: facts.mode,
    }
}

/// An opened regular file's facts, as the proved kernel takes them.
pub(crate) fn file_facts(facts: &HostFileFacts) -> FileFacts {
    FileFacts {
        uid: facts.uid,
        mode: raw_mode_u32(facts.mode),
        nlink: facts.nlink,
    }
}

/// One escaped line, for a `ManifestProblem::Unreadable`. The message is a
/// measured operation and its cause; `one_line` is the policy every measured
/// path uses.
pub(crate) fn error_line(error: &dyn std::fmt::Display) -> String {
    // `{:#}` keeps the whole `anyhow` chain: `{error}` prints only the outermost
    // context, which turns "Permission denied" into "could not be read (opening
    // …)" and leaves the user nothing actionable.
    crate::one_line::text(&format!("{error:#}")).to_string()
}

/// The pin store's unescaped line; its `line()` escapes the whole sentence once.
pub(crate) fn error_chain(error: &dyn std::fmt::Display) -> String {
    format!("{error:#}")
}

#[cfg(test)]
mod tests;
