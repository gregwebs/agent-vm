//! One reference grammar for both set kinds: `set:NAME` and `set:ALIAS:NAME`.
//!
//! Mount lists, `[mount_sets]`/`[egress_sets]` entries, `[network] allow_egress`,
//! `--mount`, `--allow-egress` and `use_mounts`/`use_egress` all name a set, and
//! #738 makes the spelling qualified. Two different parsers would let the mount
//! grammar accept `set:a:b:c` while the egress grammar refused it (or the other
//! way round), so the *shape* decision and the name grammar live here once
//! (ADR-0018: a new pure boundary decision is a kernel).
//!
//! The rule is deliberately blunt (G9): **two colons after `set:` always mean
//! alias plus name**, never a modifier. `set:agent:ro` is source `agent`'s set
//! `ro` when the project declares that source, and never an "a set reference takes
//! no modes" refusal. Three colons are malformed and are refused without a
//! lookup, so a typo can never silently become a qualified name.

use crate::config_sources::SourceAlias;
use std::{fmt, str};
use vstd::prelude::*;

verus! {
/// #511 R1: `set:` in any ASCII case, not followed by `//`, because `set://host`
/// is a scheme the allowance grammar refuses and must keep refusing.
///
/// #735 removed the `tool:` claim (ADR-0075): an authorized tool's
/// `network_requests` are granted on launch, so no egress reference reads
/// `[[tools]]` any more. `set:` is therefore the only claimed prefix, and every
/// other text reaches `Allowance::parse` unchanged.
pub open spec fn set_reference_claim_spec(s: Seq<u8>) -> bool {
    crate::egress_grammar::ci_prefix(s, seq![0x73u8, 0x65, 0x74, 0x3a])
        && !(s.len() >= 6 && s[4] == 0x2f && s[5] == 0x2f)
}

/// The four claimed bytes are ASCII, so the adapter may slice the name off
/// unguarded.
pub fn set_reference_claim(s: &[u8]) -> (claimed: bool)
    ensures
        claimed == set_reference_claim_spec(s@),
        claimed ==> s@.len() >= 4,
{
    if s.len() < 4 { return false; }
    let prefix = (s[0] == 0x73 || s[0] == 0x53) && (s[1] == 0x65 || s[1] == 0x45)
        && (s[2] == 0x74 || s[2] == 0x54) && s[3] == 0x3a;
    prefix && !(s.len() >= 6 && s[4] == 0x2f && s[5] == 0x2f)
}

/// Bytes an accepted mount-set name may start with: ASCII letter, digit or `_`.
///
/// Deliberately **not** `ToolName`'s alphabet: a leading `-` would read as a flag
/// to an outer script, `/` and `:` would make a name look like a path or a
/// modifier, and reserving launch-verb words would forbid `--mount set:pi` selecting
/// the set a user named `pi`.
pub open spec fn mount_set_name_first_byte_ok(byte: u8) -> bool {
    (b'a' <= byte && byte <= b'z')
        || (b'A' <= byte && byte <= b'Z')
        || (b'0' <= byte && byte <= b'9')
        || byte == b'_'
}

/// Bytes an accepted mount-set name may contain after its first byte: the same
/// alphabet plus `.` and `-`.
pub open spec fn mount_set_name_byte_ok(byte: u8) -> bool {
    mount_set_name_first_byte_ok(byte) || byte == b'.' || byte == b'-'
}

/// The whole name decision (decision A1): accepted iff the bytes are nonempty,
/// the first byte is `[A-Za-z0-9_]`, and every remaining byte is
/// `[A-Za-z0-9_.-]`.
///
/// "Not all dots" needs no clause of its own: `.`, `..` and any all-dot sequence
/// fail at byte zero. Case is significant and there is no folding, so `A` and `a`
/// are two names. Every non-ASCII byte, being outside all three ranges, fails —
/// so a Unicode name is rejected at its first non-ASCII byte rather than folded
/// into an ASCII one.
pub open spec fn mount_set_name_spec(bytes: Seq<u8>) -> bool {
    bytes.len() >= 1
        && mount_set_name_first_byte_ok(bytes[0])
        && forall|i: int| 1 <= i < bytes.len() ==> mount_set_name_byte_ok(bytes[i])
}

// The `<=` spelling (rather than clippy's suggested `(b'a'..=b'z').contains`) is
// kept so the exec bytes stay syntactically the predicate the `verus!` spec fn
// unfolds to — the same allow and the same reason as
// `secret_store::service_name_is_valid_bytes`.
#[allow(clippy::manual_range_contains)]
pub fn mount_set_name_bytes(bytes: &[u8]) -> (r: bool)
    ensures r == mount_set_name_spec(bytes@),
{
    let len = bytes.len();
    if len == 0 {
        return false;
    }
    let first = bytes[0];
    if !((b'a' <= first && first <= b'z')
        || (b'A' <= first && first <= b'Z')
        || (b'0' <= first && first <= b'9')
        || first == b'_')
    {
        return false;
    }
    let mut i: usize = 1;
    while i < len
        invariant
            i <= len,
            len == bytes@.len(),
            len >= 1,
            mount_set_name_first_byte_ok(bytes@[0]),
            forall|j: int| 1 <= j < i ==> mount_set_name_byte_ok(bytes@[j]),
        decreases len - i,
    {
        let byte = bytes[i];
        if !((b'a' <= byte && byte <= b'z')
            || (b'A' <= byte && byte <= b'Z')
            || (b'0' <= byte && byte <= b'9')
            || byte == b'_'
            || byte == b'.'
            || byte == b'-')
        {
            return false;
        }
        i += 1;
    }
    true
}

/// The shape of the bytes after `set:` (G9).
///
/// `Bare` is one or more bytes with no colon; `Qualified` is exactly one colon,
/// with a non-empty alias before it and a non-empty name after it; everything else
/// — no bytes, a leading or trailing colon, two or more colons — is `Malformed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Structural)]
pub enum ReferenceShape { Bare, Qualified, Malformed }

/// Exactly one colon, in the interior: what makes an alias plus a name.
pub open spec fn qualified_body(b: Seq<u8>) -> bool {
    exists|i: int| 1 <= i < b.len() - 1 && b[i] == 0x3au8
        && crate::egress_grammar::count(b, 0x3au8) == 1
}

/// The whole shape decision, stated over the colon count so the executable scan
/// and the contract cannot drift.
pub open spec fn reference_shape_spec(b: Seq<u8>) -> ReferenceShape {
    if crate::egress_grammar::count(b, 0x3au8) == 0 {
        ReferenceShape::Bare
    } else if qualified_body(b) {
        ReferenceShape::Qualified
    } else {
        ReferenceShape::Malformed
    }
}

pub fn reference_shape(body: &[u8]) -> (s: ReferenceShape)
    ensures s == reference_shape_spec(body@),
{
    let colons = crate::egress_grammar::count_byte(body, 0x3au8);
    if colons == 0 {
        return ReferenceShape::Bare;
    }
    if colons == 1 {
        let Some(colon) = crate::egress_grammar::first_byte(body, 0x3au8) else {
            // Unreachable: one colon byte exists. Refusing keeps a wrong scan
            // fail-closed instead of qualifying text nothing measured.
            return ReferenceShape::Malformed;
        };
        if colon >= 1 && colon + 1 < body.len() {
            proof {
                let i = colon as int;
                assert(0 <= i < body@.len());
                assert(body@[i] == 0x3au8);
                assert(qualified_body(body@));
            }
            return ReferenceShape::Qualified;
        }
        proof {
            // One colon byte, at an end: no interior position can hold it, so the
            // shape is `Malformed` rather than a lookup. `count_properties` is what
            // says the single colon is the one `first_byte` found.
            crate::egress_grammar::count_properties(body@, 0x3au8);
            assert(0 <= colon < body.len());
            assert(body@[colon as int] == 0x3au8);
            assert forall|i: int|
                1 <= i < body@.len() - 1 && body@[i] == 0x3au8 implies i == colon as int by {
                assert(0 <= i < body@.len());
            };
            assert(!qualified_body(body@));
        }
    }
    ReferenceShape::Malformed
}

/// The four bytes `set:` in any ASCII case, executable.
///
/// The *claim* ([`set_reference_claim`]) additionally rejects `set://`, because
/// that text is a scheme the allowance grammar already refuses. This helper is the narrower question "was `set:` written here?", which
/// the mount selector needs to keep `set://x` out of the name classification.
pub(crate) const SET_PREFIX_LEN: usize = 4;

pub fn set_prefix(s: &[u8]) -> (r: bool)
    ensures r == crate::egress_grammar::ci_prefix(s@, seq![0x73u8, 0x65, 0x74, 0x3a]),
{
    if s.len() < SET_PREFIX_LEN { return false; }
    (s[0] == 0x73 || s[0] == 0x53)
        && (s[1] == 0x65 || s[1] == 0x45)
        && (s[2] == 0x74 || s[2] == 0x54)
        && s[3] == 0x3a
}
} // verus!

/// Which files may write a qualified reference (AC3, G9).
///
/// A **sourced** file — the default user config included — resolves `set:NAME`
/// inside itself and refuses `<alias>:NAME`, because a file cannot know which alias
/// a project gave it. The project config and the command line are `Project`: they
/// may name a holder, and P2 gives them the namespace to name it in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReferencePolicy {
    SameFile,
    Project,
}

/// A malformed reference body. Carries no bytes: the caller's sentence names the
/// site and quotes the entry it was given, so this type only says "no lookup".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MalformedSetReference;

impl fmt::Display for MalformedSetReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a set reference is set:NAME or set:ALIAS:NAME")
    }
}

/// One reference's body, split into the two halves a lookup needs.
///
/// The name is held as the exact bytes written; which name type it is depends on
/// the table it will be looked up in, so this type validates the *shape* and the
/// caller validates the name against its own namespace's rule (both tables share
/// [`crate::config_mounts::mount_set_name_bytes`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SetReference {
    alias: Option<SourceAlias>,
    name: String,
}

impl SetReference {
    /// Classify and split the bytes after `set:`.
    ///
    /// The alias grammar is [`SourceAlias`]'s (`[a-z][a-z0-9_-]{0,31}`) and the
    /// name's is the caller's, so a body whose alias is not a possible source is
    /// malformed here rather than "an undeclared alias" later.
    pub(crate) fn parse_body(body: &str) -> Result<Self, MalformedSetReference> {
        match reference_shape(body.as_bytes()) {
            ReferenceShape::Bare => {
                if body.is_empty() {
                    return Err(MalformedSetReference);
                }
                Ok(Self {
                    alias: None,
                    name: body.to_owned(),
                })
            }
            ReferenceShape::Qualified => {
                let (alias, name) = body.split_once(':').ok_or(MalformedSetReference)?;
                let alias = SourceAlias::parse(alias).ok_or(MalformedSetReference)?;
                if name.is_empty() {
                    return Err(MalformedSetReference);
                }
                Ok(Self {
                    alias: Some(alias),
                    name: name.to_owned(),
                })
            }
            ReferenceShape::Malformed => Err(MalformedSetReference),
        }
    }

    pub(crate) fn alias(&self) -> Option<&SourceAlias> {
        self.alias.as_ref()
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Whether this reference was written qualified, which is exactly what a
    /// sourced file may not do.
    pub(crate) fn is_qualified(&self) -> bool {
        self.alias.is_some()
    }
}

impl fmt::Display for SetReference {
    /// The spelling as it would be written, so a diagnostic can name the whole
    /// reference without the caller re-joining the halves.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.alias {
            Some(alias) => write!(f, "set:{alias}:{}", self.name),
            None => write!(f, "set:{}", self.name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(text: &str) -> ReferenceShape {
        reference_shape(text.as_bytes())
    }

    /// The shape table, stated as the rule rather than as the implementation:
    /// zero colons is bare, exactly one interior colon is qualified, and anything
    /// else (empty, a leading or trailing colon, two colons) is malformed.
    #[test]
    fn reference_shape_matches_the_table() {
        fn oracle(text: &str) -> ReferenceShape {
            let colons = text.bytes().filter(|byte| *byte == b':').count();
            let qualified = match text.split_once(':') {
                Some((alias, name)) => colons == 1 && !alias.is_empty() && !name.is_empty(),
                None => false,
            };
            if colons == 0 {
                ReferenceShape::Bare
            } else if qualified {
                ReferenceShape::Qualified
            } else {
                ReferenceShape::Malformed
            }
        }
        for text in [
            "",
            "a",
            "corp",
            "a.b-c_1",
            ":",
            ":b",
            "a:",
            "a:b",
            "a:b:c",
            "a::b",
            "::",
            "A:b",
            "a-b_c:d.e-f",
            "a::",
            "::b",
            "a:b:",
            "a b",
            "a:b c",
        ] {
            assert_eq!(shape(text), oracle(text), "for {text:?}");
        }
    }

    #[test]
    fn a_reference_splits_into_an_alias_and_a_name() {
        let bare = SetReference::parse_body("corp").expect("a bare name");
        assert_eq!(bare.alias(), None);
        assert_eq!(bare.name(), "corp");
        assert!(!bare.is_qualified());

        let qualified = SetReference::parse_body("team:corp").expect("a qualified name");
        assert_eq!(qualified.alias().map(SourceAlias::as_str), Some("team"));
        assert_eq!(qualified.name(), "corp");
        assert!(qualified.is_qualified());
        assert_eq!(qualified.to_string(), "set:team:corp");
        assert_eq!(bare.to_string(), "set:corp");

        // The name is *not* validated here: the namespace owns that rule, and both
        // tables ask the same one. The alias is, because only a source can be an
        // alias.
        assert!(SetReference::parse_body("Team:corp").is_err());
        assert!(SetReference::parse_body("team:corp:x").is_err());
        assert!(SetReference::parse_body("").is_err());
    }

    /// G9: two colons is always alias plus name, never a modifier. This is the row
    /// that keeps `set:agent:ro` a lookup.
    #[test]
    fn two_colons_are_a_qualified_lookup_never_a_modifier() {
        let reference = SetReference::parse_body("agent:ro").expect("alias agent, name ro");
        assert_eq!(reference.alias().map(SourceAlias::as_str), Some("agent"));
        assert_eq!(reference.name(), "ro");
    }
}
