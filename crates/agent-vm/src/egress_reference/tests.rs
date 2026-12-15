//! The `egress_reference` tests, and the A37 source guard over its production
//! file.
//!
//! Tests live in their own module by construction, not by a rule the code has to
//! detect: `egress_reference.rs` holds only production code, and its tests live
//! here, so the guard's scan of `include_str!("../egress_reference.rs")` covers
//! production in full and needs no boundary marker to look for. The set grammar
//! itself moved to `config_sets/graph.rs` (#882), whose tests are its own
//! sibling module.
//!
//! #735 (ADR-0075) removed the `tool:` reference, so what is left to test is the
//! `set:` claim, the set graph, and the one converter from an authorized tool's
//! `network_requests` into allowances ([`expand`]).
//!
//! What those scans can and cannot say is bounded (ADR-0018): they match tokens
//! in the text, so they catch accidental drift and the named regressions, and
//! they do **not** establish that no allowance can be minted. A token split
//! across lines, an alias or re-export, a macro, a helper in the parent module,
//! or a `//`-leading line that closes an earlier block comment each mint while
//! the scan is green. Provenance and data flow are structural review (A46).

use self::test_support::{resolve_ok, set_ref};
use super::*;
use proptest::prelude::*;
use std::path::Path;

pub(crate) mod test_support {
    use crate::egress_reference::*;

    /// A namespace over one file's `[egress_sets]` declarations, through the
    /// real parse and the real compile: a fixture that hand-built the closures
    /// could disagree with what a file does.
    ///
    /// The `(name, requests)` list is accepted and ignored: #735 removed the
    /// `[[tools]] network_requests` map a `tool:NAME` reference used to resolve
    /// against (ADR-0075), and existing fixtures still pass it. A set body that
    /// names `tool:…` is now a *grammar* error, so such fixtures were rewritten.
    pub(crate) fn user_namespace(
        file: &std::path::Path,
        _tools: &[(&str, &[&str])],
        egress_sets: Option<&str>,
    ) -> EgressNamespace {
        let table: toml::Table = egress_sets.unwrap_or_default().parse().expect("test TOML");
        let parsed = parse_egress_sets(
            &toml::Value::Table(table),
            crate::config_sets::reference::ReferencePolicy::SameFile,
        )
        .expect("test [egress_sets] is valid");
        EgressNamespace::new(ReferenceTrust::verified_for_test(file), Some(parsed))
            .expect("test egress sets compile")
    }

    /// The set-less namespace the retired `tool:NAME` fixtures still construct.
    ///
    /// Kept so their *hostname* half keeps compiling; the resolution assertions
    /// those tests made moved to `tool:`-as-ordinary-text (V12).
    #[allow(dead_code)]
    pub(crate) fn user_tools(
        file: &std::path::Path,
        _tools: &[(&str, &[&str])],
    ) -> EgressNamespace {
        user_namespace(file, &[], None)
    }

    /// The set reference one claimed `set:NAME` becomes, spelled here rather
    /// than constructed inline so the private payload is reached in one place.
    pub(super) fn set_ref(name: &str) -> EgressReference {
        match AllowanceEntry::parse(&format!("set:{name}")).expect("a valid egress-set name") {
            AllowanceEntry::Reference(reference) => reference,
            AllowanceEntry::Literal(_) => panic!("set:{name} is a reference"),
        }
    }

    /// The scope a fixture's own file gives: one holder, labelled `home` at the
    /// fixture's path. The alternative is `None`, "no file behind this call".
    pub(crate) fn scope_of(
        user_sets: Option<&EgressNamespace>,
    ) -> Option<crate::egress_reference::ReferenceScope<'_>> {
        static HOME: std::sync::LazyLock<crate::config_sources::SourceAlias> =
            std::sync::LazyLock::new(crate::config_sources::SourceAlias::home);
        user_sets.map(
            |namespace| crate::egress_reference::ReferenceScope::SameFile {
                namespace,
                alias: &HOME,
            },
        )
    }

    pub(crate) fn resolve_ok(
        texts: &[&str],
        user_sets: Option<&EgressNamespace>,
    ) -> ResolvedAllowances {
        let entries = texts
            .iter()
            .map(|text| AllowanceEntry::parse(text).unwrap())
            .collect();
        resolve(entries, scope_of(user_sets)).unwrap()
    }
}

/// A test-only membership oracle, for other modules' `#[cfg(test)]` helpers.
/// It lives in the test module because the production file holds no test-only
/// code at all (A37).
impl ResolvedAllowances {
    pub(crate) fn contains(&self, allowance: &Allowance) -> bool {
        self.entries
            .iter()
            .any(|entry| &entry.allowance == allowance)
    }
}

const USER_FILE: &str = "/home/u/.config/agent-vm/config.toml";

/// An independently written oracle for the `set:` kernel, because a spec function
/// erases under a plain build: this is the executable form the proof is *about*,
/// restated without the spec.
fn set_oracle(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"set:") && !bytes[4..].starts_with(b"//")
}

/// A1: the `set:` claim agrees with the byte oracle everywhere the decision can
/// depend on a byte.
#[test]
fn set_claim_matches_byte_oracle() {
    const ALPHABET: &[u8] = b"sSeEtT:/xX.-\x00\x1b\xc3";
    for length in 0..=7usize {
        for combo in 0..(ALPHABET.len() as u64).pow(length as u32) {
            let mut bytes = Vec::with_capacity(length);
            let mut rest = combo;
            for _ in 0..length {
                bytes.push(ALPHABET[(rest % ALPHABET.len() as u64) as usize]);
                rest /= ALPHABET.len() as u64;
            }
            assert_eq!(
                set_reference_claim(&bytes),
                set_oracle(&bytes),
                "claim disagreed for {bytes:?}"
            );
        }
    }
    // The boundary cases that decide the grammar, written out.
    for (bytes, claimed) in [
        (&b"set:"[..], true),
        (&b"SET:"[..], true),
        (&b"SeT:"[..], true),
        (&b"set:8443"[..], true),
        (&b"set://x.example"[..], false),
        (&b"set:/"[..], true),
        (&b"set:x"[..], true),
        (&b"set"[..], false),
        (&b"setx"[..], false),
        (&b""[..], false),
        (&b"tcp://set:443"[..], false),
    ] {
        assert_eq!(set_reference_claim(bytes), claimed, "{bytes:?}");
    }
}

proptest! {
    #[test]
    fn set_claim_matches_byte_oracle_on_arbitrary_bytes(
        bytes in proptest::collection::vec(
            prop_oneof![
                Just(b's'), Just(b'S'), Just(b'e'), Just(b'E'), Just(b't'), Just(b'T'),
                Just(b':'), Just(b'/'), any::<u8>(),
            ],
            0..=12,
        )
    ) {
        prop_assert_eq!(set_reference_claim(&bytes), set_oracle(&bytes));
    }
}

/// #735: `set:` is the only claimed prefix, so no other text is a reference —
/// including the `tool:` texts that used to be one.
#[test]
fn set_is_the_only_claim() {
    for text in [
        "tool:codex",
        "tool:443",
        "TOOL:codex",
        "tool://x.example",
        "router:443",
        "sett:443",
    ] {
        assert!(!set_reference_claim(text.as_bytes()), "{text}");
        assert!(
            !matches!(
                AllowanceEntry::parse(text),
                Ok(AllowanceEntry::Reference(_))
            ),
            "{text} was claimed as a reference"
        );
    }
}

/// #631: a collapsed notice line names a set by its own name, without the
/// prefix, because `NAME (count)` must not read as an allowance.
#[test]
fn notice_labels_drop_the_set_prefix() {
    assert_eq!(set_ref("anthropic").notice_label(), "anthropic");
}

/// A4, R3 and R4: which `set:` text is a reference, which name it holds, and
/// what a `set:` scheme still is.
#[test]
fn set_reference_parse_table() {
    for (text, expected) in [
        ("set:corp", "corp"),
        ("SET:corp", "corp"),
        ("Set:8443", "8443"),
        ("set:0", "0"),
        ("set:0443", "0443"),
        ("set:53", "53"),
        ("set:65536", "65536"),
        // The prefix folds case; the name does not.
        ("set:Corp", "Corp"),
    ] {
        let entry = AllowanceEntry::parse(text).unwrap();
        let AllowanceEntry::Reference(reference) = &entry else {
            panic!("{text} was not claimed")
        };
        assert_eq!(reference, &set_ref(expected));
        assert_eq!(reference.to_string(), format!("set:{expected}"));
    }
    // `Corp` and `corp` are distinct names, not one folded name.
    assert_ne!(set_ref("Corp"), set_ref("corp"));
    // Not claimed: the grammar decides, exactly as before.
    for text in [
        "tcp://set:443",
        "set.:443",
        "set",
        "setx",
        "sets",
        "sett:443",
    ] {
        match AllowanceEntry::parse(text).unwrap() {
            AllowanceEntry::Literal(allowance) => assert_eq!(
                allowance.to_string(),
                Allowance::parse(text).unwrap().to_string()
            ),
            AllowanceEntry::Reference(reference) => {
                panic!("{text} was claimed as {reference}")
            }
        }
    }
    assert_eq!(
        Allowance::parse("set:8443").unwrap().to_string(),
        "tcp://set:8443",
        "the old meaning of `set:8443` must stay the literal meaning"
    );
    // A4/R4: `set://…` keeps `Allowance::parse`'s scheme refusal byte for byte.
    assert_eq!(
        AllowanceEntry::parse("set://x.example"),
        Err(EntryError::Allowance(AllowanceError::UnsupportedScheme))
    );
    assert_eq!(
        AllowanceEntry::parse("set://x.example")
            .unwrap_err()
            .to_string(),
        Allowance::parse("set://x.example").unwrap_err().to_string()
    );
}

/// A5, A28 and A36's unit half: every name no set can have is one fixed
/// malformed-reference text, which echoes neither the name nor a sentinel.
#[test]
fn malformed_set_names_are_one_fixed_text() {
    const SENTINEL: &str = "SENTINEL7";
    const MALFORMED_INDEPENDENT: &str = "an egress reference must be set:NAME or set:ALIAS:NAME with a valid source alias ([a-z] first, then [a-z0-9_-]) and egress-set name ([A-Za-z0-9_] first, then [A-Za-z0-9_.-])";
    assert_eq!(
        MALFORMED_SET, MALFORMED_INDEPENDENT,
        "the sentence A5 pins is the sentence the crate ships"
    );
    // #738 (B8.4): `a:b` moved out of this table — it is now a *qualified*
    // reference — and the shapes that stay malformed are the empty name, a name
    // outside the name rule, and every colon count other than exactly one
    // interior colon (G9).
    for name in [
        "",
        "-x",
        ".x",
        "a/b",
        "a b",
        "café",
        "\x1bSENTINEL7",
        "..",
        "*",
        "a\tb",
        "a:b:c",
        ":b",
        "a:",
        "a::b",
        "A:b",
        "-a:b",
    ] {
        let error = AllowanceEntry::parse(&format!("set:{name}")).unwrap_err();
        assert_eq!(
            error,
            EntryError::MalformedSetReference,
            "for name {name:?}"
        );
        assert_eq!(error.to_string(), MALFORMED_INDEPENDENT);
        assert!(!error.to_string().contains(SENTINEL));
    }
}

/// A6: the reference name rule and the mount-set name rule are one rule.
///
/// Differential on purpose: the two namespaces have separate types, and the only
/// way to keep them from drifting is to ask the proved predicate both ways.
#[test]
fn set_reference_names_match_mount_set_names() {
    let mut corpus: Vec<String> = [
        "corp", "Corp", "CORP", "8443", "0", "0443", "65536", "a.b", "a-b", "_x", "x_", ".", "..",
        "-x", ".x", "a/b", "a b", "a:b", "café", "", "\t", "0x10", "a",
    ]
    .iter()
    .map(|name| (*name).to_owned())
    .collect();
    corpus.extend(
        crate::config::TOP_LEVEL_FIELDS
            .iter()
            .map(|f| (*f).to_owned()),
    );
    for name in corpus {
        // #738 (B8.4): the *name half* of the shared reference grammar must be
        // the mount-set name rule. A colon in `name` now makes a qualified
        // reference, so this asks `SetReference::parse_body` rather than the
        // whole entry.
        // A colon-bearing body is a *shape* decision, so only a colon-free body
        // is the name rule's own question (B8.4).
        if !name.contains(':') {
            let body_accepts = crate::config_sets::reference::SetReference::parse_body(&name)
                .map(|reference| {
                    crate::config_sets::reference::mount_set_name_bytes(reference.name().as_bytes())
                })
                .unwrap_or(false);
            assert_eq!(
                crate::config_sets::reference::mount_set_name_bytes(name.as_bytes()),
                body_accepts,
                "the two name rules disagreed for {name:?}"
            );
        }
        // And the qualified spelling accepts a name iff the name rule does.
        for candidate in ["a", "a.b", "-x", "a/b", ""] {
            let qualified = matches!(
                AllowanceEntry::parse(&format!("set:a:{candidate}")),
                Ok(AllowanceEntry::Reference(_))
            );
            assert_eq!(
                crate::config_sets::reference::mount_set_name_bytes(candidate.as_bytes()),
                qualified,
                "set:a:{candidate:?} disagreed with the name rule"
            );
        }
    }
}

/// A7: claimed set text is either the fixed malformed error or the reference,
/// and the grammar's own reading is an error or the hostname `set` on an
/// explicit port (the R5 break set), never an allowance that survives as written.
fn claimed_text_is_only_an_error_or_the_set_hostname(text: &str) {
    let claimed = set_reference_claim(text.as_bytes());
    let literal = Allowance::parse(text);
    if !claimed {
        match (AllowanceEntry::parse(text), literal) {
            (Ok(AllowanceEntry::Literal(entry)), Ok(allowance)) => assert_eq!(entry, allowance),
            (Err(EntryError::Allowance(entry)), Err(error)) => assert_eq!(entry, error),
            (other, _) => {
                panic!("unclaimed text left the grammar: {text:?} -> {other:?}")
            }
        }
        return;
    }
    let body = text
        .get(SET_PREFIX_LEN..)
        .expect("the claim fixes four ASCII bytes, so this is a char boundary");
    // #738 (G9): after `set:` the shape decides first — one interior colon is
    // alias plus name — and only then must the *name* half pass the shared name
    // rule.
    let written = crate::config_sets::reference::SetReference::parse_body(body);
    let name_is_valid = written.as_ref().is_ok_and(|reference| {
        crate::config_sets::reference::mount_set_name_bytes(reference.name().as_bytes())
    });
    let entry = AllowanceEntry::parse(text);
    match &entry {
        Ok(AllowanceEntry::Reference(reference)) => {
            assert!(
                name_is_valid,
                "claimed {text:?} became a reference, but its name half is not a set name"
            );
            assert_eq!(
                reference.set_name().as_str(),
                written.expect("a reference is a written shape").name(),
                "a claimed reference must hold exactly the name half after the prefix"
            );
        }
        Err(EntryError::MalformedSetReference) => assert!(
            !name_is_valid,
            "claimed {text:?} was refused as malformed, but {body:?} is a valid reference body"
        ),
        other => panic!("claimed text did not reach the reference rule: {text:?} -> {other:?}"),
    }
    match literal {
        Err(_) => {}
        Ok(Allowance::Hostname(hostname)) => {
            let rendered = hostname.to_string();
            let port = rendered
                .strip_prefix("tcp://set:")
                .unwrap_or_else(|| panic!("claimed {text:?} parsed as {rendered}"));
            let port: u16 = port.parse().unwrap();
            assert!(port >= 1 && port != 53 && port != 853, "{text:?} -> {port}");
        }
        Ok(Allowance::Address(_)) => panic!("claimed an address: {text:?}"),
    }
}

#[test]
fn set_claims_only_errors_or_the_set_hostname() {
    // (a) a restricted alphabet with every prefix the grammar cares about.
    const ALPHABET: &[u8] = b"set:/.0123456789";
    for prefix in ["", "set:", "SET:", "set://", "tcp://"] {
        for length in 0..=4usize {
            for combo in 0..(ALPHABET.len() as u64).pow(length as u32) {
                let mut text = prefix.to_owned();
                let mut rest = combo;
                for _ in 0..length {
                    text.push(ALPHABET[(rest % ALPHABET.len() as u64) as usize] as char);
                    rest /= ALPHABET.len() as u64;
                }
                claimed_text_is_only_an_error_or_the_set_hostname(&text);
            }
        }
    }
    // (b) targeted combinations, including the retired `tool:` prefix.
    for prefix in [
        "set:", "SET:", "Set:", "sEt:", "seT:", "sET:", "set:/", "set://", "SET://", "tcp://",
        "xset:", "s e t:", "tool:", "TOOL:",
    ] {
        for suffix in [
            "",
            "a",
            "ab",
            "abc",
            "-x",
            "a b",
            "a\tb",
            "\u{1b}",
            "\u{0}",
            "café",
            "\u{1b}SENTINEL7",
            "/",
            "//x",
            ".",
            "..",
            "*",
            "corp",
            "443",
            "8443",
            "0",
            "65536",
            "a/../b",
            "a:b",
            "tool:x",
        ] {
            claimed_text_is_only_an_error_or_the_set_hostname(&format!("{prefix}{suffix}"));
        }
    }
}

proptest! {
    #[test]
    fn set_claims_only_errors_or_the_set_hostname_on_any_string(text in any::<String>()) {
        claimed_text_is_only_an_error_or_the_set_hostname(&text);
    }

    #[test]
    fn set_claims_only_errors_or_the_set_hostname_on_long_strings(text in ".{0,300}") {
        claimed_text_is_only_an_error_or_the_set_hostname(&text);
    }
}

/// V12: `tool:NAME` reverted to the ordinary allowance grammar the moment the
/// `tool:` claim was removed (ADR-0075's breaking change).
///
/// The three outcomes are fixed by the grammar's own adapters, not by this
/// module: a non-numeric name fails as a malformed port, a numeric port is the
/// literal hostname `tool`, and the `tool://` scheme is still refused.
#[test]
fn tool_names_are_no_longer_claimed_so_the_grammar_decides() {
    for text in ["tool:codex", "tool:fetcher", "tool:"] {
        let error = AllowanceEntry::parse(text).unwrap_err();
        assert_eq!(
            error,
            EntryError::Allowance(AllowanceError::MalformedPort),
            "{text}"
        );
        assert_eq!(error.to_string(), "port must be a decimal number 1-65535");
    }
    for (port, expected) in [
        ("tool:443", "tcp://tool:443"),
        ("tool:8443", "tcp://tool:8443"),
        ("TOOL:443", "tcp://tool:443"),
    ] {
        let entry = AllowanceEntry::parse(port).unwrap();
        let AllowanceEntry::Literal(allowance) = &entry else {
            panic!("{port} was claimed as a reference")
        };
        assert_eq!(allowance.to_string(), expected);
    }
    assert_eq!(
        AllowanceEntry::parse("tool://x.example"),
        Err(EntryError::Allowance(AllowanceError::UnsupportedScheme))
    );
    for refused in ["tool:0", "tool:53", "tool:853", "tool:65536", "tool:000443"] {
        assert!(
            matches!(
                AllowanceEntry::parse(refused),
                Err(EntryError::Allowance(_))
            ),
            "{refused} must be refused by the allowance grammar"
        );
    }
}

/// A37's `expand` contract, restated from the outside: an authorized tool's own
/// requests become hostname allowances pinned to their declared ports, and 443
/// stays explicit rather than becoming a bare name.
#[test]
fn expansion_is_port_pinned() {
    let requests =
        NetworkRequests::parse(&["b.example".to_owned(), "a.example:8443".to_owned()]).unwrap();
    let expanded = expand(&requests).expect("declared requests expand");
    let rendered: Vec<String> = expanded.iter().map(ToString::to_string).collect();
    assert_eq!(
        rendered,
        vec!["tcp://a.example:8443", "tcp://b.example:443"],
        "request order is the sorted request set, and 443 stays explicit"
    );
    for allowance in &expanded {
        assert!(
            matches!(allowance, Allowance::Hostname(_)),
            "an expansion must be a hostname allowance: {allowance}"
        );
        assert!(allowance.to_string().starts_with("tcp://"), "{allowance}");
    }
    assert_eq!(expand(&NetworkRequests::parse(&[]).unwrap()).unwrap(), []);
}

/// A21: dedupe by canonical value, and an allowance granted both directly and
/// through a reference is one entry attributed to both.
#[test]
fn resolve_dedupes_and_attributes() {
    let tools = test_support::user_namespace(
        Path::new(USER_FILE),
        &[],
        Some("corp = [\"10.0.0.1\", \"10.0.0.2\"]\n"),
    );
    let resolved = resolve_ok(&["set:corp", "set:corp", "10.0.0.1"], Some(&tools));
    let rendered: Vec<String> = resolved.allowances().map(ToString::to_string).collect();
    assert_eq!(rendered, vec!["10.0.0.1/32", "10.0.0.2/32"]);
    assert_eq!(
        resolved
            .references()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["set:corp"]
    );
    let allowance = Allowance::parse("10.0.0.1").unwrap();
    let origin = resolved.entry_origin(&allowance);
    assert!(origin.direct, "the literal entry granted it directly");
    assert_eq!(origin.via.len(), 1, "and via set:corp");
    assert_eq!(origin.via[0].to_string(), "set:corp");
}

/// #521: the allowance index matches the entries it was built from and never
/// changes first-occurrence order.
fn assert_entry_index_matches_entries(resolved: &ResolvedAllowances) {
    assert_eq!(resolved.entry_index.len(), resolved.entries.len());
    for (slot, entry) in resolved.entries.iter().enumerate() {
        assert_eq!(
            resolved.entry_index.get(&entry.allowance),
            Some(&slot),
            "entry {slot} ({}) is missing or points elsewhere",
            entry.allowance
        );
    }
}

/// #521: duplicates through a reference and a literal still collapse into one
/// entry in first-occurrence order, and the index points at each surviving row.
#[test]
fn allowance_index_preserves_first_occurrence_order() {
    let tools = test_support::user_namespace(
        Path::new(USER_FILE),
        &[],
        Some(
            "a = [\"10.0.0.1\", \"10.0.0.2\"]\n\
             b = [\"10.0.0.2\", \"10.0.0.3\"]\n",
        ),
    );
    let resolved = resolve_ok(
        &["set:a", "10.0.0.9", "set:b", "set:a", "10.0.0.1"],
        Some(&tools),
    );
    assert_eq!(
        resolved
            .allowances()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.0.0.1/32", "10.0.0.2/32", "10.0.0.9/32", "10.0.0.3/32"]
    );
    assert_entry_index_matches_entries(&resolved);
}

/// #521: `extend_from` merges through the same allowance index, remaps each
/// incoming reference to its merged row, and keeps first-occurrence order.
#[test]
fn extend_from_merges_allowances_and_remaps_via() {
    let home = test_support::user_namespace(
        Path::new(USER_FILE),
        &[],
        Some("corp = [\"10.0.0.1\", \"10.0.0.2\"]\n"),
    );
    let repo = test_support::user_namespace(
        Path::new("/home/u/repo/config.toml"),
        &[],
        Some("corp = [\"10.0.0.2\"]\n"),
    );
    let mut merged = resolve_ok(&["set:corp", "10.0.0.9"], Some(&home));
    merged.extend_from(&resolve_ok(&["1.1.1.1", "set:corp"], Some(&repo)));
    assert_eq!(
        merged
            .allowances()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.0.0.1/32", "10.0.0.2/32", "10.0.0.9/32", "1.1.1.1/32"]
    );
    assert_entry_index_matches_entries(&merged);

    let shared = Allowance::parse("10.0.0.2").unwrap();
    let origin = merged.entry_origin(&shared);
    assert!(!origin.direct, "neither set granted it as a literal");
    assert_eq!(origin.via.len(), 2, "one row per file's set:corp");
    assert_ne!(origin.via[0].identity(), origin.via[1].identity());

    let added = Allowance::parse("1.1.1.1").unwrap();
    let origin = merged.entry_origin(&added);
    assert!(origin.direct);
    assert!(origin.via.is_empty());
}

/// G10: identity is `(resolved file, exact name)`, so two spellings that reach
/// one file are one row — while the same name in another file is a second.
///
/// This is the row `egress-reference-identity-compares-spelling` fails: a key
/// built from the written text would fold nothing here and would print the second
/// spelling as a second reference.
#[test]
fn bare_and_qualified_spellings_of_one_set_fold() {
    let home =
        test_support::user_namespace(Path::new(USER_FILE), &[], Some("corp = [\"10.0.0.1\"]\n"));
    let both = test_support::resolve_ok(&["set:corp", "set:home:corp"], Some(&home));
    assert_eq!(
        both.references()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["set:corp"],
        "one identity, and the first spelling is the one it renders"
    );
    assert_eq!(
        both.references()
            .next()
            .expect("one row")
            .authors()
            .iter()
            .map(|(_, spelling)| spelling.to_string())
            .collect::<Vec<_>>(),
        ["set:corp", "set:home:corp"],
        "both spellings are kept as provenance"
    );
    assert_eq!(
        both.allowances()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.0.0.1/32"],
        "and the allowance is granted once"
    );

    // The same name in another file is a second identity, never a fold.
    let repo = test_support::user_namespace(
        Path::new("/home/u/repo/config.toml"),
        &[],
        Some("corp = [\"10.0.0.2\"]\n"),
    );
    let mut merged = both.clone();
    merged.extend_from(&test_support::resolve_ok(&["set:corp"], Some(&repo)));
    assert_eq!(
        merged
            .references()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["set:corp", "set:corp"],
        "two files, two rows"
    );
    assert_eq!(
        merged
            .allowances()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.0.0.1/32", "10.0.0.2/32"]
    );
}

/// A45 and R23: a repeated reference is applied once, and the count that proves
/// it is not part of the value.
#[test]
fn repeated_references_apply_once() {
    let tools = test_support::user_namespace(
        Path::new(USER_FILE),
        &[],
        Some("s = [\"10.0.0.1\", \"10.0.0.2\", \"10.0.0.3\"]\n"),
    );
    let repeated = resolve_ok(&["set:s", "set:s", "10.0.0.9", "set:s"], Some(&tools));
    let once = resolve_ok(&["set:s", "10.0.0.9"], Some(&tools));
    assert_eq!(repeated.insertions, 4);
    assert_eq!(
        once, repeated,
        "the repeats granted nothing the first did not"
    );
    assert_eq!(repeated.references().len(), 1);
    assert_eq!(
        repeated
            .references()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["set:s"]
    );
    assert_eq!(
        repeated
            .allowances()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32", "10.0.0.9/32"]
    );
}

/// A31's set lookup and R24: a declared set resolves to its compiled closure,
/// and `doctor`'s expansion view is that same closure.
#[test]
fn a_declared_set_resolves_to_its_closure() {
    let tools = test_support::user_namespace(
        Path::new(USER_FILE),
        &[],
        Some("corp = [\"10.0.0.5\", \"10.0.0.5/32\"]\n"),
    );
    let resolved = resolve_ok(&["set:corp"], Some(&tools));
    assert_eq!(
        resolved
            .allowances()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["10.0.0.5/32"]
    );
    assert_eq!(
        resolved
            .expansions()
            .map(|(reference, expansion)| (
                reference.to_string(),
                expansion
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            ))
            .collect::<Vec<_>>(),
        [("set:corp".to_owned(), vec!["10.0.0.5/32".to_owned()])]
    );
}

/// A31's unit half, R22: each failure keeps its position and its fixed sentence.
#[test]
fn set_resolution_errors_and_precedence() {
    let parse = |text: &str| AllowanceEntry::parse(text).unwrap();
    const SENTINEL: &str = "SENTINEL7";
    // R22 (inverted in #738, G13): a call with no file behind it has no scope,
    // so the reference is unknown rather than "no user config file was found".
    let failure = resolve(vec![parse("set:corp")], None).unwrap_err();
    assert_eq!(failure.index, 0);
    assert_eq!(
        failure.error.to_string(),
        "no file this project reads declares an egress set of that name"
    );
    // A namespace with no `[egress_sets]` declares no set, so a well-formed name
    // is unknown; the position is the entry's, and the name is never echoed.
    let tools = test_support::user_namespace(Path::new(USER_FILE), &[], None);
    let failure = resolve(
        vec![parse("10.0.0.5"), parse(&format!("set:{SENTINEL}"))],
        test_support::scope_of(Some(&tools)),
    )
    .unwrap_err();
    assert_eq!(failure.index, 1);
    assert_eq!(
        failure.error.to_string(),
        "no file this project reads declares an egress set of that name"
    );
    assert!(!failure.error.to_string().contains(SENTINEL));
}

/// An untrusted file refuses the reference for the file, before it looks the
/// name up, and the sentence names `[egress_sets]` — the only table a `set:`
/// reference reads since #735.
#[test]
fn a_set_reference_is_refused_for_an_untrusted_file() {
    const SENTINEL: &str = "SENTINEL7";
    let trust = ReferenceTrust::for_test_untrusted(
        Path::new(USER_FILE),
        crate::config_authority::Measurement::Refused(
            crate::config_authority::AuthorityRefusal::ThroughSymlink,
        ),
    );
    let declarations: toml::Table = format!("{SENTINEL} = [\"10.0.0.1\"]")
        .parse()
        .expect("test TOML");
    let parsed = parse_egress_sets(
        &toml::Value::Table(declarations),
        crate::config_sets::reference::ReferencePolicy::SameFile,
    )
    .expect("a literal-only set compiles");
    let namespace = EgressNamespace::new(trust, Some(parsed)).expect("literal-only set");

    let failure = resolve(
        vec![AllowanceEntry::parse(&format!("set:{SENTINEL}")).unwrap()],
        test_support::scope_of(Some(&namespace)),
    )
    .unwrap_err();
    assert_eq!(failure.index, 0);
    assert!(matches!(failure.error, EntryError::Scope(_)), "{failure:?}");
    // The declared set exists, so only the verdict can refuse this entry.
    assert_eq!(
        failure.error.to_string(),
        format!(
            "config: \"{USER_FILE}\": an egress reference requires config.toml to be a regular \
             file, but it is reached through a symbolic link; its target may be writable by a \
             guest or project, so review the [egress_sets] table before trusting the file \
             (a symlinked config without an egress reference still works)"
        )
    );
    assert!(!failure.error.to_string().contains(SENTINEL));
}

/// Tokens a re-parsing resolver must not reach: the merged catalog, a catalogue
/// entry, the direct hostname constructor, and a socket API.
///
/// One entry per obligation, so a violation names the specific reach and the
/// self-test below exercises every entry independently. A single `std::net` case
/// once hid a removed direct-constructor ban for three review rounds.
const FORBIDDEN: [&str; 10] = [
    "LaunchCatalog",
    "ResolvedTools",
    "CatalogEntry",
    "HostnameAllowance::from_target",
    ".from_target(",
    "std::net",
    "TcpStream",
    "UdpSocket",
    "to_socket_addrs",
    "lookup_host",
];

/// The same ten obligations, written out again, independently of [`FORBIDDEN`].
///
/// An oracle that *is* the list moves with it: deleting an entry would leave the
/// self-test looping over what is left and passing, which is how removing the
/// direct-constructor ban stayed invisible. This list is what makes such a
/// deletion a red test.
const OBLIGATIONS: [&str; 10] = [
    "LaunchCatalog",
    "ResolvedTools",
    "CatalogEntry",
    "HostnameAllowance::from_target",
    ".from_target(",
    "std::net",
    "TcpStream",
    "UdpSocket",
    "to_socket_addrs",
    "lookup_host",
];

/// Every [`FORBIDDEN`] token appearing on a line of `source` that is not a
/// leading `//` comment.
///
/// The `//` exemption exists so the production module's own documentation can
/// name what the file must not do; rustfmt keeps a doc comment on its own lines,
/// so prose stays on lines this skips. That is the only exemption.
fn forbidden_violations(source: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (index, line) in source.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for forbidden in FORBIDDEN {
            if line.contains(forbidden) {
                violations.push(format!(
                    "line {}: production code reaches `{forbidden}`; a reference must not",
                    index + 1
                ));
            }
        }
    }
    violations
}

/// The obligation specific to the egress policy (#511 R29, #882): the leaf adapter
/// classifies an entry by delegating to `AllowanceEntry::parse_in_file` exactly
/// once and never mints an allowance of its own.
///
/// A filename-scoped rule rather than a shared one, because `Allowance::parse(` is
/// *how* the entry side re-enters the grammar (`fn expand`), so the same token
/// means opposite things in the same file. The check is therefore a *region*: the
/// text between `impl LeafPolicy for EgressPolicy {` and its closing brace.
const SET_DELEGATION: &str = "AllowanceEntry::parse_in_file(input.text, input.policy)";

/// The text of `impl LeafPolicy for EgressPolicy {` through the next line that is
/// exactly `}` in column 0 — how rustfmt formats a top-level item's closing
/// brace.
fn policy_region(source: &str) -> Option<&str> {
    let start = source.find("impl LeafPolicy for EgressPolicy {")?;
    let rest = &source[start..];
    let mut end = 0usize;
    for line in rest.split_inclusive('\n') {
        end += line.len();
        if line.trim_end() == "}" {
            return Some(&rest[..end]);
        }
    }
    None
}

/// The policy region's obligations: exactly one delegated entry parse, and no
/// direct minting.
fn policy_violations(source: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let Some(region) = policy_region(source) else {
        return vec![
            "the `impl LeafPolicy for EgressPolicy` region could not be delimited: no such impl or \
             no closing brace on its own line"
                .to_owned(),
        ];
    };
    let delegations = region.matches(SET_DELEGATION).count();
    if delegations != 1 {
        violations.push(format!(
            "the egress policy delegates entry parsing {delegations} times; the one policy call is \
             `{SET_DELEGATION}`"
        ));
    }
    for (index, line) in region.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        if line.contains("Allowance::parse(") {
            violations.push(format!(
                "line {index}: the egress policy mints an allowance directly; it may only forward \
                 what `AllowanceEntry::parse_in_file` classified"
            ));
        }
    }
    violations
}

/// The text of the first `fn expand(` in `source`, through the next line that is
/// exactly `}` in column 0 — how rustfmt formats a top-level item's closing
/// brace.
fn expand_region(source: &str) -> Option<&str> {
    let start = source.find("fn expand(")?;
    let rest = &source[start..];
    let mut end = 0usize;
    for line in rest.split_inclusive('\n') {
        end += line.len();
        if line.trim_end() == "}" {
            return Some(&rest[..end]);
        }
    }
    None
}

/// A37's obligations about the production file: the resolver is still here, its
/// expansion still re-enters the proved grammar, and the egress policy still
/// delegates entry parsing exactly once.
fn seam_violations(source: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for required in ["fn resolve(", "fn expand("] {
        if !source.contains(required) {
            violations.push(format!("the production file lost `{required}`"));
        }
    }
    match expand_region(source) {
        Some(region) if !region.contains("Allowance::parse(") => violations.push(
            "`fn expand` no longer re-enters `Allowance::parse(` (R7)".to_owned(),
        ),
        Some(_) => {}
        None => violations.push(
            "`fn expand`'s body could not be delimited: no `fn expand(` or no closing brace on its own line".to_owned(),
        ),
    }
    violations
}

/// Every A37 check over the whole production file.
fn production_violations(source: &str) -> Vec<String> {
    let mut violations = forbidden_violations(source);
    violations.extend(seam_violations(source));
    violations.extend(policy_violations(source));
    violations
}

/// A37: the resolver really is here, and it really does re-enter the grammar
/// rather than reach for a catalog, a catalogue entry, or a socket.
#[test]
fn the_resolver_reparses_and_never_reads_a_catalog() {
    let violations = production_violations(include_str!("../egress_reference.rs"));
    assert!(
        violations.is_empty(),
        "the A37 check found violations: {violations:?}"
    );
}

/// A37, as amended: the egress policy's own source region delegates entry parsing
/// once and never mints an allowance.
#[test]
fn the_egress_policy_delegates_entry_parsing_once() {
    let source = include_str!("../egress_reference.rs");
    let region = policy_region(source).expect("the policy impl is a delimited top-level item");
    assert_eq!(
        region.matches(SET_DELEGATION).count(),
        1,
        "the policy region's one policy call moved or multiplied"
    );
    assert!(!region.contains("Allowance::parse("), "{region}");
    let violations = policy_violations(source);
    assert!(
        violations.is_empty(),
        "the A37 policy-region check found violations: {violations:?}"
    );
}

/// The A37 guard is only a guard if it rejects the edits it exists to reject,
/// so each obligation gets its own case over a synthetic source string; the file
/// on disk is never edited.
#[test]
fn the_tripwire_rejects_forbidden_edits_to_production() {
    assert_eq!(
        &FORBIDDEN[..],
        &OBLIGATIONS[..],
        "the forbidden list lost, gained or swapped an obligation"
    );

    // Every forbidden token, independently: a code line is flagged, the same
    // text as a leading `//` comment is not, and the same text after code is a
    // violation rather than prose.
    for forbidden in OBLIGATIONS {
        let code = format!("    let _ = {forbidden};\n");
        let flagged = forbidden_violations(&code);
        assert_eq!(
            flagged.len(),
            1,
            "`{forbidden}` was not flagged: {flagged:?}"
        );
        assert!(flagged[0].contains(forbidden), "{flagged:?}");
        let comment = format!("    // production must not reach {forbidden}\n");
        assert!(
            forbidden_violations(&comment).is_empty(),
            "`{forbidden}` was flagged inside a leading comment"
        );
        let trailing = format!("    let _ = 1; // {forbidden}\n");
        assert_eq!(
            forbidden_violations(&trailing).len(),
            1,
            "a trailing comment is not the leading-comment exemption"
        );
    }

    // The expansion seam. A synthetic function is found and holds the call; a
    // replaced call, an absent function and an undelimitable body are each a
    // violation.
    let seam = "fn resolve() {}\nfn expand(requests: &NetworkRequests) {\n    let _ = Allowance::parse(&text);\n}\n";
    let rejected = |violations: Vec<String>, needle: &str| {
        assert!(
            violations
                .iter()
                .any(|violation| violation.contains(needle)),
            "the check missed `{needle}`: {violations:?}"
        );
    };
    rejected(
        seam_violations(&seam.replace("Allowance::parse(", "H::from_target(")),
        "no longer re-enters",
    );
    rejected(
        seam_violations(&seam.replace("fn expand(", "fn expansion(")),
        "lost `fn expand(`",
    );
    rejected(
        seam_violations(&seam.replace("fn resolve(", "fn resolution(")),
        "lost `fn resolve(`",
    );
    rejected(
        seam_violations("fn resolve() {}\nfn expand() {\n    let _ = Allowance::parse(&text);\n"),
        "could not be delimited",
    );

    // The policy region, independently: one delegation, no direct mint, and a
    // region that can always be delimited.
    let policy = format!(
        "impl LeafPolicy for EgressPolicy {{\n    fn parse_entry() {{\n        let _ = {SET_DELEGATION};\n    }}\n}}\n"
    );
    assert!(
        policy_violations(&policy).is_empty(),
        "the unmutated policy must pass: {:?}",
        policy_violations(&policy)
    );
    rejected(
        policy_violations(&policy.replace(SET_DELEGATION, "AllowanceEntry::parse(text)")),
        "delegates entry parsing 0 times",
    );
    let doubled = policy.replace(
        SET_DELEGATION,
        &format!("{SET_DELEGATION};\n        let _ = {SET_DELEGATION}"),
    );
    rejected(
        policy_violations(&doubled),
        "delegates entry parsing 2 times",
    );
    rejected(
        policy_violations(&policy.replace(
            "let _ = AllowanceEntry::parse_in_file(input.text, input.policy);",
            "let _ = Allowance::parse(input.text);",
        )),
        "mints an allowance directly",
    );
    rejected(
        policy_violations("impl LeafPolicy for EgressPolicy {\n"),
        "could not be delimited",
    );

    // And the file that ships passes every check.
    assert!(
        production_violations(include_str!("../egress_reference.rs")).is_empty(),
        "the production file itself must pass"
    );
}

/// `render_list` is the one list grammar the diagnostics share.
#[test]
fn render_list_matches_the_shared_grammar() {
    // Every entry through the real resolver, so the labels are the ones a view
    // builds rather than a hand-made pair.
    let resolved = test_support::resolve_ok(
        &["set:a", "set:b", "set:c", "set:d"],
        Some(&test_support::user_namespace(
            Path::new(USER_FILE),
            &[],
            Some(
                "a = [\"10.0.0.1\"]\nb = [\"10.0.0.2\"]\nc = [\"10.0.0.3\"]\nd = [\"10.0.0.4\"]\n",
            ),
        )),
    );
    let references: Vec<&_> = resolved.references().collect();
    let labels = crate::egress_reference::ReferenceLabels::new(references.iter().copied());
    for (count, expected) in [
        (0usize, ""),
        (1, "set:a"),
        (2, "set:a and set:b"),
        (3, "set:a, set:b and set:c"),
        (4, "set:a, set:b, set:c and set:d"),
    ] {
        let borrowed: Vec<&_> = references[..count].to_vec();
        assert_eq!(render_list(&labels, &borrowed), expected);
    }
}

// ---------------------------------------------------------------------------
// The egress namespace's own tests, moved with the adapter (#882)
// ---------------------------------------------------------------------------

/// One `[egress_sets]` body as a TOML table, i.e. what `RawConfig`'s untyped field
/// holds.
fn table(text: &str) -> toml::Value {
    let table: toml::Table = text.parse().expect("test body is TOML");
    toml::Value::Table(table)
}

fn parsed_egress_table(text: &str) -> Result<Parsed<EgressPolicy>, EgressSetError> {
    parse_egress_sets(
        &table(text),
        crate::config_sets::reference::ReferencePolicy::SameFile,
    )
}

/// The parse result with its table dropped, so a refusal can be compared without
/// asking the engine's parse output for value equality.
fn parsed_egress(text: &str) -> Result<(), EgressSetError> {
    parsed_egress_table(text).map(|_| ())
}

/// Compile one body through the production constructor: a declared file's
/// namespace, with its own fresh counter.
fn compiled_egress(text: &str) -> Result<EgressNamespace, EgressSetError> {
    EgressNamespace::declared(Path::new(USER_FILE), Some(parsed_egress_table(text)?))
}

fn egress_sets(text: &str) -> EgressNamespace {
    compiled_egress(text).unwrap_or_else(|error| panic!("fixture must compile: {error}"))
}

fn rendered_egress(sets: &EgressNamespace, name: &str) -> Vec<String> {
    use crate::config_sets::scope::SetTable as _;
    sets.closure(name)
        .expect("the closure the fixture declares")
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// A set of `count` distinct address literals, the width the budget tests need.
fn literals(count: usize) -> String {
    (0..count)
        .map(|i| format!("\"10.0.{}.{}\"", i / 256, i % 256))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A14: every top-level field name is refused as a set name, by name and at the
/// position TOML gave it.
#[test]
fn top_level_keys_are_reserved_set_names() {
    for field in crate::config::TOP_LEVEL_FIELDS {
        let error = parsed_egress(&format!("{field} = []")).unwrap_err();
        assert_eq!(
            error,
            EgressSetError::TopLevelKey {
                definition: 0,
                key: field,
            },
            "{field}"
        );
        assert_eq!(
            error.to_string(),
            format!(
                "egress_sets[0]: {field} is not an egress set; a top-level {field} must be written \
                 before the first table header (keys after [egress_sets] belong to it)"
            )
        );
    }
    // Numbering follows the sorted key order, so a reserved key is named at the
    // position a reader counting sorted definitions would find it in.
    let error = parsed_egress("network = []\ntools = []\na = []").unwrap_err();
    assert_eq!(
        error,
        EgressSetError::TopLevelKey {
            definition: 1,
            key: "network",
        }
    );
    // The same sort decides which definition's *value* a schema error names.
    assert_eq!(
        parsed_egress("z = 7\na = []"),
        Err(EgressSetError::NotArray { definition: 1 })
    );
    // Every name is checked before any value.
    assert_eq!(
        parsed_egress("a = 7\n\"z bad\" = []"),
        Err(EgressSetError::Name { definition: 1 })
    );
}

/// R11: reservation is exactly the six top-level field names, nothing more. A key
/// of `[network]` is an ordinary set name.
#[test]
fn network_setting_keys_are_ordinary_set_names() {
    for key in crate::user_network::SETTINGS {
        let sets = egress_sets(&format!("{key} = [\"10.0.0.5\"]"));
        assert_eq!(rendered_egress(&sets, key), ["10.0.0.5/32"], "{key}");
    }
}

/// A14: an invalid key is refused by its numeric position, and the sentence
/// carries no byte of it.
#[test]
fn invalid_set_names_are_numeric_and_value_free() {
    const SENTINEL: &str = "SENTINEL7";
    for key in [
        "\"\"",
        "\"-x\"",
        "\".x\"",
        "\"a/b\"",
        "\"a b\"",
        "\"a:b\"",
        "\"caf\u{e9}\"",
        "\"\\u001bSENTINEL7\"",
        "\"..\"",
    ] {
        let error = parsed_egress(&format!("{key} = []")).unwrap_err();
        assert!(
            matches!(error, EgressSetError::Name { .. }),
            "{key}: {error:?}"
        );
        let text = error.to_string();
        assert_eq!(
            text,
            "egress_sets: definition 0 has an invalid name; an egress-set name is one or more \
             ASCII characters: [A-Za-z0-9_] first, then [A-Za-z0-9_.-]",
            "{key}"
        );
        assert!(!text.contains(SENTINEL), "{text}");
    }
    // A numeric name is a name, not a malformed one.
    let sets = egress_sets("8443 = [\"10.0.0.1\"]\n0 = []");
    assert_eq!(rendered_egress(&sets, "8443"), ["10.0.0.1/32"]);
    assert!(rendered_egress(&sets, "0").is_empty());
}

/// A16: schema errors and entry errors are named by their site, in the order
/// within one definition that the loader promises.
#[test]
fn schema_and_entry_errors_are_named_by_site() {
    assert!(parsed_egress("").is_ok());
    assert_eq!(
        parse_egress_sets(
            &toml::Value::Integer(7),
            crate::config_sets::reference::ReferencePolicy::SameFile,
        )
        .map(|_| ()),
        Err(EgressSetError::NotTable)
    );
    assert_eq!(
        EgressSetError::NotTable.to_string(),
        "egress_sets: must be a table of named arrays of egress allowances and references"
    );
    assert_eq!(
        parsed_egress("a = \"10.0.0.1\""),
        Err(EgressSetError::NotArray { definition: 0 })
    );
    assert_eq!(
        EgressSetError::NotArray { definition: 0 }.to_string(),
        "egress_sets[0]: must be an array of strings"
    );
    assert_eq!(
        parsed_egress("a = [7]"),
        Err(EgressSetError::NotString {
            definition: 0,
            index: 0,
        })
    );
    assert_eq!(
        EgressSetError::NotString {
            definition: 0,
            index: 0
        }
        .to_string(),
        "egress_sets[0][0]: must be a string"
    );
    // The entry's own error, rendered by the entry's own `Display`.
    let error = parsed_egress("a = [\"10.0.0.1\", \"not an allowance\"]").unwrap_err();
    assert_eq!(
        error,
        EgressSetError::Entry {
            definition: 0,
            index: 1,
            error: EntryError::Allowance(crate::egress_grammar::AllowanceError::MalformedAddress),
        }
    );
    // Not-a-string wins over the entry syntax of a later entry, and the shape of
    // the *definition* wins over both.
    assert_eq!(
        parsed_egress("a = [\"bad entry\", 7]"),
        Err(EgressSetError::Entry {
            definition: 0,
            index: 0,
            error: EntryError::Allowance(crate::egress_grammar::AllowanceError::MalformedAddress),
        })
    );
    assert_eq!(
        parsed_egress("a = 7\nb = [\"bad entry\"]"),
        Err(EgressSetError::NotArray { definition: 0 })
    );
}

/// A17, the chain itself: `a -> b -> c` in reverse declaration order, and the
/// work its compilation costs.
#[test]
fn a_nested_chain_resolves_forward() {
    let sets = egress_sets(
        "a = [\"set:b\", \"10.0.0.1\"]\nb = [\"set:c\", \"10.0.0.2\"]\nc = [\"10.0.0.3\"]",
    );
    assert_eq!(
        rendered_egress(&sets, "a"),
        ["10.0.0.3/32", "10.0.0.2/32", "10.0.0.1/32"],
        "a child's closure is iterated in its own first-seen order"
    );
    // Work: c 1, b 1 + 1, a 1 + 2 = 6. Each set charges its own entries and its
    // child's closure, never the whole graph.
    assert_eq!(sets.work(), 6);
}

#[test]
fn unknown_set_is_named_by_site() {
    let error = parsed_egress("a = [\"10.0.0.1\"]\nb = [\"10.0.0.2\", \"set:nope\"]").unwrap_err();
    assert_eq!(
        error,
        EgressSetError::Entry {
            definition: 1,
            index: 1,
            error: EntryError::Scope(Box::new(
                crate::config_sets::scope::SetScopeError::Unknown {
                    key: crate::config_sets::scope::SetKey::Egress,
                    reference: crate::config_sets::reference::SetReference::parse_body("nope")
                        .expect("a bare name"),
                }
            )),
        }
    );
    assert_eq!(
        error.to_string(),
        "egress_sets[1][1]: no file this project reads declares an egress set of that name"
    );
}

/// A18: every cycle is refused, at the entry that closes it, whether or not
/// anything references the component it sits in.
#[test]
fn cycles_are_refused_by_site() {
    // A self-reference at [0][0].
    assert_eq!(
        parsed_egress("a = [\"set:a\"]"),
        Err(EgressSetError::Cycle {
            definition: 0,
            index: 0,
        })
    );
    // `a <-> b`, closed by `b`'s first entry.
    assert_eq!(
        parsed_egress("a = [\"set:b\"]\nb = [\"set:a\"]"),
        Err(EgressSetError::Cycle {
            definition: 1,
            index: 0,
        })
    );
    // A cycle inside an unreferenced component, in the last-sorted definition: it
    // is still a root, so it is still walked.
    assert_eq!(
        parsed_egress("a = [\"10.0.0.1\"]\nzz = [\"set:zz\"]"),
        Err(EgressSetError::Cycle {
            definition: 1,
            index: 0,
        })
    );
    let error = parsed_egress("a = [\"set:b\"]\nb = [\"set:a\"]").unwrap_err();
    assert_eq!(
        error.to_string(),
        "egress_sets[1][0]: egress-set reference cycle"
    );
    // A diamond is not a cycle: shared structure is what `Skip` means.
    let sets = egress_sets("a = [\"set:c\"]\nb = [\"set:c\"]\nc = [\"10.0.0.1\"]");
    assert_eq!(rendered_egress(&sets, "a"), ["10.0.0.1/32"]);
    assert_eq!(rendered_egress(&sets, "b"), ["10.0.0.1/32"]);
}

/// A19: a 10,000-set chain walks on a 2 MiB stack.
///
/// The edges point **forward**, so the first root in sorted order descends all
/// 10,000 sets before it reaches the literal: the walk's own stack reaches depth
/// 10,000 here. That is what this exercises — depth.
#[test]
fn a_long_chain_loads() {
    const DEPTH: usize = 10_000;
    let mut body = String::new();
    for i in 0..DEPTH - 1 {
        body.push_str(&format!("s{i:05} = [\"set:s{:05}\"]\n", i + 1));
    }
    body.push_str(&format!("s{:05} = [\"10.0.0.1\"]\n", DEPTH - 1));
    let sets = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            let sets = egress_sets(&body);
            assert_eq!(sets.work(), DEPTH, "one visit per link in the chain");
            rendered_egress(&sets, "s00000")
        })
        .unwrap()
        .join()
        .expect("the walk must not overflow a 2 MiB stack");
    assert_eq!(sets, ["10.0.0.1/32"]);
}

/// A20: every declaration is compiled, unused ones included, so a bad entry
/// inside a set nothing references still fails the load.
#[test]
fn unused_sets_are_compiled() {
    let error = compiled_egress("a = [\"10.0.0.1\"]\nb = []\nzz = [\"tool:nope\"]").unwrap_err();
    assert_eq!(
        error.to_string(),
        "egress_sets[2][0]: port must be a decimal number 1-65535"
    );
    // The same entry with a number instead of a name: `tool` is then an ordinary
    // hostname, so the unused set compiles and grants nothing.
    let sets = egress_sets("a = [\"10.0.0.1\"]\nb = []\nzz = [\"tool:443\"]");
    assert_eq!(rendered_egress(&sets, "a"), ["10.0.0.1/32"]);
    assert!(rendered_egress(&sets, "b").is_empty());
    assert_eq!(rendered_egress(&sets, "zz"), ["tcp://tool:443"]);
}

/// A23: the budget predicate against a table.
#[test]
fn expansion_work_allowed_matches_the_table() {
    use crate::config_sets::{MAX_EGRESS_SET_EXPANSION_WORK, egress_set_expansion_work_allowed};
    for (used, allowed) in [
        (0usize, true),
        (1, true),
        (65_535, true),
        (65_536, false),
        (65_537, false),
        (usize::MAX, false),
    ] {
        assert_eq!(
            egress_set_expansion_work_allowed(used),
            allowed,
            "work {used}"
        );
    }
    assert_eq!(MAX_EGRESS_SET_EXPANSION_WORK, 65_536);
}

/// A22(i): the literal boundary is exactly 65,536 visits, and the visit after it
/// is refused with the fixed sentence.
#[test]
fn egress_set_expansion_work_boundary() {
    let mut body = format!("a = [{}]\n", literals(256));
    // 255 children of 256 allowances each: 256 + 255 * 256 = 65,536.
    for i in 0..255 {
        body.push_str(&format!("b{i:03} = [\"set:a\"]\n"));
    }
    let sets = egress_sets(&body);
    assert_eq!(sets.work(), 65_536);
    assert_eq!(rendered_egress(&sets, "b254").len(), 256);

    // One literal more, in the last-sorted definition, is the 65,537th visit.
    body.push_str("c = [\"10.9.9.9\"]\n");
    assert_eq!(
        compiled_egress(&body),
        Err(EgressSetError::ExpansionWorkLimit)
    );
    assert_eq!(
        compiled_egress(&body).unwrap_err().to_string(),
        "egress_sets: expansion work exceeds limit of 65536 allowance visits"
    );
}

/// A22(ii): a child's closure is charged per allowance, so the budget can be
/// straddled by one entry of ten.
#[test]
fn egress_set_expansion_work_child_straddles_the_budget() {
    // One charge per candidate allowance: 256 for `a`, 253 children folding all
    // 256 of `a`'s, 492 for `c`, and `z` folding `w`'s ten — exactly 65,536.
    let mut body = format!("a = [{}]\n", literals(256));
    for i in 0..253 {
        body.push_str(&format!("b{i:03} = [\"set:a\"]\n"));
    }
    body.push_str(&format!("c = [{}]\n", literals(492)));
    body.push_str(&format!("w = [{}]\n", literals(10)));
    body.push_str("z = [\"set:w\"]\n");

    let sets = egress_sets(&body);
    assert_eq!(sets.work(), 65_536);
    assert_eq!(rendered_egress(&sets, "z").len(), 10);

    // One more literal in the child exhausts the budget on the parent's fold.
    let over = body.replace(
        &format!("w = [{}]", literals(10)),
        &format!("w = [{}]", literals(11)),
    );
    assert_eq!(
        compiled_egress(&over),
        Err(EgressSetError::ExpansionWorkLimit)
    );
}

/// A24: repeats and empty fan-out are free.
#[test]
fn repeated_references_are_free_and_empty_fanout_costs_nothing() {
    let mut body = String::new();
    for i in 0..1_000 {
        body.push_str(&format!("e{i:03} = []\n"));
    }
    let children: Vec<String> = (0..1_000).map(|i| format!("\"set:e{i:03}\"")).collect();
    body.push_str(&format!("w = [{}, \"set:e000\"]\n", children.join(", ")));
    body.push_str("r = [\"10.0.0.1\"]\n");
    body.push_str("q = [\"set:r\", \"set:r\", \"set:r\"]\n");
    let sets = egress_sets(&body);
    // r 1 + q 1; the thousand empty children and every repeat cost nothing.
    assert_eq!(sets.work(), 2);
    assert_eq!(rendered_egress(&sets, "q"), ["10.0.0.1/32"]);
    assert_eq!(rendered_egress(&sets, "w"), Vec::<String>::new());
}

/// A25(i): the issue's example, with its exact closures and its exact cost.
#[test]
fn issue_example_closures() {
    let sets = egress_sets(
        "agents = [\"set:codex\", \"set:claude\", \"set:corp\"]\n\
         codex = [\"tcp://api.openai.com:443\"]\n\
         claude = [\"tcp://api.anthropic.com:443\"]\n\
         corp = [\"git.corp.example\", \"tcp://registry.corp.example:8443\", \"10.0.0.5\"]",
    );
    assert_eq!(
        rendered_egress(&sets, "corp"),
        [
            "git.corp.example",
            "tcp://registry.corp.example:8443",
            "10.0.0.5/32"
        ]
    );
    assert_eq!(
        rendered_egress(&sets, "agents"),
        [
            "tcp://api.openai.com:443",
            "tcp://api.anthropic.com:443",
            "git.corp.example",
            "tcp://registry.corp.example:8443",
            "10.0.0.5/32"
        ]
    );
    // Three `set:` references plus five literals; each reference is one visit and
    // each child's own literals are folded into the parent's closure.
    assert_eq!(sets.work(), 10);
}

/// A25(ii): dedup is by canonical allowance value, not by entry text, and the
/// first occurrence keeps its position.
#[test]
fn canonical_dedup_across_sources_keeps_first_seen_order() {
    let sets = egress_sets(
        "m = [\"API.example.com.\", \"api.example.com\", \"10.0.0.5\", \"10.0.0.5/32\", \
         \"tcp://api.example.com:443\", \"tcp://api.example.com:443\", \"set:n\"]\n\
         n = [\"tcp://api.example.com:443\", \"10.0.0.5/32\", \"b.example\"]",
    );
    assert_eq!(
        rendered_egress(&sets, "n"),
        ["tcp://api.example.com:443", "10.0.0.5/32", "b.example"]
    );
    assert_eq!(
        rendered_egress(&sets, "m"),
        [
            "api.example.com",
            "10.0.0.5/32",
            "tcp://api.example.com:443",
            "b.example"
        ]
    );
    // m's 5 literal entries + 3 from n, and the `set:n` reference itself, whose
    // own 3 literals are folded again into m.
    assert_eq!(sets.work(), 12);

    // The canonical value carries the transport and the port: the same endpoint
    // under `tcp://` and `udp://` is two allowances, and two ports of one
    // transport and endpoint are two more.
    let sets = egress_sets(
        "p = [\"tcp://10.0.0.5:443\", \"udp://10.0.0.5:443\", \
         \"tcp://api.example.com:8443\", \"tcp://api.example.com:9443\", \
         \"udp://10.0.0.5:443\"]",
    );
    assert_eq!(
        rendered_egress(&sets, "p"),
        [
            "tcp://[10.0.0.5/32]:443",
            "udp://[10.0.0.5/32]:443",
            "tcp://api.example.com:8443",
            "tcp://api.example.com:9443"
        ]
    );
    assert_eq!(sets.work(), 5);
}

/// A26(b), restated for #735: a `set:` reference is bound during *parse*, so an
/// unknown set anywhere in the file is reported before any closure is folded —
/// the budget is the only compile-stage error left, and it is reported for the
/// first definition that exceeds it.
#[test]
fn parse_errors_precede_the_budget_and_the_budget_is_first_exceeded_first() {
    let mut exhausting = format!("a = [{}]\n", literals(256));
    for i in 0..255 {
        exhausting.push_str(&format!("b{i:03} = [\"set:a\"]\n"));
    }
    exhausting.push_str("c = [\"10.9.9.9\"]\n");

    let first = format!("0bad = [\"set:nope\"]\n{exhausting}");
    let error = compiled_egress(&first).unwrap_err();
    assert_eq!(
        error.to_string(),
        "egress_sets[0][0]: no file this project reads declares an egress set of that name"
    );

    // `zbad` sorts last, but parse binds every reference before compile folds any
    // closure, so the unknown set still wins over the exhaustion `exhausting`
    // alone produces.
    let last = format!("{exhausting}zbad = [\"set:nope\"]\n");
    assert_eq!(
        compiled_egress(&last),
        Err(EgressSetError::Entry {
            definition: 257,
            index: 0,
            error: EntryError::Scope(Box::new(
                crate::config_sets::scope::SetScopeError::Unknown {
                    key: crate::config_sets::scope::SetKey::Egress,
                    reference: crate::config_sets::reference::SetReference::parse_body("nope")
                        .expect("a bare name"),
                }
            )),
        })
    );
    assert_eq!(
        compiled_egress(&exhausting),
        Err(EgressSetError::ExpansionWorkLimit)
    );
}

/// A36's unit half: no load diagnostic echoes a key, a set name or an entry.
#[test]
fn set_errors_never_echo_keys_or_entries() {
    const SENTINEL: &str = "SENTINEL7";
    let echo = |label: &str, text: &str| {
        assert!(
            !text.contains(SENTINEL),
            "{label} echoed the sentinel: {text}"
        );
    };

    // Parse phase: schema, name, entry syntax, unknown set, and a cycle whose own
    // definition name carries the sentinel.
    for (body, expected) in [
        (
            format!("\"{SENTINEL}\" = 7"),
            EgressSetError::NotArray { definition: 0 },
        ),
        (
            format!("\"\\u001b{SENTINEL}\" = []"),
            EgressSetError::Name { definition: 0 },
        ),
        (
            format!("a = [{{\"s\" = \"{SENTINEL}\"}}]"),
            EgressSetError::NotString {
                definition: 0,
                index: 0,
            },
        ),
        (
            format!("a = [\"\\u001b{SENTINEL}\"]"),
            EgressSetError::Entry {
                definition: 0,
                index: 0,
                error: EntryError::Allowance(
                    crate::egress_grammar::AllowanceError::MalformedAddress,
                ),
            },
        ),
        (
            format!("a = [\"set:{SENTINEL}\"]"),
            EgressSetError::Entry {
                definition: 0,
                index: 0,
                error: EntryError::Scope(Box::new(
                    crate::config_sets::scope::SetScopeError::Unknown {
                        key: crate::config_sets::scope::SetKey::Egress,
                        reference: crate::config_sets::reference::SetReference::parse_body(
                            SENTINEL,
                        )
                        .expect("a bare name"),
                    },
                )),
            },
        ),
        (
            format!("{SENTINEL} = [\"10.0.0.1\", \"set:{SENTINEL}\"]"),
            EgressSetError::Cycle {
                definition: 0,
                index: 1,
            },
        ),
    ] {
        let error = parsed_egress(&body).unwrap_err();
        assert_eq!(error, expected, "{body:?}");
        echo(&body, &error.to_string());
    }

    // Compile phase, which is where a name could leak: the grammar refuses the
    // text before any name is looked up, and the sentence is fixed.
    let body = format!("a = [\"tool:{SENTINEL}\"]");
    let error = compiled_egress(&body).unwrap_err();
    assert_eq!(
        error,
        EgressSetError::Entry {
            definition: 0,
            index: 0,
            error: EntryError::Allowance(crate::egress_grammar::AllowanceError::MalformedPort),
        }
    );
    echo(&body, &error.to_string());
}

/// The precedence split the two namespaces must keep (#882, spec 8): egress asks
/// qualification *before* the name, so `set:home:-x` in a sourced file is the
/// qualification refusal while the malformed name is what the project policy
/// reports. `set://x` stays a scheme error in either policy.
#[test]
fn qualification_precedes_name_validation_in_a_sourced_file() {
    use crate::config_sets::reference::ReferencePolicy;
    assert_eq!(
        AllowanceEntry::parse_in_file("set:home:-x", ReferencePolicy::SameFile),
        Err(EntryError::QualifiedInSourcedFile)
    );
    assert_eq!(
        AllowanceEntry::parse_in_file("set:home:-x", ReferencePolicy::Project),
        Err(EntryError::MalformedSetReference)
    );
    assert_eq!(
        AllowanceEntry::parse_in_file("set://x", ReferencePolicy::SameFile)
            .unwrap_err()
            .to_string(),
        Allowance::parse("set://x").unwrap_err().to_string()
    );
}
