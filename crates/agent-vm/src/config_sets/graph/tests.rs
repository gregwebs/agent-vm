//! The compiler's tests: real TOML values, real source scopes, and two test-only
//! leaf adapters.
//!
//! The adapters are deliberately not the production mount and egress types: the
//! engine is domain-blind, and these fixtures pin that from the outside. What they
//! do share with the production adapters is the shape of the decision — an opaque
//! identity per leaf, a first-occurrence ordered fold, a typed conflict, domain
//! error precedence — so a defect a real adapter would hit is reachable here: a
//! lost origin, a re-traversed diamond, a charge after the probe, a foreign leaf
//! treated as an edge.

use super::*;
use crate::config_authority::{AuthorityRefusal, Measurement, ReferenceTrust};
use crate::config_sets::scope::{Holder, HolderGate, ProjectHolder, SetChoice, SourceHolder};
use crate::config_sources::{AliasScope, DeclaredAlias, SourceAlias};
use crate::one_line::quoted_path;
use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
};

// ---------------------------------------------------------------------------
// Two leaf adapters
// ---------------------------------------------------------------------------

/// The egress-shaped adapter's typed error: which entry, in which file policy,
/// said what, and why the graph refused it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct UnionError {
    site: Site,
    policy: ReferencePolicy,
    name: Arc<str>,
    text: String,
    why: ReferenceFailure,
}

/// An allowance-set-like leaf: one opaque label, compared by value.
struct Union;

impl LeafPolicy for Union {
    const KEY: SetKey = SetKey::Egress;
    type Context<'a> = ();
    type Leaf = Arc<str>;
    type Closure = Arc<[Arc<str>]>;
    type Table = Compiled<Self::Closure>;
    type Error = UnionError;
    type Fold<'a> = (HashSet<Arc<str>>, Vec<Arc<str>>);

    fn parse_entry(_: &(), input: EntryInput<'_>) -> Result<Item<Arc<str>>, UnionError> {
        let refused = |why| UnionError {
            site: input.site,
            policy: input.policy,
            name: Arc::clone(input.name),
            text: input.text.to_owned(),
            why,
        };
        if !super::super::reference::set_reference_claim(input.text.as_bytes()) {
            return Ok(Item::Direct(Arc::from(input.text)));
        }
        let Some(body) = input.text.get(super::super::reference::SET_PREFIX_LEN..) else {
            return Err(refused(ReferenceFailure::MalformedName));
        };
        let reference =
            SetReference::parse_body(body).map_err(|_| refused(ReferenceFailure::MalformedName))?;
        // A sourced file may not write a qualified spelling (AC3).
        if reference.is_qualified() && input.policy == ReferencePolicy::SameFile {
            return Err(refused(ReferenceFailure::QualifiedInSource));
        }
        Ok(Item::Reference(reference))
    }

    fn reference_error(
        input: EntryInput<'_>,
        _: &SetReference,
        why: ReferenceFailure,
    ) -> UnionError {
        UnionError {
            site: input.site,
            policy: input.policy,
            name: Arc::clone(input.name),
            text: input.text.to_owned(),
            why,
        }
    }

    fn leaves(closure: &Arc<[Arc<str>]>) -> &[Arc<str>] {
        &closure[..]
    }

    fn fold<'a>(state: &mut Self::Fold<'a>, leaf: &'a Arc<str>) -> Result<(), UnionError> {
        if state.0.insert(Arc::clone(leaf)) {
            state.1.push(Arc::clone(leaf));
        }
        Ok(())
    }

    fn finish(state: Self::Fold<'_>) -> Arc<[Arc<str>]> {
        Arc::from(state.1)
    }
}

/// One mount-shaped leaf: a `key=value` claim, with the definition that wrote it
/// and the exact spelling of that definition's name.
#[derive(Debug, PartialEq, Eq)]
struct ClaimLeaf {
    key: String,
    value: String,
    origin: Site,
    name: Arc<str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClaimError {
    MissingEquals {
        site: Site,
        text: String,
        name: Arc<str>,
    },
    Malformed {
        site: Site,
        policy: ReferencePolicy,
        text: String,
        name: Arc<str>,
        why: ReferenceFailure,
    },
    Conflict {
        site: Site,
        first: Site,
        key: String,
    },
}

/// The mount-shaped adapter: target names are checked before qualification (the
/// domain's order), and a `key=value` pair is required for a direct leaf.
struct Claims;

impl LeafPolicy for Claims {
    const KEY: SetKey = SetKey::Mounts;
    type Context<'a> = ();
    type Leaf = Arc<ClaimLeaf>;
    type Closure = Arc<[Arc<ClaimLeaf>]>;
    type Table = Compiled<Self::Closure>;
    type Error = ClaimError;
    type Fold<'a> = (
        BTreeMap<&'a str, &'a Arc<ClaimLeaf>>,
        Vec<&'a Arc<ClaimLeaf>>,
    );

    fn parse_entry(_: &(), input: EntryInput<'_>) -> Result<Item<Arc<ClaimLeaf>>, ClaimError> {
        let malformed = |why| ClaimError::Malformed {
            site: input.site,
            policy: input.policy,
            text: input.text.to_owned(),
            name: Arc::clone(input.name),
            why,
        };
        if super::super::reference::set_reference_claim(input.text.as_bytes()) {
            let Some(body) = input.text.get(super::super::reference::SET_PREFIX_LEN..) else {
                return Err(malformed(ReferenceFailure::MalformedName));
            };
            let reference = SetReference::parse_body(body)
                .map_err(|_| malformed(ReferenceFailure::MalformedName))?;
            // The target name is the namespace's question, asked before the
            // qualification a sourced file may not write.
            if !super::super::reference::mount_set_name_bytes(reference.name().as_bytes()) {
                return Err(malformed(ReferenceFailure::MalformedName));
            }
            if reference.is_qualified() && input.policy == ReferencePolicy::SameFile {
                return Err(malformed(ReferenceFailure::QualifiedInSource));
            }
            return Ok(Item::Reference(reference));
        }
        let Some((key, value)) = input.text.split_once('=') else {
            return Err(ClaimError::MissingEquals {
                site: input.site,
                text: input.text.to_owned(),
                name: Arc::clone(input.name),
            });
        };
        Ok(Item::Direct(Arc::new(ClaimLeaf {
            key: key.to_owned(),
            value: value.to_owned(),
            origin: input.site,
            name: Arc::clone(input.name),
        })))
    }

    fn reference_error(
        input: EntryInput<'_>,
        _: &SetReference,
        why: ReferenceFailure,
    ) -> ClaimError {
        ClaimError::Malformed {
            site: input.site,
            policy: input.policy,
            text: input.text.to_owned(),
            name: Arc::clone(input.name),
            why,
        }
    }

    fn leaves(closure: &Arc<[Arc<ClaimLeaf>]>) -> &[Arc<ClaimLeaf>] {
        &closure[..]
    }

    fn fold<'a>(state: &mut Self::Fold<'a>, leaf: &'a Arc<ClaimLeaf>) -> Result<(), ClaimError> {
        match state.0.get(leaf.key.as_str()) {
            None => {
                state.0.insert(leaf.key.as_str(), leaf);
                state.1.push(leaf);
                Ok(())
            }
            // Equal values keep the first origin; only a different value is a
            // conflict, and it names both entries.
            Some(first) if first.value == leaf.value => Ok(()),
            Some(first) => Err(ClaimError::Conflict {
                site: leaf.origin,
                first: first.origin,
                key: leaf.key.clone(),
            }),
        }
    }

    fn finish(state: Self::Fold<'_>) -> Arc<[Arc<ClaimLeaf>]> {
        // The fold borrows its leaves; the closure owns the handles.
        Arc::from(state.1.into_iter().cloned().collect::<Vec<_>>())
    }
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

type EgressTable = Compiled<Arc<[Arc<str>]>>;
type MountTable = Compiled<Arc<[Arc<ClaimLeaf>]>>;

fn document(src: &str) -> toml::Value {
    toml::from_str::<toml::Value>(src).expect("a valid test document")
}

fn parsed_union(src: &str, policy: ReferencePolicy) -> Parsed<Union> {
    match parse_file_sets::<Union>(&document(src), policy, &()) {
        Ok(parsed) => parsed,
        Err(error) => panic!("{src:?} did not parse: {error:?}"),
    }
}

fn union_error(src: &str, policy: ReferencePolicy) -> GraphError<UnionError> {
    match parse_file_sets::<Union>(&document(src), policy, &()) {
        Ok(_) => panic!("{src:?} parsed"),
        Err(error) => error,
    }
}

fn parsed_claims(src: &str, policy: ReferencePolicy) -> Parsed<Claims> {
    match parse_file_sets::<Claims>(&document(src), policy, &()) {
        Ok(parsed) => parsed,
        Err(error) => panic!("{src:?} did not parse: {error:?}"),
    }
}

fn claims_error(src: &str, policy: ReferencePolicy) -> GraphError<ClaimError> {
    match parse_file_sets::<Claims>(&document(src), policy, &()) {
        Ok(_) => panic!("{src:?} parsed"),
        Err(error) => error,
    }
}

/// A sourced egress file compiled with no scope, which is what a read source is.
fn egress_file(src: &str) -> EgressTable {
    let parsed = parsed_union(src, ReferencePolicy::SameFile);
    let mut work = ExpansionWork::<Union>::fresh();
    compile_scope(parsed, None, &mut work).expect("a sourced file compiles")
}

fn claims_file(src: &str) -> MountTable {
    let parsed = parsed_claims(src, ReferencePolicy::SameFile);
    let mut work = ExpansionWork::<Claims>::fresh();
    compile_scope(parsed, None, &mut work).expect("a sourced file compiles")
}

fn labels(compiled: &EgressTable, name: &str) -> Vec<String> {
    compiled
        .closure(name)
        .unwrap_or_else(|| panic!("{name} is declared"))
        .iter()
        .map(ToString::to_string)
        .collect()
}

fn reference(text: &str) -> SetReference {
    SetReference::parse_body(text).expect("a valid reference")
}

fn alias(name: &str) -> SourceAlias {
    SourceAlias::parse(name).expect("a valid alias")
}

fn source_path(name: &str) -> PathBuf {
    PathBuf::from(format!("/cfg/{name}/config.toml"))
}

fn describe(name: &str) -> String {
    if alias(name) == SourceAlias::home() {
        format!("user config {}", quoted_path(&source_path(name)))
    } else {
        format!("source {} {}", name, quoted_path(&source_path(name)))
    }
}

fn holder<T>(name: &str, table: T) -> SourceHolder<T> {
    SourceHolder {
        alias: alias(name),
        file: Arc::from(source_path(name)),
        describe: describe(name),
        gate: HolderGate::ReadGate,
        table,
    }
}

/// A holder whose captured verdict refused it, which is why its contents must never
/// be read.
fn untrusted<T>(name: &str, table: T) -> SourceHolder<T> {
    let file = source_path(name);
    SourceHolder {
        alias: alias(name),
        file: Arc::from(file.clone()),
        describe: describe(name),
        gate: HolderGate::Measured(ReferenceTrust::for_test_untrusted(
            &file,
            Measurement::Refused(AuthorityRefusal::ThroughSymlink),
        )),
        table,
    }
}

/// The project scope a load would build from `holders`, with `choices` validated.
fn project_scope<T: SetTable>(
    key: SetKey,
    holders: Vec<SourceHolder<T>>,
    choices: Vec<SetChoice>,
) -> SourceScope<T> {
    let declared: Vec<DeclaredAlias> = holders
        .iter()
        .map(|holder| DeclaredAlias {
            alias: holder.alias.clone(),
            present: true,
            path: holder.file.to_path_buf(),
        })
        .collect();
    let default_user = holders.first().map(|holder| holder.alias.clone());
    SourceScope::new(
        key,
        Some(Path::new("/project/config.toml")),
        AliasScope::new(declared, default_user),
        holders,
        choices,
    )
    .expect("the fixture's choices are valid")
}

/// A project scope with no holder at all: a project whose sources declare nothing.
fn empty_scope<T: SetTable>(key: SetKey) -> SourceScope<T> {
    SourceScope::new(
        key,
        Some(Path::new("/project/config.toml")),
        AliasScope::default(),
        Vec::new(),
        Vec::new(),
    )
    .expect("a scope with no choices validates nothing")
}

fn choice(index: usize, holder: &str, name: &str) -> SetChoice {
    SetChoice {
        index,
        alias: alias(holder),
        name: name.to_owned(),
    }
}

// ---------------------------------------------------------------------------
// Schema: names, shapes, and which error comes first
// ---------------------------------------------------------------------------

#[test]
fn top_level_key() {
    // Every schema name, in every shape, is refused as a scoping mistake — not as an
    // invalid name and not as a shape error — with the position the *sorted* keys
    // give it, under both reference policies and both adapters.
    for field in crate::config::TOP_LEVEL_FIELDS.iter().copied() {
        for shape in ["[]", "\"x\"", "7"] {
            let doc = format!("aa = []\n{field} = {shape}\nzz = \"q\"\n");
            let mut keys = ["aa", field, "zz"];
            keys.sort_unstable();
            let definition = keys.iter().position(|key| *key == field).expect("listed");
            for policy in [ReferencePolicy::SameFile, ReferencePolicy::Project] {
                assert_eq!(
                    union_error(&doc, policy),
                    GraphError::TopLevelKey {
                        definition,
                        key: field
                    },
                    "{field} as {shape}"
                );
                assert_eq!(
                    claims_error(&doc, policy),
                    GraphError::TopLevelKey {
                        definition,
                        key: field
                    },
                    "{field} as {shape}"
                );
            }
        }
    }
}

#[test]
fn shape_precedence() {
    // Reserved names beat the shape check, which beats the entry grammar, and every
    // name is validated before any value is read.
    assert_eq!(
        union_error("network = []\ntools = []\na = 7", ReferencePolicy::Project),
        GraphError::TopLevelKey {
            definition: 1,
            key: "network"
        }
    );
    assert_eq!(
        union_error("a = 7\n\"z bad\" = []", ReferencePolicy::SameFile),
        GraphError::Name { definition: 1 }
    );
    assert_eq!(
        match parse_file_sets::<Union>(
            &toml::Value::String("x".into()),
            ReferencePolicy::SameFile,
            &()
        ) {
            Err(error) => error,
            Ok(_) => panic!("a string is not a set table"),
        },
        GraphError::NotTable
    );
    assert_eq!(
        union_error("z = 7\na = []", ReferencePolicy::SameFile),
        GraphError::NotArray { definition: 1 }
    );
    assert_eq!(
        union_error("a = [\"g=1\", 7]", ReferencePolicy::SameFile),
        GraphError::NotString(Site {
            definition: 0,
            index: 1
        })
    );

    // An absent table and a declared empty set are different facts: the caller owns
    // absence, so this compiler only ever sees the second.
    let empty = egress_file("");
    assert!(!empty.declares("a"));
    let declared = egress_file("a = []");
    assert!(declared.declares("a"));
    assert_eq!(labels(&declared, "a"), Vec::<String>::new());
}

#[test]
fn entry_error_before_shape() {
    // The entry's own grammar is decided before the next element's shape, so a
    // `Claims` entry without `=` is the reported defect, not the `7` after it.
    assert_eq!(
        claims_error("a = [\"x\", 7]", ReferencePolicy::SameFile),
        GraphError::Entry {
            site: Site {
                definition: 0,
                index: 0
            },
            error: Box::new(ClaimError::MissingEquals {
                site: Site {
                    definition: 0,
                    index: 0
                },
                text: "x".to_owned(),
                name: Arc::from("a"),
            }),
        }
    );
}

#[test]
fn mixed_invalid() {
    // `set:home:-x` is malformed for the mount grammar (name first) and a qualified
    // source spelling for egress (qualification first); in a project file both are
    // malformed, and neither reaches a lookup.
    let why = |error: GraphError<UnionError>| match error {
        GraphError::Entry { site, error } => {
            assert_eq!(
                site,
                Site {
                    definition: 0,
                    index: 0
                }
            );
            error.why
        }
        other => panic!("{other:?}"),
    };
    let claims_why = |error: GraphError<ClaimError>| match error {
        GraphError::Entry { site, error } => {
            assert_eq!(
                site,
                Site {
                    definition: 0,
                    index: 0
                }
            );
            match *error {
                ClaimError::Malformed { why, .. } => why,
                other => panic!("{other:?}"),
            }
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(
        why(union_error(
            "a = [\"set:home:-x\"]",
            ReferencePolicy::SameFile
        )),
        ReferenceFailure::QualifiedInSource
    );
    assert_eq!(
        claims_why(claims_error(
            "a = [\"set:home:-x\"]",
            ReferencePolicy::SameFile
        )),
        ReferenceFailure::MalformedName
    );
    assert_eq!(
        why(union_error(
            "a = [\"set:home:-x\"]",
            ReferencePolicy::Project
        )),
        ReferenceFailure::MalformedName
    );
    assert_eq!(
        claims_why(claims_error(
            "a = [\"set:home:-x\"]",
            ReferencePolicy::Project
        )),
        ReferenceFailure::MalformedName
    );
}

#[test]
fn names_and_references() {
    let compiled = egress_file(
        r#"
        _ = ["d1"]
        0 = ["d2"]
        "a.b-c" = ["d3"]
        pi = []
        shell = []
        allow_egress = []
        A = ["upper"]
        a = ["lower"]
    "#,
    );
    for name in ["_", "0", "a.b-c", "pi", "shell", "allow_egress", "A", "a"] {
        assert!(compiled.declares(name), "{name}");
    }
    // Case is significant: `A` and `a` are two sets.
    assert_eq!(labels(&compiled, "A"), ["upper"]);
    assert_eq!(labels(&compiled, "a"), ["lower"]);

    for bad in [
        "\"\" = []",
        "\"-x\" = []",
        "\".x\" = []",
        "\"a/b\" = []",
        "\" \" = []",
        "\"é\" = []",
    ] {
        assert_eq!(
            union_error(bad, ReferencePolicy::SameFile),
            GraphError::Name { definition: 0 },
            "{bad}"
        );
    }

    // Only the prefix is case-folded: `SET:a` is a reference to the set `a`.
    let compiled = egress_file("a = [\"x\"]\nb = [\"SET:a\"]");
    assert_eq!(labels(&compiled, "b"), ["x"]);

    // Every malformed spelling is refused at its own site.
    for body in ["set:", "set::b", "set:a:", "set:a:b:c", "set:Team:x"] {
        let doc = format!("a = [\"x\"]\nb = [\"{body}\"]");
        let error = union_error(&doc, ReferencePolicy::SameFile);
        match error {
            GraphError::Entry { site, .. } => assert_eq!(
                site,
                Site {
                    definition: 1,
                    index: 0
                }
            ),
            other => panic!("{body}: {other:?}"),
        }
    }
    // A valid shape whose target is not a name either namespace could declare is the
    // graph's fail-closed backstop.
    let error = union_error("a = [\"x\"]\nb = [\"set:-x\"]", ReferencePolicy::SameFile);
    match error {
        GraphError::Entry { site, error } => {
            assert_eq!(
                site,
                Site {
                    definition: 1,
                    index: 0
                }
            );
            assert_eq!(error.why, ReferenceFailure::MalformedName);
        }
        other => panic!("{other:?}"),
    }

    // Two colons are never a modifier: `set:agent:ro` is a qualified reference, so a
    // sourced file refuses it and a project file defers it.
    assert_eq!(
        match union_error("a = [\"set:agent:ro\"]", ReferencePolicy::SameFile) {
            GraphError::Entry { error, .. } => error.why,
            other => panic!("{other:?}"),
        },
        ReferenceFailure::QualifiedInSource
    );
    let parsed = parsed_union("a = [\"set:agent:ro\"]", ReferencePolicy::Project);
    assert!(matches!(parsed.definitions[0][0], Entry::Foreign(_)));

    // `set://x` is a scheme, not a claim: it stays a literal label.
    let compiled = egress_file("a = [\"set://x\"]");
    assert_eq!(labels(&compiled, "a"), ["set://x"]);
}

// ---------------------------------------------------------------------------
// The local graph
// ---------------------------------------------------------------------------

fn opening(policy: ReferencePolicy) -> EgressTable {
    let parsed = parsed_union(
        "a = [\"set:b\", \"set:c\", \"set:b\"]\nb = [\"set:d\"]\nc = [\"set:d\"]\nd = [\"x\"]",
        policy,
    );
    let mut work = ExpansionWork::<Union>::fresh();
    let scope = empty_scope::<EgressTable>(SetKey::Egress);
    let compiled = match policy {
        ReferencePolicy::SameFile => compile_scope(parsed, None, &mut work),
        ReferencePolicy::Project => compile_scope(parsed, Some(&scope), &mut work),
    }
    .expect("the documented example compiles");
    for name in ["a", "b", "c", "d"] {
        assert_eq!(labels(&compiled, name), ["x"]);
    }
    // Both paths through distinct children count; the repeated `b` costs nothing.
    assert_eq!(work.used(), 5, "{policy:?}");
    compiled
}

#[test]
fn forward_diamond() {
    opening(ReferencePolicy::SameFile);
    opening(ReferencePolicy::Project);
}

#[test]
fn ordered_closures() {
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(
        "a = [\"z\", \"set:b\", \"a\", \"z\"]\nb = [\"y\", \"z\"]",
        ReferencePolicy::SameFile,
    );
    let compiled = compile_scope(parsed, None, &mut work).expect("compiles");
    // First occurrence order: `a`'s own `z` before the child's `y`.
    assert_eq!(labels(&compiled, "a"), ["z", "y", "a"]);
    assert_eq!(labels(&compiled, "b"), ["y", "z"]);
    // 2 for `b`, then 5 for `a`: one per distinct candidate visit, not per distinct
    // value.
    assert_eq!(work.used(), 7);

    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(
        "a = [\"z\", \"set:b\", \"a\", \"z\"]\nb = [\"y\", \"z\"]\nu = [\"m\", \"k\"]",
        ReferencePolicy::SameFile,
    );
    let compiled = compile_scope(parsed, None, &mut work).expect("compiles");
    assert_eq!(labels(&compiled, "u"), ["m", "k"]);
    assert_eq!(work.used(), 9);

    // A lookup shares the closure handle, and does not charge.
    let first = compiled.closure("a").expect("declared");
    let second = compiled.closure("a").expect("declared");
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(work.used(), 9);
}

// ---------------------------------------------------------------------------
// Compiled ids: the accessor a consumer adapter stores instead of a name index
// ---------------------------------------------------------------------------

#[test]
fn compiled_ids_are_sorted_positions_with_checked_reads() {
    // Declared out of order, so the id cannot be the document's order.
    let compiled = egress_file("b = [\"y\"]\na = [\"x\"]");
    assert_eq!(compiled.count(), 2);
    let a = compiled.id("a").expect("declared");
    let b = compiled.id("b").expect("declared");
    assert_eq!(a.index(), 0);
    assert_eq!(b.index(), 1);
    assert_eq!(
        compiled.at(a).map(|closure| closure.to_vec()),
        Some(vec![Arc::from("x")])
    );
    assert_eq!(
        compiled.at(b).map(|closure| closure.to_vec()),
        Some(vec![Arc::from("y")])
    );
    // `id` and `closure` answer the same question from the same index, so a reader
    // cannot tell which one a consumer used.
    for name in ["a", "b"] {
        let id = compiled.id(name).expect("declared");
        assert_eq!(compiled.at(id), compiled.closure(name).as_ref());
    }
    // A name this table does not declare has no position.
    assert_eq!(compiled.id(""), None);
    assert_eq!(compiled.id("missing"), None);
    // An id this table never minted is answered, not indexed: both beyond the end
    // and at the largest offset a `usize` can hold.
    for invalid in [compiled.count(), usize::MAX] {
        assert_eq!(compiled.at(CompiledId(invalid)), None);
    }
}

#[test]
fn compiled_id_reads_do_not_charge_and_keep_the_fold_order() {
    // The diamond `ordered_closures` uses, read back by id: the counts prove that
    // neither `id`, `at` nor `count` touches the counter the fold owns.
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(
        "a = [\"z\", \"set:b\", \"a\", \"z\"]\nb = [\"y\", \"z\"]",
        ReferencePolicy::SameFile,
    );
    let compiled = compile_scope(parsed, None, &mut work).expect("compiles");
    assert_eq!(work.used(), 7);
    let mut read: Vec<Vec<String>> = Vec::new();
    for name in ["a", "b"] {
        let id = compiled.id(name).expect("declared");
        let closure = compiled.at(id).expect("minted by this table");
        read.push(closure.iter().map(ToString::to_string).collect());
    }
    assert_eq!(read, [vec!["z", "y", "a"], vec!["y", "z"]]);
    assert_eq!(work.used(), 7);
}

#[test]
fn closing_edge() {
    for policy in [ReferencePolicy::SameFile, ReferencePolicy::Project] {
        assert_eq!(
            union_error("a = [\"set:a\"]", policy),
            GraphError::Cycle(Site {
                definition: 0,
                index: 0
            })
        );
        // The entry that closes the cycle names it, from the *parent*'s frame.
        assert_eq!(
            union_error("a = [\"set:b\"]\nb = [\"set:a\"]", policy),
            GraphError::Cycle(Site {
                definition: 1,
                index: 0
            })
        );
        // A cycle in a component nothing references is still refused.
        assert_eq!(
            union_error("a = []\nb = [\"set:c\"]\nc = [\"x\", \"set:b\"]", policy),
            GraphError::Cycle(Site {
                definition: 2,
                index: 1
            })
        );
    }
    // A pending foreign leaf followed by a local cycle still fails during parse.
    assert_eq!(
        union_error(
            "a = [\"set:missing\", \"set:b\"]\nb = [\"set:a\"]",
            ReferencePolicy::Project
        ),
        GraphError::Cycle(Site {
            definition: 1,
            index: 0
        })
    );
    // An entry failure anywhere beats the walk.
    assert_eq!(
        union_error("a = [\"set:a\", 7]", ReferencePolicy::SameFile),
        GraphError::NotString(Site {
            definition: 0,
            index: 1
        })
    );
}

#[test]
fn depth_and_empty_fanout() {
    // A chain longer than any recursive walker may take, with one terminal leaf.
    let mut src = String::new();
    for index in 0..9_999usize {
        src.push_str(&format!("n{index:04} = [\"set:n{:04}\"]\n", index + 1));
    }
    src.push_str("n9999 = [\"leaf\"]\n");
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(&src, ReferencePolicy::SameFile);
    let compiled = compile_scope(parsed, None, &mut work).expect("a 10,000-node chain compiles");
    assert_eq!(labels(&compiled, "n0000"), ["leaf"]);
    assert_eq!(work.used(), 10_000);

    // The same chain closing its tail on the root is refused at the last site.
    let mut cyclic = String::new();
    for index in 0..9_999usize {
        cyclic.push_str(&format!("n{index:04} = [\"set:n{:04}\"]\n", index + 1));
    }
    cyclic.push_str("n9999 = [\"leaf\", \"set:n0000\"]\n");
    assert_eq!(
        union_error(&cyclic, ReferencePolicy::SameFile),
        GraphError::Cycle(Site {
            definition: 9_999,
            index: 1
        })
    );

    // A wide fan-out of empty children contributes nothing and charges nothing,
    // including a repeated child.
    let mut wide = String::from("a = [");
    for index in 0..1_000usize {
        wide.push_str(&format!("\"set:c{index:04}\", "));
    }
    wide.push_str("\"set:c0000\"]\n");
    for index in 0..1_000usize {
        wide.push_str(&format!("c{index:04} = []\n"));
    }
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(&wide, ReferencePolicy::SameFile);
    let compiled = compile_scope(parsed, None, &mut work).expect("an empty fan-out compiles");
    assert_eq!(labels(&compiled, "a"), Vec::<String>::new());
    assert_eq!(work.used(), 0);
}

// ---------------------------------------------------------------------------
// Binding: same-file isolation, foreign leaves, choices and verdicts
// ---------------------------------------------------------------------------

#[test]
fn same_file_isolation() {
    let why = |error: GraphError<UnionError>| match error {
        GraphError::Entry { error, .. } => error.why,
        other => panic!("{other:?}"),
    };
    // A bare miss is "unknown here"; a qualified spelling is "not yours to write".
    assert_eq!(
        why(union_error(
            "a = [\"set:missing\"]",
            ReferencePolicy::SameFile
        )),
        ReferenceFailure::UnknownLocal
    );
    assert_eq!(
        why(union_error(
            "a = [\"set:home:x\"]\nx = [\"y\"]",
            ReferencePolicy::SameFile
        )),
        ReferenceFailure::QualifiedInSource
    );

    // A project's foreign leaf is not an edge: the same spelling that would be a
    // self-cycle locally is a lookup here.
    let home = egress_file("x = [\"H\"]");
    let scope = project_scope(SetKey::Egress, vec![holder("home", home)], Vec::new());
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union("x = [\"set:home:x\"]", ReferencePolicy::Project);
    let compiled = compile_scope(parsed, Some(&scope), &mut work).expect("compiles");
    assert_eq!(labels(&compiled, "x"), ["H"]);
}

#[test]
fn foreign_shadow() {
    let home = egress_file("zz = [\"H\"]");
    let scope = project_scope(
        SetKey::Egress,
        vec![holder("home", home)],
        vec![choice(0, "home", "zz")],
    );
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(
        "all = [\"set:zz\", \"set:home:zz\"]\nzz = [\"P\"]",
        ReferencePolicy::Project,
    );
    let compiled = compile_scope(parsed, Some(&scope), &mut work).expect("compiles");
    // The bare spelling is the project's own set even though a choice names another
    // holder, and the qualified spelling is the source's.
    assert_eq!(labels(&compiled, "all"), ["P", "H"]);

    // The project's compiled table is what a consumer resolves through, and the two
    // spellings stay two identities.
    let launched = scope.clone().launch(Some(ProjectHolder {
        file: Arc::from(Path::new("/project/config.toml")),
        table: compiled.clone(),
    }));
    let project_hit = launched
        .resolve(&reference("zz"))
        .expect("the project declares zz");
    assert_eq!(project_hit.holder, Holder::Project);
    assert_eq!(
        project_hit.identity.file(),
        Path::new("/project/config.toml")
    );
    let source_hit = launched
        .resolve(&reference("home:zz"))
        .expect("the source declares zz");
    assert_eq!(source_hit.holder, Holder::Source(alias("home")));
    assert_eq!(source_hit.identity.file(), source_path("home"));
}

fn scope_error(error: GraphError<UnionError>) -> Box<SetScopeError> {
    match error {
        GraphError::Scope { error, .. } => error,
        other => panic!("{other:?}"),
    }
}

fn conflict_aliases(error: &SetScopeError) -> Vec<String> {
    match error {
        SetScopeError::Conflict { candidates, .. } => candidates
            .iter()
            .map(|(alias, _)| alias.as_str().to_owned())
            .collect(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn choices_and_gates() {
    let home = egress_file("x = [\"H\"]");
    let team = egress_file("x = [\"T\"]");

    let both = project_scope(
        SetKey::Egress,
        vec![holder("home", home.clone()), holder("team", team.clone())],
        Vec::new(),
    );
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union("a = [\"set:x\"]", ReferencePolicy::Project);
    let error = compile_scope(parsed, Some(&both), &mut work).expect_err("two holders conflict");
    // The candidates are ordered as the sources were, so the sentence is stable.
    assert_eq!(conflict_aliases(&scope_error(error)), ["home", "team"]);
    assert_eq!(work.used(), 0);

    // An explicit choice settles it, and one declaring source wins without one.
    let chosen = project_scope(
        SetKey::Egress,
        vec![holder("home", home.clone()), holder("team", team.clone())],
        vec![choice(0, "team", "x")],
    );
    let parsed = parsed_union("a = [\"set:x\"]", ReferencePolicy::Project);
    let compiled = compile_scope(parsed, Some(&chosen), &mut work).expect("the choice settles x");
    assert_eq!(labels(&compiled, "a"), ["T"]);

    let only = project_scope(SetKey::Egress, vec![holder("team", team)], Vec::new());
    let parsed = parsed_union("a = [\"set:x\"]", ReferencePolicy::Project);
    let compiled = compile_scope(parsed, Some(&only), &mut work).expect("one holder answers");
    assert_eq!(labels(&compiled, "a"), ["T"]);

    // Nothing declares it at all.
    let parsed = parsed_union("a = [\"set:absent\"]", ReferencePolicy::Project);
    let error = compile_scope(parsed, Some(&only), &mut work).expect_err("nothing declares it");
    assert!(matches!(
        *scope_error(error),
        SetScopeError::Unknown {
            key: SetKey::Egress,
            ..
        }
    ));

    // A stale choice is refused at construction, used or not.
    let stale = SourceScope::new(
        SetKey::Egress,
        Some(Path::new("/project/config.toml")),
        AliasScope::new(
            vec![DeclaredAlias {
                alias: alias("home"),
                present: true,
                path: source_path("home"),
            }],
            Some(alias("home")),
        ),
        vec![holder("home", home.clone())],
        vec![choice(0, "home", "nope")],
    );
    assert!(matches!(stale, Err(SetScopeError::ChoiceMissing { .. })));

    // A qualified reference never falls back, and each refusal is its own.
    let absent = SourceScope::new(
        SetKey::Egress,
        Some(Path::new("/project/config.toml")),
        AliasScope::new(
            vec![
                DeclaredAlias {
                    alias: alias("home"),
                    present: true,
                    path: source_path("home"),
                },
                DeclaredAlias {
                    alias: alias("gone"),
                    present: false,
                    path: source_path("gone"),
                },
            ],
            Some(alias("home")),
        ),
        vec![holder("home", home.clone())],
        Vec::new(),
    )
    .expect("valid");
    let parsed = parsed_union("a = [\"set:nope:x\"]", ReferencePolicy::Project);
    let error = compile_scope(parsed, Some(&absent), &mut work).expect_err("undeclared alias");
    assert!(matches!(
        *scope_error(error),
        SetScopeError::UnknownAlias { .. }
    ));

    let parsed = parsed_union("a = [\"set:gone:x\"]", ReferencePolicy::Project);
    let error = compile_scope(parsed, Some(&absent), &mut work).expect_err("absent source");
    assert!(matches!(
        *scope_error(error),
        SetScopeError::AbsentSource { .. }
    ));

    let parsed = parsed_union("a = [\"set:home:nope\"]", ReferencePolicy::Project);
    let error = compile_scope(parsed, Some(&absent), &mut work).expect_err("unknown in source");
    assert!(matches!(
        *scope_error(error),
        SetScopeError::UnknownInSource { .. }
    ));

    // The holder's verdict comes before its contents.
    let refused = project_scope(
        SetKey::Egress,
        vec![untrusted("home", home.clone())],
        Vec::new(),
    );
    let parsed = parsed_union("a = [\"set:home:x\"]", ReferencePolicy::Project);
    let error = compile_scope(parsed, Some(&refused), &mut work).expect_err("untrusted holder");
    assert!(matches!(
        *scope_error(error),
        SetScopeError::Untrusted { .. }
    ));

    // One namespace's sentence stays value-free while the other quotes the spelling.
    let sentinel = "s3ntinel";
    let mount = SetScopeError::Unknown {
        key: SetKey::Mounts,
        reference: reference(sentinel),
    };
    let egress = SetScopeError::Unknown {
        key: SetKey::Egress,
        reference: reference(sentinel),
    };
    assert!(mount.to_string().contains(sentinel));
    assert!(!egress.to_string().contains(sentinel));
}

#[test]
fn foreign_identity_and_visits() {
    let home = egress_file("x = [\"H\"]");
    let team = egress_file("x = [\"T\"]");
    let scope = project_scope(
        SetKey::Egress,
        vec![holder("home", home.clone()), holder("team", team)],
        vec![choice(0, "home", "x")],
    );
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(
        "a = [\"set:x\", \"set:home:x\", \"set:team:x\"]\nb = [\"set:home:x\"]",
        ReferencePolicy::Project,
    );
    let compiled = compile_scope(parsed, Some(&scope), &mut work).expect("compiles");
    assert_eq!(labels(&compiled, "a"), ["H", "T"]);
    assert_eq!(labels(&compiled, "b"), ["H"]);
    // `set:x` and `set:home:x` are one identity, so `a` costs two visits (H, T) and
    // `b` one: three for the project table, whatever the spellings.
    assert_eq!(work.used(), 3);
    // The folded leaves are the source's own handles, not copies of their values.
    let a = compiled.closure("a").expect("declared");
    let b = compiled.closure("b").expect("declared");
    assert!(Arc::ptr_eq(&a[0], &b[0]));

    // Two names in one source with identical contents are two identities, so they
    // cost two visits even though the closure deduplicates the value.
    let same = egress_file("p = [\"S\"]\nq = [\"S\"]");
    let scope = project_scope(SetKey::Egress, vec![holder("home", same)], Vec::new());
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(
        "a = [\"set:home:p\", \"set:home:q\"]",
        ReferencePolicy::Project,
    );
    let compiled = compile_scope(parsed, Some(&scope), &mut work).expect("compiles");
    assert_eq!(labels(&compiled, "a"), ["S"]);
    assert_eq!(work.used(), 2);
}

#[test]
fn failure_order() {
    let source = egress_file("other = [\"H\"]");
    let scope = project_scope(SetKey::Egress, vec![holder("home", source)], Vec::new());

    // `b` would be visited after `a`, but the binding of `a`'s second entry is
    // decided first and nothing is charged.
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(
        "a = [\"set:b\", \"set:missing\"]\nb = [\"set:other\"]",
        ReferencePolicy::Project,
    );
    let error = compile_scope(parsed, Some(&scope), &mut work).expect_err("missing set");
    match error {
        GraphError::Scope { site, .. } => {
            assert_eq!(
                site,
                Site {
                    definition: 0,
                    index: 1
                }
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(work.used(), 0);

    // A direct-only definition before the failing one is not charged either.
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(
        "a = [\"x\"]\nb = [\"set:missing\"]",
        ReferencePolicy::Project,
    );
    let error = compile_scope(parsed, Some(&scope), &mut work).expect_err("missing set");
    match error {
        GraphError::Scope { site, .. } => {
            assert_eq!(
                site,
                Site {
                    definition: 1,
                    index: 0
                }
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(work.used(), 0);
}

#[test]
fn invalid_reference_order() {
    let mut work = ExpansionWork::<Union>::fresh();
    // A scope on a sourced file, and no scope on a project file, are both refused
    // rather than answered from the wrong namespace.
    let parsed = parsed_union("a = [\"x\"]", ReferencePolicy::SameFile);
    let wrong = project_scope::<EgressTable>(SetKey::Egress, Vec::new(), Vec::new());
    assert_eq!(
        compile_scope(parsed, Some(&wrong), &mut work).expect_err("scope"),
        GraphError::ReferenceOrder
    );
    let parsed = parsed_union("a = [\"set:other:x\"]", ReferencePolicy::Project);
    assert_eq!(
        compile_scope(parsed, None, &mut work).expect_err("no scope"),
        GraphError::ReferenceOrder
    );
    let other_namespace = project_scope::<EgressTable>(SetKey::Mounts, Vec::new(), Vec::new());
    let parsed = parsed_union("a = [\"x\"]", ReferencePolicy::Project);
    assert_eq!(
        compile_scope(parsed, Some(&other_namespace), &mut work).expect_err("namespace"),
        GraphError::ReferenceOrder
    );

    // A malformed order is never an empty success.
    let two_nodes = "a = [\"set:b\"]\nb = [\"x\"]";
    let mut parsed = parsed_union(two_nodes, ReferencePolicy::SameFile);
    parsed.order.pop();
    assert_eq!(
        compile_scope(parsed, None, &mut work).expect_err("omitted"),
        GraphError::ReferenceOrder
    );
    let mut parsed = parsed_union(two_nodes, ReferencePolicy::SameFile);
    let first = parsed.order[0];
    parsed.order.push(first);
    assert_eq!(
        compile_scope(parsed, None, &mut work).expect_err("repeated"),
        GraphError::ReferenceOrder
    );
    let mut parsed = parsed_union(two_nodes, ReferencePolicy::SameFile);
    parsed.order[0] = SetId(9);
    assert_eq!(
        compile_scope(parsed, None, &mut work).expect_err("out of range"),
        GraphError::ReferenceOrder
    );
    let mut parsed = parsed_union(two_nodes, ReferencePolicy::SameFile);
    parsed.order.reverse();
    assert_eq!(
        compile_scope(parsed, None, &mut work).expect_err("parent first"),
        GraphError::ReferenceOrder
    );
}

// ---------------------------------------------------------------------------
// Folding: origins, conflicts and their sites
// ---------------------------------------------------------------------------

#[test]
fn claims_keep_origins() {
    let compiled = claims_file("a = [\"set:b\", \"g=1\"]\nb = [\"g=1\", \"h=2\"]");
    let a = compiled.closure("a").expect("declared");
    let b = compiled.closure("b").expect("declared");
    // The first `g` in `a` is `b`'s own handle at `b`'s site, not a re-minted leaf.
    assert!(Arc::ptr_eq(&a[0], &b[0]));
    assert_eq!(
        a[0].origin,
        Site {
            definition: 1,
            index: 0
        }
    );
    assert_eq!(a[1].key, "h");
    // One name allocation per definition, shared by both of its leaves.
    assert!(Arc::ptr_eq(&b[0].name, &b[1].name));
    assert_eq!(&*b[0].name, "b");
}

#[test]
fn fold_stops_on_first_error() {
    let mut work = ExpansionWork::<Claims>::fresh();
    let parsed = parsed_claims(
        "a = [\"set:b\", \"g=2\", \"later=3\"]\nb = [\"g=1\", \"h=2\"]",
        ReferencePolicy::SameFile,
    );
    let error = compile_scope(parsed, None, &mut work).expect_err("conflicting values");
    match error {
        GraphError::Fold(error) => match *error {
            ClaimError::Conflict { site, first, key } => {
                assert_eq!(key, "g");
                assert_eq!(
                    site,
                    Site {
                        definition: 0,
                        index: 1
                    }
                );
                assert_eq!(
                    first,
                    Site {
                        definition: 1,
                        index: 0
                    }
                );
            }
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
    // Two for `b`'s leaves, two for `a`'s traversal of them, and the charge for the
    // conflicting candidate itself — the charge precedes the conflict by contract.
    // The later leaf is never charged, which is what keeps this below six.
    assert_eq!(work.used(), 5);

    // An unused component is compiled too, so its conflict is refused.
    let mut work = ExpansionWork::<Claims>::fresh();
    let parsed = parsed_claims("a = []\nu = [\"g=1\", \"g=2\"]", ReferencePolicy::SameFile);
    assert!(matches!(
        compile_scope(parsed, None, &mut work).expect_err("unused conflict"),
        GraphError::Fold(_)
    ));
}

// ---------------------------------------------------------------------------
// The work counter
// ---------------------------------------------------------------------------

#[test]
fn budget_boundary() {
    let mut src = String::from("a = [");
    for index in 0..256usize {
        if index > 0 {
            src.push(',');
        }
        src.push_str(&format!("\"l{index}\""));
    }
    src.push_str("]\n");
    for index in 0..255usize {
        src.push_str(&format!("b{index:03} = [\"set:a\"]\n"));
    }

    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(&src, ReferencePolicy::SameFile);
    let compiled = compile_scope(parsed, None, &mut work).expect("exactly the limit succeeds");
    assert_eq!(labels(&compiled, "a").len(), 256);
    // 256 for `a`, then 255 definitions each re-visiting its 256 leaves.
    assert_eq!(work.used(), 65_536);

    let mut over = src.clone();
    over.push_str("zz = [\"extra\"]\n");
    let mut work = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union(&over, ReferencePolicy::SameFile);
    assert_eq!(
        compile_scope(parsed, None, &mut work).expect_err("one visit past the limit"),
        GraphError::ExpansionWorkLimit
    );
    assert_eq!(work.used(), 65_536);

    // A refused compile does not roll back, so the same counter refuses again.
    let parsed = parsed_union("only = [\"leaf\"]", ReferencePolicy::SameFile);
    assert_eq!(
        compile_scope(parsed, None, &mut work).expect_err("exhausted"),
        GraphError::ExpansionWorkLimit
    );
    assert_eq!(work.used(), 65_536);
}

#[test]
fn mid_child_cutoff() {
    let mut work = ExpansionWork::<Union>::fresh();
    for _ in 0..65_533 {
        work.admit().expect("within the limit");
    }
    let parsed = parsed_union(
        "a = [\"set:b\"]\nb = [\"y\", \"z\"]",
        ReferencePolicy::SameFile,
    );
    // `b`'s two leaves fill the budget; the parent's second visit is refused.
    assert_eq!(
        compile_scope(parsed, None, &mut work).expect_err("cut off mid-child"),
        GraphError::ExpansionWorkLimit
    );
    assert_eq!(work.used(), 65_536);
}

#[test]
fn charge_before_probe() {
    // The charge precedes the probe, so exhaustion is what a full budget reports even
    // where the candidate itself would conflict.
    let mut work = ExpansionWork::<Claims>::fresh();
    for _ in 0..65_535 {
        work.admit().expect("within the limit");
    }
    let parsed = parsed_claims("a = [\"g=1\", \"g=2\"]", ReferencePolicy::SameFile);
    assert_eq!(
        compile_scope(parsed, None, &mut work).expect_err("exhausted"),
        GraphError::ExpansionWorkLimit
    );
    assert_eq!(work.used(), 65_536);

    let mut work = ExpansionWork::<Claims>::fresh();
    for _ in 0..65_534 {
        work.admit().expect("within the limit");
    }
    let parsed = parsed_claims("a = [\"g=1\", \"g=2\"]", ReferencePolicy::SameFile);
    assert!(matches!(
        compile_scope(parsed, None, &mut work).expect_err("conflict"),
        GraphError::Fold(_)
    ));
    assert_eq!(work.used(), 65_536);

    // Two equal direct literals are two visits and one folded leaf.
    let mut work = ExpansionWork::<Claims>::fresh();
    let parsed = parsed_claims("a = [\"g=1\", \"g=1\"]", ReferencePolicy::SameFile);
    let compiled = compile_scope(parsed, None, &mut work).expect("compiles");
    assert_eq!(work.used(), 2);
    assert_eq!(compiled.closure("a").expect("declared").len(), 1);
}

#[test]
fn namespace_isolation_and_continuation() {
    // An exhausted egress counter cannot be reused for another egress compile.
    let mut egress = ExpansionWork::<Union>::fresh();
    for _ in 0..65_536 {
        egress.admit().expect("within the limit");
    }
    let parsed = parsed_union("a = [\"x\"]", ReferencePolicy::SameFile);
    assert_eq!(
        compile_scope(parsed, None, &mut egress).expect_err("exhausted"),
        GraphError::ExpansionWorkLimit
    );

    // One mount counter continues through the stages the loader will use: a
    // project-tool claim, a source read, the project's own sets, then a consumer.
    let mut work = ExpansionWork::<Claims>::fresh();
    work.admit().expect("the project's tool claim");
    assert_eq!(work.used(), 1);

    let parsed = parsed_claims("x = [\"g=1\"]", ReferencePolicy::SameFile);
    let source = compile_scope(parsed, None, &mut work).expect("the source compiles");
    assert_eq!(work.used(), 2);

    let scope = project_scope(SetKey::Mounts, vec![holder("home", source)], Vec::new());
    let parsed = parsed_claims("a = [\"set:home:x\"]", ReferencePolicy::Project);
    compile_scope(parsed, Some(&scope), &mut work).expect("the project compiles");
    assert_eq!(work.used(), 3);

    work.admit().expect("a consumer reference");
    work.admit().expect("a catalog visit");
    assert_eq!(work.used(), 5);

    while work.used() < 65_536 {
        work.admit().expect("within the limit");
    }
    assert!(work.admit().is_err());

    // A fresh counter of another namespace starts at one, whatever the first did.
    let mut fresh = ExpansionWork::<Union>::fresh();
    let parsed = parsed_union("a = [\"x\"]", ReferencePolicy::SameFile);
    compile_scope(parsed, None, &mut fresh).expect("compiles");
    assert_eq!(fresh.used(), 1);
}

// ---------------------------------------------------------------------------
// An independent oracle for the small graphs
// ---------------------------------------------------------------------------

/// Every closure of four nodes, by bounded path enumeration and a stable
/// first-occurrence scan — deliberately the slow, obviously-correct version.
fn oracle(node: usize, edges: &[Vec<usize>], labels: &[&str]) -> Vec<String> {
    let mut kept: Vec<String> = vec![labels[node].to_owned()];
    for child in &edges[node] {
        for label in oracle(*child, edges, labels) {
            if !kept.contains(&label) {
                kept.push(label);
            }
        }
    }
    kept
}

#[test]
fn small_dags_match_oracle() {
    let labels = ["L0", "L1", "L2", "L3"];
    for mask in 0..64u32 {
        let mut edges: Vec<Vec<usize>> = vec![Vec::new(); 4];
        let mut bit = 0;
        for (parent, parent_edges) in edges.iter_mut().enumerate() {
            for child in parent + 1..4usize {
                if (mask >> bit) & 1 == 1 {
                    parent_edges.push(child);
                }
                bit += 1;
            }
        }
        let mut src = String::new();
        for (node, node_edges) in edges.iter().enumerate() {
            let mut entries: Vec<String> = vec![format!("\"{}\"", labels[node])];
            for child in node_edges {
                entries.push(format!("\"set:n{child}\""));
            }
            // A repeated first edge must not change the closure or the visits.
            if let Some(first) = node_edges.first() {
                entries.push(format!("\"set:n{first}\""));
            }
            src.push_str(&format!("n{node} = [{}]\n", entries.join(",")));
        }

        let mut work = ExpansionWork::<Union>::fresh();
        let parsed = parsed_union(&src, ReferencePolicy::SameFile);
        let compiled = compile_scope(parsed, None, &mut work).expect("a forward graph compiles");
        for node in 0..4usize {
            assert_eq!(
                labels_of(&compiled, node),
                oracle(node, &edges, &labels),
                "mask {mask} node {node}"
            );
        }
        // Four direct leaves, plus every distinct edge's child closure.
        let expected = 4 + edges
            .iter()
            .flatten()
            .map(|child| oracle(*child, &edges, &labels).len())
            .sum::<usize>();
        assert_eq!(work.used(), expected, "mask {mask}");
    }
}

fn labels_of(compiled: &EgressTable, node: usize) -> Vec<String> {
    labels(compiled, &format!("n{node}"))
}
