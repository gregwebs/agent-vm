//! The resolver's tests: the kernel's table, the lookup order, and the shadow
//! bypass that keeps a local name out of a qualified reference.

use super::*;
use crate::config_authority::{AuthorityRefusal, Measurement};
use std::collections::BTreeMap;

/// A table with exact names and closures that are just their identities, so an
/// assertion about *which* holder answered cannot be confused with an assertion
/// about the closure's contents.
#[derive(Clone)]
struct Table {
    closures: BTreeMap<&'static str, u8>,
}

impl Table {
    fn of(names: &[(&'static str, u8)]) -> Self {
        Self {
            closures: names.iter().copied().collect(),
        }
    }
}

impl SetTable for Table {
    type Closure = u8;

    fn declares(&self, name: &str) -> bool {
        self.closures.contains_key(name)
    }

    fn closure(&self, name: &str) -> Option<u8> {
        self.closures.get(name).copied()
    }
}

fn alias(name: &str) -> SourceAlias {
    SourceAlias::parse(name).expect("a valid alias")
}

fn aliases(entries: &[(&str, bool)]) -> AliasScope {
    AliasScope::new(
        entries
            .iter()
            .map(|(name, present)| crate::config_sources::DeclaredAlias {
                alias: alias(name),
                present: *present,
                path: PathBuf::from(format!("/cfg/{name}/config.toml")),
            })
            .collect(),
        entries
            .first()
            .map(|(name, _)| alias(name))
            .or_else(|| Some(SourceAlias::home())),
    )
}

fn holder(name: &str, table: Table) -> SourceHolder<Table> {
    let file: Arc<Path> = Arc::from(Path::new(&format!("/cfg/{name}/config.toml")));
    SourceHolder {
        alias: alias(name),
        describe: format!(
            "source {} {}",
            alias(name),
            crate::one_line::quoted_path(&file)
        ),
        file,
        gate: HolderGate::ReadGate,
        table,
    }
}

fn scope(
    key: SetKey,
    aliases: AliasScope,
    holders: Vec<SourceHolder<Table>>,
    choices: Vec<SetChoice>,
) -> SourceScope<Table> {
    SourceScope::new(
        key,
        Some(Path::new("/project/config.toml")),
        aliases,
        holders,
        choices,
    )
    .expect("the fixture's choices are valid")
}

fn reference(text: &str) -> SetReference {
    SetReference::parse_body(text).expect("a valid reference")
}

/// The answer a consumer with no project table gets, which is every P2 consumer:
/// the scope is launched with `None`, so `ProjectLocal` is unreachable by
/// construction.
fn answer(scope: &SourceScope<Table>, text: &str) -> Result<Resolved<u8>, SetScopeError> {
    scope.clone().launch(None).resolve(&reference(text))
}

/// The kernel's whole table: every combination of the five facts, checked against
/// the rule stated as prose rather than as the implementation's arm order.
#[test]
fn resolution_matches_the_table() {
    fn oracle(f: ResolutionFacts) -> Resolution {
        if f.qualified {
            return if f.alias_declares {
                Resolution::Named
            } else {
                Resolution::UnknownInSource
            };
        }
        if f.project_declares {
            return Resolution::ProjectLocal;
        }
        if f.chosen {
            return Resolution::Chosen;
        }
        if f.others >= 2 {
            return Resolution::Conflict;
        }
        if f.others == 1 {
            return Resolution::Unique;
        }
        Resolution::Unknown
    }
    for qualified in [false, true] {
        for alias_declares in [false, true] {
            for project_declares in [false, true] {
                for chosen in [false, true] {
                    for others in 0..=2u8 {
                        let facts = ResolutionFacts {
                            qualified,
                            alias_declares,
                            project_declares,
                            chosen,
                            others,
                        };
                        let answer = resolution(facts);
                        assert_eq!(answer, oracle(facts), "for {facts:?}");
                        // The shadow bypass, stated where a wiring change would
                        // break it: a qualified reference is never answered from a
                        // local name, whatever the project declares.
                        if qualified && project_declares {
                            assert!(
                                matches!(answer, Resolution::Named | Resolution::UnknownInSource),
                                "a qualified reference consulted the project's name: {facts:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

/// One holder answers a bare name; nothing else does.
#[test]
fn a_unique_holder_answers_a_bare_name() {
    let scope = scope(
        SetKey::Mounts,
        aliases(&[("home", true), ("repo", true)]),
        vec![
            holder("home", Table::of(&[("agent", 1)])),
            holder("repo", Table::of(&[])),
        ],
        Vec::new(),
    );
    let resolved = answer(&scope, "agent").expect("home declares agent");
    assert_eq!(resolved.holder, Holder::Source(alias("home")));
    assert_eq!(resolved.closure, 1);
    assert_eq!(
        resolved.identity,
        SetIdentity::new(Path::new("/cfg/home/config.toml"), "agent")
    );

    let error = answer(&scope, "missing").unwrap_err();
    assert_eq!(
        error.to_string(),
        "\"set:missing\": no file this project reads declares mount set \"missing\""
    );
    let egress = match error {
        SetScopeError::Unknown { reference, .. } => SetScopeError::Unknown {
            key: SetKey::Egress,
            reference,
        },
        other => panic!("expected an unknown reference, got {other:?}"),
    };
    assert_eq!(
        egress.to_string(),
        "no file this project reads declares an egress set of that name"
    );
}

/// Two holders are a conflict unless a choice settles it, and the choice is
/// validated whether or not a reference reads it.
#[test]
fn a_choice_settles_two_holders_and_is_validated_unused() {
    let two = || {
        vec![
            holder("home", Table::of(&[("agent", 1)])),
            holder("repo", Table::of(&[("agent", 2)])),
        ]
    };
    let conflicted = scope(
        SetKey::Mounts,
        aliases(&[("home", true), ("repo", true)]),
        two(),
        Vec::new(),
    );
    let error = answer(&conflicted, "agent").unwrap_err();
    assert_eq!(
        error.to_string(),
        "\"set:agent\" is declared by source home \"/cfg/home/config.toml\" and source repo \
         \"/cfg/repo/config.toml\"; write set:home:agent or set:repo:agent, or settle it with \
         use_mounts = [\"home:agent\"]"
    );

    let chosen = scope(
        SetKey::Mounts,
        aliases(&[("home", true), ("repo", true)]),
        two(),
        vec![SetChoice {
            index: 0,
            alias: alias("repo"),
            name: "agent".to_owned(),
        }],
    );
    let resolved = answer(&chosen, "agent").expect("the choice settles agent");
    assert_eq!(resolved.closure, 2);

    // A stale choice refuses the load even though nothing reads it: the project
    // asked for a set its source does not declare.
    let error = SourceScope::new(
        SetKey::Egress,
        Some(Path::new("/project/config.toml")),
        aliases(&[("home", true)]),
        vec![holder("home", Table::of(&[]))],
        vec![SetChoice {
            index: 3,
            alias: alias("home"),
            name: "corp".to_owned(),
        }],
    )
    .err()
    .expect("a stale choice is a load error");
    assert_eq!(
        error.to_string(),
        "use_egress[3]: source \"home\" declares no [egress_sets]; the choice must name a set \
         that source declares"
    );
}

/// A qualified reference answers from the file it names, and never falls back to
/// another holder's same-named set — or to a local name.
#[test]
fn a_qualified_reference_never_falls_back() {
    let scope = scope(
        SetKey::Mounts,
        aliases(&[("home", true), ("repo", true), ("gone", false)]),
        vec![
            holder("home", Table::of(&[("agent", 1)])),
            holder("repo", Table::of(&[])),
        ],
        Vec::new(),
    );
    let error = answer(&scope, "repo:agent").unwrap_err();
    assert_eq!(
        error.to_string(),
        "\"set:repo:agent\": source repo \"/cfg/repo/config.toml\" declares no mount set \"agent\""
    );
    assert!(answer(&scope, "home:agent").is_ok());
    // A declared file with no bytes answers before the namespace question.
    let error = answer(&scope, "gone:agent").unwrap_err();
    assert_eq!(
        error.to_string(),
        "\"set:gone:agent\": source gone \"/cfg/gone/config.toml\" does not exist, so it \
         declares no mount set"
    );
    // An undeclared alias names the aliases the project does declare.
    let error = answer(&scope, "nope:agent").unwrap_err();
    assert_eq!(
        error.to_string(),
        "\"set:nope:agent\": \"nope\" is not a source this project declares; it declares home, \
         repo, gone"
    );
    // An undeclared, present source has no table in P2, and still never falls back.
    let error = answer(&scope, "other:agent").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("is not a source this project declares")
    );
}

/// G9/A1: a named holder's captured verdict is read before its contents, so an
/// unverified tools-only file answers with its verdict and never with a sentence
/// about the sets it does not declare.
#[test]
fn a_named_holder_is_read_only_after_its_verdict() {
    let file = Path::new("/home/u/.config/agent-vm/config.toml");
    let mut measured = holder("home", Table::of(&[]));
    measured.file = Arc::from(file);
    measured.gate = HolderGate::Measured(ReferenceTrust::for_test_untrusted(
        file,
        Measurement::Refused(AuthorityRefusal::FileWritable),
    ));
    let scope = scope(
        SetKey::Egress,
        aliases(&[("home", true)]),
        vec![measured],
        Vec::new(),
    );
    let error = answer(&scope, "home:corp").unwrap_err();
    let rendered = error.to_string();
    assert!(
        rendered.contains("refuses a group- or other-writable config.toml"),
        "{rendered}"
    );
    assert!(
        !rendered.contains("declares no egress set"),
        "the table was read before the verdict: {rendered}"
    );
}

/// B1.1: a bare name the project's own table declares is a local graph edge, so a
/// forward local reference cannot bind to a source; a qualified reference bypasses
/// the local names entirely and becomes a foreign leaf.
///
/// Both keys, because the classification is the scope's and not one namespace's:
/// the mount and egress compilers reach it through the same `bind_project_entry`.
/// A project's *own* table is P3's (`config::tests::project_sets_bind_local_edges_before_any_lookup`),
/// so what is proved here is the rule each compiler will call: a bare local hit is
/// an edge with no lookup at all, a qualified hit is foreign, and an undeclared
/// bare name is a foreign leaf that a source answers.
#[test]
fn project_entries_bind_local_edges_before_any_lookup() {
    for key in [SetKey::Mounts, SetKey::Egress] {
        let scope = scope(
            key,
            aliases(&[("home", true)]),
            vec![holder("home", Table::of(&[("zz", 7), ("onlyhome", 9)]))],
            Vec::new(),
        );
        // (a) Forward local shadow: `zz` is one of the project's own names, so the
        // entry is an edge even though a source declares `zz` too.
        let edge: ProjectEdge<usize, u8> = scope
            .bind_project_entry(&reference("zz"), |name| (name == "zz").then_some(4))
            .expect("a local name binds without a lookup");
        match edge {
            ProjectEdge::Local(id) => assert_eq!(id, 4, "{key:?}"),
            ProjectEdge::Foreign(_) => {
                panic!("{key:?}: a local name bound to a foreign leaf")
            }
        }
        // (b) A qualified reference never consults the local names, even when the
        // project declares the same name: the shadow bypass (G9).
        match scope
            .bind_project_entry(&reference("home:zz"), |name| (name == "zz").then_some(4))
            .expect("home declares zz")
        {
            ProjectEdge::Foreign(resolved) => {
                assert_eq!(resolved.closure, 7, "{key:?}");
                assert_eq!(resolved.holder, Holder::Source(alias("home")), "{key:?}");
            }
            ProjectEdge::Local(_) => {
                panic!("{key:?}: a qualified reference bound to a local name")
            }
        }
        // (d) A foreign leaf is an already-compiled closure, never a cycle edge.
        match scope
            .bind_project_entry(&reference("onlyhome"), |_| None::<usize>)
            .expect("the unique source declares onlyhome")
        {
            ProjectEdge::Foreign(resolved) => assert_eq!(resolved.closure, 9, "{key:?}"),
            ProjectEdge::Local(_) => {
                panic!("{key:?}: an undeclared local name bound locally")
            }
        }
    }
}
