//! The launch-notice examples in `docs/operations/egress.md`, pinned byte for byte, a submodule
//! of `egress_policy::tests` so the shared helpers (`resolve_saved_with_tools`,
//! `reference_tools`, `empty_cli`, `REFERENCE_USER_FILE`) are in scope.
//!
//! Each block below is one stated launch's notice. The `==> Egress authority:`
//! header is elided in the doc (it only names the reader's own config path); every
//! other line, in order, is the build's own bytes.

use super::*;

/// The notice as the doc prints it: every line except the authority header.
fn notice(text: &str) -> String {
    text.lines()
        .filter(|line| !line.starts_with("==> Egress authority: "))
        .map(|line| format!("{line}\n"))
        .collect()
}

fn notice_of(authority: &EgressAuthority) -> String {
    let mut out = Vec::new();
    authority.write_notices(&mut out).unwrap();
    notice(&String::from_utf8(out).unwrap())
}

/// the egress page § Egress references: one reference, three tiers.
#[test]
fn usage_reference_examples_print_these_bytes() {
    let sets = reference_sets(&[("fetcher", &["api.example.com:443", "git.example.com:8443"])]);

    // (i) `[network] allow_egress = ["set:fetcher"]`: persisted only, so no tag.
    let persisted =
        resolve_saved_with_tools(Default::default(), &["set:fetcher"], empty_cli(), &sets);
    assert_eq!(
        notice_of(&persisted),
        "==> Egress policy: allowing TLS to fetcher (1) on ports 443\n\
==> Egress policy: allowing TLS to fetcher (1) on ports 8443\n\
==> list: agent-vm access egress\n"
    );

    // (ii) the same reference in both tiers: one line per port set, each tagged
    // with both tiers.
    let both = resolve_saved_with_tools(
        Default::default(),
        &["set:fetcher"],
        CliEgress {
            allowances: &["set:fetcher".into()],
            ..empty_cli()
        },
        &sets,
    );
    assert_eq!(
        notice_of(&both),
        "==> Egress policy: allowing TLS to fetcher (1) on ports 443 (persisted grants and --allow-egress)\n\
==> Egress policy: allowing TLS to fetcher (1) on ports 8443 (persisted grants and --allow-egress)\n\
==> list: agent-vm access egress\n"
    );

    // (iii) a CLI reference beside a bare literal: the literal keeps its own
    // name, and it widens to every intercepted port, so it gets its own line.
    let cli = resolve_saved_with_tools(
        Default::default(),
        &[],
        CliEgress {
            allowances: &["set:fetcher".into(), "bare.example.com".into()],
            ..empty_cli()
        },
        &sets,
    );
    assert_eq!(
        notice_of(&cli),
        "==> Egress policy: allowing TLS to fetcher (1) on ports 443 (--allow-egress)\n\
==> Egress policy: allowing TLS to fetcher (1) on ports 8443 (--allow-egress)\n\
==> Egress policy: allowing TLS to bare.example.com on ports 443, 8443 (--allow-egress)\n\
==> list: agent-vm access egress\n"
    );
}

/// the egress page § Egress sets: the `[egress_sets]` fixture declared there.
fn usage_set_namespace() -> crate::egress_reference::EgressNamespace {
    crate::egress_reference::test_support::user_namespace(
        std::path::Path::new(REFERENCE_USER_FILE),
        &[],
        Some(
            "corp = [\"git.corp.example\", \"tcp://registry.corp.example:8443\", \"10.0.0.5\"]\n\
             agents = [\"tcp://api.openai.com:443\", \"tcp://api.anthropic.com:443\", \"set:corp\"]\n",
        ),
    )
}

/// the egress page § Egress sets, notices: `[network] allow_egress = ["set:agents"]`, and
/// the same key naming a tool and the set that nests it.
#[test]
fn usage_set_examples_print_these_bytes() {
    let namespace = usage_set_namespace();

    // `[network] allow_egress = ["set:agents"]`: every hostname the set granted
    // is counted under the set's own name, per port set.
    let persisted =
        resolve_saved_with_tools(Default::default(), &["set:agents"], empty_cli(), &namespace);
    assert_eq!(
        notice_of(&persisted),
        "==> Egress policy: allowing 10.0.0.5/32 (persisted grants via set:agents)\n\
==> Egress policy: allowing TLS to agents (2) on ports 443\n\
==> Egress policy: allowing TLS to agents (1) on ports 443, 8443\n\
==> Egress policy: allowing TLS to agents (1) on ports 8443\n\
==> list: agent-vm access egress\n"
    );

    // `[network] allow_egress = ["set:corp", "set:agents"]`: a name both sets
    // grant counts toward each, in written order.
    let cli = resolve_saved_with_tools(
        Default::default(),
        &["set:corp", "set:agents"],
        empty_cli(),
        &namespace,
    );
    assert_eq!(
        notice_of(&cli),
        "==> Egress policy: allowing 10.0.0.5/32 (persisted grants via set:corp and set:agents)\n\
==> Egress policy: allowing TLS to corp (1), agents (1) on ports 443, 8443\n\
==> Egress policy: allowing TLS to corp (1), agents (1) on ports 8443\n\
==> Egress policy: allowing TLS to agents (2) on ports 443\n\
==> list: agent-vm access egress\n"
    );
}

/// #738 B4.5: the two-holder notice block, recorded rather than predicted (G17).
///
/// Two files declare `corp` with distinguishable destinations, so the collapsed
/// line must say which holder each row came from: `ALIAS:NAME` for a source,
/// bare `NAME` for the project. Every single-holder launch keeps today's bytes,
/// which the twin below pins.
#[test]
fn a_two_holder_notice_block_is_pinned() {
    use crate::config_sets::scope::{LaunchScope, SetKey, SourceHolder, SourceScope};
    use crate::config_sources::SourceAlias;
    use crate::egress_reference::{AllowanceEntry, ReferenceScope, resolve};

    let home_file = std::path::Path::new(REFERENCE_USER_FILE);
    let repo_file = std::path::Path::new("/home/u/repo/config.toml");
    let project_file = std::path::Path::new("/project/config.toml");
    let home = crate::egress_reference::test_support::user_namespace(
        home_file,
        &[],
        Some("corp = [\"tcp://git.home.example:443\"]\n"),
    );
    let repo = crate::egress_reference::test_support::user_namespace(
        repo_file,
        &[],
        Some("corp = [\"tcp://git.repo.example:8443\"]\n"),
    );
    let scope = |with_repo: bool| -> LaunchScope<crate::egress_reference::EgressNamespace> {
        let aliases = crate::config_sources::AliasScope::new(
            [
                (SourceAlias::home(), home_file),
                (SourceAlias::parse("repo").unwrap(), repo_file),
            ]
            .into_iter()
            .map(|(alias, path)| crate::config_sources::DeclaredAlias {
                alias,
                present: true,
                path: path.to_path_buf(),
            })
            .collect(),
            Some(SourceAlias::home()),
        );
        let mut holders = vec![SourceHolder {
            alias: SourceAlias::home(),
            file: std::sync::Arc::from(home_file),
            describe: format!("user config {}", crate::one_line::quoted_path(home_file)),
            gate: crate::config_sets::scope::HolderGate::ReadGate,
            table: home.clone(),
        }];
        if with_repo {
            holders.push(SourceHolder {
                alias: SourceAlias::parse("repo").unwrap(),
                file: std::sync::Arc::from(repo_file),
                describe: format!("source repo {}", crate::one_line::quoted_path(repo_file)),
                gate: crate::config_sets::scope::HolderGate::ReadGate,
                table: repo.clone(),
            });
        }
        // `use_egress = ["home:corp"]`: the unqualified spelling in the project's
        // own `[network]` is settled, so it is a lookup rather than a conflict.
        SourceScope::new(
            SetKey::Egress,
            Some(project_file),
            aliases,
            holders,
            vec![crate::config_sets::scope::SetChoice {
                index: 0,
                alias: SourceAlias::home(),
                name: "corp".to_owned(),
            }],
        )
        .expect("the fixture's choice is valid")
        .launch(None)
    };
    let parse = |text: &str| AllowanceEntry::parse(text).expect("a valid entry");

    // The project writes two spellings of one identity, and the command line
    // names the other holder's same-named set.
    let two = scope(true);
    let persisted = resolve(
        vec![parse("set:corp"), parse("set:home:corp")],
        Some(ReferenceScope::Project {
            scope: &two,
            file: project_file,
        }),
    )
    .expect("both spellings are one identity");
    let user = crate::user_network::UserNetwork::for_test_resolved(project_file, persisted);
    let cli = ["set:repo:corp".to_owned()];
    let authority = EgressAuthority::resolve(
        CliEgress {
            allowances: &cli,
            ..empty_cli()
        },
        Some(user.egress()),
        Some(&two),
        None,
    )
    .expect("repo declares corp");
    assert_eq!(
        notice_of(&authority),
        "==> Egress policy: allowing TLS to home:corp (1) on ports 443\n\
==> Egress policy: allowing TLS to repo:corp (1) on ports 8443 (--allow-egress)\n\
==> list: agent-vm access egress\n",
    );

    // The twin, with only the default user file holding `corp`: today's bytes, and
    // no `on ports 443` because 443 is the only intercepted port (A4).
    let one = scope(false);
    let persisted = resolve(
        vec![parse("set:corp")],
        Some(ReferenceScope::Project {
            scope: &one,
            file: project_file,
        }),
    )
    .expect("home declares corp");
    let user = crate::user_network::UserNetwork::for_test_resolved(project_file, persisted);
    let authority = EgressAuthority::resolve(empty_cli(), Some(user.egress()), Some(&one), None)
        .expect("one holder answers");
    assert_eq!(
        notice_of(&authority),
        "==> Egress policy: allowing TLS to corp (1)\n\
==> list: agent-vm access egress\n",
    );
}
