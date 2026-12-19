use super::*;

fn parse(raw: &[&str]) -> Result<IgnoreEgress, String> {
    IgnoreEgress::parse(&raw.iter().map(|text| text.to_string()).collect::<Vec<_>>())
        .map_err(|error| error.to_string())
}

/// Every spelling rule in one table, with the *reason* each refusal gives: the
/// checks run on the raw text in one order, and stating exactly one reason per
/// input is what pins that order. `udp://h` in particular must not reach the
/// allowance grammar (which would say `UdpHostname`) and `2001:db8::1` must not
/// reach the port check.
#[test]
fn ignore_names_are_bare_exact_hostnames() {
    for (input, canonical) in [
        ("api.example.com", "api.example.com"),
        ("Play.Example.COM.", "play.example.com"),
        ("build", "build"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
    ] {
        assert_eq!(
            IgnoredName::parse(input).unwrap().as_str(),
            canonical,
            "{input}"
        );
    }
    for (input, expected) in [
        ("tcp://h.example", IgnoreNameError::Scheme),
        ("tcp://h.example:443", IgnoreNameError::Scheme),
        ("udp://h.example", IgnoreNameError::Scheme),
        ("https://h.example", IgnoreNameError::Scheme),
        ("192.0.2.1", IgnoreNameError::Address),
        ("192.0.2.0/24", IgnoreNameError::Address),
        ("2001:db8::1", IgnoreNameError::Address),
        ("[::1]:443", IgnoreNameError::Address),
        ("h.example:443", IgnoreNameError::Port),
        ("h.example:53", IgnoreNameError::Port),
        ("h.example:0", IgnoreNameError::Port),
        ("", IgnoreNameError::Grammar(AllowanceError::Empty)),
        (
            "*.h.example",
            IgnoreNameError::Grammar(AllowanceError::MalformedAddress),
        ),
        (
            "host.microsandbox.internal",
            IgnoreNameError::Grammar(AllowanceError::HostAlias),
        ),
    ] {
        assert_eq!(IgnoredName::parse(input), Err(expected), "{input}");
    }
    // The reasons a reader sees, byte for byte. `udp://h.example` says *scheme*,
    // not the grammar's `UdpHostname`: a UDP scheme is refused for being a
    // scheme, as it is for the port it would imply.
    for (input, reason) in [
        (
            "tcp://h.example:443",
            "name the host without a scheme; an ignore covers the name on every port",
        ),
        (
            "h.example:53",
            "name the host without a port; an ignore covers the name on every port",
        ),
        (
            "2001:db8::1",
            "an IP address or CIDR cannot be ignored; only a hostname's refusals can",
        ),
        (
            "*.h.example",
            "not a hostname (one or more labels of ASCII letters, digits and '-', not ending \
             in a numeric label; write non-ASCII names as A-labels; no wildcards)",
        ),
        (
            "host.microsandbox.internal",
            "host.microsandbox.internal is the sandbox host; it is reached with --allow-host, \
             not requested",
        ),
    ] {
        assert_eq!(
            IgnoredName::parse(input).unwrap_err().to_string(),
            reason,
            "{input}"
        );
    }
    // Canonical spellings are one destination, so the set is bounded by the
    // names a tool ignores rather than by how often it spells them.
    assert_eq!(
        parse(&["A.example", "a.example.", "a.example"])
            .unwrap()
            .len(),
        1
    );
}

/// The declaration's own bounds, and which index a bad entry is reported at: the
/// **raw** index, because that is the position the reader can find in the file.
#[test]
fn ignore_egress_reports_raw_indices_and_its_bound() {
    let sixty_four: Vec<String> = (0..MAX_IGNORES)
        .map(|index| format!("n{index:02}.example"))
        .collect();
    assert_eq!(IgnoreEgress::parse(&sixty_four).unwrap().len(), MAX_IGNORES);
    let mut sixty_five = sixty_four.clone();
    sixty_five.push("one-too-many.example".into());
    assert_eq!(
        IgnoreEgress::parse(&sixty_five).unwrap_err().to_string(),
        "ignore_egress: more than 64 entries; ignore only the names the tool is known to try"
    );
    assert_eq!(
        parse(&["ok.example", "also.example", "tcp://bad.example"]).unwrap_err(),
        "ignore_egress[2]: name the host without a scheme; an ignore covers the name on every \
         port"
    );
    assert_eq!(
        parse(&["ok.example", "192.0.2.1"]).unwrap_err(),
        "ignore_egress[1]: an IP address or CIDR cannot be ignored; only a hostname's refusals \
         can"
    );
}

/// The conflict index is the raw one too, and a name requested on *any* port
/// conflicts: an ignore covers every port, so a port-specific request is still a
/// contradiction.
#[test]
fn first_conflict_names_the_raw_index_of_a_requested_name() {
    let requests = NetworkRequests::parse(&["x.example:8443".into()]).unwrap();
    let raw: Vec<String> = ["z.example", "X.Example.", "x.example", "x.example:8443"]
        .iter()
        .map(|text| text.to_string())
        .collect();
    let (position, name) = first_conflict(&raw, &requests).expect("the second entry conflicts");
    assert_eq!(position, 1);
    assert_eq!(name.as_str(), "x.example");
    // A different name never conflicts, and neither does another port's spelling
    // of a name nobody requests.
    let requests = NetworkRequests::parse(&["other.example".into()]).unwrap();
    assert_eq!(first_conflict(&raw, &requests), None);
}

/// T-attempt-1 (ADR-0088 decision 2): an attempt is ignorable exactly when the
/// very predicate `access allow` uses would grant its name.
///
/// The sweep is over every coordinate that predicate reads — the eight egress
/// sites of `refusal::classify` plus `secret-violation`, both layers, all five
/// name sources, both protocols and a port present or absent — so the two rules
/// cannot drift, and a subdomain is still not the name.
#[test]
fn an_attempt_is_ignored_exactly_when_access_allow_would_grant_its_name() {
    use crate::allowances::grantable_destination;
    use crate::egress_policy::Allowance;
    use crate::refusal::Ingested;
    use crate::refusal::tests::{refusal, session, session_with_ignores};
    use microsandbox::logs::{NameSource, RefusalLayer, RefusalSite};
    use microsandbox_types::Protocol;

    let sites = [
        RefusalSite::TcpSyn,
        RefusalSite::TcpHostname,
        RefusalSite::TlsSni,
        RefusalSite::Udp,
        RefusalSite::Icmp,
        RefusalSite::DnsQuery,
        RefusalSite::DnsResolver,
        RefusalSite::HttpAuthority,
        RefusalSite::SecretViolation,
    ];
    let layers = [RefusalLayer::Tenant, RefusalLayer::Platform];
    let sources = [
        NameSource::DnsQuery,
        NameSource::Sni,
        NameSource::HttpHost,
        NameSource::DnsCache,
        NameSource::Absent,
    ];
    let protocols = [Protocol::Tcp, Protocol::Udp];
    let ports = [Some(443u16), None];
    let mut compared = 0;
    for site in sites {
        for layer in layers {
            for source in sources {
                for protocol in protocols {
                    for port in ports {
                        let record = refusal(
                            1,
                            site,
                            layer,
                            protocol,
                            "203.0.113.10",
                            port,
                            Some("x.example"),
                            source,
                            2,
                        );
                        // What `access allow` would make of this one attempt,
                        // asked of a session that declared nothing.
                        let mut plain = session();
                        plain.ingest(&record);
                        let grantable = plain.snapshot().entries.first().is_some_and(|entry| {
                            matches!(grantable_destination(entry), Ok(Allowance::Hostname(_)))
                        });
                        // What the ignore set makes of the same attempt.
                        let mut guarded = session_with_ignores(&[("x.example", "agy")]);
                        let (update, ingested) = guarded
                            .ingest_attempt(&record)
                            .expect("a refusal changes something");
                        let entry = update.entry.expect("a new row");
                        assert_eq!(
                            entry.ignored.is_some(),
                            grantable,
                            "{site:?}/{layer:?}/{source:?}/{protocol:?}/{port:?}"
                        );
                        assert_eq!(matches!(ingested, Ingested::Quiet), grantable);
                        compared += 1;
                    }
                }
            }
        }
    }
    assert_eq!(
        compared,
        sites.len() * layers.len() * sources.len() * protocols.len() * ports.len()
    );

    // A subdomain is a name an allow would grant, and never the name an ignore
    // declares: the unit is the exact hostname.
    let deeper = refusal(
        1,
        RefusalSite::DnsQuery,
        RefusalLayer::Tenant,
        Protocol::Udp,
        "100.96.0.1",
        Some(53),
        Some("a.x.example"),
        NameSource::DnsQuery,
        2,
    );
    let mut guarded = session_with_ignores(&[("x.example", "agy")]);
    let (update, ingested) = guarded.ingest_attempt(&deeper).unwrap();
    assert!(update.entry.unwrap().ignored.is_none());
    assert!(matches!(ingested, Ingested::Announced { .. }));
}

/// #904 PR 1: the paginated read is the whole map, once, in canonical order, and
/// the first declarer is the one listed.
///
/// The oracle is derived independently from one scrambled declaration list, and
/// the map under test is built by replaying **that same list**, so duplicates and
/// spelling variants are inside the range a page actually returns. A map rebuilt
/// from the sorted, deduplicated oracle would page a set that never had the
/// duplicates in it, and first-wins could be last-wins without failing here.
///
/// Page boundaries are driven at the sizes that can differ — 0, 1, one short of a
/// page, exactly one page, one past it and the whole fixture — because an
/// off-by-one in `more` or in the cursor only shows there.
#[test]
fn adopted_pages_preserve_first_declarer_and_canonical_order() {
    use crate::refusal::SessionId;
    use std::collections::{BTreeMap, BTreeSet};

    let session = SessionId::parse("aaaabbbb").unwrap();

    // `a.example` is declared three times in three spellings by three tools, and
    // it is the *first* name, so every non-empty size below pages it.
    let mut declarations: Vec<(String, String)> = vec![
        ("A.Example.".to_owned(), "alpha".to_owned()),
        ("a.example".to_owned(), "beta".to_owned()),
        ("a.example.".to_owned(), "gamma".to_owned()),
        ("x.example.com".to_owned(), "delta".to_owned()),
    ];
    // 1,024 more, inserted in descending order so no page can match insertion
    // order by accident. One name carries a tool label whose 64-byte prefix cuts
    // inside a multibyte scalar, so the listing must cut where the mark cuts.
    let multibyte = format!("a{}", "ü".repeat(40));
    let multibyte_prefix = format!("a{}", "ü".repeat(31));
    assert_eq!(multibyte_prefix.len(), 63);
    for index in (0..1024).rev() {
        let tool = if index == 7 {
            multibyte.clone()
        } else {
            "build".to_owned()
        };
        declarations.push((format!("host{index:04}.example"), tool));
    }

    // The oracle: canonical name -> first declarer, in canonical order. First
    // wins, which is what `insert_first` promises and what the fold relies on.
    let mut oracle: BTreeMap<String, String> = BTreeMap::new();
    for (spelling, tool) in &declarations {
        let name = IgnoredName::parse(spelling).unwrap();
        oracle
            .entry(name.as_str().to_owned())
            .or_insert_with(|| tool.clone());
    }
    let expected: Vec<(String, String)> = oracle.into_iter().collect();
    assert_eq!(
        expected[0].0, "a.example",
        "the duplicate group sorts first"
    );
    assert_eq!(expected[0].1, "alpha", "the first declarer wins");
    assert_eq!(expected.last().unwrap().0, "x.example.com");

    // Replay the same declarations, keeping only names in `keep`, so the map a
    // page reads is built the way a launch builds it.
    let replay = |keep: &BTreeSet<String>| -> DeclaredIgnores {
        let mut declared = DeclaredIgnores::default();
        for (spelling, tool) in &declarations {
            let name = IgnoredName::parse(spelling).unwrap();
            if keep.contains(name.as_str()) {
                declared.insert_first_with_source(&name, tool, super::DeclaredSource::built_in());
            }
        }
        declared
    };

    for size in [0usize, 1, 2, 511, 512, 513, expected.len()] {
        let keep: BTreeSet<String> = expected
            .iter()
            .take(size)
            .map(|(name, _)| name.clone())
            .collect();
        let declared = replay(&keep);
        assert_eq!(
            declared.len(),
            size,
            "{size}: the fixture is the subset asked for"
        );
        let mut rows: Vec<(String, WireSource)> = Vec::new();
        let mut after: Option<IgnoredName> = None;
        let mut pages = 0usize;
        loop {
            let page = declared.page(&session, after.as_ref());
            pages += 1;
            assert!(
                page.rows.len() <= super::listing::PAGE_NAMES,
                "{size}: a page carried more than PAGE_NAMES"
            );
            if page.more {
                assert_eq!(
                    page.rows.len(),
                    super::listing::PAGE_NAMES,
                    "{size}: `more` without a full page"
                );
            }
            let (page_rows, more) = page
                .clone()
                .checked(&session, after.as_ref())
                .expect("a page this build wrote is one it reads");
            assert_eq!(more, page.more);
            if let Some(last) = page_rows.last() {
                after = Some(last.name().clone());
            }
            for row in page_rows {
                assert_eq!(row.sources().len(), 1, "{size}: one tool source per name");
                let [source] = row.sources() else {
                    unreachable!()
                };
                rows.push((row.name().as_str().to_owned(), source.clone()));
            }
            if !more {
                break;
            }
            assert!(pages < 8, "{size}: the continuation did not terminate");
        }
        // The concatenation is the fixture, in order, once each.
        let names: Vec<&str> = rows.iter().map(|(name, _)| name.as_str()).collect();
        let wanted: Vec<&str> = expected
            .iter()
            .take(size)
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(
            names, wanted,
            "{size}: pages lost, repeated or reordered a name"
        );
        // The first declarer, with the same clipped prefix the mark would carry.
        for ((_, source), (_, tool)) in rows.iter().zip(expected.iter().take(size)) {
            match source {
                WireSource::Tool { label, clipped } => {
                    let cut = if tool == &multibyte {
                        multibyte_prefix.as_str()
                    } else {
                        tool.as_str()
                    };
                    assert_eq!(label, cut, "{size}: the first declarer's label");
                    assert_eq!(*clipped, tool.len() != cut.len(), "{size}: clipping");
                }
                WireSource::Session { .. } | WireSource::Project { .. } => {
                    unreachable!("a declared-only page carries tool sources only")
                }
            }
        }
        let expected_pages = match size {
            0 | 1 | 2 | 511 | 512 => 1,
            513 => 2,
            size if size == expected.len() => 3,
            _ => unreachable!(),
        };
        assert_eq!(pages, expected_pages, "{size}");
    }
}
