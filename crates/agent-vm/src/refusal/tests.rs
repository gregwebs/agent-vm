//! The coalescing table, the ID derivation and the counters.
//!
//! The toy run here is §5's table, record for record, with the golden IDs
//! computed from the documented derivation. It is the one test a reader should
//! be able to follow without opening any other file.

use super::*;
use microsandbox::logs::{LogSource, NetworkSuppressed, PlaceholderLocation, SecretRefusalReason};
use microsandbox_types::Protocol;

/// The `NetworkLogRecord` envelope's timestamp type.
type At = chrono::DateTime<chrono::Utc>;

const SID: &str = "3f9a12c4";
/// 2025-10-09T09:33:20Z. Every record below is a whole second after it.
const BASE_MS: i64 = 1_760_000_000_000;

/// The golden IDs from §5, computed by hand from the documented derivation.
const E1: &str = "46d712fd";
const E2: &str = "71aca03c";
const E3: &str = "88f5da9d";
const E4: &str = "a00b2078";
const E5: &str = "310ba275";

fn at(offset_secs: i64) -> At {
    At::from_timestamp_millis(BASE_MS + offset_secs * 1000).unwrap()
}

pub(crate) fn session() -> SessionRefusals {
    SessionRefusals::new(SessionInfo {
        id: SessionId::parse(SID).unwrap(),
        pid: 4242,
        started_ms: BASE_MS,
        socket: true,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn refusal(
    offset_secs: i64,
    site: RefusalSite,
    layer: RefusalLayer,
    protocol: Protocol,
    ip: &str,
    port: Option<u16>,
    name: Option<&str>,
    source: NameSource,
    revision: u64,
) -> NetworkLogRecord {
    NetworkLogRecord {
        v: 1,
        t: at(offset_secs),
        s: LogSource::Network,
        event: NetworkLogEvent::Refusal(NetworkRefusal {
            site,
            layer,
            protocol,
            dst_ip: ip.parse().ok(),
            dst_port: port,
            name: name.map(str::to_owned),
            name_source: source,
            revision,
            credential: None,
            location: None,
            reason: None,
        }),
    }
}

fn suppressed(offset_secs: i64, count: u64) -> NetworkLogRecord {
    NetworkLogRecord {
        v: 1,
        t: at(offset_secs),
        s: LogSource::Network,
        event: NetworkLogEvent::Suppressed(NetworkSuppressed {
            site: RefusalSite::Udp,
            count,
        }),
    }
}

/// §5's eight records, in order.
fn toy_records() -> Vec<NetworkLogRecord> {
    vec![
        // 1: tcp-syn tenant tcp 203.0.113.10:443, api.example.com (dns-cache)
        refusal(
            1,
            RefusalSite::TcpSyn,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "203.0.113.10",
            Some(443),
            Some("api.example.com"),
            NameSource::DnsCache,
            2,
        ),
        // 2: the same destination, one second later.
        refusal(
            2,
            RefusalSite::TcpSyn,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "203.0.113.10",
            Some(443),
            Some("api.example.com"),
            NameSource::DnsCache,
            2,
        ),
        // 3: dns-query tenant udp 100.96.0.1:53, blocked.example
        refusal(
            3,
            RefusalSite::DnsQuery,
            RefusalLayer::Tenant,
            Protocol::Udp,
            "100.96.0.1",
            Some(53),
            Some("blocked.example"),
            NameSource::DnsQuery,
            2,
        ),
        // 4: tls-sni tcp 198.51.100.7:443, cdn.example (sni)
        refusal(
            4,
            RefusalSite::TlsSni,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "198.51.100.7",
            Some(443),
            Some("cdn.example"),
            NameSource::Sni,
            2,
        ),
        // 5: the same *name* in another case, from another address.
        refusal(
            5,
            RefusalSite::TlsSni,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "198.51.100.8",
            Some(443),
            Some("CDN.example"),
            NameSource::Sni,
            2,
        ),
        // 6: icmp platform 10.0.0.7 — the platform floor, not a denial.
        refusal(
            6,
            RefusalSite::Icmp,
            RefusalLayer::Platform,
            Protocol::Icmpv4,
            "10.0.0.7",
            None,
            None,
            NameSource::Absent,
            1,
        ),
        // 7: one suppressed report, never an entry.
        suppressed(7, 4744),
        // 8: udp tenant 203.0.113.10:443 — E1's address and port, another protocol.
        refusal(
            8,
            RefusalSite::Udp,
            RefusalLayer::Tenant,
            Protocol::Udp,
            "203.0.113.10",
            Some(443),
            None,
            NameSource::Absent,
            2,
        ),
    ]
}

fn ingest_all(session: &mut SessionRefusals, records: &[NetworkLogRecord]) -> Vec<Update> {
    records
        .iter()
        .filter_map(|record| session.ingest(record))
        .collect()
}

#[test]
fn toy_records_coalesce_into_the_documented_entries() {
    let mut session = session();
    let updates = ingest_all(&mut session, &toy_records());
    // Eight records, eight changes: every one of them moved something.
    assert_eq!(updates.len(), 8);
    let snapshot = session.snapshot();
    assert_eq!(
        snapshot
            .entries
            .iter()
            .map(|entry| entry.id.as_str())
            .collect::<Vec<_>>(),
        [E1, E2, E3, E4, E5]
    );

    let by_id = |id: &str| {
        snapshot
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .unwrap_or_else(|| panic!("{id} is an entry"))
    };

    // E1: address-shaped, coalesced twice, last seen at its second record.
    let e1 = by_id(E1);
    assert_eq!(e1.count, 2);
    assert_eq!(e1.first_ms, BASE_MS + 1000);
    assert_eq!(e1.last_ms, BASE_MS + 2000);
    assert_eq!(
        e1.key.destination,
        Destination::Address {
            protocol: "tcp".into(),
            ip: Some("203.0.113.10".parse().unwrap()),
            port: Some(443),
        }
    );
    // The DNS-cache name is evidence, not a destination.
    assert_eq!(e1.name.as_ref().unwrap().name, "api.example.com");
    assert_eq!(e1.name.as_ref().unwrap().source, "dns-cache");
    assert_eq!(e1.key.kind, Kind::NetworkDenial);

    // E2: the name the guest asked for is the destination.
    let e2 = by_id(E2);
    assert_eq!(
        e2.key.destination,
        Destination::DnsName {
            name: "blocked.example".into()
        }
    );
    assert_eq!(e2.name.as_ref().unwrap().source, "dns-query");

    // E3: two spellings of one name, from two addresses; the address is evidence.
    let e3 = by_id(E3);
    assert_eq!(
        e3.key.destination,
        Destination::Host {
            protocol: "tcp".into(),
            name: "cdn.example".into(),
            port: Some(443),
        }
    );
    assert_eq!(e3.count, 2);
    assert_eq!(e3.last_ip, Some("198.51.100.8".parse().unwrap()));
    // The first spelling is what the entry was created with; a later record's
    // case does not rewrite the name a reader may already have copied.
    assert_eq!(e3.name.as_ref().unwrap().name, "cdn.example");

    // E4: the platform layer is a policy lock whatever the site says.
    let e4 = by_id(E4);
    assert_eq!(e4.key.kind, Kind::PolicyLock);
    assert_eq!(e4.reason(), "can't be allowed: platform policy");

    // E5: E1's address and port but another protocol is another destination.
    let e5 = by_id(E5);
    assert_ne!(e5.id, E1);
    assert_eq!(e5.key.kind, Kind::NetworkDenial);

    // The suppressed report is a session counter, never an entry.
    assert_eq!(snapshot.suppressed, 4744);
    assert_eq!(snapshot.entries.len(), 5);
    assert_eq!(snapshot.lost, 0);
    assert!(!snapshot.gap);
    // Every record bumped the revision.
    assert_eq!(snapshot.rev, 8);
}

#[test]
fn key_bytes_and_id_golden_vectors() {
    // (expected bytes, key, how many lines the bytes hold).
    let cases: [(&str, EntryKey, usize); 4] = [
        (
            "network-denial\naddress\ntcp\n203.0.113.10\n443\n",
            EntryKey {
                kind: Kind::NetworkDenial,
                destination: Destination::Address {
                    protocol: "tcp".into(),
                    ip: Some("203.0.113.10".parse().unwrap()),
                    port: Some(443),
                },
                credential: None,
            },
            6,
        ),
        (
            "network-denial\nhost\ntcp\n\n443\ncdn.example",
            EntryKey {
                kind: Kind::NetworkDenial,
                destination: Destination::Host {
                    protocol: "tcp".into(),
                    name: "cdn.example".into(),
                    port: Some(443),
                },
                credential: None,
            },
            6,
        ),
        (
            "network-denial\ndns-name\n\n\n\nblocked.example",
            EntryKey {
                kind: Kind::NetworkDenial,
                destination: Destination::DnsName {
                    name: "blocked.example".into(),
                },
                credential: None,
            },
            6,
        ),
        // Only a credential refusal carries the seventh line, which is what keeps
        // every ID a log already holds where it is.
        (
            "credential-refusal\naddress\ntcp\n203.0.113.10\n443\n\nMSB_AGENT_VM_ANTHROPIC_UNUSED",
            EntryKey {
                kind: Kind::CredentialRefusal,
                destination: Destination::Address {
                    protocol: "tcp".into(),
                    ip: Some("203.0.113.10".parse().unwrap()),
                    port: Some(443),
                },
                credential: Some("MSB_AGENT_VM_ANTHROPIC_UNUSED".into()),
            },
            7,
        ),
    ];
    for (expected, key, lines) in cases {
        assert_eq!(String::from_utf8(key_bytes(&key)).unwrap(), expected);
        // An absent field is the empty string, so the field count is fixed.
        assert_eq!(expected.split('\n').count(), lines);
        assert_eq!(refusal_id(SID, &key, 0).len(), 8);
        // `n` is part of the derivation, so a collision has a second answer.
        assert_ne!(refusal_id(SID, &key, 0), refusal_id(SID, &key, 1));
        // The session is, too: the same destination in two sessions differs.
        assert_ne!(refusal_id(SID, &key, 0), refusal_id("00000000", &key, 0));
    }
    // The credential is a coordinate, so it moves the ID: two credentials refused
    // at one destination are two rows, and a record that named none is a third.
    let credential_key = |credential: Option<&str>| EntryKey {
        kind: Kind::CredentialRefusal,
        destination: Destination::Address {
            protocol: "tcp".into(),
            ip: Some("203.0.113.10".parse().unwrap()),
            port: Some(443),
        },
        credential: credential.map(str::to_owned),
    };
    let anthropic = refusal_id(
        SID,
        &credential_key(Some("MSB_AGENT_VM_ANTHROPIC_UNUSED")),
        0,
    );
    let openai = refusal_id(SID, &credential_key(Some("MSB_AGENT_VM_OPENAI_UNUSED")), 0);
    let unnamed = refusal_id(SID, &credential_key(None), 0);
    assert_ne!(anthropic, openai);
    assert_ne!(anthropic, unnamed);
    assert_ne!(openai, unnamed);
    // The five toy entries, as published in §5.
    let mut session = session();
    ingest_all(&mut session, &toy_records());
    let ids: Vec<String> = session
        .snapshot()
        .entries
        .iter()
        .map(|entry| entry.id.clone())
        .collect();
    assert_eq!(ids, [E1, E2, E3, E4, E5]);
}

#[test]
fn ids_are_assigned_once_and_unique_within_a_session() {
    let mut session = session();
    let mut record = toy_records().remove(0);
    // The same destination twice: one entry, one ID, two counts.
    session.ingest(&record);
    let first = session.snapshot().entries[0].id.clone();
    session.ingest(&record);
    assert_eq!(session.snapshot().entries.len(), 1);
    assert_eq!(session.snapshot().entries[0].id, first);
    assert_eq!(session.snapshot().entries[0].count, 2);

    // Every entry the toy run keeps has an ID nothing else in it uses.
    let mut all = self::session();
    ingest_all(&mut all, &toy_records());
    let ids: Vec<String> = all.snapshot().ids().map(str::to_owned).collect();
    let unique: std::collections::BTreeSet<&String> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len());

    // A later destination gets an ID of its own, and the entries before it keep
    // theirs: an ID is assigned once and never recomputed.
    record = toy_records().remove(2);
    let before = all.snapshot().rev;
    all.ingest(&record);
    assert!(all.snapshot().rev > before);
    let after: Vec<String> = all.snapshot().ids().map(str::to_owned).collect();
    assert_eq!(&after[..ids.len()], ids.as_slice());
    assert_eq!(
        ids.iter().collect::<std::collections::BTreeSet<_>>().len(),
        ids.len()
    );
}

#[test]
fn names_coalesce_case_insensitively() {
    let mut session = session();
    for (offset, name) in [(1, "CDN.example"), (2, "cdn.EXAMPLE"), (3, "cdn.example")] {
        session.ingest(&refusal(
            offset,
            RefusalSite::TlsSni,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "198.51.100.7",
            Some(443),
            Some(name),
            NameSource::Sni,
            1,
        ));
    }
    let snapshot = session.snapshot();
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].count, 3);
    // The key is the lowercased name; the displayed name is what arrived first.
    assert_eq!(
        snapshot.entries[0].key.destination,
        Destination::Host {
            protocol: "tcp".into(),
            name: "cdn.example".into(),
            port: Some(443),
        }
    );
    assert_eq!(
        snapshot.entries[0].name.as_ref().unwrap().name,
        "CDN.example"
    );
}

#[test]
fn suppressed_adds_to_the_session_never_an_entry() {
    let mut session = session();
    let update = session.ingest(&suppressed(1, 10)).expect("a change");
    assert_eq!(update.suppressed, 10);
    assert!(update.entry.is_none());
    let update = session.ingest(&suppressed(2, 5)).expect("a change");
    assert_eq!(update.suppressed, 15);
    assert!(session.snapshot().entries.is_empty());
}

#[test]
fn a_new_destination_past_512_is_counted_lost() {
    let mut session = session();
    for host in 0..(MAX_ENTRIES_PER_SESSION as u16 + 3) {
        session.ingest(&refusal(
            1,
            RefusalSite::TcpSyn,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            &format!("10.0.0.{}", host / 256 + 1),
            Some(host + 1),
            None,
            NameSource::Absent,
            1,
        ));
    }
    let snapshot = session.snapshot();
    assert_eq!(snapshot.entries.len(), MAX_ENTRIES_PER_SESSION);
    assert_eq!(snapshot.lost, 3);
    // A destination that is already kept still coalesces past the cap: the
    // budget is on distinct destinations, not on records.
    let update = session
        .ingest(&refusal(
            2,
            RefusalSite::TcpSyn,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "10.0.0.1",
            Some(1),
            None,
            NameSource::Absent,
            1,
        ))
        .expect("a change");
    assert_eq!(update.lost, 3);
    assert!(update.entry.is_some());
}

#[test]
fn counters_saturate() {
    let mut session = session();
    let mut update = session.ingest(&suppressed(1, u64::MAX)).unwrap();
    assert_eq!(update.suppressed, u64::MAX);
    update = session.ingest(&suppressed(2, 1)).unwrap();
    assert_eq!(update.suppressed, u64::MAX);
    let snapshot = session.snapshot();
    assert_eq!(snapshot.rev, 2);
}

#[test]
fn every_refusal_site_has_a_kind() {
    // `RefusalSite::ALL` is exhaustive by construction (its `index` match has no
    // wildcard), so iterating it covers every site this build can name.
    for site in RefusalSite::ALL {
        let kind = classify(site, RefusalLayer::Tenant);
        assert!(
            [
                Kind::NetworkDenial,
                Kind::PolicyLock,
                Kind::CredentialRefusal
            ]
            .contains(&kind),
            "{site:?}"
        );
        // The platform floor outranks any site.
        assert_eq!(classify(site, RefusalLayer::Platform), Kind::PolicyLock);
    }
    // The documented split, site by site.
    for site in [
        RefusalSite::TcpSyn,
        RefusalSite::TcpHostname,
        RefusalSite::TlsSni,
        RefusalSite::Udp,
        RefusalSite::Icmp,
        RefusalSite::DnsQuery,
        RefusalSite::DnsResolver,
        RefusalSite::HttpAuthority,
    ] {
        assert_eq!(classify(site, RefusalLayer::Tenant), Kind::NetworkDenial);
    }
    assert_eq!(
        classify(RefusalSite::SecretViolation, RefusalLayer::Tenant),
        Kind::CredentialRefusal
    );
    for site in [
        RefusalSite::UdpQuic,
        RefusalSite::TcpDot,
        RefusalSite::DnsRebind,
    ] {
        assert_eq!(classify(site, RefusalLayer::Tenant), Kind::PolicyLock);
    }
}

#[test]
fn platform_layer_is_always_a_policy_lock() {
    let mut session = session();
    session.ingest(&refusal(
        1,
        RefusalSite::TcpSyn,
        RefusalLayer::Platform,
        Protocol::Tcp,
        "203.0.113.10",
        Some(443),
        None,
        NameSource::Absent,
        1,
    ));
    let entry = &session.snapshot().entries[0];
    assert_eq!(entry.key.kind, Kind::PolicyLock);
    assert_eq!(entry.layer, "platform");
    assert_eq!(entry.reason(), "can't be allowed: platform policy");
}

#[test]
fn the_reason_column_names_the_lock_that_holds() {
    let mut session = session();
    ingest_all(&mut session, &toy_records());
    let reasons: Vec<String> = session
        .snapshot()
        .entries
        .iter()
        .map(RefusalEntry::reason)
        .collect();
    assert_eq!(
        reasons[0],
        "can't be allowed yet: no allowance names this destination"
    );
    assert_eq!(reasons[3], "can't be allowed: platform policy");

    // A tenant-layer built-in rule names itself, because "no grant" would be a
    // promise this version cannot keep.
    let mut locked = self::session();
    locked.ingest(&refusal(
        1,
        RefusalSite::UdpQuic,
        RefusalLayer::Tenant,
        Protocol::Udp,
        "203.0.113.10",
        Some(443),
        None,
        NameSource::Absent,
        1,
    ));
    assert_eq!(
        locked.snapshot().entries[0].reason(),
        "can't be allowed: built-in rule udp-quic"
    );
}

#[test]
fn records_before_the_session_started_are_ignored() {
    let mut session = session();
    let mut record = toy_records().remove(0);
    record.t = At::from_timestamp_millis(BASE_MS - 1).unwrap();
    assert!(session.ingest(&record).is_none());
    assert!(session.snapshot().entries.is_empty());
    assert_eq!(session.snapshot().rev, 0);
}

/// ADR-0064's hint names what an allowance would name, in a shape that cannot be
/// anything but a name or an address: a guest's `;`, space, newline or oversize is
/// not printed at all, so no destination can add a sentence to the launcher's line.
#[test]
fn the_hint_names_a_destination_only_in_a_shape_a_guest_cannot_forge() {
    let host = |name: &str| Destination::Host {
        protocol: "tcp".to_owned(),
        name: name.to_owned(),
        port: Some(443),
    };
    assert_eq!(
        host("cdn.example").hint_target().as_deref(),
        Some("cdn.example")
    );
    assert_eq!(
        Destination::DnsName {
            name: "cdn.example".to_owned()
        }
        .hint_target()
        .as_deref(),
        Some("cdn.example")
    );
    let overlong = "a".repeat(MAX_NAME_BYTES + 1);
    for forged in [
        "cdn.example; run `sh -c whoami`".to_owned(),
        "cdn.example\n==> forged".to_owned(),
        "cdn.example \u{1b}[2J".to_owned(),
        "CDN.example".to_owned(),
        "cdn..example".to_owned(),
        "cdn.example.".to_owned(),
        overlong,
    ] {
        assert_eq!(host(&forged).hint_target(), None, "{forged:?}");
    }
    let address = |ip: Option<&str>, port: Option<u16>| Destination::Address {
        protocol: "tcp".to_owned(),
        ip: ip.map(|ip| ip.parse().unwrap()),
        port,
    };
    assert_eq!(
        address(Some("203.0.113.10"), Some(443))
            .hint_target()
            .as_deref(),
        Some("203.0.113.10:443")
    );
    assert_eq!(
        address(Some("203.0.113.10"), None).hint_target().as_deref(),
        Some("203.0.113.10")
    );
    assert_eq!(address(None, Some(443)).hint_target(), None);
}

#[test]
fn an_overlong_name_is_truncated_and_says_so() {
    let long = "a".repeat(MAX_NAME_BYTES + 10);
    let mut session = session();
    session.ingest(&refusal(
        1,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.7",
        Some(443),
        Some(&long),
        NameSource::Sni,
        1,
    ));
    let name = session.snapshot().entries[0].name.clone().unwrap();
    assert_eq!(name.name.len(), MAX_NAME_BYTES);
    assert!(name.truncated);
}

#[test]
fn a_mark_gap_is_one_change_and_never_an_entry() {
    let mut session = session();
    let update = session.mark_gap().expect("the first gap is a change");
    assert!(update.gap);
    assert!(update.entry.is_none());
    assert!(session.mark_gap().is_none());
    assert_eq!(session.snapshot().rev, 1);
    assert!(session.snapshot().entries.is_empty());
}

#[test]
fn an_entry_serializes_within_two_kibibytes() {
    let mut session = session();
    session.ingest(&refusal(
        1,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "2001:db8::1",
        Some(65535),
        Some(&"z".repeat(MAX_NAME_BYTES)),
        NameSource::HttpHost,
        u64::MAX,
    ));
    let entry = &session.snapshot().entries[0];
    let encoded = serde_json::to_vec(entry).unwrap();
    assert!(encoded.len() <= 2048, "{} bytes", encoded.len());
}

#[test]
fn a_snapshot_round_trips_through_the_wire_and_back_in() {
    let mut session = session();
    ingest_all(&mut session, &toy_records());
    let snapshot = session.snapshot();
    let encoded = serde_json::to_vec(&snapshot).unwrap();
    let decoded: SessionSnapshot = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, snapshot);
    // Resuming from it rebuilds the index, so the next record coalesces.
    let mut resumed = SessionRefusals::resume(decoded);
    let before = resumed.snapshot().entries.len();
    assert!(resumed.ingest(&toy_records()[0]).is_some());
    assert_eq!(resumed.snapshot().entries.len(), before);
    assert_eq!(resumed.snapshot().entries[0].count, 3);
}

#[test]
fn session_ids_are_eight_lowercase_hex_and_parse_strictly() {
    for _ in 0..64 {
        let id = SessionId::generate();
        assert_eq!(id.as_str().len(), 8);
        assert!(id.as_str().bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(id.as_str(), id.as_str().to_lowercase());
        assert_eq!(SessionId::parse(id.as_str()), Some(id));
    }
    for rejected in ["", "1234567", "123456789", "3F9A12C4", "3f9a12cg", "../x"] {
        assert_eq!(SessionId::parse(rejected), None, "{rejected}");
    }
    // The strictness survives a round trip through a document: a value read from
    // a log is validated on the way in, because `access` prints it.
    let id = SessionId::generate();
    let round_tripped: SessionId =
        serde_json::from_str(&serde_json::to_string(&id).unwrap()).unwrap();
    assert_eq!(round_tripped, id);
    for rejected in ["\"3F9A12C4\"", "\"3f9a12cg\"", "\"\\u001b[31mabcdef0\""] {
        assert!(
            serde_json::from_str::<SessionId>(rejected).is_err(),
            "{rejected} decoded"
        );
    }
}

/// A refusal ID is parsed, not checked: only a value the feed could have assigned
/// becomes a word `access` prints in a command, and a forged row's ID never does.
#[test]
fn a_refusal_id_is_parsed_and_renders_plain() {
    for accepted in [E1, "00000000", "deadbeef"] {
        let id = RefusalId::parse(accepted).expect("the assigned spelling parses");
        assert_eq!(id.as_str(), accepted);
        assert_eq!(id.to_string(), accepted, "the word is the ID itself");
    }
    // Everything the log may hold and the feed may not: a shell metacharacter, an
    // uppercase ID, a wrong length, a terminal escape.
    for rejected in [
        "",
        "1234567",
        "123456789",
        "DEADBEEF",
        "$(id)abcd",
        "deadbee\u{1b}",
        "dead beef",
    ] {
        assert_eq!(RefusalId::parse(rejected), None, "{rejected:?}");
    }
}

/// A `secret-violation` record: the one site that states a credential, a location
/// and a reason.
fn secret_violation(
    offset_secs: i64,
    credential: Option<&str>,
    location: Option<PlaceholderLocation>,
    reason: Option<SecretRefusalReason>,
    name: Option<&str>,
) -> NetworkLogRecord {
    NetworkLogRecord {
        v: 1,
        t: at(offset_secs),
        s: LogSource::Network,
        event: NetworkLogEvent::Refusal(NetworkRefusal {
            site: RefusalSite::SecretViolation,
            layer: RefusalLayer::Tenant,
            protocol: Protocol::Tcp,
            dst_ip: Some("203.0.113.10".parse().unwrap()),
            dst_port: Some(443),
            name: name.map(str::to_owned),
            name_source: match name {
                Some(_) => NameSource::Sni,
                None => NameSource::Absent,
            },
            revision: 2,
            credential: credential.map(str::to_owned),
            location,
            reason,
        }),
    }
}

/// One credential-refusal entry, from one record with the given facts.
fn one_credential_refusal(
    credential: Option<&str>,
    location: Option<PlaceholderLocation>,
    reason: Option<SecretRefusalReason>,
) -> RefusalEntry {
    let mut session = session();
    session.ingest(&secret_violation(
        1,
        credential,
        location,
        reason,
        Some("api.deepseek.com"),
    ));
    session.snapshot().entries[0].clone()
}

/// The record carrying the three fields a `secret-violation` states, for a record
/// whose own kind has no meaning for them.
fn with_credential_fields(mut record: NetworkLogRecord) -> NetworkLogRecord {
    if let NetworkLogEvent::Refusal(refusal) = &mut record.event {
        refusal.credential = Some("ANTHROPIC_API_KEY".to_owned());
        refusal.location = Some(PlaceholderLocation::Header);
        refusal.reason = Some(SecretRefusalReason::HostNotCovered);
    }
    record
}

#[test]
fn only_a_credential_refusal_stores_the_credential_fields() {
    // A forged record must not widen a row of another kind with fields that kind
    // has no meaning for: a `tls-sni` network denial and a platform-floor
    // `secret-violation` keep none of the three, and their cells are unchanged.
    let mut session = session();
    session.ingest(&with_credential_fields(refusal(
        1,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.10",
        Some(443),
        Some("api.deepseek.com"),
        NameSource::Sni,
        1,
    )));
    session.ingest(&with_credential_fields(refusal(
        2,
        RefusalSite::SecretViolation,
        RefusalLayer::Platform,
        Protocol::Tcp,
        "203.0.113.10",
        Some(443),
        Some("api.deepseek.com"),
        NameSource::Sni,
        1,
    )));
    let snapshot = session.snapshot();
    assert_eq!(snapshot.entries.len(), 2);
    let cells = [
        "can't be allowed yet: no allowance names this destination",
        "can't be allowed: platform policy",
    ];
    for (entry, cell) in snapshot.entries.iter().zip(cells) {
        assert_eq!(entry.key.credential, None);
        assert_eq!(entry.last_location, None);
        assert_eq!(entry.last_reason, None);
        assert_eq!(entry.reason(), cell);
    }
}

#[test]
fn credential_refusals_coalesce_per_credential_not_per_destination() {
    let mut session = session();
    let anthropic = secret_violation(
        1,
        Some("MSB_AGENT_VM_ANTHROPIC_UNUSED"),
        Some(PlaceholderLocation::Header),
        Some(SecretRefusalReason::HostNotCovered),
        Some("api.deepseek.com"),
    );
    let openai = secret_violation(
        2,
        Some("MSB_AGENT_VM_OPENAI_UNUSED"),
        Some(PlaceholderLocation::Header),
        Some(SecretRefusalReason::HostNotCovered),
        Some("api.deepseek.com"),
    );
    session.ingest(&anthropic);
    session.ingest(&openai);
    // One destination, two credentials, two rows: two different remedies.
    let snapshot = session.snapshot();
    assert_eq!(snapshot.entries.len(), 2);
    assert_eq!(snapshot.entries[0].count, 1);
    assert_eq!(snapshot.entries[1].count, 1);
    assert_eq!(
        snapshot.entries[0].key.destination,
        snapshot.entries[1].key.destination
    );
    assert_ne!(snapshot.entries[0].id, snapshot.entries[1].id);

    // The same credential again is the same row.
    session.ingest(&anthropic);
    let snapshot = session.snapshot();
    assert_eq!(snapshot.entries.len(), 2);
    assert_eq!(snapshot.entries[0].count, 2);
    assert_eq!(snapshot.entries[1].count, 1);

    // A record that names no credential is a row of its own: it did not say which
    // one, and a row must not claim it.
    session.ingest(&secret_violation(
        3,
        None,
        Some(PlaceholderLocation::Header),
        Some(SecretRefusalReason::HostNotCovered),
        Some("api.deepseek.com"),
    ));
    assert_eq!(session.snapshot().entries.len(), 3);
}

#[test]
fn each_refusal_reason_renders_as_words() {
    let cells = [
        (
            SecretRefusalReason::HostNotCovered,
            PlaceholderLocation::Header,
            "can't be allowed here: credential policy; ANTHROPIC_API_KEY was sent in a request header, and its secret does not cover the destination",
        ),
        (
            SecretRefusalReason::CredentialUnavailable,
            PlaceholderLocation::Query,
            "can't be allowed here: credential policy; ANTHROPIC_API_KEY was sent in the query string, and the real value could not be read outside the sandbox",
        ),
        (
            SecretRefusalReason::DestinationUnverified,
            PlaceholderLocation::Trailer,
            "can't be allowed here: credential policy; ANTHROPIC_API_KEY was sent in a request trailer, and the destination could not be verified",
        ),
    ];
    for (reason, location, expected) in cells {
        let entry = one_credential_refusal(Some("ANTHROPIC_API_KEY"), Some(location), Some(reason));
        assert_eq!(entry.reason(), expected, "{reason:?}");
    }

    // The location and the reason are each optional.
    let no_reason = one_credential_refusal(
        Some("ANTHROPIC_API_KEY"),
        Some(PlaceholderLocation::Header),
        None,
    );
    assert_eq!(
        no_reason.reason(),
        "can't be allowed here: credential policy; ANTHROPIC_API_KEY was sent in a request header"
    );
    let no_location = one_credential_refusal(
        Some("ANTHROPIC_API_KEY"),
        None,
        Some(SecretRefusalReason::HostNotCovered),
    );
    assert_eq!(
        no_location.reason(),
        "can't be allowed here: credential policy; ANTHROPIC_API_KEY was sent, and its secret does not cover the destination"
    );
    // The engine's own 403 says "a credential" when the name would itself carry a
    // placeholder, and so does this row.
    let unnamed = one_credential_refusal(
        None,
        Some(PlaceholderLocation::Header),
        Some(SecretRefusalReason::HostNotCovered),
    );
    assert_eq!(
        unnamed.reason(),
        "can't be allowed here: credential policy; a credential was sent in a request header, and its secret does not cover the destination"
    );
}

#[test]
fn a_record_that_does_not_say_the_fields_renders_without_them() {
    // O2: a missing field means the record did not say, never that nothing was
    // refused. The row keeps the bare sentence and claims no cause.
    let entry = one_credential_refusal(None, None, None);
    assert_eq!(entry.reason(), "can't be allowed here: credential policy");
    assert_eq!(entry.key.credential, None);
    assert_eq!(entry.last_location, None);
    assert_eq!(entry.last_reason, None);

    // A location this build cannot name adds nothing it cannot put in a sentence.
    let mut unknown = entry;
    unknown.last_location = Some("at-the-prompt".into());
    assert_eq!(unknown.reason(), "can't be allowed here: credential policy");
}

#[test]
fn a_reason_a_later_build_wrote_is_displayed_not_dropped() {
    // A row from a later runtime, or a forged one: the wire value is a string in
    // the log, so it renders as what the record said instead of costing the file.
    let entry: RefusalEntry = serde_json::from_value(serde_json::json!({
        "id": "46d712fd",
        "key": {
            "kind": "credential_refusal",
            "destination": {
                "variant": "host", "protocol": "tcp",
                "name": "api.deepseek.com", "port": 443
            },
            "credential": "ANTHROPIC_API_KEY"
        },
        "layer": "tenant",
        "last_site": "secret-violation",
        "last_ip": null,
        "name": null,
        "last_location": "header",
        "last_reason": "some-new-rule",
        "last_revision": 1,
        "count": 1,
        "first_ms": 1,
        "last_ms": 1
    }))
    .expect("a later build's reason is still a row");
    assert_eq!(
        entry.reason(),
        "can't be allowed here: credential policy; ANTHROPIC_API_KEY was sent in a request header, and the runtime reported some-new-rule"
    );
}

#[test]
fn a_later_record_that_says_nothing_keeps_the_earlier_evidence() {
    let mut session = session();
    session.ingest(&secret_violation(
        1,
        Some("ANTHROPIC_API_KEY"),
        Some(PlaceholderLocation::Header),
        Some(SecretRefusalReason::HostNotCovered),
        Some("api.deepseek.com"),
    ));
    // The same destination and credential with no location and no reason: the
    // same row, and it must not erase what the earlier record stated.
    session.ingest(&secret_violation(
        2,
        Some("ANTHROPIC_API_KEY"),
        None,
        None,
        Some("api.deepseek.com"),
    ));
    let snapshot = session.snapshot();
    assert_eq!(snapshot.entries.len(), 1);
    let entry = &snapshot.entries[0];
    assert_eq!(entry.count, 2);
    assert!(entry.last_location.is_some());
    assert!(entry.last_reason.is_some());
    assert_eq!(
        entry.reason(),
        "can't be allowed here: credential policy; ANTHROPIC_API_KEY was sent in a request header, and its secret does not cover the destination"
    );
}

#[test]
fn a_later_record_that_states_new_evidence_replaces_the_earlier() {
    // The row says what is true now: restoring the secret file turns
    // `credential-unavailable` into `host-not-covered`, and the later record's
    // location and reason are the ones the cell shows.
    let mut session = session();
    session.ingest(&secret_violation(
        1,
        Some("ANTHROPIC_API_KEY"),
        Some(PlaceholderLocation::Query),
        Some(SecretRefusalReason::CredentialUnavailable),
        Some("api.deepseek.com"),
    ));
    session.ingest(&secret_violation(
        2,
        Some("ANTHROPIC_API_KEY"),
        Some(PlaceholderLocation::Header),
        Some(SecretRefusalReason::HostNotCovered),
        Some("api.deepseek.com"),
    ));
    let snapshot = session.snapshot();
    assert_eq!(snapshot.entries.len(), 1);
    let entry = &snapshot.entries[0];
    assert_eq!(entry.count, 2);
    assert_eq!(entry.last_location.as_deref(), Some("header"));
    assert_eq!(entry.last_reason.as_deref(), Some("host-not-covered"));
    assert_eq!(
        entry.reason(),
        "can't be allowed here: credential policy; ANTHROPIC_API_KEY was sent in a request header, and its secret does not cover the destination"
    );
}

#[test]
fn a_forged_credential_is_escaped_and_cut() {
    const ESC: char = '\u{1b}';
    let forged = format!("evil{ESC}[31mX{ESC}[2J\nY");
    let entry = one_credential_refusal(
        Some(&forged),
        Some(PlaceholderLocation::Header),
        Some(SecretRefusalReason::HostNotCovered),
    );
    let cell = entry.reason();
    assert!(!cell.contains(ESC), "no raw escape reaches the terminal");
    assert!(!cell.contains('\n'), "no raw newline breaks the row");
    assert!(
        cell.contains(&crate::config::escape_str(&forged)),
        "the escaped spelling is the one every other diagnostic uses: {cell}"
    );

    // A name past the bound is cut on a character boundary.
    let overlong = "n".repeat(MAX_NAME_BYTES + 10);
    let entry = one_credential_refusal(
        Some(&overlong),
        Some(PlaceholderLocation::Header),
        Some(SecretRefusalReason::HostNotCovered),
    );
    assert_eq!(
        entry.key.credential.as_deref().map(str::len),
        Some(MAX_NAME_BYTES)
    );

    // Two-byte characters, so the bound lands inside one and the cut has to move
    // back to the boundary rather than split it.
    let multibyte = "é".repeat(200);
    let entry = one_credential_refusal(Some(&multibyte), None, None);
    let cut = entry.key.credential.as_deref().expect("a named credential");
    assert!(cut.len() < MAX_NAME_BYTES, "{} bytes", cut.len());
    assert!(
        multibyte.is_char_boundary(cut.len()),
        "the cut split a character"
    );
    assert!(multibyte.starts_with(cut));
}

#[test]
fn an_entry_with_every_credential_field_fits_two_kibibytes() {
    // The same worst-case coordinates as `an_entry_serializes_within_two_kibibytes`,
    // so the two bounds compose: this entry carries every field that test does plus
    // the three a credential refusal adds.
    let mut session = session();
    let mut record = secret_violation(
        1,
        Some(&"c".repeat(MAX_NAME_BYTES + 100)),
        Some(PlaceholderLocation::ChunkMetadata),
        Some(SecretRefusalReason::DestinationUnverified),
        Some(&"z".repeat(MAX_NAME_BYTES)),
    );
    if let NetworkLogEvent::Refusal(refusal) = &mut record.event {
        refusal.dst_ip = Some("2001:db8::1".parse().unwrap());
        refusal.dst_port = Some(65535);
        refusal.name_source = NameSource::HttpHost;
        refusal.revision = u64::MAX;
    }
    session.ingest(&record);
    let entry = &session.snapshot().entries[0];
    let encoded = serde_json::to_vec(entry).unwrap();
    assert!(encoded.len() <= 2048, "{} bytes", encoded.len());
}

proptest::proptest! {
    /// The count and the last-seen of an entry are properties of the *set* of
    /// records, not of the order they were read in: a re-read after a rotation
    /// must land on the same totals.
    #[test]
    fn entry_counts_are_independent_of_record_order(
        ports in proptest::collection::vec(1u16..8, 1..12),
        reverse in proptest::bool::ANY,
    ) {
        let records: Vec<NetworkLogRecord> = ports
            .iter()
            .enumerate()
            .map(|(index, port)| refusal(
                index as i64 + 1,
                RefusalSite::TcpSyn,
                RefusalLayer::Tenant,
                Protocol::Tcp,
                "203.0.113.10",
                Some(*port),
                None,
                NameSource::Absent,
                1,
            ))
            .collect();
        let mut forward = session();
        ingest_all(&mut forward, &records);
        let mut ordered: Vec<NetworkLogRecord> = records.clone();
        if reverse {
            ordered.reverse();
        }
        let mut backward = session();
        ingest_all(&mut backward, &ordered);
        let summarize = |session: &SessionRefusals| {
            let mut rows: Vec<(String, u64)> = session
                .snapshot()
                .entries
                .iter()
                .map(|entry| (format!("{:?}", entry.key), entry.count))
                .collect();
            rows.sort();
            rows
        };
        proptest::prop_assert_eq!(summarize(&forward), summarize(&backward));
        proptest::prop_assert_eq!(
            forward.snapshot().entries.len(),
            backward.snapshot().entries.len()
        );
        let total: u64 = forward.snapshot().entries.iter().map(|e| e.count).sum();
        proptest::prop_assert_eq!(total, records.len() as u64);
    }
}

// ---------------------------------------------------------------------------
// #895 (ADR-0088): the row's mark, the encoded guard and the shared fixtures
// `session_control::tests` and `refusal::log::tests` measure their bounds on.
// ---------------------------------------------------------------------------

/// A session that declared `pairs`, which is the only thing that turns on B4's
/// encoded-size guard.
pub(crate) fn session_with_ignores(pairs: &[(&str, &str)]) -> SessionRefusals {
    session().with_ignores(crate::ignores::DeclaredIgnores::for_tests(pairs))
}

/// One DNS-query refusal of `name`: the record shape a grantable name arrives as.
pub(crate) fn dns_query(offset_secs: i64, name: &str) -> NetworkLogRecord {
    refusal(
        offset_secs,
        RefusalSite::DnsQuery,
        RefusalLayer::Tenant,
        Protocol::Udp,
        "100.96.0.1",
        Some(53),
        Some(name),
        NameSource::DnsQuery,
        2,
    )
}

/// One DNS-query refusal of `name` stamped now, for a fixture driving a live
/// session (whose start time is the wall clock, not this module's base).
pub(crate) fn dns_query_now(name: &str) -> NetworkLogRecord {
    let mut record = dns_query(1, name);
    record.t = chrono::DateTime::from_timestamp_millis(super::feed::now_ms())
        .expect("a current timestamp");
    record
}

/// One SNI refusal of `name` on `port`.
pub(crate) fn sni(offset_secs: i64, name: &str, port: u16) -> NetworkLogRecord {
    refusal(
        offset_secs,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.7",
        Some(port),
        Some(name),
        NameSource::Sni,
        2,
    )
}

/// The most expensive label a mark can hold: 64 quotes, each of which JSON
/// escapes to two bytes.
fn maximal_label() -> String {
    "\"".repeat(crate::ignores::MAX_IGNORE_LABEL_BYTES)
}

/// One entry at §2.4's maximal mixed shape: an HTTP `Host` key with 254 bytes of
/// guest name, 253 bytes of evidence, an address, and the longest numbers.
pub(crate) fn maximal_entry(
    index: usize,
    ignored: Option<crate::ignores::Ignored>,
) -> RefusalEntry {
    RefusalEntry {
        id: format!("{index:08x}"),
        key: EntryKey {
            kind: Kind::NetworkDenial,
            destination: Destination::Host {
                protocol: "tcp".into(),
                name: format!("{}.", "x".repeat(MAX_NAME_BYTES)),
                port: Some(u16::MAX),
            },
            credential: None,
        },
        layer: "tenant".into(),
        last_site: "http-authority".into(),
        last_ip: Some(
            "2001:db8:ffff:ffff:ffff:ffff:255.255.255.255"
                .parse()
                .unwrap(),
        ),
        name: Some(GuestName {
            name: "y".repeat(MAX_NAME_BYTES),
            source: "http-host".into(),
            truncated: false,
        }),
        last_location: None,
        last_reason: None,
        last_revision: u64::MAX,
        count: u64::MAX,
        ignored,
        first_ms: i64::MIN,
        last_ms: i64::MAX,
    }
}

/// 512 rows, each at the maximal marked shape: the worst case the `Session` and
/// `Snapshot` replies and the project log have to carry.
pub(crate) fn maximal_marked_snapshot() -> SessionSnapshot {
    let mut snapshot = session().snapshot();
    snapshot.entries = (0..MAX_ENTRIES_PER_SESSION)
        .map(|index| {
            maximal_entry(
                index,
                Some(crate::ignores::Ignored {
                    tool: maximal_label(),
                    count: u64::MAX,
                }),
            )
        })
        .collect();
    snapshot
}

/// The encoded size of one *unmarked* `Host` row whose record name is `len` bytes.
///
/// Only the evidence name is clipped, so this row grows one byte per byte of the
/// guest's own name: it is exactly the mixed input B4's guard exists for.
fn encoded_unmarked_host_row(port: u16, len: usize) -> usize {
    let mut session = self::session();
    session.ingest(&sni(1, &"n".repeat(len), port));
    serde_json::to_vec(&session.snapshot().entries[0])
        .unwrap()
        .len()
}

/// A record name whose unmarked row, on `port`, encodes to `target` bytes.
fn name_for_encoded_size(port: u16, target: usize) -> String {
    let slope = encoded_unmarked_host_row(port, 301) - encoded_unmarked_host_row(port, 300);
    let base = encoded_unmarked_host_row(port, 300) - 300 * slope;
    let len = (target - base) / slope;
    assert_eq!(
        encoded_unmarked_host_row(port, len),
        target,
        "the fixture name must encode to exactly {target} bytes"
    );
    "n".repeat(len)
}

/// The raw labels T-mark-1 clips, reused here so the two encoders see a label
/// that ends exactly on byte 64, and one that must lose the last scalar to stay on
/// a boundary, for every UTF-8 width.
pub(crate) fn boundary_labels() -> Vec<String> {
    let limit = crate::ignores::MAX_IGNORE_LABEL_BYTES;
    vec![
        "a".repeat(limit),
        // 65 bytes: the 2-byte scalar straddles the cut.
        format!("{}é", "a".repeat(limit - 1)),
        // 65 bytes: the 3-byte scalar straddles the cut.
        format!("{}€", "a".repeat(limit - 2)),
        // Exactly 64 bytes, ending on a 4-byte scalar.
        format!("{}😀", "a".repeat(limit - 4)),
        // 65 bytes of ASCII, as the plan names it.
        format!("{}a", ".".repeat(limit)),
    ]
}

/// What [`near_cap_mixed`] built, so its callers assert the guard rather than
/// take it on trust.
pub(crate) struct NearCapMixed {
    pub(crate) snapshot: SessionSnapshot,
    /// `lost` caused by the two over-limit attempts on this session.
    pub(crate) lost: u64,
    pub(crate) accepted_before: Vec<RefusalEntry>,
    pub(crate) accepted_after: Vec<RefusalEntry>,
    /// The rows the fixture meant to admit, and how many it did.
    pub(crate) intended_rows: usize,
    /// A row that fits the per-row bound, and the same row with a maximal mark,
    /// which does not.
    pub(crate) unmarked_row_bytes: usize,
    pub(crate) marked_row_bytes: usize,
    pub(crate) row_bound: usize,
    /// The encoded size of an admitted row at the bound, and of the same row after
    /// a same-key update that widens `last_revision`.
    pub(crate) admitted_row_bytes: usize,
    pub(crate) widened_row_bytes: usize,
    /// The refused update: it carried no row, and the row it aimed at is byte for
    /// byte what it was.
    pub(crate) update_was_entryless: bool,
    pub(crate) update_left_row_unchanged: bool,
    /// The same over-limit proposal in a session with room: refused by the size
    /// guard alone, keeping nothing.
    pub(crate) solo_lost: u64,
    pub(crate) solo_entries: usize,
    /// The clipped label each boundary row must carry back through both encoders.
    pub(crate) boundary_marks: Vec<String>,
}

/// A near-cap mixed session: rows at the per-row encoded bound, a maximal marked
/// row, the T-mark-1 boundary labels, the counterfactual proposal the guard
/// refuses, and a same-key update the update guard refuses.
pub(crate) fn near_cap_mixed() -> NearCapMixed {
    let bound = MAX_ENCODED_ENTRY_BYTES;
    let counterfactual = bound - crate::ignores::MAX_ENCODED_MARK_BYTES + 1;
    let over = bound + 1;
    let labels = boundary_labels();
    let maximal = maximal_label();
    let mut pairs: Vec<(&str, &str)> = vec![("x.example", maximal.as_str())];
    let boundary_names: Vec<String> = labels
        .iter()
        .enumerate()
        .map(|(index, _)| format!("b{index}.example"))
        .collect();
    for (name, label) in boundary_names.iter().zip(&labels) {
        pairs.push((name.as_str(), label.as_str()));
    }
    let mut session = session_with_ignores(&pairs);

    // Rows admitted at exactly the per-row bound: each one would be refused with
    // `>=` instead of `>`, and the count below is what proves they were admitted.
    let huge_rows = MAX_ENTRIES_PER_SESSION - 8;
    for index in 0..huge_rows {
        let port = 1000 + index as u16;
        session.ingest(&sni(1, &name_for_encoded_size(port, bound), port));
    }
    // The one row that can carry a maximal mark: an ignorable key is a hostname,
    // so this is the largest marked row this build can produce.
    session.ingest(&sni(1, "x.example", 443));
    // The clipping-boundary labels, each a marked row of its own.
    for (index, name) in boundary_names.iter().enumerate() {
        session.ingest(&dns_query(1, name));
        let _ = index;
    }
    // The rows this fixture means to admit in the end: the huge rows, the maximal
    // marked one, the boundary labels, and the counterfactual row below.
    let intended_rows = huge_rows + 1 + boundary_names.len() + 1;
    assert_eq!(session.snapshot().entries.len(), intended_rows - 1);
    let admitted_row_bytes = serde_json::to_vec(&session.snapshot().entries[0])
        .unwrap()
        .len();

    // A row whose unmarked encoding fits the bound.
    session.ingest(&sni(1, &name_for_encoded_size(900, counterfactual), 900));
    let accepted = session.snapshot().entries;
    let accepted_before = accepted.clone();
    let lost_before = session.snapshot().lost;
    let candidate = accepted.last().expect("the counterfactual row").clone();
    let unmarked_row_bytes = serde_json::to_vec(&candidate).unwrap().len();
    let mut hypothetical = candidate;
    hypothetical.ignored = Some(crate::ignores::Ignored {
        tool: maximal_label(),
        count: u64::MAX,
    });
    let marked_row_bytes = serde_json::to_vec(&hypothetical).unwrap().len();

    // With room for one more row, an over-limit *new* proposal is refused by the
    // size guard itself and changes nothing.
    session.ingest(&sni(1, &name_for_encoded_size(901, over), 901));

    // The update guard: the same key, with `last_revision` widened from one digit
    // to twenty, which pushes its encoded row past the bound.
    let first_name = name_for_encoded_size(1000, bound);
    let before_bytes = serde_json::to_vec(&session.snapshot().entries[0]).unwrap();
    let (update, _) = session
        .ingest_attempt(&refusal(
            2,
            RefusalSite::TlsSni,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "198.51.100.7",
            Some(1000),
            Some(&first_name),
            NameSource::Sni,
            u64::MAX,
        ))
        .unwrap();
    let update_was_entryless = update.entry.is_none();
    let update_left_row_unchanged =
        serde_json::to_vec(&session.snapshot().entries[0]).unwrap() == before_bytes;
    let mut widened = session.snapshot().entries[0].clone();
    widened.last_revision = u64::MAX;
    let widened_row_bytes = serde_json::to_vec(&widened).unwrap().len();

    let lost = session.snapshot().lost - lost_before;
    let accepted_after = session.snapshot().entries;

    // With room, the same over-limit proposal is refused by the size guard alone.
    let mut solo = session_with_ignores(&[("x.example", &maximal_label())]);
    solo.ingest(&sni(1, &name_for_encoded_size(443, over), 443));

    NearCapMixed {
        snapshot: session.snapshot(),
        lost,
        accepted_before,
        accepted_after,
        intended_rows,
        unmarked_row_bytes,
        marked_row_bytes,
        row_bound: bound,
        admitted_row_bytes,
        widened_row_bytes,
        update_was_entryless,
        update_left_row_unchanged,
        solo_lost: solo.snapshot().lost,
        solo_entries: solo.snapshot().entries.len(),
        boundary_marks: labels
            .iter()
            .map(|label| crate::ignores::Ignored::first(label).tool)
            .collect(),
    }
}

/// A full table refuses a new key before it draws an ID: the capacity check has
/// nothing to learn from the row's size, so the hash and the unused-ID scan would
/// be work with no outcome.
#[test]
fn a_full_table_refuses_a_new_key_before_allocating_its_id() {
    let mut session = session();
    for port in 1000..(1000 + MAX_ENTRIES_PER_SESSION as u16) {
        session.ingest(&sni(1, &format!("n{port}.example"), port));
    }
    assert_eq!(session.snapshot().entries.len(), MAX_ENTRIES_PER_SESSION);
    let drawn = session.id_assignments.get();
    assert_eq!(drawn, MAX_ENTRIES_PER_SESSION as u64);

    let (update, ingested) = session
        .ingest_attempt(&sni(1, "y.example", 443))
        .expect("a refusal changes something");
    assert_eq!(
        session.id_assignments.get(),
        drawn,
        "no ID is drawn for a key the table cannot hold"
    );
    assert!(update.entry.is_none());
    assert_eq!(session.snapshot().lost, 1);
    assert!(
        matches!(ingested, Ingested::Announced(_)),
        "a full table does not spend the hint: the attempt is still announced"
    );
}

/// A row's mark, as a plain pair, so a test states the whole thing.
fn mark_of(entry: &RefusalEntry) -> Option<(&str, u64)> {
    entry
        .ignored
        .as_ref()
        .map(|mark| (mark.tool.as_str(), mark.count))
}

/// A tool label clipped the way the mark clips it: the longest UTF-8 prefix that
/// fits [`crate::ignores::MAX_IGNORE_LABEL_BYTES`].
fn clipped(label: &str) -> String {
    let limit = crate::ignores::MAX_IGNORE_LABEL_BYTES;
    label[..super::floor_char_boundary(label, limit)].to_owned()
}

proptest::proptest! {
    /// T-mark-1 (ADR-0088 B4): an ignored attempt grows the row's `count` *and*
    /// its mark, a non-matching attempt on the same row grows only `count`, and a
    /// label is clipped to the longest UTF-8 prefix that fits 64 bytes — and
    /// survives the real encode/decode because the clip can never split a scalar.
    #[test]
    fn an_ignored_attempt_counts_and_marks_its_entry(label in "\\PC{0,80}") {
        // Counting, and quiet-by-construction: three DNS attempts of one name.
        let mut session = session_with_ignores(&[("x.example", "agy")]);
        for offset in 1..=3 {
            session.ingest(&dns_query(offset, "x.example"));
        }
        let entry = &session.snapshot().entries[0];
        assert_eq!(entry.count, 3);
        assert_eq!(mark_of(entry), Some(("agy", 3)));

        // One `Host` row, an ignored SNI attempt and then an HTTP `Host` attempt:
        // they coalesce, and only the first is ignored.
        let mut mixed = session_with_ignores(&[("x.example", "agy")]);
        mixed.ingest(&sni(1, "x.example", 443));
        mixed.ingest(&refusal(
            2,
            RefusalSite::HttpAuthority,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "198.51.100.7",
            Some(443),
            Some("x.example"),
            NameSource::HttpHost,
            2,
        ));
        let entry = &mixed.snapshot().entries[0];
        assert_eq!(entry.count, 2, "one row for one destination");
        assert_eq!(mark_of(entry), Some(("agy", 1)));
        assert_eq!(entry.count - entry.ignored.as_ref().unwrap().count, 1);

        // The boundary labels, fixed: a label that ends exactly on byte 64, and
        // one that must lose the last scalar to stay on a boundary.
        for label in [
            "a".repeat(crate::ignores::MAX_IGNORE_LABEL_BYTES),
            format!("{}é", "a".repeat(crate::ignores::MAX_IGNORE_LABEL_BYTES - 1)),
            format!("{}€", "a".repeat(crate::ignores::MAX_IGNORE_LABEL_BYTES - 2)),
            ".".repeat(crate::ignores::MAX_IGNORE_LABEL_BYTES),
            format!("{}.", ".".repeat(crate::ignores::MAX_IGNORE_LABEL_BYTES)),
        ] {
            let mut session = session_with_ignores(&[("x.example", label.as_str())]);
            session.ingest(&dns_query(1, "x.example"));
            let entry = session.snapshot().entries.remove(0);
            let encoded = serde_json::to_vec(&entry).unwrap();
            let decoded: RefusalEntry = serde_json::from_slice(&encoded).unwrap();
            assert_eq!(
                decoded.ignored,
                Some(crate::ignores::Ignored {
                    tool: clipped(&label),
                    count: 1,
                }),
                "label {label:?} of {} bytes",
                label.len()
            );
            proptest::prop_assert!(clipped(&label).len() <= crate::ignores::MAX_IGNORE_LABEL_BYTES);
        }

        // The property: an arbitrary declaration name, clipped and recovered.
        proptest::prop_assume!(crate::config::tool_name_rejection(&label).is_none());
        let expectation = clipped(&label);
        let mut session = session_with_ignores(&[("x.example", label.as_str())]);
        session.ingest(&dns_query(1, "x.example"));
        let entry = session.snapshot().entries.remove(0);
        let encoded = serde_json::to_vec(&entry).unwrap();
        let decoded: RefusalEntry = serde_json::from_slice(&encoded).unwrap();
        proptest::prop_assert_eq!(
            decoded.ignored,
            Some(crate::ignores::Ignored {
                tool: expectation,
                count: 1,
            })
        );
    }
}

/// T-mark-2 (ADR-0088 B4): one mark costs at most 179 encoded bytes, and a row at
/// the maximal mixed shape therefore stays under 1,093 bytes — with its mark
/// recovered whole, label and all.
#[test]
fn an_ignored_entry_serializes_within_two_kibibytes() {
    let unmarked = maximal_entry(0, None);
    let marked = maximal_entry(
        0,
        Some(crate::ignores::Ignored {
            tool: "\"".repeat(crate::ignores::MAX_IGNORE_LABEL_BYTES),
            count: u64::MAX,
        }),
    );
    let base = serde_json::to_vec(&unmarked).unwrap().len();
    let with_mark = serde_json::to_vec(&marked).unwrap().len();
    assert_eq!(
        with_mark - base,
        crate::ignores::MAX_ENCODED_MARK_BYTES,
        "one mark adds exactly its documented 179 bytes: base {base}, marked {with_mark}"
    );
    assert!(with_mark <= 1_093, "{with_mark} bytes");
    assert_eq!(
        serde_json::from_slice::<RefusalEntry>(&serde_json::to_vec(&marked).unwrap())
            .unwrap()
            .ignored,
        marked.ignored,
        "the escape-heavy label survives the round trip"
    );
}

/// T-mark-3 (ADR-0088 B4): the field is additive and both directions hold — an
/// unmarked entry encodes byte-identically to the pre-change JSON, and a marked
/// entry still decodes into a shape that predates it.
#[test]
fn the_ignored_field_is_compatible_both_ways() {
    // The pre-change schema, restated locally: no `ignored`, no
    // `deny_unknown_fields`. Its fields exist to prove the decode, so the ones this
    // test does not read are deliberate.
    #[allow(dead_code)]
    #[derive(serde::Deserialize)]
    struct OldEntry {
        id: String,
        key: EntryKey,
        layer: String,
        last_site: String,
        last_ip: Option<std::net::IpAddr>,
        name: Option<GuestName>,
        last_location: Option<String>,
        last_reason: Option<String>,
        last_revision: u64,
        count: u64,
        first_ms: i64,
        last_ms: i64,
    }
    #[allow(dead_code)]
    #[derive(serde::Deserialize)]
    struct OldSnapshot {
        info: SessionInfo,
        rev: u64,
        ended_ms: Option<i64>,
        heartbeat_ms: Option<i64>,
        suppressed: u64,
        lost: u64,
        gap: bool,
        entries: Vec<OldEntry>,
    }

    let mut unmarked = maximal_entry(0, None);
    unmarked.id = "88f5da9d".into();
    unmarked.key.destination = Destination::DnsName {
        name: "blocked.example".into(),
    };
    unmarked.last_site = "dns-query".into();
    unmarked.last_ip = None;
    unmarked.name = None;
    unmarked.last_revision = 2;
    unmarked.count = 1;
    unmarked.first_ms = BASE_MS + 3_000;
    unmarked.last_ms = BASE_MS + 3_000;
    // The pinned pre-change bytes, written by hand from the schema above.
    let pinned = format!(
        r#"{{"id":"88f5da9d","key":{{"kind":"network_denial","destination":{{"variant":"dns-name","name":"blocked.example"}}}},"layer":"tenant","last_site":"dns-query","last_ip":null,"name":null,"last_revision":2,"count":1,"first_ms":{},"last_ms":{}}}"#,
        BASE_MS + 3_000,
        BASE_MS + 3_000
    );
    assert_eq!(
        String::from_utf8(serde_json::to_vec(&unmarked).unwrap()).unwrap(),
        pinned,
        "an entry with no mark encodes exactly as it did before the field existed"
    );
    let decoded: RefusalEntry = serde_json::from_str(&pinned).unwrap();
    assert_eq!(decoded.ignored, None);

    // A marked entry, decoded by the shape that predates the field.
    let marked = maximal_entry(
        1,
        Some(crate::ignores::Ignored {
            tool: "agy".into(),
            count: 2,
        }),
    );
    let mut snapshot = session().snapshot();
    snapshot.entries = vec![marked.clone()];
    let old: OldSnapshot = serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    assert_eq!(old.entries.len(), 1);
    assert_eq!(old.entries[0].id, marked.id);
    assert_eq!(old.entries[0].count, marked.count);
    assert_eq!(old.entries[0].key, marked.key);
    assert_eq!(old.entries[0].last_site, marked.last_site);
    assert_eq!(old.rev, snapshot.rev);
    assert_eq!(old.info.id, snapshot.info.id);
}

/// A valid-JSON mark nested deeper than serde_json's 128-level recursion limit,
/// which is the shape that must be skipped rather than buffered.
fn deep_mark() -> String {
    format!(
        "{{\"nested\":{}1{}}}",
        "{\"nested\":".repeat(200),
        "}".repeat(200)
    )
}

/// T-mark-4 (ADR-0088 B4): a mark this build does not recognise decodes as
/// *absent*, and never costs the entry its own fields.
#[test]
fn a_malformed_ignored_field_decodes_as_absent() {
    let base = || {
        let mut entry = maximal_entry(0, None);
        entry.key.destination = Destination::DnsName {
            name: "blocked.example".into(),
        };
        entry.last_site = "dns-query".into();
        entry.last_ip = None;
        entry.name = None;
        entry.ignored = None;
        entry
    };
    let encoded = serde_json::to_vec(&base()).unwrap();
    let text = String::from_utf8(encoded).unwrap();
    let with_mark = |mark: &str| {
        text.replacen(
            "\"count\":18446744073709551615",
            &format!("\"ignored\":{mark},\"count\":18446744073709551615"),
            1,
        )
    };
    for mark in [
        "5".to_owned(),
        "\"x\"".to_owned(),
        "{}".to_owned(),
        // Deeper than serde_json's recursion limit: a value this build has to
        // *skip*, not buffer (ADR-0088 B4).
        deep_mark(),
        r#"{"tool":"","count":1}"#.to_owned(),
        r#"{"tool":"has space","count":1}"#.to_owned(),
        r#"{"tool":"has\u001b[31m","count":1}"#.to_owned(),
        format!(r#"{{"tool":"{}","count":1}}"#, "a".repeat(65)),
        r#"{"tool":"agy","count":1,"extra":2}"#.to_owned(),
        r#"{"tool":"agy"}"#.to_owned(),
        r#"{"tool":"agy","count":-1}"#.to_owned(),
        // A repeated key is not the shape this build writes: serde's strict decode
        // refuses it, so the walk must too rather than take the last value.
        r#"{"tool":"agy","tool":"other","count":1}"#.to_owned(),
        r#"{"tool":"agy","count":1,"count":2}"#.to_owned(),
        // A positional array is not an object: serde's derive would read it as the
        // fields in order, so a mark must be an object before anything else.
        r#"["agy",1]"#.to_owned(),
        r#"[]"#.to_owned(),
    ] {
        let decoded: RefusalEntry = serde_json::from_str(&with_mark(&mark))
            .unwrap_or_else(|error| panic!("mark {mark}: {error}"));
        assert_eq!(decoded.ignored, None, "mark {mark}");
        // The rest of the entry is untouched.
        assert_eq!(decoded.id, base().id);
        assert_eq!(decoded.count, base().count);
        assert_eq!(decoded.key, base().key);
        assert_eq!(decoded.last_site, base().last_site);
    }
    // The accepted shape, so the rejections above are not a blanket refusal.
    let decoded: RefusalEntry =
        serde_json::from_str(&with_mark(r#"{"tool":"agy","count":7}"#)).unwrap();
    assert_eq!(
        decoded.ignored,
        Some(crate::ignores::Ignored {
            tool: "agy".into(),
            count: 7
        })
    );
}

// ---------------------------------------------------------------------------
// #915 attempt history and gap latch
// ---------------------------------------------------------------------------

/// A tenant SNI `Host` refusal.
fn sni_host(offset_secs: i64, name: &str, revision: u64) -> NetworkLogRecord {
    refusal(
        offset_secs,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.10",
        Some(443),
        Some(name),
        NameSource::Sni,
        revision,
    )
}

/// A tenant DNS query `DnsName` refusal.
fn dns_query_rev(offset_secs: i64, name: &str, revision: u64) -> NetworkLogRecord {
    refusal(
        offset_secs,
        RefusalSite::DnsQuery,
        RefusalLayer::Tenant,
        Protocol::Udp,
        "100.96.0.1",
        Some(53),
        Some(name),
        NameSource::DnsQuery,
        revision,
    )
}

/// A tenant TCP SYN `Address` refusal.
fn tcp_syn_attempt(offset_secs: i64, revision: u64) -> NetworkLogRecord {
    refusal(
        offset_secs,
        RefusalSite::TcpSyn,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.9",
        Some(443),
        None,
        NameSource::Absent,
        revision,
    )
}

#[test]
fn admitted_host_rows_keep_contiguous_ordinal_history() {
    let mut s = session();
    s.ingest(&sni_host(1, "api.example.com", 2));
    s.ingest(&sni_host(2, "api.example.com", 2));
    let id = s.snapshot().entries[0].id.clone();
    let row = s.attempts().get(&id).expect("host row keeps history");
    assert_eq!(row.records.len(), 2);
    assert_eq!(row.records[0].ordinal, announcement::Ordinal(1));
    assert_eq!(row.records[1].ordinal, announcement::Ordinal(2));
    assert!(!row.overflow);
    // Facts are the exact per-attempt evidence, not the aggregate.
    assert_eq!(
        row.records[0].evidence.name.as_ref().unwrap().name,
        "api.example.com"
    );
    assert_eq!(
        row.records[0].destination_kind,
        announcement::AttemptDestinationKind::Host
    );
}

#[test]
fn case_distinct_host_spelling_is_preserved_in_history() {
    let mut s = session();
    s.ingest(&sni_host(1, "X.example", 2));
    s.ingest(&sni_host(2, "x.example", 2));
    let id = s.snapshot().entries[0].id.clone();
    let row = s.attempts().get(&id).expect("host row keeps history");
    assert_eq!(
        row.records[0].evidence.name.as_ref().unwrap().name,
        "X.example"
    );
    assert_eq!(
        row.records[1].evidence.name.as_ref().unwrap().name,
        "x.example"
    );
    // The raw aggregate keeps the first name, exactly as before.
    assert_eq!(
        s.snapshot().entries[0].name.as_ref().unwrap().name,
        "X.example"
    );
}

#[test]
fn address_and_credential_rows_keep_no_history() {
    let mut s = session();
    s.ingest(&tcp_syn_attempt(1, 2));
    s.ingest(&refusal(
        2,
        RefusalSite::SecretViolation,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.9",
        Some(443),
        None,
        NameSource::Absent,
        2,
    ));
    assert_eq!(
        s.attempts().rows.len(),
        0,
        "only Host/DnsName rows retain history"
    );
}

#[test]
fn dns_name_rows_keep_history() {
    let mut s = session();
    s.ingest(&dns_query_rev(1, "blocked.example", 2));
    let id = s.snapshot().entries[0].id.clone();
    let row = s.attempts().get(&id).expect("dns row keeps history");
    assert_eq!(row.records.len(), 1);
    assert_eq!(
        row.records[0].destination_kind,
        announcement::AttemptDestinationKind::DnsName
    );
}

#[test]
fn attempt_history_overflow_at_65th_admitted_attempt() {
    let mut s = session();
    for i in 0..64 {
        s.ingest(&sni_host(i + 1, "api.example.com", 2));
    }
    let id = s.snapshot().entries[0].id.clone();
    let row = s.attempts().get(&id).unwrap();
    assert_eq!(row.records.len(), 64);
    assert!(!row.overflow);
    // The 65th admitted attempt: raw row still counts it, history overflows.
    s.ingest(&sni_host(65, "api.example.com", 2));
    let row = s.attempts().get(&id).unwrap();
    assert!(row.overflow);
    assert_eq!(row.records.len(), 64, "never evicts or approximates");
    assert_eq!(s.snapshot().entries[0].count, 65);
}

#[test]
fn ignored_flag_is_computed_only_with_declarations() {
    // No declarations: the record is admitted and `ignored` is false.
    let mut s = session();
    s.ingest(&sni_host(1, "api.example.com", 2));
    let id = s.snapshot().entries[0].id.clone();
    assert!(!s.attempts().get(&id).unwrap().records[0].ignored);

    // A declaration ignoring the host sets the record's `ignored` flag.
    let mut s = session();
    s = s.with_ignores(crate::ignores::DeclaredIgnores::for_tests(&[(
        "api.example.com",
        "agy",
    )]));
    s.ingest(&sni_host(1, "api.example.com", 2));
    let id = s.snapshot().entries[0].id.clone();
    assert!(s.attempts().get(&id).unwrap().records[0].ignored);
}

#[test]
fn repeated_gaps_increment_gap_seq_but_publish_once() {
    let mut s = session();
    assert!(s.mark_gap().is_some());
    assert!(s.mark_gap().is_none());
    assert!(s.mark_gap().is_none());
    assert_eq!(s.gap_seq(), 3, "every observation increments the serial");
    assert!(s.snapshot().gap);
}

// ---------------------------------------------------------------------------
// #915 ring wrap, cuts, hint fence and final carrier
// ---------------------------------------------------------------------------

fn hostname(name: &str) -> crate::egress_hostname::CanonicalHostname {
    match crate::egress_policy::Allowance::parse(name).expect("a hostname allowance") {
        crate::egress_policy::Allowance::Hostname(hostname) => hostname.into_request_parts().0,
        crate::egress_policy::Allowance::Address(_) => panic!("expected a hostname allowance"),
    }
}

#[test]
fn cut_is_inclusive_per_surface_in_ingest_order() {
    use crate::refusal::announcement::{Start, Surface};
    let live = feed::LiveRefusals::new(session_with_ignores(&[("ignored.example", "agy")]));
    let (_raw_snapshot, mut raw_rx) = live.subscribe();
    let (_prompt_read, mut prompt_events) =
        live.subscribe_announcements(Surface::Prompt, Start::First);
    let (_desktop_read, mut desktop_events) =
        live.subscribe_announcements(Surface::Desktop, Start::First);
    let canonical = hostname("api.example.com");
    let mut dirty = false;

    // Two attempts at t=30 (a higher clock than the later stale t=10 attempt);
    // neither timestamp nor policy revision may order the cut.
    let first = refusal(
        30,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.10",
        Some(443),
        Some("api.example.com"),
        NameSource::Sni,
        30,
    );
    let second = refusal(
        30,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.11",
        Some(443),
        Some("api.example.com"),
        NameSource::Sni,
        30,
    );
    let unrelated = refusal(
        2,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.40",
        Some(443),
        Some("other.example"),
        NameSource::Sni,
        2,
    );
    assert!(
        live.ingest(&unrelated, &mut dirty, BASE_MS + 2_000)
            .is_some()
    );
    assert!(live.ingest(&first, &mut dirty, BASE_MS + 30_000).is_some());
    assert!(live.ingest(&second, &mut dirty, BASE_MS + 30_000).is_some());
    let snapshot_before_cut = live.snapshot();
    assert_eq!(snapshot_before_cut.rev, 3);
    let other_id = snapshot_before_cut
        .entries
        .iter()
        .find(|entry| entry.last_ip == Some("198.51.100.40".parse().unwrap()))
        .unwrap()
        .id
        .clone();
    let other_bytes_before = serde_json::to_vec(
        snapshot_before_cut
            .entries
            .iter()
            .find(|entry| entry.id == other_id)
            .unwrap(),
    )
    .unwrap();
    let api_id = snapshot_before_cut
        .entries
        .iter()
        .find(|entry| entry.last_ip == Some("203.0.113.11".parse().unwrap()))
        .unwrap()
        .id
        .clone();

    // Cut Desktop through the exact second refusal revision (raw rev 3; cut does
    // not bump the raw revision). Includes both ordinals <= floor.
    let first_cut = live.cut(Surface::Desktop, &canonical);
    let announcement::EventPayload::CutBatch {
        rev,
        epoch,
        cut,
        changes,
        notice,
    } = first_cut
    else {
        panic!("expected CutBatch");
    };
    assert_eq!(rev, announcement::Revision(3));
    assert_eq!(epoch, announcement::Epoch(1));
    assert_eq!(cut, announcement::CutId(1));
    assert!(notice.is_none());
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].id, api_id);
    assert_eq!(changes[0].surface, Surface::Desktop);
    assert!(matches!(
        changes[0].presentation,
        announcement::RowPresentation::Quiet {
            reason: announcement::QuietReason::Cut,
            ..
        }
    ));
    assert_eq!(live.snapshot().rev, 3, "cut never bumps the raw revision");
    assert_eq!(
        serde_json::to_vec(
            live.snapshot()
                .entries
                .iter()
                .find(|entry| entry.id == other_id)
                .unwrap()
        )
        .unwrap(),
        other_bytes_before,
        "an unrelated legacy row is byte-identical across the cut"
    );

    // Repeat cut at the same raw revision: inclusive floor never moves back,
    // raw state never changes, and the raw-less CutBatch still wakes an idle
    // typed subscriber (only new entries wake is a mutant).
    let repeat_cut = live.cut(Surface::Desktop, &canonical);
    let announcement::EventPayload::CutBatch {
        rev: repeat_rev,
        epoch: repeat_epoch,
        changes: repeat_changes,
        ..
    } = repeat_cut
    else {
        panic!("expected repeat CutBatch");
    };
    assert_eq!(repeat_rev, announcement::Revision(3));
    assert_eq!(repeat_epoch, announcement::Epoch(2));
    assert_eq!(repeat_changes.len(), 1);
    let book = live.with_session(|session| session.history.clone().expect("activation built book"));
    assert_eq!(
        book.cut_floors
            .get(&(Surface::Desktop, api_id.clone()))
            .unwrap()
            .name,
        Some(announcement::Ordinal(2)),
        "repeat cut takes max, never back"
    );
    // Prompt is unaffected by a Desktop-only cut: all its attempts stay owed
    // and the row has no Prompt sparse overlay (raw Legacy).
    for ordinal in 1..=2 {
        assert!(matches!(
            book.states.get(&(
                Surface::Prompt,
                api_id.clone(),
                announcement::Ordinal(ordinal)
            )),
            Some(announcement::AttemptState::Owed { .. })
        ));
        assert!(matches!(
            book.states.get(&(
                Surface::Desktop,
                api_id.clone(),
                announcement::Ordinal(ordinal)
            )),
            Some(announcement::AttemptState::Excluded {
                reason: announcement::ExcludeReason::Cut
            })
        ));
    }
    assert!(live.with_session(|session| {
        session
            .surface_presentation(Surface::Prompt, &api_id)
            .is_none()
    }));
    assert!(
        live.with_session(|session| session
            .surface_presentation(Surface::Desktop, &other_id)
            .is_none()),
        "the cut never makes an unrelated Legacy row non-Legacy"
    );

    // One later contribution at a lower wall clock and lower policy revision:
    // ingest order (ordinal 3 > floor 2) makes it survive.
    let later = refusal(
        10,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.12",
        Some(443),
        Some("api.example.com"),
        NameSource::Sni,
        1,
    );
    assert!(live.ingest(&later, &mut dirty, BASE_MS + 10_000).is_some());
    assert_eq!(live.snapshot().rev, 4, "unrelated + api + api + later");
    let presented = live.with_session(|session| {
        let entry = session
            .surface_presentation(Surface::Desktop, &api_id)
            .cloned()
            .expect("Desktop active admission materialized the surviving attempt");
        let announcement::RowPresentation::Presented(presented) = entry.presentation else {
            panic!("expected Presented, got {:?}", entry.presentation);
        };
        presented
    });
    assert_eq!(presented.row.count, 1);
    assert_eq!(presented.witness_ordinal, announcement::Ordinal(3));
    assert_eq!(presented.first_ordinal, announcement::Ordinal(3));
    assert_eq!(presented.witness.ip, Some("203.0.113.12".parse().unwrap()));
    assert_eq!(presented.witness.policy_revision, 1);
    assert_eq!(presented.witness.observed_ms, BASE_MS + 10_000);
    assert_eq!(presented.row.first_ms, BASE_MS + 10_000);
    assert_eq!(presented.row.last_ms, BASE_MS + 10_000);
    assert_eq!(presented.row.last_ip, Some("203.0.113.12".parse().unwrap()));
    assert_eq!(presented.lanes.name.ranges.len(), 1);
    assert_eq!(presented.lanes.name.ranges[0].lo, announcement::Ordinal(3));
    assert_eq!(presented.lanes.name.ranges[0].hi, announcement::Ordinal(3));
    let book = live.with_session(|session| session.history.clone().unwrap());
    assert!(matches!(
        book.states
            .get(&(Surface::Desktop, api_id.clone(), announcement::Ordinal(3))),
        Some(announcement::AttemptState::Owed { .. })
    ));
    assert!(matches!(
        book.states
            .get(&(Surface::Prompt, api_id.clone(), announcement::Ordinal(3))),
        Some(announcement::AttemptState::Owed { .. })
    ));

    // Interleave suppressed, gap (repeated), ignored, loss and heartbeat. These
    // move exact revisions/holes and never rewind or mark the cut row.
    let mut revision = live.snapshot().rev;
    assert!(
        live.ingest(&suppressed(12, 5), &mut dirty, BASE_MS + 12_000)
            .is_some()
    );
    revision += 1;
    assert_eq!(live.snapshot().rev, revision);
    assert_eq!(live.snapshot().suppressed, 5);
    live.note_gap();
    revision += 1;
    assert_eq!(live.snapshot().rev, revision);
    live.note_gap();
    live.note_gap();
    assert_eq!(
        live.snapshot().rev,
        revision,
        "repeated gaps publish no rev"
    );
    assert_eq!(live.with_session(|s| s.gap_seq()), 3);
    let ignored = refusal(
        13,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.50",
        Some(443),
        Some("ignored.example"),
        NameSource::Sni,
        2,
    );
    assert!(
        live.ingest(&ignored, &mut dirty, BASE_MS + 13_000)
            .is_some()
    );
    revision += 1;
    assert_eq!(live.snapshot().rev, revision);
    live.with_live(|session| session.beat(BASE_MS + 14_000));
    assert_eq!(
        live.snapshot().rev,
        revision,
        "a heartbeat is not a revision bump"
    );
    assert_eq!(live.snapshot().heartbeat_ms, Some(BASE_MS + 14_000));
    // Loss: an over-bound new key on a declared session increments only `lost`
    // and the raw revision; it allocates no entry/history/ordinal.
    let huge = format!("{}.example", "x".repeat(MAX_ENCODED_ENTRY_BYTES));
    let before_attempts = live.with_session(|session| session.attempts().rows.len());
    assert!(
        live.ingest(&sni_host(15, &huge, 2), &mut dirty, BASE_MS + 15_000)
            .is_some()
    );
    revision += 1;
    assert_eq!(live.snapshot().rev, revision);
    assert_eq!(live.snapshot().lost, 1);
    assert_eq!(live.snapshot().entries.len(), 3);
    assert_eq!(
        live.with_session(|session| session.attempts().rows.len()),
        before_attempts,
        "a rejected key keeps no history"
    );
    assert_eq!(live.with_session(|session| session.by_id_len()), 3);

    // Every raw update delivered in order, with exact revision holes: no update
    // at cut epochs and no update for repeat gap/heartbeat. A stale held update
    // delivered after the fresh live state still carries its own absolute rev.
    let mut updates = Vec::new();
    while let Ok(update) = raw_rx.try_recv() {
        updates.push(update);
    }
    let revs: Vec<u64> = updates.iter().map(|update| update.rev).collect();
    assert_eq!(revs, vec![1, 2, 3, 4, 5, 6, 7, 8]);
    assert!(updates[0].entry.is_some());
    assert!(updates[4].entry.is_none(), "suppressed update is entryless");
    assert!(updates[5].entry.is_none() && updates[5].gap);
    assert!(updates[6].entry.is_some(), "ignored row is still recorded");
    assert!(updates[7].entry.is_none() && updates[7].lost == 1);
    let stale = updates[0].clone();
    assert_eq!(stale.rev, 1);
    assert_eq!(stale.entry.as_ref().unwrap().count, 1);
    let fresh = live.snapshot();
    assert_eq!(fresh.rev, revision);
    assert_eq!(
        fresh
            .entries
            .iter()
            .find(|entry| entry.id == api_id)
            .unwrap()
            .count,
        3
    );
    // Cut events appear at raw rev 3 with increasing epochs and publish seqs;
    // raw updates published after them carry later pub seqs.
    let mut desktop_pub = Vec::new();
    while let Ok(event) = desktop_events.try_next() {
        desktop_pub.push(event);
    }
    let cuts: Vec<(
        announcement::PubSeq,
        announcement::Revision,
        announcement::Epoch,
    )> = desktop_pub
        .iter()
        .filter_map(|event| match &event.payload {
            announcement::EventPayload::CutBatch { rev, epoch, .. } => {
                Some((event.pub_seq, *rev, *epoch))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        cuts,
        vec![
            (
                announcement::PubSeq(4),
                announcement::Revision(3),
                announcement::Epoch(1)
            ),
            (
                announcement::PubSeq(5),
                announcement::Revision(3),
                announcement::Epoch(2)
            ),
        ],
        "the two raw-less cuts wake idle subscribers at the same raw rev"
    );
    assert_eq!(
        desktop_pub.last().unwrap().pub_seq,
        announcement::PubSeq(10),
        "raw updates after the cuts keep monotone publish sequence"
    );
    // Prompt typed reader saw the same ordered ring but does not receive Prompt
    // cut changes; only Desktop rows changed.
    let mut prompt_payloads = Vec::new();
    while let Ok(event) = prompt_events.try_next() {
        prompt_payloads.push(event);
    }
    assert_eq!(prompt_payloads.len(), desktop_pub.len());

    // Reverse surfaces: a Prompt-only cut excludes the same floor on Prompt,
    // leaves Desktop owed/Legacy, and the surviving later attempt materializes
    // only on Prompt.
    let live = feed::LiveRefusals::new(session());
    let mut dirty = false;
    assert!(live.ingest(&first, &mut dirty, BASE_MS + 30_000).is_some());
    assert!(live.ingest(&second, &mut dirty, BASE_MS + 30_000).is_some());
    let api_id = live
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.last_ip == Some("203.0.113.11".parse().unwrap()))
        .unwrap()
        .id
        .clone();
    let prompt_cut = live.cut(Surface::Prompt, &canonical);
    let announcement::EventPayload::CutBatch { changes, .. } = prompt_cut else {
        panic!("expected CutBatch");
    };
    assert_eq!(changes.len(), 1);
    assert!(matches!(
        changes[0].presentation,
        announcement::RowPresentation::Quiet {
            reason: announcement::QuietReason::Cut,
            ..
        }
    ));
    assert!(live.ingest(&later, &mut dirty, BASE_MS + 10_000).is_some());
    let reverse = live.with_session(|session| {
        (
            session
                .surface_presentation(Surface::Prompt, &api_id)
                .map(|entry| entry.presentation.clone()),
            session
                .surface_presentation(Surface::Desktop, &api_id)
                .map(|entry| entry.presentation.clone()),
        )
    });
    match reverse.0 {
        Some(announcement::RowPresentation::Presented(presented)) => {
            assert_eq!(presented.witness_ordinal, announcement::Ordinal(3));
            assert_eq!(presented.row.count, 1);
        }
        other => panic!("expected Prompt Presented #3, got {other:?}"),
    }
    assert!(
        reverse.1.is_none(),
        "Desktop stays Legacy when only Prompt is cut"
    );
}

#[test]
fn typed_ring_assigns_monotone_pub_seq_including_same_raw_revision_cut() {
    let live = feed::LiveRefusals::new(session());
    let (_read, mut reader) =
        live.subscribe_announcements(announcement::Surface::Desktop, announcement::Start::First);
    let mut dirty = false;
    assert!(
        live.ingest(
            &sni_host(1, "api.example.com", 2),
            &mut dirty,
            feed::now_ms()
        )
        .is_some()
    );
    let canonical = hostname("api.example.com");
    live.cut(announcement::Surface::Desktop, &canonical);

    let first = reader.try_next().expect("the raw update event");
    assert_eq!(first.pub_seq, announcement::PubSeq(1));
    let announcement::EventPayload::Update { raw, .. } = first.payload else {
        panic!("expected Update");
    };
    assert_eq!(raw.rev, 1);

    // The cut publishes a raw-less item at the *same* raw revision but a higher
    // `PubSeq`, so replacement replay cannot filter it by raw `rev` alone.
    let second = reader.try_next().expect("the cut event");
    assert_eq!(second.pub_seq, announcement::PubSeq(2));
    assert!(matches!(
        second.payload,
        announcement::EventPayload::CutBatch {
            rev: announcement::Revision(1),
            ..
        }
    ));
}

#[test]
fn repeated_gap_publishes_exactly_one_typed_ring_item() {
    let live = feed::LiveRefusals::new(session());
    let (_read, mut reader) =
        live.subscribe_announcements(announcement::Surface::Hint, announcement::Start::First);
    live.note_gap();
    live.note_gap();
    live.note_gap();

    let first = reader.try_next().expect("the first gap update");
    assert_eq!(first.pub_seq, announcement::PubSeq(1));
    assert!(matches!(
    first.payload,
    announcement::EventPayload::Update { raw,.. } if raw.gap
           ));
    // Repeated gaps publish nothing further, but the serial advanced.
    assert!(reader.try_next().is_err());
    live.with_session(|s| assert_eq!(s.gap_seq(), 3));
}

#[test]
fn hint_activation_keeps_available_on_empty_and_reports_gap() {
    let live = feed::LiveRefusals::new(session());
    // Empty activation keeps the hint available, unspent, no notice.
    let out = live.activate_hint(announcement::ActivationTarget::Untargeted);
    assert_eq!(out.phase, announcement::HintPhase::Available);
    assert!(!out.notice);

    // A gap observed with no pending ticket reports typed incomplete + notice.
    live.note_gap();
    let out = live.activate_hint(announcement::ActivationTarget::Untargeted);
    assert_eq!(out.phase, announcement::HintPhase::Available);
    assert_eq!(
        out.incomplete,
        Some(announcement::IncompleteReason::SomeRefusalsNotRetained)
    );
    assert!(out.notice);
}

#[test]
fn ended_freezes_capture_and_carrier_with_cut_floors() {
    let live = feed::LiveRefusals::new(session());
    let mut dirty = false;
    assert!(
        live.ingest(
            &sni_host(1, "api.example.com", 2),
            &mut dirty,
            feed::now_ms()
        )
        .is_some()
    );
    let canonical = hostname("api.example.com");
    live.cut(announcement::Surface::Desktop, &canonical);

    let (snapshot, carrier) = live.ended_typed(feed::now_ms());
    assert!(snapshot.raw.ended_ms.is_some());
    assert_eq!(carrier.capture.pub_seq, snapshot.pub_seq);
    // Seeding covers all three surfaces; only Desktop carries the cut floor.
    let desktop = carrier
        .rows
        .iter()
        .find(|row| row.surface == announcement::Surface::Desktop)
        .expect("desktop frozen row");
    assert_eq!(desktop.cut_floors.name, Some(announcement::Ordinal(1)));
    assert!(matches!(
        desktop.attempts[0].state,
        announcement::FrozenState::Excluded
    ));
    let prompt = carrier
        .rows
        .iter()
        .find(|row| row.surface == announcement::Surface::Prompt)
        .expect("prompt frozen row");
    assert!(matches!(
        prompt.attempts[0].state,
        announcement::FrozenState::Owed
    ));
}

// ---------------------------------------------------------------------------
// #915 discharge/release/answer algebra and cold ledger
// ---------------------------------------------------------------------------

#[test]
fn fixed_derivation_presents_without_constructing_book() {
    let _guard = announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    announcement::counters::reset();
    let mut s = session();
    s.ingest(&sni_host(1, "api.example.com", 2));
    s.ingest(&sni_host(2, "api.example.com", 2));
    let id = s.snapshot().entries[0].id.clone();
    // Settle ordinal 1 with an exact answer receipt in the Desktop cold ledger.
    s.cold_ledger_mut(announcement::Surface::Desktop)
        .record_answer(
            &id,
            &[announcement::OrdRange::singleton(announcement::Ordinal(1))],
            Some(announcement::OpGen(1)),
            crate::allowances::AllowanceScope::Session,
            announcement::AnswerKind::CountScoped,
            None,
        );
    let presentation = s
        .derive_fixed_presentation(
            announcement::Surface::Desktop,
            &id,
            std::time::Instant::now(),
            std::time::Duration::from_secs(1),
        )
        .expect("presentation derived");
    match presentation {
        announcement::RowPresentation::Presented(presented) => {
            assert_eq!(
                presented.row.count, 1,
                "only the unsettled attempt survives"
            );
            assert_eq!(presented.witness_ordinal, announcement::Ordinal(2));
            assert_eq!(presented.first_ordinal, announcement::Ordinal(2));
        }
        other => panic!("expected Presented, got {other:?}"),
    }
    // The fixed-declaration path never constructs/enters the Book.
    assert!(s.history.is_none());
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::FIXED_DERIVATION.get(), 1);
    // The sparse overlay now carries the stored entry.
    assert!(
        s.surface_presentation(announcement::Surface::Desktop, &id)
            .is_some()
    );
}

#[test]
fn activation_imports_cold_ledger_baseline_and_observed() {
    let mut s = session();
    s.ingest(&sni_host(1, "api.example.com", 2));
    s.ingest(&sni_host(2, "api.example.com", 2));
    let id = s.snapshot().entries[0].id.clone();
    {
        let ledger = s.cold_ledger_mut(announcement::Surface::Desktop);
        ledger.install_baseline(&id, announcement::Ordinal(1));
        // Observed is a separate watermark and never discharge.
        ledger.observe(&id, announcement::Ordinal(2));
    }
    s.activate_projection();
    let book = s.history.as_ref().expect("activation built the book");
    let key = |o: u64| {
        (
            announcement::Surface::Desktop,
            id.clone(),
            announcement::Ordinal(o),
        )
    };
    assert!(matches!(
        book.states.get(&key(1)),
        Some(announcement::AttemptState::Excluded {
            reason: announcement::ExcludeReason::Baseline
        })
    ));
    // Observed above baseline stays owed (debt), not Excluded{Baseline}.
    assert!(matches!(
        book.states.get(&key(2)),
        Some(announcement::AttemptState::Owed { .. })
    ));
}

// ---------------------------------------------------------------------------
// #915 fixed-declaration exact waits and derivation seams
// ---------------------------------------------------------------------------

#[test]
fn fixed_derivation_uses_exact_wait_dispositions_not_immediate() {
    let mut s = session();
    s.ingest(&sni_host(1, "api.example.com", 2));
    s.ingest(&sni_host(2, "api.example.com", 2));
    let id = s.snapshot().entries[0].id.clone();
    let now = std::time::Instant::now();
    let backstop = crate::notify::coalesce::CUT_BACKSTOP;

    // Exact Desktop pending waits: PromptQueued never promotes, an unexpired
    // Cutting/Visible/AwaitingSignal is not postable, expired/Immediate are.
    let mut pending = announcement::ColdPendingRow::default();
    pending
        .coverage
        .other
        .union_interval(announcement::Ordinal(1), announcement::Ordinal(2));
    pending.attempts.insert(
        announcement::Ordinal(1),
        announcement::ColdPendingAttempt {
            disposition: announcement::WaitDisposition::PromptQueued,
            lane: announcement::LaneKey::Other,
        },
    );
    pending.attempts.insert(
        announcement::Ordinal(2),
        announcement::ColdPendingAttempt {
            disposition: announcement::WaitDisposition::Cutting {
                deadline: now + std::time::Duration::from_secs(2),
            },
            lane: announcement::LaneKey::Other,
        },
    );
    s.cold_ledger_mut(announcement::Surface::Desktop)
        .desktop
        .as_mut()
        .unwrap()
        .pending
        .insert(id.clone(), pending);

    let quiet = s
        .derive_fixed_presentation(announcement::Surface::Desktop, &id, now, backstop)
        .expect("derived");
    assert!(
        matches!(quiet, announcement::RowPresentation::Quiet { .. }),
        "neither PromptQueued nor unexpired Cutting is postable: {quiet:?}"
    );

    // Expire Cutting and make the first attempt Immediate: both selected.
    let ledger = s.cold_ledger_mut(announcement::Surface::Desktop);
    let pending = ledger
        .desktop
        .as_mut()
        .unwrap()
        .pending
        .get_mut(&id)
        .unwrap();
    pending
        .attempts
        .get_mut(&announcement::Ordinal(1))
        .unwrap()
        .disposition = announcement::WaitDisposition::Immediate;
    pending
        .attempts
        .get_mut(&announcement::Ordinal(2))
        .unwrap()
        .disposition = announcement::WaitDisposition::Cutting {
        deadline: now + std::time::Duration::from_millis(50),
    };
    let later = now + std::time::Duration::from_secs(1);
    let presented = s
        .derive_fixed_presentation(announcement::Surface::Desktop, &id, later, backstop)
        .expect("derived");
    match presented {
        announcement::RowPresentation::Presented(presented) => {
            assert_eq!(presented.row.count, 2, "Immediate + expired Cutting");
            assert_eq!(presented.witness_ordinal, announcement::Ordinal(2));
        }
        other => panic!("expected Presented, got {other:?}"),
    }

    // AwaitingSignal uses the exact since + backstop deadline.
    let ledger = s.cold_ledger_mut(announcement::Surface::Desktop);
    let pending = ledger
        .desktop
        .as_mut()
        .unwrap()
        .pending
        .get_mut(&id)
        .unwrap();
    pending
        .attempts
        .get_mut(&announcement::Ordinal(2))
        .unwrap()
        .disposition = announcement::WaitDisposition::AwaitingSignal { since: now };
    let early = s
        .derive_fixed_presentation(
            announcement::Surface::Desktop,
            &id,
            now + std::time::Duration::from_secs(1),
            backstop,
        )
        .expect("derived");
    match early {
        announcement::RowPresentation::Presented(presented) => {
            assert_eq!(
                presented.row.count, 1,
                "unexpired AwaitingSignal is not postable"
            );
            assert_eq!(presented.witness_ordinal, announcement::Ordinal(1));
        }
        other => panic!("expected Presented #1 only, got {other:?}"),
    }
    let expired = s
        .derive_fixed_presentation(
            announcement::Surface::Desktop,
            &id,
            now + backstop + std::time::Duration::from_secs(1),
            backstop,
        )
        .expect("derived");
    match expired {
        announcement::RowPresentation::Presented(presented) => {
            assert_eq!(presented.row.count, 2, "expired AwaitingSignal posts");
            assert_eq!(presented.witness_ordinal, announcement::Ordinal(2));
        }
        other => panic!("expected Presented both, got {other:?}"),
    }

    // A Prompt question's coverage is Staged (not owed), regardless of deadline.
    let coverage = {
        let mut c = announcement::LaneSet::default();
        c.other
            .union_interval(announcement::Ordinal(2), announcement::Ordinal(2));
        c
    };
    let ledger = s.cold_ledger_mut(announcement::Surface::Prompt);
    ledger
        .prompt
        .as_mut()
        .unwrap()
        .questions
        .push(announcement::ColdQuestion {
            question_id: 1,
            op: announcement::OpGen(1),
            view_gen: announcement::ViewGen(1),
            row: id.clone(),
            coverage,
            state: announcement::ColdQuestionState::Visible,
            enter_accepted: false,
            deadline: Some(now),
        });
    let prompt = s
        .derive_fixed_presentation(
            announcement::Surface::Prompt,
            &id,
            now + std::time::Duration::from_secs(100),
            backstop,
        )
        .expect("derived");
    match prompt {
        announcement::RowPresentation::Presented(presented) => {
            assert_eq!(
                presented.row.count, 1,
                "the question-covered attempt is not owed again"
            );
            assert_eq!(presented.witness_ordinal, announcement::Ordinal(1));
        }
        other => panic!("expected Presented #1 only, got {other:?}"),
    }
}

#[test]
fn fixed_derivation_runs_only_at_admission_and_explicit_refresh_seams() {
    let _guard = announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    announcement::counters::reset();
    let mut s = session_with_ignores(&[("api.example.com", "agy")]);
    // Admission of an affected row is an allowed fixed-derivation seam.
    s.ingest(&sni_host(1, "api.example.com", 2));
    let id = s.snapshot().entries[0].id.clone();
    assert!(
        s.history.is_none(),
        "fixed declarations never construct Book"
    );
    assert_eq!(announcement::counters::FIXED_DERIVATION.get(), 2);
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);

    // Read/snapshot/lookup paths never re-derive.
    let _ = s.snapshot();
    let _ = s.typed_snapshot();
    let _ = s.surface_presentation(announcement::Surface::Prompt, &id);
    let _ = s.surface_presentation(announcement::Surface::Desktop, &id);
    let _ = s.cold_ledger(announcement::Surface::Desktop);
    assert_eq!(
        announcement::counters::FIXED_DERIVATION.get(),
        2,
        "read/snapshot paths must not derive"
    );
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);

    // An explicit receipt/disposition refresh derives exactly one surface.
    let _ = s.refresh_affected_presentation(
        announcement::Surface::Desktop,
        &id,
        std::time::Instant::now(),
        crate::notify::coalesce::CUT_BACKSTOP,
    );
    assert_eq!(announcement::counters::FIXED_DERIVATION.get(), 3);
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);
}

// ---------------------------------------------------------------------------
// #915 recovery, typed notices and log-only boundary
// ---------------------------------------------------------------------------

fn notice(sid: &str, reason_text: &str) -> String {
    format!(
        "==> Session {sid}: refusal announcements incomplete: {reason_text}; run `agent-vm access --session {sid}` to inspect retained refusals."
    )
}

fn take_notice(live: &feed::LiveRefusals) -> Option<String> {
    let sink = live.notice_sink();
    let mut lines = Vec::new();
    let delivered = sink.deliver_once(&mut |line| lines.push(line.to_owned()));
    if !delivered {
        return None;
    }
    assert_eq!(lines.len(), 1);
    Some(lines.remove(0))
}

#[test]
fn log_only_recovery_round_trips_real_disk_and_never_claims_a_checkpoint() {
    let (_root, dir) = {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("ab12cd34ef56.sessions");
        let dir = crate::refusal::log::SessionsDir::open_or_create(&path).unwrap();
        (root, dir)
    };
    let mut s = session();
    s.ingest(&sni_host(1, "api.example.com", 2));
    let snapshot = s.snapshot();
    let row_id = snapshot.entries[0].id.clone();
    dir.write(&snapshot, BASE_MS + 10_000).unwrap();
    let log = dir.read().unwrap();
    let disk = log
        .sessions
        .iter()
        .find(|entry| entry.info.id.as_str() == SID)
        .expect("the real disk round trip kept the session");
    assert_eq!(disk.entries.len(), 1);
    assert_eq!(disk.entries[0].id, row_id);

    let sid = SessionId::parse(SID).unwrap();
    let mut outcome = announcement::request_log_recovery(&sid, Some(disk));
    assert_eq!(
        outcome.reason(),
        Some(announcement::IncompleteReason::NoLiveCheckpoint)
    );
    let expected = notice(SID, "delivery history unavailable");
    assert_eq!(outcome.notice_text(), Some(expected.as_str()));
    let mut lines = Vec::new();
    assert!(outcome.deliver_notice(&mut |line| lines.push(line.to_owned())));
    assert!(!outcome.deliver_notice(&mut |line| lines.push(line.to_owned())));
    assert_eq!(lines, vec![expected]);

    // The SID is validated separately from the display snapshot, so a missing
    // or foreign snapshot cannot rename the requester's target.
    let other = SessionId::parse("00000001").unwrap();
    let mut foreign = announcement::request_log_recovery(&other, Some(disk));
    let mut foreign_lines = Vec::new();
    assert!(foreign.deliver_notice(&mut |line| foreign_lines.push(line.to_owned())));
    assert_eq!(
        foreign_lines,
        vec![notice("00000001", "delivery history unavailable")]
    );

    // Log-only recovery authorizes no replay: the disk row is still intact, and
    // a later new live session can ingest the same record independently.
    let log_after = dir.read().unwrap();
    let disk_after = log_after
        .sessions
        .iter()
        .find(|entry| entry.info.id.as_str() == SID)
        .unwrap();
    assert_eq!(disk_after.entries[0].id, row_id);
    let mut retried = session();
    retried.ingest(&sni_host(1, "api.example.com", 2));
    assert_eq!(retried.snapshot().entries[0].id, row_id);
}

#[test]
fn log_only_recovery_absent_zero_damaged_newer_and_evicted_all_no_live_checkpoint() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("ab12cd34ef56.sessions");
    let dir = crate::refusal::log::SessionsDir::open_or_create(&path).unwrap();
    let sid = SessionId::parse(SID).unwrap();
    let mut lines = Vec::new();

    // Absent record / no display snapshot.
    let mut outcome =
        announcement::request_log_recovery_to(&sid, None, &mut |line| lines.push(line.to_owned()));
    assert_eq!(
        outcome.reason(),
        Some(announcement::IncompleteReason::NoLiveCheckpoint)
    );
    assert!(!outcome.deliver_notice(&mut |line| lines.push(line.to_owned())));
    assert_eq!(lines, vec![notice(SID, "delivery history unavailable")]);

    // Intact zero-row display snapshot.
    let empty = SessionSnapshot::new(session().snapshot().info);
    dir.write(&empty, BASE_MS + 1_000).unwrap();
    let log = dir.read().unwrap();
    let disk = log
        .sessions
        .iter()
        .find(|entry| entry.info.id.as_str() == SID)
        .unwrap();
    assert!(disk.entries.is_empty());
    let outcome = announcement::request_log_recovery(&sid, Some(disk));
    assert_eq!(
        outcome.reason(),
        Some(announcement::IncompleteReason::NoLiveCheckpoint)
    );

    // Damaged disk: the reader reports damage with no rows; the request still
    // names the separately validated SID.
    std::fs::write(dir.record(), b"{not json").unwrap();
    let damaged = dir.read().unwrap();
    assert!(damaged.damaged.is_some());
    let outcome = announcement::request_log_recovery(&sid, None);
    assert_eq!(
        outcome.reason(),
        Some(announcement::IncompleteReason::NoLiveCheckpoint)
    );

    // Newer log: readable only, never overwritten; still no live checkpoint.
    std::fs::write(dir.record(), br#"{"v":2,"sessions":[]}"#).unwrap();
    let newer = dir.read().unwrap();
    assert!(newer.written_by_a_newer_version());
    assert_eq!(
        announcement::request_log_recovery(&sid, None).reason(),
        Some(announcement::IncompleteReason::NoLiveCheckpoint)
    );

    // Evicted: five 512-row ended sessions overflow the 2048-entry log bound
    // and the oldest session is gone; naming it still yields NoLiveCheckpoint.
    let evict_root = tempfile::tempdir().unwrap();
    let evict_path = evict_root.path().join("ffeeddccbbaa.sessions");
    let evict = crate::refusal::log::SessionsDir::open_or_create(&evict_path).unwrap();
    let mut first_id = None;
    for index in 0..5u8 {
        let session_id = format!("0000000{index}");
        let mut s = SessionRefusals::new(SessionInfo {
            id: SessionId::parse(&session_id).unwrap(),
            pid: 100 + u32::from(index),
            started_ms: BASE_MS,
            socket: true,
        });
        for attempt in 0..512u16 {
            let name = format!("h{index}-{attempt}.example");
            s.ingest(&sni_host(1, &name, 2));
        }
        let mut snap = s.snapshot();
        snap.ended_ms = Some(BASE_MS + 1_000 + i64::from(index));
        evict.write(&snap, BASE_MS + 10_000).unwrap();
        if index == 0 {
            first_id = SessionId::parse(&session_id);
        }
    }
    let evicted_sid = first_id.unwrap();
    let evicted_log = evict.read().unwrap();
    assert!(
        !evicted_log
            .sessions
            .iter()
            .any(|entry| entry.info.id == evicted_sid),
        "the fifth 512-row session evicts the oldest ended one"
    );
    let outcome = announcement::request_log_recovery(&evicted_sid, None);
    assert_eq!(
        outcome.reason(),
        Some(announcement::IncompleteReason::NoLiveCheckpoint)
    );
    assert_eq!(
        outcome.notice_text(),
        Some(notice(evicted_sid.as_str(), "delivery history unavailable").as_str())
    );
}

#[test]
fn activation_and_hint_overflow_queue_one_typed_notice() {
    let live = feed::LiveRefusals::new(session());
    // Empty activation keeps Available and emits nothing.
    let out = live.activate_hint(announcement::ActivationTarget::Untargeted);
    assert!(!out.notice);
    assert!(live.notice_sink().queued().is_none());

    // Gap observation before activation queues SomeRefusalsNotRetained once.
    live.note_gap();
    let out = live.activate_hint(announcement::ActivationTarget::Untargeted);
    assert!(out.notice);
    assert_eq!(
        live.notice_sink().queued().as_deref(),
        Some(notice(SID, "some refusals were not retained").as_str())
    );
    // A second incomplete activation does not repeat or replace the notice.
    live.activate_hint(announcement::ActivationTarget::Untargeted);
    assert_eq!(
        take_notice(&live).as_deref(),
        Some(notice(SID, "some refusals were not retained").as_str())
    );
    assert!(take_notice(&live).is_none());

    // Active hint candidate queue: 64 retained, the 65th overflows + notices.
    let live = feed::LiveRefusals::new(session());
    live.with_live(|session| session.activate_projection());
    let mut dirty = false;
    for attempt in 0..64u64 {
        let record = sni_host(1 + attempt as i64, &format!("h{attempt}.example"), 2);
        assert!(live.ingest(&record, &mut dirty, BASE_MS).is_some());
    }
    assert!(live.notice_sink().queued().is_none());
    let record = sni_host(65, "overflow.example", 2);
    assert!(live.ingest(&record, &mut dirty, BASE_MS).is_some());
    assert_eq!(
        live.notice_sink().queued().as_deref(),
        Some(notice(SID, "some refusals were not retained").as_str())
    );
}

#[test]
fn evidence_overflow_queues_notice_when_affected_presentation_is_incomplete() {
    let live = feed::LiveRefusals::new(session_with_ignores(&[("api.example.com", "agy")]));
    let mut dirty = false;
    for attempt in 1..=65i64 {
        let record = sni_host(attempt, "api.example.com", 2);
        assert!(live.ingest(&record, &mut dirty, BASE_MS).is_some());
    }
    assert_eq!(
        live.notice_sink().queued().as_deref(),
        Some(notice(SID, "attempt evidence exceeded retention bound").as_str())
    );
    // Unmarked legacy rows stay raw and do not emit an announcement notice.
    let live = feed::LiveRefusals::new(session());
    for attempt in 1..=65i64 {
        let record = sni_host(attempt, "api.example.com", 2);
        assert!(live.ingest(&record, &mut dirty, BASE_MS).is_some());
    }
    assert!(live.notice_sink().queued().is_none());
}

#[test]
fn cold_coverage_and_final_journal_overflow_use_the_same_notice_sink() {
    let live = feed::LiveRefusals::new(session());
    live.with_live(|session| {
        for ordinal in 1..=65u64 {
            session
                .cold_ledger_mut(announcement::Surface::Prompt)
                .record_answer(
                    &"row".to_owned(),
                    &[announcement::OrdRange::singleton(announcement::Ordinal(
                        ordinal,
                    ))],
                    Some(announcement::OpGen(ordinal)),
                    crate::allowances::AllowanceScope::Session,
                    announcement::AnswerKind::CountScoped,
                    None,
                );
        }
    });
    assert_eq!(
        live.notice_sink().queued().as_deref(),
        Some(notice(SID, "some refusals were not retained").as_str())
    );
    assert_eq!(
        take_notice(&live).as_deref(),
        Some(notice(SID, "some refusals were not retained").as_str())
    );
    assert!(take_notice(&live).is_none());

    let live = feed::LiveRefusals::new(session());
    let (_snapshot, _carrier) = live.ended_typed(BASE_MS + 10);
    live.with_live(|session| {
        for _ in 0..65 {
            session.record_final_transition(
                None,
                announcement::FinalTransition::Suppress {
                    destination: crate::egress_policy::Allowance::parse("api.example.com").unwrap(),
                },
            );
        }
    });
    assert_eq!(
        live.notice_sink().queued().as_deref(),
        Some(notice(SID, "final delivery transitions exceeded retention bound").as_str())
    );
}

#[test]
fn valid_live_with_damaged_absent_or_stale_disk_recovers_exact_no_notice() {
    let live = feed::LiveRefusals::new(session());
    let mut dirty = false;
    assert!(
        live.ingest(&sni_host(1, "api.example.com", 2), &mut dirty, BASE_MS)
            .is_some()
    );
    let expected = live.snapshot();
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("ab12cd34ef56.sessions");
    let dir = crate::refusal::log::SessionsDir::open_or_create(&path).unwrap();

    // Absent disk.
    assert!(dir.read().unwrap().sessions.is_empty());
    let outcome = live.recover_live(live.reader_progress(announcement::Surface::Desktop));
    match outcome {
        announcement::RecoveryOutcome::Complete { snapshot } => {
            assert_eq!(snapshot.raw, expected);
        }
        other => panic!("live recovery must win over absent disk: {other:?}"),
    }
    assert!(live.notice_sink().queued().is_none());

    // Stale disk with the same session ID but older rows.
    let stale = SessionSnapshot::new(session().snapshot().info);
    dir.write(&stale, BASE_MS + 1_000).unwrap();
    assert!(dir.read().unwrap().sessions[0].entries.is_empty());
    match live.recover_live(live.reader_progress(announcement::Surface::Desktop)) {
        announcement::RecoveryOutcome::Complete { snapshot } => {
            assert_eq!(snapshot.raw, expected);
        }
        other => panic!("live recovery must win over stale disk: {other:?}"),
    }
    assert!(live.notice_sink().queued().is_none());

    // Damaged disk.
    std::fs::write(dir.record(), b"{not json").unwrap();
    assert!(dir.read().unwrap().damaged.is_some());
    match live.recover_live(live.reader_progress(announcement::Surface::Desktop)) {
        announcement::RecoveryOutcome::Complete { snapshot } => {
            assert_eq!(snapshot.raw, expected);
        }
        other => panic!("live recovery must win over damaged disk: {other:?}"),
    }
    assert!(live.notice_sink().queued().is_none());
    let mut lines = Vec::new();
    assert!(
        !live
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert!(lines.is_empty());
}

#[test]
fn replacement_outcomes_map_missing_wrong_owner_future_exhausted_gap_and_ambiguous() {
    use announcement::ReplacementOutcome;
    let reason = |outcome: ReplacementOutcome| match outcome {
        ReplacementOutcome::Incomplete { reason, .. } => reason,
        ReplacementOutcome::Complete { .. } => panic!("expected incomplete"),
    };

    // Missing progress (no owner binding).
    let live = feed::LiveRefusals::new(session());
    let progress = live.reader_progress(announcement::Surface::Desktop);
    let unbound =
        announcement::ReaderProgress::new(announcement::Surface::Desktop, progress.checkpoint);
    assert_eq!(
        reason(live.replace(unbound)),
        announcement::IncompleteReason::MissingAttemptEvidence
    );
    // Wrong owner.
    let other = feed::LiveRefusals::new(session());
    assert_eq!(
        reason(other.replace(live.reader_progress(announcement::Surface::Desktop))),
        announcement::IncompleteReason::MissingAttemptEvidence
    );
    assert_eq!(
        other.notice_sink().queued().as_deref(),
        Some(notice(SID, "attempt evidence unavailable").as_str())
    );

    // Future cursor.
    let mut future = live.reader_progress(announcement::Surface::Desktop);
    future.checkpoint.rev = announcement::Revision(u64::MAX);
    assert_eq!(
        reason(live.replace(future)),
        announcement::IncompleteReason::MissingAttemptEvidence
    );

    // Exhausted/unverifiable row position.
    let mut dirty = false;
    assert!(
        live.ingest(&sni_host(1, "api.example.com", 2), &mut dirty, BASE_MS)
            .is_some()
    );
    let id = live.snapshot().entries[0].id.clone();
    let mut exhausted = live.reader_progress(announcement::Surface::Desktop);
    exhausted
        .observed
        .insert(id.clone(), announcement::Ordinal(2));
    assert_eq!(
        reason(live.replace(exhausted)),
        announcement::IncompleteReason::SomeRefusalsNotRetained
    );
    // Normal suppression is not incomplete.
    let suppressed_live = feed::LiveRefusals::new({
        let mut s = session();
        s.ingest(&sni_host(1, "api.example.com", 2));
        s.snapshot.suppressed = 7;
        s
    });
    let suppressed_progress = suppressed_live.reader_progress(announcement::Surface::Desktop);
    assert!(matches!(
        suppressed_live.replace(suppressed_progress),
        ReplacementOutcome::Complete { .. }
    ));
    assert!(suppressed_live.notice_sink().queued().is_none());

    // Source-reported gap.
    let gap_live = feed::LiveRefusals::new(session());
    gap_live.note_gap();
    let gap_progress = gap_live.reader_progress(announcement::Surface::Desktop);
    assert_eq!(
        reason(gap_live.replace(gap_progress)),
        announcement::IncompleteReason::SomeRefusalsNotRetained
    );
    assert_eq!(
        gap_live.notice_sink().queued().as_deref(),
        Some(notice(SID, "some refusals were not retained").as_str())
    );

    // Ambiguous abandoned handoff.
    let live = feed::LiveRefusals::new(session());
    let mut ambiguous = live.reader_progress(announcement::Surface::Desktop);
    ambiguous.mark_ambiguous_handoff();
    assert_eq!(
        reason(live.replace(ambiguous)),
        announcement::IncompleteReason::UnknownDeliveryOutcome
    );
    assert_eq!(
        live.notice_sink().queued().as_deref(),
        Some(notice(SID, "delivery outcome unknown").as_str())
    );
}

// ---------------------------------------------------------------------------
// #915 T9: recovery boundary, typed reasons and log-only notice
// ---------------------------------------------------------------------------

#[test]
fn recovery_never_calls_unknown_empty_complete() {
    use announcement::{IncompleteReason, RecoveryOutcome, ReplacementOutcome};
    let live = feed::LiveRefusals::new(session());
    let progress = live.reader_progress(announcement::Surface::Desktop);

    // Unknown/unbound progress on an empty session is never Complete.
    let unbound =
        announcement::ReaderProgress::new(announcement::Surface::Desktop, progress.checkpoint);
    match live.replace(unbound) {
        ReplacementOutcome::Incomplete { reason, .. } => {
            assert_eq!(reason, IncompleteReason::MissingAttemptEvidence)
        }
        ReplacementOutcome::Complete { .. } => panic!("unbound progress cannot be complete"),
    }
    // A fresh owner with no rows and wrong-owner progress is never Complete.
    let other = feed::LiveRefusals::new(session());
    match other.recover_live(live.reader_progress(announcement::Surface::Desktop)) {
        RecoveryOutcome::Incomplete { reason, .. } => {
            assert_eq!(reason, IncompleteReason::MissingAttemptEvidence)
        }
        RecoveryOutcome::Complete { .. } => panic!("wrong owner cannot be complete"),
    }
    // Log-only with an intact empty display snapshot is still not a live checkpoint.
    let empty = SessionSnapshot::new(session().snapshot().info);
    let mut outcome =
        announcement::request_log_recovery(&SessionId::parse(SID).unwrap(), Some(&empty));
    assert!(!outcome.is_complete());
    assert_eq!(outcome.reason(), Some(IncompleteReason::NoLiveCheckpoint));
    let mut lines = Vec::new();
    assert!(outcome.deliver_notice(&mut |line| lines.push(line.to_owned())));
    assert!(!outcome.deliver_notice(&mut |line| lines.push(line.to_owned())));
    assert_eq!(lines, vec![notice(SID, "delivery history unavailable")]);

    // Positive control: the same empty live owner with its own valid progress
    // recovers exactly Complete with no notice.
    let own = feed::LiveRefusals::new(session());
    let own_progress = own.reader_progress(announcement::Surface::Desktop);
    match own.recover_live(own_progress) {
        RecoveryOutcome::Complete { snapshot } => {
            assert!(snapshot.raw.entries.is_empty());
            assert_eq!(snapshot.raw.info.id.as_str(), SID);
        }
        other => panic!("valid live empty owner must complete: {other:?}"),
    }
    assert!(own.notice_sink().queued().is_none());
    assert!(take_notice(&own).is_none());
}

#[test]
fn log_only_returns_no_live_checkpoint() {
    use announcement::{IncompleteReason, RecoveryOutcome};
    let sid = SessionId::parse(SID).unwrap();
    let expected = notice(SID, "delivery history unavailable");

    let capture = |disk: Option<&SessionSnapshot>, target: &SessionId| {
        let mut lines = Vec::new();
        let mut outcome = announcement::request_log_recovery(target, disk);
        assert!(!outcome.is_complete());
        assert_eq!(outcome.reason(), Some(IncompleteReason::NoLiveCheckpoint));
        assert_eq!(outcome.notice_text(), Some(expected.as_str()));
        assert!(outcome.deliver_notice(&mut |line| lines.push(line.to_owned())));
        assert!(!outcome.deliver_notice(&mut |line| lines.push(line.to_owned())));
        assert_eq!(lines, vec![expected.clone()]);
        // The requester sink variant delivers exactly once too.
        let mut sink_lines = Vec::new();
        let outcome = announcement::request_log_recovery_to(target, disk, &mut |line| {
            sink_lines.push(line.to_owned())
        });
        assert_eq!(outcome.reason(), Some(IncompleteReason::NoLiveCheckpoint));
        assert_eq!(sink_lines, vec![expected.clone()]);
        let mut second = Vec::new();
        assert!(
            !announcement::request_log_recovery_to(target, disk, &mut |line| {
                second.push(line.to_owned())
            })
            .deliver_notice(&mut |line| second.push(line.to_owned()))
        );
    };

    // Intact nonempty real round trip.
    let root = tempfile::tempdir().unwrap();
    let dir = crate::refusal::log::SessionsDir::open_or_create(
        &root.path().join("ab12cd34ef56.sessions"),
    )
    .unwrap();
    let mut live = session();
    live.ingest(&sni_host(1, "api.example.com", 2));
    let row_id = live.snapshot().entries[0].id.clone();
    let snapshot = live.snapshot();
    dir.write(&snapshot, BASE_MS + 10_000).unwrap();
    let log = dir.read().unwrap();
    let intact = log
        .sessions
        .iter()
        .find(|entry| entry.info.id == sid)
        .expect("real write/read kept the row");
    assert_eq!(intact.entries.len(), 1);
    assert_eq!(intact.entries[0].id, row_id);
    capture(Some(intact), &sid);
    capture(None, &sid);

    // Zero-row displayed session on disk.
    let empty = SessionSnapshot::new(session().snapshot().info);
    let zero_root = tempfile::tempdir().unwrap();
    let zero = crate::refusal::log::SessionsDir::open_or_create(
        &zero_root.path().join("ab12cd34ef56.sessions"),
    )
    .unwrap();
    zero.write(&empty, BASE_MS + 1_000).unwrap();
    let zero_log = zero.read().unwrap();
    let zero_disk = zero_log
        .sessions
        .iter()
        .find(|entry| entry.info.id == sid)
        .unwrap();
    assert!(zero_disk.entries.is_empty());
    capture(Some(zero_disk), &sid);

    // Old writer stripped the ignore mark from the intact row: the display row
    // survives whole (only the mark is lost), still no live checkpoint.
    let mut old_value = serde_json::to_value(&snapshot).unwrap();
    for entry in old_value
        .get_mut("entries")
        .and_then(|entries| entries.as_array_mut())
        .unwrap()
    {
        entry.as_object_mut().unwrap().remove("ignored");
    }
    let stripped = serde_json::json!({
    "v": 1,
    "evicted_sessions": 0,
    "sessions": [old_value],
       });
    std::fs::write(dir.record(), serde_json::to_vec(&stripped).unwrap()).unwrap();
    let stripped_log = dir.read().unwrap();
    let stripped_disk = stripped_log
        .sessions
        .iter()
        .find(|entry| entry.info.id == sid)
        .expect("old-writer row survives without the mark");
    assert_eq!(stripped_disk.entries.len(), 1);
    assert_eq!(stripped_disk.entries[0].id, row_id);
    assert!(stripped_disk.entries[0].ignored.is_none());
    capture(Some(stripped_disk), &sid);

    // Damaged disk.
    let damaged_root = tempfile::tempdir().unwrap();
    let damaged_dir = crate::refusal::log::SessionsDir::open_or_create(
        &damaged_root.path().join("ab12cd34ef56.sessions"),
    )
    .unwrap();
    std::fs::write(damaged_dir.record(), b"{not json").unwrap();
    assert!(damaged_dir.read().unwrap().damaged.is_some());
    capture(None, &sid);

    // Missing file (never written) and newer-version file.
    let missing_root = tempfile::tempdir().unwrap();
    let missing_dir = crate::refusal::log::SessionsDir::open_or_create(
        &missing_root.path().join("ab12cd34ef56.sessions"),
    )
    .unwrap();
    assert!(missing_dir.read().unwrap().sessions.is_empty());
    capture(None, &sid);
    std::fs::write(missing_dir.record(), br#"{"v":2,"sessions":[]}"#).unwrap();
    let newer = missing_dir.read().unwrap();
    assert!(newer.written_by_a_newer_version());
    assert!(newer.sessions.is_empty());
    capture(None, &sid);

    // Evicted session.
    let evict_root = tempfile::tempdir().unwrap();
    let evict = crate::refusal::log::SessionsDir::open_or_create(
        &evict_root.path().join("ffeeddccbbaa.sessions"),
    )
    .unwrap();
    let mut first_id = None;
    for index in 0..5u8 {
        let session_id = format!("0000000{index}");
        let mut s = SessionRefusals::new(SessionInfo {
            id: SessionId::parse(&session_id).unwrap(),
            pid: 100 + u32::from(index),
            started_ms: BASE_MS,
            socket: true,
        });
        for attempt in 0..512u16 {
            s.ingest(&sni_host(1, &format!("h{index}-{attempt}.example"), 2));
        }
        let mut snap = s.snapshot();
        snap.ended_ms = Some(BASE_MS + 1_000 + i64::from(index));
        evict.write(&snap, BASE_MS + 10_000).unwrap();
        if index == 0 {
            first_id = Some(SessionId::parse(&session_id).unwrap());
        }
    }
    let evicted_sid = first_id.unwrap();
    let evicted_log = evict.read().unwrap();
    assert!(
        !evicted_log
            .sessions
            .iter()
            .any(|e| e.info.id == evicted_sid)
    );
    let mut evicted_lines = Vec::new();
    let mut evicted_outcome = announcement::request_log_recovery(&evicted_sid, None);
    assert_eq!(
        evicted_outcome.reason(),
        Some(IncompleteReason::NoLiveCheckpoint)
    );
    assert!(evicted_outcome.deliver_notice(&mut |line| evicted_lines.push(line.to_owned())));
    assert_eq!(
        evicted_lines,
        vec![notice(evicted_sid.as_str(), "delivery history unavailable")]
    );

    // Log-only recovery never replays or damages the disk: the original row
    // survives and a later new live retry works independently.
    let after = dir.read().unwrap();
    let surviving = after
        .sessions
        .iter()
        .find(|entry| entry.info.id == sid)
        .expect("row survives recovery request");
    assert_eq!(surviving.entries[0].id, row_id);
    let mut retry = session();
    retry.ingest(&sni_host(1, "api.example.com", 2));
    assert_eq!(retry.snapshot().entries[0].id, row_id);
    assert_eq!(
        RecoveryOutcome::Complete {
            snapshot: retry.typed_snapshot()
        }
        .reason(),
        None
    );
}

#[test]
fn valid_live_with_damaged_disk_recovers_exact_no_notice() {
    use announcement::{RecoveryOutcome, ReplacementOutcome};
    let live = feed::LiveRefusals::new(session());
    let mut dirty = false;
    live.ingest(&sni_host(30, "api.example.com", 2), &mut dirty, BASE_MS);
    live.ingest(&sni_host(20, "api.example.com", 3), &mut dirty, BASE_MS);
    let expected = live.snapshot();
    let typed_expected = live.snapshot_typed();

    let root = tempfile::tempdir().unwrap();
    let dir = crate::refusal::log::SessionsDir::open_or_create(
        &root.path().join("ab12cd34ef56.sessions"),
    )
    .unwrap();

    // Absent disk: live recovers exactly; no notice.
    assert!(dir.read().unwrap().sessions.is_empty());
    match live.recover_live(live.reader_progress(announcement::Surface::Desktop)) {
        RecoveryOutcome::Complete { snapshot } => {
            assert_eq!(snapshot.raw, expected);
            assert_eq!(snapshot.rev, typed_expected.rev);
            assert_eq!(snapshot.pub_seq, typed_expected.pub_seq);
            assert!(
                snapshot.surfaces[announcement::Surface::Desktop.index()]
                    .rows
                    .is_empty()
            );
        }
        other => panic!("absent disk must not override live: {other:?}"),
    }
    assert!(live.notice_sink().queued().is_none());

    // Stale disk with same SID but older/empty rows never overrides live.
    let stale = SessionSnapshot::new(session().snapshot().info);
    dir.write(&stale, BASE_MS + 1_000).unwrap();
    assert_eq!(dir.read().unwrap().sessions[0].entries.len(), 0);
    match live.recover_live(live.reader_progress(announcement::Surface::Desktop)) {
        RecoveryOutcome::Complete { snapshot } => assert_eq!(snapshot.raw, expected),
        other => panic!("stale disk must not override live: {other:?}"),
    }
    assert!(live.notice_sink().queued().is_none());

    // Damaged disk.
    std::fs::write(dir.record(), b"{not json").unwrap();
    assert!(dir.read().unwrap().damaged.is_some());
    match live.recover_live(live.reader_progress(announcement::Surface::Desktop)) {
        RecoveryOutcome::Complete { snapshot } => assert_eq!(snapshot.raw, expected),
        other => panic!("damaged disk must not override live: {other:?}"),
    }
    assert!(live.notice_sink().queued().is_none());

    // Newer disk variant.
    std::fs::write(dir.record(), br#"{"v":2,"sessions":[]}"#).unwrap();
    assert!(dir.read().unwrap().written_by_a_newer_version());
    match live.recover_live(live.reader_progress(announcement::Surface::Desktop)) {
        RecoveryOutcome::Complete { snapshot } => assert_eq!(snapshot.raw, expected),
        other => panic!("newer disk must not override live: {other:?}"),
    }
    assert!(live.notice_sink().queued().is_none());

    // Healthy lag (intact unread drain/replacement) also recovers Complete with
    // no spurious notice.
    let (_read, old_reader) =
        live.subscribe_announcements(announcement::Surface::Desktop, announcement::Start::First);
    match live.replace_reader(
        live.reader_progress(announcement::Surface::Desktop),
        old_reader,
    ) {
        ReplacementOutcome::Complete { snapshot, .. } => {
            assert_eq!(snapshot.rev, live.snapshot_typed().rev)
        }
        ReplacementOutcome::Incomplete { reason, .. } => {
            panic!("healthy live progress is not incomplete: {reason:?}")
        }
    }
    assert!(live.notice_sink().queued().is_none());
    let mut lines = Vec::new();
    assert!(
        !live
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert!(lines.is_empty());

    // Disk still holds the live persisted snapshot (never rewritten by recovery).
    dir.write(&expected, BASE_MS + 10_000).unwrap();
    let before = std::fs::read(dir.record()).unwrap();
    let _ = live.recover_live(live.reader_progress(announcement::Surface::Desktop));
    assert_eq!(std::fs::read(dir.record()).unwrap(), before);
}

#[test]
fn recovery_missing_wrong_owner_future_exhausted_reasons() {
    use announcement::{IncompleteReason, RecoveryOutcome, ReplacementOutcome};
    let reason = |outcome: ReplacementOutcome| match outcome {
        ReplacementOutcome::Incomplete { reason, .. } => reason,
        ReplacementOutcome::Complete { .. } => panic!("expected typed incomplete"),
    };
    let live = feed::LiveRefusals::new(session());
    let progress = live.reader_progress(announcement::Surface::Desktop);

    // Missing progress (no owner binding): MissingAttemptEvidence, exact notice.
    let missing =
        announcement::ReaderProgress::new(announcement::Surface::Desktop, progress.checkpoint);
    assert_eq!(
        reason(live.replace(missing)),
        IncompleteReason::MissingAttemptEvidence
    );
    assert_eq!(
        take_notice(&live).as_deref(),
        Some(notice(SID, "attempt evidence unavailable").as_str())
    );

    // Wrong owner: same reason and exact notice on a fresh owner.
    let other = feed::LiveRefusals::new(session());
    assert_eq!(
        reason(other.replace(live.reader_progress(announcement::Surface::Desktop))),
        IncompleteReason::MissingAttemptEvidence
    );
    assert_eq!(
        take_notice(&other).as_deref(),
        Some(notice(SID, "attempt evidence unavailable").as_str())
    );

    // Future cursor: MissingAttemptEvidence.
    let live = feed::LiveRefusals::new(session());
    let mut dirty = false;
    live.ingest(&sni_host(1, "api.example.com", 2), &mut dirty, BASE_MS);
    let id = live.snapshot().entries[0].id.clone();
    let mut future = live.reader_progress(announcement::Surface::Desktop);
    future.checkpoint.rev = announcement::Revision(u64::MAX);
    assert_eq!(
        reason(live.replace(future)),
        IncompleteReason::MissingAttemptEvidence
    );
    assert_eq!(
        take_notice(&live).as_deref(),
        Some(notice(SID, "attempt evidence unavailable").as_str())
    );

    // Exhausted/unverifiable row position (observed above admitted): SomeRefusalsNotRetained.
    let exhausted_live = feed::LiveRefusals::new({
        let mut s = session();
        s.ingest(&sni_host(1, "api.example.com", 2));
        s
    });
    let mut exhausted = exhausted_live.reader_progress(announcement::Surface::Desktop);
    exhausted
        .observed
        .insert(id.clone(), announcement::Ordinal(2));
    assert_eq!(
        reason(exhausted_live.replace(exhausted)),
        IncompleteReason::SomeRefusalsNotRetained
    );
    assert_eq!(
        take_notice(&exhausted_live).as_deref(),
        Some(notice(SID, "some refusals were not retained").as_str())
    );

    // Missing witness row (row gone from raw snapshot with retained progress):
    // exhausted position is SomeRefusalsNotRetained, never complete/empty success.
    let missing_witness_live = feed::LiveRefusals::new(session());
    let mut missing_witness = missing_witness_live.reader_progress(announcement::Surface::Desktop);
    missing_witness
        .observed
        .insert("gone0001".to_owned(), announcement::Ordinal(1));
    assert_eq!(
        reason(missing_witness_live.replace(missing_witness)),
        IncompleteReason::SomeRefusalsNotRetained
    );
    // recover_live maps the same progress to the same typed reason and notice.
    let mut recover_progress = missing_witness_live.reader_progress(announcement::Surface::Desktop);
    recover_progress
        .observed
        .insert("gone0001".to_owned(), announcement::Ordinal(1));
    match missing_witness_live.recover_live(recover_progress) {
        RecoveryOutcome::Incomplete { reason, .. } => {
            assert_eq!(reason, IncompleteReason::SomeRefusalsNotRetained)
        }
        RecoveryOutcome::Complete { .. } => panic!("unverifiable retained row cannot complete"),
    }
}

#[test]
fn source_gap_vs_normal_suppression_distinct() {
    use announcement::{IncompleteReason, RecoveryOutcome, ReplacementOutcome};
    let reason = |outcome: ReplacementOutcome| match outcome {
        ReplacementOutcome::Incomplete { reason, .. } => reason,
        ReplacementOutcome::Complete { .. } => panic!("expected typed incomplete"),
    };

    // A source-reported gap is typed SomeRefusalsNotRetained with the exact notice.
    let gap_live = feed::LiveRefusals::new(session());
    gap_live.note_gap();
    let gap_progress = gap_live.reader_progress(announcement::Surface::Desktop);
    assert_eq!(
        reason(gap_live.replace(gap_progress)),
        IncompleteReason::SomeRefusalsNotRetained
    );
    assert_eq!(
        take_notice(&gap_live).as_deref(),
        Some(notice(SID, "some refusals were not retained").as_str())
    );
    assert!(take_notice(&gap_live).is_none());

    // Normal suppression is not a gap/incomplete reason: Complete, no notice.
    let suppressed_live = feed::LiveRefusals::new({
        let mut s = session();
        s.ingest(&suppressed(1, 7));
        s
    });
    assert_eq!(suppressed_live.snapshot().suppressed, 7);
    assert!(!suppressed_live.snapshot().gap);
    let suppressed_progress = suppressed_live.reader_progress(announcement::Surface::Desktop);
    match suppressed_live
        .recover_live(suppressed_live.reader_progress(announcement::Surface::Desktop))
    {
        RecoveryOutcome::Complete { snapshot } => {
            assert_eq!(snapshot.raw.suppressed, 7);
            assert!(!snapshot.raw.gap);
        }
        other => panic!("normal suppression must not be incomplete: {other:?}"),
    }
    match suppressed_live.replace(suppressed_progress) {
        ReplacementOutcome::Complete { .. } => {}
        ReplacementOutcome::Incomplete { reason, .. } => {
            panic!("normal suppression must not be incomplete: {reason:?}")
        }
    }
    assert!(suppressed_live.notice_sink().queued().is_none());
    let mut lines = Vec::new();
    assert!(
        !suppressed_live
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert!(lines.is_empty());
}

#[test]
fn ambiguous_handoff_typed() {
    use announcement::{IncompleteReason, RecoveryOutcome, ReplacementOutcome};
    let live = feed::LiveRefusals::new(session());
    let mut ambiguous = live.reader_progress(announcement::Surface::Desktop);
    ambiguous.mark_ambiguous_handoff();
    match live.replace(ambiguous) {
        ReplacementOutcome::Incomplete { reason, .. } => {
            assert_eq!(reason, IncompleteReason::UnknownDeliveryOutcome)
        }
        ReplacementOutcome::Complete { .. } => panic!("ambiguous handoff cannot complete"),
    }
    assert_eq!(
        take_notice(&live).as_deref(),
        Some(notice(SID, "delivery outcome unknown").as_str())
    );
    // recover_live maps the same ambiguous handoff to the same typed reason.
    let live2 = feed::LiveRefusals::new(session());
    let mut ambiguous2 = live2.reader_progress(announcement::Surface::Desktop);
    ambiguous2.mark_ambiguous_handoff();
    match live2.recover_live(ambiguous2) {
        RecoveryOutcome::Incomplete { reason, .. } => {
            assert_eq!(reason, IncompleteReason::UnknownDeliveryOutcome)
        }
        RecoveryOutcome::Complete { .. } => panic!("ambiguous handoff cannot recover complete"),
    }
    // Positive control: a valid live owner with retained progress is Complete and
    // never emits the delivery-outcome notice.
    let live3 = feed::LiveRefusals::new(session());
    let progress = live3.reader_progress(announcement::Surface::Desktop);
    match live3.recover_live(progress) {
        RecoveryOutcome::Complete { .. } => {}
        other => panic!("valid live owner must complete: {other:?}"),
    }
    assert!(live3.notice_sink().queued().is_none());
}

// ---------------------------------------------------------------------------
// #915 T10: fast-path boundary, spies, measured cold cost
// ---------------------------------------------------------------------------

#[test]
fn never_mutable_does_not_enter_projection() {
    use announcement::{
        ColdQuestion, ColdQuestionState, LaneSet, OpGen, Ordinal, RowPresentation, Surface, ViewGen,
    };
    let _guard = announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    announcement::counters::reset();

    // No declarations: cold ingest/read/snapshot/subscribe/hint candidates never
    // enter projection or the mutable Book, and the encoded guard never runs.
    let live = feed::LiveRefusals::new(session());
    let mut dirty = false;
    for revision in 1..=3u64 {
        assert!(
            live.ingest(
                &sni_host(1, "api.example.com", revision),
                &mut dirty,
                BASE_MS
            )
            .is_some()
        );
    }
    let _ = live.snapshot();
    let _ = live.snapshot_typed();
    let (_read, mut reader) =
        live.subscribe_announcements(Surface::Desktop, announcement::Start::First);
    while let Ok(_event) = reader.try_next() {}
    let _ = live.ended_typed(BASE_MS + 10);
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::FIXED_DERIVATION.get(), 0);
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);
    assert_eq!(announcement::counters::AUTHORITY_DERIVATION.get(), 0);
    assert_eq!(announcement::counters::AUTHORITY_LOOKUP_SCAN.get(), 0);
    assert_eq!(announcement::counters::ENCODER_GUARD_CALLS.get(), 0);
    assert!(
        announcement::counters::SNAPSHOT_CARRIER_ENTER.get() > 0,
        "snapshot carrier enter is exercised"
    );
    assert!(!live.projection_active_for_test());
    live.with_session(|session| {
        assert!(session.history.is_none());
        assert!(!session.projection_active());
    });
    live.hint_state(|gate| {
        assert!(
            gate.candidates.is_empty(),
            "zero cold hint queue allocations"
        )
    });

    // Unrelated declaration + all-ignored/mixed cold rows: still never mutable
    // Book, though affected declaration derivation is positive.
    announcement::counters::reset();
    let mut declared =
        session_with_ignores(&[("ignored.example", "agy"), ("mixed.example", "agy")]);
    declared.ingest(&dns_query(1, "ignored.example"));
    declared.ingest(&sni_host(1, "mixed.example", 2));
    declared.ingest(&refusal(
        2,
        RefusalSite::HttpAuthority,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.20",
        Some(443),
        Some("mixed.example"),
        NameSource::HttpHost,
        3,
    ));
    declared.ingest(&sni_host(1, "plain.example", 2));
    let id_ignored = declared.snapshot().entries[0].id.clone();
    let id_mixed = declared.snapshot().entries[1].id.clone();
    let typed = declared.typed_snapshot();
    assert!(
        declared.history.is_none(),
        "fixed declarations never build Book"
    );
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);
    assert_eq!(announcement::counters::AUTHORITY_LOOKUP_SCAN.get(), 0);
    assert!(announcement::counters::FIXED_DERIVATION.get() > 0);
    assert!(announcement::counters::ENCODER_GUARD_CALLS.get() > 0);
    assert!(
        typed.surfaces[Surface::Prompt.index()]
            .rows
            .contains_key(&id_mixed)
    );
    assert!(
        typed.surfaces[Surface::Prompt.index()]
            .rows
            .contains_key(&id_ignored)
    );
    assert!(
        !typed.surfaces[Surface::Prompt.index()]
            .rows
            .contains_key("plain.example")
    );
    assert!(matches!(
        declared
            .surface_presentation(Surface::Desktop, &id_ignored)
            .map(|entry| &entry.presentation),
        Some(RowPresentation::Quiet { .. })
    ));

    // Positive control: first mutable cut activates projection, imports cold
    // ledger state (cold import counters positive), and stays active after marks
    // are removed.
    announcement::counters::reset();
    let mut active = session_with_ignores(&[("api.example.com", "agy")]);
    active.ingest(&sni_host(1, "api.example.com", 2));
    active.ingest(&sni_host(1, "other.example", 2));
    let ignored_id = active.snapshot().entries[0].id.clone();
    let other_id = active.snapshot().entries[1].id.clone();
    // Populate exact cold owner state before activation: a baseline on an
    // unmarked row and a visible Prompt question import under the lock.
    active
        .cold_ledger_mut(Surface::Desktop)
        .install_baseline(&other_id, Ordinal(1));
    let mut coverage = LaneSet::default();
    coverage.name.union_interval(Ordinal(1), Ordinal(1));
    active
        .cold_ledger_mut(Surface::Prompt)
        .prompt
        .as_mut()
        .unwrap()
        .questions
        .push(ColdQuestion {
            question_id: 1,
            op: OpGen(1),
            view_gen: ViewGen(1),
            row: other_id.clone(),
            coverage,
            state: ColdQuestionState::Visible,
            enter_accepted: false,
            deadline: None,
        });
    let payload = active.cut(Surface::Hint, &hostname("unrelated.example"));
    assert!(matches!(
        payload,
        announcement::EventPayload::CutBatch { .. }
    ));
    assert!(
        active.projection_active(),
        "first mutable cut activates Book"
    );
    assert!(active.history.is_some());
    assert!(announcement::counters::PROJECTION_ENTER.get() > 0);
    assert!(
        announcement::counters::COLD_IMPORT_ATTEMPTS.get() > 0,
        "baseline import counted"
    );
    assert_eq!(
        announcement::counters::COLD_IMPORT_QUESTIONS.get(),
        1,
        "question import counted"
    );
    let projection_before = announcement::counters::PROJECTION_ENTER.get();
    // Remove every raw ignore mark and overlay entry; activation must remain
    // active and future admissions still route through the Book.
    active.snapshot.entries[0].ignored = None;
    active.snapshot.entries[1].ignored = None;
    active.surfaces = [
        announcement::SurfaceSnapshot::new(Surface::Hint),
        announcement::SurfaceSnapshot::new(Surface::Prompt),
        announcement::SurfaceSnapshot::new(Surface::Desktop),
    ];
    let id = ignored_id;
    active.ingest(&sni_host(2, "api.example.com", 3));
    let _ = id;
    assert!(
        active.projection_active(),
        "last mark removal never deactivates"
    );
    assert!(
        announcement::counters::PROJECTION_ENTER.get() > projection_before,
        "future admissions still enter projection"
    );
}

#[test]
fn admission_limits_orthogonal_to_history() {
    use announcement::{Ordinal, Surface};
    let _guard = announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    announcement::counters::reset();
    // Positive control: an admitted Host row appends exact history and one
    // by_id write; a same-key update appends a second history record without a
    // second by_id write.
    let mut plain = session();
    plain.ingest(&sni_host(1, "api.example.com", 2));
    let bytes_after_one = announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get();
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_WRITES.get(), 1);
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(), 1);
    assert!(bytes_after_one > 0);
    assert_eq!(announcement::counters::BY_ID_WRITES.get(), 1);
    assert_eq!(announcement::counters::ENCODER_GUARD_CALLS.get(), 0);
    plain.ingest(&sni_host(2, "api.example.com", 3));
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_WRITES.get(), 2);
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(), 1);
    assert!(announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get() > bytes_after_one);
    assert_eq!(announcement::counters::BY_ID_WRITES.get(), 1);
    let id = plain.snapshot().entries[0].id.clone();
    assert_eq!(plain.attempts().get(&id).unwrap().records.len(), 2);

    // Same-key encoded guard rejection: no history/ordinal/by_id/ID change, only
    // lost + one guard call; candidate evidence/bytes stay identical.
    let bound = MAX_ENCODED_ENTRY_BYTES;
    let port = 1043;
    let name = name_for_encoded_size(port, bound);
    let mut guarded = session_with_ignores(&[("x.example", "agy")]);
    guarded.ingest(&refusal(
        1,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.7",
        Some(port),
        Some(&name),
        NameSource::Sni,
        2,
    ));
    let gid = guarded.snapshot().entries[0].id.clone();
    let before = serde_json::to_vec(&guarded.snapshot().entries[0]).unwrap();
    let (writes, allocs, retained, by_id, drawn) = (
        announcement::counters::ATTEMPT_HISTORY_WRITES.get(),
        announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(),
        announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get(),
        announcement::counters::BY_ID_WRITES.get(),
        guarded.id_assignments.get(),
    );
    let guard_before = announcement::counters::ENCODER_GUARD_CALLS.get();
    let (update, ingested) = guarded
        .ingest_attempt(&refusal(
            2,
            RefusalSite::TlsSni,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "198.51.100.8",
            Some(port),
            Some(&name),
            NameSource::Sni,
            u64::MAX,
        ))
        .expect("the guard refusal bumps the raw update/lost");
    assert!(update.entry.is_none());
    assert_eq!(guarded.snapshot().lost, 1);
    assert_eq!(guarded.snapshot().entries[0].count, 1);
    assert_eq!(
        serde_json::to_vec(&guarded.snapshot().entries[0]).unwrap(),
        before
    );
    assert_eq!(guarded.attempts().get(&gid).unwrap().records.len(), 1);
    assert_eq!(
        guarded.attempts().get(&gid).unwrap().records[0].ordinal,
        Ordinal(1)
    );
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_WRITES.get(), writes);
    assert_eq!(
        announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(),
        allocs
    );
    assert_eq!(
        announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get(),
        retained
    );
    assert_eq!(announcement::counters::BY_ID_WRITES.get(), by_id);
    assert_eq!(guarded.id_assignments.get(), drawn);
    assert_eq!(
        announcement::counters::ENCODER_GUARD_CALLS.get(),
        guard_before + 1
    );
    assert!(matches!(ingested, Ingested::Announced(_)));

    // Oversized new key under declarations: guard rejects before drawing an ID,
    // allocating history/by_id or advancing an ordinal. (The size probe helper
    // itself exercises ordinary admissions, so measure the rejection's own
    // deltas after the name is computed.)
    let mut oversized = session_with_ignores(&[("x.example", "agy")]);
    let over_name = name_for_encoded_size(901, bound + 1);
    let (writes, allocs, retained, by_id, drawn_before) = (
        announcement::counters::ATTEMPT_HISTORY_WRITES.get(),
        announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(),
        announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get(),
        announcement::counters::BY_ID_WRITES.get(),
        oversized.id_assignments.get(),
    );
    let guard_before = announcement::counters::ENCODER_GUARD_CALLS.get();
    let (update, ingested) = oversized
        .ingest_attempt(&sni(1, &over_name, 901))
        .expect("the guard refusal is still a raw update");
    assert!(update.entry.is_none());
    assert!(matches!(ingested, Ingested::Announced(_)));
    assert_eq!(oversized.snapshot().lost, 1);
    assert!(oversized.snapshot().entries.is_empty());
    assert_eq!(oversized.id_assignments.get(), drawn_before);
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_WRITES.get(), writes);
    assert_eq!(
        announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(),
        allocs
    );
    assert_eq!(
        announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get(),
        retained
    );
    assert_eq!(announcement::counters::BY_ID_WRITES.get(), by_id);
    assert_eq!(
        announcement::counters::ENCODER_GUARD_CALLS.get(),
        guard_before + 1
    );
    assert_eq!(oversized.by_id_len(), 0);
    assert_eq!(oversized.attempts().rows.len(), 0);

    // Full table: capacity rejects a new Host key before ID/history/by_id/ordinal;
    // only lost advances. Guard does not run without declarations.
    let mut full = session();
    for port in 1000..(1000 + MAX_ENTRIES_PER_SESSION as u16) {
        full.ingest(&tcp_syn_attempt_for_port(port));
    }
    assert_eq!(full.snapshot().entries.len(), MAX_ENTRIES_PER_SESSION);
    assert_eq!(
        full.attempts().rows.len(),
        0,
        "Address rows keep no history"
    );
    announcement::counters::reset();
    let drawn = full.id_assignments.get();
    let (update, ingested) = full
        .ingest_attempt(&sni_host(1, "rejected.example", 2))
        .expect("capacity rejection is a raw update");
    assert!(update.entry.is_none());
    assert_eq!(full.snapshot().lost, 1);
    assert!(matches!(ingested, Ingested::Announced(_)));
    assert_eq!(full.id_assignments.get(), drawn);
    assert_eq!(full.attempts().rows.len(), 0);
    assert_eq!(full.by_id_len(), MAX_ENTRIES_PER_SESSION);
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_WRITES.get(), 0);
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(), 0);
    assert_eq!(
        announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get(),
        0
    );
    assert_eq!(announcement::counters::BY_ID_WRITES.get(), 0);
    assert_eq!(announcement::counters::ENCODER_GUARD_CALLS.get(), 0);
    let _ = Surface::Desktop;
}

#[test]
fn cold_declared_mixed_reports_retention_and_derivation_cost() {
    use announcement::{Completeness, Epoch, Ordinal, QuietReason, RowPresentation, Surface};
    let _guard = announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    announcement::counters::reset();
    let mut s = session_with_ignores(&[("mixed.example", "agy"), ("ignored.example", "agy")]);
    // Mixed row: ignored SNI #1 at t+40, surviving HTTP #2 at t+30, HTTP #3 at
    // t+20 (inverted timestamps: ordinal order, not timestamp order, selects
    // first/witness). Then an all-ignored singleton and 100 unmarked rows.
    s.ingest(&refusal(
        40,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.30",
        Some(443),
        Some("mixed.example"),
        NameSource::Sni,
        7,
    ));
    s.ingest(&refusal(
        30,
        RefusalSite::HttpAuthority,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.20",
        Some(443),
        Some("mixed.example"),
        NameSource::HttpHost,
        2,
    ));
    s.ingest(&refusal(
        20,
        RefusalSite::HttpAuthority,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.21",
        Some(443),
        Some("mixed.example"),
        NameSource::HttpHost,
        3,
    ));
    s.ingest(&dns_query(10, "ignored.example"));
    for index in 0..100u64 {
        s.ingest(&sni_host_at(
            1,
            &format!("plain-{index}.example"),
            "203.0.113.5",
            2,
        ));
    }
    let snapshot = s.snapshot();
    let id_mixed = snapshot
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains("mixed.example"))
        .unwrap()
        .id
        .clone();
    let id_ignored = snapshot
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains("ignored.example"))
        .unwrap()
        .id
        .clone();
    let plain_id = snapshot.entries.last().unwrap().id.clone();

    // Measured retention/derivation cost: 104 admitted Host/DnsName attempts
    // across 102 history rows; fixed derivation only for the 4 affected
    // admissions (Prompt+Desktop each), never the 100 untouched rows.
    let writes = announcement::counters::ATTEMPT_HISTORY_WRITES.get();
    let allocs = announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get();
    let retained_bytes = announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get();
    let by_id_writes = announcement::counters::BY_ID_WRITES.get();
    let fixed = announcement::counters::FIXED_DERIVATION.get();
    let presentation = announcement::counters::PRESENTATION_ALLOCATIONS.get();
    let authority = announcement::counters::AUTHORITY_DERIVATION.get();
    assert_eq!(
        writes, 104,
        "one retained record per admitted Host/DnsName attempt"
    );
    assert_eq!(allocs, 102, "one map allocation per distinct admitted row");
    assert!(
        retained_bytes > 0,
        "retained bytes measured: {retained_bytes}"
    );
    assert_eq!(by_id_writes, 102, "one O(1) index write per admitted row");
    assert_eq!(
        fixed, 8,
        "4 affected admissions x Prompt/Desktop derivation"
    );
    assert!(presentation > 0);
    assert_eq!(
        authority, 4,
        "authority derives only for the two Presented admissions on Prompt+Desktop (Quiet adds none)"
    );
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);
    assert_eq!(announcement::counters::AUTHORITY_LOOKUP_SCAN.get(), 0);

    // One raw carrier + sparse overlay: snapshot clones only sparse keys, never
    // rewrites/rederives rows.
    let typed = s.typed_snapshot();
    assert_eq!(typed.raw, snapshot);
    assert_eq!(announcement::counters::SNAPSHOT_CARRIER_ENTER.get(), 1);
    assert_eq!(announcement::counters::FIXED_DERIVATION.get(), fixed);
    assert_eq!(
        announcement::counters::AUTHORITY_DERIVATION.get(),
        authority
    );
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);
    assert!(
        s.history.is_none(),
        "Book absent for a fixed-declaration launch"
    );
    for surface in [Surface::Prompt, Surface::Desktop] {
        let overlay = &typed.surfaces[surface.index()];
        assert_eq!(overlay.rows.len(), 2, "only the affected rows are sparse");
        assert!(!overlay.rows.contains_key(&plain_id));
        let entry = overlay.rows.get(&id_mixed).expect("mixed Presented entry");
        assert!(entry.view_gen.get() > 0);
        assert_eq!(entry.cuts_epoch, Epoch(0));
        let RowPresentation::Presented(presented) = &entry.presentation else {
            panic!("expected Presented, got {:?}", entry.presentation);
        };
        assert_eq!(presented.row.count, 2);
        assert_eq!(presented.first_ordinal, Ordinal(2));
        assert_eq!(presented.witness_ordinal, Ordinal(3));
        assert_eq!(presented.row.first_ms, BASE_MS + 30_000);
        assert_eq!(presented.row.last_ms, BASE_MS + 20_000);
        assert_eq!(presented.witness.policy_revision, 3);
        assert_eq!(
            entry.coverage.other.ranges,
            vec![announcement::OrdRange::new(Ordinal(2), Ordinal(3))]
        );
        assert!(entry.coverage.name.is_empty());
        assert_eq!(entry.provenance, (Some(Ordinal(3)), Completeness::Complete));
        assert!(presented.authority.actionable.is_none());
        let ignored_entry = overlay.rows.get(&id_ignored).expect("ignored Quiet entry");
        assert!(matches!(
            &ignored_entry.presentation,
            RowPresentation::Quiet {
                reason: QuietReason::Ignored,
                ..
            }
        ));
        assert_eq!(ignored_entry.coverage.ord_ranges(), Vec::new());
        assert_eq!(ignored_entry.provenance, (None, Completeness::Complete));
    }

    // Per-row bounded iteration is distinct from an all-row selection pass: a
    // single explicit affected refresh costs exactly one derivation regardless of
    // how many untouched rows/entries surround it.
    let id_for_refresh = id_mixed.clone();
    let _ = s.refresh_affected_presentation(
        Surface::Desktop,
        &id_for_refresh,
        std::time::Instant::now(),
        crate::notify::coalesce::CUT_BACKSTOP,
    );
    assert_eq!(announcement::counters::FIXED_DERIVATION.get(), fixed + 1);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);

    println!(
        "T10 cold declared-mixed cost: history_writes={writes} history_allocations={allocs} \
 retained_bytes={retained_bytes} by_id_writes={by_id_writes} fixed_derivations={fixed} \
 presentation_allocations={presentation} authority_derivations={authority} \
 snapshot_row_pass={} projection_enter={} selection_enter={} lookup_scan={}",
        announcement::counters::SNAPSHOT_ROW_PASS.get(),
        announcement::counters::PROJECTION_ENTER.get(),
        announcement::counters::SELECTION_ENTER.get(),
        announcement::counters::AUTHORITY_LOOKUP_SCAN.get(),
    );
}

#[test]
fn cold_snapshot_carrier_has_zero_row_pass() {
    use announcement::{Completeness, Epoch, Ordinal, RowPresentation, Surface};
    let _guard = announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut s = session_with_ignores(&[("mixed.example", "agy")]);
    s.ingest(&refusal(
        40,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.30",
        Some(443),
        Some("mixed.example"),
        NameSource::Sni,
        7,
    ));
    s.ingest(&refusal(
        20,
        RefusalSite::HttpAuthority,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.20",
        Some(443),
        Some("mixed.example"),
        NameSource::HttpHost,
        2,
    ));
    s.ingest(&sni_host(1, "plain.example", 2));
    let id = s
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains("mixed.example"))
        .unwrap()
        .id
        .clone();
    let live = feed::LiveRefusals::new(s);
    announcement::counters::reset();

    let snap = live.snapshot_typed();
    assert_eq!(announcement::counters::SNAPSHOT_CARRIER_ENTER.get(), 1);
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::FIXED_DERIVATION.get(), 0);
    assert_eq!(announcement::counters::AUTHORITY_DERIVATION.get(), 0);
    assert_eq!(announcement::counters::AUTHORITY_LOOKUP_SCAN.get(), 0);
    assert_eq!(snap.raw, live.snapshot());
    assert!(snap.surfaces[Surface::Hint.index()].rows.is_empty());
    for surface in [Surface::Prompt, Surface::Desktop] {
        let overlay = &snap.surfaces[surface.index()];
        assert_eq!(
            overlay.rows.len(),
            1,
            "one sparse affected row, no legacy copy"
        );
        let entry = overlay.rows.get(&id).expect("Presented entry");
        assert!(entry.view_gen.get() > 0);
        assert_eq!(entry.cuts_epoch, Epoch(0));
        let RowPresentation::Presented(presented) = &entry.presentation else {
            panic!("expected Presented, got {:?}", entry.presentation);
        };
        assert_eq!(presented.row.count, 1);
        assert_eq!(presented.first_ordinal, Ordinal(2));
        assert_eq!(presented.witness_ordinal, Ordinal(2));
        assert_eq!(
            entry.coverage.other.ranges,
            vec![announcement::OrdRange::singleton(Ordinal(2))]
        );
        assert!(entry.coverage.name.is_empty());
        assert_eq!(entry.provenance, (Some(Ordinal(2)), Completeness::Complete));
    }
    assert!(announcement::counters::PRESENTATION_ALLOCATIONS.get() >= 2);
    live.with_session(|session| {
        assert!(session.history.is_none(), "mutable Book stays None");
    });

    // Subscribe and controlled replacement both clone the sparse carrier without
    // any row pass or new derivation.
    let (read, reader) = live.subscribe_announcements(Surface::Desktop, announcement::Start::First);
    assert_eq!(announcement::counters::SNAPSHOT_CARRIER_ENTER.get(), 2);
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);
    assert_eq!(announcement::counters::FIXED_DERIVATION.get(), 0);
    assert_eq!(
        read.snapshot.surfaces[Surface::Desktop.index()].rows.len(),
        1
    );
    drop(reader);
    let progress = live.reader_progress(Surface::Desktop);
    let replacement = live.replace(progress);
    assert!(matches!(
        replacement,
        announcement::ReplacementOutcome::Complete { .. }
    ));
    assert_eq!(announcement::counters::SNAPSHOT_CARRIER_ENTER.get(), 3);
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::FIXED_DERIVATION.get(), 0);
    assert_eq!(announcement::counters::AUTHORITY_DERIVATION.get(), 0);
}

#[test]
fn cold_attempt_history_accounting_and_cap() {
    use announcement::{Ordinal, Surface};
    let _guard = announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    announcement::counters::reset();
    // 64 admitted attempts on one Host row with inverted (decreasing) times:
    // ordinals stay ingest order, first/witness times are exact; writes/alloc/
    // retained bytes are measured once per admitted attempt/row.
    let mut s = session();
    for attempt in 1..=64i64 {
        s.ingest(&sni_host_at(
            100 - attempt,
            "cap.example",
            &format!("203.0.113.{attempt}"),
            attempt as u64,
        ));
    }
    let id = s.snapshot().entries[0].id.clone();
    let row = s.attempts().get(&id).unwrap();
    assert_eq!(row.records.len(), 64);
    assert!(!row.overflow);
    for (index, record) in row.records.iter().enumerate() {
        assert_eq!(record.ordinal, Ordinal(index as u64 + 1));
        assert_eq!(record.at_ms, BASE_MS + (100 - (index as i64 + 1)) * 1000);
    }
    assert_eq!(row.records[0].ordinal, Ordinal(1));
    assert_eq!(row.records[63].ordinal, Ordinal(64));
    let writes = announcement::counters::ATTEMPT_HISTORY_WRITES.get();
    let allocs = announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get();
    let retained = announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get();
    assert_eq!(writes, 64);
    assert_eq!(allocs, 1);
    assert!(retained > 0);
    assert_eq!(announcement::counters::BY_ID_WRITES.get(), 1);
    assert_eq!(s.snapshot().entries[0].count, 64);

    // 65th and 66th admitted attempts overflow/stop growing without eviction or
    // approximation; raw count still advances and retained bytes do not grow.
    s.ingest(&sni_host_at(1, "cap.example", "203.0.113.99", 65));
    assert_eq!(s.snapshot().entries[0].count, 65);
    let row = s.attempts().get(&id).unwrap();
    assert_eq!(row.records.len(), 64);
    assert!(row.overflow);
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_WRITES.get(), 65);
    assert_eq!(
        announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(),
        allocs
    );
    assert_eq!(
        announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get(),
        retained
    );
    s.ingest(&sni_host_at(2, "cap.example", "203.0.113.98", 66));
    let row = s.attempts().get(&id).unwrap();
    assert_eq!(s.snapshot().entries[0].count, 66);
    assert_eq!(row.records.len(), 64, "never evicts or approximates");
    assert_eq!(row.records[0].ordinal, Ordinal(1), "first record retained");
    assert!(row.overflow);
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_WRITES.get(), 66);
    assert_eq!(
        announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(),
        allocs
    );
    assert_eq!(
        announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get(),
        retained
    );
    assert!(
        s.surface_presentation(Surface::Desktop, &id).is_none(),
        "unmarked overflow row has no affected presentation sidecar"
    );

    // A second Host/DnsName row adds one allocation; non-history Address rows add
    // no history write at all.
    s.ingest(&dns_query_rev(1, "second.example", 2));
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_WRITES.get(), 67);
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(), 2);
    assert!(announcement::counters::ATTEMPT_HISTORY_RETAINED_BYTES.get() > retained);
    let mut other = session();
    other.ingest(&tcp_syn_attempt_for_port(443));
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_WRITES.get(), 67);
    assert_eq!(announcement::counters::ATTEMPT_HISTORY_ALLOCATIONS.get(), 2);
    assert_eq!(other.attempts().rows.len(), 0);

    // Saturated raw counters stay bounded.
    let mut saturated = session();
    saturated.ingest(&suppressed(1, u64::MAX));
    saturated.ingest(&suppressed(2, 1));
    assert_eq!(saturated.snapshot().suppressed, u64::MAX);
    let _ = BASE_MS;
}

#[test]
fn cold_by_id_cost_measured() {
    use announcement::Surface;
    let _guard = announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    announcement::counters::reset();
    let mut s = session();
    s.ingest(&sni_host(1, "host-row.example", 2));
    s.ingest(&dns_query_rev(1, "dns-row.example", 2));
    s.ingest(&tcp_syn_attempt_for_port(443));
    s.ingest(&sni_host(2, "host-row.example", 3));
    assert_eq!(s.snapshot().entries.len(), 3);
    let writes = announcement::counters::BY_ID_WRITES.get();
    assert_eq!(writes, 3, "one O(1) index insertion per admitted row");
    // Repeated inserts/updates on the same rows add no index write.
    for _ in 0..10 {
        s.ingest(&sni_host(2, "host-row.example", 3));
    }
    let snapshot = s.snapshot();
    assert_eq!(announcement::counters::BY_ID_WRITES.get(), writes);
    assert_eq!(s.by_id_len(), 3);
    assert_eq!(announcement::counters::AUTHORITY_LOOKUP_SCAN.get(), 0);
    // Exhaustive O(1) lookups find exact rows without any scan counter.
    for entry in &snapshot.entries {
        let found = s.raw_entry_by_id(&entry.id).expect("by_id point lookup");
        assert_eq!(found, entry);
        assert!(s.raw_entry_by_id("missing00").is_none());
    }
    assert_eq!(announcement::counters::AUTHORITY_LOOKUP_SCAN.get(), 0);
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);

    // resume rebuilds the by_id index without ingest-side writes and keeps O(1)
    // lookups/updates working.
    announcement::counters::reset();
    let mut resumed = SessionRefusals::resume(snapshot.clone());
    assert_eq!(resumed.by_id_len(), 3);
    for entry in &snapshot.entries {
        assert_eq!(resumed.raw_entry_by_id(&entry.id), Some(entry));
    }
    assert_eq!(announcement::counters::BY_ID_WRITES.get(), 0);
    assert_eq!(announcement::counters::AUTHORITY_LOOKUP_SCAN.get(), 0);
    resumed.ingest(&sni_host(2, "host-row.example", 3));
    assert_eq!(resumed.snapshot().entries[0].count, 13);
    assert_eq!(announcement::counters::BY_ID_WRITES.get(), 0);
    let _ = Surface::Desktop;

    println!(
        "T10 cold by_id cost: admitted_rows=3 by_id_writes={writes} filtered_updates=0 \
 lookups=3 scan_calls=0 resumed_writes=0"
    );
}

// ---------------------------------------------------------------------------
// #915 T11: per-revision presentations, snapshots, versions and barriers
// ---------------------------------------------------------------------------

#[test]
fn presentation_exact_per_revision_buffered_snapshots_and_versions() {
    use announcement::{
        Completeness, Epoch, EventPayload, OrdRange, Ordinal, PubSeq, QuietReason, Revision,
        RowPresentation, Surface, ViewGen,
    };
    let mut seeded = session_with_ignores(&[("mixed.example", "agy"), ("blocked.example", "agy")]);
    // Seed one ignored SNI attempt so the row is affected from the first batch
    // admission: A is the raw count1 surviving HTTP attempt.
    seeded.ingest(&refusal(
        5,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.5",
        Some(443),
        Some("mixed.example"),
        NameSource::Sni,
        9,
    ));
    let live = feed::LiveRefusals::new(seeded);
    let (_read, mut reader) =
        live.subscribe_announcements(Surface::Desktop, announcement::Start::First);
    let mut dirty = false;
    let records = [
        refusal(
            10,
            RefusalSite::HttpAuthority,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "203.0.113.10",
            Some(443),
            Some("mixed.example"),
            NameSource::HttpHost,
            1,
        ),
        refusal(
            11,
            RefusalSite::TlsSni,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "203.0.113.11",
            Some(443),
            Some("mixed.example"),
            NameSource::Sni,
            2,
        ),
        refusal(
            12,
            RefusalSite::HttpAuthority,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "203.0.113.12",
            Some(443),
            Some("mixed.example"),
            NameSource::HttpHost,
            3,
        ),
        refusal(
            13,
            RefusalSite::DnsQuery,
            RefusalLayer::Tenant,
            Protocol::Udp,
            "100.96.0.1",
            Some(53),
            Some("blocked.example"),
            NameSource::DnsQuery,
            4,
        ),
        refusal(
            14,
            RefusalSite::TlsSni,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "203.0.113.14",
            Some(443),
            Some("plain.example"),
            NameSource::Sni,
            5,
        ),
    ];
    for record in &records {
        assert!(live.ingest(record, &mut dirty, BASE_MS).is_some());
    }
    let snapshot = live.snapshot_typed();
    assert_eq!(snapshot.rev, Revision(6));
    assert_eq!(snapshot.pub_seq, PubSeq(5));
    assert_eq!(snapshot.epoch, Epoch(0));
    assert_eq!(snapshot.raw, live.snapshot());
    assert_eq!(
        announcement::counters::SNAPSHOT_ROW_PASS.get(),
        0,
        "typed snapshot never runs a raw row pass"
    );
    assert_eq!(announcement::counters::PROJECTION_ENTER.get(), 0);
    assert_eq!(announcement::counters::SELECTION_ENTER.get(), 0);
    live.with_session(|session| assert!(session.history.is_none()));

    let mixed_id = snapshot
        .raw
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains("mixed.example"))
        .unwrap()
        .id
        .clone();
    let blocked_id = snapshot
        .raw
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains("blocked.example"))
        .unwrap()
        .id
        .clone();
    let plain_id = snapshot
        .raw
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains("plain.example"))
        .unwrap()
        .id
        .clone();
    assert_eq!(snapshot.raw.entries.len(), 3);
    let mixed_raw = snapshot
        .raw
        .entries
        .iter()
        .find(|entry| entry.id == mixed_id)
        .unwrap();
    assert_eq!(mixed_raw.count, 4);
    assert_eq!(mixed_raw.ignored.as_ref().map(|mark| mark.count), Some(2));
    for surface in [Surface::Prompt, Surface::Desktop] {
        let overlay = &snapshot.surfaces[surface.index()];
        assert_eq!(
            overlay.rows.len(),
            2,
            "mixed Presented + blocked Quiet, no plain legacy copy"
        );
        assert!(!overlay.rows.contains_key(&plain_id));
        assert_eq!(overlay.view_gen, ViewGen(5));
        let mixed_entry = overlay.rows.get(&mixed_id).expect("mixed entry");
        assert_eq!(mixed_entry.view_gen, ViewGen(4));
        assert_eq!(mixed_entry.cuts_epoch, Epoch(0));
        assert_eq!(
            mixed_entry.coverage.other.ranges,
            vec![
                OrdRange::singleton(Ordinal(2)),
                OrdRange::singleton(Ordinal(4)),
            ]
        );
        assert_eq!(
            mixed_entry.provenance,
            (Some(Ordinal(4)), Completeness::Complete)
        );
        let RowPresentation::Presented(presented) = &mixed_entry.presentation else {
            panic!("expected Presented, got {:?}", mixed_entry.presentation);
        };
        assert_eq!(presented.row.count, 2);
        assert_eq!(presented.first_ordinal, Ordinal(2));
        assert_eq!(presented.witness_ordinal, Ordinal(4));
        assert_eq!(presented.raw_ordinal, Ordinal(4));
        assert_eq!(presented.witness.ip, Some("203.0.113.12".parse().unwrap()));
        assert_eq!(presented.witness.policy_revision, 3);
        assert_eq!(presented.row.first_ms, BASE_MS + 10_000);
        assert_eq!(presented.row.last_ms, BASE_MS + 12_000);
        let blocked_entry = overlay.rows.get(&blocked_id).expect("blocked Quiet entry");
        assert_eq!(blocked_entry.view_gen, ViewGen(5));
        assert_eq!(blocked_entry.cuts_epoch, Epoch(0));
        assert!(blocked_entry.coverage.ord_ranges().is_empty());
        assert_eq!(blocked_entry.provenance, (None, Completeness::Complete));
        assert!(matches!(
            &blocked_entry.presentation,
            RowPresentation::Quiet {
                reason: QuietReason::Ignored,
                ..
            }
        ));
    }

    // Every buffered event retains its own exact revision/facts/watermark/
    // coverage/view_gen, never the later C snapshot state.
    let mut events = Vec::new();
    for expected_seq in 1..=5u64 {
        let event = reader.try_next().expect("buffered published event");
        assert_eq!(event.pub_seq, PubSeq(expected_seq));
        events.push(event);
    }
    let assert_mixed_change = |event: &announcement::PublishedEvent,
                               rev: u64,
                               view_gen: u64,
                               count: u64,
                               witness: u64,
                               first: u64,
                               raw_ord: u64,
                               ip: &str| {
        let EventPayload::Update { raw, affected } = &event.payload else {
            panic!("expected Update, got {:?}", event.payload);
        };
        assert_eq!(raw.rev, rev);
        let change = affected
            .iter()
            .find(|change| change.surface == Surface::Desktop)
            .expect("Desktop affected change");
        assert_eq!(change.id, mixed_id);
        assert_eq!(change.revision, Revision(rev));
        assert_eq!(change.epoch, Epoch(0));
        assert_eq!(change.view_gen, ViewGen(view_gen));
        let RowPresentation::Presented(presented) = &change.presentation else {
            panic!("expected Presented, got {:?}", change.presentation);
        };
        assert_eq!(presented.row.count, count);
        assert_eq!(presented.witness_ordinal, Ordinal(witness));
        assert_eq!(presented.first_ordinal, Ordinal(first));
        assert_eq!(presented.raw_ordinal, Ordinal(raw_ord));
        assert_eq!(presented.witness.ip, Some(ip.parse().unwrap()));
        assert_eq!(
            change.provenance,
            (Some(Ordinal(witness)), Completeness::Complete)
        );
    };
    // A: surviving HTTP raw count 2 (first selected attempt count 1), witness #2
    //.10, raw watermark 2, view_gen 2, revision 2.
    assert_mixed_change(&events[0], 2, 2, 1, 2, 2, 2, "203.0.113.10");
    // B: ignored SNI #3 updates the raw watermark to 3 but selected stays A.
    assert_mixed_change(&events[1], 3, 3, 1, 2, 2, 3, "203.0.113.10");
    // C: ordinary retry #4 => count 2, witness #4.12, raw watermark 4.
    assert_mixed_change(&events[2], 4, 4, 2, 4, 2, 4, "203.0.113.12");
    let EventPayload::Update { raw, affected } = &events[3].payload else {
        panic!("blocked update");
    };
    assert_eq!(raw.rev, 5);
    let blocked_change = affected
        .iter()
        .find(|change| change.surface == Surface::Desktop)
        .expect("blocked Desktop change");
    assert_eq!(blocked_change.id, blocked_id);
    assert_eq!(blocked_change.revision, Revision(5));
    assert_eq!(blocked_change.view_gen, ViewGen(5));
    assert!(matches!(
        blocked_change.presentation,
        RowPresentation::Quiet { .. }
    ));
    let EventPayload::Update { raw, affected } = &events[4].payload else {
        panic!("plain update");
    };
    assert_eq!(raw.rev, 6);
    assert!(
        affected.is_empty(),
        "unmarked ordinary row rides raw with no affected overlay change"
    );

    // Lag then final snapshot keep the per-row presentation version/coverage
    // while the buffered events keep their own saved revisions.
    let saved_a = events[0].clone();
    let saved_c = events[2].clone();
    for _ in 0..300 {
        assert!(
            live.ingest(&suppressed(1, 1), &mut dirty, BASE_MS)
                .is_some()
        );
    }
    let lag_snapshot = live.snapshot_typed();
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);
    let lag_mixed = lag_snapshot.surfaces[Surface::Desktop.index()]
        .rows
        .get(&mixed_id)
        .expect("mixed row survives lag snapshot");
    assert_eq!(lag_mixed.view_gen, ViewGen(4));
    assert_eq!(
        lag_mixed.presentation,
        snapshot.surfaces[Surface::Desktop.index()].rows[&mixed_id].presentation
    );
    let (final_typed, _carrier) = live.ended_typed(BASE_MS + 100);
    let final_mixed = final_typed.surfaces[Surface::Desktop.index()]
        .rows
        .get(&mixed_id)
        .expect("mixed row survives final snapshot");
    assert_eq!(final_mixed.view_gen, ViewGen(4));
    assert_eq!(final_mixed.cuts_epoch, Epoch(0));
    assert_eq!(final_mixed.coverage.other.ranges.len(), 2);
    assert_eq!(
        final_mixed.provenance,
        (Some(Ordinal(4)), Completeness::Complete)
    );
    assert_eq!(saved_a.pub_seq, PubSeq(1));
    assert_eq!(saved_c.pub_seq, PubSeq(3));
    assert_mixed_change(&saved_a, 2, 2, 1, 2, 2, 2, "203.0.113.10");
    assert_mixed_change(&saved_c, 4, 4, 2, 4, 2, 4, "203.0.113.12");
}

#[test]
fn delayed_update_snapshot_handoff_barriers() {
    use announcement::{
        Completeness, Epoch, EventPayload, OrdRange, Ordinal, PubSeq, Revision, RowPresentation,
        Surface, ViewGen,
    };
    let mut seeded = session_with_ignores(&[("mixed.example", "agy")]);
    seeded.ingest(&refusal(
        5,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.5",
        Some(443),
        Some("mixed.example"),
        NameSource::Sni,
        9,
    ));
    let live = feed::LiveRefusals::new(seeded);
    let mut dirty = false;
    assert!(
        live.ingest(
            &refusal(
                10,
                RefusalSite::HttpAuthority,
                RefusalLayer::Tenant,
                Protocol::Tcp,
                "203.0.113.10",
                Some(443),
                Some("mixed.example"),
                NameSource::HttpHost,
                1,
            ),
            &mut dirty,
            BASE_MS
        )
        .is_some()
    );
    // Subscriber pauses after the atomic snapshot+subscribe handoff; the update
    // is published while it is paused.
    let gate =
        feed::snapshot_test_gates::arm(feed::snapshot_test_gates::Point::AfterSubscribeHandoff);
    let (tx, rx) = std::sync::mpsc::channel();
    let subscriber_live = std::sync::Arc::clone(&live);
    let join = std::thread::spawn(move || {
        let pair =
            subscriber_live.subscribe_announcements(Surface::Desktop, announcement::Start::First);
        tx.send(pair).expect("send handoff");
    });
    gate.wait_reached();
    assert!(
        live.ingest(
            &refusal(
                20,
                RefusalSite::HttpAuthority,
                RefusalLayer::Tenant,
                Protocol::Tcp,
                "203.0.113.20",
                Some(443),
                Some("mixed.example"),
                NameSource::HttpHost,
                2,
            ),
            &mut dirty,
            BASE_MS
        )
        .is_some()
    );
    gate.release();
    join.join().expect("subscriber thread");
    let (read, mut reader) = rx.recv().expect("handoff pair");

    // Snapshot cutoff is exactly revision 2 / pub_seq 1 / epoch 0 with the A
    // presentation facts/version.
    let snap = &read.snapshot;
    assert_eq!(snap.rev, Revision(2));
    assert_eq!(snap.pub_seq, PubSeq(1));
    assert_eq!(snap.epoch, Epoch(0));
    let id = snap.raw.entries[0].id.clone();
    let overlay = &snap.surfaces[Surface::Desktop.index()];
    assert_eq!(overlay.view_gen, ViewGen(2));
    let entry = overlay.rows.get(&id).expect("snapshot sparse entry");
    assert_eq!(entry.view_gen, ViewGen(2));
    assert_eq!(entry.cuts_epoch, Epoch(0));
    assert_eq!(
        entry.coverage.other.ranges,
        vec![OrdRange::singleton(Ordinal(2))]
    );
    assert_eq!(entry.provenance, (Some(Ordinal(2)), Completeness::Complete));
    let RowPresentation::Presented(presented) = &entry.presentation else {
        panic!("expected Presented A");
    };
    assert_eq!(presented.row.count, 1);
    assert_eq!(presented.first_ordinal, Ordinal(2));
    assert_eq!(presented.witness_ordinal, Ordinal(2));
    assert_eq!(presented.raw_ordinal, Ordinal(2));
    assert_eq!(presented.witness.ip, Some("203.0.113.10".parse().unwrap()));

    // The update published after the handoff is buffered in the new reader with
    // its own exact revision/version, ordered strictly after the snapshot cutoff.
    let event = reader.try_next().expect("post-handoff buffered update");
    assert_eq!(event.pub_seq, PubSeq(2));
    let EventPayload::Update { raw, affected } = &event.payload else {
        panic!("expected Update");
    };
    assert_eq!(raw.rev, 3);
    let change = affected
        .iter()
        .find(|change| change.surface == Surface::Desktop)
        .expect("Desktop change");
    assert_eq!(change.revision, Revision(3));
    assert_eq!(change.epoch, Epoch(0));
    assert_eq!(change.view_gen, ViewGen(3));
    assert_eq!(
        change.coverage.other.ranges,
        vec![OrdRange::new(Ordinal(2), Ordinal(3))]
    );
    let RowPresentation::Presented(presented) = &change.presentation else {
        panic!("expected Presented C");
    };
    assert_eq!(presented.row.count, 2);
    assert_eq!(presented.first_ordinal, Ordinal(2));
    assert_eq!(presented.witness_ordinal, Ordinal(3));
    assert_eq!(presented.raw_ordinal, Ordinal(3));
    assert_eq!(presented.witness.ip, Some("203.0.113.20".parse().unwrap()));

    // Ended/final snapshot preserves the last presentation version/coverage and
    // the saved buffered update keeps its own earlier revision/version.
    let (final_typed, carrier) = live.ended_typed(BASE_MS + 50);
    assert_eq!(carrier.capture.revision, final_typed.rev);
    let final_entry = final_typed.surfaces[Surface::Desktop.index()]
        .rows
        .get(&id)
        .expect("final sparse entry");
    assert_eq!(final_entry.view_gen, ViewGen(3));
    assert_eq!(final_entry.cuts_epoch, Epoch(0));
    assert_eq!(
        final_entry.coverage.other.ranges,
        vec![OrdRange::new(Ordinal(2), Ordinal(3))]
    );
    assert_eq!(
        final_entry.provenance,
        (Some(Ordinal(3)), Completeness::Complete)
    );
    assert_eq!(change.revision, Revision(3));
    assert_eq!(change.view_gen, ViewGen(3));
    assert_eq!(snap.rev, Revision(2));
}

// B2/T3 literal baselines: raw mixed rows and cold repeated-gap bytes
// ---------------------------------------------------------------------------

const B2_FORWARD_ENTRY: &str = r####"{"id":"86cf173a","key":{"kind":"network_denial","destination":{"variant":"host","protocol":"tcp","name":"mixed.example","port":443}},"layer":"tenant","last_site":"tls-sni","last_ip":"203.0.113.30","name":{"name":"mixed.example","source":"http-host","truncated":false},"last_revision":2,"count":2,"first_ms":1760000001000,"last_ms":1760000002000}"####;
const B2_FORWARD_UPDATE: &str = r####"{"rev":2,"entry":{"id":"86cf173a","key":{"kind":"network_denial","destination":{"variant":"host","protocol":"tcp","name":"mixed.example","port":443}},"layer":"tenant","last_site":"tls-sni","last_ip":"203.0.113.30","name":{"name":"mixed.example","source":"http-host","truncated":false},"last_revision":2,"count":2,"first_ms":1760000001000,"last_ms":1760000002000},"suppressed":0,"lost":0,"gap":false}"####;
const B2_FORWARD_SNAPSHOT: &str = r####"{"info":{"id":"3f9a12c4","pid":4242,"started_ms":1760000000000,"socket":true},"rev":2,"ended_ms":null,"heartbeat_ms":null,"suppressed":0,"lost":0,"gap":false,"entries":[{"id":"86cf173a","key":{"kind":"network_denial","destination":{"variant":"host","protocol":"tcp","name":"mixed.example","port":443}},"layer":"tenant","last_site":"tls-sni","last_ip":"203.0.113.30","name":{"name":"mixed.example","source":"http-host","truncated":false},"last_revision":2,"count":2,"first_ms":1760000001000,"last_ms":1760000002000}]}"####;
const B2_REVERSE_ENTRY: &str = r####"{"id":"86cf173a","key":{"kind":"network_denial","destination":{"variant":"host","protocol":"tcp","name":"mixed.example","port":443}},"layer":"tenant","last_site":"http-authority","last_ip":"198.51.100.20","name":{"name":"mixed.example","source":"sni","truncated":false},"last_revision":2,"count":2,"first_ms":1760000001000,"last_ms":1760000002000}"####;
const B2_REVERSE_UPDATE: &str = r####"{"rev":2,"entry":{"id":"86cf173a","key":{"kind":"network_denial","destination":{"variant":"host","protocol":"tcp","name":"mixed.example","port":443}},"layer":"tenant","last_site":"http-authority","last_ip":"198.51.100.20","name":{"name":"mixed.example","source":"sni","truncated":false},"last_revision":2,"count":2,"first_ms":1760000001000,"last_ms":1760000002000},"suppressed":0,"lost":0,"gap":false}"####;
const B2_REVERSE_SNAPSHOT: &str = r####"{"info":{"id":"3f9a12c4","pid":4242,"started_ms":1760000000000,"socket":true},"rev":2,"ended_ms":null,"heartbeat_ms":null,"suppressed":0,"lost":0,"gap":false,"entries":[{"id":"86cf173a","key":{"kind":"network_denial","destination":{"variant":"host","protocol":"tcp","name":"mixed.example","port":443}},"layer":"tenant","last_site":"http-authority","last_ip":"198.51.100.20","name":{"name":"mixed.example","source":"sni","truncated":false},"last_revision":2,"count":2,"first_ms":1760000001000,"last_ms":1760000002000}]}"####;
const B2_GAP_UPDATE: &str = r####"{"rev":1,"entry":null,"suppressed":0,"lost":0,"gap":true}"####;
const B2_GAP_SNAPSHOT: &str = r####"{"info":{"id":"3f9a12c4","pid":4242,"started_ms":1760000000000,"socket":true},"rev":1,"ended_ms":null,"heartbeat_ms":null,"suppressed":0,"lost":0,"gap":true,"entries":[]}"####;

fn mixed_http_sni_records(order: &[&str]) -> Vec<NetworkLogRecord> {
    order
        .iter()
        .enumerate()
        .map(|(position, attempt)| {
            let (site, source, ip) = match *attempt {
                "http" => (
                    RefusalSite::HttpAuthority,
                    NameSource::HttpHost,
                    "198.51.100.20",
                ),
                "sni" => (RefusalSite::TlsSni, NameSource::Sni, "203.0.113.30"),
                other => panic!("unknown attempt {other}"),
            };
            refusal(
                position as i64 + 1,
                site,
                RefusalLayer::Tenant,
                Protocol::Tcp,
                ip,
                Some(443),
                Some("mixed.example"),
                source,
                position as u64 + 1,
            )
        })
        .collect()
}

/// B2/T3: with no declarations and no ignore feature active, both mixed
/// HTTP/SNI orders keep the base historical row bytes (entry, update, snapshot):
/// the first attempt's name, the latest attempt's IP/site/revision, and the
/// legacy mixing between them. Also pins cold repeated-gap serialized bytes.
#[test]
fn raw_mixed_row_bytes_stay_historical() {
    for (label, order, first_source, first_ip, last_source, last_ip) in [
        (
            "forward",
            ["http", "sni"],
            "http-host",
            "198.51.100.20",
            "tls-sni",
            "203.0.113.30",
        ),
        (
            "reverse",
            ["sni", "http"],
            "sni",
            "203.0.113.30",
            "http-authority",
            "198.51.100.20",
        ),
    ] {
        let mut session = session();
        let mut last_update = None;
        for record in mixed_http_sni_records(&order) {
            last_update = session.ingest(&record);
        }
        let snapshot = session.snapshot();
        assert_eq!(snapshot.entries.len(), 1, "{label}");
        let entry = &snapshot.entries[0];
        assert_eq!(entry.count, 2);
        assert_eq!(entry.last_revision, 2);
        assert_eq!(entry.first_ms, BASE_MS + 1000);
        assert_eq!(entry.last_ms, BASE_MS + 2000);
        let first_name = entry.name.as_ref().expect("the first name is retained");
        assert_eq!(first_name.name, "mixed.example");
        assert_eq!(first_name.source, first_source);
        assert_eq!(entry.last_ip.unwrap().to_string(), last_ip);
        assert_eq!(entry.last_site, last_source);
        assert!(entry.destination_cell().contains(last_ip));
        assert!(
            !entry.destination_cell().contains(first_ip),
            "the first attempt's IP is not retained"
        );
        let entry_json = serde_json::to_string(entry).expect("entry serializes");
        let update_json = serde_json::to_string(
            last_update
                .as_ref()
                .expect("the second attempt published an update"),
        )
        .expect("update serializes");
        let snapshot_json = serde_json::to_string(&snapshot).expect("snapshot serializes");
        let _ = crate::test_fixtures::capture_bytes(
            &format!("{label}.entry.json"),
            entry_json.as_bytes(),
        ) | crate::test_fixtures::capture_bytes(
            &format!("{label}.update.json"),
            update_json.as_bytes(),
        ) | crate::test_fixtures::capture_bytes(
            &format!("{label}.snapshot.json"),
            snapshot_json.as_bytes(),
        );
        if std::env::var_os("A915_CAPTURE_DIR").is_none() {
            match label {
                "forward" => {
                    assert_eq!(entry_json, B2_FORWARD_ENTRY);
                    assert_eq!(update_json, B2_FORWARD_UPDATE);
                    assert_eq!(snapshot_json, B2_FORWARD_SNAPSHOT);
                }
                "reverse" => {
                    assert_eq!(entry_json, B2_REVERSE_ENTRY);
                    assert_eq!(update_json, B2_REVERSE_UPDATE);
                    assert_eq!(snapshot_json, B2_REVERSE_SNAPSHOT);
                }
                _ => unreachable!(),
            }
        }
    }

    let mut gap = session();
    let first_gap = gap.mark_gap().expect("the first gap publishes one update");
    assert!(
        gap.mark_gap().is_none(),
        "repeated gap observations publish nothing"
    );
    let snapshot = gap.snapshot();
    assert!(snapshot.gap);
    let gap_update = serde_json::to_string(&first_gap).expect("gap update serializes");
    let gap_snapshot = serde_json::to_string(&snapshot).expect("gap snapshot serializes");
    let _ = crate::test_fixtures::capture_bytes("gap.update.json", gap_update.as_bytes());
    let _ = crate::test_fixtures::capture_bytes("gap.snapshot.json", gap_snapshot.as_bytes());
    if std::env::var_os("A915_CAPTURE_DIR").is_none() {
        assert_eq!(gap_update, B2_GAP_UPDATE);
        assert_eq!(gap_snapshot, B2_GAP_SNAPSHOT);
    }
}

// ---------------------------------------------------------------------------
// #915 T1/T2: preexisting collisions, exact coverage, overflow and event tape
// ---------------------------------------------------------------------------

fn http_host_of(offset_secs: i64, name: &str, ip: &str, revision: u64) -> NetworkLogRecord {
    refusal(
        offset_secs,
        RefusalSite::HttpAuthority,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        ip,
        Some(443),
        Some(name),
        NameSource::HttpHost,
        revision,
    )
}

fn sni_host_port(
    offset_secs: i64,
    name: &str,
    ip: &str,
    revision: u64,
    port: u16,
) -> NetworkLogRecord {
    refusal(
        offset_secs,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        ip,
        Some(port),
        Some(name),
        NameSource::Sni,
        revision,
    )
}

fn sni_host_at(offset_secs: i64, name: &str, ip: &str, revision: u64) -> NetworkLogRecord {
    refusal(
        offset_secs,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        ip,
        Some(443),
        Some(name),
        NameSource::Sni,
        revision,
    )
}

fn lane_partition_through(
    row: &announcement::AttemptHistoryRow,
    through: u64,
) -> (Vec<u64>, Vec<u64>) {
    let mut other = Vec::new();
    let mut name = Vec::new();
    for record in row.records.iter().filter(|r| r.ordinal.get() <= through) {
        match record.lane_key() {
            announcement::LaneKey::Name(_) => name.push(record.ordinal.get()),
            announcement::LaneKey::Other => other.push(record.ordinal.get()),
        }
    }
    (other, name)
}

/// T2: a first cut over pre-existing Host/DNS/port collisions partitions each
/// row by its exact Name/Other lane history (never one row-wide floor), leaves
/// unrelated rows Legacy, and operates per surface.
#[test]
fn first_cut_partitions_preexisting_collisions() {
    use crate::refusal::announcement::{Ordinal, Start, Surface};
    let live = feed::LiveRefusals::new(session());
    let mut dirty = false;
    // Host row A: HTTP #1 (Other), SNI #2 (Name) on the same canonical name.
    assert!(
        live.ingest(
            &http_host_of(1, "pair.example", "203.0.113.20", 1),
            &mut dirty,
            BASE_MS
        )
        .is_some()
    );
    assert!(
        live.ingest(
            &sni_host_at(2, "pair.example", "203.0.113.30", 2),
            &mut dirty,
            BASE_MS
        )
        .is_some()
    );
    // Row B: DNS query for the same name (Name lane, another row).
    assert!(
        live.ingest(&dns_query_rev(3, "pair.example", 3), &mut dirty, BASE_MS)
            .is_some()
    );
    // Row C: the same name on another port (still matched by canonical domain).
    assert!(
        live.ingest(
            &sni_host_port(4, "pair.example", "203.0.113.31", 4, 8443),
            &mut dirty,
            BASE_MS + 1_000
        )
        .is_some()
    );
    // Row D: unrelated Legacy control.
    assert!(
        live.ingest(
            &sni_host_at(5, "other.example", "198.51.100.77", 5),
            &mut dirty,
            BASE_MS
        )
        .is_some()
    );
    let before = live.snapshot();
    assert_eq!(before.entries.len(), 4);
    let id_of = |ip: &str| {
        before
            .entries
            .iter()
            .find(|entry| entry.last_ip == Some(ip.parse().unwrap()))
            .unwrap()
            .id
            .clone()
    };
    let host_a = id_of("203.0.113.30");
    let dns_b = id_of("100.96.0.1");
    let port_c = id_of("203.0.113.31");
    let other_d = id_of("198.51.100.77");
    for surface in [Surface::Prompt, Surface::Desktop] {
        for id in [&host_a, &dns_b, &port_c, &other_d] {
            assert!(
                live.with_session(|session| session.surface_presentation(surface, id).is_none()),
                "before the first cut every row reads raw Legacy"
            );
        }
    }
    assert!(
        live.with_session(|session| session.history.is_none()),
        "no mutable mark/cut means no Book"
    );

    let canonical = hostname("pair.example");
    let cut_payload = live.cut(Surface::Desktop, &canonical);
    let announcement::EventPayload::CutBatch { changes, .. } = cut_payload else {
        panic!("expected CutBatch");
    };
    let changed_ids: Vec<&str> = changes.iter().map(|change| change.id.as_str()).collect();
    assert!(changed_ids.contains(&host_a.as_str()));
    assert!(changed_ids.contains(&dns_b.as_str()));
    assert!(changed_ids.contains(&port_c.as_str()));
    assert!(
        !changed_ids.contains(&other_d.as_str()),
        "unrelated row untouched"
    );
    // Row A keeps only its Other HTTP #1 with exact witness facts (not raw latest SNI #2).
    let row_a = changes
        .iter()
        .find(|change| change.id == host_a)
        .expect("row A change");
    let announcement::RowPresentation::Presented(presented) = &row_a.presentation else {
        panic!(
            "expected Presented for mixed row A, got {:?}",
            row_a.presentation
        );
    };
    assert_eq!(presented.row.count, 1);
    assert_eq!(presented.witness_ordinal, Ordinal(1));
    assert_eq!(presented.first_ordinal, Ordinal(1));
    assert_eq!(presented.witness.ip, Some("203.0.113.20".parse().unwrap()));
    assert_eq!(presented.row.last_ip, Some("203.0.113.20".parse().unwrap()));
    assert_eq!(presented.lanes.other.ranges.len(), 1);
    assert_eq!(presented.lanes.other.ranges[0].lo, Ordinal(1));
    assert_eq!(presented.lanes.other.ranges[0].hi, Ordinal(1));
    assert!(presented.lanes.name.is_empty());
    // DNS row B and port row C are Quiet Cut (all their attempts are Name lane).
    for id in [&dns_b, &port_c] {
        let change = changes
            .iter()
            .find(|change| &change.id == id)
            .expect("change");
        assert!(matches!(
            &change.presentation,
            announcement::RowPresentation::Quiet {
                reason: announcement::QuietReason::Cut,
                ..
            }
        ));
    }
    // Unrelated row stays absent from the sparse Desktop overlay and raw snapshot bytes.
    assert!(live.with_session(|session| {
        session
            .surface_presentation(Surface::Desktop, &other_d)
            .is_none()
    }));
    // Prompt is untouched and still reads Legacy for every row.
    for id in [&host_a, &dns_b, &port_c] {
        assert!(
            live.with_session(|session| session
                .surface_presentation(Surface::Prompt, id)
                .is_none())
        );
    }
    let book = live.with_session(|session| session.history.clone().unwrap());
    assert!(matches!(
        book.states
            .get(&(Surface::Desktop, host_a.clone(), Ordinal(1))),
        Some(announcement::AttemptState::Owed { .. })
    ));
    assert!(matches!(
        book.states
            .get(&(Surface::Desktop, host_a.clone(), Ordinal(2))),
        Some(announcement::AttemptState::Excluded {
            reason: announcement::ExcludeReason::Cut
        })
    ));
    assert!(matches!(
        book.states
            .get(&(Surface::Prompt, host_a.clone(), Ordinal(2))),
        Some(announcement::AttemptState::Owed { .. })
    ));
    // Exact lane classification: row A #1 Other, #2 Name; DNS/port rows Name.
    assert_eq!(
        book.lanes
            .get(&(Surface::Desktop, host_a.clone(), Ordinal(1))),
        Some(&announcement::LaneKey::Other)
    );
    assert!(matches!(
        book.lanes
            .get(&(Surface::Desktop, host_a.clone(), Ordinal(2))),
        Some(announcement::LaneKey::Name(_))
    ));
    let _ = Start::First;
}

/// T2: two histories with the same raw aggregate (`H N H N H N` vs `H N N H H N`)
/// have distinct exact lane coverage through `raw_through = 3`, so conversion may
/// never seed only first/latest/count or the aggregate's first name.
#[test]
fn indistinguishable_history_requires_exact_coverage() {
    use crate::refusal::announcement::{Ordinal, Surface};
    let sequences = [
        ["h", "n", "h", "n", "h", "n"],
        ["h", "n", "n", "h", "h", "n"],
    ];
    let mut states = Vec::new();
    for sequence in sequences {
        let mut s = session();
        for (index, kind) in sequence.iter().enumerate() {
            let ordinal = index as i64 + 1;
            let record = if *kind == "h" {
                http_host_of(
                    ordinal,
                    "same.example",
                    &format!("203.0.113.{}", 10 + index),
                    ordinal as u64,
                )
            } else {
                sni_host_at(
                    ordinal,
                    "same.example",
                    &format!("198.51.100.{}", 10 + index),
                    ordinal as u64,
                )
            };
            s.ingest(&record);
        }
        states.push(s);
    }
    let raw0 = serde_json::to_vec(&states[0].snapshot().entries[0]).unwrap();
    let raw1 = serde_json::to_vec(&states[1].snapshot().entries[0]).unwrap();
    assert_eq!(
        raw0, raw1,
        "the raw aggregate is genuinely indistinguishable"
    );
    let id0 = states[0].snapshot().entries[0].id.clone();
    let id1 = states[1].snapshot().entries[0].id.clone();
    assert_eq!(id0, id1);
    let (other0, name0) = lane_partition_through(states[0].attempts().get(&id0).unwrap(), 3);
    let (other1, name1) = lane_partition_through(states[1].attempts().get(&id1).unwrap(), 3);
    assert_eq!(
        (other0.as_slice(), name0.as_slice()),
        (&[1u64, 3][..], &[2u64][..])
    );
    assert_eq!(
        (other1.as_slice(), name1.as_slice()),
        (&[1u64][..], &[2u64, 3][..])
    );
    // The first cut over the Name lane also preserves distinct Other coverage.
    let canonical = hostname("same.example");
    let mut payloads = Vec::new();
    for state in states.iter_mut() {
        let payload = state.cut(Surface::Desktop, &canonical);
        let announcement::EventPayload::CutBatch { changes, .. } = payload else {
            panic!("expected CutBatch");
        };
        let presentation = &changes[0].presentation;
        let announcement::RowPresentation::Presented(presented) = presentation else {
            panic!("expected Presented, got {presentation:?}");
        };
        let mut other = Vec::new();
        for range in &presented.lanes.other.ranges {
            for n in range.lo.get()..=range.hi.get() {
                other.push(n);
            }
        }
        payloads.push((other, presented.witness_ordinal));
    }
    assert_eq!(payloads[0].0, vec![1, 3, 5]);
    assert_eq!(payloads[0].1, Ordinal(5));
    assert_eq!(payloads[1].0, vec![1, 4, 5]);
    assert_eq!(payloads[1].1, Ordinal(5));
}

/// T2: the 65th admitted Host attempt still leaves the raw legacy row byte-for-
/// byte raw-shaped, while an affected presentation/typed snapshot reports typed
/// `Incomplete(AttemptHistoryOverflow)`, one notice, and Prompt offers/posts
/// nothing.
#[test]
fn attempt_history_overflow_reports_incomplete() {
    use crate::access_prompt::{Feed, Prompt, Size};
    use crate::refusal::announcement::{
        IncompleteReason, RowPresentation, Start, Surface, TypedSnapshot,
    };
    // Unmarked session: raw row is still legacy-shaped and emits no notice.
    let unmarked = feed::LiveRefusals::new(session());
    let mut dirty = false;
    for attempt in 1..=65i64 {
        let ip = format!("203.0.113.{}", attempt % 250 + 1);
        assert!(
            unmarked
                .ingest(
                    &refusal(
                        attempt,
                        RefusalSite::TlsSni,
                        RefusalLayer::Tenant,
                        Protocol::Tcp,
                        &ip,
                        Some(443),
                        Some("api.example.com"),
                        NameSource::Sni,
                        2,
                    ),
                    &mut dirty,
                    BASE_MS + attempt * 1_000,
                )
                .is_some()
        );
    }
    let raw = unmarked.snapshot();
    assert_eq!(raw.entries.len(), 1);
    assert_eq!(raw.entries[0].count, 65);
    assert_eq!(
        raw.entries[0].name.as_ref().unwrap().name,
        "api.example.com"
    );
    assert_eq!(raw.entries[0].last_site, "tls-sni");
    assert_eq!(raw.entries[0].first_ms, BASE_MS + 1_000);
    assert_eq!(raw.entries[0].last_ms, BASE_MS + 65_000);
    assert_eq!(raw.entries[0].ignored, None);
    assert!(unmarked.notice_sink().queued().is_none());
    assert!(unmarked.with_session(|session| {
        for surface in [Surface::Prompt, Surface::Desktop, Surface::Hint] {
            assert!(
                session
                    .surface_presentation(surface, &raw.entries[0].id)
                    .is_none()
            );
        }
        session.attempts().get(&raw.entries[0].id).unwrap().overflow
    }));

    // Declared session (affected fixed row): overflow is typed incomplete once,
    // snapshot/presentation carry it, and Prompt never offers or asks.
    let root = tempfile::tempdir().unwrap();
    let project = crate::project::ProjectDir::from_path_for_tests(root.path()).unwrap();
    let store = crate::allowances::StoreHandle::at_for_tests(&root.path().join("store"));
    let plan = crate::network::plan_for_tests(&[], false).live_policy_plan(None);
    let allowances = crate::allowances::LiveAllowances::new(&project, store, plan, &[]);
    let live = feed::LiveRefusals::new(session_with_ignores(&[("api.example.com", "agy")]));
    let (sink, mut signal_rx) = crate::notify::SignalSink::for_tests();
    let mut prompt = Prompt::start(
        Feed {
            refusals: std::sync::Arc::clone(&live),
            allowances,
            session: SessionId::parse(SID).unwrap(),
            hint: std::sync::Arc::new(feed::Hint::new()),
            notifications_off: std::sync::Arc::new(feed::Hint::notifications_off()),
            signals: Some(sink),
        },
        Size { rows: 30, cols: 80 },
        crate::access_prompt::relay::Timings::default(),
    );
    let mut signals = Vec::new();
    let now = tokio::time::Instant::now();
    for attempt in 1..=65i64 {
        let ip = format!("203.0.113.{}", attempt % 250 + 1);
        let outcome = live
            .ingest(
                &refusal(
                    attempt,
                    RefusalSite::TlsSni,
                    RefusalLayer::Tenant,
                    Protocol::Tcp,
                    &ip,
                    Some(443),
                    Some("api.example.com"),
                    NameSource::Sni,
                    2,
                ),
                &mut dirty,
                BASE_MS + attempt * 1_000,
            )
            .expect("admitted");
        let update = live.snapshot();
        let _ = outcome;
        // The real Prompt consumption seam reads the sparse overlay.
        prompt.handle_feed(
            crate::access_prompt::FeedEvent::Refusal(Ok(Update {
                rev: update.rev,
                entry: update.entries.first().cloned().map(Box::new),
                suppressed: update.suppressed,
                lost: update.lost,
                gap: update.gap,
            })),
            now,
        );
        prompt.drain_signals();
        while let Ok(signal) = signal_rx.try_recv() {
            signals.push(signal);
        }
    }
    assert!(
        !signals.iter().any(|signal| matches!(
            signal,
            crate::notify::PromptSignal::Queued { .. }
                | crate::notify::PromptSignal::Cutting { .. }
                | crate::notify::PromptSignal::Shown { .. }
        )),
        "incomplete presentation never offers a question: {signals:?}"
    );
    assert!(!prompt.wants_host_input());
    assert!(prompt.take_outbound_if(|_| true).is_none());
    let (_, reader) = live.subscribe_announcements(Surface::Desktop, Start::First);
    drop(reader);
    let snapshot = live.with_session(|session| session.typed_snapshot());
    let id = snapshot.raw.entries[0].id.clone();
    let row = snapshot.raw.entries[0].clone();
    assert_eq!(row.count, 65, "the raw row still keeps its count");
    assert_eq!(
        row.ignored.as_ref().map(|mark| mark.count),
        Some(65),
        "the raw row still carries its ignored mark"
    );
    for surface in [Surface::Prompt, Surface::Desktop] {
        let entry = snapshot.surfaces[surface.index()]
            .rows
            .get(&id)
            .expect("affected surface snapshot entry");
        assert!(
            matches!(
                &entry.presentation,
                RowPresentation::Incomplete {
                    reason: IncompleteReason::AttemptHistoryOverflow,
                    ..
                }
            ),
            "surface {surface:?} snapshot: {:?}",
            entry.presentation
        );
    }
    let notice = take_notice(&live).expect("typed notice once");
    assert_eq!(
        notice,
        notice_text(SID, "attempt evidence exceeded retention bound")
    );
    assert!(take_notice(&live).is_none(), "never repeats the notice");
    let _: Option<TypedSnapshot> = None;
}

fn notice_text(sid: &str, reason_text: &str) -> String {
    format!(
        "==> Session {sid}: refusal announcements incomplete: {reason_text}; run `agent-vm access --session {sid}` to inspect retained refusals."
    )
}

/// T2: filling the 512-row table then ingesting many unique new Host/DnsName/
/// other keys allocates no history entry or admitted ordinal; only `lost` and
/// the bounded latch advance.
#[test]
fn full_table_rejected_keys_allocate_no_history_or_ordinal() {
    let mut s = session();
    // Fill the table with Address rows (no attempt history).
    for port in 1000..(1000 + MAX_ENTRIES_PER_SESSION as u16) {
        s.ingest(&tcp_syn_attempt_for_port(port));
    }
    assert_eq!(s.snapshot().entries.len(), MAX_ENTRIES_PER_SESSION);
    assert_eq!(s.attempts().rows.len(), 0);
    let drawn = s.id_assignments.get();
    let history_before: usize = s.attempts().rows.len();
    for index in 0..24u16 {
        let record = if index % 2 == 0 {
            sni_host_at(1, &format!("rejected-{index}.example"), "203.0.113.5", 2)
        } else {
            dns_query_rev(1, &format!("rejected-{index}.example"), 2)
        };
        let (update, ingested) = s.ingest_attempt(&record).expect("failure changes counters");
        assert!(update.entry.is_none());
        assert_eq!(update.lost, index as u64 + 1);
        assert!(matches!(ingested, Ingested::Announced(_)));
        match ingested {
            Ingested::Announced(attempt) => {
                assert_eq!(attempt.covered_through, announcement::Ordinal(0));
                assert!(attempt.target.row_id.is_none());
                assert!(attempt.target.row_ordinal.is_none());
            }
            Ingested::Quiet => {
                panic!("a rejected non-ignored attempt is still announced to the hint")
            }
        }
        assert_eq!(s.snapshot().entries.len(), MAX_ENTRIES_PER_SESSION);
        assert_eq!(s.attempts().rows.len(), history_before);
        assert_eq!(s.attempts().rows.len(), 0);
        assert_eq!(s.by_id_len(), MAX_ENTRIES_PER_SESSION);
        assert_eq!(s.id_assignments.get(), drawn);
    }
    // A rejected same-key update on a full table? The key already exists so it
    // is not a capacity rejection; only new keys were tested above.
}

fn tcp_syn_attempt_for_port(port: u16) -> NetworkLogRecord {
    refusal(
        1,
        RefusalSite::TcpSyn,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.9",
        Some(port),
        None,
        NameSource::Absent,
        2,
    )
}

/// T2: the same-key encoded guard rejection between two admissions appends no
/// history/ordinal and increments only `lost`; ordinals stay contiguous (1,2).
#[test]
fn same_key_rejection_between_admissions_keeps_ordinals_contiguous() {
    let bound = MAX_ENCODED_ENTRY_BYTES;
    let port = 1043;
    let name = name_for_encoded_size(port, bound);
    let mut s = session_with_ignores(&[("x.example", "agy")]);
    let base = refusal(
        1,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.7",
        Some(port),
        Some(&name),
        NameSource::Sni,
        2,
    );
    assert!(s.ingest(&base).is_some());
    let id = s.snapshot().entries[0].id.clone();
    assert_eq!(s.attempts().get(&id).unwrap().records.len(), 1);
    let before = serde_json::to_vec(&s.snapshot().entries[0]).unwrap();

    // Same key, same encoded size, but the policy revision widens the row past
    // the guard: rejected before history/ordinal commit.
    let rejected = refusal(
        1,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.7",
        Some(port),
        Some(&name),
        NameSource::Sni,
        u64::MAX,
    );
    let (update, _) = s
        .ingest_attempt(&rejected)
        .expect("guard rejection is an update");
    assert!(update.entry.is_none());
    assert_eq!(s.snapshot().lost, 1);
    assert_eq!(s.snapshot().entries[0].count, 1);
    assert_eq!(
        serde_json::to_vec(&s.snapshot().entries[0]).unwrap(),
        before,
        "rejected same-key attempt leaves the raw row byte-for-byte unchanged"
    );
    assert_eq!(s.attempts().get(&id).unwrap().records.len(), 1);
    assert_eq!(s.attempts().get(&id).unwrap().records[0].ordinal.get(), 1);

    // Next admitted attempt is ordinal 2, not 3: rejected attempt allocated no
    // ordinal/history.
    assert!(s.ingest(&base).is_some());
    let row = s.attempts().get(&id).unwrap();
    assert_eq!(row.records.len(), 2);
    assert_eq!(row.records[0].ordinal.get(), 1);
    assert_eq!(row.records[1].ordinal.get(), 2);
    assert_eq!(s.snapshot().entries[0].count, 2);
    assert_eq!(s.snapshot().lost, 1);
}

fn record_matches_entry(record: &NetworkLogRecord, entry: &RefusalEntry) -> bool {
    let NetworkLogEvent::Refusal(refusal) = &record.event else {
        return false;
    };
    let name = refusal.name.as_deref().map(str::to_ascii_lowercase);
    match &entry.key.destination {
        Destination::Host {
            name: key_name,
            port,
            ..
        } => key_name == &name.unwrap_or_default() && *port == refusal.dst_port,
        Destination::DnsName { name: key_name } => key_name == &name.unwrap_or_default(),
        Destination::Address { ip, port, .. } => *ip == refusal.dst_ip && *port == refusal.dst_port,
    }
}

/// T2: full event-tape oracle. A schedule over DNS/two ports/another session with
/// the same ID/unrelated names/credential/policy/address is replayed against an
/// independent test-only per-surface vector; every Book state, lane, cut floor
/// and sparse snapshot row matches explicit surface/name/position filters.
#[test]
fn projection_matches_event_tape() {
    use crate::allowances::AllowanceScope;
    use crate::refusal::announcement::{
        AnswerKind, ExcludeReason, LaneKey, Ordinal, StageOutcome, Surface,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum OState {
        Owed,
        ExcludedIgnore,
        ExcludedCut,
        StagedReserved,
        Visible,
        InFlight,
        Delivered,
        DeliveredCut,
        Answered,
    }
    #[derive(Clone, Debug)]
    struct OAttempt {
        ordinal: u64,
        name_lane: bool,
        states: [OState; 3],
    }
    #[derive(Clone, Debug)]
    struct ORow {
        id: String,
        canonical: Option<String>,
        attempts: Vec<OAttempt>,
    }
    let idx = |surface: Surface| surface.index();
    let mut oracle: Vec<ORow> = Vec::new();
    let live = feed::LiveRefusals::new(session());
    let mut dirty = false;
    let mut tick = 0i64;
    let mut ingest = |live: &feed::LiveRefusals,
                      oracle: &mut Vec<ORow>,
                      record: &NetworkLogRecord,
                      expected_history: Option<(Option<&str>, bool, bool)>| {
        tick += 1;
        let _outcome = live
            .ingest(record, &mut dirty, BASE_MS + tick * 1_000)
            .expect("schedule record changes state");
        let update = live.snapshot();
        match expected_history {
            None => {
                // Non-history row (address/credential/policy): no Book attempts.
            }
            Some((canonical, name_lane, ignored)) => {
                let entry = update
                    .entries
                    .iter()
                    .rev()
                    .find(|entry| record_matches_entry(record, entry))
                    .expect("an admitted history row carries its raw entry");
                let row = if let Some(row) = oracle.iter_mut().find(|row| row.id == entry.id) {
                    row
                } else {
                    oracle.push(ORow {
                        id: entry.id.clone(),
                        canonical: canonical.map(str::to_owned),
                        attempts: Vec::new(),
                    });
                    oracle.last_mut().unwrap()
                };
                let initial = if ignored {
                    OState::ExcludedIgnore
                } else {
                    OState::Owed
                };
                row.attempts.push(OAttempt {
                    ordinal: entry.count,
                    name_lane,
                    states: [initial; 3],
                });
            }
        }
    };

    // Mixed Host row: HTTP #1 (Other), SNI #2 (Name), plus later SNI #4 on the
    // same canonical. DNS same canonical, unrelated name, another port's row,
    // and non-history address/credential/platform kinds.
    ingest(
        &live,
        &mut oracle,
        &http_host_of(1, "api.example.com", "203.0.113.20", 1),
        Some((Some("api.example.com"), false, false)),
    );
    ingest(
        &live,
        &mut oracle,
        &sni_host_at(2, "api.example.com", "203.0.113.30", 2),
        Some((Some("api.example.com"), true, false)),
    );
    ingest(
        &live,
        &mut oracle,
        &dns_query_rev(3, "api.example.com", 3),
        Some((Some("api.example.com"), true, false)),
    );
    ingest(
        &live,
        &mut oracle,
        &sni_host_at(4, "other.example", "198.51.100.50", 4),
        Some((Some("other.example"), true, false)),
    );
    ingest(&live, &mut oracle, &tcp_syn_attempt(5, 5), None);
    ingest(
        &live,
        &mut oracle,
        &refusal(
            6,
            RefusalSite::SecretViolation,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "203.0.113.9",
            Some(443),
            None,
            NameSource::Absent,
            6,
        ),
        None,
    );
    ingest(
        &live,
        &mut oracle,
        &refusal(
            7,
            RefusalSite::Icmp,
            RefusalLayer::Platform,
            Protocol::Icmpv4,
            "10.0.0.7",
            None,
            None,
            NameSource::Absent,
            1,
        ),
        None,
    );
    ingest(
        &live,
        &mut oracle,
        &sni_host_port(8, "api.example.com", "203.0.113.31", 8, 8443),
        Some((Some("api.example.com"), true, false)),
    );
    ingest(
        &live,
        &mut oracle,
        &sni_host_at(9, "api.example.com", "203.0.113.32", 9),
        Some((Some("api.example.com"), true, false)),
    );

    // Another session with the same session ID is entirely independent.
    let other = feed::LiveRefusals::new(session());
    let mut other_dirty = false;
    let other_first = sni_host_at(2, "api.example.com", "203.0.113.30", 2);
    assert!(
        other
            .ingest(&other_first, &mut other_dirty, BASE_MS + 1_000)
            .is_some()
    );
    let other_id = other.snapshot().entries[0].id.clone();
    assert_eq!(other_id, oracle[0].id, "same ID in another session");

    live.with_live(|session| session.activate_projection());

    let assert_matches =
        |live: &feed::LiveRefusals, oracle: &[ORow]| {
            live.with_session(|session| {
 let book = session.history.as_ref().expect("projection active");
 for surface in Surface::ALL {
 let si = idx(surface);
 for row in oracle {
 for attempt in &row.attempts {
 let ordinal = Ordinal(attempt.ordinal);
 let state = book
.states
.get(&(surface, row.id.clone(), ordinal))
.expect("oracle attempt state exists");
 let lane = book
.lanes
.get(&(surface, row.id.clone(), ordinal))
.expect("oracle attempt lane exists");
 let expected = attempt.states[si];
 let ok = match expected {
 OState::Owed => matches!(
 state,
 announcement::AttemptState::Owed {.. }
        ),
 OState::ExcludedIgnore => matches!(
 state,
 announcement::AttemptState::Excluded {
 reason: ExcludeReason::Ignore
    }
        ),
 OState::ExcludedCut => matches!(
 state,
 announcement::AttemptState::Excluded {
 reason: ExcludeReason::Cut
    }
        ),
 OState::StagedReserved => matches!(
 state,
 announcement::AttemptState::Staged {
 frame: announcement::FrameTag::Reserved(_),
..
    }
        ),
 OState::Visible => matches!(
 state,
 announcement::AttemptState::Staged {
 frame: announcement::FrameTag::Visible,
..
    }
        ),
 OState::InFlight => matches!(
 state,
 announcement::AttemptState::InFlight { cut_pending: false,.. }
        ),
 OState::Delivered => matches!(
 state,
 announcement::AttemptState::Delivered { cut_pending: false,.. }
        ),
 OState::DeliveredCut => matches!(
 state,
 announcement::AttemptState::Delivered { cut_pending: true,.. }
        ),
 OState::Answered => matches!(
 state,
 announcement::AttemptState::Answered {.. }
        ),
    };
        assert!(
 ok,
 "{surface:?} row {} ordinal {}: expected {expected:?}, got {state:?}",
 row.id, attempt.ordinal
    );
    assert_eq!(
 matches!(lane, LaneKey::Name(_)),
 attempt.name_lane,
 "{surface:?} row {} ordinal {} lane mismatch: {lane:?}",
 row.id, attempt.ordinal
    );
    }
    }
    }
 // Sparse snapshot never adds an unrelated Legacy row.
 let unrelated_id = oracle[2].id.clone();
 for surface in [Surface::Prompt, Surface::Desktop] {
 assert!(session.surface_presentation(surface, &unrelated_id).is_none());
    }
    });
        };
    assert_matches(&live, &oracle);

    let canonical = hostname("api.example.com");
    let apply_cut = |surface: Surface, oracle: &mut Vec<ORow>| {
        let si = idx(surface);
        for row in oracle.iter_mut() {
            if row.canonical.as_deref() != Some("api.example.com") {
                continue;
            }
            let floor = row
                .attempts
                .iter()
                .filter(|attempt| attempt.name_lane)
                .map(|attempt| attempt.ordinal)
                .max();
            let Some(floor) = floor else {
                continue;
            };
            for attempt in &mut row.attempts {
                if attempt.name_lane && attempt.ordinal <= floor {
                    match attempt.states[si] {
                        OState::Owed | OState::StagedReserved | OState::Visible => {
                            attempt.states[si] = OState::ExcludedCut;
                        }
                        OState::Delivered => attempt.states[si] = OState::DeliveredCut,
                        _ => {}
                    }
                }
            }
        }
    };
    // First cut (Desktop): excludes Name <= floor on every matching row; Other
    // HTTP #1 and unrelated other.example stay Owed; Prompt unchanged.
    live.cut(Surface::Desktop, &canonical);
    apply_cut(Surface::Desktop, &mut oracle);
    assert_matches(&live, &oracle);
    assert!(other.with_session(|session| session.history.is_none()));
    assert_eq!(other.snapshot().entries[0].count, 1);

    // Stage + handoff + ack the mixed row's HTTP #1 on Desktop (Other #1 stays
    // Owed even though the row had a Name cut); then another Desktop cut marks
    // the delivered attempt's cut_pending only, never re-owing it.
    let mixed_id = oracle[0].id.clone();
    let mut coverage = announcement::LaneSet::default();
    coverage.other.union_interval(Ordinal(1), Ordinal(1));
    live.with_live(|session| {
        let book = session.book_mut().unwrap();
        assert_eq!(
            book.stage(
                Surface::Desktop,
                &mixed_id,
                announcement::OpGen(1),
                &coverage,
                announcement::FrameTag::Visible,
            ),
            StageOutcome::Staged
        );
    });
    oracle[0].attempts[0].states[idx(Surface::Desktop)] = OState::Visible;
    assert_matches(&live, &oracle);
    live.with_live(|session| {
        let book = session.book_mut().unwrap();
        assert!(matches!(
            book.try_begin_handoff(
                Surface::Desktop,
                &mixed_id,
                announcement::OpGen(1),
                &coverage
            ),
            announcement::HandoffOutcome::Committed { .. }
        ));
    });
    oracle[0].attempts[0].states[idx(Surface::Desktop)] = OState::InFlight;
    assert_matches(&live, &oracle);
    live.with_live(|session| {
        let book = session.book_mut().unwrap();
        book.settle_post_ack(
            Surface::Desktop,
            &mixed_id,
            announcement::OpGen(1),
            &coverage,
        );
    });
    oracle[0].attempts[0].states[idx(Surface::Desktop)] = OState::Delivered;
    assert_matches(&live, &oracle);
    live.cut(Surface::Desktop, &canonical);
    apply_cut(Surface::Desktop, &mut oracle);
    assert_matches(&live, &oracle);

    // Prompt question stage/frame_written/answer on DNS row #1: exact coverage
    // transitions Resource -> Visible -> Answered on Prompt only.
    let dns_id = oracle[2].id.clone();
    let mut dns_cov = announcement::LaneSet::default();
    dns_cov.name.union_interval(Ordinal(1), Ordinal(1));
    live.with_live(|session| {
        let book = session.book_mut().unwrap();
        assert_eq!(
            book.stage(
                Surface::Prompt,
                &dns_id,
                announcement::OpGen(2),
                &dns_cov,
                announcement::FrameTag::Reserved(announcement::FrameGen(1)),
            ),
            StageOutcome::Staged
        );
    });
    oracle[2].attempts[0].states[idx(Surface::Prompt)] = OState::StagedReserved;
    assert_matches(&live, &oracle);
    live.with_live(|session| {
        let book = session.book_mut().unwrap();
        assert_eq!(
            book.frame_written(
                Surface::Prompt,
                announcement::OpGen(2),
                announcement::FrameGen(1),
            ),
            1
        );
    });
    oracle[2].attempts[0].states[idx(Surface::Prompt)] = OState::Visible;
    assert_matches(&live, &oracle);
    live.with_live(|session| {
        let book = session.book_mut().unwrap();
        assert_eq!(
            book.commit_answer(
                Surface::Prompt,
                &dns_id,
                announcement::OpGen(2),
                &dns_cov,
                AllowanceScope::Session,
                AnswerKind::CountScoped,
            ),
            announcement::AnswerCommitOutcome::Committed
        );
    });
    oracle[2].attempts[0].states[idx(Surface::Prompt)] = OState::Answered;
    assert_matches(&live, &oracle);

    // Prompt cut canonical: the already-answered DNS row stays Answered,
    // mixed HTTP Other #1 on Prompt stays Owed, all Prompt Name attempts cut.
    live.cut(Surface::Prompt, &canonical);
    apply_cut(Surface::Prompt, &mut oracle);
    assert_matches(&live, &oracle);
    live.with_session(|session| {
        let book = session.history.as_ref().unwrap();
        assert_eq!(
            book.cut_floors
                .get(&(Surface::Desktop, mixed_id.clone()))
                .unwrap()
                .name,
            Some(Ordinal(3))
        );
        assert_eq!(
            book.cut_floors
                .get(&(Surface::Prompt, mixed_id.clone()))
                .unwrap()
                .name,
            Some(Ordinal(3))
        );
        for surface in [Surface::Prompt, Surface::Desktop] {
            assert!(
                session
                    .surface_presentation(surface, &oracle[2].id)
                    .is_none()
            );
        }
    });
}

// ---------------------------------------------------------------------------
// #915 T3: legacy no-ignore facts oracle and case-distinct evidence spelling
// ---------------------------------------------------------------------------

/// T3: with no declarations and no ignore feature active, both mixed HTTP/SNI
/// orders preserve the exact legacy historical facts (legacy mixing included);
/// point at the session-6 literal byte fixtures rather than duplicating them.
#[test]
fn no_ignore_mixed_rows_preserve_legacy_facts_and_bytes() {
    for (order, first_source, first_ip, last_source, last_ip) in [
        (
            ["http", "sni"],
            "http-host",
            "198.51.100.20",
            "tls-sni",
            "203.0.113.30",
        ),
        (
            ["sni", "http"],
            "sni",
            "203.0.113.30",
            "http-authority",
            "198.51.100.20",
        ),
    ] {
        let records = mixed_http_sni_records(&order);
        let mut session = session();
        let mut updates = Vec::new();
        for record in &records {
            updates.push(session.ingest(record).expect("each attempt updates"));
        }
        let snapshot = session.snapshot();
        assert_eq!(snapshot.entries.len(), 1, "one Host row for both sources");
        let entry = &snapshot.entries[0];
        // Independent legacy facts oracle: first attempt supplies the stored
        // name/source (mixed with the latest site/IP), latest supplies site/IP/
        // revision/times, count is both attempts and first_ms is the first one.
        let first_evidence_name = "mixed.example";
        let last_source_of = |attempt: &str| match attempt {
            "http" => "http-authority",
            "sni" => "tls-sni",
            other => panic!("unknown attempt {other}"),
        };
        let ip_of = |attempt: &str| match attempt {
            "http" => "198.51.100.20",
            "sni" => "203.0.113.30",
            other => panic!("unknown attempt {other}"),
        };
        assert_eq!(entry.count, 2);
        assert_eq!(entry.first_ms, BASE_MS + 1_000);
        assert_eq!(entry.last_ms, BASE_MS + 2_000);
        assert_eq!(entry.last_revision, 2);
        let name = entry.name.as_ref().expect("first name retained");
        assert_eq!(name.name, first_evidence_name);
        assert_eq!(name.source, first_source);
        assert_eq!(entry.last_site, last_source);
        assert_eq!(entry.last_ip.unwrap().to_string(), last_ip);
        assert_eq!(last_source_of(order[1]), last_source);
        assert_eq!(ip_of(order[1]), last_ip);
        assert_eq!(ip_of(order[0]), first_ip);
        // Legacy mixing is explicitly recorded: entry name source can differ
        // from the stored last_site / last_ip.
        assert_ne!(name.source, entry.last_site);
        assert!(entry.ignored.is_none(), "no declarations, no mark");
        assert!(
            session
                .surface_presentation(announcement::Surface::Prompt, &entry.id)
                .is_none()
        );
        assert!(
            session
                .surface_presentation(announcement::Surface::Desktop, &entry.id)
                .is_none()
        );
        // The two updates are the unchanged legacy absolute updates.
        assert_eq!(updates.len(), 2);
        assert_eq!(updates[0].rev, 1);
        assert_eq!(updates[1].rev, 2);
    }
    // Pointer to (and execution of) the session-6 literal byte fixtures for
    // entry/update/snapshot JSON in both orders, plus cold repeated-gap bytes.
    raw_mixed_row_bytes_stay_historical();
}

/// T3: case-distinct HTTP Host evidence (`X.example` then `x.example`) keeps
/// exact per-attempt spelling in history/affected presentation; the raw
/// aggregate still keeps the first name, and `first_ms` is the earliest
/// selected attempt's own time (not raw first time or minimum/latest clock).
#[test]
fn case_distinct_http_spelling_preserved() {
    use crate::refusal::announcement::{Ordinal, RowPresentation, Surface};
    let mut s = session_with_ignores(&[("x.example", "agy")]);
    // Ignored SNI first (spelling `X.example`), then two HTTP Host attempts with
    // distinct case-distinct spellings, IPs and decreasing timestamps/revisions.
    s.ingest(&refusal(
        30,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.10",
        Some(443),
        Some("X.example"),
        NameSource::Sni,
        7,
    ));
    s.ingest(&http_host_of(20, "X.example", "198.51.100.20", 5));
    s.ingest(&http_host_of(10, "x.example", "198.51.100.30", 2));
    let raw = s.snapshot();
    assert_eq!(raw.entries.len(), 1);
    let entry = &raw.entries[0];
    assert_eq!(entry.count, 3);
    assert_eq!(entry.first_ms, BASE_MS + 30_000);
    assert_eq!(entry.last_ms, BASE_MS + 10_000);
    assert_eq!(entry.last_ip.unwrap().to_string(), "198.51.100.30");
    assert_eq!(entry.last_revision, 2);
    assert_eq!(entry.name.as_ref().unwrap().name, "X.example");
    assert_eq!(entry.name.as_ref().unwrap().source, "sni");
    assert_eq!(entry.ignored.as_ref().map(|m| m.count), Some(1));
    let id = entry.id.clone();
    // Exact history spellings are never lowercased or seeded from first name.
    let history = s.attempts().get(&id).unwrap();
    assert_eq!(history.records.len(), 3);
    let spellings: Vec<&str> = history
        .records
        .iter()
        .map(|r| r.evidence.name.as_ref().unwrap().name.as_str())
        .collect();
    assert_eq!(spellings, vec!["X.example", "X.example", "x.example"]);
    // Affected fixed presentation: selected #2 (HTTP X.example, t=20) and #3
    // (HTTP x.example, t=10). Witness is #3 with exact lowercase spelling/IP/rev/
    // time; first_ms is ordinal-earliest selected #2's own t=20 (not raw t=30,
    // not minimum clock t=10).
    let presented = match s
        .surface_presentation(Surface::Desktop, &id)
        .map(|entry| entry.presentation.clone())
        .unwrap_or_else(|| {
            s.derive_fixed_presentation(
                Surface::Desktop,
                &id,
                tokio::time::Instant::now().into_std(),
                crate::notify::coalesce::CUT_BACKSTOP,
            )
            .unwrap()
        }) {
        RowPresentation::Presented(presented) => presented,
        other => panic!("expected Presented, got {other:?}"),
    };
    assert_eq!(presented.row.count, 2);
    assert_eq!(presented.first_ordinal, Ordinal(2));
    assert_eq!(presented.witness_ordinal, Ordinal(3));
    assert_eq!(presented.row.first_ms, BASE_MS + 20_000);
    assert_eq!(presented.row.last_ms, BASE_MS + 10_000);
    assert_eq!(presented.witness.ip, Some("198.51.100.30".parse().unwrap()));
    assert_eq!(presented.witness.site, "http-authority");
    assert_eq!(presented.witness.policy_revision, 2);
    assert_eq!(presented.witness.observed_ms, BASE_MS + 10_000);
    assert_eq!(presented.witness.name.as_ref().unwrap().name, "x.example");
    assert_eq!(presented.witness.name.as_ref().unwrap().source, "http-host");
    assert!(presented.authority.actionable.is_none());
    // Settle #3 by exact post-ack receipt: #2 survives as witness with its own
    // exact uppercase spelling and IP, not #1's ignored SNI IP and not raw latest.
    s.cold_ledger_mut(Surface::Desktop).record_post_acked(
        &id,
        &[announcement::OrdRange::singleton(Ordinal(3))],
        announcement::OpGen(1),
        1,
        announcement::OpKind::Post,
        "agent-vm.0f9a.3f9a12c4",
    );
    let settled = s
        .derive_fixed_presentation(
            Surface::Desktop,
            &id,
            tokio::time::Instant::now().into_std(),
            crate::notify::coalesce::CUT_BACKSTOP,
        )
        .expect("derived after ack");
    let RowPresentation::Presented(settled) = settled else {
        panic!("expected Presented #2 after #3 ack, got {settled:?}");
    };
    assert_eq!(settled.row.count, 1);
    assert_eq!(settled.row.first_ms, BASE_MS + 20_000);
    assert_eq!(settled.witness_ordinal, Ordinal(2));
    assert_eq!(settled.witness.ip, Some("198.51.100.20".parse().unwrap()));
    assert_eq!(settled.witness.name.as_ref().unwrap().name, "X.example");
    assert_eq!(settled.witness.policy_revision, 5);
    assert_eq!(settled.witness.observed_ms, BASE_MS + 20_000);
    assert_eq!(settled.row.last_ip, Some("198.51.100.20".parse().unwrap()));
    assert_ne!(
        settled.witness.ip,
        Some("203.0.113.10".parse().unwrap()),
        "the aggregate's first ignored SNI IP is not the supplier"
    );
    // The raw row still encodes the untouched historical aggregate.
    let raw_after = serde_json::to_string(&s.snapshot().entries[0]).unwrap();
    assert!(raw_after.contains("\"count\":3"));
    assert!(raw_after.contains("198.51.100.30"));
    assert!(!raw_after.contains("\"ignored\":null"));
}

/// T7: an answer-commit failure (Stale coverage) releases only the op's
/// still-owed/staged survivors with their retained waits, never reviving cut or
/// terminal attempts; duplicate commits and handoffs are rejected; a cut while
/// InFlight marks cut_pending (cannot revoke the op), and a later failure
/// releases the cut-covered attempt to Excluded, not Owed.
#[test]
fn answer_commit_failure_releases_only_owed() {
    use crate::allowances::AllowanceScope;
    use crate::refusal::announcement::{
        AnswerCommitOutcome, AnswerKind, AttemptDestinationKind, AttemptEvidence, AttemptRecord,
        AttemptState, Book, ExcludeReason, FrameTag, HandoffOutcome, LaneCoverage, LaneSet, OpGen,
        OrdRange, Ordinal, StageOutcome, Surface, WaitDisposition,
    };

    fn record(ordinal: u64) -> AttemptRecord {
        AttemptRecord {
            ordinal: Ordinal(ordinal),
            at_ms: ordinal as i64,
            layer: "tenant".to_owned(),
            site: "tls-sni".to_owned(),
            destination_kind: AttemptDestinationKind::Host,
            protocol: "tcp".to_owned(),
            port: Some(443),
            evidence: AttemptEvidence {
                name: Some(crate::refusal::GuestName {
                    name: "answer-release.example".to_owned(),
                    source: "sni".to_owned(),
                    truncated: false,
                }),
                site: "tls-sni".to_owned(),
                ip: Some("203.0.113.10".parse().unwrap()),
                observed_ms: ordinal as i64,
                policy_revision: 0,
            },
            ignored: false,
        }
    }
    fn lane(ordinal: u64) -> LaneSet {
        LaneSet {
            name: LaneCoverage {
                ranges: vec![OrdRange::singleton(Ordinal(ordinal))],
            },
            other: Default::default(),
        }
    }
    fn floors(ordinal: u64) -> std::collections::HashMap<String, Ordinal> {
        let mut floors = std::collections::HashMap::new();
        floors.insert("row".to_owned(), Ordinal(ordinal));
        floors
    }
    let row = "row".to_owned();
    let mut book = Book::new();
    for ordinal in 1..=5 {
        book.on_attempt(Surface::Prompt, &row, &record(ordinal));
    }
    // Cut floor 1 excludes ord1; later ordinals survive.
    book.cut(Surface::Prompt, &floors(1));
    assert!(matches!(
        book.states.get(&(Surface::Prompt, row.clone(), Ordinal(1))),
        Some(AttemptState::Excluded {
            reason: ExcludeReason::Cut
        })
    ));
    // Terminal Delivered ord3 and Answered ord5 must stay terminal.
    let op_delivered = OpGen(30);
    assert_eq!(
        book.stage(
            Surface::Prompt,
            &row,
            op_delivered,
            &lane(3),
            FrameTag::Visible,
        ),
        StageOutcome::Staged
    );
    assert!(matches!(
        book.try_begin_handoff(Surface::Prompt, &row, op_delivered, &lane(3)),
        HandoffOutcome::Committed { .. }
    ));
    book.settle_post_ack(Surface::Prompt, &row, op_delivered, &lane(3));
    let op_terminal = OpGen(50);
    assert_eq!(
        book.stage(
            Surface::Prompt,
            &row,
            op_terminal,
            &lane(5),
            FrameTag::Visible,
        ),
        StageOutcome::Staged
    );
    assert_eq!(
        book.commit_answer(
            Surface::Prompt,
            &row,
            op_terminal,
            &lane(5),
            AllowanceScope::Session,
            AnswerKind::CountScoped,
        ),
        AnswerCommitOutcome::Committed
    );
    // A separate staged op on ord4 must not be touched by op1's failure release.
    let op_other = OpGen(40);
    assert_eq!(
        book.stage(Surface::Prompt, &row, op_other, &lane(4), FrameTag::Visible,),
        StageOutcome::Staged
    );
    // op1 stages ord2 with a retained future wait; its commit coverage includes
    // cut ord1, so the commit is Stale and releases only op1's staged survivor.
    let retained_deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    book.set_disposition(
        Surface::Prompt,
        &row,
        &[Ordinal(2)],
        WaitDisposition::Visible {
            deadline: retained_deadline,
        },
    );
    let op1 = OpGen(10);
    assert_eq!(
        book.stage(Surface::Prompt, &row, op1, &lane(2), FrameTag::Visible,),
        StageOutcome::Staged
    );
    let mut covered = LaneSet::default();
    covered.name.union_interval(Ordinal(1), Ordinal(2));
    assert_eq!(
        book.commit_answer(
            Surface::Prompt,
            &row,
            op1,
            &covered,
            AllowanceScope::Session,
            AnswerKind::CountScoped,
        ),
        AnswerCommitOutcome::Stale
    );
    assert!(matches!(
        book.states.get(&(Surface::Prompt, row.clone(), Ordinal(1))),
        Some(AttemptState::Excluded {
            reason: ExcludeReason::Cut
        })
    ));
    assert!(matches!(
    book.states.get(&(Surface::Prompt, row.clone(), Ordinal(2))),
    Some(AttemptState::Owed {
    wait: WaitDisposition::Visible { deadline }
    }) if *deadline == retained_deadline
           ));
    assert!(matches!(
        book.states.get(&(Surface::Prompt, row.clone(), Ordinal(3))),
        Some(AttemptState::Delivered { .. })
    ));
    assert!(matches!(
        book.states.get(&(Surface::Prompt, row.clone(), Ordinal(5))),
        Some(AttemptState::Answered { .. })
    ));
    assert!(matches!(
    book.states.get(&(Surface::Prompt, row.clone(), Ordinal(4))),
    Some(AttemptState::Staged { op, frame: FrameTag::Visible })
    if *op == op_other
           ));
    book.release_op(Surface::Prompt, op_other);
    assert!(matches!(
        book.states.get(&(Surface::Prompt, row.clone(), Ordinal(4))),
        Some(AttemptState::Owed { .. })
    ));

    // Duplicate commit/handoff rejected; terminal state stays Answered.
    let op2 = OpGen(20);
    assert_eq!(
        book.stage(Surface::Prompt, &row, op2, &lane(2), FrameTag::Visible,),
        StageOutcome::Staged
    );
    assert_eq!(
        book.commit_answer(
            Surface::Prompt,
            &row,
            op2,
            &lane(2),
            AllowanceScope::Session,
            AnswerKind::CountScoped,
        ),
        AnswerCommitOutcome::Committed
    );
    assert_eq!(
        book.commit_answer(
            Surface::Prompt,
            &row,
            op2,
            &lane(2),
            AllowanceScope::Session,
            AnswerKind::CountScoped,
        ),
        AnswerCommitOutcome::AlreadyCommitted
    );
    assert_eq!(
        book.try_begin_handoff(Surface::Prompt, &row, op2, &lane(2)),
        HandoffOutcome::AlreadyCommitted
    );
    assert!(matches!(
        book.states.get(&(Surface::Prompt, row.clone(), Ordinal(2))),
        Some(AttemptState::Answered { .. })
    ));

    // Cut while InFlight cannot revoke the op; a later failure after the cut
    // releases the covered attempt to Excluded Cut, not Owed.
    let op4 = OpGen(60);
    assert_eq!(
        book.stage(Surface::Prompt, &row, op4, &lane(4), FrameTag::Visible,),
        StageOutcome::Staged
    );
    assert!(matches!(
        book.try_begin_handoff(Surface::Prompt, &row, op4, &lane(4)),
        HandoffOutcome::Committed { .. }
    ));
    book.cut(Surface::Prompt, &floors(4));
    assert!(matches!(
    book.states.get(&(Surface::Prompt, row.clone(), Ordinal(4))),
    Some(AttemptState::InFlight {
    op,
    cut_pending: true
    }) if *op == op4
           ));
    book.release_post_failure(Surface::Prompt, &row, op4, &lane(4));
    assert!(matches!(
        book.states.get(&(Surface::Prompt, row.clone(), Ordinal(4))),
        Some(AttemptState::Excluded {
            reason: ExcludeReason::Cut
        })
    ));
    assert!(matches!(
        book.states.get(&(Surface::Prompt, row.clone(), Ordinal(3))),
        Some(AttemptState::Delivered {
            cut_pending: true,
            ..
        })
    ));
    assert!(matches!(
        book.states.get(&(Surface::Prompt, row.clone(), Ordinal(2))),
        Some(AttemptState::Answered { .. })
    ));
}

// ---------------------------------------------------------------------------
// #915 T13: exact cold ledger receipts, activation import and bounds
// ---------------------------------------------------------------------------

use crate::allowances::AllowanceScope as AnnScope;
use crate::refusal::announcement::{
    AnswerKind, AttemptState, ColdAckPresence, ColdDesktopState, ColdLedger, ColdPendingAttempt,
    ColdPendingRow, ColdPost, ColdReceiptKind, DestinationReceiptKind, LaneSet, OpGen, OrdRange,
    Ordinal, RowCoverage, RowPresentation, Surface, WaitDisposition,
};

fn exact_ranges(ranges: &[u64]) -> Vec<OrdRange> {
    ranges
        .iter()
        .map(|n| OrdRange::singleton(Ordinal(*n)))
        .collect()
}

fn hostname_allowance(name: &str) -> crate::egress_policy::Allowance {
    crate::egress_policy::Allowance::parse(&format!("tcp://{name}:443"))
        .expect("a hostname allowance")
}

fn book_state(
    session: &SessionRefusals,
    surface: Surface,
    id: &str,
    ordinal: u64,
) -> Option<AttemptState> {
    session
        .book()
        .and_then(|book| book.states.get(&(surface, id.to_owned(), Ordinal(ordinal))))
        .cloned()
}

#[test]
fn cold_ledger_records_exact_covered_intervals_answer_kind_and_op() {
    let mut session = session();
    for (index, offset) in [1i64, 2, 3].into_iter().enumerate() {
        session.ingest(&sni_host_at(
            offset,
            "answer.example",
            &format!("203.0.113.{}", 10 + index),
            2,
        ));
    }
    let id = session.snapshot().entries[0].id.clone();
    let destination = hostname_allowance("answer.example");
    struct Case {
        ranges: Vec<OrdRange>,
        op: OpGen,
        scope: AnnScope,
    }
    let cases = [
        Case {
            ranges: exact_ranges(&[1]),
            op: OpGen(7),
            scope: AnnScope::Project,
        },
        Case {
            ranges: exact_ranges(&[2, 3]),
            op: OpGen(8),
            scope: AnnScope::Session,
        },
    ];
    for case in &cases {
        session.cold_ledger_mut(Surface::Prompt).record_answer(
            &id,
            &case.ranges,
            Some(case.op),
            case.scope,
            AnswerKind::CountScoped,
            Some(destination.clone()),
        );
    }
    let receipts = session
        .cold_ledger(Surface::Prompt)
        .receipts(&id)
        .expect("prompt receipts")
        .answered
        .clone();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].ranges, exact_ranges(&[1]));
    assert_eq!(receipts[0].op, Some(OpGen(7)));
    assert_eq!(
        receipts[0].kind,
        ColdReceiptKind::Answer {
            scope: AnnScope::Project,
            answer: AnswerKind::CountScoped,
            destination: Some(destination.clone()),
        }
    );
    assert_eq!(
        receipts[1].ranges,
        vec![OrdRange::new(Ordinal(2), Ordinal(3))]
    );
    assert_eq!(receipts[1].op, Some(OpGen(8)));
    assert_eq!(
        receipts[1].kind,
        ColdReceiptKind::Answer {
            scope: AnnScope::Session,
            answer: AnswerKind::CountScoped,
            destination: Some(destination.clone()),
        }
    );

    // Activation imports the exact intervals/ops/kinds cross-surface.
    session.activate_projection();
    for surface in [Surface::Prompt, Surface::Desktop] {
        assert!(matches!(
        book_state(&session, surface, &id, 1),
        Some(AttemptState::Answered {
        op: Some(OpGen(7)),
        ref scope,
        kind: AnswerKind::CountScoped,
        }) if *scope == AnnScope::Project
               ));
        for ordinal in [2u64, 3] {
            assert!(matches!(
            book_state(&session, surface, &id, ordinal),
            Some(AttemptState::Answered {
            op: Some(OpGen(8)),
            ref scope,
            kind: AnswerKind::CountScoped,
            }) if *scope == AnnScope::Session
                   ));
        }
    }
}

#[test]
fn cold_count_scoped_deny_does_not_suppress_destination() {
    let mut session = session();
    for (index, offset) in [1i64, 2, 3].into_iter().enumerate() {
        session.ingest(&sni_host_at(
            offset,
            "deny-one.example",
            &format!("203.0.113.{}", 20 + index),
            2,
        ));
    }
    let id = session.snapshot().entries[0].id.clone();
    let destination = hostname_allowance("deny-one.example");
    session.cold_ledger_mut(Surface::Prompt).record_answer(
        &id,
        &exact_ranges(&[1]),
        Some(OpGen(1)),
        AnnScope::Session,
        AnswerKind::CountScoped,
        Some(destination.clone()),
    );
    assert!(
        session.cold_ledger(Surface::Prompt).destinations.is_empty(),
        "a count-scoped deny records no destination suppression"
    );
    session.activate_projection();
    let book = session.book().expect("activated");
    assert!(book.never.is_empty());
    for surface in [Surface::Prompt, Surface::Desktop] {
        assert!(matches!(
            book_state(&session, surface, &id, 1),
            Some(AttemptState::Answered {
                kind: AnswerKind::CountScoped,
                ..
            })
        ));
        for ordinal in [2u64, 3] {
            assert!(
                matches!(
                    book_state(&session, surface, &id, ordinal),
                    Some(AttemptState::Owed { .. })
                ),
                "{surface:?} #{ordinal} stays owed after denying only #1"
            );
        }
    }
    // A later same-destination attempt is still owed (not suppressed).
    session.ingest(&sni_host_at(4, "deny-one.example", "203.0.113.29", 2));
    for surface in [Surface::Prompt, Surface::Desktop] {
        assert!(matches!(
            book_state(&session, surface, &id, 4),
            Some(AttemptState::Owed { .. })
        ));
    }
    let snapshot = session.typed_snapshot();
    let entry = snapshot
        .presentation(Surface::Prompt, &id)
        .expect("presented owed suffix");
    let RowPresentation::Presented(presented) = &entry.presentation else {
        panic!("expected Presented, got {:?}", entry.presentation);
    };
    assert_eq!(presented.row.count, 3, "owed #2,#3,#4 remain");
    assert_eq!(presented.witness_ordinal, Ordinal(4));
}

#[test]
fn cold_never_suppresses_destination_only() {
    let mut session = session();
    session.ingest(&sni_host_at(1, "never.example", "203.0.113.30", 2));
    session.ingest(&sni_host_at(2, "never.example", "203.0.113.31", 2));
    let id = session.snapshot().entries[0].id.clone();
    let destination = hostname_allowance("never.example");
    {
        let ledger = session.cold_ledger_mut(Surface::Prompt);
        ledger.record_answer(
            &id,
            &exact_ranges(&[1]),
            Some(OpGen(5)),
            AnnScope::Session,
            AnswerKind::StopAskingNever,
            Some(destination.clone()),
        );
        ledger.record_destination(DestinationReceiptKind::NeverSuppressed, destination.clone());
        ledger.record_destination(DestinationReceiptKind::NeverSuppressed, destination.clone());
    }
    let destinations = session.cold_ledger(Surface::Prompt).destinations.clone();
    assert_eq!(
        destinations,
        vec![crate::refusal::announcement::ColdDestinationReceipt {
            kind: DestinationReceiptKind::NeverSuppressed,
            destination: destination.clone(),
        }],
        "never destination is deduped"
    );
    let receipts = session
        .cold_ledger(Surface::Prompt)
        .receipts(&id)
        .expect("receipts");
    assert_eq!(receipts.answered.len(), 1);
    assert!(matches!(
        receipts.answered[0].kind,
        ColdReceiptKind::Answer {
            answer: AnswerKind::StopAskingNever,
            ..
        }
    ));

    session.activate_projection();
    let book = session.book().expect("activated");
    assert_eq!(book.never, vec![destination.clone()]);
    for surface in [Surface::Prompt, Surface::Desktop] {
        assert!(matches!(
            book_state(&session, surface, &id, 1),
            Some(AttemptState::Answered {
                kind: AnswerKind::StopAskingNever,
                ..
            })
        ));
        assert!(matches!(
            book_state(&session, surface, &id, 2),
            Some(AttemptState::Owed { .. })
        ));
    }
}

#[test]
fn cold_already_answered_scope_name_lane_not_other() {
    let mut session = session();
    // Mixed Host row: Name #1 (SNI), Other #2 (HTTP).
    session.ingest(&sni_host_at(1, "mixed.example", "203.0.113.40", 2));
    session.ingest(&http_host_of(2, "mixed.example", "198.51.100.40", 3));
    let id = session.snapshot().entries[0].id.clone();
    let destination = hostname_allowance("mixed.example");
    {
        let ledger = session.cold_ledger_mut(Surface::Prompt);
        // Even an overbroad flat receipt [1,2] with AlreadyAnswered(D) must
        // settle only Name(D) lane #1, never Other #2.
        ledger.record_answer(
            &id,
            &exact_ranges(&[1, 2]),
            Some(OpGen(3)),
            AnnScope::Session,
            AnswerKind::AlreadyAnswered,
            Some(destination.clone()),
        );
        ledger.record_destination(DestinationReceiptKind::AlreadyAnswered, destination.clone());
    }
    session.activate_projection();
    for surface in [Surface::Prompt, Surface::Desktop] {
        assert!(
            matches!(
                book_state(&session, surface, &id, 1),
                Some(AttemptState::Answered {
                    op: Some(OpGen(3)),
                    kind: AnswerKind::AlreadyAnswered,
                    ..
                })
            ),
            "{surface:?} Name #1 already answered"
        );
        assert!(
            matches!(
                book_state(&session, surface, &id, 2),
                Some(AttemptState::Owed { .. })
            ),
            "{surface:?} Other #2 must remain owed (never lane-filtered)"
        );
    }
    let book = session.book().expect("activated");
    assert_eq!(
        book.lanes.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
        Some(&crate::refusal::announcement::LaneKey::Other)
    );
    let refined = session
        .refresh_affected_presentation(
            Surface::Desktop,
            &id,
            std::time::Instant::now(),
            crate::notify::coalesce::CUT_BACKSTOP,
        )
        .expect("desktop affected presentation");
    let RowPresentation::Presented(presented) = &refined else {
        panic!("expected Presented Other #2, got {refined:?}");
    };
    assert_eq!(presented.row.count, 1);
    assert_eq!(presented.witness_ordinal, Ordinal(2));
}

#[test]
fn cold_completed_post_ack_settles_only_covered_ordinals() {
    let mut session = session();
    for (index, offset) in [1i64, 2, 3].into_iter().enumerate() {
        session.ingest(&sni_host_at(
            offset,
            "acked.example",
            &format!("203.0.113.{}", 50 + index),
            2,
        ));
    }
    let id = session.snapshot().entries[0].id.clone();
    {
        let ledger = session.cold_ledger_mut(Surface::Desktop);
        let desktop = ledger.desktop.get_or_insert_with(ColdDesktopState::new);
        let mut lanes = LaneSet::default();
        lanes.name.union_interval(Ordinal(1), Ordinal(3));
        desktop.pending_op = Some(ColdPost {
            op: OpGen(4),
            seq: 11,
            kind: crate::refusal::announcement::OpKind::Post,
            banner_id: "agent-vm.0f9a.3f9a12c4".to_owned(),
            coverage: vec![RowCoverage {
                id: id.clone(),
                view_gen: crate::refusal::announcement::ViewGen(1),
                cuts_epoch: crate::refusal::announcement::Epoch(0),
                lanes,
            }],
        });
        ledger.record_post_acked(
            &id,
            &exact_ranges(&[2]),
            OpGen(4),
            11,
            crate::refusal::announcement::OpKind::Post,
            "agent-vm.0f9a.3f9a12c4",
        );
        // A stale ack for another op covering #3 must not settle it.
        ledger.record_post_acked(
            &id,
            &exact_ranges(&[3]),
            OpGen(9),
            12,
            crate::refusal::announcement::OpKind::Post,
            "agent-vm.0f9a.3f9a12c4",
        );
    }
    let receipts = session
        .cold_ledger(Surface::Desktop)
        .receipts(&id)
        .expect("desktop receipts")
        .post_acked
        .clone();
    assert_eq!(receipts.len(), 2);
    assert_eq!(receipts[0].ranges, exact_ranges(&[2]));
    assert_eq!(receipts[0].op, Some(OpGen(4)));
    assert_eq!(
        receipts[0].kind,
        ColdReceiptKind::PostAcked {
            seq: 11,
            kind: crate::refusal::announcement::OpKind::Post,
            banner_id: "agent-vm.0f9a.3f9a12c4".to_owned(),
        }
    );

    session.activate_projection();
    assert!(matches!(
        book_state(&session, Surface::Desktop, &id, 1),
        Some(AttemptState::InFlight {
            op: OpGen(4),
            cut_pending: false
        })
    ));
    assert!(matches!(
        book_state(&session, Surface::Desktop, &id, 2),
        Some(AttemptState::Delivered {
            op: OpGen(4),
            cut_pending: false
        })
    ));
    assert!(
        matches!(
            book_state(&session, Surface::Desktop, &id, 3),
            Some(AttemptState::InFlight {
                op: OpGen(4),
                cut_pending: false
            })
        ),
        "stale op #3 ack neither settles #3 nor changes its InFlight op"
    );
    assert!(matches!(
        book_state(&session, Surface::Prompt, &id, 2),
        Some(AttemptState::Owed { .. })
    ));
}

#[test]
fn cold_activation_imports_desktop_pending_notified_acked_pending_op() {
    let mut session = session();
    // Row A: pending waits of every kind/deadline.
    for index in 1..=4u64 {
        session.ingest(&sni_host_at(
            index as i64,
            "pending.example",
            &format!("203.0.113.{}", 60 + index),
            2,
        ));
    }
    let id_a = session.snapshot().entries[0].id.clone();
    // Row B: one in-flight Post op covering #1/#2.
    session.ingest(&sni_host_at(5, "inflight.example", "198.51.100.61", 2));
    session.ingest(&sni_host_at(6, "inflight.example", "198.51.100.62", 2));
    let id_b = session
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains("inflight.example"))
        .unwrap()
        .id
        .clone();
    // Row C: delivered #1 and still-notified #2 (postable reproposal).
    session.ingest(&sni_host_at(7, "notified.example", "198.51.100.71", 2));
    session.ingest(&sni_host_at(8, "notified.example", "198.51.100.72", 2));
    let id_c = session
        .snapshot()
        .entries
        .iter()
        .find(|entry| entry.destination_cell().contains("notified.example"))
        .unwrap()
        .id
        .clone();
    let now = std::time::Instant::now();
    let wait_queued = WaitDisposition::PromptQueued;
    let wait_cutting = WaitDisposition::Cutting {
        deadline: now + std::time::Duration::from_secs(10),
    };
    let wait_visible = WaitDisposition::Visible {
        deadline: now + std::time::Duration::from_secs(20),
    };
    let wait_awaiting = WaitDisposition::AwaitingSignal {
        since: now - std::time::Duration::from_secs(1),
    };
    {
        let ledger = session.cold_ledger_mut(Surface::Desktop);
        let desktop = ledger.desktop.get_or_insert_with(ColdDesktopState::new);
        let mut pending = ColdPendingRow::default();
        pending.coverage.name.union_interval(Ordinal(1), Ordinal(4));
        for (ordinal, disposition) in [
            (1, wait_queued),
            (2, wait_cutting),
            (3, wait_visible),
            (4, wait_awaiting),
        ] {
            pending.attempts.insert(
                Ordinal(ordinal),
                ColdPendingAttempt {
                    disposition,
                    lane: crate::refusal::announcement::LaneKey::Name(hostname("pending.example")),
                },
            );
        }
        desktop.pending.insert(id_a.clone(), pending);
        let mut post_lanes = LaneSet::default();
        post_lanes.name.union_interval(Ordinal(1), Ordinal(2));
        desktop.pending_op = Some(ColdPost {
            op: OpGen(7),
            seq: 3,
            kind: crate::refusal::announcement::OpKind::Post,
            banner_id: "agent-vm.0f9a.3f9a12c4".to_owned(),
            coverage: vec![RowCoverage {
                id: id_b.clone(),
                view_gen: crate::refusal::announcement::ViewGen(2),
                cuts_epoch: crate::refusal::announcement::Epoch(0),
                lanes: post_lanes,
            }],
        });
        let mut notified = crate::refusal::announcement::ColdNotifiedRow::default();
        notified
            .coverage
            .name
            .union_interval(Ordinal(1), Ordinal(2));
        notified
            .delivered
            .name
            .union_interval(Ordinal(1), Ordinal(1));
        notified.alerted = true;
        notified.op = Some(OpGen(5));
        desktop.notified.insert(id_c.clone(), notified);
        desktop
            .destinations
            .insert(id_c.clone(), hostname_allowance("notified.example"));
        desktop.acked = Some(ColdAckPresence::Present {
            id: "agent-vm.0f9a.3f9a12c4".to_owned(),
        });
        desktop.revision = 17;
        desktop.dirty = true;
        desktop.last_post_at = Some(now);
        desktop.early_signals.insert(
            id_c.clone(),
            vec![crate::notify::PromptSignal::Declined {
                entry_id: id_c.clone(),
                count: 1,
                observed_at: now,
                projection: None,
            }],
        );
    }
    session.activate_projection();
    let book = session.book().expect("activated");
    for (ordinal, expected) in [
        (1u64, wait_queued),
        (2, wait_cutting),
        (3, wait_visible),
        (4, wait_awaiting),
    ] {
        assert_eq!(
            book_state(&session, Surface::Desktop, &id_a, ordinal),
            Some(AttemptState::Owed { wait: expected }),
            "pending ordinal #{ordinal} imports its exact wait/deadline"
        );
    }
    for ordinal in [1u64, 2] {
        assert_eq!(
            book_state(&session, Surface::Desktop, &id_b, ordinal),
            Some(AttemptState::InFlight {
                op: OpGen(7),
                cut_pending: false
            }),
            "accepted pending_op imports InFlight"
        );
    }
    assert!(matches!(
        book_state(&session, Surface::Desktop, &id_c, 1),
        Some(AttemptState::Delivered { op: OpGen(5), .. })
    ));
    assert!(matches!(
        book_state(&session, Surface::Desktop, &id_c, 2),
        Some(AttemptState::Owed {
            wait: WaitDisposition::Immediate
        })
    ));
    // The accepted Post banner/seq/revision/destinations/early signals remain
    // exactly in the consumer ledger (not re-posted or dropped).
    let desktop = session
        .cold_ledger(Surface::Desktop)
        .desktop
        .clone()
        .expect("desktop ledger");
    assert_eq!(
        desktop.acked,
        Some(ColdAckPresence::Present {
            id: "agent-vm.0f9a.3f9a12c4".to_owned()
        })
    );
    assert_eq!(desktop.revision, 17);
    assert!(desktop.dirty);
    assert_eq!(desktop.last_post_at, Some(now));
    assert_eq!(desktop.pending_op.as_ref().map(|post| post.seq), Some(3));
    assert_eq!(
        desktop.destinations.get(&id_c),
        Some(&hostname_allowance("notified.example"))
    );
    assert_eq!(desktop.early_signals.get(&id_c).map(Vec::len), Some(1));
    assert_eq!(
        book.states
            .iter()
            .filter(|((surface, _, _), state)| {
                *surface == Surface::Desktop
                    && matches!(state, AttemptState::InFlight { op: OpGen(7), .. })
            })
            .count(),
        2
    );
}

#[test]
fn capped_lossless_union_compaction_and_overflow_reports_incomplete() {
    let id = "row".to_owned();
    // Repeated identical answers/acks/withdrawals compact without growth.
    let mut ledger = ColdLedger::new(Surface::Prompt);
    for _ in 0..5 {
        ledger.record_answer(
            &id,
            &exact_ranges(&[1, 2]),
            Some(OpGen(1)),
            AnnScope::Session,
            AnswerKind::CountScoped,
            None,
        );
        ledger.record_withdrawn(&id, &exact_ranges(&[4, 5]));
        ledger.record_post_acked(
            &id,
            &exact_ranges(&[6]),
            OpGen(2),
            9,
            crate::refusal::announcement::OpKind::Post,
            "banner",
        );
    }
    let receipts = ledger.receipts(&id).expect("receipts");
    assert_eq!(receipts.answered.len(), 1);
    assert_eq!(
        receipts.answered[0].ranges,
        vec![OrdRange::new(Ordinal(1), Ordinal(2))]
    );
    assert_eq!(
        receipts.withdrawn,
        vec![OrdRange::new(Ordinal(4), Ordinal(5))]
    );
    assert_eq!(receipts.post_acked.len(), 1);
    assert_eq!(receipts.post_acked[0].ranges, exact_ranges(&[6]));
    assert!(ledger.overflow.is_none());

    // 64 distinct intervals are lossless; repeating one at the cap does not
    // overflow; the 65th distinct interval latches typed overflow and stops.
    let mut bounded = ColdLedger::new(Surface::Prompt);
    for index in 1..=64u64 {
        bounded.record_answer(
            &id,
            &exact_ranges(&[index]),
            Some(OpGen(index)),
            AnnScope::Session,
            AnswerKind::CountScoped,
            None,
        );
    }
    assert!(bounded.overflow.is_none());
    assert_eq!(bounded.receipts(&id).unwrap().answered.len(), 64);
    // Repeat the last identical receipt at the cap: no overflow, no growth.
    bounded.record_answer(
        &id,
        &exact_ranges(&[64]),
        Some(OpGen(64)),
        AnnScope::Session,
        AnswerKind::CountScoped,
        None,
    );
    assert!(bounded.overflow.is_none());
    assert_eq!(bounded.receipts(&id).unwrap().answered.len(), 64);
    // 65th distinct interval: typed overflow, existing retained list unchanged.
    bounded.record_answer(
        &id,
        &exact_ranges(&[65]),
        Some(OpGen(65)),
        AnnScope::Session,
        AnswerKind::CountScoped,
        None,
    );
    assert_eq!(
        bounded.overflow,
        Some(crate::refusal::announcement::IncompleteReason::SomeRefusalsNotRetained)
    );
    let bounded_receipts = bounded.receipts(&id).unwrap().answered.clone();
    assert_eq!(bounded_receipts.len(), 64);
    assert_eq!(bounded_receipts.last().unwrap().ranges, exact_ranges(&[64]));

    // Destination receipts: 64 deduped entries; repeating at cap is lossless;
    // 65th distinct destination latches typed overflow and stops growing.
    let mut destinations = ColdLedger::new(Surface::Desktop);
    for index in 0..64u64 {
        destinations.record_destination(
            DestinationReceiptKind::NeverSuppressed,
            hostname_allowance(&format!("d{index}.example")),
        );
    }
    assert!(destinations.overflow.is_none());
    assert_eq!(destinations.destinations.len(), 64);
    destinations.record_destination(
        DestinationReceiptKind::NeverSuppressed,
        hostname_allowance("d0.example"),
    );
    assert!(destinations.overflow.is_none());
    assert_eq!(destinations.destinations.len(), 64);
    destinations.record_destination(
        DestinationReceiptKind::NeverSuppressed,
        hostname_allowance("d64.example"),
    );
    assert_eq!(
        destinations.overflow,
        Some(crate::refusal::announcement::IncompleteReason::SomeRefusalsNotRetained)
    );
    assert_eq!(destinations.destinations.len(), 64);

    // Activation reports the typed incomplete and one exact notice, never a
    // short completed list.
    let mut session = session();
    for attempt in 1..=65u64 {
        session.ingest(&sni_host_at(
            attempt as i64,
            "cap.example",
            &format!("203.0.113.{}", 100 + attempt),
            attempt,
        ));
    }
    let live_id = session.snapshot().entries[0].id.clone();
    for index in 1..=65u64 {
        session.cold_ledger_mut(Surface::Desktop).record_answer(
            &live_id,
            &exact_ranges(&[index]),
            Some(OpGen(index)),
            AnnScope::Session,
            AnswerKind::CountScoped,
            None,
        );
    }
    assert_eq!(
        session.cold_ledger(Surface::Desktop).overflow,
        Some(crate::refusal::announcement::IncompleteReason::SomeRefusalsNotRetained)
    );
    session.activate_projection();
    let expected = notice(SID, "some refusals were not retained");
    assert_eq!(
        session.notice_sink().queued().as_deref(),
        Some(expected.as_str())
    );
    let mut lines = Vec::new();
    assert!(
        session
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert!(
        !session
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert_eq!(lines, vec![expected.clone()]);
    assert_eq!(
        session
            .cold_ledger(Surface::Desktop)
            .receipts(&live_id)
            .unwrap()
            .answered
            .len(),
        64
    );

    // AttemptHistoryOverflow on a fixed-declaration affected row reports its
    // own typed incomplete + once notice and never approximates.
    let mut overflow = session_with_ignores(&[("overflow.example", "agy")]);
    for attempt in 1..=65u64 {
        overflow.ingest(&sni_host_at(
            attempt as i64,
            "overflow.example",
            &format!("198.51.100.{}", attempt.min(250)),
            attempt,
        ));
    }
    let overflow_id = overflow.snapshot().entries[0].id.clone();
    assert!(matches!(
        overflow
            .surface_presentation(Surface::Desktop, &overflow_id)
            .map(|entry| &entry.presentation),
        Some(RowPresentation::Incomplete {
            reason: crate::refusal::announcement::IncompleteReason::AttemptHistoryOverflow,
            ..
        })
    ));
    let expected_overflow = notice(SID, "attempt evidence exceeded retention bound");
    assert_eq!(
        overflow.notice_sink().queued().as_deref(),
        Some(expected_overflow.as_str())
    );
    overflow.activate_projection();
    assert_eq!(
        overflow.notice_sink().queued().as_deref(),
        Some(expected_overflow.as_str()),
        "activation never replaces or repeats the first typed notice"
    );
    let mut lines = Vec::new();
    assert!(
        overflow
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert!(
        !overflow
            .notice_sink()
            .deliver_once(&mut |line| lines.push(line.to_owned()))
    );
    assert_eq!(lines, vec![expected_overflow]);
}

#[test]
fn subscription_installs_baselines_atomically_before_activation() {
    use announcement::{ExcludeReason, Ordinal, Start, Surface};
    for surface in [Surface::Prompt, Surface::Desktop] {
        let live = feed::LiveRefusals::new(session());
        let mut dirty = false;
        assert!(
            live.ingest(&sni_host(1, "baseline.example", 2), &mut dirty, BASE_MS)
                .is_some()
        );
        assert!(
            live.ingest(&sni_host(2, "baseline.example", 2), &mut dirty, BASE_MS)
                .is_some()
        );
        let id = live.snapshot().entries[0].id.clone();
        let (_read, _reader) = live.subscribe_announcements(surface, Start::First);
        live.with_session(|s| {
            assert_eq!(
                s.cold_ledger(surface).baselines.get(&id).copied(),
                Some(Ordinal(2)),
                "{surface:?} baseline is installed in the subscription handoff"
            );
        });
        // Activation immediately after subscription sees the baseline; pre-subscription
        // attempts can never be seeded as owed.
        live.cut(Surface::Hint, &hostname("unrelated.example"));
        live.with_session(|s| {
            let book = s.book().expect("activation built Book");
            for ordinal in [1u64, 2] {
                assert_eq!(
                    book.states.get(&(surface, id.clone(), Ordinal(ordinal))),
                    Some(&announcement::AttemptState::Excluded {
                        reason: ExcludeReason::Baseline
                    }),
                    "{surface:?} #{ordinal} excluded as baseline, not owed"
                );
            }
        });
        // Later observation never extends the immutable subscription baseline.
        assert!(
            live.ingest(&sni_host(3, "baseline.example", 2), &mut dirty, BASE_MS)
                .is_some()
        );
        live.with_session(|s| {
            assert_eq!(
                s.cold_ledger(surface).baselines.get(&id).copied(),
                Some(Ordinal(2)),
                "{surface:?} baseline never grows with later attempts"
            );
        });
    }
}

#[test]
fn typed_snapshot_for_clones_only_requested_surface_and_row_pass_is_counted() {
    use announcement::{MAX_RETAINED_ATTEMPTS_PER_ROW, Surface};
    let _guard = announcement::COUNTER_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut s = session_with_ignores(&[("mixed.example", "agy")]);
    s.ingest(&refusal(
        40,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.30",
        Some(443),
        Some("mixed.example"),
        NameSource::Sni,
        7,
    ));
    s.ingest(&refusal(
        20,
        RefusalSite::HttpAuthority,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.20",
        Some(443),
        Some("mixed.example"),
        NameSource::HttpHost,
        2,
    ));
    announcement::counters::reset();
    let prompt_rows = s.surfaces[Surface::Prompt.index()].rows.len() as u64;
    assert!(prompt_rows > 0);
    let snapshot = s.typed_snapshot_for(Surface::Prompt);
    assert_eq!(
        snapshot.surfaces[Surface::Prompt.index()].rows.len(),
        prompt_rows as usize
    );
    assert!(
        snapshot.surfaces[Surface::Desktop.index()].rows.is_empty(),
        "only the requested surface's sparse rows are cloned"
    );
    assert_eq!(
        announcement::counters::PRESENTATION_ALLOCATIONS.get(),
        prompt_rows
    );
    assert_eq!(announcement::counters::SNAPSHOT_ROW_PASS.get(), 0);
    // Positive control: a deliberate raw-entry row pass bumps the counter.
    let raw_rows = s.snapshot.entries.len() as u64;
    let _ = s.typed_snapshot_row_pass_for_test(Surface::Prompt);
    assert_eq!(
        announcement::counters::SNAPSHOT_ROW_PASS.get(),
        raw_rows,
        "row-pass counter detects an all-raw-row pass"
    );
    let _ = MAX_RETAINED_ATTEMPTS_PER_ROW;
}

#[test]
fn overflow_row_cut_is_incomplete_and_book_state_is_capped_at_64() {
    use announcement::{IncompleteReason, Ordinal, RowPresentation, Surface};
    let mut s = session();
    let _ = s.cut(Surface::Hint, &hostname("unrelated.example"));
    for _ in 0..65 {
        s.ingest(&sni_host(1, "overflow.example", 2));
    }
    let id = s.snapshot().entries[0].id.clone();
    let book = s.book().expect("active book");
    let states = book
        .states
        .keys()
        .filter(|(surface, row, _)| *surface == Surface::Desktop && row == &id)
        .count();
    assert_eq!(states, 64, "Book retains at most 64 obligation states");
    assert!(
        book.states
            .keys()
            .all(|(_, _, ordinal)| ordinal.get() <= 64)
    );
    assert!(matches!(
        s.attempts.get(&id).map(|row| row.overflow),
        Some(true)
    ));
    let payload = s.cut(Surface::Desktop, &hostname("overflow.example"));
    let announcement::EventPayload::CutBatch { changes, .. } = payload else {
        panic!("expected CutBatch");
    };
    let change = changes
        .iter()
        .find(|change| change.surface == Surface::Desktop && change.id == id)
        .expect("overflow row cut change");
    assert!(
        matches!(
            change.presentation,
            RowPresentation::Incomplete {
                reason: IncompleteReason::AttemptHistoryOverflow,
                ..
            }
        ),
        "overflowed row never publishes a prefix-cut approximation: {:?}",
        change.presentation
    );
    assert_eq!(
        change.provenance,
        (
            None,
            announcement::Completeness::Incomplete(IncompleteReason::AttemptHistoryOverflow)
        )
    );
    let _ = Ordinal(1);
}

#[test]
fn reader_progress_is_surface_and_owner_pointer_bound_and_preserves_unread() {
    use announcement::{IncompleteReason, Start, Surface};
    let live = feed::LiveRefusals::new(session());
    let (_read, old_prompt) = live.subscribe_announcements(Surface::Prompt, Start::First);
    let mut dirty = false;
    assert!(
        live.ingest(&sni_host(1, "unread.example", 2), &mut dirty, BASE_MS)
            .is_some()
    );
    // A Desktop checkpoint cannot replace the Prompt reader or discard its unread
    // events.
    let desktop_progress = live.reader_progress(Surface::Desktop);
    match live.replace_reader(desktop_progress, old_prompt) {
        announcement::ReplacementOutcome::Incomplete {
            reason, mut reader, ..
        } => {
            assert_eq!(reason, IncompleteReason::MissingAttemptEvidence);
            let event = reader
                .try_next()
                .expect("unread Prompt event survives a cross-surface rejection");
            assert_eq!(event.pub_seq.0, 1);
        }
        announcement::ReplacementOutcome::Complete { .. } => {
            panic!("cross-surface replacement must be typed incomplete")
        }
    }
    // Owner pointer (`Arc::ptr_eq`) must match even if a nonce were copied.
    let (_read, old_desktop) = live.subscribe_announcements(Surface::Desktop, Start::First);
    let mut progress = live.reader_progress(Surface::Desktop);
    progress.owner_ptr = Some(usize::MAX);
    match live.replace_reader(progress, old_desktop) {
        announcement::ReplacementOutcome::Incomplete { reason, .. } => {
            assert_eq!(reason, IncompleteReason::MissingAttemptEvidence)
        }
        announcement::ReplacementOutcome::Complete { .. } => {
            panic!("owner-pointer mismatch must be typed incomplete")
        }
    }
}

// ---------------------------------------------------------------------------
// #916: session-only ignore/unignore, admission path 3, surface floors
// ---------------------------------------------------------------------------

fn rec_id(seed: u8) -> crate::ignores::RecordId {
    crate::ignores::RecordId::parse(&format!("{seed:02x}").repeat(16)).unwrap()
}

fn ign(name: &str) -> crate::ignores::IgnoredName {
    crate::ignores::IgnoredName::parse(name).unwrap()
}

#[test]
fn a1_no_declared_no_mutable_mark_fast_path_admits_oversize_with_zero_guard_calls() {
    let mut session = session();
    let name = name_for_encoded_size(443, MAX_ENCODED_ENTRY_BYTES + 1);
    let guard_before = announcement::counters::ENCODER_GUARD_CALLS.get();
    let probes_before = announcement::counters::ADMISSION_MUTABLE_PROBES.get();
    let (update, ingested) = session
        .ingest_attempt(&sni(1, &name, 443))
        .expect("an admitted oversized fast-path row still publishes");
    assert!(
        announcement::counters::ENCODER_GUARD_CALLS.get() == guard_before,
        "path 2 must not encode or bump the guard counter"
    );
    assert_eq!(
        announcement::counters::ADMISSION_MUTABLE_PROBES.get(),
        probes_before,
        "path 2 must not derive mutable eligibility, reparse names or probe floors"
    );
    assert!(update.entry.is_some());
    assert!(matches!(ingested, Ingested::Announced(_)));
    assert_eq!(session.snapshot().lost, 0);
    assert_eq!(session.snapshot().entries.len(), 1);

    // Positive control: after a mutable mark enters, the same ingest path does
    // probe mutable eligibility and the counter records it.
    session.apply_session_ignore(&ign("x.example"), &rec_id(9), None);
    let probes_marked = announcement::counters::ADMISSION_MUTABLE_PROBES.get();
    session.ingest(&sni(2, "y.example", 443));
    assert!(
        announcement::counters::ADMISSION_MUTABLE_PROBES.get() > probes_marked,
        "path 3 probes mutable ignore state"
    );
}

#[test]
fn a2_declared_ignores_keep_the_895_guard_unchanged() {
    let mut session = session_with_ignores(&[("x.example", "build")]);
    let name = name_for_encoded_size(443, MAX_ENCODED_ENTRY_BYTES + 1);
    let guard_before = announcement::counters::ENCODER_GUARD_CALLS.get();
    let (update, ingested) = session
        .ingest_attempt(&sni(1, &name, 443))
        .expect("a rejected row still publishes lost");
    assert!(update.entry.is_none());
    assert!(matches!(ingested, Ingested::Announced(_)));
    assert_eq!(session.snapshot().lost, 1);
    assert!(session.snapshot().entries.is_empty());
    assert_eq!(
        announcement::counters::ENCODER_GUARD_CALLS.get(),
        guard_before + 1
    );
}

#[test]
fn a3_path3_marked_proposal_and_aggregate_update_accounting() {
    // Seed once from an oversized fast-path row, then mark that row's floor and
    // reject an oversized update without new history/ordinal.
    let mut session = session();
    let big = name_for_encoded_size(443, MAX_ENCODED_ENTRY_BYTES + 1);
    session.ingest(&sni(1, &big, 443));
    let row_id = session.snapshot().entries[0].id.clone();
    let big_len = serde_json::to_vec(&session.snapshot().entries[0])
        .unwrap()
        .len() as u64;
    let (result, event) = session.apply_session_ignore(&ign("other.example"), &rec_id(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    assert!(event.is_some());
    assert_eq!(session.retained_encoded_bytes, Some(big_len));
    session
        .book_mut()
        .unwrap()
        .ignore_floors
        .entry((announcement::Surface::Desktop, row_id.clone()))
        .or_default()
        .name = Some(Ordinal(1));
    let (update, _) = session.ingest_attempt(&sni(2, &big, 443)).unwrap();
    assert!(update.entry.is_none());
    assert_eq!(session.snapshot().lost, 1);
    assert_eq!(session.attempts().get(&row_id).unwrap().records.len(), 1);

    // Aggregate budget: unmarked proposal over the budget is refused; within it
    // is admitted and retained accounting is exact.
    let mut budget = self::session();
    let (result, _) = budget.apply_session_ignore(&ign("other.example"), &rec_id(2), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    budget.retained_encoded_bytes = Some(MAX_RETAINED_ENTRY_BYTES as u64 - 10);
    let (update, _) = budget
        .ingest_attempt(&sni(1, "small.example", 443))
        .unwrap();
    assert!(update.entry.is_none(), "over the aggregate budget");
    assert_eq!(budget.snapshot().lost, 1);
    budget.retained_encoded_bytes = Some(MAX_RETAINED_ENTRY_BYTES as u64 - 1000);
    budget.ingest(&sni(2, "small.example", 443));
    assert_eq!(budget.snapshot().entries.len(), 1);
    let row = budget.snapshot().entries[0].clone();
    let old_len = serde_json::to_vec(&row).unwrap().len() as u64;
    let retained_after_insert = budget.retained_encoded_bytes.unwrap();
    assert_eq!(
        retained_after_insert,
        MAX_RETAINED_ENTRY_BYTES as u64 - 1000 + old_len
    );

    // Update accounting: retained - old + candidate (no double count). An
    // update growing the row past the budget is refused; a smaller one is exact.
    budget.retained_encoded_bytes = Some(MAX_RETAINED_ENTRY_BYTES as u64);
    let mut grown = sni(3, "small.example", 443);
    if let NetworkLogEvent::Refusal(refusal) = &mut grown.event {
        refusal.revision = u64::MAX;
    }
    let (update, _) = budget.ingest_attempt(&grown).unwrap();
    assert!(update.entry.is_none(), "update past the aggregate budget");
    assert_eq!(budget.snapshot().lost, 2);
    budget.retained_encoded_bytes = Some(MAX_RETAINED_ENTRY_BYTES as u64 - 1000);
    budget.ingest(&grown);
    let new_row = budget.snapshot().entries[0].clone();
    let new_len = serde_json::to_vec(&new_row).unwrap().len() as u64;
    assert!(new_len > old_len);
    assert_eq!(
        budget.retained_encoded_bytes,
        Some(MAX_RETAINED_ENTRY_BYTES as u64 - 1000 - old_len + new_len)
    );
}

#[test]
fn a4_mutable_mark_activation_seeds_book_and_retained_bytes_once() {
    let mut session = session();
    session.ingest(&sni(1, "x.example", 443));
    assert!(!session.projection_active());
    let encoded = serde_json::to_vec(&session.snapshot().entries[0])
        .unwrap()
        .len() as u64;
    let imports_before = announcement::counters::COLD_IMPORT_ATTEMPTS.get();
    let (result, event) = session.apply_session_ignore(&ign("x.example"), &rec_id(3), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    assert!(event.is_some());
    assert!(session.projection_active());
    assert_eq!(session.retained_encoded_bytes, Some(encoded));
    let imports_after = announcement::counters::COLD_IMPORT_ATTEMPTS.get();
    let (result, _) = session.apply_session_ignore(&ign("y.example"), &rec_id(4), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    assert_eq!(session.retained_encoded_bytes, Some(encoded));
    assert_eq!(
        announcement::counters::COLD_IMPORT_ATTEMPTS.get(),
        imports_after,
        "a second ignore does not re-import"
    );
    let _ = imports_before;
    let removed = session.remove_session_ignore(&ign("x.example"), &rec_id(5));
    assert!(matches!(
        removed,
        crate::ignores::SessionUnignoreResult::Removed { .. }
    ));
    assert!(session.projection_active());
    assert!(session.book().unwrap().ignore_floors.contains_key(&(
        announcement::Surface::Desktop,
        session.snapshot().entries[0].id.clone()
    )));
}

#[test]
fn a6_unignore_does_not_resurrect_cancelled_attempts_and_next_attempt_is_owed() {
    use announcement::{AttemptState, ExcludeReason, QuietReason, RowPresentation, Surface};
    let mut session = session();
    session.ingest(&sni(1, "x.example", 443));
    let id = session.snapshot().entries[0].id.clone();
    session.apply_session_ignore(&ign("x.example"), &rec_id(1), None);
    assert!(matches!(
        session
            .surface_presentation(Surface::Desktop, &id)
            .unwrap()
            .presentation,
        RowPresentation::Quiet {
            reason: QuietReason::Ignored,
            ..
        }
    ));
    let removed = session.remove_session_ignore(&ign("x.example"), &rec_id(2));
    assert!(matches!(
        removed,
        crate::ignores::SessionUnignoreResult::Removed { .. }
    ));
    session.ingest(&sni(2, "x.example", 443));
    let book = session.book().unwrap();
    assert!(matches!(
        book.states.get(&(Surface::Desktop, id.clone(), Ordinal(1))),
        Some(AttemptState::Excluded {
            reason: ExcludeReason::Ignore
        })
    ));
    assert!(matches!(
        book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
        Some(AttemptState::Owed { .. })
    ));
    let presentation = &session
        .surface_presentation(Surface::Desktop, &id)
        .unwrap()
        .presentation;
    let RowPresentation::Presented(presented) = presentation else {
        panic!("new attempt after unignore is presented: {presentation:?}");
    };
    assert_eq!(presented.row.count, 1);
    assert_eq!(presented.witness_ordinal, Ordinal(2));
    assert_eq!(session.raw_entry_by_id(&id).unwrap().count, 2);
}

#[test]
fn a8_session_ignore_never_changes_raw_ignored_mark_or_log_bytes() {
    let mut session = session();
    session.ingest(&sni(1, "x.example", 443));
    let before = serde_json::to_vec(&session.snapshot()).unwrap();
    let rev_before = session.snapshot().rev;
    let (result, _) = session.apply_session_ignore(&ign("x.example"), &rec_id(1), None);
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    let after = serde_json::to_vec(&session.snapshot()).unwrap();
    assert_eq!(before, after);
    assert_eq!(session.snapshot().rev, rev_before);
    assert!(session.snapshot().entries[0].ignored.is_none());
}

#[test]
fn a9_mixed_http_first_later_sni_row_excludes_only_name_lane() {
    use announcement::{AttemptState, ExcludeReason, RowPresentation, Surface};
    let mut session = session();
    session.ingest(&refusal(
        1,
        RefusalSite::HttpAuthority,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.7",
        Some(443),
        Some("x.example"),
        NameSource::HttpHost,
        2,
    ));
    session.ingest(&sni(2, "x.example", 443));
    assert_eq!(session.snapshot().entries.len(), 1);
    let id = session.snapshot().entries[0].id.clone();
    assert_eq!(
        session
            .ignorable_name_for_row(&id, &ign("x.example"))
            .unwrap()
            .as_str(),
        "x.example"
    );
    let (result, _) = session.apply_session_ignore(&ign("x.example"), &rec_id(1), Some(&id));
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    let book = session.book().unwrap();
    assert!(matches!(
        book.states.get(&(Surface::Desktop, id.clone(), Ordinal(1))),
        Some(AttemptState::Owed { .. })
    ));
    assert!(matches!(
        book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
        Some(AttemptState::Excluded {
            reason: ExcludeReason::Ignore
        })
    ));
    let presentation = &session
        .surface_presentation(Surface::Desktop, &id)
        .unwrap()
        .presentation;
    let RowPresentation::Presented(presented) = presentation else {
        panic!("plain HTTP survives as announced: {presentation:?}");
    };
    assert_eq!(presented.row.count, 1);
    assert_eq!(presented.witness_ordinal, Ordinal(1));
    session.remove_session_ignore(&ign("x.example"), &rec_id(2));
    session.ingest(&sni(3, "x.example", 443));
    let book = session.book().unwrap();
    assert!(matches!(
        book.states.get(&(Surface::Desktop, id.clone(), Ordinal(2))),
        Some(AttemptState::Excluded {
            reason: ExcludeReason::Ignore
        })
    ));
    assert!(matches!(
        book.states.get(&(Surface::Desktop, id.clone(), Ordinal(1))),
        Some(AttemptState::Owed { .. })
    ));
    assert!(matches!(
        book.states.get(&(Surface::Desktop, id.clone(), Ordinal(3))),
        Some(AttemptState::Owed { .. })
    ));
}

#[test]
fn a12_session_ignore_does_not_touch_declared_set_or_raw_ignored_count() {
    let mut session = session_with_ignores(&[("x.example", "build")]);
    session.ingest(&sni(1, "x.example", 443));
    let id = session.snapshot().entries[0].id.clone();
    let mark_before = session.raw_entry_by_id(&id).unwrap().ignored.clone();
    assert_eq!(mark_before.as_ref().unwrap().tool, "build");
    let (result, event) = session.apply_session_ignore(&ign("x.example"), &rec_id(1), Some(&id));
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Declared { ref tool, ref source, .. }
            if tool == "build" && source == "built-in"
    ));
    assert!(event.is_none());
    assert!(!session.session_ignores().ever_entered());
    let mark_after = session.raw_entry_by_id(&id).unwrap().ignored.clone();
    assert_eq!(mark_before, mark_after);
    let removed = session.remove_session_ignore(&ign("x.example"), &rec_id(2));
    assert!(matches!(
        removed,
        crate::ignores::SessionUnignoreResult::Declared { .. }
    ));
    assert!(!session.session_ignores().ever_entered());
}

#[test]
fn a13_plain_http_only_resumed_fallback_and_overflow_policy() {
    let http = refusal(
        1,
        RefusalSite::HttpAuthority,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "198.51.100.7",
        Some(443),
        Some("x.example"),
        NameSource::HttpHost,
        2,
    );
    let mut live = session();
    live.ingest(&http);
    let id = live.snapshot().entries[0].id.clone();
    let (result, event) = live.apply_session_ignore(&ign("x.example"), &rec_id(1), Some(&id));
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::NotIgnorable { .. }
    ));
    assert!(event.is_none());
    assert!(!live.projection_active());
    assert_eq!(live.snapshot().entries[0].ignored, None);

    // Resumed/cold row with no attempt history uses row facts and rejects plain HTTP.
    let resumed = SessionRefusals::resume(live.snapshot());
    assert!(
        resumed
            .ignorable_name_for_row(&id, &ign("x.example"))
            .is_err()
    );

    // Overflowed row: the eligible Name-lane 65th record may be the dropped one,
    // so the row's destination name is accepted while another name is not.
    let mut overflowed = session();
    for offset in 1..=65 {
        overflowed.ingest(&refusal(
            offset,
            RefusalSite::HttpAuthority,
            RefusalLayer::Tenant,
            Protocol::Tcp,
            "198.51.100.7",
            Some(443),
            Some("x.example"),
            NameSource::HttpHost,
            2,
        ));
    }
    let oid = overflowed.snapshot().entries[0].id.clone();
    assert!(overflowed.attempts().get(&oid).unwrap().overflow);
    assert!(
        overflowed
            .ignorable_name_for_row(&oid, &ign("x.example"))
            .is_ok()
    );
    assert!(
        overflowed
            .ignorable_name_for_row(&oid, &ign("y.example"))
            .is_err()
    );
}
