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

        ..Default::default()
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

/// A record name whose unmarked row, on `port`, encodes to `target` bytes.
fn name_for_encoded_size(port: u16, target: usize) -> String {
    name_for_encoded_size_at(port, target, 1)
}

fn encoded_unmarked_host_row_at(port: u16, len: usize, seq: u64) -> usize {
    let mut session = self::session();
    session.ingest_seq = seq.saturating_sub(1);
    session.ingest(&sni(1, &"n".repeat(len), port));
    serde_json::to_vec(&session.snapshot().entries[0])
        .unwrap()
        .len()
}

fn name_for_encoded_size_at(port: u16, target: usize, seq: u64) -> String {
    let slope =
        encoded_unmarked_host_row_at(port, 301, seq) - encoded_unmarked_host_row_at(port, 300, seq);
    let base = encoded_unmarked_host_row_at(port, 300, seq) - 300 * slope;
    let len = (target - base) / slope;
    if target <= MAX_ENCODED_ENTRY_BYTES {
        assert_eq!(
            encoded_unmarked_host_row_at(port, len, seq),
            target,
            "the fixture name must encode to exactly {target} bytes"
        );
    }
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
        let seq = index as u64 + 1;
        session.ingest(&sni(1, &name_for_encoded_size_at(port, bound, seq), port));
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
    let next_seq = session.ingest_seq + 1;
    session.ingest(&sni(
        1,
        &name_for_encoded_size_at(900, counterfactual, next_seq),
        900,
    ));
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
    let next_seq = session.ingest_seq + 1;
    session.ingest(&sni(1, &name_for_encoded_size_at(901, over, next_seq), 901));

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
        matches!(ingested, Ingested::Announced { .. }),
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

#[test]
fn mixed_http_and_ignored_sni_keeps_http_facts_and_counts() {
    let mut session = session();
    let http = refusal(
        1,
        RefusalSite::HttpAuthority,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.10",
        Some(443),
        Some("api.example.com"),
        NameSource::HttpHost,
        1,
    );
    let sni = refusal(
        2,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.10",
        Some(443),
        Some("api.example.com"),
        NameSource::Sni,
        1,
    );
    let (_, first) = session.ingest_attempt(&http).expect("http");
    assert!(matches!(first, Ingested::Announced { seq: 1, .. }));
    let (_, second) = session.ingest_attempt(&sni).expect("sni");
    assert!(matches!(
        second,
        Ingested::Announced {
            seq: 2,
            canonical: Some(_),
            ..
        }
    ));
    let snapshot = session.snapshot();
    let entry = &snapshot.entries[0];
    let cutoffs = snapshot.ignore_cutoffs.clone();
    let before = entry.announced_view(&cutoffs).expect("announced");
    assert_eq!(before.facts.site, "tls-sni");
    assert_eq!(before.facts.seq, 2);
    assert_eq!(before.announced_count, 2);

    let name = crate::ignores::IgnoredName::parse("api.example.com").unwrap();
    let record_id = crate::ignores::RecordId::generate();
    let (result, update) = session.apply_session_ignore(&name, &record_id, Some(&entry.id));
    assert!(matches!(
        result,
        crate::ignores::SessionIgnoreResult::Applied { .. }
    ));
    assert_eq!(
        update.expect("update").ignore_cutoff,
        Some((name.clone(), 2))
    );
    let snapshot = session.snapshot();
    let entry = &snapshot.entries[0];
    let after_ignore = entry
        .announced_view(&snapshot.ignore_cutoffs)
        .expect("http survives");
    assert_eq!(after_ignore.facts.site, "http-authority");
    assert_eq!(after_ignore.facts.seq, 1);
    assert_eq!(after_ignore.announced_count, 1);
    assert!(after_ignore.ignorable_name.is_none());

    let sni_again = refusal(
        3,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.10",
        Some(443),
        Some("api.example.com"),
        NameSource::Sni,
        1,
    );
    let (_, ignored) = session.ingest_attempt(&sni_again).expect("ignored sni");
    assert_eq!(ignored, Ingested::Quiet);
    let snapshot = session.snapshot();
    let entry = &snapshot.entries[0];
    assert_eq!(
        entry
            .ignored
            .as_ref()
            .map(|mark| (mark.tool.as_str(), mark.count)),
        Some(("session", 1))
    );
    let still_http = entry
        .announced_view(&snapshot.ignore_cutoffs)
        .expect("http still survives");
    assert_eq!(still_http.facts.site, "http-authority");
    assert_eq!(still_http.announced_count, 1);

    let removal = crate::ignores::RecordId::generate();
    let (removed, update) = session.apply_session_unignore(&name, &removal);
    assert!(matches!(
        removed,
        crate::ignores::SessionUnignoreResult::Removed { .. }
    ));
    assert!(update.is_some());
    let snapshot = session.snapshot();
    assert_eq!(snapshot.ignore_cutoffs.get(&name), Some(&2));
    let entry = &snapshot.entries[0];
    assert_eq!(
        entry
            .announced_view(&snapshot.ignore_cutoffs)
            .expect("http still survives")
            .facts
            .site,
        "http-authority"
    );

    let sni_after = refusal(
        4,
        RefusalSite::TlsSni,
        RefusalLayer::Tenant,
        Protocol::Tcp,
        "203.0.113.10",
        Some(443),
        Some("api.example.com"),
        NameSource::Sni,
        1,
    );
    let (_, announced) = session.ingest_attempt(&sni_after).expect("new sni");
    assert!(matches!(announced, Ingested::Announced { seq: 4, .. }));
    let snapshot = session.snapshot();
    let view = snapshot.entries[0]
        .announced_view(&snapshot.ignore_cutoffs)
        .expect("new sni survives");
    assert_eq!(view.facts.site, "tls-sni");
    assert_eq!(view.facts.seq, 4);
    assert_eq!(view.announced_count, 2);
    assert!(view.ignorable_name.is_some());
}

#[test]
fn snapshot_cutoff_map_rejects_overflow_and_noncanonical_names() {
    let snapshot = session().snapshot();
    let mut value = serde_json::to_value(&snapshot).unwrap();
    let mut map = serde_json::Map::new();
    for index in 0..=crate::ignores::MAX_SESSION_IGNORES {
        map.insert(format!("n{index}.example"), serde_json::Value::from(1u64));
    }
    value["ignore_cutoffs"] = serde_json::Value::Object(map);
    assert!(serde_json::from_value::<SessionSnapshot>(value).is_err());

    let mut value = serde_json::to_value(&snapshot).unwrap();
    let mut map = serde_json::Map::new();
    map.insert("UPPER.example".to_owned(), serde_json::Value::from(1u64));
    value["ignore_cutoffs"] = serde_json::Value::Object(map);
    assert!(serde_json::from_value::<SessionSnapshot>(value).is_err());

    let mut value = serde_json::to_value(&snapshot).unwrap();
    let mut map = serde_json::Map::new();
    for index in 0..crate::ignores::MAX_SESSION_IGNORES {
        map.insert(
            format!("n{index}.example"),
            serde_json::Value::from(index as u64),
        );
    }
    value["ignore_cutoffs"] = serde_json::Value::Object(map);
    assert!(serde_json::from_value::<SessionSnapshot>(value).is_ok());
}
