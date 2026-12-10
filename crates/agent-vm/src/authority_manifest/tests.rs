//! The shared read's own mechanics: the two version probes, the policy table
//! that turns a probe into a verdict, the `nlink == 0` retry, the retry budget,
//! and the shared clauses. Each store's *mapping* of these verdicts into its own
//! wording is tested in that store.

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;

use super::*;

/// `prefix` with its one `"v"` key spelling replaced by `"version"`, byte for
/// byte, so the invalid-UTF-8 case survives the rename.
fn rename_key(prefix: &[u8]) -> Vec<u8> {
    let Some(at) = prefix.windows(3).position(|window| window == b"\"v\"") else {
        return prefix.to_vec();
    };
    let mut renamed = prefix[..at].to_vec();
    renamed.extend_from_slice(b"\"version\"");
    renamed.extend_from_slice(&prefix[at + 3..]);
    renamed
}

/// The probe itself, row for row: a valid leading integer is `Known`, a value
/// the schema could not hold is `Malformed`, and anything the prefix cannot
/// prove is `Undecided` — never a guess from partial digits.
///
/// Run with the allowances key and again with the GitHub key, because the probe
/// is the one function both stores call and a key it forgot to strip would only
/// show up in one of them.
#[test]
fn leading_version_is_a_proof_or_nothing() {
    let cases: Vec<(&[u8], VersionProbe)> = vec![
        (br#"{"v":2,"records":[]}"#, VersionProbe::Known(2)),
        (br#"{"v":2}"#, VersionProbe::Known(2)),
        (br#"{"v":2 }"#, VersionProbe::Known(2)),
        (br#"{"v":0}"#, VersionProbe::Known(0)),
        (br#"  {  "v"  :  10  ,  "#, VersionProbe::Known(10)),
        // Malformed: not this schema's version.
        (br#"{"v":2.5}"#, VersionProbe::Malformed),
        (br#"{"v":2abc}"#, VersionProbe::Malformed),
        (br#"{"v":02}"#, VersionProbe::Malformed),
        (br#"{"v":-1}"#, VersionProbe::Malformed),
        (br#"{"v":20000000000}"#, VersionProbe::Malformed),
        // Undecided: the prefix proves nothing.
        (br#"{"v":2"#, VersionProbe::Undecided),
        (br#"{"v":"#, VersionProbe::Undecided),
        (br#"{"v"#, VersionProbe::Undecided),
        (br#"{"records":[],"v":2}"#, VersionProbe::Undecided),
        (br#"["v"]"#, VersionProbe::Undecided),
        // A byte where a delimiter must be: not JSON at all, so the bounded
        // path would call the same file undecodable.
        (b"{\"v\":2\xff", VersionProbe::Malformed),
    ];
    for (prefix, expected) in &cases {
        assert_eq!(leading_version(prefix, KEY_V), *expected, "{prefix:?}");
        // The same bytes under the GitHub key: the key is the only difference.
        let renamed = rename_key(prefix);
        assert_eq!(
            leading_version(&renamed, KEY_VERSION),
            *expected,
            "{renamed:?}"
        );
    }
}

/// The pin store's loose window: the first `"v"` anywhere, then `:` and digits.
/// It stays loose so a manifest it calls newer is never removable damage (#863
/// C9).
#[test]
fn the_window_probe_reads_the_first_v_anywhere_in_utf8() {
    assert_eq!(leading_version_in_window(br#"{"x":0,"v":3,"#), Some(3));
    assert_eq!(leading_version_in_window(br#"{"v":2}"#), Some(2));
    // A window cut inside a UTF-8 sequence proves nothing.
    assert_eq!(leading_version_in_window(b"{\"v\":2}\xff\xfe"), None);
    assert_eq!(leading_version_in_window(br#"{"x":0,"version":3}"#), None);
}

/// A regular file larger than `max_bytes` holding `bytes`, opened the way every
/// store opens its manifest.
fn opened_oversized(dir: &std::path::Path, head: &str, max_bytes: u64) -> OpenedRegularFile {
    let mut bytes = head.as_bytes().to_vec();
    bytes.resize(usize::try_from(max_bytes).unwrap() + 1, b' ');
    let path = dir.join("manifest.json");
    std::fs::write(&path, &bytes).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let opened = crate::host_paths::open_regular_no_follow_checkpointed(&path, || {})
        .unwrap()
        .expect("a regular file");
    assert!(opened.facts().size > max_bytes);
    opened
}

fn strict_policy(probe: Probe) -> ManifestPolicy {
    ManifestPolicy {
        max_bytes: 64,
        probe,
        versions: 1..=1,
        growth: Growth::Damaged,
        unreadable: error_line,
    }
}

/// The policy table: each probe shape and each probe outcome, through
/// `classify_opened`, with no store decoder in the way.
#[test]
fn oversized_policy_table() {
    let root = tempfile::tempdir().unwrap();
    let euid = crate::host_paths::current_euid();
    let trusted = || {
        Ok(DirFacts {
            is_dir: true,
            uid: euid,
            mode: 0o700,
        })
    };
    let classify = |policy: &ManifestPolicy, head: &str| {
        let opened = opened_oversized(root.path(), head, policy.max_bytes);
        match classify_opened(opened, trusted, euid, policy) {
            Attempt::Done(Ok(Measured::OversizedNewer { v })) => format!("newer {v}"),
            Attempt::Done(Ok(Measured::Bytes { .. })) => "read".to_owned(),
            Attempt::Done(Err(ManifestProblem::Damaged(ManifestDamage::OlderVersion(v)))) => {
                format!("older {v}")
            }
            Attempt::Done(Err(ManifestProblem::Damaged(ManifestDamage::TooLarge))) => {
                "too large".to_owned()
            }
            Attempt::Done(Err(ManifestProblem::Damaged(ManifestDamage::Undecodable))) => {
                "undecodable".to_owned()
            }
            Attempt::Done(Err(ManifestProblem::Untrusted(refusal))) => {
                format!("untrusted {refusal:?}")
            }
            Attempt::Done(Err(ManifestProblem::Unreadable(error))) => format!("unreadable {error}"),
            Attempt::Retry => "retry".to_owned(),
        }
    };
    let strict = strict_policy(Probe::Strict { key: KEY_VERSION });
    // Above the build's version: newest wins, and it is not damage.
    assert_eq!(classify(&strict, r#"{"version":2}"#), "newer 2");
    // Older than the build's: damage, and named by version.
    assert_eq!(classify(&strict, r#"{"version":0,"#), "older 0");
    // Inside the readable range, and a size the build will not read.
    assert_eq!(classify(&strict, r#"{"version":1,"#), "too large");
    // Not this schema's version field at all.
    assert_eq!(classify(&strict, r#"{"version":"x"#), "undecodable");
    // The prefix ends before the key: undecided is damage by size.
    assert_eq!(classify(&strict, r#"{"x":0,"#), "too large");
    // The window probe reads a `"v"` anywhere in the window.
    let window = ManifestPolicy {
        versions: 1..=2,
        ..strict_policy(Probe::PinsWindow)
    };
    assert_eq!(classify(&window, r#"{"x":0,"v":3,"#), "newer 3");
    assert_eq!(classify(&window, r#"{"x":0,"v":2,"#), "too large");
    assert_eq!(classify(&window, r#"{"x":0,"v":1,"#), "too large");
    assert_eq!(classify(&window, r#"{"x":0,"v":0,"#), "older 0");
    // The strict probe would not find that `"v"` at all: the two probes differ.
    assert_eq!(classify(&strict, r#"{"x":0,"v":3,"#), "too large");
}

/// An unlinked descriptor is a rename, and it is decided before the directory is
/// measured: the closure that would measure it panics if it runs.
#[test]
fn an_unlinked_descriptor_is_retried_before_its_directory_is_measured() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("manifest.json");
    std::fs::write(&path, br#"{"version":1}"#).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // The `after_open` seam is exactly the rename race AC7 describes: the name is
    // gone by the time the descriptor is measured.
    let opened = crate::host_paths::open_regular_no_follow_checkpointed(&path, || {
        std::fs::remove_file(&path).unwrap();
    })
    .unwrap()
    .expect("a regular file");
    assert_eq!(opened.facts().nlink, 0);
    let policy = ManifestPolicy {
        max_bytes: 64,
        probe: Probe::Strict { key: KEY_VERSION },
        versions: 1..=1,
        growth: Growth::Damaged,
        unreadable: error_line,
    };
    let outcome = classify_opened(
        opened,
        || panic!("an unlinked descriptor is retried before its directory is measured"),
        crate::host_paths::current_euid(),
        &policy,
    );
    assert!(matches!(outcome, Attempt::Retry));
}

/// The budget is the whole retry policy: three opens, then "unsettled".
#[test]
fn read_settled_gives_up_after_three_retries() {
    let mut attempts = 0;
    let settled: Option<()> = read_settled(|| {
        attempts += 1;
        Attempt::Retry
    });
    assert!(settled.is_none());
    assert_eq!(attempts, READ_ATTEMPTS, "exactly three opens in all");
}

/// One sentence per refusal, so a new verdict fails to compile until it has one.
#[test]
fn refusal_clause_names_every_refusal() {
    for (refusal, clause) in [
        (AuthorityRefusal::FileOwner, "is owned by another user"),
        (
            AuthorityRefusal::FileWritable,
            "is group- or other-writable",
        ),
        (AuthorityRefusal::FileLinks(3), "has 3 hard links"),
        (AuthorityRefusal::ThroughSymlink, "is a symbolic link"),
        (
            AuthorityRefusal::DirOwner,
            "is in a directory owned by another user",
        ),
        (
            AuthorityRefusal::DirWritable,
            "is in a group- or other-writable directory",
        ),
        (AuthorityRefusal::DirNotDirectory, "is not in a directory"),
    ] {
        assert_eq!(refusal_clause(&refusal), clause);
    }
}

/// A file that grew past its bound after it was measured is reported by the
/// store's growth policy, and the two policies differ by design.
#[test]
fn growth_after_the_measurement_follows_the_store_policy() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("manifest.json");
    std::fs::write(&path, b"{}").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    // Both descriptors are opened before the growth: the measurement is the
    // open-time size, and only the read can notice the file outgrew its bound.
    let damaged_opened = crate::host_paths::open_regular_no_follow_checkpointed(&path, || {})
        .unwrap()
        .expect("a regular file");
    let unreadable_opened = crate::host_paths::open_regular_no_follow_checkpointed(&path, || {})
        .unwrap()
        .expect("a regular file");
    let mut grow = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    grow.write_all(&[b' '; 129]).unwrap();
    let euid = crate::host_paths::current_euid();
    let dir = || {
        Ok(DirFacts {
            is_dir: true,
            uid: euid,
            mode: 0o700,
        })
    };
    let policy = |growth| ManifestPolicy {
        max_bytes: 128,
        probe: Probe::Strict { key: KEY_V },
        versions: 1..=1,
        growth,
        unreadable: error_line,
    };
    assert!(matches!(
        classify_opened(damaged_opened, dir, euid, &policy(Growth::Damaged)),
        Attempt::Done(Err(ManifestProblem::Damaged(ManifestDamage::TooLarge)))
    ));
    assert!(matches!(
        classify_opened(unreadable_opened, dir, euid, &policy(Growth::Unreadable)),
        Attempt::Done(Err(ManifestProblem::Unreadable(_)))
    ));
}

/// The order `classify_opened` fixes for every store: the directory is measured
/// before trust is decided, and trust before version and size. The fixture is
/// both group-writable and newer than this build reads, so each fault carries
/// the later ones too and a reordering changes the verdict.
#[test]
fn the_directory_is_measured_before_trust_and_trust_before_version() {
    let root = tempfile::tempdir().unwrap();
    let euid = crate::host_paths::current_euid();
    let policy = strict_policy(Probe::Strict { key: KEY_VERSION });
    let path = root.path().join("manifest.json");
    let mut bytes = br#"{"version":2}"#.to_vec();
    bytes.resize(usize::try_from(policy.max_bytes).unwrap() + 1, b' ');
    let open = || {
        std::fs::write(&path, &bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        crate::host_paths::open_regular_no_follow_checkpointed(&path, || {})
            .unwrap()
            .expect("a regular file")
    };
    let trusted = || {
        Ok(DirFacts {
            is_dir: true,
            uid: euid,
            mode: 0o700,
        })
    };

    // A directory this read cannot measure is `Unreadable` first: the file's own
    // faults are never reached, so they cannot change the sentence.
    match classify_opened(
        open(),
        || Err(ManifestProblem::Unreadable("x".to_owned())),
        euid,
        &policy,
    ) {
        Attempt::Done(Err(ManifestProblem::Unreadable(_))) => {}
        _ => panic!("the directory is measured before trust and version"),
    }

    // With the directory measured, trust outranks the newer version: a file the
    // owner does not control is not described as a later release's.
    match classify_opened(open(), trusted, euid, &policy) {
        Attempt::Done(Err(ManifestProblem::Untrusted(AuthorityRefusal::FileWritable))) => {}
        _ => panic!("trust is decided before version and size"),
    }
}
