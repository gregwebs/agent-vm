//! The pin store's own tests: schema, keys, the pure state machine, and the
//! descriptor-anchored store's classification, commit and recovery behaviour.
//!
//! Every fixture lives under `tempfile`; nothing here reads `$HOME`, the real
//! `~/.config/agent-vm`, or `AGENT_VM_STATE_DIR`.

use std::{
    os::unix::{
        ffi::OsStrExt as _,
        fs::{MetadataExt as _, PermissionsExt as _},
    },
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
};

use super::*;
use crate::config_authority::AuthorityRefusal;
use crate::config_pins::store::*;
use crate::project_config_writer::ConfigLockHeld;

/// The record key a source path pins, for the store APIs that take one.
fn key(path: &str) -> PinRecordKey {
    PinRecordKey::source(pin_key(path))
}

/// The record key a runtime hook path pins (#804).
fn runtime_hook_key(path: &str) -> PinRecordKey {
    PinRecordKey::runtime_hook(pin_key(path))
}

/// The bare path key, for the tests that are about `PinKey` itself.
fn pin_key(path: &str) -> PinKey {
    PinKey::for_source(Path::new(path)).unwrap()
}

fn hash(bytes: &[u8]) -> ContentHash {
    ContentHash::of(bytes)
}

struct Fixture {
    base: tempfile::TempDir,
    home: PathBuf,
    project: crate::project::ProjectDir,
}

impl Fixture {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        let base_path = base.path().canonicalize().unwrap();
        let home = base_path.join("home");
        std::fs::create_dir(&home).unwrap();
        let root = base_path.join("project");
        std::fs::create_dir(&root).unwrap();
        let project = crate::project::ProjectDir::from_path_for_tests(&root).unwrap();
        Self {
            base,
            home,
            project,
        }
    }

    fn base_path(&self) -> &Path {
        self.base.path()
    }

    fn store(&self) -> PinStore {
        PinStore::at_for_tests(&self.home, &self.project)
    }

    fn store_dir(&self) -> PathBuf {
        crate::project_config::project_dir(&self.home, &self.project)
    }

    fn create_store_dir(&self) -> PathBuf {
        let dir = self.store_dir();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn observe(&self) -> ObservedStore {
        self.store().observe().unwrap()
    }

    /// This project's `config.lock`, held: the proof `mark_removal`/`finish_removal`
    /// require (ADR-0078 D7).
    fn hold_config_lock(&self) -> ConfigLockHeld {
        crate::project_config_writer::ProjectConfigStore::for_project(&self.home, &self.project)
            .hold_config_lock_for_tests()
    }

    fn commit(&self, path: &str, body: &[u8], now_ms: i64) -> CommitOutcome {
        let observed = self.observe();
        self.commit_observed(&observed, path, body, now_ms)
    }

    fn commit_observed(
        &self,
        observed: &ObservedStore,
        path: &str,
        body: &[u8],
        now_ms: i64,
    ) -> CommitOutcome {
        let batch = CommitBatch {
            approve: vec![ApprovalCandidate {
                key: key(path),
                hash: hash(body),
                bytes: body.to_vec(),
                activate: true,
            }],
            activate: Vec::new(),
            witness: Vec::new(),
            retained_keys: vec![key(path)],
        };
        self.store().update(observed, &batch, now_ms).unwrap()
    }

    fn pins_path(&self) -> PathBuf {
        self.store_dir().join(PINS_FILE)
    }

    fn lock_path(&self) -> PathBuf {
        self.store_dir().join(LOCK_FILE)
    }

    fn snapshot_path(&self, generation: LiveGeneration, bytes: &[u8]) -> PathBuf {
        self.store_dir()
            .join(snapshot_name(generation.store_id, &hash(bytes)))
    }

    fn write_lock_record(&self, header: &LockHeader) {
        std::fs::write(self.lock_path(), encode_lock_header(header)).unwrap();
        std::fs::set_permissions(self.lock_path(), std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn dotconfig(&self) -> PathBuf {
        self.home.join(".config")
    }

    fn agent_vm(&self) -> PathBuf {
        self.projects().parent().unwrap().to_path_buf()
    }

    fn projects(&self) -> PathBuf {
        crate::project_config::projects_dir(&self.home)
    }

    fn config_path(&self) -> PathBuf {
        crate::project_config::path(&self.home, &self.project)
    }

    fn mkdir(&self, path: &Path, mode: u32) {
        std::fs::create_dir_all(path).unwrap();
        self.chmod(path, mode);
    }

    fn chmod(&self, path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `$HOME/.config/agent-vm/projects` at `0700`, and nothing in it.
    fn route_only(&self) {
        self.mkdir(&self.dotconfig(), 0o700);
        self.mkdir(&self.agent_vm(), 0o700);
        self.mkdir(&self.projects(), 0o700);
    }

    /// The whole route with an empty store at `store_mode`.
    fn store_only(&self, store_mode: u32) {
        self.route_only();
        self.mkdir(&self.store_dir(), store_mode);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // A `0o100`/`0o300` level cannot be listed, so restore every level of the
        // route before the tempdir removes itself.
        for level in [
            &self.home,
            &self.dotconfig(),
            &self.agent_vm(),
            &self.projects(),
            &self.store_dir(),
        ] {
            let _ = std::fs::set_permissions(level, std::fs::Permissions::from_mode(0o700));
        }
    }
}

// ---- V1/V2: digests ----

#[test]
fn content_hashes_match_independent_shasum_literals() {
    // `printf %s "" | shasum -a 256`, and the same for "foo\n"/"bar\n".
    assert_eq!(
        hash(b"").hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hash(b"foo\n").hex(),
        "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"
    );
    assert_eq!(
        hash(b"bar\n").hex(),
        "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730"
    );
    assert_eq!(
        hash(b"foo\n").to_string(),
        "sha256:b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c"
    );
}

#[test]
fn digest_and_store_id_spellings_are_exact() {
    let good = "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c";
    assert_eq!(ContentHash::parse_hex(good), Some(hash(b"foo\n")));
    assert_eq!(
        ContentHash::parse_prefixed(&format!("sha256:{good}")),
        Some(hash(b"foo\n"))
    );
    for bad in [
        "B5BB9D8014A0F9B1D61E21E796D78DCCDF1352F23CD32812F4850B878AE4944C".to_owned(),
        good[..63].to_owned(),
        format!("{good}0"),
        good.replace('b', "g"),
        String::new(),
    ] {
        assert_eq!(ContentHash::parse_hex(&bad), None, "{bad}");
    }
    assert_eq!(ContentHash::parse_prefixed(&format!("SHA256:{good}")), None);

    let id = "0123456789abcdef0123456789abcdef";
    assert!(StoreId::parse_hex(id).is_some());
    assert_eq!(StoreId::parse_hex(&id.to_ascii_uppercase()), None);
    assert_eq!(StoreId::parse_hex(&id[..31]), None);
    assert_eq!(StoreId::parse_hex(&format!("{id}0")), None);
}

// ---- V3: keys ----

#[test]
fn pin_keys_normalize_once_and_compare_raw_spellings() {
    let normalized = PinKey::for_source(Path::new("/a//b/./c.toml")).unwrap();
    assert_eq!(normalized.as_str(), "/a/b/c.toml");
    assert_eq!(normalized.as_path(), Path::new("/a/b/c.toml"));
    // `..` is kept: the OS resolves it through the symlink the user named.
    assert_eq!(
        PinKey::for_source(Path::new("/a/b/../c.toml"))
            .unwrap()
            .as_str(),
        "/a/b/../c.toml"
    );
    for refused in ["a/b.toml", "/a/b/", "/a/b/.", "/a/b/..", "/", ""] {
        assert!(PinKey::for_source(Path::new(refused)).is_err(), "{refused}");
    }
    // Non-UTF-8 is refused before any path comparison can happen.
    assert_eq!(
        PinKey::for_source(Path::new(std::ffi::OsStr::from_bytes(b"/a/\xff"))).unwrap_err(),
        KeyRefusal::NotUtf8
    );
    assert_eq!(
        PinKey::for_source(Path::new(&format!("/{}", "a".repeat(4096)))).unwrap_err(),
        KeyRefusal::TooLong
    );
    assert_eq!(
        PinKey::for_source(Path::new("/a/\u{7}b")).unwrap_err(),
        KeyRefusal::Control
    );

    // A stored spelling must already be its own normal form: `Path` equality
    // would hide `//` and `/./`, so the raw string is what is compared.
    assert!(PinKey::from_stored("/a/b").is_ok());
    assert!(PinKey::from_stored("/a//b").is_err());
    assert!(PinKey::from_stored("/a/./b").is_err());
    assert!(PinKey::from_stored("/a/b/").is_err());
}

#[test]
fn snapshot_names_are_case_insensitive_and_generation_bound() {
    let id = StoreId::parse_hex("0123456789abcdef0123456789abcdef").unwrap();
    let digest = hash(b"foo\n");
    let name = snapshot_name(id, &digest);
    assert_eq!(
        name,
        "pin-0123456789abcdef0123456789abcdef-b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c.toml"
    );
    assert!(is_snapshot_name(std::ffi::OsStr::new(&name)));
    assert!(is_snapshot_name(std::ffi::OsStr::new(
        &name.to_ascii_uppercase()
    )));
    for not in [
        "pins.json".to_owned(),
        "pins.lock".to_owned(),
        "pin-XYZ.toml".to_owned(),
        "pin-0123-b5bb.toml".to_owned(),
        format!("{name}.extra"),
        format!(".{name}"),
    ] {
        assert!(!is_snapshot_name(std::ffi::OsStr::new(&not)), "{not}");
    }
}

// ---- V4: manifest decoding ----

fn valid_manifest_json(id: &str, epoch: u64, sources: &str) -> String {
    format!(r#"{{"v":1,"store_id":"{id}","reset_epoch":{epoch},"sources":[{sources}]}}"#)
}

const ID: &str = "0123456789abcdef0123456789abcdef";
const H1: &str = "b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c";
const H2: &str = "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730";

fn one_source(path: &str, active: &str, approved: &str) -> String {
    format!(r#"{{"path":"{path}","active":"{active}","approved":[{approved}]}}"#)
}

fn hash_of(hex: &str) -> ContentHash {
    ContentHash::parse_hex(hex).unwrap()
}

fn approval(digest: &str, approved_ms: i64, active_ms: i64) -> String {
    format!(r#"{{"sha256":"{digest}","approved_ms":{approved_ms},"active_ms":{active_ms}}}"#)
}

fn decode_error(text: &str) -> DecodeFailure {
    Current::decode(text.as_bytes()).unwrap_err()
}

#[test]
fn manifest_decode_enforces_the_schema_and_the_store_bound() {
    let good = valid_manifest_json(ID, 1, &one_source("/w/a.toml", H1, &approval(H1, 1, 2)));
    let current = Current::decode(good.as_bytes()).unwrap();
    assert_eq!(current.generation().reset_epoch, 1);
    assert!(current.is_approved(&key("/w/a.toml"), &hash(b"foo\n")));
    assert_eq!(
        current.records().keys().next().unwrap().purpose(),
        PinPurpose::Source,
        "every v1 record is a source"
    );

    // Dispatch is on `v` alone: v4 is newer, v0 is older, and a v1 payload
    // read as v2 or v3 is damage rather than a silent retry.
    assert_eq!(
        decode_error(
            &valid_manifest_json(ID, 1, &one_source("/w/a.toml", H1, &approval(H1, 1, 2)))
                .replace("\"v\":1", "\"v\":4")
        ),
        DecodeFailure::Newer { v: 4 }
    );
    assert_eq!(
        decode_error(
            &valid_manifest_json(ID, 1, &one_source("/w/a.toml", H1, &approval(H1, 1, 2)))
                .replace("\"v\":1", "\"v\":0")
        ),
        DecodeFailure::OlderVersion(0)
    );
    assert_eq!(
        decode_error(
            &valid_manifest_json(ID, 1, &one_source("/w/a.toml", H1, &approval(H1, 1, 2)))
                .replace("\"v\":1", "\"v\":2")
        ),
        DecodeFailure::Undecodable,
        "a v1 payload is not a v2 store"
    );
    assert_eq!(
        decode_error(
            &valid_manifest_json(ID, 1, &one_source("/w/a.toml", H1, &approval(H1, 1, 2)))
                .replace("\"v\":1", "\"v\":3")
        ),
        DecodeFailure::Undecodable,
        "a v1 payload is not a v3 store"
    );
    assert_eq!(
        decode_error(&valid_manifest_json("nothex", 1, "")),
        DecodeFailure::Invalid("store_id is not 32 lowercase hex")
    );
    assert_eq!(
        decode_error(&valid_manifest_json(ID, 0, "")),
        DecodeFailure::Invalid("reset_epoch is zero")
    );
    assert_eq!(decode_error("{\"v\":1,"), DecodeFailure::Undecodable);
    assert_eq!(
        decode_error(
            &valid_manifest_json(ID, 1, &one_source("/w/a.toml", H1, &approval(H1, 1, 2)))
                .replace("\"v\":1", "\"v\":1,\"extra\":true")
        ),
        DecodeFailure::Undecodable
    );
    assert_eq!(
        decode_error(&format!(
            "{}{}",
            &valid_manifest_json(ID, 1, &one_source("/w/a.toml", H1, &approval(H1, 1, 2)))[..20],
            ""
        )),
        DecodeFailure::Undecodable
    );
    // Duplicate and unnormalized paths.
    assert_eq!(
        decode_error(&valid_manifest_json(
            ID,
            1,
            &format!(
                "{},{}",
                one_source("/w/a.toml", H1, &approval(H1, 1, 1)),
                one_source("/w/a.toml", H2, &approval(H2, 1, 1))
            )
        )),
        DecodeFailure::Invalid("a duplicate (purpose, path) record")
    );
    assert_eq!(
        decode_error(&valid_manifest_json(
            ID,
            1,
            &one_source("/w//a.toml", H1, &approval(H1, 1, 1))
        )),
        DecodeFailure::Invalid("a pinned path is not normalized absolute UTF-8")
    );
    // Duplicate hash, active not approved, empty approved, negative clocks.
    assert_eq!(
        decode_error(&valid_manifest_json(
            ID,
            1,
            &one_source(
                "/w/a.toml",
                H1,
                &format!("{},{}", approval(H1, 1, 1), approval(H1, 2, 2))
            )
        )),
        DecodeFailure::Invalid("a pin repeats an approved digest")
    );
    assert_eq!(
        decode_error(&valid_manifest_json(
            ID,
            1,
            &one_source("/w/a.toml", H2, &approval(H1, 1, 1))
        )),
        DecodeFailure::Invalid("a pin's active hash is not one of its approved digests")
    );
    assert_eq!(
        decode_error(&valid_manifest_json(
            ID,
            1,
            &one_source("/w/a.toml", H1, "")
        )),
        DecodeFailure::Invalid("a pin has no approved digests")
    );
    assert_eq!(
        decode_error(&valid_manifest_json(
            ID,
            1,
            &one_source("/w/a.toml", H1, &approval(H1, -1, 1))
        )),
        DecodeFailure::Invalid("an approval clock is negative")
    );
    let seventeen = (0..17)
        .map(|index| approval(&format!("{index:064x}"), 1, 1))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        decode_error(&valid_manifest_json(
            ID,
            1,
            &one_source("/w/a.toml", &format!("{:064x}", 0), &seventeen)
        )),
        DecodeFailure::Invalid("a pin has more than 16 approved digests")
    );

    // The store bound is its own number, distinct from the declaration bound.
    assert_eq!(MAX_PINNED_KEYS, 64);
    assert_eq!(crate::config_sources::MAX_DECLARED_SOURCES, 32);
    assert_ne!(MAX_PINNED_KEYS, crate::config_sources::MAX_DECLARED_SOURCES);
    let sixty_five = (0..65)
        .map(|index| one_source(&format!("/w/{index}.toml"), H1, &approval(H1, 1, 1)))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        decode_error(&valid_manifest_json(ID, 1, &sixty_five)),
        DecodeFailure::Invalid("more than 64 pinned keys")
    );
    // Exactly 64 is accepted, so the refusal is the bound and not something else.
    let sixty_four = (0..64)
        .map(|index| one_source(&format!("/w/{index}.toml"), H1, &approval(H1, 1, 1)))
        .collect::<Vec<_>>()
        .join(",");
    let current = Current::decode(valid_manifest_json(ID, 1, &sixty_four).as_bytes()).unwrap();
    assert_eq!(current.records().len(), 64);
}

// ---- U14: the one pinned-file alias grammar ----

#[test]
fn the_pin_alias_is_the_dockerfile_or_a_source_name() {
    assert_eq!(
        PinAlias::parse(PinAlias::DOCKERFILE),
        Some(PinAlias::Dockerfile)
    );
    assert_eq!(PinAlias::Dockerfile.to_string(), ":dockerfile");
    assert_eq!(
        PinAlias::parse(PinAlias::RUNTIME_HOOK),
        Some(PinAlias::RuntimeHook)
    );
    assert_eq!(PinAlias::RuntimeHook.to_string(), ":runtime-hook");
    assert_eq!(
        PinSubject::RuntimeHook.label(),
        "project runtime hook :runtime-hook"
    );
    // A source may be named `dockerfile`; that is exactly what `:dockerfile`
    // keeps apart, in parsing and in printing.
    let named = PinAlias::parse("dockerfile").expect("a source name");
    assert_eq!(named, PinAlias::Source(SourceAlias::for_test("dockerfile")));
    assert_eq!(named.to_string(), "dockerfile");
    assert_ne!(Some(&named), PinAlias::parse(PinAlias::DOCKERFILE).as_ref());
    for refused in [
        ":Dockerfile",
        ":",
        "::dockerfile",
        ":repo",
        "",
        ":dockerfile ",
    ] {
        assert_eq!(PinAlias::parse(refused), None, "{refused:?}");
    }
    // The display value separates the same two spellings and carries the key
    // for the store only.
    let source = PinSubjectDisplay::new(
        named.clone(),
        PathBuf::from("/w/dockerfile"),
        PinRecordKey::source(pin_key("/w/dockerfile")),
    );
    let dockerfile = PinSubjectDisplay::new(
        PinAlias::Dockerfile,
        PathBuf::from("/w/dockerfile"),
        PinRecordKey::dockerfile(pin_key("/w/dockerfile")),
    );
    assert_eq!(source.alias().to_string(), "dockerfile");
    assert_eq!(dockerfile.alias().to_string(), ":dockerfile");
    assert_eq!(source.escaped_path(), "/w/dockerfile");
    assert_ne!(source.key(), dockerfile.key());
    // The label a refusal prints names the kind without the store's spelling.
    assert_eq!(
        PinSubject::Dockerfile.label(),
        "project dockerfile :dockerfile"
    );
    assert_eq!(
        PinSubject::source_for_test("repo", Declaration::Entry(0), true).label(),
        "sources[0] repo"
    );
}

// ---- U26: the v2 wire, purpose separation and the v1 migration ----

fn valid_manifest_v2_json(id: &str, epoch: u64, records: &str) -> String {
    format!(r#"{{"v":2,"store_id":"{id}","reset_epoch":{epoch},"records":[{records}]}}"#)
}

fn one_record(purpose: &str, path: &str, active: &str, approved: &str) -> String {
    format!(
        r#"{{"purpose":"{purpose}","path":"{path}","active":"{active}","approved":[{approved}]}}"#
    )
}

#[test]
fn a_v2_record_is_qualified_by_its_purpose() {
    // The same lexical path pins two independent records: a source's approval
    // is never the Dockerfile's, and vice versa.
    let both = format!(
        "{},{}",
        one_record("source", "/w/Dockerfile", H1, &approval(H1, 1, 1)),
        one_record("dockerfile", "/w/Dockerfile", H2, &approval(H2, 1, 1))
    );
    let current = Current::decode(valid_manifest_v2_json(ID, 1, &both).as_bytes()).unwrap();
    let source = PinRecordKey::source(pin_key("/w/Dockerfile"));
    let dockerfile = PinRecordKey::dockerfile(pin_key("/w/Dockerfile"));
    assert!(current.is_approved(&source, &hash_of(H1)));
    assert!(!current.is_approved(&source, &hash_of(H2)));
    assert!(current.is_approved(&dockerfile, &hash_of(H2)));
    assert!(!current.is_approved(&dockerfile, &hash_of(H1)));
    assert_eq!(source.purpose(), PinPurpose::Source);
    assert_eq!(dockerfile.purpose(), PinPurpose::Dockerfile);

    // A v1 store decodes a literal `/:dockerfile/P` path as a source path and
    // never authorizes a Dockerfile record of that path.
    let legacy = valid_manifest_json(
        ID,
        1,
        &one_source("/:dockerfile/P", H1, &approval(H1, 1, 1)),
    );
    let current = Current::decode(legacy.as_bytes()).unwrap();
    assert!(current.is_approved(
        &PinRecordKey::source(PinKey::for_source(Path::new("/:dockerfile/P")).unwrap()),
        &hash_of(H1)
    ));
    assert!(!current.is_approved(
        &PinRecordKey::dockerfile(PinKey::for_source(Path::new("/:dockerfile/P")).unwrap()),
        &hash_of(H1)
    ));
}

#[test]
fn v2_rejects_an_unknown_or_missing_purpose_and_duplicate_pairs() {
    let good = one_record("source", "/w/a.toml", H1, &approval(H1, 1, 1));
    for broken in [
        good.replace("\"source\"", "\"script\""),
        good.replace("\"purpose\":\"source\",", ""),
    ] {
        assert_eq!(
            decode_error(&valid_manifest_v2_json(ID, 1, &broken)),
            DecodeFailure::Undecodable,
            "{broken}"
        );
    }
    assert_eq!(
        decode_error(&valid_manifest_v2_json(
            ID,
            1,
            &one_record("runtime_hook", "/w/a.toml", H1, &approval(H1, 1, 1))
        )),
        DecodeFailure::Undecodable,
        "a v2 manifest cannot name the v3 runtime_hook purpose"
    );
    let dockerfile = one_record("dockerfile", "/w/a.toml", H2, &approval(H2, 1, 1));
    // Both purposes of one path are legal; the same pair twice is not.
    assert!(
        Current::decode(valid_manifest_v2_json(ID, 1, &format!("{good},{dockerfile}")).as_bytes())
            .is_ok()
    );
    assert_eq!(
        decode_error(&valid_manifest_v2_json(ID, 1, &format!("{good},{good}"))),
        DecodeFailure::Invalid("a duplicate (purpose, path) record")
    );
    assert_eq!(
        decode_error(&valid_manifest_v2_json(
            ID,
            1,
            &one_record("dockerfile", "/w//a.toml", H1, &approval(H1, 1, 1))
        )),
        DecodeFailure::Invalid("a pinned path is not normalized absolute UTF-8")
    );
}

#[test]
fn the_encoder_writes_the_v3_wire_and_a_v1_store_migrates_on_first_commit() {
    let f = Fixture::new();
    f.create_store_dir();
    // A v1 store on disk, hand-written, as the last release left it: two
    // approved digests with the older one active.
    let two = format!("{},{}", approval(H1, 1, 1), approval(H2, 2, 2));
    let legacy = valid_manifest_json(ID, 1, &one_source("/w/a.toml", H1, &two));
    std::fs::write(f.pins_path(), &legacy).unwrap();
    std::fs::set_permissions(f.pins_path(), std::fs::Permissions::from_mode(0o600)).unwrap();
    let observed = f.store().observe().unwrap();
    // A no-op update republishes nothing: `retained_keys` protects the record
    // and no candidate changes it.
    let retained = PinRecordKey::source(pin_key("/w/a.toml"));
    f.store()
        .update(
            &observed,
            &CommitBatch {
                approve: Vec::new(),
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: vec![retained.clone()],
            },
            2_000,
        )
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(f.pins_path()).unwrap(),
        legacy,
        "a read or a no-op update never republishes a v1 store"
    );
    // A mutating transaction migrates: the very first activation-only write
    // republishes every record as v3, preserving generation and clocks.
    let observed = f.store().observe().unwrap();
    f.store()
        .update(
            &observed,
            &CommitBatch {
                approve: Vec::new(),
                activate: vec![(retained, hash_of(H2))],
                witness: Vec::new(),
                retained_keys: Vec::new(),
            },
            3_000,
        )
        .unwrap();
    let migrated = std::fs::read_to_string(f.pins_path()).unwrap();
    assert!(migrated.starts_with(r#"{"v":3,"#), "{migrated}");
    assert!(migrated.contains(r#""purpose":"source""#), "{migrated}");
    let current = Current::decode(migrated.as_bytes()).unwrap();
    let record = PinRecordKey::source(pin_key("/w/a.toml"));
    assert_eq!(current.generation().reset_epoch, 1);
    assert!(current.is_approved(&record, &hash_of(H1)), "approvals kept");
    assert!(current.is_approved(&record, &hash_of(H2)));
    assert_eq!(
        current.key_state(&record).unwrap().active,
        hash_of(H2),
        "the activation the transaction made survived the migration"
    );
}

// ---- V7: the pure state machine ----

fn state_with(approvals: Vec<Approval>, active: ContentHash) -> KeyState {
    KeyState {
        active,
        approved: approvals,
    }
}

#[test]
fn the_pure_state_machine_approves_switches_and_never_resurrects() {
    let generation = LiveGeneration {
        store_id: StoreId::parse_hex(ID).unwrap(),
        reset_epoch: 1,
    };
    let mut current = Current::empty(generation);
    let k = key("/w/a.toml");
    let digest = hash(b"foo\n");
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: k.clone(),
            hash: digest,
            bytes: b"foo\n".to_vec(),
            activate: true,
        }],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: vec![k.clone()],
    };
    let receipts = current.apply_batch(&batch, 10).unwrap();
    assert_eq!(receipts[0].kind, ReceiptKind::Approved);
    assert_eq!(
        current.lookup(&k, &digest),
        Lookup::Approved { active: true }
    );
    assert_eq!(
        current.lookup(&k, &hash(b"bar\n")),
        Lookup::Unapproved(PendingReason::Changed {
            last_active: digest
        })
    );
    assert_eq!(
        current.lookup(&key("/w/b.toml"), &digest),
        Lookup::Unapproved(PendingReason::NeverApproved)
    );

    // Idempotent re-approval: no clock moves, no state change.
    let before = current.clone();
    let receipts = current.apply_batch(&batch, 99).unwrap();
    assert_eq!(receipts[0].kind, ReceiptKind::AlreadyApproved);
    assert_eq!(current, before);

    // A missing key or an unapproved digest is never recreated by activation.
    assert!(!current.mark_active(&key("/w/missing.toml"), &digest, 100));
    assert!(!current.mark_active(&k, &hash(b"bar\n"), 100));
}

#[test]
fn eviction_chooses_the_least_recently_active_and_protects_the_batch() {
    let mut approvals = Vec::new();
    for index in 0..16_u8 {
        approvals.push(Approval {
            hash: ContentHash::of(&[index]),
            approved_ms: 100 + i64::from(index),
            active_ms: if index == 0 {
                1
            } else {
                200 + i64::from(index)
            },
        });
    }
    let active = approvals[0].hash;
    let mut state = state_with(approvals, active);
    let mut current = Current {
        generation: LiveGeneration {
            store_id: StoreId::parse_hex(ID).unwrap(),
            reset_epoch: 1,
        },
        records: std::collections::BTreeMap::new(),
    };
    current.records.insert(key("/w/a.toml"), state.clone());
    let new_digest = ContentHash::of(&[99]);
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: key("/w/a.toml"),
            hash: new_digest,
            bytes: vec![99],
            activate: true,
        }],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: vec![key("/w/a.toml")],
    };
    current.apply_batch(&batch, 1000).unwrap();
    state = current.key_state(&key("/w/a.toml")).unwrap().clone();
    assert_eq!(state.approved.len(), 16);
    assert!(state.is_approved(&new_digest));
    assert_eq!(state.active, new_digest, "the batch digest activates");
    // Eviction protects the digest that is active *now* and the batch: the old
    // active digest (active_ms 1) is the least recently active and is gone;
    // its better-used peers survive.
    assert!(!state.is_approved(&active));
    assert!(state.is_approved(&ContentHash::of(&[1])));
    assert!(state.is_approved(&ContentHash::of(&[2])));
}

#[test]
fn a_full_store_evicts_only_a_non_retained_historical_key() {
    let generation = LiveGeneration {
        store_id: StoreId::parse_hex(ID).unwrap(),
        reset_epoch: 1,
    };
    let mut current = Current::empty(generation);
    for index in 0..64_u64 {
        let digest = ContentHash::of(&index.to_le_bytes());
        current.records.insert(
            key(&format!("/w/{index}.toml")),
            KeyState {
                active: digest,
                approved: vec![Approval {
                    hash: digest,
                    approved_ms: index as i64,
                    active_ms: index as i64,
                }],
            },
        );
    }
    let new_key = key("/w/new.toml");
    let retained: Vec<PinRecordKey> = (1..64)
        .map(|index| key(&format!("/w/{index}.toml")))
        .collect();
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: new_key.clone(),
            hash: ContentHash::of(b"new"),
            bytes: b"new".to_vec(),
            activate: true,
        }],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: retained.clone(),
    };
    current.apply_batch(&batch, 1000).unwrap();
    assert_eq!(current.records().len(), 64);
    assert!(current.key_state(&new_key).is_some());
    assert!(current.key_state(&key("/w/0.toml")).is_none());
    for retained_key in retained {
        assert!(current.key_state(&retained_key).is_some());
    }
}

// ---- V5/V10: directory and file trust ----

#[test]
fn an_absent_store_is_absent_and_a_writable_store_directory_is_refused() {
    let f = Fixture::new();
    // No store directory at all: no project config could have named a source.
    assert_eq!(f.observe().store_dir_id, None);
    assert!(matches!(
        f.observe().state,
        ObservedStoreState::Absent { lock: None }
    ));

    let dir = f.create_store_dir();
    assert!(matches!(
        f.observe().state,
        ObservedStoreState::Absent { lock: None }
    ));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Untrusted(AuthorityRefusal::DirWritable)
    ));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    // A symlinked store directory is not a directory this module descends into.
    let moved = f.base_path().join("moved-store");
    std::fs::rename(&dir, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &dir).unwrap();
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Untrusted(AuthorityRefusal::DirNotDirectory)
    ));
}

#[test]
fn pins_json_is_verified_directory_first_and_never_through_a_link() {
    let f = Fixture::new();
    let dir = f.create_store_dir();
    let pins = dir.join(PINS_FILE);

    std::fs::write(&pins, b"{").unwrap();
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Damaged(Damage::Undecodable)
    ));

    std::fs::remove_file(&pins).unwrap();
    std::fs::create_dir(&pins).unwrap();
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Damaged(Damage::NotAFile(kind)) if kind.is_dir()
    ));
    std::fs::remove_dir(&pins).unwrap();

    let target = f.base_path().join("pins-target.json");
    std::fs::write(&target, b"{}").unwrap();
    std::os::unix::fs::symlink(&target, &pins).unwrap();
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Untrusted(AuthorityRefusal::ThroughSymlink)
    ));
    std::fs::remove_file(&pins).unwrap();

    std::fs::write(&pins, b"{}").unwrap();
    let alias = f.base_path().join("pins-alias.json");
    std::fs::hard_link(&pins, &alias).unwrap();
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Untrusted(AuthorityRefusal::FileLinks(2))
    ));
    std::fs::remove_file(&alias).unwrap();
    // 0644 is admitted (mode 0600 is not required); 0620 is not.
    std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Damaged(Damage::Undecodable)
    ));
    std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o620)).unwrap();
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Untrusted(AuthorityRefusal::FileWritable)
    ));
}

#[test]
fn read_only_manifests_are_admitted_and_an_untrusted_directory_creates_no_lock() {
    let f = Fixture::new();
    let dir = f.create_store_dir();
    let pins = dir.join(PINS_FILE);
    std::fs::write(
        &pins,
        valid_manifest_json(ID, 1, &one_source("/w/a.toml", H1, &approval(H1, 1, 1))),
    )
    .unwrap();
    std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o400)).unwrap();
    assert!(matches!(
        f.observe().state,
        ObservedStoreState::Existing { .. }
    ));

    // A writer refuses an untrusted store directory before creating its lock.
    let observed = ObservedStore {
        store_dir_id: Some(identity_of(&dir)),
        state: ObservedStoreState::Absent { lock: None },
    };
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
    let error = f
        .store()
        .update(&observed, &CommitBatch::default(), 1)
        .unwrap_err();
    assert!(matches!(
        error,
        WriteError::Untrusted(AuthorityRefusal::DirWritable)
    ));
    assert!(!f.lock_path().exists(), "no lock was created");
}

#[test]
fn a_damaged_manifest_leaves_bytes_inode_and_mtime_untouched() {
    let f = Fixture::new();
    let dir = f.create_store_dir();
    let pins = dir.join(PINS_FILE);
    std::fs::write(&pins, b"{\"v\":1,\"truncated\":").unwrap();
    std::fs::set_permissions(&pins, std::fs::Permissions::from_mode(0o600)).unwrap();
    let before = std::fs::metadata(&pins).unwrap();
    let observed = ObservedStore {
        store_dir_id: Some(identity_of(&dir)),
        state: ObservedStoreState::Absent { lock: None },
    };
    let error = f
        .store()
        .update(&observed, &CommitBatch::default(), 1)
        .unwrap_err();
    assert!(matches!(error, WriteError::Damaged(Damage::Undecodable)));
    let after = std::fs::metadata(&pins).unwrap();
    assert_eq!(
        (
            before.ino(),
            before.mtime(),
            before.mtime_nsec(),
            before.size()
        ),
        (after.ino(), after.mtime(), after.mtime_nsec(), after.size())
    );
    assert_eq!(std::fs::read(&pins).unwrap(), b"{\"v\":1,\"truncated\":");
}

fn identity_of(path: &Path) -> crate::host_paths::FileIdentity {
    let metadata = std::fs::metadata(path).unwrap();
    crate::host_paths::FileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    }
}

// ---- V8: commit, recovery table, and post-publish finalization ----

#[test]
fn a_first_commit_writes_the_hand_written_manifest_snapshot_and_live_header() {
    let f = Fixture::new();
    let dir = f.create_store_dir();
    let outcome = f.commit("/w/a.toml", b"foo\n", 1000);
    assert_eq!(outcome.receipts[0].kind, ReceiptKind::Approved);
    let generation = outcome.generation;
    assert_eq!(generation.reset_epoch, 1);

    // The canonical wire is v3 and every record names its purpose: this is the
    // one shape a mutation writes, so a v1/v2 store migrates on first write.
    let expected = format!(
        concat!(
            r#"{{"v":3,"store_id":"{}","reset_epoch":1,"records":["#,
            r#"{{"purpose":"source","path":"/w/a.toml","active":"{}","approved":["#,
            r#"{{"sha256":"{}","approved_ms":1000,"active_ms":1000}}"#,
            r#"]}}]}}"#
        ),
        generation.store_id.hex(),
        H1,
        H1
    );
    assert_eq!(std::fs::read_to_string(f.pins_path()).unwrap(), expected);
    assert_eq!(
        std::fs::read(f.snapshot_path(generation, b"foo\n")).unwrap(),
        b"foo\n"
    );
    assert_eq!(
        std::fs::read(f.lock_path()).unwrap(),
        encode_lock_header(&LockHeader::Live(generation))
    );

    let observed = f.observe();
    assert_eq!(observed.store_dir_id, Some(identity_of(&dir)));
    assert_eq!(
        observed.state,
        ObservedStoreState::Existing {
            generation,
            lock_id: Some(identity_of(&f.lock_path()))
        }
    );
}

#[test]
fn a_never_created_store_diffs_against_an_empty_baseline() {
    let f = Fixture::new();
    f.create_store_dir();
    let observed = f.observe();
    let diff = f
        .store()
        .read_for_diff(
            &observed,
            &[DiffRequest {
                key: &key("/w/a.toml"),
                candidate: b"foo\n",
            }],
        )
        .unwrap();
    assert!(diff.current.records().is_empty());
    assert!(diff.snapshots.is_empty());
    assert!(diff.unavailable.is_empty());
}

#[test]
fn a_rotating_header_with_an_absent_manifest_is_interrupted_not_absent() {
    let f = Fixture::new();
    f.create_store_dir();
    let next = LiveGeneration {
        store_id: StoreId::parse_hex("11111111111111111111111111111111").unwrap(),
        reset_epoch: 2,
    };
    f.write_lock_record(&LockHeader::Rotating { prev: None, next });
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Damaged(Damage::InterruptedRotation)
    ));
    // The read-only diff path refuses too, and creates no manifest.
    assert!(!f.pins_path().exists());
}

#[test]
fn a_corrupt_lock_header_fails_closed() {
    let f = Fixture::new();
    let dir = f.create_store_dir();
    for body in [
        b"garbage\n".to_vec(),
        vec![b'x'; MAX_LOCK_HEADER_BYTES + 1],
        b"v=1 state=rotating\n".to_vec(),
        b"v=1 state=live id=short epoch=1\n".to_vec(),
    ] {
        std::fs::write(dir.join(LOCK_FILE), &body).unwrap();
        std::fs::set_permissions(dir.join(LOCK_FILE), std::fs::Permissions::from_mode(0o600))
            .unwrap();
        assert!(
            matches!(
                f.store().observe().unwrap_err(),
                Problem::Damaged(Damage::CorruptLockHeader)
            ),
            "{body:?}"
        );
    }
}

#[test]
fn a_crashed_post_rename_finalization_is_committed_with_a_warning() {
    let f = Fixture::new();
    f.create_store_dir();
    let observed = f.observe();
    let mut store = f.store();
    store.faults.fail_finalize = true;
    let key = key("/w/a.toml");
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: key.clone(),
            hash: hash(b"foo\n"),
            bytes: b"foo\n".to_vec(),
            activate: true,
        }],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: vec![key],
    };
    let outcome = store.update(&observed, &batch, 1000).unwrap();
    assert!(f.pins_path().exists(), "the manifest is committed");
    assert_eq!(outcome.receipts.len(), 1);
    assert!(
        outcome
            .warnings
            .iter()
            .any(|warning| warning.contains("approvals were recorded")),
        "{:?}",
        outcome.warnings
    );
    // The stored approvals are real: a load sees them even before recovery.
    assert!(matches!(
        f.observe().state,
        ObservedStoreState::Existing { .. }
    ));
    // A later writer rolls the header forward, and an idempotent commit still
    // performs that recovery.
    f.commit("/w/a.toml", b"foo\n", 2000);
    let Observation::Live = Observation::of(f.store().observe().unwrap().state) else {
        panic!("the header was finalized");
    };
}

enum Observation {
    Live,
    Other,
}

impl Observation {
    fn of(state: ObservedStoreState) -> Self {
        match state {
            ObservedStoreState::Existing { .. } => Self::Live,
            _ => Self::Other,
        }
    }
}

#[test]
fn a_post_rename_rotation_header_is_rolled_forward_by_the_next_writer() {
    let f = Fixture::new();
    f.create_store_dir();
    let outcome = f.commit("/w/a.toml", b"foo\n", 1000);
    let generation = outcome.generation;
    let other = LiveGeneration {
        store_id: StoreId::parse_hex("22222222222222222222222222222222").unwrap(),
        reset_epoch: 2,
    };
    // Staged, then the manifest rename happened: committed as the next
    // generation, and the next writer rolls the header forward.
    f.write_lock_record(&LockHeader::Rotating {
        prev: Some(other),
        next: generation,
    });
    assert!(matches!(
        f.observe().state,
        ObservedStoreState::Existing {
            generation: observed,
            ..
        } if observed == generation
    ));
    assert!(f.store().read_for_diff(&f.observe(), &[]).is_ok());
    let observed = f.observe();
    let batch = CommitBatch {
        approve: Vec::new(),
        activate: vec![(key("/w/a.toml"), hash(b"foo\n"))],
        witness: Vec::new(),
        retained_keys: vec![key("/w/a.toml")],
    };
    f.store().update(&observed, &batch, 2000).unwrap();
    assert_eq!(
        f.store().observe().unwrap().state,
        ObservedStoreState::Existing {
            generation,
            lock_id: Some(identity_of(&f.lock_path())),
        }
    );
    // The other interruption: staged, rename did not happen. The store is not
    // readable at all, and a review that predates the stage cannot commit across
    // it (a marker that only blocked new approvals would leave the reviewed one
    // usable).
    let review = f.observe();
    f.write_lock_record(&LockHeader::Rotating {
        prev: Some(generation),
        next: other,
    });
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Damaged(Damage::InterruptedRotation)
    ));
    let error = f
        .store()
        .update(&review, &CommitBatch::default(), 3000)
        .unwrap_err();
    assert!(
        matches!(error, WriteError::InterruptedRotation),
        "{error:?}"
    );
}

#[test]
fn reset_rotates_the_generation_keeps_the_lock_inode_and_fences_stale_reviews() {
    let f = Fixture::new();
    f.create_store_dir();
    let outcome = f.commit("/w/a.toml", b"foo\n", 1000);
    let before = std::fs::metadata(f.lock_path()).unwrap();
    let observed = f.observe();
    let reset = f.store().reset(ResetMode::Normal).unwrap();
    assert!(reset.generation.reset_epoch >= 2);
    assert!(reset.warnings.is_empty());
    assert!(reset.cleanup_complete);
    assert_ne!(reset.generation.store_id, outcome.generation.store_id);
    let after = std::fs::metadata(f.lock_path()).unwrap();
    assert_eq!(before.ino(), after.ino(), "pins.lock keeps its inode");
    assert_eq!(
        std::fs::read(f.lock_path()).unwrap(),
        encode_lock_header(&LockHeader::Live(reset.generation))
    );

    // Stale review: a commit from the pre-reset observation cannot land.
    let error = f
        .store()
        .update(&observed, &CommitBatch::default(), 2000)
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteError::ResetConflict | WriteError::IncarnationChanged
        ),
        "{error:?}"
    );
    // Old snapshots never match the new generation.
    assert_eq!(
        f.store()
            .read_snapshot(outcome.generation.store_id, &hash(b"foo\n"))
            .unwrap_err(),
        Unavailable::Missing
    );
    // Historical keys are gone from the manifest; the reset is empty.
    assert!(
        f.store()
            .observe()
            .and_then(|observed| match observed.state {
                ObservedStoreState::Existing { generation, .. } => Ok(generation),
                _ => Err(Problem::Displaced),
            })
            .unwrap()
            == reset.generation
    );
}

#[test]
fn reset_force_repairs_a_corrupt_header_and_bumps_past_u64_max() {
    let f = Fixture::new();
    let dir = f.create_store_dir();
    std::fs::write(dir.join(LOCK_FILE), b"not a header\n").unwrap();
    std::fs::set_permissions(dir.join(LOCK_FILE), std::fs::Permissions::from_mode(0o600)).unwrap();
    let reset = f.store().reset(ResetMode::Force).unwrap();
    assert!(reset.generation.reset_epoch >= 2);
    assert!(matches!(
        f.store().observe().unwrap().state,
        ObservedStoreState::Existing { .. }
    ));

    // `u64::MAX` cannot be incremented: reset fails closed and leaves bytes.
    let max = LiveGeneration {
        store_id: StoreId::parse_hex(ID).unwrap(),
        reset_epoch: u64::MAX,
    };
    let manifest = Current::empty(max).encode().unwrap();
    std::fs::write(f.pins_path(), &manifest).unwrap();
    f.write_lock_record(&LockHeader::Live(max));
    let error = f.store().reset(ResetMode::Normal).unwrap_err();
    assert!(matches!(error, WriteError::EpochExhausted), "{error:?}");
    assert_eq!(std::fs::read(f.pins_path()).unwrap(), manifest);
}

// ---- R11/M6: the bounded read's schema boundary ----

/// M6/R11: an oversized manifest is classified by the schema **the decoder**
/// reads, not by the lock header's version.
///
/// A known-schema manifest that is merely too large is damage, which the removal
/// (`config rm`) and `--force` repair can recover; only a version above this
/// build's own is `Newer`, and that one is neither recovered nor modified. The old
/// `v > 1` test made a v2 store report as newer, so a v2-capable binary could not
/// remove it.
#[test]
fn an_oversized_manifest_is_classified_by_the_schema_this_build_reads() {
    const OVERSIZED: usize = 1_048_576 + 1;
    for version in [1_u32, 2, 3, 4] {
        let f = Fixture::new();
        let dir = f.create_store_dir();
        let generation = LiveGeneration {
            store_id: StoreId::parse_hex(ID).unwrap(),
            reset_epoch: 1,
        };
        f.write_lock_record(&LockHeader::Live(generation));
        let mut text = format!("{{\"v\":{version},\"pad\":\"");
        text.push_str(&"x".repeat(OVERSIZED - text.len() - 2));
        text.push_str("\"}");
        let bytes = text.into_bytes();
        assert!(
            bytes.len() > 1_048_576,
            "the manifest is over the read bound"
        );
        std::fs::write(f.pins_path(), &bytes).unwrap();
        std::fs::set_permissions(f.pins_path(), std::fs::Permissions::from_mode(0o600)).unwrap();

        let problem = f.store().read_state().unwrap_err();
        if version > 3 {
            assert!(
                matches!(problem, Problem::Newer { v } if v == version),
                "an oversized v{version} manifest is {problem:?}"
            );
        } else {
            assert!(
                matches!(problem, Problem::Damaged(Damage::TooLarge)),
                "an oversized v{version} manifest is {problem:?}, not newer"
            );
        }

        // The forced path is what the removal and `--force` repair use: a
        // known-schema oversized manifest is recoverable, a newer one is refused
        // and left exactly as it was.
        match version {
            4 => {
                let error = f.store().reset(ResetMode::Force).unwrap_err();
                assert!(matches!(error, WriteError::Newer { v: 4 }), "{error:?}");
                assert_eq!(
                    std::fs::read(f.pins_path()).unwrap(),
                    bytes,
                    "a newer store is never modified"
                );
            }
            _ => {
                f.store()
                    .reset(ResetMode::Force)
                    .expect("a known-schema oversized manifest is recoverable");
                assert_ne!(
                    std::fs::read(f.pins_path()).unwrap(),
                    bytes,
                    "the recovery published a new manifest"
                );
            }
        }
        assert!(dir.exists());
    }
}

/// #863 C9/B14: the pin store's oversized-manifest probe stays HEAD's 64-byte
/// window, so a manifest whose `"v"` is not the leading key is still protected
/// as `Newer` from `config rm`. The strict leading-key probe the other two
/// stores use would call this one damage, which the removal may delete.
#[test]
fn an_oversized_manifest_with_a_later_v_in_the_window_is_newer() {
    let f = Fixture::new();
    f.create_store_dir();
    let mut text = String::from("{\"x\":0,\"v\":4,");
    text.push_str(&" ".repeat(usize::try_from(MAX_PIN_STORE_BYTES).unwrap() + 1 - text.len()));
    std::fs::write(f.pins_path(), &text).unwrap();
    std::fs::set_permissions(f.pins_path(), std::fs::Permissions::from_mode(0o600)).unwrap();

    let problem = f.store().observe().unwrap_err();
    assert!(
        matches!(problem, Problem::Newer { v: 4 }),
        "the window probe finds the later `v`: {problem:?}"
    );
}

// ---- #739 removal: a revocation barrier, not just an unlink ----

#[test]
fn the_removal_marker_alone_revokes_approvals_that_are_still_on_disk() {
    let f = Fixture::new();
    f.create_store_dir();
    let committed = f.commit("/w/a.toml", b"foo\n", 1000);
    let observed = f.observe();
    let lock_identity = identity_of(&f.lock_path());
    let dir_identity = identity_of(&f.store_dir());
    let manifest_before = std::fs::read(f.pins_path()).unwrap();
    assert!(!manifest_before.is_empty());

    let held = f.hold_config_lock();
    let PinStart::Marked(mark) = f
        .store()
        .mark_removal(&held, PinObservation::Observed(&observed))
        .unwrap()
    else {
        panic!("an existing store directory is marked");
    };
    assert!(mark.staged);
    assert!(mark.had_manifest);
    // The first state change revokes on its own: the manifest bytes are still
    // there and no reader may use them. A marker that only blocked new approvals
    // would leave this review free to record into the store it approved.
    assert_eq!(std::fs::read(f.pins_path()).unwrap(), manifest_before);
    assert!(
        std::fs::read(f.snapshot_path(committed.generation, b"foo\n")).is_ok(),
        "the snapshot bytes are still on disk at this point"
    );
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Damaged(Damage::InterruptedRotation)
    ));
    assert!(matches!(
        f.store().read_for_diff(&observed, &[]).unwrap_err(),
        Problem::Damaged(Damage::InterruptedRotation)
    ));
    let error = f
        .store()
        .update(&observed, &CommitBatch::default(), 2000)
        .unwrap_err();
    assert!(
        matches!(error, WriteError::InterruptedRotation),
        "{error:?}"
    );

    // And the crash state is retryable: finishing it is what `config rm` does.
    let PinRemove::Removed {
        had_manifest,
        deleted_manifest,
        swept,
        finalized,
        warnings,
    } = f.store().finish_removal(&held, &mark).unwrap()
    else {
        panic!("a store with a manifest reports a removal");
    };
    assert_eq!(
        swept.snapshots, 1,
        "the one snapshot of the removed approval was swept"
    );
    assert_eq!(swept.unlinks_failed, 0, "nothing was attempted and missed");
    assert!(had_manifest);
    assert!(
        deleted_manifest,
        "this invocation unlinked the manifest it found"
    );
    assert!(finalized);
    assert!(swept.complete());
    assert!(warnings.is_empty(), "{warnings:?}");

    // Bytes, not names: the manifest is gone, and so is the exact snapshot.
    assert_eq!(
        std::fs::read(f.pins_path()).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(
        std::fs::read(f.snapshot_path(committed.generation, b"foo\n"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );
    // The directory and both permanent inodes survive; the store reads as an
    // absent manifest behind a live, advanced generation.
    assert_eq!(identity_of(&f.store_dir()), dir_identity);
    assert_eq!(identity_of(&f.lock_path()), lock_identity);
    assert_eq!(
        std::fs::read(f.lock_path()).unwrap(),
        encode_lock_header(&LockHeader::Live(mark.next))
    );
    assert!(matches!(
        f.observe().state,
        ObservedStoreState::Absent { lock: Some(_) }
    ));

    // A review inspected before the removal cannot record into the cleared store.
    let error = f
        .store()
        .update(&observed, &CommitBatch::default(), 2000)
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteError::ResetConflict | WriteError::IncarnationChanged
        ),
        "{error:?}"
    );
}

/// A header write that fails establishes nothing: the cleanup still runs, the
/// warning names the error and the header state this command did not establish,
/// and the marker it left is the one a retry finishes.
#[test]
fn a_failed_removal_finalize_is_reported_as_unestablished() {
    let f = Fixture::new();
    f.create_store_dir();
    let committed = f.commit("/w/a.toml", b"foo\n", 1000);
    let observed = f.observe();
    let mut store = f.store();
    store.faults.fail_finalize = true;
    let held = f.hold_config_lock();
    let PinStart::Marked(mark) = store
        .mark_removal(&held, PinObservation::Observed(&observed))
        .unwrap()
    else {
        panic!("an existing store directory is marked");
    };
    let PinRemove::Removed {
        had_manifest,
        deleted_manifest,
        swept,
        finalized,
        warnings,
    } = store.finish_removal(&held, &mark).unwrap()
    else {
        panic!("a store with a manifest reports a removal");
    };
    assert!(had_manifest);
    assert!(
        deleted_manifest,
        "the manifest is unlinked before the header write this test fails"
    );
    assert!(
        !finalized,
        "a failed header write does not establish a finalized marker"
    );
    assert_eq!(
        swept.snapshots, 1,
        "the cleanup runs whether or not the header was finalized: {swept:?}"
    );
    assert_eq!(
        std::fs::read(f.pins_path()).unwrap_err().kind(),
        std::io::ErrorKind::NotFound,
        "the manifest is gone whatever the header says"
    );
    let warning = warnings.join("\n");
    assert!(
        warning.contains("writing its lock header failed")
            && warning.contains("did not establish the header's state"),
        "{warning}"
    );
    assert!(
        !warning.contains("still reads as an interrupted removal"),
        "a failed write does not establish what the header reads as: {warning}"
    );
    // The header the failed write left is still the rotating marker, so a retry
    // finishes what this invocation could not finalize.
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Damaged(Damage::InterruptedRotation)
    ));
    let PinRemove::Removed { finalized, .. } = f.store().complete_interrupted_removal().unwrap()
    else {
        panic!("the retry completes the removal");
    };
    assert!(finalized, "the retry finalizes the marker it adopted");
    assert_eq!(
        std::fs::read(f.lock_path()).unwrap(),
        encode_lock_header(&LockHeader::Live(mark.next))
    );
    assert_eq!(
        std::fs::read(f.snapshot_path(committed.generation, b"foo\n"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound,
        "the cleanup removed the approval's snapshot"
    );
}

#[test]
fn removal_of_an_absent_manifest_still_fences_a_first_use_review() {
    let f = Fixture::new();
    f.create_store_dir();
    let observed = f.observe();
    assert!(matches!(
        observed.state,
        ObservedStoreState::Absent { lock: None }
    ));
    let held = f.hold_config_lock();
    let PinStart::Marked(mark) = f
        .store()
        .mark_removal(&held, PinObservation::Observed(&observed))
        .unwrap()
    else {
        panic!("an existing store directory is fenced");
    };
    assert!(!mark.had_manifest);
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Damaged(Damage::InterruptedRotation)
    ));
    let PinRemove::Removed {
        had_manifest,
        swept,
        ..
    } = f.store().finish_removal(&held, &mark).unwrap()
    else {
        panic!("an existing store directory is fenced");
    };
    assert!(!had_manifest);
    assert_eq!(swept.snapshots + swept.temporaries, 0, "nothing to sweep");
    assert!(swept.complete());
    // No manifest is created, and the advanced generation is what refuses the
    // review that observed the absent store.
    assert!(!f.pins_path().exists());
    assert!(matches!(
        f.observe().state,
        ObservedStoreState::Absent { lock: Some(_) }
    ));
    let error = f
        .store()
        .update(&observed, &CommitBatch::default(), 2000)
        .unwrap_err();
    assert!(
        matches!(
            error,
            WriteError::ResetConflict | WriteError::IncarnationChanged
        ),
        "{error:?}"
    );
}

#[test]
fn removal_refuses_a_store_a_peer_reset_after_the_observation() {
    let f = Fixture::new();
    f.create_store_dir();
    f.commit("/w/a.toml", b"foo\n", 1000);
    let observed = f.observe();
    // A peer reset the store on after the observation: its generation moved, so
    // this removal would be deleting state it no longer reviewed.
    let reset = f.store().reset(ResetMode::Normal).unwrap();
    let held = f.hold_config_lock();
    let error = f
        .store()
        .mark_removal(&held, PinObservation::Observed(&observed))
        .unwrap_err();
    assert!(matches!(error, WriteError::ResetConflict), "{error:?}");
    assert_eq!(
        std::fs::read(f.lock_path()).unwrap(),
        encode_lock_header(&LockHeader::Live(reset.generation))
    );
}

#[test]
fn removal_completes_an_interrupted_unlink_and_removes_orphan_snapshots() {
    let f = Fixture::new();
    f.create_store_dir();
    let committed = f.commit("/w/a.toml", b"foo\n", 1000);
    // An orphan from an earlier interrupted write: no manifest names it.
    let orphan = f.store_dir().join(snapshot_name(
        committed.generation.store_id,
        &hash(b"orphan\n"),
    ));
    std::fs::write(&orphan, b"orphan\n").unwrap();
    // The unlink happened; the finalization did not.
    std::fs::remove_file(f.pins_path()).unwrap();
    let next = LiveGeneration {
        store_id: StoreId::parse_hex("33333333333333333333333333333333").unwrap(),
        reset_epoch: 2,
    };
    f.write_lock_record(&LockHeader::Rotating {
        prev: Some(committed.generation),
        next,
    });
    assert!(matches!(
        f.store().observe().unwrap_err(),
        Problem::Damaged(Damage::InterruptedRotation)
    ));

    let completed = f.store().complete_interrupted_removal().unwrap();
    let PinRemove::Removed {
        swept,
        finalized,
        had_manifest,
        ..
    } = completed
    else {
        panic!("an interrupted removal is completed");
    };
    assert!(!had_manifest);
    assert!(finalized);
    assert!(swept.complete());
    assert_eq!(
        std::fs::read(f.lock_path()).unwrap(),
        encode_lock_header(&LockHeader::Live(next))
    );
    assert!(!orphan.exists(), "the sweep removed the orphan snapshot");
    assert!(matches!(
        f.observe().state,
        ObservedStoreState::Absent { lock: Some(_) }
    ));
}

#[test]
fn reapproving_the_active_digest_leaves_the_manifest_inode_and_mtime_alone() {
    let f = Fixture::new();
    f.create_store_dir();
    f.commit("/w/a.toml", b"foo\n", 1000);
    let before = std::fs::metadata(f.pins_path()).unwrap();
    let outcome = f.commit("/w/a.toml", b"foo\n", 2000);
    assert_eq!(outcome.receipts[0].kind, ReceiptKind::AlreadyApproved);
    let after = std::fs::metadata(f.pins_path()).unwrap();
    assert_eq!(
        (
            before.ino(),
            before.mtime(),
            before.mtime_nsec(),
            before.size()
        ),
        (after.ino(), after.mtime(), after.mtime_nsec(), after.size())
    );
}

#[test]
fn a_tampered_snapshot_is_unavailable_and_never_authorization() {
    let f = Fixture::new();
    f.create_store_dir();
    let outcome = f.commit("/w/a.toml", b"foo\n", 1000);
    let snapshot = f.snapshot_path(outcome.generation, b"foo\n");
    std::fs::write(&snapshot, b"bar\n").unwrap();
    assert_eq!(
        f.store()
            .read_snapshot(outcome.generation.store_id, &hash(b"foo\n"))
            .unwrap_err(),
        Unavailable::HashMismatch
    );
    let observed = f.observe();
    // The review asks about an unapproved candidate, so its baseline (the
    // approved `foo`) is the tampered snapshot.
    let diff = f
        .store()
        .read_for_diff(
            &observed,
            &[DiffRequest {
                key: &key("/w/a.toml"),
                candidate: b"bar\n",
            }],
        )
        .unwrap();
    assert_eq!(diff.generation, outcome.generation);
    assert!(diff.snapshots.is_empty());
    assert_eq!(
        diff.unavailable.get(&hash(b"foo\n")),
        Some(&Unavailable::HashMismatch)
    );
    // The manifest still says the digest is approved: the snapshot is a review
    // baseline, not the approval.
    assert_eq!(
        diff.current.lookup(&key("/w/a.toml"), &hash(b"foo\n")),
        Lookup::Approved { active: true }
    );
}

#[test]
fn a_non_replaceable_snapshot_target_fails_before_the_manifest_rename() {
    let f = Fixture::new();
    let dir = f.create_store_dir();
    let observed = f.observe();
    // A directory occupies the content-addressed name the first commit needs.
    let store_id = LiveGeneration {
        store_id: StoreId::parse_hex(ID).unwrap(),
        reset_epoch: 1,
    };
    let _ = store_id;
    let outcome = f.commit_observed(&observed, "/w/a.toml", b"foo\n", 1000);
    let generation = outcome.generation;
    // A new digest needs a new snapshot; its name is occupied.
    std::fs::create_dir(f.snapshot_path(generation, b"bar\n")).unwrap();
    let before = std::fs::read(f.pins_path()).unwrap();
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: key("/w/a.toml"),
            hash: hash(b"bar\n"),
            bytes: b"bar\n".to_vec(),
            activate: true,
        }],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: vec![key("/w/a.toml")],
    };
    let observed = f.observe();
    let error = f.store().update(&observed, &batch, 2000).unwrap_err();
    assert!(
        matches!(error, WriteError::SnapshotUnwritable(_)),
        "{error:?}"
    );
    assert_eq!(std::fs::read(f.pins_path()).unwrap(), before);
    let _ = dir;
}

// ---- Serialization: two commits against one store ----

#[test]
fn two_commits_against_one_store_serialize_on_the_lock() {
    let f = Fixture::new();
    f.create_store_dir();
    let observed = f.observe();
    let barrier = Arc::new(Barrier::new(2));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let store = f.store();
        let barrier = Arc::clone(&barrier);
        let key = key("/w/a.toml");
        handles.push(std::thread::spawn(move || {
            let batch = CommitBatch {
                approve: vec![ApprovalCandidate {
                    key: key.clone(),
                    hash: hash(b"foo\n"),
                    bytes: b"foo\n".to_vec(),
                    activate: true,
                }],
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: vec![key],
            };
            barrier.wait();
            store.update(&observed, &batch, 1000).map(|outcome| {
                outcome
                    .receipts
                    .into_iter()
                    .map(|receipt| receipt.kind)
                    .collect::<Vec<_>>()
            })
        }));
    }
    let mut kinds: Vec<ReceiptKind> = handles
        .into_iter()
        .flat_map(|handle| handle.join().unwrap().unwrap())
        .collect();
    kinds.sort_by_key(|kind| *kind as u8);
    assert_eq!(
        kinds,
        vec![ReceiptKind::Approved, ReceiptKind::AlreadyApproved]
    );
    let manifest = f.store().observe().unwrap();
    assert!(matches!(
        manifest.state,
        ObservedStoreState::Existing { .. }
    ));
    // One key, one approval: the second writer read the first's commit.
    let diff = f
        .store()
        .read_for_diff(
            &manifest,
            &[DiffRequest {
                key: &key("/w/a.toml"),
                candidate: b"foo\n",
            }],
        )
        .unwrap();
    assert_eq!(diff.current.records().len(), 1);
    assert_eq!(
        diff.current
            .key_state(&key("/w/a.toml"))
            .unwrap()
            .approved
            .len(),
        1
    );
}

// ---- Bounded sweep ----

#[test]
fn the_sweep_removes_unreferenced_snapshots_and_abandoned_temporaries_only() {
    let f = Fixture::new();
    let dir = f.create_store_dir();
    let outcome = f.commit("/w/a.toml", b"foo\n", 1000);
    let generation = outcome.generation;
    // A referenced snapshot and an unreferenced one, a temporary, and a file a
    // reset or another writer would never own.
    let live = f.snapshot_path(generation, b"foo\n");
    let orphan = dir.join(snapshot_name(
        StoreId::parse_hex(ID).unwrap(),
        &hash(b"bar\n"),
    ));
    std::fs::write(&orphan, b"bar\n").unwrap();
    let temp = dir.join(format!("{PIN_TMP_PREFIX}deadbeef"));
    std::fs::write(&temp, b"partial").unwrap();
    let keep = dir.join("notes.txt");
    std::fs::write(&keep, b"keep").unwrap();

    f.commit("/w/b.toml", b"baz\n", 2000);
    assert!(live.exists());
    assert!(!orphan.exists(), "an unreferenced snapshot is swept");
    assert!(!temp.exists(), "an abandoned pin temporary is swept");
    assert!(keep.exists(), "unrelated entries are never touched");
}

// ---- Diagnostics read every field without ever echoing bytes ----

#[test]
fn diagnostics_are_one_line_and_never_echo_stored_bytes() {
    for refusal in [
        KeyRefusal::NotUtf8,
        KeyRefusal::NotNormalized,
        KeyRefusal::TooLong,
        KeyRefusal::Control,
    ] {
        assert!(refusal.clause().contains("cannot pin it"), "{refusal:?}");
    }
    for reason in [
        Unavailable::Missing,
        Unavailable::NotTrusted(AuthorityRefusal::ThroughSymlink),
        Unavailable::NotAFile,
        Unavailable::TooLarge,
        Unavailable::NotUtf8,
        Unavailable::HashMismatch,
        Unavailable::Unreadable("EIO".to_owned()),
    ] {
        let text = reason.reason();
        assert!(!text.contains('\n'), "{text}");
    }
    for problem in [
        Problem::Untrusted(AuthorityRefusal::FileWritable),
        Problem::Damaged(Damage::TooLarge),
        Problem::Damaged(Damage::CorruptLockHeader),
        Problem::Newer { v: 2 },
        Problem::Unreadable("EIO".to_owned()),
        Problem::Unsettled,
        Problem::Displaced,
    ] {
        let text = problem.line();
        assert!(!text.is_empty() && !text.contains('\n'), "{text}");
    }
    for error in [
        WriteError::NoStore,
        WriteError::Untrusted(AuthorityRefusal::DirWritable),
        WriteError::Damaged(Damage::Undecodable),
        WriteError::Newer { v: 2 },
        WriteError::Unreadable("EIO".to_owned()),
        WriteError::Unsettled,
        WriteError::Displaced,
        WriteError::LockBusy("busy".to_owned()),
        WriteError::IncarnationChanged,
        WriteError::ResetConflict,
        WriteError::InterruptedRotation,
        WriteError::EpochExhausted,
        WriteError::BatchStale,
        WriteError::Full,
        WriteError::SnapshotUnwritable("dir".to_owned()),
        WriteError::SnapshotMismatch,
    ] {
        let text = error.line();
        assert!(!text.is_empty() && !text.contains('\n'), "{text}");
    }
}

// ---- Schema encode bounds ----

#[test]
fn encoding_enforces_the_key_and_approval_caps() {
    let generation = LiveGeneration {
        store_id: StoreId::parse_hex(ID).unwrap(),
        reset_epoch: 1,
    };
    let mut current = Current::empty(generation);
    for index in 0..65_u64 {
        let digest = ContentHash::of(&index.to_le_bytes());
        current.records.insert(
            key(&format!("/w/{index}.toml")),
            KeyState {
                active: digest,
                approved: vec![Approval {
                    hash: digest,
                    approved_ms: 1,
                    active_ms: 1,
                }],
            },
        );
    }
    assert_eq!(current.encode().unwrap_err(), EncodeFailure::TooManyKeys);
}

// ---- V13/B7: the review's baseline, decided at the store boundary ----
//
// The renderer itself is tested in `diff::tests` without a store. What these two
// rows pin down is which *hash* the renderer is handed: the `active` one in the
// manifest read under the diff's `LOCK_SH`, never the pre-lock inspection's
// reason and never the newest snapshot.

fn review(state: &DiffState, path: &str, candidate: &[u8]) -> String {
    let key = key(path);
    let source = super::PendingSource::for_tests(key.path().clone(), candidate.to_vec());
    let pending = diff::PendingReview::of(&source, state);
    diff::render_review(std::slice::from_ref(&pending)).expect("the fixture is within every cap")
}

fn set_mtime(path: &Path, seconds: u64) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
        .unwrap();
}

#[test]
fn a_branch_switch_reviews_against_the_recorded_active_version_not_the_newest_snapshot() {
    let f = Fixture::new();
    f.create_store_dir();
    let (a, b, c) = (b"v = \"a\"\n", b"v = \"b\"\n", b"v = \"c\"\n");
    f.commit("/w/a.toml", a, 1_000);
    let generation = f.commit("/w/a.toml", b, 2_000).generation;
    // A -> B -> A: A is active again, while B's snapshot is physically newer.
    f.commit("/w/a.toml", a, 3_000);
    let (snapshot_a, snapshot_b) = (
        f.snapshot_path(generation, a),
        f.snapshot_path(generation, b),
    );
    set_mtime(&snapshot_a, 1_000_000);
    set_mtime(&snapshot_b, 2_000_000);
    assert!(
        std::fs::metadata(&snapshot_b).unwrap().mtime()
            > std::fs::metadata(&snapshot_a).unwrap().mtime()
    );

    let observed = f.observe();
    let state = f
        .store()
        .read_for_diff(
            &observed,
            &[DiffRequest {
                key: &key("/w/a.toml"),
                candidate: c,
            }],
        )
        .unwrap();
    assert_eq!(
        state.current.key_state(&key("/w/a.toml")).unwrap().active,
        hash(a)
    );
    let rendered = review(&state, "/w/a.toml", c);
    assert!(
        rendered.contains(&format!("--- /w/a.toml\t(last approved {})\n", hash(a))),
        "{rendered}"
    );
    assert!(rendered.contains("-v = \"a\"\n"), "{rendered}");
    assert!(!rendered.contains("-v = \"b\"\n"), "{rendered}");
    assert!(rendered.contains("+v = \"c\"\n"), "{rendered}");
}

/// The store boundary's half of B7: the locked read reports the refreshed
/// active digest. That a *production* review fetches that digest is pinned by
/// `pins_cmd::tests::a_peer_update_before_the_locked_read_reviews_against_the_new_active_digest`:
/// this row hands the read its request directly, so it cannot see a caller that
/// passes the wrong keys.
#[test]
fn a_peer_that_changes_the_active_digest_between_inspection_and_the_locked_read_sets_the_baseline()
{
    let f = Fixture::new();
    f.create_store_dir();
    let (a, b, c) = (b"v = 1\n", b"v = 2\n", b"v = 3\n");
    f.commit("/w/a.toml", a, 1_000);

    // Inspection: A is active, so C is pending "changed since A".
    let inspected = f.observe();
    let stale = f
        .store()
        .read_for_diff(
            &inspected,
            &[DiffRequest {
                key: &key("/w/a.toml"),
                candidate: c,
            }],
        )
        .unwrap()
        .current
        .lookup(&key("/w/a.toml"), &hash(c));
    assert_eq!(
        stale,
        Lookup::Unapproved(PendingReason::Changed {
            last_active: hash(a)
        })
    );

    // A peer approves B and makes it active, without resetting the store: the
    // observation taken before the commit still names the same generation.
    f.commit_observed(&inspected, "/w/a.toml", b, 2_000);

    // The review's own locked read sees the refreshed active digest, and the
    // diff describes B even though the inspection said A.
    let state = f
        .store()
        .read_for_diff(
            &inspected,
            &[DiffRequest {
                key: &key("/w/a.toml"),
                candidate: c,
            }],
        )
        .unwrap();
    assert_eq!(
        state.current.key_state(&key("/w/a.toml")).unwrap().active,
        hash(b)
    );
    let rendered = review(&state, "/w/a.toml", c);
    assert!(
        rendered.contains(&format!("--- /w/a.toml\t(last approved {})\n", hash(b))),
        "{rendered}"
    );
    assert!(rendered.contains("-v = 2\n"), "{rendered}");
    assert!(!rendered.contains("-v = 1\n"), "{rendered}");
    assert!(rendered.contains("+v = 3\n"), "{rendered}");
}

// ---- The observation's lock identity is the fence ----
//
// `pins.lock` is a permanent inode *and* the thing two writers serialize on.
// Verifying only that an opened descriptor is still the live name proves
// nothing about *which* inode was reviewed: a replaced lock is accepted, and a
// writer that got its lock first can be joined by a second writer holding the
// replacement. Both come back here.

/// The replacement interleaving: the observation recorded one `pins.lock`
/// inode and a different, perfectly valid one now carries the name.
#[test]
fn a_replaced_lock_inode_is_not_the_observed_lock() {
    let f = Fixture::new();
    f.create_store_dir();
    let generation = f.commit("/w/a.toml", b"foo\n", 1000).generation;
    let observed = f.observe();
    let ObservedStoreState::Existing {
        lock_id: Some(observed_lock),
        ..
    } = observed.state
    else {
        panic!("the observation recorded the lock inode");
    };
    // A valid replacement: same live header, same mode, a new inode.
    std::fs::rename(f.lock_path(), f.base_path().join("pins.lock.replaced")).unwrap();
    f.write_lock_record(&LockHeader::Live(generation));
    assert_ne!(identity_of(&f.lock_path()), observed_lock);
    let before = std::fs::read(f.pins_path()).unwrap();

    // The diff's baseline must not come from a lock the review never saw.
    let error = f
        .store()
        .read_for_diff(
            &observed,
            &[DiffRequest {
                key: &key("/w/a.toml"),
                candidate: b"foo\n",
            }],
        )
        .unwrap_err();
    assert!(matches!(error, Problem::Displaced), "{error:?}");

    // Nor may the commit land in it.
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: key("/w/a.toml"),
            hash: hash(b"bar\n"),
            bytes: b"bar\n".to_vec(),
            activate: true,
        }],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: vec![key("/w/a.toml")],
    };
    let error = f.store().update(&observed, &batch, 2000).unwrap_err();
    assert!(matches!(error, WriteError::IncarnationChanged), "{error:?}");
    assert_eq!(
        std::fs::read(f.pins_path()).unwrap(),
        before,
        "nothing was published"
    );
}

/// The split-lock interleaving: this writer holds the old inode; the name is
/// replaced, so a second writer locks the replacement concurrently, reads the
/// same manifest and publishes its own next one. The writer that no longer owns
/// the live lock must refuse rather than publish a second next manifest.
#[test]
fn a_lock_replaced_while_committing_cannot_publish_a_second_manifest() {
    let f = Fixture::new();
    let dir = f.create_store_dir();
    let generation = f.commit("/w/a.toml", b"foo\n", 1000).generation;
    let observed = f.observe();
    let reviewer_key = key("/w/a.toml");
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: reviewer_key.clone(),
            hash: hash(b"reviewed\n"),
            bytes: b"reviewed\n".to_vec(),
            activate: true,
        }],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: vec![reviewer_key.clone()],
    };
    let mut peer_published = false;
    let error = f
        .store()
        .update_checkpointed(&observed, &batch, 2000, |store_dir| {
            // The peer takes the permanent name while this writer still holds
            // the inode it locked, then locks its own inode and commits.
            std::fs::rename(
                store_dir.join(LOCK_FILE),
                f.base_path().join("pins.lock.lost"),
            )
            .unwrap();
            f.write_lock_record(&LockHeader::Live(generation));
            let peer = key("/w/b.toml");
            let peer_observed = f.observe();
            let peer_batch = CommitBatch {
                approve: vec![ApprovalCandidate {
                    key: peer.clone(),
                    hash: hash(b"peer\n"),
                    bytes: b"peer\n".to_vec(),
                    activate: true,
                }],
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: vec![peer],
            };
            f.store().update(&peer_observed, &peer_batch, 2500).unwrap();
            peer_published = true;
        })
        .unwrap_err();
    assert!(peer_published, "the peer's commit is the interleaving");
    assert!(
        matches!(
            error,
            WriteError::Displaced | WriteError::IncarnationChanged
        ),
        "{error:?}"
    );
    let after = f.store().observe().unwrap();
    let state = f.store().read_for_diff(&after, &[]).unwrap();
    let reviewed = state
        .current
        .key_state(&reviewer_key)
        .expect("the first commit's key is still there");
    assert_eq!(
        reviewed.approved.len(),
        1,
        "the loser published no approval"
    );
    assert_eq!(reviewed.approved[0].hash, hash(b"foo\n"));
    assert!(
        state
            .current
            .key_state(&key("/w/b.toml"))
            .is_some_and(|state| state.approved.len() == 1),
        "the peer's next manifest is the one that landed"
    );
    let _ = dir;
}

// ---- A failed move-aside recreation must not wedge the store ----
//
// `live(G) + absent pins.json` is a supported, readable state (the manifest was
// moved aside). Recreating it stages `Rotating` before the snapshots, so a
// crash cannot publish a snapshot for an unpublished generation — but an
// ordinary error after that staging must return to `live(G)`, or every later
// reader reports `InterruptedRotation` and only a force reset can recover.

#[test]
fn a_failed_move_aside_recreation_leaves_a_readable_store() {
    /// Which ordinary failure the commit meets after staging the header.
    enum Failure {
        /// The target snapshot's name is occupied (injected: the recreation
        /// generates its store id inside the commit, so the real name cannot be
        /// predicted and a directory placed there).
        SnapshotNameOccupied,
        /// The manifest rename fails as it does on a full disk.
        NoSpace,
    }

    impl Failure {
        fn applied(&self, store: &mut PinStore) {
            match self {
                Self::SnapshotNameOccupied => store.faults.fail_snapshot = true,
                Self::NoSpace => store.faults.fail_publish = true,
            }
        }

        fn reported(&self, error: &WriteError) -> bool {
            match self {
                Self::SnapshotNameOccupied => {
                    matches!(error, WriteError::SnapshotUnwritable(_))
                }
                Self::NoSpace => matches!(error, WriteError::Unreadable(_)),
            }
        }
    }

    let f = Fixture::new();
    let dir = f.create_store_dir();
    let (a, b, c) = (b"v = 1\n", b"v = 2\n", b"v = 3\n");
    f.commit("/w/a.toml", a, 1_000);
    let generation = f.commit("/w/b.toml", b, 2_000).generation;
    let snapshots = [
        (f.snapshot_path(generation, a), a),
        (f.snapshot_path(generation, b), b),
    ];
    // The user moved the manifest aside; the store is readable and remembers
    // its generation.
    std::fs::rename(f.pins_path(), dir.join("pins.json.moved")).unwrap();
    let before = f.observe();
    assert!(
        matches!(
            before.state,
            ObservedStoreState::Absent {
                lock: Some(LockObservation {
                    header: LockHeader::Live(live),
                    ..
                })
            } if live == generation
        ),
        "{:?}",
        before.state
    );

    for failure in [Failure::SnapshotNameOccupied, Failure::NoSpace] {
        let mut store = f.store();
        failure.applied(&mut store);
        let batch = CommitBatch {
            approve: vec![ApprovalCandidate {
                key: key("/w/a.toml"),
                hash: hash(c),
                bytes: c.to_vec(),
                activate: true,
            }],
            activate: Vec::new(),
            witness: Vec::new(),
            retained_keys: vec![key("/w/a.toml")],
        };
        let observed = f.observe();
        let error = store.update(&observed, &batch, 3_000).unwrap_err();
        assert!(failure.reported(&error), "{error:?}");

        // The store a returned error leaves behind is readable, at the same
        // generation, with the manifest still absent and both snapshots whole.
        let after = f
            .store()
            .observe()
            .expect("a returned error leaves a readable store");
        assert_eq!(after.state, before.state, "the header was restored");
        assert!(!f.pins_path().exists(), "nothing was published");
        for (path, bytes) in &snapshots {
            assert_eq!(&std::fs::read(path).unwrap(), bytes);
        }
    }

    // A no-op commit in the same state returns without publishing; it must not
    // leave the staged record behind either.
    let noop = f
        .store()
        .update(&f.observe(), &CommitBatch::default(), 4_000)
        .unwrap();
    assert!(noop.receipts.is_empty());
    assert!(!f.pins_path().exists());
    assert_eq!(
        f.store().observe().unwrap().state,
        before.state,
        "a no-op commit unwinds its staged record too"
    );

    // Restoring the user's moved-aside manifest lands back in the store it was:
    // the header names the prior generation, so the pair is compatible and the
    // pre-existing approvals are intact and usable.
    std::fs::rename(dir.join("pins.json.moved"), f.pins_path()).unwrap();
    let restored = f.observe();
    let state = f
        .store()
        .read_for_diff(
            &restored,
            &[
                DiffRequest {
                    key: &key("/w/a.toml"),
                    candidate: c,
                },
                DiffRequest {
                    key: &key("/w/b.toml"),
                    candidate: b"v = 4\n",
                },
            ],
        )
        .unwrap();
    assert_eq!(state.generation, generation);
    assert_eq!(state.current.records().len(), 2);
    assert!(state.snapshots.contains_key(&hash(a)));
    assert!(state.snapshots.contains_key(&hash(b)));
}

// ---- A batch that assumes an evicted approval must refuse ----
//
// `batch.activate` is the digest a load already used. The review assumed the
// manifest still approves it; a peer can evict it as the oldest inactive digest
// while the review is open. Committing the rest would report and persist success
// for a launch whose assumed approval is gone — the one reload then refuses.

#[test]
fn an_activation_that_assumes_an_unapproved_digest_is_stale() {
    let generation = LiveGeneration {
        store_id: StoreId::parse_hex(ID).unwrap(),
        reset_epoch: 1,
    };
    let mut current = Current::empty(generation);
    let batch = |activate: Vec<(PinRecordKey, ContentHash)>| CommitBatch {
        approve: Vec::new(),
        activate,
        witness: Vec::new(),
        retained_keys: Vec::new(),
    };
    let assumed = hash(b"foo\n");
    assert!(matches!(
        current
            .apply_batch(&batch(vec![(key("/w/a.toml"), assumed)]), 1_000)
            .unwrap_err(),
        WriteError::BatchStale
    ));
    // Approved, so the same activation is not stale.
    current
        .apply_batch(
            &CommitBatch {
                approve: vec![ApprovalCandidate {
                    key: key("/w/a.toml"),
                    hash: assumed,
                    bytes: b"foo\n".to_vec(),
                    activate: true,
                }],
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: vec![key("/w/a.toml")],
            },
            1_000,
        )
        .unwrap();
    current
        .apply_batch(&batch(vec![(key("/w/a.toml"), assumed)]), 2_000)
        .unwrap();
}

#[test]
fn a_concurrently_evicted_assumed_approval_refuses_the_whole_batch() {
    let f = Fixture::new();
    f.create_store_dir();
    let source_key = key("/w/a.toml");
    let bodies: Vec<Vec<u8>> = (0..=MAX_APPROVED_PER_SOURCE)
        .map(|index| format!("v = {index}\n").into_bytes())
        .collect();
    // H1 active, H2..H16 approved and inactive: the review's baseline is H1 and
    // every other digest is a candidate for eviction.
    for (index, body) in bodies[..MAX_APPROVED_PER_SOURCE].iter().enumerate() {
        let observed = f.observe();
        let batch = CommitBatch {
            approve: vec![ApprovalCandidate {
                key: source_key.clone(),
                hash: hash(body),
                bytes: body.clone(),
                activate: index == 0,
            }],
            activate: Vec::new(),
            witness: Vec::new(),
            retained_keys: vec![source_key.clone()],
        };
        f.store()
            .update(&observed, &batch, 1_000 + index as i64)
            .unwrap();
    }
    let reviewed = f.observe();
    let assumed = hash(&bodies[1]);
    assert_eq!(
        f.store()
            .read_for_diff(&reviewed, &[])
            .unwrap()
            .current
            .lookup(&source_key, &assumed),
        Lookup::Approved { active: false }
    );

    // The peer approves one more digest, which evicts the least recently active
    // one — the digest this review assumed.
    {
        let observed = f.observe();
        let batch = CommitBatch {
            approve: vec![ApprovalCandidate {
                key: source_key.clone(),
                hash: hash(&bodies[MAX_APPROVED_PER_SOURCE]),
                bytes: bodies[MAX_APPROVED_PER_SOURCE].clone(),
                activate: false,
            }],
            activate: Vec::new(),
            witness: Vec::new(),
            retained_keys: vec![source_key.clone()],
        };
        f.store().update(&observed, &batch, 2_000).unwrap();
    }
    let after_peer = f.observe();
    assert_eq!(
        f.store()
            .read_for_diff(&after_peer, &[])
            .unwrap()
            .current
            .lookup(&source_key, &assumed),
        Lookup::Unapproved(PendingReason::Changed {
            last_active: hash(&bodies[0])
        }),
        "the peer evicted the assumed digest"
    );
    let manifest_before = std::fs::read(f.pins_path()).unwrap();

    // The review commits a second source and activates the assumed digest.
    let second = key("/w/b.toml");
    let second_body = b"y = 1\n";
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: second.clone(),
            hash: hash(second_body),
            bytes: second_body.to_vec(),
            activate: true,
        }],
        activate: vec![(source_key.clone(), assumed)],
        witness: Vec::new(),
        retained_keys: vec![source_key.clone(), second.clone()],
    };
    let error = f.store().update(&reviewed, &batch, 3_000).unwrap_err();
    assert!(matches!(error, WriteError::BatchStale), "{error:?}");

    // Nothing from the batch survived: not the new approval, not the activation.
    assert_eq!(
        std::fs::read(f.pins_path()).unwrap(),
        manifest_before,
        "a stale batch publishes nothing"
    );
    let state = f.store().read_for_diff(&f.observe(), &[]).unwrap().current;
    assert!(state.key_state(&second).is_none());
    assert_eq!(
        state.key_state(&source_key).unwrap().active,
        hash(&bodies[0])
    );
    assert_eq!(
        state.key_state(&source_key).unwrap().approved.len(),
        MAX_APPROVED_PER_SOURCE
    );
}

// ---- The recovery advice preserves the store's invariants ----
//
// Two invariants the advice must not contradict: `pins.lock` is a permanent
// inode this build never unlinks, and this release ships no reset command. Damage
// this release cannot repair therefore names the manifest for a supported quiesced
// move-aside (or the backup-restore path) and says the lock is kept. An
// interrupted removal is *not* in that class: `config rm` finishes it, so its
// advice names that command rather than a backup (#739 C1).

#[test]
fn recovery_advice_keeps_the_lock_and_names_no_missing_command() {
    // The class `config rm` repairs: a staged removal, whether it is read as a
    // store problem or as a commit's refusal.
    for line in [
        Problem::Damaged(Damage::InterruptedRotation).line(),
        WriteError::InterruptedRotation.line(),
    ] {
        assert!(line.contains("agent-vm config rm"), "{line}");
        assert!(!line.contains("backup"), "{line}");
        assert!(!line.contains("move `pins.json` aside"), "{line}");
    }

    let damaged = [
        (
            "damaged manifest",
            Problem::Damaged(Damage::Undecodable).line(),
        ),
        (
            "corrupt lock header",
            Problem::Damaged(Damage::CorruptLockHeader).line(),
        ),
        (
            "write refusal",
            WriteError::Damaged(Damage::Undecodable).line(),
        ),
        ("exhausted epoch", WriteError::EpochExhausted.line()),
    ];
    for (name, line) in &damaged {
        assert!(line.contains("quiesce"), "{name}: {line}");
        assert!(
            line.contains("pins.json"),
            "{name} names the manifest: {line}"
        );
        assert!(
            line.contains("keep `pins.lock`"),
            "{name} preserves the lock: {line}"
        );
        for forbidden in [
            "run a pin store reset",
            "delete pins.json",
            "reset this project's approvals",
            "remove `pins.lock`",
        ] {
            assert!(
                !line.contains(forbidden),
                "{name} must not say {forbidden:?}: {line}"
            );
        }
    }

    // And each unrepairable class keeps its own supported remedy.
    assert!(
        damaged[0].1.contains("move `pins.json` aside"),
        "a damaged manifest is moved aside: {}",
        damaged[0].1
    );
    assert!(
        damaged[1].1.contains("restore") && damaged[1].1.contains("backup"),
        "a corrupt lock header is restored from backup: {}",
        damaged[1].1
    );
}

/// #739 F1: the advice names exactly one command, so it must also state that
/// command's cost. A retried `config rm` deletes whatever `config.toml` is there
/// — including one an operator wrote back to keep a config — so the sentence must
/// not read as a free completion.
#[test]
fn recovery_advice_says_finishing_the_removal_deletes_the_config() {
    for line in [
        Problem::Damaged(Damage::InterruptedRotation).line(),
        WriteError::InterruptedRotation.line(),
    ] {
        assert!(line.contains("agent-vm config rm"), "{line}");
        assert!(
            line.contains("deletes this project's config file"),
            "the advice must say the retry deletes the config: {line}"
        );
        assert!(
            line.contains("copy it elsewhere first"),
            "the advice must say how to keep the config: {line}"
        );
    }
}

// ---- B6/B2: pending and snapshot bytes never reach a debug or error path ----
//
// The review deliberately prints exact configuration text and the store
// deliberately keeps it in a snapshot (B6). Everything else must be byte-free:
// `Debug` output lands in backtraces, test output and crashes, and an error's
// `Debug` is what a panic prints. These rows put a sentinel in every carrier and
// prove that neither the ordinary nor the alternate form can carry it, while the
// deliberate review and the stored snapshot still do.

const SENTINEL: &str = "SENTINEL-736-PENDING-BYTES";

/// A pending source whose candidate is the sentinel.
fn sentinel_pending() -> PendingSource {
    let candidate = SENTINEL.as_bytes().to_vec();
    PendingSource {
        subject: PinSubject::source_for_test("repo", Declaration::Entry(0), true),
        scope: SourceScope::External,
        display_path: PathBuf::from("/w/sentinel.toml"),
        hash: ContentHash::of(&candidate),
        key: key("/w/sentinel.toml"),
        reason: PendingReason::NeverApproved,
        candidate,
    }
}

/// A pending source for the same key whose candidate is not the sentinel, so a
/// review renders the sentinel as its removed baseline.
fn sentinel_candidate() -> PendingSource {
    let mut pending = sentinel_pending();
    pending.key = key("/w/sentinel.toml");
    pending.candidate = b"a different candidate\n".to_vec();
    pending.hash = ContentHash::of(&pending.candidate);
    pending
}

/// Both `Debug` forms, so a `derive` that forwards to the alternate form cannot
/// hide a leak.
fn debug_forms(value: &impl std::fmt::Debug) -> String {
    format!("{value:?}\n{value:#?}")
}

/// The sentinel in the two spellings a byte-carrying `Debug` could use: the
/// literal text, and `Vec<u8>`'s decimal list. Whitespace is removed so the
/// alternate (multi-line) form cannot hide the list from this check.
fn sentinel_spellings() -> [String; 2] {
    let compact = |text: &str| {
        text.chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
    };
    [
        compact(SENTINEL),
        SENTINEL
            .bytes()
            .map(|byte| format!("{byte},"))
            .collect::<String>(),
    ]
}

/// Assert that a carrier renders neither spelling of the sentinel.
fn assert_byte_free(carrier: &str) {
    let compact: String = carrier.chars().filter(|c| !c.is_whitespace()).collect();
    for spelling in sentinel_spellings() {
        assert!(!compact.contains(&spelling), "{carrier}");
    }
}

#[test]
fn no_debug_form_of_a_pending_source_carries_its_bytes() {
    let pending = sentinel_pending();
    let carrier = debug_forms(&pending);
    assert_byte_free(&carrier);
    // Redaction keeps the diagnostic: the identity is still there.
    assert!(carrier.contains("sentinel.toml"), "{carrier}");
    assert!(
        carrier.contains(&ContentHash::of(SENTINEL.as_bytes()).hex()),
        "{carrier}"
    );
    assert!(carrier.contains("redacted"), "{carrier}");
}

#[test]
fn no_debug_or_error_form_of_the_typed_refusal_carries_pending_bytes() {
    let pending = sentinel_pending();
    let key = pending.key.clone();
    let unapproved = UnapprovedSources::new(
        PathBuf::from("/w/config.toml"),
        PathBuf::from("/w/store"),
        None,
        Vec::new(),
        vec![pending],
        std::collections::BTreeSet::from([key]),
        None,
        std::collections::BTreeSet::new(),
    );
    let carrier = debug_forms(&unapproved);
    assert_byte_free(&carrier);
    // The refusal's `Display` is the deliberate diagnostic, and it is byte-free
    // too: it names the path and the digest, never the text.
    let rendered = format!("{unapproved}\n{unapproved:#}");
    assert_byte_free(&rendered);
    assert!(rendered.contains("sentinel.toml"), "{rendered}");

    // The same through `anyhow`, which is how a load or a gate reports it: a
    // panic prints the chain's `Debug`, not just its `Display`.
    let error = anyhow::anyhow!(unapproved);
    let carrier = format!("{error:?}\n{error:#?}\n{error}\n{error:#}");
    assert_byte_free(&carrier);
}

#[test]
fn no_debug_form_of_a_commit_batch_carries_approved_bytes() {
    let candidate = ApprovalCandidate {
        key: key("/w/sentinel.toml"),
        hash: hash(SENTINEL.as_bytes()),
        bytes: SENTINEL.as_bytes().to_vec(),
        activate: true,
    };
    let batch = CommitBatch {
        approve: vec![candidate],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: vec![key("/w/sentinel.toml")],
    };
    let carrier = debug_forms(&batch);
    assert_byte_free(&carrier);
    assert!(carrier.contains("sentinel.toml"), "{carrier}");
    assert!(carrier.contains("redacted"), "{carrier}");
}

#[test]
fn no_debug_form_of_a_diff_state_carries_snapshot_bytes() {
    let f = Fixture::new();
    f.create_store_dir();
    let outcome = f.commit("/w/sentinel.toml", SENTINEL.as_bytes(), 1_000);
    let state = f
        .store()
        .read_for_diff(
            &f.observe(),
            &[DiffRequest {
                key: &key("/w/sentinel.toml"),
                candidate: b"a different candidate\n",
            }],
        )
        .unwrap();
    assert!(
        state.snapshots.contains_key(&hash(SENTINEL.as_bytes())),
        "the fixture's baseline snapshot is the sentinel"
    );
    let carrier = debug_forms(&state);
    assert_byte_free(&carrier);
    // The digest is what a diagnostic may name.
    assert!(
        carrier.contains(&hash(SENTINEL.as_bytes()).hex()),
        "{carrier}"
    );

    // The deliberate places keep the literal text: the stored snapshot on disk
    // and the review transcript.
    let snapshot = f.snapshot_path(outcome.generation, SENTINEL.as_bytes());
    assert_eq!(std::fs::read(&snapshot).unwrap(), SENTINEL.as_bytes());
    let review = diff::render_review(&[diff::PendingReview::of(&sentinel_candidate(), &state)])
        .expect("the fixture is within every cap");
    assert!(
        review.contains(&format!("-{SENTINEL}")),
        "the review is the one place the snapshot's bytes are shown: {review}"
    );
}

// ---- #789 F3: a leftover sweep counts removals, failures and classes apart ----

/// The store directory as a finished removal leaves it: a lock record and
/// whatever bytes outlived the manifest, and no `pins.json`.
fn leftovers_fixture() -> (Fixture, LiveGeneration) {
    let f = Fixture::new();
    f.create_store_dir();
    let generation = LiveGeneration {
        store_id: StoreId::parse_hex("0123456789abcdef0123456789abcdef").unwrap(),
        reset_epoch: 2,
    };
    f.write_lock_record(&LockHeader::Live(generation));
    (f, generation)
}

fn plant_snapshot(f: &Fixture, hash_byte: u8) -> PathBuf {
    let name = format!(
        "pin-{}-{:064x}.toml",
        "0123456789abcdef0123456789abcdef", hash_byte
    );
    let path = f.store_dir().join(&name);
    std::fs::write(&path, b"planted\n").unwrap();
    path
}

fn plant_temporary(f: &Fixture, name: &str) -> PathBuf {
    let path = f.store_dir().join(format!("{PIN_TMP_PREFIX}{name}"));
    std::fs::write(&path, b"planted\n").unwrap();
    path
}

/// A pass that reports a **failed** unlink as a removal is the reporting defect
/// #789's review found: the operator's count then says files it never deleted are
/// gone, and a temporary is reported as a `pin-*.toml` snapshot. The second
/// half is the other defect: a failed unlink is not a failed listing, and a pass
/// that reached the end is not described as one that stopped on an error.
#[test]
fn a_leftover_sweep_separates_removals_from_failures_and_temporaries() {
    let (f, _generation) = leftovers_fixture();
    let snapshot = plant_snapshot(&f, 1);
    let temporary = plant_temporary(&f, "abandoned");
    // A directory with a snapshot's name: `unlinkat` without `AT_REMOVEDIR`
    // refuses it, which is the one way a doomed name a readable directory holds
    // survives the pass.
    let blocked = f.store_dir().join(format!(
        "pin-{}-{:064x}.toml",
        "0123456789abcdef0123456789abcdef", 2
    ));
    std::fs::create_dir(&blocked).unwrap();

    let LeftoverSweep::Swept { swept, warnings } = f.store().sweep_leftovers().unwrap() else {
        panic!("a store with a live header and no manifest is sweepable");
    };
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(swept.snapshots, 1, "one snapshot file was removed");
    assert_eq!(
        swept.temporaries, 1,
        "one temporary was removed, not a snapshot"
    );
    assert_eq!(
        swept.unlinks_failed, 1,
        "the directory could not be unlinked"
    );
    assert_eq!(
        swept.read_errors, 0,
        "every name was listed: a failed unlink is not a failed read"
    );
    assert_eq!(
        swept.stop,
        SweepStop::End,
        "a failed unlink does not stop the walk, so the pass saw the end"
    );
    assert!(
        !swept.complete(),
        "a doomed name the pass could not remove is not the whole cleanup"
    );
    assert_eq!(swept.removed(), 2, "removals, not attempts");
    assert!(!snapshot.exists(), "the snapshot is gone");
    assert!(!temporary.exists(), "the temporary is gone");
    assert!(blocked.is_dir(), "the failed name is still there");

    // Once the obstruction is a file a later pass removes it and is the whole
    // cleanup.
    std::fs::remove_dir(&blocked).unwrap();
    std::fs::write(&blocked, b"planted\n").unwrap();
    let LeftoverSweep::Swept { swept, .. } = f.store().sweep_leftovers().unwrap() else {
        panic!("the store is still sweepable");
    };
    assert_eq!(swept.snapshots, 1);
    assert_eq!(swept.unlinks_failed, 0);
    assert!(swept.complete());
}

/// Only `ENOENT` says the manifest is absent. Any other lookup error is not
/// evidence of absence on a path that is about to delete bytes.
#[test]
fn only_a_missing_manifest_admits_a_leftover_sweep() {
    assert_eq!(manifest_presence_of(Ok(())), Ok(ManifestPresence::Present));
    assert_eq!(
        manifest_presence_of(Err(rustix::io::Errno::NOENT)),
        Ok(ManifestPresence::Absent)
    );
    for error in [
        rustix::io::Errno::ACCESS,
        rustix::io::Errno::IO,
        rustix::io::Errno::NOTDIR,
        rustix::io::Errno::LOOP,
    ] {
        assert_eq!(
            manifest_presence_of(Err(error)),
            Err(error),
            "{error:?} must not read as an absent manifest"
        );
    }

    // And a manifest that is there is never swept: its snapshots are approvals.
    let f = Fixture::new();
    f.create_store_dir();
    let generation = f.commit("/w/a.toml", b"foo\n", 1000).generation;
    assert!(matches!(
        f.store().sweep_leftovers().unwrap(),
        LeftoverSweep::InUse
    ));
    assert!(
        f.snapshot_path(generation, b"foo\n").exists(),
        "an approval's snapshot was deleted by a cleanup pass"
    );
}

/// A commit that died before its `pins.json` rename leaves staged snapshot bytes
/// under an `init` header. `pins.lock` is held by the sweep, so nothing is
/// mid-flight, and no manifest means no approval names those bytes — which is why
/// the retry accepts both `init` and `live`.
#[test]
fn an_init_header_with_no_manifest_is_staged_bytes_too() {
    let f = Fixture::new();
    f.create_store_dir();
    let generation = LiveGeneration {
        store_id: StoreId::parse_hex("0123456789abcdef0123456789abcdef").unwrap(),
        reset_epoch: 1,
    };
    f.write_lock_record(&LockHeader::Init(generation));
    let staged = plant_snapshot(&f, 3);

    let LeftoverSweep::Swept { swept, .. } = f.store().sweep_leftovers().unwrap() else {
        panic!("an init header with no manifest is sweepable");
    };
    assert_eq!(swept.snapshots, 1);
    assert!(!staged.exists());
}

/// A store that never committed or removed anything has no `pins.lock`, and the
/// sweep creates nothing: it must not turn "nothing was removed" into a new inode.
#[test]
fn a_store_with_no_lock_is_not_touched_by_a_leftover_sweep() {
    let f = Fixture::new();
    f.create_store_dir();
    let snapshot = plant_snapshot(&f, 4);
    assert!(matches!(
        f.store().sweep_leftovers().unwrap(),
        LeftoverSweep::Untouched
    ));
    assert!(snapshot.exists(), "nothing was removed");
    assert!(!f.lock_path().exists(), "the sweep created a lock");
}

// --- The project Dockerfile's pin (ADR-0087 Phase 4, U15/U18/S4/S5 rows) -----

use crate::config_pins::dockerfile::DockerfilePin;
use crate::host_paths::FileIdentity;

impl Fixture {
    /// A `ProjectDockerfile` over this fixture's store, as one load reads it.
    fn dockerfile(&self, name: &str, body: &[u8]) -> ProjectDockerfile {
        let root = self.base_path().join("checkout");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join(name);
        std::fs::write(&path, body).unwrap();
        self.dockerfile_at(&path, body)
    }

    fn dockerfile_at(&self, path: &Path, body: &[u8]) -> ProjectDockerfile {
        let parent = path.parent().expect("a fixture Dockerfile has a parent");
        let context = std::fs::File::open(parent).unwrap();
        let facts = crate::host_paths::opened_dir_facts(&context.into(), &"the context").unwrap();
        let key = PinRecordKey::dockerfile(PinKey::normalized(path).unwrap());
        let tier = self.store().tier_for_tests();
        ProjectDockerfile::new(crate::config_pins::dockerfile::ProjectDockerfileParts {
            config: tier.config.clone(),
            store: tier,
            key: key.clone(),
            path: path.to_path_buf(),
            scope: crate::config_sources::SourceScope::Checkout,
            bytes: body.to_vec(),
            context: std::fs::File::open(parent).unwrap().into(),
            context_identity: FileIdentity {
                dev: facts.dev,
                ino: facts.ino,
            },
            revision: ProjectRevision::of(
                FileIdentity { dev: 1, ino: 2 },
                b"[project]\nproject = \"p\"\n",
            ),
            declared: DeclaredPinInventory::new(vec![(
                PinAlias::Dockerfile,
                Some(ContentHash::of(body)),
            )]),
            retained_keys: [key].into_iter().collect(),
        })
    }

    fn dockerfile_with_inventory(
        &self,
        path: &Path,
        body: &[u8],
        inventory: Vec<(PinAlias, Option<ContentHash>)>,
        extra_keys: Vec<PinRecordKey>,
    ) -> ProjectDockerfile {
        let mut dockerfile = self.dockerfile_at(path, body);
        let mut retained: std::collections::BTreeSet<PinRecordKey> =
            extra_keys.into_iter().collect();
        retained.insert(dockerfile.key().clone());
        let parent = path.parent().unwrap();
        let context = std::fs::File::open(parent).unwrap();
        let facts = crate::host_paths::opened_dir_facts(&context.into(), &"the context").unwrap();
        let tier = self.store().tier_for_tests();
        dockerfile =
            ProjectDockerfile::new(crate::config_pins::dockerfile::ProjectDockerfileParts {
                config: tier.config.clone(),
                store: tier,
                key: PinRecordKey::dockerfile(PinKey::normalized(path).unwrap()),
                path: path.to_path_buf(),
                scope: crate::config_sources::SourceScope::Checkout,
                bytes: body.to_vec(),
                context: std::fs::File::open(parent).unwrap().into(),
                context_identity: FileIdentity {
                    dev: facts.dev,
                    ino: facts.ino,
                },
                revision: ProjectRevision::of(FileIdentity { dev: 1, ino: 2 }, b"[project]\n"),
                declared: DeclaredPinInventory::new(inventory),
                retained_keys: retained,
            });
        dockerfile
    }

    fn approve_dockerfile(&self, dockerfile: &ProjectDockerfile, activate: bool, now_ms: i64) {
        let observed = self.observe();
        let batch = CommitBatch {
            approve: vec![ApprovalCandidate {
                key: dockerfile.key().clone(),
                hash: dockerfile.hash(),
                bytes: dockerfile.bytes().to_vec(),
                activate,
            }],
            activate: Vec::new(),
            witness: Vec::new(),
            retained_keys: vec![dockerfile.key().clone()],
        };
        self.store().update(&observed, &batch, now_ms).unwrap();
    }
}

#[test]
fn a_dockerfile_lookup_decides_pending_then_approved_and_its_pin_state() {
    let fixture = Fixture::new();
    fixture.create_store_dir();
    let dockerfile = fixture.dockerfile("Dockerfile", b"FROM scratch\n");

    match dockerfile.check().unwrap() {
        DockerfilePin::Pending(unapproved) => {
            assert_eq!(unapproved.reason(), PendingReason::NeverApproved);
            assert_eq!(unapproved.hash(), dockerfile.hash());
            let text = unapproved.to_string();
            assert!(
                text.contains("the project dockerfile") && text.contains(":dockerfile"),
                "the refusal names the subject: {text}"
            );
        }
        DockerfilePin::Approved(_) => panic!("a never-approved digest cannot be approved"),
    }
    assert_eq!(
        dockerfile.pin_state().unwrap(),
        PinState::Pending {
            hash: dockerfile.hash(),
            reason: PendingReason::NeverApproved
        }
    );

    fixture.approve_dockerfile(&dockerfile, true, 1);
    let approved = match dockerfile.check().unwrap() {
        DockerfilePin::Approved(approved) => approved,
        DockerfilePin::Pending(_) => panic!("the approved digest must be approved"),
    };
    assert!(approved.pin().active());
    assert_eq!(approved.pin().hash(), dockerfile.hash());
    assert_eq!(approved.bytes(), b"FROM scratch\n");
    assert!(
        approved.inactive_update().is_none(),
        "a fresh approval is active inside its own commit"
    );
    assert_eq!(
        dockerfile.pin_state().unwrap(),
        PinState::Approved {
            hash: dockerfile.hash(),
            active: true
        }
    );
}

#[test]
fn an_approved_but_inactive_digest_yields_one_inactive_update_that_records() {
    let fixture = Fixture::new();
    fixture.create_store_dir();
    let first = fixture.dockerfile("Dockerfile", b"FROM scratch\n");
    fixture.approve_dockerfile(&first, true, 1);
    let second = fixture.dockerfile_at(first.path(), b"FROM scratch\nRUN true\n");
    fixture.approve_dockerfile(&second, false, 2);

    // Reverting the file to the second approved version: no review, and the
    // launch owes it one active recording.
    let approved = match second.check().unwrap() {
        DockerfilePin::Approved(approved) => approved,
        DockerfilePin::Pending(_) => panic!("an approved digest needs no review"),
    };
    assert!(!approved.pin().active());
    let update = approved
        .inactive_update()
        .expect("an approved-but-inactive digest has an update");
    crate::pins_cmd::record_dockerfile_active_in(&update).unwrap();
    assert_eq!(
        second.pin_state().unwrap(),
        PinState::Approved {
            hash: second.hash(),
            active: true
        }
    );
}

#[test]
fn the_inactive_update_carries_its_approval_and_a_reset_makes_recording_a_no_op() {
    // S5: the update is derived from the approving lookup's own observation, not
    // from a reread. A store reset (or a replaced store) between the approval and
    // the recording is the existing silent no-op: nothing is recorded into a
    // store this launch never read.
    let fixture = Fixture::new();
    fixture.create_store_dir();
    let first = fixture.dockerfile("Dockerfile", b"FROM scratch\n");
    fixture.approve_dockerfile(&first, true, 1);
    let second = fixture.dockerfile_at(first.path(), b"FROM scratch\nRUN true\n");
    fixture.approve_dockerfile(&second, false, 2);
    let approved = match second.check().unwrap() {
        DockerfilePin::Approved(approved) => approved,
        DockerfilePin::Pending(_) => panic!("both digests are approved"),
    };
    let update = approved.inactive_update().expect("inactive update");
    assert_eq!(
        approved.observed(),
        fixture.observe(),
        "the update comes from the read that approved the bytes"
    );

    // The store is reset between the approval and the recording.
    fixture.store().reset(ResetMode::Normal).unwrap();
    crate::pins_cmd::record_dockerfile_active_in(&update).unwrap();
    assert_eq!(
        second.pin_state().unwrap(),
        PinState::Pending {
            hash: second.hash(),
            reason: PendingReason::NeverApproved
        },
        "the reset removed the approval; the recording was a no-op"
    );
    assert!(
        approved.inactive_update().is_some(),
        "the decision belongs to the approving read, not to a later reread"
    );
}

/// M5: a peer records this review's candidate **before** the commit reaches the
/// lock. For a Dockerfile the receipt is honest — someone did approve those bytes
/// — but only a launch may move the active digest (R16), so the peer's activation
/// survives. The sources control below keeps activation where it belongs.
#[test]
fn a_peer_won_dockerfile_approval_never_moves_the_active_digest() {
    let fixture = Fixture::new();
    fixture.create_store_dir();
    let a = fixture.dockerfile("Dockerfile", b"FROM scratch\n");
    // A peer approves A and a launch then moves the active digest forward to B.
    fixture.approve_dockerfile(&a, true, 1);
    let b = fixture.dockerfile_at(a.path(), b"FROM scratch\nRUN true\n");
    fixture.approve_dockerfile(&b, true, 2);

    // This invocation reviewed A while it was still pending, so its candidate
    // activates; the commit is what discovers the peer got there first.
    let observed = fixture.observe();
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: a.key().clone(),
            hash: a.hash(),
            bytes: a.bytes().to_vec(),
            activate: true,
        }],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: vec![a.key().clone()],
    };
    let outcome = fixture.store().update(&observed, &batch, 3).unwrap();
    assert_eq!(outcome.receipts[0].kind, ReceiptKind::AlreadyApproved);
    assert_eq!(
        a.pin_state().unwrap(),
        PinState::Approved {
            hash: a.hash(),
            active: false
        },
        "`config approve` cannot move a Dockerfile active digest"
    );
    assert_eq!(
        b.pin_state().unwrap(),
        PinState::Approved {
            hash: b.hash(),
            active: true
        },
        "the peer's activation stands"
    );
}

/// The same interleaving for a source: activation is what a fresh approval
/// records, so a peer-won source candidate still becomes active (M5's control).
#[test]
fn a_peer_won_source_approval_still_activates() {
    let fixture = Fixture::new();
    fixture.create_store_dir();
    fixture.commit("/w/a.toml", b"one\n", 1);
    fixture.commit("/w/a.toml", b"two\n", 2);
    let observed = fixture.observe();
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: key("/w/a.toml"),
            hash: hash(b"one\n"),
            bytes: b"one\n".to_vec(),
            activate: true,
        }],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: vec![key("/w/a.toml")],
    };
    let outcome = fixture.store().update(&observed, &batch, 3).unwrap();
    assert_eq!(outcome.receipts[0].kind, ReceiptKind::AlreadyApproved);
    let published = std::fs::read(fixture.pins_path()).unwrap();
    let current = Current::decode(&published).unwrap();
    assert_eq!(
        current.key_state(&key("/w/a.toml")).unwrap().active,
        hash(b"one\n"),
        "the peer-won source approval activated its digest"
    );
}

#[test]
fn the_pending_dockerfile_refusal_prints_the_exact_expect_set() {
    let fixture = Fixture::new();
    fixture.create_store_dir();
    let source_key = key("/w/other.toml");
    let body = b"FROM scratch\n";
    let path = fixture.base_path().join("checkout/Dockerfile");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, body).unwrap();
    // S4: the inventory is the complete declared set, the Dockerfile last.
    let dockerfile = fixture.dockerfile_with_inventory(
        &path,
        body,
        vec![
            (
                PinAlias::Source(crate::config_sources::SourceAlias::for_test("repo")),
                Some(hash(b"other")),
            ),
            (PinAlias::Dockerfile, Some(hash(body))),
        ],
        vec![source_key],
    );
    let text = match dockerfile.check().unwrap() {
        DockerfilePin::Pending(unapproved) => unapproved.to_string(),
        DockerfilePin::Approved(_) => panic!("nothing is approved"),
    };
    // One `sha256:` per digest: `ContentHash`'s `Display` already carries it, so
    // the flag adds none of its own (M3).
    assert!(
        text.contains(&format!(
            "--expect repo={} --expect :dockerfile={}",
            hash(b"other"),
            hash(body)
        )),
        "the exact --expect set, one flag per declared pin: {text}"
    );
    assert!(
        !text.contains("sha256:sha256:"),
        "no digest is printed with two prefixes: {text}"
    );
    assert!(
        text.contains("review it with `agent-vm config diff :dockerfile`"),
        "the review advice names the alias: {text}"
    );
}

// ---- §1.7.2: the pin store's directory route ----

/// §1.7.2's route outcomes, projected so each row can be asserted exactly:
/// [`Problem`] carries no `PartialEq` of its own.
#[derive(Debug, PartialEq, Eq)]
enum RouteProblem {
    Untrusted(AuthorityRefusal),
    Unreadable(String),
    Displaced,
}

fn route_problem(problem: Problem) -> RouteProblem {
    match problem {
        Problem::Untrusted(refusal) => RouteProblem::Untrusted(refusal),
        Problem::Unreadable(text) => RouteProblem::Unreadable(text),
        Problem::Displaced => RouteProblem::Displaced,
        other => panic!("the pin store route refused with a non-route problem: {other:?}"),
    }
}

/// `result`'s refusal for `row`; the read must not have succeeded instead.
fn refusal<T>(result: Result<T, Problem>, row: &str) -> RouteProblem {
    match result {
        Ok(_) => panic!("row {row}: the pin store route must refuse"),
        Err(problem) => route_problem(problem),
    }
}

/// §1.7.2's route table: one fixture per row, asserting the typed value the pin
/// store produces before it reads anything, in HEAD's words and order. Rows 1–8
/// are real filesystem shapes; row 9 (the store's canonical path cannot be
/// computed) needs `canonicalize` to fail for a directory the walk already
/// opened, which no stable mode does, so only its sentence's composition is
/// asserted here.
///
/// A8: passes on this phase's predecessor and after it (#863 Phase 3).
#[test]
fn pin_store_route_matches_the_table() {
    use std::os::unix::fs::symlink;

    if crate::host_paths::current_euid() == 0 {
        eprintln!("route table fixture NOT RUN: running as root, so permission rows do not hold");
        return;
    }
    let p = |path: &Path| crate::one_line::path(path).to_string();
    let q = |path: &Path| crate::one_line::quoted_path(path).to_string();
    let errno = |code: std::ffi::c_int| std::io::Error::from_raw_os_error(code).to_string();

    // Row 1: any route level, or the store, missing is the operation's own
    // absence: `Absent`, `Displaced`, `no source pin store`, `NoStore`.
    let absent = |f: &Fixture| {
        assert!(
            matches!(f.observe().state, ObservedStoreState::Absent { lock: None }),
            "a missing route level or store observes as absent"
        );
        assert_eq!(
            refusal(f.store().read_for_diff(&f.observe(), &[]), "1"),
            RouteProblem::Displaced
        );
        match f.store().reset(ResetMode::Normal) {
            Err(WriteError::Unreadable(text)) => assert_eq!(text, "no source pin store"),
            other => panic!("reset must report no source store; got {other:?}"),
        }
        assert!(matches!(
            f.store().sweep_leftovers(),
            Ok(LeftoverSweep::NoStore)
        ));
    };
    let f = Fixture::new();
    absent(&f); // no `.config` at all
    f.mkdir(&f.dotconfig(), 0o700);
    absent(&f); // no `agent-vm` directory
    f.mkdir(&f.agent_vm(), 0o700);
    absent(&f); // no `projects` directory
    f.mkdir(&f.projects(), 0o700);
    absent(&f); // no store

    // Row 2: a level up to and including `projects` that cannot be opened for a
    // reason other than `ELOOP`/`ENOTDIR` is unreadable, named by `projects` —
    // whichever of the two levels the kernel refused, because HEAD named the open
    // that failed at either.
    for level in 0..2 {
        let f = Fixture::new();
        f.store_only(0o700);
        // Readable but not searchable: `.config` is opened before `agent-vm` is
        // named inside it, and `agent-vm` before `projects`.
        let refused = if level == 0 {
            f.dotconfig()
        } else {
            f.agent_vm()
        };
        f.chmod(&refused, 0o600);
        assert_eq!(
            refusal(f.store().observe(), "2"),
            RouteProblem::Unreadable(format!(
                "opening {}: {}",
                p(&f.projects()),
                errno(libc::EACCES)
            )),
            "row 2, refusing {}",
            p(&refused)
        );
    }

    // Row 3: a level up to and including `projects` that is not a directory or
    // loops, and a symlinked `projects`, is untrusted: HEAD's own two-descriptor
    // open said `DirNotDirectory`, and a `.config` loop or non-directory must not
    // become unreadable across that change.
    let f = Fixture::new();
    f.route_only();
    let elsewhere = f.base_path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::remove_dir(f.projects()).unwrap();
    symlink(&elsewhere, f.projects()).unwrap();
    assert_eq!(
        refusal(f.store().observe(), "3a"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory),
        "a symlinked `projects` is untrusted"
    );
    let f = Fixture::new();
    std::fs::write(f.dotconfig(), b"not a directory").unwrap();
    assert_eq!(
        refusal(f.store().observe(), "3b"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory),
        "a `.config` that is not a directory is untrusted"
    );
    let f = Fixture::new();
    symlink(f.dotconfig(), f.dotconfig()).unwrap();
    assert_eq!(
        refusal(f.store().observe(), "3c"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory),
        "a `.config` that loops is untrusted"
    );

    // Row 4: `projects` fails the directory authority rule.
    let f = Fixture::new();
    f.store_only(0o700);
    f.chmod(&f.projects(), 0o770);
    assert_eq!(
        refusal(f.store().observe(), "4"),
        RouteProblem::Untrusted(AuthorityRefusal::DirWritable)
    );

    // Row 5: the store is a symbolic link, or is not a directory.
    let f = Fixture::new();
    f.store_only(0o700);
    let moved = f.base_path().join("moved-store");
    std::fs::rename(f.store_dir(), &moved).unwrap();
    symlink(&moved, f.store_dir()).unwrap();
    assert_eq!(
        refusal(f.store().observe(), "5a"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory)
    );
    let f = Fixture::new();
    f.route_only();
    std::fs::write(f.store_dir(), b"not a directory").unwrap();
    assert_eq!(
        refusal(f.store().observe(), "5b"),
        RouteProblem::Untrusted(AuthorityRefusal::DirNotDirectory)
    );

    // Row 6 (§1.7.6 S5): the store cannot be opened for another reason — an owner
    // who may search but not read it — is unreadable, named by the store.
    let f = Fixture::new();
    f.store_only(0o300);
    assert_eq!(
        refusal(f.store().observe(), "6"),
        RouteProblem::Unreadable(format!(
            "opening {}: {}",
            p(&f.store_dir()),
            errno(libc::EACCES)
        ))
    );

    // Row 7: the store fails the directory authority rule.
    let f = Fixture::new();
    f.store_only(0o770);
    assert_eq!(
        refusal(f.store().observe(), "7"),
        RouteProblem::Untrusted(AuthorityRefusal::DirWritable)
    );

    // Row 8: the store resolves inside the active project (an `agent-vm` alias).
    let f = Fixture::new();
    let evil = f.project.path().join("evil/projects");
    std::fs::create_dir_all(&evil).unwrap();
    f.mkdir(&f.dotconfig(), 0o700);
    symlink(f.project.path().join("evil"), f.agent_vm()).unwrap();
    f.mkdir(&f.store_dir(), 0o700);
    assert_eq!(
        refusal(f.store().observe(), "8"),
        RouteProblem::Unreadable(format!(
            "config: {}: the project config refuses a store directory that resolves inside the active project",
            q(&f.config_path())
        ))
    );

    // Row 9: no stable fixture exists (see this test's doc comment), so the
    // sentence and the way the store carries it — the alias check's typed
    // `Unresolvable` refusal, rendered by `into_error` and escaped into
    // `Unreadable` — are asserted on their own.
    let f = Fixture::new();
    let kind = std::io::ErrorKind::NotFound;
    assert_eq!(
        route_problem(Problem::Unreadable(crate::authority_manifest::error_chain(
            &crate::project_config::ProjectRouteRefusal::Unresolvable(kind)
                .into_error(&f.config_path())
        ))),
        RouteProblem::Unreadable(format!(
            "config: {}: resolving project store directory failed ({kind:?})",
            q(&f.config_path())
        ))
    );
}

/// N1 for the pin store (§1.7.6 S4): a `.config` the owner can search but not
/// read refuses the store in §1.7.2 row 2's words, because the descriptor walk
/// opens the level HEAD only traversed by pathname. HEAD proceeds (and observes
/// the empty store as absent), so A7: fails on this phase's predecessor, passes
/// after it.
#[test]
fn a_dotconfig_the_owner_can_search_but_not_read_makes_the_pin_store_unreadable() {
    if crate::host_paths::current_euid() == 0 {
        eprintln!("N1 fixture NOT RUN: running as root, so permission rows do not hold");
        return;
    }
    let f = Fixture::new();
    f.store_only(0o700);
    f.chmod(&f.dotconfig(), 0o100);
    assert_eq!(
        refusal(f.store().observe(), "N1"),
        RouteProblem::Unreadable(format!(
            "opening {}: {}",
            crate::one_line::path(&f.projects()),
            std::io::Error::from_raw_os_error(libc::EACCES)
        ))
    );
    f.chmod(&f.dotconfig(), 0o755);
    assert!(
        matches!(f.observe().state, ObservedStoreState::Absent { lock: None }),
        "restoring the mode makes the same store readable again"
    );
}

// ---- #804: schema v3 runtime-hook purpose and diff ----

#[test]
fn v3_runtime_hook_records_round_trip_and_store_a_snapshot() {
    let fixture = Fixture::new();
    fixture.create_store_dir();
    let hook_path = "/w/.agent-vm.runtime.sh";
    let hook_key = runtime_hook_key(hook_path);
    let first = b"export HOOK_V=one\n";
    let first_hash = hash(first);
    let observed = fixture.observe();
    let batch = CommitBatch {
        approve: vec![ApprovalCandidate {
            key: hook_key.clone(),
            hash: first_hash,
            bytes: first.to_vec(),
            activate: true,
        }],
        activate: Vec::new(),
        witness: Vec::new(),
        retained_keys: vec![hook_key.clone()],
    };
    let committed = fixture.store().update(&observed, &batch, 1_000).unwrap();

    let manifest = std::fs::read_to_string(fixture.pins_path()).unwrap();
    assert!(manifest.starts_with(r#"{"v":3,"#), "{manifest}");
    assert!(
        manifest.contains(r#""purpose":"runtime_hook""#),
        "{manifest}"
    );
    let snapshot = fixture
        .store_dir()
        .join(snapshot_name(committed.generation.store_id, &first_hash));
    assert_eq!(
        std::fs::read(&snapshot).unwrap(),
        first,
        "a runtime hook approval stores its reviewed snapshot"
    );
    let current = Current::decode(manifest.as_bytes()).unwrap();
    assert_eq!(
        current.lookup(&hook_key, &first_hash),
        Lookup::Approved { active: true }
    );

    // A changed hook reviews against its stored approved baseline.
    let second = b"export HOOK_V=two\n";
    let state = fixture
        .store()
        .read_for_diff(
            &fixture.observe(),
            &[DiffRequest {
                key: &hook_key,
                candidate: second,
            }],
        )
        .unwrap();
    assert_eq!(
        state.snapshots.get(&first_hash).map(String::as_str),
        Some("export HOOK_V=one\n")
    );
    let pending = PendingSource {
        subject: PinSubject::RuntimeHook,
        scope: SourceScope::Checkout,
        display_path: PathBuf::from(hook_path),
        key: hook_key.clone(),
        hash: hash(second),
        reason: PendingReason::Changed {
            last_active: first_hash,
        },
        candidate: second.to_vec(),
    };
    let (reviews, _) = prompt::reviews(std::slice::from_ref(&pending), &state);
    let transcript = diff::render_review(&reviews).unwrap();
    assert!(transcript.contains("-export HOOK_V=one\n"), "{transcript}");
    assert!(transcript.contains("+export HOOK_V=two\n"), "{transcript}");
}

#[test]
fn a_peer_won_runtime_hook_approval_still_activates_like_a_source() {
    let fixture = Fixture::new();
    fixture.create_store_dir();
    let hook_key = runtime_hook_key("/w/.agent-vm.runtime.sh");
    let one = b"one\n";
    let two = b"two\n";
    let commit = |body: &[u8], now| {
        let observed = fixture.observe();
        fixture
            .store()
            .update(
                &observed,
                &CommitBatch {
                    approve: vec![ApprovalCandidate {
                        key: hook_key.clone(),
                        hash: hash(body),
                        bytes: body.to_vec(),
                        activate: true,
                    }],
                    activate: Vec::new(),
                    witness: Vec::new(),
                    retained_keys: vec![hook_key.clone()],
                },
                now,
            )
            .unwrap();
    };
    commit(two, 1);
    let observed = fixture.observe();
    let outcome = fixture
        .store()
        .update(
            &observed,
            &CommitBatch {
                approve: vec![ApprovalCandidate {
                    key: hook_key.clone(),
                    hash: hash(one),
                    bytes: one.to_vec(),
                    activate: true,
                }],
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: vec![hook_key.clone()],
            },
            2,
        )
        .unwrap();
    assert_eq!(outcome.receipts[0].kind, ReceiptKind::Approved);
    let current = Current::decode(&std::fs::read(fixture.pins_path()).unwrap()).unwrap();
    assert_eq!(
        current.key_state(&hook_key).unwrap().active,
        hash(one),
        "hook approvals follow the source activation rule, not the Dockerfile one"
    );
}

#[test]
fn v3_decodes_runtime_hook_and_v2_cannot_name_it() {
    let record = one_record(
        "runtime_hook",
        "/w/.agent-vm.runtime.sh",
        H1,
        &approval(H1, 1, 1),
    );
    let v3 = format!(r#"{{"v":3,"store_id":"{ID}","reset_epoch":1,"records":[{record}]}}"#);
    let current = Current::decode(v3.as_bytes()).unwrap();
    let key = runtime_hook_key("/w/.agent-vm.runtime.sh");
    assert_eq!(key.purpose(), PinPurpose::RuntimeHook);
    assert_eq!(
        current.lookup(&key, &hash_of(H1)),
        Lookup::Approved { active: true }
    );
    assert_eq!(
        decode_error(&valid_manifest_v2_json(ID, 1, &record)),
        DecodeFailure::Undecodable,
        "v2 cannot express the runtime_hook purpose"
    );
    assert_eq!(
        decode_error(&v3.replace("\"v\":3", "\"v\":4")),
        DecodeFailure::Newer { v: 4 }
    );
}

#[test]
fn runtime_hook_and_source_approvals_at_the_same_path_are_purpose_isolated() {
    let fixture = Fixture::new();
    fixture.create_store_dir();
    let path = "/w/.agent-vm.runtime.sh";
    let hook_key = PinRecordKey::runtime_hook(pin_key(path));
    let source_key = PinRecordKey::source(pin_key(path));
    assert_ne!(hook_key, source_key);
    let hook = b"export HOOK=1\n";
    let source = b"export HOOK=1\n";
    let observed = fixture.observe();
    fixture
        .store()
        .update(
            &observed,
            &CommitBatch {
                approve: vec![ApprovalCandidate {
                    key: hook_key.clone(),
                    hash: hash(hook),
                    bytes: hook.to_vec(),
                    activate: true,
                }],
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: vec![hook_key.clone(), source_key.clone()],
            },
            1_000,
        )
        .unwrap();
    let current = Current::decode(&std::fs::read(fixture.pins_path()).unwrap()).unwrap();
    assert_eq!(
        current.lookup(&hook_key, &hash(hook)),
        Lookup::Approved { active: true }
    );
    assert_eq!(
        current.lookup(&source_key, &hash(source)),
        Lookup::Unapproved(PendingReason::NeverApproved),
        "approving the hook must not approve a source at the same path"
    );

    // And the reverse with a distinct digest: approving the source at that path
    // for H2 does not approve a runtime hook for H2.
    let source_other = b"export HOOK=2\n";
    let observed = fixture.observe();
    fixture
        .store()
        .update(
            &observed,
            &CommitBatch {
                approve: vec![ApprovalCandidate {
                    key: source_key.clone(),
                    hash: hash(source_other),
                    bytes: source_other.to_vec(),
                    activate: true,
                }],
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: vec![hook_key.clone(), source_key.clone()],
            },
            2_000,
        )
        .unwrap();
    let current = Current::decode(&std::fs::read(fixture.pins_path()).unwrap()).unwrap();
    assert_eq!(
        current.lookup(&hook_key, &hash(source_other)),
        Lookup::Unapproved(PendingReason::Changed {
            last_active: hash(hook)
        }),
        "source approval did not add the hook digest"
    );
    assert_eq!(
        current.lookup(&source_key, &hash(source_other)),
        Lookup::Approved { active: true }
    );
}

#[test]
fn approved_runtime_hook_requires_a_matching_hash_witness() {
    let fixture = Fixture::new();
    fixture.create_store_dir();
    let path = "/w/.agent-vm.runtime.sh";
    let hook_key = PinRecordKey::runtime_hook(pin_key(path));
    let source_key = PinRecordKey::source(pin_key(path));
    let hook_bytes = b"export HOOK=1\n";
    let source_bytes = b"export SOURCE=1\n";
    let observed = fixture.observe();
    fixture
        .store()
        .update(
            &observed,
            &CommitBatch {
                approve: vec![
                    ApprovalCandidate {
                        key: hook_key.clone(),
                        hash: hash(hook_bytes),
                        bytes: hook_bytes.to_vec(),
                        activate: true,
                    },
                    ApprovalCandidate {
                        key: source_key.clone(),
                        hash: hash(source_bytes),
                        bytes: source_bytes.to_vec(),
                        activate: true,
                    },
                ],
                activate: Vec::new(),
                witness: Vec::new(),
                retained_keys: vec![hook_key.clone(), source_key.clone()],
            },
            1_000,
        )
        .unwrap();
    let current = Current::decode(&std::fs::read(fixture.pins_path()).unwrap()).unwrap();
    let hook = crate::config_pins::ProjectRuntimeHook::new(
        PathBuf::from(path),
        SourceScope::Checkout,
        crate::config_pins::RuntimeHookScript::for_test("export HOOK=1\n"),
    )
    .unwrap();

    let wrong = ApprovedHashMatch::find(&current, &source_key, &hash(source_bytes))
        .expect("the source lookup is approved");
    assert!(
        crate::config_pins::ApprovedRuntimeHook::new(hook.clone(), wrong).is_none(),
        "a witness for another key must not approve the runtime hook"
    );

    let matched = ApprovedHashMatch::find(&current, &hook_key, &hook.hash())
        .expect("the hook lookup is approved");
    let approved = crate::config_pins::ApprovedRuntimeHook::new(hook.clone(), matched)
        .expect("the matching witness approves the hook");
    assert_eq!(approved.pin().key(), hook.key());
    assert_eq!(approved.pin().hash(), hook.hash());
}
