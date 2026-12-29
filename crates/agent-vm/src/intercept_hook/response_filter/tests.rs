use std::{io::Write as _, path::Path};

use proptest::prelude::*;
use serde_json::{Value, json};

use super::super::{UpstreamRequest, UpstreamTransport, forward_github_api_with};
use super::*;

const TOKEN: &str = "SYNTHETIC-CLONE-TOKEN-1012";
const JSON_TYPE: &str = "application/json; charset=utf-8";

fn gzip(body: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

/// One canned upstream response, and the request headers that reached it.
struct Upstream {
    status: u16,
    headers: Vec<(&'static str, &'static str)>,
    body: Vec<u8>,
    sent: std::cell::RefCell<Vec<(String, Vec<u8>)>>,
}

impl Upstream {
    fn new(
        status: u16,
        headers: &[(&'static str, &'static str)],
        body: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            status,
            headers: headers.to_vec(),
            body: body.into(),
            sent: Default::default(),
        }
    }

    fn json(body: impl Into<Vec<u8>>) -> Self {
        Self::new(200, &[("content-type", JSON_TYPE)], body)
    }

    /// Run the real forwarder and split what the guest would receive.
    fn forward(&self, request_headers: &str) -> (String, Vec<u8>) {
        self.get("/repos/allowed/repo", request_headers)
    }

    fn get(&self, path: &str, request_headers: &str) -> (String, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = state_dir_with_gh(dir.path());
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: api.github.com\r\n{request_headers}\r\n");
        let response = forward_github_api_with(
            request.as_bytes(),
            &["allowed/repo".to_string()],
            &state_dir,
            self,
        )
        .unwrap();
        let raw = response.as_bytes();
        let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8(raw[..split + 2].to_vec()).unwrap();
        (head, raw[split + 4..].to_vec())
    }

    fn assert_withheld(&self) {
        let (head, body) = self.forward("");
        assert!(head.starts_with("HTTP/1.1 502 "), "{head}");
        let body = String::from_utf8(body).unwrap();
        assert!(body.contains("GitHub response withheld"), "{body}");
        assert!(!body.contains(TOKEN), "{body}");
    }

    fn assert_untouched(&self) {
        self.assert_untouched_at("/repos/allowed/repo");
    }

    fn assert_untouched_at(&self, path: &str) {
        let (head, body) = self.get(path, "");
        assert!(head.starts_with(&format!("HTTP/1.1 {} ", self.status)));
        assert_eq!(body, self.body);
        for (name, value) in &self.headers {
            assert!(head.contains(&format!("\r\n{name}: {value}\r\n")), "{head}");
        }
    }
}

impl UpstreamTransport for Upstream {
    fn send(&self, request: &UpstreamRequest) -> Result<UpstreamResponse> {
        self.sent.replace(request.headers.clone());
        Ok(UpstreamResponse {
            status: self.status,
            reason: "OK".to_string(),
            headers: self
                .headers
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            body: self.body.clone(),
        })
    }
}

fn state_dir_with_gh(root: &Path) -> std::path::PathBuf {
    let secrets = root.join("project.secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::write(secrets.join("gh"), b"GH-TOKEN-1012\n").unwrap();
    root.join("project")
}

fn repository_body() -> String {
    format!(r#"{{"id":1,"temp_clone_token":"{TOKEN}","name":"repo"}}"#)
}

#[test]
fn nulls_the_token_at_any_depth_and_keeps_every_other_byte() {
    // Odd spacing, number spellings and escapes must survive the rewrite.
    let body = format!(
        "{{ \"temp_clone_token\" : \"{TOKEN}\",\n \"n\": 1.50e+2, \"s\": \"\\u0041\\\"temp_clone_token\\\":\",\n \
         \"head\":{{\"repo\":{{\"temp_clone_token\":\"{TOKEN}\"}}}},\n \
         \"items\":[{{\"parent\":{{\"temp_clone_token\":\"{TOKEN}\",\"x\":[]}}}}]}}"
    );
    let upstream = Upstream::json(body.clone());

    let (head, got) = upstream.forward("");

    let want = body.replace(&format!("\"{TOKEN}\""), "null");
    assert_eq!(String::from_utf8(got).unwrap(), want);
    assert!(
        head.contains(&format!("Content-Length: {}\r\n", want.len())),
        "{head}"
    );
}

#[test]
fn catches_escaped_and_duplicate_keys_and_non_string_values() {
    for (body, want) in [
        (
            r#"{"temp_clone_tok\u0065n":"T"}"#,
            r#"{"temp_clone_tok\u0065n":null}"#,
        ),
        (
            r#"{"temp\u005fclone\u005Ftoken":"T"}"#,
            r#"{"temp\u005fclone\u005Ftoken":null}"#,
        ),
        (
            r#"{"temp_clone_token":"T","temp_clone_token":null,"temp_clone_token":"U"}"#,
            r#"{"temp_clone_token":null,"temp_clone_token":null,"temp_clone_token":null}"#,
        ),
        (
            r#"[{"temp_clone_token":{"a":["}",{}]}},{"temp_clone_token":12}]"#,
            r#"[{"temp_clone_token":null},{"temp_clone_token":null}]"#,
        ),
    ] {
        let (_, got) = Upstream::json(body).forward("");
        assert_eq!(String::from_utf8(got).unwrap(), want, "{body}");
    }
}

#[test]
fn leaves_a_response_without_a_token_byte_identical() {
    let clean = r#"{"temp_clone_token":null,"note":"temp_clone_token","a":"b\\"}"#;
    Upstream::new(
        200,
        &[("content-type", JSON_TYPE), ("etag", "\"abc\"")],
        clean,
    )
    .assert_untouched();
    Upstream::new(
        200,
        &[("content-type", JSON_TYPE), ("content-encoding", "gzip")],
        gzip(clean.as_bytes()),
    )
    .assert_untouched();
    Upstream::json("").assert_untouched();
    Upstream::new(304, &[("etag", "\"abc\"")], "").assert_untouched();
}

const FILE_TYPES: [&str; 6] = [
    "application/vnd.github.raw+json; charset=utf-8",
    "application/vnd.github.v3.raw+json",
    "application/vnd.github.html+json; charset=utf-8",
    "application/vnd.github.v3.html+json",
    "application/vnd.github.v3.raw; charset=utf-8",
    "application/octet-stream",
];

#[test]
fn forwards_file_downloads_unread() {
    for path in [
        "/repos/allowed/repo/contents/README.md",
        "/repos/allowed/repo/contents/a%20dir/caf%C3%A9.json?ref=main",
        "/repos/allowed/repo/contents/100%25.json",
        "/repos/allowed/repo/readme",
        "/repos/allowed/repo/readme/docs",
        "/repos/allowed/repo/license",
        "/repos/allowed/repo/git/blobs/0123abc",
    ] {
        for media_type in FILE_TYPES {
            // A repository's own JSON file may use the key.
            Upstream::new(200, &[("content-type", media_type)], repository_body())
                .assert_untouched_at(path);
        }
    }
}

#[test]
fn redacts_a_file_media_type_outside_a_plain_file_endpoint() {
    for path in [
        "/repos/allowed/repo",
        "/repos/allowed/repo/forks",
        "/repos/allowed/repo/contents",
        "/repos/allowed/repo/contents/",
        "/repos/allowed/repo/contents//a",
        "/repos/allowed/repo//contents/a",
        "/repos/allowed/repo/contents/./a",
        "/repos/allowed/repo/contents/a%252e",
        "/repos/allowed/repo/Contents/a",
        "/repos/allowed/repo/cont%65nts/a",
        "/repos/allowed/repo/pulls?x=/contents/a",
        "/repos/allowed/repo/git/blobs/a/b",
    ] {
        for media_type in FILE_TYPES {
            let upstream = Upstream::new(200, &[("content-type", media_type)], repository_body());
            let (_, got) = upstream.get(path, "");
            assert!(
                !String::from_utf8(got).unwrap().contains(TOKEN),
                "{path} {media_type}"
            );
        }
    }
}

#[test]
fn only_a_get_of_an_unambiguous_path_serves_file_bytes() {
    let path = "/repos/allowed/repo/contents/a";
    assert!(serves_file_bytes("GET", path));
    assert!(!serves_file_bytes("PUT", path));
    // The forwarder rejects these before the filter sees them.
    for path in [
        "/repos/allowed/repo/contents/../a",
        "/repos/allowed/repo/contents/%2e%2e",
        "/repos/allowed/repo/contents/a%2Fb",
        "/repos/allowed/repo/contents/a%5cb",
    ] {
        assert!(!serves_file_bytes("GET", path), "{path}");
    }
}

#[test]
fn redacts_json_mislabelled_as_another_type_even_when_gzipped() {
    for media_type in ["text/plain", "application/vnd.github.diff"] {
        let upstream = Upstream::new(
            200,
            &[("content-type", media_type), ("content-encoding", "gzip")],
            gzip(repository_body().as_bytes()),
        );
        let (head, got) = upstream.forward("Accept-Encoding: gzip\r\n");
        assert!(!String::from_utf8(got).unwrap().contains(TOKEN));
        assert!(!head.contains("content-encoding"), "{head}");
    }
}

#[test]
fn forwards_other_media_types_that_are_not_json_as_they_came() {
    let diff = format!("+{}\n", repository_body());
    for media_type in [
        "text/html; charset=utf-8",
        "application/zip",
        "application/vnd.github.diff; charset=utf-8",
        "application/vnd.github.patch; charset=utf-8",
        "application/vnd.github.sha; charset=utf-8",
    ] {
        Upstream::new(200, &[("content-type", media_type)], diff.clone()).assert_untouched();
        Upstream::new(
            200,
            &[("content-type", media_type), ("content-encoding", "gzip")],
            gzip(diff.as_bytes()),
        )
        .assert_untouched();
    }
    // Being undecodable is not grounds to withhold these.
    Upstream::new(
        200,
        &[
            ("content-type", "application/zip"),
            ("content-encoding", "gzip"),
        ],
        "not gzip",
    )
    .assert_untouched();
}

#[test]
fn inspects_json_suffixes_and_responses_that_declare_no_single_type() {
    let headers: [&[(&str, &str)]; 5] = [
        // What the transport reports for a value it cannot read.
        &[("content-type", "")],
        &[("Content-Type", "Application/JSON")],
        &[("content-type", "application/vnd.github+json")],
        &[],
        &[("content-type", "text/plain"), ("content-type", JSON_TYPE)],
    ];
    for headers in headers {
        let (_, got) = Upstream::new(200, headers, repository_body()).forward("");
        assert!(
            !String::from_utf8(got).unwrap().contains(TOKEN),
            "{headers:?}"
        );
    }
}

#[test]
fn rewrites_a_gzip_response_as_plain_json() {
    let upstream = Upstream::new(
        200,
        &[
            ("content-type", JSON_TYPE),
            ("content-encoding", "gzip"),
            ("accept-ranges", "bytes"),
            ("etag", "\"abc\""),
        ],
        gzip(repository_body().as_bytes()),
    );

    let (head, got) = upstream.forward("Accept-Encoding: gzip\r\n");

    let got = String::from_utf8(got).unwrap();
    assert_eq!(got, r#"{"id":1,"temp_clone_token":null,"name":"repo"}"#);
    assert!(head.contains(&format!("Content-Length: {}\r\n", got.len())));
    assert!(head.contains("\r\netag: W/\"abc\"\r\n"), "{head}");
    assert!(!head.contains("content-encoding"), "{head}");
    assert!(!head.contains("accept-ranges"), "{head}");
}

#[test]
fn keeps_an_etag_that_is_already_weak() {
    let upstream = Upstream::new(
        200,
        &[("content-type", JSON_TYPE), ("etag", "W/\"abc\"")],
        repository_body(),
    );
    let (head, _) = upstream.forward("");
    assert!(head.contains("\r\netag: W/\"abc\"\r\n"), "{head}");
}

#[test]
fn withholds_a_json_response_it_cannot_inspect() {
    let body = repository_body();
    let truncated = &body[..body.len() - 3];
    for invalid in [
        truncated.as_bytes(),
        format!("{body}{body}").as_bytes(),
        format!("/**/cb({body})").as_bytes(),
        b"{\"a\":\"\xff\"}",
        br#"{"\ud800":1}"#,
    ] {
        Upstream::json(invalid).assert_withheld();
    }

    let compressed = gzip(body.as_bytes());
    let mut trailing = compressed.clone();
    trailing.extend_from_slice(b"junk");
    let bomb = gzip(&vec![b' '; MAX_DECODED_BYTES + 1]);
    for (encoding, encoded) in [
        ("gzip", compressed[..compressed.len() - 4].to_vec()),
        ("gzip", trailing),
        ("gzip", bomb),
        ("gzip", body.clone().into_bytes()),
        ("br", compressed.clone()),
        ("gzip, gzip", compressed.clone()),
    ] {
        Upstream::new(
            200,
            &[("content-type", JSON_TYPE), ("content-encoding", encoding)],
            encoded,
        )
        .assert_withheld();
    }

    // A range holding the token alone is valid JSON.
    for media_type in [JSON_TYPE, "text/plain"] {
        Upstream::new(206, &[("content-type", media_type)], format!("\"{TOKEN}\""))
            .assert_withheld();
    }
    for media_type in [
        "application/javascript; charset=utf-8",
        "text/javascript",
        "multipart/byteranges; boundary=x",
    ] {
        Upstream::new(200, &[("content-type", media_type)], body.clone()).assert_withheld();
    }
}

#[test]
fn reads_every_member_of_a_gzip_stream() {
    let mut body = gzip(b"[");
    body.extend(gzip(format!("{}]", repository_body()).as_bytes()));
    let upstream = Upstream::new(
        200,
        &[("content-type", JSON_TYPE), ("content-encoding", "gzip")],
        body,
    );
    let (_, got) = upstream.forward("");
    assert_eq!(
        String::from_utf8(got).unwrap(),
        r#"[{"id":1,"temp_clone_token":null,"name":"repo"}]"#
    );
}

#[test]
fn asks_upstream_only_for_encodings_it_can_decode() {
    for (guest, want) in [
        ("", None),
        ("Accept-Encoding: gzip\r\n", Some("gzip")),
        ("accept-encoding: br, GZIP;q=0.5\r\n", Some("gzip")),
        (
            "Accept-Encoding: br\r\nAccept-Encoding: gzip\r\n",
            Some("gzip"),
        ),
        ("Accept-Encoding: br, zstd\r\n", Some("identity")),
        ("Accept-Encoding: gzip;q=0\r\n", Some("identity")),
        ("Accept-Encoding: *\r\n", Some("identity")),
    ] {
        let upstream = Upstream::json("{}");
        upstream.forward(guest);
        let sent = upstream.sent.borrow();
        let got: Vec<_> = sent
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("accept-encoding"))
            .map(|(_, value)| std::str::from_utf8(value).unwrap())
            .collect();
        assert_eq!(got, want.into_iter().collect::<Vec<_>>(), "{guest:?}");
    }
}

fn json_tree() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        ".*".prop_map(Value::from),
    ];
    let key = prop_oneof![Just(CREDENTIAL_KEY.to_string()), ".*"];
    leaf.prop_recursive(5, 48, 6, move |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::from),
            prop::collection::vec((key.clone(), inner), 0..6)
                .prop_map(|entries| Value::Object(entries.into_iter().collect())),
        ]
    })
}

fn null_in_tree(value: &mut Value) {
    match value {
        Value::Array(items) => items.iter_mut().for_each(null_in_tree),
        Value::Object(members) => {
            for (key, member) in members {
                if key == CREDENTIAL_KEY {
                    *member = json!(null);
                } else {
                    null_in_tree(member);
                }
            }
        }
        _ => {}
    }
}

proptest! {
    #[test]
    fn text_redaction_agrees_with_tree_redaction(tree in json_tree(), pretty in any::<bool>()) {
        let text = if pretty {
            serde_json::to_string_pretty(&tree).unwrap()
        } else {
            serde_json::to_string(&tree).unwrap()
        };
        let mut want = tree;
        null_in_tree(&mut want);

        let got = null_credential_values(text.as_bytes()).unwrap();

        let got = got.unwrap_or_else(|| text.into_bytes());
        prop_assert_eq!(serde_json::from_slice::<Value>(&got).unwrap(), want);
    }
}
