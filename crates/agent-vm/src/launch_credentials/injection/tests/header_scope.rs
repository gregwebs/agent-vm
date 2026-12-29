//! Which header fields each built-in secret is substituted in (#1013).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

use super::*;

const GITHUB_HOSTS: [&str; 5] = [
    secrets::GITHUB_API_HOST,
    secrets::GITHUB_HOST,
    secrets::GITHUB_CODELOAD_HOST,
    secrets::GITHUB_RAW_HOST,
    secrets::GITHUB_OBJECTS_HOST,
];

/// The engine fixture with the GitHub secret's real value.
fn github_fixture() -> (
    tempfile::TempDir,
    microsandbox_network::config::NetworkConfig,
    String,
) {
    let (dir, config, sentinels) = engine_fixture();
    let real = sentinels
        .into_iter()
        .find(|(placeholder, _)| placeholder == secrets::GH_TOKEN_PLACEHOLDER)
        .unwrap()
        .1;
    (dir, config, real)
}

/// `gh` and API clients send `token`/`Bearer`; git sends `Basic`.
#[test]
fn github_token_is_substituted_in_every_authorization_form() {
    let (_dir, config, real) = github_fixture();
    let p = secrets::GH_TOKEN_PLACEHOLDER;
    let basic = |token: &str| BASE64.encode(format!("x-access-token:{token}"));
    for host in GITHUB_HOSTS {
        for name in ["Authorization", "authorization", "AUTHORIZATION"] {
            for (sent, expected) in [
                (format!("Bearer {p}"), format!("Bearer {real}")),
                (format!("token {p}"), format!("token {real}")),
                (
                    format!("Basic {}", basic(p)),
                    format!("Basic {}", basic(&real)),
                ),
                (
                    format!("basic {}", basic(p)),
                    format!("Basic {}", basic(&real)),
                ),
            ] {
                // Repeated fields are each substituted.
                let request = format!(
                    "GET / HTTP/1.1\r\nHost: {host}\r\n{name}: {sent}\r\n{name}: {sent}\r\n\r\n"
                );
                let out = engine_outcome(&config, host, true, request.as_bytes()).unwrap();
                assert_eq!(out, request.replace(&sent, &expected), "{host}");
            }
        }
    }
}

/// Outside `Authorization` the placeholder is forwarded as-is, wherever it is.
#[test]
fn github_placeholder_outside_authorization_is_forwarded_unsubstituted() {
    let (_dir, config, _real) = github_fixture();
    let p = secrets::GH_TOKEN_PLACEHOLDER;
    let basic = BASE64.encode(format!("x:{p}"));
    for host in GITHUB_HOSTS {
        let request = format!(
            "POST /o/r?access_token={p} HTTP/1.1\r\nHost: {host}\r\n\
             X-Anything: {p}\r\nX-Anything: token {p}\r\nCookie: t={p}\r\n\
             User-Agent: {p}\r\nX-Api-Key: {p}\r\nProxy-Authorization: Basic {basic}\r\n\
             X-Authorization: Bearer {p}\r\nContent-Length: {}\r\n\r\n{p}",
            p.len()
        );
        let out = engine_outcome(&config, host, true, request.as_bytes()).unwrap();
        assert_eq!(out, request, "{host}");
    }
}

/// The hook lets an unapproved repository through anonymously by removing
/// `Authorization`, and it runs after substitution. No other header may carry
/// the token past it.
#[test]
fn unapproved_repository_request_carries_no_github_token() {
    let (_dir, config, real) = github_fixture();
    let p = secrets::GH_TOKEN_PLACEHOLDER;
    let request = format!(
        "GET /victim/private.git/info/refs?service=git-upload-pack HTTP/1.1\r\n\
         Host: github.com\r\nAuthorization: token {p}\r\nX-Anything: {p}\r\n\r\n"
    );
    let substituted =
        engine_outcome(&config, secrets::GITHUB_HOST, true, request.as_bytes()).unwrap();
    let forwarded = String::from_utf8(crate::intercept_hook::strip_authorization_from_request(
        substituted.as_bytes(),
    ))
    .unwrap();
    assert!(!forwarded.contains(&real), "{forwarded}");
    assert!(forwarded.contains(&format!("X-Anything: {p}\r\n")));
}

#[test]
fn github_header_scope_holds_over_http2() {
    let (_dir, config, real) = github_fixture();
    let p = secrets::GH_TOKEN_PLACEHOLDER;
    let authorization = format!("token {p}");
    let request = http2_request(&[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", secrets::GITHUB_HOST),
        (":path", "/"),
        ("authorization", &authorization),
        ("x-anything", p),
    ]);
    let out = microsandbox_network::secrets::handler::SecretsHandler::new(
        &config.secrets,
        secrets::GITHUB_HOST,
        true,
    )
    .substitute(&request)
    .unwrap()
    .into_owned();
    // The engine re-encodes without Huffman coding, so values are literal.
    let out = String::from_utf8_lossy(&out);
    assert!(out.contains(&format!("token {real}")));
    assert_eq!(out.matches(&real).count(), 1);
    assert_eq!(out.matches(p).count(), 1);
}

/// An HTTP/2 preface, empty SETTINGS and one HEADERS frame whose fields are
/// HPACK literals without indexing or Huffman coding.
fn http2_request(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in fields {
        block.push(0);
        for text in [name, value] {
            assert!(text.len() < 127, "needs a multi-byte HPACK length");
            block.push(text.len() as u8);
            block.extend_from_slice(text.as_bytes());
        }
    }
    let mut out = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    out.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&(block.len() as u32).to_be_bytes()[1..]);
    // HEADERS, END_STREAM | END_HEADERS, stream 1.
    out.extend_from_slice(&[1, 5, 0, 0, 0, 1]);
    out.extend_from_slice(&block);
    out
}

/// Every built-in secret names its credential fields: the SDK reads an empty
/// list as "every header".
#[test]
fn each_built_in_secret_substitutes_only_in_its_credential_headers() {
    let (_dir, config, sentinels) = engine_fixture();
    // Anthropic, OpenAI, OpenCode's OpenAI, GitHub, Copilot and Antigravity,
    // plus the static OpenCode keys.
    assert_eq!(
        config.secrets.secrets.len(),
        6 + secrets::OPENCODE_API_PROVIDERS.len()
    );
    for entry in &config.secrets.secrets {
        let p = &entry.placeholder;
        let real = &sentinels.iter().find(|(name, _)| name == p).unwrap().1;
        // Kimi speaks the Anthropic protocol, which uses `x-api-key`.
        let fields: &[&str] = if entry.env_var == "MSB_AGENT_VM_OPENCODE_KIMI_FOR_CODING_UNUSED" {
            &["authorization", "x-api-key"]
        } else {
            &["authorization"]
        };
        assert_eq!(
            entry.substitution.header_fields, fields,
            "{}",
            entry.env_var
        );
        for host in &entry.allowed_hosts {
            let HostPattern::Exact(host) = host else {
                panic!("{} has a non-exact host", entry.env_var);
            };
            for field in fields {
                let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n{field}: {p}\r\n\r\n");
                let out = engine_outcome(&config, host, true, request.as_bytes()).unwrap();
                assert_eq!(out, request.replace(p, real), "{}", entry.env_var);
            }
            let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nX-Other: {p}\r\n\r\n");
            let out = engine_outcome(&config, host, true, request.as_bytes()).unwrap();
            assert_eq!(out, request, "{}", entry.env_var);
        }
    }
}
