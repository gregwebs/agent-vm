//! Unit tests for the credential authorization loader.
//!
//! No keychain, no launch: every case here is the file → validated set (or
//! refusal) decision. `launch_plan::tests::driven::credentials` and
//! `tests/launch_boundaries.rs` cover the launch side; the resolver decision
//! lives in `credential_resolver.rs`.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use super::*;

/// A `$HOME` with a `0700` `.config/agent-vm` holding `credentials.yaml`.
struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join(USER_CONFIG_DIR_RELATIVE);
        fs::create_dir_all(&config).expect("config dir");
        fs::set_permissions(&config, fs::Permissions::from_mode(0o700)).expect("chmod");
        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn file(&self) -> PathBuf {
        path_under_home(self.path())
    }

    fn write(&self, body: &str) -> &Self {
        fs::write(self.file(), body).expect("write credentials.yaml");
        fs::set_permissions(self.file(), fs::Permissions::from_mode(0o600)).expect("chmod");
        self
    }

    fn write_bytes(&self, body: &[u8]) -> &Self {
        fs::write(self.file(), body).expect("write credentials.yaml");
        fs::set_permissions(self.file(), fs::Permissions::from_mode(0o600)).expect("chmod");
        self
    }

    fn load(&self) -> Result<AuthorizationSet> {
        load(self.path())
    }

    /// Write `body` and return the rendered refusal, asserting it is one.
    fn refuses(&self, body: &str) -> String {
        self.write(body);
        match self.load() {
            Ok(_) => panic!("expected a refusal, got a valid authorization set"),
            Err(error) => format!("{error}"),
        }
    }

    fn accepts(&self, body: &str) -> AuthorizationSet {
        self.write(body);
        match self.load() {
            Ok(set) => set,
            Err(error) => panic!("expected acceptance, got: {error}"),
        }
    }
}

/// A minimal valid entry for `service`, with a matching `apiKey.name`.
fn entry(service: &str) -> String {
    let env = service.replace(['-', '.'], "_").to_ascii_uppercase();
    format!(
        "  - service: {service}\n    apiKey:\n      name: {env}_KEY\n      inject:\n        - domain: api.example.com\n          header: x-api-key\n          format: \"%s\"\n"
    )
}

/// A whole one-entry file.
fn minimal(service: &str) -> String {
    format!("credentials:\n{}", entry(service))
}

fn rule(set: &AuthorizationSet, service: &str) -> InjectionRule {
    let name = ServiceName::parse(service).expect("valid service");
    let credential = set.get(&name).expect("authorized");
    credential.inject()[0].clone()
}

// ---------------------------------------------------------------------------
// AC1 / AC3: the accepted subset
// ---------------------------------------------------------------------------

#[test]
fn accepts_the_documented_api_key_subset() {
    // Every accepted shape in one file: bearer desugaring, explicit
    // header+format, explicit port, a literal `%`, multiple rules, multiple
    // entries, `required`, `proxyManaged` alone, and the alias agreeing with
    // `sentinelEnv` in both directions.
    let home = Home::new();
    let set = home.accepts(
        "\
credentials:
  - service: alpha
    description: \"a human label: never rendered\"
    required: true
    apiKey:
      name: ALPHA_KEY
      sentinelEnv: true
      inject:
        - domain: api.alpha.example
          scheme: bearer
        - domain: api2.alpha.example:8443
          header: x-api-key
          format: \"Token %s; v=100%\"
  - service: beta
    apiKey:
      name: BETA_KEY
      proxyManaged: true
      inject:
        - domain: beta.example
          header: x-beta
          format: \"%s\"
  - service: gamma
    apiKey:
      name: GAMMA_KEY
      sentinelEnv: false
      proxyManaged: false
      inject:
        - domain: gamma.example:1
          header: x-gamma
          format: \"%s\"
  - service: delta
    apiKey:
      name: DELTA_KEY
      inject:
        - domain: delta.example.
          header: x-delta
          format: \"%s\"
",
    );

    assert_eq!(set.len(), 4);
    assert_eq!(set.rules(), 5);
    assert_eq!(set.warnings().len(), 1, "only beta used the alias");

    let alpha = ServiceName::parse("alpha").unwrap();
    let alpha = set.get(&alpha).expect("alpha");
    assert!(alpha.required());
    assert!(alpha.sentinel_env());
    assert_eq!(alpha.env_name().as_str(), "ALPHA_KEY");
    // `scheme: bearer` desugars to one representation (AC1).
    assert_eq!(rule(&set, "alpha").header(), "authorization");
    assert_eq!(rule(&set, "alpha").format(), "Bearer %s");
    // An explicit port is exact; the second rule keeps its own.
    assert_eq!(alpha.inject()[1].port(), 8443);
    assert_eq!(alpha.inject()[1].format(), "Token %s; v=100%");

    let beta = set.get(&ServiceName::parse("beta").unwrap()).unwrap();
    assert!(beta.sentinel_env(), "proxyManaged means the sentinel too");
    assert!(!beta.required(), "required defaults to false");
    // `proxyManaged` alone is accepted, with a nudge toward the preferred name.
    assert_eq!(set.warnings().len(), 1);
    assert!(set.warnings()[0].contains("proxyManaged"));

    let gamma = set.get(&ServiceName::parse("gamma").unwrap()).unwrap();
    assert!(!gamma.sentinel_env());
    assert_eq!(gamma.inject()[0].port(), 1);

    // One optional trailing dot is normalized away (the runtime builder strips
    // one too, so the canonical form is idempotent under it).
    let delta = set.get(&ServiceName::parse("delta").unwrap()).unwrap();
    assert_eq!(delta.inject()[0].host(), "delta.example");
    assert_eq!(delta.inject()[0].port(), DEFAULT_HTTPS_PORT);
}

/// The spec's own canonical block (`docs/specs/credential-shielding.md:57-71`)
/// must parse. #162 makes a same-*named* entry a precedence-setting
/// authorization at resolution time, which only works because parsing accepts
/// it: a built-in provider name is a legal `service` like any other.
#[test]
fn parent_spec_canonical_anthropic_block_parses_unchanged() {
    let home = Home::new();
    let set = home.accepts(
        "\
credentials:
  - service: anthropic
    required: true
    apiKey:
      name: ANTHROPIC_API_KEY
      sentinelEnv: true
      inject:
        - domain: api.anthropic.com
          header: x-api-key
          format: \"%s\"
",
    );
    let credential = set.get(&ServiceName::parse("anthropic").unwrap()).unwrap();
    assert!(credential.required());
    assert!(credential.sentinel_env());
    assert_eq!(rule(&set, "anthropic").host(), "api.anthropic.com");
    assert_eq!(rule(&set, "anthropic").port(), 443);
}

#[test]
fn empty_inputs_are_an_empty_set() {
    let home = Home::new();
    // Absent file, absent directory, empty file, and a null/empty list all mean
    // "nothing is authorized", not an error.
    let empty = load(home.path()).expect("absent file");
    assert!(empty.is_empty());

    let missing_dir = tempfile::tempdir().unwrap();
    assert!(load(missing_dir.path()).unwrap().is_empty());

    for body in [
        "",
        "   \n# only a comment\n",
        "credentials:\n",
        "credentials: []\n",
    ] {
        assert!(home.accepts(body).is_empty(), "body: {body:?}");
    }
}

/// The null/empty/absent `credentials` list must not shortcut validation of the
/// **rest** of the root mapping. `serde_json`'s `preserve_order` makes key order
/// observable, so an unsupported or unknown root key placed *before* or *after*
/// `credentials` must be refused identically (agent-vm #161 review, M2).
#[test]
fn null_or_empty_credentials_do_not_bypass_root_validation() {
    let home = Home::new();
    let credential_forms = ["credentials: null\n", "credentials: []\n", ""];
    // Every recognized-but-unsupported *entry* category can also appear as a
    // root key, and every root key other than `credentials` is unknown here.
    let root_fields = [
        "permissions: {network: ['*']}\n",
        "source: env\n",
        "oauth: {}\n",
        "unknown_field: 1\n",
    ];
    for credential_form in credential_forms {
        for field in root_fields {
            for body in [
                format!("{field}{credential_form}"),
                format!("{credential_form}{field}"),
            ] {
                let error = home.refuses(&body);
                assert!(
                    error.contains("top-level key other than `credentials`"),
                    "{body:?}: {error}"
                );
                // The offending key is never echoed.
                assert!(!error.contains("permissions"), "{body:?}: {error}");
                assert!(!error.contains("source"), "{body:?}: {error}");
                assert!(!error.contains("unknown_field"), "{body:?}: {error}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// AC4: rejection by name, never a silent ignore
// ---------------------------------------------------------------------------

#[test]
fn rejects_each_unsupported_field_by_name() {
    let home = Home::new();
    // Each case adds one recognized-but-unsupported key to an otherwise valid
    // entry; the refusal must name the constant category, not fall through.
    let cases: &[(&str, &str, &str)] = &[
        (
            "permissions.network",
            "    permissions:\n      network: [\"api.example.com\"]\n",
            "permissions",
        ),
        ("oauth", "    oauth:\n      scopes: [x]\n", "OAuth"),
        ("basic", "    basic:\n      realm: x\n", "basic auth"),
        ("username", "    username: alice\n", "username"),
        (
            "signing",
            "    signing:\n      algorithm: hmac\n",
            "signing",
        ),
        ("query", "    query: token\n", "query string"),
        ("body", "    body: token\n", "body"),
        ("kit", "    kit: [x]\n", "kit"),
        ("hooks", "    hooks: [x]\n", "hooks"),
        ("images", "    images: [x]\n", "images"),
        ("mounts", "    mounts: [x]\n", "mounts"),
        ("ports", "    ports: [8080]\n", "ports"),
        ("composition", "    composition: {}\n", "compose"),
        ("apiKey.value", "      value: literal\n", "value"),
        ("apiKey.source", "      source: env\n", "apiKey.source"),
        ("apiKey.env", "      env: HOST_KEY\n", "apiKey.env"),
        ("inject.query", "          query: token\n", "query string"),
        ("inject.cookies", "          cookies: [x]\n", "cookies"),
    ];
    for (label, extra, expected) in cases {
        let body = if label.starts_with("apiKey.") {
            minimal("alpha").replace("      inject:", &format!("{extra}      inject:"))
        } else if label.starts_with("inject.") {
            minimal("alpha").replace("          format:", &format!("{extra}          format:"))
        } else {
            minimal("alpha").replace("    apiKey:", &format!("{extra}    apiKey:"))
        };
        let error = home.refuses(&body);
        if matches!(*label, "apiKey.source" | "apiKey.env") {
            assert!(error.contains("source: env"), "{error}");
        }
        assert!(
            error.contains(expected),
            "{label}: expected the refusal to name {expected:?}, got: {error}"
        );
    }

    // A field this release has never heard of is still a refusal, and its name
    // is not echoed (it could be anything, including a pasted value).
    let error =
        home.refuses(&minimal("alpha").replace("    apiKey:", "    who_knows: 1\n    apiKey:"));
    assert!(error.contains("unknown field"), "{error}");
    assert!(!error.contains("who_knows"), "{error}");
}

#[test]
fn rejects_malformed_destinations() {
    let home = Home::new();
    let cases: &[(&str, &str, &str)] = &[
        ("*.example.com", "wildcard", "wildcard"),
        ("api.example.com/path", "path", "path"),
        ("http://api.example.com", "scheme", "scheme"),
        ("user@api.example.com", "userinfo", "userinfo"),
        ("127.0.0.1", "v4 literal", "IP literal"),
        ("[::1]:443", "v6 literal", "IP literal"),
        ("ex\u{e4}mple.com", "non-ascii", "A-label"),
        ("api.example.com:0", "port zero", "between 1 and 65535"),
        ("api.example.com:70000", "port range", "between 1 and 65535"),
        (
            "api.example.com:https",
            "port not decimal",
            "decimal digits",
        ),
        ("api..example.com", "empty label", "well-formed"),
        ("-api.example.com", "leading hyphen", "well-formed"),
        (
            "api.example.com\\x7f",
            "DEL byte (YAML escape)",
            "whitespace",
        ),
        ("api.example.com?x=1", "query", "query"),
    ];
    for (domain, label, expected) in cases {
        // Quoted so YAML's own syntax (an alias `*`, a flow indicator) cannot
        // pre-empt the grammar check; the grammar is what is under test.
        let body =
            minimal("alpha").replace("domain: api.example.com", &format!("domain: \"{domain}\""));
        let error = home.refuses(&body);
        assert!(
            error.contains(expected),
            "{label} ({domain:?}): expected {expected:?}, got: {error}"
        );
    }
}

#[test]
fn rejects_malformed_headers_and_formats() {
    let home = Home::new();
    for (header, expected) in [
        ("X-Api-Key", "lowercase RFC 9110 token"),
        ("bad header", "lowercase RFC 9110 token"),
        ("x:y", "lowercase RFC 9110 token"),
        ("host", "framing or hop-by-hop"),
        ("content-length", "framing or hop-by-hop"),
    ] {
        let body = minimal("alpha").replace("header: x-api-key", &format!("header: {header}"));
        let error = home.refuses(&body);
        assert!(error.contains(expected), "{header}: {error}");
    }
    for (format, label) in [
        ("Token", "no placeholder"),
        ("%s %s", "two placeholders"),
        ("\\x7f%s", "DEL escape"),
    ] {
        let body = minimal("alpha").replace("format: \"%s\"", &format!("format: \"{format}\""));
        let error = home.refuses(&body);
        assert!(
            error.contains("exactly one `%s`") || error.contains("printable ASCII"),
            "{label}: {error}"
        );
    }
    // A raw CR inside a quoted format is refused at the file layer, so it can
    // never reach the header.
    let error = home.refuses(&minimal("alpha").replace("%s\"", "%s\r\""));
    assert!(error.contains("carriage return"), "{error}");
}

#[test]
fn bare_hostname_means_port_443_and_explicit_ports_are_exact() {
    let home = Home::new();
    let set = home.accepts(&minimal("alpha"));
    assert_eq!(rule(&set, "alpha").port(), 443);
    let set =
        home.accepts(&minimal("alpha").replace("api.example.com\n", "api.example.com:8443\n"));
    assert_eq!(rule(&set, "alpha").port(), 8443);
    // Explicit 443 is indistinguishable from the default, which is the point.
    let set = home.accepts(&minimal("alpha").replace("api.example.com\n", "api.example.com:443\n"));
    assert_eq!(rule(&set, "alpha").port(), 443);
}

#[test]
fn rejects_conflicting_sentinel_env_and_proxy_managed() {
    let home = Home::new();
    for (sentinel, proxy) in [("true", "false"), ("false", "true")] {
        let body = minimal("alpha").replace(
            "      inject:",
            &format!("      sentinelEnv: {sentinel}\n      proxyManaged: {proxy}\n      inject:"),
        );
        let error = home.refuses(&body);
        assert!(error.contains("disagree"), "{error}");
        assert!(error.contains("sentinelEnv"), "{error}");
    }
    // Agreeing values are accepted.
    for (sentinel, proxy) in [("true", "true"), ("false", "false")] {
        let body = minimal("alpha").replace(
            "      inject:",
            &format!("      sentinelEnv: {sentinel}\n      proxyManaged: {proxy}\n      inject:"),
        );
        let set = home.accepts(&body);
        let credential = set.get(&ServiceName::parse("alpha").unwrap()).unwrap();
        assert_eq!(credential.sentinel_env(), sentinel == "true");
        assert!(set.warnings().is_empty(), "the alias was not used alone");
    }
    // Strict booleans (AC3): a quoted or null boolean is a type error, not a
    // coercion.
    for value in ["\"true\"", "null", "1"] {
        let body = minimal("alpha").replace(
            "      inject:",
            &format!("      sentinelEnv: {value}\n      inject:"),
        );
        let error = home.refuses(&body);
        assert!(
            error.contains("must be `true` or `false`"),
            "sentinelEnv: {value}: {error}"
        );
    }
    let body = minimal("alpha").replace("    apiKey:", "    required: \"yes\"\n    apiKey:");
    let error = home.refuses(&body);
    assert!(
        error.contains("must be `true` or `false`"),
        "required: {error}"
    );
}

#[test]
fn rejects_duplicate_services_names_and_targets() {
    let home = Home::new();
    // Duplicate service, including a case variant (names are folded).
    let error = home.refuses(&format!(
        "credentials:\n{}{}",
        entry("alpha"),
        entry("Alpha").replace("ALPHA_KEY", "OTHER_KEY")
    ));
    assert!(error.contains("duplicates an earlier entry"), "{error}");

    // Duplicate apiKey.name across two services.
    let error = home.refuses(&format!(
        "credentials:\n{}{}",
        entry("alpha"),
        entry("beta").replace("BETA_KEY", "ALPHA_KEY")
    ));
    assert!(error.contains("guest environment variable"), "{error}");

    // Two rules on one (origin, header).
    let body = minimal("alpha").replace(
        "          format: \"%s\"\n",
        "          format: \"%s\"\n        - domain: API.example.com\n          header: x-api-key\n          format: \"Token %s\"\n",
    );
    let error = home.refuses(&body);
    assert!(error.contains("same (origin, header)"), "{error}");

    // 33 entries exceeds the runtime's cap, so it is refused here.
    let mut body = String::from("credentials:\n");
    for index in 0..MAX_AUTHORIZATIONS + 1 {
        body.push_str(&format!(
            "  - service: svc{index}\n    apiKey:\n      name: SVC{index}_KEY\n      inject:\n        - domain: api{index}.example\n          header: x-api-key\n          format: \"%s\"\n"
        ));
    }
    let error = home.refuses(&body);
    assert!(error.contains("more than 32 services"), "{error}");

    // 33 rules across entries exceeds the rule cap too.
    let mut body = String::from("credentials:\n");
    for index in 0..MAX_INJECTION_RULES / 2 + 1 {
        body.push_str(&format!(
            "  - service: svc{index}\n    apiKey:\n      name: SVC{index}_KEY\n      inject:\n        - domain: svc{index}.example\n          header: x-api-key\n          format: \"%s\"\n        - domain: svc{index}-b.example\n          header: x-api-key\n          format: \"%s\"\n"
        ));
    }
    // 17 entries × 2 rules = 34 rules, still within the 32-service cap.
    let error = home.refuses(&body);
    assert!(error.contains("more than 32 injection rules"), "{error}");

    // A missing `service`, `apiKey`, `name` or `inject` is a refusal with a
    // fix, not a default.
    for (body, expected) in [
        (
            "credentials:\n  - apiKey:\n      name: A_KEY\n      inject: [{domain: a.example, header: x-a, format: \"%s\"}]\n",
            "must set `service`",
        ),
        (
            "credentials:\n  - service: alpha\n    required: true\n",
            "must set `apiKey`",
        ),
        (
            "credentials:\n  - service: alpha\n    apiKey:\n      inject: [{domain: a.example, header: x-a, format: \"%s\"}]\n",
            "must set `name`",
        ),
        (
            "credentials:\n  - service: alpha\n    apiKey:\n      name: A_KEY\n",
            "must set `inject`",
        ),
        (
            "credentials:\n  - service: alpha\n    apiKey:\n      name: A_KEY\n      inject: []\n",
            "must not be empty",
        ),
        (
            "credentials:\n  - service: alpha\n    apiKey:\n      name: A_KEY\n      inject:\n        - domain: a.example\n          header: x-a\n",
            "`scheme: bearer` or both `header` and `format`",
        ),
        (
            "credentials:\n  - service: alpha\n    apiKey:\n      name: A_KEY\n      inject:\n        - domain: a.example\n          scheme: bearer\n          header: x-a\n          format: \"%s\"\n",
            "not both",
        ),
        (
            "credentials:\n  - service: alpha\n    apiKey:\n      name: A_KEY\n      inject:\n        - domain: a.example\n          scheme: basic\n",
            "must be `bearer`",
        ),
    ] {
        let error = home.refuses(body);
        assert!(error.contains(expected), "{body}\n→ {error}");
    }
}

#[test]
fn rejects_an_invalid_env_name() {
    let home = Home::new();
    for name in ["1KEY", "KEY-E", "", "KEY E", "MSB_X", "HOME"] {
        let body = minimal("alpha").replace("ALPHA_KEY", &format!("\"{name}\""));
        let error = home.refuses(&body);
        assert!(error.contains("apiKey.name"), "name {name:?}: {error}");
        if !name.is_empty() {
            assert!(!error.contains(name), "name {name:?} echoed: {error}");
        }
    }
}

// ---------------------------------------------------------------------------
// AC9: adversarial YAML
// ---------------------------------------------------------------------------

#[test]
fn hostile_yaml_is_rejected() {
    let home = Home::new();

    // Alias expansion (billion laughs), anchors, aliases and merge keys are all
    // refused at the guard; a merge key cannot smuggle in an unknown field.
    let billion_laughs = "\
credentials:
  - service: alpha
    apiKey: &k
      name: ALPHA_KEY
      inject:
        - domain: a.example
          header: x-a
          format: \"%s\"
  - service: beta
    apiKey:
      <<: *k
";
    let error = home.refuses(billion_laughs);
    assert!(
        error.contains("alias") || error.contains("anchor"),
        "{error}"
    );

    // A merge key with no alias is still a refusal (the merge-key policy): it
    // is the one YAML feature that could add a field the schema never saw.
    let merge_key = minimal("alpha").replace("    apiKey:", "    <<: {x: 1}\n    apiKey:");
    assert!(!home.refuses(&merge_key).is_empty());

    let anchor = minimal("alpha").replace("  - service: alpha", "  - service: &a alpha");
    assert!(home.refuses(&anchor).contains("anchor"));

    // An alias to an undefined anchor is refused by the parser itself, before
    // any event reaches the guard; either way it is a refusal.
    let alias_only = minimal("alpha").replace("api.example.com", "*missing");
    let error = home.refuses(&alias_only);
    assert!(
        error.contains("alias") || error.contains("not valid YAML"),
        "{error}"
    );

    // Directives and a second document.
    for body in [
        "%YAML 1.1\n---\ncredentials: []\n",
        "%TAG !e! tag:example.com,2000:\n---\ncredentials: []\n",
    ] {
        assert!(home.refuses(body).contains("directive"), "{body}");
    }
    let two_docs = format!("{}---\ncredentials: []\n", minimal("alpha"));
    assert!(
        home.refuses(&two_docs)
            .contains("more than one YAML document")
    );

    // Explicit tags, in every position that could carry one.
    for body in [
        minimal("alpha").replace("  - service: alpha", "  - service: !!str alpha"),
        minimal("alpha").replace("    apiKey:", "    apiKey: !custom"),
        minimal("alpha").replace("credentials:", "credentials: !!seq"),
    ] {
        assert!(home.refuses(&body).contains("tag"), "{body}");
    }

    // Nesting depth: a deeply nested document whose *only* schema-independent
    // problem is depth. The guard refuses it before the schema walk, so
    // asserting the depth-specific message proves the guard's own check is
    // load-bearing - remove it and the serde budget or the schema walk rejects
    // with a different message (agent-vm #161 review, M4).
    let deep = format!(
        "credentials:\n  - value: {}x{}\n",
        "[".repeat(40),
        "]".repeat(40)
    );
    let error = home.refuses(&deep);
    assert!(
        error.contains("nests more than 16 levels deep"),
        "100-deep nesting: {error}"
    );
    let duplicate = "credentials:\n  - service: alpha\n    service: beta\n    apiKey:\n      name: ALPHA_KEY\n      inject:\n        - domain: a.example\n          header: x-a\n          format: \"%s\"\n";
    assert!(home.refuses(duplicate).contains("not valid YAML"));

    // Encoding: too large, CRLF, BOM, NUL, invalid UTF-8.
    let oversized = format!(
        "{}# {}\n",
        minimal("alpha"),
        "x".repeat(MAX_CREDENTIALS_FILE_BYTES as usize)
    );
    let error = home.refuses(&oversized);
    assert!(error.contains("size limit"), "{error}");

    let crlf = minimal("alpha").replace('\n', "\r\n");
    assert!(home.refuses(&crlf).contains("carriage return"));

    let bom = format!("\u{feff}{}", minimal("alpha"));
    assert!(home.refuses(&bom).contains("byte-order mark"));

    let nul = minimal("alpha").replace("alpha", "al\u{0}pha");
    assert!(home.refuses(&nul).contains("NUL"));

    home.write_bytes(&[0xff, 0xfe, b'x']);
    let error = format!("{}", load(home.path()).unwrap_err());
    assert!(error.contains("not valid UTF-8"), "{error}");
}

/// The redaction rule: a diagnostic names an index and a constant schema
/// label, never file content. The canary is placed in every field, each case
/// paired with something that genuinely makes the file invalid.
#[test]
fn diagnostics_never_echo_file_content() {
    let canary = "sk-CANARY-9f3a2b7c1d4e5f60718293a4b5c6d7e8";
    let home = Home::new();
    let cases: Vec<(&str, String)> = vec![
        (
            "unknown key",
            minimal("alpha").replace("    apiKey:", &format!("    {canary}: 1\n    apiKey:")),
        ),
        (
            "service",
            minimal("alpha").replace("service: alpha", &format!("service: {canary}/x")),
        ),
        (
            "apiKey.name",
            minimal("alpha").replace("ALPHA_KEY", &format!("\"{canary}\"")),
        ),
        (
            "description",
            minimal("alpha").replace(
                "    apiKey:",
                &format!("    description: \"{canary}\"\n    required: 7\n    apiKey:"),
            ),
        ),
        (
            "required",
            minimal("alpha").replace(
                "    apiKey:",
                &format!("    required: \"{canary}\"\n    apiKey:"),
            ),
        ),
        (
            "domain",
            minimal("alpha").replace("api.example.com", &format!("{canary} host")),
        ),
        ("header", minimal("alpha").replace("x-api-key", canary)),
        (
            "format",
            minimal("alpha").replace("\"%s\"", &format!("\"{canary}\"")),
        ),
        (
            "unsupported value",
            minimal("alpha").replace("    apiKey:", &format!("    source: {canary}\n    apiKey:")),
        ),
        (
            "apiKey.value",
            minimal("alpha").replace(
                "      inject:",
                &format!("      value: {canary}\n      inject:"),
            ),
        ),
        ("syntax", format!("credentials: [{canary}\n")),
        (
            "second document",
            format!("{}---\n# {canary}\n", minimal("alpha")),
        ),
        (
            "tag",
            minimal("alpha").replace(
                "  - service: alpha",
                &format!("  - service: !{canary} alpha"),
            ),
        ),
        (
            "anchor",
            minimal("alpha").replace(
                "  - service: alpha",
                &format!("  - service: &{canary} alpha"),
            ),
        ),
        (
            "alias",
            minimal("alpha").replace("api.example.com", &format!("*{canary}")),
        ),
    ];
    for (label, body) in cases {
        let error = home.refuses(&body);
        assert!(
            !error.contains(canary),
            "{label}: the diagnostic echoed file content: {error}"
        );
        // And the whole-error `Debug` path must not either.
        let debugged = {
            home.write(&body);
            format!("{:?}", load(home.path()).unwrap_err())
        };
        assert!(!debugged.contains(canary), "{label}: Debug echoed content");
    }
}

// ---------------------------------------------------------------------------
// Integrity of the file itself
// ---------------------------------------------------------------------------

#[test]
fn integrity_failures_are_refused() {
    let home = Home::new();
    home.write(&minimal("alpha"));

    // Group/other write on the file.
    fs::set_permissions(home.file(), fs::Permissions::from_mode(0o666)).unwrap();
    let error = format!("{}", home.load().unwrap_err());
    assert!(error.contains("group- or other-writable"), "{error}");
    fs::set_permissions(home.file(), fs::Permissions::from_mode(0o600)).unwrap();

    // Group/other write on the directory.
    let config = home.file().parent().unwrap().to_path_buf();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o777)).unwrap();
    let error = format!("{}", home.load().unwrap_err());
    assert!(
        error.contains("directory is group- or other-writable"),
        "{error}"
    );
    fs::set_permissions(&config, fs::Permissions::from_mode(0o700)).unwrap();

    // A symlink at the final component is never followed.
    let real_file = home.file().with_extension("real");
    fs::write(&real_file, minimal("alpha")).unwrap();
    fs::remove_file(home.file()).unwrap();
    std::os::unix::fs::symlink(&real_file, home.file()).unwrap();
    let error = format!("{}", home.load().unwrap_err());
    assert!(error.contains("symbolic link"), "{error}");
    fs::remove_file(home.file()).unwrap();

    // A directory where the file belongs is not a regular file.
    fs::create_dir(home.file()).unwrap();
    let error = format!("{}", home.load().unwrap_err());
    assert!(error.contains("not a regular file"), "{error}");
    fs::remove_dir(home.file()).unwrap();

    // Group/other *read* is a warning, not a refusal: the file holds no values.
    home.write(&minimal("alpha"));
    fs::set_permissions(home.file(), fs::Permissions::from_mode(0o644)).unwrap();
    let set = home.load().expect("0644 is accepted");
    assert_eq!(set.warnings().len(), 1);
    assert!(set.warnings()[0].contains("group- or other-readable"));

    // A foreign owner is refused; only testable when the suite runs as root.
    if current_euid() == 0 {
        let other = 65534;
        let c = std::ffi::CString::new(home.file().as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `chown` with a valid NUL-terminated path.
        assert_eq!(unsafe { libc::chown(c.as_ptr(), other, u32::MAX) }, 0);
        let error = format!("{}", home.load().unwrap_err());
        assert!(error.contains("owned by another user"), "{error}");
    }
}

// ---------------------------------------------------------------------------
// D6: the two grammars cannot drift
// ---------------------------------------------------------------------------

/// Consume the runtime's own accept/reject vectors.
///
/// This couples an agent-vm test to the vendored submodule's layout on purpose:
/// the fixture exists so an embedding application can share the grammar, and
/// the point here is that agent-vm's acceptance cannot drift from the durable
/// grammar the runtime enforces on the values agent-vm builds.
///
/// Two fixture `reject` cases are *normalization* cases for agent-vm rather
/// than rejections — `domain` is lowercased and one trailing dot is stripped,
/// exactly as the runtime's builder does — and two are about `id`/`reference`,
/// which agent-vm derives from its own validated `service`. Both sets are
/// listed explicitly so a new fixture case cannot join them silently.
#[test]
fn grammar_matches_the_runtime_fixture() {
    const FIXTURE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vendor/microsandbox/packages/microsandbox-types/rust/lib/fixtures/",
        "header_credential_grammar.json"
    );
    let text = fs::read_to_string(FIXTURE).expect("the vendored grammar fixture");
    let fixture: serde_json::Value = serde_json::from_str(&text).expect("fixture is JSON");

    let accepts = |host: &str, port: u16, header: &str, format: &str| -> bool {
        let Some(domain) = origin_from_parts(host, port) else {
            return false;
        };
        parse_domain(&domain).is_ok()
            && header_name_is_valid_bytes(header.as_bytes())
            && !forbidden_header(header)
            && format_placeholder_count_is_one(format.as_bytes())
    };

    for entry in fixture["accept"].as_array().expect("accept list") {
        let host = entry["origin"]["host"].as_str().unwrap();
        let port = entry["origin"]["port"].as_u64().unwrap() as u16;
        let header = entry["header"].as_str().unwrap();
        let format = entry["format"].as_str().unwrap();
        assert!(
            accepts(host, port, header, format),
            "runtime accepts {host}:{port} {header} {format:?} but agent-vm refuses it"
        );
    }

    let normalization: &[&str] = &["uppercase host", "trailing dot host"];
    let reference_only: &[&str] = &["empty id", "empty reference"];
    for entry in fixture["reject"].as_array().expect("reject list") {
        let why = entry["_why"].as_str().unwrap();
        let host = entry["origin"]["host"].as_str().unwrap();
        let port = entry["origin"]["port"].as_u64().unwrap() as u16;
        let header = entry["header"].as_str().unwrap();
        let format = entry["format"].as_str().unwrap();
        let rejected = !accepts(host, port, header, format);
        let documented = normalization.contains(&why) || reference_only.contains(&why);
        assert!(
            rejected || documented,
            "runtime rejects {why:?} ({host}:{port} {header} {format:?}) but agent-vm accepts it, \
             and it is not a documented normalization/reference case"
        );
        assert!(
            !(documented && rejected),
            "{why:?} is listed as a normalization/reference case but agent-vm does reject it; \
             remove it from the exception list"
        );
    }

    // Agent-vm's own normalization output is always acceptable to the runtime:
    // this is the direction that matters, because the canonical form is what
    // the builder receives.
    for (raw, expected) in [
        ("API.example.com", "api.example.com"),
        ("a.example.", "a.example"),
    ] {
        let (canonical, _) = parse_domain(raw).expect("normalized");
        assert_eq!(canonical, expected);
    }
}

/// Render `(host, port)` the way a user writes a `domain`.
fn origin_from_parts(host: &str, port: u16) -> Option<String> {
    if host.is_empty() {
        return None;
    }
    Some(if port == DEFAULT_HTTPS_PORT {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    })
}

// ---------------------------------------------------------------------------
// Predicate tables (the executable form of Step 3's contracts)
// ---------------------------------------------------------------------------

/// Every contracted predicate's **executable** form, pinned against a
/// plain-Rust oracle written out independently of the spec body. The spec
/// linkage itself is each function's `ensures` clause (checked by
/// `script/test/verus-verification.sh`), so this is the other half: that the
/// decision a reader expects is the decision the executable makes. Spec
/// functions erase under a plain build, so the oracle is the only way a unit
/// test can reach this.
#[test]
fn contracted_predicates_match_an_independent_oracle() {
    let header_oracle = |bytes: &[u8]| -> bool {
        !bytes.is_empty()
            && bytes.iter().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || b"!#$%&'*+-.^_`|~".contains(byte)
            })
    };
    let env_oracle = |bytes: &[u8]| -> bool {
        !bytes.is_empty()
            && bytes.len() <= MAX_ENV_NAME_BYTES
            && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
            && bytes[1..]
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    };
    for byte in 0u8..=255 {
        for candidate in [
            vec![byte],
            vec![b'a', byte],
            vec![byte, b'a'],
            vec![b'1', byte, b'A'],
        ] {
            assert_eq!(
                header_name_is_valid_bytes(&candidate),
                header_oracle(&candidate),
                "header {candidate:?}"
            );
            assert_eq!(
                guest_env_name_is_valid_bytes(&candidate),
                env_oracle(&candidate),
                "env {candidate:?}"
            );
        }
    }
    for (candidate, expected) in [
        (&b"x-api-key"[..], true),
        (&b"authorization"[..], true),
        (&b"X-Api-Key"[..], false),
        (&b"x api"[..], false),
        (&b""[..], false),
        (&b"x	key"[..], false),
    ] {
        assert_eq!(
            header_name_is_valid_bytes(candidate),
            expected,
            "{candidate:?}"
        );
        assert_eq!(header_oracle(candidate), expected, "{candidate:?}");
    }
    for (candidate, expected) in [
        (&b"OPENAI_API_KEY"[..], true),
        (&b"_x"[..], true),
        (&b"1KEY"[..], false),
        (&b"KEY-2"[..], false),
        (&b"KEY 2"[..], false),
    ] {
        assert_eq!(
            guest_env_name_is_valid_bytes(candidate),
            expected,
            "{candidate:?}"
        );
        assert_eq!(env_oracle(candidate), expected, "{candidate:?}");
    }
    // The limits are exactly the constants they name.
    assert!(authorization_count_within_limit(MAX_AUTHORIZATIONS));
    assert!(!authorization_count_within_limit(MAX_AUTHORIZATIONS + 1));
    assert!(injection_rule_count_within_limit(MAX_INJECTION_RULES));
    assert!(!injection_rule_count_within_limit(MAX_INJECTION_RULES + 1));
    assert!(structural_depth_within_limit(MAX_STRUCTURAL_DEPTH));
    assert!(!structural_depth_within_limit(MAX_STRUCTURAL_DEPTH + 1));
}

#[test]
fn predicates_agree_with_their_rejection_labels() {
    // A header that is a token and lowercase is accepted, and nothing else is;
    // the label function is exercised through the loader elsewhere.
    assert!(header_name_is_valid_bytes(b"x-api-key"));
    assert!(!header_name_is_valid_bytes(b""));
    assert!(!header_name_is_valid_bytes(b"X-Api-Key"));
    assert!(!header_name_is_valid_bytes(b"x api"));
    assert!(!header_name_is_valid_bytes(b":authority"));
    assert!(!header_name_is_valid_bytes(b"x\nkey"));

    assert!(format_placeholder_count_is_one(b"%s"));
    assert!(format_placeholder_count_is_one(b"Token %s; v=100%"));
    assert!(format_placeholder_count_is_one(b"%%s"));
    assert!(!format_placeholder_count_is_one(b"Token"));
    assert!(!format_placeholder_count_is_one(b"%s %s"));
    assert!(!format_placeholder_count_is_one(b"\ns"));
    let many = "%s".repeat(128);
    assert!(
        !format_placeholder_count_is_one(many.as_bytes()),
        "128 placeholders"
    );
    // An over-limit format that is otherwise *valid* (printable ASCII, exactly
    // one `%s`): if the length check were removed, only this would slip
    // through, so the assertion pins the length rule rather than the
    // placeholder rule (agent-vm #161 review, M4).
    let just_under = format!("{}%s", "x".repeat(MAX_FORMAT_BYTES - 2));
    assert_eq!(just_under.len(), MAX_FORMAT_BYTES);
    assert!(format_placeholder_count_is_one(just_under.as_bytes()));
    let over_limit = format!("{}%s", "x".repeat(MAX_FORMAT_BYTES - 1));
    assert_eq!(over_limit.len(), MAX_FORMAT_BYTES + 1);
    assert!(!format_placeholder_count_is_one(over_limit.as_bytes()));

    assert!(crate::dns_name::ldh_host_bytes(b"api.example.com"));
    assert!(crate::dns_name::ldh_host_bytes(b"a1-b2.example.co.uk"));
    assert!(
        crate::dns_name::ldh_host_bytes(b"127.0.0.1"),
        "an IP literal passes the *byte* shape; the IP policy is a separate check"
    );
    assert!(!crate::dns_name::ldh_host_bytes(b""));
    assert!(!crate::dns_name::ldh_host_bytes(b"api.example.com."));
    assert!(!crate::dns_name::ldh_host_bytes(b"API.example.com"));
    assert!(!crate::dns_name::ldh_host_bytes(b"api..example.com"));
    assert!(!crate::dns_name::ldh_host_bytes(b"-api.example.com"));
    assert!(!crate::dns_name::ldh_host_bytes(b"api-.example.com"));
    assert!(!crate::dns_name::ldh_host_bytes(b"api.example.com/path"));
    assert!(!crate::dns_name::ldh_host_bytes(
        &[b'a'; crate::dns_name::MAX_HOST_BYTES + 1]
    ));

    assert!(guest_env_name_is_valid_bytes(b"A_1"));
    assert!(guest_env_name_is_valid_bytes(b"_x"));
    assert!(!guest_env_name_is_valid_bytes(b""));
    assert!(!guest_env_name_is_valid_bytes(b"1A"));
    assert!(!guest_env_name_is_valid_bytes(b"A-B"));
    assert!(!guest_env_name_is_valid_bytes(
        &[b'A'; MAX_ENV_NAME_BYTES + 1]
    ));

    assert!(authorization_count_within_limit(MAX_AUTHORIZATIONS));
    assert!(!authorization_count_within_limit(MAX_AUTHORIZATIONS + 1));
    assert!(injection_rule_count_within_limit(MAX_INJECTION_RULES));
    assert!(!injection_rule_count_within_limit(MAX_INJECTION_RULES + 1));
    assert!(structural_depth_within_limit(MAX_STRUCTURAL_DEPTH));
    assert!(!structural_depth_within_limit(MAX_STRUCTURAL_DEPTH + 1));
}

#[test]
fn source_env_selects_the_environment_and_omission_the_keychain() {
    let home = Home::new();
    for (extra, expected) in [
        ("", SourceKind::Keychain),
        ("    source: env\n", SourceKind::Environment),
    ] {
        let set =
            home.accepts(&minimal("alpha").replace("    apiKey:", &format!("{extra}    apiKey:")));
        assert_eq!(
            set.get(&ServiceName::parse("alpha").unwrap())
                .unwrap()
                .source(),
            expected
        );
    }
}

#[test]
fn an_unknown_or_mistyped_source_is_refused_without_echo() {
    let home = Home::new();
    // `keychain` is no longer here: it is a valid spelling since #202. The
    // remaining list keeps a case-sensitive near-miss, the near-miss with a
    // hyphen, an empty string, two non-strings and a credential-shaped
    // canary, so a widening of the accepted set is caught by more than one
    // spelling.
    for source in [
        "ENV",
        "SecretSpec",
        "secret-spec",
        "vault",
        "\"\"",
        "\"sk-CANARY-202-source\"",
        "sk-CANARY-202-source",
    ] {
        let error = home.refuses(
            &minimal("alpha").replace("    apiKey:", &format!("    source: {source}\n    apiKey:")),
        );
        assert!(error.contains(".source"));
        assert!(!error.contains("sk-CANARY-202-source"));
        // The refusal lists every accepted spelling, so the user does not have
        // to read USAGE.md to learn that `keychain` is the default.
        for accepted in ["`keychain`", "`env`", "`secretspec`"] {
            assert!(error.contains(accepted), "{error}");
        }
    }
    // A non-string `source` is a different refusal: the value's type is wrong,
    // so the accepted-spelling list would not help.
    for source in ["1", "null", "[env]", "{env: 1}"] {
        let error = home.refuses(
            &minimal("alpha").replace("    apiKey:", &format!("    source: {source}\n    apiKey:")),
        );
        assert!(error.contains("credentials[0].source"), "{error}");
        assert!(error.contains("must be a string"), "{source}: {error}");
    }
}

#[test]
fn an_env_source_cannot_name_a_launcher_configuration_variable() {
    let home = Home::new();
    // Every one of these is a host variable agent-vm reads as its own
    // configuration (`AGENT_VM_*` by prefix, the two XDG variables in
    // `host_paths`), so an env source must not claim it: the launch removes a
    // captured variable from its own environment, and a configuration read of
    // the same name would print the credential's value (issue #353 keeps that
    // second read; this refusal is what makes the accepted set safe).
    for name in ["AGENT_VM_SOMETHING", "XDG_STATE_HOME", "XDG_CACHE_HOME"] {
        let body = minimal("alpha").replace("ALPHA_KEY", name);
        // The rule is env-source-only: the same guest name is still accepted
        // from the keychain, so no keychain configuration changes meaning.
        home.accepts(&body);
        let env_body = body.replace("    apiKey:", "    source: env\n    apiKey:");
        let error = home.refuses(&env_body);
        assert!(error.contains("apiKey.name"), "{error}");
        assert!(
            error.contains("configuration"),
            "the refusal names the configuration rule: {error}"
        );
        assert!(
            !error.contains("sk-CANARY"),
            "the value is never rendered: {error}"
        );
    }
    // Lookalikes are not the launcher's variables, so they stay accepted: the
    // check is an exact name or the `AGENT_VM_` prefix, never a fuzzy match.
    for name in [
        "XDG_STATE_HOMEX",
        "MY_XDG_STATE_HOME",
        "AGENT_VMX",
        "XAGENT_VM_FOO",
    ] {
        let body = minimal("alpha").replace("ALPHA_KEY", name);
        home.accepts(&body.replace("    apiKey:", "    source: env\n    apiKey:"));
    }
}

/// The loader's two path-bearing texts — [`file_error`] and the file-mode
/// warning — are built as `one_line` values, so a `$HOME` the user did not
/// choose for us still reads as one line. Driven through `load`, not through the
/// formatter, because a consumer must not have to remember.
///
/// Each expected message is written out in full: an assertion on an escape
/// fragment and a phrase would still pass for a truncated or substituted path.
#[test]
fn a_hostile_home_renders_one_line_in_a_real_refusal_and_warning() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home\nFORGED");
    let config = home.join(USER_CONFIG_DIR_RELATIVE);
    fs::create_dir_all(&config).unwrap();
    fs::set_permissions(&config, fs::Permissions::from_mode(0o700)).unwrap();
    let file = path_under_home(&home);
    // The same path with the newline spelled the way the policy spells it.
    let expected_path = format!(
        "{}/home\\x0aFORGED/{USER_CONFIG_DIR_RELATIVE}/{CREDENTIALS_FILE_NAME}",
        root.path().to_str().expect("an ASCII tempdir")
    );

    // A refusal: the file's own bytes are not UTF-8.
    fs::write(&file, b"\xff").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let rendered = format!("{}", load(&home).unwrap_err());
    assert_eq!(
        rendered,
        format!("{expected_path}: is not valid UTF-8"),
        "the refusal is the producer's complete, one-line message"
    );

    // The warning: a valid file the group and others can read.
    fs::write(&file, minimal("alpha")).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    let set = load(&home).unwrap();
    assert_eq!(
        set.warnings(),
        [format!(
            "{expected_path} is group- or other-readable; it holds no secret values, but \
             `chmod go-r` is still good hygiene"
        )],
        "the warning is the producer's complete, one-line message"
    );
}

/// `file_error`'s `detail` is not necessarily agent-vm's text: an io error or a
/// caller's `format_args!` can carry a newline. The whole sentence goes through
/// the escaper, not just the path.
#[test]
fn a_detail_that_forges_a_line_is_escaped_with_the_path() {
    let path = Path::new("/home/u/.config/agent-vm/credentials.yaml");
    let error = file_error(path, "reading detail\nFORGED");
    assert_eq!(
        format!("{error}"),
        "/home/u/.config/agent-vm/credentials.yaml: reading detail\\x0aFORGED"
    );
}

// ---------------------------------------------------------------------------
// `source: secretspec` (#202)
// ---------------------------------------------------------------------------

/// The `secretspec:` table lines, indented as a member of one entry.
fn table(fields: &[&str]) -> String {
    fields
        .iter()
        .map(|line| format!("      {line}\n"))
        .collect()
}

/// A valid table: the three required keys and nothing else.
fn minimal_table() -> String {
    table(&[
        "executable: /opt/secretspec",
        "manifest: /home/u/secretspec.toml",
        "profile: default",
    ])
}

fn secretspec_file(service: &str, table: &str) -> String {
    let entry = entry(service).replace(
        "    apiKey:",
        &format!("    source: secretspec\n    secretspec:\n{table}    apiKey:"),
    );
    format!("credentials:\n{entry}")
}

fn selection_of<'a>(
    set: &'a AuthorizationSet,
    service: &str,
) -> &'a crate::credential_secretspec::config::SecretspecSelection {
    let credential = set
        .get(&ServiceName::parse(service).unwrap())
        .expect("authorized");
    match credential.selection() {
        SourceSelection::Secretspec(selection) => selection,
        other => panic!("expected a SecretSpec selection, got {other:?}"),
    }
}

#[test]
fn source_selects_keychain_env_and_secretspec_and_omission_the_keychain() {
    let home = Home::new();
    let cases = [
        ("", SourceKind::Keychain),
        ("    source: keychain\n", SourceKind::Keychain),
        ("    source: env\n", SourceKind::Environment),
    ];
    for (extra, expected) in cases {
        let set =
            home.accepts(&minimal("alpha").replace("    apiKey:", &format!("{extra}    apiKey:")));
        assert_eq!(
            set.get(&ServiceName::parse("alpha").unwrap())
                .unwrap()
                .source(),
            expected
        );
    }
    let set = home.accepts(&secretspec_file("alpha", &minimal_table()));
    let credential = set.get(&ServiceName::parse("alpha").unwrap()).unwrap();
    assert_eq!(credential.source(), SourceKind::Secretspec);
    // The payload travels with the tag, so the table cannot go missing later.
    assert!(matches!(
        credential.selection(),
        SourceSelection::Secretspec(_)
    ));
}

#[test]
fn a_secretspec_source_requires_its_table_and_the_table_requires_the_source() {
    let home = Home::new();
    // `source: secretspec` without a table.
    let error = home
        .refuses(&minimal("alpha").replace("    apiKey:", "    source: secretspec\n    apiKey:"));
    assert!(error.contains("credentials[0]"), "{error}");
    assert!(error.contains("`secretspec:` table"), "{error}");
    // A table under any other source, explicit or omitted.
    for extra in ["", "    source: keychain\n", "    source: env\n"] {
        let body =
            secretspec_file("alpha", &minimal_table()).replace("    source: secretspec\n", extra);
        let error = home.refuses(&body);
        assert!(error.contains("credentials[0].secretspec"), "{error}");
        assert!(
            error.contains("only valid with `source: secretspec`"),
            "{error}"
        );
    }
    // A table that is not a mapping.
    let error = home.refuses(&minimal("alpha").replace(
        "    apiKey:",
        "    source: secretspec\n    secretspec: [1]\n    apiKey:",
    ));
    assert!(error.contains("credentials[0].secretspec"), "{error}");
    assert!(error.contains("must be a mapping"), "{error}");
    // Every required key is required, and the refusal names the key it wants.
    for (missing, named) in [
        ("executable: /opt/secretspec\n", "executable"),
        ("manifest: /home/u/secretspec.toml\n", "manifest"),
        ("profile: default\n", "profile"),
    ] {
        let others: Vec<&str> = [
            "executable: /opt/secretspec",
            "manifest: /home/u/secretspec.toml",
            "profile: default",
        ]
        .into_iter()
        .filter(|line| !missing.starts_with(&format!("{}:", line.split(':').next().unwrap())))
        .collect();
        let error = home.refuses(&secretspec_file("alpha", &table(&others)));
        assert!(
            error.contains(&format!("credentials[0].secretspec.{named}")),
            "{error}"
        );
    }
}

#[test]
fn secretspec_paths_must_be_absolute_and_normal() {
    let home = Home::new();
    let refused = [
        "x", "./x", "~/x", "/a/../b", "/a/./b", "//x", "/a/", "/", "",
    ];
    for raw in refused {
        let error = home.refuses(&secretspec_file(
            "alpha",
            &table(&[
                &format!("executable: {raw:?}"),
                "manifest: /home/u/secretspec.toml",
                "profile: default",
            ]),
        ));
        assert!(
            error.contains("credentials[0].secretspec.executable"),
            "{raw:?}: {error}"
        );
        // The same rule bounds `manifest`.
        let error = home.refuses(&secretspec_file(
            "alpha",
            &table(&[
                "executable: /opt/secretspec",
                &format!("manifest: {raw:?}"),
                "profile: default",
            ]),
        ));
        assert!(
            error.contains("credentials[0].secretspec.manifest"),
            "{raw:?}: {error}"
        );
    }
    // A NUL byte, a non-string and an over-long path each refuse.
    for (executable, fragment) in [
        ("\"/a\\u0000b\"".to_owned(), "NUL"),
        ("1".to_owned(), "must be a string"),
        (format!("\"/{}\"", "a".repeat(1024)), "at most 1024 bytes"),
    ] {
        let error = home.refuses(&secretspec_file(
            "alpha",
            &table(&[
                &format!("executable: {executable}"),
                "manifest: /home/u/secretspec.toml",
                "profile: default",
            ]),
        ));
        assert!(
            error.contains("credentials[0].secretspec.executable"),
            "{error}"
        );
        assert!(error.contains(fragment), "{executable}: {error}");
    }
    // A path that is exactly at the limit is accepted, and leading dots are
    // refused only as whole components.
    let accepted = format!("/{}", "a".repeat(1023));
    assert_eq!(accepted.len(), 1024);
    let set = home.accepts(&secretspec_file(
        "alpha",
        &table(&[
            &format!("executable: {accepted}"),
            "manifest: /home/u/.secretspec.toml",
            "profile: default",
        ]),
    ));
    assert_eq!(
        selection_of(&set, "alpha").executable(),
        std::path::Path::new(&accepted)
    );
}

proptest::proptest! {
    /// The path rule against an independent oracle: split on `/`, require a
    /// leading slash and every component non-empty and not a dot component,
    /// plus the NUL and length rules. Two formulations of one rule, so a
    /// change to either is visible.
    #[test]
    fn pinned_paths_agree_with_an_independent_oracle(raw in ".*") {
        use proptest::prop_assert_eq;
        let expected = raw.starts_with('/')
            && !raw.contains('\0')
            && raw.len() <= crate::credential_secretspec::config::MAX_PINNED_PATH_BYTES
            && raw.split('/').collect::<Vec<_>>()[1..]
                .iter()
                .all(|component| !component.is_empty() && *component != "." && *component != "..");
        let actual = crate::credential_secretspec::config::PinnedPath::parse(&raw).is_ok();
        prop_assert_eq!(actual, expected, "path {:?}", raw);
    }
}

#[test]
fn secretspec_name_defaults_to_api_key_name_and_is_bounded_upstream_compatibly() {
    let home = Home::new();
    // Default: `apiKey.name`.
    let set = home.accepts(&secretspec_file("alpha", &minimal_table()));
    assert_eq!(selection_of(&set, "alpha").name().as_str(), "ALPHA_KEY");

    // `MSB_X` is a fine SecretSpec name even though it could not be a guest
    // variable; `HOME` likewise (nothing here is a guest environment name).
    for name in ["MSB_X", "HOME", "a/b", &"n".repeat(129)] {
        let set = home.accepts(&secretspec_file(
            "alpha",
            &table(&[
                "executable: /opt/secretspec",
                "manifest: /home/u/secretspec.toml",
                "profile: default",
                &format!("name: {name:?}"),
            ]),
        ));
        assert_eq!(selection_of(&set, "alpha").name().as_str(), name);
    }

    // Refusals: an empty name, a control character, over 4096 characters and
    // over 4096 bytes. The two length cases differ only in the encoding width,
    // which is exactly the distinction the byte cap exists for.
    for (name, fragment) in [
        ("\"\"".to_owned(), "non-empty"),
        ("\"a\\tb\"".to_owned(), "control character"),
        (
            format!("\"{}\"", "\u{00e9}".repeat(4097)),
            "at most 4096 characters",
        ),
        (
            format!("\"{}\"", "\u{4e00}".repeat(1366)),
            "also caps it at 4096 bytes",
        ),
    ] {
        let error = home.refuses(&secretspec_file(
            "alpha",
            &table(&[
                "executable: /opt/secretspec",
                "manifest: /home/u/secretspec.toml",
                "profile: default",
                &format!("name: {name}"),
            ]),
        ));
        assert!(error.contains("credentials[0].secretspec.name"), "{error}");
        assert!(error.contains(fragment), "{fragment}: {error}");
    }
    // A `null` name means "use the default", not "no name".
    let set = home.accepts(&secretspec_file(
        "alpha",
        &table(&[
            "executable: /opt/secretspec",
            "manifest: /home/u/secretspec.toml",
            "profile: default",
            "name: null",
        ]),
    ));
    assert_eq!(selection_of(&set, "alpha").name().as_str(), "ALPHA_KEY");
}

#[test]
fn secretspec_profile_scope_and_reason_bounds() {
    let home = Home::new();
    let base = [
        "executable: /opt/secretspec",
        "manifest: /home/u/secretspec.toml",
    ];
    // A profile and a scope may contain `/` (upstream has no pattern), and both
    // optional keys accept `null` as absent.
    let set = home.accepts(&secretspec_file(
        "alpha",
        &table(&[
            base[0],
            base[1],
            "profile: work/team",
            "scope: agent-vm",
            "reason: agent-vm launch",
        ]),
    ));
    let selection = selection_of(&set, "alpha");
    assert_eq!(selection.profile().as_str(), "work/team");
    assert_eq!(selection.scope().map(|s| s.as_str()), Some("agent-vm"));
    let set = home.accepts(&secretspec_file(
        "alpha",
        &table(&[
            base[0],
            base[1],
            "profile: default",
            "scope: null",
            "reason: null",
        ]),
    ));
    assert_eq!(selection_of(&set, "alpha").scope(), None);

    // A `reason` is exactly 256 printable ASCII bytes, and one more is refused.
    let longest = "r".repeat(256);
    home.accepts(&secretspec_file(
        "alpha",
        &table(&[
            base[0],
            base[1],
            "profile: default",
            &format!("reason: {longest:?}"),
        ]),
    ));
    for (reason, fragment) in [
        (format!("\"{}\"", "r".repeat(257)), "1 to 256"),
        ("\"caf\\u00e9\"".to_owned(), "printable ASCII"),
        ("\"\"".to_owned(), "1 to 256"),
    ] {
        let error = home.refuses(&secretspec_file(
            "alpha",
            &table(&[
                base[0],
                base[1],
                "profile: default",
                &format!("reason: {reason}"),
            ]),
        ));
        assert!(
            error.contains("credentials[0].secretspec.reason"),
            "{error}"
        );
        assert!(error.contains(fragment), "{error}");
        // The rule is labelled as agent-vm's own, not as an upstream fact.
        assert!(error.contains("not a SecretSpec requirement"), "{error}");
    }

    // A profile above 4096 bytes is refused; 4094 ASCII bytes plus the
    // `/`-free alphabet is accepted at the boundary.
    // Both caps are exclusive-upper bounds: 4096 ASCII bytes is accepted, 4097
    // is refused. A multibyte string is how the byte cap alone is reached
    // (2049 `é` is 4098 bytes but only 2049 characters).
    let at_both_caps = "p".repeat(4096);
    let set = home.accepts(&secretspec_file(
        "alpha",
        &table(&[base[0], base[1], &format!("profile: {at_both_caps:?}")]),
    ));
    assert_eq!(selection_of(&set, "alpha").profile().as_str().len(), 4096);
    let over_byte_cap = format!("\"{}\"", "\u{00e9}".repeat(2049));
    for (field, lines) in [
        (
            "profile",
            vec![base[0], base[1], &format!("profile: {}", "p".repeat(4097))],
        ),
        (
            "profile",
            vec![base[0], base[1], &format!("profile: {over_byte_cap}")],
        ),
        ("profile", vec![base[0], base[1], "profile: \"\""]),
        (
            "scope",
            vec![
                base[0],
                base[1],
                "profile: default",
                &format!("scope: {over_byte_cap}"),
            ],
        ),
        (
            "scope",
            vec![base[0], base[1], "profile: default", "scope: \"a\\nb\""],
        ),
    ] {
        let error = home.refuses(&secretspec_file("alpha", &table(&lines)));
        assert!(
            error.contains(&format!("credentials[0].secretspec.{field}")),
            "{error}"
        );
    }
}

#[test]
fn unsupported_secretspec_keys_are_refused_by_name() {
    let home = Home::new();
    let base = [
        "executable: /opt/secretspec",
        "manifest: /home/u/secretspec.toml",
    ];
    // Each key carries its own remedy, so a user who knows SecretSpec's
    // configuration is told what to do instead of that the field is unknown.
    for (key, value, fragment) in [
        ("provider", "\"env\"", "manifest-level `providers = [...]`"),
        ("as_path", "true", "agent-vm needs the value itself"),
        ("asPath", "true", "agent-vm needs the value itself"),
        (
            "representation",
            "\"path\"",
            "always reads the value representation",
        ),
        ("generate", "true", "only reads SecretSpec values"),
        (
            "default",
            "\"x\"",
            "declare defaults in the SecretSpec manifest",
        ),
        ("value", "\"x\"", "comes from SecretSpec at launch time"),
        ("prompt", "true", "never prompts"),
    ] {
        let error = home.refuses(&secretspec_file(
            "alpha",
            &table(&[
                base[0],
                base[1],
                "profile: default",
                &format!("{key}: {value}"),
            ]),
        ));
        assert!(error.contains("credentials[0].secretspec"), "{error}");
        assert!(error.contains(fragment), "{key}: {error}");
    }
    // An unrecognized key names the accepted set instead.
    let error = home.refuses(&secretspec_file(
        "alpha",
        &table(&[base[0], base[1], "profile: default", "secrets: [x]"]),
    ));
    assert!(error.contains("accepted keys here"), "{error}");
    assert!(
        error.contains("executable, manifest, name, profile, reason, scope"),
        "{error}"
    );
}

#[test]
fn a_service_name_is_valid_for_every_source() {
    let home = Home::new();
    // One name, four spellings of the same YAML: the source decides where the
    // value comes from and nothing about whether the name is a name.
    for body in [
        minimal("team.service-1"),
        minimal("team.service-1").replace("    apiKey:", "    source: keychain\n    apiKey:"),
        minimal("team.service-1").replace("    apiKey:", "    source: env\n    apiKey:"),
        secretspec_file("team.service-1", &minimal_table()),
    ] {
        let set = home.accepts(&body);
        assert!(
            set.get(&ServiceName::parse("Team.Service-1").unwrap())
                .is_some(),
            "the name is folded and authorized whatever the source"
        );
    }
}

#[test]
fn secretspec_refusals_never_echo_input() {
    let home = Home::new();
    let canary = "sk-CANARY-202-refusal-echo";
    let base = [
        "executable: /opt/secretspec",
        "manifest: /home/u/secretspec.toml",
    ];
    // The canary is placed where it is *the* reason for a refusal in that
    // position: a relative path, a label or name with a control character, a
    // reason with a non-ASCII byte, and two keys whose message never quotes a
    // value at all.
    let cases = [
        table(&[
            &format!("executable: {canary}"),
            base[1],
            "profile: default",
        ]),
        table(&[base[0], base[1], &format!("profile: \"{canary}\\u0001\"")]),
        table(&[
            base[0],
            base[1],
            "profile: default",
            &format!("scope: \"{canary}\\u0001\""),
        ]),
        table(&[
            base[0],
            base[1],
            "profile: default",
            &format!("name: \"{canary}\\u0001\""),
        ]),
        table(&[
            base[0],
            base[1],
            "profile: default",
            &format!("reason: \"{canary}\u{00e9}\""),
        ]),
        table(&[
            base[0],
            base[1],
            "profile: default",
            &format!("unknown: {canary}"),
        ]),
        table(&[
            base[0],
            base[1],
            "profile: default",
            &format!("prompt: {canary}"),
        ]),
        table(&[base[0], "manifest: 3", "profile: default"]),
    ];
    for table in cases {
        let error = home.refuses(&secretspec_file("alpha", &table));
        assert!(!error.contains(canary), "{error}");
        assert!(!error.contains("sk-CANARY"), "{error}");
    }
}

/// The supported provider mechanism is SecretSpec's own manifest-level
/// `providers = [...]`: agent-vm configuration has no `provider` key at all
/// (`provider: null` goes on the wire), so the documented mechanism is the only
/// one. The wire side of this claim is asserted against the real binary in the
/// opt-in test; here the configuration side is pinned.
#[test]
fn a_manifest_level_providers_list_is_the_supported_provider_mechanism() {
    let home = Home::new();
    let base = [
        "executable: /opt/secretspec",
        "manifest: /home/u/secretspec.toml",
    ];
    let error = home.refuses(&secretspec_file(
        "alpha",
        &table(&[base[0], base[1], "profile: default", "provider: env"]),
    ));
    assert!(
        error.contains("`secretspec.provider` is not supported"),
        "{error}"
    );
    assert!(error.contains("providers = [...]"), "{error}");
    // No accepted spelling of a provider exists in the table: the accepted set
    // is exactly the six keys, and none of them selects a provider.
    for field in crate::credential_secretspec::config::SECRETSPEC_KEYS {
        assert!(!field.contains("provider"), "{field}");
    }
    assert_eq!(
        crate::credential_secretspec::config::SECRETSPEC_KEYS.len(),
        6
    );
}
