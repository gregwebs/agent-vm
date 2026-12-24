//! #860: the launch assertions, exercised in process.
//!
//! Each case here walks the real pre-boot chain over a real config file:
//!
//! ```text
//! fixture files + argv -> config::load -> cli::parse_from_refusing_exit
//!   -> Dispatch::Launch -> LaunchPlan::prepare(TestImageStub) -> stop
//! ```
//!
//! Nothing spawns `agent-vm`, scrapes `AGENT_VM_DEBUG_CONFIG` stderr, or boots a
//! runtime: `prepare` is the boundary. What the old subprocess tests read out of
//! the debug JSON is read here from the plan itself (`plan.config()`,
//! `plan.notices()`, `plan.execution()`), so the assertion is against the value
//! the runtime is handed rather than a printer's rendering of it.
//!
//! The domain modules ([`catalog`], [`credentials`], [`network`], [`mounts`],
//! [`direct`], [`authority`], [`allowances`], [`resources`]) each keep the leaf
//! name their `config_launch_driven` case had, so a mutation witness, a review
//! note and a failure line all still name the one behavior.

mod agy;
mod allowances;
mod authority;
mod catalog;
mod credentials;
mod direct;
mod mounts;
mod network;
mod resources;

use std::collections::BTreeMap;

use super::*;

/// The independent source-pin oracle from the integration support tree.
///
/// `driven` needs to *approve* a `[[sources]]` file without going through the
/// production writer, so the pin is stated by a second implementation exactly as
/// the process-level fixture does. Only this one file is reused, not the
/// integration crate (§3).
#[path = "../../../tests/support/source_pins.rs"]
pub(super) mod source_pins;

/// The independent authority-directory snapshot from the integration support
/// tree (§5.3 C15487–16011: a read path must leave the directory exactly as it
/// was). One rendering per entry, a FIFO or socket recorded by type and inode
/// and never opened.
#[path = "../../../tests/support/authority_snapshot.rs"]
pub(super) mod authority_snapshot;

/// Pure launch oracles and fixture constants shared with the process boundary
/// target. Only helpers with no `Harness` or `CARGO_TARGET_TMPDIR` dependency
/// live here, so the same file includes cleanly into both test targets.
#[path = "../../../tests/support/launch_oracles.rs"]
pub(super) mod launch_oracles;

pub(super) use launch_oracles::*;

/// A stub for a loopback reference with no image-provided environment.
pub(super) fn stub_image() -> TestImageStub {
    super::stub_image()
}

/// The whole `SandboxConfig` a plan hands the runtime, as a JSON value.
///
/// The same value the debug printer serialized, taken from the plan instead of
/// from stderr, and the only way these cases inspect the wire shape.
pub(super) fn sandbox_config(plan: &LaunchPlan) -> serde_json::Value {
    serde_json::to_value(plan.config()).expect("a sandbox config serializes")
}

/// The rendered guest command line for the plan's own execution mode.
pub(super) fn rendered(plan: &LaunchPlan) -> &str {
    plan.execution().as_str()
}

/// The plan's notices as one string, for a case whose assertion is about
/// wording rather than structure.
pub(super) fn notice_text(plan: &LaunchPlan) -> String {
    plan.notices().join("\n")
}

/// The plan error as the message a user would see.
pub(super) fn message(error: &anyhow::Error) -> String {
    format!("{error:#}")
}

/// Shorthand for a case whose launch must prepare successfully.
pub(super) fn expect_plan(result: Result<LaunchPlan>, context: &str) -> LaunchPlan {
    match result {
        Ok(plan) => plan,
        Err(error) => panic!("{context}: the launch must prepare: {error:#}"),
    }
}

/// Shorthand for a case whose launch must be refused, with the fixture's own
/// error text so a refusal for the wrong reason fails the case.
pub(super) fn expect_refusal(result: Result<LaunchPlan>, context: &str) -> String {
    // A `LaunchPlan` has no `Debug`, so the `Result` is matched, never unwrapped.
    match result {
        Ok(_) => panic!("{context}: the launch must be refused"),
        Err(error) => message(&error),
    }
}

/// The hosts of this launch's registered TLS-intercept rules.
pub(super) fn intercept_rule_hosts(config: &serde_json::Value) -> Vec<&str> {
    config["network"]["intercept"]["rules"]
        .as_array()
        .map(|rules| {
            rules
                .iter()
                .map(|rule| rule["host"].as_str().unwrap())
                .collect()
        })
        .unwrap_or_default()
}

/// The plan's notices as the terminal receives them: newline-terminated, so a
/// multi-line expectation can name its final line ending.
pub(super) fn notices(plan: &LaunchPlan) -> String {
    let mut text = notice_text(plan);
    text.push('\n');
    text
}

/// The state directory this fixture's next launch uses, created or not.
///
/// A launch derives it from the project digest and `$XDG_STATE_HOME`, which the
/// fixture already points at its own root, so a case can seed guest-authored
/// state *before* the launch instead of asking a probe launch where it went.
pub(super) fn state_dir(env: &TestEnv) -> PathBuf {
    crate::session::ProjectSession::for_project(&env.project)
        .expect("the fixture project has a session")
        .state_dir
}

/// A launch argv: `[options…] <tool> [tool arguments…]`.
///
/// Every case spells its options *before* the verb, because everything after the
/// verb is tool argv.
pub(super) async fn launch(
    env: &mut TestEnv,
    tool: &str,
    options: &[&str],
    tool_args: &[&str],
) -> (Result<LaunchPlan>, Vec<u8>) {
    let mut argv: Vec<String> = vec!["agent-vm".to_string()];
    argv.extend(options.iter().map(|option| option.to_string()));
    argv.push(tool.to_string());
    argv.extend(tool_args.iter().map(|arg| arg.to_string()));
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await
}

/// One direct launch: `agent-vm [options…] run|-- PROGRAM [ARG…]` (#398).
///
/// `separator` selects the `--` spelling; the `run` spelling has the same
/// argv otherwise. The mounts module's direct leg always used `run` (`false`).
pub(super) async fn direct_launch(
    env: &mut TestEnv,
    separator: bool,
    options: &[&str],
    vector: &[&str],
) -> (Result<LaunchPlan>, Vec<u8>) {
    let mut argv: Vec<String> = vec!["agent-vm".to_string()];
    argv.extend(options.iter().map(|option| option.to_string()));
    argv.push(if separator { "--" } else { "run" }.to_string());
    argv.extend(vector.iter().map(|arg| arg.to_string()));
    let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
    env.attempt(&argv, stub_image(), &mut BTreeMap::new()).await
}

/// The eight compiled-in guest-HOME links, always provisioned.
pub(super) const COMPILED_LINKS: [&str; 8] = [
    ".claude",
    ".claude.json",
    ".local/share/opencode",
    ".config/opencode",
    ".copilot",
    ".gitconfig",
    ".config/gh",
    ".bash_history",
];

/// The starter user config `tools print` would write: every shipped tool with
/// its own declarations, which is the shape the old `Harness::starter` fixture
/// had. Seeded by hand because the unit binary cannot invoke itself.
pub(super) fn starter_user_config(env: &TestEnv) {
    let body = crate::config::builtin_tools_toml(&[]).expect("the shipped tools render");
    env.write_user_config(&body);
}

/// A source directory for a fork mount, with a `sentinel` file the fork copy
/// must contain.
pub(super) fn fork_source() -> tempfile::TempDir {
    let root = TestEnv::workspace_tmp_root();
    std::fs::create_dir_all(&root).unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    std::fs::write(dir.path().join("sentinel"), "seed").unwrap();
    dir
}

/// The frozen sparse network an unconfigured builder carries.
///
/// This is the *input* to the independent dense materialization below, never a
/// value read back from a launch.
pub(super) fn sparse_default_network() -> serde_json::Value {
    serde_json::json!({
        "enabled": true,
        "ports": [],
        "strict": true,
        "max_connections": null,
        "trust_host_cas": false
    })
}

/// The launcher's default-deny egress policy (§3.1): every rule must be an
/// explicit allow, so the unconfigured default is the empty list.
pub(super) fn default_deny_policy() -> serde_json::Value {
    serde_json::json!({"default_egress": "deny", "default_ingress": "allow", "rules": []})
}

/// Independently materialize the engine's dense network for a sparse input:
/// sparse -> engine `NetworkConfig` (dependency serde defaults) -> wire
/// `NetworkSpec`, with the launcher's default-deny policy substituted in place.
///
/// This never calls `.network()`, the credential overlay, or reads actual launch
/// output, so it cannot bless a non-policy mutation introduced elsewhere.
pub(super) fn dense_default_network() -> serde_json::Value {
    let dense: microsandbox_network::config::NetworkConfig =
        serde_json::from_value(sparse_default_network()).expect("sparse default network decodes");
    let wire: microsandbox::sandbox::NetworkSpec =
        serde_json::from_value(serde_json::to_value(&dense).unwrap()).unwrap();
    let mut value = serde_json::to_value(&wire).unwrap();
    // Replace, never `Value::remove` — with `preserve_order` that swap-removes
    // and relocates the last key.
    value["policy"] = default_deny_policy();
    value
}

/// Assert a launch that provisions nothing and requests no egress carries the
/// engine's dense defaults with only the launcher's default-deny policy.
///
/// Pins the empty authorization sets and disabled TLS from the engine's source
/// values, not from observed output.
fn assert_default_deny_zero_provision_network(
    network: &serde_json::Value,
    context: &str,
    proxy_from_env: bool,
) {
    assert_eq!(
        network["policy"],
        default_deny_policy(),
        "{context}: policy"
    );
    let mut expected = dense_default_network();
    if proxy_from_env {
        // A usable `HTTPS_PROXY` makes the launch opt into the runtime's own
        // ambient-proxy discovery; that is the only other field a launch sets.
        expected["proxy_from_env"] = serde_json::json!(true);
    }
    assert_eq!(*network, expected, "{context}: non-policy network mutated");
    assert_eq!(
        network["tls"]["enabled"],
        serde_json::json!(false),
        "{context}"
    );
    assert_eq!(
        network["tls"]["intercepted_ports"],
        serde_json::json!([443]),
        "{context}"
    );
    assert_eq!(
        network["secrets"]["secrets"],
        serde_json::json!([]),
        "{context}"
    );
    assert!(
        network["secrets"].get("header_credentials").is_none(),
        "{context}: an empty header-credential set is wire-omitted"
    );
    assert_eq!(
        network["intercept"]["rules"],
        serde_json::json!([]),
        "{context}"
    );
    assert_eq!(
        network["intercept"]["hook"],
        serde_json::Value::Null,
        "{context}"
    );
    assert_eq!(
        network["intercept"]["max_request_bytes"],
        serde_json::json!(65536),
        "{context}"
    );
}

/// Whether any file named `name` under `root`, at any depth, holds `contents`.
///
/// A fork publishes into a nested staging/forks layout, so the assertion has to
/// find the seed rather than assume where the store puts it.
pub(super) fn dir_contains(root: &std::path::Path, name: &str, contents: &str) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if dir_contains(&path, name, contents) {
                return true;
            }
        } else if path.file_name().is_some_and(|n| n == name)
            && std::fs::read_to_string(&path).is_ok_and(|body| body == contents)
        {
            return true;
        }
    }
    false
}

/// The exit guard, asserted rather than assumed.
///
/// `cli::parse_from` hands a help/version/usage outcome to `clap::Error::exit`,
/// which ends the whole 3,585-test binary with status 0 or 2: a stray argv would
/// not be a red test, it would be a green run that stopped early. `attempt`
/// parses through [`crate::cli::parse_from_refusing_exit`], so the same outcome
/// fails one *case* and names the clap kind that wanted to exit.
#[test]
fn a_help_argv_fails_this_case_instead_of_ending_the_binary() {
    let env = TestEnv::new();
    let paths = crate::config::ConfigPaths::for_test_captured(env.home.clone(), &env.project);
    let config = crate::config::load_for_dispatch(&paths);
    let payload = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::cli::parse_from_refusing_exit(["agent-vm", "--help"], config)
    }));
    let Err(payload) = payload else {
        panic!("clap's help outcome must not come back as a value");
    };
    let message = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
        })
        .expect("the guard panics with a message");
    assert!(
        message.contains("clap wanted to exit the test binary"),
        "{message}"
    );
    assert!(
        message.contains("--help") && message.contains("agent-vm"),
        "the panic must name the offending argv: {message}"
    );
    assert!(message.contains("DisplayHelp"), "{message}");
}

/// The independent oracle for a granted hostname's rule: one egress allow per
/// name, TCP/443, sorted the way the launcher emits them. The whole rule is
/// written out — action, protocol and port included — so a grant that widened a
/// destination's authority fails here, not only a dropped name.
pub(super) fn expected_hostname_rules(names: &[&str]) -> serde_json::Value {
    let mut names: Vec<&str> = names.to_vec();
    names.sort_unstable();
    serde_json::json!(
        names
            .into_iter()
            .map(|name| serde_json::json!({
                "direction": "egress",
                "destination": {"domain": name},
                "protocols": ["tcp"],
                "ports": [{"start": 443, "end": 443}],
                "action": "allow",
            }))
            .collect::<Vec<_>>()
    )
}

/// **AC1/AC5, the egress half.** Under the printed starter each verb's policy
/// carries exactly its declared destinations as TCP/443 hostname allows — the
/// starter's templates are authority now. This is the control of mutation row
/// `closure-requests-fold-dropped`, and of `closure-env-fold-dropped`'s sibling.
pub(super) const STARTER_REQUESTS: [(&str, &[&str]); 7] = [
    ("dsh", &[]),
    (
        "pi",
        // Its own five, plus `claude`'s three and `codex`'s three through the
        // `tools` edge: every facet folds over the same visited mask (#749
        // AC2/AC3), so deduplicating Pi's list changes the declaration, not the
        // launch.
        &[
            "api.anthropic.com",
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.sandbox.googleapis.com",
            "mcp-proxy.anthropic.com",
            "oauth2.googleapis.com",
            "pi.dev",
            "platform.claude.com",
        ],
    ),
    (
        "codex",
        &["api.openai.com", "auth.openai.com", "chatgpt.com"],
    ),
    (
        "opencode",
        &[
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "models.opencode.ai",
        ],
    ),
    (
        "claude",
        &[
            "api.anthropic.com",
            "mcp-proxy.anthropic.com",
            "platform.claude.com",
        ],
    ),
    // Known incomplete inventory, deferred to #340; empty does not mean offline.
    ("copilot", &[]),
    ("shell", &[]),
];

/// The shell fallback's granted set under the starter: every starter template's
/// folded destinations plus `opencode`'s `models.opencode.ai`, hand-transcribed.
pub(super) const SHELL_FALLBACK_REQUESTS: [&str; 12] = [
    "api.anthropic.com",
    "api.openai.com",
    "auth.openai.com",
    "chatgpt.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.sandbox.googleapis.com",
    "mcp-proxy.anthropic.com",
    "models.opencode.ai",
    "oauth2.googleapis.com",
    "pi.dev",
    "platform.claude.com",
];

/// The `env_var` names a config registers as header/footer secrets, in order.
pub(super) fn declared_env_names(config: &serde_json::Value) -> Vec<&str> {
    config["network"]["secrets"]["secrets"]
        .as_array()
        .map(|secrets| {
            secrets
                .iter()
                .map(|secret| secret["env_var"].as_str().unwrap())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether the fixture's guest home carries `link`.
///
/// `prepare` provisions the persisted home, so a `persist` path a grant carries
/// is a real symlink in `<state>/home` before boot; a grant that failed to carry
/// it is observable as an absent link rather than as a missing mount tuple.
pub(super) fn guest_home_link(plan: &LaunchPlan, link: &str) -> bool {
    plan.session()
        .guest_home_dir()
        .join(link)
        .symlink_metadata()
        .is_ok()
}

/// Write the fixture `credentials.yaml`.
///
/// `EnvCapture::take_with` reads **by name from this file**, so the map the
/// caller passes to [`super::TestEnv::attempt`] must carry the same names; the
/// caller inserts them because the name is part of the assertion.
pub(super) fn write_credentials(env: &TestEnv, body: &str) {
    launch_oracles::write_credentials(&env.home, body, true);
}

/// The config's bind mounts as `(host, guest, readonly)`.
pub(super) fn cli_binds(config: &serde_json::Value) -> Vec<(String, String, bool)> {
    config["mounts"]
        .as_array()
        .expect("mounts array")
        .iter()
        .filter(|mount| mount["type"] == "Bind")
        .map(|mount| {
            (
                mount["host"].as_str().expect("host").to_string(),
                mount["guest"].as_str().expect("guest").to_string(),
                mount["options"]["readonly"].as_bool().expect("readonly"),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------
// The golden surface: one launch's normalized observation (§5.2)
// ---------------------------------------------------------------------------

/// The digest the fixture image stub echoes.
///
/// C2123's subprocess launch acquired `localhost:1/does-not-exist:latest` from a
/// fixture archive, so the digested SDK reference in every golden was whatever
/// the archive happened to hash to and the test tokenized it. The in-process
/// launch never acquires, so the stub states a fixed digest instead: the
/// reference is still a real, immutable, loopback one (which is what selects the
/// local-registry and `IfMissing` shape), and `$FIXTURE_DIGEST` keeps the goldens
/// independent of the hex. A stub can echo a digest; §6's acquisition leaves
/// prove the selection.
pub(super) const FIXTURE_DIGEST: &str =
    "sha256:390a2048ecad1b52167da1bec590ad26f14ae747fa268a7737121a11be2b5463";

/// The fixture-shaped SDK reference the golden cases hand their stub.
pub(super) fn fixture_reference() -> String {
    format!("localhost:1/does-not-exist@{FIXTURE_DIGEST}")
}

/// A stub for a launch whose *image* the goldens normalize, not assert.
///
/// Mirrors what the archive fixture produced: `IfMissing`, the local registry
/// treated as insecure (a `localhost:1` reference), and a synthetic OCI
/// environment so the `sentinelEnv` lookup has something to read. The boot
/// image's own reference only feeds the label and the shell line; the sandbox
/// config carries [`fixture_reference`].
pub(super) fn fixture_image_stub() -> TestImageStub {
    let reference = fixture_reference();
    TestImageStub {
        boot: BootImage::launch_build(
            ImageRef::from_override("localhost:1/does-not-exist:latest".to_string())
                .expect("the fixture image reference is valid"),
            PathBuf::from("Dockerfile"),
        ),
        sdk_reference: reference,
        pull_policy: PullPolicy::IfMissing,
        is_local_registry: true,
        image_env: Some(vec!["PATH=/usr/local/bin:/usr/bin:/bin".to_string()]),
        request_labels: None,
        on_drop: None,
    }
}

/// The location-dependent host spellings to tokenize, longest first.
///
/// `state_dir` is `state_root/<hash>`, so it must be replaced before its
/// `state_root` prefix. Each fixture path is listed twice — as the fixture
/// spells it and canonicalized — because the launch canonicalizes a bind's host
/// side while the environment keeps the fixture's spelling, and on macOS `/tmp`
/// is `/private/tmp`. Tokenizing both cannot hide a tool-dependent field: every
/// entry is a path the fixture itself created.
fn location_tokens(env: &TestEnv, state_dir: &Path) -> Vec<(String, &'static str)> {
    let state_root = state_dir.parent().unwrap_or(state_dir).to_path_buf();
    let project = env.project.path().to_path_buf();
    let mut tokens = Vec::new();
    for (path, token) in [
        (state_dir.to_path_buf(), "$STATE_DIR"),
        (state_root, "$STATE_ROOT"),
        (env.home.clone(), "$HOME"),
        (project, "$PROJECT"),
    ] {
        tokens.push((path.to_string_lossy().into_owned(), token));
        if let Ok(canonical) = path.canonicalize() {
            tokens.push((canonical.to_string_lossy().into_owned(), token));
        }
    }
    tokens.push((
        std::env::current_exe()
            .expect("the test binary has a path")
            .to_string_lossy()
            .into_owned(),
        "$AGENT_VM_BIN",
    ));
    tokens.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
    tokens.dedup_by(|a, b| a.0 == b.0);
    tokens
}

/// Replace every location-dependent token so a golden is reproducible.
fn normalize(env: &TestEnv, state_dir: &Path, text: &str) -> String {
    let mut out = text.to_string();
    for (from, to) in location_tokens(env, state_dir) {
        out = out.replace(&from, to);
    }
    out.replace(FIXTURE_DIGEST, "$FIXTURE_DIGEST")
}

/// The config half of [`observation`] as a value, so a case can assert the
/// tool-dependent subset directly instead of the whole golden.
pub(super) fn normalized_config(env: &TestEnv, plan: &LaunchPlan) -> serde_json::Value {
    let state = plan.session().state_dir.clone();
    let mut config = sandbox_config(plan);
    config["name"] = serde_json::json!("agent-vm-normalized");
    serde_json::from_str(&normalize_json(env, &state, &config))
        .expect("the normalized config is still JSON")
}

/// Normalize a config value the way the goldens are stored.
fn normalize_json(env: &TestEnv, state_dir: &Path, value: &serde_json::Value) -> String {
    // Normalize the paths *before* sorting, or the sort key would itself be a
    // raw temp path and the ordering would stay run-dependent below.
    let text = normalize(
        env,
        state_dir,
        &serde_json::to_string_pretty(value).unwrap(),
    );
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    normalize_host_identity(&mut value);
    normalize_environment_provenance(&mut value);
    drop_host_gid_group_append(&mut value);
    // Drop the project-path `Mkdir` patches: they are a mechanical function of
    // the project path's ancestors, which differ by platform. Root-mode dotfile
    // mkdirs (`/root/...`) are kept — #83's `persist` links need them, and their
    // presence is the assertion.
    if let Some(patches) = value
        .get_mut("patches")
        .and_then(|patches| patches.as_array_mut())
    {
        patches.retain(|patch| match patch.get("Mkdir") {
            None => true,
            Some(mkdir) => mkdir
                .get("path")
                .and_then(|path| path.as_str())
                .is_some_and(|path| path.starts_with("/root/")),
        });
    }
    // The builder stores mounts in a hash-ordered collection, so they come out
    // in a run-dependent order. Sort by content so the fixture pins the mount
    // *set* and every field, but not the runtime's unstable ordering.
    if let Some(mounts) = value.get_mut("mounts").and_then(|m| m.as_array_mut()) {
        mounts.sort_by_key(|mount| serde_json::to_string(mount).unwrap());
    }
    // A set in the SDK, so its order carries no meaning, but it is ordered by
    // the raw guest path: macOS canonicalizes the project under `/private`,
    // which sorts it before the home there and after it on Linux.
    if let Some(ownership) = value
        .pointer_mut("/field_presence/default_mount_ownership")
        .and_then(|set| set.as_array_mut())
    {
        ownership.sort_by_key(|mount| serde_json::to_string(mount).unwrap());
    }
    serde_json::to_string_pretty(&value).unwrap()
}

/// The full normalized observation for one launch: the `SandboxConfig` JSON
/// with the sandbox name elided (it carries the per-launch PID) and the
/// host-state snapshot.
pub(super) fn observation(env: &TestEnv, plan: &LaunchPlan) -> String {
    let state = plan.session().state_dir.clone();
    let mut lines = vec![normalize_json(env, &state, &normalized_config_value(plan))];
    lines.push("--- state ---".to_string());
    for (key, value) in snapshot(&state) {
        lines.push(format!("{key}\t{}", normalize(env, &state, &value)));
    }
    lines.join("\n")
}

/// [`normalized_config`] before path tokenization: the config value the golden
/// normalizer consumes, with the PID-carrying name elided.
fn normalized_config_value(plan: &LaunchPlan) -> serde_json::Value {
    let mut config = sandbox_config(plan);
    config["name"] = serde_json::json!("agent-vm-normalized");
    config
}

/// Erase the one genuinely host-dependent part of the dump: the non-root
/// guest's uid/gid/username, derived from the *host* account. The identity
/// mapping itself is covered by `user.rs` tests; the fixture is about which tool
/// selected which mounts/providers.
fn normalize_host_identity(value: &mut serde_json::Value) {
    if let Some(user) = value
        .get_mut("runtime")
        .and_then(|runtime| runtime.get_mut("user"))
        && user.is_string()
    {
        *user = serde_json::json!("$GUEST_UID:$GUEST_GID");
    }
    if let Some(env) = value.get_mut("env").and_then(|env| env.as_array_mut()) {
        for entry in env {
            if matches!(
                entry.get("key").and_then(|key| key.as_str()),
                Some("USER" | "LOGNAME")
            ) {
                entry["value"] = serde_json::json!("$GUEST_USER");
            }
        }
    }
    if let Some(patches) = value
        .get_mut("patches")
        .and_then(|patches| patches.as_array_mut())
    {
        for patch in patches {
            let Some(append) = patch.get_mut("Append") else {
                continue;
            };
            if append.get("path").and_then(|path| path.as_str()) == Some("/etc/passwd") {
                append["content"] =
                    serde_json::json!("$GUEST_USER:x:$GUEST_UID:$GUEST_GID::$HOME:/bin/bash\n");
            }
        }
    }
}

/// Drop the host-gid-dependent `/etc/group` append.
///
/// `user::group_append_line` emits it only when the guest gid is >= 1000, and
/// that gid comes straight from the host account, so its very presence differs
/// between a macOS developer (staff = 20, none) and a Linux CI runner. Narrow by
/// construction: it removes only `/etc/group` appends.
fn drop_host_gid_group_append(value: &mut serde_json::Value) {
    if let Some(patches) = value.get_mut("patches").and_then(|p| p.as_array_mut()) {
        patches.retain(|patch| {
            patch
                .get("Append")
                .and_then(|append| append.get("path"))
                .and_then(|path| path.as_str())
                != Some("/etc/group")
        });
    }
}

/// The SDK stores a SHA-256 digest of each environment value in
/// `environment_provenance`. Host paths such as `$HOME` differ between
/// fixture tempdirs and runs, so recompute every digest from the tokenized
/// value the golden already pins. Origins and key sets remain untouched.
fn normalize_environment_provenance(value: &mut serde_json::Value) {
    use sha2::{Digest, Sha256};

    let env: BTreeMap<String, String> = value
        .get("env")
        .and_then(|env| env.as_array())
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let key = entry.get("key")?.as_str()?;
            let value = entry.get("value")?.as_str()?;
            Some((key.to_string(), value.to_string()))
        })
        .collect();
    let Some(provenance_env) = value
        .get_mut("environment_provenance")
        .and_then(|provenance| provenance.get_mut("env"))
        .and_then(|env| env.as_object_mut())
    else {
        return;
    };
    for (key, entry) in provenance_env {
        let Some(env_value) = env.get(key) else {
            continue;
        };
        let digest: [u8; 32] = Sha256::digest(env_value.as_bytes()).into();
        entry["digest"] = serde_json::json!(digest);
    }
}

fn golden_path(tool: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/config-launch")
        .join(format!("{tool}.golden"))
}

/// The golden comparison: byte-identical, and never regenerated to hide drift.
///
/// `UPDATE_LAUNCH_GOLDENS=1` is the mechanical update path the process-level
/// test had. `reset_for_case` strips the ambient value before every launch; a
/// fixture that took the guard with it set re-sets it only after the launch, so
/// only this comparison sees it and an ordinary launch cannot rewrite a fixture.
pub(super) fn assert_matches_golden(tool: &str, actual: &str) {
    let path = golden_path(tool);
    if std::env::var_os("UPDATE_LAUNCH_GOLDENS").is_some() {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap_or_else(|error| {
                panic!("creating {}: {error}", crate::one_line::path(parent))
            });
        }
        std::fs::write(&path, actual)
            .unwrap_or_else(|error| panic!("writing {}: {error}", crate::one_line::path(&path)));
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", crate::one_line::path(&path)));
    assert_eq!(
        actual, expected,
        "launch observation for {tool} changed vs the {tool} golden\n\
         (rerun with UPDATE_LAUNCH_GOLDENS=1 only if the change is intentional)"
    );
}
