//! Pure launch oracles and fixture constants shared by the in-process driven
//! tests and the process boundary target.
//!
//! Everything here is independent of `Harness` and `CARGO_TARGET_TMPDIR`, so a
//! `#[path]` include works from any test target that needs the same stimulus or
//! independent reading. The fixtures state their own expectations; nothing here
//! reads a value back from production code to compare it with itself.

#![allow(dead_code)]

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

/// The seven starter tools, in `default-tools.toml` order.
pub const DEFAULT_TOOLS: [&str; 7] = [
    "dsh", "pi", "codex", "opencode", "claude", "copilot", "shell",
];

/// A tool that requests a named service its `credentials.yaml` authorizes.
pub const ONE_YAML_TOOL: &str =
    "[[tools]]\nname = \"t\"\ncommand = \"t\"\ncredentials = [\"my-service\"]\n";

/// A broken config: syntactically invalid TOML.
pub const BROKEN: &str = "this is not = = toml\n";

/// A configuration with one declared tool and no shell fallback.
pub const CLAUDE_ONLY: &str = "[[tools]]\nname = \"claude\"\ncommand = \"claude\"\n\
     args = [\"--dangerously-skip-permissions\"]\ncredentials = [\"anthropic\"]\n";

/// The cause-and-fix tail of a `tools` miss whose name nothing retained declares
/// (a typo, or an agent a custom catalog dropped).
pub const TYPO_REFERENCE_SENTENCE: &str =
    "names no tool in this configuration file; declare it in this file or remove the entry";

/// The four loopback references the precedence and acquisition matrices use.
pub const CLI_REF: &str = "localhost:1/cli:latest";
pub const ENV_REF: &str = "localhost:1/env:latest";
pub const USER_REF: &str = "localhost:1/user:latest";
pub const PROJECT_REF: &str = "localhost:1/project:latest";

/// The user tier of a same-named `pi` pair: `pi` owns OpenAI and `.user-pi`.
pub const TIER_LOCAL_USER_PI: &str = "[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\n\
     credentials = [\"openai\"]\npersist = [\".user-pi\"]\n";

/// The project tier: a `pi` hidden by the user's name conflict, owning Anthropic
/// and `.project-pi`, reached from `helper` through `bridge`.
pub const TIER_LOCAL_PROJECT: &str = "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\n\
     credentials = [\"anthropic\"]\npersist = [\".project-pi\"]\n\
     [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\ntools = [\"pi\"]\npersist = [\".bridge\"]\n\
     [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"bridge\"]\npersist = [\".helper\"]\n";

/// The same two tiers plus one named credential per tier, so a *provisionable*
/// credential exists on both sides and the exclusion cannot be explained by an
/// inert authorization.
pub const TIER_SERVICE_USER_PI: &str = "[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\n\
     credentials = [\"openai\", \"user-service\"]\npersist = [\".user-pi\"]\n";

pub const TIER_SERVICE_PROJECT: &str = "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\n\
     credentials = [\"anthropic\", \"project-service\"]\npersist = [\".project-pi\"]\n\
     [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\ntools = [\"pi\"]\npersist = [\".bridge\"]\n\
     [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"bridge\"]\npersist = [\".helper\"]\n";

/// Both named services authorized, both `source: env` and `required: true`, so
/// either one really is provisionable when its variable is present.
pub const TIER_SERVICES_YAML: &str = "\
credentials:
  - service: user-service
    source: env
    required: true
    apiKey:
      name: USER_SERVICE_KEY
      sentinelEnv: true
      inject: [{domain: api.user-service.example, scheme: bearer}]
  - service: project-service
    source: env
    required: true
    apiKey:
      name: PROJECT_SERVICE_KEY
      sentinelEnv: true
      inject: [{domain: api.project-service.example, scheme: bearer}]
";

pub const TIER_USER_CANARY: &str = "sk-CANARY-395-user";
pub const TIER_PROJECT_CANARY: &str = "sk-CANARY-395-project";

/// The persisted-network evidence oracle the native harness writes, read as the
/// rows of `PN` diagnostics a launch renders into its notices.
pub const PN_ORACLES: &str =
    include_str!("../../../../script/test/fixtures/persisted-network/expected-stderr.tsv");

/// The user config PN2–PN4B apply, byte-identical to the native fixture's.
pub const PN_HOST: &str =
    include_str!("../../../../script/test/fixtures/persisted-network/user-allow-host.toml");

/// The `source: env` unset reason, written out independently of the production
/// constant so a reworded sentence fails here rather than moving with it.
pub const ENV_UNSET_REASON: &str = "the host environment variable `MY_SERVICE_KEY` selected by `my-service` (`source: env`) was unset or empty when agent-vm started; export it before launching";

/// A `[[tools]]` declaration with an egress request list (`fetcher`'s shape).
pub const FETCHER: &str = "[[tools]]\nname = \"fetcher\"\ncommand = \"/bin/echo\"\ntools = []\n";

/// The fixture probe tool: a custom catalog verb whose command is a guest name
/// (`/bin/echo`) so its launch reaches the plan.
pub const PROBE_TOOL: &str = "[[tools]]\nname = \"probe\"\ncommand = \"/bin/echo\"\n";

/// The runtime's own disk images, skipped by **exact file name**.
///
/// A launch that reaches `create` leaves the sandbox's writable layer as a
/// sparse ext4 image under `$AGENT_VM_STATE_DIR/msb-home/sandboxes/…` —
/// measured: `upper.ext4`, apparent size 17 GiB, seconds to read, and it is a
/// hole in a fresh sandbox. agent-vm's credential path never writes to it: a
/// value is at most 4096 bytes and travels to the proxy through a pipe, not a
/// file. `rootfs.raw` and `disk.raw` are the SDK's flat-rootfs and
/// disk-image-rootfs names.
pub const RUNTIME_DISK_IMAGES: &[&str] = &["upper.ext4", "rootfs.raw", "disk.raw"];

/// The fixed launch warning header the built-in `pi`/`claude` provisioners emit.
pub const PI_WARN_HEADER: &str = "==> WARNING: potentially sensitive guest-managed Pi credentials";

/// Every regular file under `root` and its bytes.
///
/// Symlinks are skipped to avoid following guest-namespace aliases and cycles.
pub fn state_regular_files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let entries = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read {}: {error}", dir.to_string_lossy()));
        for entry in entries {
            let path = entry.unwrap().path();
            let file_type = std::fs::symlink_metadata(&path).unwrap().file_type();
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                walk(&path, out);
            } else if file_type.is_file() {
                let bytes = std::fs::read(&path)
                    .unwrap_or_else(|error| panic!("read {}: {error}", path.to_string_lossy()));
                out.push((path, bytes));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

/// Write a `~/.config/agent-vm/credentials.yaml` with 0600 mode (the loader
/// warns above 0644 and refuses group/other *write*).
///
/// `private_dir` is the one behavioral difference between the two callers: the
/// in-process fixture also chmods the config directory to 0700, while the
/// process fixture has always left the directory mode to the caller's umask.
/// Passing it explicitly keeps both fixtures byte-for-byte as they were.
pub fn write_credentials(home_root: &Path, body: &str, private_dir: bool) {
    use std::os::unix::fs::PermissionsExt;
    let dir = home_root.join(".config/agent-vm");
    std::fs::create_dir_all(&dir).unwrap();
    if private_dir {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = dir.join("credentials.yaml");
    std::fs::write(&path, body).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The `source: env` authorization row family.
pub fn env_yaml(required: bool, sentinel: bool) -> String {
    format!(
        "credentials:\n  - service: my-service\n    source: env\n    required: {required}\n    apiKey:\n      name: MY_SERVICE_KEY\n      sentinelEnv: {sentinel}\n      inject: [{{domain: api.my-service.example, scheme: bearer}}]\n"
    )
}

/// No file under `path` holds `canary`.
///
/// Only [`RUNTIME_DISK_IMAGES`] is skipped, and only by name: a size cap would
/// silently skip exactly the file a bug would have to write. The message keeps
/// the process fixture's `canary in durable file` prefix and the in-process
/// fixture's path detail.
pub fn assert_no_canary_files(path: &Path, canary: &str) {
    if !path.exists() {
        return;
    }
    for entry in std::fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            assert_no_canary_files(&entry.path(), canary);
        } else if entry.file_type().unwrap().is_file() {
            if RUNTIME_DISK_IMAGES
                .iter()
                .any(|image| entry.file_name() == *image)
            {
                continue;
            }
            let bytes = std::fs::read(entry.path()).unwrap();
            assert!(
                !bytes
                    .windows(canary.len())
                    .any(|window| window == canary.as_bytes()),
                "canary in durable file: {} holds the canary {canary}",
                entry.path().to_string_lossy()
            );
        }
    }
}

/// Seed the project-scoped guest Pi `auth.json` (and optionally `models.json`).
pub fn seed_pi(state: &Path, auth: &str, models: Option<&str>) {
    let agent = state.join("pi/agent");
    std::fs::create_dir_all(&agent).unwrap();
    std::fs::write(agent.join("auth.json"), auth).unwrap();
    if let Some(models) = models {
        std::fs::write(agent.join("models.json"), models).unwrap();
    }
}

/// A `[[tools]]` declaration with an egress request list, which is the
/// authority for granting it (#749).
pub fn requests_tool(name: &str, requests: &[&str]) -> String {
    let list = requests
        .iter()
        .map(|request| format!("\"{request}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[[tools]]\nname = \"{name}\"\ncommand = \"{name}\"\nnetwork_requests = [{list}]\n")
}

/// The hostname rules a config carries as `(name, ports)` pairs.
pub fn domain_rules_of(config: &serde_json::Value) -> Vec<(String, Vec<u64>)> {
    config["network"]["policy"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|rule| {
            let name = rule["destination"]["domain"].as_str()?;
            let ports = rule["ports"]
                .as_array()
                .unwrap()
                .iter()
                .map(|port| port["start"].as_u64().unwrap())
                .collect();
            Some((name.to_owned(), ports))
        })
        .collect()
}

/// The pinned source every assertion row declares: one tool whose argv is what
/// the row reads back.
pub fn pin_source(args: &str) -> String {
    format!("[[tools]]\nname = \"echoer\"\ncommand = \"/bin/echo\"\nargs = [{args}]\n")
}

/// One `trust = false` source, with `allow` stated by the caller so the
/// (false, false) and (false, true) rows differ in one word.
pub fn pin_project(allow: bool) -> String {
    format!(
        "\
         [[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n{}\
         ",
        if allow { "allow = true\n" } else { "" }
    )
}

/// The V25 repo source: four definitions whose facets all differ, so a facet
/// that fails to fold is visible as its own missing value.
pub fn v25_repo() -> String {
    "[[tools]]\nname = \"app\"\ncommand = \"/bin/echo\"\nargs = [\"--own-arg\"]\n\
     env = { APP_OWN = \"own-sentinel\" }\ncredentials = [\"openai\"]\npersist = [\".app-own\"]\n\
     mounts = [\"~/app-own:/app-own:ro\"]\n\
     network_requests = [\"app.example\", \"app.example:8443\"]\ntools = [\"helper\"]\n\
     [[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\n\
     env = { HELPER_ENV = \"helper-sentinel\" }\ncredentials = [\"anthropic\"]\n\
     persist = [\".helper\"]\nmounts = [\"~/helper:/helper:ro\"]\n\
     network_requests = [\"helper.example\"]\ntools = []\n\
     [[tools]]\nname = \"unused\"\ncommand = \"/bin/echo\"\n\
     env = { UNUSED_ENV = \"unused-sentinel\" }\ncredentials = [\"copilot\"]\n\
     persist = [\".unused\"]\nmounts = [\"~/unused:/unused:ro\"]\n\
     network_requests = [\"unused.example\"]\ntools = []\n\
     [[tools]]\nname = \"rsh\"\ncommand = \"bash\"\nargs = [\"-O\", \"histappend\"]\n\
     interactive_shell = true\ntools = []\n"
        .to_string()
}

/// The project file the V25 fixture uses: it sources the repo, and the three
/// definitions it authorizes.
pub fn v25_project(allow: &str) -> String {
    format!(
        "{allow}\
         [[sources]]\nname = \"repo\"\npath = \"./.agent-vm/config.toml\"\n"
    )
}

/// The dumped `SandboxConfig`'s `env` array as `(key, value)` pairs, in
/// emission order.
pub fn env_pairs(config: &serde_json::Value) -> Vec<(&str, &str)> {
    config["env"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["key"].as_str().unwrap(),
                entry["value"].as_str().unwrap(),
            )
        })
        .collect()
}

/// Deterministic credential/config bytes plus every guest-HOME symlink target.
/// Sorted so comparison is order-independent.
///
/// The secrets sibling is built by appending `.secrets` to the `OsString`
/// path, not by formatting the lossy display: the rendering is byte-identical
/// for every UTF-8 fixture path (both spellings produce `<state>.secrets`), and
/// the append form also stays correct for non-UTF-8 paths.
pub fn snapshot(state: &Path) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::new();
    let mut secrets = state.as_os_str().to_os_string();
    secrets.push(".secrets");
    let secrets = PathBuf::from(secrets);
    let files = [
        ("secrets/anthropic", secrets.join("anthropic")),
        ("secrets/openai", secrets.join("openai")),
        ("secrets/copilot", secrets.join("copilot")),
        (
            "claude/.credentials.json",
            state.join("claude/.credentials.json"),
        ),
        ("codex/auth.json", state.join("codex/auth.json")),
        ("codex/config.toml", state.join("codex/config.toml")),
        ("copilot/config.json", state.join("copilot/config.json")),
        (
            "opencode-config/opencode.json",
            state.join("opencode-config/opencode.json"),
        ),
    ];
    for (label, path) in files {
        let value = std::fs::read(&path)
            .map(|bytes| format!("{bytes:?}"))
            .unwrap_or_else(|error| format!("absent:{}", error.kind()));
        entries.insert(label.to_string(), value);
    }
    collect_symlinks(&state.join("home"), &state.join("home"), &mut entries);
    entries
}

pub fn collect_symlinks(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let relative = path
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let file_type = entry.file_type().unwrap();
        if file_type.is_symlink() {
            let target = std::fs::read_link(&path).unwrap();
            out.insert(
                format!("link:{relative}"),
                target.to_string_lossy().into_owned(),
            );
        } else if file_type.is_dir() {
            collect_symlinks(root, &path, out);
        }
    }
}
