//! Shared subprocess harness for boot-free integration tests that drive the
//! compiled `agent-vm` binary against `FakeMsb`.

#![allow(dead_code)]

use std::{
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

#[path = "fake_msb.rs"]
pub mod fake_msb;
#[path = "image_archive.rs"]
pub mod image_archive;
#[path = "oci_registry.rs"]
pub mod oci_registry;

pub const BOGUS_IMAGE: &str = "localhost:1/does-not-exist:latest";
pub const CONFIG_MARKER: &str = "[debug] sandbox config JSON: ";
pub const GUEST_CMD_MARKER: &str = "[debug] guest command: ";
pub const TYPO_REFERENCE_SENTENCE: &str =
    "names no tool in this configuration file; declare it in this file or remove the entry";

pub const CLI_REF: &str = "localhost:1/cli:latest";
pub const ENV_REF: &str = "localhost:1/env:latest";
pub const USER_REF: &str = "localhost:1/user:latest";
pub const PROJECT_REF: &str = "localhost:1/project:latest";

pub fn agent_vm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-vm"))
}

pub fn default_ref() -> &'static str {
    static REFERENCE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| format!("localhost:1/default@{}", fixture_digest()));
    &REFERENCE
}

pub fn recommendation_b() -> &'static str {
    static REFERENCE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| format!("localhost:1/other@{}", fixture_digest()));
    &REFERENCE
}

pub fn fixture_digest() -> &'static str {
    static DIGEST: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        let dir = tempfile::tempdir().unwrap();
        image_archive::write(
            &dir.path().join("fixture.tar"),
            &image_archive::ArchiveSpec::default(),
        )
        .manifest_digest
    });
    &DIGEST
}

pub fn fixture_sdk_reference(source: &str) -> String {
    if source == default_ref() || source == recommendation_b() {
        return "<redacted default boot image>".to_owned();
    }
    format!(
        "{}@{}",
        source.strip_suffix(":latest").unwrap_or(source),
        fixture_digest()
    )
}

pub fn write_fake_msb(dir: &Path) -> PathBuf {
    fake_msb::install_pair(dir, fake_msb::Mode::LaunchSeam).path
}

pub fn assert_cold_preparation_failure(h: &Harness, out: &Output) {
    let text = stderr_of(out);
    assert!(!out.status.success(), "{text}");
    assert!(text.contains("preparing the boot image"), "{text}");
    assert!(!text.contains(CONFIG_MARKER), "builder ran: {text}");
    assert!(
        !text.contains(GUEST_CMD_MARKER),
        "guest command was built: {text}"
    );
    assert!(
        !h.home_root
            .join(".config/agent-vm/image-pins.json")
            .exists()
    );
    h.assert_no_selection("failed acquisition");
    assert!(
        h.msb_log().lines().all(|line| line == "--version"),
        "{}",
        h.msb_log()
    );
}

pub fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

pub fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub fn rendered_output(out: &Output) -> String {
    format!("{}{}", stdout_of(out), stderr_of(out))
}

pub fn write(path: &Path, contents: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

pub fn write_credentials(home_root: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = home_root.join(".config/agent-vm/credentials.yaml");
    write(&path, body);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

pub fn decoys_path(decoys: &Path) -> String {
    let host = std::env::var("PATH").unwrap_or_default();
    format!("{}:{host}", decoys.display())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    Run,
    Separator,
}

pub const DIRECT_FORMS: [Form; 2] = [Form::Run, Form::Separator];

pub struct DirectInvocation<'a> {
    pub form: Form,
    pub options: &'a [&'a str],
    pub vector: &'a [&'a str],
    pub envs: &'a [(&'a str, &'a str)],
}

pub struct Harness {
    pub _home: tempfile::TempDir,
    pub _state: tempfile::TempDir,
    pub _project: tempfile::TempDir,
    pub home_root: PathBuf,
    pub project_root: PathBuf,
    pub state_root: PathBuf,
    pub fake_msb: PathBuf,
}

impl Harness {
    pub fn new() -> Self {
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let state = tempfile::tempdir_in("/tmp").unwrap();
        let project = super::support::project_tempdir();
        let home_root = home.path().canonicalize().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        let state_root = state.path().canonicalize().unwrap();
        let fake_msb = write_fake_msb(home.path());
        write(
            &home_root.join(".claude/.credentials.json"),
            r#"{"claudeAiOauth":{"accessToken":"fake"}}"#,
        );
        write(
            &home_root.join(".cache/claude-vm/copilot-token.json"),
            r#"{"access_token":"fake"}"#,
        );
        write(
            &home_root.join(".codex/auth.json"),
            r#"{"tokens":{"access_token":"fake","refresh_token":"fake","account_id":"00000000-0000-0000-0000-000000000000"}}"#,
        );
        write(
            &home_root.join(".local/share/opencode/auth.json"),
            r#"{"openai":{"access":"fake","refresh":"fake"}}"#,
        );
        Self {
            _home: home,
            _state: state,
            _project: project,
            home_root,
            project_root,
            state_root,
            fake_msb,
        }
    }

    pub fn warm() -> Self {
        let h = Self::new();
        let archive = h.home_root.join("builder-image.tar");
        image_archive::write(&archive, &image_archive::ArchiveSpec::default());
        let aliases = [
            BOGUS_IMAGE,
            CLI_REF,
            ENV_REF,
            USER_REF,
            PROJECT_REF,
            default_ref(),
            recommendation_b(),
        ];
        let mut input = tar::Archive::new(std::fs::File::open(&archive).unwrap());
        let mut output = tar::Builder::new(Vec::new());
        for entry in input.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().into_owned();
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            if path == Path::new("index.json") {
                let mut index: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                let descriptor = index["manifests"][0].clone();
                index["manifests"] = aliases
                    .iter()
                    .map(|alias| {
                        let mut descriptor = descriptor.clone();
                        descriptor["annotations"] = serde_json::json!({
                            "org.opencontainers.image.ref.name": alias
                        });
                        descriptor
                    })
                    .collect();
                bytes = serde_json::to_vec(&index).unwrap();
            }
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            output
                .append_data(&mut header, path, bytes.as_slice())
                .unwrap();
        }
        std::fs::write(&archive, output.into_inner().unwrap()).unwrap();
        let seed_home = tempfile::Builder::new()
            .prefix("av-seed-home-")
            .tempdir()
            .unwrap();
        let out = h.builtin(
            &[
                "image",
                "import",
                "--input",
                archive.to_str().unwrap(),
                "--tag",
                BOGUS_IMAGE,
            ],
            &[("HOME", seed_home.path().to_str().unwrap())],
        );
        assert!(
            out.status.success(),
            "fixture import failed: {}",
            stderr_of(&out)
        );
        assert!(
            seed_home
                .path()
                .join(".config/agent-vm/image-pins.json")
                .exists(),
            "the fixture import approves its own result reference (#391)"
        );
        assert!(
            !h.home_root
                .join(".config/agent-vm/image-pins.json")
                .exists(),
            "the seeding HOME wrote no approval, so the first launch still pins"
        );
        h.assert_no_selection("fixture import");
        h
    }

    pub fn starter() -> Self {
        let h = Self::warm();
        super::support::write_starter_user_config(&agent_vm_bin(), &h.home_root);
        h
    }

    pub fn user_config(&self) -> PathBuf {
        self.home_root.join(".config/agent-vm/config.toml")
    }

    pub fn project_config(&self) -> PathBuf {
        super::support::project_config_path(&self.home_root, &self.project_root)
    }

    pub fn base_command(&self) -> Command {
        let mut cmd = Command::new(agent_vm_bin());
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &self.home_root)
            .env("AGENT_VM_STATE_DIR", &self.state_root)
            .env("MSB_PATH", &self.fake_msb)
            .env("AGENT_VM_DEBUG_CONFIG", "1")
            .env("GIT_CEILING_DIRECTORIES", env!("CARGO_TARGET_TMPDIR"))
            .current_dir(&self.project_root);
        cmd
    }

    pub fn use_launch_runtime(&mut self) {
        let dir = self.fake_msb.parent().unwrap();
        let fixture = fake_msb::install_launch_binary(
            dir,
            &self.fake_msb.with_file_name("msb-invocations.log"),
            &self.fake_msb.with_file_name("msb-environ.log"),
        );
        self.fake_msb = fixture.path;
    }

    pub fn shared_command(&self, cache: &Path) -> Command {
        let mut cmd = self.base_command();
        cmd.env("AGENT_VM_SHARE_MSB_CACHE", "1")
            .env("AGENT_VM_MSB_CACHE_DIR", cache);
        cmd
    }

    pub fn run_shared(&self, cache: &Path, args: &[&str]) -> Output {
        let mut cmd = self.shared_command(cache);
        cmd.args(args);
        super::support::run_with_timeout(cmd, Duration::from_secs(60))
    }

    pub fn refresh_as_ambient_shared(&self, cache: &Path, reference: &str) -> Output {
        let mut cmd = self.shared_command(cache);
        cmd.env("AGENT_VM_IMAGE_TAG", reference)
            .args(["image", "pull"]);
        super::support::run_with_timeout(cmd, Duration::from_secs(60))
    }

    pub fn image(&self, spec: &image_archive::ArchiveSpec) -> oci_registry::Image {
        let path = self.home_root.join(format!("{}.tar", spec.marker));
        oci_registry::Image::from_archive(&path, spec)
    }

    pub fn write_user(&self, contents: &str) {
        write(
            &self.user_config(),
            &super::support::authorized_tools(contents, &[]),
        );
    }

    pub fn write_project(&self, contents: &str) {
        write(
            &self.project_config(),
            &super::support::authorized_tools_beside(contents, &self.user_config()),
        );
    }

    pub fn launch(&self, tool: &str, options: &[&str]) -> Output {
        self.launch_with_env(tool, options, &[])
    }

    pub fn launch_with_env(&self, tool: &str, options: &[&str], envs: &[(&str, &str)]) -> Output {
        self.launch_with_env_and_pid(tool, options, envs).0
    }

    pub fn launch_with_env_and_pid(
        &self,
        tool: &str,
        options: &[&str],
        envs: &[(&str, &str)],
    ) -> (Output, u32) {
        let mut argv: Vec<&str> = vec!["--image", BOGUS_IMAGE];
        argv.extend_from_slice(options);
        self.launch_with_tool_args_and_pid(tool, &argv, &[], envs)
    }

    pub fn launch_argv(&self, tool: &str, options: &[&str], envs: &[(&str, &str)]) -> Output {
        self.launch_with_tool_args(tool, options, &[], envs)
    }

    pub fn direct(&self, invocation: DirectInvocation<'_>) -> Output {
        let DirectInvocation {
            form,
            options,
            vector,
            envs,
        } = invocation;
        let mut cmd = self.base_command();
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.args(options);
        cmd.arg(match form {
            Form::Run => "run",
            Form::Separator => "--",
        });
        cmd.args(vector);
        super::support::run_with_timeout(cmd, Duration::from_secs(20))
    }

    pub fn launch_with_tool_args(
        &self,
        tool: &str,
        options: &[&str],
        tool_args: &[&str],
        envs: &[(&str, &str)],
    ) -> Output {
        self.launch_with_tool_args_and_pid(tool, options, tool_args, envs)
            .0
    }

    pub fn launch_with_tool_args_and_pid(
        &self,
        tool: &str,
        options: &[&str],
        tool_args: &[&str],
        envs: &[(&str, &str)],
    ) -> (Output, u32) {
        let mut cmd = self.base_command();
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.args(options).arg(tool).args(tool_args);
        super::support::run_with_timeout_and_pid(cmd, Duration::from_secs(20))
    }

    pub fn msb_log(&self) -> String {
        std::fs::read_to_string(self.fake_msb.with_file_name("msb-invocations.log"))
            .unwrap_or_default()
    }

    pub fn msb_environ(&self) -> String {
        std::fs::read_to_string(self.fake_msb.with_file_name("msb-environ.log")).unwrap_or_default()
    }

    pub fn msb_parent_exec_environ(&self) -> String {
        let log = fake_msb::parent_exec_environ_log(&self.fake_msb);
        std::fs::read_to_string(&log)
            .unwrap_or_else(|error| panic!("read the parent's exec environment {log:?}: {error}"))
    }

    pub fn saw_capability_probe(&self) -> bool {
        self.msb_log()
            .lines()
            .any(|line| line.starts_with("__launch-protocol"))
    }

    pub fn launch_default(&self, tool: &str) -> Output {
        self.launch(tool, &[])
    }

    pub fn location_tokens(&self, state_dir: &Path) -> [(String, &'static str); 5] {
        [
            (state_dir.to_string_lossy().into_owned(), "$STATE_DIR"),
            (
                self.state_root.to_string_lossy().into_owned(),
                "$STATE_ROOT",
            ),
            (self.home_root.to_string_lossy().into_owned(), "$HOME"),
            (self.project_root.to_string_lossy().into_owned(), "$PROJECT"),
            (
                agent_vm_bin().to_string_lossy().into_owned(),
                "$AGENT_VM_BIN",
            ),
        ]
    }

    pub fn normalize(&self, state_dir: &Path, text: &str) -> String {
        let mut out = text.to_string();
        for (from, to) in self.location_tokens(state_dir) {
            out = out.replace(&from, to);
        }
        out.replace(fixture_digest(), "$FIXTURE_DIGEST")
    }

    pub fn normalize_json(&self, state_dir: &Path, value: &serde_json::Value) -> String {
        let text = self.normalize(state_dir, &serde_json::to_string_pretty(value).unwrap());
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        normalize_host_identity(&mut value);
        drop_host_gid_group_append(&mut value);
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
        if let Some(mounts) = value.get_mut("mounts").and_then(|m| m.as_array_mut()) {
            mounts.sort_by_key(|mount| serde_json::to_string(mount).unwrap());
        }
        serde_json::to_string_pretty(&value).unwrap()
    }

    pub fn builtin(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut cmd = self.base_command();
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.args(args);
        super::support::run_with_timeout(cmd, Duration::from_secs(20))
    }

    pub fn builder_decoys(&self) -> PathBuf {
        let dir = self.home_root.join("builder-decoys");
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("calls.log");
        std::fs::write(&log, "").unwrap();
        for name in ["docker", "buildx"] {
            let script = format!(
                "#!/bin/sh\nprintf '%s %s\\n' \"$(basename \"$0\")\" \"$*\" >> '{}'\nexit 97\n",
                log.display()
            );
            let path = dir.join(name);
            fake_msb::write_executable(&path, &script);
        }
        for name in ["docker", "buildx"] {
            let output = std::process::Command::new(name)
                .arg("wiring-probe")
                .env("PATH", decoys_path(&dir))
                .output()
                .unwrap_or_else(|error| panic!("run the {name} decoy: {error}"));
            assert_eq!(
                output.status.code(),
                Some(97),
                "the {name} decoy must exit 97, not {}",
                output.status
            );
        }
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            "docker wiring-probe\nbuildx wiring-probe\n",
            "the decoys must log the exact argv through the launch PATH"
        );
        std::fs::write(&log, "").unwrap();
        dir
    }

    pub fn decoy_log(&self, decoys: &Path) -> String {
        std::fs::read_to_string(decoys.join("calls.log"))
            .unwrap_or_else(|error| panic!("read the decoy log: {error}"))
    }

    pub fn command_with_decoys(&self, decoys: &Path) -> Command {
        let mut cmd = self.base_command();
        cmd.env("PATH", decoys_path(decoys));
        cmd
    }

    pub fn run_on(cmd: Command, args: &[&str]) -> Output {
        let mut cmd = cmd;
        cmd.args(args);
        super::support::run_with_timeout(cmd, Duration::from_secs(20))
    }

    pub fn selection_record(&self) -> PathBuf {
        self.home_root.join(".config/agent-vm/default-image.json")
    }

    pub fn selection_lock(&self) -> PathBuf {
        self.home_root.join(".config/agent-vm/default-image.lock")
    }

    pub fn write_selection(&self, contents: &str) {
        write(&self.selection_record(), contents);
    }

    pub fn write_selection_ref(&self, reference: &str) {
        self.write_selection(&format!("{{\"version\":1,\"image\":\"{reference}\"}}\n"));
    }

    pub fn selection_bytes(&self) -> Option<Vec<u8>> {
        std::fs::read(self.selection_record()).ok()
    }

    pub fn pins_record(&self) -> PathBuf {
        self.home_root.join(".config/agent-vm/image-pins.json")
    }

    pub fn pins_exists(&self) -> bool {
        self.pins_record().exists()
    }

    pub fn selection_exists(&self) -> bool {
        self.selection_record().exists()
    }

    pub fn defaults_record_exists(&self) -> bool {
        std::fs::read(self.pins_record())
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|store| {
                store
                    .get("defaults")
                    .and_then(|defaults| defaults.as_array())
                    .map(|defaults| !defaults.is_empty())
            })
            .unwrap_or(false)
    }

    pub fn assert_no_selection(&self, context: &str) {
        assert!(
            self.selection_bytes().is_none(),
            "{context}: a selection record was created"
        );
        assert!(
            !self.selection_lock().exists(),
            "{context}: a selection lock was created"
        );
    }
}

pub fn normalize_host_identity(value: &mut serde_json::Value) {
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

pub fn drop_host_gid_group_append(value: &mut serde_json::Value) {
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

pub fn debug_config_json(stderr: &str) -> serde_json::Value {
    let index = stderr
        .find(CONFIG_MARKER)
        .unwrap_or_else(|| panic!("no debug config JSON; stderr:\n{stderr}"));
    let rest = &stderr[index + CONFIG_MARKER.len()..];
    serde_json::Deserializer::from_str(rest)
        .into_iter::<serde_json::Value>()
        .next()
        .unwrap_or_else(|| panic!("no JSON after marker; stderr:\n{stderr}"))
        .unwrap_or_else(|error| panic!("debug JSON parse failed: {error}\nstderr:\n{stderr}"))
}

pub fn debug_guest_command(stderr: &str) -> String {
    let index = stderr
        .find(GUEST_CMD_MARKER)
        .unwrap_or_else(|| panic!("no debug guest command; stderr:\n{stderr}"));
    let line = &stderr[index + GUEST_CMD_MARKER.len()..];
    line.lines().next().unwrap_or_default().to_string()
}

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

pub fn state_dir(stderr: &str) -> PathBuf {
    let marker = "(state: ";
    let start = stderr
        .find(marker)
        .unwrap_or_else(|| panic!("no state dir in banner; stderr:\n{stderr}"))
        + marker.len();
    let end = stderr[start..]
        .find(')')
        .unwrap_or_else(|| panic!("unterminated state dir; stderr:\n{stderr}"));
    PathBuf::from(&stderr[start..start + end])
}

pub fn normalized_config(harness: &Harness, out: &Output) -> serde_json::Value {
    let stderr = stderr_of(out);
    let state = state_dir(&stderr);
    let mut config = debug_config_json(&stderr);
    config["name"] = serde_json::json!("agent-vm-normalized");
    serde_json::from_str(&harness.normalize_json(&state, &config)).unwrap()
}
