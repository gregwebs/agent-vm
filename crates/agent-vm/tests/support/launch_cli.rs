//! Shared boot-free CLI fixture for the `config_launch_driven` smoke roots and
//! `tests/launch_boundaries.rs`.
//!
//! Extracted verbatim from the two copies that grew in §5/§6 so both targets
//! share one `Harness`, one direct-route spelling set and one debug-output
//! parser. Each including binary uses a different subset, hence the
//! `dead_code` allowance (the same allowance the other `tests/support`
//! modules take).
#![allow(dead_code)]

use std::{
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

use crate::launch_oracles::{CLI_REF, ENV_REF, PROJECT_REF, USER_REF};
use crate::support::{run_with_timeout, run_with_timeout_and_pid};
use crate::{fake_msb, image_archive, support};

/// A loopback spelling imported only by builder-dependent tests. Cold tests
/// deliberately leave it absent to exercise acquisition refusal.
pub(super) const BOGUS_IMAGE: &str = "localhost:1/does-not-exist:latest";
pub(super) const CONFIG_MARKER: &str = "[debug] sandbox config JSON: ";
pub(super) const GUEST_CMD_MARKER: &str = "[debug] guest command: ";

pub(super) fn agent_vm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-vm"))
}
pub(super) fn write_fake_msb(dir: &Path) -> PathBuf {
    // A credential-bearing launch makes the SDK probe `<msb> __launch-protocol`
    // and require `header_credentials: true` in the JSON reply (microsandbox
    // 0.7.x replaced the 0.6.x `__capabilities` + `header-credential-launch-v1`
    // line; see the vendored sdk/rust/lib/runtime/launch_contract.rs).
    // `protocols` must contain 2 for a restore-backed launch. Every invocation
    // is logged (argv and environment) by the shared installer, so a test can
    // assert the probe actually happened rather than inferring it from the
    // absence of an error. The pair fixture is complete: 0.7.4's resolver
    // refuses an `msb` with no adjacent libkrunfw, and a version-only script is
    // not a launch seam.
    fake_msb::install_pair(dir, fake_msb::Mode::LaunchSeam).path
}

pub(super) fn assert_cold_preparation_failure(h: &Harness, out: &Output) {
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

pub(super) fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

pub(super) fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub(super) fn write(path: &Path, contents: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

/// The decoy directory prepended to the host `PATH`: the exact search path the
/// launcher (and the wiring control) runs with.
pub(super) fn decoys_path(decoys: &Path) -> String {
    let host = std::env::var("PATH").unwrap_or_default();
    format!("{}:{host}", decoys.display())
}
/// One isolated `$HOME`, state root, and project cwd, plus a fake `msb` and a
/// usable host credential for every provider a default tool selects, so each
/// tool reaches the debug dumps instead of its pre-boot "sign in on the host"
/// bail.
/// Which spelling of the direct route (#398) a launch uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Form {
    /// `agent-vm [launch options] run PROGRAM [ARG...]`
    Run,
    /// `agent-vm [launch options] -- PROGRAM [ARG...]`
    Separator,
}

pub(super) const DIRECT_FORMS: [Form; 2] = [Form::Run, Form::Separator];

/// One direct launch: the spelling, the launch options before it, the guest
/// command vector after it, and any extra host environment.
pub(super) struct DirectInvocation<'a> {
    pub(super) form: Form,
    pub(super) options: &'a [&'a str],
    pub(super) vector: &'a [&'a str],
    pub(super) envs: &'a [(&'a str, &'a str)],
}

pub(super) struct Harness {
    pub(super) _home: tempfile::TempDir,
    pub(super) _state: tempfile::TempDir,
    pub(super) _project: tempfile::TempDir,
    pub(super) home_root: PathBuf,
    pub(super) project_root: PathBuf,
    pub(super) state_root: PathBuf,
    pub(super) fake_msb: PathBuf,
}

impl Harness {
    pub(super) fn new() -> Self {
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let state = tempfile::tempdir_in("/tmp").unwrap();
        // `support::project_tempdir` keeps the project off the guest's tmpfs
        // prefixes so `LaunchMounts::resolve_project_guest_path` mirrors it in the guest
        // on every platform — the shape every real user gets — instead of
        // falling back to `/workspace`, and fails fast if `CARGO_TARGET_DIR`
        // pushed it under one. `HOME` and `AGENT_VM_STATE_DIR` stay under
        // `/tmp`: a shorter state path keeps the sandbox's control socket inside
        // the `sun_path` limit (CONTRIBUTING.md).
        let project = support::project_tempdir();
        let home_root = home.path().canonicalize().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        let state_root = state.path().canonicalize().unwrap();
        let fake_msb = write_fake_msb(home.path());
        // Fake-but-well-formed credentials for every provider. `claude` and
        // `copilot` hard-bail without a usable one; codex/opencode/shell do
        // not, but are given them anyway so every tool sees the same host.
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

    /// Seed genuine host-valid bytes through the public CLI.
    ///
    /// Seeds the cache under a separate HOME, so this HOME holds no approval and
    /// the first launch still establishes it: an explicit import approves its own
    /// result reference (#391), and these rows are about what a *launch* writes.
    /// The state directory is shared, which is where the cache lives.
    pub(super) fn warm() -> Self {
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

    /// [`Self::warm`] with the user tier already holding the `agent-vm tools
    /// print` starter (#750): the file a first-run user writes, and the state a
    /// test of a *declared* launch must start from. The bare `shell` verb is
    /// still the fallback; the six agents and `home:shell` are declarations.
    ///
    /// Opt-in per site: the harness itself stays unseeded so the no-config
    /// behavior keeps its own witnesses.
    pub(super) fn starter() -> Self {
        let h = Self::warm();
        support::write_starter_user_config(&agent_vm_bin(), &h.home_root);
        h
    }

    /// [`Self::starter`] without [`Self::warm`]'s image import, for a test that
    /// must reach a pre-acquisition seam.
    pub(super) fn cold_starter() -> Self {
        let h = Self::new();
        support::write_starter_user_config(&agent_vm_bin(), &h.home_root);
        h
    }

    pub(super) fn user_config(&self) -> PathBuf {
        self.home_root.join(".config/agent-vm/config.toml")
    }

    pub(super) fn project_config(&self) -> PathBuf {
        support::project_config_path(&self.home_root, &self.project_root)
    }

    pub(super) fn base_command(&self) -> Command {
        let mut cmd = Command::new(agent_vm_bin());
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &self.home_root)
            .env("AGENT_VM_STATE_DIR", &self.state_root)
            .env("MSB_PATH", &self.fake_msb)
            .env("AGENT_VM_DEBUG_CONFIG", "1")
            // The project root lives in `target/tmp`, i.e. *inside this git
            // checkout*. Tell git's discovery to stop before it can ascend to
            // the repository: otherwise `run::detect_github_repos` would pick
            // up this checkout's remotes and put them in the GitHub allow-list,
            // making the goldens depend on the clone. A `/tmp` project (the
            // pre-#82 harness, and a real user's non-repo project) is not in
            // any repo, so this restores that shape.
            .env("GIT_CEILING_DIRECTORIES", env!("CARGO_TARGET_TMPDIR"))
            .current_dir(&self.project_root);
        cmd
    }
    pub(super) fn write_user(&self, contents: &str) {
        write(
            &self.user_config(),
            &support::authorized_tools(contents, &[]),
        );
    }

    pub(super) fn write_user_mode(&self, contents: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        self.write_user(contents);
        std::fs::set_permissions(self.user_config(), std::fs::Permissions::from_mode(mode))
            .unwrap();
        std::fs::set_permissions(
            self.user_config().parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    pub(super) fn symlink_user_config(&self, target: &Path) {
        std::fs::create_dir_all(self.user_config().parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, self.user_config()).unwrap();
    }

    pub(super) fn write_project(&self, contents: &str) {
        write(
            &self.project_config(),
            &support::authorized_tools_beside(contents, &self.user_config()),
        );
    }

    /// Launch `tool` against the bogus image with the given launch options.
    pub(super) fn launch(&self, tool: &str, options: &[&str]) -> Output {
        self.launch_with_env(tool, options, &[])
    }

    /// [`Self::launch`] with extra host environment variables.
    pub(super) fn launch_with_env(
        &self,
        tool: &str,
        options: &[&str],
        envs: &[(&str, &str)],
    ) -> Output {
        self.launch_with_env_and_pid(tool, options, envs).0
    }

    /// [`Self::launch_with_env`], plus the PID [`Command::spawn`] reported for
    /// the image the launcher may have replaced with itself.
    pub(super) fn launch_with_env_and_pid(
        &self,
        tool: &str,
        options: &[&str],
        envs: &[(&str, &str)],
    ) -> (Output, u32) {
        let mut argv: Vec<&str> = vec!["--image", BOGUS_IMAGE];
        argv.extend_from_slice(options);
        self.launch_with_tool_args_and_pid(tool, &argv, &[], envs)
    }

    /// Exact launch options, so image-selection tests can omit the typed override.
    pub(super) fn launch_argv(
        &self,
        tool: &str,
        options: &[&str],
        envs: &[(&str, &str)],
    ) -> Output {
        self.launch_with_tool_args(tool, options, &[], envs)
    }

    /// `agent-vm [options…] run PROGRAM [ARG…]` or `… -- PROGRAM [ARG…]`
    /// (issue #398). Both spellings are the same direct route. Named fields
    /// because the launch options and the guest vector are both `&[&str]`.
    pub(super) fn direct(&self, invocation: DirectInvocation<'_>) -> Output {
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
        run_with_timeout(cmd, Duration::from_secs(20))
    }

    /// `agent-vm <options…> <tool> <tool_args…>`: the full launch shape.
    pub(super) fn launch_with_tool_args(
        &self,
        tool: &str,
        options: &[&str],
        tool_args: &[&str],
        envs: &[(&str, &str)],
    ) -> Output {
        self.launch_with_tool_args_and_pid(tool, options, tool_args, envs)
            .0
    }

    /// [`Self::launch_with_tool_args`], plus the PID [`Command::spawn`]
    /// reported for the spawned image.
    pub(super) fn launch_with_tool_args_and_pid(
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
        run_with_timeout_and_pid(cmd, Duration::from_secs(20))
    }

    /// Every argv the fake `msb` was invoked with, in order. Empty when it was
    /// never invoked.
    pub(super) fn msb_log(&self) -> String {
        std::fs::read_to_string(self.fake_msb.with_file_name("msb-invocations.log"))
            .unwrap_or_default()
    }

    /// Every `KEY=VALUE` the fake `msb` inherited in its environment, over all
    /// invocations, one per line. Empty when it was never invoked.
    pub(super) fn msb_environ(&self) -> String {
        std::fs::read_to_string(self.fake_msb.with_file_name("msb-environ.log")).unwrap_or_default()
    }

    /// What the fake `msb` read from its parent's **exec-time** environment.
    ///
    /// Unlike [`Self::msb_environ`], this cannot be filled by a variable the
    /// launcher assigned to itself after starting: it is the block the running
    /// image was `execve`d with, which is where herdr reads the label.
    pub(super) fn msb_parent_exec_environ(&self) -> String {
        let log = fake_msb::parent_exec_environ_log(&self.fake_msb);
        std::fs::read_to_string(&log)
            .unwrap_or_else(|error| panic!("read the parent's exec environment {log:?}: {error}"))
    }

    pub(super) fn saw_capability_probe(&self) -> bool {
        self.msb_log()
            .lines()
            .any(|line| line.starts_with("__launch-protocol"))
    }

    /// Launch a default tool with no extra args.
    pub(super) fn launch_default(&self, tool: &str) -> Output {
        self.launch(tool, &[])
    }

    /// Run a fixed built-in verb (`doctor`, `pull`, `setup`, top-level `help`)
    /// with `args` and `envs` on the base command.
    pub(super) fn builtin(&self, args: &[&str], envs: &[(&str, &str)]) -> Output {
        let mut cmd = self.base_command();
        for (key, value) in envs {
            cmd.env(key, value);
        }
        cmd.args(args);
        run_with_timeout(cmd, Duration::from_secs(20))
    }
}
/// The `SandboxConfig` JSON dumped right after `builder.build()`.
pub(super) fn debug_config_json(stderr: &str) -> serde_json::Value {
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

/// The `[debug] guest command:` line, or a panic if the launch never reached
/// it (which is itself the failure worth reporting).
pub(super) fn debug_guest_command(stderr: &str) -> String {
    let index = stderr
        .find(GUEST_CMD_MARKER)
        .unwrap_or_else(|| panic!("no debug guest command; stderr:\n{stderr}"));
    let line = &stderr[index + GUEST_CMD_MARKER.len()..];
    line.lines().next().unwrap_or_default().to_string()
}

/// `... (state: /path/to/<hash>)` from the launch banner.
pub(super) fn state_dir(stderr: &str) -> PathBuf {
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

/// The default-slot seam value: an immutable (digest-pinned) loopback ref, so a
/// default fallthrough does not start a real multi-GB pull. `AGENT_VM_TEST_DEFAULT_IMAGE`
/// is an *initial recommendation* only, so it must be a valid immutable reference.
pub(super) fn default_ref() -> &'static str {
    static REFERENCE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| format!("localhost:1/default@{}", fixture_digest()));
    &REFERENCE
}
/// A second immutable recommendation, for tests that change what a launcher
/// offers *after* a default was already retained.
pub(super) fn recommendation_b() -> &'static str {
    static REFERENCE: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| format!("localhost:1/other@{}", fixture_digest()));
    &REFERENCE
}

pub(super) fn fixture_digest() -> &'static str {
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
/// The `state_root/<hash>` project key the launcher derives, so a launch can be
/// inspected without parsing a banner it never printed.
pub(super) fn project_hash(project: &Path) -> String {
    use sha2::{Digest, Sha256};
    let canonical = project.canonicalize().expect("canonicalize project");
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_os_str().as_encoded_bytes());
    let digest = hasher.finalize();
    let mut out = String::new();
    for byte in &digest[..6] {
        use std::fmt::Write;
        write!(&mut out, "{byte:02x}").unwrap();
    }
    out
}
impl Harness {
    /// The retained-default record under this harness's isolated `$HOME`.
    pub(super) fn selection_record(&self) -> PathBuf {
        self.home_root.join(".config/agent-vm/default-image.json")
    }

    pub(super) fn selection_lock(&self) -> PathBuf {
        self.home_root.join(".config/agent-vm/default-image.lock")
    }

    pub(super) fn write_selection(&self, contents: &str) {
        write(&self.selection_record(), contents);
    }

    pub(super) fn write_selection_ref(&self, reference: &str) {
        self.write_selection(&format!("{{\"version\":1,\"image\":\"{reference}\"}}\n"));
    }

    /// The record's exact bytes, or `None` when it does not exist.
    pub(super) fn selection_bytes(&self) -> Option<Vec<u8>> {
        std::fs::read(self.selection_record()).ok()
    }

    /// The pin store under this harness's isolated `$HOME`.
    pub(super) fn pins_record(&self) -> PathBuf {
        self.home_root.join(".config/agent-vm/image-pins.json")
    }

    pub(super) fn pins_exists(&self) -> bool {
        self.pins_record().exists()
    }

    pub(super) fn selection_exists(&self) -> bool {
        self.selection_record().exists()
    }

    /// Whether the store records any project default (R3's binding rule).
    pub(super) fn defaults_record_exists(&self) -> bool {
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

    pub(super) fn assert_no_selection(&self, context: &str) {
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
