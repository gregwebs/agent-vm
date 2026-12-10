#![allow(dead_code)]

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use anyhow::anyhow;
use microsandbox::sandbox::PullPolicy;

pub(super) const BOGUS_IMAGE: &str = "localhost:1/does-not-exist:latest";
pub(super) const STUB_DIGEST: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// The seven starter tools, in `default-tools.toml` order.
pub(super) const DEFAULT_TOOLS: [&str; 7] = [
    "dsh", "pi", "codex", "opencode", "claude", "copilot", "shell",
];

/// The tool-independent guest `PATH` every default tool launches with. Pinned
/// both by the goldens and by [`assert_tool_dependent_content`].
pub(super) const PATH_VALUE: &str = "/usr/local/bin:/usr/bin:/usr/sbin:/bin";

/// The resolved guest command line each default tool must produce with no user
/// args (`command` + `argv`).
pub(super) const LEGACY_GUEST_COMMANDS: [(&str, &str); 6] = [
    ("codex", "codex"),
    ("opencode", "opencode"),
    ("claude", "claude --dangerously-skip-permissions"),
    ("copilot", "copilot --allow-all-tools"),
    ("dsh", "dsh web"),
    ("shell", "bash -O histappend"),
];

pub(super) const TYPO_REFERENCE_SENTENCE: &str =
    "names no tool in this configuration file; declare it in this file or remove the entry";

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

const SCRUB_ENV_VARS: &[&str] = &[
    "XDG_CONFIG_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "MSB_HOME",
    "MSB_PATH",
    "HERDR_ENV",
    "HERDR_AGENT",
    "HTTP_PROXY",
    "http_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NO_PROXY",
    "no_proxy",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "COPILOT_GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "NO_COLOR",
];

pub(super) fn workspace_tmpdir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CARGO_TARGET_TMPDIR").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(dir);
        std::fs::create_dir_all(&p).expect("create CARGO_TARGET_TMPDIR");
        return p;
    }
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(dir).join("tmp");
        std::fs::create_dir_all(&p).expect("create CARGO_TARGET_DIR/tmp");
        return p;
    }
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if ancestor.file_name().and_then(|n| n.to_str()) == Some("target") {
                let p = ancestor.join("tmp");
                std::fs::create_dir_all(&p).expect("create target/tmp");
                return p;
            }
        }
    }
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
    std::fs::create_dir_all(&p).expect("create fallback target/tmp");
    p
}

fn assert_off_tmpfs(path: &Path) {
    let Some(s) = path.to_str() else {
        return;
    };
    if let Some(prefix) = crate::guest_paths::TMPFS_GUEST_PREFIXES
        .iter()
        .copied()
        .find(|p| s == *p || s.starts_with(&format!("{p}/")))
    {
        panic!(
            "test harness precondition violated: the project root {} is under the guest \
             tmpfs prefix `{prefix}`. Point CARGO_TARGET_DIR at a path off tmpfs.",
            path.display()
        );
    }
}

pub(super) fn project_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir_in(workspace_tmpdir()).expect("create project temp dir");
    let canonical = dir
        .path()
        .canonicalize()
        .expect("canonicalize project temp dir");
    assert_off_tmpfs(&canonical);
    dir
}

pub(super) fn project_config_path(home: &Path, project: &Path) -> PathBuf {
    use sha2::{Digest as _, Sha256};
    use std::os::unix::ffi::OsStrExt as _;
    let canonical = project
        .canonicalize()
        .expect("canonicalize the project root");
    let hex: String = Sha256::digest(canonical.as_os_str().as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    home.join(".config/agent-vm/projects")
        .join(hex)
        .join("config.toml")
}

pub(super) fn write(path: &Path, contents: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

pub(super) fn write_credentials(home_root: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = home_root.join(".config/agent-vm/credentials.yaml");
    write(&path, body);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

pub(super) struct PlanHarness {
    _home: tempfile::TempDir,
    _state: tempfile::TempDir,
    _project: tempfile::TempDir,
    pub(super) home_root: PathBuf,
    pub(super) project_root: PathBuf,
    pub(super) state_root: PathBuf,
    /// `Some(vec![...])` by default; tests of `sentinelEnv: false` fail-closed
    /// set this to `None` (or custom image ENV).
    pub(super) image_env: Option<Vec<String>>,
}

pub(super) enum PrepareOutcome {
    Planned(Box<PlannedLaunch>),
    Error {
        error: anyhow::Error,
        status: crate::FailureStatus,
        streamed: String,
    },
    Clap(clap::Error),
}

impl PrepareOutcome {
    #[track_caller]
    pub(super) fn expect_planned(self) -> Box<PlannedLaunch> {
        match self {
            Self::Planned(planned) => planned,
            Self::Error {
                error, streamed, ..
            } => {
                panic!("expected Planned launch, got Error: {error:#}\nstreamed:\n{streamed}")
            }
            Self::Clap(err) => panic!("expected Planned launch, got Clap: {err}"),
        }
    }

    #[track_caller]
    pub(super) fn expect_error(self) -> (anyhow::Error, crate::FailureStatus, String) {
        match self {
            Self::Error {
                error,
                status,
                streamed,
            } => (error, status, streamed),
            Self::Planned(_) => panic!("expected Error, got Planned launch"),
            Self::Clap(err) => panic!("expected Error, got Clap: {err}"),
        }
    }

    #[track_caller]
    pub(super) fn expect_clap(self) -> clap::Error {
        match self {
            Self::Clap(err) => err,
            Self::Planned(_) => panic!("expected Clap error, got Planned launch"),
            Self::Error { error, .. } => panic!("expected Clap error, got Error: {error:#}"),
        }
    }
}

pub(super) struct PlannedLaunch {
    pub(super) plan: crate::launch_plan::LaunchPlan,
    pub(super) streamed: String,
    pub(super) config_json: serde_json::Value,
    pub(super) state_dir: PathBuf,
    /// Snapshot of `std::env::vars()` immediately after `CredentialPreflight::capture`
    /// while `EnvGuard` is held (used by `tier_closures.rs` in place of `msb_environ`).
    pub(super) post_preflight_env: BTreeMap<String, String>,
}

impl PlannedLaunch {
    pub(super) fn notices_text(&self) -> String {
        self.plan.notices().join("\n")
    }

    pub(super) fn guest_command(&self) -> &str {
        self.plan.guest_command()
    }

    pub(super) fn observation(&self, h: &PlanHarness) -> String {
        observation(h, &self.state_dir, &self.config_json)
    }

    pub(super) fn normalized_config(&self, h: &PlanHarness) -> serde_json::Value {
        normalized_config(h, &self.state_dir, &self.config_json)
    }
}

impl PlanHarness {
    pub(super) fn new() -> Self {
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let state = tempfile::tempdir_in("/tmp").unwrap();
        let project = project_tempdir();
        let home_root = home.path().canonicalize().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        let state_root = state.path().canonicalize().unwrap();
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
            image_env: Some(vec![format!("PATH={PATH_VALUE}")]),
        }
    }

    pub(super) fn starter() -> Self {
        let h = Self::new();
        let starter_toml = crate::config::builtin_tools_toml(&[]).expect("builtin tools toml");
        write(&h.user_config(), &starter_toml);
        h
    }

    pub(super) fn user_config(&self) -> PathBuf {
        self.home_root.join(".config/agent-vm/config.toml")
    }

    pub(super) fn project_config(&self) -> PathBuf {
        project_config_path(&self.home_root, &self.project_root)
    }

    pub(super) fn write_user(&self, contents: &str) {
        write(&self.user_config(), contents);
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
        write(&self.project_config(), contents);
    }

    fn apply_isolated_env(&self, guard: &mut crate::test_env::EnvGuard, envs: &[(&str, &str)]) {
        let agent_vm_keys: Vec<String> = std::env::vars()
            .filter_map(|(key, _)| key.starts_with("AGENT_VM_").then_some(key))
            .collect();
        for key in agent_vm_keys {
            guard.remove_var_str(&key);
        }
        for var in SCRUB_ENV_VARS {
            guard.remove_var_str(var);
        }
        guard.set_var_str("HOME", &self.home_root);
        guard.set_var_str("AGENT_VM_STATE_DIR", &self.state_root);
        guard.set_var_str("MSB_HOME", self.state_root.join("msb-home"));
        guard.set_var_str("GIT_CEILING_DIRECTORIES", workspace_tmpdir());
        guard.set_var_str("GIT_CONFIG_NOSYSTEM", "1");
        guard.set_var_str("PATH", "");
        guard.set_var_str("AGENT_VM_TEST_SECURITY", self.home_root.join("no-security"));
        for (key, value) in envs {
            guard.set_var_str(key, value);
        }
    }

    pub(super) async fn launch(&self, tool: &str, options: &[&str]) -> PrepareOutcome {
        self.launch_with_env(tool, options, &[]).await
    }

    pub(super) async fn launch_with_env(
        &self,
        tool: &str,
        options: &[&str],
        envs: &[(&str, &str)],
    ) -> PrepareOutcome {
        self.launch_with_tool_args_in(&self.project_root, tool, options, &[], envs)
            .await
    }

    pub(super) async fn launch_default(&self, tool: &str) -> PrepareOutcome {
        self.launch(tool, &[]).await
    }

    pub(super) async fn launch_with_tool_args(
        &self,
        tool: &str,
        options: &[&str],
        tool_args: &[&str],
        envs: &[(&str, &str)],
    ) -> PrepareOutcome {
        self.launch_with_tool_args_in(&self.project_root, tool, options, tool_args, envs)
            .await
    }

    pub(super) async fn launch_in(
        &self,
        project: &Path,
        tool: &str,
        options: &[&str],
        envs: &[(&str, &str)],
    ) -> PrepareOutcome {
        self.launch_with_tool_args_in(project, tool, options, &[], envs)
            .await
    }

    async fn launch_with_tool_args_in(
        &self,
        project: &Path,
        tool: &str,
        options: &[&str],
        tool_args: &[&str],
        envs: &[(&str, &str)],
    ) -> PrepareOutcome {
        let mut argv: Vec<&str> = vec!["agent-vm", "--image", BOGUS_IMAGE];
        argv.extend_from_slice(options);
        argv.push(tool);
        argv.extend_from_slice(tool_args);
        self.run_argv_in(project, &argv, envs).await
    }

    pub(super) async fn launch_argv(
        &self,
        tool: &str,
        options: &[&str],
        envs: &[(&str, &str)],
    ) -> PrepareOutcome {
        let mut argv: Vec<&str> = vec!["agent-vm"];
        argv.extend_from_slice(options);
        argv.push(tool);
        self.run_argv_in(&self.project_root, &argv, envs).await
    }

    pub(super) async fn direct(&self, invocation: DirectInvocation<'_>) -> PrepareOutcome {
        let mut argv: Vec<&str> = vec!["agent-vm", "--image", BOGUS_IMAGE];
        argv.extend_from_slice(invocation.options);
        argv.push(match invocation.form {
            Form::Run => "run",
            Form::Separator => "--",
        });
        argv.extend_from_slice(invocation.vector);
        self.run_argv_in(&self.project_root, &argv, invocation.envs)
            .await
    }

    pub(super) async fn run_argv_in(
        &self,
        project: &Path,
        argv: &[&str],
        envs: &[(&str, &str)],
    ) -> PrepareOutcome {
        let mut guard = crate::test_env::guard();
        self.apply_isolated_env(&mut guard, envs);

        let project = match crate::project::ProjectDir::from_path_for_tests(project) {
            Ok(p) => p,
            Err(error) => {
                return PrepareOutcome::Error {
                    status: crate::failure_status(&error, false),
                    error,
                    streamed: String::new(),
                };
            }
        };
        let paths = crate::config::ConfigPaths::discover(&project);
        let config = match paths.as_ref() {
            Ok(p) => crate::config::load_for_dispatch(p),
            Err(e) => Err(crate::config::LoadFailure::from(anyhow!("{e:#}"))),
        };
        let argv_os: Vec<std::ffi::OsString> = argv.iter().map(std::ffi::OsString::from).collect();
        let route = crate::cli::preflight_unapproved_route_with_terminals(
            &argv_os,
            crate::pins_cmd::verb_candidates(&config),
            crate::direct_terminal::HostTerminals {
                stdin: false,
                stdout: false,
            },
        );
        let config = crate::pins_cmd::gate_with(
            config,
            route,
            paths.as_ref().ok(),
            None,
            &mut std::io::sink(),
            0,
        );
        let active = config
            .as_ref()
            .ok()
            .and_then(crate::pins_cmd::ActiveUpdates::of);
        let config = config.map_err(|failure| failure.into_error());

        let dispatch = match crate::cli::try_parse_from(argv, config) {
            crate::cli::ParseOutcome::Clap(err) => return PrepareOutcome::Clap(err),
            crate::cli::ParseOutcome::Error(error) => match error.downcast::<clap::Error>() {
                Ok(usage) => return PrepareOutcome::Clap(usage),
                Err(error) => {
                    return PrepareOutcome::Error {
                        status: crate::failure_status(&error, false),
                        error,
                        streamed: String::new(),
                    };
                }
            },
            crate::cli::ParseOutcome::Dispatch(dispatch) => *dispatch,
        };

        let crate::cli::Dispatch::Launch {
            target,
            images,
            user_network,
            user_mounts,
            set_scopes,
            resources,
            trusted_sources,
            args,
        } = dispatch
        else {
            return PrepareOutcome::Error {
                status: crate::FailureStatus::Ordinary,
                error: anyhow!("PlanHarness::run_argv_in called with non-launch dispatch"),
                streamed: String::new(),
            };
        };

        let direct = matches!(target, crate::launch_target::LaunchTarget::Direct { .. });
        let credential_preflight =
            crate::credential_resolver::CredentialPreflight::capture(target.requested_services());
        let post_preflight_env: BTreeMap<String, String> = std::env::vars().collect();

        let requested = match args.image.requested() {
            Ok(requested) => requested,
            Err(error) => {
                return PrepareOutcome::Error {
                    status: crate::failure_status(&error, direct),
                    error,
                    streamed: String::new(),
                };
            }
        };
        let boot = match crate::boot_image::select(
            requested,
            crate::boot_image::ConfiguredTiers::Read(&images),
            &project,
        ) {
            Ok(boot) => boot,
            Err(error) => {
                return PrepareOutcome::Error {
                    status: crate::failure_status(&error, direct),
                    error,
                    streamed: String::new(),
                };
            }
        };

        if let Some(active) = active
            && let Err(error) = crate::pins_cmd::record_active(paths.as_ref().ok(), &active)
        {
            eprintln!(
                "{}",
                crate::pins_cmd::record_active_warning(&error, &active)
            );
        }

        let stub = crate::launch_plan::TestImageStub {
            boot,
            sdk_reference: format!("localhost:1/does-not-exist@{STUB_DIGEST}"),
            pull_policy: PullPolicy::IfMissing,
            is_local_registry: false,
            image_env: self.image_env.clone(),
            request_labels: None,
            on_drop: None,
        };

        let mut sink = Vec::new();
        let result = {
            let mut notices = crate::launch_notice::LaunchNotices::new(&mut sink);
            crate::launch_plan::LaunchPlan::prepare(
                crate::launch_plan::LaunchInputs {
                    target,
                    image: crate::launch_plan::ImageAcquisition::TestStub(Box::new(stub)),
                    user_network: user_network.as_deref(),
                    user_mounts: user_mounts.as_ref(),
                    set_scopes: &set_scopes,
                    credential_preflight,
                    resources,
                    trusted_sources: trusted_sources.into_vec(),
                    args: *args,
                    project: &project,
                    stdin_is_terminal: false,
                },
                &mut notices,
            )
            .await
        };
        let streamed = String::from_utf8_lossy(&sink).into_owned();
        match result {
            Ok(plan) => {
                let config_json =
                    serde_json::to_value(plan.config()).expect("serialize SandboxConfig");
                let state_dir = plan.session().state_dir.clone();
                PrepareOutcome::Planned(Box::new(PlannedLaunch {
                    plan,
                    streamed,
                    config_json,
                    state_dir,
                    post_preflight_env,
                }))
            }
            Err(error) => PrepareOutcome::Error {
                status: crate::failure_status(&error, direct),
                error,
                streamed,
            },
        }
    }

    pub(super) fn doctor(&self, envs: &[(&str, &str)]) -> crate::doctor::DoctorOutput {
        let mut guard = crate::test_env::guard();
        self.apply_isolated_env(&mut guard, envs);
        let project = crate::project::ProjectDir::from_path_for_tests(&self.project_root);
        crate::doctor::run_to_output(project, None)
    }

    pub(super) fn help_text(&self, argv: &[&str], envs: &[(&str, &str)]) -> String {
        let mut guard = crate::test_env::guard();
        self.apply_isolated_env(&mut guard, envs);
        let project = crate::project::ProjectDir::from_path_for_tests(&self.project_root);
        let config = match project
            .as_ref()
            .map_err(|e| anyhow!("{e:#}"))
            .and_then(|p| crate::config::ConfigPaths::discover(p).map_err(|e| anyhow!("{e:#}")))
        {
            Ok(p) => crate::config::load_for_dispatch(&p).map_err(|f| f.into_error()),
            Err(e) => Err(e),
        };
        let err = match crate::cli::try_parse_from(argv, config) {
            crate::cli::ParseOutcome::Clap(err) => err,
            crate::cli::ParseOutcome::Dispatch(_) => panic!("expected Clap help, got Dispatch"),
            crate::cli::ParseOutcome::Error(err) => {
                panic!("expected Clap help, got Error: {err:#}")
            }
        };
        err.render().to_string()
    }

    pub(super) fn location_tokens(&self, state_dir: &Path) -> [(String, &'static str); 5] {
        let exe = std::env::current_exe()
            .expect("current_exe")
            .to_string_lossy()
            .into_owned();
        [
            (state_dir.to_string_lossy().into_owned(), "$STATE_DIR"),
            (
                self.state_root.to_string_lossy().into_owned(),
                "$STATE_ROOT",
            ),
            (self.home_root.to_string_lossy().into_owned(), "$HOME"),
            (self.project_root.to_string_lossy().into_owned(), "$PROJECT"),
            (exe, "$AGENT_VM_BIN"),
        ]
    }

    pub(super) fn normalize(&self, state_dir: &Path, text: &str) -> String {
        let mut out = text.to_string();
        for (from, to) in self.location_tokens(state_dir) {
            out = out.replace(&from, to);
        }
        out.replace(STUB_DIGEST, "$FIXTURE_DIGEST")
    }

    pub(super) fn normalize_json(&self, state_dir: &Path, value: &serde_json::Value) -> String {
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
}

pub(super) fn normalize_host_identity(value: &mut serde_json::Value) {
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

pub(super) fn drop_host_gid_group_append(value: &mut serde_json::Value) {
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

pub(super) fn env_pairs(config: &serde_json::Value) -> Vec<(&str, &str)> {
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

pub(super) fn snapshot(state: &Path) -> BTreeMap<String, String> {
    let mut entries = BTreeMap::new();
    let secrets = PathBuf::from(format!("{}.secrets", state.display()));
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

pub(super) fn collect_symlinks(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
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

pub(super) fn observation(
    harness: &PlanHarness,
    state: &Path,
    raw_config: &serde_json::Value,
) -> String {
    let mut config = raw_config.clone();
    config["name"] = serde_json::json!("agent-vm-normalized");
    let mut lines = vec![harness.normalize_json(state, &config)];
    lines.push("--- state ---".to_string());
    for (key, value) in snapshot(state) {
        lines.push(format!("{key}\t{}", harness.normalize(state, &value)));
    }
    lines.join("\n")
}

pub(super) fn normalized_config(
    harness: &PlanHarness,
    state: &Path,
    raw_config: &serde_json::Value,
) -> serde_json::Value {
    let mut config = raw_config.clone();
    config["name"] = serde_json::json!("agent-vm-normalized");
    serde_json::from_str(&harness.normalize_json(state, &config)).unwrap()
}

fn sparse_default_network() -> serde_json::Value {
    serde_json::json!({
        "enabled": true,
        "ports": [],
        "strict": true,
        "max_connections": null,
        "trust_host_cas": false
    })
}

pub(super) fn default_deny_policy() -> serde_json::Value {
    serde_json::json!({"default_egress": "deny", "default_ingress": "allow", "rules": []})
}

fn dense_default_network() -> serde_json::Value {
    let dense: microsandbox_network::config::NetworkConfig =
        serde_json::from_value(sparse_default_network()).expect("sparse default network decodes");
    let wire: microsandbox::sandbox::NetworkSpec =
        serde_json::from_value(serde_json::to_value(&dense).unwrap()).unwrap();
    let mut value = serde_json::to_value(&wire).unwrap();
    value["policy"] = default_deny_policy();
    value
}

pub(super) fn assert_default_deny_zero_provision_network(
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

pub(super) fn assert_tool_dependent_content(tool: &str, config: &serde_json::Value) {
    let mounts: BTreeSet<(&str, &str)> = config["mounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|mount| {
            (
                mount["host"].as_str().unwrap(),
                mount["guest"].as_str().unwrap(),
            )
        })
        .collect();
    let expected_mounts: BTreeSet<(&str, &str)> = [
        ("$PROJECT", "$PROJECT"),
        ("$STATE_DIR", "/agent-vm-state"),
        ("$STATE_DIR/home", "$HOME"),
    ]
    .into_iter()
    .collect();
    assert_eq!(mounts, expected_mounts, "mount set changed for {tool}");

    let env = env_pairs(config);
    let env_of = |key: &str| env.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    assert_eq!(
        env_of("PATH"),
        None,
        "PATH must not be published by config for {tool}"
    );
    let expects_codex_home = matches!(tool, "codex" | "shell" | "pi");
    assert_eq!(
        env_of("CODEX_HOME"),
        expects_codex_home.then_some("/agent-vm-state/codex"),
        "CODEX_HOME must be emitted only for the tools that declare it ({tool})"
    );

    if matches!(tool, "dsh") {
        assert_default_deny_zero_provision_network(&config["network"], "dsh", false);
    }
    assert!(
        config["network"]["secrets"]["secrets"].is_array(),
        "{tool} must carry a present `secrets.secrets` array"
    );
    let secrets = config["network"]["secrets"]["secrets"]
        .as_array()
        .expect("secrets.secrets is an array")
        .clone();
    let env_vars: Vec<&str> = secrets
        .iter()
        .map(|secret| secret["env_var"].as_str().unwrap())
        .collect();
    let expected_env_vars: &[&str] = match tool {
        "dsh" => &[],
        "codex" => &["MSB_AGENT_VM_OPENAI_UNUSED"],
        "opencode" => &[
            "MSB_AGENT_VM_OPENAI_UNUSED",
            "MSB_AGENT_VM_OPENCODE_OPENAI_UNUSED",
        ],
        "pi" => &[
            "MSB_AGENT_VM_ANTHROPIC_UNUSED",
            "MSB_AGENT_VM_OPENAI_UNUSED",
        ],
        "claude" => &["MSB_AGENT_VM_ANTHROPIC_UNUSED"],
        "copilot" => &["MSB_AGENT_VM_COPILOT_UNUSED"],
        "shell" => &[
            "MSB_AGENT_VM_ANTHROPIC_UNUSED",
            "MSB_AGENT_VM_OPENAI_UNUSED",
            "MSB_AGENT_VM_OPENCODE_OPENAI_UNUSED",
            "MSB_AGENT_VM_COPILOT_UNUSED",
        ],
        other => panic!("unknown default tool {other}"),
    };
    assert_eq!(env_vars, expected_env_vars, "secret set changed for {tool}");
    for secret in &secrets {
        assert!(
            !secret["placeholder"].as_str().unwrap().is_empty(),
            "{tool}: empty secret placeholder"
        );
        assert!(
            !secret["allowed_hosts"].as_array().unwrap().is_empty(),
            "{tool}: empty secret allowlist"
        );
        assert!(
            secret["source"]["path"]
                .as_str()
                .unwrap()
                .starts_with("$STATE_DIR.secrets/"),
            "{tool}: secret source path is not tokenized"
        );
    }

    let expects_copilot_token = matches!(tool, "copilot" | "shell");
    assert_eq!(
        env_of("COPILOT_GITHUB_TOKEN"),
        expects_copilot_token.then_some("msb-copilot-placeholder-v2"),
        "COPILOT_GITHUB_TOKEN must follow the provisioning set and a successful capture ({tool})"
    );

    assert!(
        config["network"]["intercept"].is_object(),
        "{tool} must carry the `intercept` object"
    );
    let rules = config["network"]["intercept"]["rules"]
        .as_array()
        .expect("intercept.rules is an array")
        .clone();
    let hook = &config["network"]["intercept"]["hook"];
    if rules.is_empty() {
        assert!(hook.is_null(), "hook present with no routes ({tool})");
    } else {
        assert_eq!(
            hook,
            &serde_json::json!([
                "$AGENT_VM_BIN",
                "_intercept-hook",
                "--state-dir",
                "$STATE_DIR"
            ]),
            "intercept hook argv changed for {tool}"
        );
    }

    let actual_rules: Vec<(&str, &str)> = rules
        .iter()
        .map(|rule| {
            (
                rule["host"].as_str().unwrap(),
                rule["path_prefix"].as_str().unwrap(),
            )
        })
        .collect();
    let expected_rules: &[(&str, &str)] = match tool {
        "dsh" => &[],
        "codex" | "opencode" => &[("auth.openai.com", "/oauth/token")],
        "claude" => &[("platform.claude.com", "/v1/oauth/token")],
        "pi" => &[
            ("platform.claude.com", "/v1/oauth/token"),
            ("auth.openai.com", "/oauth/token"),
        ],
        "copilot" => &[],
        "shell" => &[
            ("platform.claude.com", "/v1/oauth/token"),
            ("auth.openai.com", "/oauth/token"),
        ],
        other => panic!("unknown default tool {other}"),
    };
    assert_eq!(
        actual_rules, expected_rules,
        "intercept rules changed for {tool}"
    );
    if matches!(tool, "dsh" | "copilot") {
        assert_eq!(
            config["network"]["intercept"],
            serde_json::json!({"rules": [], "hook": null, "max_request_bytes": 65536}),
            "{tool}'s intercept object must be the inactive serde default body"
        );
    }

    let remedy = concat!(
        "This is agent-vm credential policy: signing in again inside the sandbox will not fix it. ",
        "Run `agent-vm access` outside the sandbox."
    );
    assert_eq!(
        config["network"]["http"]["secret_deny_message"].as_str(),
        (tool != "dsh").then_some(remedy),
        "the credential-policy remedy must reach the launch config ({tool})"
    );
    assert_eq!(
        config["network"]["http"]["deny_response"],
        serde_json::json!(true),
        "no 403 reaches the guest unless the refusal is answered ({tool})"
    );
    assert_eq!(
        config["network"]["http"]["deny_response_format"],
        serde_json::json!("json"),
        "no credential 403 is sent without a JSON deny response ({tool})"
    );

    let expected_domains: &[&str] = match tool {
        "pi" => &[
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
        "codex" => &["api.openai.com", "auth.openai.com", "chatgpt.com"],
        "opencode" => &[
            "api.openai.com",
            "auth.openai.com",
            "chatgpt.com",
            "models.opencode.ai",
        ],
        "claude" => &[
            "api.anthropic.com",
            "mcp-proxy.anthropic.com",
            "platform.claude.com",
        ],
        "shell" => &[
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
        ],
        "dsh" | "copilot" => &[],
        other => panic!("unknown starter tool {other}"),
    };
    let expected_domains: Vec<(String, Vec<u64>)> = expected_domains
        .iter()
        .map(|name| ((*name).to_owned(), vec![443]))
        .collect();
    assert_eq!(
        domain_rules_of(config),
        expected_domains,
        "the granted hostname rules changed for {tool}"
    );
}

fn golden_path(tool: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/config-launch")
        .join(format!("{tool}.golden"))
}

pub(super) fn assert_matches_golden(tool: &str, actual: &str) {
    let path = golden_path(tool);
    if std::env::var_os("UPDATE_LAUNCH_GOLDENS").is_some() {
        write(&path, actual);
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("reading {}: {error}", path.display()));
    assert_eq!(
        actual, expected,
        "launch observation for {tool} changed vs the {tool} golden\n\
         (rerun with UPDATE_LAUNCH_GOLDENS=1 only if the change is intentional)"
    );
}

pub(super) fn registered_secret_env_vars(config: &serde_json::Value) -> Vec<&str> {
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

pub(super) fn domain_rules_of(config: &serde_json::Value) -> Vec<(String, Vec<u64>)> {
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

pub(super) fn read_json(path: &Path) -> Option<serde_json::Value> {
    std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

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

pub(super) fn requests_tool(name: &str, requests: &[&str]) -> String {
    let list = requests
        .iter()
        .map(|request| format!("\"{request}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!("[[tools]]\nname = \"{name}\"\ncommand = \"{name}\"\nnetwork_requests = [{list}]\n")
}

pub(super) fn pin_source(args: &str) -> String {
    format!("[[tools]]\nname = \"echoer\"\ncommand = \"/bin/echo\"\nargs = [{args}]\n")
}

pub(super) fn pin_project(allow: bool) -> String {
    format!(
        "[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n{}",
        if allow { "allow = true\n" } else { "" }
    )
}

pub(super) fn dir_contains(root: &Path, name: &str, contents: &str) -> bool {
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

pub(super) fn assert_no_file_contains(root: &Path, needle: &str) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let file_type = entry.file_type().unwrap();
        if file_type.is_dir() {
            assert_no_file_contains(&path, needle);
        } else if file_type.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                !String::from_utf8_lossy(&bytes).contains(needle),
                "canary {needle:?} leaked into {}",
                path.display()
            );
        }
    }
}

pub(super) fn help_tool_order(text: &str) -> Vec<String> {
    const BUILTINS: [&str; 11] = [
        "setup",
        "msb",
        "clipboard",
        "doctor",
        "secret",
        "image",
        "tools",
        "access",
        "config",
        "run",
        "help",
    ];
    let mut out = Vec::new();
    let mut in_commands = false;
    for line in text.lines() {
        let trimmed = line.trim_end();
        if trimmed == "Commands:" {
            in_commands = true;
            continue;
        }
        if in_commands && trimmed == "Options:" {
            break;
        }
        if !in_commands || !line.starts_with("  ") || line.starts_with("   ") {
            continue;
        }
        let token = line.split_whitespace().next().unwrap_or("");
        if !token.is_empty() && !BUILTINS.contains(&token) {
            out.push(token.to_string());
        }
    }
    out
}
