//! Launch-time credentials behind one deep seam.
//!
//! [`LaunchCredentialsSession`] owns the complete launch credential
//! transaction: phase-1 resolution, host capture and placeholder provisioning,
//! bypass ordering, required-provider enforcement, notices, snapshot guard,
//! guest gh/git config, the network overlay, image-`ENV` validation, guest
//! environment assembly, and the SDK resolver handoff.

mod injection;
mod provisioning;

#[cfg(test)]
pub(crate) use injection::fail_plan_for_tests;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use microsandbox::sandbox::SandboxBuilder;

use crate::credential_provider::ProviderSet;
use crate::credential_resolver::{
    CredentialPreflight, CredentialSessions, CredentialSource, LaunchCredentials,
    MissingCredentialPolicy,
};
use crate::host_environment::HostEnvironment;

pub(crate) struct LaunchCredentialsRequest<'a> {
    pub(crate) preflight: CredentialPreflight,
    pub(crate) missing_policy: MissingCredentialPolicy,
    pub(crate) state_dir: &'a Path,
    pub(crate) project_guest_path: &'a str,
    pub(crate) pi_home: Option<&'a Path>,
    pub(crate) provisioned: ProviderSet,
    pub(crate) required: ProviderSet,
    pub(crate) github_egress: bool,
    pub(crate) host: &'a dyn HostEnvironment,
}

pub(crate) struct OverlayInputs<'a> {
    pub(crate) executable: &'a Path,
    pub(crate) allowed_repos: &'a [String],
    pub(crate) declares_antigravity_web: bool,
    /// Egress allowlist projected to placeholder passthrough host patterns.
    pub(crate) placeholder_passthrough_hosts: &'a [String],
}

pub(crate) struct CredentialOverlay {
    plan: injection::Plan,
}

impl CredentialOverlay {
    pub(crate) fn narrowing(&self) -> crate::effective_egress::EgressNarrowing {
        self.plan.narrowing()
    }

    pub(crate) fn apply_to(self, builder: SandboxBuilder) -> Result<SandboxBuilder> {
        self.plan.apply_to(builder)
    }

    #[cfg(test)]
    pub(crate) fn apply_to_network(
        self,
        network: microsandbox_network::builder::NetworkBuilder,
    ) -> Result<microsandbox_network::builder::NetworkBuilder> {
        self.plan.apply_to_network(network)
    }
}

pub(crate) struct GuestEnvInputs<'a> {
    pub(crate) tool_env: &'a BTreeMap<String, String>,
    pub(crate) path: Option<String>,
    pub(crate) identity: &'a [(&'static str, String)],
    pub(crate) always: &'a [(&'static str, &'static str)],
}

pub(crate) struct LaunchCredentialsSession {
    // Drop order: snapshot check first, then credential state/source, then
    // SecretSpec sessions (ADR-0055 / #202). Underscore keeps the guard field
    // live for Drop without an unused-field warning.
    _snapshot_guard: provisioning::SnapshotGuard,
    launch: LaunchCredentials,
    creds: provisioning::CredsState,
    source: Option<Arc<dyn CredentialSource>>,
    sessions: Option<CredentialSessions>,
    provisioned: ProviderSet,
    state_dir: PathBuf,
    warning_notices: Vec<String>,
}

impl LaunchCredentialsSession {
    pub(crate) fn start(
        request: LaunchCredentialsRequest<'_>,
        emit_notice: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<Self> {
        let resolved = request
            .preflight
            .resolve_with(request.missing_policy, request.host)?;
        let (launch, source, sessions) = resolved;
        let provisioning = crate::secrets::CredentialProvisioning {
            provisioned: request.provisioned,
            replaced: launch.replaced(),
            github_egress: request.github_egress,
        };
        let creds = provisioning::capture(
            request.state_dir,
            request.project_guest_path,
            &provisioning,
            request.pi_home,
            request.host,
        )
        .context("snapshotting host credentials")?;

        for provider in request.required.iter() {
            if launch.replaced().contains(provider) {
                continue;
            }
            if creds.token_file(provider).is_none()
                && let Some(message) =
                    crate::credential_provider::missing_credential_error(provider)
            {
                bail!("{message}");
            }
        }

        // Exact current order: emit creds notice, construct the guard, discover
        // identity, emit git notice, then write guest gh/git config. An emit
        // error before guard creation leaves no guard; any later error
        // (including write_guest_gh_config) runs SnapshotGuard::Drop.
        emit_notice(&provisioning::creds_notice(&creds))?;
        let snapshot_guard = provisioning::SnapshotGuard::new(creds.snapshot.clone());
        let host_identity = crate::secrets::discover_host_git_identity_with(request.host);
        emit_notice(&provisioning::git_identity_notice(host_identity.as_ref()))?;
        provisioning::write_guest_gh_config(
            request.state_dir,
            creds.gh_token_file.is_some(),
            host_identity.as_ref(),
        )
        .context("writing guest gh/git config")?;

        let mut warning_notices = Vec::new();
        for note in launch.notes() {
            warning_notices.push(format!("warning: {note}"));
        }
        for withheld in launch.withheld() {
            warning_notices.push(format!("warning: {}", withheld.notice()));
        }
        Ok(Self {
            _snapshot_guard: snapshot_guard,
            launch,
            creds,
            source,
            sessions: Some(sessions),
            provisioned: request.provisioned,
            state_dir: request.state_dir.to_path_buf(),
            warning_notices,
        })
    }

    pub(crate) fn warning_notices(&self) -> &[String] {
        &self.warning_notices
    }

    pub(crate) fn overlay(&self, inputs: OverlayInputs<'_>) -> Result<CredentialOverlay> {
        let plan = injection::Plan::new(
            inputs.executable.to_path_buf(),
            injection::Inputs {
                creds: &self.creds,
                state_dir: &self.state_dir,
                allowed_repos: inputs.allowed_repos,
                provisioned: self.provisioned,
                launch: &self.launch,
                declares_antigravity_web: inputs.declares_antigravity_web,
                placeholder_passthrough_hosts: inputs.placeholder_passthrough_hosts,
            },
        )?;
        Ok(CredentialOverlay { plan })
    }

    pub(crate) fn needs_image_env_check(&self) -> bool {
        self.launch.needs_image_env_check()
    }

    pub(crate) fn validate_image_env(
        &self,
        image_display: &str,
        image_env: Option<&[String]>,
    ) -> Result<()> {
        if !self.needs_image_env_check() {
            return Ok(());
        }
        match image_env {
            Some(image_env) => {
                let image_env: std::collections::BTreeSet<String> =
                    image_env.iter().cloned().collect();
                if let Some(name) = self
                    .launch
                    .unset_names_in_image_env(&image_env)
                    .into_iter()
                    .next()
                {
                    bail!(
                        "the boot image defines the environment variable `{name}`, which an authorized credential declares `sentinelEnv: false` (it must be unset in the guest). An image `ENV` cannot be removed through the sandbox builder; rename the variable in credentials.yaml"
                    );
                }
                Ok(())
            }
            None => bail!(
                "the boot image's environment could not be read, so agent-vm cannot verify that a `sentinelEnv: false` variable is unset in the guest for `{image_display}`. Use an OCI image so agent-vm can read its environment. Alternatively declare `sentinelEnv: true` in credentials.yaml"
            ),
        }
    }

    pub(crate) fn assemble_guest_env(
        &self,
        inputs: GuestEnvInputs<'_>,
    ) -> Result<Vec<(String, String)>> {
        let provider_env = crate::credential_provider::provider_guest_env(
            crate::credential_provider::LaunchProviders {
                provisioned: self.provisioned,
                wired: self.creds.wired(),
            },
        );
        self.launch
            .assemble_guest_env(crate::credential_resolver::GuestEnvSources {
                tool_env: inputs.tool_env,
                path: inputs.path,
                identity: inputs.identity,
                always: inputs.always,
                provider: &provider_env,
            })
    }

    pub(crate) fn take_sdk_resolver(
        &mut self,
    ) -> Option<Arc<dyn microsandbox::CredentialResolver>> {
        let source = self.source.take()?;
        if self.launch.ready().is_empty() {
            return None;
        }
        Some(self.launch.resolver(source))
    }

    pub(crate) fn close_sessions(&mut self) {
        if let Some(sessions) = self.sessions.take() {
            sessions.close();
        }
    }
}

#[cfg(test)]
impl LaunchCredentialsSession {
    pub(crate) fn for_test_with_source(
        source: Option<Arc<dyn CredentialSource>>,
        sessions: CredentialSessions,
        on_snapshot_drop: impl FnOnce() + 'static,
    ) -> Self {
        Self {
            _snapshot_guard: provisioning::SnapshotGuard::new(None).with_on_drop(on_snapshot_drop),
            launch: LaunchCredentials::default(),
            creds: provisioning::CredsState::default(),
            source,
            sessions: Some(sessions),
            provisioned: ProviderSet::default(),
            state_dir: PathBuf::new(),
            warning_notices: Vec::new(),
        }
    }
}

#[cfg(test)]
pub(crate) fn durable_network_config_for_test(
    launch: &crate::credential_resolver::LaunchCredentials,
    state_dir: &Path,
) -> microsandbox_network::config::NetworkConfig {
    let creds = provisioning::CredsState::default();
    let plan = injection::Plan::new(
        PathBuf::from("/agent-vm"),
        injection::Inputs {
            creds: &creds,
            state_dir,
            allowed_repos: &[],
            provisioned: ProviderSet::default(),
            launch,
            declares_antigravity_web: false,
            placeholder_passthrough_hosts: &[],
        },
    )
    .expect("a proxy plan");
    plan.apply_to_network(microsandbox_network::builder::NetworkBuilder::new())
        .expect("a valid base network")
        .build()
        .expect("a durable network config")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use microsandbox_network::builder::NetworkBuilder;
    use microsandbox_network::config::NetworkConfig;
    use microsandbox_network::secrets::config::{HostPattern, SecretSource};
    use serde_json::Value;

    use super::*;
    use crate::config::USER_CONFIG_DIR_RELATIVE;
    use crate::credential_provider::{
        ANTHROPIC_ACCESS_PLACEHOLDER, ANTHROPIC_API_HOST, ANTHROPIC_MCP_PROXY_HOST,
        ANTHROPIC_OAUTH_HOST, ANTIGRAVITY_ACCESS_PLACEHOLDER, ANTIGRAVITY_API_HOST,
        ANTIGRAVITY_DAILY_API_HOST, ANTIGRAVITY_OAUTH_HOST, ANTIGRAVITY_SANDBOX_API_HOST,
        ANTIGRAVITY_WEB_HOST, COPILOT_API_HOST, COPILOT_API_INDIVIDUAL_HOST,
        COPILOT_TOKEN_PLACEHOLDER, CredentialProvider, OPENAI_ACCESS_PLACEHOLDER, OPENAI_API_HOST,
        OPENAI_CHATGPT_HOST, OPENAI_OAUTH_HOST, OPENCODE_API_PROVIDERS,
        OPENCODE_OPENAI_ACCESS_PLACEHOLDER, ProviderSet,
    };
    use crate::credential_resolver::{
        CredentialPreflight, MissingCredentialPolicy, RequestProvenance, RequestedServices,
    };
    use crate::credential_yaml::{self, AuthorizationSet};
    use crate::effective_egress::EgressNarrowing;
    use crate::host_environment::{InMemoryHost, SingleLocationProvider};
    use crate::host_identity::HostGitIdentity;
    use crate::host_paths::GuestStateDir;
    use crate::secret_store::ServiceName;
    use crate::secrets::{
        anthropic_token_path, antigravity_token_path, copilot_token_path, openai_token_path,
        opencode_api_token_path, opencode_openai_token_path,
    };

    const ALPHA_SENTINEL_TRUE: &str = "\
credentials:
  - service: alpha
    apiKey:
      name: ALPHA_KEY
      sentinelEnv: true
      inject: [{domain: api.alpha.example, header: x-api-key, format: \"%s\"}]
";

    const ANTHROPIC_REPLACED: &str = "\
credentials:
  - service: anthropic
    apiKey:
      name: ANTHROPIC_API_KEY
      sentinelEnv: true
      inject: [{domain: api.anthropic.example, header: x-api-key, format: \"%s\"}]
";

    const SENTINEL_FALSE_YAML: &str = "\
credentials:
  - service: alpha
    apiKey:
      name: MY_KEY
      inject: [{domain: api.alpha.example, header: x-api-key, format: \"%s\"}]
";

    const SENTINEL_TRUE_YAML: &str = "\
credentials:
  - service: alpha
    apiKey:
      name: MY_KEY
      sentinelEnv: true
      inject: [{domain: api.alpha.example, header: x-api-key, format: \"%s\"}]
";

    const REQUIRED_ALPHA: &str = "\
credentials:
  - service: alpha
    required: true
    apiKey:
      name: ALPHA_KEY
      inject: [{domain: api.alpha.example, header: x-api-key, format: \"%s\"}]
";

    const OWN_COPILOT_ENV_SENTINEL: &str = "\
credentials:
  - service: alpha
    apiKey:
      name: COPILOT_GITHUB_TOKEN
      sentinelEnv: true
      inject: [{domain: api.alpha.example, header: x-api-key, format: \"%s\"}]
";

    const OWN_COPILOT_ENV_UNSET: &str = "\
credentials:
  - service: alpha
    apiKey:
      name: COPILOT_GITHUB_TOKEN
      inject: [{domain: api.alpha.example, header: x-api-key, format: \"%s\"}]
";

    const OPENCODE_REPLACED: &str = "\
credentials:
  - service: opencode-static
    apiKey:
      name: OPENAI_API_KEY
      sentinelEnv: true
      inject: [{domain: api.opencode.example, header: x-api-key, format: \"%s\"}]
";

    const COPILOT_REPLACED: &str = "\
credentials:
  - service: copilot
    apiKey:
      name: COPILOT_CUSTOM_KEY
      sentinelEnv: true
      inject: [{domain: api.copilot.example, header: x-api-key, format: \"%s\"}]
";

    fn authorizations(body: &str) -> (tempfile::TempDir, AuthorizationSet) {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join(USER_CONFIG_DIR_RELATIVE);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join(credential_yaml::CREDENTIALS_FILE_NAME);
        fs::write(&path, body).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let set = credential_yaml::load(home.path()).expect("the fixture loads");
        (home, set)
    }

    fn selected(list: &[&str]) -> RequestedServices {
        let mut requested = RequestedServices::new();
        for raw in list {
            requested.insert(
                ServiceName::parse(raw).unwrap(),
                RequestProvenance::Selected,
            );
        }
        requested
    }

    fn owned_state_dir() -> (tempfile::TempDir, PathBuf) {
        let owner = tempfile::tempdir().unwrap();
        let state = owner.path().join("state");
        fs::create_dir_all(&state).unwrap();
        (owner, state)
    }

    fn all_provider_host() -> InMemoryHost {
        InMemoryHost::new()
            .with_anthropic_file(
                br#"{"claudeAiOauth":{"accessToken":"ANTHROPIC-HOST-CANARY","expiresAt":4102444800000}}"#
                    .to_vec(),
            )
            .with_host_credential(
                SingleLocationProvider::OpenAi,
                br#"{"tokens":{"access_token":"OPENAI-HOST-CANARY","refresh_token":"OPENAI-REFRESH-CANARY","id_token":"OPENAI-ID-CANARY"}}"#
                    .to_vec(),
            )
            .with_host_credential(
                SingleLocationProvider::OpencodeStatic,
                br#"{"zai":{"type":"api","key":"OPENCODE-BYO-CANARY"}}"#.to_vec(),
            )
            .with_host_credential(
                SingleLocationProvider::Copilot,
                br#"{"access_token":"COPILOT-HOST-CANARY"}"#.to_vec(),
            )
            .with_host_credential(
                SingleLocationProvider::Antigravity,
                br#"{"antigravity":{"type":"oauth","access":"ANTIGRAVITY-HOST-CANARY","expires":4102444800000}}"#
                    .to_vec(),
            )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_session(
        authorizations: AuthorizationSet,
        requested: RequestedServices,
        policy: MissingCredentialPolicy,
        state_dir: &Path,
        host: &dyn HostEnvironment,
        provisioned: ProviderSet,
        required: ProviderSet,
        github_egress: bool,
    ) -> (Result<LaunchCredentialsSession>, Vec<String>) {
        let mut notices = Vec::new();
        let result = {
            let mut emit_notice = |line: &str| {
                notices.push(line.to_owned());
                Ok(())
            };
            LaunchCredentialsSession::start(
                LaunchCredentialsRequest {
                    preflight: CredentialPreflight::for_test_authorizations(
                        requested,
                        authorizations,
                    ),
                    missing_policy: policy,
                    state_dir,
                    project_guest_path: "/workspace/p",
                    pi_home: None,
                    provisioned,
                    required,
                    github_egress,
                    host,
                },
                &mut emit_notice,
            )
        };
        (result, notices)
    }

    fn session_error(result: Result<LaunchCredentialsSession>, message: &str) -> anyhow::Error {
        match result {
            Ok(_) => panic!("{message}"),
            Err(error) => error,
        }
    }

    fn guest_env(
        session: &LaunchCredentialsSession,
        tool_env: &BTreeMap<String, String>,
    ) -> Result<Vec<(String, String)>> {
        let identity = [
            ("HOME", "/home/test".to_string()),
            ("USER", "test".to_string()),
            ("LOGNAME", "test".to_string()),
        ];
        session.assemble_guest_env(GuestEnvInputs {
            tool_env,
            path: None,
            identity: &identity,
            always: &[("IS_SANDBOX", "1"), ("LANG", "C.UTF-8")],
        })
    }

    fn overlay_config(
        session: &LaunchCredentialsSession,
        allowed_repos: &[String],
        declares_antigravity_web: bool,
    ) -> NetworkConfig {
        session
            .overlay(OverlayInputs {
                executable: Path::new("/agent-vm"),
                allowed_repos,
                declares_antigravity_web,
                placeholder_passthrough_hosts: &[],
            })
            .unwrap()
            .apply_to_network(NetworkBuilder::new())
            .unwrap()
            .build()
            .unwrap()
    }

    fn exact_hosts(config: &NetworkConfig, placeholder: &str) -> Vec<String> {
        let entry = config
            .secrets
            .secrets
            .iter()
            .find(|entry| entry.placeholder == placeholder)
            .unwrap_or_else(|| panic!("no secret for {placeholder}"));
        entry
            .allowed_hosts
            .iter()
            .map(|host| match host {
                HostPattern::Exact(host) => host.clone(),
                other => panic!("unexpected host pattern {other:?}"),
            })
            .collect()
    }

    fn file_path(config: &NetworkConfig, env_var: &str) -> PathBuf {
        let entry = config
            .secrets
            .secrets
            .iter()
            .find(|entry| entry.env_var == env_var)
            .unwrap_or_else(|| panic!("no secret for {env_var}"));
        match &entry.source {
            Some(SecretSource::File { path }) => path.clone(),
            other => panic!("expected a file source, got {other:?}"),
        }
    }

    fn pinned_path(path: PathBuf) -> PathBuf {
        let parent = path.parent().expect("secret path parent");
        let file_name = path.file_name().expect("secret path name");
        fs::canonicalize(parent)
            .expect("canonicalize secret parent")
            .join(file_name)
    }

    fn assert_tree_lacks(dir: &Path, needles: &[&str]) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                assert_tree_lacks(&path, needles);
            } else {
                let bytes = fs::read(&path).unwrap();
                let text = String::from_utf8_lossy(&bytes);
                for needle in needles {
                    assert!(!text.contains(needle), "{} leaked {needle}", path.display());
                }
            }
        }
    }

    #[test]
    fn replaced_provider_precedence_suppresses_built_in_and_keeps_its_configuration() {
        let (_home, set) = authorizations(ANTHROPIC_REPLACED);
        let (_state_owner, state) = owned_state_dir();
        let host = all_provider_host().with_secret("anthropic", "YAML-ANTHROPIC-CANARY");
        let provisioned = ProviderSet::new(CredentialProvider::ALL);
        let required = ProviderSet::new([CredentialProvider::Anthropic]);
        let (result, notices) = start_session(
            set,
            selected(&["anthropic"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            provisioned,
            required,
            false,
        );
        let session = result.expect("a replaced required provider must not bail");
        assert!(
            notices
                .iter()
                .any(|line| line.starts_with("==> Agent credentials:"))
        );
        assert!(session.warning_notices().is_empty());
        assert!(!state.join("claude/.credentials.json").exists());
        assert!(!anthropic_token_path(&state).exists());
        assert!(state.join("claude/settings.json").exists());
        assert!(state.join("claude.json").exists());
        assert!(openai_token_path(&state).exists());

        let config = overlay_config(&session, &[], false);
        assert!(
            config
                .secrets
                .secrets
                .iter()
                .all(|entry| entry.env_var != "MSB_AGENT_VM_ANTHROPIC_UNUSED")
        );
        assert_eq!(config.secrets.header_credentials.len(), 1);
        assert_eq!(config.secrets.header_credentials[0].reference, "anthropic");
        assert!(
            config
                .secrets
                .secrets
                .iter()
                .any(|entry| { entry.env_var == "MSB_AGENT_VM_OPENAI_UNUSED" })
        );

        let env = guest_env(&session, &BTreeMap::new()).unwrap();
        assert_eq!(
            env.iter()
                .find(|(key, _)| key == "ANTHROPIC_API_KEY")
                .map(|(_, value)| value.as_str()),
            Some("proxy-managed")
        );
        assert_tree_lacks(
            &state,
            &[
                "ANTHROPIC-HOST-CANARY",
                "YAML-ANTHROPIC-CANARY",
                "OPENAI-HOST-CANARY",
                "COPILOT-HOST-CANARY",
            ],
        );
    }

    #[test]
    fn replaced_provider_with_unavailable_yaml_value_does_not_fall_back_to_built_in() {
        let (_home, set) = authorizations(ANTHROPIC_REPLACED);
        let (_state_owner, state) = owned_state_dir();
        let host = all_provider_host(); // no "anthropic" secret store entry
        let (result, _) = start_session(
            set,
            selected(&["anthropic"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::new([CredentialProvider::Anthropic]),
            ProviderSet::default(),
            false,
        );
        let session = result.expect("an optional YAML credential is withheld, not fatal");
        assert!(session.warning_notices().iter().any(|line| {
            line.contains("no value is stored in the system keychain for `anthropic`")
        }));
        assert!(!state.join("claude/.credentials.json").exists());
        assert!(!anthropic_token_path(&state).exists());
        let config = overlay_config(&session, &[], false);
        assert!(config.secrets.secrets.is_empty());
        assert!(config.secrets.header_credentials.is_empty());
        let env = guest_env(&session, &BTreeMap::new()).unwrap();
        assert!(env.iter().all(|(key, _)| key != "ANTHROPIC_API_KEY"));
        assert_tree_lacks(&state, &["ANTHROPIC-HOST-CANARY", "YAML-ANTHROPIC-CANARY"]);
    }

    #[test]
    fn missing_required_provider_bails_after_capture_before_guard() {
        let (_state_owner, state) = owned_state_dir();
        let (result, notices) = start_session(
            AuthorizationSet::empty(),
            selected(&["anthropic"]),
            MissingCredentialPolicy::Fail,
            &state,
            &InMemoryHost::new(),
            ProviderSet::new([CredentialProvider::Anthropic]),
            ProviderSet::new([CredentialProvider::Anthropic]),
            false,
        );
        let error = session_error(result, "a required built-in with no host credential bails");
        assert_eq!(
            error.to_string(),
            crate::credential_provider::missing_credential_error(CredentialProvider::Anthropic)
                .unwrap()
        );
        assert!(
            notices.is_empty(),
            "no notices after the required bail: {notices:?}"
        );
        assert!(
            state.join("claude/settings.json").exists(),
            "capture ran first"
        );
        assert!(!state.join("claude/.credentials.json").exists());
        assert!(!anthropic_token_path(&state).exists());
        assert!(!state.join("gitconfig").exists());
    }

    #[test]
    fn missing_replaced_required_provider_does_not_bail() {
        let (_home, set) = authorizations(ANTHROPIC_REPLACED);
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new().with_secret("anthropic", "YAML-ANTHROPIC-CANARY");
        let (result, notices) = start_session(
            set,
            selected(&["anthropic"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::new([CredentialProvider::Anthropic]),
            ProviderSet::new([CredentialProvider::Anthropic]),
            false,
        );
        let session = result.expect("a replaced provider does not inherit the built-in bail");
        assert!(!notices.is_empty());
        assert!(!state.join("claude/.credentials.json").exists());
        assert!(!anthropic_token_path(&state).exists());
        let config = overlay_config(&session, &[], false);
        assert_eq!(config.secrets.header_credentials.len(), 1);
        let env = guest_env(&session, &BTreeMap::new()).unwrap();
        assert_eq!(
            env.iter()
                .find(|(key, _)| key == "ANTHROPIC_API_KEY")
                .map(|(_, value)| value.as_str()),
            Some("proxy-managed")
        );
    }

    #[test]
    fn missing_optional_provider_withheld_or_degrades() {
        let (_state_owner, state) = owned_state_dir();
        let all = ProviderSet::new(CredentialProvider::ALL);
        let (result, notices) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &state,
            &InMemoryHost::new(),
            all,
            ProviderSet::default(),
            false,
        );
        let session = result.expect("optional missing providers degrade");
        assert!(notices.len() >= 2);
        assert!(session.warning_notices().is_empty());
        for path in [
            anthropic_token_path(&state),
            openai_token_path(&state),
            copilot_token_path(&state),
            antigravity_token_path(&state),
        ] {
            assert!(!path.exists(), "{}", path.display());
        }
        assert!(!state.join("copilot/config.json").exists());
        assert!(state.join("bash_history").exists());
        let env = guest_env(&session, &BTreeMap::new()).unwrap();
        assert!(env.iter().all(|(key, _)| key != "COPILOT_GITHUB_TOKEN"));

        let (_state_owner, state) = owned_state_dir();
        let (result, _) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &state,
            &InMemoryHost::new(),
            ProviderSet::new([CredentialProvider::Copilot]),
            ProviderSet::new([CredentialProvider::Copilot]),
            false,
        );
        let error = session_error(result, "a required Copilot still bails");
        assert_eq!(
            error.to_string(),
            crate::credential_provider::missing_credential_error(CredentialProvider::Copilot)
                .unwrap()
        );
    }

    #[test]
    fn warn_policy_withheld_required_yaml_credential_still_owns_env() {
        let (_home, set) = authorizations(REQUIRED_ALPHA);
        let (_state_owner, state) = owned_state_dir();
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Warn,
            &state,
            &InMemoryHost::new(),
            ProviderSet::default(),
            ProviderSet::default(),
            false,
        );
        let session =
            result.expect("--allow-missing-credentials keeps a selected requirement going");
        assert_eq!(
            session.warning_notices(),
            &[
                "warning: no value is stored in the system keychain for `alpha`; store it with \
               `agent-vm secret set alpha`; continuing without it because \
               --allow-missing-credentials was passed"
                    .to_string()
            ]
        );

        let config = overlay_config(&session, &[], false);
        assert!(config.secrets.secrets.is_empty());
        assert!(config.secrets.header_credentials.is_empty());

        let tool_env: BTreeMap<String, String> =
            [("ALPHA_KEY".to_owned(), "tool-value".to_owned())].into();
        let error = guest_env(&session, &tool_env).expect_err("the credential owns the name");
        assert!(
            error
                .to_string()
                .contains("the tool's own `env` declares `ALPHA_KEY`"),
            "{error}"
        );
        let env = guest_env(&session, &BTreeMap::new()).unwrap();
        assert!(env.iter().all(|(key, _)| key != "ALPHA_KEY"));

        let (_home, set) = authorizations(REQUIRED_ALPHA);
        let (_state_owner, state) = owned_state_dir();
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Fail,
            &state,
            &InMemoryHost::new(),
            ProviderSet::default(),
            ProviderSet::default(),
            false,
        );
        let error = session_error(
            result,
            "the same withheld required credential fails without the flag",
        );
        assert!(error.to_string().contains("no value is stored"), "{error}");
    }

    #[test]
    fn bypass_ordering_pre_capture_always_runs_and_post_capture_copilot_is_gated() {
        let all = ProviderSet::new(CredentialProvider::ALL);
        let (_state_owner, empty_state) = owned_state_dir();
        let (result, _) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &empty_state,
            &InMemoryHost::new(),
            all,
            ProviderSet::default(),
            false,
        );
        result.unwrap();
        for relative in [
            "claude/settings.json",
            "claude.json",
            "codex/config.toml",
            "opencode-config/opencode.json",
            "bash_history",
        ] {
            assert!(empty_state.join(relative).exists(), "{relative}");
        }
        assert!(!empty_state.join("copilot/config.json").exists());

        let (_state_owner, captured_state) = owned_state_dir();
        let captured_host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::Copilot,
            br#"{"access_token":"COPILOT-HOST-CANARY"}"#.to_vec(),
        );
        let (result, _) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &captured_state,
            &captured_host,
            all,
            ProviderSet::default(),
            false,
        );
        result.unwrap();
        let config: Value =
            serde_json::from_slice(&fs::read(captured_state.join("copilot/config.json")).unwrap())
                .unwrap();
        assert_eq!(config["trusted_folders"], serde_json::json!(["/"]));
        assert_eq!(config["github_token"], COPILOT_TOKEN_PLACEHOLDER);

        let (_home, set) = authorizations(COPILOT_REPLACED);
        let (_state_owner, replaced_state) = owned_state_dir();
        let replaced_host = InMemoryHost::new()
            .with_secret("copilot", "YAML-COPILOT-CANARY")
            .with_host_credential(
                SingleLocationProvider::Copilot,
                br#"{"access_token":"COPILOT-HOST-CANARY"}"#.to_vec(),
            );
        let (result, _) = start_session(
            set,
            selected(&["copilot"]),
            MissingCredentialPolicy::Fail,
            &replaced_state,
            &replaced_host,
            all,
            ProviderSet::default(),
            false,
        );
        let replaced_session = result.unwrap();
        let config: Value =
            serde_json::from_slice(&fs::read(replaced_state.join("copilot/config.json")).unwrap())
                .unwrap();
        assert_eq!(config["trusted_folders"], serde_json::json!(["/"]));
        assert!(config.get("github_token").is_none(), "{config}");
        let overlay = overlay_config(&replaced_session, &[], false);
        assert!(
            overlay
                .secrets
                .secrets
                .iter()
                .all(|entry| entry.env_var != "MSB_AGENT_VM_COPILOT_UNUSED"),
            "a replaced Copilot registers no substitution entry"
        );
        let env = guest_env(&replaced_session, &BTreeMap::new()).unwrap();
        assert!(
            env.iter().all(|(key, _)| key != "COPILOT_GITHUB_TOKEN"),
            "a replaced Copilot exports no provider env pair"
        );
    }

    #[test]
    fn bypass_ordering_opencode_model_pin_follows_capture_and_replacement() {
        // Captured OpenAI + unreplaced OpenCode pins the OpenAI model default.
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::OpenAi,
            br#"{"tokens":{"access_token":"OPENAI-HOST-CANARY"}}"#.to_vec(),
        );
        let provisioned = ProviderSet::new([
            CredentialProvider::OpenAi,
            CredentialProvider::OpencodeStatic,
        ]);
        let (result, _) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            provisioned,
            ProviderSet::default(),
            false,
        );
        result.unwrap();
        let config: Value =
            serde_json::from_slice(&fs::read(state.join("opencode-config/opencode.json")).unwrap())
                .unwrap();
        assert_eq!(config["model"], "openai/gpt-5.5");

        // Replacing OpenCode retires the pre-capture pin while keeping the
        // pre-capture schema/autoupdate.
        let (_home, set) = authorizations(OPENCODE_REPLACED);
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new()
            .with_secret("opencode-static", "YAML-OPENCODE-CANARY")
            .with_host_credential(
                SingleLocationProvider::OpenAi,
                br#"{"tokens":{"access_token":"OPENAI-HOST-CANARY"}}"#.to_vec(),
            );
        let (result, _) = start_session(
            set,
            selected(&["opencode-static"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            provisioned,
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        let config: Value =
            serde_json::from_slice(&fs::read(state.join("opencode-config/opencode.json")).unwrap())
                .unwrap();
        assert!(config.get("model").is_none(), "{config}");
        assert_eq!(config["$schema"], "https://opencode.ai/config.json");
        assert_eq!(config["autoupdate"], serde_json::json!(false));
        let env = guest_env(&session, &BTreeMap::new()).unwrap();
        assert_eq!(
            env.iter()
                .find(|(key, _)| key == "OPENAI_API_KEY")
                .map(|(_, value)| value.as_str()),
            Some("proxy-managed")
        );

        // A pre-existing user model survives when the launch does not pin.
        let (_state_owner, state) = owned_state_dir();
        GuestStateDir::open(&state)
            .unwrap()
            .atomic_write(
                Path::new("opencode-config/opencode.json"),
                br#"{"model":"anthropic/claude","user":"keep"}"#,
                0o644,
            )
            .unwrap();
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::OpencodeStatic,
            br#"{"zai":{"type":"api","key":"user-key"}}"#.to_vec(),
        );
        let (result, _) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::new([CredentialProvider::OpencodeStatic]),
            ProviderSet::default(),
            false,
        );
        result.unwrap();
        let config: Value =
            serde_json::from_slice(&fs::read(state.join("opencode-config/opencode.json")).unwrap())
                .unwrap();
        assert_eq!(config["model"], "anthropic/claude");
        assert_eq!(config["user"], "keep");
        assert_eq!(config["autoupdate"], serde_json::json!(false));
    }

    #[test]
    fn sentinel_false_image_env_collision_and_unreadable_metadata_fail_closed() {
        let (_home, set) = authorizations(SENTINEL_FALSE_YAML);
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new().with_secret("alpha", "sk-alpha");
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::default(),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        assert!(session.needs_image_env_check());
        let collision = session
            .validate_image_env("img", Some(&["MY_KEY=v".to_string()]))
            .unwrap_err();
        assert_eq!(
            collision.to_string(),
            "the boot image defines the environment variable `MY_KEY`, which an authorized \
             credential declares `sentinelEnv: false` (it must be unset in the guest). An image \
             `ENV` cannot be removed through the sandbox builder; rename the variable in \
             credentials.yaml"
        );
        let unreadable = session.validate_image_env("img", None).unwrap_err();
        assert_eq!(
            unreadable.to_string(),
            "the boot image's environment could not be read, so agent-vm cannot verify that a \
             `sentinelEnv: false` variable is unset in the guest for `img`. Use an OCI image so \
             agent-vm can read its environment. Alternatively declare `sentinelEnv: true` in \
             credentials.yaml"
        );
        session
            .validate_image_env("img", Some(&["OTHER=v".to_string()]))
            .unwrap();

        // A withheld credential still owns its name and still triggers the check.
        let (_home, set) = authorizations(SENTINEL_FALSE_YAML);
        let (_state_owner, state) = owned_state_dir();
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Fail,
            &state,
            &InMemoryHost::new(),
            ProviderSet::default(),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        assert!(session.needs_image_env_check());
        assert!(
            session
                .validate_image_env("img", Some(&["MY_KEY=v".to_string()]))
                .is_err()
        );
    }

    #[test]
    fn sentinel_true_does_not_need_image_env_check() {
        let (_home, set) = authorizations(SENTINEL_TRUE_YAML);
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new().with_secret("alpha", "sk-alpha");
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::default(),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        assert!(!session.needs_image_env_check());
        session.validate_image_env("img", None).unwrap();
        session
            .validate_image_env("img", Some(&["MY_KEY=v".to_string()]))
            .unwrap();
    }

    #[test]
    fn guest_env_suppression_refuses_tool_env_and_drops_provider_pairs() {
        // YAML owns COPILOT_GITHUB_TOKEN; the built-in Copilot is also captured,
        // so the provider pair would otherwise be published.
        let (_home, set) = authorizations(OWN_COPILOT_ENV_SENTINEL);
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new()
            .with_secret("alpha", "sk-alpha")
            .with_host_credential(
                SingleLocationProvider::Copilot,
                br#"{"access_token":"COPILOT-HOST-CANARY"}"#.to_vec(),
            );
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::new([CredentialProvider::Copilot]),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        let tool_env: BTreeMap<String, String> = [
            ("PATH".to_owned(), "/tool/bin".to_owned()),
            ("A".to_owned(), "1".to_owned()),
        ]
        .into();
        let env = guest_env(&session, &tool_env).unwrap();
        assert!(env.iter().all(|(key, _)| key != "PATH"));
        assert!(env.iter().any(|(key, value)| key == "A" && value == "1"));
        assert!(
            env.iter()
                .any(|(key, value)| key == "HOME" && value == "/home/test")
        );
        assert!(
            env.iter()
                .any(|(key, value)| key == "IS_SANDBOX" && value == "1")
        );
        let copilot_pairs: Vec<&(String, String)> = env
            .iter()
            .filter(|(key, _)| key == "COPILOT_GITHUB_TOKEN")
            .collect();
        assert_eq!(copilot_pairs.len(), 1);
        assert_eq!(copilot_pairs[0].1, "proxy-managed");
        assert_eq!(env.last().unwrap().0, "COPILOT_GITHUB_TOKEN");

        let conflicting: BTreeMap<String, String> =
            [("COPILOT_GITHUB_TOKEN".to_owned(), "tool".to_owned())].into();
        let error = guest_env(&session, &conflicting).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("the tool's own `env` declares `COPILOT_GITHUB_TOKEN`"),
            "{error}"
        );

        // Control: without a YAML owner, a provisioned+wired Copilot publishes
        // its provider pair; without capture it publishes nothing.
        let (_state_owner, state) = owned_state_dir();
        let (result, _) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::new([CredentialProvider::Copilot]),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        let env = guest_env(&session, &BTreeMap::new()).unwrap();
        assert!(env.iter().any(|(key, value)| {
            key == "COPILOT_GITHUB_TOKEN" && value == COPILOT_TOKEN_PLACEHOLDER
        }));

        let (_state_owner, state) = owned_state_dir();
        let (result, _) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &state,
            &InMemoryHost::new(),
            ProviderSet::new([CredentialProvider::Copilot]),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        let env = guest_env(&session, &BTreeMap::new()).unwrap();
        assert!(env.iter().all(|(key, _)| key != "COPILOT_GITHUB_TOKEN"));

        // A withheld YAML owner still suppresses the provider pair.
        let (_home, set) = authorizations(OWN_COPILOT_ENV_UNSET);
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::Copilot,
            br#"{"access_token":"COPILOT-HOST-CANARY"}"#.to_vec(),
        );
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::new([CredentialProvider::Copilot]),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        let env = guest_env(&session, &BTreeMap::new()).unwrap();
        assert!(env.iter().all(|(key, _)| key != "COPILOT_GITHUB_TOKEN"));
    }

    #[test]
    fn overlay_wires_file_secrets_and_header_credentials_from_session() {
        let (_home, set) = authorizations(ALPHA_SENTINEL_TRUE);
        let (_state_owner, state) = owned_state_dir();
        let host = all_provider_host().with_secret("alpha", "YAML-ALPHA-CANARY");
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::new(CredentialProvider::ALL),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        let overlay = session
            .overlay(OverlayInputs {
                executable: Path::new("/agent-vm"),
                allowed_repos: &[],
                declares_antigravity_web: false,
                placeholder_passthrough_hosts: &[],
            })
            .unwrap();
        assert_eq!(
            overlay.narrowing(),
            EgressNarrowing {
                credential_rules: true,
                github_repos: Vec::new(),
            }
        );
        let config = overlay
            .apply_to_network(NetworkBuilder::new())
            .unwrap()
            .build()
            .unwrap();

        assert_eq!(config.secrets.secrets.len(), 6);
        assert!(
            config
                .secrets
                .secrets
                .iter()
                .all(|entry| entry.env_var != "MSB_AGENT_VM_GH_UNUSED")
        );
        for entry in &config.secrets.secrets {
            assert!(entry.value.is_empty());
            assert!(entry.require_tls_identity);
            assert!(entry.substitution.headers);
            assert!(!entry.substitution.query);
            assert!(!entry.substitution.body);
        }
        assert_eq!(
            exact_hosts(&config, ANTHROPIC_ACCESS_PLACEHOLDER),
            vec![
                ANTHROPIC_API_HOST.to_string(),
                ANTHROPIC_OAUTH_HOST.to_string(),
                ANTHROPIC_MCP_PROXY_HOST.to_string(),
            ]
        );
        assert_eq!(
            file_path(&config, "MSB_AGENT_VM_ANTHROPIC_UNUSED"),
            pinned_path(anthropic_token_path(&state))
        );
        assert_eq!(
            exact_hosts(&config, OPENAI_ACCESS_PLACEHOLDER),
            vec![
                OPENAI_API_HOST.to_string(),
                OPENAI_CHATGPT_HOST.to_string(),
                OPENAI_OAUTH_HOST.to_string(),
            ]
        );
        assert_eq!(
            file_path(&config, "MSB_AGENT_VM_OPENAI_UNUSED"),
            pinned_path(openai_token_path(&state))
        );
        assert_eq!(
            exact_hosts(&config, OPENCODE_OPENAI_ACCESS_PLACEHOLDER),
            vec![OPENAI_API_HOST.to_string(), OPENAI_CHATGPT_HOST.to_string()]
        );
        assert_eq!(
            file_path(&config, "MSB_AGENT_VM_OPENCODE_OPENAI_UNUSED"),
            pinned_path(opencode_openai_token_path(&state))
        );
        assert_eq!(
            exact_hosts(&config, COPILOT_TOKEN_PLACEHOLDER),
            vec![
                COPILOT_API_HOST.to_string(),
                COPILOT_API_INDIVIDUAL_HOST.to_string(),
            ]
        );
        assert_eq!(
            file_path(&config, "MSB_AGENT_VM_COPILOT_UNUSED"),
            pinned_path(copilot_token_path(&state))
        );
        assert_eq!(
            exact_hosts(&config, ANTIGRAVITY_ACCESS_PLACEHOLDER),
            vec![
                ANTIGRAVITY_API_HOST.to_string(),
                ANTIGRAVITY_DAILY_API_HOST.to_string(),
                ANTIGRAVITY_SANDBOX_API_HOST.to_string(),
                ANTIGRAVITY_OAUTH_HOST.to_string(),
            ]
        );
        assert_eq!(
            file_path(&config, "MSB_AGENT_VM_ANTIGRAVITY_UNUSED"),
            pinned_path(antigravity_token_path(&state))
        );
        let zai = OPENCODE_API_PROVIDERS[0];
        assert_eq!(
            exact_hosts(&config, zai.placeholder),
            vec![zai.host.to_string()]
        );
        assert_eq!(
            file_path(&config, &zai.env_var()),
            pinned_path(opencode_api_token_path(&state, zai))
        );
        assert_eq!(config.secrets.header_credentials.len(), 1);
        let header = &config.secrets.header_credentials[0];
        assert_eq!(header.id, "alpha");
        assert_eq!(header.reference, "alpha");
        assert_eq!(header.origin.host, "api.alpha.example");
        assert_eq!(header.origin.port, 443);
        assert_eq!(header.header, "x-api-key");
        assert_eq!(header.format, "%s");
        assert!(config.tls.intercepted_ports.contains(&443));
        let rendered = serde_json::to_string(&config).unwrap();
        assert!(!rendered.contains("YAML-ALPHA-CANARY"));
        assert!(!rendered.contains("ANTHROPIC-HOST-CANARY"));
    }

    #[test]
    fn overlay_replaced_provider_registers_no_file_secret_but_keeps_yaml_header_credential() {
        let (_home, set) = authorizations(ANTHROPIC_REPLACED);
        let (_state_owner, state) = owned_state_dir();
        let host = all_provider_host().with_secret("anthropic", "YAML-ANTHROPIC-CANARY");
        let (result, _) = start_session(
            set,
            selected(&["anthropic"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::new(CredentialProvider::ALL),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        let config = overlay_config(&session, &[], false);
        assert!(
            config
                .secrets
                .secrets
                .iter()
                .all(|entry| entry.env_var != "MSB_AGENT_VM_ANTHROPIC_UNUSED")
        );
        assert!(
            config
                .secrets
                .secrets
                .iter()
                .any(|entry| entry.env_var == "MSB_AGENT_VM_OPENAI_UNUSED")
        );
        assert_eq!(config.secrets.header_credentials.len(), 1);
        assert_eq!(config.secrets.header_credentials[0].reference, "anthropic");
    }

    #[test]
    fn overlay_antigravity_web_host_only_when_declared() {
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::Antigravity,
            br#"{"antigravity":{"type":"oauth","access":"ANTIGRAVITY-HOST-CANARY","expires":4102444800000}}"#
                .to_vec(),
        );
        let (result, _) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::new([CredentialProvider::Antigravity]),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        let without = overlay_config(&session, &[], false);
        let with = overlay_config(&session, &[], true);
        assert!(
            !exact_hosts(&without, ANTIGRAVITY_ACCESS_PLACEHOLDER)
                .contains(&ANTIGRAVITY_WEB_HOST.to_string())
        );
        assert!(
            exact_hosts(&with, ANTIGRAVITY_ACCESS_PLACEHOLDER)
                .contains(&ANTIGRAVITY_WEB_HOST.to_string())
        );
    }

    #[test]
    fn empty_overlay_leaves_network_builder_untouched() {
        let (_state_owner, state) = owned_state_dir();
        let (result, _) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &state,
            &InMemoryHost::new(),
            ProviderSet::default(),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        let config = overlay_config(&session, &[], false);
        assert!(config.secrets.secrets.is_empty());
        assert!(config.secrets.header_credentials.is_empty());
        assert!(!config.intercept.is_active());
        let base = NetworkBuilder::new().build().unwrap();
        assert_eq!(config.tls.enabled, base.tls.enabled);
    }

    #[test]
    fn narrowing_reports_no_github_repos_without_github_egress() {
        let (_home, set) = authorizations(ALPHA_SENTINEL_TRUE);
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new().with_secret("alpha", "sk-alpha");
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::default(),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        let allowed_repos = vec!["owner/one".to_string()];
        let overlay = session
            .overlay(OverlayInputs {
                executable: Path::new("/agent-vm"),
                allowed_repos: &allowed_repos,
                declares_antigravity_web: false,
                placeholder_passthrough_hosts: &[],
            })
            .unwrap();
        let narrowing = overlay.narrowing();
        assert!(narrowing.credential_rules);
        assert!(
            narrowing.github_repos.is_empty(),
            "github_egress=false registers no gh token or repo narrowing"
        );
    }

    #[test]
    fn session_exposes_resolver_only_for_ready_credentials_and_closes_sessions() {
        let (_home, set) = authorizations(ALPHA_SENTINEL_TRUE);
        let (_state_owner, state) = owned_state_dir();
        let host = InMemoryHost::new().with_secret("alpha", "sk-ready");
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::default(),
            ProviderSet::default(),
            false,
        );
        let mut session = result.unwrap();
        let resolver = session.take_sdk_resolver().expect("a ready credential");
        assert_eq!(&*resolver.resolve("alpha").unwrap(), "sk-ready");
        assert!(resolver.resolve("beta").is_err());
        assert!(session.take_sdk_resolver().is_none());
        session.close_sessions();
        session.close_sessions();

        let (_home, set) = authorizations(ALPHA_SENTINEL_TRUE);
        let (_state_owner, state) = owned_state_dir();
        let (result, _) = start_session(
            set,
            selected(&["alpha"]),
            MissingCredentialPolicy::Fail,
            &state,
            &InMemoryHost::new(),
            ProviderSet::default(),
            ProviderSet::default(),
            false,
        );
        let mut session = result.unwrap();
        assert!(session.take_sdk_resolver().is_none());
        session.close_sessions();
    }

    #[test]
    fn session_start_with_copilot_gone_at_recheck_degrades_without_guest_token() {
        let (_state_owner, state) = owned_state_dir();
        GuestStateDir::open(&state)
            .unwrap()
            .atomic_write(
                Path::new("copilot/config.json"),
                br#"{"trusted_folders":["/"],"github_token":"msb-copilot-placeholder-v2"}"#,
                0o600,
            )
            .unwrap();
        let host = InMemoryHost::new()
            .with_host_credential_gone_at_recheck(SingleLocationProvider::Copilot);
        let (result, _) = start_session(
            AuthorizationSet::empty(),
            RequestedServices::new(),
            MissingCredentialPolicy::Fail,
            &state,
            &host,
            ProviderSet::new([CredentialProvider::Copilot]),
            ProviderSet::default(),
            false,
        );
        let session = result.unwrap();
        assert!(!copilot_token_path(&state).exists());
        let config: Value =
            serde_json::from_slice(&fs::read(state.join("copilot/config.json")).unwrap()).unwrap();
        assert!(config.get("github_token").is_none(), "{config}");
        assert_eq!(config["trusted_folders"], serde_json::json!(["/"]));
        let env = guest_env(&session, &BTreeMap::new()).unwrap();
        assert!(env.iter().all(|(key, _)| key != "COPILOT_GITHUB_TOKEN"));
    }

    #[test]
    fn start_propagates_creds_notice_sink_error_before_git_identity_notice() {
        let (_state_owner, state) = owned_state_dir();
        let mut emitted = Vec::new();
        let result = {
            let mut emit = |line: &str| {
                emitted.push(line.to_owned());
                Err(anyhow::anyhow!("creds notice sink failed"))
            };
            LaunchCredentialsSession::start(
                LaunchCredentialsRequest {
                    preflight: CredentialPreflight::for_test_authorizations(
                        RequestedServices::new(),
                        AuthorizationSet::empty(),
                    ),
                    missing_policy: MissingCredentialPolicy::Fail,
                    state_dir: &state,
                    project_guest_path: "/workspace/p",
                    pi_home: None,
                    provisioned: ProviderSet::default(),
                    required: ProviderSet::default(),
                    github_egress: false,
                    host: &InMemoryHost::new(),
                },
                &mut emit,
            )
        };
        let error = session_error(result, "creds notice emit error propagates");
        assert!(
            error.to_string().contains("creds notice sink failed"),
            "{error}"
        );
        assert_eq!(emitted.len(), 1, "{emitted:?}");
        assert!(
            emitted[0].starts_with("==> Agent credentials:"),
            "{emitted:?}"
        );
        assert!(!state.join("gitconfig").exists());
    }

    #[test]
    fn start_propagates_git_identity_notice_sink_error_after_snapshot_guard() {
        let (_state_owner, state) = owned_state_dir();
        let mut emitted = Vec::new();
        let result = {
            let mut emit = |line: &str| {
                emitted.push(line.to_owned());
                if line.starts_with("==> Git author identity:") {
                    Err(anyhow::anyhow!("git identity sink failed"))
                } else {
                    Ok(())
                }
            };
            LaunchCredentialsSession::start(
                LaunchCredentialsRequest {
                    preflight: CredentialPreflight::for_test_authorizations(
                        RequestedServices::new(),
                        AuthorizationSet::empty(),
                    ),
                    missing_policy: MissingCredentialPolicy::Fail,
                    state_dir: &state,
                    project_guest_path: "/workspace/p",
                    pi_home: None,
                    provisioned: ProviderSet::default(),
                    required: ProviderSet::default(),
                    github_egress: false,
                    host: &InMemoryHost::new(),
                },
                &mut emit,
            )
        };
        let error = session_error(result, "git identity notice emit error propagates");
        assert!(
            error.to_string().contains("git identity sink failed"),
            "{error}"
        );
        assert_eq!(emitted.len(), 2, "{emitted:?}");
        assert!(
            emitted[0].starts_with("==> Agent credentials:"),
            "{emitted:?}"
        );
        assert!(
            emitted[1].starts_with("==> Git author identity:"),
            "{emitted:?}"
        );
        assert!(
            !state.join("gitconfig").exists(),
            "the sink error stops before write_guest_gh_config"
        );
    }

    #[test]
    fn production_scanner_strips_mid_file_cfg_test_and_keeps_trailing_production() {
        let source = "fn before() {}\n#[cfg(test)]\nmod tests { fn hidden() { CredsState } }\nfn after() { LaunchCredentialsSession }\n";
        let production = crate::one_line::tests::production_code(source);
        assert!(production.contains("fn before"), "{production}");
        assert!(production.contains("fn after"), "{production}");
        assert!(!production.contains("CredsState"), "{production}");
        assert!(
            production.contains("LaunchCredentialsSession"),
            "{production}"
        );
    }

    #[test]
    fn production_sources_keep_the_credential_seam_narrow() {
        fn production_prefix(file: &str) -> String {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(file);
            let source = fs::read_to_string(&path).unwrap();
            crate::one_line::tests::production_code(&source)
        }

        fn contains_word(haystack: &str, needle: &str) -> bool {
            haystack.match_indices(needle).any(|(index, _)| {
                let before = haystack[..index].chars().next_back();
                let after = haystack[index + needle.len()..].chars().next();
                !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                    && !after.is_some_and(|c| c.is_alphanumeric() || c == '_')
            })
        }

        let provider = production_prefix("credential_provider.rs");
        for banned in [
            "crate::secrets",
            "secrets::",
            "std::fs",
            "GuestStateDir",
            "serde_json",
            "anyhow::",
            ["write_", "bypass_configs"].concat().as_str(),
            ["write_copilot_", "bypass"].concat().as_str(),
            ["write_copilot_", "guest_token"].concat().as_str(),
        ] {
            assert!(
                !provider.contains(banned),
                "credential_provider.rs production contains {banned}"
            );
        }

        for file in ["launch_plan.rs", "run.rs"] {
            let source = production_prefix(file);
            for banned in [
                "CredsState",
                "credential_injection",
                "SnapshotGuard",
                "token_file(",
                "unset_names_in_image_env",
                "LaunchProviders",
                "provider_guest_env",
                "secrets::refresh",
                "secrets::write_guest_gh_config",
                "CredentialSessions",
                "missing_credential_error",
                "credential_provider::",
                "replaced.contains",
            ] {
                assert!(
                    !source.contains(banned),
                    "{file} production contains banned credential internal {banned}"
                );
            }
            assert!(
                !contains_word(&source, "LaunchCredentials"),
                "{file} production names LaunchCredentials outside LaunchCredentialsSession"
            );
        }
    }

    #[test]
    fn creds_notice_and_git_identity_notice_order_is_stable() {
        let identity = HostGitIdentity {
            name: "Ada".into(),
            email: "ada@example.com".into(),
            gh_login: Some("ada".into()),
        };
        assert_eq!(
            provisioning::git_identity_notice(Some(&identity)),
            "==> Git author identity: Ada <ada@example.com> (gh:ada)"
        );
        assert_eq!(
            provisioning::creds_notice(&provisioning::CredsState::default()),
            "==> Agent credentials: <none> (no host logins found)"
        );
    }
}
