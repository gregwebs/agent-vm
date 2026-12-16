//! The host-facts seam launch code reads through.
//!
//! Launch capture and credential resolution need three host facts that tests
//! cannot inject through process state: secret-store lookups, host credential
//! locations, and host git identity. [`HostEnvironment`] is that narrow seam;
//! [`SystemHost`] delegates each method to the unchanged production I/O, and
//! `InMemoryHost` (test builds) answers from controlled maps and values.
//!
//! Dependency direction is one-way: the launch consumers (`secrets`,
//! `credential_resolver`, `launch_credentials::provisioning`) depend on this
//! module, and this module imports only
//! host-side modules (`host_credential`, `host_credential_source`,
//! `host_identity`, `host_paths`) and `secret_store`. It never imports the
//! launch consumers.
//!
//! `HostCredentialReadError::FailedGone` is the typed vanished-at-recheck result
//! (#872) so capture code never probes a path after a failed single-location
//! read.
//!
//! Non-goals in #871: `gh auth token` subprocess capture stays in `secrets.rs`,
//! and single-location host reads keep `read_bounded_regular_file` rather than
//! migrating to wiping buffers. ADR-0018, ADR-0024 and ADR-0056 contracts are
//! unchanged; Anthropic's two-location selection stays in `host_credential`.

#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;

use crate::host_credential::{
    ANTIGRAVITY_HOST_CREDENTIAL_FILE, AnthropicHostRead, COPILOT_HOST_CREDENTIAL_FILE,
    OPENAI_HOST_CREDENTIAL_FILE, OPENCODE_HOST_CREDENTIAL_FILE, ReadBudget,
    host_home_credential_path, read_anthropic,
};
use crate::host_credential_source::{CredentialSource, KeychainCredentialSource};
use crate::host_identity::{HostCredsSnapshot, HostGitIdentity};
use crate::host_paths::{MAX_HOST_CREDENTIAL_FILE_BYTES, read_bounded_regular_file};

#[cfg(test)]
use crate::host_credential::{Unusable, anthropic_read_from_parts};
#[cfg(test)]
use crate::secret_store::{Resolved, SecretValue, ServiceName};
#[cfg(test)]
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum SingleLocationProvider {
    OpenAi,
    OpencodeStatic,
    Copilot,
    Antigravity,
}

impl SingleLocationProvider {
    pub(crate) fn relative_path(self) -> &'static str {
        match self {
            Self::OpenAi => OPENAI_HOST_CREDENTIAL_FILE,
            Self::OpencodeStatic => OPENCODE_HOST_CREDENTIAL_FILE,
            Self::Copilot => COPILOT_HOST_CREDENTIAL_FILE,
            Self::Antigravity => ANTIGRAVITY_HOST_CREDENTIAL_FILE,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::OpenAi => "openai",
            Self::OpencodeStatic => "opencode-static",
            Self::Copilot => "copilot",
            Self::Antigravity => "antigravity",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HostCredentialLocation {
    /// Production filesystem path.
    Path(PathBuf),
    /// No filesystem path (in-memory adapter, or `$HOME` unset).
    Unnamed(&'static str),
}

impl HostCredentialLocation {
    #[cfg(test)]
    pub(crate) fn path(&self) -> Option<&Path> {
        match self {
            Self::Path(path) => Some(path),
            Self::Unnamed(_) => None,
        }
    }
}

pub(crate) enum HostCredentialReadError {
    /// The host has no location (`$HOME` unset) or the adapter has no entry.
    NoLocation,
    /// The direct bounded reader failed; carries its exact error chain and path
    /// context.
    Failed(anyhow::Error),
    /// The direct read failed and the adapter rechecked the location and found
    /// it gone. The error chain is retained for callers that still report it.
    ///
    /// Classification uses `Path::exists()`, so any stat error (for example
    /// `EACCES` on a parent directory) also reads as gone. This matches the
    /// prior Copilot fallback; callers must not treat `FailedGone` as proof
    /// that the file was never present without their own check.
    FailedGone(anyhow::Error),
}

pub(crate) struct HostCredentialRead {
    pub(crate) location: HostCredentialLocation,
    pub(crate) outcome: std::result::Result<Vec<u8>, HostCredentialReadError>,
}

/// The host facts a launch reads outside the process environment and project
/// files: the secret store, host credential locations, and git identity.
pub(crate) trait HostEnvironment: Send + Sync {
    /// Open the authorized read over the secret store. Called only when some
    /// requested authorization selects the secret store, so a launch without
    /// such an authorization still builds no store.
    fn secret_store_source(&self) -> Result<Arc<dyn CredentialSource>>;

    /// Read Anthropic's two host credential locations (file + macOS keychain),
    /// applying the existing parser and freshness selection (ADR-0056).
    fn anthropic_host_credential(&self, budget: ReadBudget) -> AnthropicHostRead;

    /// Read a provider that has exactly one host credential file. Anthropic is
    /// deliberately absent from `SingleLocationProvider`: a file-only Anthropic
    /// read would violate ADR-0056.
    fn read_single_location_host_credential(
        &self,
        provider: SingleLocationProvider,
    ) -> HostCredentialRead;

    /// Discover the host git author identity.
    fn host_git_identity(&self) -> Option<HostGitIdentity>;

    /// Snapshot host credential files for post-session mutation detection.
    fn snapshot_host_creds(&self) -> HostCredsSnapshot;
}

pub(crate) struct SystemHost;

impl HostEnvironment for SystemHost {
    fn secret_store_source(&self) -> Result<Arc<dyn CredentialSource>> {
        KeychainCredentialSource::system()
    }

    fn anthropic_host_credential(&self, budget: ReadBudget) -> AnthropicHostRead {
        read_anthropic(budget)
    }

    fn read_single_location_host_credential(
        &self,
        provider: SingleLocationProvider,
    ) -> HostCredentialRead {
        let Some(path) = host_home_credential_path(provider.relative_path()) else {
            return HostCredentialRead {
                location: HostCredentialLocation::Unnamed(provider.label()),
                outcome: Err(HostCredentialReadError::NoLocation),
            };
        };
        let outcome =
            read_bounded_regular_file(&path, MAX_HOST_CREDENTIAL_FILE_BYTES).map_err(|error| {
                if path.exists() {
                    HostCredentialReadError::Failed(error)
                } else {
                    HostCredentialReadError::FailedGone(error)
                }
            });
        HostCredentialRead {
            location: HostCredentialLocation::Path(path),
            outcome,
        }
    }

    fn host_git_identity(&self) -> Option<HostGitIdentity> {
        crate::host_identity::system_git_identity()
    }

    fn snapshot_host_creds(&self) -> HostCredsSnapshot {
        crate::host_identity::snapshot_host_creds()
    }
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryHost {
    secrets: BTreeMap<ServiceName, Vec<u8>>,
    anthropic_file: Option<Vec<u8>>,
    anthropic_keychain: Option<Vec<u8>>,
    host_files: BTreeMap<SingleLocationProvider, InMemoryHostFile>,
    git_identity: Option<HostGitIdentity>,
}

#[cfg(test)]
enum InMemoryHostFile {
    Bytes(Vec<u8>),
    Failed,
    FailedGone,
}

#[cfg(test)]
impl InMemoryHost {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Stores bytes parsed through `SecretValue::try_parse` on resolve.
    /// `service` is parsed with `ServiceName::parse(service).expect("test service name")`.
    pub(crate) fn with_secret(mut self, service: &str, value: &str) -> Self {
        self.secrets
            .insert(service_name(service), value.as_bytes().to_vec());
        self
    }

    pub(crate) fn with_secret_bytes(mut self, service: &str, bytes: impl Into<Vec<u8>>) -> Self {
        self.secrets.insert(service_name(service), bytes.into());
        self
    }

    pub(crate) fn with_anthropic_file(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.anthropic_file = Some(bytes.into());
        self
    }

    pub(crate) fn with_anthropic_keychain(mut self, bytes: impl Into<Vec<u8>>) -> Self {
        self.anthropic_keychain = Some(bytes.into());
        self
    }

    pub(crate) fn with_host_credential(
        mut self,
        provider: SingleLocationProvider,
        bytes: impl Into<Vec<u8>>,
    ) -> Self {
        self.host_files
            .insert(provider, InMemoryHostFile::Bytes(bytes.into()));
        self
    }

    pub(crate) fn with_host_credential_gone_at_recheck(
        mut self,
        provider: SingleLocationProvider,
    ) -> Self {
        self.host_files
            .insert(provider, InMemoryHostFile::FailedGone);
        self
    }

    pub(crate) fn with_host_credential_failed_at_recheck(
        mut self,
        provider: SingleLocationProvider,
    ) -> Self {
        self.host_files.insert(provider, InMemoryHostFile::Failed);
        self
    }

    pub(crate) fn with_git_identity(mut self, identity: HostGitIdentity) -> Self {
        self.git_identity = Some(identity);
        self
    }
}

#[cfg(test)]
fn service_name(service: &str) -> ServiceName {
    ServiceName::parse(service).expect("test service name")
}

#[cfg(test)]
impl HostEnvironment for InMemoryHost {
    fn secret_store_source(&self) -> Result<Arc<dyn CredentialSource>> {
        Ok(Arc::new(InMemoryCredentialSource {
            entries: self.secrets.clone(),
        }))
    }

    fn anthropic_host_credential(&self, _budget: ReadBudget) -> AnthropicHostRead {
        let file = self.anthropic_file.as_deref().ok_or(Unusable::Absent);
        let keychain = self.anthropic_keychain.as_deref().map(Ok);
        anthropic_read_from_parts(file, keychain)
    }

    fn read_single_location_host_credential(
        &self,
        provider: SingleLocationProvider,
    ) -> HostCredentialRead {
        let location = HostCredentialLocation::Unnamed(provider.label());
        let outcome = match self.host_files.get(&provider) {
            None => Err(HostCredentialReadError::NoLocation),
            Some(InMemoryHostFile::Bytes(bytes)) => Ok(bytes.clone()),
            Some(InMemoryHostFile::Failed) => {
                Err(HostCredentialReadError::Failed(anyhow::anyhow!(
                    "scripted host credential read failure for {}",
                    provider.label()
                )))
            }
            Some(InMemoryHostFile::FailedGone) => {
                Err(HostCredentialReadError::FailedGone(anyhow::anyhow!(
                    "scripted vanished host credential read for {}",
                    provider.label()
                )))
            }
        };
        HostCredentialRead { location, outcome }
    }

    fn host_git_identity(&self) -> Option<HostGitIdentity> {
        self.git_identity.clone()
    }

    fn snapshot_host_creds(&self) -> HostCredsSnapshot {
        HostCredsSnapshot::default()
    }
}

#[cfg(test)]
struct InMemoryCredentialSource {
    entries: BTreeMap<ServiceName, Vec<u8>>,
}

#[cfg(test)]
impl CredentialSource for InMemoryCredentialSource {
    fn resolve(&self, service: &ServiceName) -> Resolved {
        match self.entries.get(service) {
            None => Resolved::Missing,
            Some(bytes) => match SecretValue::try_parse(bytes.clone()) {
                Ok(value) => Resolved::Value(value),
                Err(rejection) => Resolved::InvalidValue(rejection),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_secret_source_returns_configured_missing_and_invalid_values() {
        let host = InMemoryHost::new()
            .with_secret("alpha", "sk-alpha-value")
            .with_secret_bytes("bad", b"line\nbreak".to_vec());
        let source = host.secret_store_source().unwrap();
        let alpha = ServiceName::parse("alpha").unwrap();
        match source.resolve(&alpha) {
            Resolved::Value(value) => assert_eq!(value.expose_for_test(), "sk-alpha-value"),
            other => panic!("expected a value, got {other:?}"),
        }
        let missing = ServiceName::parse("missing").unwrap();
        assert!(matches!(source.resolve(&missing), Resolved::Missing));
        let bad = ServiceName::parse("bad").unwrap();
        assert!(matches!(source.resolve(&bad), Resolved::InvalidValue(_)));
    }

    #[test]
    fn in_memory_single_location_read_returns_provenance_and_bytes() {
        let host = InMemoryHost::new().with_host_credential(
            SingleLocationProvider::OpenAi,
            br#"{"tokens":{"access_token":"OPENAI-TOKEN"}}"#.to_vec(),
        );
        let read = host.read_single_location_host_credential(SingleLocationProvider::OpenAi);
        assert_eq!(read.location, HostCredentialLocation::Unnamed("openai"));
        assert!(read.location.path().is_none());
        match read.outcome {
            Ok(bytes) => assert_eq!(bytes, br#"{"tokens":{"access_token":"OPENAI-TOKEN"}}"#),
            Err(_) => panic!("configured host credential must read"),
        }

        let absent = host.read_single_location_host_credential(SingleLocationProvider::Copilot);
        assert_eq!(absent.location, HostCredentialLocation::Unnamed("copilot"));
        assert!(matches!(
            absent.outcome,
            Err(HostCredentialReadError::NoLocation)
        ));
    }

    #[test]
    fn scripted_gone_and_failed_recheck_outcomes_surface_through_the_trait() {
        let gone = InMemoryHost::new()
            .with_host_credential_gone_at_recheck(SingleLocationProvider::Copilot);
        let read = gone.read_single_location_host_credential(SingleLocationProvider::Copilot);
        assert!(matches!(
            read.outcome,
            Err(HostCredentialReadError::FailedGone(_))
        ));

        let failed = InMemoryHost::new()
            .with_host_credential_failed_at_recheck(SingleLocationProvider::Copilot);
        let read = failed.read_single_location_host_credential(SingleLocationProvider::Copilot);
        assert!(matches!(
            read.outcome,
            Err(HostCredentialReadError::Failed(_))
        ));
    }

    #[test]
    fn system_host_classifies_missing_path_as_gone_and_present_failure_as_failed() {
        let mut env = crate::test_env::guard();
        let home = tempfile::tempdir().unwrap();
        env.set_var("HOME", home.path());

        let missing =
            SystemHost.read_single_location_host_credential(SingleLocationProvider::OpenAi);
        assert!(
            matches!(missing.outcome, Err(HostCredentialReadError::FailedGone(_))),
            "a missing host file is gone at recheck"
        );

        let present_path = home.path().join(".codex/auth.json");
        std::fs::create_dir_all(present_path.parent().unwrap()).unwrap();
        let oversize = vec![b'x'; MAX_HOST_CREDENTIAL_FILE_BYTES as usize + 1];
        std::fs::write(&present_path, oversize).unwrap();
        let present =
            SystemHost.read_single_location_host_credential(SingleLocationProvider::OpenAi);
        assert!(
            matches!(present.outcome, Err(HostCredentialReadError::Failed(_))),
            "a present unreadable file stays a hard failure"
        );
    }

    #[test]
    fn in_memory_host_returns_git_identity_and_empty_snapshot() {
        let host = InMemoryHost::new().with_git_identity(HostGitIdentity {
            name: "Test User".into(),
            email: "test@example.com".into(),
            gh_login: Some("test-user".into()),
        });
        let identity = host.host_git_identity().expect("configured identity");
        assert_eq!(identity.name, "Test User");
        assert_eq!(identity.email, "test@example.com");
        assert_eq!(identity.gh_login.as_deref(), Some("test-user"));

        let snapshot = host.snapshot_host_creds();
        assert!(snapshot.claude.is_none());
        assert!(snapshot.codex.is_none());
        assert!(snapshot.opencode.is_none());
        assert!(InMemoryHost::new().host_git_identity().is_none());
    }
}
