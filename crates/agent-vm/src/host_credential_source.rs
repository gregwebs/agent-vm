//! Host-side credential source lookup for launch resolution.
//!
//! [`CredentialSource`] is the minimal `Send + Sync` read the launch resolver
//! needs, and [`KeychainCredentialSource`] is its production OS-store adapter.
//! It lives here, on the host side, so launch consumers depend on it without the
//! seam depending back on `credential_resolver` or `secrets`. ADR-0024's
//! namespace, inventory, locking and bounded-read
//! contracts stay in [`crate::secret_store`]; this module only composes them.
//!
//! The debug-only `AGENT_VM_TEST_CREDENTIAL` override stays here unchanged so
//! existing launch tests keep their seam. New in-memory tests supply their own
//! [`CredentialSource`] through [`crate::host_environment::HostEnvironment`]
//! instead.

use std::sync::{Arc, Mutex};

use anyhow::Result;

use crate::secret_store::{
    BoundedKeychainReads, KeychainFailure, Resolved, SecretStore, ServiceName, SystemKeychain,
    system_store,
};
// Named only by the debug-only seam below and by the tests, so a release build
// (which compiles neither) would report it as an unused import.
#[cfg(debug_assertions)]
use crate::secret_store::SecretValue;

/// The minimal read the resolver needs, and the `Send + Sync` boundary that
/// keeps the SDK's trait bound away from the store's test-only `!Sync` fields.
pub(crate) trait CredentialSource: Send + Sync {
    fn resolve(&self, service: &ServiceName) -> Resolved;
}

/// The production source: the host keychain, read under the store's own lock.
///
/// The `Mutex` is not for mutual exclusion (a resolve already takes the store's
/// file lock) but for the trait bound: it makes the source `Sync` from the
/// store being `Send`, independent of whether the test-only `Cell` field is
/// compiled in.
///
/// The backend is [`BoundedKeychainReads`] because a phase-1 resolve is exactly
/// where an unbounded platform read used to park the launcher forever while
/// holding the secret inventory's lock (#251). The store's lock wait is bounded
/// the same way, so a peer holding it cannot park a launch either (#291).
pub(crate) struct KeychainCredentialSource {
    store: Mutex<SecretStore<BoundedKeychainReads<SystemKeychain>>>,
}

impl KeychainCredentialSource {
    pub(crate) fn system() -> Result<Arc<dyn CredentialSource>> {
        #[cfg(debug_assertions)]
        if let Some(source) = test_credential_override() {
            return Ok(source);
        }
        Ok(Arc::new(Self {
            store: Mutex::new(system_store()?),
        }))
    }
}

/// Debug-only launch-credential seam for the launch tests (agent-vm #161).
///
/// When `AGENT_VM_TEST_CREDENTIAL` is set to `<service>=<value>`, that one
/// service resolves to the synthetic value and every other service is
/// [`Resolved::Missing`].
///
/// It exists so `tests/launch_boundaries.rs` and `launch_plan::tests::driven` can reach a *genuinely
/// credential-bearing* create - a durable `header_credentials` entry and
/// therefore the runtime's `__capabilities` probe - without an OS keychain
/// (Linux CI has no Secret Service, so a real key would read as `Unavailable`
/// and withhold). It is **not** a value oracle: it never reads the user's store
/// or any value an `agent-vm secret set` wrote, and it returns only the bytes
/// the test process itself supplied in its own environment. Like
/// `RecordingKeychain`, it is compiled out of release builds, so a shipped
/// binary cannot be pointed at it.
#[cfg(debug_assertions)]
fn test_credential_override() -> Option<Arc<dyn CredentialSource>> {
    let spec = std::env::var("AGENT_VM_TEST_CREDENTIAL").ok()?;
    let (service, value) = spec.split_once('=')?;
    let service = ServiceName::parse(service).ok()?;
    Some(Arc::new(TestCredentialSource {
        service,
        value: value.to_owned(),
    }))
}

#[cfg(debug_assertions)]
struct TestCredentialSource {
    service: ServiceName,
    value: String,
}

#[cfg(debug_assertions)]
impl CredentialSource for TestCredentialSource {
    fn resolve(&self, service: &ServiceName) -> Resolved {
        if *service != self.service {
            return Resolved::Missing;
        }
        match SecretValue::try_parse(self.value.as_bytes().to_vec()) {
            Ok(value) => Resolved::Value(value),
            Err(rejection) => Resolved::InvalidValue(rejection),
        }
    }
}

impl CredentialSource for KeychainCredentialSource {
    fn resolve(&self, service: &ServiceName) -> Resolved {
        match self.store.lock() {
            Ok(store) => store.resolve(service),
            // A poisoned lock is a panic in another thread, not a keychain
            // failure; from the launch's point of view the source could not be
            // read, which is the `Unavailable` class.
            Err(_) => Resolved::Unavailable(KeychainFailure::Unknown),
        }
    }
}
