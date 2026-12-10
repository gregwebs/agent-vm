//! In-process pre-boot launch tests calling [`crate::launch_plan::LaunchPlan::prepare`]
//! directly over tempdirs with [`crate::launch_plan::TestImageStub`].

#[path = "../tests/support/authority_snapshot.rs"]
pub(crate) mod authority_snapshot;
#[path = "../tests/support/canary.rs"]
pub(crate) mod canary;
#[path = "../tests/support/source_pins.rs"]
pub(crate) mod source_pins;

mod allowances;
mod credentials;
mod direct_runner;
mod egress_and_resources;
mod egress_sets;
mod goldens;
mod guest_env;
mod harness;
mod mount_sets;
mod pi_provisioning;
mod provisioning_and_persist;
mod source_pins_and_scopes;
mod tier_closures;
