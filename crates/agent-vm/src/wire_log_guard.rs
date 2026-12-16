//! Unconditional tracing guard for raw HTTP wire bytes.
//!
//! The `_intercept-hook` upstream transport is a locked `ureq`/`ureq-proto`
//! stack. `ureq-proto` trace-logs the exact bytes it writes (including the
//! substituted `Authorization` header), bypassing `HeaderValue::set_sensitive`.
//! The subscriber therefore drops the transport's own targets before any event
//! reaches stderr, whatever `RUST_LOG` asks for. Agent-vm's own events are
//! unaffected.

/// Whether a tracing event from `metadata` may reach the subscriber.
pub(crate) fn wire_event_allowed(metadata: &tracing::Metadata<'_>) -> bool {
    !is_transport_target(metadata.target())
}

/// The transport crates' log targets, matched by whole namespace: `ureq` and
/// `ureq::…`, `ureq_proto` and `ureq_proto::…`, not an unrelated `ureqfoo`.
fn is_transport_target(target: &str) -> bool {
    ["ureq", "ureq_proto"].iter().any(|namespace| {
        target == *namespace
            || target
                .strip_prefix(namespace)
                .is_some_and(|rest| rest.starts_with("::"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_namespaces_are_matched_exactly() {
        for target in [
            "ureq",
            "ureq::run",
            "ureq::unversioned::transport",
            "ureq_proto",
            "ureq_proto::util",
            "ureq_proto::client::sendreq",
        ] {
            assert!(is_transport_target(target), "{target}");
        }
        for target in [
            "agent_vm",
            "agent_vm::intercept_hook",
            "ureqfoo",
            "ureq_proto_extra::x",
            "my_ureq::x",
            "",
        ] {
            assert!(!is_transport_target(target), "{target}");
        }
    }
}
