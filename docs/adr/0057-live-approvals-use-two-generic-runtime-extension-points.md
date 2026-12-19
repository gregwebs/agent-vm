# ADR-0057: Live approvals use two generic runtime extension points

## Status

Accepted.

## Context

Live network approvals and revocations require observing guest egress denials and swapping a running sandbox's policy without coupling the `msb` runtime to agent-vm's allowance model or configuration stores.

## Decision

The vendored `msb` runtime exposes two generic extension points that know nothing about allowances:

1. **Refusal log out.** `msb` writes one JSONL record per egress denial and secret violation to `<MSB_HOME>/sandboxes/<name>/logs/network.log`. Each record contains facts only: destination, guest-supplied name evidence and its source, layer (`tenant` or `platform`), decision site, and policy revision. The launcher tails this file via the SDK log stream.
2. **Policy replace in.** A control operation replaces the running sandbox's entire tenant policy atomically and returns a monotonic revision. Policy readers load the latest revision per decision, and the platform floor remains unreachable through it.

agent-vm owns all policy semantics: session and project allowances, composing the full tenant policy, refusal IDs and coalescing, durable project refusal storage, interception-aware port checks ([ADR-0037](0037-hostname-egress-allowances.md)), and next-launch fallback when a runtime lacks policy replacement.

## Alternatives

- **Ask the launcher on every unmatched flow.** Rejected: puts an IPC round trip on every unmatched connection and DNS query and creates a hang failure mode.
- **Watch a policy file on disk.** Rejected: lacks an acknowledgement revision to confirm revocation.
- **Stream events over the control socket.** Rejected: control is request/response, whereas a log file reuses existing cursor and rotation code and outlives a crashed launcher.

## Consequences

- Policy replacements affect new flows only. Open connections keep the revision under which they were admitted.
- Because `msb`'s refusal log lives only as long as the sandbox, the launcher copies records into its own host-only project refusal store.
