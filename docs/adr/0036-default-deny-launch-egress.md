# ADR-0036: Default-deny launch egress

## Status

Accepted. Amended by [ADR-0092](0092-remove-project-runtime-hook.md).

## Context

Previously, tool launches granted ambient public internet egress by default.
Under default-deny egress, a sandboxed tool should reach only destinations
explicitly authorized by CLI flags, verified configuration, declared tool
requests, or saved project allowances.

## Decision

- **Explicit base policy:** Every tool and direct launch builds a
  `NetworkPolicy` starting from default egress `Deny` and ingress `Allow`
  (required for `--publish` ports). `NetworkPolicy::from_profiles` is not used
  because it bundles DNS with LAN, and `NetworkPolicy::none()` is not used
  because it denies ingress.
- **Rule ordering and groups:** Allow-only numeric rules precede independent
  group rules: `--allow-internet-egress` grants `Public` plus gateway DNS,
  `--allow-lan` grants `Private`, and `--allow-host` grants the sandbox gateway
  (including host-resolver queries). LAN and host grants never imply `Public`,
  and publishing ports never grants egress.
- **Credential overlay invariance:** Credential injection
  ([ADR-0010](0010-wire-file-backed-credential-injection.md),
  [ADR-0025](0025-yaml-credential-shielding.md)) authorizes substitution only
  and must preserve the base egress policy unchanged.
- **Numeric grammar:** `--allow-egress` and persisted rules accept IPv4/IPv6
  addresses and CIDRs with optional `tcp://` or `udp://` scheme and optional
  port `1..=65535` (CIDR-plus-port and IPv6-plus-port require brackets). CIDR
  host bits are masked and eligible IPv4-mapped IPv6 addresses are normalized.
- **Shared launch scope:** All guest processes, MCP servers, and runtime hooks
  share the launch policy. `setup`'s optional verification guest remains outside
  this policy builder.
- **Verus contracts:** Pure kernels in `egress_grammar` and `egress_policy`
  prove scheme/offset correspondence, target layout, error precedence, decimal
  port parsing, and independent group decisions
  ([ADR-0018](0018-machine-checked-boundary-contracts.md)).

## Alternatives

- **Keep `Public` egress with an opt-out flag:** Rejected. Ambient internet
  access defeats default-deny.
- **Use `NetworkPolicy::from_profiles`:** Rejected. LAN access would implicitly
  authorize DNS.
- **Emit `deny_dns()` with `--allow-host`:** Rejected. It is unreachable behind
  the port-less `Group(Host)` rule and introduces order-dependent deny rules.
- **Emit `allow_dns()` for numeric allowances:** Rejected. It opens DNS query
  exfiltration unrelated to numeric connection scope.

## Consequences

- Launches have no egress or DNS authority unless explicitly granted by CLI
  flags, verified `[network]` config
  ([ADR-0040](0040-persisted-user-network-authority.md)), declared tool
  `network_requests`, `set:` closures, or project `allowances.json`
  ([ADR-0065](0065-project-allowance-record.md)).
- **DNS behavior:** `--allow-host` permits host-resolver queries even without
  `Public` access. Numeric-only and LAN-only grants do not authorize port-53 DNS
  (queries return NXDOMAIN when the forwarder initializes, or time out if host
  DNS config fails to load). Public DNS retains private-answer rebind protection
  unless `--allow-lan` or a port-less local numeric rule (including port-less
  `tcp://` or `udp://` rules) admits the answer.
- **Broad numeric CIDRs:** Covering ranges such as `0.0.0.0/0`,
  `100.64.0.0/10`, `fd00::/8`, or `169.254.0.0/16` reach host loopback or
  link-local metadata endpoints subject to their transport and port filters.
- **Proof boundary:** Verus proofs and boot-free tests certify policy assembly,
  while runtime enforcement relies on the microsandbox VMM and network engine.
