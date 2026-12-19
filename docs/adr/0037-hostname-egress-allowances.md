# ADR-0037: Hostname egress allowances

## Status

Accepted.

## Context

Numeric IP and CIDR grants ([ADR-0036](0036-default-deny-launch-egress.md))
cannot cleanly authorize single API hostnames without widening to broad address
ranges. The microsandbox runtime supports `Domain` allow rules on
TLS-intercepted ports by requiring ClientHello SNI to match the rule name and a
DNS-cache binding to tie the dialed IP to that name, then terminating and
re-originating TLS with certificate verification. `agent-vm` adopts hostname
allowances onto this mechanism without a runtime patch.

## Decision

- **TLS on intercepted ports only:** Each hostname allowance emits a
  `Domain(name)` allow rule with `protocols = [Tcp]` and the launch's
  intercepted ports (`{443}` unioned with every `PORT` from `tcp://HOST:PORT` or
  `HOST:PORT`). Plain HTTP and UDP hostname rules are refused.
- **Policy ordering:** `Domain` rules are placed after all numeric and group
  rules with no deny rules, so first-match evaluation acts as an OR and
  hostnames never veto numeric permissions.
- **Grammar:** Allowances accept `HOST`, `tcp://HOST`, `tcp://HOST:PORT`, and
  `HOST:PORT`. Hostnames are ASCII, normalized to lowercase with at most one
  trailing dot stripped, composed of valid LDH labels with a non-numeric final
  label. Wildcards, leading dots, userinfo, paths, queries, fragments, brackets,
  non-ASCII, and `host.microsandbox.internal` are refused. Single-label names
  match literally without search-domain expansion.
- **Enforced invariants:**
  1. `tls.enabled = true` whenever any hostname rule exists.
  2. Every `Domain` rule sets a non-empty `ports` list equal to
     `tls.intercepted_ports` (an empty list would authorize `CacheOnly` opaque
     flows on non-intercepted ports).
  3. Every `Domain` rule sets `protocols = [Tcp]` (prevents `CacheOnly` UDP
     authorization).
  4. Ports `53` and `853` are refused so TLS interception cannot hijack
     DNS-over-TCP or DoT.
  5. `udp://HOST` and `host.microsandbox.internal` are refused.
  6. Hostname launches refuse before boot when an ambient host HTTP proxy
     connector would be selected (`NO_PROXY=*` exempt, while per-name `NO_PROXY`
     entries do not lift the refusal) because the proxy resolves CONNECT names
     itself and bypasses the checked DNS-cache IP.
- **DNS and private answers:** `Domain` rules authorize their own DNS lookups
  without `allow_dns()`, and never admit private or reserved answers on their
  own (private answers require `--allow-lan` or a port-less local numeric rule).
- **Verus contracts:** Three kernels (`dns_name::ldh_host_bytes`,
  `egress_hostname::egress_hostname_bytes`, `hostname_scope`) and shared
  `egress_grammar` kernels verify syntax, precedence, and port preservation
  ([ADR-0018](0018-machine-checked-boundary-contracts.md)).

## Alternatives

- **Plain-HTTP or UDP hostname rules:** Rejected. Neither provides verifiable
  hostname evidence, and strict mode denies opaque HTTP bytes.
- **`Domain` rules on all ports or without `Tcp`:** Rejected. `CacheOnly` would
  authorize opaque TCP or UDP flows on a DNS cache hit alone.
- **Wildcard/suffix rules or requiring at least two labels:** Rejected. Exact
  names avoid single-label suffix restrictions and support internal single-label
  hosts.
- **Allow ambient host HTTP proxies or mirror per-name `NO_PROXY`:** Rejected.
  Proxy resolution breaks the checked-vs-dialed IP guarantee, and mirroring
  `NO_PROXY` suffix matching creates drift.

## Consequences

- **Global per-port interception:** Adding `tcp://host:PORT` adds `PORT` to
  `tls.intercepted_ports` for every destination on that launch, installing the
  sandbox CA in the guest trust store and making those ports TLS-only globally.
  Credential-only ports never widen hostname rules.
- **Plain-text framing on numeric flows:** When any `Domain` rule exists, the
  runtime sets `enforce_http_authority`, which parses printable non-TLS first
  flights on non-intercepted ports as HTTP/1 heads and blocks missing/multiple
  `Host` headers or non-HTTP/1 lines (plain-text protocols such as SMTP, IMAP, or
  Redis can be blocked).
- **Cache TTL and private answers:** DNS cache bindings expire over long
  sessions, and a hostname resolving to a private IP requires `--allow-lan` or a
  port-less local numeric allowance (such as a port-less `udp://CIDR` for
  name-isolated TCP).
- **Trusted boundary:** `observe_host_proxy`, `DomainName::from_str`,
  `InterceptedPorts` assembly, and runtime packet enforcement remain outside
  Verus proofs.
