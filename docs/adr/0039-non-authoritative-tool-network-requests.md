# ADR-0039: Non-authoritative tool network requests

## Status

Accepted for [#307](https://github.com/gregwebs/agent-vm/issues/307), slice 3
of [#302](https://github.com/gregwebs/agent-vm/issues/302). Follows
[ADR-0036](0036-default-deny-launch-egress.md) and
[ADR-0037](0037-hostname-egress-allowances.md); amends
[ADR-0018](0018-machine-checked-boundary-contracts.md).

**Amended in 0.8.20 by [#783](https://github.com/gregwebs/agent-vm/issues/783):
the report is deleted.** Tracing it before deleting found exactly one producer,
`ToolEgress::UnmetOnly`, built where `entry.is_authorized_egress()` was false.
That predicate is the OR, over a launch's closure, of "this definition is a
configuration file's own" (ADR-0079), so it is **false only for an all-built-in
closure**. After [ADR-0083](0083-no-compiled-in-runtime-tools.md) the only
built-in a launch can reach is the synthesized `shell` fallback: the runtime
catalog registers that one definition, and its block declares no
`network_requests`. (`default_tools()` still decodes all seven shipped templates
as `ToolOrigin::BuiltIn` for the printer, and four of them carry requests, but no
launch can launch them.) `carry_defaults` sets the same flag for that fallback as
soon as `default_tools` names a declared tool, which is the authorized case and
takes the other arm. So the unmet arm could only ever carry an **empty** set, and
the console report always rendered zero lines. Deleted with
it: the variant, `unmet()`, `RequestReport`, `RequestTier` and its `ToolOrigin`
conversion, `Plan::request_report`, the launch's report block, and the tests that
asserted its bytes. There is no successor, because a launch has no third state to
describe: a tool's requests are either declared (and granted) or absent, and
`agent-vm doctor` already shows a resolved tool's list. The report's own rules —
the 8 unmet entries, the 11-line ceiling, the 300-byte line bound, the tier
labels, the "never grant access" header — are deleted with it rather than left
describing code that is gone. The 64-entry cap, the sorted canonical set, the
port-443 default and the IP/CIDR refusal still govern parsing, and the 8-entry
budget survives as `doctor`'s bounded row. The paragraphs and amendments below
record the report as it stood before its deletion.

**Amended in 0.8.8 by [ADR-0083](0083-no-compiled-in-runtime-tools.md):** the report described below was **unreachable
from a launch**. A declared tool's requests are granted (ADR-0059, ADR-0079), and
nothing shipped is a declaration any more, so no launch had an unmet request to
report. An **image label's** requests are a different input and still print:
non-authoritative, never a grant, never a failed launch.

**Amended by [ADR-0075](0075-explicit-tool-authorization.md)**, which narrowed
this ADR's scope to the compiled-in defaults. An *authorized* tool's
`network_requests` became real egress (exact `tcp://HOST:PORT` grants), and the
unmet report was printed only for a `ToolOrigin::BuiltIn` definition. The
64-entry cap, the sorted deduplicated canonical set, the port-443 default, the
IP/CIDR refusal and the reporting budget are unchanged; the budget now bounds
only `doctor`'s row (above).

**Amended in 0.8.6 by [ADR-0079](0079-declaration-is-the-launch-authority.md):**
the narrowing now runs the other way. A `[[tools]]` declaration is the authority,
so its `network_requests` — and those of its transitive closure — are real
egress; only a `ToolOrigin::BuiltIn` contributor stays out of the grant. The
`tools` fold rejected below is now the rule for a launch, while a built-in
contributor to `default_tools` still grants nothing on its own.

## Context

A repository may describe the services its tool expects, but cannot grant
network authority. Deliberately restricted sessions must still start.

## Decision

`network_requests` is tool metadata in either config tier. Reuse the hostname
allowance parser; refuse IP/CIDR, default bare requests to port 443, and store
canonical exact names and single ports in a sorted, deduplicated set. Cap
**declared entries** at 64, before parsing. Reordering and duplicates therefore
do not cause conflicts. Existing catalog selection applies: user definitions
win wholesale, and invalid shadowed project declarations still fail.

A request is never authority on its own: since ADR-0079 a **declaration** is
what makes a tool's folded requests a grant, through
`egress_reference::expand` (ADR-0075, ADR-0018). Outside that route, a request is
metadata. What is left of this record's rendering is
[ADR-0060](0060-image-network-requests-reported-once-then-as-changes.md)'s image
report, which compares an image label's requests to the same authority, and only
that image report prints now. Its coverage is lookup-free syntactic coverage by
public or same-name grants, not connectivity:

| Authority | Covered |
|---|---|
| Internet/Public | Any request |
| Same-name hostname | Port in that allowance's effective ports |
| Numeric, LAN, host | Not matched to names |

Bare hostname allowances use the launch-wide intercepted ports; explicit ports
union for a shared name. Numeric/LAN/host combinations may make an “unmet” name
reachable, but deciding that would require a lookup. Covered names may fail
resolution, private-answer eligibility or TLS client requirements. See the
canonical operational reference in [USAGE](../../USAGE.md#tool-network-requests)
and [TLS client requirements](../../USAGE.md#tls-client-requirements).

Only validated canonical ASCII hostname/port displays reach notices. Raw
rejected entries never appear in errors; only entry positions and fixed reasons
do. No copy-pasteable grant is composed from repository strings.

## Trusted vs proved

Two Verus kernels prove count ≤ 64 and shown < 8 — the parsing cap and
`doctor`'s row budget. They prove these comparisons, not that the limits are
appropriate. Parsing composes the existing grammar
kernels unchanged; address/name classification, the 443 default and error
mapping remain trusted adapters. Coverage is a read-only query with table and
emitted-policy differential tests, not a proved boundary decision.

“Requests never authorize” is scoped to this module: the parse-and-display path
calls no resolver, socket, credential or provisioning subsystem, and a reviewed
data-flow invariant plus tested runtime-input noninterference hold it, not a
type-level proof. The one route from parsed requests to policy is ADR-0075's
declared-tool expansion, outside this module and on the launch's own authored
closure. Runtime dumps cannot establish absence of host I/O; review and the
textual tripwire address that separately.

## Rejected alternatives

- Requests as authority or implicit provider allowances: a repo would widen access.
- Folding `tools`: provisioning is not a request-report input and wildcard shells would report every tool. **Superseded in 0.8.6 by [ADR-0079](0079-declaration-is-the-launch-authority.md):** `network_requests` now fold over the same closure as every other facet, so a launch grants its closure's declared requests; a built-in member stays out of the grant.
- Resolving names to match numeric grants: requests must not trigger lookups.
- Matching SDK policy in production: keep authority typed; policy rules are the independent test oracle.
- `warning:` prefix: restricted launches are normal, not credential failures.
- Rendering covered entries or composing grant commands: repository metadata must not read as approval text.
- Declaration-order storage: reordering should not create a conflict or steer notices.
- Treating grammar as a secret filter: a short LDH-shaped token is a valid name.

## Consequences

A request is not authority on its own: missing requests never block launch, an
image label's requests stay display-only, and a declaration's folded set becomes
exact hostname allowances through ADR-0075's expansion — which is what makes TLS
interception of those names possible on that launch. Nothing here captures a
credential or provisions anything. Coverage remains syntactic and lookup-free.
Request values are publicly rendered metadata — `doctor`'s row and the image
report print them — and **must not contain secrets**; `sk-test-sensitivevalue` is
grammatical and is printed, not redacted. This is framing protection, not
credential detection.

Amendment 2026-10-12 (#328): Claude/Codex/OpenCode/Pi defaults declare scoped
baseline requests, independently of credential proxy hosts; Copilot is pending
#340. [Endpoint evidence and maintenance](../default-tool-network-requests.md)
define the version/auth conditions and exclusions. Behavior is unchanged.

## Amendment (#506): one way requests become authority

**Superseded by [ADR-0075](0075-explicit-tool-authorization.md)**: the `tool:NAME`
route below was removed in 0.8.2. Authorizing a tool with `allow_tools` now grants
its own requests on launch, and the route this amendment added no longer exists.
The amendment is kept as the record of why #506 built it and what it protected.
**Superseded again in 0.8.6 by
[ADR-0079](0079-declaration-is-the-launch-authority.md):** the declaration, not
an `allow_tools` entry, is what grants a tool's own requests.

A request still grants nothing by being declared, by being *reported*, or by
being declared in a project config. [#506](https://github.com/gregwebs/agent-vm/issues/506)
adds exactly one route by which a request becomes authority: a user-tier
`tool:NAME` **egress reference** in that user's own `allow_egress`, which grants
that tool's own requests as exact `tcp://HOST:PORT` hostname allowances
([ADR-0059](0059-user-tool-requests-as-egress-authority.md)).

- The route lives in `egress_reference.rs`, not in `network_requests.rs`: requests
  keep their own grammar (`Allowance::parse`, unchanged semantics), so a
  non-numeric `network_requests` entry such as `tool:codex` still fails with the
  same port error it always did. A *numeric* one is not a reference and never
  was: `tool:8443` is request metadata for the hostname `tool` on port 8443,
  valid before #506 and after it. Nothing here rejects `tool:` in a request.
- Expansion re-parses through the unchanged allowance grammar, so an expanded
  name is an ordinary hostname allowance and inherits this ADR's coverage,
  private-answer and TLS-client consequences unchanged.
- The report text and its grant hint were unchanged by #506. Requests still
  "never grant access" on their own; USAGE states the one exception.
- `network_requests.rs`'s data-flow tripwire is unchanged: the request path still
  reaches no resolver, socket, credential or provisioning subsystem. The
  reference path reads the *already parsed* request set from the user tier's own
  validated tools.
