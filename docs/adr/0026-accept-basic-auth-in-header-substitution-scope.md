# ADR-0026: Accept Basic auth in the header substitution scope

## Status

Accepted.

## Context

Built-in credentials ([ADR-0010](0010-wire-file-backed-credential-injection.md))
register one file-backed `SecretEntry` per secret, substituted only on
allow-listed hosts over an intercepted TLS connection. Microsandbox 0.7.4
defines `SecretSubstitution` as `{ headers, query, body }` and folds
`Authorization: Basic <base64>` decoding and placeholder substitution into
`headers` (`crates/network/lib/engine/secrets/handler.rs`,
`substitute_in_header_line`). No per-secret setting enables `headers` while
refusing Basic authentication.

## Decision

Accept the folded `headers` scope for every built-in secret (`ProxySecret` and
`FileSecret`) instead of maintaining a fork patch.

Every security boundary that limits where a secret value can go stays unchanged:

- **Host scoping:** Substitution runs only on each secret's exact allow-listed
  hosts. Elsewhere a placeholder is forwarded unchanged, in any location, to a
  host in the placeholder passthrough list
  ([ADR-0093](0093-prefer-upstream-mechanisms-over-fork-patches.md)); any other
  destination triggers a `block-and-log` violation.
- **TLS identity:** Every built-in secret keeps `require_tls_identity`, so plain
  HTTP never receives a value. Passthrough still forwards the placeholder there.
- **Query and body scopes:** Both remain disabled.
- **Header fields:** Each built-in secret is substituted only in the fields its
  clients authenticate with: `Authorization`, plus `x-api-key` for
  Anthropic-protocol OpenCode providers (`kimi-for-coding`). Elsewhere the
  placeholder is forwarded unchanged. Basic decoding applies only if
  `Authorization` is listed. An empty list means every field, so each secret
  must name at least one. This matters most for GitHub: the intercept hook runs
  after substitution and strips only `Authorization` from unapproved
  repositories.
- **Refusal diagnostics:** On refusal, the engine returns `403` (`code:
  secret_policy_denied`) naming the credential env var (or `"a credential"` when
  masked), placeholder location, destination, and reason, and writes those
  value-free facts to `network.log`. `launch_credentials::injection::Plan`
  appends one remedy sentence directing the operator to run `agent-vm access` on
  the host instead of signing in inside the sandbox.

YAML-authorized credentials ([ADR-0025](0025-yaml-credential-shielding.md)) use
`ResolvedHeaderCredential` (one exact header on one exact origin) and are
unaffected.

## Alternatives

- **Carry a fork patch restoring a separate `basic_auth` flag:** Rejected. It
  keeps permanent divergence from upstream in security-critical substitution
  code without closing a boundary, because a guest could already send
  placeholders in `Authorization: Bearer` on the same hosts.
- **Disable `headers` for model providers:** Rejected. Providers authenticate
  with HTTP headers, so substitution would stop working.
- **Reject Basic auth in `agent-vm`'s intercept hook:** Rejected. Provider API
  hosts have no intercept route
  ([ADR-0010](0010-wire-file-backed-credential-injection.md)), so this would add
  interception routes only to block an equivalent encoding on the same origin.

## Consequences

- All built-in secrets in `credential_provider.rs` and
  `launch_credentials::injection` share one `headers`-only shape, restricted to
  named fields. A client that sends a placeholder in another field
  authenticates with the placeholder and is refused upstream.
- `launch_credentials::injection::tests` pins host-scoped, TLS-bound Basic
  substitution and cross-secret isolation against the vendored `SecretsHandler`.
- If upstream reintroduces a separate Basic scope later, these tests preserve
  the required host, TLS, and isolation invariants.
