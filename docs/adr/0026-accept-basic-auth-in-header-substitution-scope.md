# ADR-0026: Accept Basic auth in the header substitution scope

## Status

Accepted.

## Context

Built-in credentials ([ADR-0010](0010-wire-file-backed-credential-injection.md))
register one file-backed `SecretEntry` per secret. Each entry can be
substituted only on its exact allow-listed hosts, and only over an intercepted
TLS connection. Under microsandbox 0.6.x an entry had separate scopes for
`headers` and `basic_auth`. The second scope decodes an
`Authorization: Basic <base64>` value, replaces the placeholder inside
`user:password`, and re-encodes it. agent-vm turned `basic_auth` on only for
the GitHub token, because git's credential helper sends it that way. The model
providers (Anthropic, OpenAI, OpenCode's static keys, Copilot) had it off.

microsandbox 0.7.4 (the `gregwebs/microsandbox` sync onto upstream v0.7.4)
removes the separate flag. Its `SecretSubstitution` is `{ headers, query, body }`,
and `headers` now covers a decoded Basic value as well as a plain header
(`crates/network/lib/engine/secrets/handler.rs`, `substitute_in_header_line`).
No per-secret setting keeps header substitution while refusing Basic.

## Decision

Accept the folded scope. agent-vm drops its per-secret `basic_auth` field and
gives every built-in secret `headers` only, as before. As a result, a provider
placeholder inside a Basic `Authorization` value is now substituted on that
provider's own hosts. Under 0.6.x it was left in place. Everything that bounds
where a value can go stays the same:

- **Hosts.** Substitution is still limited to the secret's exact hosts. On any
  other host every scope is off, and a placeholder anywhere in the request
  (including base64 inside Basic) is a `block-and-log` violation. That includes
  another built-in secret's host.
- **TLS identity.** Every built-in secret keeps `require_tls_identity`. A plain
  connection to an allowed host still refuses the placeholder.
- **Query and body.** Both stay off.

_Amended by [#562](https://github.com/gregwebs/agent-vm/issues/562)._ The fork
engine now refuses a placeholder only in a header or body location its secret
substitutes in, and always in the query string, the URL path and streams that
are not HTTP. This narrows two bullets above. **Hosts:** on a foreign host a
built-in placeholder in a header (including base64 inside Basic), query string
or path is still a `block-and-log` violation, but in a request body it is
forwarded unchanged. **TLS identity:** a plain connection to an allowed host
still refuses a header, query or path placeholder, but forwards one in a
request body. Pinned by
`body_placeholder_is_forwarded_to_any_host_without_its_value`.

A later fork change (gregwebs/microsandbox#117) makes a credential refusal
explain itself. Its `403` (`code: secret_policy_denied`) states which credential
was refused — its environment variable, or "a credential" when that name would
itself carry a placeholder — where the placeholder was sent, the destination and
the reason: the engine's facts. The same value-free fields reach `network.log`.
agent-vm then appends one remedy sentence verbatim, for every reason: signing in
again inside the sandbox will not fix it, so run `agent-vm access` outside the
sandbox. agent-vm supplies that sentence once, in `credential_injection::Plan`
(#872: `launch_credentials::injection::Plan`); the engine owns the facts. agent-vm's sentence is pinned by
`the_credential_policy_remedy_reaches_the_launch_config` and the launch goldens,
the facts by the engine's `crates/network/tests/secret_deny_response.rs`.

The widening therefore adds no new destination for a value. A guest could
already put the placeholder in any header, including `Authorization: Bearer`,
on these same hosts and have it substituted. Basic encoding is just another way
to reach the same header on the same origin.

YAML-authorized credentials ([ADR-0025](0025-yaml-credential-shielding.md)) are
not affected. They are `ResolvedHeaderCredential`s written into one exact header
on one exact origin, a separate engine path from `SecretEntry` substitution.

### Pinned by

`launch_credentials::injection::tests` (historically `credential_injection::tests`):

- `basic_auth_placeholder_is_substituted_only_on_the_secrets_own_hosts` runs
  every secret from agent-vm's real `Plan` through the vendored
  `SecretsHandler`. It checks that Basic substitution happens on each allowed
  host, is refused over plain HTTP, and is blocked on a foreign host.
- `basic_auth_placeholder_is_blocked_on_another_secrets_host` checks that one
  secret's host never releases another secret's value.

## Alternatives considered

- **Carry a fork patch that restores `basic_auth`.** Rejected. It keeps a
  permanent divergence from upstream in the security-critical substitution
  code, to protect a narrowing that is not a leakage boundary.
- **Turn off `headers` for the providers.** Rejected. Providers authenticate
  with a header, so substitution would stop working entirely.
- **Refuse Basic in agent-vm's intercept hook for provider hosts.** Rejected
  for now. The hook currently routes only OAuth token endpoints and GitHub; the
  provider API hosts and OpenCode's static-key hosts have no route
  ([ADR-0010](0010-wire-file-backed-credential-injection.md)). This option
  would add a route on every provider host just to police an encoding that
  exposes nothing new. Revisit if a provider host ever treats Basic
  credentials differently from its bearer.

## Consequences

- One flag fewer in the credential tables (`credential_provider.rs`'s
  `ProxySecret`, `launch_credentials::injection`'s `FileSecret`, historically
  `credential_injection.rs`). The GitHub secret now has the same shape as every
  other secret.
- If upstream ever brings back a separate Basic scope, re-evaluate this
  decision. The tests above state the property to keep: host-scoped and
  TLS-bound, with no cross-secret release.
