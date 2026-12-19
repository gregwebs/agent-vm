# ADR-0044: Pi reaches the host's Codex login through an image-owned provider

## Status

Accepted.

## Context

`agent-vm pi` needed access to the host's ChatGPT/Codex login
(`~/.codex/auth.json`) without exposing real tokens inside the guest or
breaking guest-managed `openai-codex` logins
([ADR-0011](0011-pi-mixed-credential-ownership.md)).

Four constraints in Pi's `pi-ai` runtime shape the design:

1. `extractAccountId` base64-decodes `apiKey` as a JWT carrying
   `chatgpt_account_id` and throws on opaque placeholders.
2. `buildBaseCodexHeaders` sets `Authorization` after caller headers, preventing
   header overrides.
3. Only `transport: "sse"` routes through `options.fetch` (WebSocket bypasses
   it).
4. Replay normalization (`transform-messages`) requires `provider`, `api`, and
   `model` to match prior turns, so a custom `api` id drops encrypted reasoning
   and normalizes tool IDs. Additionally, Pi's session auto-retry matches error
   text patterns (`503`, `timeout`), so retry-like error text triggers extra
   refreshes.

## Decision

- **Provisioning through `codex`:** `pi` declares
  `tools = ["claude", "codex"]` ([ADR-0017](0017-tool-declared-provisioning.md)),
  inheriting `openai` provisioning and `CODEX_HOME=/agent-vm-state/codex`
  ([ADR-0083](0083-no-compiled-in-runtime-tools.md)) while keeping
  `credentials = []` so launches without a host Codex login still succeed.
- **Image-owned `agent-vm-codex` provider:** An image-owned Pi extension
  ([ADR-0023](0023-image-owned-pi-extension-packages.md)) checks
  `/agent-vm-state/codex/auth.json` and registers provider `agent-vm-codex`
  (separate from built-in `openai-codex`) with API id `openai-codex-responses`
  only when `tokens.access_token` (`msb-openai-placeholder-a-v2`) and
  `tokens.refresh_token` (`msb-openai-placeholder-r-v2`) match the exact
  placeholders and `tokens.account_id` is non-empty.
- **Synthetic JWT and SSE fetch wrapper:** Requests supply a non-secret
  standard-base64 JWT containing only `chatgpt_account_id`, force
  `transport: "sse"`, reject URLs whose host is not `chatgpt.com`, and rewrite
  `Authorization` to the access-token placeholder for host proxy substitution.
- **Bounded 401 refresh:** On `401`, the fetch wrapper cancels the body, POSTs
  the refresh placeholder to `auth.openai.com/oauth/token` (answered by
  `_intercept-hook`), drains the refresh body, and resends at most once on
  `2xx`. Failures cache for the stream and return a fixed, non-retryable `401`
  naming host `codex login` with no status or body text that could trigger Pi's
  session auto-retry.
- **Registry-gated advisory:** The guest warning extension appends the
  host-import notice at `session_start` inside a `try/catch` only when
  `agent-vm-codex` is registered in the model registry.

## Alternatives

- **Pass the placeholder as `apiKey` or make the placeholder a JWT:** Rejected
  because `extractAccountId` rejects non-JWTs and embedding per-user account IDs
  breaks pairwise-distinct placeholder invariants.
- **Register over built-in `openai-codex` or use a custom `api` id:** Rejected
  because overriding `openai-codex` conflates host and guest credentials, and a
  custom `api` id breaks turn replay.
- **Forward whatever token exists in `codex/auth.json`:** Rejected because
  refreshing a guest-managed single-use OpenAI refresh token would break
  in-guest `codex login`.

## Consequences

- **Shared `auth.openai.com` intercept route:** When `pi` launches with a host
  Codex login, in-guest `/login openai-codex` and guest-managed `openai-codex`
  token refreshes fail (`403`). Users use `agent-vm-codex/*` or launch without
  a host Codex login.
- **Cross-repo constant coupling:** Renaming `msb-openai-placeholder-*-v2`
  requires a coordinated `agent-vm-images` update.
- **SSE only:** WebSocket session reuse is disabled for `agent-vm-codex`.
