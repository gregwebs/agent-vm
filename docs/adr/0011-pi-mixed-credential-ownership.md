# ADR-0011: Mixed credential ownership for Pi

## Status

Accepted.

## Context

Pi supports many model providers and can enroll new providers during a guest
session. Blocking guest-side logins would break Pi's normal multi-provider
workflow, while mounting host credential files into the guest would expose them
to any process running in the sandbox.

## Decision

Split credential ownership between host-imported credentials and guest-managed
Pi state:

- **Host-imported credentials use placeholders.** Credentials imported for Pi
  (`anthropic` via the Claude bridge, `openai` via the `agent-vm-codex`
  extension, and `antigravity`) stay outside guest-visible storage and are
  injected by the TLS proxy in place of request-scoped placeholders. Pi's own
  host `~/.pi/agent/auth.json` is never mounted or imported wholesale
  (Antigravity extracts only its own entry host-side).
- **Guest-created credentials remain in project state.** Credentials written
  inside the sandbox (such as via `/login` or `models.json`) persist in that
  project's `<state>/pi/agent/` directory. Because `auth.openai.com` intercepts
  refresh requests for placeholder tokens only, a guest-managed `openai-codex`
  login cannot complete or refresh (`403`) when host Codex credentials are
  provisioned. `agent-vm-codex` therefore registers a distinct provider ID
  (`agent-vm-codex`) so host and guest entries stay separate.
- **Two complementary warnings.** The mandatory image extension
  (`guest-credential-warning.js`) warns interactively inside Pi UI sessions
  (`hasUI`) about future guest logins and prints the host-import clause when
  `agent-vm-codex` is registered. On the host, `pi_credential_inspection` warns
  on every launch and in `agent-vm doctor` when existing guest state holds
  non-placeholder credentials.
- **Read-only structural inspection.** `pi_credential_inspection` reads
  `<state>/pi/agent/auth.json` and `models.json` via descriptor-anchored,
  `O_NOFOLLOW`, size-bounded reads without mutating files, executing `!command`
  values, expanding env vars, or refreshing tokens. It reports only validated
  provider IDs, closed credential kinds, and fixed field/reason labels,
  suppressing exact `agent-vm` placeholders.

## Alternatives

- **Block in-guest Pi authentication completely.** Rejected because it breaks
  Pi's multi-provider enrollment workflow.
- **Import host `~/.pi/agent/auth.json` into the sandbox.** Rejected because
  guest-readable files expose host credentials to any process in the VM.

## Consequences

- Any process in the project's guest VM can read guest-managed credentials
  stored in `<state>/pi/agent/`. A clean inspection report is advisory and never
  serves as ownership or authorization proof.
- Inspection preserves bytes, size, inode, mode, uid, gid, link count, `mtime`,
  and `ctime`. Kernel `atime` updates on read are accepted because `O_NOATIME` is
  unavailable on macOS and restoring timestamps would advance `ctime` and race
  concurrent writers.
- `agent-vm doctor` dispatches before microsandbox setup, inspecting computed
  paths and credential state offline without spawning `msb --version` or
  initializing `MSB_HOME` (except `doctor --reset-msb-db`).
