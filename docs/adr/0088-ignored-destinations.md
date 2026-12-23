# ADR-0088: Ignored destinations are refused, recorded, and never announced

## Status

Accepted.

## Context

Some tools repeatedly dial hosts they do not need to function (for example, `agy` dialing `play.googleapis.com` or `www.gstatic.com`). Because every network denial normally emits the once-per-session stderr hint, triggers the interactive access prompt, and posts a macOS notification, silencing noisy tools would otherwise force operators to allow unnecessary egress.

## Decision

An **ignored destination** is an exact hostname whose eligible network denials remain refused and logged without being announced.

1. **Quiet, not hidden.** Ignored refusals emit no [ADR-0064](0064-read-only-refusal-feed.md) stderr hint, [ADR-0069](0069-in-terminal-access-prompt.md) access prompt, or [ADR-0082](0082-macos-notification-helper.md) notification, and consume none of those budgets. The refusal log still records them, and `agent-vm access` displays them marked `ignored (<source>)` while still offering allow commands.
2. **Exact hostnames and network denials only.** Ignores use the [ADR-0037](0037-hostname-egress-allowances.md) hostname grammar and match eligible DNS queries and TLS SNI names. Plain HTTP `Host` refusals, IP addresses, policy locks, credential refusals, and GitHub repository refusals cannot be ignored.
3. **Three sources: tool declarations, session ignores, and project store.**
   - **Declared (`[[tools]].ignore_egress`):** Merges through the launch closure like `network_requests`. Declaring both a request and an ignore for the same hostname in one `[[tools]]` block fails config loading.
   - **Session (`agent-vm access ignore <ID>` / `unignore <DEST>`):** Mutates in-memory session ignores under the live lock without affecting egress policy.
   - **Project (`~/.config/agent-vm/ignores.json`):** Separate fail-loud manifest store (under `ignores.lock`, keyed by canonical project path SHA-256 with a fresh 32-hex `record_id` per record) written by `access ignore --project` after launcher acceptance and removed by `access unignore`. Launches adopt project records alongside declared ignores. A damaged or unreadable store is named once, left untouched, and leaves announcements active.
4. **Ingest cutoffs and first-write visibility fence.** Each `RefusalEntry` tracks separate unignorable and ignorable attempt facts tagged with a session-global `ingest_seq`, and ignoring records a monotonic cutoff so `unignore` never replays cancelled attempts. Hints, prompt `Enter` frames, and desktop helper NDJSON posts wait for writability outside the live lock, then verify their ticket and write their first byte with `O_NONBLOCK` under the live lock (`host_stdio.rs` coordinates aliased stdout/stderr flags). Ignoring before the first byte cancels silently (promoting the next announced attempt for hints). Once the first byte commits, output is past visibility and stays intact without retraction or duplication.
5. **Allow wins per attempt.** Grants take precedence on matching ports, while ungranted ports on the same host stay refused and quiet (or announced if plain HTTP).
6. **Inspection.** `doctor` marks tool-self-requested ignores as moot. `agent-vm access ignores [--session ID]` queries protocol v5 for combined `tool`/`project`/`session` ignores (joining project sources against `ignores.json` by `(name, record_id)`) alongside TLS ports already covered by grants.
7. **Independent removal.** `unignore` attempts every requested half and reports each, because launchers never delete project records and sessions keep adopted copies until relaunch. It stops first only for an unclear request. An ended session has no session ignore left, so that half succeeds; ended (unclean) is inferred, so it fails. An unusable sessions directory also fails only the session half. A socket that does not answer is a session that is not responding, even when the refusal log does not list it. `--project` selects no session, so it accepts an unknown `--session` ID. `ignore --project` still needs acceptance first.

## Alternatives

- **Allow the noisy hostnames**: rejected because it widens sandbox network egress solely to quiet output.
- **Support suffix wildcards (`*.googleapis.com`)**: rejected because wildcard ignores over shared CDNs can mask attacker-chosen subdomain probing.
- **Store ignores inside `allowances.json`**: rejected to keep display preferences separate from persisted egress authority.

## Consequences

- Operators can suppress harmless refusal noise per tool, per session, or per project without widening network access or losing refusal-log visibility.
- Removing a row from `ignores.json` does not alter already-running sessions' adopted project copy until relaunch (reported by `access ignores` as `adopted (forgotten in store; still in force)`).
