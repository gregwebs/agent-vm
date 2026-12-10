# ADR-0088: Ignored destinations: refused, recorded, never announced

## Status

Proposed. Annotates [ADR-0064](0064-read-only-refusal-feed.md) (the hint),
[ADR-0069](0069-in-terminal-access-prompt.md) (the access prompt) and
[ADR-0082](0082-macos-notification-helper.md) (the notification): each surface
skips an ignored refusal. Sits beside [ADR-0065](0065-project-allowance-record.md)
and [ADR-0066](0066-live-egress-allowances-and-writer.md) without changing them.

## Context

Some tools dial hosts they do not need. Signed in and working against
`agent-vm-standard:local`, `agy` had four names refused —
`play.googleapis.com`, `aicode.googleapis.com`, `lh3.googleusercontent.com`,
`www.gstatic.com` — with no functional loss; one minute of an unauthenticated run
logged 34 DNS refusals of the first. Every refusal is announced: a hint line once
per session, the access prompt on a relayed terminal, a macOS notification. The
only way to stop the announcements was to allow the names, which widens what
the guest can reach in order to get a quieter terminal.

## Decision

An **ignored destination** is an exact hostname whose network denials are
recorded but never announced. It grants nothing.

1. **Quiet, not hidden.** No hint, prompt or notification for an ignored
   refusal, and it uses none of them up: the once-per-session hint still goes to
   the first refusal that is not ignored. The project refusal log still records
   it, and `agent-vm access` lists it marked `ignored (<source>)`, still offering
   the allow command.
2. **Exact names, network denials only.** The hostname-allowance grammar
   ([ADR-0037](0037-hostname-egress-allowances.md)), matched whether the refusal
   was seen as a DNS query or a TLS name. Addresses, policy locks, credential
   refusals and GitHub repository refusals cannot be ignored: those mean the
   agent tried to use something you have not approved.
3. **Declared on the tool.** `[[tools]] ignore_egress = [...]`, legal wherever
   `[[tools]]` is, under the existing whole-definition merge. It applies to a
   launch through the same closure that unions available tools' `network_requests`,
   so `agy`'s ignores travel with `agy`, including into a `shell` that provisions it.
4. **Or from a refusal row.** `agent-vm access ignore <ID>` ignores for this
   session, in memory and at once; `--project` also records it for every launch in
   this project. `access ignores` lists ignores with their source;
   `access unignore <DESTINATION> [--project|--session-only]` removes one. A
   declared ignore is owned by its config file and is removed there.
5. **A separate, fail-loud store.** Project ignores live in
   `~/.config/agent-vm/ignores.json`, keyed like `allowances.json` by the project
   path's SHA-256. A damaged file is not applied, is named once, and is never
   rewritten, so announcements come back and nothing is lost.
6. **Allow wins.** An ignore never refuses. When a launch's authority grants a
   name something also ignores, the name is allowed and the ignore is moot —
   normal under composition, so silent at launch, and marked `moot: allowed by
   <source>` in `doctor` and `access ignores`. One declaration that both requests
   and ignores a name contradicts itself and is refused at load.

## Considered options

- **Allow the noisy names.** Rejected: it trades a quieter terminal for a wider
  sandbox, and the tool works without them.
- **Suffix matching** (`*.googleapis.com`). Rejected for now: an ignore hides
  attempts, and a suffix over a shared CDN would hide a guest probing
  attacker-chosen subdomains — the signal the announcements exist for.
- **User-wide `[network]` ignores.** Deferred until asked for: the broadest blind
  spot, and the noise observed so far belongs to one tool.
- **Records inside `allowances.json`.** Rejected: that file is an authority store
  that refuses rather than heals, and a non-authority record there blurs the line
  between what is granted and what is merely displayed.
- **An "ignore" answer in the access prompt or the notification.** Deferred:
  catalog tools such as `agy` do not get the prompt yet (ADR-0069's slice 3b).
