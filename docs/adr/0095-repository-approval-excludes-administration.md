# ADR-0095: Repository approval excludes administration

## Status

Accepted. Narrows what an [ADR-0086](0086-host-managed-github-repo-allowlist.md)
approval grants over the GitHub REST API.

## Context

The `api.github.com` filter checked only the repository name, so an approved
repository gave the guest every REST action the host token allows: adding
collaborators, deploy keys, webhooks or runners, making the repository public,
deleting it. Some of that access outlasts the session. GraphQL mutations were
already all denied.

## Decision

Approval grants an allowlist of method and route pairs for day-to-day work
(`crates/agent-vm/src/intercept_hook/repo_routes.rs`). Everything else under the
repository gets a proxy 403. There is no opt-out; administer the repository on
the host.

## Considered options

- **Deny only the known admin routes.** Rejected: a route GitHub adds later, or
  a spelling the list misses, is granted silently. An omission from an allowlist
  denies, which is visible and fixable.
- **Allow every `GET`, filter only writes.** Rejected: secret names, deploy
  keys, webhook targets and future read routes would stay open.
- **Rely on a narrowly scoped token.** Recommended to users, but the launch uses
  whatever `gh auth token` returns, often a full-scope one.

## Consequences

- Some legitimate work now gets a 403, such as repository dispatch, deployments,
  forking, security alerts and review dismissal. Add a route when it proves to be
  ordinary work.
- Issue links name the other issue by global ID in the body, so a link can reach
  an unapproved repository and expose that issue through reads on the approved
  one. Writes to dependencies (`blocked_by`) and related issues (`relates_to`)
  are therefore denied, even between approved repositories. Sub-issue writes stay
  open: GitHub documents that a sub-issue must have the same repository owner.
- This limits routes, not the token. An admin token can still merge or push past
  branch protection where GitHub lets admins bypass it, and `contents` or git
  writes can change workflows that run with repository secrets.
