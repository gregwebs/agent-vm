# AGENTS.md — conventions for coding agents working on this repo

If AGENTS.local.md exists, read and follow it.

# Important Documentation

* README.md is a starting point
* Discover additional applicable standards documents when they apply such as `CONTRIBUTING.md` and `CODING_STANDARDS.md`.

# Writing style

When writing something intended for human consumption, (comment, commit message, reply to prompt):
* Pick every word meticulously to reduce the volume of output. Less is more.
* Things must still be explained well. Try this approach: get to the point first and then add addtiional detail.

## Versioning

Never bump the workspace version in a pull request; it causes merge conflicts.
The bump happens on `main` at release time. See
[CONTRIBUTING.md](CONTRIBUTING.md#release--version-bump).

## Submodules

See [CONTRIBUTING.md](CONTRIBUTING.md#submodule-merges) for
working with submodules.
You will need to init them when using a new git worktree.


## Agent skills

### Issue tracker

Issues are tracked in GitHub Issues. See `docs/agents/issue-tracker.md`.

### Triage labels

Triage uses the five default canonical labels. See `docs/agents/triage-labels.md`.

### Domain docs

This repository uses a single-context domain-doc layout. See `docs/agents/domain.md`.

## Repo specific skills

Use /verus for writing proofs of properties of important functions.
