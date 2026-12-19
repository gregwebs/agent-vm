# ADR-0043: Image command group and Docker-daemon import

## Status

Accepted.

## Context

Images built in a local Docker daemon are not present in `agent-vm`'s native
image cache. Because launches read only the cache and OCI registries, selecting
a daemon-only tag produced confusing registry authentication errors. Users also
need explicit, boot-free commands to build, import, pull, inspect, and set
project default images.

## Decision

- **`image` command group:** `agent-vm image` provides `pull`, `set-default`,
  `build`, `import`, `show`, and `pins`. `image` is a reserved verb, leaving
  `build` available for configured tools.
- **`image build` and `image import`:** `image build` runs Docker buildx with
  bounded options and publishes the exported archive under `--tag`.
  `image import (--docker REF [--tag REF] | --input FILE --tag REF)` imports a
  Docker daemon image or OCI/Docker-save archive (`--tag` is optional with
  `--docker` when the source parses as a mutable reference). Neither selects,
  sets a default, or boots a VM.
- **Prompt-free result approval:** `image pull`, `image build`, and
  `image import` each approve the resolved host-platform child digest of their
  named result reference in `image-pins.json` and update the active image set
  ([ADR-0068](0068-active-image-set.md)) atomically without `--yes` or prompts.
  `image set-default --image REF` writes only the project config's root `image`
  ([ADR-0067](0067-project-default-boot-image.md),
  [ADR-0078](0078-project-config-writer.md)).
- **Shared publication barrier and rollback:** `image_publish` holds the cache's
  exclusive publication barrier across `load_archive` and restores the requested
  tag's prior metadata on failure (other archive-carried aliases are published
  to cache without approval and are not rolled back). Result-reference approval
  runs after releasing the exclusive barrier so cache validation can acquire the
  shared barrier without self-deadlock.
- **Diagnostics and hints:** `build` and `import` write completion notices to
  stdout (errors and Docker output go to stderr) using `PastedWord` shell
  quoting ([ADR-0049](0049-one-dialect-rule-for-printed-commands.md)). `import`
  inspects the active selection post-publication and suggests
  `agent-vm image show` when a different image is configured. Registry failures
  on launch, `image pull`, or `setup` for mutable tags append a text-only import
  hint while preserving the original error chain.

## Alternatives

- **Auto-import from Docker daemon at launch:** Rejected because launches must
  not invoke Docker implicitly
  ([ADR-0035](0035-consume-user-owned-boot-images.md)).
- **Approve all archive-carried `RepoTags` aliases:** Rejected because an
  archive could silently authorize unrelated image references.
- **Replace registry errors with the import hint:** Rejected because operators
  need the underlying network and TLS error details.

## Consequences

- Daemon-only images become launchable immediately after `image import` without
  `image pull`.
- Pinned launches validate `repo@approved_digest` before boot and restore
  overwritten tag metadata from content receipts, failing closed if an older
  unreceipted cache entry was overwritten by an archive alias.
