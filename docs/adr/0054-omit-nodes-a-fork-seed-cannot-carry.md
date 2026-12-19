# ADR-0054: Omit nodes a fork seed cannot carry

## Status

Accepted.

## Context

Amends the copy engine of [ADR-0013](0013-add-forked-mounts.md) and [ADR-0014](0014-narrow-fork-mounts-to-directories.md). Previously, `copy_opened` opened every nested directory entry before checking `fstat` to refuse non-regular, non-directory nodes. Calling `open(2)` on a UNIX domain socket fails (`EOPNOTSUPP` on Darwin, `ENXIO` on Linux), so seeding a `:fork` of a live state tree such as `~/.pi` failed at `open` with no child path context.

## Decision

Classify special nodes before opening them, and omit rather than fail:

- **Classify before `openat`.** Use the directory walk's `statat` (or the followed target's `stat` under `:fork:follow-links`). Skip sockets, FIFOs, character devices, and block devices without calling `openat`, regardless of file permissions.
- **Write nothing and notify.** Because a fork cannot bind live endpoints or create device nodes without privileges, write nothing in their place and emit one escaped notice per omitted node (`==> Omitted <kind> <path> from the fork of <spelling>`). `CopyReport` tracks both protected host files ([ADR-0020](0020-protect-host-pi-credential-files.md)) and omitted special nodes.
- **Single re-read on racy socket opens.** If a live source creates a socket between `statat` and `openat`, `openat` fails with `EOPNOTSUPP` or `ENXIO`. Re-read the node's type once and omit it if it is now a socket. Do not loop, and do not recover on any other `open` error (`EACCES`, `EPERM`, `EMFILE`, `EIO`, `ELOOP`, `ENOENT`). Accept the narrow ambiguity where a device node becomes a socket between `openat` and the re-read rather than risking silent omission of an unreadable regular file.
- **Descriptor fallback.** If a readable FIFO or device opens under `O_NONBLOCK`, omit it when classifying its file descriptor.
- **Keep real errors fatal.** Unreadable regular files or directories, symlink cycles, over-long follow chains, non-directory fork roots, and unknown node types still fail the seed. `:exclude=REL` skips inspection silently with no omission notice.

## Consequences

- Forking live state directories containing sockets, FIFOs, or device nodes succeeds without manual `:exclude=` rules.
- Forks carry data, not endpoints: omitted nodes do not exist in the guest copy and are named on stderr.
- A fork seed remains a non-atomic walk over a changing source directory.
