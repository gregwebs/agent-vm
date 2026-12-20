# ADR-0092: Project runtime hook opt-in and content pin

## Status

Accepted. Amends [ADR-0077](0077-pinned-config-sources.md)'s pin store schema
(v2 to v3): runtime-hook records are purpose-qualified.

## Context

`agent-vm` sources `<project>/.agent-vm.runtime.sh` inside the guest before the
program guard. Because the repository controls the working tree (and its
branches), opening that path on every launch executed unreviewed shell code in
the guest. The project configuration is host-managed ([ADR-0073](0073-host-managed-project-config.md)),
and `trust = false` sources and `dockerfile` already show how repository bytes
can be content-pinned and reviewed ([ADR-0077](0077-pinned-config-sources.md),
[ADR-0087](0087-project-config-dockerfile-pin.md)).

## Decision

1. **Two layers: host opt-in plus exact-byte pin.** Only the host-managed
   project config may set root `runtime_hook = true` (default `false`); user,
   trusted/untrusted source, and built-in tiers refuse the key. The fixed path
   `<captured project root>/.agent-vm.runtime.sh` is then read through the
   confined untrusted route walker with the final symlink refused, bounded to
   `MAX_RUNTIME_HOOK_BYTES` (16 KiB), charged to `MAX_SOURCE_BYTES_TOTAL`,
   valid UTF-8, no NUL byte, and never the project-config inode. Lexical
   collisions with any declared `[[sources]]` path or declared `dockerfile` are
   refused. Without opt-in the file is ignored with a no-follow `lstat` warning
   and no byte read.
2. **Purpose-qualified pin, schema v3.** The hook is pinned under
   `PinPurpose::RuntimeHook` and alias `:runtime-hook`; approval never shares
   with a same-path source or `:dockerfile`. New manifests are schema v3; v1/v2
   decode (v2 refuses `runtime_hook`). A v3 manifest is `Newer` to older
   binaries, which refuse reads, replacement, and `config rm` rather than
   treating it as damaged.
3. **Reviewed snapshot retention.** Approvals record the SHA-256, active
   pointer, and reviewed snapshot like sources and the Dockerfile. Changed hooks
   review against their stored baseline. Review still prints the exact hook text
   to the terminal (ADR-0077 no-redaction), with explicit warnings not to put
   secrets in the hook because the snapshot stores those bytes.
4. **Load-time enforcement.** `config::load` checks the hook through
   `ContentApprovalPolicy::check_runtime_hook` using the load's single pin-store
   observation. A pending hook returns the typed `UnapprovedSources` refusal;
   eligible foreground launches may review and approve once and reload, while
   `doctor`, `setup`, `image`, `secret`, `access`, and `config show` fail closed.
   Approving a hook activates its digest like a source; only the Dockerfile
   stays launch-only activation.
5. **Exact-byte guest materialization.** Approved bytes travel through
   `ConfigReport` → `LaunchPlan` → `AgentShellLine`. The guest writes them with
   `umask 077` and `builtin printf '%s'` to fixed
   `/tmp/.agent-vm-runtime-hook.$$`, sources that file from the project
   directory, and removes it with a pre-captured absolute `rm` path on success
   and non-zero exit. Materialization fails closed before sourcing if the temp
   path already exists, if `set -C`/writing fails, or if the created entry is
   not a regular, non-symlink file owned by the current user (noclobber alone
   does not reject a pre-existing FIFO or symlink). The temp variable is
   `readonly` and cleanup uses a fixed literal path, so a hook that changes
   `PATH` or reassigns variables cannot redirect deletion or run repository
   `bin/rm`. An `EXIT` trap installed before sourcing removes the temp file and
   emits `.agent-vm.runtime.sh failed (exit $RC)` when the shell exits during
   the hook (for example a hook `exit`, or bash 3.2 exiting under `set -e`); it
   is disarmed before the program guard/`exec` on success. Sourcing keeps the
   pre-#804 `cd && .` form, so bash 5 still ignores hook errexit exactly as
   before. The repository path is diagnostic text only. Without opt-in the
   bootstrap contains no hook block at all.
   Guest `/tmp` is a boot-time tmpfs, not a per-launch rootfs overlay; a hook
   that leaves via its own `exit` before the cleanup only leaves a mode-0600
   file for the lifetime of that boot.

## Alternatives

- **Opt-in only, no pin**: rejected because branch changes would execute
  unreviewed bytes after one opt-in.
- **Pin only, no opt-in**: rejected because projects that never use the hook
  would grow store state and fail on unrelated hook files instead of staying
  inert.
- **Keep sourcing the repository path**: rejected because a check-to-use swap
  after load could execute different bytes.
- **Use-site enforcement like the Dockerfile pin**: rejected because the hook is
  the launch bootstrap itself; load-time enforcement gives one gate, one store
  observation, and one reload, accepting that pending hooks block all project
  admin verbs and built-ins cannot prompt.
- **Digest-only hook records**: considered to avoid storing hook text, but
  hooks follow the existing source/Dockerfile snapshot review model in this
  change; warnings state that hook bytes are stored and that secrets do not
  belong in the hook.
- **Additive schema tag in v2**: rejected because older binaries would treat an
  unknown purpose as damage, which `config rm` can recover by deleting the
  manifest; `Newer` v3 protection requires a version bump.
- **Allow the hook path to equal a source or Dockerfile path**: rejected for
  consistency with ADR-0087's collision refusal.

## Consequences

- **Breaking:** `BASH_SOURCE[0]` and source diagnostics name
  `/tmp/.agent-vm-runtime-hook.<pid>` instead of the repository path; hooks
  using `dirname "${BASH_SOURCE[0]}"` to find siblings break. Sibling repository
  files remain unpinned.
- Existing hooks stop running by default and print a one-line ignore warning;
  final-component symlinks no longer work.
- Every store write by this binary writes v3, so older binaries refuse all
  pinned projects after any write, not only opted-in hook projects.
- `runtime_hook` is reserved as a mount/egress set name; no workspace version
  bump is part of this decision.

## Warnings

Review of a hook prints the exact hook text to the terminal and stores the
approved bytes in a pin snapshot. Do not place secrets in
`.agent-vm.runtime.sh`.
