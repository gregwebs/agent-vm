# ADR-0051: The reset undo refuses a recreated db

## Status

Accepted.

## Context

`doctor --reset-msb-db` moves `msb-home/db` to a backup path and prints a shell
command to restore it. If a launch runs before the undo command is executed,
`agent-vm` recreates `db/`. A bare `mv -- <backup> <db>` then exits `0` and
moves the backup directory inside the recreated `db/` instead of restoring the
original database.

## Decision

- **Guarded one-line POSIX command:** Print a single-line POSIX
  `if`/`then`/`else`/`fi` compound command rather than a bare `mv`.
- **Existence guard (`-e <db>`):** When `<db>` exists (even as an empty
  directory), pass `<db>` and `<backup>` as `%s` arguments to `printf` on
  stderr (never inside the format string) and return nonzero via `false` (never
  `exit`, which would close an interactive shell) without moving any files.
- **Restore path (`else`):** When `<db>` is absent, run
  `mv -- <backup> <db>`.
- **Word encoding:** Both operands use `PastedWord`
  ([ADR-0049](0049-one-dialect-rule-for-printed-commands.md)), so plain paths
  work in any POSIX `sh`, `bash`, or `zsh`, while special bytes trigger the
  `bash`/`zsh` note.

## Alternatives

- **`mv -n`:** Rejected because `mv -n` exits `0` on a no-op and behaves
  inconsistently across implementations when targeting an existing directory.
- **Restore to a distinct name:** Rejected because leaving two databases forces
  the operator to decide which one launches read.
- **Check inside `agent-vm`:** Rejected because the undo command executes later
  in the user's shell after `agent-vm` has exited.

## Consequences

- Restoring before a subsequent launch behaves unchanged, while restoring after
  a recreated database fails loudly with nonzero status and leaves both
  databases untouched.
- `config_doctor::the_undo_refuses_once_the_db_exists_again` executes the
  printed command against a recreated database to verify nonzero exit and
  preserved state.
