# ADR-0049: One dialect rule for a printed command

## Status

Accepted.

## Context

`agent-vm` formats shell words for two distinct executors: internal guest
`bash -c` bootstrap scripts (never pasted by humans, multi-line safe) and
human-pasteable CLI commands in hints and `doctor --reset-msb-db` output (must
stay on one line and handle arbitrary path bytes). Separate encoders previously
lived in different modules, and pasteable hints using ANSI-C `$'...'` did not
inform `dash` users that `$'...'` requires `bash` or `zsh`.

## Decision

- **Executor-based encoders in `crates/agent-vm/src/shell.rs`:**
  - `guest_script_word`: POSIX single quotes `'...'` for internal guest
    `bash -c` scripts.
  - `PastedWord::new`: ANSI-C `$'...'` for human-pasteable one-line commands
    (`bash` or `zsh`).
  - `crate::one_line`: lossy single-line formatting for human-read diagnostics
    that are never pasted.
- **Conditional `BashZsh` dialect note:** `PastedWord` tracks a private `Plain`
  or `BashZsh` dialect variant set only by the encoder. `bash_zsh_note` prints
  `"quoted for bash or zsh"` only when at least one printed word requires
  `BashZsh` encoding, keeping plain ASCII words (`app:dev`) free of extra shell
  notes.
- **Formatting boundaries:** `Display` outputs only the word so multi-line
  hints and single-line notices place the note appropriately. Each printed
  command still handles option separation (`mv --`, `--image VALUE`).

## Alternatives

- **POSIX single quotes first for pasted words, `$'...'` only for control
  bytes or invalid UTF-8:** Rejected because it splits one encoder into multiple
  paths, emits raw non-ASCII bytes, and still requires the `bash`/`zsh` note
  for special bytes.
- **Always print the shell note:** Rejected because it misdescribes plain words
  that `dash` already reads identically.
- **Never print the shell note:** Rejected because `dash` users pasting `$'...'`
  words silently pass literal `$` characters.

## Consequences

- Plain values print without shell notes, while values needing `$'...'`
  explicitly note `bash` or `zsh` quoting.
- Interactive `bash` history expansion (`!`) and Bash 3.2 escaped-apostrophe
  quirks remain documented caveats in `shell.rs`, and `guest_script_word`
  returns a `String` without compile-time separation from pasted call sites.
