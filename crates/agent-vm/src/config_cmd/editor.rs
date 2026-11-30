//! Which editor `agent-vm config edit` runs, and with exactly which argv.
//!
//! # Text is not argv
//!
//! `$VISUAL`/`$EDITOR` are a **restricted argv grammar**, not a shell command.
//! This module splits the value into words itself and appends the buffer path as
//! the last argument, once. A `sh -c` splice was measured and rejected: it omitted
//! the buffer for `editor --wait # comment`, passed it twice for `"$@"`, `$1`,
//! `${@}` and `"$*"`, merged it into the previous word after a trailing backslash,
//! and turned a trailing newline into a second command. It also *refused* a real
//! editor setting, `/usr/bin/vi -c "set number | set relativenumber"`, where the
//! quoted `|` is a Vim argument rather than a pipeline.
//!
//! The grammar, and nothing beyond it:
//!
//! * words are separated by whitespace;
//! * single quotes make everything inside literal;
//! * double quotes make everything literal except a backslash escape;
//! * a backslash outside quotes escapes the next character;
//! * `$VAR`, `${…}`, `$(…)`, backticks and `~` are **literal characters**.
//!
//! A user who wants expansion, a pipeline or redirection writes a wrapper script
//! and points the variable at it. That is what every refusal here says, because
//! the alternative — a second, quieter shell contract — is exactly the surprise
//! this grammar exists to remove.
//!
//! # Why `vi` from `PATH`, and why the terminal is checked
//!
//! The fallback is `vi` found through `PATH`: `/usr/bin/vi` is not guaranteed on
//! the Linux targets this project ships to, and a hard-coded path would be a
//! second editor contract nobody documented. Because the fallback is chosen for
//! the operator, it may only be chosen when it can work: fd 0 must be a terminal,
//! that terminal must be this process group's controlling terminal, and this
//! process group must be its foreground group. `isatty(0)` alone is none of that.
//! An explicit editor may be a GUI or a headless command, so it is run and its
//! failure reported rather than pre-judged.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

use anyhow::{Result, anyhow};

/// The editor invocation, split into the program and every argument before the
/// buffer path. The buffer is appended by [`Self::argv_with`], not stored here, so
/// there is exactly one place a caller can add it.
#[cfg_attr(not(test), allow(dead_code))] // `config edit` is the caller
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EditorCommand {
    program: OsString,
    args: Vec<OsString>,
}

#[cfg_attr(not(test), allow(dead_code))] // `config edit` is the caller
impl EditorCommand {
    /// The exact argv the editor is spawned with: the parsed words, then the
    /// buffer path once.
    pub(crate) fn argv_with(&self, buffer: &OsStr) -> Vec<OsString> {
        let mut argv = Vec::with_capacity(self.args.len() + 2);
        argv.push(self.program.clone());
        argv.extend(self.args.iter().cloned());
        argv.push(buffer.to_os_string());
        argv
    }

    pub(crate) fn program(&self) -> &OsStr {
        &self.program
    }
}

/// Whether this process can hand a terminal to a full-screen editor.
#[cfg_attr(not(test), allow(dead_code))] // `config edit` is the caller
pub(crate) trait UsableTerminal {
    /// `true` only when fd 0 is a terminal **and** it is the controlling terminal
    /// of this process group **and** this process group is its foreground group.
    fn usable_foreground(&self) -> bool;
}

/// This process's own terminal.
#[allow(dead_code)] // `config edit` constructs it; the unit tests use a fake
#[derive(Debug, Clone, Copy)]
pub(crate) struct StdTerminal;

impl UsableTerminal for StdTerminal {
    fn usable_foreground(&self) -> bool {
        // SAFETY: `isatty` only inspects a descriptor this process owns.
        if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 {
            return false;
        }
        // SAFETY: `tcgetpgrp` and `getpgrp` take no pointer and only read process
        // and terminal state.
        let foreground = unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) };
        foreground != -1 && foreground == unsafe { libc::getpgrp() }
    }
}

/// Resolve `$VISUAL`, then `$EDITOR`, then `vi`.
///
/// An empty or whitespace-only value counts as unset, so `EDITOR= ` does not
/// become a command named nothing.
#[cfg_attr(not(test), allow(dead_code))] // `config edit` is the caller
pub(crate) fn editor_command(
    visual: Option<&OsStr>,
    editor: Option<&OsStr>,
    tty: Option<&dyn UsableTerminal>,
) -> Result<EditorCommand> {
    if let Some(value) = visual.filter(|value| !is_blank(value)) {
        return parse(value, Origin::Visual);
    }
    if let Some(value) = editor.filter(|value| !is_blank(value)) {
        return parse(value, Origin::Editor);
    }
    match tty {
        Some(tty) if tty.usable_foreground() => Ok(EditorCommand {
            program: OsString::from("vi"),
            args: Vec::new(),
        }),
        _ => Err(anyhow!(
            "config edit: neither $VISUAL nor $EDITOR is set and there is no terminal for vi; \
             set one of them"
        )),
    }
}

/// Which of the three possible sources an error is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Visual,
    Editor,
}

impl Origin {
    fn name(self) -> &'static str {
        match self {
            Self::Visual => "$VISUAL",
            Self::Editor => "$EDITOR",
        }
    }
}

fn is_blank(value: &OsStr) -> bool {
    value
        .as_bytes()
        .iter()
        .all(|byte| byte.is_ascii_whitespace())
}

fn parse(value: &OsStr, origin: Origin) -> Result<EditorCommand> {
    let words = split(value, origin)?;
    let mut argv = words.into_iter();
    let program = argv.next().filter(|program| !program.is_empty());
    let Some(program) = program else {
        return Err(anyhow!(
            "config edit: {}: the editor value names no command; set it to the editor's own \
             path or name",
            origin.name()
        ));
    };
    Ok(EditorCommand {
        program,
        args: argv.collect(),
    })
}

/// Split one editor value into words under the grammar in this module's docs.
fn split(value: &OsStr, origin: Origin) -> Result<Vec<OsString>> {
    let bytes = value.as_bytes();
    let mut words = Vec::new();
    let mut word: Vec<u8> = Vec::new();
    let mut in_word = false;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match byte {
            b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c => {
                if in_word {
                    words.push(OsString::from_vec(std::mem::take(&mut word)));
                    in_word = false;
                }
                index += 1;
            }
            b'\'' => {
                in_word = true;
                index += 1;
                let start = index;
                while index < bytes.len() && bytes[index] != b'\'' {
                    index += 1;
                }
                if index == bytes.len() {
                    return Err(unclosed(origin, "single"));
                }
                word.extend_from_slice(&bytes[start..index]);
                index += 1;
            }
            b'"' => {
                in_word = true;
                index += 1;
                loop {
                    if index == bytes.len() {
                        return Err(unclosed(origin, "double"));
                    }
                    match bytes[index] {
                        b'"' => {
                            index += 1;
                            break;
                        }
                        b'\\' => {
                            let Some(escaped) = bytes.get(index + 1) else {
                                return Err(dangling(origin));
                            };
                            word.push(*escaped);
                            index += 2;
                        }
                        other => {
                            word.push(other);
                            index += 1;
                        }
                    }
                }
            }
            b'\\' => {
                in_word = true;
                let Some(escaped) = bytes.get(index + 1) else {
                    return Err(dangling(origin));
                };
                word.push(*escaped);
                index += 2;
            }
            other => {
                in_word = true;
                word.push(other);
                index += 1;
            }
        }
    }
    if in_word {
        words.push(OsString::from_vec(word));
    }
    Ok(words)
}

fn unclosed(origin: Origin, kind: &str) -> anyhow::Error {
    anyhow!(
        "config edit: {}: a {kind} quote is not closed; the value is split into words with no \
         shell, so write a wrapper script for expansion, pipes or redirection",
        origin.name()
    )
}

fn dangling(origin: Origin) -> anyhow::Error {
    anyhow!(
        "config edit: {}: the value ends with a backslash; it would swallow the buffer path, so \
         write a wrapper script if that is what you meant",
        origin.name()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Term(bool);

    impl UsableTerminal for Term {
        fn usable_foreground(&self) -> bool {
            self.0
        }
    }

    fn os(value: &str) -> OsString {
        OsString::from(value)
    }

    fn argv(words: &[&str]) -> Vec<OsString> {
        words.iter().map(|word| os(word)).collect()
    }

    #[test]
    fn visual_wins_over_editor_and_each_is_parsed_separately() {
        let chosen =
            editor_command(Some(OsStr::new("vis -f")), Some(OsStr::new("ed -x")), None).unwrap();
        assert_eq!(
            chosen.argv_with(OsStr::new("/b")),
            argv(&["vis", "-f", "/b"])
        );
        assert_eq!(chosen.program(), OsStr::new("vis"));
    }

    #[test]
    fn an_empty_or_whitespace_only_value_is_unset() {
        for blank in ["", " ", " \t\n "] {
            let chosen = editor_command(Some(OsStr::new(blank)), Some(OsStr::new("ed")), None)
                .expect("the editor variable is consulted");
            assert_eq!(chosen.argv_with(OsStr::new("/b")), argv(&["ed", "/b"]));
        }
        let chosen = editor_command(None, Some(OsStr::new("  ")), Some(&Term(true)))
            .expect("a blank $EDITOR falls through to vi");
        assert_eq!(chosen.argv_with(OsStr::new("/b")), argv(&["vi", "/b"]));
    }

    #[test]
    fn the_fallback_needs_a_usable_foreground_terminal() {
        let error = editor_command(None, None, None).unwrap_err();
        assert_eq!(
            format!("{error:#}"),
            "config edit: neither $VISUAL nor $EDITOR is set and there is no terminal for vi; set \
             one of them"
        );
        let error = editor_command(None, None, Some(&Term(false))).unwrap_err();
        assert!(format!("{error:#}").contains("there is no terminal for vi"));
        assert_eq!(
            editor_command(None, None, Some(&Term(true)))
                .unwrap()
                .argv_with(OsStr::new("/tmp/x y/config.toml")),
            argv(&["vi", "/tmp/x y/config.toml"])
        );
    }

    #[test]
    fn quoted_arguments_stay_one_word() {
        // The setting the shell splice falsely refused: a quoted Vim argument
        // containing a pipeline character.
        let chosen = editor_command(
            Some(OsStr::new(
                r#"/usr/bin/vi -c "set number | set relativenumber""#,
            )),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            chosen.argv_with(OsStr::new("/b")),
            argv(&["/usr/bin/vi", "-c", "set number | set relativenumber", "/b"])
        );

        let chosen = editor_command(
            Some(OsStr::new(r#"'my editor' --profile 'work & home'"#)),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            chosen.argv_with(OsStr::new("/b")),
            argv(&["my editor", "--profile", "work & home", "/b"])
        );
    }

    #[test]
    fn backslashes_escape_one_character_inside_and_outside_quotes() {
        let chosen = editor_command(Some(OsStr::new(r#"ed a\ b "c\"d""#)), None, None).unwrap();
        assert_eq!(
            chosen.argv_with(OsStr::new("/b")),
            argv(&["ed", "a b", "c\"d", "/b"])
        );
    }

    #[test]
    fn no_expansion_of_any_kind() {
        let chosen = editor_command(
            Some(OsStr::new("ed $HOME ${X} $(date) `date` ~/bin/ed")),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            chosen.argv_with(OsStr::new("/b")),
            argv(&["ed", "$HOME", "${X}", "$(date)", "`date`", "~/bin/ed", "/b"])
        );
    }

    #[test]
    fn every_refused_shape_names_its_reason() {
        let unclosed_single = editor_command(Some(OsStr::new("ed 'x")), None, None).unwrap_err();
        assert!(
            format!("{unclosed_single:#}").contains("a single quote is not closed"),
            "{unclosed_single:#}"
        );
        let unclosed_double = editor_command(None, Some(OsStr::new(r#"ed "x"#)), None).unwrap_err();
        assert!(
            format!("{unclosed_double:#}")
                .starts_with("config edit: $EDITOR: a double quote is not closed"),
            "{unclosed_double:#}"
        );
        let dangling = editor_command(None, Some(OsStr::new("ed x\\")), None).unwrap_err();
        assert!(
            format!("{dangling:#}").contains("ends with a backslash"),
            "{dangling:#}"
        );
        let empty = editor_command(None, Some(OsStr::new("''")), None).unwrap_err();
        assert!(
            format!("{empty:#}").contains("names no command"),
            "{empty:#}"
        );
        // Every refusal that is about a shell feature says where a shell belongs.
        for error in [unclosed_single, unclosed_double, dangling] {
            assert!(format!("{error:#}").contains("wrapper script"), "{error:#}");
        }
    }

    #[test]
    fn the_buffer_is_appended_once_as_an_exact_os_string() {
        let buffer = OsStr::new("/tmp/agent-vm-config-a b$'c\";d/config.toml");
        let chosen = editor_command(
            Some(OsStr::new(r#"code --wait --reuse-window"#)),
            None,
            None,
        )
        .unwrap();
        let exact = chosen.argv_with(buffer);
        assert_eq!(
            exact,
            vec![
                os("code"),
                os("--wait"),
                os("--reuse-window"),
                buffer.to_os_string(),
            ]
        );
        assert_eq!(
            exact.iter().filter(|word| *word == buffer).count(),
            1,
            "the buffer is one argument, once"
        );
    }

    #[test]
    fn a_non_utf8_value_survives_into_argv() {
        let raw = b"ed\xff -x".to_vec();
        let chosen = editor_command(Some(OsStr::from_bytes(&raw)), None, None).unwrap();
        let exact = chosen.argv_with(OsStr::new("/b"));
        assert_eq!(exact[0].as_bytes(), b"ed\xff");
        assert_eq!(exact[1], os("-x"));
    }
}
