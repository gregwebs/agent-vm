//! Interactive selector for newly discovered GitHub repositories (#962).
//!
//! Reuses [`crate::config_pins::prompt::ApprovalTerminal`] for foreground
//! checks, input-queue flushing, raw-mode key reading, and the summary
//! confirmation so fakes drive the walk in unit tests and the real terminal is
//! exercised through a PTY.

use std::io::{self, Write};
use std::path::Path;

use super::RepoSlug;
use super::parse::DetectedRepo;
use crate::config_pins::prompt::{Answer, ApprovalTerminal, Key, ask};
use crate::one_line;

/// Maximum number of undecided repositories rendered in a single interactive
/// prompt. Larger batches fail closed before printing or reading stdin.
pub(crate) const MAX_PROMPT_REPOS: usize = 64;

/// Result of running the interactive GitHub repository selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Decided {
        approved: Vec<RepoSlug>,
        declined: Vec<RepoSlug>,
    },
    /// The summary confirmation was declined.
    Cancelled,
    /// Ctrl-C, EOF, or invalid input ended the walk before confirmation.
    Aborted,
    /// The summary confirmation received no answer (EOF).
    NoAnswer,
    TooLarge {
        count: usize,
        cap: usize,
    },
}

enum Walked {
    Chosen(Vec<Option<bool>>),
    Aborted,
}

/// Render pending repositories, walk each row, then confirm the chosen sets.
pub(crate) fn run(
    project_path: &Path,
    approved: &[RepoSlug],
    pending: &[DetectedRepo],
    terminal: &mut dyn ApprovalTerminal,
    render: &mut dyn Write,
) -> io::Result<Outcome> {
    if pending.len() > MAX_PROMPT_REPOS {
        return Ok(Outcome::TooLarge {
            count: pending.len(),
            cap: MAX_PROMPT_REPOS,
        });
    }

    writeln!(
        render,
        "GitHub repositories detected for {} require host approval:",
        one_line::quoted_path(project_path),
    )?;
    if !approved.is_empty() {
        let list = approved
            .iter()
            .map(RepoSlug::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(render, "  already approved ({}): {list}", approved.len())?;
    }
    writeln!(render, "  new (undecided, {}):", pending.len())?;
    for (index, repo) in pending.iter().enumerate() {
        writeln!(
            render,
            "    [{}] + {} ({})",
            index + 1,
            repo.slug.as_str(),
            one_line::text(&repo.provenance),
        )?;
    }
    render.flush()?;

    terminal.verify_foreground()?;
    writeln!(
        render,
        "Selector: Enter approves the current row, Down declines it, Up returns to an \
         earlier row; type a/all or n/none then Enter."
    )?;
    let initial_decisions = vec![None; pending.len()];
    render_current_row(render, pending, &initial_decisions, 0, "")?;
    crate::config_gate::checkpoint(crate::config_gate::Stage::QuestionRendered)
        .map_err(io::Error::other)?;
    terminal.verify_foreground()?;
    crate::config_gate::checkpoint(crate::config_gate::Stage::InputFlush)
        .map_err(io::Error::other)?;
    terminal.discard_pending_input()?;
    crate::config_gate::checkpoint(crate::config_gate::Stage::InputDiscarded)
        .map_err(io::Error::other)?;
    terminal.enter_raw_mode()?;
    let walked = walk(pending, terminal, render);
    let restored = terminal.leave_raw_mode();
    let decisions = match (walked, restored) {
        (Err(error), Ok(())) => return Err(error),
        (Err(error), Err(restore)) => {
            return Err(io::Error::new(
                restore.kind(),
                format!("{error}; additionally failed to restore the terminal: {restore}"),
            ));
        }
        (Ok(_), Err(error)) => return Err(error),
        (Ok(Walked::Aborted), Ok(())) => return Ok(Outcome::Aborted),
        (Ok(Walked::Chosen(decisions)), Ok(())) => decisions,
    };

    let mut approved_slugs = Vec::new();
    let mut declined_slugs = Vec::new();
    for (repo, decision) in pending.iter().zip(decisions) {
        match decision {
            Some(true) => approved_slugs.push(repo.slug.clone()),
            Some(false) => declined_slugs.push(repo.slug.clone()),
            None => return Ok(Outcome::Aborted),
        }
    }

    writeln!(
        render,
        "GitHub repository decisions for {}:",
        one_line::quoted_path(project_path),
    )?;
    writeln!(render, "  approve ({}):", approved_slugs.len())?;
    for slug in &approved_slugs {
        writeln!(render, "    + {}", slug.as_str())?;
    }
    writeln!(render, "  decline ({}):", declined_slugs.len())?;
    for slug in &declined_slugs {
        writeln!(render, "    - {}", slug.as_str())?;
    }
    render.flush()?;

    Ok(
        match ask(
            terminal,
            render,
            "Record these GitHub repository decisions? [y/N] ",
        )? {
            Answer::Approve => Outcome::Decided {
                approved: approved_slugs,
                declined: declined_slugs,
            },
            Answer::Decline => Outcome::Cancelled,
            Answer::NoAnswer => Outcome::NoAnswer,
        },
    )
}

fn row_state(decision: Option<bool>) -> &'static str {
    match decision {
        Some(true) => "approved",
        Some(false) => "declined",
        None => "undecided",
    }
}

fn render_current_row(
    render: &mut dyn Write,
    pending: &[DetectedRepo],
    decisions: &[Option<bool>],
    cursor: usize,
    buffer: &str,
) -> io::Result<()> {
    if cursor < pending.len() {
        let input = if buffer.is_empty() {
            String::new()
        } else {
            format!(" input: {buffer}")
        };
        writeln!(
            render,
            "Current row {}/{}: {} [{}]{}",
            cursor + 1,
            pending.len(),
            pending[cursor].slug.as_str(),
            row_state(decisions[cursor]),
            input,
        )?;
    } else {
        writeln!(render, "All rows decided.")?;
    }
    render.flush()
}

fn walk(
    pending: &[DetectedRepo],
    terminal: &mut dyn ApprovalTerminal,
    render: &mut dyn Write,
) -> io::Result<Walked> {
    let count = pending.len();
    let mut decisions: Vec<Option<bool>> = vec![None; count];
    let mut cursor = 0_usize;
    let mut buffer = String::new();
    while cursor < count {
        let key = terminal.read_key()?;
        match key {
            Key::Abort | Key::Eof | Key::Invalid => return Ok(Walked::Aborted),
            Key::Up => {
                if !buffer.is_empty() {
                    return Ok(Walked::Aborted);
                }
                cursor = cursor.saturating_sub(1);
            }
            Key::Down => {
                if !buffer.is_empty() {
                    return Ok(Walked::Aborted);
                }
                writeln!(
                    render,
                    "Row {}/{} {}: declined",
                    cursor + 1,
                    count,
                    pending[cursor].slug.as_str(),
                )?;
                decisions[cursor] = Some(false);
                cursor += 1;
            }
            Key::Enter => {
                if buffer.is_empty() {
                    writeln!(
                        render,
                        "Row {}/{} {}: approved",
                        cursor + 1,
                        count,
                        pending[cursor].slug.as_str(),
                    )?;
                    decisions[cursor] = Some(true);
                    cursor += 1;
                } else {
                    match buffer.as_str() {
                        "a" | "all" => {
                            writeln!(render, "All rows approved.")?;
                            decisions.fill(Some(true));
                            cursor = count;
                        }
                        "n" | "none" => {
                            writeln!(render, "All rows declined.")?;
                            decisions.fill(Some(false));
                            cursor = count;
                        }
                        _ => return Ok(Walked::Aborted),
                    }
                    buffer.clear();
                }
            }
            Key::Backspace => {
                buffer.pop();
            }
            Key::Char(character) => {
                buffer.push(character.to_ascii_lowercase());
                if buffer.len() > 8 {
                    return Ok(Walked::Aborted);
                }
            }
        }
        render_current_row(render, pending, &decisions, cursor, &buffer)?;
    }
    Ok(Walked::Chosen(decisions))
}
