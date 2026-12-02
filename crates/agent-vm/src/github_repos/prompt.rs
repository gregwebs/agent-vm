//! Interactive approval prompt for newly discovered GitHub repositories (#801).
//!
//! Reuses [`crate::config_pins::prompt::ApprovalTerminal`] so foreground-group
//! checks, input-queue flushing (`TCIFLUSH`), and single-byte line reading behave
//! identically across all host approval prompts.

use std::io::{self, Write};
use std::path::Path;

use super::RepoSlug;
use super::parse::DetectedRepo;
use crate::config_pins::prompt::{Answer, ApprovalTerminal};
use crate::one_line;

/// Maximum number of unapproved repositories rendered in a single interactive
/// prompt. Larger batches fail closed before printing or reading stdin.
pub(crate) const MAX_PROMPT_REPOS: usize = 64;

/// Result of running the interactive GitHub repository approval prompt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Approved,
    Declined,
    NoAnswer,
    TooLarge { count: usize, cap: usize },
}

/// Render pending repositories and prompt `[y/N]` on an eligible foreground terminal.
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
    writeln!(render, "  new (unapproved, {}):", pending.len())?;
    for repo in pending {
        writeln!(
            render,
            "    + {} ({})",
            repo.slug.as_str(),
            one_line::text(&repo.provenance),
        )?;
    }
    render.flush()?;

    terminal.verify_foreground()?;
    write!(render, "{}", question(pending.len()))?;
    render.flush()?;

    terminal.verify_foreground()?;
    terminal.discard_pending_input()?;
    Ok(match terminal.read_answer()? {
        Answer::Approve => Outcome::Approved,
        Answer::Decline => Outcome::Declined,
        Answer::NoAnswer => Outcome::NoAnswer,
    })
}

fn question(count: usize) -> String {
    match count {
        1 => "Approve 1 GitHub repository for this project? [y/N] ".to_owned(),
        n => format!("Approve {n} GitHub repositories for this project? [y/N] "),
    }
}
