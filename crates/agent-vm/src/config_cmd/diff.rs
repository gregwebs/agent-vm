//! `agent-vm config diff`: print the review of every changed pinned source.
//!
//! Read-only, offline and terminal-free. It inspects through the loader's
//! verified project read, takes the store's shared lock for the baseline the
//! manifest records now, and renders the same transcript the interactive prompt
//! shows. It never creates a store, a lock or an approval.
//!
//! # Exit status
//!
//! `0` means "no difference": every `trust = false` source matches its approved
//! version and nothing was printed. `1` means "a diff was printed", like
//! `diff(1)`, so "has this config drifted?" is scriptable. `2` is trouble: an
//! inspection, store, size or output failure. Only the three statuses exist, and
//! the final stderr line names the changed sources.

use std::io::Write as _;

use anyhow::{Context as _, Result};

use crate::config::SourceSelection;
use crate::config_pins::diff::{self, TooLarge};
use crate::config_pins::prompt;
use crate::config_pins::store::{DiffRequest, PinStore};
use crate::config_sources::SourceAlias;

/// The trouble status, distinct from "a diff was printed" (1) and "no
/// difference" (0), as `diff(1)` uses it.
const TROUBLE: i32 = 2;

pub(crate) fn run(
    project: Result<crate::project::ProjectDir>,
    sources: Vec<SourceAlias>,
) -> Result<i32> {
    let paths = super::paths(&project, "diff")?;
    let Some(tier) = paths.project.as_ref() else {
        return no_project_config(&paths);
    };
    super::refuse_live_removal(tier, "diff")?;
    let selection = if sources.is_empty() {
        SourceSelection::All
    } else {
        SourceSelection::Aliases(sources.into_iter().collect())
    };
    let inspection = match crate::config::inspect_pinned_sources(&paths, &selection) {
        Ok(inspection) => inspection,
        Err(error) => {
            eprintln!("error: {error:#}");
            return Ok(TROUBLE);
        }
    };
    let project_config = if inspection.project_config().as_os_str().is_empty() {
        tier.config.as_path()
    } else {
        inspection.project_config()
    };
    if !project_config.exists() {
        writeln!(
            std::io::stderr(),
            "config: no project config for this project at {}; nothing is pinned",
            crate::one_line::quoted_path(project_config)
        )
        .context("writing `config diff` output")?;
        return Ok(0);
    }
    if inspection.pending().is_empty() {
        nothing_to_review()?;
        return Ok(0);
    }
    let Some(observed) = inspection.observed() else {
        eprintln!(
            "error: config: {}: the pinned source store was not inspected; nothing was shown",
            crate::one_line::quoted_path(project_config)
        );
        return Ok(TROUBLE);
    };
    let store = PinStore::new(tier.clone());
    let requests: Vec<DiffRequest<'_>> = inspection
        .pending()
        .iter()
        .map(|source| DiffRequest {
            key: source.key(),
            candidate: source.candidate(),
        })
        .collect();
    let state = match store.read_for_diff(&observed, &requests) {
        Ok(state) => state,
        Err(problem) => {
            eprintln!(
                "error: config: {}: {}",
                crate::one_line::quoted_path(project_config),
                problem.line()
            );
            return Ok(TROUBLE);
        }
    };
    let (reviews, _witnesses) = prompt::reviews(inspection.pending(), &state);
    if reviews.is_empty() {
        // Every candidate was approved by a peer between the inspection and the
        // locked read: the same "nothing to review" as an unchanged project.
        nothing_to_review()?;
        return Ok(0);
    }
    let transcript = match diff::render_review(&reviews) {
        Ok(transcript) => transcript,
        Err(oversized) => return too_large(project_config, &oversized),
    };
    let mut stdout = std::io::stdout().lock();
    if let Err(error) = stdout
        .write_all(transcript.as_bytes())
        .and_then(|()| stdout.flush())
    {
        eprintln!(
            "error: config: {}: the review could not be written ({error}); nothing was shown in full",
            crate::one_line::quoted_path(project_config)
        );
        return Ok(TROUBLE);
    }
    let aliases: Vec<&str> = reviews.iter().map(|review| review.alias.as_str()).collect();
    // The status line is stderr so stdout stays the transcript alone and can be
    // piped without a trailing sentence in it.
    writeln!(
        std::io::stderr(),
        "config: {} pinned source(s) differ from the approved version: {}",
        aliases.len(),
        aliases.join(", ")
    )
    .context("writing `config diff` output")?;
    Ok(1)
}

fn nothing_to_review() -> Result<()> {
    writeln!(
        std::io::stderr(),
        "config: every trust = false source matches an approved version; nothing to review"
    )
    .context("writing `config diff` output")
}

fn too_large(project_config: &std::path::Path, too_large: &TooLarge) -> Result<i32> {
    writeln!(
        std::io::stderr(),
        "config: {}: the review of {} is too large to show ({}); review the file another way, then approve it with `agent-vm config approve --expect SOURCE={}`",
        crate::one_line::quoted_path(project_config),
        crate::one_line::quoted_path(too_large.key.as_path()),
        too_large.cap.clause(),
        too_large.candidate,
    )
    .context("writing `config diff` output")?;
    Ok(TROUBLE)
}

fn no_project_config(paths: &crate::config::ConfigPaths) -> Result<i32> {
    let project = paths
        .project
        .as_ref()
        .map(|tier| tier.config.as_path())
        .unwrap_or_else(|| std::path::Path::new(""));
    writeln!(
        std::io::stderr(),
        "config: no project config for this project at {}; nothing is pinned",
        crate::one_line::quoted_path(project)
    )
    .context("writing `config diff` output")?;
    Ok(0)
}
