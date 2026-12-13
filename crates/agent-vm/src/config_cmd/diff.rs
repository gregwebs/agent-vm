//! `agent-vm config diff`: print the review of every changed pinned file.
//!
//! Read-only, offline and terminal-free. It inspects through the loader's
//! verified project read, takes the store's shared lock for the baseline the
//! manifest records now, and renders the same transcript the interactive prompt
//! shows. It never creates a store, a lock or an approval.
//!
//! # Exit status
//!
//! `0` means "no difference": every **selected** pinned file matches its
//! approved version, so no diff reaches stdout. A *clean summary* line still
//! goes to stderr (it names what was read and what was skipped), so a script
//! must read stdout for the diff and the status for the verdict, never stderr.
//! `1` means "a diff was printed", like `diff(1)`, so "has this config drifted?"
//! is scriptable. `2` is trouble: an inspection, store, size or output failure.
//! Only the three statuses exist, and the final stderr line names the changed
//! pinned files.

use std::io::Write as _;

use anyhow::{Context as _, Result};

use crate::config::SourceSelection;
use crate::config_pins::diff::{self, TooLarge};
use crate::config_pins::prompt;
use crate::config_pins::store::{DiffRequest, PinStore};
use crate::config_pins::{PinAlias, PinInspection};
use crate::project_config_writer::ProjectConfigStore;

/// The trouble status, distinct from "a diff was printed" (1) and "no
/// difference" (0), as `diff(1)` uses it.
const TROUBLE: i32 = 2;

pub(crate) fn run(
    project: Result<crate::project::ProjectDir>,
    sources: Vec<PinAlias>,
) -> Result<i32> {
    let paths = super::paths(&project, "diff")?;
    let named = !sources.is_empty();
    // L1: one *selected* pin is one key, however many times argv names it. The
    // count decides whether a clean summary may claim it read every pinned file,
    // so counting argv entries would let `config diff :dockerfile :dockerfile`
    // certify the source it never opened.
    let named_count = sources
        .iter()
        .cloned()
        .collect::<std::collections::BTreeSet<PinAlias>>()
        .len();
    let Some(tier) = paths.project.as_ref() else {
        // A named pin in a project with no config is trouble, not "nothing is
        // pinned": the user asked a question about a specific file (ADR-0087
        // R14).
        if named {
            return named_without_project(&paths, &sources);
        }
        return no_project_config(&paths);
    };
    let no_removal = ProjectConfigStore::refuse_live_removal(tier, "diff")?;
    let selection = if named {
        SourceSelection::Aliases(sources.iter().cloned().collect())
    } else {
        SourceSelection::All
    };
    let inspection =
        match crate::config::inspect_pinned_sources_fenced(&paths, &selection, no_removal) {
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
        if named {
            return named_without_project(&paths, &sources);
        }
        no_project_config(&paths)?;
        return Ok(0);
    }
    let scope = super::ReviewScope::of(named, named_count, inspection.declared().len());
    if inspection.pending().is_empty() {
        nothing_to_review(scope)?;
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
        // locked read: the same "nothing to review" as an unchanged project, and
        // the same scope, so a named diff still says it inspected only its own.
        nothing_to_review(scope)?;
        return Ok(0);
    }
    let transcript = match diff::render_review(&reviews) {
        Ok(transcript) => transcript,
        Err(oversized) => return too_large(project_config, &oversized, scope, &inspection),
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
    let aliases: Vec<String> = reviews
        .iter()
        .map(|review| review.subject.alias().to_string())
        .collect();
    // The status line is stderr so stdout stays the transcript alone and can be
    // piped without a trailing sentence in it.
    writeln!(
        std::io::stderr(),
        "config: {} pinned file(s) differ from the approved version: {}",
        aliases.len(),
        aliases.join(", ")
    )
    .context("writing `config diff` output")?;
    if scope.skipped() {
        writeln!(
            std::io::stderr(),
            "config: other pinned files were not inspected; run `agent-vm config diff` to review \
             every declared pin"
        )
        .context("writing `config diff` output")?;
    }
    Ok(1)
}

fn nothing_to_review(scope: super::ReviewScope) -> Result<()> {
    writeln!(
        std::io::stderr(),
        "config: {} {} an approved version; nothing to review",
        scope.noun(),
        scope.verb(),
    )
    .context("writing `config diff` output")?;
    if scope.skipped() {
        writeln!(
            std::io::stderr(),
            "config: other pinned files were not inspected; run `agent-vm config diff` to review \
             every declared pin"
        )
        .context("writing `config diff` output")?;
    }
    Ok(())
}

/// The refusal an oversized review prints instead of the transcript.
///
/// An unqualified diff inspected every declared pin, so it can print the whole
/// exact-set `--expect` command. A selected-only diff must not invent digests it
/// never read (ADR-0087 R15): it names its own subject and digest and sends the
/// user to the unqualified diff for the rest.
fn too_large(
    project_config: &std::path::Path,
    too_large: &TooLarge,
    scope: super::ReviewScope,
    inspection: &PinInspection,
) -> Result<i32> {
    let subject = format!(
        "{} ({})",
        too_large.subject.quoted_path(),
        too_large.subject.alias()
    );
    let advice = if scope.skipped() {
        format!(
            "Review it another way, then run `agent-vm config diff` to review and collect every \
             declared pin's digest before an exact `agent-vm config approve --expect ALIAS=sha256:HEX` \
             set; this review's own digest is `{}={}`",
            too_large.subject.alias(),
            too_large.candidate
        )
    } else {
        let expects = inspection
            .digest_inventory()
            .iter()
            .map(|(alias, hash)| format!("--expect {alias}={hash}"))
            .collect::<Vec<_>>()
            .join(" ");
        format!(
            "Review the file another way, then approve every declared pin with \
             `agent-vm config approve {expects}`"
        )
    };
    writeln!(
        std::io::stderr(),
        "config: {}: the review of {subject} is too large to show ({}); nothing was shown. {advice}",
        crate::one_line::quoted_path(project_config),
        too_large.cap.clause(),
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

/// A named pin in a project with no config is trouble: the user asked about a
/// specific pinned file, and "nothing is pinned" would be an answer about the
/// wrong question (ADR-0087 R14).
fn named_without_project(paths: &crate::config::ConfigPaths, named: &[PinAlias]) -> Result<i32> {
    let project = paths
        .project
        .as_ref()
        .map(|tier| tier.config.as_path())
        .unwrap_or_else(|| std::path::Path::new(""));
    let names = named
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(
        std::io::stderr(),
        "config: no project config for this project at {}; {names} is not a pinned file here",
        crate::one_line::quoted_path(project)
    )
    .context("writing `config diff` output")?;
    Ok(TROUBLE)
}
