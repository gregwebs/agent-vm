//! `agent-vm config approve`: record consent for this project's pinned sources.
//!
//! Two forms, one commit:
//!
//! * no `--expect` asks on this project's foreground terminal, shows the review,
//!   and commits exactly the candidates the operator was shown
//!   ([`crate::pins_cmd::review_and_commit`]);
//! * `--expect SOURCE=sha256:HEX` binds the consent to a digest, so it works
//!   without a terminal and cannot approve what a branch switch wrote after the
//!   review. Every declared `trust = false` source must be named exactly once and
//!   match its inspected digest; the decision is the Verus kernel
//!   [`expectations_hold`], and nothing is written unless it holds.
//!
//! Both forms commit through [`crate::pins_cmd::commit_reviewed`], which fences
//! on the project config revision the inspection read (#739 finding 1) and
//! re-verifies every already-approved digest under the pin store's lock instead
//! of inserting it again (#739 finding 2).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;

use anyhow::{Context as _, Result};
use vstd::prelude::*;

use crate::config::SourceSelection;
use crate::config_pins::prompt::{Reviewed, StdTerminal};
use crate::config_pins::store::PinStore;
use crate::config_pins::{ContentHash, InspectedStatus, PinInspection};
use crate::config_sources::SourceAlias;

use super::Expectation;

/// The trouble/usage status: a repeated `--expect` is a usage error, and a
/// mismatch is not "nothing to do".
const TROUBLE: i32 = 2;

verus! {

/// One declared alias's two booleans: was it inspected at all, and does the
/// inspected digest equal the expected one? The adapter fills both from
/// [`ContentHash`] comparison; the kernel only decides all-or-nothing.
pub(crate) struct ExpectRow {
    pub(crate) inspected: bool,
    pub(crate) digest_equal: bool,
}

/// Whether an `--expect` batch may be committed: every row was inspected and
/// every inspected digest is the expected one. All or nothing.
pub(crate) fn expectations_hold(rows: &[ExpectRow]) -> (ok: bool)
    ensures
        ok == forall|i: int| 0 <= i < rows@.len() ==> rows@[i].inspected && rows@[i].digest_equal,
{
    let mut ok = true;
    let mut index = 0;
    while index < rows.len()
        invariant
            index <= rows.len(),
            ok == forall|i: int|
                0 <= i < index ==> rows@[i].inspected && rows@[i].digest_equal,
        decreases rows.len() - index,
    {
        if !rows[index].inspected || !rows[index].digest_equal {
            ok = false;
        }
        index += 1;
    }
    ok
}

} // verus!

/// One reason the expectation set does not describe the project.
enum ExpectProblem {
    /// A declared `trust = false` source was not named by `--expect`.
    Missing(SourceAlias),
    /// The inspected digest is not the expected one.
    Mismatch {
        alias: SourceAlias,
        expected: ContentHash,
        actual: ContentHash,
    },
}

pub(crate) fn run(
    project: Result<crate::project::ProjectDir>,
    expect: Vec<Expectation>,
) -> Result<i32> {
    let paths = super::paths(&project, "approve")?;
    let Some(tier) = paths.project.as_ref() else {
        return no_project_config(&paths, !expect.is_empty());
    };
    // A repeated alias is a usage error, rejected before any store work: two
    // digests for one source would make "the expected digest" ambiguous.
    let mut seen = BTreeSet::new();
    for expectation in &expect {
        if !seen.insert(expectation.alias.clone()) {
            writeln!(
                std::io::stderr(),
                "config approve: the source {} is named more than once in --expect; name each source once",
                expectation.alias.as_str()
            )
            .context("writing `config approve` output")?;
            return Ok(TROUBLE);
        }
    }
    super::refuse_live_removal(tier, "approve")?;

    let aliases: BTreeSet<SourceAlias> = expect.iter().map(|item| item.alias.clone()).collect();
    let selection = if aliases.is_empty() {
        SourceSelection::All
    } else {
        SourceSelection::Aliases(aliases)
    };
    let inspection = crate::config::inspect_pinned_sources(&paths, &selection)?;
    let project_config = if inspection.project_config().as_os_str().is_empty() {
        tier.config.as_path()
    } else {
        inspection.project_config()
    };
    if !project_config.exists() {
        if expect.is_empty() {
            writeln!(
                std::io::stderr(),
                "config: no project config for this project at {}; nothing to approve",
                crate::one_line::quoted_path(project_config)
            )
            .context("writing `config approve` output")?;
            return Ok(0);
        }
        writeln!(
            std::io::stderr(),
            "config: no project config for this project at {}; the sources named by --expect are not declared, so nothing was approved",
            crate::one_line::quoted_path(project_config)
        )
        .context("writing `config approve` output")?;
        return Ok(1);
    }
    if expect.is_empty() {
        return interactive(tier, project_config, &inspection);
    }
    expected(tier, project_config, &inspection, &expect)
}

/// The interactive form: no terminal, no approval.
fn interactive(
    tier: &crate::project_config::ProjectTierPaths,
    project_config: &std::path::Path,
    inspection: &PinInspection,
) -> Result<i32> {
    if inspection.pending().is_empty() {
        writeln!(
            std::io::stderr(),
            "config: every trust = false source matches an approved version; nothing to approve"
        )
        .context("writing `config approve` output")?;
        return Ok(0);
    }
    let Some(mut terminal) = StdTerminal::detect() else {
        writeln!(
            std::io::stderr(),
            "config: {}: {} pinned source(s) need approval and there is no interactive terminal to \
             review them on; nothing was approved. Run `agent-vm config diff`, then \
             `agent-vm config approve --expect SOURCE=sha256:HEX` for each source.",
            crate::one_line::quoted_path(project_config),
            inspection.pending().len(),
        )
        .context("writing `config approve` output")?;
        return Ok(1);
    };
    let store = PinStore::new(tier.clone());
    let mut stderr = std::io::stderr();
    let decided = crate::pins_cmd::review_and_commit(
        &store,
        &inspection.batch(),
        &mut terminal,
        &mut stderr,
        crate::pins_cmd::now_ms(),
    )?;
    match crate::pins_cmd::refusal_for(project_config, &decided, inspection.pending().len()) {
        None => Ok(0),
        Some(message) => {
            writeln!(stderr, "{message}").context("writing `config approve` output")?;
            Ok(1)
        }
    }
}

/// The non-interactive form: decide the whole batch, then commit the inspected
/// pending candidates.
fn expected(
    tier: &crate::project_config::ProjectTierPaths,
    project_config: &std::path::Path,
    inspection: &PinInspection,
    expect: &[Expectation],
) -> Result<i32> {
    let expected: BTreeMap<&SourceAlias, &ContentHash> = expect
        .iter()
        .map(|item| (&item.alias, &item.digest))
        .collect();
    let mut rows = Vec::with_capacity(inspection.declared().len());
    let mut problems = Vec::new();
    // Every declared source is a row. A subset of the caller's flags can
    // therefore never satisfy the kernel: the omitted sources have no row that
    // could hold (#739 finding 5).
    for (alias, _key) in inspection.declared() {
        let wanted = expected.get(alias).copied();
        let actual = inspection.digest_of(alias);
        let row = ExpectRow {
            inspected: wanted.is_some() && actual.is_some(),
            digest_equal: match (wanted, actual) {
                (Some(wanted), Some(actual)) => wanted == actual,
                _ => false,
            },
        };
        match (wanted, actual) {
            (None, _) => problems.push(ExpectProblem::Missing(alias.clone())),
            (Some(wanted), Some(actual)) if wanted != actual => {
                problems.push(ExpectProblem::Mismatch {
                    alias: alias.clone(),
                    expected: *wanted,
                    actual: *actual,
                });
            }
            _ => {}
        }
        rows.push(row);
    }
    if !expectations_hold(&rows) {
        let mut stderr = std::io::stderr();
        for problem in &problems {
            let message = match problem {
                ExpectProblem::Missing(alias) => format!(
                    "config: {}: the trust = false source {} is not named by --expect; name every trust = false source; nothing was approved",
                    crate::one_line::quoted_path(project_config),
                    alias.as_str(),
                ),
                ExpectProblem::Mismatch {
                    alias,
                    expected,
                    actual,
                } => format!(
                    "config: {}: source {} is {actual} on disk, not {expected}; run `agent-vm config diff` and approve the digest it shows; nothing was approved",
                    crate::one_line::quoted_path(project_config),
                    alias.as_str(),
                ),
            };
            writeln!(stderr, "{message}").context("writing `config approve` output")?;
        }
        return Ok(1);
    }
    let reviewed = Reviewed {
        // Every pending candidate is expected (the sets are equal), so these are
        // exactly the digests the operator named.
        approved: inspection
            .pending()
            .iter()
            .map(|source| (source.key().clone(), source.hash))
            .collect(),
        // Already-approved digests are witnesses: the commit re-verifies them
        // under `pins.lock` and never records a second approval for them.
        witnesses: inspection
            .entries()
            .iter()
            .filter(|entry| matches!(entry.status, InspectedStatus::Approved { .. }))
            .map(|entry| (entry.key.clone(), entry.hash))
            .collect(),
    };
    let store = PinStore::new(tier.clone());
    let mut stderr = std::io::stderr();
    crate::pins_cmd::commit_reviewed(
        &store,
        &inspection.batch(),
        &reviewed,
        &mut stderr,
        crate::pins_cmd::now_ms(),
    )?;
    if reviewed.approved.is_empty() {
        writeln!(
            stderr,
            "config: every trust = false source is already approved at the expected digest; nothing was approved"
        )
        .context("writing `config approve` output")?;
    }
    Ok(0)
}

fn no_project_config(paths: &crate::config::ConfigPaths, expected: bool) -> Result<i32> {
    let project = paths
        .project
        .as_ref()
        .map(|tier| tier.config.as_path())
        .unwrap_or_else(|| std::path::Path::new(""));
    if expected {
        writeln!(
            std::io::stderr(),
            "config: no project config for this project at {}; nothing was approved",
            crate::one_line::quoted_path(project)
        )
        .context("writing `config approve` output")?;
        return Ok(1);
    }
    writeln!(
        std::io::stderr(),
        "config: no project config for this project at {}; nothing to approve",
        crate::one_line::quoted_path(project)
    )
    .context("writing `config approve` output")?;
    Ok(0)
}
