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
use crate::config_pins::{ContentHash, InspectedStatus, PinAlias, PinInspection};
use crate::project_config_writer::ProjectConfigStore;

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
    /// A declared pinned file was not named by `--expect`.
    Missing(PinAlias),
    /// The alias was named but its pin was never inspected — an unreadable or
    /// absent store, never a digest mismatch.
    Uninspected(PinAlias),
    /// The inspected digest is not the expected one.
    Mismatch {
        alias: PinAlias,
        expected: ContentHash,
        actual: ContentHash,
    },
}

pub(crate) fn run(
    project: Result<crate::project::ProjectDir>,
    expect: Vec<Expectation>,
) -> Result<i32> {
    let paths = super::paths(&project, "approve")?;
    // A named alias is echoed by every diagnostic below, including the ones for a
    // project with no config at all (L5).
    let names = expected_names(&expect);
    let Some(tier) = paths.project.as_ref() else {
        return no_project_config(&paths, &names);
    };
    // A repeated alias is a usage error, rejected before any store work: two
    // digests for one source would make "the expected digest" ambiguous.
    let mut seen = BTreeSet::new();
    for expectation in &expect {
        if !seen.insert(expectation.alias.clone()) {
            writeln!(
                std::io::stderr(),
                "config approve: {} is named more than once in --expect; name each pinned file once",
                expectation.alias
            )
            .context("writing `config approve` output")?;
            return Ok(TROUBLE);
        }
    }
    let no_removal = ProjectConfigStore::refuse_live_removal(tier, "approve")?;

    let aliases: BTreeSet<PinAlias> = expect.iter().map(|item| item.alias.clone()).collect();
    let named = !aliases.is_empty();
    let selection = if named {
        SourceSelection::Aliases(aliases)
    } else {
        SourceSelection::All
    };
    let inspection = crate::config::inspect_pinned_sources_fenced(&paths, &selection, no_removal)?;
    let project_config = if inspection.project_config().as_os_str().is_empty() {
        tier.config.as_path()
    } else {
        inspection.project_config()
    };
    if !project_config.exists() {
        return no_project_config_path(project_config, &names);
    }
    let scope = super::ReviewScope::of(named, expect.len(), inspection.declared().len());
    if expect.is_empty() {
        return interactive(tier, project_config, &inspection, scope);
    }
    expected(tier, project_config, &inspection, &expect)
}

/// The interactive form: no terminal, no approval.
fn interactive(
    tier: &crate::project_config::ProjectTierPaths,
    project_config: &std::path::Path,
    inspection: &PinInspection,
    scope: super::ReviewScope,
) -> Result<i32> {
    if inspection.pending().is_empty() {
        writeln!(
            std::io::stderr(),
            "config: {} {} an approved version; nothing to approve",
            scope.noun(),
            scope.verb()
        )
        .context("writing `config approve` output")?;
        if scope.skipped() {
            writeln!(
                std::io::stderr(),
                "config: other pinned files were not inspected; run `agent-vm config diff` to \
                 review every declared pin"
            )
            .context("writing `config approve` output")?;
        }
        return Ok(0);
    }
    let Some(mut terminal) = StdTerminal::detect() else {
        writeln!(
            std::io::stderr(),
            "config: {}: {} pinned file(s) need approval and there is no interactive terminal to \
             review them on; nothing was approved. Run `agent-vm config diff`, then \
             `agent-vm config approve --expect ALIAS=sha256:HEX` for each pinned file.",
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
    match crate::pins_cmd::refusal_for(project_config, &decided, inspection.pending()) {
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
    let expected: BTreeMap<PinAlias, &ContentHash> = expect
        .iter()
        .map(|item| (item.alias.clone(), &item.digest))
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
            // Named, but nothing was inspected for it: the expectation names a
            // digest no read produced. Reported rather than silently failing the
            // all-or-nothing kernel (L5).
            (Some(_), None) => problems.push(ExpectProblem::Uninspected(alias.clone())),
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
            writeln!(stderr, "{}", expect_problem(problem, project_config))
                .context("writing `config approve` output")?;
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
            "config: every pinned file is already approved at the expected digest; nothing was \
             approved"
        )
        .context("writing `config approve` output")?;
    }
    Ok(0)
}

/// The sentence one disagreement with `--expect` prints. One function, so the
/// kernel's four outcomes cannot print text nobody exercises: each names the
/// alias that failed (L5).
fn expect_problem(problem: &ExpectProblem, project_config: &std::path::Path) -> String {
    match problem {
        ExpectProblem::Missing(PinAlias::Dockerfile) => format!(
            "config: {}: the project dockerfile (:dockerfile) is not named by --expect; name every \
             pinned file, :dockerfile included; nothing was approved",
            crate::one_line::quoted_path(project_config),
        ),
        ExpectProblem::Missing(alias) => format!(
            "config: {}: the trust = false source {alias} is not named by --expect; name every \
             pinned file; nothing was approved",
            crate::one_line::quoted_path(project_config),
        ),
        ExpectProblem::Uninspected(PinAlias::Dockerfile) => format!(
            "config: {}: the project dockerfile (:dockerfile) was named by --expect but its pin \
             was not inspected; nothing was approved",
            crate::one_line::quoted_path(project_config),
        ),
        ExpectProblem::Uninspected(alias) => format!(
            "config: {}: source {alias} was named by --expect but its pin was not inspected; \
             nothing was approved",
            crate::one_line::quoted_path(project_config),
        ),
        ExpectProblem::Mismatch {
            alias: PinAlias::Dockerfile,
            expected,
            actual,
        } => format!(
            "config: {}: the project dockerfile (:dockerfile) is {actual} on disk, not {expected}; \
             run `agent-vm config diff :dockerfile` and approve the digest it shows; nothing was \
             approved",
            crate::one_line::quoted_path(project_config),
        ),
        ExpectProblem::Mismatch {
            alias,
            expected,
            actual,
        } => format!(
            "config: {}: source {alias} is {actual} on disk, not {expected}; run \
             `agent-vm config diff` and approve the digest it shows; nothing was approved",
            crate::one_line::quoted_path(project_config),
        ),
    }
}

/// The aliases an `--expect` set names, as one diagnostic reads them.
fn expected_names(expect: &[Expectation]) -> String {
    expect
        .iter()
        .map(|item| item.alias.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn no_project_config(paths: &crate::config::ConfigPaths, names: &str) -> Result<i32> {
    let project = paths
        .project
        .as_ref()
        .map(|tier| tier.config.as_path())
        .unwrap_or_else(|| std::path::Path::new(""));
    no_project_config_path(project, names)
}

/// No project config to read. A named pin is not a pinned file here — saying
/// only "nothing was approved" hides which alias missed (L5) — and one that was
/// not named gets the plain idle answer.
fn no_project_config_path(project_config: &std::path::Path, names: &str) -> Result<i32> {
    if names.is_empty() {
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
        "config: no project config for this project at {}; {names} is not a pinned file here, so \
         nothing was approved",
        crate::one_line::quoted_path(project_config)
    )
    .context("writing `config approve` output")?;
    Ok(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alias(raw: &str) -> PinAlias {
        PinAlias::parse(raw).expect("a fixture alias")
    }

    /// L5: every outcome the kernel can reach has a sentence, and each names the
    /// alias that failed — `Uninspected` included, which no CLI fixture reaches
    /// without an unreadable store.
    #[test]
    fn every_expect_disagreement_names_its_alias() {
        let config = std::path::Path::new("/h/.config/agent-vm/projects/abc/config.toml");
        for (problem, named, remainder) in [
            (
                ExpectProblem::Missing(PinAlias::Dockerfile),
                "the project dockerfile (:dockerfile) is not named by --expect",
                "name every pinned file",
            ),
            (
                ExpectProblem::Missing(alias("repo")),
                "the trust = false source repo is not named by --expect",
                "name every pinned file",
            ),
            (
                ExpectProblem::Uninspected(PinAlias::Dockerfile),
                "the project dockerfile (:dockerfile) was named by --expect but its pin was not \
                 inspected",
                "nothing was approved",
            ),
            (
                ExpectProblem::Uninspected(alias("repo")),
                "source repo was named by --expect but its pin was not inspected",
                "nothing was approved",
            ),
            (
                ExpectProblem::Mismatch {
                    alias: PinAlias::Dockerfile,
                    expected: ContentHash::of(b"approved"),
                    actual: ContentHash::of(b"on disk"),
                },
                "the project dockerfile (:dockerfile) is",
                "run `agent-vm config diff :dockerfile`",
            ),
            (
                ExpectProblem::Mismatch {
                    alias: alias("repo"),
                    expected: ContentHash::of(b"approved"),
                    actual: ContentHash::of(b"on disk"),
                },
                "source repo is",
                "run `agent-vm config diff`",
            ),
        ] {
            let sentence = expect_problem(&problem, config);
            assert!(sentence.contains(named), "{sentence}");
            assert!(sentence.contains(remainder), "{sentence}");
        }
    }
}
