//! `agent-vm config repos` — inspect, approve, and revoke host-managed
//! GitHub repository approvals for the current project (#801).

use std::collections::BTreeSet;
use std::io::Write as _;

use anyhow::{Context as _, Result};
use clap::{Args as ClapArgs, Subcommand};

use crate::config_pins::prompt::{ApprovalTerminal, StdTerminal};
use crate::github_repos::store::{ReadOutcome, RepoDecision, RevokeOutcome, RevokeTarget};
use crate::github_repos::{self, InteractiveApproveOutcome, RepoSlug, parse_cli_repo};
use crate::one_line;

const USAGE_ERROR: i32 = 2;

#[derive(ClapArgs)]
pub(crate) struct ReposArgs {
    #[command(subcommand)]
    pub(crate) cmd: Option<ReposCmd>,
}

#[derive(Subcommand)]
pub(crate) enum ReposCmd {
    /// Show host-approved GitHub repositories and cwd detected candidates (default).
    Show,
    /// Approve detected or expected GitHub repositories for this project.
    Approve {
        /// Approve these exact repositories non-interactively (repeatable).
        #[arg(long = "expect", value_name = "OWNER/REPO", value_parser = parse_cli_repo)]
        expect: Vec<RepoSlug>,
    },
    /// Decline detected or expected GitHub repositories for this project.
    Decline {
        /// Decline these exact repositories non-interactively (repeatable).
        #[arg(long = "expect", value_name = "OWNER/REPO", value_parser = parse_cli_repo, required = true)]
        expect: Vec<RepoSlug>,
    },
    /// Revoke GitHub repository decisions from this project's store.
    Revoke {
        /// Revoke all decisions and unlink `github-repos.json`.
        #[arg(long, conflicts_with = "repos")]
        all: bool,
        /// Specific `OWNER/REPO` slugs to revoke.
        #[arg(value_name = "OWNER/REPO", value_parser = parse_cli_repo, required_unless_present = "all")]
        repos: Vec<RepoSlug>,
    },
}

pub(crate) fn run(project: Result<crate::project::ProjectDir>, args: ReposArgs) -> Result<i32> {
    match args.cmd.unwrap_or(ReposCmd::Show) {
        ReposCmd::Show => show(project),
        ReposCmd::Approve { expect } => approve(project, expect),
        ReposCmd::Decline { expect } => decline(project, expect),
        ReposCmd::Revoke { all, repos } => revoke(project, all, repos),
    }
}

fn home_and_project(
    project: Result<crate::project::ProjectDir>,
    verb: &str,
) -> Result<(std::path::PathBuf, crate::project::ProjectDir)> {
    let paths = super::paths(&project, verb)?;
    let project = project?;
    let Some(home) = paths.home else {
        anyhow::bail!("config {verb}: $HOME is unavailable, so this project has no repo store");
    };
    Ok((home, project))
}

fn show(project: Result<crate::project::ProjectDir>) -> Result<i32> {
    let (home, project) = home_and_project(project, "repos show")?;
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    show_with(&home, &project, &mut out, &mut err)
}

fn show_with(
    home: &std::path::Path,
    project: &crate::project::ProjectDir,
    out: &mut dyn std::io::Write,
    err: &mut dyn std::io::Write,
) -> Result<i32> {
    let inspection = github_repos::inspect_project(home, project);

    for warning in &inspection.scan.warnings {
        let _ = writeln!(err, "{warning}");
    }

    let path = one_line::path(&inspection.manifest_path);
    let mut exit_code = 0;

    match &inspection.store {
        Ok(ReadOutcome::Absent) => {
            writeln!(out, "github repos store: {path} (absent; nothing approved)")
                .context("writing `config repos show` output")?;
        }
        Ok(ReadOutcome::Present(loaded)) => {
            let approved = loaded
                .repos
                .iter()
                .filter(|entry| entry.decision == RepoDecision::Approved)
                .count();
            let declined = loaded.repos.len() - approved;
            writeln!(
                out,
                "github repos store: {path} (approved: {approved}, declined: {declined}, mode {:04o})",
                loaded.mode
            )
            .context("writing `config repos show` output")?;
            for entry in &loaded.repos {
                match entry.decision {
                    RepoDecision::Approved => writeln!(
                        out,
                        "  approved: {} (approved_ms={})",
                        entry.slug.as_str(),
                        entry.decided_ms
                    ),
                    RepoDecision::Declined => {
                        let provenance =
                            github_repos::detected_provenance(&inspection.scan, &entry.slug);
                        match provenance {
                            Some(provenance) => writeln!(
                                out,
                                "  declined: {} (declined_ms={}, {})",
                                entry.slug.as_str(),
                                entry.decided_ms,
                                one_line::text(provenance)
                            ),
                            None => writeln!(
                                out,
                                "  declined: {} (declined_ms={})",
                                entry.slug.as_str(),
                                entry.decided_ms
                            ),
                        }
                    }
                }
                .context("writing `config repos show` output")?;
            }
        }
        Ok(ReadOutcome::Newer { version }) => {
            writeln!(
                out,
                "github repos store: {path} (written by a newer agent-vm, version {version}; not applied)"
            )
            .context("writing `config repos show` output")?;
            exit_code = 1;
        }
        Err(problem) => {
            writeln!(
                out,
                "github repos store: {path} (error: {})",
                problem.line()
            )
            .context("writing `config repos show` output")?;
            exit_code = 1;
        }
    }

    if inspection.scan.cap_exceeded {
        writeln!(
            out,
            "detected candidates in {}: exceeds {} repository cap",
            one_line::quoted_path(project.path()),
            github_repos::MAX_DETECTED_REPOS
        )
        .context("writing `config repos show` output")?;
        exit_code = 1;
    } else if inspection.scan.detected.is_empty() {
        writeln!(
            out,
            "detected candidates in {}: none",
            one_line::quoted_path(project.path())
        )
        .context("writing `config repos show` output")?;
    } else {
        writeln!(
            out,
            "detected candidates in {} ({}):",
            one_line::quoted_path(project.path()),
            inspection.scan.detected.len()
        )
        .context("writing `config repos show` output")?;
        for repo in &inspection.scan.detected {
            writeln!(
                out,
                "  candidate: {} ({})",
                repo.slug.as_str(),
                one_line::text(&repo.provenance)
            )
            .context("writing `config repos show` output")?;
        }
    }

    if let Ok(store_outcome) = &inspection.store
        && matches!(store_outcome, ReadOutcome::Absent | ReadOutcome::Present(_))
        && !inspection.scan.cap_exceeded
    {
        let pending = github_repos::pending_from_inspection(store_outcome, &inspection.scan);
        if !pending.is_empty() {
            writeln!(out, "undecided additions ({}):", pending.len())
                .context("writing `config repos show` output")?;
            for repo in &pending {
                writeln!(
                    out,
                    "  + {} ({})",
                    repo.slug.as_str(),
                    one_line::text(&repo.provenance)
                )
                .context("writing `config repos show` output")?;
            }
            writeln!(
                out,
                "approve with: {}",
                github_repos::expect_command(&pending)
            )
            .context("writing `config repos show` output")?;
        }
        if let ReadOutcome::Present(loaded) = store_outcome {
            let declined_detected: Vec<_> = inspection
                .scan
                .detected
                .iter()
                .filter(|repo| loaded.declined().any(|entry| entry.slug == repo.slug))
                .cloned()
                .collect();
            if !declined_detected.is_empty() {
                writeln!(
                    out,
                    "declined detected repositories still require approval before launch under current launch behavior; approve declined with: {}",
                    github_repos::expect_command(&declined_detected)
                )
                .context("writing `config repos show` output")?;
            }
        }
    }

    out.flush().context("flushing `config repos show` output")?;
    Ok(exit_code)
}

fn approve(project: Result<crate::project::ProjectDir>, expect: Vec<RepoSlug>) -> Result<i32> {
    if !expect.is_empty() {
        if let Some(dup) = first_duplicate(&expect) {
            writeln!(
                std::io::stderr(),
                "config repos approve: {} is named more than once in --expect; name each repository once",
                dup.as_str()
            )
            .context("writing `config repos approve` output")?;
            return Ok(USAGE_ERROR);
        }
        let (home, project) = home_and_project(project, "repos approve")?;
        let outcome = github_repos::decide_explicit(
            &home,
            &project,
            &expect,
            &[],
            github_repos::current_unix_ms(),
        )?;
        let mut out = std::io::stdout().lock();
        for slug in &outcome.newly_approved {
            writeln!(out, "==> approved GitHub repository {}", slug.as_str())
                .context("writing `config repos approve` output")?;
        }
        for slug in &outcome.already_approved {
            writeln!(
                out,
                "==> GitHub repository {} is already approved",
                slug.as_str()
            )
            .context("writing `config repos approve` output")?;
        }
        out.flush()
            .context("flushing `config repos approve` output")?;
        return Ok(0);
    }

    let (home, project) = home_and_project(project, "repos approve")?;
    let mut terminal = StdTerminal::detect();
    let mut err = std::io::stderr();
    let (outcome, warnings) = github_repos::approve_interactive(
        &home,
        &project,
        terminal
            .as_mut()
            .map(|term| term as &mut dyn ApprovalTerminal),
        &mut err,
        github_repos::current_unix_ms(),
    )?;
    for warning in warnings {
        let _ = writeln!(err, "{warning}");
    }
    let mut out = std::io::stdout().lock();
    match outcome {
        InteractiveApproveOutcome::NothingPending => {
            writeln!(out, "no unapproved GitHub repositories detected")
                .context("writing `config repos approve` output")?;
        }
        InteractiveApproveOutcome::Approved(approved) => {
            for slug in &approved.added {
                writeln!(out, "==> approved GitHub repository {}", slug.as_str())
                    .context("writing `config repos approve` output")?;
            }
        }
    }
    out.flush()
        .context("flushing `config repos approve` output")?;
    Ok(0)
}

fn decline(project: Result<crate::project::ProjectDir>, expect: Vec<RepoSlug>) -> Result<i32> {
    if let Some(dup) = first_duplicate(&expect) {
        writeln!(
            std::io::stderr(),
            "config repos decline: {} is named more than once in --expect; name each repository once",
            dup.as_str()
        )
        .context("writing `config repos decline` output")?;
        return Ok(USAGE_ERROR);
    }
    let (home, project) = home_and_project(project, "repos decline")?;
    let outcome = github_repos::decide_explicit(
        &home,
        &project,
        &[],
        &expect,
        github_repos::current_unix_ms(),
    )?;
    let mut out = std::io::stdout().lock();
    for slug in &outcome.newly_declined {
        writeln!(out, "==> declined GitHub repository {}", slug.as_str())
            .context("writing `config repos decline` output")?;
    }
    for slug in &outcome.already_declined {
        writeln!(
            out,
            "==> GitHub repository {} is already declined",
            slug.as_str()
        )
        .context("writing `config repos decline` output")?;
    }
    out.flush()
        .context("flushing `config repos decline` output")?;
    Ok(0)
}

fn revoke(
    project: Result<crate::project::ProjectDir>,
    all: bool,
    repos: Vec<RepoSlug>,
) -> Result<i32> {
    if !all && let Some(dup) = first_duplicate(&repos) {
        writeln!(
            std::io::stderr(),
            "config repos revoke: {} is named more than once; name each repository once",
            dup.as_str()
        )
        .context("writing `config repos revoke` output")?;
        return Ok(USAGE_ERROR);
    }

    let (home, project) = home_and_project(project, "repos revoke")?;
    let mut out = std::io::stdout().lock();
    revoke_with(&home, &project, all, &repos, &mut out)
}

fn revoke_with(
    home: &std::path::Path,
    project: &crate::project::ProjectDir,
    all: bool,
    repos: &[RepoSlug],
    out: &mut dyn std::io::Write,
) -> Result<i32> {
    let target = if all {
        RevokeTarget::All
    } else {
        RevokeTarget::Slugs(repos)
    };
    let outcome = github_repos::revoke_project(home, project, target)?;
    match outcome {
        RevokeOutcome::Absent => {
            writeln!(out, "no GitHub repo approval store exists for this project")
                .context("writing `config repos revoke` output")?;
        }
        RevokeOutcome::Unchanged => {
            writeln!(
                out,
                "none of the named GitHub repositories have a recorded decision for this project"
            )
            .context("writing `config repos revoke` output")?;
        }
        RevokeOutcome::Removed { removed, remaining } => {
            for slug in &removed {
                writeln!(out, "==> revoked GitHub repository {}", slug.as_str())
                    .context("writing `config repos revoke` output")?;
            }
            writeln!(
                out,
                "{remaining} GitHub repository {}",
                if remaining == 1 {
                    "entry remains"
                } else {
                    "entries remain"
                }
            )
            .context("writing `config repos revoke` output")?;
        }
        RevokeOutcome::RemovedAll { previous_count } => {
            writeln!(
                out,
                "==> revoked all GitHub repository decisions ({previous_count} removed)"
            )
            .context("writing `config repos revoke` output")?;
        }
    }
    out.flush()
        .context("flushing `config repos revoke` output")?;
    Ok(0)
}

fn first_duplicate(slugs: &[RepoSlug]) -> Option<&RepoSlug> {
    let mut seen = BTreeSet::new();
    slugs.iter().find(|slug| !seen.insert((*slug).clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::ProjectDir;

    fn slug(raw: &str) -> RepoSlug {
        RepoSlug::parse(raw).unwrap()
    }

    #[test]
    fn show_omits_truncated_approve_command_when_cap_exceeded() {
        let home = tempfile::tempdir().unwrap();
        let proj_dir = tempfile::tempdir().unwrap();
        let project = ProjectDir::from_path_for_tests(proj_dir.path()).unwrap();
        std::fs::create_dir(proj_dir.path().join(".git")).unwrap();
        let mut cfg = String::new();
        for i in 0..=github_repos::MAX_DETECTED_REPOS {
            cfg.push_str(&format!(
                "[remote \"r{i}\"]\n\turl = https://github.com/org/repo-{i}.git\n"
            ));
        }
        std::fs::write(proj_dir.path().join(".git").join("config"), cfg).unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = show_with(home.path(), &project, &mut out, &mut err).unwrap();
        assert_eq!(code, 1);
        let stdout = String::from_utf8(out).unwrap();
        assert!(stdout.contains("exceeds 256 repository cap"), "{stdout}");
        assert!(!stdout.contains("undecided additions"), "{stdout}");
        assert!(!stdout.contains("approve with:"), "{stdout}");
    }

    #[test]
    fn revoke_inflects_remaining_entry_count() {
        let home = tempfile::tempdir().unwrap();
        let proj_dir = tempfile::tempdir().unwrap();
        let project = ProjectDir::from_path_for_tests(proj_dir.path()).unwrap();
        github_repos::decide_explicit(
            home.path(),
            &project,
            &[slug("org/a"), slug("org/b"), slug("org/c")],
            &[],
            1000,
        )
        .unwrap();

        let mut out1 = Vec::new();
        revoke_with(home.path(), &project, false, &[slug("org/a")], &mut out1).unwrap();
        let s1 = String::from_utf8(out1).unwrap();
        assert!(s1.contains("2 GitHub repository entries remain"), "{s1}");

        let mut out2 = Vec::new();
        revoke_with(home.path(), &project, false, &[slug("org/b")], &mut out2).unwrap();
        let s2 = String::from_utf8(out2).unwrap();
        assert!(s2.contains("1 GitHub repository entry remains"), "{s2}");

        let mut out3 = Vec::new();
        revoke_with(home.path(), &project, false, &[slug("org/c")], &mut out3).unwrap();
        let s3 = String::from_utf8(out3).unwrap();
        assert!(s3.contains("0 GitHub repository entries remain"), "{s3}");
    }
}
