//! `agent-vm config …` — this project's configuration (#739).
//!
//! A **pre-runtime built-in**, dispatched beside `tools` (see `main`): the moment
//! a user needs it is the moment the config will not load, so it ignores the
//! catalog the ordinary entry path carried and re-reads only what its verb needs.
//! It never calls `msb_install`, credential preflight or the runtime.
//!
//! This release ships `show`, `diff`, `approve`, `edit`, `rm` and `repos`.
//! The enum names only what this binary runs: a registered verb it could not run
//! would be a lie in `--help`. `edit` is a surface over the writer and the review
//! commit, never a second publication or consent path (`config_cmd::edit`).

use anyhow::{Result, anyhow};
use clap::{Args as ClapArgs, Subcommand};

use crate::config_pins::{ContentHash, PinAlias};

mod approve;
mod diff;
mod edit;
mod editor;
mod repos;
mod rm;
mod show;

#[cfg(test)]
mod tests;

#[derive(ClapArgs)]
pub(crate) struct Args {
    #[command(subcommand)]
    pub(crate) cmd: ConfigCmd,
}

#[derive(Subcommand)]
pub(crate) enum ConfigCmd {
    /// Show how each pinned file differs from its approved version.
    ///
    /// Writes the review transcript to stdout and names the changed pinned files
    /// in a final stderr line. `SOURCE` is the `name` of a `[[sources]]` entry, or
    /// `:dockerfile` for the project config's Dockerfile; with none, every
    /// declared pinned file is reviewed. Read-only: no store is created, no lock
    /// is taken and nothing is approved.
    ///
    /// Exit status: 0 when every **selected** pinned file matches its approved
    /// version (nothing is printed), 1 when a diff was printed, and 2 for a
    /// read, size or output failure — the same contract as `diff(1)`.
    Diff {
        #[arg(value_name = "SOURCE", value_parser = parse_pin_alias)]
        sources: Vec<PinAlias>,
    },
    /// Approve the current content of this project's pinned files.
    ///
    /// With no `--expect`, shows each changed pinned file and asks on this
    /// project's interactive terminal; exactly the files shown are approved.
    /// Without a terminal the command refuses and writes nothing.
    ///
    /// `--expect ALIAS=sha256:HEX` is the non-interactive form: it approves only
    /// when every declared pinned file is named exactly once and the digest on
    /// disk is the one given (`:dockerfile` names the project config's
    /// Dockerfile). Take the digests from `config diff`'s `+++` lines. A missing,
    /// repeated or mismatched pin refuses everything.
    Approve {
        #[arg(long, value_name = "ALIAS=sha256:HEX", value_parser = parse_expect)]
        expect: Vec<Expectation>,
    },
    /// Edit this project's config in `$VISUAL`, `$EDITOR` or `vi`.
    ///
    /// The editor works on a private copy, never on the store. On exit the copy
    /// is checked without a store (TOML, retired and misplaced keys, the
    /// `[[sources]]` shape) and published only if its bytes differ; an absent
    /// project config is created. The config is then read back with the exact
    /// revision this run holds and its catalog built, and a pinned source that
    /// still needs approval is reviewed on a foreground terminal — a declined,
    /// unanswerable or overlarge one is reported, not recorded.
    ///
    /// Exit status: 0 when the config this run published, or found already
    /// correct, loads with no pending *source* left to approve (the project
    /// `dockerfile` is never reviewed here; `config diff :dockerfile` reviews
    /// that pin); 1 for every other outcome
    /// (the editor failed, a save was refused or the store no longer held the
    /// base, the config does not load, an approval was declined or could not be
    /// recorded, or its receipt could not be printed); 2 for a usage error. Every
    /// failure after the editor starts keeps the edited copy and prints its
    /// directory.
    Edit,
    /// Print this project's effective configuration.
    ///
    /// Shows the resolved `[[sources]]` with trust, allow and pin status, the
    /// authorized image, `default_tools`, the project's `use_tools`,
    /// `use_mounts` and `use_egress` choices, the effective mounts, and
    /// `[network]` including every resolved allowance. Read-only and offline: no
    /// runtime, image cache or repository is consulted, and nothing is created.
    Show,
    /// Remove this project's config and its pinned-file approvals.
    ///
    /// Removes this project's `config.toml` and resets its source and project
    /// `dockerfile` pins (the manifest and every stored snapshot). The project
    /// store directory and its lock files stay: they are permanent coordination
    /// inodes. Image approvals, `allowances.json`, and `github-repos.json` (use
    /// `agent-vm config repos revoke --all`) are untouched — they are not project
    /// configuration.
    Rm,
    /// Inspect, approve, or revoke host-managed GitHub repository approvals.
    Repos(repos::ReposArgs),
}

/// What one `config diff`/`config approve` inspection covered, so a clean
/// summary can never certify a pinned file it did not read (ADR-0087 R14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReviewScope {
    /// The command named its pins instead of inspecting every declared pin.
    named: bool,
    /// Those named pins were every declared pin, so nothing was skipped.
    complete: bool,
}

impl ReviewScope {
    pub(crate) fn of(named: bool, named_count: usize, declared: usize) -> Self {
        Self {
            named,
            complete: !named || named_count >= declared,
        }
    }

    /// `every pinned file`, or `the selected pinned file(s)`.
    pub(crate) fn noun(&self) -> &'static str {
        if self.named {
            "the selected pinned file(s)"
        } else {
            "every pinned file"
        }
    }

    pub(crate) fn verb(&self) -> &'static str {
        if self.named { "match" } else { "matches" }
    }

    /// Whether declared pinned files were deliberately not inspected.
    pub(crate) fn skipped(&self) -> bool {
        self.named && !self.complete
    }
}

/// One `--expect ALIAS=sha256:HEX` binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Expectation {
    alias: PinAlias,
    digest: ContentHash,
}

/// The one alias grammar both verbs take: `:dockerfile`, or a `[[sources]]`
/// name.
fn parse_pin_alias(raw: &str) -> Result<PinAlias, String> {
    PinAlias::parse(raw).ok_or_else(|| {
        format!(
            "{raw:?} is not a pinned file: name a `[[sources]]` `name`, which starts with a \
             lowercase letter and is at most 32 characters of lowercase ASCII letters, digits, \
             `_` or `-`, or `:dockerfile` for the project config's Dockerfile"
        )
    })
}

fn parse_expect(raw: &str) -> Result<Expectation, String> {
    let (alias, digest) = raw
        .split_once('=')
        .ok_or_else(|| format!("{raw:?} is not ALIAS=sha256:HEX; both halves are required"))?;
    let alias = parse_pin_alias(alias)?;
    let digest = ContentHash::parse_prefixed(digest).ok_or_else(|| {
        format!(
            "{digest:?} is not a lowercase `sha256:` digest; take it from `agent-vm config diff`"
        )
    })?;
    Ok(Expectation { alias, digest })
}

pub(crate) fn run(args: Args, project: Result<crate::project::ProjectDir>) -> Result<i32> {
    match args.cmd {
        ConfigCmd::Diff { sources } => diff::run(project, sources),
        ConfigCmd::Approve { expect } => approve::run(project, expect),
        ConfigCmd::Show => show::run(project),
        ConfigCmd::Rm => rm::run(project),
        ConfigCmd::Edit => edit::run(project),
        ConfigCmd::Repos(repos_args) => repos::run(project, repos_args),
    }
}

/// The one project capture `main` took, plus the paths every verb re-derives.
///
/// Both refusals name the verb because the capture can fail before there is a
/// config path to name.
fn paths(
    project: &Result<crate::project::ProjectDir>,
    verb: &str,
) -> Result<crate::config::ConfigPaths> {
    let project = project
        .as_ref()
        .map_err(|error| anyhow!("config {verb}: {error:#}"))?;
    crate::config::ConfigPaths::discover(project)
        .map_err(|error| anyhow!("config {verb}: {error:#}"))
}

/// Refuse coherently while a `config rm` marker is live.
///
/// A marker makes the pin store `InterruptedRotation` to every reader, but a
/// config that was already unlinked leaves `inspect_pinned_sources` with nothing
/// to inspect and nothing to open. Both `diff` and `approve` call this first, so
/// they say "finish the removal" rather than "nothing is pinned" or "nothing to
/// approve" over a half-removed store. Other damage is deliberately not fatal
/// here: a project that declares no pinned source must still work (#739 finding
/// 6), and `inspect_pinned_sources` reports the rest when a source needs it.
fn refuse_live_removal(tier: &crate::project_config::ProjectTierPaths, verb: &str) -> Result<()> {
    use crate::config_pins::PINS_FILE;
    use crate::config_pins::store::{Damage, PinStore, Problem};

    let pins = PinStore::new(tier.clone());
    match pins.observe() {
        Err(Problem::Damaged(Damage::InterruptedRotation)) => Err(anyhow!(
            "config {verb}: {}: an interrupted `agent-vm config rm` staged its source pin removal \
             and did not finish it, so no approval can be recorded or read across it — run \
             `agent-vm config rm` in this project to finish the removal; that command also \
             deletes this project's config file, so copy it elsewhere first if you want to keep it",
            crate::one_line::quoted_path(&pins.store_dir().join(PINS_FILE)),
        )),
        _ => Ok(()),
    }
}
