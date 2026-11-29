//! `agent-vm config …` — this project's configuration (#739).
//!
//! A **pre-runtime built-in**, dispatched beside `tools` (see `main`): the moment
//! a user needs it is the moment the config will not load, so it ignores the
//! catalog the ordinary entry path carried and re-reads only what its verb needs.
//! It never calls `msb_install`, credential preflight or the runtime.
//!
//! This release ships `show` and `rm`. `diff`, `approve` and `edit` land in the
//! two follow-up PRs of the same issue, which is why the enum names only what
//! exists: a registered verb this binary cannot run would be a lie in `--help`.

use anyhow::{Result, anyhow};
use clap::{Args as ClapArgs, Subcommand};

mod rm;
mod show;

#[derive(ClapArgs)]
pub(crate) struct Args {
    #[command(subcommand)]
    pub(crate) cmd: ConfigCmd,
}

#[derive(Subcommand)]
pub(crate) enum ConfigCmd {
    /// Print this project's effective configuration.
    ///
    /// Shows the resolved `[[sources]]` with trust, allow and pin status, the
    /// authorized image, `default_tools`, the project's `use_tools`,
    /// `use_mounts` and `use_egress` choices, the effective mounts, and
    /// `[network]` including every resolved allowance. Read-only and offline: no
    /// runtime, image cache or repository is consulted, and nothing is created.
    Show,
    /// Remove this project's config and its source pin approvals.
    ///
    /// Removes this project's `config.toml` and resets its source pins (the
    /// manifest and every stored snapshot). The project store directory and its
    /// lock files stay: they are permanent coordination inodes. Image approvals
    /// and `allowances.json` are untouched — they are not project configuration.
    /// Not available in this release: `config edit`, `config diff` and
    /// `config approve`.
    Rm,
}

pub(crate) fn run(args: Args, project: Result<crate::project::ProjectDir>) -> Result<i32> {
    match args.cmd {
        ConfigCmd::Show => show::run(project),
        ConfigCmd::Rm => rm::run(project),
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
