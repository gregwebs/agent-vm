//! `agent-vm tools …` — the shipped tool definitions as user-config TOML.
//!
//! `print` writes them as user-config TOML (#510). The definitions are this
//! release's **templates**: nothing in them launches until a config file declares
//! it (#750), so the renderer reads only embedded data and the dispatched result
//! never reaches it: `main` dispatches it before credential preflight, the MSB
//! prologue and the runtime, and ignores the carried catalog whether it is ready or
//! broken. Configuration is still *discovered* on the ordinary entry path, because
//! the catalog decides which verbs exist.

use anyhow::{Context as _, Result};
use clap::{Args as ClapArgs, Subcommand};

#[derive(ClapArgs)]
pub(crate) struct Args {
    #[command(subcommand)]
    pub(crate) cmd: ToolsCmd,
}

#[derive(Subcommand)]
pub(crate) enum ToolsCmd {
    /// Print built-in tool definitions as TOML for your user config.
    ///
    /// With no NAME, prints the starter — every built-in tool but `agy`, which
    /// prints only when named — and a `default_tools` header:
    /// `default_tools` is what `agent-vm shell` provisions, and adopting this
    /// starter opts a direct command in too. Named tools print in the order
    /// given, as blocks only. The output is this binary's definitions, never a
    /// config file's, and agent-vm launches only the tools a config file declares:
    /// create one with
    /// `agent-vm tools print > ~/.config/agent-vm/config.toml` (a new file: the
    /// directory needs `mkdir -p`, and an existing file would be truncated).
    /// Append named blocks to an existing file with `>>`, only the names it lacks:
    /// that keeps its other settings. `[[tools]]` blocks may follow existing
    /// `[[tools]]` blocks; a top-level `tools = …` assignment cannot be extended
    /// and must be replaced with the printed blocks. A `default_tools` line belongs
    /// above every header: edit the one the file already has rather than writing a
    /// second, and add it yourself — an append carries blocks only.
    Print(PrintArgs),
}

#[derive(ClapArgs)]
pub(crate) struct PrintArgs {
    /// Built-in tools to print, in this order [default: the starter]
    #[arg(value_name = "NAME")]
    pub(crate) names: Vec<String>,
}

pub(crate) fn run(args: Args) -> Result<()> {
    use std::io::Write as _;
    match args.cmd {
        ToolsCmd::Print(PrintArgs { names }) => {
            // Rendered whole first, so a rejected name leaves stdout empty.
            let text = crate::config::builtin_tools_toml(&names)?;
            std::io::stdout()
                .lock()
                .write_all(text.as_bytes())
                .context("writing the built-in tool definitions")
        }
    }
}
