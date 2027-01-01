//! CLI construction and dispatch.
//!
//! Everything clap-shaped lives behind this module. The set of **launch
//! verbs** is a *runtime* fact — read from the resolved tool catalog — while
//! the fixed built-ins (`setup`, `secret`, `image`, `msb`, `clipboard`, `doctor`,
//! `tools`, `_intercept-hook`) are static. Route resolution lives in
//! [`resolve`]: a validated config-free fixed built-in is classified from one
//! tool-less probe parse before any config load; every other route discovers and
//! loads once, gates a typed pin refusal, and parses the carried state into a
//! phase-partitioned [`Dispatch`] (`PreRuntime`, `MsbPassthrough`,
//! `AsyncRuntime`).
//!
//! The deferred config failure is consumed differently per verb: diagnoses
//! where it is diagnostic (`doctor`, `setup`), ignored where it is irrelevant
//! (config-free routes, `image build`/`import`), and fatal for `image show`,
//! which reports a selection and so cannot use a fallback configuration.
//!
//! [`parse_from_outcome`] takes `argv` explicitly and returns a captured
//! `ParseOutcome` (dispatch or clap help/version/usage outcome) rather than
//! exiting, so the whole dispatch table is unit-testable without spawning a
//! process; production exits at the resolver edge.
//!
//! Launch options precede the tool verb at the top level. A tool verb has one
//! raw positional and no help flag: every token after it is a **tool argument**.
//! A misplaced launch option before a built-in is returned as a clap usage error.
//!
//! # A broken config is deferred, not fatal
//!
//! Catalog-consuming routes load config before parsing, because the catalog
//! decides which subcommands exist; config-free fixed built-ins are classified
//! before that load. A load's *failure* is carried as data: `doctor`,
//! configured built-ins and the config-free routes must keep working, and any
//! unknown verb must be able to surface the config error rather than clap's
//! "unrecognized subcommand", which would send the user hunting for a typo in
//! the verb instead of in their TOML. On the broken path we therefore register
//! no tool subcommands and enable `allow_external_subcommands`.
//!
//! # Security
//!
//! A tool name is a validated [`crate::config::ToolName`] (no whitespace, no
//! control characters, no leading `-`, no `/`, not reserved), so interpolating
//! it into help output cannot inject terminal control sequences. A tool's
//! `command` is **not** equally validated (`config::validate_command` rejects
//! only empty and NUL), so the guest command must **not** appear in help text:
//! the `about` line names only the verb.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;

use anyhow::{Result, anyhow};
use clap::{Args as _, CommandFactory as _, FromArgMatches as _, Parser, Subcommand};
use vstd::prelude::*;

#[cfg(test)]
use crate::boot_image::OverrideSource;
use crate::config::{CatalogRef, ConfigReport, ConfigState, LoadFailure};
use crate::launch_target::LaunchTarget;
use crate::run;
use crate::{clipboard, doctor, intercept_hook, msb_cmd, secret, setup};

pub(crate) mod resolve;

verus! {

/// The literal verb name, as bytes.
pub(crate) open spec fn secret_word() -> Seq<u8> {
    b"secret"@
}

/// Whether any token after the binary name is `secret`. Launch options can
/// precede the verb, and help traversal can reach it too. Over-scrubbing is
/// accepted: only this predicate decides whether a value-bearing parse error
/// gets the fixed scrub.
pub(crate) open spec fn route_is_secret(argv: Seq<Seq<u8>>) -> bool {
    exists|i: int| 1 <= i < argv.len() && argv[i] =~= secret_word()
}

/// Whole-token equality, never a prefix or a substring: a token that merely
/// *starts* with `secret` must not select the scrub.
fn token_equals(token: &[u8], word: &[u8]) -> (equal: bool)
    ensures equal == (token@ =~= word@),
{
    if token.len() != word.len() {
        return false;
    }
    let mut index = 0;
    while index < token.len()
        invariant
            index <= token.len(),
            token@.len() == word@.len(),
            forall|j: int| 0 <= j < index ==> token@[j] == word@[j],
        decreases token.len() - index,
    {
        if token[index] != word[index] {
            return false;
        }
        index += 1;
    }
    assert(token@ =~= word@);
    true
}

/// The route decision over already-measured argv tokens. The `OsString` → bytes
/// measurement (`OsStrExt::as_bytes`) is the trusted adapter [`is_secret_route`],
/// and it is faithful on Unix: an `OsString` is exactly its bytes, so no
/// non-UTF-8 argument can be mistaken for `secret`.
fn route_is_secret_tokens(argv: &[&[u8]]) -> (out: bool)
    ensures
        out == route_is_secret(argv@.map_values(|token: &[u8]| token@)),
{
    let mut index: usize = 1;
    while index < argv.len()
        invariant
            1 <= index,
            forall|j: int|
                1 <= j < index && j < argv@.len() ==> !(#[trigger] argv@[j]@ =~= secret_word()),
        decreases argv.len() - index,
    {
        if token_equals(argv[index], &b"secret"[..]) {
            assert(argv@.map_values(|token: &[u8]| token@)[index as int] =~= secret_word());
            return true;
        }
        index += 1;
    }
    assert(!route_is_secret(argv@.map_values(|token: &[u8]| token@)));
    false
}

/// Import routes whose parse errors must never render supplied values. The
/// trigger is explicit: no single token in the disjunction (`import` or
/// `help import`) covers every witness on its own.
pub(crate) open spec fn route_is_image_import(argv: Seq<Seq<u8>>) -> bool {
    exists|i: int| 1 <= i && i + 1 < argv.len()
        && #[trigger] argv[i] =~= b"image"@
        && (argv[i + 1] =~= b"import"@
            || (i + 2 < argv.len() && argv[i + 1] =~= b"help"@ && argv[i + 2] =~= b"import"@))
}

fn route_is_image_import_tokens(argv: &[&[u8]]) -> (out: bool)
    ensures out == route_is_image_import(argv@.map_values(|token: &[u8]| token@)),
{
    let mut index: usize = 1;
    while index < argv.len()
        invariant
            1 <= index,
            forall|j: int| 1 <= j < index && j + 1 < argv.len() ==>
                !(#[trigger] argv@[j]@ =~= b"image"@ &&
                    (argv@[j + 1]@ =~= b"import"@ ||
                        (j + 2 < argv.len() && argv@[j + 1]@ =~= b"help"@ && argv@[j + 2]@ =~= b"import"@))),
        decreases argv.len() - index,
    {
        if token_equals(argv[index], &b"image"[..]) && argv.len() - index > 1 {
            if token_equals(argv[index + 1], &b"import"[..]) {
                assert(argv@.map_values(|token: &[u8]| token@)[index as int] =~= b"image"@);
                assert(argv@.map_values(|token: &[u8]| token@)[index as int + 1] =~= b"import"@);
                assert(route_is_image_import(argv@.map_values(|token: &[u8]| token@)));
                return true;
            }
            if argv.len() - index > 2 && token_equals(argv[index + 1], &b"help"[..])
                && token_equals(argv[index + 2], &b"import"[..]) {
                assert(argv@.map_values(|token: &[u8]| token@)[index as int] =~= b"image"@);
                assert(argv@.map_values(|token: &[u8]| token@)[index as int + 1] =~= b"help"@);
                assert(argv@.map_values(|token: &[u8]| token@)[index as int + 2] =~= b"import"@);
                assert(route_is_image_import(argv@.map_values(|token: &[u8]| token@)));
                return true;
            }
        }
        index += 1;
    }
    assert(!route_is_image_import(argv@.map_values(|token: &[u8]| token@)));
    false
}

} // verus!

// Shown under the top-level `agent-vm --help`, after the command list. Names
// no specific tool: the verbs come from configuration, so a hard-coded name
// would be wrong for a user who does not have it.
pub(crate) const TOP_AFTER_HELP: &str = "\
Getting started:
  agent-vm tools print > ~/.config/agent-vm/config.toml
                       write a starter tool config in a new file (`mkdir -p` first)
  agent-vm tools print NAME... >> ~/.config/agent-vm/config.toml
                       add named blocks to an existing config, keeping its settings
  agent-vm setup       fetch and verify the boot image (run once first)
  cd ~/your-project
  agent-vm <tool>      launch one of the tools listed above
  agent-vm run <program> [arguments...]
                       run a guest executable directly; its arguments are literal

Launch options go before the tool or the runner:
  agent-vm [launch options] <tool> [tool arguments...]
  agent-vm [launch options] run PROGRAM [ARG...]
  agent-vm [launch options] -- PROGRAM [ARG...]
Every argument after the tool or program is forwarded verbatim, including --help and --.
Built-in commands take their own options after the command and no launch options.
`agent-vm help <tool>` and `agent-vm help run` show examples; `agent-vm doctor` shows
which config files were found and what they resolved to.";

/// Shown under `agent-vm --help` when the config could not be read, so the
/// absent verb list is explained rather than silently empty.
const CONFIG_BROKEN_NOTE: &str = "\
Your tool configuration could not be read, so no launch verbs are listed.
Run `agent-vm doctor` to see the error.";

#[derive(Parser)]
#[command(
    name = "agent-vm",
    // The release number plus the source revision this binary was built from
    // (issue #335), captured once by `build.rs`. Never a runtime Git call.
    version = env!("AGENT_VM_BUILD_VERSION"),
    about = "Sandboxed microVMs for AI coding agents.",
    after_help = TOP_AFTER_HELP
)]
struct Cli {
    /// Meaningful only before a tool verb; built-ins reject command-line values.
    #[command(flatten)]
    launch: run::Args,
    #[command(subcommand)]
    cmd: Cmd,
}

/// The fixed, compiled-in subcommands. Launch verbs are **not** variants here:
/// they are generated per catalog entry (see [`launch_subcommand`]).
#[derive(Subcommand)]
pub(crate) enum Cmd {
    /// Acquire and verify the boot image (run once first); builds and verifies
    /// the project's approved Dockerfile when its config declares one.
    Setup(setup::Args),

    /// Forward arguments to the bundled `msb` with agent-vm's MSB_HOME/MSB_PATH
    /// pinned (e.g. `agent-vm msb ls`, `agent-vm msb status`). Relies on
    /// `needs_msb_setup` staying true for this variant — see main().
    // `needs_msb_setup` was removed in #879: `msb` is its own `MsbPassthrough`
    // phase. The doc sentence above is emitted help text pinned by fixtures;
    // do not reword it.
    Msb(msb_cmd::Args),

    /// Exchange a string between the host and the sandbox.
    Clipboard(clipboard::Args),

    /// Diagnostic / maintenance operations for agent-vm's private
    /// microsandbox state (e.g. --reset-msb-db).
    Doctor(doctor::Args),

    /// Manage agent-vm's own values in the host system keychain.
    Secret(secret::Args),

    /// Inspect the selected boot image, acquire it into the image cache, save
    /// this project's boot image reference, or build/import a finished image.
    /// Only `show` is offline; only build/import may invoke Docker.
    Image(crate::image_cmd::Args),

    /// Print the built-in tool definitions as user-config TOML.
    Tools(crate::tools_cmd::Args),

    /// Show what the project's sandboxes refused, live and after they ended.
    Access(crate::access_cmd::Args),

    /// Inspect, review, edit, approve or remove this project's configuration.
    Config(crate::config_cmd::Args),

    /// Internal: invoked by msb's interceptor hook for matched OAuth
    /// and scoped GitHub requests. Reads stdin and writes the protocol
    /// response on stdout. Not meant for direct use.
    #[command(name = "_intercept-hook", hide = true)]
    InterceptHook(intercept_hook::Args),

    /// Internal: invoked by the macOS notification helper when a banner is
    /// clicked. Writes a `.command` script and opens a host terminal running
    /// `agent-vm access --session <ID>`; it approves nothing. Not meant for
    /// direct use.
    #[command(name = "_notify-click", hide = true)]
    NotifyClick(crate::notify::ClickArgs),
}

/// What [`parse_from`] decided to do. Built-ins and direct launches carry the
/// intact load state: only `Cmd::Setup` reads the ready catalog (it verifies
/// every configured tool's command), `image show` checks catalog health without
/// consuming its entries, and `image pull` keeps its broken-config recovery.
///
/// The deferred catalog failure stays inside the carried state, and the policy
/// over it is deliberately asymmetric: `doctor` diagnoses it,
/// `clipboard`/`_intercept-hook` ignore it (they run inside the guest),
/// `image build`/`import` ignore it, `tools print` ignores it (its output is the
/// *binary's* template definitions), and `image show` treats it as fatal — a
/// report about a selection cannot be trusted when the configuration that would
/// have produced it is broken.
pub(crate) enum Dispatch {
    PreRuntime(PreRuntimeDispatch),
    MsbPassthrough(msb_cmd::Args),
    AsyncRuntime(AsyncRuntimeDispatch),
}

/// The routes that must run before the MSB prologue and the shared Tokio
/// runtime. The config-consuming variants carry the one resolution state; the
/// config-free ones carry only their parsed arguments.
pub(crate) enum PreRuntimeDispatch {
    DoctorReset,
    Secret(secret::Args),
    Access(crate::access_cmd::Args),
    NotifyClick(crate::notify::ClickArgs),
    Tools(crate::tools_cmd::Args),
    Clipboard(clipboard::Args),
    InterceptHook(intercept_hook::Args),
    ImagePins,
    Config(crate::config_cmd::ConfigVerb),
    Doctor {
        config: ConfigState,
    },
    ConfigShow {
        route: crate::config_cmd::ConfigShowRoute,
    },
    ImageShow {
        config: ConfigState,
    },
}

/// The routes that use the shared multi-thread Tokio runtime. Closed payloads
/// make a misrouted built-in (for example `image show` or `doctor --reset-msb-db`)
/// a type error rather than a runtime `unreachable!`.
pub(crate) enum AsyncRuntimeDispatch {
    Launch {
        target: LaunchTarget,
        report: Box<ConfigReport>,
        resources: crate::resources::ResourceCeiling,
        args: Box<run::Args>,
    },
    Setup {
        args: crate::setup::Args,
        config: ConfigState,
    },
    Image {
        verb: crate::image_cmd::ImageAsync,
        config: ConfigState,
    },
}

/// A route that needs no config load or discovery. Separate from [`Dispatch`]
/// so a config-free classification cannot carry a configured or async phase.
/// The [`ConfigFreeDispatch::PreRuntime`] subset constructs no Tokio runtime;
/// [`ConfigFreeDispatch::MsbPassthrough`] keeps the DB guard's current-thread
/// runtime when `msb.db` exists.
pub(crate) enum ConfigFreeDispatch {
    PreRuntime(PreRuntimeConfigFree),
    MsbPassthrough(msb_cmd::Args),
}

/// The config-free subset of [`PreRuntimeDispatch`]; converting into the full
/// dispatch is the only enlargement.
pub(crate) enum PreRuntimeConfigFree {
    DoctorReset,
    Secret(secret::Args),
    Access(crate::access_cmd::Args),
    NotifyClick(crate::notify::ClickArgs),
    Tools(crate::tools_cmd::Args),
    Clipboard(clipboard::Args),
    InterceptHook(intercept_hook::Args),
    ImagePins,
    Config(crate::config_cmd::ConfigVerb),
}

impl From<PreRuntimeConfigFree> for PreRuntimeDispatch {
    fn from(dispatch: PreRuntimeConfigFree) -> Self {
        match dispatch {
            PreRuntimeConfigFree::DoctorReset => PreRuntimeDispatch::DoctorReset,
            PreRuntimeConfigFree::Secret(args) => PreRuntimeDispatch::Secret(args),
            PreRuntimeConfigFree::Access(args) => PreRuntimeDispatch::Access(args),
            PreRuntimeConfigFree::NotifyClick(args) => PreRuntimeDispatch::NotifyClick(args),
            PreRuntimeConfigFree::Tools(args) => PreRuntimeDispatch::Tools(args),
            PreRuntimeConfigFree::Clipboard(args) => PreRuntimeDispatch::Clipboard(args),
            PreRuntimeConfigFree::InterceptHook(args) => PreRuntimeDispatch::InterceptHook(args),
            PreRuntimeConfigFree::ImagePins => PreRuntimeDispatch::ImagePins,
            PreRuntimeConfigFree::Config(verb) => PreRuntimeDispatch::Config(verb),
        }
    }
}

impl From<ConfigFreeDispatch> for Dispatch {
    fn from(dispatch: ConfigFreeDispatch) -> Self {
        match dispatch {
            ConfigFreeDispatch::PreRuntime(dispatch) => {
                Dispatch::PreRuntime(PreRuntimeDispatch::from(dispatch))
            }
            ConfigFreeDispatch::MsbPassthrough(args) => Dispatch::MsbPassthrough(args),
        }
    }
}

enum BuiltinRoute {
    ConfigFree(ConfigFreeDispatch),
    NeedsConfig(ConfiguredBuiltin),
}

enum ConfiguredBuiltin {
    Doctor,
    ConfigShow,
    ImageShow,
    Setup(crate::setup::Args),
    Image(crate::image_cmd::ImageAsync),
}

impl Dispatch {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn is_launch(&self) -> bool {
        matches!(
            self,
            Self::AsyncRuntime(AsyncRuntimeDispatch::Launch { .. })
        )
    }
}

/// The one exhaustive mapping from parsed built-ins to phase/config needs.
fn classify_builtin(cmd: Cmd) -> BuiltinRoute {
    use crate::config_cmd::ConfigInvocation;
    use crate::image_cmd::ImageInvocation;
    match cmd {
        Cmd::Setup(args) => BuiltinRoute::NeedsConfig(ConfiguredBuiltin::Setup(args)),
        Cmd::Msb(args) => BuiltinRoute::ConfigFree(ConfigFreeDispatch::MsbPassthrough(args)),
        Cmd::Clipboard(args) => BuiltinRoute::ConfigFree(ConfigFreeDispatch::PreRuntime(
            PreRuntimeConfigFree::Clipboard(args),
        )),
        Cmd::Doctor(args) => match args.into_route() {
            doctor::DoctorRoute::Reset => BuiltinRoute::ConfigFree(ConfigFreeDispatch::PreRuntime(
                PreRuntimeConfigFree::DoctorReset,
            )),
            doctor::DoctorRoute::Report => BuiltinRoute::NeedsConfig(ConfiguredBuiltin::Doctor),
        },
        Cmd::Secret(args) => BuiltinRoute::ConfigFree(ConfigFreeDispatch::PreRuntime(
            PreRuntimeConfigFree::Secret(args),
        )),
        Cmd::Image(args) => match args.into_invocation() {
            ImageInvocation::Show => BuiltinRoute::NeedsConfig(ConfiguredBuiltin::ImageShow),
            ImageInvocation::Pins => BuiltinRoute::ConfigFree(ConfigFreeDispatch::PreRuntime(
                PreRuntimeConfigFree::ImagePins,
            )),
            ImageInvocation::Async(verb) => {
                BuiltinRoute::NeedsConfig(ConfiguredBuiltin::Image(verb))
            }
        },
        Cmd::Tools(args) => BuiltinRoute::ConfigFree(ConfigFreeDispatch::PreRuntime(
            PreRuntimeConfigFree::Tools(args),
        )),
        Cmd::Access(args) => BuiltinRoute::ConfigFree(ConfigFreeDispatch::PreRuntime(
            PreRuntimeConfigFree::Access(args),
        )),
        Cmd::Config(args) => match ConfigInvocation::from(args.cmd) {
            ConfigInvocation::Show => BuiltinRoute::NeedsConfig(ConfiguredBuiltin::ConfigShow),
            ConfigInvocation::Verb(verb) => BuiltinRoute::ConfigFree(
                ConfigFreeDispatch::PreRuntime(PreRuntimeConfigFree::Config(verb)),
            ),
        },
        Cmd::InterceptHook(args) => BuiltinRoute::ConfigFree(ConfigFreeDispatch::PreRuntime(
            PreRuntimeConfigFree::InterceptHook(args),
        )),
        Cmd::NotifyClick(args) => BuiltinRoute::ConfigFree(ConfigFreeDispatch::PreRuntime(
            PreRuntimeConfigFree::NotifyClick(args),
        )),
    }
}

pub(crate) struct BuiltinContext {
    /// The `config show` header observation captured before the resolution
    /// load. It is mandatory (no missing-wiring state); production only
    /// constructs [`ConfigShowObservation::Observed`].
    pub(crate) show: ConfigShowObservation,
}

pub(crate) enum ConfigShowObservation {
    Observed(std::result::Result<crate::config_cmd::ConfigShowHeader, anyhow::Error>),
    /// A configured route other than `config show`: no presence observation is
    /// performed for it.
    NotRequested,
    #[cfg(test)]
    Unobserved,
}

fn with_config(
    kind: ConfiguredBuiltin,
    config: ConfigState,
    ctx: &BuiltinContext,
) -> Result<Dispatch> {
    Ok(match kind {
        ConfiguredBuiltin::Doctor => Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { config }),
        ConfiguredBuiltin::ConfigShow => {
            let route = match &ctx.show {
                ConfigShowObservation::Observed(Ok(header)) => {
                    crate::config_cmd::ConfigShowRoute::Observed {
                        header: crate::config_cmd::ConfigShowHeader {
                            config_path: header.config_path.clone(),
                            found: header.found,
                        },
                        config,
                    }
                }
                ConfigShowObservation::Observed(Err(error)) => {
                    crate::config_cmd::ConfigShowRoute::Refused(anyhow!("{}", error))
                }
                ConfigShowObservation::NotRequested => crate::config_cmd::ConfigShowRoute::Refused(
                    anyhow!("config show: header observation was not captured"),
                ),
                #[cfg(test)]
                ConfigShowObservation::Unobserved => crate::config_cmd::ConfigShowRoute::Unobserved,
            };
            Dispatch::PreRuntime(PreRuntimeDispatch::ConfigShow { route })
        }
        ConfiguredBuiltin::ImageShow => {
            Dispatch::PreRuntime(PreRuntimeDispatch::ImageShow { config })
        }
        ConfiguredBuiltin::Setup(args) => {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Setup { args, config })
        }
        ConfiguredBuiltin::Image(verb) => {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image { verb, config })
        }
    })
}

/// Every subcommand name `build_command` registers that is not a tool,
/// including clap's synthesized `help`. Used for the misspelling check below
/// and asserted against `config::RESERVED_TOOL_NAMES` by a test, so a future
/// built-in cannot silently shadow — or be shadowed by — a config tool.
pub(crate) const BUILTIN_SUBCOMMANDS: &[&str] = &[
    "setup",
    "msb",
    "clipboard",
    "doctor",
    "secret",
    "image",
    "tools",
    "access",
    "config",
    "_intercept-hook",
    "_notify-click",
    // The direct runner (issue #398) is a fixed launch route, so it is a
    // built-in *name* even though its target is user-supplied argv.
    "run",
    "help",
];

/// The fixed replacement for any unparseable `agent-vm secret …` argv.
///
/// clap renders supplied values on some parse errors — `agent-vm secret set svc
/// --help=SECRET` produces `unexpected value 'SECRET' for '--help'` — and
/// `parse_from` hands those to `error.exit()`, where no downstream handler can
/// intervene. So the whole `secret` subtree gets a value-free error instead.
/// Help and version still render (see the kind whitelist in `parse_from`).
///
/// Only the administrative route uses this text. A **known-direct** route whose
/// argv merely contains the token `secret` answers with
/// [`run::DIRECT_SECRET_SCRUB_ERROR`]: also value-free, but with the direct usage
/// and without these `agent-vm secret …` forms, which cannot describe a guest
/// command vector (issue #398).
const SECRET_ARGV_ERROR: &str = "\
`agent-vm secret` could not parse its arguments. The arguments are not shown, \
because a secret value may have been among them. Supported forms:
  agent-vm secret set SERVICE     (hidden prompt, or pipe the value on stdin)
  agent-vm secret ls
  agent-vm secret rm SERVICE";

/// Build the full command (built-ins + one subcommand per catalog entry) and
/// parse `argv` into a dispatch or a captured clap outcome.
///
/// `config` is the *result* of `config::load`; a broken config must not stop
/// config-free built-ins, but must be the error any launch verb or unknown verb
/// reports. Help/version/usage outcomes are returned as [`ParseOutcome::Clap`]
/// so the production edge can exit and tests can inspect them without ending the
/// test binary.
#[allow(clippy::large_enum_variant)]
pub(crate) enum ParseOutcome {
    Dispatch(Dispatch),
    Clap(clap::Error),
}

pub(crate) fn parse_from_outcome<I, T>(
    argv: I,
    config: std::result::Result<ConfigReport, LoadFailure>,
    ctx: &BuiltinContext,
) -> Result<ParseOutcome>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    // A test must hold the environment guard before parsing: clap reads and
    // validates the launch bindings (`AGENT_VM_MEMORY_GIB`, …) from the process
    // environment.
    #[cfg(test)]
    debug_assert!(
        crate::test_env::guard_held(),
        "parsing argv in a test requires holding the environment guard"
    );
    let mut config = ConfigState::from_result(config);
    let catalog = config.catalog();

    let RawParse { argv, matches } =
        match parse_raw_argv(argv.into_iter().map(Into::into).collect(), catalog) {
            RawArgv::Matches(parsed) => parsed,
            RawArgv::Clap(error) => return Ok(ParseOutcome::Clap(error)),
            RawArgv::Error(error) => return Err(error),
        };
    let mut command = build_command(catalog);
    let ready = catalog.is_ok();

    match (matches.subcommand(), ready) {
        (None, _) => Err(anyhow!("no subcommand")),
        (Some((name, sub)), _) if name == crate::launch_target::DIRECT_RUN_VERB => Ok(
            ParseOutcome::Dispatch(direct_dispatch(&argv, sub, config, &matches)?),
        ),
        (Some((name, sub)), true) => {
            let taken = config.take_entry(name);
            match taken {
                Some(entry) => {
                    if let Some(trust) = entry.launch_trust() {
                        trust.require_for_trusted_tool().map_err(|refusal| {
                            anyhow!(
                                "config: {}: {refusal}",
                                crate::one_line::quoted_path(trust.file())
                            )
                        })?;
                    }
                    let ValidatedVerb { args, resources } =
                        validate_verb_launch(&mut command, &matches)?;
                    let ConfigState::Loaded(report) = config else {
                        unreachable!("a ready catalog belongs to a loaded report")
                    };
                    Ok(ParseOutcome::Dispatch(Dispatch::AsyncRuntime(
                        AsyncRuntimeDispatch::Launch {
                            target: LaunchTarget::Tool {
                                entry: Box::new(entry),
                                tool_args: verb_payload(&argv, sub, VerbPayloadMode::ReadyTool)?,
                            },
                            report,
                            resources,
                            args: Box::new(args),
                        },
                    )))
                }
                None => {
                    if let Ok(catalog) = config.catalog()
                        && let Some(conflict) = catalog.name_conflict(name)
                    {
                        return Err(conflict.refusal());
                    }
                    let Some(cmd) = decode_fixed_builtin(&matches) else {
                        return Err(anyhow!("internal: a ready built-in did not decode"));
                    };
                    let cmd = validate_fixed_builtin(&mut command, &matches, sub, name, cmd)?;
                    let dispatch = match classify_builtin(cmd) {
                        BuiltinRoute::ConfigFree(dispatch) => dispatch.into(),
                        BuiltinRoute::NeedsConfig(kind) => with_config(kind, config, ctx)?,
                    };
                    Ok(ParseOutcome::Dispatch(dispatch))
                }
            }
        }
        (Some((name, sub)), false) => match decode_fixed_builtin(&matches) {
            Some(cmd) => {
                let cmd = validate_fixed_builtin(&mut command, &matches, sub, name, cmd)?;
                let dispatch = match classify_builtin(cmd) {
                    BuiltinRoute::ConfigFree(dispatch) => dispatch.into(),
                    BuiltinRoute::NeedsConfig(kind) => with_config(kind, config, ctx)?,
                };
                Ok(ParseOutcome::Dispatch(dispatch))
            }
            None => {
                let Err(error) = config.catalog() else {
                    unreachable!("a broken catalog has an error")
                };
                Err(config_error_with_hint(error, name))
            }
        },
    }
}

/// The fixed `Cli` decoder: `None` means the name is not a registered fixed
/// built-in (`run`/`help`/unknown external verb), so the broken-catalog arm
/// owns the deferred error.
pub(crate) fn decode_fixed_builtin(matches: &clap::ArgMatches) -> Option<Cmd> {
    Cli::from_arg_matches(matches).ok().map(|cli| cli.cmd)
}

/// Shared launch-option + argument validation for a decoded fixed built-in.
/// Errors are clap usage errors and must propagate intact (status 2), never
/// become the deferred config error.
pub(crate) fn validate_fixed_builtin(
    command: &mut clap::Command,
    matches: &clap::ArgMatches,
    sub: &clap::ArgMatches,
    name: &str,
    mut cmd: Cmd,
) -> Result<Cmd> {
    reject_launch_options(command, matches, name)?;
    reconcile_image_args(sub, &mut cmd);
    validate_builtin_args(command, &cmd)?;
    Ok(cmd)
}

/// Test wrappers: keep the historical `parse_from` shape for existing tests,
/// with a captured clap outcome panicking instead of exiting the test binary.
#[cfg(test)]
pub(crate) fn parse_from<I, T>(
    argv: I,
    config: std::result::Result<ConfigReport, LoadFailure>,
) -> Result<Dispatch>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let argv: Vec<OsString> = argv.into_iter().map(Into::into).collect();
    let ctx = BuiltinContext {
        show: ConfigShowObservation::Unobserved,
    };
    match parse_from_outcome(argv.iter().cloned(), config, &ctx)? {
        ParseOutcome::Dispatch(dispatch) => Ok(dispatch),
        ParseOutcome::Clap(error) => panic!(
            "clap wanted to exit the test binary for argv {argv:?}: {:?}",
            error.kind()
        ),
    }
}

/// [`parse_from`] for tests: a clap outcome that would end the process fails the
/// *case* instead.
#[cfg(test)]
pub(crate) fn parse_from_refusing_exit<I, T>(
    argv: I,
    config: std::result::Result<ConfigReport, LoadFailure>,
) -> Result<Dispatch>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    parse_from(argv, config)
}

/// The direct runner's dispatch (issue #398).
///
/// Validation order is fixed: the raw suffix is restored, the newtype rejects a
/// missing/empty/non-Unicode program as a usage error (2), and only then does a
/// broken catalog surface its own failure (125). A ready catalog is dropped
/// without taking an entry, so no tool command, argv transform, environment,
/// provisioning closure or declared request can be inherited.
fn direct_dispatch(
    argv: &[OsString],
    sub: &clap::ArgMatches,
    config: ConfigState,
    matches: &clap::ArgMatches,
) -> Result<Dispatch> {
    // Validation order is fixed: suffix restore, newtype checks, launch options,
    // terminal mode and resource ceiling happen before the catalog failure.
    let ValidatedDirect {
        command: direct,
        terminal,
        args,
        resources,
    } = validate_direct_launch(argv, sub, matches)?;
    let grant = match config.catalog() {
        Ok(catalog) => {
            match crate::launch_target::CatalogGrant::from_defaults(catalog.direct_defaults()) {
                Ok(grant) => Some(grant),
                Err(error) => {
                    return Err(anyhow::Error::new(
                        crate::launch_target::DirectLaunchFailure(error),
                    ));
                }
            }
        }
        Err(_) => None,
    };
    let Some(grant) = grant else {
        // Consume the state only at this terminal error return so the original
        // owned load or catalog-fold error keeps its causes and downcasts.
        let error = config
            .into_failure()
            .expect("a catalog that could not be borrowed owns its failure");
        return Err(anyhow::Error::new(
            crate::launch_target::DirectLaunchFailure(error),
        ));
    };
    let ConfigState::Loaded(report) = config else {
        unreachable!("a ready catalog belongs to a loaded report")
    };
    Ok(Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
        target: LaunchTarget::Direct {
            command: direct,
            terminal,
            // E5: the authored `default_tools` closure, and nothing when no
            // file wrote the key — a plain direct command still provisions
            // nothing, as ADR-0017 promises. A blocked contributor refuses
            // here with the same verdict the shell route uses (E8/E10), under
            // the direct route's own failure policy.
            grant,
        },
        report,
        resources,
        args: Box::new(args),
    }))
}

/// The argv as clap read it, or the reason it did not.
///
/// [`parse_from`] and [`preflight_unapproved_route`] ask the same question of
/// the same argv, so the transformations and scrubs that decide it live here
/// once. The three outcomes are deliberately distinct: only the caller knows
/// whether a clap outcome may end the process (it may on the parse path, and
/// never on the preflight path, which only classifies).
enum RawArgv {
    Matches(RawParse),
    /// clap's own outcome: help/version (stdout, status 0) or a usage error
    /// (status 2). `parse_from` hands it to `error.exit()`.
    Clap(clap::Error),
    /// A failure that is not clap's to render: a deferred config error, one of
    /// the value-free scrubs, a number read from the environment, or a
    /// known-direct usage error (returned rather than exited so `main` applies
    /// the route's status policy, #398).
    Error(anyhow::Error),
}

/// A successful parse, and the argv it parsed: a top-level `--` was rewritten
/// to the `run` verb, so the raw payload adapters must read this vector.
struct RawParse {
    argv: Vec<OsString>,
    matches: clap::ArgMatches,
}

/// Rewrite, scrub, and parse one argv against one catalog's command.
fn parse_raw_argv(argv: Vec<OsString>, catalog: CatalogRef<'_>) -> RawArgv {
    // The scrub predicates and the route hint read the **original** argv:
    // replacing `--` with `run` neither creates nor deletes a `secret` or
    // `image import` witness, and the hint is only error classification.
    let secret_route = is_secret_route(&argv);
    let import_route = is_image_import_route(&argv);
    let route_hint = launch_route_hint(&argv);
    let mut argv = argv;
    // A top-level `--` whose launch-option prefix does not parse is not
    // rewritten, so clap would answer with "unrecognized subcommand" for the
    // first payload word. Its prefix error is the useful diagnostic, and it is
    // returned below instead of that route noise.
    let refused_prefix = rewrite_direct_separator(&mut argv, route_hint);

    let mut command = build_command(catalog);
    if argv.len() <= 1 {
        command = command_without_launch_env(&command);
    }
    let matches = match command.clone().try_get_matches_from(&argv) {
        Ok(matches) => matches,
        Err(error) => match (!clap_outcome_is_help_or_version(error.kind()))
            .then(|| reparse_without_launch_env(&command, &argv, catalog))
            .flatten()
        {
            Some(matches) => matches,
            None => {
                // `secret` may have carried a value in any position on either entry
                // path, and clap prints supplied values on some parse errors, so
                // replace every non-help, non-version error in that subtree with a
                // fixed value-free message. A whitelist of *kinds*, not of argv
                // shapes, so a future clap error variant is scrubbed by default.
                let direct_route = matches!(route_hint, LaunchRouteHint::Direct { .. });
                if secret_route && !clap_outcome_is_help_or_version(error.kind()) {
                    // Same fixed, value-free selection on both routes; only a
                    // known-direct route answers with clap's formatter and
                    // status 2 (issue #398), because a direct launch must never
                    // turn a usage error into an ordinary launcher failure. Its
                    // text is direct-specific: the administrative `agent-vm
                    // secret …` forms are not what a guest command vector
                    // containing the token `secret` could have meant.
                    let kind = error.kind();
                    let scrubbed = if direct_route {
                        anyhow::Error::new(direct_usage_error(kind, run::DIRECT_SECRET_SCRUB_ERROR))
                    } else {
                        anyhow!(SECRET_ARGV_ERROR)
                    };
                    return RawArgv::Error(scrubbed);
                }
                if import_route && !clap_outcome_is_help_or_version(error.kind()) {
                    let kind = error.kind();
                    let scrubbed = if direct_route {
                        anyhow::Error::new(direct_usage_error(kind, run::DIRECT_SCRUB_ERROR))
                    } else {
                        anyhow::Error::new(import_argv_error(&command, &error))
                    };
                    return RawArgv::Error(scrubbed);
                }
                if let Some(refusal) = numeric_launch_env_refusal(&command, &error, &argv) {
                    let refusal = if direct_route {
                        direct_usage_error(error.kind(), refusal)
                    } else {
                        command.error(error.kind(), refusal)
                    };
                    return RawArgv::Error(anyhow::Error::new(refusal));
                }
                // A known-direct route whose separator was refused already has
                // the real cause: its launch-option prefix. clap reported the
                // first payload word as an unknown subcommand instead, which
                // names neither the option nor its value.
                if direct_route
                    && error.kind() == clap::error::ErrorKind::InvalidSubcommand
                    && let Some(prefix_error) = refused_prefix
                {
                    return RawArgv::Error(anyhow::Error::new(prefix_error));
                }
                // Any other syntax error on a known-direct route: clap's own
                // usage error and status 2, returned rather than exiting so the
                // caller applies the same policy to every route.
                if direct_route {
                    return RawArgv::Error(anyhow::Error::new(error));
                }
                // A template name no config declares is the one "unknown verb"
                // that has a concrete fix, so it is answered with the command that
                // declares it (#750). Scoped to an unresolved **top-level** verb:
                // `InvalidSubcommand` also arises from a nested lookup
                // (`agent-vm help image claude`), where the advice would be about
                // a tool the config already declares.
                if error.kind() == clap::error::ErrorKind::InvalidSubcommand
                    && catalog.is_ok()
                    && let Some(name) = invalid_subcommand(&error)
                    && unresolved_template_verb(&argv, &name)
                    && let Some(refusal) = crate::config::unconfigured_template_refusal(&name)
                {
                    return RawArgv::Error(anyhow::Error::new(
                        command.error(clap::error::ErrorKind::InvalidSubcommand, refusal),
                    ));
                }
                // On the broken path `allow_external_subcommands` absorbs every
                // unknown verb, so the only `InvalidSubcommand` clap can raise is
                // its synthesized `help <x>` validating `x` against the tool-less
                // command. Report the config error there — never clap's
                // "unrecognized subcommand" — with a did-you-mean hint when
                // useful.
                if error.kind() == clap::error::ErrorKind::InvalidSubcommand
                    && let Err(config_error) = catalog
                {
                    return RawArgv::Error(config_error_with_hint(
                        config_error,
                        invalid_subcommand(&error).as_deref().unwrap_or_default(),
                    ));
                }
                return RawArgv::Clap(error);
            }
        },
    };
    RawArgv::Matches(RawParse { argv, matches })
}

/// The direct launch a `run`/`--` argv names, validated and frozen.
struct ValidatedDirect {
    command: crate::launch_target::DirectCommand,
    terminal: crate::direct_terminal::DirectIo,
    args: run::Args,
    resources: crate::resources::ResourceCeiling,
}

/// Everything a direct launch must pass before it may create state, without
/// consuming the catalog: the raw suffix restored, the newtype's own checks, the
/// launch options, the terminal mode, and the resource ceiling.
fn validate_direct_launch(
    argv: &[OsString],
    sub: &clap::ArgMatches,
    matches: &clap::ArgMatches,
) -> Result<ValidatedDirect> {
    let vector = after_raw_verb(
        argv,
        sub.get_many::<OsString>(DIRECT_PROGRAM)
            .map(|values| values.cloned().collect())
            .unwrap_or_default(),
        || OsString::from("--"),
    );
    let direct = crate::launch_target::DirectCommand::from_os_args(vector)
        .map_err(|error| anyhow::Error::new(direct_program_error(&error)))?;
    let mut args = run::Args::from_arg_matches(matches)?;
    args.image.reconcile(matches);
    args.reconcile_git_mount(matches);
    args.launch_build().map_err(|conflict| {
        anyhow::Error::new(direct_usage_error(
            clap::error::ErrorKind::ArgumentConflict,
            conflict,
        ))
    })?;
    // The terminal mode is resolved exactly once, here, and frozen into the
    // target: missing/empty program and conflicting flags are usage errors (2)
    // before any further validation, and a forced PTY with non-terminal stdin is
    // still a usage error even when the configuration is broken — the user's
    // mistake is theirs, not the config's. Everything below this point can create
    // state, so nothing below re-measures the host terminal.
    let policy = args.direct_terminal_policy().map_err(|error| {
        anyhow::Error::new(direct_usage_error(
            clap::error::ErrorKind::ArgumentConflict,
            error,
        ))
    })?;
    let terminal = policy
        .select(crate::direct_terminal::HostTerminals::detect())
        .map_err(|error| {
            anyhow::Error::new(direct_usage_error(
                clap::error::ErrorKind::ArgumentConflict,
                error,
            ))
        })?;
    // A ceiling that cannot boot is the user's input error, so it outranks a broken
    // catalog; the marker keeps a direct launch's 125 (#398) on this parse path.
    let resources = args
        .resource_ceiling()
        .map_err(|error| anyhow::Error::new(crate::launch_target::DirectLaunchFailure(error)))?;
    Ok(ValidatedDirect {
        command: direct,
        terminal,
        args,
        resources,
    })
}

/// The launch options a catalog or unknown-verb route must pass.
struct ValidatedVerb {
    args: run::Args,
    resources: crate::resources::ResourceCeiling,
}

/// A verb route's launch options: the shared [`run::Args`] parse, the image
/// reconciliation, the build conflict, the direct-only terminal refusal, and the
/// resource ceiling. The catalog can only be broken *after* this passes (its own
/// dispatch arm decides what a failure means), so a usage error outranks a
/// deferred config error exactly where it always has.
fn validate_verb_launch(
    command: &mut clap::Command,
    matches: &clap::ArgMatches,
) -> Result<ValidatedVerb> {
    let mut args = run::Args::from_arg_matches(matches)?;
    args.image.reconcile(matches);
    args.reconcile_git_mount(matches);
    args.launch_build().map_err(|conflict| {
        anyhow::Error::new(command.error(clap::error::ErrorKind::ArgumentConflict, conflict))
    })?;
    reject_direct_terminal_options(command, matches, &args)?;
    let resources = args.resource_ceiling()?;
    Ok(ValidatedVerb { args, resources })
}

/// How a verb route's raw payload reaches the tool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VerbPayloadMode {
    /// A ready catalog's tool: clap parsed the payload as UTF-8 `TOOL_ARGS`.
    ReadyTool,
    /// An unknown verb on a broken catalog: clap kept the external
    /// subcommand's values as raw `OsString`s under the argument id `""`.
    BrokenExternal,
}

/// One verb route's tool arguments, verbatim, including any `--` clap consumed.
fn verb_payload(
    argv: &[OsString],
    sub: &clap::ArgMatches,
    mode: VerbPayloadMode,
) -> Result<Vec<String>> {
    match mode {
        VerbPayloadMode::ReadyTool => Ok(tool_args(
            argv,
            sub.get_many::<String>(TOOL_ARGS)
                .map(|values| values.cloned().collect())
                .unwrap_or_default(),
        )),
        // clap delivers an external subcommand's arguments verbatim, so the
        // leading `--` is not restored here. A ready catalog's tool parser is
        // UTF-8, so a non-UTF-8 argument is not a route that can launch.
        VerbPayloadMode::BrokenExternal => sub
            .get_many::<OsString>("")
            .map(|values| values.cloned().collect::<Vec<OsString>>())
            .unwrap_or_default()
            .into_iter()
            .map(|value| {
                value
                    .into_string()
                    .map_err(|_| anyhow!("a tool argument is not valid UTF-8"))
            })
            .collect(),
    }
}

/// Which launch route an argv is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LaunchRoute {
    /// `agent-vm [launch options] run PROGRAM …`, or `… -- PROGRAM …`.
    Direct,
    /// A tool verb.
    Verb,
}

/// Which verbs a broken catalog may still gain from the pending approvals.
///
/// A broken catalog registers no tool subcommands and absorbs every syntactically
/// valid external verb, so the preflight cannot answer "will this verb dispatch
/// after the approval" from the parse alone. Two things are already known:
///
/// * every `[[tools]]` declaration is launchable (#749), so a pending source may
///   supply any **bare** name — a bare verb is always a legitimate review;
/// * a qualified `<alias>:<name>` names one source, so only a *pending* alias can
///   appear from this review; one already approved is in the reloaded catalog.
#[derive(Clone, Copy, Debug)]
pub(crate) enum VerbCandidates<'a> {
    /// The config failure was not a pending review: any verb might dispatch.
    AnyPendingSource,
    /// These are the pending aliases; every bare verb, and a qualified verb for
    /// one of them, may dispatch once the review commits.
    Pending(&'a std::collections::BTreeSet<crate::config_sources::SourceAlias>),
}

/// Whether this argv is a launch an interactive pin approval may be attached to,
/// and which.
///
/// `None` for every other route: help and version, bare `agent-vm`, every clap
/// usage error, every built-in (including `_notify-click` and `config …`), a tool
/// verb the pending approvals cannot make dispatchable, non-UTF-8 external tool
/// arguments, and any launch-option or ceiling error. The question is asked of
/// the command a *broken* catalog produces, because an unapproved load is exactly
/// that: the tool list is what the approval would reveal, so no post-approval
/// catalog may be assumed here.
///
/// Deliberately the lossy token scanner ([`launch_route_hint`]) is not used: it
/// classifies errors, and this decides whether state may be written.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn preflight_unapproved_route(
    argv: &[OsString],
    candidates: VerbCandidates<'_>,
) -> Option<LaunchRoute> {
    // clap reads and validates the launch bindings from the process environment.
    #[cfg(test)]
    debug_assert!(
        crate::test_env::guard_held(),
        "classifying argv in a test requires holding the environment guard"
    );
    let probe_error = anyhow!("the route is classified without a catalog");
    let probe: CatalogRef<'_> = Err(&probe_error);
    let parsed = match parse_raw_argv(argv.to_vec(), probe) {
        RawArgv::Matches(parsed) => parsed,
        RawArgv::Clap(_) | RawArgv::Error(_) => return None,
    };
    let mut command = build_command(probe);
    preflight_unapproved_route_with(&parsed, candidates, &mut command)
}

/// The resolved half of [`preflight_unapproved_route`], reusing a probe parse
/// and command the resolver already built.
fn preflight_unapproved_route_with(
    parsed: &RawParse,
    candidates: VerbCandidates<'_>,
    command: &mut clap::Command,
) -> Option<LaunchRoute> {
    let (name, sub) = parsed.matches.subcommand()?;
    match name {
        // The direct runner is a launch even though it is a fixed name.
        crate::launch_target::DIRECT_RUN_VERB => {
            validate_direct_launch(&parsed.argv, sub, &parsed.matches).ok()?;
            Some(LaunchRoute::Direct)
        }
        // `BUILTIN_SUBCOMMANDS` is the classifier the dispatch itself uses
        // (clap matched one of those subcommands), so a new built-in cannot be
        // forgotten here.
        _ if BUILTIN_SUBCOMMANDS.contains(&name) => None,
        _ => {
            // A bare verb is a candidate: a pending source may declare a tool of
            // that name and the reloaded catalog will dispatch it.
            let verb = crate::config::LaunchVerb::parse(name)?;
            // A qualified verb names one source. Only a pending alias can appear
            // from this review; an approved source's verb is already in the
            // catalog the reload offers, so prompting for it would approve state
            // that changes nothing. When the pending set is unknown, no alias can
            // be confirmed, so a qualified spelling never prompts.
            if let Some(alias) = verb.alias() {
                match candidates {
                    VerbCandidates::AnyPendingSource => return None,
                    VerbCandidates::Pending(pending) if !pending.contains(alias) => return None,
                    VerbCandidates::Pending(_) => {}
                }
            }
            validate_verb_launch(command, &parsed.matches).ok()?;
            verb_payload(&parsed.argv, sub, VerbPayloadMode::BrokenExternal).ok()?;
            Some(LaunchRoute::Verb)
        }
    }
}

/// [`ImageArgs::reconcile`] on whichever built-in declares `--image`.
///
/// Deliberately exhaustive rather than `_ => {}`: it forces whoever adds a
/// `Cmd` variant to say whether that verb carries the image argument. A
/// wildcard would let a new `--image` verb skip the origin/env-empty rule
/// silently, which is exactly the bug (issue #189).
fn reconcile_image_args(sub: &clap::ArgMatches, cmd: &mut Cmd) {
    match cmd {
        Cmd::Setup(args) => args.image.reconcile(sub),
        // `image pull`'s `--image` is a target filter with no clap env
        // binding, and it is captured independently of clap by `pull::Args`;
        // there is no shared launch-image argument to reconcile here.
        Cmd::Image(_) => {}
        // `build`'s and `import`'s `--tag` is a result reference in msb's cache,
        // not a launch image selection, and `show` reads `AGENT_VM_IMAGE_TAG`
        // itself through `boot_image` (where empty-is-unset and non-Unicode
        // refusal live). None of them consumes a `--image` override.
        Cmd::Msb(_)
        | Cmd::Clipboard(_)
        | Cmd::Doctor(_)
        | Cmd::Secret(_)
        | Cmd::Tools(_)
        | Cmd::Access(_)
        | Cmd::Config(_)
        | Cmd::InterceptHook(_)
        | Cmd::NotifyClick(_) => {}
    }
}

/// Whether any token after the binary name is `secret`, regardless of position.
///
/// The decision is the verified [`route_is_secret_tokens`]; this function is the
/// trusted `OsString` → bytes adapter.
fn is_secret_route(argv: &[OsString]) -> bool {
    let tokens: Vec<&[u8]> = argv.iter().map(|arg| arg.as_bytes()).collect();
    route_is_secret_tokens(&tokens)
}

/// Help and version are not failures: clap's own `exit()` writes them to
/// stdout with status 0, so the `secret` scrub must not turn them into an
/// error. Every other kind in that subtree is replaced by [`SECRET_ARGV_ERROR`]
/// because clap renders supplied values on some of them.
fn clap_outcome_is_help_or_version(kind: clap::error::ErrorKind) -> bool {
    matches!(
        kind,
        clap::error::ErrorKind::DisplayHelp
            | clap::error::ErrorKind::DisplayVersion
            | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    )
}

/// The clap command for a given catalog: `Ok` registers one subcommand per
/// tool, `Err` registers none and lets unknown verbs reach the deferred
/// config error. Pure over its inputs so the help fixtures are pinned without
/// touching `$HOME` or the cwd.
pub(crate) fn build_command(catalog: CatalogRef<'_>) -> clap::Command {
    // Registered for every catalog state and before the catalog verbs: the
    // direct route must exist even when the config is broken (its own dispatch
    // reports the config failure as 125), and a tool can never share the name.
    let mut command = Cli::command().subcommand(direct_run_subcommand());
    match catalog {
        Ok(catalog) => {
            for entry in catalog.as_slice() {
                // A sourced definition that wins its bare name is listed once,
                // under the bare spelling, and answers to `<alias>:<name>` as a
                // hidden alias. A shadowed definition has no bare spelling, so
                // its qualified label is the visible verb (#749).
                let mut subcommand = launch_subcommand(entry.label());
                if let Some(qualified) = entry.qualified_label()
                    && qualified != entry.label()
                {
                    subcommand = subcommand.alias(qualified.to_owned());
                }
                command = command.subcommand(subcommand);
            }
            // A conflicted bare name is registered hidden, so the dispatch
            // reports both candidates and their qualified spellings instead of
            // clap's "unrecognized subcommand" for a name that exists (#749).
            // A name some entry already answers to needs no such verb: the
            // built-in `shell` fallback owns the bare route of a two-source
            // `shell` conflict (E3), and registering it again aborts clap's
            // debug assertions for every command.
            for conflict in catalog.name_conflicts().iter().filter(|conflict| {
                !catalog
                    .as_slice()
                    .iter()
                    .any(|entry| entry.is_launched_as(conflict.name()))
            }) {
                command = command.subcommand(launch_subcommand(conflict.name()).hide(true));
            }
        }
        // D1: with no catalog, any unknown verb must be able to surface the
        // config error rather than clap's "unrecognized subcommand", which
        // would send the user hunting for a typo in the verb instead of in
        // their TOML.
        Err(_) => {
            command = command
                .allow_external_subcommands(true)
                .after_help(format!("{TOP_AFTER_HELP}\n\n{CONFIG_BROKEN_NOTE}"));
        }
    }
    let short = match catalog {
        Ok(_) => TOP_AFTER_HELP.to_owned(),
        Err(_) => format!("{TOP_AFTER_HELP}\n\n{CONFIG_BROKEN_NOTE}"),
    };
    command
        .after_help(short.clone())
        .after_long_help(format!("{short}\n\n{}", run::LAUNCH_OPTIONS_LONG_HELP))
}

/// Format the deferred config error as the primary message, appending clap's
/// did-you-mean as a hint when `verb` is a near-miss on a built-in. A broken
/// config must never be replaced by "unrecognized subcommand" (issue #82's
/// acceptance criterion), but a verb typo still deserves the pointer clap
/// would give — *after* the real error, not instead of it.
fn config_error_with_hint(config_error: &anyhow::Error, verb: &str) -> anyhow::Error {
    match nearest_builtin(verb) {
        Some(builtin) => {
            anyhow!("{config_error:#}\n\ntip: a similar subcommand exists: '{builtin}'")
        }
        None => anyhow!("{config_error:#}"),
    }
}

/// The verb clap rejected in an `InvalidSubcommand` error. clap always sets
/// this context alongside that kind; `None` is a defensive fallback.
fn invalid_subcommand(error: &clap::Error) -> Option<String> {
    match error.get(clap::error::ContextKind::InvalidSubcommand) {
        Some(clap::error::ContextValue::String(name)) => Some(name.clone()),
        _ => None,
    }
}

/// The built-in `verb` is a near-miss on — within edit distance 2, closest
/// first — or `None` when it is not near any. `help` is excluded: it is
/// clap-synthesized, and including it makes real launch verbs false-positive
/// ("shell" is edit distance 2 from "help"), which would append a misleading
/// hint to an otherwise valid tool name.
fn nearest_builtin(verb: &str) -> Option<&'static str> {
    BUILTIN_SUBCOMMANDS
        .iter()
        .filter(|builtin| **builtin != "help")
        .map(|builtin| (*builtin, edit_distance(verb, builtin)))
        .filter(|(_, distance)| *distance <= 2)
        .min_by_key(|(_, distance)| *distance)
        .map(|(builtin, _)| builtin)
}

/// A raw tool verb: no flags or help flag can claim a tool argument.
/// Only a launch label (`<name>` or `<alias>:<name>`), never a guest command,
/// enters rendered help.
fn launch_subcommand(verb: &str) -> clap::Command {
    clap::Command::new(verb.to_owned())
        .about(format!(
            "Launch {verb} in a per-project sandbox; tool arguments are forwarded verbatim"
        ))
        .disable_help_flag(true)
        .arg(
            clap::Arg::new(TOOL_ARGS)
                .value_name("TOOL_ARGS")
                .help("Forwarded to the tool verbatim, including --help and --")
                .num_args(0..)
                .action(clap::ArgAction::Append)
                .trailing_var_arg(true)
                .allow_hyphen_values(true),
        )
        .after_help(run::LAUNCH_AFTER_HELP)
}

/// The id of a tool verb's single positional: every **tool argument**.
const TOOL_ARGS: &str = "tool_args";

/// Every argv token after the tool verb, verbatim.
///
/// clap delivers them as `values`, a suffix of `argv` with one exception: it
/// consumes a `--` that directly follows the verb, even under
/// `trailing_var_arg`. That is the only token it can drop (the tool
/// subcommand has no flags, no subcommands and no help flag), and the verb
/// itself is never `--` (a tool name cannot start with `-`), so a `--` just
/// before the suffix is the consumed one and is restored.
fn tool_args(argv: &[OsString], values: Vec<String>) -> Vec<String> {
    after_raw_verb(argv, values, || "--".to_owned())
}

/// The one clap limitation shared by every raw verb: a `--` immediately after
/// the verb is consumed, so it is restored from the argv **token count** rather
/// than by inspecting values (which would make a literal payload `--`
/// indistinguishable from the consumed one). The verb cannot itself end in
/// `--`, so the token just before the suffix is the only candidate.
fn after_raw_verb<T>(argv: &[OsString], values: Vec<T>, escape: impl FnOnce() -> T) -> Vec<T> {
    let consumed_escape = argv
        .len()
        .checked_sub(values.len() + 1)
        .is_some_and(|index| argv[index] == *"--");
    if consumed_escape {
        std::iter::once(escape()).chain(values).collect()
    } else {
        values
    }
}

/// The id of the direct runner's single positional: the program and its args.
const DIRECT_PROGRAM: &str = "program";

/// The direct runner (`agent-vm [launch options] run PROGRAM [ARG...]`).
///
/// Help is disabled so `run --help` is the guest's argument, not ours; the
/// program is not `required` so an absent PROGRAM is our own newtype error with
/// the direct usage line rather than clap's rendering. `help run` still works:
/// clap synthesizes it for every subcommand.
fn direct_run_subcommand() -> clap::Command {
    clap::Command::new(crate::launch_target::DIRECT_RUN_VERB)
        .about("Run a guest executable directly; every argument after it is literal")
        .override_usage(run::DIRECT_USAGE)
        .disable_help_flag(true)
        .arg(
            clap::Arg::new(DIRECT_PROGRAM)
                .value_name("PROGRAM")
                .help("Guest executable and its arguments, verbatim; --help and -- belong to it")
                .num_args(0..)
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::OsStringValueParser::new())
                .trailing_var_arg(true)
                .allow_hyphen_values(true),
        )
        .after_help(run::DIRECT_AFTER_HELP)
}

/// One launch option's argv shape, derived from clap metadata so the route
/// walker below cannot drift from the real parser's own list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OptionShape {
    /// Never consumes a following token (`--root`).
    Flag,
    /// Consumes the next token unless the value is attached (`--memory 4`).
    RequiredValue,
    /// Takes a value only in the `--name=value` form (`require_equals`).
    EqualsOnlyValue,
}

struct LaunchOption {
    long: String,
    short: Option<char>,
    shape: OptionShape,
}

fn launch_option_table() -> Vec<LaunchOption> {
    launch_options()
        .iter()
        .map(|option| LaunchOption {
            long: option
                .get_long()
                .expect("every launch option has a long name")
                .to_owned(),
            short: option.get_short(),
            shape: match option.get_action() {
                clap::ArgAction::SetTrue | clap::ArgAction::SetFalse | clap::ArgAction::Count => {
                    OptionShape::Flag
                }
                _ if option.is_require_equals_set() => OptionShape::EqualsOnlyValue,
                _ => OptionShape::RequiredValue,
            },
        })
        .collect()
}

/// Which spelling of the direct route a token vector uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DirectSpelling {
    /// `agent-vm [launch options] run PROGRAM`
    Verb,
    /// `agent-vm [launch options] -- PROGRAM`
    Separator,
}

/// What the **original** argv says about the route.
///
/// Computed before the separator rewrite and used only to classify a clap error
/// (issue #398): a known-direct route answers a usage error with status 2 and
/// the direct usage line instead of a legacy value-free plain error with status
/// 1. It authorizes nothing — the real parse and the dispatch decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LaunchRouteHint {
    Direct {
        /// Index in argv of the route token itself.
        boundary: usize,
        spelling: DirectSpelling,
    },
    /// The first positional is a verb other than `run`, an option without a
    /// value, or no positional at all.
    Other,
    /// A token that is not valid UTF-8 where an option or verb would be.
    Unknown,
}

/// Walk launch options by **arity**, then stop at the first positional.
///
/// Only enough of clap's grammar to find the route: env, value validation,
/// repetition and conflicts are ignored, but option consumption is respected so
/// an option value is never mistaken for a verb or a separator. An unknown
/// hyphen option is traversed as a flag — the real parse still rejects it — and
/// its possible separate value is deliberately not guessed, so a later `run`
/// never relabels an unknown-verb route.
fn launch_route_hint(argv: &[OsString]) -> LaunchRouteHint {
    let options = launch_option_table();
    let mut index = 1;
    while index < argv.len() {
        let Some(token) = argv[index].to_str() else {
            return LaunchRouteHint::Unknown;
        };
        if token == "--" {
            return LaunchRouteHint::Direct {
                boundary: index,
                spelling: DirectSpelling::Separator,
            };
        }
        if let Some(body) = token.strip_prefix("--") {
            let (name, value_attached) = match body.split_once('=') {
                Some((name, _)) => (name, true),
                None => (body, false),
            };
            if matches!(name, "help" | "version") {
                return LaunchRouteHint::Other;
            }
            index += match options.iter().find(|option| option.long == name) {
                Some(option) => consumed(option.shape, value_attached),
                None => 1,
            };
            continue;
        }
        if token.len() > 1 && token.starts_with('-') {
            let mut characters = token.chars();
            characters.next();
            // The only short launch option takes a value, so a cluster cannot
            // hide a second one; the first character decides.
            let short = characters.next().unwrap_or('-');
            if matches!(short, 'h' | 'V') {
                return LaunchRouteHint::Other;
            }
            index += match options.iter().find(|option| option.short == Some(short)) {
                Some(option) => consumed(option.shape, characters.next().is_some()),
                None => 1,
            };
            continue;
        }
        return if token == crate::launch_target::DIRECT_RUN_VERB {
            LaunchRouteHint::Direct {
                boundary: index,
                spelling: DirectSpelling::Verb,
            }
        } else {
            LaunchRouteHint::Other
        };
    }
    LaunchRouteHint::Other
}

/// The clap token the user wrote as the top-level verb: `agent-vm <verb>`, and
/// `agent-vm help <verb>` with nothing after it. `false` for every other shape.
///
/// `InvalidSubcommand` names a token clap tried to read as a subcommand, but not
/// at which depth: `agent-vm help image claude` fails with the same kind and the
/// same `claude`, and there `claude` is a nested lookup. The two accepted shapes
/// are spelled out rather than guessed, so the refusal cannot fire on a
/// subcommand path; option values are skipped with the same table the route hint
/// uses, so `--image claude` never reads as a verb.
fn unresolved_template_verb(argv: &[OsString], name: &str) -> bool {
    let options = launch_option_table();
    let mut index = 1;
    while index < argv.len() {
        let Some(token) = argv[index].to_str() else {
            return false;
        };
        if token == "--" {
            return false;
        }
        if let Some(body) = token.strip_prefix("--") {
            let (long, value_attached) = match body.split_once('=') {
                Some((long, _)) => (long, true),
                None => (body, false),
            };
            index += match options.iter().find(|option| option.long == long) {
                Some(option) => consumed(option.shape, value_attached),
                None => 1,
            };
            continue;
        }
        if token.len() > 1 && token.starts_with('-') {
            let mut characters = token.chars();
            characters.next();
            let short = characters.next().unwrap_or('-');
            index += match options.iter().find(|option| option.short == Some(short)) {
                Some(option) => consumed(option.shape, characters.next().is_some()),
                None => 1,
            };
            continue;
        }
        // The first positional token is the verb clap resolved or refused.
        if token == name {
            return true;
        }
        // And the `help <name>` spelling, exactly: clap validates that argument
        // against this same top-level command, so it is the same refusal. Any
        // further token makes it a subcommand path (`help image claude`), which
        // this is not.
        return token == "help"
            && argv.get(index + 1).and_then(|token| token.to_str()) == Some(name)
            && argv.len() == index + 2;
    }
    false
}

/// How many argv tokens one launch option consumes.
fn consumed(shape: OptionShape, value_attached: bool) -> usize {
    match (shape, value_attached) {
        (OptionShape::RequiredValue, false) => 2,
        _ => 1,
    }
}

/// Rewrite the top-level separator into the verb, so both spellings share one
/// parse and one dispatch. Only a separator that clap accepts as the end of an
/// options-only prefix is rewritten; `--mount --` (a value) and a prefix with
/// its own syntax error keep clap's own diagnostics.
///
/// A prefix that does not parse returns its own error instead of being dropped:
/// leaving the separator in place makes clap report the first **payload** word
/// as an unrecognized subcommand, which names neither the launcher option nor
/// the value that was actually wrong.
fn rewrite_direct_separator(argv: &mut [OsString], hint: LaunchRouteHint) -> Option<clap::Error> {
    let LaunchRouteHint::Direct {
        boundary,
        spelling: DirectSpelling::Separator,
    } = hint
    else {
        return None;
    };
    match launch_prefix_error(&argv[..boundary]) {
        None => {
            argv[boundary] = OsString::from(crate::launch_target::DIRECT_RUN_VERB);
            None
        }
        Some(error) if reportable_prefix_error(error.kind()) => Some(error),
        Some(_) => None,
    }
}

/// The launch-option prefix as clap itself reads it: `Err` is that prefix's own
/// parse error, already formatted with the direct usage line.
fn launch_prefix_error(prefix: &[OsString]) -> Option<clap::Error> {
    launch_prefix_command().try_get_matches_from(prefix).err()
}

/// The command a launch-option prefix is read with: the launch options alone,
/// no positional/subcommand grammar, no help/version flag, and the direct usage
/// line so a surfaced prefix error names the direct forms. Environment bindings
/// are removed so the check is about argv only; the full parse still validates
/// the environment.
fn launch_prefix_command() -> clap::Command {
    command_without_launch_env(
        &run::Args::augment_args(clap::Command::new("agent-vm"))
            .disable_help_flag(true)
            .disable_version_flag(true)
            .override_usage(run::DIRECT_USAGE),
    )
}

/// The prefix error kinds whose text names launcher options and the typed value
/// supplied to them, never a free-form token. Surfacing these cannot echo argv
/// that a scrubbed route withheld; a prefix that failed on any other shape keeps
/// clap's separator-form diagnostic instead.
fn reportable_prefix_error(kind: clap::error::ErrorKind) -> bool {
    use clap::error::ErrorKind;
    matches!(
        kind,
        ErrorKind::InvalidValue
            | ErrorKind::ValueValidation
            | ErrorKind::ArgumentConflict
            | ErrorKind::MissingRequiredArgument
            | ErrorKind::NoEquals
    )
}

/// A fixed-value direct usage error: the direct usage lines, never rendered
/// argv and never a value-bearing clap context.
fn direct_usage_error(kind: clap::error::ErrorKind, text: impl std::fmt::Display) -> clap::Error {
    clap::Command::new("agent-vm")
        .override_usage(run::DIRECT_USAGE)
        .error(kind, text)
}

/// The newtype's own validation as a usage error (status 2). The message names
/// the position of an invalid argument, never its bytes.
fn direct_program_error(error: &crate::launch_target::DirectCommandError) -> clap::Error {
    use crate::launch_target::DirectCommandError;
    let kind = match error {
        DirectCommandError::MissingProgram => clap::error::ErrorKind::MissingRequiredArgument,
        DirectCommandError::EmptyProgram | DirectCommandError::NonUnicode { .. } => {
            clap::error::ErrorKind::ValueValidation
        }
    };
    direct_usage_error(kind, error)
}

/// Every **launch option**, read from [`run::Args`] itself so a new launch
/// option is covered without a list to keep in step.
fn launch_options() -> Vec<clap::Arg> {
    run::Args::augment_args(clap::Command::new("launch-options"))
        .get_arguments()
        .cloned()
        .collect()
}

/// Refuse a numeric launch environment value without echoing it. Image's only
/// clap-layer parse failure is non-UTF-8 input, whose clap diagnostic is already
/// value-free; it needs no replacement.
fn numeric_launch_env_refusal(
    command: &clap::Command,
    error: &clap::Error,
    argv: &[OsString],
) -> Option<String> {
    use clap::error::{ContextKind, ContextValue};

    let ContextValue::String(invalid_arg) = error.get(ContextKind::InvalidArg)? else {
        return None;
    };
    let option = launch_options().into_iter().find(|option| {
        let Some(env) = option.get_env().and_then(|env| env.to_str()) else {
            return false;
        };
        let Some(long) = option.get_long() else {
            return false;
        };
        let Some(value_name) = option.get_value_names().and_then(|names| names.first()) else {
            return false;
        };
        matches!(
            env,
            "AGENT_VM_MEMORY_GIB" | "AGENT_VM_CPUS" | "AGENT_VM_ROOT_DISK_GIB"
        ) && invalid_arg == &format!("--{long} <{value_name}>")
    })?;
    let env = option.get_env()?.to_str()?;
    let flag = format!("--{}", option.get_long()?);
    std::env::var_os(env)?;

    // A repeat of the same clap failure without launch environment bindings
    // proves the command line supplied it. Any other result could be an
    // environment-sourced value, so refuse without echoing the value.
    let repeated = command_without_launch_env(command)
        .try_get_matches_from(argv)
        .err()
        .is_some_and(|retry| {
            retry.kind() == error.kind()
                && matches!(
                    retry.get(ContextKind::InvalidArg),
                    Some(ContextValue::String(retry_arg)) if retry_arg == invalid_arg
                )
        });
    (!repeated).then(|| format!("refused `{flag}` from `{env}`; its value is not shown"))
}

/// Remove only the top-level launch options' env bindings. Built-in
/// subcommands keep their own bindings (notably image pull/setup's --image).
fn command_without_launch_env(command: &clap::Command) -> clap::Command {
    let launch = launch_options();
    command.clone().mut_args(|arg| {
        if launch.iter().any(|option| option.get_id() == arg.get_id()) {
            arg.env(None)
        } else {
            arg
        }
    })
}

/// A launch option's environment binding (`AGENT_VM_MEMORY_GIB`, `AGENT_VM_CPUS`,
/// `AGENT_VM_ROOT_DISK_GIB`, `AGENT_VM_IMAGE_TAG`) lives on the top-level command, so clap
/// reads and
/// validates it for every verb. A malformed value must still fail a launch,
/// but must not take down a built-in that never reads it — `doctor` reports an
/// unreadable `AGENT_VM_IMAGE_TAG` itself. So retry without those bindings,
/// and keep the retry only when the verb does not launch.
fn reparse_without_launch_env(
    command: &clap::Command,
    argv: &[OsString],
    catalog: CatalogRef<'_>,
) -> Option<clap::ArgMatches> {
    let matches = command_without_launch_env(command)
        .try_get_matches_from(argv)
        .ok()?;
    let verb = matches.subcommand_name()?;
    // `run` launches even though it is a fixed subcommand name, so malformed
    // launch environment fails a ready direct launch instead of being retried
    // away. A broken catalog keeps the retry precedence and then reports the
    // actual config failure.
    let launches = catalog.is_ok()
        && (verb == crate::launch_target::DIRECT_RUN_VERB || !BUILTIN_SUBCOMMANDS.contains(&verb));
    (!launches).then_some(matches)
}

/// A built-in takes no launch options. Only a value typed on the command
/// line counts: an environment variable (`AGENT_VM_IMAGE_TAG`, …) or a default
/// is not a misplaced option. Names the first one in argv and never a value,
/// so the message is safe on the `secret` route.
fn reject_launch_options(
    command: &mut clap::Command,
    matches: &clap::ArgMatches,
    verb: &str,
) -> Result<()> {
    let misplaced = launch_options()
        .into_iter()
        .filter(|option| {
            matches.value_source(option.get_id().as_str())
                == Some(clap::parser::ValueSource::CommandLine)
        })
        .min_by_key(|option| matches.index_of(option.get_id().as_str()));
    match misplaced {
        None => Ok(()),
        Some(option) => {
            let long = option
                .get_long()
                .unwrap_or_else(|| option.get_id().as_str());
            Err(anyhow::Error::new(command.error(
                clap::error::ErrorKind::ArgumentConflict,
                format!(
                    "the launch option '--{long}' cannot be used with '{verb}': \
                     launch options apply only to tool verbs \
                     (agent-vm [launch options] <tool>)"
                ),
            )))
        }
    }
}

/// The terminal controls are direct-only: a catalog or `shell` launch keeps its
/// own behavior instead of silently accepting a flag that cannot apply to it.
///
/// This is a new error for a formerly unknown flag, never a change to a valid
/// legacy launch: nothing that worked before stops working, and the message
/// names both direct forms instead of pretending the flag was forwarded.
fn reject_direct_terminal_options(
    command: &mut clap::Command,
    matches: &clap::ArgMatches,
    args: &run::Args,
) -> Result<()> {
    if !args.has_direct_terminal_override() {
        return Ok(());
    }
    // Name the option the user actually typed, first in argv when both are
    // present (clap rejects that combination before dispatch).
    let first = ["tty", "no_tty"]
        .into_iter()
        .filter(|id| matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine))
        .min_by_key(|id| matches.index_of(id));
    let spelling = match first {
        Some("tty") => "--tty (-t)",
        _ => "--no-tty (-T)",
    };
    Err(anyhow::Error::new(command.error(
        clap::error::ErrorKind::ArgumentConflict,
        format!(
            "{spelling} applies only to direct commands; use \
             agent-vm [launch options] run PROGRAM or agent-vm [launch options] -- PROGRAM"
        ),
    )))
}

/// Levenshtein distance. Small inputs (subcommand names) so the simple
/// two-row DP is plenty.
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            current[j + 1] = (previous[j + 1] + 1)
                .min(current[j] + 1)
                .min(previous[j] + cost);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

fn is_image_import_route(argv: &[OsString]) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let tokens: Vec<&[u8]> = argv
        .iter()
        .map(|token| token.as_os_str().as_bytes())
        .collect();
    route_is_image_import_tokens(&tokens)
}

/// The fixed usage line for `image import`; names the optional-`--tag` form
/// truthfully rather than clap's rendering of the current argv.
const IMAGE_IMPORT_USAGE: &str =
    "agent-vm image import <--docker <REF> [--tag <REF>]|--input <PATH> --tag <REF>>";

/// A value-free `agent-vm image import` usage error with our own fixed usage
/// and the caller's fixed text. Never renders the original clap error, which
/// may carry arbitrary supplied values.
fn import_usage_error(
    command: &clap::Command,
    kind: clap::error::ErrorKind,
    text: impl Into<String>,
) -> clap::Error {
    let mut import = command
        .find_subcommand("image")
        .and_then(|image| image.find_subcommand("import"))
        .cloned()
        .unwrap_or_else(|| clap::Command::new("import"))
        .bin_name("agent-vm image import")
        .override_usage(IMAGE_IMPORT_USAGE);
    import.error(kind, text.into())
}

fn import_argv_error(command: &clap::Command, error: &clap::Error) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let text = match error.kind() {
        ErrorKind::ArgumentConflict => "`agent-vm image import` accepts exactly one source, --docker REF or --input PATH, and at most one --tag REF; the arguments are not shown".to_string(),
        ErrorKind::MissingRequiredArgument => "`agent-vm image import` needs exactly one source, --docker REF or --input PATH; --tag REF is required with --input and defaults to --docker".to_string(),
        // The argument is accepted; its value is missing (`--tag` last on the
        // line). Never clap's own rendering: it would restate the argv.
        ErrorKind::InvalidValue => {
            "`agent-vm image import`: an option is missing its value; the arguments are not shown".to_string()
        }
        ErrorKind::ValueValidation => {
            match (error.get(ContextKind::InvalidArg), std::error::Error::source(error)) {
                (Some(ContextValue::String(arg)), Some(reason)) if arg == "--tag <REF>" || arg == "--docker <REF>" => format!("invalid value for {arg}: {reason}"),
                _ => "`agent-vm image import`: an argument value was rejected; the value is not shown".to_string(),
            }
        }
        _ => "`agent-vm image import` does not accept that argument; the arguments are not shown. Supported: --docker REF [--tag REF] | --input PATH --tag REF".to_string(),
    };
    import_usage_error(command, error.kind(), text)
}

/// Post-parse validation for built-in inputs whose value clap accepts but whose
/// verb cannot act on it. Runs on the ready *and* the broken catalog path, and
/// is input-only: it stats no file and resolves no configuration.
///
/// Deliberately exhaustive over `Cmd` so a new verb must state whether it needs
/// this. Today only `image import` does: its result reference can be inferred
/// from `--docker`, which must be refused as a usage error (exit 2) before the
/// MSB prologue rather than surfacing later as an operational failure.
fn validate_builtin_args(command: &clap::Command, cmd: &Cmd) -> Result<()> {
    let validated = match cmd {
        Cmd::Image(args) => args.validate_result_reference(),
        Cmd::Setup(_)
        | Cmd::Msb(_)
        | Cmd::Clipboard(_)
        | Cmd::Doctor(_)
        | Cmd::Secret(_)
        | Cmd::Tools(_)
        | Cmd::Access(_)
        | Cmd::Config(_)
        | Cmd::InterceptHook(_)
        | Cmd::NotifyClick(_) => Ok(()),
    };
    validated.map_err(|error| {
        // The value-free reason is fixed text from the result-reference or
        // inference boundary; the rejected token is never attached.
        anyhow::Error::new(import_usage_error(
            command,
            clap::error::ErrorKind::ValueValidation,
            format!("`agent-vm image import`: {error}"),
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CatalogRef, ConfigPaths, LoadFailure, RESERVED_TOOL_NAMES};
    use std::path::{Path, PathBuf};

    const MYTOOL: &str = "[[tools]]\nname = \"mytool\"\ncommand = \"my-agent\"\n";
    const SHELL_ONLY: &str =
        "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ninteractive_shell = true\n";

    fn launch_of(dispatch: Dispatch) -> (Box<run::Args>, Vec<String>) {
        match dispatch {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
                args,
                target: LaunchTarget::Tool { tool_args, .. },
                ..
            }) => (args, tool_args),
            _ => panic!("expected a tool launch"),
        }
    }

    #[test]
    fn launch_options_before_the_verb_configure_the_launch() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let (args, tool_args) = launch_of(
            parse_from(
                [
                    "agent-vm", "--mount", "/x", "--memory", "4", "mytool", "--resume",
                ],
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert_eq!(args.mount, ["/x"]);
        assert_eq!(args.memory, 4);
        assert_eq!(tool_args, ["--resume"]);
        let (args, tool_args) = launch_of(
            parse_from(
                [
                    "agent-vm",
                    "--memory",
                    "4",
                    "--cpus",
                    "2",
                    "-p",
                    "8080:3000",
                    "--root",
                    "--no-git",
                    "mytool",
                ],
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert_eq!(args.memory, 4);
        assert!(args.root);
        assert!(tool_args.is_empty());
        let (args, tool_args) = launch_of(
            parse_from(
                ["agent-vm", "--image", "x", "shell", "my-program"],
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert!(args.image.requested().unwrap().is_some());
        assert_eq!(tool_args, ["my-program"]);
    }

    #[test]
    fn every_token_after_the_verb_is_a_tool_argument() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        for tokens in [
            vec!["--mount", "/x", "--root", "--image", "y"],
            vec!["--help"],
            vec!["-h"],
            vec!["help"],
            vec!["-V"],
            vec!["--", "foo"],
            vec!["--", "--", "x"],
            vec!["--"],
            vec!["a", "--", "b"],
            vec![],
        ] {
            let argv: Vec<_> = ["agent-vm", "mytool"]
                .into_iter()
                .chain(tokens.iter().copied())
                .collect();
            let (args, tool_args) = launch_of(parse_from(argv, Ok(report_from(MYTOOL))).unwrap());
            assert_eq!(tool_args, tokens);
            assert!(args.mount.is_empty());
            assert!(!args.root);
            assert!(args.image.requested().unwrap().is_none());
        }
    }

    #[test]
    fn a_launch_option_before_a_builtin_is_a_usage_error() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        for broken in [false, true] {
            for (argv, option, verb) in [
                (
                    vec!["agent-vm", "--mount", "/x", "doctor"],
                    "--mount",
                    "doctor",
                ),
                (vec!["agent-vm", "-p", "1:2", "setup"], "--publish", "setup"),
                (
                    vec!["agent-vm", "--root", "--mount", "/x", "doctor"],
                    "--root",
                    "doctor",
                ),
                (
                    vec!["agent-vm", "--mount", "sk-ant-REAL-VALUE", "secret", "ls"],
                    "--mount",
                    "secret",
                ),
                (
                    vec!["agent-vm", "--root", "tools", "print"],
                    "--root",
                    "tools",
                ),
            ] {
                let config = if broken {
                    load_error(anyhow::anyhow!("broken"))
                } else {
                    Ok(report_from(MYTOOL))
                };
                let error = parse_from(argv, config).err().expect("misplaced option");
                let usage = error.downcast_ref::<clap::Error>().unwrap();
                assert_eq!(usage.kind(), clap::error::ErrorKind::ArgumentConflict);
                assert_eq!(usage.exit_code(), 2);
                let text = usage.to_string();
                assert!(
                    text.contains(&format!("'{option}'")) && text.contains(&format!("'{verb}'")),
                    "{text}"
                );
                assert!(!text.contains("sk-ant"));
            }
        }
    }

    #[test]
    fn environment_values_are_not_misplaced_launch_options() {
        let mut env = crate::test_env::guard();
        env.set_var("AGENT_VM_IMAGE_TAG", "env:1");
        env.set_var("AGENT_VM_MEMORY_GIB", "4");
        env.remove_var("AGENT_VM_CPUS");
        for broken in [false, true] {
            for verb in ["setup", "doctor"] {
                let config = if broken {
                    load_error(anyhow::anyhow!("broken"))
                } else {
                    Ok(report_from(MYTOOL))
                };
                assert!(matches!(
                    parse_from(["agent-vm", verb], config).unwrap(),
                    Dispatch::PreRuntime(_)
                        | Dispatch::MsbPassthrough(_)
                        | Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Setup { .. })
                        | Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image { .. })
                ));
            }
        }
    }

    #[test]
    fn malformed_numeric_launch_environment_is_value_free_but_inline_is_clap() {
        let mut env = crate::test_env::guard();
        env.remove_var("AGENT_VM_IMAGE_TAG");
        for (name, flag, value_name) in [
            ("AGENT_VM_MEMORY_GIB", "--memory", "GIB"),
            ("AGENT_VM_CPUS", "--cpus", "N"),
        ] {
            env.remove_var("AGENT_VM_MEMORY_GIB");
            env.remove_var("AGENT_VM_CPUS");
            env.set_var(name, "REDACTION_CANARY");
            let error = usage_error(parse_from(
                ["agent-vm", "run", "p"],
                Ok(report_from(SHELL_ONLY)),
            ));
            assert_eq!(error.exit_code(), 2);
            let text = error.to_string();
            assert!(text.contains(&format!("`{flag}` from `{name}`")), "{text}");
            assert!(!text.contains("REDACTION_CANARY"), "{text}");
            assert!(
                text.contains("For more information, try '--help'."),
                "{text}"
            );

            assert!(matches!(
                parse_from(["agent-vm", "doctor"], Ok(report_from(SHELL_ONLY))).unwrap(),
                Dispatch::PreRuntime(_)
                    | Dispatch::MsbPassthrough(_)
                    | Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Setup { .. })
                    | Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image { .. })
            ));

            env.remove_var(name);
            let error = usage_error(parse_from(
                ["agent-vm", flag, "REDACTION_CANARY", "run", "p"],
                Ok(report_from(SHELL_ONLY)),
            ));
            assert_eq!(error.exit_code(), 2);
            let text = error.to_string();
            assert!(
                text.contains(&format!(
                    "invalid value 'REDACTION_CANARY' for '{flag} <{value_name}>'"
                )),
                "{text}"
            );
        }
    }

    #[test]
    fn numeric_launch_env_source_detection_ignores_guest_and_tool_arguments() {
        let mut env = crate::test_env::guard();
        env.remove_var("AGENT_VM_CPUS");
        env.remove_var("AGENT_VM_IMAGE_TAG");
        env.set_var("AGENT_VM_MEMORY_GIB", "CANARY_ENV");

        let typed = usage_error(parse_from(
            ["agent-vm", "--memory", "CANARY_TYPED", "run", "p"],
            Ok(report_from(SHELL_ONLY)),
        ));
        let text = typed.to_string();
        assert!(
            text.contains("invalid value 'CANARY_TYPED' for '--memory <GIB>'"),
            "{text}"
        );
        assert!(!text.contains("CANARY_ENV"), "{text}");

        for argv in [
            vec!["agent-vm", "run", "p", "--memory", "4"],
            vec!["agent-vm", "shell", "--memory", "4"],
        ] {
            let error = usage_error(parse_from(argv, Ok(report_from(SHELL_ONLY))));
            let text = error.to_string();
            assert!(
                text.contains("refused `--memory` from `AGENT_VM_MEMORY_GIB`"),
                "{text}"
            );
            assert!(!text.contains("CANARY_ENV"), "{text}");
        }

        let direct = usage_error(parse_from(
            ["agent-vm", "run", "p", "--memory", "4"],
            Ok(report_from(SHELL_ONLY)),
        ));
        assert!(direct.to_string().contains(run::DIRECT_USAGE));
    }

    #[test]
    fn malformed_image_environment_is_already_value_free() {
        let mut env = crate::test_env::guard();
        env.remove_var("AGENT_VM_MEMORY_GIB");
        env.remove_var("AGENT_VM_CPUS");
        env.set_var(
            "AGENT_VM_IMAGE_TAG",
            std::ffi::OsStr::from_bytes(b"REDACTION_CANARY_\xff"),
        );
        let error = usage_error(parse_from(
            ["agent-vm", "run", "p"],
            Ok(report_from(SHELL_ONLY)),
        ));
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidUtf8);
        assert_eq!(error.exit_code(), 2);
        let text = error.to_string();
        assert!(text.contains("invalid UTF-8"), "{text}");
        assert!(!text.contains("REDACTION_CANARY"), "{text}");
    }

    #[test]
    fn a_malformed_launch_env_value_fails_a_launch_but_not_a_builtin() {
        let mut env = crate::test_env::guard();
        env.set_var("AGENT_VM_MEMORY_GIB", "abc");
        env.remove_var("AGENT_VM_CPUS");
        env.remove_var("AGENT_VM_IMAGE_TAG");
        for argv in [
            vec!["agent-vm", "doctor"],
            vec!["agent-vm", "secret", "ls"],
            vec!["agent-vm", "tools", "print"],
        ] {
            assert!(matches!(
                parse_from(argv, Ok(report_from(SHELL_ONLY))).unwrap(),
                Dispatch::PreRuntime(_)
                    | Dispatch::MsbPassthrough(_)
                    | Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Setup { .. })
                    | Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image { .. })
            ));
        }
        let report = report_from(SHELL_ONLY);
        let catalog = report.catalog();
        let command = build_command(catalog);
        let argv: Vec<OsString> = ["agent-vm", "shell"].into_iter().map(Into::into).collect();
        assert_eq!(
            command
                .clone()
                .try_get_matches_from(&argv)
                .unwrap_err()
                .kind(),
            clap::error::ErrorKind::ValueValidation
        );
        assert!(reparse_without_launch_env(&command, &argv, catalog).is_none());
        let error = parse_from(
            [
                "agent-vm",
                "secret",
                "set",
                "svc",
                "--help=sk-ant-REAL-VALUE",
            ],
            Ok(report_from(SHELL_ONLY)),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains(SECRET_ARGV_ERROR));
        assert!(!error.to_string().contains("sk-ant"));
    }

    #[test]
    fn a_broken_config_still_reports_its_error_after_launch_options() {
        let mut env = crate::test_env::guard();
        env.remove_var("AGENT_VM_IMAGE_TAG");
        env.remove_var("AGENT_VM_CPUS");
        for memory in ["4", "abc"] {
            env.set_var("AGENT_VM_MEMORY_GIB", memory);
            let error = parse_from(
                ["agent-vm", "--mount", "x", "anything"],
                load_error(anyhow::anyhow!("config: broken on purpose")),
            )
            .err()
            .unwrap();
            assert!(error.to_string().contains("config: broken on purpose"));
            assert!(!error.to_string().contains("unrecognized subcommand"));
            assert!(error.downcast_ref::<clap::Error>().is_none());
        }
    }

    #[test]
    fn unknown_or_spaced_flags_before_the_verb_are_usage_errors() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let report = report_from(SHELL_ONLY);
        let command = build_command(report.catalog());
        for argv in [
            vec!["agent-vm", "--bogus", "shell"],
            vec!["agent-vm", "--allow-lan", "false", "shell"],
        ] {
            assert_eq!(
                command
                    .clone()
                    .try_get_matches_from(argv)
                    .unwrap_err()
                    .exit_code(),
                2
            );
        }
    }

    #[test]
    fn is_secret_route_finds_secret_anywhere_after_the_binary() {
        for (argv, expected) in [
            (vec!["agent-vm", "secret", "ls"], true),
            (vec!["agent-vm", "--root", "secret", "ls"], true),
            (vec!["agent-vm", "help", "secret"], true),
            (
                vec!["agent-vm", "--memory", "4", "help", "secret", "set"],
                true,
            ),
            (vec!["agent-vm"], false),
            (vec!["secret"], false),
            (vec!["agent-vm", "secretx"], false),
            (vec!["agent-vm", "shell"], false),
        ] {
            let argv: Vec<OsString> = argv.into_iter().map(Into::into).collect();
            assert_eq!(is_secret_route(&argv), expected, "{argv:?}");
        }
    }

    /// AC8/D4: there is no `--all-sessions`, and clap rejects it rather than
    /// silently ignoring a request to broadcast a live change.
    #[test]
    fn access_rejects_all_sessions_flag() {
        let _env = crate::test_env::guard();
        use clap::Parser as _;
        for argv in [
            vec!["agent-vm", "access", "allow", "abcdef01", "--all-sessions"],
            vec!["agent-vm", "access", "revoke", "10.0.0.5", "--all-sessions"],
        ] {
            // The clap layer, because `parse_from` exits the process on a clap
            // error (that is the released behaviour).
            let error = Cli::try_parse_from(argv.clone())
                .err()
                .unwrap_or_else(|| panic!("{argv:?} must be refused"));
            // The kind, not a substring: the offending token is quoted in every
            // clap error, so `text.contains("--all-sessions")` would also pass for
            // a failure that has nothing to do with the flag (C-m16).
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{argv:?}: {error}"
            );
        }
    }

    /// Ignore/unignore accept their documented scope flags; record-id stays
    /// internal and `--project`/`--session-only` remain mutually exclusive.
    #[test]
    fn access_ignore_and_unignore_scope_flags() {
        let _env = crate::test_env::guard();
        use clap::Parser as _;
        for argv in [
            vec!["agent-vm", "access", "ignore", "abcdef01", "--project"],
            vec!["agent-vm", "access", "unignore", "x.example", "--project"],
            vec![
                "agent-vm",
                "access",
                "unignore",
                "x.example",
                "--session-only",
            ],
        ] {
            Cli::try_parse_from(argv.clone())
                .unwrap_or_else(|error| panic!("{argv:?} must parse: {error}"));
        }
        for argv in [
            vec!["agent-vm", "access", "ignore", "abcdef01", "--session-only"],
            vec![
                "agent-vm",
                "access",
                "ignore",
                "abcdef01",
                "--record-id",
                "aa",
            ],
            vec![
                "agent-vm",
                "access",
                "unignore",
                "x.example",
                "--record-id",
                "aa",
            ],
        ] {
            let error = Cli::try_parse_from(argv.clone())
                .err()
                .unwrap_or_else(|| panic!("{argv:?} must be refused"));
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::UnknownArgument,
                "{argv:?}: {error}"
            );
        }
        let conflict = Cli::try_parse_from([
            "agent-vm",
            "access",
            "unignore",
            "x.example",
            "--project",
            "--session-only",
        ])
        .err()
        .expect("the two scopes conflict");
        assert_eq!(
            conflict.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "{conflict}"
        );
    }

    /// The published reference is the only place a new flag becomes findable.
    ///
    /// Every long option clap accepts, on any command and at any depth, must be
    /// spelled `--flag` in `USAGE.md`. Internal subcommands (`_...`) and clap's
    /// own `--help`/`--version` are excluded: they are hidden and are not user
    /// surface.
    #[test]
    fn usage_names_every_cli_option() {
        use clap::CommandFactory as _;
        let usage = include_str!("../../../USAGE.md");

        fn walk(command: clap::Command, usage: &str, missing: &mut Vec<String>) {
            for arg in command.get_arguments() {
                if arg.is_hide_set() {
                    continue;
                }
                let Some(long) = arg.get_long() else { continue };
                if matches!(long, "help" | "version") {
                    continue;
                }
                if !usage.contains(&format!("--{long}")) {
                    missing.push(format!("--{long}"));
                }
            }
            for sub in command.get_subcommands() {
                if sub.get_name().starts_with('_') {
                    continue;
                }
                walk(sub.clone(), usage, missing);
            }
        }

        let mut missing = Vec::new();
        walk(Cli::command(), usage, &mut missing);
        assert!(
            missing.is_empty(),
            "USAGE.md does not document: {missing:?}"
        );
    }

    /// C1: the report's `--all`/`--session` beside a verb are refused, not
    /// accepted-and-dropped.
    ///
    /// `access --all allow <ID>` used to parse, validate `--session` and then
    /// return from `run_allow` without either flag being read — a request the tool
    /// silently did not perform, on an authority verb. clap makes the two shapes
    /// mutually exclusive, so the mix is an unknown argument.
    #[test]
    fn access_report_flags_conflict_with_a_subcommand() {
        let _env = crate::test_env::guard();
        use clap::Parser as _;
        for argv in [
            vec!["agent-vm", "access", "--all", "allow", "abcdef01"],
            vec![
                "agent-vm",
                "access",
                "--session",
                "abcdef01",
                "allow",
                "abcdef01",
            ],
            vec!["agent-vm", "access", "--all", "revoke", "10.0.0.5"],
            vec!["agent-vm", "access", "--session", "abcdef01", "allowances"],
            vec!["agent-vm", "access", "--all", "egress"],
            vec!["agent-vm", "access", "--session", "abcdef01", "egress"],
        ] {
            let error = Cli::try_parse_from(argv.clone())
                .err()
                .unwrap_or_else(|| panic!("{argv:?} must be refused"));
            // clap's own `ArgumentConflict` for the mutually exclusive shape.
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{argv:?}: {error}"
            );
        }
        // The report itself still takes both flags, and the verbs keep their own
        // `--session` in the subcommand position.
        for argv in [
            vec!["agent-vm", "access", "--all"],
            vec!["agent-vm", "access", "--session", "abcdef01"],
            vec![
                "agent-vm",
                "access",
                "allow",
                "abcdef01",
                "--session",
                "abcdef01",
            ],
            vec!["agent-vm", "access", "allowances", "--session", "abcdef01"],
            vec!["agent-vm", "access", "egress"],
            vec!["agent-vm", "access", "egress", "--session", "abcdef01"],
        ] {
            assert!(Cli::try_parse_from(argv.clone()).is_ok(), "{argv:?}");
        }
    }

    /// A `ConfigReport` loaded from `body` in a throwaway project file. `load`
    /// reads the file eagerly, so the temp dir is gone by the time this
    /// returns.
    fn report_from(body: &str) -> ConfigReport {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("config.toml");
        std::fs::write(&project, body).unwrap();
        crate::config::load(&ConfigPaths::for_test(
            Some(dir.path().join("no-user-config.toml")),
            project,
        ))
        .expect("the fixture config parses")
    }

    fn load_error(error: anyhow::Error) -> std::result::Result<ConfigReport, LoadFailure> {
        Err(LoadFailure::from(error))
    }

    fn load_failure(
        result: std::result::Result<ConfigReport, anyhow::Error>,
    ) -> std::result::Result<ConfigReport, LoadFailure> {
        result.map_err(LoadFailure::from)
    }

    /// A typed error that proves an owned error survives dispatch instead of
    /// being flattened to its rendered text.
    #[derive(Debug)]
    struct SeededLoadError;

    impl std::fmt::Display for SeededLoadError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("seeded load error")
        }
    }

    impl std::error::Error for SeededLoadError {}

    fn assert_seeded_error_identity(error: &anyhow::Error, outer: &str) {
        assert!(
            error.downcast_ref::<SeededLoadError>().is_some(),
            "the typed error must survive, not just its text: {error:#}"
        );
        let chain: Vec<String> = error.chain().map(ToString::to_string).collect();
        assert_eq!(chain.len(), 2, "{chain:?}");
        assert!(chain[0].contains(outer), "{chain:?}");
        assert!(chain[1].contains("seeded load error"), "{chain:?}");
    }

    /// The catalog a user reaches after `agent-vm tools print >
    /// ~/.config/agent-vm/config.toml`, so a fixture does not depend on the
    /// developer's `$HOME` or cwd (#750).
    fn default_report() -> ConfigReport {
        crate::config::starter_report().expect("the printed starter resolves")
    }

    fn default_command() -> clap::Command {
        let report = default_report();
        build_command(report.catalog())
    }

    fn subcommand_names(command: &clap::Command) -> Vec<String> {
        command
            .get_subcommands()
            .map(|sub| sub.get_name().to_string())
            .collect()
    }

    // -- T6: registration is exactly the built-ins plus the tools ----------

    #[test]
    fn default_catalog_registers_builtins_then_tools_in_order() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let mut command = default_command();
        // `build()` runs clap's `_check_help_and_version`, which is what
        // registers the synthesized `help` subcommand — so the names below are
        // the full `BUILTIN_SUBCOMMANDS` set, in registration order: fixed
        // built-ins, then tools in catalog order, then clap's `help` last.
        command.build();
        let names = subcommand_names(&command);

        let mut expected: Vec<String> = BUILTIN_SUBCOMMANDS
            .iter()
            .filter(|name| **name != "help")
            .map(|s| s.to_string())
            .collect();
        expected.extend(
            [
                "dsh",
                "pi",
                "codex",
                "opencode",
                "claude",
                "copilot",
                "home:shell",
                "shell",
            ]
            .iter()
            .map(|s| s.to_string()),
        );
        expected.push("help".to_string());
        assert_eq!(names, expected);
    }

    // -- T7: the two lists cannot drift -----------------------------------

    #[test]
    fn every_builtin_subcommand_is_reserved_from_tool_names() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        // Set equality, not just built-in ⊆ reserved: a reserved name with no
        // built-in would silently forbid a tool name for no reason, which is
        // the other half of the drift this test exists to catch.
        //
        // This test owns the *contents* of the reserved set. That the validator
        // rejects a reserved name is a separate mechanism test,
        // `config::tests::the_validator_rejects_a_name_from_the_reserved_set`:
        // it iterates the set, so it cannot see a name removed from it.
        let builtins: std::collections::BTreeSet<&str> =
            BUILTIN_SUBCOMMANDS.iter().copied().collect();
        let reserved: std::collections::BTreeSet<&str> =
            RESERVED_TOOL_NAMES.iter().copied().collect();
        assert_eq!(builtins, reserved);
    }

    // -- T7b: the hidden click verb is hidden, built-in and reserved -------

    #[test]
    fn the_notify_click_verb_is_hidden_builtin_and_reserved() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let report = report_from(SHELL_ONLY);
        let mut command = build_command(report.catalog());
        command.build();

        // Hidden: the verb is spawned by the notification helper, so listing it
        // under `--help` would invite a user to run a click by hand.
        let verb = command
            .find_subcommand("_notify-click")
            .expect("_notify-click is registered");
        assert!(verb.is_hide_set());
        assert!(BUILTIN_SUBCOMMANDS.contains(&"_notify-click"));
        // Reserved: a config tool of that name would be unreachable.
        assert!(RESERVED_TOOL_NAMES.contains(&"_notify-click"));
        assert_eq!(
            crate::config::tool_name_rejection("_notify-click"),
            Some(crate::config::ToolNameRejection::Reserved)
        );
    }

    // -- T8: a one-tool catalog registers only it plus the shell fallback --

    #[test]
    fn a_claude_only_catalog_registers_only_claude_and_shell() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let report = report_from(
            "[[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n",
        );
        let command = build_command(report.catalog());
        assert!(command.find_subcommand("claude").is_some());
        assert!(command.find_subcommand("shell").is_some());
        for absent in ["codex", "opencode", "copilot"] {
            assert!(
                command.find_subcommand(absent).is_none(),
                "{absent} should not be registered"
            );
        }
    }

    #[test]
    fn parse_from_carries_the_image_tiers_without_the_catalog() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        // Two nonempty image sources (the first supplying a distinct configured
        // fallback, the second an overridden source row): comparing the complete
        // `ConfiguredImages` catches a dropped or changed tier, fallback or
        // provenance, not just one reference string.
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let home = base.join("home");
        let checkout = base.join("checkout");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&checkout).unwrap();
        let project = crate::project::ProjectDir::from_path_for_tests(&checkout).unwrap();
        let first = base.join("first.toml");
        let second = base.join("second.toml");
        std::fs::write(
            &first,
            "image = \"localhost:1/a:latest\"\n[[tools]]\nname = \"t\"\ncommand = \"t\"\n",
        )
        .unwrap();
        std::fs::write(&second, "image = \"localhost:1/b:latest\"\n").unwrap();
        let config = crate::project_config::path(&home, &project);
        let store = config.parent().unwrap();
        std::fs::create_dir_all(store).unwrap();
        std::fs::set_permissions(store, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        std::fs::write(
            &config,
            format!(
                "[[sources]]\nname = \"aa\"\npath = {first:?}\ntrust = true\nallow = true\n\
                 [[sources]]\nname = \"bb\"\npath = {second:?}\ntrust = true\nallow = true\n"
            ),
        )
        .unwrap();
        let load = || {
            crate::config::load(&ConfigPaths::for_test_captured(home.clone(), &project)).unwrap()
        };
        let report = load();
        assert_eq!(
            report
                .images()
                .fallback()
                .expect("the first allowed source supplies the fallback")
                .image()
                .reference()
                .as_str(),
            "localhost:1/a:latest"
        );
        let sources = report.images().source_images();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0].alias().as_str(), "aa");
        assert_eq!(
            sources[0].image().reference().as_str(),
            "localhost:1/a:latest"
        );
        assert_eq!(sources[1].alias().as_str(), "bb");
        assert_eq!(
            sources[1].image().reference().as_str(),
            "localhost:1/b:latest"
        );
        assert!(matches!(
            sources[1].status(),
            crate::config::SourceImageStatus::OverriddenBySource(_)
        ));
        let dispatch = parse_from(["agent-vm", "t"], Ok(report)).expect("t parses");
        let expected = load();
        match dispatch {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
                target: LaunchTarget::Tool { entry, .. },
                report,
                ..
            }) => {
                assert_eq!(entry.tool().name(), "t");
                assert_eq!(report.images(), expected.images());
            }
            _ => panic!("t is a tool launch verb"),
        }

        // A project `image` suppresses the configured fallback, so the
        // populated project slot needs its own fixture to prove the carried
        // `ConfiguredImages` keeps it and its provenance.
        std::fs::write(
            &config,
            format!(
                "image = \"localhost:1/p:latest\"\n\
                 [[sources]]\nname = \"aa\"\npath = {first:?}\ntrust = true\nallow = true\n\
                 [[sources]]\nname = \"bb\"\npath = {second:?}\ntrust = true\nallow = true\n"
            ),
        )
        .unwrap();
        let report = load();
        assert_eq!(
            report
                .images()
                .project()
                .expect("the project image slot")
                .reference()
                .as_str(),
            "localhost:1/p:latest"
        );
        assert!(report.images().fallback().is_none());
        assert!(
            report
                .images()
                .source_images()
                .iter()
                .all(|source| matches!(
                    source.status(),
                    crate::config::SourceImageStatus::OverriddenByProject
                ))
        );
        let dispatch = parse_from(["agent-vm", "t"], Ok(report)).expect("t parses");
        let expected = load();
        match dispatch {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
                target: LaunchTarget::Tool { entry, .. },
                report,
                ..
            }) => {
                assert_eq!(entry.tool().name(), "t");
                assert_eq!(report.images(), expected.images());
            }
            _ => panic!("t is a tool launch verb"),
        }
    }

    /// **#395 / C1's CLI half.** The entry `parse_from` hands to dispatch is the
    /// project helper carrying the *project* `pi`'s facets, never the user's. `doctor` renders the same facts (`credentials=none;
    /// provisions=anthropic; persist=3 (own 1)`) from the same retained catalog,
    /// which `tests/config_doctor.rs` asserts through the real binary; this
    /// pins the entry the launch actually receives.
    #[test]
    fn a_project_definition_reaches_its_closure_and_the_user_keeps_its_own() {
        use crate::credential_provider::CredentialProvider;
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user.toml");
        let project = dir.path().join("project.toml");
        std::fs::write(
            &user,
            "[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\ncredentials = [\"openai\"]\npersist = [\".user-pi\"]\n",
        )
        .unwrap();
        std::fs::write(
            &project,
            "[[tools]]\nname = \"pi\"\ncommand = \"project-pi\"\n\
             credentials = [\"anthropic\", \"project-service\"]\npersist = [\".project-pi\"]\n\
             [[tools]]\nname = \"bridge\"\ncommand = \"bridge\"\ntools = [\"pi\"]\npersist = [\".bridge\"]\n\
             [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"bridge\"]\npersist = [\".helper\"]\n",
        )
        .unwrap();
        let report = crate::config::load(&ConfigPaths::for_test(Some(user), project)).unwrap();
        let dispatch = parse_from(["agent-vm", "helper"], Ok(report)).expect("helper parses");
        let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
            target: LaunchTarget::Tool { entry, .. },
            ..
        }) = dispatch
        else {
            panic!("helper is a tool launch verb");
        };

        assert_eq!(entry.tool().name(), "helper");
        assert_eq!(entry.tool().command(), "helper");
        assert_eq!(
            entry.provisioned().iter().collect::<Vec<_>>(),
            vec![CredentialProvider::Anthropic],
            "the project `pi`'s provider, not the user's OpenAI"
        );
        assert_eq!(
            entry.tool().credential_providers().iter().count(),
            0,
            "an available tool never becomes a requirement"
        );
        assert_eq!(
            entry
                .requested_names()
                .iter()
                .map(crate::secret_store::ServiceName::as_str)
                .collect::<Vec<_>>(),
            ["anthropic", "project-service"]
        );
        assert_eq!(
            entry
                .persist()
                .iter()
                .map(|path| path.as_path().to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            [".project-pi", ".bridge", ".helper"]
        );

        // The user's definition keeps its own facets under its qualified
        // spelling (`home:pi`); the project's owns the bare `pi` (#749).
        let report = crate::config::load(&ConfigPaths::for_test(
            Some(dir.path().join("user.toml")),
            dir.path().join("project.toml"),
        ))
        .unwrap();
        let dispatch = parse_from(["agent-vm", "home:pi"], Ok(report)).expect("home:pi parses");
        let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
            target: LaunchTarget::Tool { entry, .. },
            ..
        }) = dispatch
        else {
            panic!("pi is a tool launch verb");
        };
        assert_eq!(entry.tool().command(), "user-pi");
        assert_eq!(
            entry.provisioned().iter().collect::<Vec<_>>(),
            vec![CredentialProvider::OpenAi]
        );
    }

    // -- image argument: typed beats env, empty env is unset --------------

    /// The single `--image`/`AGENT_VM_IMAGE_TAG` separation table, driven
    /// through [`parse_from`] — the seam that can see clap's `ValueSource`.
    ///
    /// `image pull`'s `--image` is a target filter; its ambient input is the
    /// environment, captured independently. A typed flag therefore never masks
    /// the ambient selection, and an empty environment value is unset.
    #[test]
    fn pull_target_args_do_not_bind_the_image_environment() {
        struct Case {
            env: Option<&'static str>,
            argv: &'static [&'static str],
            filter: Option<&'static str>,
            ambient: Option<&'static str>,
        }
        impl std::fmt::Debug for Case {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("Case")
                    .field("env", &self.env)
                    .field("argv", &self.argv)
                    .field("filter", &self.filter)
                    .field("ambient", &self.ambient)
                    .finish()
            }
        }
        let cases = [
            Case {
                env: Some("env:1"),
                argv: &[],
                filter: None,
                ambient: Some("env:1"),
            },
            // A typed filter does not mask the ambient selection.
            Case {
                env: Some("env:1"),
                argv: &["--image", "cli:1"],
                filter: Some("cli:1"),
                ambient: Some("env:1"),
            },
            Case {
                env: Some("cli:1"),
                argv: &["--image", "cli:1"],
                filter: Some("cli:1"),
                ambient: Some("cli:1"),
            },
            // An empty environment value is unset, not an empty reference.
            Case {
                env: Some(""),
                argv: &[],
                filter: None,
                ambient: None,
            },
            Case {
                env: Some(""),
                argv: &["--image", "cli:1"],
                filter: Some("cli:1"),
                ambient: None,
            },
            Case {
                env: None,
                argv: &[],
                filter: None,
                ambient: None,
            },
        ];

        let mut env = crate::test_env::guard();
        for case in cases {
            match case.env {
                Some(value) => env.set_var("AGENT_VM_IMAGE_TAG", value),
                None => env.remove_var("AGENT_VM_IMAGE_TAG"),
            }
            let mut argv = vec!["agent-vm", "image", "pull"];
            argv.extend_from_slice(case.argv);
            let dispatch = parse_from(argv, Ok(report_from("tools = []\n")))
                .unwrap_or_else(|error| panic!("case {case:?} must parse: {error}"));
            let (filter, ambient) = match dispatch {
                Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image {
                    verb: crate::image_cmd::ImageAsync::Pull(args),
                    ..
                }) => (
                    args.filter().expect("a valid filter or none"),
                    args.ambient_override().expect("a usable ambient input"),
                ),
                _ => panic!("image pull must dispatch as a built-in"),
            };
            assert_eq!(
                filter.map(|target| target.canonical().whole()),
                case.filter.map(canonical_text),
                "{case:?}"
            );
            assert_eq!(
                ambient.map(|override_| override_.reference().as_str().to_owned()),
                case.ambient.map(str::to_owned),
                "{case:?}"
            );
        }
        env.remove_var("AGENT_VM_IMAGE_TAG");
    }

    /// A non-Unicode `AGENT_VM_IMAGE_TAG` is a typed failure of pull's own
    /// ambient input, not clap's env parsing: the exact text is the one the
    /// launch selector already reports.
    #[test]
    fn a_pull_ambient_input_must_be_unicode() {
        let args = crate::pull::Args::for_test(None, crate::boot_image::EnvOverride::Invalid);
        let error = args
            .ambient_override()
            .expect_err("invalid env is not absent");
        assert_eq!(error.to_string(), crate::pull::ENV_NOT_UNICODE_REASON);
        // A typed filter is independent of that ambient failure.
        let args =
            crate::pull::Args::for_test(Some("cli:1"), crate::boot_image::EnvOverride::Invalid);
        assert!(args.filter().is_ok());
        assert!(args.ambient_override().is_err());
    }

    /// The full canonical spelling of a reference, as a filter stores it.
    fn canonical_text(reference: &str) -> String {
        crate::image_acquire::OciTarget::parse(reference)
            .expect("the fixture reference is valid")
            .canonical()
            .whole()
    }

    /// Every dispatch arm that carries the image argument decides its own
    /// inputs. The launch arm and `setup` reconcile clap's value source; the two
    /// `image pull` arms carry an independent filter plus the captured
    /// ambient environment, so a typed flag there does not mask the env.
    #[test]
    fn every_dispatch_arm_reconciles_the_image_arg() {
        let mut env = crate::test_env::guard();
        env.set_var("AGENT_VM_IMAGE_TAG", "env:1");

        let source_of = |requested: Option<crate::boot_image::ImageOverride>| {
            requested.map(|override_| override_.source())
        };

        // The launch arm (a tool verb): env only.
        let dispatch = parse_from(["agent-vm", "shell"], Ok(report_from("tools = []\n")))
            .expect("shell parses");
        match dispatch {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { args, .. }) => {
                assert_eq!(
                    source_of(args.image.requested().unwrap()),
                    Some(OverrideSource::Environment)
                );
            }
            _ => panic!("shell is a launch verb"),
        }

        // The launch arm with a typed flag beats the env.
        let dispatch = parse_from(
            ["agent-vm", "--image", "cli:1", "shell"],
            Ok(report_from("tools = []\n")),
        )
        .expect("shell parses");
        match dispatch {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { args, .. }) => {
                let requested = args.image.requested().unwrap().expect("present");
                assert_eq!(requested.reference().as_str(), "cli:1");
                assert_eq!(requested.source(), OverrideSource::CommandLine);
            }
            _ => panic!("shell is a launch verb"),
        }

        // The ready-catalog built-in arm, and the deferred-config-error arm.
        for argv in [
            vec!["agent-vm", "image", "pull", "--image", "cli:1"],
            vec!["agent-vm", "setup", "--image", "cli:1"],
        ] {
            let verb = argv[1];
            for catalog in [
                Ok(report_from("tools = []\n")),
                load_error(anyhow::anyhow!("broken")),
            ] {
                let dispatch = parse_from(argv.clone(), catalog)
                    .unwrap_or_else(|error| panic!("{verb} must parse: {error}"));
                match dispatch {
                    Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image {
                        verb: crate::image_cmd::ImageAsync::Pull(args),
                        ..
                    }) => {
                        // The typed filter is the target ...
                        assert_eq!(
                            args.filter()
                                .expect("a valid filter")
                                .expect("present")
                                .canonical()
                                .whole(),
                            canonical_text("cli:1"),
                            "{verb}"
                        );
                        // ... and the environment is still the ambient
                        // selection, which the filter must not mask.
                        let ambient = args.ambient_override().unwrap().expect("present");
                        assert_eq!(ambient.reference().as_str(), "env:1", "{verb}");
                        assert_eq!(ambient.source(), OverrideSource::Environment, "{verb}");
                    }
                    Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Setup { args, .. }) => {
                        let requested = args.image.requested().unwrap().expect("present");
                        assert_eq!(requested.reference().as_str(), "cli:1", "{verb}");
                        assert_eq!(requested.source(), OverrideSource::CommandLine, "{verb}");
                    }
                    _ => panic!("{verb} must dispatch as a built-in"),
                }
            }
        }
        env.remove_var("AGENT_VM_IMAGE_TAG");
    }

    #[test]
    fn parse_from_dispatches_a_project_tool_and_a_builtin() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let body = "[[tools]]\nname = \"mytool\"\ncommand = \"my-agent\"\nargs = [\"--fast\"]\n";

        // A launch verb carries the resolved tool and its tool arguments.
        let dispatch = parse_from(["agent-vm", "mytool", "--resume"], Ok(report_from(body)))
            .expect("mytool parses");
        match dispatch {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
                target: LaunchTarget::Tool { entry, tool_args },
                ..
            }) => {
                assert_eq!(entry.tool().name(), "mytool");
                assert_eq!(entry.tool().command(), "my-agent");
                assert_eq!(tool_args, ["--resume"]);
            }
            _ => panic!("mytool should dispatch as a tool launch"),
        }

        // A built-in still dispatches as a built-in.
        let dispatch =
            parse_from(["agent-vm", "doctor"], Ok(report_from(body))).expect("doctor parses");
        match dispatch {
            Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { .. }) => {}
            _ => panic!("expected the doctor built-in"),
        }
    }

    /// A built-in keeps the loaded report even when its catalog is a deferred
    /// fold error: the readable image tiers and `images_read` survive.
    #[test]
    fn a_builtin_keeps_a_loaded_report_after_a_deferred_catalog_error() {
        let _env = clear_launch_env();
        let report = report_from(
            "image = \"localhost:1/p:latest\"\n\
             [[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"missing\"]\n",
        );
        assert!(report.catalog().is_err());
        let dispatch = parse_from_refusing_exit(["agent-vm", "doctor"], Ok(report))
            .expect("doctor dispatches on a deferred catalog error");
        let Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { config }) = dispatch else {
            panic!("doctor is a built-in");
        };
        assert!(config.images_read());
        assert!(config.catalog().is_err());
        assert_eq!(
            config.images().project().unwrap().reference().as_str(),
            "localhost:1/p:latest"
        );
        assert!(matches!(config, ConfigState::Loaded(_)));
    }

    /// The #879 interface pin: a tool launch report carries the catalog minus
    /// the selected entry; a direct launch and a built-in keep the intact
    /// catalog.
    #[test]
    fn a_launch_report_carries_the_catalog_minus_the_selected_verb() {
        let _env = clear_launch_env();
        let body = "[[tools]]\nname = \"solo\"\ncommand = \"solo\"\n\
                    [[tools]]\nname = \"extra\"\ncommand = \"extra\"\n";
        let dispatch =
            parse_from_refusing_exit(["agent-vm", "solo"], Ok(report_from(body))).unwrap();
        let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { report, .. }) = dispatch else {
            panic!("solo is a launch");
        };
        let catalog = report.catalog().unwrap();
        assert_eq!(
            catalog
                .as_slice()
                .iter()
                .map(|entry| entry.label())
                .collect::<Vec<_>>(),
            ["extra", "shell"]
        );
        assert_eq!(
            catalog
                .declarations()
                .iter()
                .map(|entry| entry.label())
                .collect::<Vec<_>>(),
            ["extra"]
        );
        assert!(catalog.has_shell_fallback());

        let dispatch =
            parse_from_refusing_exit(["agent-vm", "shell"], Ok(report_from(body))).unwrap();
        let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { report, .. }) = dispatch else {
            panic!("shell is the fallback launch");
        };
        let catalog = report.catalog().unwrap();
        assert_eq!(
            catalog
                .as_slice()
                .iter()
                .map(|entry| entry.label())
                .collect::<Vec<_>>(),
            ["solo", "extra"]
        );
        assert!(!catalog.has_shell_fallback());
        assert_eq!(catalog.declarations().len(), 2);

        let dispatch =
            parse_from_refusing_exit(["agent-vm", "doctor"], Ok(report_from(body))).unwrap();
        let Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { config }) = dispatch else {
            panic!("doctor is a built-in");
        };
        let catalog = config.catalog().unwrap();
        assert_eq!(
            catalog
                .as_slice()
                .iter()
                .map(|entry| entry.label())
                .collect::<Vec<_>>(),
            ["solo", "extra", "shell"]
        );
        assert_eq!(catalog.declarations().len(), 2);
        assert!(catalog.has_shell_fallback());

        for tokens in [
            vec!["agent-vm", "run", "solo"],
            vec!["agent-vm", "--", "solo"],
        ] {
            let dispatch = parse_from_refusing_exit(tokens, Ok(report_from(body)))
                .expect("a direct launch parses");
            let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
                target: LaunchTarget::Direct { .. },
                report,
                ..
            }) = dispatch
            else {
                panic!("run/-- is a direct launch");
            };
            let catalog = report.catalog().unwrap();
            assert_eq!(
                catalog
                    .as_slice()
                    .iter()
                    .map(|entry| entry.label())
                    .collect::<Vec<_>>(),
                ["solo", "extra", "shell"]
            );
            assert_eq!(catalog.declarations().len(), 2);
            assert!(catalog.has_shell_fallback());
        }
    }

    // -- T5: a dangling `tools` reference degrades (D3) -------------------

    #[test]
    fn a_dangling_tools_reference_is_a_deferred_config_error() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let body = "[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"nope\"]\n";
        // A launch verb reports the config error, never clap's
        // unrecognized-subcommand, exactly like a syntactically broken config.
        let result = parse_from(["agent-vm", "t"], Ok(report_from(body)));
        let text = format!("{:#}", result.err().expect("`t` must fail"));
        // Nothing declares `nope`, so the message names the typo cause and its
        // fix rather than the cross-tier rule.
        assert!(
            text.contains("names no tool in this configuration file; declare it in this file or remove the entry"),
            "{text}"
        );
        assert!(!text.contains("cross-tier"), "{text}");
        assert!(!text.contains("unrecognized subcommand"), "{text}");
    }

    /// A configuration load error must degrade to a deferred catalog error rather
    /// than taking `doctor`/`--help` down. #738 P3: a project `[mount_sets]` is a
    /// legal inert declaration now, so this uses the replacement fixture — a
    /// project list naming a set no file declares, which is still a load error.
    #[test]
    fn a_project_config_load_error_is_a_deferred_catalog_error() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project.toml");
        std::fs::write(&project, "mounts = [\"set:nope\"]\n").unwrap();
        let load =
            || crate::config::load(&crate::config::ConfigPaths::for_test(None, project.clone()));
        assert!(matches!(
            parse_from(["agent-vm", "doctor"], load_failure(load())).unwrap(),
            Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { .. })
        ));
        assert!(matches!(
            parse_from(["agent-vm", "msb", "--version"], load_failure(load())).unwrap(),
            Dispatch::MsbPassthrough(_)
        ));
        let help = build_command(Err(&load().unwrap_err()))
            .try_get_matches_from(["agent-vm", "--help"])
            .unwrap_err();
        assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(help.to_string().contains(CONFIG_BROKEN_NOTE));
        let error = parse_from(["agent-vm", "shell"], load_failure(load()))
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.contains("no file this project reads declares mount set"),
            "{error}"
        );
    }

    #[test]
    fn parse_from_carries_the_user_network_into_a_launch() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("user.toml");
        std::fs::write(&file, "[network]\nallow_lan = true\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let load = || {
            crate::config::load(&crate::config::ConfigPaths::for_test(
                Some(file.clone()),
                dir.path().join("absent.toml"),
            ))
        };
        let expected_report = load().unwrap();
        let expected = expected_report.user_network();
        let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { report, .. }) =
            parse_from(["agent-vm", "shell"], load_failure(load())).unwrap()
        else {
            panic!("launch")
        };
        assert_eq!(report.user_network(), expected);
        assert!(matches!(
            parse_from(["agent-vm", "doctor"], load_failure(load())).unwrap(),
            Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { .. })
        ));
    }

    /// #738: both launch routes carry the load's resolver, so a CLI reference
    /// resolves the same way through `run`/`--` as through a catalog verb. A
    /// broken catalog carries empty scopes with the rest of the launch state.
    #[test]
    fn parse_from_carries_the_set_scopes_into_a_launch() {
        let _env = clear_launch_env();
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("user.toml");
        std::fs::write(
            &file,
            "[[tools]]\nname = \"fetcher\"\ncommand = \"fetcher\"\nnetwork_requests = [\"a.example\"]\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let paths = || {
            crate::config::ConfigPaths::for_test(Some(file.clone()), dir.path().join("absent.toml"))
        };
        let expected_report = crate::config::load(&paths()).unwrap();
        let expected = expected_report.set_scopes();
        for tokens in [
            vec!["agent-vm", "shell"],
            vec!["agent-vm", "run", "probe"],
            vec!["agent-vm", "--", "probe"],
        ] {
            let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { report, .. }) = parse_from(
                argv_of(&tokens),
                load_failure(crate::config::load(&paths())),
            )
            .unwrap() else {
                panic!("expected a launch: {tokens:?}")
            };
            assert_eq!(report.set_scopes().egress, expected.egress, "{tokens:?}");
            assert_eq!(report.set_scopes().mounts, expected.mounts, "{tokens:?}");
        }
    }

    #[test]
    fn parse_from_carries_the_user_mounts_into_a_launch() {
        let _env = clear_launch_env();
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("user.toml");
        std::fs::write(&file, "mounts = [\"/ref:ro\", \"/srv/data:/data:rw\"]\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let load = || {
            crate::config::load(&crate::config::ConfigPaths::for_test(
                Some(file.clone()),
                dir.path().join("absent.toml"),
            ))
        };
        // `UserMounts` compares by the facts a launch reads, not by value: it is
        // not `PartialEq` because no production caller compares two of them.
        let describe = |mounts: Option<&crate::config_mounts::UserMounts>| {
            mounts.map(|mounts| (mounts.file().to_path_buf(), mounts.len()))
        };
        let expected = load().unwrap();
        let expected = expected.user_mounts();
        assert_eq!(describe(expected), Some((file.clone(), 2)));
        // Tool and direct arms alike: config mounts are ambient, so they reach
        // every launch route, and `--mount` is not required.
        for tokens in [
            vec!["agent-vm", "shell"],
            vec!["agent-vm", "run", "probe"],
            vec!["agent-vm", "--", "probe"],
        ] {
            let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { report, .. }) =
                parse_from(argv_of(&tokens), load_failure(load())).unwrap()
            else {
                panic!("expected a launch: {tokens:?}")
            };
            assert_eq!(
                describe(report.user_mounts()),
                describe(expected),
                "{tokens:?}"
            );
        }

        // A file without `mounts` selects nothing: `None`, not an empty list.
        std::fs::write(&file, "image = \"localhost:1/only:latest\"\n").unwrap();
        let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { report, .. }) =
            parse_from(["agent-vm", "shell"], load_failure(load())).unwrap()
        else {
            panic!("launch")
        };
        assert!(report.user_mounts().is_none());

        // A `mounts` file whose catalog is broken never reaches a launch, so the
        // deferred-error path (not selection) is what a broken config reports.
        std::fs::write(
            &file,
            "mounts = [\"/ref:ro\"]\n[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"nope\"]\n",
        )
        .unwrap();
        let error = parse_from(["agent-vm", "shell"], load_failure(load()))
            .err()
            .expect("a dangling tools reference still fails the launch")
            .to_string();
        assert!(
            error.contains(
                "names no tool in this configuration file; declare it in this file or remove the entry"
            ),
            "{error}"
        );
    }

    /// A `mounts` value that fails its own checks is a *deferred* catalog error:
    /// every built-in still dispatches, help renders with the broken-config
    /// note, and a launch reports the mounts sentence rather than an
    /// unknown-subcommand failure.
    #[test]
    fn a_broken_mounts_config_is_a_deferred_catalog_error() {
        let _env = clear_launch_env();
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("user.toml");
        std::fs::write(&file, "mounts = [1]\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let load = || {
            crate::config::load(&crate::config::ConfigPaths::for_test(
                Some(file.clone()),
                dir.path().join("absent.toml"),
            ))
        };
        for (tokens, check) in [
            (
                vec!["agent-vm", "doctor"],
                matches!(
                    parse_from(["agent-vm", "doctor"], load_failure(load())).unwrap(),
                    Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { .. })
                ),
            ),
            (
                vec!["agent-vm", "msb", "--version"],
                matches!(
                    parse_from(["agent-vm", "msb", "--version"], load_failure(load())).unwrap(),
                    Dispatch::MsbPassthrough(_)
                ),
            ),
        ] {
            assert!(check, "{tokens:?} must still dispatch");
        }
        let help = build_command(Err(&load().unwrap_err()))
            .try_get_matches_from(["agent-vm", "--help"])
            .unwrap_err();
        assert_eq!(help.kind(), clap::error::ErrorKind::DisplayHelp);
        assert!(help.to_string().contains(CONFIG_BROKEN_NOTE));
        for argv in [
            vec!["agent-vm", "shell"],
            vec!["agent-vm", "run", "true"],
            vec!["agent-vm", "--", "true"],
        ] {
            let error = parse_from(argv_of(&argv), load_failure(load()))
                .err()
                .unwrap_or_else(|| panic!("{argv:?} must report the config error"))
                .to_string();
            assert!(error.contains("mounts[0]: must be a string"), "{error}");
            assert!(!error.contains("unrecognized subcommand"), "{error}");
        }
    }

    /// #396: a tool-only mount config reaches every launch route with the opt-out
    /// policy intact, and help describes the widened inheritance.
    #[test]
    fn parse_from_carries_resolved_tool_mounts_and_opt_out_policy() {
        let _env = clear_launch_env();
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("user.toml");
        std::fs::write(
            &file,
            "[[tools]]\nname = \"t\"\ncommand = \"t\"\nmounts = [\"/a:/g:ro\"]\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let load = || {
            crate::config::load(&crate::config::ConfigPaths::for_test(
                Some(file.clone()),
                dir.path().join("absent.toml"),
            ))
        };
        // A tool-only file is a mount model: the CLI must carry it, or `--mount`
        // could not resolve a set from the same file and the opt-out could not
        // report what it skipped.
        assert!(load().unwrap().user_mounts().is_some());
        for tokens in [
            vec!["agent-vm", "t"],
            vec!["agent-vm", "--no-config-mounts", "t"],
            vec!["agent-vm", "--no-config-mounts", "--mount", "/x:/y:ro", "t"],
        ] {
            let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { .. }) =
                parse_from(argv_of(&tokens), load_failure(load())).unwrap()
            else {
                panic!("expected a launch: {tokens:?}")
            };
        }
    }

    /// Long help names the widened inheritance and the opt-out's real scope.
    #[test]
    fn help_describes_tool_mount_inheritance_and_automatic_opt_out() {
        let _env = clear_launch_env();
        let report = crate::config::starter_report().unwrap();
        let mut command = crate::cli::build_command(report.catalog());
        let mut buffer = Vec::new();
        command
            .write_long_help(&mut buffer)
            .expect("long help renders");
        let help = String::from_utf8(buffer).unwrap();
        for needle in [
            "a full [[tools]] may also declare its own mounts",
            "then the launched tool's own list together with the lists of",
            "every tool it transitively references (one facet, folded in file order)",
            "inherits every same-file tool's mounts",
            "tools = [] stops inheritance, not own mounts/defaults",
            "skips both automatic config mount inputs",
        ] {
            assert!(help.contains(needle), "missing {needle:?} in:\n{help}");
        }
    }

    #[test]
    fn no_config_mounts_is_a_launch_option_before_the_verb() {
        let _env = clear_launch_env();
        use crate::mount_selection::ConfigMountPolicy;
        for tokens in [
            vec!["agent-vm", "--no-config-mounts", "shell"],
            vec!["agent-vm", "--no-config-mounts", "run", "probe"],
            vec!["agent-vm", "--no-config-mounts", "--", "probe"],
        ] {
            let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { args, target, .. }) =
                parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap()
            else {
                panic!("expected a launch: {tokens:?}")
            };
            assert_eq!(
                args.config_mount_policy(),
                ConfigMountPolicy::Suppress,
                "{tokens:?}"
            );
            // Launcher-side only: the guest program and its argv are untouched.
            if target.is_direct() {
                let (_, invocation) = target.into_parts(false);
                assert_eq!(invocation.program(), "probe", "{tokens:?}");
                assert!(invocation.argv().is_empty(), "{tokens:?}");
            }
        }

        // After the verb it belongs to the tool, which is why the opt-out is
        // documented as a launch option and never read from the forwarded list.
        let (args, tool_args) = launch_of(
            parse_from(
                ["agent-vm", "mytool", "--no-config-mounts"],
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert_eq!(args.config_mount_policy(), ConfigMountPolicy::Apply);
        assert_eq!(tool_args, ["--no-config-mounts"]);

        // Before a built-in it is a launch option used where built-ins take
        // none, so clap's existing rejection names it.
        let error = usage_error(parse_from(
            ["agent-vm", "--no-config-mounts", "doctor"],
            Ok(report_from(MYTOOL)),
        ));
        assert_eq!(error.exit_code(), 2);
        assert!(
            error
                .to_string()
                .contains("the launch option '--no-config-mounts' cannot be used with 'doctor'"),
            "{error}"
        );
    }

    /// `--git-mount` borrows the launch-option route exactly like
    /// `--no-config-mounts`: the route walker's table carries it, every verb that
    /// takes launch options accepts it, a direct command still sees its own
    /// program, and the same token after the verb is the tool's argument.
    #[test]
    fn git_mount_is_a_launch_option_before_the_verb() {
        let _env = clear_launch_env();
        use crate::git_metadata::GitMountMode;

        for tokens in [
            vec!["agent-vm", "--git-mount=rw", "shell"],
            vec!["agent-vm", "--git-mount", "rw", "shell"],
            vec!["agent-vm", "--git-mount=rw", "run", "probe"],
            vec!["agent-vm", "--git-mount", "rw", "--", "probe"],
            vec!["agent-vm", "--git-mount", "rw", "mytool"],
        ] {
            let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { args, target, .. }) =
                parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap()
            else {
                panic!("expected a launch: {tokens:?}")
            };
            assert_eq!(args.git_mount_mode(), GitMountMode::ReadWrite, "{tokens:?}");
            // Launcher-side only: a direct command's program and argv are
            // untouched by the mode.
            if target.is_direct() {
                let (_, invocation) = target.into_parts(false);
                assert_eq!(invocation.program(), "probe", "{tokens:?}");
                assert!(invocation.argv().is_empty(), "{tokens:?}");
            }
        }

        // After the verb it is the tool's own argument, so the launch keeps the
        // default: write access is never inferred from a forwarded token.
        let (args, tool_args) = launch_of(
            parse_from(
                ["agent-vm", "mytool", "--git-mount=off"],
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert_eq!(args.git_mount_mode(), GitMountMode::ReadOnly);
        assert_eq!(tool_args, ["--git-mount=off"]);

        // `off` is spelled the same way wherever launch options go.
        let (args, tool_args) = launch_of(
            parse_from(
                ["agent-vm", "--git-mount=off", "mytool"],
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert_eq!(args.git_mount_mode(), GitMountMode::Off);
        assert!(tool_args.is_empty());

        // The default is `ro`, so a launch that never mentions the flag is
        // read-only rather than writable.
        let (args, _) =
            launch_of(parse_from(["agent-vm", "mytool"], Ok(report_from(MYTOOL))).unwrap());
        assert_eq!(args.git_mount_mode(), GitMountMode::ReadOnly);

        // Before a built-in it is a launch option used where built-ins take none,
        // so clap's own rejection names it.
        let error = usage_error(parse_from(
            ["agent-vm", "--git-mount=rw", "doctor"],
            Ok(report_from(MYTOOL)),
        ));
        assert_eq!(error.exit_code(), 2);
        assert!(
            error
                .to_string()
                .contains("the launch option '--git-mount' cannot be used with 'doctor'"),
            "{error}"
        );

        // A mode outside the grammar is a usage error that lists the accepted
        // ones, so a typo never silently becomes the default. A direct route is
        // asked here because only those return clap's error to the caller instead
        // of rendering it (`parse_from`'s route policy).
        let error = usage_error(parse_from(
            ["agent-vm", "--git-mount=maybe", "--", "p"],
            Ok(report_from(MYTOOL)),
        ));
        assert_eq!(error.exit_code(), 2);
        let rendered = error.to_string();
        for value in ["ro", "rw", "off"] {
            assert!(rendered.contains(value), "missing {value} in: {rendered}");
        }
    }

    // -- Direct terminal options (issue #400) ----------------------------

    /// The launch options (not the target) of a dispatch, so a test can assert
    /// what the user asked for before the host's descriptors decide the mode.
    fn launch_args_of(dispatch: Dispatch) -> Box<run::Args> {
        match dispatch {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { args, .. }) => args,
            _ => panic!("expected a launch"),
        }
    }

    fn terminal_policy_of(tokens: &[&str]) -> crate::direct_terminal::TerminalPolicy {
        launch_args_of(parse_from(argv_of(tokens), Ok(report_from(MYTOOL))).unwrap())
            .direct_terminal_policy()
            .expect("no flag conflict")
    }

    #[test]
    fn every_terminal_alias_selects_its_policy_before_the_route() {
        let _env = clear_launch_env();
        use crate::direct_terminal::TerminalPolicy;
        // The policy the flags express, read from `Args` (this process has no
        // terminal, so a forced PTY would itself be refused here — that rule is
        // asserted separately). Both routes and both spellings per policy.
        for (tokens, expected) in [
            (vec!["agent-vm", "run", "p"], TerminalPolicy::Auto),
            (vec!["agent-vm", "--", "p"], TerminalPolicy::Auto),
            (
                vec!["agent-vm", "-T", "run", "p"],
                TerminalPolicy::ForceStream,
            ),
            (
                vec!["agent-vm", "--no-tty", "--", "p"],
                TerminalPolicy::ForceStream,
            ),
        ] {
            assert_eq!(terminal_policy_of(&tokens), expected, "{tokens:?}");
        }
        // Both force-PTY spellings parse onto the same field: with this
        // process's non-terminal stdin each one reaches the same typed refusal
        // (dispatch resolves policy before anything else), on both routes.
        for tokens in [
            vec!["agent-vm", "-t", "run", "p"],
            vec!["agent-vm", "--tty", "run", "p"],
            vec!["agent-vm", "-t", "--", "p"],
        ] {
            let error = usage_error(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))));
            assert_eq!(error.exit_code(), 2, "{tokens:?}");
            assert!(
                error
                    .to_string()
                    .contains("--tty (-t) requires terminal stdin"),
                "{tokens:?}: {error}"
            );
        }
    }

    #[test]
    fn conflicting_terminal_flags_are_a_usage_error_in_every_spelling() {
        let _env = clear_launch_env();
        for tokens in [
            vec!["agent-vm", "-t", "-T", "run", "p"],
            vec!["agent-vm", "-tT", "run", "p"],
            vec!["agent-vm", "--tty", "--no-tty", "run", "p"],
            vec!["agent-vm", "--tty", "-T", "--", "p"],
            vec!["agent-vm", "-t", "--no-tty", "run", "p"],
        ] {
            let error = usage_error(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))));
            assert_eq!(error.exit_code(), 2, "{tokens:?}");
            assert!(
                error.kind() == clap::error::ErrorKind::ArgumentConflict,
                "{tokens:?}"
            );
            // The direct usage form, not the legacy launch-option text.
            assert!(error.to_string().contains("agent-vm"), "{tokens:?}");
        }
    }

    #[test]
    fn a_suffix_terminal_token_stays_guest_argv() {
        let _env = clear_launch_env();
        for (tokens, program, argv) in [
            (
                vec!["agent-vm", "run", "printf", "%s", "--tty", "-T"],
                "printf",
                vec!["%s", "--tty", "-T"],
            ),
            (
                vec!["agent-vm", "--", "printf", "-t", "--no-tty"],
                "printf",
                vec!["-t", "--no-tty"],
            ),
            // The runner's own name and its separator stay literal too.
            (vec!["agent-vm", "run", "--tty"], "--tty", vec![]),
            (vec!["agent-vm", "run", "--", "-t"], "--", vec!["-t"]),
        ] {
            let (invocation, lowered) =
                direct_of(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap());
            assert_eq!(invocation.program(), program, "{tokens:?}");
            assert_eq!(lowered, argv, "{tokens:?}");
            // A literal suffix token never becomes a launch option: no flag, so
            // the mode is whatever the host's descriptors select.
            assert!(
                !launch_args_of(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap())
                    .has_direct_terminal_override(),
                "{tokens:?}"
            );
        }
    }

    #[test]
    fn catalog_and_shell_launches_refuse_the_terminal_options() {
        let _env = clear_launch_env();
        // Both spellings, both flag forms, and both a catalog tool and the
        // fallback `shell` verb: a prefix terminal control cannot apply to a
        // legacy launch, so it is refused instead of silently ignored.
        for tokens in [
            vec!["agent-vm", "--tty", "mytool"],
            vec!["agent-vm", "-T", "mytool"],
            vec!["agent-vm", "--no-tty", "shell"],
            vec!["agent-vm", "-t", "shell", "echo", "hi"],
        ] {
            let error = usage_error(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))));
            assert_eq!(error.exit_code(), 2, "{tokens:?}");
            let text = error.to_string();
            assert!(
                text.contains("applies only to direct commands"),
                "{tokens:?}: {text}"
            );
            assert!(
                text.contains("agent-vm [launch options] run PROGRAM"),
                "{tokens:?}: {text}"
            );
            assert!(text.contains("-- PROGRAM"), "{tokens:?}: {text}");
        }
        // Naming the option the user typed, and nothing else.
        let error = usage_error(parse_from(
            ["agent-vm", "--no-tty", "mytool"],
            Ok(report_from(MYTOOL)),
        ));
        assert!(error.to_string().contains("--no-tty (-T)"), "{error}");
    }

    #[test]
    fn a_prefix_terminal_option_after_a_tool_verb_is_the_tool_s_argument() {
        let _env = clear_launch_env();
        let (args, tool_args) = launch_of(
            parse_from(
                ["agent-vm", "mytool", "--tty", "-T"],
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert_eq!(tool_args, ["--tty", "-T"]);
        assert!(!args.has_direct_terminal_override());
    }

    #[test]
    fn builtin_verbs_keep_their_own_launch_option_rejection() {
        let _env = clear_launch_env();
        let error = usage_error(parse_from(
            ["agent-vm", "-t", "doctor"],
            Ok(report_from(MYTOOL)),
        ));
        assert_eq!(error.exit_code(), 2);
        assert!(
            error
                .to_string()
                .contains("the launch option '--tty' cannot be used with 'doctor'"),
            "{error}"
        );
    }

    #[test]
    fn forced_pty_without_terminal_stdin_wins_over_a_broken_catalog() {
        let _env = clear_launch_env();
        // The user's own mistake is reported as theirs (status 2), before the
        // deferred configuration failure and before anything could boot. The
        // test process's stdin is not a terminal, so this refusal is real.
        let error = usage_error(parse_from(
            ["agent-vm", "-t", "run", "p"],
            load_error(anyhow!("broken catalog")),
        ));
        assert_eq!(error.exit_code(), 2);
        let text = error.to_string();
        assert!(
            text.contains("--tty (-t) requires terminal stdin"),
            "{text}"
        );
        assert!(text.contains("--no-tty (-T)"), "{text}");
        assert!(!text.contains("broken catalog"), "{text}");
    }

    #[test]
    fn auto_from_this_process_streams_and_keeps_the_program() {
        let _env = clear_launch_env();
        // `cargo test` gives a non-terminal stdin and stdout, so Auto resolves
        // to streaming here; the program and its argv are untouched.
        let (invocation, argv) =
            direct_of(parse_from(["agent-vm", "run", "p", "x"], Ok(report_from(MYTOOL))).unwrap());
        assert_eq!(
            invocation.mode(),
            crate::launch_plan::ExecutionMode::DirectStream
        );
        assert_eq!(argv, ["x"]);
        // And the explicit stream override agrees with it.
        let (invocation, _) =
            direct_of(parse_from(["agent-vm", "-T", "run", "p"], Ok(report_from(MYTOOL))).unwrap());
        assert_eq!(
            invocation.mode(),
            crate::launch_plan::ExecutionMode::DirectStream
        );
    }

    // -- T10: the asymmetric broken-config acceptance criterion -----------

    #[test]
    fn a_broken_config_errors_a_launch_but_a_valid_one_errors_a_missing_tool() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        // `claude` under a broken config returns *that* error.
        let result = parse_from(
            ["agent-vm", "claude"],
            load_error(anyhow!("config: broken on purpose")),
        );
        match result {
            Err(error) => {
                let text = format!("{error:#}");
                assert!(text.contains("config: broken on purpose"), "{text}");
                assert!(!text.contains("unrecognized subcommand"), "{text}");
            }
            Ok(_) => panic!("a launch verb under a broken config must fail"),
        }

        // `codex` under a *valid* claude-only catalog is clap's unrecognized
        // subcommand, produced by the parser before `parse_from`'s dispatch.
        let report = report_from(
            "[[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n",
        );
        let error = build_command(report.catalog())
            .try_get_matches_from(["agent-vm", "codex"])
            .expect_err("codex is not registered");
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidSubcommand);
    }

    // -- T10a: an unconfigured template verb is refused with the commands --

    /// The two commands the refusal must spell out. `append` is the name list the
    /// append line carries — `pi`'s closure included, or the appended fragment
    /// would not load.
    fn assert_starter_refusal(text: &str, verb: &str, append: &str) {
        assert!(
            text.contains(&format!(
                "\"{verb}\" is not configured: agent-vm launches only tools a config file \
                 declares."
            )),
            "{text}"
        );
        assert!(
            text.contains(
                "mkdir -p ~/.config/agent-vm && agent-vm tools print > \
                 ~/.config/agent-vm/config.toml"
            ),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "agent-vm tools print {append} >> ~/.config/agent-vm/config.toml"
            )),
            "{text}"
        );
    }

    /// The parse path's two outcomes, so a test can tell a refusal we made from
    /// clap's own error: `parse_from` exits the process on the latter.
    fn refused_by_us(argv: &[&str], catalog: CatalogRef<'_>) -> String {
        let argv: Vec<OsString> = argv.iter().map(Into::into).collect();
        match parse_raw_argv(argv, catalog) {
            RawArgv::Error(error) => {
                let clap = error
                    .downcast_ref::<clap::Error>()
                    .expect("the refusal is a clap usage error");
                assert_eq!(clap.kind(), clap::error::ErrorKind::InvalidSubcommand);
                format!("{error:#}")
            }
            RawArgv::Clap(_) => panic!("clap's own error, not our refusal"),
            RawArgv::Matches(_) => panic!("parsed, not refused"),
        }
    }

    fn claps_own(argv: &[&str], catalog: CatalogRef<'_>) -> String {
        let argv: Vec<OsString> = argv.iter().map(Into::into).collect();
        match parse_raw_argv(argv, catalog) {
            RawArgv::Clap(error) => format!("{error:#}"),
            RawArgv::Error(_) => panic!("refused by us, not by clap"),
            RawArgv::Matches(_) => panic!("parsed, not refused"),
        }
    }

    fn ready(body: &str) -> ConfigReport {
        let report = report_from(body);
        assert!(report.catalog().is_ok(), "the fixture catalog resolves");
        report
    }

    /// AC2: every template name no config declares is answered with the two
    /// commands that declare it, at exit 2 — the status every unknown verb has.
    #[test]
    fn every_unconfigured_template_verb_is_refused_with_the_starter_commands() {
        let _env = crate::test_env::guard();
        let catalog = ready("");
        for (verb, append) in [
            ("dsh", "dsh"),
            // `pi`'s `tools` list is part of what it needs: `tools print pi` alone
            // would print a dangling reference.
            ("pi", "pi claude codex"),
            ("codex", "codex"),
            ("opencode", "opencode"),
            ("claude", "claude"),
            ("copilot", "copilot"),
            ("agy", "agy"),
        ] {
            let argv = ["agent-vm", verb];
            assert_starter_refusal(&refused_by_us(&argv, catalog.catalog()), verb, append);
        }

        // The same name is launchable once a config declares it, and then only the
        // *other* templates are refused — the refusal reads the catalog, not the
        // argv.
        let catalog = ready(
            "[[tools]]\nname = \"claude\"\ncommand = \"claude\"\ncredentials = [\"anthropic\"]\n",
        );
        assert!(matches!(
            parse_raw_argv(argv_of(&["agent-vm", "claude"]), catalog.catalog()),
            RawArgv::Matches(_)
        ));
        assert_starter_refusal(
            &refused_by_us(&["agent-vm", "codex"], catalog.catalog()),
            "codex",
            "codex",
        );
    }

    /// A name that is not a template keeps clap's own unrecognized-subcommand:
    /// there is no command to name, and advice about a tool that does not exist
    /// would be worse than the plain error.
    #[test]
    fn a_verb_that_is_not_a_template_keeps_claps_own_error() {
        let _env = crate::test_env::guard();
        let catalog = ready("");
        let text = claps_own(&["agent-vm", "claudeish"], catalog.catalog());
        assert!(
            text.contains("unrecognized subcommand 'claudeish'"),
            "{text}"
        );
        assert!(!text.contains("tools print"), "{text}");
        // And `shell` is the fallback, so it is not a refusal either.
        assert!(matches!(
            parse_from(["agent-vm", "shell"], Ok(report_from(""))),
            Ok(Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { .. }))
        ));
    }

    /// The `help <tool>` spelling is the same refusal, because clap validates
    /// that argument against this same command; a **nested** lookup is not, and
    /// there the refusal must not fire: "run `agent-vm tools print`" would be
    /// advice about a tool that is already configured.
    #[test]
    fn only_the_top_level_and_help_spellings_are_refused() {
        let _env = crate::test_env::guard();
        let catalog = ready("");
        assert_starter_refusal(
            &refused_by_us(&["agent-vm", "help", "claude"], catalog.catalog()),
            "claude",
            "claude",
        );
        for argv in [
            vec!["agent-vm", "help", "image", "claude"],
            vec!["agent-vm", "help", "claude", "extra"],
            vec!["agent-vm", "image", "show", "claude"],
        ] {
            let text = claps_own(&argv, catalog.catalog());
            assert!(!text.contains("not configured"), "{argv:?}: {text}");
        }
        // An option value is never a verb, so a launch that *names* a template in
        // a value is not refused.
        let argv = ["agent-vm", "--image", "claude", "shell"];
        let argv: Vec<OsString> = argv.iter().map(Into::into).collect();
        assert!(matches!(
            parse_raw_argv(argv, catalog.catalog()),
            RawArgv::Error(_) | RawArgv::Matches(_)
        ));
    }

    /// The scratch paths keep their own answers: the `secret` subtree is scrubbed
    /// by a whitelist of kinds (so a template name there can never be echoed),
    /// the direct route runs the program, and a broken catalog reports the config
    /// error first (ADR-0015 D1).
    #[test]
    fn the_scrub_direct_and_broken_paths_win_over_the_refusal() {
        let _env = crate::test_env::guard();
        let catalog = ready("");
        let argv: Vec<OsString> = ["agent-vm", "secret", "claude"]
            .iter()
            .map(Into::into)
            .collect();
        match parse_raw_argv(argv, catalog.catalog()) {
            RawArgv::Error(error) => {
                let text = format!("{error:#}");
                assert!(text.contains(SECRET_ARGV_ERROR), "{text}");
                assert!(!text.contains("not configured"), "{text}");
            }
            _ => panic!("the secret subtree must keep its own error"),
        }
        for argv in [
            vec!["agent-vm", "run", "claude"],
            vec!["agent-vm", "--", "claude"],
        ] {
            let argv: Vec<OsString> = argv.iter().map(Into::into).collect();
            assert!(
                matches!(parse_raw_argv(argv, catalog.catalog()), RawArgv::Matches(_)),
                "a direct launch of `claude` is a program, not a verb"
            );
        }
        // A broken catalog's own error, exactly as before, with no advice.
        let broken = parse_from(
            ["agent-vm", "claude"],
            load_error(anyhow!("config: broken")),
        )
        .err()
        .unwrap();
        let text = format!("{broken:#}");
        assert!(text.contains("config: broken"), "{text}");
        assert!(!text.contains("not configured"), "{text}");
    }

    /// A bare name two sources declare is a **registered** hidden verb, so the
    /// refusal never sees it: the conflict's own message names both candidates
    /// and the spellings that reach them.
    #[test]
    fn a_conflicted_bare_name_reports_the_conflict_not_the_starter() {
        let _env = crate::test_env::guard();
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let home = base.join("home");
        let checkout = base.join("checkout");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&checkout).unwrap();
        let project = crate::project::ProjectDir::from_path_for_tests(&checkout).unwrap();
        let tool = |command: &str| {
            format!(
                "[[tools]]\nname = \"claude\"\ncommand = \"{command}\"\ncredentials = [\"anthropic\"]\n"
            )
        };
        let first = base.join("first.toml");
        let second = base.join("second.toml");
        std::fs::write(&first, tool("first-claude")).unwrap();
        std::fs::write(&second, tool("second-claude")).unwrap();
        let config = crate::project_config::path(&home, &project);
        let store = config.parent().unwrap();
        std::fs::create_dir_all(store).unwrap();
        std::fs::set_permissions(store, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap();
        std::fs::write(
            &config,
            format!(
                "[[sources]]\nname = \"aa\"\npath = {first:?}\ntrust = true\nallow = true\n\
                 [[sources]]\nname = \"bb\"\npath = {second:?}\ntrust = true\nallow = true\n"
            ),
        )
        .unwrap();
        let report = crate::config::load(&ConfigPaths::for_test_captured(home.clone(), &project))
            .expect("the sources load");
        let catalog = report.catalog().unwrap();
        let conflict = catalog
            .name_conflicts()
            .first()
            .expect("the fixture conflicts");
        assert_eq!(conflict.name(), "claude");
        // The bare name parsed: it is a registered (hidden) verb, so the dispatch
        // — not the parser — owns the answer, and that answer names both
        // candidates and their qualified spellings.
        let argv: Vec<OsString> = ["agent-vm", "claude"].iter().map(Into::into).collect();
        assert!(
            matches!(parse_raw_argv(argv, report.catalog()), RawArgv::Matches(_)),
            "a conflicted bare name must parse, so its own refusal is reported"
        );
        let refusal = conflict.refusal().to_string();
        assert!(
            refusal.contains("aa:claude") && refusal.contains("bb:claude"),
            "{refusal}"
        );
        assert!(!refusal.contains("not configured"), "{refusal}");
    }

    // -- T10b: a broken config never degrades into clap's unrecognized ------

    #[test]
    fn a_broken_config_reports_its_error_and_hints_at_a_near_builtin_verb() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        // A misspelled built-in keeps clap's helpfulness, but as a hint after
        // the config error — never as clap's "unrecognized subcommand".
        let result = parse_from(
            ["agent-vm", "doctro"],
            load_error(anyhow!("config: broken on purpose")),
        );
        let text = format!("{:#}", result.err().expect("`doctro` must fail"));
        assert!(text.contains("config: broken on purpose"), "{text}");
        assert!(
            text.contains("tip: a similar subcommand exists: 'doctor'"),
            "{text}"
        );
        assert!(!text.contains("unrecognized subcommand"), "{text}");

        // A plausible *tool* name within distance 2 of a built-in (`docker` /
        // `doctor`) is not special-cased away: the config error stays primary.
        let result = parse_from(
            ["agent-vm", "docker"],
            load_error(anyhow!("config: broken on purpose")),
        );
        let text = format!("{:#}", result.err().expect("`docker` must fail"));
        assert!(text.contains("config: broken on purpose"), "{text}");
        assert!(text.contains("'doctor'"), "{text}");
        assert!(!text.contains("unrecognized subcommand"), "{text}");

        // A verb far from every built-in gets the config error and no hint.
        let result = parse_from(
            ["agent-vm", "claude"],
            load_error(anyhow!("config: broken on purpose")),
        );
        let text = format!("{:#}", result.err().expect("`claude` must fail"));
        assert!(text.contains("config: broken on purpose"), "{text}");
        assert!(!text.contains("tip:"), "{text}");
        assert!(!text.contains("unrecognized subcommand"), "{text}");
    }

    /// clap's synthesized `help <verb>` validates its positional *before*
    /// `parse_from`'s dispatch, so on the broken path it is the only
    /// `InvalidSubcommand` clap raises. It must still report the config error.
    #[test]
    fn help_for_an_unknown_verb_under_a_broken_config_reports_the_config_error() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let result = parse_from(
            ["agent-vm", "help", "claude"],
            load_error(anyhow!("config: broken on purpose")),
        );
        let text = format!("{:#}", result.err().expect("`help claude` must fail"));
        assert!(text.contains("config: broken on purpose"), "{text}");
        assert!(!text.contains("unrecognized subcommand"), "{text}");
    }

    // -- #510: `tools print` is a built-in for every catalog state ---------

    /// The printed catalog is the *binary's*, so the carried configuration must
    /// never gate the verb: a ready catalog of other tools, one that already
    /// declares `shell`, and a broken one all dispatch it, and the requested
    /// order survives parsing.
    #[test]
    fn tools_print_is_a_builtin_for_every_catalog_state() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let printed = |dispatch: Dispatch| match dispatch {
            Dispatch::PreRuntime(PreRuntimeDispatch::Tools(crate::tools_cmd::Args {
                cmd: crate::tools_cmd::ToolsCmd::Print(print),
            })) => print.names,
            _ => panic!("tools print must dispatch as a built-in"),
        };
        for config in [
            Ok(report_from(MYTOOL)),
            Ok(report_from(SHELL_ONLY)),
            load_error(anyhow!("broken on purpose")),
        ] {
            let names =
                printed(parse_from(["agent-vm", "tools", "print", "codex", "pi"], config).unwrap());
            assert_eq!(names, ["codex", "pi"]);
        }
        assert!(
            printed(parse_from(["agent-vm", "tools", "print"], Ok(report_from(MYTOOL))).unwrap())
                .is_empty()
        );

        // `tools` is a group like `image`: with no subcommand clap answers with
        // its own usage error and status 2, so a bare form never means "print
        // everything".
        let report = report_from(MYTOOL);
        let error = build_command(report.catalog())
            .try_get_matches_from(["agent-vm", "tools"])
            .expect_err("a bare group is a usage error");
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
        assert_eq!(error.exit_code(), 2);
    }

    // -- T11: the near-builtin predicate ----------------------------------

    #[test]
    fn nearest_builtin_detects_typos_and_rejects_real_verbs() {
        assert_eq!(nearest_builtin("imgae"), Some("image"));
        assert_eq!(nearest_builtin("build"), None);
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        assert_eq!(nearest_builtin("doctro"), Some("doctor"));
        assert_eq!(nearest_builtin("doctr"), Some("doctor"));
        assert_eq!(nearest_builtin("setp"), Some("setup"));
        assert_eq!(nearest_builtin("clipbord"), Some("clipboard"));
        // A plausible tool name colliding with a built-in still yields a hint.
        assert_eq!(nearest_builtin("docker"), Some("doctor"));
        assert_eq!(nearest_builtin("mcp"), Some("msb"));
        // Real launch verbs, and `shell` in particular — which is distance 2
        // from the excluded `help` — do not get a hint.
        for far in ["claude", "mytool", "codex", "shell"] {
            assert_eq!(nearest_builtin(far), None, "{far} should not be near");
        }
    }

    // -- T12: the help fixtures, pinned to an explicit config -------------

    // Clap indents blank description spacers at this width. Normalize only
    // lines containing whitespace so fixtures stay clean while still pinning
    // every meaningful character, indentation, and ordering in both help
    // renderings.
    fn normalize_help_whitespace_only_lines(help: &str) -> String {
        help.split_inclusive('\n')
            .map(|line| {
                let (content, newline) = line
                    .strip_suffix('\n')
                    .map_or((line, ""), |content| (content, "\n"));
                if content.trim().is_empty() {
                    newline.to_owned()
                } else {
                    line.to_owned()
                }
            })
            .collect()
    }

    #[test]
    fn launch_options_parse_before_the_verb_and_help_is_stable() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let report = report_from(SHELL_ONLY);
        let command = build_command(report.catalog())
            .term_width(100)
            .mut_args(|arg| arg.hide_env_values(true));
        let mut built = command.clone();
        built.build();
        assert_eq!(
            subcommand_names(&built),
            [
                "setup",
                "msb",
                "clipboard",
                "doctor",
                "secret",
                "image",
                "tools",
                "access",
                "config",
                "_intercept-hook",
                "_notify-click",
                "run",
                "shell",
                "help"
            ]
        );
        command
            .clone()
            .try_get_matches_from([
                "agent-vm",
                "-p",
                "8080:3000",
                "--publish",
                "[::1]:8081:3001/tcp",
                "--auto-publish",
                "--allow-egress",
                "10.0.0.5",
                "--allow-egress",
                "fd00::1",
                "--allow-lan",
                "--allow-host",
                "shell",
                "--agent-flag",
            ])
            .expect("every network option parses before the verb");
        let render = |argv: &[&str]| {
            let error = command
                .clone()
                .try_get_matches_from(argv)
                .expect_err("help is an Err");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp,
                "{argv:?}"
            );
            normalize_help_whitespace_only_lines(&error.to_string())
        };
        assert_help_fixture(
            "top-help-columns-100.txt",
            &render(&["agent-vm", "--help"]),
            include_str!("../tests/fixtures/top-help-columns-100.txt"),
        );
        assert_help_fixture(
            "top-short-help-columns-100.txt",
            &render(&["agent-vm", "-h"]),
            include_str!("../tests/fixtures/top-short-help-columns-100.txt"),
        );
        assert_help_fixture(
            "help-shell-columns-100.txt",
            &render(&["agent-vm", "help", "shell"]),
            include_str!("../tests/fixtures/help-shell-columns-100.txt"),
        );
        assert_help_fixture(
            "help-run-columns-100.txt",
            &render(&["agent-vm", "help", "run"]),
            include_str!("../tests/fixtures/help-run-columns-100.txt"),
        );
        // `edit` is a `config` subcommand, not a top-level verb, so the nested
        // help is what has to list it.
        assert_help_fixture(
            "help-config-columns-100.txt",
            &render(&["agent-vm", "config", "--help"]),
            include_str!("../tests/fixtures/help-config-columns-100.txt"),
        );
        assert_help_fixture(
            "help-config-edit-columns-100.txt",
            &render(&["agent-vm", "config", "edit", "--help"]),
            include_str!("../tests/fixtures/help-config-edit-columns-100.txt"),
        );
    }

    /// `UPDATE_HELP_FIXTURES=1` rewrites the pinned fixtures instead of
    /// asserting, so an intentional help change has a mechanical update path.
    /// Regenerate by running the test and writing the actual output — clap's
    /// wrapping at `term_width(100)` is unforgiving, so never hand-edit them.
    fn assert_help_fixture(name: &str, actual: &str, expected: &str) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        if std::env::var_os("UPDATE_HELP_FIXTURES").is_some() {
            std::fs::write(&path, actual).unwrap();
            return;
        }
        assert_eq!(
            actual, expected,
            "the {name} fixture drifted (rerun with UPDATE_HELP_FIXTURES=1 only if intentional)"
        );
    }

    /// The acceptance criterion "name no specific tool": neither footer nor
    /// the top-level help mentions a shipped tool by name.
    ///
    /// A **token** match, not `str::contains`: the help fixtures legitimately
    /// contain ordinary words that *contain* a tool name as a substring (the
    /// fixtures contain `copies`, which contains `pi`). The invariant is that
    /// the help text does not *name* a tool, so split the haystack on every
    /// non-name character and require no token to equal a tool name.
    #[test]
    fn the_help_text_names_no_specific_tool() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        fn named_tool(haystack: &str) -> Option<&'static str> {
            let tokens: Vec<&str> = haystack
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .collect();
            ["dsh", "pi", "claude", "codex", "opencode", "copilot", "agy"]
                .into_iter()
                .find(|tool| tokens.contains(tool))
        }

        let short = run::LAUNCH_AFTER_HELP;
        let long = run::LAUNCH_OPTIONS_LONG_HELP;
        for (what, haystack) in [
            ("TOP_AFTER_HELP", TOP_AFTER_HELP),
            (
                "help shell",
                include_str!("../tests/fixtures/help-shell-columns-100.txt"),
            ),
            (
                "help run",
                include_str!("../tests/fixtures/help-run-columns-100.txt"),
            ),
            ("the runner footer", run::DIRECT_AFTER_HELP),
            ("the runner usage", run::DIRECT_USAGE),
            ("the short launch footer", short),
            ("the long launch footer", long),
            (
                "top-help-columns-100.txt",
                include_str!("../tests/fixtures/top-help-columns-100.txt"),
            ),
            (
                "top-short-help-columns-100.txt",
                include_str!("../tests/fixtures/top-short-help-columns-100.txt"),
            ),
        ] {
            if let Some(tool) = named_tool(haystack) {
                panic!("{what} names {tool}");
            }
        }
    }

    #[test]
    fn broken_config_help_lists_builtins_and_points_at_doctor() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let command = build_command(Err(&anyhow!("broken on purpose")));
        let mut help = Vec::new();
        command
            .clone()
            .write_long_help(&mut help)
            .expect("the broken-config help renders");
        let help = String::from_utf8(help).unwrap();
        for builtin in [
            "setup",
            "msb",
            "clipboard",
            "doctor",
            "secret",
            "image",
            "tools",
            "access",
        ] {
            assert!(help.contains(builtin), "missing builtin {builtin}: {help}");
        }
        assert!(help.contains("could not be read"), "{help}");
        assert!(help.contains("agent-vm doctor"), "{help}");
    }

    // -- image group: routing, diagnostics and selection handling ------------

    #[test]
    fn is_image_import_route_finds_adjacent_pairs() {
        for (argv, expected) in [
            (vec!["av", "image", "import"], true),
            (vec!["av", "--root", "image", "import"], true),
            (vec!["av", "help", "image", "import"], true),
            (vec!["av", "image", "help", "import"], true),
            (
                vec!["av", "--memory", "4", "image", "import", "--docker", "x"],
                true,
            ),
            (vec!["av", "image", "build"], false),
            (vec!["av", "image"], false),
            (vec!["av", "import"], false),
            (vec!["av", "imagex", "import"], false),
            (vec!["av", "image", "importx"], false),
            (vec!["image", "import"], false),
            (vec!["av", "image", "build", "--tag", "image"], false),
        ] {
            assert_eq!(
                is_image_import_route(&argv.iter().map(OsString::from).collect::<Vec<_>>()),
                expected,
                "{argv:?}"
            );
        }
    }

    #[test]
    fn image_import_parse_errors_are_value_free() {
        use clap::error::ErrorKind::*;
        let mut env = crate::test_env::guard();
        for key in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(key);
        }
        let digest = format!("app:SENTINEL_A5@sha256:{}", "a".repeat(64));
        let inferred_digest = format!("app@sha256:{}", "a".repeat(64));
        for (args, kind, text) in [
            (
                vec![
                    "--docker",
                    "SENTINEL_A1",
                    "--input",
                    "SENTINEL_A2",
                    "--tag",
                    "app:dev",
                ],
                ArgumentConflict,
                "accepts exactly one source",
            ),
            (
                vec!["--tag", "app:SENTINEL_A3"],
                MissingRequiredArgument,
                "needs exactly one source",
            ),
            (
                vec!["--input", "SENTINEL_A4"],
                MissingRequiredArgument,
                "--tag REF is required with --input and defaults to --docker",
            ),
            // Omitted `--tag` + a source that cannot also be a destination:
            // post-parse validation, on both catalog paths.
            (
                vec!["--docker", inferred_digest.as_str()],
                ValueValidation,
                "`agent-vm image import`: --docker cannot supply the default --tag",
            ),
            (
                vec!["--docker", "./SENTINEL_A12"],
                ValueValidation,
                "Pass an explicit mutable --tag REF",
            ),
            (
                vec!["--docker", "x", "--tag", digest.as_str()],
                ValueValidation,
                "invalid value for --tag <REF>",
            ),
            (
                vec!["--docker", "x", "--tag", "./SENTINEL_A6"],
                ValueValidation,
                "invalid value for --tag <REF>",
            ),
            (
                vec!["--docker=-SENTINEL_A7", "--tag", "app:dev"],
                ValueValidation,
                "invalid value for --docker <REF>",
            ),
            (
                vec!["--docker=--privileged", "--tag", "app:dev"],
                ValueValidation,
                "invalid value for --docker <REF>",
            ),
            (
                vec!["--docker", "SENTINEL_A8 x", "--tag", "app:dev"],
                ValueValidation,
                "invalid value for --docker <REF>",
            ),
            (
                vec!["--docker", "x", "--tag"],
                InvalidValue,
                "an option is missing its value",
            ),
            (
                vec!["--docker", "SENTINEL_A4"],
                ValueValidation,
                "Pass an explicit mutable --tag REF",
            ),
            (
                vec![
                    "--docker",
                    "x",
                    "--tag",
                    "app:dev",
                    "--platform",
                    "SENTINEL_A9",
                ],
                UnknownArgument,
                "does not accept that argument",
            ),
            (
                vec![
                    "--docker",
                    "x",
                    "--tag",
                    "app:dev",
                    "--output",
                    "SENTINEL_A10",
                ],
                UnknownArgument,
                "does not accept that argument",
            ),
            (
                vec!["--docker", "x", "--tag", "app:dev", "--load"],
                UnknownArgument,
                "does not accept that argument",
            ),
            (
                vec!["--docker", "x", "--tag", "app:dev", "--push"],
                UnknownArgument,
                "does not accept that argument",
            ),
            (
                vec!["--docker", "x", "--tag", "app:dev", "SENTINEL_A11"],
                UnknownArgument,
                "does not accept that argument",
            ),
            (
                vec!["--docker", "x", "--tag", "app:dev", "--tag", "SENTINEL_A13"],
                ArgumentConflict,
                "accepts exactly one source",
            ),
        ] {
            for broken in [false, true] {
                let config = if broken {
                    load_error(anyhow!("broken config"))
                } else {
                    Ok(report_from("tools = []\n"))
                };
                let argv = ["agent-vm", "image", "import"]
                    .into_iter()
                    .chain(args.iter().copied());
                let error = parse_from(argv, config)
                    .err()
                    .unwrap()
                    .downcast::<clap::Error>()
                    .unwrap();
                assert_eq!(error.kind(), kind);
                assert_eq!(error.exit_code(), 2);
                let shown = error.render().to_string();
                assert!(shown.contains(text), "{shown}");
                assert!(
                    !shown.contains("SENTINEL") && !shown.contains("--privileged"),
                    "{shown}"
                );
                assert!(
                    shown.contains(
                        "Usage: agent-vm image import <--docker <REF> [--tag <REF>]|--input <PATH> --tag <REF>>"
                    ),
                    "{shown}"
                );
            }
        }
    }

    #[test]
    fn image_build_parse_errors_keep_clap_text() {
        let mut env = crate::test_env::guard();
        for key in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(key);
        }
        let digest = format!("app:SENTINEL_B1@sha256:{}", "a".repeat(64));
        let error = default_command()
            .try_get_matches_from(["agent-vm", "image", "build", "--tag", &digest])
            .unwrap_err();
        let shown = error.render().to_string();
        assert!(
            shown.contains("SENTINEL_B1")
                && shown.contains("cannot be updated by a later build or import"),
            "{shown}"
        );
    }

    #[test]
    fn image_verbs_dispatch_as_builtins_without_taking_an_image_selection() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let broken = load_error(anyhow!("config: broken on purpose"));
        for config in [Ok(report_from("tools = []\n")), broken] {
            let dispatch = parse_from(
                ["agent-vm", "image", "build", "--tag", "my-app:dev"],
                config,
            )
            .unwrap_or_else(|error| panic!("build must parse: {error:#}"));
            match dispatch {
                Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image { .. }) => {}
                _ => panic!("build must dispatch as a built-in"),
            }
        }

        for config in [
            Ok(report_from("tools = []\n")),
            load_error(anyhow!("broken config")),
        ] {
            assert!(matches!(
                parse_from(
                    [
                        "agent-vm",
                        "image",
                        "import",
                        "--input",
                        "x.tar",
                        "--tag",
                        "my-app:dev"
                    ],
                    config
                )
                .unwrap(),
                Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image { .. })
            ));
        }

        // A configured tool named `image` is rejected at validation, so it can
        // never shadow the built-in (asserted over RESERVED_TOOL_NAMES too).
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("config.toml");
        std::fs::write(
            &project,
            "[[tools]]\nname = \"image\"\ncommand = \"build\"\n",
        )
        .unwrap();
        let error = crate::config::load(&ConfigPaths::for_test(
            Some(dir.path().join("no-user-config.toml")),
            project,
        ))
        .expect_err("a tool named image must be refused");
        assert!(format!("{error:#}").contains("reserved"));
    }

    #[test]
    fn build_help_is_available_under_a_ready_and_a_broken_catalog() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        for command in [
            default_command(),
            build_command(Err(&anyhow!("broken on purpose"))),
        ] {
            let mut help = Vec::new();
            command
                .find_subcommand("image")
                .unwrap()
                .find_subcommand("build")
                .expect("build is registered")
                .clone()
                .bin_name("agent-vm image build")
                .write_long_help(&mut help)
                .expect("build help renders");
            let help = String::from_utf8(help).unwrap();
            assert!(
                help.contains("Import the built image under this reference"),
                "{help}"
            );
            assert!(help.contains("--build-arg"), "{help}");
            assert!(help.contains("--build-context <NAME=PATH>"), "{help}");
            let mut import = command
                .find_subcommand("image")
                .unwrap()
                .find_subcommand("import")
                .unwrap()
                .clone();
            let help = import.render_long_help().to_string();
            assert!(
                help.contains("--docker") && help.contains("--input"),
                "{help}"
            );
            for argv in [
                vec!["agent-vm", "image", "import", "--help"],
                vec!["agent-vm", "help", "image", "import"],
                vec!["agent-vm", "image", "help", "import"],
            ] {
                assert_eq!(
                    command
                        .clone()
                        .try_get_matches_from(argv)
                        .unwrap_err()
                        .kind(),
                    clap::error::ErrorKind::DisplayHelp
                );
            }
        }
    }

    #[test]
    fn set_default_requires_typed_target_independent_of_config_and_environment() {
        let mut env = crate::test_env::guard();
        env.set_var("AGENT_VM_IMAGE_TAG", "ignored:ambient");
        for config in [
            Ok(report_from("image = \"project:tag\"\n")),
            load_error(anyhow!("broken TOML")),
        ] {
            assert!(matches!(
                parse_from(
                    [
                        "agent-vm",
                        "image",
                        "set-default",
                        "--image",
                        "localhost:1234/a:tag"
                    ],
                    config
                )
                .unwrap(),
                Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image {
                    verb: crate::image_cmd::ImageAsync::SetDefault(_),
                    ..
                })
            ));
        }
        for args in [
            vec!["agent-vm", "image", "set-default"],
            vec!["agent-vm", "image", "set-default", "--image", "/path"],
            // Launch options precede the verb; `image` is not a tool verb.
            vec!["agent-vm", "--image", "a:tag", "image", "set-default"],
        ] {
            assert_eq!(
                default_command()
                    .try_get_matches_from(args)
                    .unwrap_err()
                    .exit_code(),
                2
            );
        }
        for args in [
            ["agent-vm", "image", "set-default", "--help"],
            ["agent-vm", "help", "image", "set-default"],
        ] {
            let error = build_command(Err(&anyhow!("broken")))
                .try_get_matches_from(args)
                .unwrap_err();
            assert_eq!(error.exit_code(), 0);
            assert!(error.to_string().contains("--image <REF>"));
        }
        let error = default_command()
            .try_get_matches_from(["agent-vm", "image", "set-default"])
            .unwrap_err();
        assert_eq!(error.exit_code(), 2);
    }

    #[test]
    fn removed_image_verbs_can_be_configured_tools_with_verbatim_arguments() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        for name in ["pull", "upgrade", "refresh"] {
            let config = format!("[[tools]]\nname = {name:?}\ncommand = \"probe\"\n");
            let (_, forwarded) = launch_of(
                parse_from(
                    ["agent-vm", name, "--image", "tool-value", "--help", "--"],
                    Ok(report_from(&config)),
                )
                .unwrap(),
            );
            assert_eq!(forwarded, ["--image", "tool-value", "--help", "--"]);
            let error = parse_from(
                ["agent-vm", name],
                load_error(anyhow!("deferred config sentinel")),
            )
            .err()
            .expect("broken catalog must not launch a tool");
            assert!(format!("{error:#}").contains("deferred config sentinel"));
        }
    }

    #[test]
    fn image_pull_takes_its_own_flag_and_removed_verbs_are_not_aliases() {
        let mut env = crate::test_env::guard();
        env.remove_var("AGENT_VM_IMAGE_TAG");
        for args in [
            vec!["agent-vm", "image", "pull", "--image", "localhost:1/a:tag"],
            vec!["agent-vm", "image", "pull"],
            vec!["agent-vm", "image", "pull", "--help"],
            vec!["agent-vm", "help", "image", "pull"],
        ] {
            // Help short-circuits as a zero-exit `Err`, so only a non-zero exit
            // is a parse failure here.
            if let Err(error) = default_command().try_get_matches_from(args.clone()) {
                assert_eq!(error.exit_code(), 0, "{args:?} must parse: {error}");
            }
        }
        for args in [
            // The launch option must not be accepted on the group.
            vec!["agent-vm", "image", "--image", "localhost:1/a:tag", "pull"],
            vec!["agent-vm", "image", "pull", "--dockerfile", "x"],
            // No verb has `--yes` any more (B4): the explicit command is the
            // consent, so the flag is an ordinary usage error, not a shim.
            vec!["agent-vm", "image", "pull", "--yes"],
            vec![
                "agent-vm",
                "image",
                "set-default",
                "--image",
                "localhost:1/a:tag",
                "--yes",
            ],
        ] {
            let error = default_command()
                .try_get_matches_from(args.clone())
                .unwrap_err();
            assert_eq!(error.exit_code(), 2, "{args:?}");
        }
        // Removed built-ins leave no alias and no hidden route. `image refresh`
        // joined them in #617: clap's usage error is the only response, even
        // for `--help`, so no old script can acquire, approve or record.
        for args in [
            vec!["agent-vm", "pull"],
            vec!["agent-vm", "upgrade"],
            vec!["agent-vm", "help", "pull"],
            vec!["agent-vm", "help", "upgrade"],
            vec!["agent-vm", "image", "refresh"],
            vec![
                "agent-vm",
                "image",
                "refresh",
                "--image",
                "localhost:1/a:tag",
            ],
            vec!["agent-vm", "image", "refresh", "--help"],
            vec!["agent-vm", "help", "image", "refresh"],
        ] {
            let error = default_command()
                .try_get_matches_from(args.clone())
                .unwrap_err();
            assert_eq!(error.exit_code(), 2, "{args:?}");
        }
    }

    /// The removed launch-time advisory leaves no alias, no deprecation hint and
    /// no environment authority. The routing rule itself is unchanged: an
    /// unknown launch option *before* the tool verb is a usage error, and every
    /// token *after* the verb is forwarded to the tool verbatim.
    #[test]
    fn removed_update_check_leaves_no_alias_and_forwards_after_the_verb() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        for argv in [
            vec!["agent-vm", "--update-check", "shell"],
            vec!["agent-vm", "--update-check", "pi", "--flag"],
            // No no-op alias and no hint spelling either.
            vec!["agent-vm", "--no-update-check", "shell"],
            vec!["agent-vm", "--update-checks", "shell"],
        ] {
            let error = default_command()
                .try_get_matches_from(argv.clone())
                .unwrap_err();
            assert_eq!(error.exit_code(), 2, "{argv:?}");
            let text = error.to_string();
            assert!(!text.contains("deprecat"), "{argv:?}: {text}");
            assert!(!text.contains("UpdateCheck"), "{argv:?}: {text}");
        }
        // After the verb it is the tool's argument, deliberately unremarked.
        let (_, forwarded) = launch_of(
            parse_from(
                ["agent-vm", "shell", "--update-check", "--"],
                Ok(report_from(
                    "[[tools]]\nname = \"probe\"\ncommand = \"probe\"\n",
                )),
            )
            .unwrap(),
        );
        assert_eq!(forwarded, ["--update-check", "--"]);
        // `--yes` is nested only: the launch and `setup` refuse it, the two
        // explicit update verbs accept it.
        let error = default_command()
            .try_get_matches_from(["agent-vm", "--yes", "shell"])
            .unwrap_err();
        assert_eq!(error.exit_code(), 2);
        for argv in [
            vec!["agent-vm", "setup", "--yes"],
            vec!["agent-vm", "image", "import", "--yes"],
            vec!["agent-vm", "image", "build", "--yes"],
        ] {
            let error = default_command()
                .try_get_matches_from(argv.clone())
                .unwrap_err();
            assert_eq!(error.exit_code(), 2, "{argv:?}");
        }
    }

    // -- P1/P2: the `secret` verbs dispatch -------------------------------

    /// The parsed `Op` of a `Cmd::Secret` dispatch, so the tests below read the
    /// same fields clap filled.
    fn secret_set_parts(dispatch: Dispatch) -> (String, Vec<String>, Option<String>) {
        match dispatch {
            Dispatch::PreRuntime(PreRuntimeDispatch::Secret(secret::Args { op })) => match op {
                secret::Op::Set {
                    service,
                    rejected_positional,
                    rejected_token,
                } => (service, rejected_positional, rejected_token),
                _ => panic!("expected `set`"),
            },
            _ => panic!("expected a `secret` built-in"),
        }
    }

    fn secret_op(dispatch: &Dispatch) -> &'static str {
        match dispatch {
            Dispatch::PreRuntime(PreRuntimeDispatch::Secret(secret::Args { op })) => match op {
                secret::Op::Set { .. } => "set",
                secret::Op::Ls => "ls",
                secret::Op::Rm { .. } => "rm",
            },
            _ => panic!("expected a `secret` built-in"),
        }
    }

    #[test]
    fn secret_verbs_dispatch_with_their_service() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let dispatch = parse_from(["agent-vm", "secret", "ls"], Ok(report_from("")))
            .expect("`secret ls` parses");
        assert_eq!(secret_op(&dispatch), "ls");

        let dispatch = parse_from(
            ["agent-vm", "secret", "set", "anthropic"],
            Ok(report_from("")),
        )
        .expect("`secret set NAME` parses");
        assert_eq!(secret_op(&dispatch), "set");
        assert_eq!(secret_set_parts(dispatch).0, "anthropic");

        let dispatch = parse_from(
            ["agent-vm", "secret", "rm", "anthropic"],
            Ok(report_from("")),
        )
        .expect("`secret rm NAME` parses");
        assert_eq!(secret_op(&dispatch), "rm");
    }

    /// P2 — the deferred-config-error path builds a different clap command
    /// (no tool subcommands, external subcommands enabled), so `secret` must
    /// be exercised there too.
    #[test]
    fn secret_verbs_still_dispatch_on_the_broken_config_path() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        for argv in [
            vec!["agent-vm", "secret", "ls"],
            vec!["agent-vm", "secret", "set", "anthropic"],
            vec!["agent-vm", "secret", "rm", "anthropic"],
        ] {
            let dispatch = parse_from(
                argv.clone(),
                load_error(anyhow!("config: broken on purpose")),
            )
            .unwrap_or_else(|error| panic!("{argv:?} must parse: {error:#}"));
            match dispatch {
                Dispatch::PreRuntime(PreRuntimeDispatch::Secret(_)) => {}
                _ => panic!("{argv:?} must dispatch as a secret built-in"),
            }
        }
    }

    // -- P5/P6: no `secret` argv shape can render a value ----------------

    /// The shapes clap itself rejects inside the `secret` subtree. The scrub
    /// replaces each with one fixed message, because clap prints supplied
    /// values on some of them (its help flag's attached value, for one). The
    /// needle is interpolated by `format!` and asserted by the same binding, so
    /// a case whose argv no longer carries the needle cannot make the leak
    /// assertion vacuous.
    #[test]
    fn clap_errors_in_the_secret_subtree_are_scrubbed() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let needle = "sk-ant-REAL-VALUE";
        let flag = format!("--{needle}");
        let attached = format!("--help={needle}");
        let argv = |parts: &[&str]| -> Vec<String> {
            parts.iter().map(|part| (*part).to_owned()).collect()
        };
        let cases = vec![
            argv(&["agent-vm", "--memory", "4", "secret", &flag]),
            argv(&["agent-vm", "--memory", "4", "secret", &attached]),
            argv(&["agent-vm", "--root", "help", "secret", needle]),
            argv(&["agent-vm", "secret", &flag]),
            argv(&["agent-vm", "secret", &attached]),
            argv(&["agent-vm", "secret", "rm", "svc", "extra"]),
            argv(&["agent-vm", "secret", "set"]),
            argv(&["agent-vm", "secret", "bogus-subcommand"]),
            // Both help entry paths descend into the subtree and can render the
            // token they were asked to explain (review finding 1).
            argv(&["agent-vm", "help", "secret", needle]),
            argv(&["agent-vm", "help", "secret", "set", needle]),
            argv(&["agent-vm", "secret", "help", needle]),
        ];
        for argv in cases {
            let error = parse_from(argv.clone(), Ok(report_from("")))
                .err()
                .unwrap_or_else(|| panic!("{argv:?} must be refused"));
            let text = format!("{error:#}");
            assert!(
                text.contains("could not parse its arguments"),
                "{argv:?}: {text}"
            );
            assert!(!text.contains(needle), "{argv:?} echoed the value: {text}");
            assert!(
                !text.contains("sk-ant"),
                "{argv:?} echoed the value: {text}"
            );
        }
    }

    /// The shapes the declared refusal arguments swallow: parsing *succeeds*,
    /// and the value can only have landed in the two refusal fields, which no
    /// code path renders. `secret::run` refuses them (see `secret.rs`'s C3).
    #[test]
    fn swallowed_argument_shapes_confine_the_value_to_the_refusal_fields() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        const SECRET: &str = "sk-ant-REAL-VALUE";
        let cases = vec![
            vec!["agent-vm", "secret", "set", "svc", SECRET],
            vec!["agent-vm", "secret", "set", "svc", "--token", SECRET],
            vec!["agent-vm", "secret", "set", "svc", "--", SECRET],
            vec!["agent-vm", "secret", "set", SECRET, "extra"],
        ];
        for argv in cases {
            let dispatch = parse_from(argv.clone(), Ok(report_from("")))
                .unwrap_or_else(|error| panic!("{argv:?} must parse: {error:#}"));
            let (service, positional, token) = secret_set_parts(dispatch);
            let value_bearing = std::iter::once(service.as_str())
                .chain(positional.iter().map(String::as_str))
                .chain(token.as_deref())
                .filter(|text| text.contains(SECRET))
                .count();
            assert_eq!(
                value_bearing, 1,
                "{argv:?} must carry the value exactly once, in the fields nothing renders"
            );
            // The value can only sit in the *name* slot if a refusal field is
            // also populated, so layer 1 still refuses it (see `secret.rs` C3)
            // rather than storing a value the user never meant as a name.
            assert!(
                service.as_str() != SECRET || !positional.is_empty() || token.is_some(),
                "{argv:?}: a value in the name slot must still be refused by layer 1"
            );
        }

        // Extra positionals after a valid name need no value at all to be
        // refused: they land in the same refusal field.
        let dispatch = parse_from(
            ["agent-vm", "secret", "set", "svc", "a", "b"],
            Ok(report_from("")),
        )
        .expect("the refusal field swallows them");
        let (service, positional, token) = secret_set_parts(dispatch);
        assert_eq!(service, "svc");
        assert_eq!(positional, ["a", "b"]);
        assert!(token.is_none());
    }

    /// P6 — help and version are the scrub's whitelist, so `secret --help`,
    /// `secret set --help` and `help secret` still render.
    #[test]
    fn secret_help_is_never_scrubbed() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let command = default_command();
        for argv in [
            vec!["agent-vm", "secret", "--help"],
            vec!["agent-vm", "secret", "set", "--help"],
            vec!["agent-vm", "help", "secret"],
        ] {
            let error = command
                .clone()
                .try_get_matches_from(argv.clone())
                .expect_err("clap returns help as an Err");
            assert!(
                clap_outcome_is_help_or_version(error.kind()),
                "{argv:?} must survive the scrub: {:?}",
                error.kind()
            );
            let rendered = error.to_string();
            assert!(rendered.contains("keychain"), "{argv:?}: {rendered}");
        }
    }

    /// P6's other half — the whitelist is exactly help and version.
    #[test]
    fn the_scrub_whitelist_is_only_help_and_version() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        use clap::error::ErrorKind;
        for kind in [
            ErrorKind::DisplayHelp,
            ErrorKind::DisplayVersion,
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand,
        ] {
            assert!(clap_outcome_is_help_or_version(kind), "{kind:?}");
        }
        for kind in [
            ErrorKind::InvalidSubcommand,
            ErrorKind::TooManyValues,
            ErrorKind::UnknownArgument,
            ErrorKind::MissingRequiredArgument,
            ErrorKind::InvalidValue,
        ] {
            assert!(!clap_outcome_is_help_or_version(kind), "{kind:?}");
        }
    }

    /// The top-level help still lists `secret` with its one-line description.
    #[test]
    fn the_top_level_help_lists_the_secret_verb() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        let mut help = Vec::new();
        default_command()
            .write_long_help(&mut help)
            .expect("help renders");
        let help = String::from_utf8(help).unwrap();
        assert!(
            help.contains("Manage agent-vm's own values in the host system keychain"),
            "{help}"
        );
    }

    // -- #398: the direct runner (`run` / top-level `--`) -------------------

    fn clear_launch_env() -> crate::test_env::EnvGuard {
        let mut env = crate::test_env::guard();
        for name in [
            "AGENT_VM_MEMORY_GIB",
            "AGENT_VM_CPUS",
            "AGENT_VM_ROOT_DISK_GIB",
            "AGENT_VM_IMAGE_TAG",
        ] {
            env.remove_var(name);
        }
        env
    }

    /// The lowered invocation of a direct launch: program, literal argv and the
    /// guard the shared pipeline will render.
    fn direct_of(dispatch: Dispatch) -> (crate::launch_target::GuestInvocation, Vec<String>) {
        let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { target, .. }) = dispatch else {
            panic!("expected a launch");
        };
        assert!(target.is_direct(), "expected a direct launch");
        let (_, invocation) = target.into_parts(false);
        let argv = invocation.argv().to_vec();
        (invocation, argv)
    }

    fn argv_of(tokens: &[&str]) -> Vec<OsString> {
        tokens.iter().map(OsString::from).collect()
    }

    /// The usage error a direct route returns, with its status.
    fn usage_error(dispatch: Result<Dispatch>) -> clap::Error {
        let error = dispatch.err().expect("a usage error");
        error
            .downcast::<clap::Error>()
            .expect("a clap usage error, not a plain launcher error")
    }

    #[test]
    fn both_direct_forms_agree_on_the_program_and_its_literal_argv() {
        let _env = clear_launch_env();
        let config = || Ok(report_from(MYTOOL));
        for (program, rest) in [
            ("p", vec!["--help"]),
            ("p", vec!["-h"]),
            ("p", vec!["help"]),
            ("p", vec!["-V"]),
            ("p", vec!["--"]),
            ("p", vec!["--", "x"]),
            ("p", vec![]),
            (
                "p",
                vec![
                    "",
                    "x",
                    "x",
                    "  spaced  ",
                    "日本語",
                    "$HOME",
                    "*",
                    ";",
                    "|",
                    "a\nb",
                    "trail\n\n",
                ],
            ),
            ("--", vec![]),
            ("--", vec!["x"]),
            ("--", vec!["--", "x"]),
        ] {
            let mut by_verb = argv_of(&["agent-vm", "run", program]);
            by_verb.extend(rest.iter().map(OsString::from));
            let mut by_separator = argv_of(&["agent-vm", "--", program]);
            by_separator.extend(rest.iter().map(OsString::from));
            let (verb, verb_args) = direct_of(parse_from(by_verb, config()).unwrap());
            let (separator, separator_args) =
                direct_of(parse_from(by_separator, config()).unwrap());
            assert_eq!(
                (verb.program(), verb.argv(), verb.guard()),
                (separator.program(), separator.argv(), separator.guard()),
                "program {program:?} args {rest:?}"
            );
            assert_eq!(verb.program(), program);
            assert_eq!(verb_args, rest, "program {program:?}");
            assert_eq!(separator_args, rest);
        }
    }

    #[test]
    fn launch_options_precede_either_direct_spelling_and_stay_launcher_side() {
        let _env = clear_launch_env();
        for route in [
            vec!["run", "p", "--memory", "9"],
            vec!["--", "p", "--memory", "9"],
        ] {
            let argv: Vec<OsString> = argv_of(&["agent-vm"])
                .into_iter()
                .chain(argv_of(&[
                    "--mount",
                    "/x",
                    "--memory",
                    "4",
                    "-p",
                    "8080:3000",
                ]))
                .chain(argv_of(&["--root"]))
                .chain(route.iter().map(OsString::from))
                .collect();
            match parse_from(argv, Ok(report_from(MYTOOL))).unwrap() {
                Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { target, args, .. }) => {
                    assert!(target.is_direct());
                    let (_, invocation) = target.into_parts(false);
                    // Only the launch side sees the option; the guest argv keeps
                    // its own identically named token.
                    assert_eq!(args.mount, ["/x"]);
                    assert_eq!(args.memory, 4);
                    assert!(args.root);
                    assert_eq!(invocation.program(), "p");
                    assert_eq!(invocation.argv(), ["--memory", "9"]);
                }
                _ => panic!("expected a launch"),
            }
        }
    }

    #[test]
    fn an_absent_or_empty_program_is_a_direct_usage_error_in_both_forms() {
        let _env = clear_launch_env();
        for (tokens, expected) in [
            (vec!["agent-vm", "run"], "a program is required"),
            (vec!["agent-vm", "--"], "a program is required"),
            (vec!["agent-vm", "run", ""], "must not be empty"),
            (vec!["agent-vm", "--", ""], "must not be empty"),
        ] {
            let error = usage_error(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))));
            assert_eq!(error.exit_code(), 2, "{tokens:?}");
            let text = error.to_string();
            assert!(text.contains(expected), "{tokens:?}: {text}");
            assert!(
                text.contains("agent-vm [launch options] run PROGRAM [ARG]...")
                    && text.contains("agent-vm [launch options] -- PROGRAM [ARG]..."),
                "{tokens:?}: {text}"
            );
        }
    }

    #[test]
    fn non_unicode_direct_argv_is_rejected_by_position_without_replacement() {
        use std::os::unix::ffi::OsStringExt as _;
        let _env = clear_launch_env();
        let invalid = || OsString::from_vec(vec![0xff, 0xfe]);
        for (tokens, expected) in [
            (
                vec!["agent-vm", "run"],
                "the program name is not valid UTF-8",
            ),
            (
                vec!["agent-vm", "--"],
                "the program name is not valid UTF-8",
            ),
            (
                vec!["agent-vm", "run", "--"],
                "argument 1 is not valid UTF-8",
            ),
            (
                vec!["agent-vm", "--", "--"],
                "argument 1 is not valid UTF-8",
            ),
            (
                vec!["agent-vm", "run", "p", "--"],
                "argument 2 is not valid UTF-8",
            ),
            (
                vec!["agent-vm", "--", "p", "--"],
                "argument 2 is not valid UTF-8",
            ),
        ] {
            let mut argv = argv_of(&tokens);
            argv.push(invalid());
            let error = usage_error(parse_from(argv, Ok(report_from(MYTOOL))));
            assert_eq!(error.exit_code(), 2, "{tokens:?}");
            let text = error.to_string();
            assert!(text.contains(expected), "{tokens:?}: {text}");
            // No rejected bytes and no lossy replacement.
            assert!(!text.contains('\u{fffd}'), "{tokens:?}: {text}");
            assert!(!text.contains("255"), "{tokens:?}: {text}");
        }
        // An empty program wins over an invalid later argument.
        let mut argv = argv_of(&["agent-vm", "run", ""]);
        argv.push(invalid());
        let error = usage_error(parse_from(argv, Ok(report_from(MYTOOL))));
        assert!(error.to_string().contains("must not be empty"));
        // Non-Unicode *before* the route is never guessed as a direct verb: the
        // separator rewrite leaves argv alone, and clap keeps its own verb
        // error (which `parse_from` passes to `error.exit()`, so it is pinned
        // here rather than through an exit inside the test process).
        let mut argv = argv_of(&["agent-vm"]);
        argv.push(invalid());
        argv.push(OsString::from("run"));
        assert_eq!(launch_route_hint(&argv), LaunchRouteHint::Unknown);
        let mut rewritten = argv.clone();
        rewrite_direct_separator(&mut rewritten, launch_route_hint(&argv));
        assert_eq!(rewritten, argv);
        assert_eq!(
            default_command()
                .try_get_matches_from(&argv)
                .expect_err("clap's own verb error")
                .kind(),
            clap::error::ErrorKind::InvalidSubcommand
        );
    }

    #[test]
    fn run_of_a_catalog_tool_name_is_direct_and_takes_no_entry() {
        let _env = clear_launch_env();
        let argv = argv_of(&["agent-vm", "run", "claude", "--x", "x", "", "x"]);
        let (command, args) = direct_of(parse_from(argv, Ok(report_from(MYTOOL))).unwrap());
        assert_eq!(command.program(), "claude");
        assert_eq!(args, ["--x", "x", "", "x"]);
        // Launch options before the runner are not administrative misuse.
        let argv = argv_of(&["agent-vm", "--mount", "/x", "run", "p"]);
        assert!(matches!(
            parse_from(argv, Ok(report_from(MYTOOL))).unwrap(),
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
                target: LaunchTarget::Direct { .. },
                ..
            })
        ));
    }

    #[test]
    fn a_broken_catalog_fails_a_direct_launch_without_clap_noise() {
        let _env = clear_launch_env();
        for tokens in [vec!["agent-vm", "run", "p"], vec!["agent-vm", "--", "p"]] {
            // A typed, contextual load failure must keep both its downcast and
            // its cause chain through the marker, not just its `{:#}` text.
            let error = parse_from(
                argv_of(&tokens),
                load_error(anyhow::Error::new(SeededLoadError).context("outer load")),
            )
            .err()
            .expect("a direct launch failure");
            assert!(error.downcast_ref::<clap::Error>().is_none(), "{tokens:?}");
            let failure = error
                .downcast::<crate::launch_target::DirectLaunchFailure>()
                .expect("the deferred direct failure marker");
            assert_seeded_error_identity(&failure.0, "outer load");
            let rendered = format!("{failure:#}");
            assert!(
                rendered.contains("outer load") && rendered.contains("seeded load error"),
                "{tokens:?}: {rendered}"
            );

            // A retained fold error keeps its owned identity through the same
            // terminal path.
            let report = report_from("[[tools]]\nname = \"t\"\ncommand = \"t\"\n")
                .with_catalog_error_for_test(
                    anyhow::Error::new(SeededLoadError).context("outer fold"),
                );
            let error = parse_from(argv_of(&tokens), Ok(report))
                .err()
                .expect("a direct launch failure");
            assert!(error.downcast_ref::<clap::Error>().is_none(), "{tokens:?}");
            let failure = error
                .downcast::<crate::launch_target::DirectLaunchFailure>()
                .expect("the deferred direct failure marker");
            assert_seeded_error_identity(&failure.0, "outer fold");
            let rendered = format!("{failure:#}");
            assert!(
                rendered.contains("outer fold") && rendered.contains("seeded load error"),
                "{tokens:?}: {rendered}"
            );

            // A real dangling reference still reports the fold's own message.
            let error = parse_from(
                argv_of(&tokens),
                Ok(report_from(
                    "[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"missing\"]\n",
                )),
            )
            .err()
            .expect("a direct launch failure");
            assert!(error.downcast_ref::<clap::Error>().is_none(), "{tokens:?}");
            let rendered = format!("{error:#}");
            assert!(
                rendered.contains("names no tool in this configuration file"),
                "{tokens:?}: {rendered}"
            );
            let failure = error
                .downcast::<crate::launch_target::DirectLaunchFailure>()
                .expect("the deferred direct failure marker");
            let rendered = format!("{failure:#}");
            assert!(
                rendered.contains("names no tool in this configuration file"),
                "{tokens:?}: {rendered}"
            );

            // The program is still validated first.
            let error = usage_error(parse_from(
                argv_of(&["agent-vm", "run"]),
                load_error(anyhow!("broken catalog")),
            ));
            assert_eq!(error.exit_code(), 2);
        }
    }

    #[test]
    fn launch_routes_reject_build_context() {
        let _env = clear_launch_env();
        // `--build-context` belongs to `image build` (ADR-0061). Before the
        // verb it is an unknown launch option; after the program boundary it is
        // a literal guest argument. The end-of-process behaviour of each
        // rejecting spelling (status 2, no Docker) is pinned by the
        // compiled-binary matrix in `tests/image_build.rs`: `parse_from` hands a
        // non-direct clap error to `error.exit()`, which would end the test
        // binary. Here the same command tree is parsed directly, which returns
        // the identical error, and the route hint proves it is never
        // reclassified as a direct-launch failure.
        let report = report_from(MYTOOL);
        let broken = anyhow!("config: broken on purpose");
        for catalog in [report.catalog(), Err(&broken)] {
            for argv in [
                vec![
                    "agent-vm",
                    "--dockerfile",
                    "Dockerfile",
                    "--build-context",
                    "x=.",
                    "shell",
                ],
                vec![
                    "agent-vm",
                    "--dockerfile",
                    "Dockerfile",
                    "--build-context=x=.",
                    "shell",
                ],
                vec![
                    "agent-vm",
                    "--dockerfile",
                    "Dockerfile",
                    "--build-context",
                    "x=.",
                    "--",
                    "true",
                ],
                vec![
                    "agent-vm",
                    "--dockerfile",
                    "Dockerfile",
                    "--build-context",
                    "x=.",
                    "run",
                    "true",
                ],
            ] {
                let argv = argv_of(&argv);
                let error = build_command(catalog)
                    .try_get_matches_from(&argv)
                    .expect_err("not a launch option");
                assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
                assert_eq!(error.exit_code(), 2, "{argv:?}");
                assert!(error.to_string().contains("--build-context"), "{argv:?}");
                // Never a direct route: the flag before the verb stays clap's
                // own usage error, not a 125 launcher failure.
                assert_eq!(launch_route_hint(&argv), LaunchRouteHint::Other);
            }
        }
        // Past the program boundary the same tokens are literal guest argv.
        let (_, tool_args) = launch_of(
            parse_from(
                argv_of(&["agent-vm", "shell", "--build-context", "x=."]),
                Ok(report_from(MYTOOL)),
            )
            .expect("the flag is a tool argument after the verb"),
        );
        assert_eq!(tool_args, ["--build-context", "x=."]);
        for tokens in [
            vec!["agent-vm", "run", "true", "--build-context", "x=."],
            vec!["agent-vm", "--", "true", "--build-context", "x=."],
        ] {
            let (invocation, argv) =
                direct_of(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap());
            assert_eq!(invocation.program(), "true", "{tokens:?}");
            assert_eq!(argv, ["--build-context", "x=."], "{tokens:?}");
        }
    }

    #[test]
    fn an_invalid_unused_tool_still_blocks_a_direct_launch() {
        let _env = clear_launch_env();
        // `run` is reserved, and so is any invalid declaration: a direct launch
        // must not proceed with an unreadable catalog.
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("config.toml");
        std::fs::write(&project, "[[tools]]\nname = \"run\"\ncommand = \"x\"\n").unwrap();
        let load = || {
            crate::config::load(&crate::config::ConfigPaths::for_test(
                Some(dir.path().join("no-user.toml")),
                dir.path().join("config.toml"),
            ))
        };
        let error = parse_from(argv_of(&["agent-vm", "run", "p"]), load_failure(load()))
            .err()
            .expect("the reserved name breaks the catalog");
        assert!(
            error
                .downcast_ref::<crate::launch_target::DirectLaunchFailure>()
                .is_some()
        );
        // Built-ins keep working with that broken catalog.
        assert!(matches!(
            parse_from(argv_of(&["agent-vm", "doctor"]), load_failure(load())).unwrap(),
            Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { .. })
        ));
    }

    #[test]
    fn the_route_hint_never_turns_a_value_or_a_later_token_into_a_direct_route() {
        let run_hint = |tokens: &[&str]| launch_route_hint(&argv_of(tokens));
        assert_eq!(
            run_hint(&["agent-vm", "--mount", "run", "secret"]),
            LaunchRouteHint::Other
        );
        assert_eq!(
            run_hint(&["agent-vm", "--mount", "--"]),
            LaunchRouteHint::Other
        );
        assert_eq!(
            run_hint(&["agent-vm", "--unknown", "x", "run", "secret"]),
            LaunchRouteHint::Other
        );
        assert_eq!(
            run_hint(&["agent-vm", "shell", "run", "secret"]),
            LaunchRouteHint::Other
        );
        assert_eq!(run_hint(&["agent-vm"]), LaunchRouteHint::Other);
        assert_eq!(run_hint(&["agent-vm", "--help"]), LaunchRouteHint::Other);
        assert_eq!(run_hint(&["agent-vm", "-V"]), LaunchRouteHint::Other);
        assert_eq!(
            run_hint(&["agent-vm", "--unknown", "run", "secret"]),
            LaunchRouteHint::Direct {
                boundary: 2,
                spelling: DirectSpelling::Verb
            }
        );
        for tokens in [
            vec!["agent-vm", "--"],
            vec!["agent-vm", "--memory", "4", "--"],
            vec!["agent-vm", "-p", "1:2", "--root", "--"],
        ] {
            assert_eq!(
                run_hint(&tokens),
                LaunchRouteHint::Direct {
                    boundary: tokens.len() - 1,
                    spelling: DirectSpelling::Separator
                },
                "{tokens:?}"
            );
        }
        for tokens in [
            vec!["agent-vm", "--memory", "4", "run", "p"],
            vec!["agent-vm", "--allow-internet-egress=true", "run", "p"],
            vec!["agent-vm", "-p1:2", "run", "p"],
        ] {
            let boundary = tokens.iter().position(|token| *token == "run").unwrap();
            assert_eq!(
                run_hint(&tokens),
                LaunchRouteHint::Direct {
                    boundary,
                    spelling: DirectSpelling::Verb
                },
                "{tokens:?}"
            );
        }
        // A single token that is not UTF-8 where an option or verb would be.
        use std::os::unix::ffi::OsStringExt as _;
        assert_eq!(
            launch_route_hint(&[OsString::from("agent-vm"), OsString::from_vec(vec![0xff])]),
            LaunchRouteHint::Unknown
        );
        // Invalid bytes *after* a recognized boundary stay direct argv.
        assert_eq!(
            launch_route_hint(&[
                OsString::from("agent-vm"),
                OsString::from("run"),
                OsString::from_vec(vec![0xff])
            ]),
            LaunchRouteHint::Direct {
                boundary: 1,
                spelling: DirectSpelling::Verb
            }
        );
    }

    #[test]
    fn launch_option_metadata_shapes_are_pinned_for_the_route_walker() {
        let _env = clear_launch_env();
        let table: Vec<(String, Option<char>, OptionShape)> = launch_option_table()
            .into_iter()
            .map(|option| (option.long, option.short, option.shape))
            .collect();
        assert_eq!(
            table,
            [
                ("memory".to_string(), None, OptionShape::RequiredValue),
                ("cpus".to_string(), None, OptionShape::RequiredValue),
                ("root-disk".to_string(), None, OptionShape::RequiredValue),
                ("no-git".to_string(), None, OptionShape::Flag),
                ("repo".to_string(), None, OptionShape::RequiredValue),
                (
                    "allow-missing-credentials".to_string(),
                    None,
                    OptionShape::Flag
                ),
                ("mount".to_string(), None, OptionShape::RequiredValue),
                ("no-config-mounts".to_string(), None, OptionShape::Flag),
                ("git-mount".to_string(), None, OptionShape::RequiredValue),
                // The direct terminal controls are ordinary flags derived by the
                // same walker: no value, no second parser (issue #400).
                ("tty".to_string(), Some('t'), OptionShape::Flag),
                ("no-tty".to_string(), Some('T'), OptionShape::Flag),
                ("publish".to_string(), Some('p'), OptionShape::RequiredValue),
                ("auto-publish".to_string(), None, OptionShape::Flag),
                ("allow-egress".to_string(), None, OptionShape::RequiredValue),
                (
                    "allow-internet-egress".to_string(),
                    None,
                    OptionShape::EqualsOnlyValue
                ),
                ("allow-lan".to_string(), None, OptionShape::EqualsOnlyValue),
                ("allow-host".to_string(), None, OptionShape::EqualsOnlyValue),
                ("dockerfile".to_string(), None, OptionShape::RequiredValue),
                ("image".to_string(), None, OptionShape::RequiredValue),
                ("root".to_string(), None, OptionShape::Flag),
            ]
        );
    }

    #[test]
    fn the_route_hint_agrees_with_clap_on_every_accepted_prefix() {
        let _env = clear_launch_env();
        // A prefix clap accepts as options-only must be classified Other (no
        // route yet) and must be rewritable-safe: only a separator after it is
        // ever replaced.
        for tokens in [
            vec!["agent-vm"],
            vec!["agent-vm", "--memory", "4"],
            vec!["agent-vm", "--root", "--no-git"],
            vec!["agent-vm", "-p", "1:2"],
            vec!["agent-vm", "--allow-lan", "--allow-host=true"],
            vec!["agent-vm", "--image", "x", "--recipe-dir", "y"],
            vec!["agent-vm", "--git-mount", "rw"],
            vec!["agent-vm", "--git-mount=off"],
        ] {
            let accepted = launch_prefix_error(&argv_of(&tokens)).is_none();
            if tokens.contains(&"--recipe-dir") {
                assert!(!accepted, "{tokens:?} is not a launch option");
                continue;
            }
            assert!(accepted, "{tokens:?} should be an accepted prefix");
            assert_eq!(launch_route_hint(&argv_of(&tokens)), LaunchRouteHint::Other);
        }
        // A `--` consumed as an option value is not a separator, and the prefix
        // before the *first* `--` is not options-only either way.
        assert_eq!(
            launch_route_hint(&argv_of(&["agent-vm", "--mount", "--", "run", "p"])),
            LaunchRouteHint::Direct {
                boundary: 3,
                spelling: DirectSpelling::Verb
            }
        );
        assert!(launch_prefix_error(&argv_of(&["agent-vm", "--mount"])).is_some());
    }

    #[test]
    fn direct_routes_classify_b5_scrub_and_syntax_errors_as_usage() {
        let mut env = clear_launch_env();
        // 1. A malformed launch environment reaches no launch on a ready catalog.
        env.set_var("AGENT_VM_MEMORY_GIB", "abc");
        for tokens in [
            vec!["agent-vm", "run", "secret"],
            vec!["agent-vm", "--", "secret"],
            vec!["agent-vm", "run", "image", "import"],
            vec!["agent-vm", "--", "image", "import"],
        ] {
            let error = usage_error(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))));
            assert_eq!(error.exit_code(), 2, "{tokens:?}");
            let text = error.to_string();
            assert!(!text.contains("abc"), "{tokens:?}: {text}");
            assert!(
                text.contains("agent-vm [launch options] run PROGRAM [ARG]..."),
                "{tokens:?}: {text}"
            );
        }
        env.remove_var("AGENT_VM_MEMORY_GIB");
        // 2. An invalid typed value, an unknown option and a repeated conflict
        //    are all usage errors on both spellings.
        for tokens in [
            vec!["agent-vm", "--memory", "abc", "run", "p"],
            vec!["agent-vm", "--memory", "abc", "--", "p"],
            vec!["agent-vm", "--unknown=CANARY", "run", "p"],
            vec!["agent-vm", "--memory", "4", "--memory", "8", "run", "p"],
        ] {
            let error = usage_error(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))));
            assert_eq!(error.exit_code(), 2, "{tokens:?}");
            let text = error.to_string();
            assert!(!text.contains("CANARY"), "{tokens:?}: {text}");
            // The separator spelling reports the invalid launch option, not the
            // first payload word as an unknown subcommand (#398 review SP4).
            if tokens.contains(&"--memory") && tokens.contains(&"abc") {
                assert!(
                    text.contains("invalid value 'abc' for '--memory"),
                    "{tokens:?}: {text}"
                );
                assert!(
                    !text.contains("unrecognized subcommand"),
                    "{tokens:?}: {text}"
                );
            }
        }
        // 2b. A known-direct route whose argv contains the token `secret` gets
        //     direct-specific, value-free text: the administrative
        //     `agent-vm secret …` forms are not what a guest command vector
        //     could have meant (#398 review SP4).
        for tokens in [
            vec!["agent-vm", "--memory", "abc", "run", "secret"],
            vec!["agent-vm", "--memory", "abc", "--", "secret"],
        ] {
            let error = usage_error(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))));
            assert_eq!(error.exit_code(), 2, "{tokens:?}");
            let text = error.to_string();
            for administrative in ["agent-vm secret set", "agent-vm secret ls", "secret rm"] {
                assert!(!text.contains(administrative), "{tokens:?}: {text}");
            }
            assert!(
                text.contains("agent-vm [launch options] run PROGRAM [ARG]..."),
                "{tokens:?}: {text}"
            );
        }
        // 3. A genuine `secret` or `image import` route keeps its legacy status.
        for tokens in [
            vec!["agent-vm", "secret", "set", "svc", "--help=CANARY"],
            vec!["agent-vm", "image", "import"],
        ] {
            let error = parse_from(argv_of(&tokens), Ok(report_from(MYTOOL)))
                .err()
                .expect("a scrubbed route error");
            let is_clap = error.downcast_ref::<clap::Error>().is_some();
            // A genuine `secret` route keeps its legacy plain-anyhow scrub
            // (status 1); the administrative import route keeps clap's text.
            assert_eq!(is_clap, !tokens.contains(&"secret"), "{tokens:?}");
            assert!(!error.to_string().contains("CANARY"), "{tokens:?}: {error}");
        }
    }

    #[test]
    fn a_direct_payload_named_run_secret_or_import_is_never_diverted() {
        let _env = clear_launch_env();
        for (tokens, program) in [
            (vec!["agent-vm", "run", "secret", "p"], "secret"),
            (vec!["agent-vm", "run", "image", "import"], "image"),
            (vec!["agent-vm", "--", "secret"], "secret"),
            (vec!["agent-vm", "run", "--"], "--"),
        ] {
            match parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap() {
                Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
                    target: LaunchTarget::Direct { command, .. },
                    ..
                }) => assert_eq!(command.program(), program, "{tokens:?}"),
                _ => panic!("{tokens:?} should be a direct launch"),
            }
        }
    }

    #[test]
    fn every_command_builds_without_clap_conflicts_on_either_catalog_path() {
        let _env = clear_launch_env();
        default_command().debug_assert();
        build_command(Err(&anyhow!("broken"))).debug_assert();
        // A configured `run` is rejected by the catalog, so it can never become
        // a second `run` subcommand: the command stays a valid clap tree.
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("config.toml");
        std::fs::write(&project, "[[tools]]\nname = \"run\"\ncommand = \"x\"\n").unwrap();
        let config = crate::config::load(&crate::config::ConfigPaths::for_test(
            Some(dir.path().join("no-user.toml")),
            project,
        ));
        let error = config.expect_err("`run` is refused");
        build_command(Err(&error)).debug_assert();
        assert_eq!(
            subcommand_names(&build_command(Err(&error)))
                .iter()
                .filter(|name| *name == "run")
                .count(),
            1
        );
    }

    #[test]
    fn run_is_reserved_in_every_config_tier_with_a_rename_diagnostic() {
        let _env = clear_launch_env();
        let body = "[[tools]]\nname = \"run\"\ncommand = \"x\"\n";
        let dir = tempfile::tempdir().unwrap();
        let user_config = dir.path().join("user.toml");
        std::fs::write(&user_config, body).unwrap();
        let user = crate::config::load(&ConfigPaths::for_test(
            Some(user_config),
            dir.path().join("no-project.toml"),
        ))
        .unwrap_err()
        .to_string();
        let project_config = dir.path().join("project.toml");
        std::fs::write(&project_config, body).unwrap();
        let project = crate::config::load(&ConfigPaths::for_test(
            Some(dir.path().join("no-user.toml")),
            project_config,
        ))
        .unwrap_err()
        .to_string();
        for rendered in [user, project] {
            assert!(rendered.contains("name `run` is reserved"), "{rendered}");
            assert!(rendered.contains("run-tool"), "{rendered}");
        }
        assert_eq!(nearest_builtin("rnu"), Some("run"));
    }

    #[test]
    fn dockerfile_launch_option_cli_parsing_and_conflicts() {
        let mut env = clear_launch_env();
        // --dockerfile D --image R shell -> ArgumentConflict
        for argv in [
            vec!["agent-vm", "--dockerfile", "D", "--image", "R", "shell"],
            vec![
                "agent-vm",
                "--dockerfile",
                "D",
                "--image",
                "R",
                "run",
                "true",
            ],
            vec![
                "agent-vm",
                "--dockerfile",
                "D",
                "--image",
                "R",
                "--",
                "true",
            ],
        ] {
            let error = usage_error(parse_from(argv_of(&argv), Ok(report_from(SHELL_ONLY))));
            assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
            assert_eq!(error.exit_code(), 2);
            assert!(
                error
                    .to_string()
                    .contains("--dockerfile and --image cannot be used together")
            );
        }

        // AGENT_VM_IMAGE_TAG=R --dockerfile D shell -> Dispatch::Launch with launch_build() == Ok(Some(D))
        {
            env.set_var("AGENT_VM_IMAGE_TAG", "some:tag");
            let dispatch = parse_from(
                argv_of(&["agent-vm", "--dockerfile", "MyDockerfile", "shell"]),
                Ok(report_from(SHELL_ONLY)),
            )
            .unwrap();
            let (args, _) = launch_of(dispatch);
            assert_eq!(args.launch_build(), Ok(Some(Path::new("MyDockerfile"))));
        }

        // --dockerfile D setup -> "launch option '--dockerfile' cannot be used with 'setup'"
        {
            let error = usage_error(parse_from(
                argv_of(&["agent-vm", "--dockerfile", "D", "setup"]),
                Ok(report_from(SHELL_ONLY)),
            ));
            assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
            assert_eq!(error.exit_code(), 2);
            let text = error.to_string();
            assert!(text.contains("'--dockerfile'") && text.contains("'setup'"));
        }

        // shell --dockerfile D -> tool args ["--dockerfile", "D"]
        {
            let dispatch = parse_from(
                argv_of(&["agent-vm", "shell", "--dockerfile", "D"]),
                Ok(report_from(SHELL_ONLY)),
            )
            .unwrap();
            let (args, tool_args) = launch_of(dispatch);
            assert_eq!(args.dockerfile, None);
            assert_eq!(tool_args, ["--dockerfile", "D"]);
        }

        // --dockerfile D -- cat - -> direct route with program cat -
        {
            let dispatch = parse_from(
                argv_of(&["agent-vm", "--dockerfile", "D", "--", "cat", "-"]),
                Ok(report_from(SHELL_ONLY)),
            )
            .unwrap();
            match dispatch {
                Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { args, target, .. }) => {
                    assert_eq!(args.dockerfile, Some(PathBuf::from("D")));
                    match target {
                        LaunchTarget::Direct { command, .. } => {
                            assert_eq!(command.program(), "cat");
                            assert_eq!(command.args(), ["-"]);
                        }
                        _ => panic!("expected direct command"),
                    }
                }
                _ => panic!("expected launch"),
            }
        }
    }

    // -- #645: launch-only resource ceiling ----------------------------------

    /// The four launch routes with the option placement each one needs so that
    /// `options` reaches `Args` rather than the tool or guest vector, paired with
    /// whether the route is a direct spelling (and so answers 125).
    fn launch_route_spellings(options: &[&str]) -> [(Vec<String>, bool); 4] {
        let lowered = |tail: &[&str], direct: bool| {
            (
                options
                    .iter()
                    .copied()
                    .chain(tail.iter().copied())
                    .map(str::to_string)
                    .collect(),
                direct,
            )
        };
        [
            lowered(&["mytool"], false),
            lowered(&["shell"], false),
            lowered(&["run", "p"], true),
            lowered(&["--", "p"], true),
        ]
    }

    fn resources_of(dispatch: Dispatch) -> crate::resources::ResourceCeiling {
        match dispatch {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { resources, .. }) => resources,
            _ => panic!("expected a launch"),
        }
    }

    #[test]
    fn a_refused_resource_ceiling_fails_while_parsing_every_launch_route() {
        let mut env = clear_launch_env();
        // (argv options, environment, exact fixed refusal text)
        type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)], &'a str);
        let cases: [Case; 6] = [
            (&["--memory", "0"], &[], "--memory must be at least 1 GiB"),
            (&["--cpus", "0"], &[], "--cpus must be at least 1"),
            (
                &["--memory", "4194304"],
                &[],
                "--memory in GiB overflows u32 MiB",
            ),
            (
                &[],
                &[("AGENT_VM_MEMORY_GIB", "0")],
                "--memory must be at least 1 GiB",
            ),
            (&[], &[("AGENT_VM_CPUS", "0")], "--cpus must be at least 1"),
            (
                &[],
                &[("AGENT_VM_MEMORY_GIB", "4194304")],
                "--memory in GiB overflows u32 MiB",
            ),
        ];
        for (options, environment, message) in cases {
            for (route, direct) in launch_route_spellings(options) {
                let mut tokens = vec!["agent-vm"];
                tokens.extend(route.iter().map(String::as_str));
                for (key, value) in environment {
                    env.set_var(key, value);
                }
                let error = parse_from(argv_of(&tokens), Ok(report_from(MYTOOL)))
                    .err()
                    .unwrap_or_else(|| panic!("{tokens:?} must be refused"));
                for (key, _) in environment {
                    env.remove_var(key);
                }
                assert!(
                    error.downcast_ref::<clap::Error>().is_none(),
                    "{tokens:?} is not a usage error"
                );
                assert_eq!(
                    error
                        .downcast_ref::<crate::launch_target::DirectLaunchFailure>()
                        .is_some(),
                    direct,
                    "{tokens:?} carries the 125 marker only on a direct route"
                );
                assert_eq!(format!("{error:#}"), message, "{tokens:?}");
            }
        }
    }

    #[test]
    fn the_resource_ceiling_is_carried_validated() {
        let mut env = clear_launch_env();
        let ceiling = |gib, cpus| {
            crate::resources::ResourceCeiling::from_launch_options(gib, cpus)
                .expect("an accepted ceiling")
        };

        for tokens in [
            vec!["agent-vm", "mytool"],
            vec!["agent-vm", "shell"],
            vec!["agent-vm", "run", "p"],
            vec!["agent-vm", "--", "p"],
        ] {
            let carried =
                resources_of(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap());
            assert_eq!(
                carried,
                ceiling(8, 2),
                "{tokens:?} defaults to 8 GiB / 2 vCPU"
            );
        }

        env.set_var("AGENT_VM_MEMORY_GIB", "16");
        env.set_var("AGENT_VM_CPUS", "4");
        for tokens in [vec!["agent-vm", "mytool"], vec!["agent-vm", "run", "p"]] {
            let carried =
                resources_of(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap());
            assert_eq!(carried, ceiling(16, 4), "{tokens:?} reads the environment");
        }

        // CLI beats env, per option.
        env.set_var("AGENT_VM_CPUS", "0");
        let carried = resources_of(
            parse_from(
                argv_of(&["agent-vm", "--cpus", "3", "mytool"]),
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert_eq!(carried, ceiling(16, 3), "--cpus outranks AGENT_VM_CPUS");
        env.set_var("AGENT_VM_CPUS", "4");

        env.set_var("AGENT_VM_MEMORY_GIB", "0");
        let carried = resources_of(
            parse_from(
                argv_of(&["agent-vm", "--memory", "2", "mytool"]),
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert_eq!(
            carried,
            ceiling(2, 4),
            "--memory outranks AGENT_VM_MEMORY_GIB"
        );
    }

    /// #531: `--root-disk` is carried as the GiB value it was typed in, defaults to
    /// the writable-upper capacity, and both of its refusals — zero, and a size the
    /// MiB field cannot hold — are clap's own range parser while parsing, so no
    /// launch route reaches a builder with an unbootable disk. A value the
    /// environment supplied is refused without being echoed.
    #[test]
    fn the_root_disk_is_bounded_and_carried_while_parsing() {
        let mut env = clear_launch_env();
        let root_disk_of = |dispatch: Dispatch| match dispatch {
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { args, .. }) => args.root_disk,
            _ => panic!("expected a launch"),
        };

        for tokens in [vec!["agent-vm", "mytool"], vec!["agent-vm", "run", "p"]] {
            assert_eq!(
                root_disk_of(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap()),
                crate::defaults::WRITABLE_UPPER_GIB,
                "{tokens:?} defaults to the writable-upper capacity"
            );
        }

        let typed = root_disk_of(
            parse_from(
                argv_of(&["agent-vm", "--root-disk", "3", "mytool"]),
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert_eq!(typed, 3);

        env.set_var("AGENT_VM_ROOT_DISK_GIB", "4");
        let from_env = root_disk_of(
            parse_from(argv_of(&["agent-vm", "mytool"]), Ok(report_from(MYTOOL))).unwrap(),
        );
        assert_eq!(
            from_env, 4,
            "AGENT_VM_ROOT_DISK_GIB is the same as the flag"
        );
        let flag_wins = root_disk_of(
            parse_from(
                argv_of(&["agent-vm", "--root-disk", "3", "mytool"]),
                Ok(report_from(MYTOOL)),
            )
            .unwrap(),
        );
        assert_eq!(flag_wins, 3, "--root-disk outranks AGENT_VM_ROOT_DISK_GIB");
        env.remove_var("AGENT_VM_ROOT_DISK_GIB");

        for options in [vec!["--root-disk", "0"], vec!["--root-disk", "4194304"]] {
            // A known-direct route returns clap's usage error rather than exiting,
            // so this is the only route an in-process test can assert it on; the
            // tool route reaches the same text through `error.exit()`.
            for (route, _) in launch_route_spellings(&options)
                .into_iter()
                .filter(|(_, direct)| *direct)
            {
                let mut tokens = vec!["agent-vm"];
                tokens.extend(route.iter().map(String::as_str));
                let error = usage_error(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))));
                let text = error.to_string();
                assert_eq!(error.exit_code(), 2, "{tokens:?}");
                assert!(text.contains("invalid value"), "{tokens:?}: {text}");
                assert!(text.contains("--root-disk <GIB>"), "{tokens:?}: {text}");
                assert!(text.contains("is not in 1..=4194303"), "{tokens:?}: {text}");
            }
        }

        // The environment's own refusal names the flag and the variable, never the value.
        env.set_var("AGENT_VM_ROOT_DISK_GIB", "CANARY_ROOT_DISK");
        let error = usage_error(parse_from(
            argv_of(&["agent-vm", "mytool"]),
            Ok(report_from(MYTOOL)),
        ));
        let text = error.to_string();
        assert!(
            text.contains("refused `--root-disk` from `AGENT_VM_ROOT_DISK_GIB`"),
            "{text}"
        );
        assert!(!text.contains("CANARY_ROOT_DISK"), "{text}");
    }

    #[test]
    fn launch_resource_env_does_not_reach_builtins() {
        let mut env = clear_launch_env();
        env.set_var("AGENT_VM_CPUS", "0");
        env.set_var("AGENT_VM_MEMORY_GIB", "0");
        for tokens in [
            vec!["agent-vm", "doctor"],
            vec!["agent-vm", "setup"],
            vec!["agent-vm", "image", "show"],
        ] {
            assert!(
                matches!(
                    parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap(),
                    Dispatch::PreRuntime(_)
                        | Dispatch::MsbPassthrough(_)
                        | Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Setup { .. })
                        | Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image { .. })
                ),
                "{tokens:?} never reads the launch resource options"
            );
        }
    }

    // -----------------------------------------------------------------
    // V28 — the pin gate's route classification, and the exit codes it must
    // leave exactly as they were on both catalog states.
    // -----------------------------------------------------------------

    /// The deferred config error a pending pinned source produces: the same
    /// shape `config::load` hands `parse_from` after a pin refusal.
    fn pending_config_error() -> anyhow::Error {
        anyhow!("config: pending pinned source sentinel")
    }

    /// [`LaunchRoute`] plus the payload a verb route would forward, so the
    /// opaque `--help` rows can be asserted as well as the classification.
    fn route_and_payload(tokens: &[&str]) -> (Option<LaunchRoute>, Option<Vec<String>>) {
        let argv = argv_of(tokens);
        let route = preflight_unapproved_route(&argv, VerbCandidates::AnyPendingSource);
        let payload = route.and_then(|route| match route {
            LaunchRoute::Verb => {
                let probe_error = pending_config_error();
                let probe: CatalogRef<'_> = Err(&probe_error);
                let RawArgv::Matches(parsed) = parse_raw_argv(argv.clone(), probe) else {
                    return None;
                };
                let (_, sub) = parsed.matches.subcommand()?;
                verb_payload(&parsed.argv, sub, VerbPayloadMode::BrokenExternal).ok()
            }
            LaunchRoute::Direct => None,
        });
        (route, payload)
    }

    /// `config` is a registered built-in, so a broken or pending catalog still
    /// parses it: the verb exists precisely to recover a project whose config
    /// cannot load (#739). Launch options are still refused in front of it.
    #[test]
    fn config_dispatches_on_a_broken_and_a_pending_catalog() {
        let _env = clear_launch_env();
        for pending in [true, false] {
            for argv in [
                vec!["agent-vm", "config", "show"],
                vec!["agent-vm", "config", "diff"],
                vec![
                    "agent-vm",
                    "config",
                    "approve",
                    "--expect",
                    "repo=sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ],
            ] {
                let error = if pending {
                    pending_config_error()
                } else {
                    anyhow!("config: broken")
                };
                match parse_from(argv_of(&argv), load_error(error)).unwrap() {
                    Dispatch::PreRuntime(PreRuntimeDispatch::Config(_)) if argv[2] != "show" => {}
                    Dispatch::PreRuntime(PreRuntimeDispatch::ConfigShow { .. })
                        if argv[2] == "show" => {}
                    _ => panic!("{argv:?} must dispatch on a broken catalog"),
                }
            }
        }
        let usage = usage_error(parse_from(
            argv_of(&["agent-vm", "--mount", "/a:/b", "config", "show"]),
            load_error(pending_config_error()),
        ));
        assert_eq!(usage.exit_code(), 2);
    }

    #[test]
    fn the_route_preflight_accepts_only_launches() {
        let _env = clear_launch_env();

        for (tokens, payload) in [
            (vec!["agent-vm", "claude"], vec![]),
            (vec!["agent-vm", "--mount", "/a:/b", "claude"], vec![]),
            (vec!["agent-vm", "lint", "--help"], vec!["--help"]),
            (
                vec!["agent-vm", "lint", "--", "--help"],
                vec!["--", "--help"],
            ),
            (
                vec!["agent-vm", "--root", "lint", "a", "--", "b"],
                vec!["a", "--", "b"],
            ),
        ] {
            assert_eq!(
                route_and_payload(&tokens),
                (
                    Some(LaunchRoute::Verb),
                    Some(payload.iter().map(|value| value.to_string()).collect())
                ),
                "{tokens:?} is a launchable verb route"
            );
        }

        for tokens in [
            vec!["agent-vm", "--", "ls"],
            vec!["agent-vm", "--", "ls", "--help"],
            vec!["agent-vm", "run", "ls"],
            vec!["agent-vm", "run", "--help"],
            vec!["agent-vm", "run", "--", "--help"],
            vec!["agent-vm", "run", "ls", "--help"],
        ] {
            assert_eq!(
                route_and_payload(&tokens).0,
                Some(LaunchRoute::Direct),
                "{tokens:?} is a launchable direct route"
            );
        }

        // Everything that is not a launch: the `_notify-click` and `config`
        // built-ins are in the classifier the dispatch itself uses, and every
        // help/version/usage outcome refuses.
        for tokens in [
            vec!["agent-vm", "-tV", "shell"],
            vec!["agent-vm", "-th", "shell"],
            vec!["agent-vm", "--help"],
            vec!["agent-vm", "-h"],
            vec!["agent-vm", "--version"],
            vec!["agent-vm", "-V"],
            vec!["agent-vm", "help"],
            vec!["agent-vm", "help", "lint"],
            vec!["agent-vm", "help", "run"],
            vec!["agent-vm"],
            vec!["agent-vm", "foo:bar"],
            vec!["agent-vm", "foo/bar"],
            vec!["agent-vm", ".."],
            vec!["agent-vm", "*"],
            vec!["agent-vm", "--bogus", "shell"],
            vec!["agent-vm", "--tty", "--no-tty", "--", "ls"],
            vec!["agent-vm", "run"],
            vec!["agent-vm", "--"],
            vec!["agent-vm", "-t", "lint"],
            vec!["agent-vm", "--dockerfile", "a", "--image", "b", "lint"],
            vec!["agent-vm", "--memory", "0", "lint"],
            vec!["agent-vm", "--memory", "0", "run", "ls"],
            vec!["agent-vm", "--mount", "/a:/b", "doctor"],
            vec!["agent-vm", "msb", "--version"],
            vec!["agent-vm", "doctor"],
            vec!["agent-vm", "setup"],
            vec!["agent-vm", "image", "show"],
            vec!["agent-vm", "tools", "print"],
            vec!["agent-vm", "access"],
            vec!["agent-vm", "secret", "ls"],
            vec!["agent-vm", "clipboard"],
            vec!["agent-vm", "_intercept-hook"],
            vec!["agent-vm", "_notify-click"],
            // Built-ins that manage approval state themselves (#739): following
            // the refusal's printed advice must not be able to start an
            // approval, and not even a well-formed `--expect` makes it a launch.
            vec!["agent-vm", "config"],
            vec!["agent-vm", "config", "show"],
            vec!["agent-vm", "config", "rm"],
            vec!["agent-vm", "config", "diff"],
            vec![
                "agent-vm",
                "config",
                "approve",
                "--expect",
                "repo=sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ],
            vec!["agent-vm", "--root", "config", "show"],
        ] {
            assert_eq!(
                route_and_payload(&tokens).0,
                None,
                "{tokens:?} must never prompt"
            );
        }

        // Non-UTF-8 argv: not a verb, and not an argument a ready catalog's
        // UTF-8 tool parser could accept.
        use std::os::unix::ffi::OsStringExt as _;
        let invalid = |bytes: Vec<u8>| OsString::from_vec(bytes);
        for argv in [
            vec![OsString::from("agent-vm"), invalid(b"li\xffnt".to_vec())],
            vec![
                OsString::from("agent-vm"),
                OsString::from("lint"),
                invalid(b"\xff".to_vec()),
            ],
        ] {
            assert_eq!(
                preflight_unapproved_route(&argv, VerbCandidates::AnyPendingSource),
                None,
                "{argv:?}"
            );
        }
    }

    /// The status policy `main` applies to a returned parse error, mirrored so
    /// the rows below name the status instead of the error kind.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Status {
        /// clap's own usage error, which `main` hands to `error.exit()`.
        Usage2,
        /// anyhow's ordinary report.
        Ordinary1,
        /// A direct launch's deferred failure (#398).
        Direct125,
        /// The parse succeeded: the route dispatched.
        Launched,
    }

    fn status(result: Result<Dispatch>) -> Status {
        match result {
            Ok(dispatch) => {
                assert!(dispatch.is_launch(), "a failed row must not dispatch");
                Status::Launched
            }
            Err(error) if error.downcast_ref::<clap::Error>().is_some() => Status::Usage2,
            Err(error)
                if error
                    .downcast_ref::<crate::launch_target::DirectLaunchFailure>()
                    .is_some() =>
            {
                Status::Direct125
            }
            Err(_) => Status::Ordinary1,
        }
    }

    #[test]
    fn the_exit_codes_of_both_catalog_states_are_unchanged() {
        let _env = clear_launch_env();
        for (tokens, ready, unapproved) in [
            // A launchable verb: it dispatches on a ready catalog and is the
            // deferred config error on a broken one, which is what a pin
            // refusal is.
            (
                vec!["agent-vm", "mytool"],
                Status::Launched,
                Status::Ordinary1,
            ),
            (
                vec!["agent-vm", "mytool", "--help"],
                Status::Launched,
                Status::Ordinary1,
            ),
            (
                vec!["agent-vm", "-t", "mytool"],
                Status::Usage2,
                Status::Ordinary1,
            ),
            (
                vec!["agent-vm", "--dockerfile", "a", "--image", "b", "mytool"],
                Status::Usage2,
                Status::Ordinary1,
            ),
            (
                vec!["agent-vm", "--memory", "0", "mytool"],
                Status::Ordinary1,
                Status::Ordinary1,
            ),
            // Direct dispatch keeps 125, and a direct usage error keeps 2, on
            // both catalog states.
            (
                vec!["agent-vm", "--memory", "0", "run", "ls"],
                Status::Direct125,
                Status::Direct125,
            ),
            (
                vec!["agent-vm", "--tty", "--no-tty", "--", "ls"],
                Status::Usage2,
                Status::Usage2,
            ),
            (vec!["agent-vm", "run"], Status::Usage2, Status::Usage2),
            (
                vec!["agent-vm", "run", "ls"],
                Status::Launched,
                Status::Direct125,
            ),
            (
                vec!["agent-vm", "--", "ls"],
                Status::Launched,
                Status::Direct125,
            ),
        ] {
            assert_eq!(
                status(parse_from(argv_of(&tokens), Ok(report_from(MYTOOL)))),
                ready,
                "{tokens:?} with a ready catalog"
            );
            assert_eq!(
                status(parse_from(
                    argv_of(&tokens),
                    load_error(pending_config_error())
                )),
                unapproved,
                "{tokens:?} with a pending pinned source"
            );
        }
    }

    #[test]
    fn only_a_launch_may_record_the_loaded_baseline() {
        let _env = clear_launch_env();
        // The single predicate `main` uses before `pins_cmd::record_active`: a
        // diagnostic, an administrative command and a built-in must never write
        // pin state, while both launch routes may.
        for tokens in [
            vec!["agent-vm", "doctor"],
            vec!["agent-vm", "setup"],
            vec!["agent-vm", "image", "show"],
            vec!["agent-vm", "tools", "print"],
            vec!["agent-vm", "secret", "ls"],
        ] {
            let dispatch = parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap();
            assert!(
                !dispatch.is_launch(),
                "{tokens:?} must not record the loaded baseline"
            );
        }
        for tokens in [
            vec!["agent-vm", "mytool"],
            vec!["agent-vm", "run", "ls"],
            vec!["agent-vm", "--", "ls"],
        ] {
            let dispatch = parse_from(argv_of(&tokens), Ok(report_from(MYTOOL))).unwrap();
            assert!(dispatch.is_launch(), "{tokens:?} is a launch");
        }
    }

    #[test]
    fn a_tool_named_config_is_refused_as_reserved() {
        let _env = clear_launch_env();
        // Before #739's reservation, #750 measured that a tool named `config`
        // still launched. Reserving the name is a spec change, so the refusal
        // must say which built-in took the route and how to rename the tool.
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("config.toml");
        std::fs::write(&project, "[[tools]]\nname = \"config\"\ncommand = \"c\"\n").unwrap();
        let error = crate::config::load(&ConfigPaths::for_test(
            Some(dir.path().join("no-user-config.toml")),
            project,
        ))
        .expect_err("a tool named config is reserved");
        let text = format!("{error:#}");
        assert!(text.contains("name `config` is reserved"), "{text}");
        assert!(text.contains("agent-vm config"), "{text}");
        assert!(text.contains("Rename this tool"), "{text}");
    }

    #[test]
    fn usage_errors_still_outrank_a_refused_ceiling() {
        let _env = clear_launch_env();
        let error = usage_error(parse_from(
            argv_of(&[
                "agent-vm",
                "--memory",
                "0",
                "--dockerfile",
                "D",
                "--image",
                "x:1",
                "shell",
            ]),
            Ok(report_from(MYTOOL)),
        ));
        assert_eq!(error.exit_code(), 2);
        assert!(
            !error
                .to_string()
                .contains("--memory must be at least 1 GiB"),
            "a usage error outranks the ceiling: {error}"
        );
    }
}
