//! agent-vm — sandboxed microVMs for AI coding agents on microsandbox.

mod access_cmd;
mod access_prompt;
mod allowances;
mod authority_manifest;
mod boot_image;
mod boot_plan;
mod cli;
mod clipboard;
mod config;
mod config_authority;
mod config_cmd;
mod config_mounts;
// Phases 1-5 use most of this module; the staged inspection and the
// non-interactive and editing entry points are `config diff|approve|edit` (#739).
mod config_gate;
#[cfg_attr(not(test), allow(dead_code))]
mod config_pins;
mod config_schema;
mod config_sets;
mod config_sources;
#[cfg(test)]
mod cpu_evidence;
mod credential_env;
mod credential_provider;
mod credential_resolver;
mod credential_secretspec;
mod credential_yaml;
mod debug_config;
mod defaults;
mod direct_input;
mod direct_pty;
mod direct_terminal;
mod dns_name;
mod doctor;
mod effective_egress;
mod egress_grammar;
mod egress_hostname;
mod egress_policy;
mod egress_reference;
mod embedded_runtime;
mod env_flag;
mod git_metadata;
mod github_graphql;
mod github_repos;
mod guest_home;
mod guest_paths;
mod host_cli;
mod host_credential;
mod host_credential_source;
mod host_environment;
mod host_identity;
mod host_paths;
mod host_signals;
mod ignores;
mod image_acquire;
mod image_build;
mod image_capabilities;
mod image_cmd;
mod image_contract;
mod image_import;
mod image_log_guard;
mod image_miss;
mod image_pin;
mod image_publish;
mod image_requests;
mod image_staging;
mod intercept_hook;
mod launch_build;
mod launch_credentials;
mod launch_mounts;
mod launch_notice;
mod launch_plan;
mod launch_target;
mod mount;
mod mount_section;
mod mount_selection;
mod msb_cmd;
mod msb_install;
mod msb_preflight;
mod msb_schema;
mod network;
mod network_requests;
mod notify;
mod one_line;
mod pi_credential_inspection;
mod pins_cmd;
mod project;
mod project_config;
mod project_config_writer;
mod protected_config_dir;
mod protected_host_files;
mod pull;
mod pull_progress;
mod refusal;
mod resources;
mod run;
mod secret;
mod secret_bytes;
mod secret_store;
mod secrets;
mod session;
mod session_control;
mod session_egress;
mod session_runner;
mod setup;
mod shell;
#[cfg(test)]
mod signal_cases;
mod teardown;
#[cfg(test)]
mod test_env;
#[cfg(test)]
mod test_fixtures;
mod tools_cmd;
mod upgrade;
mod user;
mod user_network;
mod utc;

use anyhow::{Context, Result};

use cli::{Cmd, Dispatch};

fn main() -> Result<()> {
    // Debug builds only: act as the fake `secretspec serve --read-only` endpoint
    // for the boot-free tests (#202). First, so the fake reads no configuration
    // and starts no runtime before answering frames.
    #[cfg(debug_assertions)]
    if let Some(code) = credential_secretspec::fake::serve_if_requested() {
        std::process::exit(code);
    }
    init_tracing();
    // Config is discovered and loaded *before* parsing, because the resolved
    // tool catalog determines which subcommands exist. The result is carried
    // as data, not `?`-propagated: a broken config must not break `doctor`
    // (the tool you use to diagnose it), nor `clipboard`/`_intercept-hook`
    // (which run *inside* the guest). See `cli::parse_from`.
    //
    // One project capture at process entry feeds both config discovery and every
    // command that consumes both the catalog and a project (ADR-0073 D2), so a
    // cwd rename cannot split catalog identity from pin/launch identity.
    // One capture per pass: handed beside that pass's `Dispatch` to
    // `run_dispatch`. A re-exec below starts a *new* pass with its own capture.
    #[allow(clippy::disallowed_methods)]
    let project = project::ProjectDir::capture();
    // The argv is kept alive across the pin gate: the gate asks the real CLI
    // preflight what the route is, and the reloaded configuration is what
    // `parse_from` consumes afterwards.
    let argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let paths = project
        .as_ref()
        .map_err(|error| anyhow::anyhow!("{error:#}"))
        .and_then(config::ConfigPaths::discover);
    let config = match paths.as_ref() {
        Ok(paths) => config::load_for_dispatch(paths),
        Err(error) => Err(config::LoadFailure::from(anyhow::anyhow!("{error:#}"))),
    };
    // The pin gate: between the load and the parse, because the *typed* refusal
    // it consumes is the load's, and because only a route the real preflight
    // accepts as a launch may be asked to review and approve one (D3/B3). A
    // non-launch route reaches no prompt, creates no lock and writes no pin
    // state: the refusal is returned exactly as the load produced it, keeping
    // the `dockerfile` classification its own read produced (R20/R21).
    //
    // The route preflight is told what the pending approvals could still change
    // about the catalog: with no pending `allow = true` source, only verbs the
    // parsed tiers already spell can dispatch after the reload.
    let route = cli::preflight_unapproved_route(&argv, pins_cmd::verb_candidates(&config));
    let config = pins_cmd::gate(config, route, paths.as_ref().ok());
    // Captured before `parse_from` consumes the report; recorded only for a
    // launch, and only once the parse has succeeded.
    let active = config.as_ref().ok().and_then(pins_cmd::ActiveUpdates::of);
    // The load's `dockerfile` classification survives a failed load: `setup` and
    // bare `image pull` must not fall back while the project declares one. It is
    // `None` for a successful load (the report carries the declaration) and for
    // a document that never parsed (whose existing recovery applies, A9).
    let declared = config
        .as_ref()
        .err()
        .and_then(|failure| failure.slot().copied());
    let config = match config {
        Ok(report) => Ok(report),
        Err(failure) => Err(failure.into_error()),
    };
    let dispatch = match cli::parse_from(argv, config) {
        Ok(dispatch) => dispatch,
        // Parse failures already know their status: clap's own formatter and
        // status for a usage error, and 125 for a deferred direct configuration
        // failure (#398).
        Err(error) => return Err(report_dispatch_failure(error, FailureStatus::Ordinary)),
    };

    // ADR-0087 R13/R20: one preflight immediately after a successful parse —
    // before herdr re-exec, active recording, credential capture, the MSB
    // prologue, `ensure_db_not_ahead` or Tokio. A launch decides its selection,
    // duplicates the held context, read-only admits the staging route and
    // decides consent; `setup` decides its image and its Dockerfile pin the same
    // way, without ever prompting. Every refusal therefore happens before any
    // side effect, and always crosses the dispatch-status adapter.
    let plan = match &dispatch {
        Dispatch::Launch { images, args, .. } => {
            let project = project
                .as_ref()
                .map_err(|error| anyhow::anyhow!("{error:#}"))?;
            Some(
                boot_plan::for_launch(args, images, project).map_err(|error| {
                    report_dispatch_failure(error, failure_consequence(&dispatch))
                })?,
            )
        }
        Dispatch::Builtin {
            cmd: Cmd::Setup(args),
            catalog,
            images,
            images_read,
        } => {
            let project = project
                .as_ref()
                .map_err(|error| anyhow::anyhow!("{error:#}"))?;
            Some(
                boot_plan::for_setup(
                    args,
                    catalog,
                    images,
                    *images_read,
                    declared.as_ref(),
                    project,
                )
                .map_err(|error| report_dispatch_failure(error, FailureStatus::Ordinary))?,
            )
        }
        Dispatch::Builtin { .. } => None,
    };
    let project_dockerfile_launch = plan
        .as_ref()
        .is_some_and(boot_plan::BootPlan::is_project_dockerfile);

    // herdr labels a pane from the *exec-time* environment of the process it
    // sees, and the agent runs behind this launcher. So the label is applied
    // here, by replacing this image with itself plus `HERDR_AGENT`: same PID,
    // same terminal, same cwd, and no implicit forwarding into the assembled
    // guest environment. Both the decision and the effect are host-only and are
    // gated on the selected tool's **own** hint (never a folded closure): a
    // launch labels its own pane.
    //
    // Placed after the parse, so help, a usage error, a refusal and every
    // built-in route reach no `execve`; before `record_active`, because a
    // successful exec discards this pass's unrecorded activations with the rest
    // of it — the new image records its own from its own load. A failed exec
    // falls through to exactly the path below.
    // A project Dockerfile launch skips herdr re-exec: its consent question and
    // staging admission already happened, and re-exec would discard them (R13).
    if !project_dockerfile_launch
        && let Some(hint) = reexec_hint(
            selected_pane_hint(&dispatch),
            std::env::var_os("HERDR_ENV").as_deref(),
            std::env::var_os("HERDR_AGENT").as_deref(),
        )
    {
        exec_with_pane_hint(
            hint,
            std::env::current_exe(),
            std::env::args_os(),
            &mut std::io::stderr(),
        );
    }

    // The status policy of everything below depends on the route, resolved
    // while it is still observable on the dispatch itself.
    let consequence = failure_consequence(&dispatch);
    // A launch that used an already-approved digest marks it active here: after
    // the parse, so a usage error or a non-launch route records nothing, and
    // best effort, so a store that refuses cannot fail a successful launch.
    if dispatch.is_launch()
        && let Some(active) = active
        && let Err(error) = pins_cmd::record_active(paths.as_ref().ok(), &active)
    {
        eprintln!("{}", pins_cmd::record_active_warning(&error, &active));
    }
    run_dispatch(dispatch, project, plan, declared)
        .map_err(|error| report_dispatch_failure(error, consequence))
}

/// The pane agent hint the selected dispatch would label the host's pane with.
///
/// Only a **tool** launch can carry one: a direct command has no catalog entry,
/// and every built-in route (`doctor`, `config …`, `help`, …) launches nothing.
/// The bare `shell` affordance is excluded by route — it is a shell, not an
/// agent, even when a project definition supplies it — so a hint declared on one
/// is report-only (`doctor` still prints it). A qualified `home:shell` or
/// `repo:shell` is not the affordance and can opt in with its own hint.
fn selected_pane_hint(dispatch: &Dispatch) -> Option<&config::PaneAgentHint> {
    match dispatch {
        Dispatch::Launch {
            target: launch_target::LaunchTarget::Tool { entry, .. },
            ..
        } if !entry.is_shell_affordance() => entry.tool().herdr_agent(),
        _ => None,
    }
}

/// Whether this pass must re-exec, and with which label. Pure, so the decision
/// is tested without replacing a process image.
///
/// The conjunction is exact: an eligible hint, `HERDR_ENV` exactly `"1"`, and an
/// **absent** `HERDR_AGENT`. Absence is the whole test for the override, so any
/// existing value wins — including the empty string a user writes to opt out
/// (`HERDR_AGENT= agent-vm pi`) — and any other `HERDR_ENV` value means "not
/// under herdr", leaving the launch untouched. Empty and non-UTF-8 values are
/// present values: they arrive here as `Some` without being decoded.
fn reexec_hint<'a>(
    hint: Option<&'a config::PaneAgentHint>,
    herdr_env: Option<&std::ffi::OsStr>,
    herdr_agent: Option<&std::ffi::OsStr>,
) -> Option<&'a config::PaneAgentHint> {
    match (hint, herdr_env, herdr_agent) {
        (Some(hint), Some(env), None) if env == "1" => Some(hint),
        _ => None,
    }
}

/// Replace this process with itself, carrying `HERDR_AGENT=<hint>`.
///
/// Best effort: on success this never returns, and on failure it writes one
/// warning and returns so the original launch continues **without** the label
/// (A6). A pane herdr cannot list is a degradation, never a failed launch, so
/// nothing here can propagate, panic, or print argv, an environment value or the
/// hint.
///
/// `libc::execve` rather than [`std::os::unix::process::CommandExt::exec`]: the
/// standard library resets `SIGPIPE` to its default *before* its exec and leaves
/// it reset when that exec fails, so an `EPIPE` on the warning below would kill
/// the launcher with signal 13 instead of continuing. Nothing here changes a
/// disposition before the call, so a failed `execve` returns its errno into the
/// launcher's `SIGPIPE` handling exactly as it was found.
fn exec_with_pane_hint(
    hint: &config::PaneAgentHint,
    executable: std::io::Result<std::path::PathBuf>,
    argv: impl IntoIterator<Item = std::ffi::OsString>,
    warning: &mut impl std::io::Write,
) {
    let error = match try_exec_with_pane_hint(hint, executable, argv) {
        // `execve` only returns by failing, so the success case is uninhabited.
        Ok(never) => match never {},
        Err(error) => error,
    };
    // `emit` escapes the line and attempts one `write_all`; its own error —
    // including `EPIPE`/`EBADF` on the closed stderr of A6 — is ignored.
    let _ = launch_notice::LaunchNotices::new(warning).emit(format_args!(
        "agent-vm: warning: herdr will not list this agent: re-exec with HERDR_AGENT failed: \
         {error}"
    ));
}

/// The fallible half of [`exec_with_pane_hint`]: build the two pointer arrays and
/// call `execve`.
///
/// Nothing about the invocation is reconstructed. `argv` is the process's own
/// `args_os()`, so empty arguments, non-UTF-8 bytes and their order survive, and
/// `argv[0]` is re-used as given rather than re-derived from the tool's parsed
/// args. The environment is one `vars_os()` snapshot plus the single added pair,
/// so no value is re-encoded through Unicode, no host variable is dropped, and
/// no `=` inside a value is re-split. What this relies on is what a successful
/// exec keeps: the same PID, cwd, process group and terminal relationship, and
/// the signal mask.
fn try_exec_with_pane_hint(
    hint: &config::PaneAgentHint,
    executable: std::io::Result<std::path::PathBuf>,
    argv: impl IntoIterator<Item = std::ffi::OsString>,
) -> std::io::Result<std::convert::Infallible> {
    use std::os::unix::ffi::OsStrExt as _;

    // An absolute pathname, never a PATH or `argv[0]` lookup: a PATH fallback
    // could re-exec a *different* program. `current_exe` is a pathname and not a
    // handle to the running image, so this assumes a stable, trusted
    // installation path — a replacement at that path that starts successfully
    // cannot be detected, while an OS failure warns and falls back.
    let path = executable?;
    let path = c_string(path.as_os_str().as_bytes().to_vec(), "the executable path")?;

    let mut argv_strings = Vec::new();
    for argument in argv {
        argv_strings.push(c_string(argument.as_bytes().to_vec(), "an argument")?);
    }
    if argv_strings.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "argv[0] is missing",
        ));
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_strings
        .iter()
        .map(|argument| argument.as_ptr())
        .collect();
    argv_ptrs.push(std::ptr::null());

    let mut env_strings = Vec::new();
    for (key, value) in std::env::vars_os() {
        let mut pair = key.as_bytes().to_vec();
        pair.push(b'=');
        pair.extend_from_slice(value.as_bytes());
        env_strings.push(c_string(pair, "an environment entry")?);
    }
    // herdr reads the exec-time environment; `setenv` cannot label this process.
    let mut label = b"HERDR_AGENT=".to_vec();
    label.extend_from_slice(hint.as_str().as_bytes());
    env_strings.push(c_string(label, "the pane hint")?);
    let mut envp_ptrs: Vec<*const libc::c_char> =
        env_strings.iter().map(|entry| entry.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());

    // Safety: both pointer arrays are null-terminated, and every pointer in them
    // points into a live, NUL-terminated `CString` owned by the vectors above,
    // which outlive this call. `execve` only reads them, for the duration of the
    // call, and returns only on failure.
    unsafe {
        libc::execve(path.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
    }
    // Captured immediately: any later call could overwrite the thread's errno.
    Err(std::io::Error::last_os_error())
}

/// A `CString` from raw bytes, with a fixed and value-free message on the one
/// failure `CString` has (an interior NUL). The value is never echoed: it is argv
/// or environment text.
fn c_string(bytes: Vec<u8>, what: &'static str) -> std::io::Result<std::ffi::CString> {
    std::ffi::CString::new(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{what} contains a NUL byte"),
        )
    })
}

/// Report a dispatch failure with its status, ending the process here when the
/// status is not anyhow's ordinary 1.
///
/// clap's own usage errors exit themselves (status 2, and 0 for help/version).
/// A direct launch's ordinary returned failure is reported and exits 125
/// (#398); every other error is returned so `main` reports it with anyhow's
/// status 1, exactly as before. Writing the 125 message is best effort: a broken
/// stderr must not turn 125 into a panic, and 125 remains the report when
/// nothing can be written.
///
/// The caller passes the resolved route's consequence, not the route: the exit
/// policy needs only that decision, and a `bool` at five sites made a reader
/// learn which polarity meant 125 (#919).
fn report_dispatch_failure(error: anyhow::Error, consequence: FailureStatus) -> anyhow::Error {
    match error.downcast::<clap::Error>() {
        Ok(usage) => usage.exit(),
        Err(error) => match failure_status(&error, consequence) {
            FailureStatus::DirectLauncher => {
                use std::io::Write as _;
                let _ = writeln!(std::io::stderr(), "Error: {error:#}");
                std::process::exit(launch_target::DIRECT_LAUNCHER_FAILURE_EXIT);
            }
            FailureStatus::Ordinary => error,
        },
    }
}

/// What status a returned dispatch failure must produce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FailureStatus {
    /// anyhow's own `Error: …` report and status 1 (every shell/tool/admin path).
    Ordinary,
    /// A direct launch's ordinary failure: 125 (#398).
    DirectLauncher,
}

/// The exit consequence a dispatch's route asks for, resolved once while the
/// dispatch is still observable. A closed match, so a new `Dispatch` variant
/// must state what its failures mean; the route itself is not carried past
/// this point.
fn failure_consequence(dispatch: &Dispatch) -> FailureStatus {
    match dispatch {
        Dispatch::Launch { target, .. } if target.is_direct() => FailureStatus::DirectLauncher,
        Dispatch::Launch { .. } | Dispatch::Builtin { .. } => FailureStatus::Ordinary,
    }
}

/// The pure half of the status policy, so the mapping is unit-tested without
/// exiting a test process. The resolved consequence wins, and a deferred direct
/// configuration failure carries its own marker because the route is no longer
/// observable after a parse failure.
fn failure_status(error: &anyhow::Error, consequence: FailureStatus) -> FailureStatus {
    if consequence == FailureStatus::DirectLauncher
        || error
            .downcast_ref::<launch_target::DirectLaunchFailure>()
            .is_some()
    {
        FailureStatus::DirectLauncher
    } else {
        FailureStatus::Ordinary
    }
}

/// Everything after parsing, separated so `main` owns the exit-status policy for
/// whatever this returns.
fn run_dispatch(
    dispatch: Dispatch,
    project: Result<project::ProjectDir>,
    plan: Option<boot_plan::BootPlan>,
    declared: Option<config::DeclaredSlot>,
) -> Result<()> {
    // `doctor` is a **diagnostic** and must not depend on a healthy runtime to
    // inspect state (issue #93): dispatching it here, before `point_at_msb` /
    // `ensure_msb_home`, keeps it independent of MSB_HOME setup and the
    // `msb --version` identity check. `doctor::run` needs only the pure
    // `msb_home_dir()` path calculation, so it works on a missing or
    // unpatched msb. Doctor avoids runtime/VM initialization; its optional
    // credential-store check may perform bounded native keychain or Secret
    // Service I/O.
    if let Dispatch::Builtin {
        cmd: Cmd::Doctor(args),
        ..
    } = dispatch
    {
        doctor::run(args, project, declared)?;
        return Ok(());
    }

    // `secret` is dispatched here, for the same reasons as `doctor` and one
    // more: it needs no msb, no catalog and no async, and it must keep working
    // when msb setup is broken (a broken tool config already carries it
    // through, see `cli::parse_from`). It reads no state that `point_at_msb`
    // provides, and `secret_store::system_store` locates the OS credential
    // store through `$HOME` only.
    if let Dispatch::Builtin {
        cmd: Cmd::Secret(args),
        ..
    } = dispatch
    {
        return exit_with(secret::run(args)?);
    }

    // `access` reads this project's refusal log and dials its control sockets. It
    // needs no msb, no image and no config — the moment a user needs it is the
    // moment something else is broken (ADR-0064, AC13) — so it returns before
    // credential preflight, `point_at_msb` and the runtime.
    if let Dispatch::Builtin {
        cmd: crate::cli::Cmd::Access(args),
        ..
    } = dispatch
    {
        return exit_with(access_cmd::run(args, project)?);
    }

    // `_notify-click` runs when the operator clicks a notification banner. It needs
    // no msb, no image and no catalog: the click happens long after the launch that
    // raised the banner, possibly after macOS relaunched the helper, so it returns
    // before credential preflight, `point_at_msb` and the runtime. The carried
    // catalog is ignored (a broken config must not cost the click) and so is every
    // config tier; `notify::run_click` reads `$HOME` and the host clock only.
    //
    // A broken catalog reaching a working click is pinned by Phase 7's
    // `tests/notify_cli.rs`, not by a unit test here.
    if let Dispatch::Builtin {
        cmd: Cmd::NotifyClick(args),
        ..
    } = dispatch
    {
        return exit_with(crate::notify::run_click(args)?);
    }

    // `tools print` prints the definitions compiled into this binary (#510), so the
    // discovered config's result cannot matter: it returns before credential
    // preflight, the MSB prologue, state creation and the runtime. The carried
    // catalog, ready or broken, is ignored.
    if let Dispatch::Builtin {
        cmd: Cmd::Tools(args),
        ..
    } = dispatch
    {
        return tools_cmd::run(args);
    }

    // `config` manages the project config itself, so it must work when that config
    // is broken or has unapproved pins (#739): it ignores the carried catalog,
    // reloads what it needs itself, and returns before credential preflight,
    // `point_at_msb` and the runtime. Its accessor is lossy-free: the verb exits
    // 1 for a refusal and prints its own diagnostics, so `main` adds no report.
    if let Dispatch::Builtin {
        cmd: Cmd::Config(args),
        ..
    } = dispatch
    {
        return exit_with(config_cmd::run(args, project)?);
    }

    // `image pins` lists this project's approvals (ADR-0068). It has its own
    // branch rather than joining `show` below: approvals do not depend on the
    // carried catalog or configuration, so a broken configuration (which `show`
    // refuses) must not take the listing down. Destructuring neither `catalog`
    // nor `images` is what states that: the parse-time `config::load` still runs
    // to define the verbs, and its failure is carried as data nothing here reads.
    if let Dispatch::Builtin {
        cmd: Cmd::Image(args),
        ..
    } = &dispatch
        && args.is_pins()
    {
        return image_cmd::pins(&project);
    }

    // `image show` reports the selection a launch *here* would make (#373). It
    // is a read-only, offline observation, so it returns before the MSB
    // prologue, the embedded-runtime extraction and the Tokio runtime: it must
    // work with no runtime installed, no cached image and no registry.
    //
    // A carried configuration failure is fatal here rather than diagnostic.
    // `parse_from` substitutes empty images on a load failure and defers a
    // catalog failure; inspecting either would report a selection no launch
    // would make. `doctor` remains the verb that diagnoses a broken config.
    if let Dispatch::Builtin {
        cmd: Cmd::Image(args),
        catalog,
        images,
        images_read: _,
    } = &dispatch
        && args.is_show()
    {
        if let config::Catalog::Broken(error) = catalog {
            anyhow::bail!("{error:#}");
        }
        return image_cmd::show(images, &project);
    }

    // Input typos must fail before the MSB prologue creates state (#359), and
    // `set-default` additionally reads the project config and approval store it
    // must not cross there (#737): a refusal leaves the redirected MSB state
    // directories absent and makes no registry request.
    if let Dispatch::Builtin {
        cmd: Cmd::Image(args),
        catalog,
        ..
    } = &dispatch
    {
        image_cmd::preflight(args, &project, declared, catalog)?;
    }
    // Capture while no child has inherited selected values and removal cannot
    // race a Tokio worker's environment read (#163).
    let credential_preflight = match &dispatch {
        Dispatch::Launch { target, .. } => {
            credential_resolver::CredentialPreflight::capture(target.requested_services())
        }
        Dispatch::Builtin { .. } => credential_resolver::CredentialPreflight::none(),
    };

    // Locate and pin our patched msb binary via MSB_PATH so a user's
    // separate `~/.microsandbox/bin/msb` can't shadow ours. The hook
    // subcommand runs as a child of msb itself (the binary is
    // already resolved); the clipboard subcommand also runs in
    // contexts where the bundled msb may not be available
    // (e.g. inside the guest VM), so skip the check there too.
    //
    // CRITICAL: `point_at_msb()` / `configure_msb_home()` mutate the
    // process environment via `unsafe { std::env::set_var(...) }`;
    // credential preflight above also uses `remove_var` under this invariant.
    // setenv() is not thread-safe under POSIX. We MUST run them
    // before the tokio multi-thread runtime spawns workers (which
    // happens inside `Runtime::new()`). Hence the manual sync `fn
    // main` + manual runtime construction instead of `#[tokio::main]`.
    // `config::load` above reads files and env but spawns no threads, so it
    // is safe ahead of this block.
    let needs_msb_setup = !matches!(
        dispatch,
        Dispatch::Builtin {
            cmd: Cmd::InterceptHook(_) | Cmd::Clipboard(_) | Cmd::Access(_) | Cmd::NotifyClick(_),
            ..
        }
    );
    // `main` decided `setup`'s image before this point; its runtime state is
    // materialized in the prologue below, exactly where by-name `ensure_msb_home`
    // creates it. A project Dockerfile's admitted staging root is created through
    // its own descriptors, and its plan holds no `LaunchActivation`, so setup
    // records no active digest (R16/R19).
    let mut plan = plan;
    let mut setup_runtime = None;
    if needs_msb_setup {
        msb_install::point_at_msb()?;
        // Select a rerouted msb state location off `~/.microsandbox/` and into
        // agent-vm's own state dir. msb still finds `libkrunfw.so.*`
        // via MSB_PATH → sibling `../lib/` (the bundle layout); the embedded
        // rung instead pins MSB_LIBKRUNFW_PATH. No
        // copy/sync into MSB_HOME is needed — only the writable state
        // (db, sandboxes, cache, tls/CA, logs) lives here.
        let msb_home = msb_install::configure_msb_home()?;
        if matches!(
            dispatch,
            Dispatch::Builtin {
                cmd: Cmd::Setup(_),
                ..
            }
        ) {
            let setup_plan = plan.take().ok_or_else(|| {
                anyhow::anyhow!("internal: a setup dispatch carries no boot plan")
            })?;
            setup_runtime = Some(setup_plan.prepare_runtime(&mut std::io::stderr())?);
        } else if !matches!(dispatch, Dispatch::Launch { .. }) {
            // A launch defers state creation until `run::launch` has rejected an
            // invalid mount topology. Other commands do not have that boundary.
            msb_install::ensure_msb_home(&msb_home)?;
        }
    }
    // `msb_cmd::run` is fully synchronous (just spawns a child and waits);
    // dispatch it before paying for a tokio runtime we'd otherwise spin up
    // and immediately block on for a single `Command::status()` call.
    // doctor is dispatched pre-runtime and pre-msb-setup, above.
    if let Dispatch::Builtin {
        cmd: Cmd::Msb(args),
        ..
    } = dispatch
    {
        return exit_with(msb_cmd::run(args)?);
    }
    let runtime = tokio::runtime::Runtime::new().context("starting tokio runtime")?;
    runtime.block_on(async move {
        match dispatch {
            Dispatch::Launch {
                target,
                images: _,
                user_network,
                user_mounts,
                set_scopes,
                resources,
                trusted_sources,
                args,
            } => {
                let project = project?;
                let plan = plan.ok_or_else(|| {
                    anyhow::anyhow!("internal: a launch dispatch carries no boot plan")
                })?;
                exit_with(
                    run::launch(
                        target,
                        plan,
                        user_network.as_deref(),
                        user_mounts.as_ref(),
                        &set_scopes,
                        credential_preflight,
                        resources,
                        trusted_sources.to_vec(),
                        *args,
                        &project,
                    )
                    .await?,
                )
            }
            Dispatch::Builtin {
                cmd: Cmd::Setup(args),
                catalog,
                images: _,
                images_read,
            } => {
                let project = project?;
                let plan = setup_runtime.ok_or_else(|| {
                    anyhow::anyhow!("internal: a setup dispatch carries no runtime plan")
                })?;
                setup::run(args, catalog, images_read, plan, &project).await
            }
            // The image group: `pull` acquires natively and `set-default`
            // retains explicitly (both carry the original catalog/images, so
            // their documented broken-config recovery is preserved), while
            // `build`/`import` are the explicit user-owned publication verbs
            // (#260, #359). `show` returned above, before the runtime.
            Dispatch::Builtin {
                cmd: Cmd::Image(args),
                catalog,
                images,
                images_read: _,
            } => exit_with(image_cmd::run(args, catalog, *images, declared, project).await?),
            Dispatch::Builtin {
                cmd: Cmd::Clipboard(args),
                ..
            } => clipboard::run(args, project),
            Dispatch::Builtin {
                cmd: Cmd::InterceptHook(args),
                ..
            } => intercept_hook::run(args).await,
            // Already dispatched and returned from, above, before the
            // runtime was built.
            Dispatch::Builtin {
                cmd: Cmd::Msb(_), ..
            } => {
                unreachable!("Cmd::Msb is dispatched pre-runtime, see above")
            }
            Dispatch::Builtin {
                cmd: Cmd::Doctor(_),
                ..
            } => {
                unreachable!("Cmd::Doctor is dispatched pre-runtime, see above")
            }
            Dispatch::Builtin {
                cmd: Cmd::Secret(_),
                ..
            } => {
                unreachable!("Cmd::Secret is dispatched pre-runtime, see above")
            }
            Dispatch::Builtin {
                cmd: Cmd::Tools(_), ..
            } => {
                unreachable!("Cmd::Tools is dispatched pre-runtime, see above")
            }
            Dispatch::Builtin {
                cmd: Cmd::Access(_),
                ..
            } => {
                unreachable!("Cmd::Access is dispatched pre-runtime, see above")
            }
            Dispatch::Builtin {
                cmd: Cmd::NotifyClick(_),
                ..
            } => {
                unreachable!("Cmd::NotifyClick is dispatched pre-runtime, see above")
            }
            Dispatch::Builtin {
                cmd: Cmd::Config(_),
                ..
            } => {
                unreachable!("Cmd::Config is dispatched pre-runtime, see above")
            }
        }
    })
}

/// Wire `tracing` so `RUST_LOG=agent_vm=debug,microsandbox=info` works.
/// Default level is `warn` — keeps normal output clean, but anything from
/// the microsandbox stack surfaces when you ask for it.
///
/// A second, per-layer filter ([`crate::image_log_guard`]) suppresses all
/// non-agent-vm dependency events once this invocation has selected the default
/// boot image. The dependency image stack logs the record-sourced reference at
/// debug/trace and cannot be audited field by field; agent-vm's own events (and
/// any explicit-source invocation's dependency logging) are untouched.
fn init_tracing() {
    use tracing_subscriber::{
        EnvFilter, Layer as _, filter::FilterFn, fmt, layer::SubscriberExt as _,
        util::SubscriberInitExt as _,
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let default_tier_guard = FilterFn::new(crate::image_log_guard::dependency_event_allowed);
    tracing_subscriber::registry()
        .with(
            fmt::layer()
                .with_writer(std::io::stderr)
                .with_target(true)
                .compact()
                .with_filter(filter)
                .with_filter(default_tier_guard),
        )
        .init();
}

fn exit_with(code: i32) -> Result<()> {
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch_target::DirectLaunchFailure;

    // -------------------------------------------------------------------------
    // Full-but-open stdout pipe (issue #400, plan control "B1")
    //
    // The defect this exists for: a checked terminal session used to write guest
    // output with `tokio::io::stdout()`. Dropping that write future cannot cancel
    // a blocking write it already dispatched, and `Runtime::drop` waits for
    // blocking tasks — so a session that failed while its consumer stopped
    // draining could not report the failure at all: the process would hang inside
    // runtime destruction instead of exiting 125. The regression therefore needs
    // a *real* full pipe, the *real* checked bridge and the *real* launcher exit
    // policy, and it must prove the runtime was dropped **before** reporting.
    //
    // It runs as a child process because the bridge reads the process's own stdin
    // and writes its own stdout.
    // -------------------------------------------------------------------------

    /// Turns this test binary into a one-shot case child (see `full_pipe_parent`).
    const FULL_PIPE_DIR: &str = "AGENT_VM_FULL_PIPE_DIR";
    const FULL_PIPE_CASE: &str = "AGENT_VM_FULL_PIPE_CASE";
    const FULL_PIPE_CHILD: &str = "tests::direct_pty_session_child";

    /// The child's deadline for the parent's own barrier, and the parent's
    /// deadline after injecting the fault. Both are fixed so a hang fails.
    fn full_pipe_deadline() -> std::time::Duration {
        std::time::Duration::from_secs(60)
    }

    /// Once the fault is injected the candidate must be done within this.
    fn fault_deadline() -> std::time::Duration {
        std::time::Duration::from_secs(5)
    }

    /// One guest output frame: larger than any pipe capacity, well under the
    /// session's 8 MiB pending bound, so the writer blocks without ever failing.
    const FULL_PIPE_FRAME_BYTES: usize = 2 * 1024 * 1024;

    /// The healthy control's payload: over the 8 MiB bound in total, so the
    /// session must wait for capacity repeatedly and lose nothing.
    const SLOW_CONSUMER_BYTES: usize = 9 * 1024 * 1024;

    /// The over-bound fault's output. One protocol frame is capped at 4 MiB, so a
    /// *stream* is the only way to exceed the session's 8 MiB pending bound; this
    /// is twice the bound, which leaves room for the pipe, the relay's own duplex
    /// and the frame in flight and still parks the session on capacity.
    const OVER_BOUND_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

    /// How long the over-bound fault waits after the whole stream is in the
    /// launcher before injecting it.
    ///
    /// Nothing outside the session can observe its own queue fill: the SDK's
    /// event mapper forwards into an unbounded channel, so the relay's writes
    /// complete however far behind the session is. What is provable is that the
    /// guest produced twice the bound and that the pipe is blocked; the session
    /// then needs only to copy a few MiB into its queue, which is orders of
    /// magnitude faster than this window. Re-running this case against the
    /// previous commit is what checks the race was won: a build that observed the
    /// runtime while *not* parked would pass there too, and one that cannot see it
    /// while parked hangs.
    pub(super) const OVER_BOUND_SETTLE: std::time::Duration = std::time::Duration::from_secs(1);

    /// How long the `exit-wins` case waits between delivering the guest's exit
    /// and releasing the runtime's own end.
    ///
    /// Both orderings are post-exit — the runtime is ready either as the barrier
    /// begins or while it is parked on a flush that can never finish — but the
    /// reverse order is not: the session polls its runtime arm on a timer, so a
    /// runtime released in the same instant as the exit could be observed first
    /// and end the loop legitimately as a pre-exit runtime loss (125). A bounded
    /// settle makes the case the one it names on every platform, at the cost of a
    /// quarter second.
    const EXIT_WINS_SETTLE: std::time::Duration = std::time::Duration::from_millis(250);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FullPipeCase {
        /// The relay disappears without an exit event; the runtime stays alive.
        RelayLoss,
        /// The owned fake runtime is killed while the relay stays open, with the
        /// guest's output under the pending bound.
        RuntimeLoss,
        /// The same, but with the guest's output **over** the pending bound: the
        /// session is parked on writer capacity, not merely waiting for the next
        /// event, so this is the case that can hide a lost runtime.
        RuntimeLossOverBound,
        /// A slow consumer: output well past the bound, then a definitive exit.
        HealthySlowConsumer,
        /// The geometry path: what the exec request asks for, then what the
        /// session sends from `TIOCGWINSZ`, then a `SIGWINCH` resize.
        Resize,
        /// A definitive guest exit arrives while a runtime observation is ready or
        /// about to be: the exit must win, and the status must survive a final
        /// flush that can never complete.
        ExitWins,
        /// The runtime wait itself returns an error.
        RuntimeWaitError,
        /// The guest never started.
        ExecFailed,
        /// The guest closed its stdin, reported as `EPIPE` by name only.
        StdinErrorGuestClosed,
        /// A genuine stdin forwarding failure.
        StdinErrorOther,
        /// The host stops accepting guest output: the writer's own `io::Error`
        /// has to surface, not a generic "stopped accepting output".
        OutputFailure,
    }

    impl FullPipeCase {
        fn name(self) -> &'static str {
            match self {
                Self::RelayLoss => "relay-loss",
                Self::RuntimeLoss => "runtime-loss",
                Self::RuntimeLossOverBound => "runtime-loss-over-bound",
                Self::HealthySlowConsumer => "healthy",
                Self::Resize => "resize",
                Self::ExitWins => "exit-wins",
                Self::RuntimeWaitError => "runtime-wait-error",
                Self::ExecFailed => "exec-failed",
                Self::StdinErrorGuestClosed => "stdin-epipe",
                Self::StdinErrorOther => "stdin-error",
                Self::OutputFailure => "output-failure",
            }
        }

        fn parse(name: &str) -> Self {
            [
                Self::RelayLoss,
                Self::RuntimeLoss,
                Self::RuntimeLossOverBound,
                Self::HealthySlowConsumer,
                Self::Resize,
                Self::ExitWins,
                Self::RuntimeWaitError,
                Self::ExecFailed,
                Self::StdinErrorGuestClosed,
                Self::StdinErrorOther,
                Self::OutputFailure,
            ]
            .into_iter()
            .find(|case| case.name() == name)
            .unwrap_or_else(|| panic!("unknown full-pipe case {name}"))
        }
    }

    /// The geometry this fixture gives its terminal: deliberately **not** the
    /// SDK's 24x80, so a session that forwards a constant cannot pass.
    const FIXTURE_INITIAL_SIZE: (u16, u16) = (37, 111);
    const FIXTURE_RESIZED_SIZE: (u16, u16) = (52, 143);

    fn full_pipe_receipt(dir: &std::path::Path) -> std::path::PathBuf {
        dir.join("child.receipt")
    }

    pub(super) fn append_receipt(path: &std::path::Path, lines: &[String]) {
        use std::io::Write as _;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("open the receipt");
        for line in lines {
            writeln!(file, "{line}").expect("write the receipt");
        }
    }

    /// A deterministic byte pattern, so a consumer can prove order and loss
    /// without keeping a 9 MiB expectation on both sides.
    fn pattern_at(offset: usize) -> u8 {
        (offset % 251) as u8
    }

    /// The failure teardown for this fixture: a real adapter for the production
    /// `ExecTeardown` seam, so `finish_failed_exec` still owns the stage order and
    /// the primary-first message while the "VM" is an owned test process.
    pub(super) struct RelayTeardown {
        pub(super) receipt: std::path::PathBuf,
        pub(super) runtime: std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>>,
        /// One stage this teardown refuses, so a genuine cleanup failure can be
        /// driven through the production path (#401).
        pub(super) fail_at: Option<&'static str>,
    }

    impl RelayTeardown {
        fn stage(&self, stage: &'static str) -> anyhow::Result<()> {
            append_receipt(&self.receipt, &[format!("stage={stage}")]);
            let mut slot = self.runtime.lock().expect("the fake runtime lock");
            if let Some(mut child) = slot.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            if self.fail_at == Some(stage) {
                anyhow::bail!("the fake runtime refused to {stage}");
            }
            Ok(())
        }
    }

    impl crate::teardown::ExecTeardown for RelayTeardown {
        async fn stop_and_wait(&self) -> anyhow::Result<()> {
            self.stage("stop")
        }
        async fn stop_only(&self) -> anyhow::Result<()> {
            self.stage("stop-only")
        }
        async fn kill_with_timeout(&self, _timeout: std::time::Duration) -> anyhow::Result<()> {
            self.stage("kill")
        }
        async fn wait(&self) -> anyhow::Result<()> {
            self.stage("reap")
        }
        async fn remove(&self) -> anyhow::Result<()> {
            self.stage("remove")
        }
    }

    /// A backend that routes everything to the process default and only replaces
    /// agent connectivity, so `SandboxBackend::attach`'s **default** implementation
    /// runs unmodified against an owned fake relay.
    pub(super) struct RelayBackend {
        pub(super) inner: std::sync::Arc<dyn microsandbox::backend::Backend>,
        pub(super) client: std::sync::Mutex<Option<microsandbox::agent::AgentClient>>,
    }

    impl microsandbox::backend::Backend for RelayBackend {
        fn kind(&self) -> microsandbox::backend::BackendKind {
            self.inner.kind()
        }

        fn sandboxes(&self) -> &dyn microsandbox::backend::SandboxBackend {
            self.inner.sandboxes()
        }

        fn volumes(&self) -> &dyn microsandbox::backend::VolumeBackend {
            self.inner.volumes()
        }

        fn snapshots(&self) -> &dyn microsandbox::backend::SnapshotBackend {
            self.inner.snapshots()
        }

        fn dial_agent<'a>(
            &'a self,
            _name: &'a str,
            _timeout: std::time::Duration,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = microsandbox::MicrosandboxResult<microsandbox::agent::AgentClient>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                self.client
                    .lock()
                    .expect("the relay client lock")
                    .take()
                    .ok_or_else(|| {
                        microsandbox::MicrosandboxError::Runtime(
                            "the fake relay hands out one connection".into(),
                        )
                    })
            })
        }
    }

    /// The owned fake runtime: a real process, so "torn down" means a real
    /// process state and not a recorded flag.
    pub(super) struct FakeRuntime {
        pub(super) child: std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>>,
        pub(super) pid: u32,
    }

    impl FakeRuntime {
        fn spawn() -> Self {
            Self::spawn_with(false)
        }

        pub(super) fn spawn_with(detached: bool) -> Self {
            use std::os::unix::process::CommandExt as _;
            let mut command = std::process::Command::new("/bin/sleep");
            command
                .arg("300")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            if detached {
                command.process_group(0);
            }
            let child = command.spawn().expect("spawn the owned fake runtime");
            let pid = child.id();
            Self {
                child: std::sync::Arc::new(std::sync::Mutex::new(Some(child))),
                pid,
            }
        }

        /// Stop and reap it if it is still ours; returns whether this call did.
        fn stop_and_reap(&self) -> bool {
            let mut slot = self.child.lock().expect("the fake runtime lock");
            let Some(mut child) = slot.take() else {
                return false;
            };
            let _ = child.kill();
            let _ = child.wait();
            true
        }

        /// The runtime-wait future production shape: resolves when the owned
        /// runtime process ends, reaping it.
        pub(super) async fn wait_future(
            child: std::sync::Arc<std::sync::Mutex<Option<std::process::Child>>>,
        ) -> microsandbox::MicrosandboxResult<std::process::ExitStatus> {
            {
                loop {
                    let polled = {
                        let mut slot = child.lock().expect("the fake runtime lock");
                        match slot.as_mut() {
                            Some(proc) => match proc.try_wait() {
                                Ok(Some(status)) => {
                                    slot.take();
                                    Ok(Some(status))
                                }
                                Ok(None) => Ok(None),
                                Err(error) => {
                                    Err(microsandbox::MicrosandboxError::Runtime(error.to_string()))
                                }
                            },
                            None => Ok(Some(exit_status_of(0))),
                        }
                    };
                    match polled {
                        Ok(Some(status)) => return Ok(status),
                        Ok(None) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
                        Err(error) => return Err(error),
                    }
                }
            }
        }
    }

    impl Drop for FakeRuntime {
        fn drop(&mut self) {
            self.stop_and_reap();
        }
    }

    fn exit_status_of(code: i32) -> std::process::ExitStatus {
        use std::os::unix::process::ExitStatusExt as _;
        std::process::ExitStatus::from_raw(code << 8)
    }

    /// The fake relay: the `[id_min][id_max]` + `Ready` handshake agentd's relay
    /// answers with, then one exec request, then the case's frames.
    async fn full_pipe_relay(
        mut io: tokio::io::DuplexStream,
        dir: std::path::PathBuf,
        case: FullPipeCase,
    ) {
        use microsandbox::protocol::codec;
        use microsandbox::protocol::core::Ready;
        use microsandbox::protocol::exec::{ExecExited, ExecStdout};
        use microsandbox::protocol::message::{Message, MessageType};
        use tokio::io::AsyncWriteExt as _;

        io.write_all(&1u32.to_be_bytes()).await.unwrap();
        io.write_all(&1024u32.to_be_bytes()).await.unwrap();
        let ready = Ready {
            boot_time_ns: 1,
            init_time_ns: 2,
            ready_time_ns: 3,
            agent_version: "full-pipe".to_string(),
            ..Default::default()
        };
        let frame = Message::with_payload(MessageType::Ready, 0, &ready).unwrap();
        codec::write_message(&mut io, &frame).await.unwrap();

        let request = codec::read_message(&mut io)
            .await
            .expect("the exec request");
        let id = request.id;
        if case == FullPipeCase::Resize {
            // What the SDK asked for, recorded before the session compensates:
            // `exec_stream` always creates the PTY at 24x80.
            let geometry = request
                .payload::<microsandbox::protocol::exec::ExecRequest>()
                .expect("the exec request payload");
            append_receipt(
                &full_pipe_receipt(&dir),
                &[format!("request={}x{}", geometry.rows, geometry.cols)],
            );
            relay_resizes(&mut io, &dir, id).await;
            return;
        }

        // The parent proves raw mode before releasing the payload.
        wait_for_file(&dir, "go").await;

        match case {
            FullPipeCase::HealthySlowConsumer => {
                let mut offset = 0usize;
                while offset < SLOW_CONSUMER_BYTES {
                    let len = (SLOW_CONSUMER_BYTES - offset).min(1024 * 1024);
                    let data: Vec<u8> = (0..len).map(|index| pattern_at(offset + index)).collect();
                    codec::write_message(
                        &mut io,
                        &Message::with_payload(MessageType::ExecStdout, id, &ExecStdout { data })
                            .unwrap(),
                    )
                    .await
                    .expect("relay write");
                    offset += len;
                }
                codec::write_message(
                    &mut io,
                    &Message::with_payload(
                        MessageType::ExecExited,
                        id,
                        &ExecExited {
                            code: 7,
                            signal: None,
                        },
                    )
                    .unwrap(),
                )
                .await
                .expect("relay write");
            }
            FullPipeCase::Resize => unreachable!("handled above"),
            // Guest output over the session's pending bound: the only way to
            // reach the capacity wait that once hid a lost runtime. The relay
            // cannot observe that wait itself — the SDK's event mapper forwards
            // into an **unbounded** channel, so the relay's writes keep completing
            // however far behind the session's own bounded queue falls. What the
            // receipt proves is that the whole stream is in the launcher, which
            // together with the stalled pipe leaves the session with nothing to
            // do but wait for capacity.
            FullPipeCase::RuntimeLossOverBound => {
                let payload: Vec<u8> = (0..FULL_PIPE_FRAME_BYTES).map(pattern_at).collect();
                let mut written = 0usize;
                while written < OVER_BOUND_OUTPUT_BYTES {
                    codec::write_message(
                        &mut io,
                        &Message::with_payload(
                            MessageType::ExecStdout,
                            id,
                            &ExecStdout {
                                data: payload.clone(),
                            },
                        )
                        .unwrap(),
                    )
                    .await
                    .expect("relay write");
                    written += FULL_PIPE_FRAME_BYTES;
                }
                append_receipt(&full_pipe_receipt(&dir), &["relay=stream-sent".to_string()]);
                // Stay open: the runtime's own death is the fault under test.
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
            // The guest's exit is delivered *before* the runtime wait can resolve,
            // so a definitive exit beats a ready runtime observation. The output
            // is queued first, behind a consumer that never reads (the parent
            // proves the pipe is full before it releases the exit), so the final
            // flush cannot complete on any platform: the arrival order of the exit
            // and the runtime's end stays a race, the *outcome* does not.
            FullPipeCase::ExitWins => {
                let payload: Vec<u8> = (0..FULL_PIPE_FRAME_BYTES).map(pattern_at).collect();
                codec::write_message(
                    &mut io,
                    &Message::with_payload(
                        MessageType::ExecStdout,
                        id,
                        &ExecStdout { data: payload },
                    )
                    .unwrap(),
                )
                .await
                .expect("relay write");
                // The exit exists only once the writer is provably parked.
                wait_for_file(&dir, "fault").await;
                codec::write_message(
                    &mut io,
                    &Message::with_payload(
                        MessageType::ExecExited,
                        id,
                        &ExecExited {
                            code: 7,
                            signal: None,
                        },
                    )
                    .unwrap(),
                )
                .await
                .expect("relay write");
                // Only now may the runtime's own end become observable, and only
                // after a settle: the session polls its runtime arm on a timer, so
                // releasing it in the same instant as the exit could be seen
                // *before* the exit arrives, which is the legitimate pre-exit
                // runtime loss (125) rather than the case under test.
                tokio::time::sleep(EXIT_WINS_SETTLE).await;
                std::fs::write(dir.join("runtime-gone"), b"gone")
                    .expect("release the runtime wait");
                // Hold the connection open: the session must complete on the
                // exit, not on the relay going away.
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
            FullPipeCase::OutputFailure => {
                use microsandbox::protocol::exec::ExecStdout;
                // Released only after the parent closed its end of the child's
                // stdout: from here every write to fd 1 is an `EPIPE`, which the
                // session must report as the writer's own error.
                wait_for_file(&dir, "fault").await;
                codec::write_message(
                    &mut io,
                    &Message::with_payload(
                        MessageType::ExecStdout,
                        id,
                        &ExecStdout {
                            data: b"guest output nobody will read".to_vec(),
                        },
                    )
                    .unwrap(),
                )
                .await
                .expect("relay write");
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
            FullPipeCase::RuntimeWaitError => {
                // The fault is in the session's own runtime wait; keeping the
                // connection open is what proves the session ended on the fault
                // rather than on relay loss.
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
            FullPipeCase::StdinErrorOther => {
                use microsandbox::protocol::exec::ExecStdinError;
                let failed = ExecStdinError {
                    errno: Some(5),
                    errno_name: Some("EIO".to_string()),
                    message: "input/output error".to_string(),
                };
                codec::write_message(
                    &mut io,
                    &Message::with_payload(MessageType::ExecStdinError, id, &failed).unwrap(),
                )
                .await
                .expect("relay write");
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
            FullPipeCase::ExecFailed => {
                use microsandbox::protocol::exec::{ExecFailed, ExecFailureKind};
                let failure = ExecFailed {
                    kind: ExecFailureKind::NotFound,
                    errno: Some(2),
                    errno_name: Some("ENOENT".to_string()),
                    message: "no such binary".to_string(),
                    stage: Some("execvp".to_string()),
                };
                codec::write_message(
                    &mut io,
                    &Message::with_payload(MessageType::ExecFailed, id, &failure).unwrap(),
                )
                .await
                .expect("relay write");
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
            FullPipeCase::StdinErrorGuestClosed => {
                use microsandbox::protocol::exec::ExecStdinError;
                // `EPIPE` by name with no number: the streamed path's rule reads
                // the name first, so this is a guest close and not a failure.
                let closed = ExecStdinError {
                    errno: None,
                    errno_name: Some("EPIPE".to_string()),
                    message: "the guest closed its stdin".to_string(),
                };
                codec::write_message(
                    &mut io,
                    &Message::with_payload(MessageType::ExecStdinError, id, &closed).unwrap(),
                )
                .await
                .expect("relay write");
                codec::write_message(
                    &mut io,
                    &Message::with_payload(
                        MessageType::ExecExited,
                        id,
                        &ExecExited {
                            code: 7,
                            signal: None,
                        },
                    )
                    .unwrap(),
                )
                .await
                .expect("relay write");
            }
            FullPipeCase::RelayLoss | FullPipeCase::RuntimeLoss => {
                let data: Vec<u8> = (0..FULL_PIPE_FRAME_BYTES).map(pattern_at).collect();
                codec::write_message(
                    &mut io,
                    &Message::with_payload(MessageType::ExecStdout, id, &ExecStdout { data })
                        .unwrap(),
                )
                .await
                .expect("relay write");
                append_receipt(&full_pipe_receipt(&dir), &["relay=frame-sent".to_string()]);
                if case == FullPipeCase::RelayLoss {
                    // Losing the relay without an exit event is not a completion.
                    wait_for_file(&dir, "fault").await;
                    drop(io);
                } else {
                    // Stay open: the runtime's own death must cancel the session.
                    wait_for_file(&dir, "fault").await;
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
            }
        }
    }

    /// Record the two resizes the geometry case expects, then let the session
    /// complete with a definite exit.
    ///
    /// The session sends its first resize immediately after the handle exists
    /// (the host's real geometry, in place of the SDK's 24x80) and one more per
    /// `SIGWINCH`. The parent changed the terminal's size and signalled before it
    /// wrote `finish`, so the second frame must carry the new geometry.
    async fn relay_resizes(io: &mut tokio::io::DuplexStream, dir: &std::path::Path, id: u32) {
        use microsandbox::protocol::codec;
        use microsandbox::protocol::exec::{ExecExited, ExecResize};
        use microsandbox::protocol::message::{Message, MessageType};

        let mut recorded = 0usize;
        while recorded < 2 {
            let frame = codec::read_message(io).await.expect("a session frame");
            if frame.t != MessageType::ExecResize {
                continue;
            }
            let resize = frame
                .payload::<ExecResize>()
                .expect("an ExecResize payload");
            append_receipt(
                &full_pipe_receipt(dir),
                &[format!("resize={}x{}", resize.rows, resize.cols)],
            );
            recorded += 1;
        }
        wait_for_file(dir, "finish").await;
        codec::write_message(
            io,
            &Message::with_payload(
                MessageType::ExecExited,
                id,
                &ExecExited {
                    code: 0,
                    signal: None,
                },
            )
            .unwrap(),
        )
        .await
        .expect("relay write");
    }

    pub(super) async fn wait_for_file(dir: &std::path::Path, name: &str) {
        let deadline = std::time::Instant::now() + full_pipe_deadline();
        while !dir.join(name).exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "{name} was never released"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// The runtime wait, with a receipt taken at the instant it is dropped.
    ///
    /// ARCHITECTURE's release order says the terminal is restored, the writer
    /// aborted and the reader stopped *before* the runtime wait is released,
    /// because that wait may hold the child-handle mutex the caller's teardown
    /// needs. After the fact both events have happened in either order, so the
    /// only observation that can separate them is one taken inside `drop`.
    struct WaitedRuntime {
        inner: std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = microsandbox::MicrosandboxResult<std::process::ExitStatus>,
                    > + Send,
            >,
        >,
        receipt: std::path::PathBuf,
    }

    impl std::future::Future for WaitedRuntime {
        type Output = microsandbox::MicrosandboxResult<std::process::ExitStatus>;

        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            self.inner.as_mut().poll(context)
        }
    }

    impl Drop for WaitedRuntime {
        fn drop(&mut self) {
            append_receipt(
                &self.receipt,
                &[format!(
                    "runtime-wait-dropped raw={}",
                    u8::from(terminal_is_raw(libc::STDIN_FILENO))
                )],
            );
        }
    }

    /// The child: the real direct PTY session over a fake relay, the real
    /// failure teardown and the real 125 exit policy.
    ///
    /// Without the env token this is an ordinary passing test.
    #[test]
    fn direct_pty_session_child() {
        let Ok(dir) = std::env::var(FULL_PIPE_DIR) else {
            return;
        };
        let dir = std::path::PathBuf::from(dir);
        let case = FullPipeCase::parse(&std::env::var(FULL_PIPE_CASE).expect("a case"));
        let receipt = full_pipe_receipt(&dir);
        let runtime_process = FakeRuntime::spawn();
        append_receipt(&receipt, &[format!("runtime_pid={}", runtime_process.pid)]);

        let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
        let relay = {
            let dir = dir.clone();
            // The relay needs a runtime of its own; it is spawned on the session
            // runtime below, so hand the pieces back here.
            (server_io, dir, case)
        };
        let (server_io, relay_dir, relay_case) = relay;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("an owning runtime");
        let relay_task = runtime.spawn(full_pipe_relay(server_io, relay_dir, relay_case));
        let client = runtime
            .block_on(
                microsandbox::agent::AgentClient::connect_stream_with_timeout(
                    client_io,
                    std::time::Duration::from_secs(10),
                ),
            )
            .expect("the fake relay handshake");

        let backend: std::sync::Arc<dyn microsandbox::backend::Backend> =
            std::sync::Arc::new(RelayBackend {
                inner: microsandbox::backend::default_backend(),
                client: std::sync::Mutex::new(Some(client)),
            });
        let config = microsandbox::SandboxConfig::default();
        // The production request shape for a direct PTY launch: a merged PTY
        // session that also owns guest stdin.
        let options = microsandbox::sandbox::exec::ExecOptions {
            args: vec!["-c".to_string(), "probe".to_string()],
            cwd: Some("/workspace/project".to_string()),
            tty: true,
            stdin: microsandbox::sandbox::exec::StdinMode::Pipe,
            ..Default::default()
        };

        let runtime_wait = WaitedRuntime {
            inner: match case {
                // A runtime that cannot even be observed is a session failure, not
                // a guest status. It fails only after the parent released the
                // payload, so the terminal was provably raw first.
                FullPipeCase::RuntimeWaitError => {
                    let dir = dir.clone();
                    Box::pin(async move {
                        wait_for_file(&dir, "go").await;
                        Err(microsandbox::MicrosandboxError::Runtime(
                            "the fake VMM died".to_string(),
                        ))
                    })
                }
                // A runtime that has genuinely ended, made ready only after the
                // guest's exit was delivered: the both-ready case, without a
                // signal race.
                FullPipeCase::ExitWins => {
                    let dir = dir.clone();
                    Box::pin(async move {
                        wait_for_file(&dir, "runtime-gone").await;
                        Ok(exit_status_of(3))
                    })
                }
                _ => Box::pin(FakeRuntime::wait_future(std::sync::Arc::clone(
                    &runtime_process.child,
                ))),
            },
            receipt: receipt.clone(),
        };
        let teardown = RelayTeardown {
            receipt: receipt.clone(),
            runtime: std::sync::Arc::clone(&runtime_process.child),
            fail_at: None,
        };

        // Everything the session and the failure path do happens inside this one
        // runtime scope, so the `drop` below is the thing under test.
        let outcome: anyhow::Result<i32> = {
            let handle = runtime.block_on(backend.as_ref().sandboxes().exec_stream(
                std::sync::Arc::clone(&backend),
                "probe",
                &config,
                "bash".to_string(),
                options,
            ));
            match handle {
                Err(error) => Err(anyhow::Error::new(error)),
                Ok(handle) => runtime.block_on(async move {
                    // This control owns no signal handlers: what it asserts is the
                    // output/runtime ordering, and installing a handler here would
                    // put the case's own process in the way of the terminal it is
                    // observing.
                    let mut supervision = crate::host_signals::Supervision::legacy();
                    match crate::direct_pty::run(
                        handle,
                        crate::direct_pty::HostFds::stdio,
                        runtime_wait,
                        &mut supervision,
                        None,
                    )
                    .await
                    {
                        Ok(end) => Ok(end.exit_status()),
                        Err(error) => Err(crate::session_runner::finish_failed_exec(
                            &teardown,
                            error,
                            "/logs/probe",
                        )
                        .await),
                    }
                }),
            }
        };

        match outcome {
            Ok(code) => {
                append_receipt(&receipt, &[format!("status=ok:{code}")]);
                drop(runtime);
                relay_task.abort();
            }
            Err(error) => {
                // The runtime is dropped *before* the receipt and before the
                // report: that ordering is what the parent's deadline proves.
                drop(runtime);
                append_receipt(
                    &receipt,
                    &["runtime-dropped".to_string(), format!("error={:#}", error)],
                );
                // The real launcher policy for a direct failure: writes the
                // report and exits 125.
                let _ = report_dispatch_failure(error, FailureStatus::DirectLauncher);
                panic!("report_dispatch_failure returned instead of exiting 125");
            }
        }
    }

    /// A fresh PTY pair with `rows`x`cols` on the slave.
    ///
    /// Neither end is `FD_CLOEXEC` (`openpty` does not set it), so a spawned child
    /// inherits both; the caller still hands the slave over explicitly as its
    /// stdin, and reads termios through whichever end it keeps.
    pub(super) fn open_pty(rows: u16, cols: u16) -> (std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
        use std::os::fd::FromRawFd as _;
        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: `openpty` writes two descriptors into the live locals and takes
        // no other pointers; both are taken into `OwnedFd` immediately.
        let rc = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
        // SAFETY: `openpty` succeeded, so each of these is an open descriptor that
        // nothing else owns.
        let master = unsafe { std::os::fd::OwnedFd::from_raw_fd(master) };
        // SAFETY: as above for the slave side.
        let slave = unsafe { std::os::fd::OwnedFd::from_raw_fd(slave) };
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: the slave is an open terminal and `TIOCSWINSZ` only reads the
        // `winsize` behind the pointer.
        assert_ne!(
            unsafe {
                libc::ioctl(
                    std::os::fd::AsRawFd::as_raw_fd(&slave),
                    libc::TIOCSWINSZ,
                    &size,
                )
            },
            -1,
            "set the terminal size"
        );
        (master, slave)
    }

    /// A fresh PTY pair, the parent's own terminal observation.
    struct ParentTerminal {
        master: std::os::fd::OwnedFd,
        slave: std::fs::File,
        baseline: String,
    }

    impl ParentTerminal {
        fn open() -> Self {
            Self::open_with_size(24, 80)
        }

        fn open_with_size(rows: u16, cols: u16) -> Self {
            use std::os::fd::AsRawFd as _;
            let (master, slave) = open_pty(rows, cols);
            let baseline = terminal_state(slave.as_raw_fd());
            let slave = std::fs::File::from(slave);
            Self {
                master,
                slave,
                baseline,
            }
        }

        fn slave_fd(&self) -> std::os::fd::RawFd {
            use std::os::fd::AsRawFd as _;
            self.slave.as_raw_fd()
        }

        fn master_fd(&self) -> std::os::fd::RawFd {
            use std::os::fd::AsRawFd as _;
            self.master.as_raw_fd()
        }

        /// Give the terminal a new geometry, the way a window manager does.
        fn resize(&self, rows: u16, cols: u16) {
            let size = libc::winsize {
                ws_row: rows,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            assert_ne!(
                unsafe { libc::ioctl(self.master_fd(), libc::TIOCSWINSZ, &size) },
                -1,
                "resize the terminal"
            );
        }

        fn is_raw(&self) -> bool {
            terminal_is_raw(self.slave_fd())
        }
    }

    pub(super) fn terminal_is_raw(fd: std::os::fd::RawFd) -> bool {
        let mut attributes: libc::termios = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::tcgetattr(fd, &mut attributes) };
        assert_eq!(rc, 0, "read the terminal");
        attributes.c_lflag & libc::ICANON == 0
    }

    /// The facts a raw-mode session must restore: canonical input, echo, signal
    /// generation, extended processing, the translations, the read protocol and
    /// the port parameters. macOS `PENDIN` is kernel bookkeeping about unread
    /// input, not something this interface sets.
    pub(super) fn terminal_state(fd: std::os::fd::RawFd) -> String {
        let mut attributes: libc::termios = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::tcgetattr(fd, &mut attributes) };
        assert_eq!(
            rc,
            0,
            "read the terminal: {}",
            std::io::Error::last_os_error()
        );
        let local = libc::ICANON | libc::ECHO | libc::ECHONL | libc::ISIG | libc::IEXTEN;
        let input = libc::IXON | libc::ICRNL | libc::BRKINT | libc::INPCK | libc::ISTRIP;
        format!(
            "lflag={} iflag={} oflag={} cflag={} vmin={} vtime={} ispeed={} ospeed={}",
            attributes.c_lflag & local,
            attributes.c_iflag & input,
            attributes.c_oflag & libc::OPOST,
            attributes.c_cflag,
            attributes.c_cc[libc::VMIN],
            attributes.c_cc[libc::VTIME],
            attributes.c_ispeed,
            attributes.c_ospeed
        )
    }

    fn unread_pipe_bytes(fd: std::os::fd::RawFd) -> i32 {
        let mut unread: libc::c_int = 0;
        let rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut unread) };
        assert_eq!(rc, 0, "FIONREAD: {}", std::io::Error::last_os_error());
        unread
    }

    fn pipe_is_writable(fd: std::os::fd::RawFd) -> bool {
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut poll, 1, 0) };
        ready > 0 && poll.revents & libc::POLLOUT != 0
    }

    pub(super) fn wait_until(
        what: &str,
        deadline: std::time::Duration,
        mut ready: impl FnMut() -> bool,
    ) {
        let start = std::time::Instant::now();
        while start.elapsed() < deadline {
            if ready() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("{what} did not happen within {deadline:?}");
    }

    fn receipt_text(dir: &std::path::Path) -> String {
        std::fs::read_to_string(full_pipe_receipt(dir)).unwrap_or_default()
    }

    pub(super) fn receipt_line_of(text: &str, key: &str) -> Option<String> {
        receipt_lines_of(text, key).into_iter().next()
    }

    /// Every value recorded for `key`, in receipt order.
    pub(super) fn receipt_lines_of(text: &str, key: &str) -> Vec<String> {
        let prefix = format!("{key}=");
        text.lines()
            .filter_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
            .collect()
    }

    /// Whether the owned fake runtime process is gone (killed and reaped).
    /// A spawned case child that is killed and reaped if the parent panics.
    ///
    /// Every wait in this module is bounded, so a broken session fails instead of
    /// hanging; but an assertion that panics before the child exits would
    /// otherwise leave the child (and its fake runtime) behind for the rest of the
    /// suite.
    pub(super) struct ChildGuard {
        child: Option<std::process::Child>,
    }

    impl ChildGuard {
        pub(super) fn new(child: std::process::Child) -> Self {
            Self { child: Some(child) }
        }

        pub(super) fn get(&mut self) -> &mut std::process::Child {
            self.child.as_mut().expect("the child is still owned")
        }

        /// Wait for the child under a parent-side deadline, then reap it.
        pub(super) fn wait_within(
            &mut self,
            deadline: std::time::Duration,
        ) -> std::process::ExitStatus {
            let start = std::time::Instant::now();
            loop {
                if let Some(status) = self.get().try_wait().expect("try_wait") {
                    self.child = None;
                    return status;
                }
                assert!(
                    start.elapsed() < deadline,
                    "the case child did not exit within {deadline:?}"
                );
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    }

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    pub(super) fn process_is_gone(pid: u32) -> bool {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return false;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }

    /// The full-but-open-pipe regression: two fault paths, each asserted in the
    /// plan's order — terminal restored, VM torn down, exact status 125 — after a
    /// receipt proves the Tokio runtime was already dropped.
    #[test]
    fn a_full_open_pipe_still_reports_after_dropping_the_runtime() {
        for case in [FullPipeCase::RelayLoss, FullPipeCase::RuntimeLoss] {
            run_full_pipe_case(case);
        }
    }

    /// The healthy control: a consumer that stops draining must stall the session
    /// (never fail it), and every byte must still arrive in order before code 7.
    #[test]
    fn a_slow_consumer_receives_every_byte_then_the_guest_status() {
        run_full_pipe_case(FullPipeCase::HealthySlowConsumer);
    }

    /// A lost runtime must be observed **while the session is waiting for output
    /// capacity**, not only while it is idle between events.
    ///
    /// The two cases above cannot show that: their single 2 MiB frame blocks the
    /// writer but leaves the session idle in `select!`. Here the guest's output is
    /// over the 8 MiB pending bound, so the session is suspended in its own frame
    /// delivery, and a runtime death that is only polled between events would
    /// never be seen — the launcher would hang with the operator's terminal raw
    /// instead of restoring it and exiting 125.
    #[test]
    fn a_runtime_loss_is_observed_while_output_waits_for_a_stalled_consumer() {
        run_full_pipe_case(FullPipeCase::RuntimeLossOverBound);
    }

    /// A definitive guest exit beats a runtime observation that is already ready,
    /// even when its output can never be flushed.
    ///
    /// The reviewer who asked for this case back flagged the race it exposes: the
    /// drain barrier used to treat a runtime that died *after* the guest's exit as
    /// 125. It reproduces whenever the runtime's end is observable as the barrier
    /// begins — the CI failure on Linux — so the fixture makes the barrier's other
    /// branch useless instead of racing it: the guest's output is larger than the
    /// pipe, the consumer never reads, and `finish()` can never be acked.
    #[test]
    fn a_definitive_exit_wins_when_both_are_ready() {
        run_full_pipe_case(FullPipeCase::ExitWins);
    }

    /// The runtime wait failing is a session failure, not a fabricated status.
    #[test]
    fn a_failed_runtime_wait_is_a_session_failure() {
        run_full_pipe_case(FullPipeCase::RuntimeWaitError);
    }

    /// A guest that never started ends the session with its own reason.
    #[test]
    fn a_guest_that_failed_to_start_ends_the_session() {
        run_full_pipe_case(FullPipeCase::ExecFailed);
    }

    /// A guest that closed its stdin keeps its own status: closure is not a
    /// failure even when it is reported by errno *name* alone.
    #[test]
    fn a_guest_that_closed_stdin_keeps_its_own_status() {
        run_full_pipe_case(FullPipeCase::StdinErrorGuestClosed);
    }

    /// Any other stdin failure is the launcher's: 125 with the errno named.
    #[test]
    fn a_stdin_forwarding_failure_ends_the_session() {
        run_full_pipe_case(FullPipeCase::StdinErrorOther);
    }

    /// A host that stops accepting output fails the session, and the report names
    /// the writer's own error rather than the queue's symptom.
    #[test]
    fn an_unwritable_host_stdout_ends_the_session_with_the_writers_error() {
        run_full_pipe_case(FullPipeCase::OutputFailure);
    }

    /// The geometry gap, measured rather than assumed: the stock `exec_stream`
    /// creates the guest PTY at 24x80, so the session must send the host's real
    /// size itself and must follow a later `SIGWINCH`.
    #[test]
    fn the_session_reports_the_host_geometry_and_follows_a_resize() {
        run_full_pipe_case(FullPipeCase::Resize);
    }

    fn run_full_pipe_case(case: FullPipeCase) {
        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;

        let dir = tempfile::tempdir().expect("a case directory");
        let terminal = if case == FullPipeCase::Resize {
            ParentTerminal::open_with_size(FIXTURE_INITIAL_SIZE.0, FIXTURE_INITIAL_SIZE.1)
        } else {
            ParentTerminal::open()
        };
        let (mut read_end, write_end) = std::io::pipe().expect("a stdout pipe");

        // Preflight the pipe's capacity on a description no child shares yet,
        // then restore blocking so the child's writes block as they would for a
        // real consumer that stopped reading.
        let poll_write = write_end.try_clone().expect("clone the write end");
        {
            let flags = unsafe { libc::fcntl(write_end.as_raw_fd(), libc::F_GETFL) };
            assert_ne!(flags, -1);
            assert_ne!(
                unsafe {
                    libc::fcntl(
                        write_end.as_raw_fd(),
                        libc::F_SETFL,
                        flags | libc::O_NONBLOCK,
                    )
                },
                -1
            );
            let filler = [b'p'; 4096];
            let mut capacity = 0usize;
            loop {
                let written = unsafe {
                    libc::write(write_end.as_raw_fd(), filler.as_ptr().cast(), filler.len())
                };
                if written <= 0 {
                    break;
                }
                capacity += written as usize;
            }
            assert!(
                capacity > 0,
                "the pipe must have a measurable capacity for this control"
            );
            assert!(
                capacity < FULL_PIPE_FRAME_BYTES,
                "the fixture needs a frame larger than the pipe's {capacity} bytes"
            );
            let mut drained = vec![0u8; capacity];
            let mut filled = 0usize;
            while filled < capacity {
                let read = read_end.read(&mut drained[filled..]).expect("drain");
                assert!(read > 0, "the preflight fill must be fully drained");
                filled += read;
            }
            assert_ne!(
                unsafe { libc::fcntl(write_end.as_raw_fd(), libc::F_SETFL, flags) },
                -1,
                "restore blocking before the child inherits this description"
            );
        }

        let child_slave = terminal.slave.try_clone().expect("clone the slave");
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("the test binary"));
        command
            .args(["--exact", FULL_PIPE_CHILD, "--test-threads=1"])
            .env(FULL_PIPE_DIR, dir.path())
            .env(FULL_PIPE_CASE, case.name())
            .stdin(std::process::Stdio::from(child_slave))
            .stdout(std::process::Stdio::from(write_end))
            .stderr(std::process::Stdio::piped());
        // Owned from here on: a failing assertion in any arm must not leave the
        // child (and its fake runtime) running for the rest of the suite.
        let mut child = ChildGuard::new(command.spawn().expect("spawn the case child"));
        // `Command` still owns the `Stdio` values it was given, so dropping it is
        // what releases the parent's copy of the pipe's write end: without this
        // the parent's own read never reaches EOF and the control hangs.
        drop(command);
        let mut child_stderr = child.get().stderr.take().expect("child stderr");
        let stderr_reader = std::thread::spawn(move || {
            let mut sink = Vec::new();
            let _ = child_stderr.read_to_end(&mut sink);
            sink
        });

        // A held-open case proves raw mode before any payload is released.
        wait_until("raw mode", full_pipe_deadline(), || terminal.is_raw());
        std::fs::write(dir.path().join("go"), b"go").expect("release the payload");

        // Filled by the healthy-consumer arm, whose drain completes under its own
        // deadline; the fault arms never read it.
        let capture: Vec<u8>;
        match case {
            FullPipeCase::Resize => {
                // What the SDK asked for: the gap this session has to close.
                wait_until("the exec request geometry", full_pipe_deadline(), || {
                    receipt_line_of(&receipt_text(dir.path()), "request").is_some()
                });
                assert_eq!(
                    receipt_line_of(&receipt_text(dir.path()), "request").as_deref(),
                    Some("24x80"),
                    "the stock exec_stream creates the PTY at 24x80"
                );
                // The session's first frame carries the host's real geometry, so
                // a forwarded constant cannot pass: the fixture's size is not
                // 24x80.
                wait_until("the host geometry", full_pipe_deadline(), || {
                    !receipt_lines_of(&receipt_text(dir.path()), "resize").is_empty()
                });
                assert_eq!(
                    receipt_lines_of(&receipt_text(dir.path()), "resize")[0],
                    format!("{}x{}", FIXTURE_INITIAL_SIZE.0, FIXTURE_INITIAL_SIZE.1),
                );
                // A host resize is a SIGWINCH and the new geometry, never a
                // launcher constant.
                terminal.resize(FIXTURE_RESIZED_SIZE.0, FIXTURE_RESIZED_SIZE.1);
                let child_pid = child.get().id();
                assert!(child_pid > 1, "the child must still be running");
                assert_eq!(
                    unsafe { libc::kill(child_pid as libc::pid_t, libc::SIGWINCH) },
                    0,
                    "signal the resize: {}",
                    std::io::Error::last_os_error()
                );
                wait_until("the resized geometry", full_pipe_deadline(), || {
                    receipt_lines_of(&receipt_text(dir.path()), "resize").len() >= 2
                });
                let resizes = receipt_lines_of(&receipt_text(dir.path()), "resize");
                assert_eq!(
                    resizes[1],
                    format!("{}x{}", FIXTURE_RESIZED_SIZE.0, FIXTURE_RESIZED_SIZE.1),
                    "every resize recorded, in order: {resizes:?}"
                );
                // Only now may the guest report its definitive exit.
                std::fs::write(dir.path().join("finish"), b"finish").expect("finish the session");
                let status = child.wait_within(full_pipe_deadline());
                let stderr = String::from_utf8_lossy(&stderr_reader.join().unwrap()).into_owned();
                assert_eq!(status.code(), Some(0), "{stderr}");
                assert_eq!(
                    receipt_line_of(&receipt_text(dir.path()), "status").as_deref(),
                    Some("ok:0"),
                    "{stderr}"
                );
            }
            FullPipeCase::RelayLoss
            | FullPipeCase::RuntimeLoss
            | FullPipeCase::RuntimeLossOverBound => {
                // The guest output itself fills the pipe: positive unread bytes,
                // less than one frame, with no writable capacity.
                wait_until("the pipe to fill", full_pipe_deadline(), || {
                    let unread = unread_pipe_bytes(read_end.as_raw_fd());
                    unread > 0
                        && (unread as usize) < FULL_PIPE_FRAME_BYTES
                        && !pipe_is_writable(poll_write.as_raw_fd())
                });
                if case == FullPipeCase::RuntimeLossOverBound {
                    // Over the bound, a blocked writer is not enough on its own:
                    // the guest's whole stream has to be in the launcher, and the
                    // session then parks on capacity. Both are established before
                    // the fault, so it lands in the wait rather than before it
                    // started.
                    wait_until("the guest's whole stream", full_pipe_deadline(), || {
                        receipt_text(dir.path()).contains("relay=stream-sent")
                    });
                    std::thread::sleep(OVER_BOUND_SETTLE);
                }
                // Only now is the writer provably blocked, so a fault is a fault
                // in the checked writer rather than in a not-yet-started send.
                if case != FullPipeCase::RelayLoss {
                    // Kill the *owned* fake runtime: the session must be
                    // cancelled by the runtime wait, not by the relay.
                    let pid: u32 = receipt_line_of(&receipt_text(dir.path()), "runtime_pid")
                        .expect("the child's owned runtime pid")
                        .parse()
                        .expect("a pid");
                    assert!(
                        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) } == 0,
                        "kill the owned fake runtime"
                    );
                }
                if case != FullPipeCase::RuntimeLossOverBound {
                    // The over-bound relay is already done writing, so it never
                    // reads this; the other two release their payload on it.
                    std::fs::write(dir.path().join("fault"), b"fault").expect("inject the fault");
                }

                // The runtime must already be gone before the report: this
                // receipt is the discriminator against a Tokio blocking write
                // holding runtime destruction open.
                wait_until("the runtime-dropped receipt", fault_deadline(), || {
                    receipt_text(dir.path()).contains("runtime-dropped")
                });

                // 1. terminal restored, 2. VM torn down, 3. exact status.
                wait_until("terminal restoration", fault_deadline(), || {
                    terminal_state(terminal.master_fd()) == terminal.baseline
                });
                let receipt = receipt_text(dir.path());
                for stage in ["stage=stop", "stage=remove"] {
                    assert!(
                        receipt.contains(stage),
                        "missing {stage} in:
{receipt}"
                    );
                }
                let pid: u32 = receipt_line_of(&receipt, "runtime_pid")
                    .expect("the owned runtime pid")
                    .parse()
                    .expect("a pid");
                wait_until("the fake runtime to be gone", fault_deadline(), || {
                    process_is_gone(pid)
                });
                let status = child.wait_within(fault_deadline());
                let stderr = String::from_utf8_lossy(&stderr_reader.join().unwrap()).into_owned();
                assert_eq!(
                    status.code(),
                    Some(crate::launch_target::DIRECT_LAUNCHER_FAILURE_EXIT),
                    "{case:?}: the failure must be reported as 125; stderr: {stderr}; receipt:
{receipt}"
                );
                assert!(
                    stderr.contains("Error:"),
                    "{case:?}: the production report must name the failure: {stderr}"
                );
            }
            // Both cases end with the guest's own status and no fault injected
            // into the session itself.
            FullPipeCase::ExitWins | FullPipeCase::StdinErrorGuestClosed => {
                if case == FullPipeCase::ExitWins {
                    // The relay delivers the guest's exit and then lets the
                    // runtime's own end become observable, so the session holds a
                    // definitive exit while a runtime observation is (or is about
                    // to be) ready. Forcing the second half of that shape is what
                    // makes the old 125 reproduce on every platform: the guest's
                    // output is larger than the pipe and this parent never reads
                    // it, so the writer is parked in `write(2)` and the barrier's
                    // `finish()` can never be acked. Nothing but the runtime arm
                    // can end the barrier while the status is already known.
                    assert!(
                        receipt_line_of(&receipt_text(dir.path()), "runtime_pid").is_some(),
                        "the case must own a runtime whose end can be observed"
                    );
                    wait_until("the pipe to fill", full_pipe_deadline(), || {
                        unread_pipe_bytes(read_end.as_raw_fd()) > 0
                            && !pipe_is_writable(poll_write.as_raw_fd())
                    });
                    std::fs::write(dir.path().join("fault"), b"fault")
                        .expect("release the guest exit");
                    // The session's outcome is decided while the queued output is
                    // still unread, which is the whole point of the case: the
                    // status came from the exit, not from a completed flush.
                    wait_until("the session's outcome", full_pipe_deadline(), || {
                        let receipt = receipt_text(dir.path());
                        receipt.contains("status=ok:") || receipt.contains("error=")
                    });
                    if receipt_text(dir.path()).contains("status=ok:") {
                        assert!(
                            unread_pipe_bytes(read_end.as_raw_fd()) > 0,
                            "the guest's output must still be unread, so the final flush could not have completed"
                        );
                    }
                    // The test harness hosting the case child writes its own
                    // report to this same descriptor, and the session's writer is
                    // already aborted, so draining here releases nothing the
                    // status depended on — without it the harness's first write
                    // after the session would block on the full pipe forever.
                    drop(poll_write);
                    let (drained, wait_for_drain) = std::sync::mpsc::channel();
                    let drainer = std::thread::spawn(move || {
                        let mut sink = Vec::new();
                        let _ = read_end.read_to_end(&mut sink);
                        let _ = drained.send(());
                    });
                    wait_for_drain
                        .recv_timeout(fault_deadline())
                        .unwrap_or_else(|_| {
                            panic!("the case child never closed its stdout after the session ended")
                        });
                    drainer.join().expect("the drain thread");
                }
                let status = child.wait_within(fault_deadline());
                let receipt = receipt_text(dir.path());
                let stderr = String::from_utf8_lossy(&stderr_reader.join().unwrap()).into_owned();
                assert_eq!(
                    status.code(),
                    Some(0),
                    "{case:?}: a definitive guest exit is a status, not a failure: {stderr}
{receipt}"
                );
                assert_eq!(
                    receipt_line_of(&receipt, "status").as_deref(),
                    Some("ok:7"),
                    "{case:?}: {receipt}"
                );
                assert!(
                    !stderr.contains("Error:"),
                    "{case:?}: the session reported a failure instead of the guest's status: {stderr}"
                );
            }
            FullPipeCase::OutputFailure => {
                // Close the only read end of the child's stdout, so the guest
                // output that follows cannot be written anywhere. Rust ignores
                // SIGPIPE, so the writer sees `EPIPE` and must report it.
                drop(read_end);
                let pid: u32 = receipt_line_of(&receipt_text(dir.path()), "runtime_pid")
                    .expect("the child's owned runtime pid")
                    .parse()
                    .expect("a pid");
                std::fs::write(dir.path().join("fault"), b"fault")
                    .expect("release the guest's output");
                let status = child.wait_within(fault_deadline());
                let receipt = receipt_text(dir.path());
                let stderr = String::from_utf8_lossy(&stderr_reader.join().unwrap()).into_owned();
                assert_eq!(
                    status.code(),
                    Some(crate::launch_target::DIRECT_LAUNCHER_FAILURE_EXIT),
                    "{receipt}
{stderr}"
                );
                assert!(
                    stderr.contains("writing guest terminal output"),
                    "the report must name the failing writer: {stderr}"
                );
                assert!(
                    stderr.to_lowercase().contains("pipe"),
                    "the writer's own errno must survive: {stderr}"
                );
                assert!(
                    !stderr.contains("stopped accepting output"),
                    "the symptom must not replace the cause: {stderr}"
                );
                wait_until("the fake runtime to be gone", fault_deadline(), || {
                    process_is_gone(pid)
                });
            }
            // A fault inside the session that the relay reports or that the
            // runtime wait raises: 125 with the reason named.
            FullPipeCase::RuntimeWaitError
            | FullPipeCase::ExecFailed
            | FullPipeCase::StdinErrorOther => {
                let expected = match case {
                    FullPipeCase::RuntimeWaitError => {
                        "the sandbox runtime ended before the terminal command reported its exit"
                    }
                    FullPipeCase::ExecFailed => "exec failed: no such binary",
                    _ => "forwarding host input to the guest failed: EIO",
                };
                let status = child.wait_within(fault_deadline());
                let receipt = receipt_text(dir.path());
                let stderr = String::from_utf8_lossy(&stderr_reader.join().unwrap()).into_owned();
                assert_eq!(
                    status.code(),
                    Some(crate::launch_target::DIRECT_LAUNCHER_FAILURE_EXIT),
                    "{case:?}: {stderr}
{receipt}"
                );
                assert!(
                    stderr.contains(expected),
                    "{case:?}: the report must name the cause ({expected}): {stderr}"
                );
                assert!(
                    !receipt.contains("status=ok"),
                    "{case:?}: a failure must not report a guest status: {receipt}"
                );
            }
            FullPipeCase::HealthySlowConsumer => {
                // Draining is held until the session is genuinely stalled, then
                // released: capacity waits must have taken over, not failed.
                wait_until(
                    "the session to stall on a full pipe",
                    full_pipe_deadline(),
                    || unread_pipe_bytes(read_end.as_raw_fd()) > 0,
                );
                // The parent's own write-end duplicate would keep the pipe open
                // and `read_to_end` would never see EOF; the child's copy is the
                // only writer from here on.
                drop(poll_write);
                // Drain concurrently under a parent-side completion deadline: only
                // the *start* of draining used to be bounded, so a session that
                // stopped progressing after its first bytes hung the suite instead
                // of failing it.

                let (finished, wait_for_finish) = std::sync::mpsc::channel();
                let drainer = std::thread::spawn(move || {
                    let mut sink = Vec::new();
                    let result = read_end.read_to_end(&mut sink);
                    let _ = finished.send(());
                    (sink, result)
                });
                wait_for_finish
                    .recv_timeout(fault_deadline())
                    .unwrap_or_else(|_| {
                        panic!(
                            "the healthy session stopped progressing: the consumer did not \
                             reach EOF within {:?}",
                            fault_deadline()
                        )
                    });
                let (drained, read) = drainer.join().expect("the drain thread");
                read.expect("drain the healthy session");
                capture = drained;
                let status = child.wait_within(fault_deadline());
                let receipt = receipt_text(dir.path());
                let stderr = String::from_utf8_lossy(&stderr_reader.join().unwrap()).into_owned();
                assert_eq!(
                    status.code(),
                    Some(0),
                    "{stderr}
{receipt}"
                );
                assert_eq!(
                    receipt_line_of(&receipt, "status").as_deref(),
                    Some("ok:7"),
                    "{receipt}"
                );
                // Every byte, in order. The harness itself also writes to this
                // descriptor, so the payload is located exactly rather than the
                // whole capture being compared.
                let expected: Vec<u8> = (0..SLOW_CONSUMER_BYTES).map(pattern_at).collect();
                assert!(
                    capture.len() >= expected.len(),
                    "the consumer received {} of {} bytes",
                    capture.len(),
                    expected.len()
                );
                assert!(
                    capture
                        .windows(expected.len())
                        .any(|window| window == expected.as_slice()),
                    "the {SLOW_CONSUMER_BYTES}-byte payload did not arrive byte-for-byte in order"
                );
            }
        }
        assert_eq!(
            terminal_state(terminal.master_fd()),
            terminal.baseline,
            "{case:?}: the terminal must be restored"
        );
        // The release order, observed rather than assumed: at the instant the
        // runtime wait was dropped the terminal was already restored.
        let receipt = receipt_text(dir.path());
        assert!(
            receipt.contains("runtime-wait-dropped raw=0"),
            "{case:?}: the runtime wait was released before the terminal was restored:
{receipt}"
        );
    }

    #[test]
    fn only_a_direct_route_or_its_deferred_marker_maps_to_125() {
        let transport = anyhow::anyhow!("transport failed");
        assert_eq!(
            failure_status(&transport, FailureStatus::DirectLauncher),
            FailureStatus::DirectLauncher
        );
        assert_eq!(
            failure_status(&transport, FailureStatus::Ordinary),
            FailureStatus::Ordinary,
            "shell/tool/administrative errors keep status 1"
        );
        let deferred = anyhow::Error::new(DirectLaunchFailure(anyhow::anyhow!("broken catalog")));
        assert_eq!(
            failure_status(&deferred, FailureStatus::Ordinary),
            FailureStatus::DirectLauncher,
            "a parse-time direct config failure has no dispatch to ask"
        );
        // The marker reports the underlying configuration error, not itself.
        assert_eq!(format!("{deferred}"), "broken catalog");
    }

    // -- #762: the pane agent hint's host-only re-exec -------------------------

    /// A4: the decision is exactly eligible hint + `HERDR_ENV=1` + **absent**
    /// `HERDR_AGENT`. Absence is the whole override test, so an existing value —
    /// including the empty one a user writes to opt out — wins; and `HERDR_ENV`
    /// must be exactly `1`, because anything else means "not under herdr".
    #[test]
    fn reexec_hint_requires_exact_opt_in_and_absent_override() {
        use std::os::unix::ffi::OsStrExt as _;

        // The validated hint comes from the starter's own accessors, not
        // from `default_tools()` or a second `parse`.
        let mut catalog = config::starter_launch_catalog().unwrap();
        let pi = catalog.take_entry("pi").expect("`pi` is a starter verb");
        let hint = pi.tool().herdr_agent().expect("starter `pi` declares one");
        assert_eq!(hint.as_str(), "pi");

        let one = std::ffi::OsStr::new("1");
        let other = std::ffi::OsStr::new("claude");
        let empty = std::ffi::OsStr::new("");
        let non_utf8 = std::ffi::OsStr::from_bytes(b"\xff-agent");
        let non_utf8_one = std::ffi::OsStr::from_bytes(b"1\xff");

        assert_eq!(reexec_hint(Some(hint), Some(one), None), Some(hint));
        for agent in [other, empty, non_utf8, std::ffi::OsStr::new("pi")] {
            assert_eq!(
                reexec_hint(Some(hint), Some(one), Some(agent)),
                None,
                "an existing HERDR_AGENT wins, even empty or pass two: {agent:?}"
            );
        }
        for herdr_env in [
            None,
            Some(empty),
            Some(std::ffi::OsStr::new("0")),
            Some(std::ffi::OsStr::new("true")),
            Some(non_utf8_one),
        ] {
            assert_eq!(
                reexec_hint(Some(hint), herdr_env, None),
                None,
                "the opt-in is exactly `1`: {herdr_env:?}"
            );
        }
        assert_eq!(
            reexec_hint(None, Some(one), None),
            None,
            "no hint, no re-exec"
        );
    }

    /// A4/A5: the re-exec reads **only** the selected tool's own hint, and a bare
    /// `shell` never re-execs. Everything here goes through the real CLI parse and
    /// the real catalog, so the selection is the one production makes.
    #[test]
    fn pane_hint_uses_only_the_selected_tool_dispatch() {
        use crate::credential_provider::CredentialProvider;
        use std::os::unix::fs::PermissionsExt as _;

        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }

        // A reload per argv: the catalog a verb dispatches from is the load's.
        let dispatch_of = |paths: &config::ConfigPaths, argv: &[&str]| -> Dispatch {
            let config = config::load(paths);
            let argv: Vec<std::ffi::OsString> = argv.iter().map(std::ffi::OsString::from).collect();
            cli::parse_from(argv, config).expect("the argv dispatches")
        };
        // Pass one's decision inputs, supplied explicitly.
        let hint_of = |dispatch: &Dispatch| -> Option<String> {
            reexec_hint(
                selected_pane_hint(dispatch),
                Some(std::ffi::OsStr::new("1")),
                None,
            )
            .map(|hint| hint.as_str().to_owned())
        };

        // The printed starter: one tool hint, no hint on any other route. `pi`
        // must be *declared* for this witness to pass, which is why the file is
        // the paste a first-run user writes (#750).
        let home = tempfile::tempdir().unwrap();
        let user = home.path().join("config.toml");
        std::fs::write(&user, config::builtin_tools_toml(&[]).unwrap()).unwrap();
        let shipped =
            config::ConfigPaths::for_test(Some(user), home.path().join("no-project.toml"));
        for (argv, expected) in [
            (vec!["agent-vm", "pi"], Some("pi".to_string())),
            (vec!["agent-vm", "run", "pi"], None),
            (vec!["agent-vm", "--", "pi"], None),
            (vec!["agent-vm", "shell"], None),
            (vec!["agent-vm", "doctor"], None),
        ] {
            assert_eq!(hint_of(&dispatch_of(&shipped, &argv)), expected, "{argv:?}");
        }

        // A real verified user file (0600 in a 0700 directory, the read
        // `default_tools` requires) whose `helper` only *provisions* `pi`.
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("config.toml");
        let project = dir.path().join("no-project.toml");
        let write_user = |body: &str| {
            std::fs::write(&user, body).unwrap();
            std::fs::set_permissions(&user, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        write_user(
            "default_tools = [\"pi\"]\n\
             [[tools]]\nname = \"pi\"\ncommand = \"pi\"\ncredentials = [\"openai\"]\n\
             herdr_agent = \"pi\"\n\
             [[tools]]\nname = \"helper\"\ncommand = \"/bin/echo\"\ntools = [\"pi\"]\n",
        );
        let paths = config::ConfigPaths::for_test(Some(user.clone()), project.clone());
        assert_eq!(
            hint_of(&dispatch_of(&paths, &["agent-vm", "pi"])),
            Some("pi".to_string())
        );

        // Provisioning is not selection: `helper` inherits `pi`'s provider and
        // still re-execs with nothing.
        let helper = dispatch_of(&paths, &["agent-vm", "helper"]);
        match &helper {
            Dispatch::Launch {
                target: launch_target::LaunchTarget::Tool { entry, .. },
                ..
            } => {
                assert!(
                    entry.provisioned().contains(CredentialProvider::OpenAi),
                    "`helper` provisions `pi`'s provider"
                );
                assert_eq!(entry.tool().herdr_agent(), None, "`helper` declares none");
            }
            _ => panic!("`helper` is a tool launch"),
        }
        assert_eq!(hint_of(&helper), None);

        // Both direct spellings carry the authored `default_tools` grant and no
        // hint: a direct command has no declaration of its own to read.
        for argv in [vec!["agent-vm", "run", "pi"], vec!["agent-vm", "--", "pi"]] {
            let dispatch = dispatch_of(&paths, &argv);
            match &dispatch {
                Dispatch::Launch {
                    target: launch_target::LaunchTarget::Direct { grant, .. },
                    ..
                } => assert!(
                    grant.provisioned().contains(CredentialProvider::OpenAi),
                    "{argv:?} carries the authored default grant"
                ),
                _ => panic!("{argv:?} is a direct launch"),
            }
            assert_eq!(hint_of(&dispatch), None, "{argv:?}");
        }

        // The shell affordance receives the same grant and still no hint: it is
        // the shipped fallback here, which declares none.
        let shell = dispatch_of(&paths, &["agent-vm", "shell"]);
        match &shell {
            Dispatch::Launch {
                target: launch_target::LaunchTarget::Tool { entry, .. },
                ..
            } => {
                assert!(entry.is_shell_affordance(), "the bare `shell` verb");
                assert!(
                    entry.provisioned().contains(CredentialProvider::OpenAi),
                    "the affordance carries the effective closure"
                );
                assert_eq!(entry.tool().herdr_agent(), None);
            }
            _ => panic!("`shell` is a tool launch"),
        }
        assert_eq!(hint_of(&shell), None);

        // A project `shell` owns the bare route, so its own hint is selected —
        // and is still report-only, while the user's qualified `home:shell` can
        // opt in with its own.
        write_user(
            "default_tools = [\"pi\"]\n\
             [[tools]]\nname = \"pi\"\ncommand = \"pi\"\ncredentials = [\"openai\"]\n\
             herdr_agent = \"pi\"\n\
             [[tools]]\nname = \"shell\"\ncommand = \"bash\"\ninteractive_shell = true\n\
             herdr_agent = \"user-shell-hint\"\n",
        );
        std::fs::write(
            &project,
            "[[tools]]\nname = \"shell\"\ncommand = \"bash\"\ninteractive_shell = true\n\
             herdr_agent = \"project-shell-hint\"\n",
        )
        .unwrap();
        let shell = dispatch_of(&paths, &["agent-vm", "shell"]);
        match &shell {
            Dispatch::Launch {
                target: launch_target::LaunchTarget::Tool { entry, .. },
                ..
            } => {
                assert!(
                    entry.is_shell_affordance(),
                    "the project's `shell` wins the route"
                );
                assert_eq!(
                    entry
                        .tool()
                        .herdr_agent()
                        .map(config::PaneAgentHint::as_str),
                    Some("project-shell-hint"),
                    "the selected definition's own hint"
                );
            }
            _ => panic!("`shell` is a tool launch"),
        }
        assert_eq!(hint_of(&shell), None, "a bare `shell` never re-execs");
        assert_eq!(
            hint_of(&dispatch_of(&paths, &["agent-vm", "home:shell"])),
            Some("user-shell-hint".to_string()),
            "a qualified `shell` opts in with its own hint"
        );
    }

    /// A terminal that answers from a fixed list and counts its reads, so "no
    /// second question" is observed rather than assumed.
    struct PaneHintTerminal {
        answers: std::collections::VecDeque<crate::config_pins::prompt::Answer>,
        reads: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl PaneHintTerminal {
        fn answering(answers: &[crate::config_pins::prompt::Answer]) -> Self {
            Self {
                answers: answers.iter().copied().collect(),
                reads: std::rc::Rc::new(std::cell::Cell::new(0)),
            }
        }

        fn reads(&self) -> usize {
            self.reads.get()
        }
    }

    impl crate::config_pins::prompt::ApprovalTerminal for PaneHintTerminal {
        fn verify_foreground(&mut self) -> std::io::Result<()> {
            Ok(())
        }

        fn discard_pending_input(&mut self) -> std::io::Result<()> {
            Ok(())
        }

        fn read_answer(&mut self) -> std::io::Result<crate::config_pins::prompt::Answer> {
            self.reads.set(self.reads.get() + 1);
            Ok(self
                .answers
                .pop_front()
                .unwrap_or(crate::config_pins::prompt::Answer::NoAnswer))
        }
    }

    /// A4's unchanged-input guarantee, end to end: two passes over the same
    /// pin-approved source prompt **once**. Pass one is a real load, the real
    /// route preflight, the real gate (with a terminal that approves once) and
    /// the real parse; the image boundary is simulated by dropping that dispatch
    /// and rebuilding the capture and paths over unchanged files.
    ///
    /// Pass two must therefore load, not prompt, record nothing, select the same
    /// hint, and not re-exec. Its terminal is eligible and has no answers left, so
    /// a repeated question would fail rather than pass unnoticed.
    #[test]
    fn pane_hint_two_pass_unchanged_source_does_not_reprompt() {
        use crate::config_pins::prompt::Answer;
        use std::os::unix::fs::PermissionsExt as _;

        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }

        // A captured host-managed store, a checkout and a `$HOME` under one
        // canonical base: the pin routes are real observations.
        let root = tempfile::tempdir().unwrap();
        let base = root.path().canonicalize().unwrap();
        let home = base.join("home");
        let checkout = base.join("checkout");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&checkout).unwrap();
        let project = crate::project::ProjectDir::from_path_for_tests(&checkout).unwrap();
        let project_config = crate::project_config::path(&home, &project);
        let store = project_config.parent().unwrap();
        std::fs::create_dir_all(store).unwrap();
        std::fs::set_permissions(store, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(
            &project_config,
            "[[sources]]\nname = \"repo\"\npath = \"./team.toml\"\n",
        )
        .unwrap();
        std::fs::write(
            checkout.join("team.toml"),
            "[[tools]]\nname = \"pi\"\ncommand = \"pi\"\nherdr_agent = \"pi\"\n",
        )
        .unwrap();
        let paths = config::ConfigPaths::for_test_captured(home.clone(), &project);
        let argv: Vec<std::ffi::OsString> = ["agent-vm", "pi"]
            .iter()
            .map(std::ffi::OsString::from)
            .collect();

        // ---- pass one: the pending source, one approval, one exec decision.
        let config = config::load_for_dispatch(&paths);
        let route = cli::preflight_unapproved_route(&argv, pins_cmd::verb_candidates(&config));
        assert_eq!(route, Some(cli::LaunchRoute::Verb));
        let mut terminal = PaneHintTerminal::answering(&[Answer::Approve]);
        let mut transcript = Vec::new();
        let config = pins_cmd::gate_with(
            config,
            route,
            Some(&paths),
            Some(&mut terminal),
            &mut transcript,
            1_000,
        );
        assert_eq!(terminal.reads(), 1, "one question on pass one");
        let report = config.expect("the approved reload continues the launch");
        let pin = report.sources().entries()[0]
            .pin()
            .expect("the approval committed a pin");
        assert!(pin.active(), "the approval is the active baseline");
        // Derived before the parse consumes the report, exactly as `main` does.
        // The commit made the digest active, so this pass has nothing left to
        // record: pass two's `None` below rests on that, not on luck.
        let active = pins_cmd::ActiveUpdates::of(&report);
        assert!(
            active.is_none(),
            "the approval is already the active baseline"
        );
        let dispatch = cli::parse_from(argv.clone(), Ok(report)).expect("`pi` dispatches");
        assert_eq!(
            reexec_hint(
                selected_pane_hint(&dispatch),
                Some(std::ffi::OsStr::new("1")),
                None,
            )
            .map(|hint| hint.as_str().to_owned()),
            Some("pi".to_string()),
            "pass one selects the source's own hint"
        );
        drop(dispatch);
        drop(active);

        // ---- pass two: a new image over the same bytes.
        let project = crate::project::ProjectDir::from_path_for_tests(&checkout).unwrap();
        let paths = config::ConfigPaths::for_test_captured(home.clone(), &project);
        let config = config::load(&paths).expect("unchanged approved bytes load");
        assert!(
            pins_cmd::ActiveUpdates::of(&config).is_none(),
            "the pin committed on pass one is already active"
        );
        // The route preflight of a load that succeeded: `pins_cmd::verb_candidates`
        // returns exactly this for `Ok(report)` — no pending source can change the
        // catalog, so every bare verb is a candidate.
        let route = cli::preflight_unapproved_route(&argv, cli::VerbCandidates::AnyPendingSource);
        assert_eq!(
            route,
            Some(cli::LaunchRoute::Verb),
            "pass two is still a launch route"
        );
        let mut terminal = PaneHintTerminal::answering(&[]);
        let mut transcript = Vec::new();
        let config = pins_cmd::gate_with(
            Ok(config),
            route,
            Some(&paths),
            Some(&mut terminal),
            &mut transcript,
            2_000,
        )
        .expect("nothing is left to approve");
        assert_eq!(terminal.reads(), 0, "no second question");
        assert!(transcript.is_empty(), "no second review");
        assert!(pins_cmd::ActiveUpdates::of(&config).is_none());
        let dispatch = cli::parse_from(argv.clone(), Ok(config)).expect("`pi` dispatches");
        assert_eq!(
            reexec_hint(
                selected_pane_hint(&dispatch),
                Some(std::ffi::OsStr::new("1")),
                None,
            )
            .map(|hint| hint.as_str().to_owned()),
            Some("pi".to_string()),
            "pass two preserves the selection"
        );
        assert_eq!(
            reexec_hint(
                selected_pane_hint(&dispatch),
                Some(std::ffi::OsStr::new("1")),
                Some(std::ffi::OsStr::new("pi")),
            ),
            None,
            "pass two has HERDR_AGENT, so it cannot exec again"
        );
    }

    /// A6: the re-exec is best effort. Every failure shape — a lookup error, a
    /// real `execve` errno, a missing `argv[0]` — writes **one** escaped line
    /// naming the fixed prefix and its error, echoes no argv value, and then
    /// returns so the original launch continues. A sink that fails must not
    /// panic either (that is not a SIGPIPE test; see
    /// [`Self::pane_hint_exec_failure_with_closed_stderr_continues`]).
    #[test]
    fn pane_hint_exec_failure_warns_once_and_returns() {
        const PREFIX: &str = "agent-vm: warning: herdr will not list this agent: \
                             re-exec with HERDR_AGENT failed: ";
        const SENTINEL: &str = "AVM_ARGV_SENTINEL_762";

        let mut catalog = config::starter_launch_catalog().unwrap();
        let pi = catalog.take_entry("pi").expect("`pi` is a starter verb");
        let hint = pi.tool().herdr_agent().expect("starter `pi` declares one");

        let dir = tempfile::tempdir().unwrap();
        // An absolute path below a fresh tempdir: no component of it can exist, so
        // `execve` itself answers `ENOENT`.
        let missing = dir.path().join("no-such-agent-vm");

        let mut out = Vec::new();
        exec_with_pane_hint(
            hint,
            Ok(missing.clone()),
            [
                std::ffi::OsString::from("agent-vm"),
                std::ffi::OsString::from(SENTINEL),
            ],
            &mut out,
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(PREFIX), "{text}");
        assert_eq!(
            text.matches('\n').count(),
            1,
            "one line, one newline: {text}"
        );
        assert!(
            text.contains("No such file or directory") || text.contains("os error 2"),
            "the real errno is reported: {text}"
        );
        assert!(!text.contains(SENTINEL), "argv is never echoed: {text}");
        assert!(!text.contains("=pi"), "the hint is never echoed: {text}");

        // A lookup failure that never reached `execve`.
        let mut out = Vec::new();
        exec_with_pane_hint(
            hint,
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "current_exe failed",
            )),
            [std::ffi::OsString::from("agent-vm")],
            &mut out,
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(PREFIX), "{text}");
        assert!(text.contains("current_exe failed"), "{text}");
        assert_eq!(text.matches('\n').count(), 1, "{text}");

        // No `argv[0]`: a fixed, value-free `InvalidInput`.
        let mut out = Vec::new();
        exec_with_pane_hint(
            hint,
            Ok(missing),
            std::iter::empty::<std::ffi::OsString>(),
            &mut out,
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(PREFIX), "{text}");
        assert!(text.contains("argv[0] is missing"), "{text}");

        // A sink that refuses every byte: the warning is lost, the control
        // returns, and nothing panics.
        struct Failing;
        impl std::io::Write for Failing {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        exec_with_pane_hint(
            hint,
            Ok(dir.path().join("no-such-agent-vm")),
            [std::ffi::OsString::from("agent-vm")],
            &mut Failing,
        );
    }

    /// The closed-stderr child's selector value: the executable path it must fail
    /// to exec. Scoped to this one spawn, so ordinary discovery runs the child as
    /// an immediate pass.
    const PANE_HINT_CLOSED_STDERR: &str = "AGENT_VM_PANE_HINT_CLOSED_STDERR";
    const PANE_HINT_CLOSED_STDERR_CHILD: &str = "tests::pane_hint_closed_stderr_child";
    const PANE_HINT_CONTINUED: &str = "agent-vm-pane-hint: continued past the failed re-exec";

    /// The child: the **production** adapter against `io::stderr()`, whose fd 2 is
    /// a pipe with no reader. Its only job is to return.
    #[test]
    fn pane_hint_closed_stderr_child() {
        let Ok(missing) = std::env::var(PANE_HINT_CLOSED_STDERR) else {
            return;
        };
        let mut catalog = config::starter_launch_catalog().unwrap();
        let pi = catalog.take_entry("pi").expect("`pi` is a starter verb");
        let hint = pi.tool().herdr_agent().expect("starter `pi` declares one");
        exec_with_pane_hint(
            hint,
            Ok(std::path::PathBuf::from(missing)),
            [
                std::ffi::OsString::from("agent-vm"),
                std::ffi::OsString::from("pi"),
            ],
            &mut std::io::stderr(),
        );
        // The child runs with `--nocapture`, so this reaches the real fd 1.
        use std::io::Write as _;
        let mut stdout = std::io::stdout();
        stdout
            .write_all(format!("{PANE_HINT_CONTINUED}\n").as_bytes())
            .expect("the marker reaches stdout");
        stdout.flush().expect("the marker is flushed");
    }

    /// A6 with a **closed** stderr, which is the shape that once killed the
    /// launcher: a real pipe whose only reader is dropped before the spawn, so the
    /// child's every write to fd 2 is `EPIPE`.
    ///
    /// The child must reach its continuation marker and exit **successfully** —
    /// not with signal 13. That is what pins `libc::execve` over
    /// `CommandExt::exec`, which resets `SIGPIPE` to its default before exec and
    /// leaves it reset when exec fails.
    #[test]
    fn pane_hint_exec_failure_with_closed_stderr_continues() {
        let (reader, writer) = std::io::pipe().expect("a real pipe");
        // The only reader goes before the spawn: fd 2 in the child is writable by
        // descriptor but can never be read.
        drop(reader);
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-agent-vm");

        let mut command =
            std::process::Command::new(std::env::current_exe().expect("the test binary"));
        command
            .args([
                "--exact",
                PANE_HINT_CLOSED_STDERR_CHILD,
                "--test-threads=1",
                // No capture buffer, so the child's marker reaches fd 1 rather
                // than libtest's per-test sink.
                "--nocapture",
            ])
            .env(PANE_HINT_CLOSED_STDERR, &missing)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::from(writer));
        let mut child = ChildGuard::new(command.spawn().expect("spawn the child"));
        // Dropping `Command` releases the parent's copy of the pipe's write end.
        drop(command);

        let mut child_stdout = child.get().stdout.take().expect("child stdout");
        let reader = std::thread::spawn(move || {
            use std::io::Read as _;
            let mut sink = String::new();
            let _ = child_stdout.read_to_string(&mut sink);
            sink
        });
        // A timeout is failure: a hang here means the child never returned from
        // the adapter.
        let status = child.wait_within(std::time::Duration::from_secs(60));
        let stdout = reader.join().expect("the stdout reader");
        assert!(
            stdout.contains(PANE_HINT_CONTINUED),
            "the child must continue past the failed re-exec: {stdout}"
        );
        assert_eq!(
            status.code(),
            Some(0),
            "an unusable stderr must not abort the launcher: {status}"
        );
        assert!(
            !status.to_string().contains("signal"),
            "a signal death is the `CommandExt::exec` failure mode: {status}"
        );
    }
}
