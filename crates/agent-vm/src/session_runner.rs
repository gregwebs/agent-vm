//! Post-boot session supervision: one owner for execution, supervision and
//! teardown after a sandbox exists.
//!
//! `SessionRunner` takes over once `Sandbox::create` has returned: it follows the
//! runtime's own refusal feed, owns the resource monitor, resolves the image's
//! exec `PATH` and runs the one teardown schedule on every exit. Execution goes
//! through [`exec::Created`] → [`exec::Execution`], so the driver holds an
//! execution projection and a [`LaunchTeardown`], never a raw sandbox: it cannot
//! remove what it cannot name.
//!
//! The streamed loop lives in `stream`, the direct terminal loop in
//! `direct_pty`; both import the guest seam from `exec`.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

mod exec;
#[cfg(test)]
mod fake;
mod stream;
#[cfg(test)]
mod tests;

use exec::RuntimeExit;
pub(crate) use exec::{Created, Execution, GuestEvents, GuestExec};
pub(crate) use stream::STREAM_END_RUNTIME_EXIT_GRACE;

use std::env;
use std::io::Read;
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result};
use tokio::io::AsyncWrite;

use crate::config;
use crate::direct_input::InputSource;
use crate::direct_pty;
use crate::host_signals::{ForcedShutdown, SessionEnd, Supervision};
use crate::image_contract;
use crate::launch_notice::{LaunchNotices, NoticeSink};
use crate::launch_plan::{ExecutionMode, PreparedExecution};
use crate::resources::ResourceCeiling;
use crate::session::ProjectSession;
use crate::session_control::{LaunchTeardown, LiveSession};
use crate::teardown::{
    ExecTeardown, TeardownMode, cleanup_exec_sandbox, cleanup_exec_sandbox_failures,
};

use exec::{ExecRequest, ExecStdio};
use stream::{ExecContext, ExecOutput, StreamOperation, stream_exec_with_cleanup};

/// The launcher's baked fallback guest `PATH`. It is an **exec-only** fallback
/// for when the acquired image's own OCI config declares no `PATH` at all —
/// never a substitute for the image PATH on a cold first acquisition. The real
/// effective PATH is read back from the created sandbox's resolved config
/// ([`resolved_exec_path`]); a cached-but-unpulled image therefore keeps its OCI
/// PATH instead of silently dropping to this literal (#258).
///
/// Deliberately names no tool prefix: which tool prefixes exist is a property of
/// the boot image's OCI config. The image's own value is the correct floor.
const FALLBACK_GUEST_PATH: &str = "/usr/local/bin:/usr/bin:/usr/sbin:/bin";

/// The effective `PATH` for the launch's `bash` spawn, read from the created
/// sandbox's resolved config (the acquired image's OCI `PATH`). The **last**
/// `PATH` entry wins, matching guest env's last-wins semantics; an explicitly
/// empty value is preserved (an image that truly sets `PATH=` means it), and only
/// *absence* falls back to [`FALLBACK_GUEST_PATH`].
fn resolved_exec_path(config: &microsandbox::sandbox::SandboxConfig) -> String {
    resolved_exec_path_entries(
        config
            .spec
            .env
            .iter()
            .map(|entry| (entry.key.as_str(), entry.value.as_str())),
    )
}

/// Resolve the last `PATH` entry from a created sandbox's effective guest
/// environment, preserving an explicitly empty value and falling back only
/// when the environment declares none.
fn resolved_exec_path_entries<'a>(
    entries: impl DoubleEndedIterator<Item = (&'a str, &'a str)>,
) -> String {
    entries
        .rev()
        .find(|(key, _)| *key == "PATH")
        .map(|(_, value)| value.to_owned())
        .unwrap_or_else(|| FALLBACK_GUEST_PATH.to_string())
}

/// How a launch ends: the notice that names the end, the teardown, and the status.
///
/// One owner, so the **order** of the notice and the teardown cannot differ between
/// the two ends — and that order is the point on the forced path. A notice is a
/// blocking write to this process's stderr, which for a streaming direct launch is
/// the guest's own channel: `2>&1 | paused-reader`, or a tty an operator has stopped
/// with Ctrl-S, never accepts the write. Written first and synchronously, as the
/// ordinary path does, it would leave the sandbox running with the signal handlers
/// still installed, so every later interrupt would be swallowed and only `SIGKILL`
/// would end the launcher — the one outcome #401 forbids. So a forced end sends its
/// notice from a detached thread, tears down regardless, and waits for the notice
/// only afterwards, bounded (`NOTICE_SETTLE` in [`crate::launch_notice`]).
///
/// The ordinary path stays exactly as it was: the guest produced a status, so there
/// is nothing to protect a teardown from, and a failed notice is still a direct
/// launch's failure (125, VM down) rather than a swallowed line.
///
/// `profile` adds the teardown's own timing line through the same sink, under the
/// same rule, because it is written after the teardown and a stalled stderr would
/// otherwise hang the launcher at its very last step.
#[allow(clippy::too_many_arguments)] // eight distinct launch-final fields
async fn finish_launch<T, W>(
    notices: &mut LaunchNotices<W>,
    teardown: &T,
    ended: SessionEnd,
    mode: ExecutionMode,
    command: &str,
    log_dir: &str,
    profile: bool,
    shadow_launch: Option<&crate::git_harvest::ShadowLaunch>,
) -> Result<i32>
where
    T: ExecTeardown,
    W: NoticeSink,
{
    let t_stop = Instant::now();
    let exit_result: Result<i32> = match ended {
        SessionEnd::Guest { .. } => {
            let stopping = notices.emit("==> Stopping sandbox");
            match live_launch_result(stopping, mode, teardown, log_dir).await {
                Ok(()) => after_session(teardown, ended, command).await,
                Err(error) => Err(error),
            }
        }
        SessionEnd::Forced(forced) => {
            let delivery = notices.emit_detached(format!(
                "==> Interrupted by signal {}; tearing down the sandbox (exit {})",
                forced.signal().number(),
                // The status the operator will see, from the table rather than from
                // a second expression of it: a teardown failure below still
                // outranks it.
                ended.exit_status()
            ));
            let exit = after_session(teardown, ended, command).await;
            delivery.settle();
            exit
        }
    };
    let shadow_outcome = shadow_launch.map(crate::git_harvest::harvest);
    if profile {
        let line = format!("[profile] stop+remove: {:?}", t_stop.elapsed());
        match ended {
            SessionEnd::Guest { .. } => notices.emit(line)?,
            SessionEnd::Forced(_) => notices.emit_detached(line).settle(),
        }
    }
    match shadow_outcome {
        None => {}
        Some(crate::git_harvest::HarvestOutcome::Unchanged) => {}
        Some(crate::git_harvest::HarvestOutcome::Imported(refs)) => {
            notices.emit(format!("==> Imported Git refs: {}", refs.join(", ")))?;
        }
        Some(crate::git_harvest::HarvestOutcome::Failed { warning }) => {
            notices.emit(warning)?;
        }
    }
    let exit = exit_result?;
    Ok(exit)
}

/// The image-contract diagnostic for an SDK exec error whose cause is a failed
/// spawn of the launch shell, or `None` when the failure is not the image's and
/// the caller's contextual error applies (#258).
fn contract_spawn_diagnostic(image: &str, error: &anyhow::Error) -> Option<String> {
    error.chain().find_map(|cause| {
        let microsandbox::MicrosandboxError::ExecFailed(failure) = cause.downcast_ref()? else {
            return None;
        };
        image_contract::launch_shell_spawn_diagnostic(image, failure)
    })
}

/// The primary failure for a launch whose exec setup or event stream failed:
/// the image-contract diagnostic when a failed spawn of the launch shell caused
/// it, otherwise the caller's contextual error. [`finish_failed_exec`] is the
/// single owner of the `(full logs: …)` suffix, so none is added here (#258).
fn exec_failure_primary(contract: Option<String>, fallback: anyhow::Error) -> anyhow::Error {
    match contract {
        Some(diagnostic) => anyhow::anyhow!("{diagnostic}"),
        None => fallback,
    }
}

/// Apply the shared cleanup path after a **known** guest status: a teardown
/// failure is still an error (never a silent success), and it names the command
/// and the status the guest had already produced. Extracted so the cleanup
/// after a known exit is driven by the same code in tests as in a launch.
fn cleanup_after_exit(command: &str, exit: i32, cleanup: anyhow::Result<()>) -> anyhow::Result<()> {
    cleanup.map_err(|error| {
        error.context(format!(
            "guest command `{}` exited {exit}, but the sandbox could not be cleaned up",
            config::escape_str(command)
        ))
    })
}

/// Tear a session's sandbox down and report its status: the one owner of "after
/// the session", so a launch and the subprocess cases that assert #401 run the
/// same code rather than two descriptions of it.
pub(crate) async fn after_session(
    teardown: &impl ExecTeardown,
    ended: SessionEnd,
    command: &str,
) -> Result<i32> {
    match ended {
        SessionEnd::Guest { .. } => {
            // The status the table assigns this guest end, reported once for both
            // the cleanup diagnostic and the launcher exit code: a reported guest
            // signal is `128 + N` here just as it is in the returned status.
            let exit = ended.exit_status();
            let cleanup = cleanup_exec_sandbox(teardown).await;
            cleanup_after_exit(command, exit, cleanup)?;
            Ok(exit)
        }
        SessionEnd::Forced(forced) => forced_after_session(teardown, forced, command).await,
    }
}

/// Tear a direct launch down after a **forced** shutdown, and report the status
/// the shutdown earns.
///
/// `Ok(128 + N)` when every teardown step worked; an `Err` (reported as 125)
/// when one genuinely failed, because a cleanup failure outranks the signal
/// convention — and expected escalation is not itself a failure, which is what
/// the forced mode's skipped stop is about.
async fn forced_after_session(
    teardown: &impl ExecTeardown,
    forced: ForcedShutdown,
    command: &str,
) -> anyhow::Result<i32> {
    let failures = cleanup_exec_sandbox_failures(teardown, TeardownMode::Forced).await;
    if !failures.is_empty() {
        anyhow::bail!(
            "the guest command `{}` was interrupted by signal {} (exit {}), but the sandbox could not be torn down: {}",
            config::escape_str(command),
            forced.signal().number(),
            forced.exit_status(),
            failures.join("; ")
        );
    }
    Ok(forced.exit_status())
}

/// Render a failed launch's teardown outcome. The primary contract diagnostic
/// stays first, teardown failures follow in operation order, and the log
/// directory is always named. Pure, so ordering and visibility are unit-tested
/// without a sandbox.
fn failed_exec_message(primary: &str, cleanup_failures: &[String], log_dir: &str) -> String {
    if cleanup_failures.is_empty() {
        format!("{primary} (full logs: {log_dir})")
    } else {
        format!(
            "{primary}; cleanup failed: {} (full logs: {log_dir})",
            cleanup_failures.join("; ")
        )
    }
}

/// Finish a failed exec by tearing the sandbox down and returning the primary
/// failure with any teardown failures **appended**: the contract breach stays
/// visible even when cleanup also fails (#258).
pub(crate) async fn finish_failed_exec(
    teardown: &impl ExecTeardown,
    primary: anyhow::Error,
    log_dir: &str,
) -> anyhow::Error {
    let failures = cleanup_exec_sandbox_failures(teardown, TeardownMode::Ordinary).await;
    anyhow::anyhow!(
        "{}",
        failed_exec_message(&format!("{primary:#}"), &failures, log_dir)
    )
}

/// Run one post-boot step, sending a direct launch's failure through the same
/// teardown a failed exec gets.
///
/// A direct launch's contract is that an infrastructure failure is 125 with the
/// VM torn down (#398/#400), and the steps between "a sandbox exists" and "the
/// existing exec error path" — a profile notice, Chrome MCP sync, event
/// reporting, a pre-exec notice, the stopping notice — would otherwise escape
/// through `?` and leave the VM behind. A legacy launch keeps returning those
/// failures unchanged, because its status and cleanup conventions must not move.
///
/// Only for failures that have *not* been cleaned up already: exec/attach
/// failures and post-cleanup failures keep their own paths, so no VM is removed
/// twice.
async fn live_launch_result<T>(
    result: anyhow::Result<T>,
    mode: ExecutionMode,
    teardown: &impl ExecTeardown,
    log_dir: &str,
) -> anyhow::Result<T> {
    match result {
        Ok(value) => Ok(value),
        Err(error) if mode.is_direct() => Err(finish_failed_exec(teardown, error, log_dir).await),
        Err(error) => Err(error),
    }
}

/// Everything a launch hands the runner: the prepared execution plus the facts
/// `LaunchPlan::prepare` and `boot` already established.
pub(crate) struct SessionLaunch<'a> {
    pub(crate) execution: PreparedExecution,
    pub(crate) session: &'a ProjectSession,
    pub(crate) project_path: &'a Path,
    pub(crate) network_plan: &'a crate::network::Plan,
    pub(crate) image_label: &'a str,
    pub(crate) image: &'a str,
    pub(crate) project_guest_path: &'a str,
    pub(crate) exec_user: &'a str,
    pub(crate) inner_cmd: &'a str,
    pub(crate) command_display: &'a str,
    pub(crate) access_prompt_setting: crate::env_flag::FlagValue,
    pub(crate) access_prompt_warning: Option<String>,
    pub(crate) notify_settings: &'a crate::notify::Settings,
    /// Per-session shadow Git state harvested on exit (#1028).
    pub(crate) shadow_launch: Option<&'a crate::git_harvest::ShadowLaunch>,
    /// `Some` when `AGENT_VM_PROFILE` was set at boot: the instant creation began.
    pub(crate) profile: Option<Instant>,
}

/// The host half of a streamed session: the reader factory and the output pair.
///
/// Factories, not values: a mode that reserves no stdin must never open the
/// host's stdin, and a tool launch must not create sinks it will not use.
struct StreamIo<'h, R, O, E> {
    stdin: Box<dyn FnOnce() -> R + 'h>,
    outputs: Box<dyn FnOnce() -> anyhow::Result<(O, E)> + 'h>,
}

/// Everything the runner needs from the host: the three factories above, plus the
/// terminal and the signal supervision. Production builds them lazily for the one
/// mode it will actually run; a test builds them to record what was asked for.
pub(crate) struct HostIo<'h, R, O, E, G> {
    stream: StreamIo<'h, R, O, E>,
    terminal: Box<dyn FnOnce() -> Result<direct_pty::HostFds> + 'h>,
    supervise: Box<dyn FnOnce() -> Result<(G, Supervision)> + 'h>,
}

impl
    HostIo<
        'static,
        std::io::Stdin,
        crate::host_stdio::StreamStdout,
        crate::host_stdio::StreamStderr,
        crate::host_signals::HostSignalGuard,
    >
{
    /// The launcher's own stdio, terminal and signal handlers.
    pub(crate) fn stdio() -> Self {
        Self {
            stream: StreamIo {
                stdin: Box::new(std::io::stdin),
                outputs: Box::new(|| {
                    Ok((
                        crate::host_stdio::StreamStdout::new()
                            .context("opening the managed host stdout")?,
                        crate::host_stdio::StreamStderr::new()
                            .context("opening the managed host stderr")?,
                    ))
                }),
            },
            terminal: Box::new(direct_pty::HostFds::stdio),
            supervise: Box::new(|| crate::host_signals::install(crate::host_signals::GRACE)),
        }
    }
}

/// The post-boot session: the execution projection, the one teardown value and
/// the facts read from the created sandbox.
pub(crate) struct SessionRunner<'a, S: Created + 'a> {
    ops: S::Ops<'a>,
    teardown: LaunchTeardown<'a, S>,
    live: &'a LiveSession,
    exec_path: String,
    log_dir: String,
}

impl<'a, S: Created + 'a> SessionRunner<'a, S> {
    /// Take ownership of a created sandbox. The refusal feed follows first and
    /// the monitor is handed to the teardown value in the same breath, before
    /// any await; the created handle's resolved config is then read for the exec
    /// `PATH`.
    pub(crate) async fn start(
        sandbox: &'a S,
        config: &microsandbox::sandbox::SandboxConfig,
        live: &'a LiveSession,
        ceiling: &ResourceCeiling,
        logs: impl FnOnce() -> String,
    ) -> Result<Self> {
        sandbox.follow(live);
        let teardown = LaunchTeardown::new(sandbox, live, sandbox.monitor(ceiling));
        let log_dir = logs();
        // The created sandbox's persisted config carries the acquired image's OCI
        // env defaults; the pre-create clone (`config`) lacks them.
        let resolved_env = match sandbox.config_env().await {
            Ok(env) => env,
            Err(error) => {
                let error = error.context("reading created sandbox configuration");
                return Err(finish_failed_exec(&teardown, error, &log_dir).await);
            }
        };
        let exec_path = resolved_env.map(|env| {
            resolved_exec_path_entries(
                env.iter()
                    .map(|(key, value)| (key.as_str(), value.as_str())),
            )
        });
        let exec_path = exec_path.unwrap_or_else(|| resolved_exec_path(config));
        Ok(Self {
            ops: sandbox.execution(),
            teardown,
            live,
            exec_path,
            log_dir,
        })
    }
}

/// The named exec context one launch runs under, assembled once per session.
///
/// It carries no mode: the one dispatch hands each arm the policy it needs
/// (`StreamOperation` for a stream, `ExecStdio::Terminal` for the PTY), and the
/// mode itself stays in `run`, where the notice and failure policies read it.
struct ExecTarget<'a> {
    image: &'a str,
    command_display: &'a str,
    cwd: &'a str,
    user: &'a str,
}

impl<'a, S: Created + 'a> SessionRunner<'a, S> {
    /// Run the session to its end and report the launcher's status.
    ///
    /// Owns the local guard for host-signal supervision: it spans every
    /// supervised error path and both terminal and stream teardown awaits, so a
    /// disposition restored mid-cleanup cannot let the next interrupt kill the
    /// launcher with the sandbox still running.
    pub(crate) async fn run<W, R, O, E, G>(
        self,
        launch: SessionLaunch<'_>,
        notices: &mut LaunchNotices<W>,
        host: HostIo<'_, R, O, E, G>,
    ) -> Result<i32>
    where
        W: NoticeSink,
        R: Read + Send + 'static,
        O: AsyncWrite + Unpin,
        E: AsyncWrite + Unpin,
        <<S::Ops<'a> as Execution>::Exec as GuestExec>::Control: direct_pty::GuestTerminal,
    {
        let SessionLaunch {
            execution,
            session,
            project_path,
            network_plan,
            image_label,
            image,
            project_guest_path,
            exec_user,
            inner_cmd,
            command_display,
            access_prompt_setting,
            access_prompt_warning,
            notify_settings,
            profile,
            shadow_launch,
        } = launch;
        let mode = execution.mode();
        let target = ExecTarget {
            image,
            command_display,
            cwd: project_guest_path,
            user: exec_user,
        };
        let teardown = &self.teardown;
        let log_dir = self.log_dir.as_str();
        let live = self.live;

        if let Some(t_create) = profile {
            live_launch_result(
                notices.emit(format!("[profile] create: {:?}", t_create.elapsed())),
                mode,
                teardown,
                log_dir,
            )
            .await?;
        }

        // When the project path isn't cmdline-safe we handed libkrun the `/`
        // workdir placeholder, so create-time validation only confirmed that
        // `/` exists — not that the real (non-ASCII) mount point materialized.
        // agentd's per-exec `chdir` ignores failure (it would silently drop the
        // agent into `/`), so verify the real path is present now over the
        // byte-safe fs channel and fail loudly otherwise. ASCII paths were
        // already validated at create time (workdir == the real path).
        if !crate::run::guest_path_is_cmdline_safe(project_guest_path)
            && !self.ops.guest_path_exists(project_guest_path).await
        {
            let missing = || {
                anyhow::anyhow!(
                    "project path {project_guest_path} did not appear inside the guest \
                     (the bind mount failed to materialize)"
                )
            };
            if mode.is_direct() {
                // Same teardown as any other direct infrastructure failure.
                return Err(finish_failed_exec(teardown, missing(), log_dir).await);
            }
            // The legacy route keeps its own stop-and-report behavior and its exact
            // wording, including the log suffix it appends itself. Its stop, the
            // monitor join and the feed's finish are one named teardown operation
            // (`LaunchTeardown::stop_in_place`), so this branch owns no cleanup of
            // its own: it stops without removing there, because the sandbox
            // outlives the command.
            teardown.stop_in_place().await;
            return Err(anyhow::anyhow!("{:#}; full logs: {log_dir}", missing()));
        }

        // Optional capability resolution: an image that carries the Chrome
        // DevTools marker, or supplies the wrapper, gets the launcher-owned MCP
        // entry; anything else boots normally with the entry removed. There is no
        // image-version gate — compatibility is the documented boot-image contract
        // (USAGE.md#boot-image-contract), not an integer (#258).
        let chrome_mcp_enabled = self
            .ops
            .chrome_mcp_enabled(image_label, env::var_os("AGENT_VM_NO_CHROME_MCP").is_some())
            .await;
        live_launch_result(
            crate::secrets::sync_chrome_mcp(&session.state_dir, chrome_mcp_enabled)
                .context("synchronizing Chrome MCP configuration"),
            mode,
            teardown,
            log_dir,
        )
        .await?;

        live_launch_result(
            self.ops
                .start_event_reporting(network_plan)
                .context("starting auto-publish event reporting"),
            mode,
            teardown,
            log_dir,
        )
        .await?;

        // ADR-0069: access_prompt and notify settings were read once during
        // `LaunchPlan::prepare` for all 4 modes; emit any typo warnings best-effort
        // here (preserving post-create and `AGENT_VM_DEBUG_CONFIG=1` stderr order)
        // and derive `PromptMode` for the notifier.
        if let Some(warning) = access_prompt_warning {
            let _ = notices.emit(warning);
        }
        for warning in &notify_settings.warnings {
            let _ = notices.emit(warning);
        }
        let prompt_mode = mode.prompt_mode(&access_prompt_setting);
        live.start_notifier(
            crate::notify::Launch {
                session: live.session_id().clone(),
                project: project_path.to_path_buf(),
                // `ProjectSession::for_project` resolved this session's directory as
                // `<state_root>/<project_hash>`, so its parent is the root this launch
                // actually used: re-reading the environment here could name another one.
                state_root: session
                    .state_dir
                    .parent()
                    .map(std::path::Path::to_path_buf)
                    .unwrap_or_else(|| session.state_dir.clone()),
                project_hash: session.project_hash.clone(),
                project_name: project_path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_else(|| project_path.to_string_lossy().into_owned()),
                terminal: notify_settings.terminal,
            },
            prompt_mode,
            notify_settings,
        );

        // #401: host-signal supervision belongs to the whole direct launch, not to
        // the session, because the guard must outlive the **teardown**: a disposition
        // restored mid-cleanup would let the next interrupt kill the launcher with the
        // sandbox still running. The binding is named rather than `_` on purpose —
        // `_` would drop it immediately. A legacy launch installs nothing and every
        // supervision branch then parks, so supervision adds nothing to it. Only
        // supervision is unchanged: the output path is shared (#401's held frame), and
        // there a stalled sink no longer hides a dead runtime, which is the one
        // behaviour a legacy launch borrows from this ticket.
        let (_host_signal_guard, mut supervision) = if mode.is_direct() {
            match (host.supervise)() {
                Ok((guard, supervision)) => (Some(guard), supervision),
                Err(error) => return Err(finish_failed_exec(teardown, error, log_dir).await),
            }
        } else {
            (None, Supervision::legacy())
        };

        let t_run = Instant::now();
        let ended: SessionEnd = match execution {
            PreparedExecution::DirectPty(argv) => {
                let args = argv.into_bash_argv();
                live_launch_result(
                    notices.emit(format!("==> Attaching to {command_display}")),
                    mode,
                    teardown,
                    log_dir,
                )
                .await?;
                // A direct PTY launch drives its own session (`direct_pty`) over the
                // stock SDK's public `exec_stream_with(... tty(true).stdin_pipe())`,
                // because that session owns the exit status: `attach()` intercepts
                // `Ctrl-]` inside its own input loop, ignores output and resize
                // failures, and returns `Ok(-1)` when the stream ends without a guest
                // exit. Legacy `shell` and catalog launches keep `attach()` with no
                // options below, so their detach semantics, best-effort output and
                // `Ok(-1)` convention are untouched — byte for byte.
                //
                // Pin the agent's cwd to the real project path via the exec request
                // (vsock, byte-safe), NOT libkrun's `KRUN_WORKDIR` — which may be the
                // ASCII `/` placeholder for a non-ASCII project. `attach()` alone
                // leaves cwd unset, falling back to that placeholder; `attach_with`
                // lets us set it, matching the streaming path below.
                //
                // PID 1 (agentd) must stay root to `setuid` per exec, so this per-exec
                // `.user(...)` governs the exec'd process's actual uid. It's independent
                // of the sandbox-builder `.user()` set above (MSB_USER →
                // InitResolved.default_user → passthroughfs's BindIdentityMap, for
                // bind-mounted file owner bits) — both calls are load-bearing, for
                // different reasons; neither is a substitute for the other. The PATH
                // override is the acquired image's resolved config value (#258).
                let handle = match self
                    .ops
                    .exec_stream(self.request(&target, args, ExecStdio::Terminal))
                    .await
                    .map_err(anyhow::Error::new)
                {
                    Ok(handle) => handle,
                    Err(error) => {
                        return Err(self
                            .exec_failed(&target, error, format!("attaching to {command_display}"))
                            .await);
                    }
                };
                // The session is raced against the sandbox's own lifetime: a runtime
                // that disappears restores the terminal and fails, never fabricating a
                // guest status (#400).
                let prompt = crate::access_prompt::Source::for_pty_launch(
                    live.prompt_feed(),
                    access_prompt_setting,
                );
                match direct_pty::run(
                    handle,
                    host.terminal,
                    self.ops.runtime_exit(),
                    &mut supervision,
                    prompt,
                )
                .await
                {
                    Ok(end) => end,
                    Err(error) => {
                        return Err(self
                            .exec_failed(&target, error, format!("attaching to {command_display}"))
                            .await);
                    }
                }
            }
            PreparedExecution::ToolAttach(argv) => {
                let args = argv.into_bash_argv();
                // Legacy: a `shell` or catalog launch with terminal stdin. This is the
                // one remaining caller of `attach()`, and it passes no options at all.
                live_launch_result(
                    notices.emit(format!("==> Attaching to {command_display}")),
                    mode,
                    teardown,
                    log_dir,
                )
                .await?;
                match self
                    .ops
                    .attach(self.attach_request(&target, args))
                    .await
                    .map_err(anyhow::Error::new)
                {
                    // `attach()` reports a bare code and carries no guest identity, so a
                    // legacy shell/catalog launch keeps its code-only status.
                    Ok(code) => SessionEnd::Guest { code, signal: None },
                    Err(error) => {
                        return Err(self
                            .exec_failed(&target, error, format!("attaching to {command_display}"))
                            .await);
                    }
                }
            }
            // A tool stream never opens host stdin and keeps its code-only,
            // best-effort contract; a direct one forwards it. Both halves of that
            // answer are the one `StreamOperation` this arm picks — the SDK
            // request, the input pump, the sink policy, the status and the
            // running line all come from it.
            PreparedExecution::ToolStream(argv) => {
                let operation = StreamOperation::Tool;
                self.running_notice(notices, operation, command_display, mode)
                    .await?;
                self.stream_session(
                    &target,
                    argv.into_bash_argv(),
                    operation,
                    host.stream,
                    &mut supervision,
                )
                .await?
            }
            PreparedExecution::DirectStream(argv) => {
                let operation = StreamOperation::Direct;
                self.running_notice(notices, operation, command_display, mode)
                    .await?;
                self.stream_session(
                    &target,
                    argv.into_bash_argv(),
                    operation,
                    host.stream,
                    &mut supervision,
                )
                .await?
            }
        };

        if profile.is_some() {
            live_launch_result(
                notices.emit(format!("[profile] run:    {:?}", t_run.elapsed())),
                mode,
                teardown,
                log_dir,
            )
            .await?;
        }

        let exit = finish_launch(
            notices,
            teardown,
            ended,
            mode,
            inner_cmd,
            log_dir,
            profile.is_some(),
            shadow_launch,
        )
        .await?;

        // Phase 5 safety net (host-cred mutation check) runs via the
        // SnapshotGuard above, which drops at end of scope including
        // any `?`-propagated error path.

        Ok(exit)
    }

    /// The one streamed exec request shape every stream mode shares: the same
    /// shell, the same argv conversion, the session's resolved `PATH` and the
    /// stdin/terminal policy the dispatch above has already resolved.
    fn request<'r>(
        &'r self,
        target: &ExecTarget<'r>,
        args: Vec<String>,
        stdio: ExecStdio,
    ) -> ExecRequest<'r> {
        ExecRequest {
            stdio,
            command: image_contract::LAUNCH_SHELL,
            args,
            cwd: target.cwd,
            user: target.user,
            path: &self.exec_path,
        }
    }

    /// The one legacy attach request: the same command fields and no stdin or
    /// terminal knob at all.
    fn attach_request<'r>(
        &'r self,
        target: &ExecTarget<'r>,
        args: Vec<String>,
    ) -> exec::AttachRequest<'r> {
        exec::AttachRequest {
            command: image_contract::LAUNCH_SHELL,
            args,
            cwd: target.cwd,
            user: target.user,
            path: &self.exec_path,
        }
    }

    /// The one conversion from an SDK exec error to the launcher failure a direct
    /// launch reports: the image-contract diagnostic when the launch shell failed
    /// to spawn, otherwise the caller's context, then one teardown.
    async fn exec_failed(
        &self,
        target: &ExecTarget<'_>,
        error: anyhow::Error,
        context: String,
    ) -> anyhow::Error {
        let primary = exec_failure_primary(
            contract_spawn_diagnostic(target.image, &error),
            error.context(context),
        );
        finish_failed_exec(&self.teardown, primary, &self.log_dir).await
    }

    /// The running line for one streamed operation, under the same live-step
    /// failure policy as every other step before the exec.
    ///
    /// The wording is the operation's own (`StreamOperation::running_line`), so the
    /// line always names what the session is about to do, and the failure policy is
    /// the launch's (`mode`), read here rather than inside the streamed session —
    /// which is what lets that session take exactly one policy value.
    async fn running_notice<W: NoticeSink>(
        &self,
        notices: &mut LaunchNotices<W>,
        operation: StreamOperation,
        command: &str,
        mode: ExecutionMode,
    ) -> Result<()> {
        live_launch_result(
            notices.emit(operation.running_line(command)),
            mode,
            &self.teardown,
            &self.log_dir,
        )
        .await
    }

    /// One streamed session: the running line, the exec, then the loop and its
    /// single release sequence.
    ///
    /// `operation` is the whole of the mode's meaning for this session, so no
    /// second policy value can disagree with it.
    async fn stream_session<R, O, E>(
        &self,
        target: &ExecTarget<'_>,
        args: Vec<String>,
        operation: StreamOperation,
        io: StreamIo<'_, R, O, E>,
        supervision: &mut Supervision,
    ) -> Result<SessionEnd>
    where
        R: Read + Send + 'static,
        O: AsyncWrite + Unpin,
        E: AsyncWrite + Unpin,
    {
        // No host TTY (piped, redirected, smoke-tested under `sg`/`sudo` etc.).
        // attach() needs a real /dev/tty for raw-mode stdin, so use the
        // streaming exec API instead: write stdout/stderr to ours as they
        // arrive, and forward this process's stdin byte-for-byte when the
        // operation says so (#399).
        let handle = match self
            .ops
            .exec_stream(self.request(target, args, operation.stdio()))
            .await
            .map_err(anyhow::Error::new)
        {
            Ok(handle) => handle,
            Err(error) => {
                return Err(self
                    .exec_failed(
                        target,
                        error,
                        format!("running {} in sandbox", target.command_display),
                    )
                    .await);
            }
        };
        let (mut stdout, mut stderr) = match (io.outputs)() {
            Ok(outputs) => outputs,
            Err(error) => {
                return Err(self
                    .exec_failed(
                        target,
                        error,
                        format!("opening host output for {}", target.command_display),
                    )
                    .await);
            }
        };
        stream_exec_with_cleanup(
            &self.teardown,
            handle,
            self.ops.runtime_exit(),
            // Nothing is read or spawned here: the closure only hands over the
            // reader when the lifecycle owns a handle to pump into (F12), and an
            // operation that forwards no input never calls it at all.
            move || InputSource::new((io.stdin)()),
            ExecOutput {
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
            ExecContext {
                image: target.image,
                log_dir: &self.log_dir,
                operation,
            },
            supervision,
        )
        .await
    }
}

/// The runner leg of the create-to-runner seam: a created sandbox or the
/// translated create failure, and — on success — this session's runner taking
/// ownership of it and running it to its end.
///
/// The runner borrows the sandbox for the whole session, so the handoff and the
/// run are one call on the stack frame that owns the sandbox. Pre-run ordering
/// (barrier release, credential close, render and the image gate) is owned and
/// tested at [`crate::run::hand_off_created`], not here.
///
/// The failure arm is a caller-supplied translation (the SDK error's context and
/// the label's redaction belong to `boot`, not here), and it is the only thing
/// that arm does.
// The seam's whole context: the create result, its translation, the two
// ownership facts `start` takes, the log directory, the launch and the host.
// Splitting it would reopen the gap it closes.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_created<W, R, O, E, G, S>(
    created: Result<S>,
    failed: impl FnOnce(anyhow::Error) -> anyhow::Error,
    live: &LiveSession,
    ceiling: &ResourceCeiling,
    config: &microsandbox::sandbox::SandboxConfig,
    logs: impl FnOnce() -> String,
    launch: SessionLaunch<'_>,
    notices: &mut LaunchNotices<W>,
    host: HostIo<'_, R, O, E, G>,
) -> Result<i32>
where
    S: Created,
    W: NoticeSink,
    R: Read + Send + 'static,
    O: AsyncWrite + Unpin,
    E: AsyncWrite + Unpin,
    for<'b> <<S::Ops<'b> as Execution>::Exec as GuestExec>::Control: direct_pty::GuestTerminal,
{
    let sandbox = match created {
        Ok(sandbox) => sandbox,
        Err(error) => return Err(failed(error)),
    };
    SessionRunner::start(&sandbox, config, live, ceiling, logs)
        .await?
        .run(launch, notices, host)
        .await
}

/// The production streaming lifecycle, opened for the subprocess cases in
/// `main.rs`'s harness.
///
/// Those cases need a real signal, a real terminal and a real process boundary, so
/// they cannot live in this module's unit tests (an in-process handler collides with
/// the test harness). This is the whole of the extra surface they need: the same
/// wrapper, the real sinks, and a caller-supplied teardown and supervision.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    /// The end-of-launch composition `launch()` itself runs, with a caller-owned
    /// notice sink.
    ///
    /// `launch()` cannot be driven from a subprocess case — it boots a VM — so the
    /// cases drive this instead: it is the same call `launch()` makes between the
    /// session and its status, including the order of a forced notice and its
    /// teardown, which is what a stalled stderr makes observable.
    pub(crate) async fn finish_launch_with<T: ExecTeardown, W: NoticeSink>(
        sink: W,
        teardown: &T,
        ended: SessionEnd,
        mode: ExecutionMode,
        command: &str,
        log_dir: &str,
    ) -> Result<i32> {
        let mut notices = LaunchNotices::new(sink);
        finish_launch(
            &mut notices,
            teardown,
            ended,
            mode,
            command,
            log_dir,
            false,
            None,
        )
        .await
    }

    /// Drive one streaming session to its end with the given supervision.
    ///
    /// stdin is forwarded, as a streaming direct launch forwards it: a case that
    /// asserts a key never reached the guest as input needs the channel that could
    /// have carried it.
    pub(crate) async fn stream_session<T: ExecTeardown>(
        teardown: &T,
        handle: microsandbox::sandbox::exec::ExecHandle,
        runtime_exit: RuntimeExit<'_>,
        image: &str,
        log_dir: &str,
        supervision: &mut Supervision,
    ) -> Result<SessionEnd> {
        let mut stdout = tokio::io::stdout();
        let mut stderr = tokio::io::stderr();
        stream_exec_with_cleanup(
            teardown,
            handle,
            runtime_exit,
            || InputSource::new(std::io::stdin()),
            ExecOutput {
                stdout: &mut stdout,
                stderr: &mut stderr,
            },
            ExecContext {
                image,
                log_dir,
                // The subprocess cases drive a direct streaming launch.
                operation: StreamOperation::Direct,
            },
            supervision,
        )
        .await
    }
}
