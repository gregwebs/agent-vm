//! The guest exec seam: one event source, plus the capabilities a session takes
//! from the handle it owns.
//!
//! Both drivers extend `host_signals::GuestControl`'s pattern — a narrow trait per
//! capability, implemented for the SDK's own type in production and for a
//! recording stub in tests — so each loop has one shape in both.
use std::future::Future;

use microsandbox::sandbox::exec::{ExecControl, ExecEvent, ExecHandle, ExecSink};

/// A pending [`microsandbox::Sandbox::wait`] call, boxed so a session can hold it
/// alongside an `ExecHandle` without threading a generic parameter through the
/// whole function. Borrows the `Sandbox` for `'a` rather than requiring
/// `'static`, since `sandbox.wait()` only borrows `&self`.
pub(crate) type RuntimeExit<'a> = std::pin::Pin<
    Box<
        dyn Future<Output = microsandbox::MicrosandboxResult<std::process::ExitStatus>> + Send + 'a,
    >,
>;

/// Minimal seam over "the next exec event" so the ordered waits are testable
/// against a stub source instead of a real `ExecHandle` (which requires a booted
/// sandbox). Implemented for `ExecHandle` by delegating to its inherent `recv` —
/// the trait method is named the same so callers don't need to think about which
/// one they're using.
pub(crate) trait GuestEvents {
    fn recv(&mut self) -> impl Future<Output = Option<ExecEvent>> + Send;

    /// The guest-reported terminating signal, if the SDK published one before the
    /// `Exited` event this source delivered (#467).
    ///
    /// Required, not defaulted: a stub that forgot it would silently report "no
    /// reported signal" for a production result that carries one.
    fn termination_signal(&self) -> Option<i32>;
}

/// The capabilities a session takes from the handle it owns.
///
/// Split from [`GuestEvents`] because they answer a different question: an event
/// source alone is enough to order the waits, while only a session that owns a
/// live handle may take its stdin or send it a signal.
///
/// It also hands out the guest stdin sink, so the streamed lifecycle takes stdin
/// out of the handle **it** owns: a start failure cannot escape the one release
/// sequence, and the sink cannot outlive the handle (#399).
pub(crate) trait GuestExec: GuestEvents {
    /// The guest stdin sink: `ExecSink` in production.
    type Stdin: crate::direct_input::GuestStdin;

    /// The channel a forwarded host signal is sent through. Production is
    /// [`ExecControl`]; a stub provides its own, so signal forwarding is a path a
    /// test can drive rather than one only a booted sandbox reaches.
    type Control: crate::host_signals::GuestControl;

    /// The sink, when the exec was started with `stdin_pipe()`. At most once.
    fn take_stdin(&mut self) -> Option<Self::Stdin>;

    /// The control handle a forwarded host signal is sent on (#401).
    fn control(&self) -> Self::Control;
}

impl GuestEvents for ExecHandle {
    async fn recv(&mut self) -> Option<ExecEvent> {
        ExecHandle::recv(self).await
    }

    fn termination_signal(&self) -> Option<i32> {
        ExecHandle::termination_signal(self)
    }
}

impl GuestExec for ExecHandle {
    type Stdin = ExecSink;
    type Control = ExecControl;

    fn take_stdin(&mut self) -> Option<Self::Stdin> {
        ExecHandle::take_stdin(self)
    }

    fn control(&self) -> Self::Control {
        ExecHandle::control(self)
    }
}

/// A created sandbox, as the runner needs it.
///
/// This is where the raw sandbox stops: `start` calls `follow`, `monitor`,
/// `config` and `execution`, and after that the runner holds only the projection
/// and a [`crate::session_control::LaunchTeardown`]. There is deliberately **no**
/// getter, `Deref`, `AsRef` or raw clone for the sandbox here, so no production
/// path in `session_runner` can hand it to a cleanup function or remove it
/// without the teardown's stop/drain/persist sequence.
///
/// Production is `impl Created for Sandbox`. The fake is the only other
/// implementor, which is what keeps the runner's behaviour testable without a
/// booted VM.
pub(crate) trait Created: crate::teardown::ExecTeardown {
    /// The execution projection: exec and attach only. No lifecycle, no raw
    /// sandbox.
    type Ops<'a>: Execution
    where
        Self: 'a;

    /// Hand the created sandbox's refusal feed to this session (ADR-0064).
    fn follow(&self, live: &crate::session_control::LiveSession);

    /// The created sandbox's effective guest environment, read once for the exec
    /// `PATH`.
    ///
    /// Production reads the persisted config back from the SDK inspection API
    /// after create, so image OCI `ENV` defaults (including `PATH`) are present.
    /// Inspection errors are returned, not treated as an absent config.
    /// `None` is only used when the created handle exposes no local config; the
    /// runner then falls back to the launch config it was given.
    fn config_env(
        &self,
    ) -> impl std::future::Future<Output = anyhow::Result<Option<Vec<(String, String)>>>> + Send;

    /// Start the per-launch resource monitor (ADR-0070 D2).
    fn monitor(
        &self,
        ceiling: &crate::resources::ResourceCeiling,
    ) -> crate::resources::ResourceMonitor;

    /// The execution projection for this session.
    fn execution(&self) -> Self::Ops<'_>;
}

/// What a streamed exec does with the guest's stdin and its terminal.
///
/// This is a mode's *consequence*, not the mode: the one `PreparedExecution`
/// dispatch resolves it, and the adapter applies it without a policy of its own
/// — so a request can never name a combination the dispatch could not produce
/// (a legacy attach, which has no pipe or tty knob, has its own request type).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExecStdio {
    /// No guest stdin: a tool stream relies on the bootstrap's `/dev/null`.
    Closed,
    /// The host's stdin forwarded byte-for-byte, with no terminal.
    Forwarded,
    /// A terminal session: the input pipe plus a PTY.
    Terminal,
}

impl ExecStdio {
    /// The two SDK knobs this policy is.
    fn apply(
        self,
        builder: microsandbox::sandbox::exec::ExecOptionsBuilder,
    ) -> microsandbox::sandbox::exec::ExecOptionsBuilder {
        match self {
            Self::Closed => builder,
            Self::Forwarded => builder.stdin_pipe(),
            Self::Terminal => builder.stdin_pipe().tty(true),
        }
    }
}

/// One streamed exec request: the command fields plus the stdin/terminal policy
/// the dispatching caller already resolved.
pub(crate) struct ExecRequest<'a> {
    pub(super) stdio: ExecStdio,
    pub(super) command: &'static str,
    pub(super) args: Vec<String>,
    pub(super) cwd: &'a str,
    pub(super) user: &'a str,
    pub(super) path: &'a str,
}

/// One legacy attach request. A separate type because `attach()` has no pipe and
/// no tty knob at all: a streamed exec's policy cannot reach it.
pub(crate) struct AttachRequest<'a> {
    pub(super) command: &'static str,
    pub(super) args: Vec<String>,
    pub(super) cwd: &'a str,
    pub(super) user: &'a str,
    pub(super) path: &'a str,
}

/// The per-exec half of a created sandbox: what the runner may still do once
/// acquisition is over.
///
/// Every method is a leaf the SDK already owns; none of them is a lifecycle
/// operation, and there is no `ExecTeardown` impl for any projection, so the
/// driver cannot bypass the teardown value it was given.
pub(crate) trait Execution {
    type Exec: GuestExec;

    /// Whether the project's real mount point materialized (non-ASCII paths
    /// only: ASCII paths were checked at create time).
    async fn guest_path_exists(&self, path: &str) -> bool;

    /// The image's Chrome MCP capability probe (ADR-0069).
    async fn chrome_mcp_enabled(&self, label: &str, opted_out: bool) -> bool;

    /// Start the auto-publish event reporter for this launch.
    fn start_event_reporting(&self, plan: &crate::network::Plan) -> std::io::Result<()>;

    /// Start a streamed exec with the stdin/terminal policy its request already
    /// carries: the one entry for both stream modes and the PTY.
    async fn exec_stream(
        &self,
        request: ExecRequest<'_>,
    ) -> microsandbox::MicrosandboxResult<Self::Exec>;

    /// Start a legacy attach: code only, no guest identity, no pipe or tty.
    async fn attach(&self, request: AttachRequest<'_>) -> microsandbox::MicrosandboxResult<i32>;

    /// The sandbox's own lifetime, raced against the exec stream.
    fn runtime_exit(&self) -> RuntimeExit<'_>;
}

/// The production execution projection.
///
/// The field is private to this module: only this module's adapter knows the
/// sandbox behind it, which is what makes "the driver holds no raw cleanup
/// capability" a property of the type rather than of the call sites.
pub(crate) struct Sdk<'a>(&'a microsandbox::Sandbox);

impl Created for microsandbox::Sandbox {
    type Ops<'a>
        = Sdk<'a>
    where
        Self: 'a;

    fn follow(&self, live: &crate::session_control::LiveSession) {
        live.follow(self);
    }

    fn config_env(
        &self,
    ) -> impl std::future::Future<Output = anyhow::Result<Option<Vec<(String, String)>>>> + Send
    {
        async move {
            let inspection = self.config().await.map_err(anyhow::Error::new)?;
            let Some(spec) = inspection.local_spec() else {
                return Ok(None);
            };
            Ok(Some(
                spec.env
                    .iter()
                    .map(|entry| (entry.key.clone(), entry.value.clone()))
                    .collect(),
            ))
        }
    }

    fn monitor(
        &self,
        ceiling: &crate::resources::ResourceCeiling,
    ) -> crate::resources::ResourceMonitor {
        ceiling.monitor(self)
    }

    fn execution(&self) -> Self::Ops<'_> {
        Sdk(self)
    }
}

impl Execution for Sdk<'_> {
    type Exec = ExecHandle;

    async fn guest_path_exists(&self, path: &str) -> bool {
        self.0.fs().exists(path).await.unwrap_or(false)
    }

    async fn chrome_mcp_enabled(&self, label: &str, opted_out: bool) -> bool {
        crate::image_capabilities::chrome_mcp_enabled(self.0, label, opted_out).await
    }

    fn start_event_reporting(&self, plan: &crate::network::Plan) -> std::io::Result<()> {
        plan.start_event_reporting(self.0)
    }

    async fn exec_stream(
        &self,
        request: ExecRequest<'_>,
    ) -> microsandbox::MicrosandboxResult<ExecHandle> {
        let (cmd, configure) = stream_call(request);
        self.0.exec_stream_with(cmd, configure).await
    }

    async fn attach(&self, request: AttachRequest<'_>) -> microsandbox::MicrosandboxResult<i32> {
        let (cmd, configure) = attach_call(request);
        self.0.attach_with(cmd, configure).await
    }

    fn runtime_exit(&self) -> RuntimeExit<'_> {
        Box::pin(microsandbox::Sandbox::wait(self.0))
    }
}

/// The whole of a streamed exec's SDK configuration.
///
/// Kept as one closure rather than a builder threaded through the adapter, so the
/// options a launch actually asks for are a single value a test can compare with
/// the options the SDK builds. The stdin and tty knobs come from the request's
/// own [`ExecStdio`]: no mode is read here.
pub(super) fn stream_call<'a>(
    request: ExecRequest<'a>,
) -> (
    &'static str,
    impl FnOnce(
        microsandbox::sandbox::exec::ExecOptionsBuilder,
    ) -> microsandbox::sandbox::exec::ExecOptionsBuilder
    + 'a,
) {
    let ExecRequest {
        stdio,
        command,
        args,
        cwd,
        user,
        path,
    } = request;
    (command, move |builder| {
        let builder = builder
            .args(args)
            .cwd(cwd.to_owned())
            .user(user.to_owned())
            .env("PATH", path.to_owned());
        stdio.apply(builder)
    })
}

/// The whole of a legacy attach's SDK configuration: no pipe, no tty, no
/// detachment override — `attach()`'s own defaults are the contract.
pub(super) fn attach_call<'a>(
    request: AttachRequest<'a>,
) -> (
    &'static str,
    impl FnOnce(
        microsandbox::sandbox::AttachOptionsBuilder,
    ) -> microsandbox::sandbox::AttachOptionsBuilder
    + 'a,
) {
    let AttachRequest {
        command,
        args,
        cwd,
        user,
        path,
    } = request;
    (command, move |builder| {
        builder
            .args(args)
            .cwd(cwd.to_owned())
            .user(user.to_owned())
            .env("PATH", path.to_owned())
    })
}
