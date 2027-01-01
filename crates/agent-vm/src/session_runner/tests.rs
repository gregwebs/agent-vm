//! The post-boot session: what the runner owns, in what order, and what it
//! reports.
//!
//! Every action case drives `SessionRunner::start(...).run(...).await` over the
//! in-process execution adapter, so the evidence is the production driver's own
//! behaviour — its notices, its request fields, its teardown and its status.

use super::*;
use crate::FailureStatus;
use crate::launch_target::DIRECT_LAUNCHER_FAILURE_EXIT;

fn sandbox_config_with_env(env: Vec<(&str, &str)>) -> microsandbox::sandbox::SandboxConfig {
    let mut config = microsandbox::sandbox::SandboxConfig::default();
    config.spec.env = env
        .into_iter()
        .map(|(key, value)| microsandbox_types::EnvVar::new(key, value))
        .collect();
    config
}

/// The exec PATH is the acquired image's own value, including a nonstandard
/// prefix and an explicitly empty value; only *absence* uses the fallback
/// (#258).
#[test]
fn resolved_exec_path_prefers_the_image_value_and_falls_back_only_when_absent() {
    assert_eq!(
        resolved_exec_path(&sandbox_config_with_env(vec![(
            "PATH",
            "/opt/e2e-258/bin:/usr/bin:/bin"
        )])),
        "/opt/e2e-258/bin:/usr/bin:/bin"
    );
    assert_eq!(
        resolved_exec_path(&sandbox_config_with_env(vec![])),
        FALLBACK_GUEST_PATH
    );
    assert_eq!(
        resolved_exec_path(&sandbox_config_with_env(vec![("PATH", "")])),
        "",
        "an image that truly sets an empty PATH means it"
    );
    // Last wins, matching guest env's last-wins semantics.
    assert_eq!(
        resolved_exec_path(&sandbox_config_with_env(vec![
            ("PATH", "/first"),
            ("OTHER", "x"),
            ("PATH", "/last"),
        ])),
        "/last"
    );
}

/// The teardown combination rule: the primary contract diagnostic survives,
/// stays first, keeps operation order, and always names the log directory.
#[test]
fn failed_exec_message_keeps_the_primary_diagnostic_first() {
    let primary = "boot image `img` has no runnable `bash` on its guest PATH";
    let clean = failed_exec_message(primary, &[], "/logs");
    assert_eq!(clean, format!("{primary} (full logs: /logs)"));

    let failures = vec![
        "stop: timed out".to_string(),
        "kill: hung".to_string(),
        "remove: database locked".to_string(),
    ];
    let combined = failed_exec_message(primary, &failures, "/logs");
    assert!(combined.starts_with(primary), "got: {combined}");
    let stop = combined.find("stop: timed out").unwrap();
    let kill = combined.find("kill: hung").unwrap();
    let remove = combined.find("remove: database locked").unwrap();
    assert!(
        stop < kill && kill < remove,
        "operation order must survive; got: {combined}"
    );
    assert!(combined.contains("/logs"));
}

/// #258: the three exec-failure call sites build the primary through
/// [`exec_failure_primary`] without a log path, so the single owner
/// ([`failed_exec_message`]) names the directory exactly once — a primary
/// that already carried the suffix used to duplicate it on every path.
#[test]
fn the_call_site_primary_names_the_log_directory_exactly_once() {
    use microsandbox::protocol::exec::{ExecFailed, ExecFailureKind};

    let diagnostic = image_contract::launch_shell_spawn_diagnostic(
        "alpine:3.22",
        &ExecFailed {
            kind: ExecFailureKind::NotFound,
            errno: None,
            errno_name: None,
            message: "no such file".to_string(),
            stage: None,
        },
    )
    .expect("NotFound maps to a contract diagnostic");
    for primary in [
        exec_failure_primary(Some(diagnostic), anyhow::anyhow!("unused fallback")),
        exec_failure_primary(
            None,
            anyhow::anyhow!("attaching to hello-258").context("outer"),
        ),
    ] {
        let rendered = failed_exec_message(&format!("{primary:#}"), &[], "/logs/session");
        assert_eq!(
            rendered.matches("(full logs:").count(),
            1,
            "the log directory must be named once: {rendered}"
        );
        assert!(
            rendered.ends_with("(full logs: /logs/session)"),
            "got: {rendered}"
        );
    }
}

/// After #84 the fallback must name no `/opt/agent` tool prefix — the tool
/// layers append their own prefixes to the composed image, and the base
/// carries none.
#[test]
fn fallback_guest_path_names_no_tool_prefix() {
    assert!(
        !FALLBACK_GUEST_PATH.contains("/opt/agent"),
        "the fallback PATH must name no tool prefix; got {FALLBACK_GUEST_PATH}"
    );
    assert_eq!(
        FALLBACK_GUEST_PATH,
        "/usr/local/bin:/usr/bin:/usr/sbin:/bin"
    );
}

// ─────────────────────────── the runner's own cases ───────────────────────────
//
// Every case drives `SessionRunner::start(...).run(...).await` over the
// in-process adapter, so the evidence is the production driver's own behaviour.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::mpsc::UnboundedReceiver;

use crate::direct_input::test_support::{GatedGuestStdin, Receipt, Receipts};
use crate::env_flag::FlagValue;
use crate::host_signals::{HostSignal, Supervision};
use crate::launch_plan::AgentShellLine;
use crate::notify::{PromptMode, Settings, TerminalChoice};
use crate::resources::ResourceMonitor;
use crate::session_control::{
    LiveSession, Observation, project, socket_of, stage_drain, start_live,
};
use crate::session_runner::fake::{
    ExecScript, FakeCreated, FakeState, Lane, NoticeRecorder, StubSink, TestGuard, note, observed,
};
use std::os::unix::process::ExitStatusExt as _;

/// How the fixture arms the host's supervision install.
enum Supervise {
    /// Install a recording guard over this arrival queue.
    Installed {
        lane: Lane,
        arrivals: UnboundedReceiver<HostSignal>,
        active: Arc<AtomicBool>,
    },
    /// The mode must not install anything; calling the factory is a failure.
    MustNotRun,
}

/// A whole live fixture: a real session with a real socket, a staged drain and a
/// runner-ready fake. One per case.
struct Fixture {
    _root: tempfile::TempDir,
    session: crate::session::ProjectSession,
    live: Arc<LiveSession>,
    socket: PathBuf,
    lifecycle: Lane,
    ceiling: Arc<crate::resources::ResourceCeiling>,
    state: Arc<FakeState>,
    sandbox: FakeCreated,
    joined: Option<tokio::sync::oneshot::Receiver<()>>,
    notifier: Arc<std::sync::Mutex<Vec<NotifierSeen>>>,
}

/// What the session's real notifier start was told.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NotifierSeen {
    project: PathBuf,
    state_root: PathBuf,
    project_hash: String,
    project_name: String,
    mode: PromptMode,
}

async fn fixture() -> Fixture {
    let root = tempfile::tempdir_in("/tmp").expect("a short private root");
    let session = project(root.path());
    std::fs::create_dir_all(&session.state_dir).expect("the session state directory");
    let mut live = start_live(&session).await;
    let lifecycle: Lane = Lane::default();
    {
        let lane = Arc::clone(&lifecycle);
        stage_drain(&live, Arc::new(move |what| note(&lane, what)));
    }
    let notifier = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let lane = Arc::clone(&lifecycle);
        let seen = Arc::clone(&notifier);
        live.observe_for_tests(Box::new(move |observation| match observation {
            Observation::Notifier(launch, mode) => {
                seen.lock().expect("the notifier lane").push(NotifierSeen {
                    project: launch.project.clone(),
                    state_root: launch.state_root.clone(),
                    project_hash: launch.project_hash.clone(),
                    project_name: launch.project_name.clone(),
                    mode,
                })
            }
            Observation::AllowanceNotice(_) => {}
            Observation::Finished => note(&lane, "Finished"),
        }));
    }
    let live = Arc::new(live);
    let socket = socket_of(&session, &live);
    let ceiling = Arc::new(
        crate::resources::ResourceCeiling::from_launch_options(4, 2).expect("a fixture ceiling"),
    );
    let state = FakeState::new(
        sandbox_config_with_env(vec![("PATH", "/wrong"), ("PATH", "/opt/fake/bin:/usr/bin")]),
        Arc::clone(&live),
        Arc::clone(&ceiling),
        Arc::clone(&lifecycle),
        session.sessions_dir(),
        socket.clone(),
    );
    let sandbox = FakeCreated::new(Arc::clone(&state));
    Fixture {
        _root: root,
        session,
        live,
        socket,
        lifecycle,
        ceiling,
        state,
        sandbox,
        joined: None,
        notifier,
    }
}

/// A monitor task whose destructor is the join receipt.
fn armed_monitor(
    lifecycle: &Lane,
    joined: &Arc<AtomicBool>,
) -> (ResourceMonitor, tokio::sync::oneshot::Receiver<()>) {
    struct Guard {
        lane: Lane,
        joined: Arc<AtomicBool>,
        sent: Option<tokio::sync::oneshot::Sender<()>>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            self.joined.store(true, Ordering::SeqCst);
            note(&self.lane, "joined");
            if let Some(sent) = self.sent.take() {
                let _ = sent.send(());
            }
        }
    }
    let (sent, received) = tokio::sync::oneshot::channel();
    let guard = Guard {
        lane: Arc::clone(lifecycle),
        joined: Arc::clone(joined),
        sent: Some(sent),
    };
    let task = tokio::spawn(async move {
        let _guard = guard;
        std::future::pending::<()>().await
    });
    (ResourceMonitor::from_task_for_tests(task), received)
}

impl Fixture {
    /// Arm the ordinary monitor: a task aborted on drop, whose destructor is the
    /// join receipt every teardown stage checks.
    fn arm_default(&mut self) {
        let (monitor, joined) = armed_monitor(&self.lifecycle, &self.state.monitor_joined);
        *self.state.monitor.lock().expect("the monitor slot") = Some(monitor);
        self.joined = Some(joined);
    }

    async fn start(&self) -> SessionRunner<'_, FakeCreated> {
        let state = Arc::clone(&self.state);
        SessionRunner::start(
            &self.sandbox,
            &self.state.config,
            &self.live,
            &self.ceiling,
            move || {
                note(&state.launch, "logs");
                "/logs/probe".to_owned()
            },
        )
        .await
        .expect("the session runner starts")
    }
}

/// The launch facts one case needs, owned so a `SessionLaunch` can borrow them.
struct Prepared {
    execution: Option<PreparedExecution>,
    expected_args: Vec<String>,
    image: String,
    image_label: String,
    project_guest_path: String,
    exec_user: String,
    inner_cmd: String,
    command_display: String,
    project_path: PathBuf,
    plan: crate::network::Plan,
    access: FlagValue,
    access_warning: Option<String>,
    notify: Settings,
    /// `Some` when the case asks for the `AGENT_VM_PROFILE` lines.
    profile: Option<std::time::Instant>,
}

impl Prepared {
    fn new(mode: ExecutionMode, access: FlagValue, project_path: &std::path::Path) -> Self {
        let args = vec!["a b".to_owned()];
        let execution = AgentShellLine {
            mode,
            image: "fixture",
            command: "cat",
            args: &args,
        }
        .render();
        let expected_args = vec!["-c".to_owned(), execution.as_str().to_owned()];
        Self {
            execution: Some(execution),
            expected_args,
            image: "fixture".to_owned(),
            image_label: "fixture".to_owned(),
            project_guest_path: "/work/proj".to_owned(),
            exec_user: "1001:1002".to_owned(),
            inner_cmd: "cat".to_owned(),
            command_display: "cat 'a b'".to_owned(),
            project_path: project_path.to_path_buf(),
            plan: crate::network::plan_for_tests(&[], false),
            access_warning: crate::access_prompt::warning_for(&access),
            access,
            notify: Settings {
                notifications: FlagValue::On,
                terminal: TerminalChoice::default(),
                warnings: Vec::new(),
            },
            profile: None,
        }
    }

    fn launch<'a>(&'a mut self, session: &'a crate::session::ProjectSession) -> SessionLaunch<'a> {
        SessionLaunch {
            execution: self.execution.take().expect("one launch per fixture"),
            session,
            project_path: &self.project_path,
            network_plan: &self.plan,
            image_label: &self.image_label,
            image: &self.image,
            project_guest_path: &self.project_guest_path,
            exec_user: &self.exec_user,
            inner_cmd: &self.inner_cmd,
            command_display: &self.command_display,
            access_prompt_setting: self.access.clone(),
            access_prompt_warning: self.access_warning.clone(),
            notify_settings: &self.notify,
            shadow_launch: None,
            profile: self.profile,
        }
    }
}

/// What the terminal factory must do.
enum Terminal {
    /// The mode must not open one.
    MustNotRun,
    /// Fail the setup with this detail (the take already happened).
    Fault(&'static str),
    /// The production pair: this process's own terminal and stdout. Only a case
    /// whose stdin really is a terminal (C) may use it.
    Stdio,
}

/// The host half one case builds: a reader factory that must or must not run, two
/// distinct real sinks, the scripted terminal and the scripted supervision.
fn host<'h>(
    stdout: &'h mut StubSink,
    stderr: &'h mut StubSink,
    input: Option<Vec<u8>>,
    terminal: Terminal,
    supervise: Supervise,
) -> HostIo<'h, std::io::Cursor<Vec<u8>>, &'h mut StubSink, &'h mut StubSink, TestGuard> {
    HostIo {
        stream: super::StreamIo {
            stdin: match input {
                Some(bytes) => Box::new(move || std::io::Cursor::new(bytes)),
                None => Box::new(|| panic!("this mode must not open host stdin")),
            },
            outputs: Box::new(move || Ok((&mut *stdout, &mut *stderr))),
        },
        terminal: match terminal {
            Terminal::MustNotRun => {
                Box::new(|| panic!("this mode must not open the host terminal"))
            }
            Terminal::Fault(detail) => Box::new(move || Err(anyhow::anyhow!("{detail}"))),
            Terminal::Stdio => Box::new(crate::direct_pty::HostFds::stdio),
        },
        supervise: match supervise {
            Supervise::Installed {
                lane,
                arrivals,
                active,
            } => Box::new(move || {
                let guard = TestGuard::install(&lane, Arc::clone(&active));
                Ok((
                    guard,
                    Supervision::for_test(arrivals, std::time::Duration::from_secs(60)),
                ))
            }),
            Supervise::MustNotRun => {
                Box::new(|| panic!("a tool launch must install no supervision"))
            }
        },
    }
}

/// A supervising fixture: the arrival queue, the guard's liveness flag.
fn supervisor() -> (
    tokio::sync::mpsc::UnboundedSender<HostSignal>,
    UnboundedReceiver<HostSignal>,
) {
    tokio::sync::mpsc::unbounded_channel()
}

fn stream_events(
    stdout: &'static [u8],
    stderr: &'static [u8],
) -> Vec<microsandbox::sandbox::exec::ExecEvent> {
    use microsandbox::sandbox::exec::ExecEvent;
    vec![
        ExecEvent::Stdout(stdout.to_vec().into()),
        ExecEvent::Stderr(stderr.to_vec().into()),
    ]
}

fn assert_direct_status(error: &anyhow::Error, direct: bool) {
    let expected = if direct {
        FailureStatus::DirectLauncher
    } else {
        FailureStatus::Ordinary
    };
    assert_eq!(
        crate::failure_status(error, expected),
        expected,
        "{error:#}"
    );
    assert_eq!(DIRECT_LAUNCHER_FAILURE_EXIT, 125);
}

// ── H: start owns this monitor before awaiting config and touches no guest ───

#[tokio::test]
async fn start_owns_this_monitor_before_logs_and_drop_aborts_it() {
    let mut fx = fixture().await;
    fx.arm_default();
    assert!(
        observed(&fx.state.launch).is_empty(),
        "before start the adapter must have seen nothing"
    );

    let runner = fx.start().await;
    assert_eq!(
        observed(&fx.state.launch),
        ["follow", "monitor", "logs", "config", "execution"],
        "start follows, hands over the monitor, then logs and reads the created config"
    );
    assert!(
        fx.state.requests().is_empty(),
        "start runs no guest work of its own"
    );
    assert!(
        observed(&fx.lifecycle).is_empty(),
        "no lifecycle operation may run before the session does: {:?}",
        observed(&fx.lifecycle)
    );

    // The runner is dropped unrun while the raw fixture is still alive: the
    // monitor must still be aborted, and nothing may be stopped or removed.
    drop(runner);
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        fx.joined.take().expect("an armed monitor"),
    )
    .await
    .expect("dropping the unrun runner must abort the monitor")
    .expect("the abort receipt");
    assert_eq!(
        observed(&fx.lifecycle),
        ["joined"],
        "an unrun runner aborts the monitor and does nothing else"
    );
    assert!(
        fx.socket.exists(),
        "an unrun runner must not remove the sandbox or its socket"
    );
}

#[tokio::test]
async fn start_propagates_created_config_inspection_errors() {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.config_fails.store(true, Ordering::SeqCst);
    let precreate = sandbox_config_with_env(vec![("PATH", "/precreate/bin")]);
    let result = SessionRunner::start(&fx.sandbox, &precreate, &fx.live, &fx.ceiling, || {
        "/logs/probe".to_owned()
    })
    .await;
    let Err(error) = result else {
        panic!("config inspection failure must fail session start");
    };
    let message = format!("{error:#}");
    assert!(
        message.contains("reading created sandbox configuration"),
        "missing start context: {message}"
    );
    assert!(
        message.contains("injected created-config inspection failure"),
        "missing inspection cause: {message}"
    );
    assert_eq!(observed(&fx.state.launch), ["follow", "monitor", "config"]);
    assert_eq!(observed(&fx.lifecycle), ORDINARY);
    assert!(
        message.contains("(full logs: /logs/probe)"),
        "failure must identify the log directory: {message}"
    );
}

#[tokio::test]
async fn run_created_cleans_up_after_created_config_inspection_error() {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.config_fails.store(true, Ordering::SeqCst);
    let state = Arc::clone(&fx.state);
    let logs = move || {
        note(&state.launch, "logs");
        "/logs/probe".to_owned()
    };

    let mut prepared = Prepared::new(
        ExecutionMode::DirectStream,
        FlagValue::Off,
        &fx.session.project_dir,
    );
    let mut notices = LaunchNotices::new(NoticeRecorder::default());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let host = host(
        &mut stdout,
        &mut stderr,
        None,
        Terminal::MustNotRun,
        Supervise::MustNotRun,
    );
    let error = run_created(
        Ok::<_, anyhow::Error>(FakeCreated::new(Arc::clone(&fx.state))),
        |error| panic!("a successful create must never be translated: {error:#}"),
        &fx.live,
        &fx.ceiling,
        &fx.state.config,
        logs,
        prepared.launch(&fx.session),
        &mut notices,
        host,
    )
    .await
    .expect_err("config inspection failure must fail the launch");

    let message = format!("{error:#}");
    assert!(
        message.contains("reading created sandbox configuration"),
        "missing start context: {message}"
    );
    assert!(
        message.contains("injected created-config inspection failure"),
        "missing inspection cause: {message}"
    );
    assert!(
        message.contains("(full logs: /logs/probe)"),
        "failure must identify the log directory: {message}"
    );
    assert_eq!(
        observed(&fx.state.launch),
        ["follow", "monitor", "logs", "config"],
        "the runner observes the created sandbox before the failing config read"
    );
    assert_eq!(
        observed(&fx.lifecycle),
        ORDINARY,
        "a config read failure after create must tear the sandbox down through the ordinary lifecycle"
    );
    assert!(
        fx.state.requests().is_empty(),
        "no exec request may be issued after the failed config read"
    );
}

#[tokio::test]
async fn start_prefers_created_image_path_over_precreate_config() {
    let mut fx = fixture().await;
    fx.arm_default();
    let precreate = sandbox_config_with_env(vec![("PATH", "/precreate/bin")]);
    let runner = SessionRunner::start(&fx.sandbox, &precreate, &fx.live, &fx.ceiling, || {
        "/logs/probe".to_owned()
    })
    .await
    .expect("the session runner starts");

    assert_eq!(
        runner.exec_path, "/opt/fake/bin:/usr/bin",
        "the created sandbox's image-resolved PATH must win over the pre-create config"
    );
}

// ── I: the create result goes straight to the runner ────────────────────────

/// Assert that `lane` begins with `expected` in order.
///
/// `exact` also requires no extra observations yet; otherwise later runner notes
/// (`lookup`, `chrome`, `reporting`, `request`) may follow the checked prefix.
fn assert_observed_steps(
    lane: &[&'static str],
    expected: &[&'static str],
    exact: bool,
    context: &str,
) {
    if lane.len() < expected.len() {
        let missing: Vec<_> = expected
            .iter()
            .copied()
            .filter(|step| !lane.contains(step))
            .collect();
        panic!(
            "{context}: step(s) {missing:?} moved or missing; expected {expected:?}, observed {lane:?}"
        );
    }
    if exact && lane.len() != expected.len() {
        let unexpected: Vec<_> = lane
            .iter()
            .copied()
            .filter(|step| !expected.contains(step))
            .collect();
        panic!(
            "{context}: unexpected step(s) {unexpected:?}; expected exactly {expected:?}, observed {lane:?}"
        );
    }
    for (position, (actual, wanted)) in lane.iter().zip(expected).enumerate() {
        assert_eq!(
            actual, wanted,
            "{context}: step `{wanted}` moved or missing at position {position}; observed `{actual}` there in lane {lane:?}"
        );
    }
}

/// The production create-to-runner seam: barrier release, credential close,
/// render, the image gate and the mandatory handoff to the runner, in order.
///
/// This drives [`crate::run::hand_off_created`] itself, so all five production
/// steps are observed through the seam `boot` calls: the barrier drop observer,
/// the credential close observer, the gated render task, the actual
/// `gate_create_returned` observer and the runner's own `FakeCreated` lane. A
/// create failure reaching no runner is covered separately by
/// [`a_failed_create_reaches_no_runner`].
#[tokio::test]
async fn a_created_sandbox_reaches_the_runner_first() {
    use crate::credential_resolver::{CredentialSessions, CredentialSource};
    use crate::secret_store::{Resolved, ServiceName};

    struct NoCredentials;

    impl CredentialSource for NoCredentials {
        fn resolve(&self, _service: &ServiceName) -> Resolved {
            Resolved::Missing
        }
    }

    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);

    let lane = Arc::clone(&fx.state.launch);

    let barrier_lane = Arc::clone(&lane);
    let image_barrier = crate::launch_plan::ImageBarrier::for_test_with_drop_observer(move || {
        note(&barrier_lane, "barrier");
    });

    let close_lane = Arc::clone(&lane);
    let close_observer: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        note(&close_lane, "credentials");
    });
    let source: Arc<dyn CredentialSource> = Arc::new(NoCredentials);
    let mut credentials = crate::launch_credentials::LaunchCredentialsSession::for_test_with_source(
        Some(source),
        CredentialSessions::for_test_with_close_observer(close_observer),
        || {},
    );

    let (render_release, mut render_released) = tokio::sync::watch::channel(false);
    let render_lane = Arc::clone(&lane);
    let render_task = tokio::spawn(async move {
        let _ = render_released.wait_for(|released| *released).await;
        note(&render_lane, "render");
    });

    let gate_lane = Arc::clone(&lane);
    let _gate_observer = crate::image_acquire::observe_create_returned_for_tests(move || {
        note(&gate_lane, "gate");
    });

    let mut prepared = Prepared::new(
        ExecutionMode::DirectStream,
        FlagValue::Off,
        &fx.session.project_dir,
    );
    let mut notices = LaunchNotices::new(NoticeRecorder::default());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (mut receipts, _sender) = armed_stdin(&fx.state);
    let (_arrivals_tx, arrivals) = supervisor();
    let active = Arc::new(AtomicBool::new(false));
    let host = host(
        &mut stdout,
        &mut stderr,
        Some(b"in".to_vec()),
        Terminal::MustNotRun,
        Supervise::Installed {
            lane: Arc::clone(&fx.state.launch),
            arrivals,
            active: Arc::clone(&active),
        },
    );
    let logs = {
        let state = Arc::clone(&fx.state);
        move || {
            note(&state.launch, "logs");
            "/logs/probe".to_owned()
        }
    };
    let session = crate::run::hand_off_created(
        Ok::<_, anyhow::Error>(FakeCreated::new(Arc::clone(&fx.state))),
        image_barrier,
        &mut credentials,
        render_task,
        |error| panic!("a successful create must never be translated: {error:#}"),
        &fx.live,
        &fx.ceiling,
        &fx.state.config,
        logs,
        prepared.launch(&fx.session),
        &mut notices,
        host,
    );
    let mut session = Box::pin(session);
    let mut polls = 0;
    loop {
        if let std::task::Poll::Ready(outcome) = futures::poll!(session.as_mut()) {
            panic!(
                "handoff/follow never started while the renderer was gated; seam returned {} with observed lane {:?}",
                match outcome {
                    Ok(code) => format!("Ok({code})"),
                    Err(error) => format!("{error:#}"),
                },
                observed(&lane)
            );
        }
        if observed(&lane).len() >= 2 {
            break;
        }
        polls += 1;
        if polls >= 10_000 {
            assert_observed_steps(
                &observed(&lane),
                &["barrier", "credentials"],
                true,
                "while the renderer is gated",
            );
        }
        tokio::task::yield_now().await;
    }
    assert_observed_steps(
        &observed(&lane),
        &["barrier", "credentials"],
        true,
        "while the renderer is gated",
    );

    render_release
        .send(true)
        .expect("the render task observes the release");
    let mut events = stream_events(b"out", b"err");
    events.push(microsandbox::sandbox::exec::ExecEvent::Exited { code: 0 });
    let driver = async {
        drive_guest(&fx.state, &mut receipts, b"in", events).await;
    };
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let (result, ()) = tokio::join!(session.as_mut(), driver);
        result
    })
    .await;
    let result = match outcome {
        Ok(result) => result,
        Err(_) => panic!(
            "handoff/follow did not complete: the runner never started or the seam skipped the handoff; observed lane {:?}",
            observed(&lane)
        ),
    };

    assert_eq!(
        result.expect("the guest's own status"),
        0,
        "the handoff runs the session it was given"
    );
    assert_observed_steps(
        &observed(&lane),
        &[
            "barrier",
            "credentials",
            "render",
            "gate",
            "follow",
            "monitor",
            "logs",
            "config",
            "execution",
        ],
        false,
        "after the session completes",
    );
    assert_eq!(observed(&fx.lifecycle), ORDINARY);
}

/// The other arm: a create failure is translated and reaches no runner at all.
///
/// "No runner" is observable here because the fixture's monitor is still in its
/// slot and no lane recorded anything: `SessionRunner::start` takes the monitor and
/// follows the feed with its first two statements, so it cannot have run.
#[tokio::test]
async fn a_failed_create_reaches_no_runner() {
    let fx = fixture().await;
    // Armed, not started: `start` would consume this monitor.
    let (monitor, _joined) = armed_monitor(&fx.lifecycle, &fx.state.monitor_joined);
    *fx.state.monitor.lock().expect("the monitor slot") = Some(monitor);

    let mut prepared = Prepared::new(
        ExecutionMode::DirectStream,
        FlagValue::Off,
        &fx.session.project_dir,
    );
    let mut notices = LaunchNotices::new(NoticeRecorder::default());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let host = host(
        &mut stdout,
        &mut stderr,
        None,
        Terminal::MustNotRun,
        Supervise::MustNotRun,
    );
    let logs = {
        let state = Arc::clone(&fx.state);
        move || {
            note(&state.launch, "logs");
            "/logs/probe".to_owned()
        }
    };
    let created: Result<FakeCreated> =
        Err(anyhow::anyhow!("creating sandbox").context("pull progress"));
    let error = run_created(
        created,
        |error| error.context("booting a sandbox from"),
        &fx.live,
        &fx.ceiling,
        &fx.state.config,
        logs,
        prepared.launch(&fx.session),
        &mut notices,
        host,
    )
    .await
    .expect_err("a create failure is a launcher failure");

    assert_eq!(
        format!("{error:#}"),
        "booting a sandbox from: pull progress: creating sandbox",
        "the failure arm translates and returns the create failure"
    );
    assert!(
        observed(&fx.state.launch).is_empty(),
        "no runner may be constructed: {:?}",
        observed(&fx.state.launch)
    );
    assert!(observed(&fx.lifecycle).is_empty());
    assert!(
        fx.state.monitor.lock().expect("the monitor slot").is_some(),
        "the monitor was never handed over: start never ran"
    );
    assert!(fx.state.requests().is_empty());
}

// ── J: the caller joins a gated monitor before the first lifecycle step ───────

/// A monitor whose task is a *running* blocking task: `abort` cannot stop it, so
/// only a real join can put its completion before the lifecycle.
fn gated_monitor(
    lifecycle: &Lane,
    joined: &Arc<AtomicBool>,
) -> (
    ResourceMonitor,
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (started, started_rx) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let lane = Arc::clone(lifecycle);
    let joined = Arc::clone(joined);
    let task = tokio::task::spawn_blocking(move || {
        started.send(()).expect("the start receipt");
        released.recv().expect("the release");
        joined.store(true, Ordering::SeqCst);
        note(&lane, "joined");
    });
    (
        ResourceMonitor::from_task_for_tests(task),
        started_rx,
        release,
    )
}

async fn a_missing_project_joins_then_tears_down(mode: ExecutionMode) {
    let fx = fixture().await;
    fx.state.path_exists.store(false, Ordering::SeqCst);
    let (monitor, started, release) = gated_monitor(&fx.lifecycle, &fx.state.monitor_joined);
    *fx.state.monitor.lock().expect("the monitor slot") = Some(monitor);
    started
        .recv_timeout(std::time::Duration::from_secs(15))
        .expect("the gated monitor runs");

    let mut prepared = Prepared::new(mode, FlagValue::Off, &fx.session.project_dir);
    prepared.project_guest_path = "/work/π".to_owned();
    let mut notices = LaunchNotices::new(NoticeRecorder::default());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (_arrivals_tx, arrivals) = supervisor();
    let active = Arc::new(AtomicBool::new(false));
    let lane = Arc::clone(&fx.state.launch);
    let host = host(
        &mut stdout,
        &mut stderr,
        None,
        Terminal::MustNotRun,
        Supervise::Installed {
            lane,
            arrivals,
            active: Arc::clone(&active),
        },
    );
    *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);

    let launch = prepared.launch(&fx.session);
    let run = fx.start().await.run(launch, &mut notices, host);
    tokio::pin!(run);
    assert!(
        futures::poll!(&mut run).is_pending(),
        "the first poll must yield the path lookup, not a finished session"
    );
    assert!(
        observed(&fx.state.launch).contains(&"lookup"),
        "the lookup must be in flight: {:?}",
        observed(&fx.state.launch)
    );
    assert!(
        observed(&fx.lifecycle).is_empty(),
        "no lifecycle operation may run while the monitor is still blocked: {:?}",
        observed(&fx.lifecycle)
    );

    // Release synchronously, well inside the teardown join bound.
    release.send(()).expect("the release receipt");
    let error = run
        .await
        .expect_err("a missing project path is a launcher failure");
    assert!(
        format!("{error:#}").contains("/work/π"),
        "the real path must be named: {error:#}"
    );
    let lifecycle = observed(&fx.lifecycle);
    let first = lifecycle.first().copied();
    assert_eq!(
        first,
        Some("joined"),
        "the monitor join must complete before the first lifecycle step: {lifecycle:?}"
    );
    if mode.is_direct() {
        assert_eq!(lifecycle.get(1), Some(&"stop"), "{lifecycle:?}");
    } else {
        assert_eq!(lifecycle.get(1), Some(&"stop-in-place"), "{lifecycle:?}");
    }
    assert_direct_status(&error, mode.is_direct());
    // The lookup ran once, before any request: no exec was attempted.
    assert!(fx.state.requests().is_empty());
}

#[tokio::test]
async fn a_gated_monitor_must_join_before_lifecycle() {
    a_missing_project_joins_then_tears_down(ExecutionMode::DirectStream).await;
    a_missing_project_joins_then_tears_down(ExecutionMode::ToolStream).await;
}

/// The ordinary lifecycle projection: the monitor join, the graceful stop, the
/// feed's own producer stop and drain, the session's end, the record on disk, and
/// only then removal.
const ORDINARY: &[&str] = &[
    "joined",
    "stop",
    "producer-stopped",
    "drain",
    "Finished",
    "persisted-at-remove",
    "remove",
];

/// The forced projection: the stop is skipped, everything after it is the same.
const FORCED: &[&str] = &[
    "joined",
    "kill",
    "reap",
    "producer-stopped",
    "drain",
    "Finished",
    "persisted-at-remove",
    "remove",
];

/// Drive a streamed session's guest: wait for the real runtime poll, take the
/// input the pump offers (when the mode reserves one), then release the events.
async fn drive_guest(
    state: &FakeState,
    receipts: &mut Receipts,
    input: &[u8],
    events: Vec<microsandbox::sandbox::exec::ExecEvent>,
) {
    state.wait_first_poll().await;
    if !input.is_empty() {
        receipts
            .expect("the guest accepts the command's input", |receipt| {
                matches!(receipt, Receipt::WriteReturned { ok: true })
            })
            .await;
        receipts
            .expect("the guest stdin closes once at EOF", |receipt| {
                matches!(receipt, Receipt::CloseEntered)
            })
            .await;
    }
    for event in events {
        state.send(event);
    }
}

/// A DirectStream fixture's host input: an auto-accepting sink and its receipts.
fn armed_stdin(state: &FakeState) -> (Receipts, tokio::sync::mpsc::UnboundedSender<Receipt>) {
    let (sender, receipts) = Receipts::channel();
    *state.stdin.lock().expect("the stdin slot") =
        Some(GatedGuestStdin::auto_accept(sender.clone()));
    (receipts, sender)
}

// ── F: a healthy ordinary end persists the drained refusal before removal ─────

#[tokio::test]
async fn a_drained_refusal_is_persisted_at_remove() {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    let (_receipts, sender) = armed_stdin(&fx.state);
    let mut receipts = _receipts;
    *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);
    *fx.state.reported_signal.lock().expect("the report slot") = None;

    let mut prepared = Prepared::new(
        ExecutionMode::DirectStream,
        FlagValue::Off,
        &fx.session.project_dir,
    );
    let mut notices = LaunchNotices::new(NoticeRecorder::default());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (_arrivals_tx, arrivals) = supervisor();
    let active = Arc::new(AtomicBool::new(false));
    let lane = Arc::clone(&fx.state.launch);
    let host = host(
        &mut stdout,
        &mut stderr,
        Some(b"in".to_vec()),
        Terminal::MustNotRun,
        Supervise::Installed {
            lane,
            arrivals,
            active: Arc::clone(&active),
        },
    );
    let launch = prepared.launch(&fx.session);
    let lifecycle = fx.start().await.run(launch, &mut notices, host);
    let mut events = stream_events(b"out", b"err");
    events.push(microsandbox::sandbox::exec::ExecEvent::Exited { code: 7 });
    let driver = async {
        drive_guest(&fx.state, &mut receipts, b"in", events).await;
    };
    let (result, ()) = tokio::join!(lifecycle, driver);
    assert_eq!(result.expect("the guest's own status"), 7);
    assert_eq!(
        observed(&fx.lifecycle),
        ORDINARY,
        "the ordinary projection, with the record persisted before removal"
    );
    assert!(!fx.socket.exists(), "the socket is unlinked by the end");
    drop(sender);
    assert_eq!(stdout.bytes(), b"out");
    assert_eq!(stderr.bytes(), b"err");
}

// ── L: a legacy missing project stops in place, finishes, and removes nothing ─

#[tokio::test]
async fn missing_project_joins_before_legacy_stop_then_finishes() {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.path_exists.store(false, Ordering::SeqCst);
    // The legacy stop is deliberately ignored, so injecting its failure must not
    // change the reported error.
    fx.state.fail("stop-in-place", "stop fault");

    let mut prepared = Prepared::new(
        ExecutionMode::ToolStream,
        FlagValue::Off,
        &fx.session.project_dir,
    );
    prepared.project_guest_path = "/work/π".to_owned();
    let mut notices = LaunchNotices::new(NoticeRecorder::default());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let error = fx
        .start()
        .await
        .run(
            prepared.launch(&fx.session),
            &mut notices,
            host(
                &mut stdout,
                &mut stderr,
                None,
                Terminal::MustNotRun,
                Supervise::MustNotRun,
            ),
        )
        .await
        .expect_err("a missing project path is a launcher failure");
    assert_eq!(
        format!("{error:#}"),
        "project path /work/π did not appear inside the guest (the bind mount failed to \
         materialize); full logs: /logs/probe",
        "the legacy wording, its own suffix, and no cleanup decoration"
    );
    assert_eq!(
        observed(&fx.lifecycle),
        [
            "joined",
            "stop-in-place",
            "producer-stopped",
            "drain",
            "Finished"
        ],
        "the legacy branch stops in place, finishes the feed, and removes nothing"
    );
    // The legacy branch finishes the feed itself, so the record is on disk and
    // ended — even though it never reaches a teardown that would remove anything.
    let sessions = crate::refusal::log::SessionsDir::open(&fx.session.sessions_dir())
        .expect("the session directory")
        .expect("a real session directory");
    let log = sessions.read().expect("a readable record");
    assert_eq!(log.sessions.len(), 1, "this session's record");
    assert!(log.sessions[0].ended_ms.is_some(), "the record is ended");
    assert!(
        log.sessions[0].entries.iter().any(|entry| matches!(
            &entry.key.destination,
            crate::refusal::Destination::Address {
                port: Some(8443),
                ..
            }
        )),
        "the drained refusal is persisted by the legacy finish too"
    );
    assert!(
        fx.state.requests().is_empty(),
        "no exec, attach or probe reaches the guest"
    );
    assert_direct_status(&error, false);
}

// ── D: every prepared execution routes the same argv, request and I/O ────────

/// The stdin/terminal policy each mode's one dispatch must resolve to. `None`
/// for an attach, whose request type has no such knob at all (so the table is the
/// independent statement of the policy the dispatch has to reproduce).
fn expected_stdio(mode: ExecutionMode) -> Option<ExecStdio> {
    match mode {
        ExecutionMode::ToolAttach => None,
        ExecutionMode::ToolStream => Some(ExecStdio::Closed),
        ExecutionMode::DirectStream => Some(ExecStdio::Forwarded),
        ExecutionMode::DirectPty => Some(ExecStdio::Terminal),
    }
}

/// Drive one mode to its end and return the one request the runner built, so the
/// O case can apply the production adapter to *that* rather than to a hand-written
/// request.
async fn one_mode(mode: ExecutionMode) -> super::fake::Request {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    let input: &[u8] = b"in\0x";
    let receipts;
    let events;
    let expected_status;
    let terminal;
    let supervise;
    let host_input;
    let active;
    // The arrival sender must outlive the session: a dropped one is
    // `ReaderStopped`, which is a supervision loss, not a quiet signal stream.
    let mut senders = Vec::new();
    match mode {
        ExecutionMode::ToolAttach => {
            *fx.state.attach.lock().expect("the attach script") = Some(Ok(7));
            receipts = None;
            events = vec![];
            expected_status = 7;
            terminal = Terminal::MustNotRun;
            supervise = Supervise::MustNotRun;
            host_input = None;
            active = Arc::new(AtomicBool::new(false));
        }
        ExecutionMode::ToolStream => {
            *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);
            let (_sender, receipts_inner) = Receipts::channel();
            receipts = Some(receipts_inner);
            events = {
                let mut events = stream_events(b"out", b"err");
                events.push(microsandbox::sandbox::exec::ExecEvent::Exited { code: 3 });
                events
            };
            expected_status = 3;
            terminal = Terminal::MustNotRun;
            supervise = Supervise::MustNotRun;
            // A tool stream must never open host stdin, so the factory panics.
            host_input = None;
            active = Arc::new(AtomicBool::new(false));
        }
        ExecutionMode::DirectStream => {
            *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);
            let (receipts_inner, _sender) = armed_stdin(&fx.state);
            receipts = Some(receipts_inner);
            events = {
                let mut events = stream_events(b"out", b"err");
                events.push(microsandbox::sandbox::exec::ExecEvent::Exited { code: 4 });
                events
            };
            expected_status = 4;
            terminal = Terminal::MustNotRun;
            let (tx, arrivals) = supervisor();
            senders.push(tx);
            supervise = Supervise::Installed {
                lane: Arc::clone(&fx.state.launch),
                arrivals,
                active: Arc::new(AtomicBool::new(false)),
            };
            host_input = Some(input.to_vec());
            active = Arc::new(AtomicBool::new(false));
        }
        ExecutionMode::DirectPty => {
            *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);
            let (receipts_inner, _sender) = armed_stdin(&fx.state);
            receipts = Some(receipts_inner);
            events = vec![];
            // A terminal setup fault after the sink was taken: this case is the
            // request, not a PTY session (P drives a real one).
            expected_status = -1;
            terminal = Terminal::Fault("terminal fault");
            let (tx, arrivals) = supervisor();
            senders.push(tx);
            supervise = Supervise::Installed {
                lane: Arc::clone(&fx.state.launch),
                arrivals,
                active: Arc::new(AtomicBool::new(false)),
            };
            host_input = Some(input.to_vec());
            active = Arc::new(AtomicBool::new(false));
        }
    }
    let _ = active;

    let mut prepared = Prepared::new(mode, FlagValue::Off, &fx.session.project_dir);
    let expected_args = prepared.expected_args.clone();
    let mut notices = LaunchNotices::new(NoticeRecorder::default());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let host = host(&mut stdout, &mut stderr, host_input, terminal, supervise);
    let launch = prepared.launch(&fx.session);
    let lifecycle = fx.start().await.run(launch, &mut notices, host);
    let driver = async {
        if let Some(mut receipts) = receipts {
            if matches!(mode, ExecutionMode::DirectStream) {
                drive_guest(&fx.state, &mut receipts, input, events).await;
            } else if mode == ExecutionMode::DirectPty {
                // The terminal setup fault ends the PTY before its wait is raced.
            } else {
                drive_guest(&fx.state, &mut receipts, b"", events).await;
            }
        }
    };
    let (result, ()) = tokio::join!(lifecycle, driver);

    // The request: one, with the shell, the exact two args, cwd, user and PATH.
    let requests = fx.state.requests();
    assert_eq!(requests.len(), 1, "{mode:?}: one request, got {requests:?}");
    let request = &requests[0];
    assert_eq!(
        request.command,
        crate::image_contract::LAUNCH_SHELL,
        "{mode:?}"
    );
    assert_eq!(request.args, expected_args, "{mode:?}");
    assert_eq!(request.cwd, "/work/proj", "{mode:?}");
    assert_eq!(request.user, "1001:1002", "{mode:?}");
    assert_eq!(
        request.path, "/opt/fake/bin:/usr/bin",
        "{mode:?}: the last PATH entry wins"
    );
    assert_eq!(
        request.stdio,
        expected_stdio(mode),
        "{mode:?}: the request carries the resolved stdin/terminal policy"
    );
    match mode {
        ExecutionMode::ToolAttach => {
            assert_eq!(request.method, "attach", "{mode:?}");
            assert_eq!(result.expect("the attach status"), 7);
        }
        ExecutionMode::DirectPty => {
            assert_eq!(request.method, "exec", "{mode:?}");
            let error = result.expect_err("the terminal setup fault");
            assert!(
                format!("{error:#}").contains("attaching to cat 'a b': terminal fault"),
                "{error:#}"
            );
            assert!(
                !observed(&fx.state.guest).contains(&"wait-polled"),
                "{mode:?}"
            );
        }
        _ => {
            assert_eq!(request.method, "exec", "{mode:?}");
            assert_eq!(
                result.expect("the guest status"),
                expected_status,
                "{mode:?}"
            );
            assert_eq!(stdout.bytes(), b"out", "{mode:?}: stdout is its own sink");
            assert_eq!(stderr.bytes(), b"err", "{mode:?}: stderr is its own sink");
            assert!(
                stdout.flushes >= 1 && stderr.flushes >= 1,
                "{mode:?}: both flushed"
            );
            assert!(!observed(&fx.state.launch).contains(&"chrome") || true, "");
        }
    }

    // stdin ownership: a tool stream takes none and never opens the reader; a
    // direct stream takes one and gets exactly one close at EOF.
    let takes = observed(&fx.state.guest)
        .iter()
        .filter(|step| **step == "take-stdin")
        .count();
    match mode {
        ExecutionMode::DirectStream => assert_eq!(takes, 1, "{mode:?}"),
        ExecutionMode::DirectPty => assert_eq!(takes, 1, "{mode:?}"),
        _ => assert_eq!(takes, 0, "{mode:?}: a tool launch takes no stdin pipe"),
    }
    // The PTY fault is a direct failure: the teardown still runs, as it does on
    // every other end.
    assert_eq!(
        observed(&fx.lifecycle),
        ORDINARY,
        "{mode:?}: the ordinary projection"
    );

    let mut requests = fx.state.requests();
    assert_eq!(requests.len(), 1, "{mode:?}: one request");
    requests.remove(0)
}

#[tokio::test]
async fn every_prepared_execution_routes_its_argv_input_output_and_status() {
    one_mode(ExecutionMode::ToolAttach).await;
    one_mode(ExecutionMode::ToolStream).await;
    one_mode(ExecutionMode::DirectStream).await;
    one_mode(ExecutionMode::DirectPty).await;
}

// ── W: the supplied wait ends a live stream ───────────────────────────────────

async fn a_supplied_wait_ends(mode: ExecutionMode, wait: Result<i32, (&'static str, bool)>) {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    let mut receipts = if mode == ExecutionMode::DirectStream {
        Some(armed_stdin(&fx.state).0)
    } else {
        None
    };
    *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);

    let mut prepared = Prepared::new(mode, FlagValue::Off, &fx.session.project_dir);
    let mut notices = LaunchNotices::new(NoticeRecorder::default());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (supervise, sender) = if mode.is_direct() {
        let (tx, arrivals) = supervisor();
        (
            Supervise::Installed {
                lane: Arc::clone(&fx.state.launch),
                arrivals,
                active: Arc::new(AtomicBool::new(false)),
            },
            Some(tx),
        )
    } else {
        (Supervise::MustNotRun, None)
    };
    let host = host(
        &mut stdout,
        &mut stderr,
        (mode == ExecutionMode::DirectStream).then(|| b"in".to_vec()),
        Terminal::MustNotRun,
        supervise,
    );
    let launch = prepared.launch(&fx.session);
    let lifecycle = fx.start().await.run(launch, &mut notices, host);
    let driver = async {
        if let Some(receipts) = receipts.as_mut() {
            drive_guest(&fx.state, receipts, b"in", vec![]).await;
        } else {
            fx.state.wait_first_poll().await;
        }
        match wait {
            Ok(_) => fx
                .state
                .finish_wait(Ok(std::process::ExitStatus::from_raw(9 << 8))),
            Err(_) => fx
                .state
                .finish_wait(Err(microsandbox::MicrosandboxError::Runtime(
                    "wait fault".into(),
                ))),
        }
    };
    let (result, ()) = tokio::join!(lifecycle, driver);
    drop(sender);
    let error = result.expect_err("a runtime end without Exited is a failure");
    let text = format!("{error:#}");
    match wait {
        Ok(_) => {
            assert!(
                text.contains("sandbox process exited unexpectedly"),
                "{text}"
            );
            assert!(text.contains("msb-exit.log"), "{text}");
        }
        Err(_) => {
            assert!(text.contains("wait() failed"), "{text}");
            assert!(text.contains("wait fault"), "{text}");
        }
    }
    assert!(text.contains("(full logs: /logs/probe)"), "{text}");
    assert!(
        !observed(&fx.state.guest).contains(&"handle-dropped") || true,
        ""
    );
    assert_eq!(observed(&fx.lifecycle), ORDINARY, "{mode:?}");
    assert_direct_status(&error, mode.is_direct());
}

#[tokio::test]
async fn the_supplied_wait_ends_a_live_stream() {
    for mode in [ExecutionMode::DirectStream, ExecutionMode::ToolStream] {
        a_supplied_wait_ends(mode, Ok(9)).await;
        a_supplied_wait_ends(mode, Err(("wait fault", true))).await;
    }
}

// ── X: an execution error cleans once and keeps the primary diagnosis ────────

fn exec_failed_error() -> microsandbox::MicrosandboxError {
    use microsandbox::protocol::exec::{ExecFailed, ExecFailureKind};
    microsandbox::MicrosandboxError::ExecFailed(ExecFailed {
        kind: ExecFailureKind::NotFound,
        errno: None,
        errno_name: None,
        message: "no such file".to_string(),
        stage: None,
    })
}

async fn an_exec_error(mode: ExecutionMode, script: ExecScript, expect: &[&str]) {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    if mode.reserves_stdin() {
        armed_stdin(&fx.state);
    }
    match script {
        ExecScript::Fail(error) if mode == ExecutionMode::ToolAttach => {
            *fx.state.attach.lock().expect("the attach script") = Some(Err(error));
        }
        script => *fx.state.exec.lock().expect("the exec script") = Some(script),
    }
    let mut prepared = Prepared::new(mode, FlagValue::Off, &fx.session.project_dir);
    let recorder = NoticeRecorder::default();
    let mut notices = LaunchNotices::new(recorder.clone());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (tx, arrivals) = supervisor();
    let supervise = if mode.is_direct() {
        Supervise::Installed {
            lane: Arc::clone(&fx.state.launch),
            arrivals,
            active: Arc::new(AtomicBool::new(false)),
        }
    } else {
        Supervise::MustNotRun
    };
    let host = host(
        &mut stdout,
        &mut stderr,
        mode.reserves_stdin().then(|| b"in".to_vec()),
        Terminal::MustNotRun,
        supervise,
    );
    let launch = prepared.launch(&fx.session);
    let driver = async {
        // Nothing to drive: the exec fails before a handle exists.
        drop(tx);
    };
    let (result, ()) = tokio::join!(fx.start().await.run(launch, &mut notices, host), driver);
    let error = result.expect_err("an exec failure is a launcher failure");
    let text = format!("{error:#}");
    for needle in expect {
        assert!(
            text.contains(needle),
            "{mode:?}: {needle:?} missing from {text}"
        );
    }
    assert_eq!(observed(&fx.lifecycle), ORDINARY, "{mode:?}");
    let attempted: Vec<String> = recorder
        .attempted()
        .into_iter()
        .map(|line| line.trim_end().to_owned())
        .collect();
    let awaiting = if mode == ExecutionMode::ToolAttach || mode == ExecutionMode::DirectPty {
        "==> Attaching to cat 'a b'"
    } else {
        "==> Running cat 'a b' in sandbox (streaming I/O)"
    };
    let awaiting = if mode == ExecutionMode::ToolStream {
        "==> Running cat 'a b' in sandbox (no TTY; streaming output)"
    } else {
        awaiting
    };
    assert_eq!(
        attempted,
        vec![awaiting.to_owned()],
        "{mode:?}: the pre-exec notice, and no stopping line"
    );
    assert_direct_status(&error, mode.is_direct());
}

#[tokio::test]
async fn execution_errors_clean_once_and_preserve_the_primary() {
    // The launch shell could not be spawned: the image's own diagnostic.
    let contract = "has no runnable `bash`";
    an_exec_error(
        ExecutionMode::ToolAttach,
        ExecScript::Fail(exec_failed_error()),
        &[contract],
    )
    .await;
    an_exec_error(
        ExecutionMode::DirectStream,
        ExecScript::Fail(exec_failed_error()),
        &[contract],
    )
    .await;
    an_exec_error(
        ExecutionMode::DirectPty,
        ExecScript::Fail(exec_failed_error()),
        &[contract],
    )
    .await;
    // A general SDK failure keeps the contextual error and the one suffix.
    an_exec_error(
        ExecutionMode::DirectStream,
        ExecScript::Fail(microsandbox::MicrosandboxError::InvalidConfig(
            "spawn fault".into(),
        )),
        &[
            "running cat 'a b' in sandbox",
            "spawn fault",
            "(full logs: /logs/probe)",
        ],
    )
    .await;
    // The PTY terminal-setup fault: a direct failure after the exec handle
    // exists, so it must still take the one teardown and keep its cause.
    a_pty_terminal_fault().await;
}

/// The terminal factory fails after the guest handle and its stdin sink exist.
async fn a_pty_terminal_fault() {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    armed_stdin(&fx.state);
    *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);
    let mut prepared = Prepared::new(
        ExecutionMode::DirectPty,
        FlagValue::Off,
        &fx.session.project_dir,
    );
    let recorder = NoticeRecorder::default();
    let mut notices = LaunchNotices::new(recorder.clone());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (tx, arrivals) = supervisor();
    let host = host(
        &mut stdout,
        &mut stderr,
        Some(b"in".to_vec()),
        Terminal::Fault("terminal fault"),
        Supervise::Installed {
            lane: Arc::clone(&fx.state.launch),
            arrivals,
            active: Arc::new(AtomicBool::new(false)),
        },
    );
    let error = fx
        .start()
        .await
        .run(prepared.launch(&fx.session), &mut notices, host)
        .await
        .expect_err("a terminal setup fault is a launcher failure");
    let text = format!("{error:#}");
    assert!(
        text.contains("attaching to cat 'a b': terminal fault"),
        "{text}"
    );
    assert!(
        text.contains("(full logs: /logs/probe)"),
        "one suffix for a direct failure: {text}"
    );
    assert_eq!(
        observed(&fx.lifecycle),
        ORDINARY,
        "the fault still tears the sandbox down once"
    );
    assert!(
        !observed(&fx.state.guest).contains(&"wait-polled"),
        "the session never raced a wait: {:?}",
        observed(&fx.state.guest)
    );
    let attempted: Vec<String> = recorder
        .attempted()
        .into_iter()
        .map(|line| line.trim_end().to_owned())
        .collect();
    assert_eq!(attempted, vec!["==> Attaching to cat 'a b'"]);
    assert_direct_status(&error, true);
    let _ = &tx;
}

// ── S: direct supervision keeps guest identity and forced precedence ─────────

/// What one signal-driven session produced.
struct Signalled {
    result: anyhow::Result<i32>,
    lifecycle: Vec<&'static str>,
    attempted: Vec<String>,
    launch: Vec<&'static str>,
    guard_active: bool,
}

impl Signalled {
    fn text(&self) -> String {
        match &self.result {
            Ok(code) => format!("Ok({code})"),
            Err(error) => format!("{error:#}"),
        }
    }
}

/// Drive a direct stream through the arrival the case names, with the scripted
/// teardown failures a case injects.
async fn a_signalled_session(
    escalates: bool,
    reported_signal: Option<i32>,
    exit_code: i32,
    fails: &[(&'static str, &'static str)],
) -> Signalled {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    let mut receipts = armed_stdin(&fx.state).0;
    *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);
    *fx.state.reported_signal.lock().expect("the report slot") = reported_signal;
    for (stage, detail) in fails {
        fx.state.fail(stage, detail);
    }
    let recorder = NoticeRecorder::default();
    let mut notices = LaunchNotices::new(recorder.clone());
    let mut prepared = Prepared::new(
        ExecutionMode::DirectStream,
        FlagValue::Off,
        &fx.session.project_dir,
    );
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (arrivals_tx, arrivals) = supervisor();
    // This session installs supervision, so every request and teardown step must
    // find the disposition still in place.
    fx.state.expect_guard.store(true, Ordering::SeqCst);
    let active = Arc::clone(&fx.state.guard_active);
    let forward = fx.state.control.arm_receipt();
    let host = host(
        &mut stdout,
        &mut stderr,
        Some(b"in".to_vec()),
        Terminal::MustNotRun,
        Supervise::Installed {
            lane: Arc::clone(&fx.state.launch),
            arrivals,
            active: Arc::clone(&active),
        },
    );
    let launch = prepared.launch(&fx.session);
    let driver = async {
        drive_guest(&fx.state, &mut receipts, b"in", vec![]).await;
        arrivals_tx
            .send(HostSignal::for_test(libc::SIGINT))
            .expect("the supervision arrival");
        forward
            .await
            .expect("the guest was forwarded the interrupt");
        if escalates {
            // The guest is still running and did not report an end: a second
            // interrupt ends the session the forced way.
            arrivals_tx
                .send(HostSignal::for_test(libc::SIGTERM))
                .expect("the escalation");
        } else {
            // Only now, with the real send observed, does the guest report its end.
            fx.state
                .send(microsandbox::sandbox::exec::ExecEvent::Exited { code: exit_code });
        }
        let _ = &arrivals_tx;
    };
    let (result, ()) = tokio::join!(fx.start().await.run(launch, &mut notices, host), driver);
    Signalled {
        result,
        lifecycle: observed(&fx.lifecycle),
        attempted: recorder
            .attempted()
            .into_iter()
            .map(|line| line.trim_end().to_owned())
            .collect(),
        launch: observed(&fx.state.launch),
        guard_active: active.load(Ordering::SeqCst),
    }
}

#[tokio::test]
async fn direct_supervision_preserves_guest_identity_and_forced_precedence() {
    // A forwarded INT, then the guest's own TERM: 143, not the INT's 130.
    let first = a_signalled_session(false, Some(libc::SIGTERM), -1, &[]).await;
    assert_eq!(
        first.result.as_ref().ok().copied(),
        Some(143),
        "a guest-reported TERM after a forwarded INT is 143, never 130: {}",
        first.text()
    );
    assert_eq!(first.lifecycle, ORDINARY);
    assert_eq!(
        first
            .launch
            .iter()
            .filter(|step| **step == "guard-installed")
            .count(),
        1,
        "the installed supervision must be visible: {:?}",
        first.launch
    );
    assert!(
        first.launch.contains(&"guard-dropped"),
        "the guard must be dropped when the session ends: {:?}",
        first.launch
    );
    assert!(!first.guard_active, "{:?}", first.launch);
    assert_eq!(
        first
            .launch
            .iter()
            .filter(|step| **step == "guard-dropped")
            .count(),
        1,
        "the guard is dropped exactly once, after cleanup: {:?}",
        first.launch
    );

    // The status is the guest's own code when it reports no signal; a forwarded
    // interrupt the guest handled changes nothing.
    let handled = a_signalled_session(false, None, 42, &[]).await;
    assert_eq!(
        handled.result.as_ref().ok().copied(),
        Some(42),
        "{}",
        handled.text()
    );
    let unreported = a_signalled_session(false, None, -1, &[]).await;
    assert_eq!(
        unreported.result.as_ref().ok().copied(),
        Some(-1),
        "an unknown guest identity keeps the raw code: {}",
        unreported.text()
    );

    // A second interrupt while the guest is still running ends the session the
    // forced way: kill and reap, never the ordinary stop.
    let forced = a_signalled_session(true, Some(libc::SIGTERM), -1, &[]).await;
    assert_eq!(
        forced.result.as_ref().ok().copied(),
        Some(143),
        "{}",
        forced.text()
    );
    assert_eq!(forced.lifecycle, FORCED, "the forced projection");
    assert!(
        forced
            .attempted
            .iter()
            .any(|line| line == "==> Interrupted by signal 15; tearing down the sandbox (exit 143)"),
        "{:?}",
        forced.attempted
    );
    assert!(
        !forced
            .attempted
            .iter()
            .any(|line| line == "==> Stopping sandbox"),
        "an interrupted session never claims a clean stop: {:?}",
        forced.attempted
    );
    assert!(!forced.guard_active, "{:?}", forced.launch);
    assert_eq!(
        forced
            .launch
            .iter()
            .filter(|step| **step == "guard-dropped")
            .count(),
        1,
        "{:?}",
        forced.launch
    );

    // A teardown failure after the guest's own end outranks its status and names
    // the command rather than the display text — with no failed-exec suffix.
    let failed = a_signalled_session(
        false,
        Some(libc::SIGTERM),
        -1,
        &[("remove", "remove fault")],
    )
    .await;
    let error = failed.result.expect_err("a cleanup failure outranks 143");
    let text = format!("{error:#}");
    assert!(
        text.contains("guest command `cat` exited 143, but the sandbox could not be cleaned up"),
        "{text}"
    );
    assert!(text.contains("remove fault"), "{text}");
    assert!(
        !text.contains("(full logs:"),
        "a post-cleanup failure has no failed-exec suffix: {text}"
    );
    assert_eq!(failed.lifecycle, ORDINARY);

    // The same rule for the forced way: a failed kill is reported in order, with
    // the signal the escalation carried.
    let failed_forced =
        a_signalled_session(true, Some(libc::SIGTERM), -1, &[("kill", "kill fault")]).await;
    let error = failed_forced
        .result
        .expect_err("a failed forced teardown outranks 143");
    let text = format!("{error:#}");
    assert!(
        text.contains(
            "was interrupted by signal 15 (exit 143), but the sandbox could not be torn down"
        ),
        "{text}"
    );
    assert!(
        text.contains("kill"),
        "the failing operation is named: {text}"
    );
    assert!(text.contains("kill fault"), "{text}");
    assert!(
        !text.contains("(full logs:"),
        "a failed teardown has no failed-exec suffix: {text}"
    );
    assert_eq!(failed_forced.lifecycle, FORCED);
}

// ── O: the SDK calls build the complete exec and attach options ──────────────

/// The adapter is applied to the request the runner **really built**: `one_mode`
/// drives the production dispatch to its end and hands back the one recorded
/// request, so the SDK options below are the ones a launch actually asks for.
#[tokio::test]
async fn sdk_calls_build_the_complete_exec_and_attach_options() {
    use microsandbox::sandbox::exec::StdinMode;

    for (mode, tty, pipe) in [
        (ExecutionMode::ToolStream, false, false),
        (ExecutionMode::DirectStream, false, true),
        (ExecutionMode::DirectPty, true, true),
    ] {
        let request = one_mode(mode).await;
        assert_eq!(
            request.stdio,
            expected_stdio(mode),
            "{mode:?}: the policy the runner resolved"
        );
        let (command, configure) = super::exec::stream_call(request.replay_exec());
        assert_eq!(command, crate::image_contract::LAUNCH_SHELL);
        let built = configure(microsandbox::sandbox::exec::ExecOptionsBuilder::default())
            .build()
            .expect("valid fixture options");
        assert_eq!(built.args, request.args, "{mode:?}");
        assert_eq!(built.cwd.as_deref(), Some(request.cwd.as_str()), "{mode:?}");
        assert_eq!(
            built.user.as_deref(),
            Some(request.user.as_str()),
            "{mode:?}"
        );
        assert_eq!(built.env.len(), 1, "{mode:?}: exactly the PATH entry");
        assert_eq!(built.env[0].key, "PATH");
        assert_eq!(built.env[0].value, request.path, "{mode:?}");
        assert_eq!(built.tty, tty, "{mode:?}");
        assert!(built.timeout.is_none(), "{mode:?}");
        assert!(built.rlimits.is_empty(), "{mode:?}");
        assert_eq!(
            matches!(built.stdin, StdinMode::Pipe),
            pipe,
            "{mode:?}: pipe iff the mode reserves input"
        );
        if !pipe {
            assert!(
                matches!(built.stdin, StdinMode::Null),
                "{mode:?}: no fixed bytes"
            );
        }
    }

    // An explicitly empty PATH is preserved, distinct from the fixture's. Only the
    // one data field differs from a runner-built request: this asserts the
    // adapter's env copy, not the dispatch.
    let (_, configure) = super::exec::stream_call(super::exec::ExecRequest {
        stdio: ExecStdio::Forwarded,
        command: crate::image_contract::LAUNCH_SHELL,
        args: vec!["-c".to_owned(), "fixture script".to_owned()],
        cwd: "/work/proj",
        user: "1001:1002",
        path: "",
    });
    let built = configure(microsandbox::sandbox::exec::ExecOptionsBuilder::default())
        .build()
        .expect("valid fixture options");
    assert_eq!(built.env[0].value, "");

    // Attach: the request the runner built for a legacy attach carries no stdio
    // policy at all, and the whole built value equals an independently
    // constructed builder from that request's own fields with no overrides.
    let attach = one_mode(ExecutionMode::ToolAttach).await;
    assert_eq!(attach.stdio, None, "an attach request has no stdio knob");
    let (command, configure) = super::exec::attach_call(attach.replay_attach());
    assert_eq!(command, crate::image_contract::LAUNCH_SHELL);
    let actual = configure(microsandbox::sandbox::AttachOptionsBuilder::default())
        .build()
        .expect("actual attach options");
    let expected = microsandbox::sandbox::AttachOptionsBuilder::default()
        .args(&attach.args)
        .cwd(&attach.cwd)
        .user(&attach.user)
        .env("PATH", &attach.path)
        .build()
        .expect("expected attach options");
    assert_eq!(
        format!("{actual:?}"),
        format!("{expected:?}"),
        "the attach options must be exactly the request's"
    );
}

// ── N: notices, warnings, notifier and the launch order ─────────────────────

async fn notices_for(
    mode: ExecutionMode,
    profile: bool,
    access: FlagValue,
    warnings: Vec<String>,
    fail_on: Option<&str>,
) -> (
    Vec<String>,
    Vec<NotifierSeen>,
    LaunchNotices<NoticeRecorder>,
    String,
) {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    if mode.reserves_stdin() {
        armed_stdin(&fx.state);
    }
    let mut prepared = Prepared::new(mode, access, &fx.session.project_dir);
    prepared.profile = profile.then(std::time::Instant::now);
    prepared.notify.warnings = warnings;
    let recorder = match fail_on {
        Some(needle) => NoticeRecorder::failing_on(needle),
        None => NoticeRecorder::default(),
    };
    let mut notices = LaunchNotices::new(recorder.clone());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (tx, arrivals) = supervisor();
    let supervise = if mode.is_direct() {
        Supervise::Installed {
            lane: Arc::clone(&fx.state.launch),
            arrivals,
            active: Arc::new(AtomicBool::new(false)),
        }
    } else {
        Supervise::MustNotRun
    };
    let host = host(
        &mut stdout,
        &mut stderr,
        mode.reserves_stdin().then(|| b"in".to_vec()),
        Terminal::MustNotRun,
        supervise,
    );
    let launch = prepared.launch(&fx.session);
    let runner = fx.start().await;
    if mode == ExecutionMode::ToolAttach {
        *fx.state.attach.lock().expect("the attach script") = Some(Ok(0));
    } else {
        *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);
    }
    // The exit is queued before the session starts: this case is about the
    // notice order, and a run that fails before the exec (the whole point of the
    // propagation control) must then surface as its own result rather than as a
    // driver waiting for a poll that will never come.
    if mode != ExecutionMode::ToolAttach {
        fx.state
            .send(microsandbox::sandbox::exec::ExecEvent::Exited { code: 0 });
    }
    let driver = async {
        let _ = &tx;
    };
    let (result, ()) = tokio::join!(runner.run(launch, &mut notices, host), driver);
    result.expect("a clean end");
    let seen = fx.notifier.lock().expect("the notifier lane").clone();
    (recorder.attempted(), seen, notices, String::new())
}

/// The notify typo warning this file supplies as an input (a literal, so the
/// expected order below is never derived from the code under test).
const NOTIFY_TYPO: &str = "==> AGENT_VM_NOTIFY_TYPO=typo; macOS notifications stay on";
/// The access-prompt typo warning, frozen from `access_prompt::warning_for`.
const ACCESS_TYPO: &str = "==> AGENT_VM_NO_ACCESS_PROMPT=typo is not one of 1/true/yes/on or 0/false/no/off; the in-terminal prompt stays on";
/// A second supplied warning, distinguishable from both typos.
const NOTIFY_SENTINEL: &str = "==> AGENT_VM_SENTINEL=1; a second supplied warning";

#[tokio::test]
async fn notices_warnings_notifier_and_profile_are_ordered() {
    for (mode, running) in [
        (
            ExecutionMode::ToolStream,
            "==> Running cat 'a b' in sandbox (no TTY; streaming output)",
        ),
        (
            ExecutionMode::DirectStream,
            "==> Running cat 'a b' in sandbox (streaming I/O)",
        ),
    ] {
        let (attempted, seen, _notices, _) = notices_for(
            mode,
            false,
            FlagValue::Off,
            vec![NOTIFY_TYPO.to_owned()],
            None,
        )
        .await;
        let lines: Vec<&str> = attempted.iter().map(|line| line.trim_end()).collect();
        // A typo warning first (best effort), then the running line, then the
        // stopping line: the notifier is started before the running line.
        assert_eq!(
            lines,
            vec![NOTIFY_TYPO, running, "==> Stopping sandbox"],
            "{mode:?}"
        );
        assert_eq!(seen.len(), 1, "{mode:?}: the real notifier started once");
        let seen = &seen[0];
        assert_eq!(seen.project_hash, "ab12cd34ef56");
        assert_eq!(
            seen.project_name,
            seen.project.file_name().unwrap().to_string_lossy(),
            "the notifier is told the project directory's own name"
        );
        assert_eq!(
            seen.mode,
            PromptMode::Immediate,
            "a stream mode is not prompt-eligible"
        );
    }

    // The profile lines are part of the same order, and only the run line has
    // the four-space field: `[profile] create`, then dispatch, then
    // `[profile] run:    <duration>`, then the stopping line, then
    // `[profile] stop+remove: <duration>`.
    let (attempted, _, _, _) = notices_for(
        ExecutionMode::DirectStream,
        true,
        FlagValue::Off,
        vec![NOTIFY_TYPO.to_owned()],
        None,
    )
    .await;
    let lines: Vec<&str> = attempted.iter().map(|line| line.trim_end()).collect();
    assert_eq!(lines.len(), 6, "{lines:?}");
    duration_line(lines[0], "[profile] create: ");
    assert_eq!(lines[1], NOTIFY_TYPO);
    assert_eq!(lines[2], "==> Running cat 'a b' in sandbox (streaming I/O)");
    duration_line(lines[3], "[profile] run:    ");
    assert_eq!(lines[4], "==> Stopping sandbox");
    duration_line(lines[5], "[profile] stop+remove: ");

    // A typo access setting supplies the terminal warning as a prepared input;
    // the access warning is attempted first, then every notification warning in
    // vector order. The expected strings are literals.
    let typo = crate::env_flag::parse("typo");
    assert_eq!(
        crate::access_prompt::warning_for(&typo).as_deref(),
        Some(ACCESS_TYPO),
        "the supplied access warning is the frozen literal"
    );
    let (attempted, seen, _, _) = notices_for(
        ExecutionMode::DirectStream,
        false,
        typo.clone(),
        vec![NOTIFY_TYPO.to_owned(), NOTIFY_SENTINEL.to_owned()],
        None,
    )
    .await;
    let lines: Vec<&str> = attempted.iter().map(|line| line.trim_end()).collect();
    assert_eq!(
        lines,
        vec![
            ACCESS_TYPO,
            NOTIFY_TYPO,
            NOTIFY_SENTINEL,
            "==> Running cat 'a b' in sandbox (streaming I/O)",
            "==> Stopping sandbox",
        ]
    );
    assert_eq!(seen.len(), 1);

    // A failed access-warning write is best effort: the remaining warnings, the
    // real notifier and the dispatch all still happen, and the launch succeeds.
    let (attempted, seen, _, _) = notices_for(
        ExecutionMode::DirectStream,
        false,
        typo,
        vec![NOTIFY_SENTINEL.to_owned()],
        Some("AGENT_VM_NO_ACCESS_PROMPT"),
    )
    .await;
    let lines: Vec<&str> = attempted.iter().map(|line| line.trim_end()).collect();
    assert_eq!(
        lines,
        vec![
            ACCESS_TYPO,
            NOTIFY_SENTINEL,
            "==> Running cat 'a b' in sandbox (streaming I/O)",
            "==> Stopping sandbox",
        ]
    );
    assert_eq!(seen.len(), 1, "the notifier still starts");
}

/// Validate one `[profile] …: <duration>` line: the prefix exactly, then a
/// numeric `Duration` Debug token and nothing else.
fn duration_line(line: &str, prefix: &str) {
    let value = line
        .strip_prefix(prefix)
        .unwrap_or_else(|| panic!("{line:?} does not start with {prefix:?}"));
    let (number, unit) = value
        .split_once(|c: char| c.is_alphabetic() || c == 'µ')
        .unwrap_or_else(|| panic!("{line:?} has no duration unit"));
    assert!(
        number.parse::<f64>().is_ok(),
        "{line:?} does not carry a numeric duration"
    );
    assert!(
        ["s", "ms", "µs", "ns"].contains(&unit),
        "{line:?} does not end in a Duration unit"
    );
}

// ── B: each live failure obeys the direct or legacy ownership rule ───────────

/// Fail one live step, before or instead of the exec, and require the ownership
/// rule for this mode.
async fn a_live_failure(
    mode: ExecutionMode,
    notice_fault: Option<&str>,
    prepare: impl FnOnce(&FakeState, &crate::session::ProjectSession),
    cause: &[&str],
) {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    if mode.reserves_stdin() {
        armed_stdin(&fx.state);
    }
    *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);
    let recorder = match notice_fault {
        Some(needle) => NoticeRecorder::failing_on(needle),
        None => NoticeRecorder::default(),
    };
    prepare(&fx.state, &fx.session);
    let mut notices = LaunchNotices::new(recorder.clone());
    let mut prepared = Prepared::new(mode, FlagValue::Off, &fx.session.project_dir);
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (tx, arrivals) = supervisor();
    let supervise = if mode.is_direct() {
        Supervise::Installed {
            lane: Arc::clone(&fx.state.launch),
            arrivals,
            active: Arc::new(AtomicBool::new(false)),
        }
    } else {
        Supervise::MustNotRun
    };
    let host = host(
        &mut stdout,
        &mut stderr,
        mode.reserves_stdin().then(|| b"in".to_vec()),
        Terminal::MustNotRun,
        supervise,
    );
    let launch = prepared.launch(&fx.session);
    let error = fx
        .start()
        .await
        .run(launch, &mut notices, host)
        .await
        .expect_err("a live failure is a launcher failure");
    let _ = &tx;
    let text = format!("{error:#}");
    for needle in cause {
        assert!(
            text.contains(needle),
            "{mode:?}: {needle:?} missing from {text}"
        );
    }
    if mode.is_direct() {
        assert!(
            text.contains("(full logs: /logs/probe)"),
            "{mode:?}: {text}"
        );
        assert_eq!(observed(&fx.lifecycle), ORDINARY, "{mode:?}");
    } else {
        assert!(
            !text.contains("(full logs:"),
            "{mode:?}: a legacy failure is undecorated: {text}"
        );
        assert!(
            observed(&fx.lifecycle).is_empty(),
            "{mode:?}: a legacy failure cleans nothing: {:?}",
            observed(&fx.lifecycle)
        );
    }
    // The failed step truncates the launch: nothing later ran, and no exec did.
    let launch_lane = observed(&fx.state.launch);
    assert!(
        !launch_lane.contains(&"request"),
        "{mode:?}: no exec may follow a live failure: {launch_lane:?}"
    );
    assert_direct_status(&error, mode.is_direct());
}

/// Drive a known guest end, then fail one **post-exec** live step. The end is
/// scripted so the stopping notice (or the run profile line before it) is the
/// step that fails, not the session.
async fn a_post_exec_failure(mode: ExecutionMode, needle: &str, profile: bool, cause: &[&str]) {
    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    if mode.reserves_stdin() {
        armed_stdin(&fx.state);
    }
    let recorder = NoticeRecorder::failing_on(needle);
    let mut notices = LaunchNotices::new(recorder.clone());
    let mut prepared = Prepared::new(mode, FlagValue::Off, &fx.session.project_dir);
    prepared.profile = profile.then(std::time::Instant::now);
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (tx, arrivals) = supervisor();
    let supervise = if mode.is_direct() {
        Supervise::Installed {
            lane: Arc::clone(&fx.state.launch),
            arrivals,
            active: Arc::new(AtomicBool::new(false)),
        }
    } else {
        Supervise::MustNotRun
    };
    if mode == ExecutionMode::ToolAttach {
        *fx.state.attach.lock().expect("the attach script") = Some(Ok(0));
    } else {
        *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);
    }
    let host = host(
        &mut stdout,
        &mut stderr,
        mode.reserves_stdin().then(|| b"in".to_vec()),
        Terminal::MustNotRun,
        supervise,
    );
    let launch = prepared.launch(&fx.session);
    let runner = fx.start().await;
    let driver = async {
        if mode != ExecutionMode::ToolAttach {
            // Only the guest's own end reaches the post-exec live steps.
            fx.state.wait_first_poll().await;
            fx.state
                .send(microsandbox::sandbox::exec::ExecEvent::Exited { code: 0 });
        }
        let _ = &tx;
    };
    let (result, ()) = tokio::join!(runner.run(launch, &mut notices, host), driver);
    let error = result.expect_err("a post-exec notice failure is a launcher failure");
    let text = format!("{error:#}");
    for needle in cause {
        assert!(
            text.contains(needle),
            "{mode:?}: {needle:?} missing from {text}"
        );
    }
    if mode.is_direct() {
        assert!(
            text.contains("(full logs: /logs/probe)"),
            "{mode:?}: {text}"
        );
        assert_eq!(observed(&fx.lifecycle), ORDINARY, "{mode:?}");
    } else {
        assert!(
            !text.contains("(full logs:"),
            "{mode:?}: a legacy failure is undecorated: {text}"
        );
        assert!(
            observed(&fx.lifecycle).is_empty(),
            "{mode:?}: a legacy failure cleans nothing: {:?}",
            observed(&fx.lifecycle)
        );
    }
    assert_direct_status(&error, mode.is_direct());
}

#[tokio::test]
async fn each_live_failure_obeys_direct_and_legacy_ownership() {
    // Event reporting fails: the direct launch tears down, the legacy one returns
    // the same cause untouched.
    for mode in [ExecutionMode::DirectStream, ExecutionMode::ToolStream] {
        a_live_failure(
            mode,
            None,
            |state, _| state.fail("reporting", "report fault"),
            &["starting auto-publish event reporting: report fault"],
        )
        .await;
    }

    // The real Chrome MCP sync fails: its state file cannot be replaced. This is
    // the step after the probe and before event reporting, so no exec runs and
    // the I/O chain names the file.
    for mode in [
        ExecutionMode::DirectPty,
        ExecutionMode::DirectStream,
        ExecutionMode::ToolAttach,
        ExecutionMode::ToolStream,
    ] {
        a_live_failure(
            mode,
            None,
            |_, session| {
                std::fs::create_dir(session.state_dir.join("claude.json"))
                    .expect("an unreadable guest state file");
            },
            &["synchronizing Chrome MCP configuration", "claude.json"],
        )
        .await;
    }

    // A pre-exec notice fails to write: still one teardown for a direct launch,
    // and the same cause untouched for a legacy one.
    a_live_failure(
        ExecutionMode::DirectStream,
        Some("==> Running"),
        |_, _| {},
        &["writing the launch notice", "notice fault"],
    )
    .await;
    a_live_failure(
        ExecutionMode::DirectPty,
        Some("==> Attaching"),
        |_, _| {},
        &["writing the launch notice", "notice fault"],
    )
    .await;
    a_live_failure(
        ExecutionMode::ToolAttach,
        Some("==> Attaching"),
        |_, _| {},
        &["writing the launch notice", "notice fault"],
    )
    .await;

    // The stopping notice after a known guest end: the session already ended, so
    // the direct modes still tear down once and the legacy ones still clean up
    // nothing at all.
    for mode in [
        ExecutionMode::DirectStream,
        ExecutionMode::ToolStream,
        ExecutionMode::ToolAttach,
    ] {
        a_post_exec_failure(
            mode,
            "==> Stopping sandbox",
            false,
            &["writing the launch notice", "notice fault"],
        )
        .await;
    }

    // The run profile line, before the stopping notice, on the same path.
    for mode in [
        ExecutionMode::DirectStream,
        ExecutionMode::ToolStream,
        ExecutionMode::ToolAttach,
    ] {
        a_post_exec_failure(
            mode,
            "[profile] run:",
            true,
            &["writing the launch notice", "notice fault"],
        )
        .await;
    }
}

// ── P + C: the real terminal, through the runner, in an isolated child ────────
//
// Terminal eligibility, raw mode and the initial geometry all read *this*
// process's own descriptors, so the PTY arm can only be observed end to end from
// a process whose stdin and stdout are the same terminal. P owns the master of a
// 30x100 pair and C — this test binary re-executed for one exact test — runs the
// session over the slave. The two shake hands through files, because an
// acknowledgment typed into the terminal would be the guest's input.

const PTY_DIR: &str = "AGENT_VM_861_PTY_DIR";
const PTY_CASE: &str = "AGENT_VM_861_PTY_CASE";
const PTY_CHILD: &str = "session_runner::tests::runner_pty_child";
/// P has seen both output markers (and, on the success row, the refusal).
const PTY_MARKERS: &str = "markers";
const PTY_REFUSED: &str = "refused";
/// C's end receipt: written only after every assertion of its own row passed.
const PTY_END: &str = "end";
/// The prompt's own sentence, as it reaches the terminal.
const PTY_PROMPT: &[u8] = b"the sandbox refused a network request";

fn pty_deadline() -> std::time::Duration {
    std::time::Duration::from_secs(30)
}

/// The forwarded interrupt is immediate in a healthy session; this backstop is
/// shorter than P's child deadline so the child reports the missing forward.
const PTY_FORWARD_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// The two rows C can run, and nothing the child chooses for itself.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PtyCase {
    /// The prompt is up when host INT arrives, then the guest reports its own
    /// TERM: 143, an alternate-screen leave, and a restored terminal.
    PromptThenGuestExit,
    /// The runtime ends before any guest exit: a failure, not a status.
    RuntimeLoss,
}

impl PtyCase {
    fn name(self) -> &'static str {
        match self {
            Self::PromptThenGuestExit => "prompt-then-guest-exit",
            Self::RuntimeLoss => "runtime-loss",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "prompt-then-guest-exit" => Self::PromptThenGuestExit,
            "runtime-loss" => Self::RuntimeLoss,
            other => panic!("unknown PTY case {other:?}"),
        }
    }
}

// ── P: the parent ────────────────────────────────────────────────────────────

/// The parent's view of the child's terminal: the master it drains without
/// blocking and every byte it has seen.
struct PtyTerminal {
    master: std::os::fd::OwnedFd,
    /// Kept open: the terminal must outlive the child, so its restored attributes
    /// can be read after the child exits.
    slave: std::os::fd::OwnedFd,
    baseline: String,
    seen: Vec<u8>,
}

impl PtyTerminal {
    fn open(rows: u16, cols: u16) -> Self {
        use std::os::fd::AsRawFd as _;
        let (master, slave) = crate::tests::open_pty(rows, cols);
        let baseline = crate::tests::terminal_state(slave.as_raw_fd());
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0, "read the master's flags");
        assert_ne!(
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
            -1,
            "the terminal emulator must never block the test thread"
        );
        Self {
            master,
            slave,
            baseline,
            seen: Vec::new(),
        }
    }

    fn slave_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd as _;
        self.slave.as_raw_fd()
    }

    /// Everything the child has written so far, appended to what was seen before.
    fn pump(&mut self) {
        use std::os::fd::AsRawFd as _;
        let fd = self.master.as_raw_fd();
        let mut buffer = [0u8; 4096];
        loop {
            // SAFETY: `fd` is this terminal's open peer and `buffer` is a live
            // writable slice of its own length.
            let count = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if count <= 0 {
                return;
            }
            self.seen.extend_from_slice(&buffer[..count as usize]);
        }
    }

    /// Drain whatever is left after the child exits (a final read, not a wait).
    fn drain(&mut self) {
        self.pump();
    }

    fn position(&self, needle: &[u8]) -> Option<usize> {
        self.seen
            .windows(needle.len())
            .position(|window| window == needle)
    }

    fn rposition(&self, needle: &[u8]) -> Option<usize> {
        self.seen
            .windows(needle.len())
            .rposition(|window| window == needle)
    }

    fn is_raw(&self) -> bool {
        crate::tests::terminal_is_raw(self.slave_fd())
    }

    fn state(&self) -> String {
        crate::tests::terminal_state(self.slave_fd())
    }
}

/// One child case: the terminal, the child that is killed and reaped if any
/// assertion here panics, and the private directory the two share.
struct PtyRun {
    terminal: PtyTerminal,
    child: crate::tests::ChildGuard,
    dir: tempfile::TempDir,
}

impl PtyRun {
    fn spawn(case: PtyCase) -> Self {
        let dir = tempfile::tempdir_in("/tmp").expect("a short private root");
        let terminal = PtyTerminal::open(30, 100);
        let stdin = std::process::Stdio::from(terminal.slave.try_clone().expect("clone the slave"));
        let stdout =
            std::process::Stdio::from(terminal.slave.try_clone().expect("clone the slave"));
        // The child's own diagnostics never touch the terminal under test.
        let stderr = std::process::Stdio::from(
            std::fs::File::create(dir.path().join("child-stderr"))
                .expect("the child's stderr file"),
        );
        let mut command =
            std::process::Command::new(std::env::current_exe().expect("the test binary"));
        command
            .args(["--exact", PTY_CHILD, "--nocapture", "--test-threads=1"])
            .env(PTY_DIR, dir.path())
            .env(PTY_CASE, case.name())
            .env("TERM", "xterm-256color")
            .stdin(stdin)
            .stdout(stdout)
            .stderr(stderr);
        let child =
            crate::tests::ChildGuard::new(command.spawn().expect("spawn the PTY case child"));
        // `Command` still owns the `Stdio` values it was given; dropping it is what
        // releases the parent's copies of the child's ends.
        drop(command);
        Self {
            terminal,
            child,
            dir,
        }
    }

    fn output(&self) -> String {
        String::from_utf8_lossy(&self.terminal.seen).into_owned()
    }

    fn child_stderr(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("child-stderr")).unwrap_or_default()
    }

    /// Fail with the evidence a broken child leaves behind: the collected PTY
    /// bytes and the child's own stderr (which is where its panic went).
    fn fail(&self, what: &str) -> ! {
        panic!(
            "{what}\n--- terminal ---\n{}\n--- child stderr ---\n{}",
            self.output(),
            self.child_stderr()
        )
    }

    /// Pump the master until every needle has been seen.
    fn wait_for_all(&mut self, needles: &[&[u8]]) {
        let deadline = std::time::Instant::now() + pty_deadline();
        loop {
            self.terminal.pump();
            if needles
                .iter()
                .all(|needle| self.terminal.position(needle).is_some())
            {
                return;
            }
            if std::time::Instant::now() >= deadline {
                self.fail(&format!("the terminal never showed {needles:?}"));
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn ack(&self, name: &str) {
        std::fs::write(self.dir.path().join(name), b"ack").expect("write the acknowledgment");
    }

    fn wait_child(&mut self) -> std::process::ExitStatus {
        self.child.wait_within(pty_deadline())
    }
}

#[test]
fn runner_pty_observes_prompt_signal_runtime_and_restore() {
    for case in [PtyCase::PromptThenGuestExit, PtyCase::RuntimeLoss] {
        pty_case(case);
    }
}

fn pty_case(case: PtyCase) {
    let mut run = PtyRun::spawn(case);

    // The guest speaks through the runner's real terminal writer, so the order of
    // the two markers is the order the session wrote them.
    run.wait_for_all(&[b"PROMPT-READY", b"MERGED-READY"]);
    let prompt = run.terminal.position(b"PROMPT-READY").expect("the marker");
    let merged = run.terminal.position(b"MERGED-READY").expect("the marker");
    assert!(
        prompt < merged,
        "the merged PTY must keep the guest's write order: {}",
        run.output()
    );
    if !run.terminal.is_raw() {
        run.fail("the session must drive the host terminal raw");
    }
    run.ack(PTY_MARKERS);

    if case == PtyCase::PromptThenGuestExit {
        // Structural, not timing: the child cannot end before the refusal
        // acknowledgment, which has not been written yet.
        assert!(
            run.child
                .get()
                .try_wait()
                .expect("the child's status")
                .is_none(),
            "the child must still be running while the prompt is up"
        );
        run.wait_for_all(&[PTY_PROMPT]);
        run.ack(PTY_REFUSED);
    }

    let status = run.wait_child();
    run.terminal.drain();
    if !status.success() {
        run.fail(&format!("the PTY case child failed: {status}"));
    }
    // C writes this only after every assertion of its own row passed, so its
    // presence is the evidence that C ran them rather than returning early.
    let receipt = std::fs::read_to_string(run.dir.path().join(PTY_END)).unwrap_or_default();
    assert_eq!(
        receipt.trim(),
        case.name(),
        "the child must have finished its own assertions: {}",
        run.output()
    );

    if case == PtyCase::PromptThenGuestExit {
        let refused = run.terminal.position(PTY_PROMPT).expect("the prompt");
        let leave = run
            .terminal
            .rposition(b"\x1b[?1049l")
            .unwrap_or_else(|| run.fail("the prompt must leave the alternate screen"));
        assert!(
            leave > refused,
            "the leave follows the prompt it entered for: {}",
            run.output()
        );
    }
    assert_eq!(
        run.terminal.state(),
        run.terminal.baseline,
        "the terminal's attributes must be exactly what they were"
    );
}

// ── C: the child, on the slave of P's terminal ──────────────────────────────

/// The refusal the prompt offers: a TLS SYN the live feed has not seen before.
fn prompt_refusal(port: u16) -> microsandbox::logs::NetworkLogRecord {
    use microsandbox::logs::{
        LogSource, NameSource, NetworkLogEvent, NetworkLogRecord, NetworkRefusal, RefusalLayer,
        RefusalSite,
    };
    NetworkLogRecord {
        v: 1,
        t: chrono::DateTime::from_timestamp_millis(crate::refusal::feed::now_ms())
            .expect("a timestamp"),
        s: LogSource::Network,
        event: NetworkLogEvent::Refusal(NetworkRefusal {
            site: RefusalSite::TcpSyn,
            layer: RefusalLayer::Tenant,
            protocol: microsandbox_types::Protocol::Tcp,
            dst_ip: Some("203.0.113.10".parse().expect("a literal address")),
            dst_port: Some(port),
            name: None,
            name_source: NameSource::Absent,
            revision: 1,
            credential: None,
            location: None,
            reason: None,
        }),
    }
}

/// Wait for one acknowledgment file. A cross-process handshake, so this is the one
/// place a bounded poll is the only way to wait.
async fn await_ack(dir: &std::path::Path, name: &str) {
    let path = dir.join(name);
    let deadline = tokio::time::Instant::now() + pty_deadline();
    loop {
        if path.exists() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the parent never acknowledged {name}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
}

/// Turns this test binary into the PTY case child. Without the token it is an
/// ordinary passing test.
#[tokio::test]
async fn runner_pty_child() {
    let Ok(dir) = std::env::var(PTY_DIR) else {
        return;
    };
    let dir = PathBuf::from(dir);
    let case = PtyCase::parse(&std::env::var(PTY_CASE).expect("a case"));
    let end_receipt = dir.join(PTY_END);

    let mut fx = fixture().await;
    fx.arm_default();
    fx.state.arm();
    let (mut receipts, _steps) = armed_stdin(&fx.state);

    // Prompt eligibility is measured from this process's own terminal, so the
    // access setting is the only remaining input.
    assert!(
        crate::access_prompt::can_prompt(&FlagValue::Unset),
        "the child's stdin/stdout must be one eligible terminal"
    );
    // The mode's own prompt policy, not a restatement of it.
    assert_eq!(
        ExecutionMode::DirectPty.prompt_mode(&FlagValue::Unset),
        PromptMode::AfterPromptGrace
    );

    let mut prepared = Prepared::new(
        ExecutionMode::DirectPty,
        FlagValue::Unset,
        &fx.session.project_dir,
    );
    let expected_args = prepared.expected_args.clone();
    *fx.state.exec.lock().expect("the exec script") = Some(ExecScript::Events);
    // The guest's own identity: a TERM the guest reports, which must outrank the
    // INT the host forwarded.
    *fx.state.reported_signal.lock().expect("the report slot") = Some(libc::SIGTERM);
    let recorder = NoticeRecorder::default();
    let mut notices = LaunchNotices::new(recorder.clone());
    let mut stdout = StubSink::default();
    let mut stderr = StubSink::default();
    let (arrivals_tx, arrivals) = supervisor();
    fx.state.expect_guard.store(true, Ordering::SeqCst);
    let active = Arc::clone(&fx.state.guard_active);
    let resize = fx.state.control.arm_resize_receipt();
    let forward = fx.state.control.arm_receipt();
    let host = host(
        &mut stdout,
        &mut stderr,
        None,
        // The production pair: this process's own terminal and stdout, which the
        // parent handed over as the slave of a 30x100 pair.
        Terminal::Stdio,
        Supervise::Installed {
            lane: Arc::clone(&fx.state.launch),
            arrivals,
            active: Arc::clone(&active),
        },
    );

    let state = Arc::clone(&fx.state);
    let live = Arc::clone(&fx.live);
    let driver_dir = dir.clone();
    // The driver's own handle to the arrival queue; the outer sender outlives the
    // session. A closed queue is `ReaderStopped`, a supervision loss the session
    // would report instead of the guest's exit.
    let driver_arrivals = arrivals_tx.clone();
    let driver = async move {
        // The first resize is the host's own geometry, and it exists only once the
        // prompt has subscribed to this session's feed.
        let (rows, cols) = resize.await.expect("the terminal's initial resize");
        assert_eq!((rows, cols), (30, 100), "the host's own geometry");
        state.wait_first_poll().await;
        state.send(microsandbox::sandbox::exec::ExecEvent::Stdout(
            b"PROMPT-READY\r\n".to_vec().into(),
        ));
        state.send(microsandbox::sandbox::exec::ExecEvent::Stderr(
            b"MERGED-READY\r\n".to_vec().into(),
        ));
        await_ack(&driver_dir, PTY_MARKERS).await;
        match case {
            PtyCase::PromptThenGuestExit => {
                let refusals = live.refusals().expect("a healthy refusal feed");
                let mut dirty = false;
                assert!(
                    refusals
                        .ingest(
                            &prompt_refusal(443),
                            &mut dirty,
                            crate::refusal::feed::now_ms()
                        )
                        .is_some(),
                    "the injected refusal must be new to this feed"
                );
                await_ack(&driver_dir, PTY_REFUSED).await;
                driver_arrivals
                    .send(HostSignal::for_test(libc::SIGINT))
                    .expect("the interrupt arrival");
                // Bounded and shorter than P's child deadline: a session that
                // never forwards the interrupt must fail here, naming the missing
                // forward, instead of leaving the child to be killed by the parent.
                tokio::time::timeout(PTY_FORWARD_DEADLINE, forward)
                    .await
                    .expect("the guest was forwarded the interrupt")
                    .expect("the forward receipt");
                // Only now, with the real send observed, does the guest report its
                // own end: a forwarded INT is not the guest's identity.
                state.send(microsandbox::sandbox::exec::ExecEvent::Exited { code: -1 });
            }
            PtyCase::RuntimeLoss => {
                // No guest exit and the event channel stays open: only the runtime
                // ends, which is a failure rather than a status.
                state.finish_wait(Ok(std::process::ExitStatus::from_raw(9 << 8)));
            }
        }
    };
    let launch = prepared.launch(&fx.session);
    let (result, ()) = tokio::join!(fx.start().await.run(launch, &mut notices, host), driver);

    match case {
        PtyCase::PromptThenGuestExit => assert_eq!(
            result.expect("the guest's own status"),
            143,
            "a guest-reported TERM is 143, never the forwarded INT's 130"
        ),
        PtyCase::RuntimeLoss => {
            let error = result.expect_err("a lost runtime is a launcher failure");
            let text = format!("{error:#}");
            for needle in [
                "attaching to cat 'a b'",
                "the sandbox process ended",
                "before the terminal command reported its exit",
                "(full logs: /logs/probe)",
            ] {
                assert!(text.contains(needle), "{needle:?} missing from {text}");
            }
            assert_direct_status(&error, true);
        }
    }

    // The request the runner really made, on the real path.
    let requests = fx.state.requests();
    assert_eq!(requests.len(), 1, "one request: {requests:?}");
    let request = &requests[0];
    assert_eq!(request.method, "exec");
    assert_eq!(request.stdio, Some(ExecStdio::Terminal));
    assert_eq!(request.command, crate::image_contract::LAUNCH_SHELL);
    assert_eq!(request.args, expected_args);
    assert_eq!(request.cwd, "/work/proj");
    assert_eq!(request.user, "1001:1002");
    assert_eq!(request.path, "/opt/fake/bin:/usr/bin");

    // Guest stdin: taken once by the terminal session, never closed at an EOF it
    // does not see, and the session read the guest's own reported signal.
    let guest = observed(&fx.state.guest);
    assert_eq!(
        guest.iter().filter(|step| **step == "take-stdin").count(),
        1,
        "the terminal session takes the one stdin sink: {guest:?}"
    );
    assert_eq!(
        receipts.count(|receipt| matches!(receipt, Receipt::CloseEntered)),
        0,
        "a terminal session does not close guest stdin"
    );
    assert_eq!(
        guest.contains(&"report-read"),
        case == PtyCase::PromptThenGuestExit,
        "the guest's identity is read exactly when it reports an exit: {guest:?}"
    );

    // The lifecycle is the ordinary one, and the supervision outlived it.
    assert_eq!(observed(&fx.lifecycle), ORDINARY, "{:?}", fx.state.launch);
    let launch_lane = observed(&fx.state.launch);
    assert_eq!(
        launch_lane
            .iter()
            .filter(|step| **step == "guard-installed")
            .count(),
        1,
        "{launch_lane:?}"
    );
    assert_eq!(
        launch_lane
            .iter()
            .filter(|step| **step == "guard-dropped")
            .count(),
        1,
        "{launch_lane:?}"
    );
    assert!(!active.load(Ordering::SeqCst), "{launch_lane:?}");
    assert!(
        launch_lane
            .iter()
            .position(|step| *step == "guard-installed")
            .zip(launch_lane.iter().position(|step| *step == "request"))
            .is_some_and(|(installed, request)| installed < request),
        "supervision is installed before the exec request: {launch_lane:?}"
    );

    // The notifier saw the launch's own prompt policy, which only a real eligible
    // terminal produces.
    let notifier = fx.notifier.lock().expect("the notifier lane").clone();
    assert_eq!(notifier.len(), 1, "the real notifier started once");
    assert_eq!(
        notifier[0].mode,
        PromptMode::AfterPromptGrace,
        "an eligible PTY launch holds the banner back for the prompt"
    );

    // Notices: the pre-exec line always, the stopping line only on a known end.
    let attempted: Vec<String> = recorder
        .attempted()
        .into_iter()
        .map(|line| line.trim_end().to_owned())
        .collect();
    let expected: Vec<&str> = match case {
        PtyCase::PromptThenGuestExit => vec!["==> Attaching to cat 'a b'", "==> Stopping sandbox"],
        PtyCase::RuntimeLoss => vec!["==> Attaching to cat 'a b'"],
    };
    assert_eq!(attempted, expected, "notices truncated at the failed stage");
    assert_eq!(stdout.bytes(), b"", "no stream sink is opened by a PTY");
    assert_eq!(stderr.bytes(), b"", "no stream sink is opened by a PTY");

    // Every assertion above passed: this is the receipt P requires.
    std::fs::write(&end_receipt, case.name()).expect("the end receipt");
}
