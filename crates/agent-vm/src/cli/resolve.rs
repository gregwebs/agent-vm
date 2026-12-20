//! CLI route resolution: classify config-free built-ins before any load,
//! otherwise discover once, load once, gate only a typed pin refusal, and parse
//! the carried state into the phase-partitioned [`Dispatch`].

use std::ffi::OsString;

use anyhow::Result;

use crate::config::{ConfigPaths, ConfigReport, LoadFailure};
use crate::config_pins::prompt::{ApprovalTerminal, StdTerminal};
use crate::project::ProjectDir;

use super::{
    AsyncRuntimeDispatch, BuiltinContext, BuiltinRoute, ConfigFreeDispatch, ConfigShowObservation,
    Dispatch, ParseOutcome, RawArgv, RawParse, build_command, classify_builtin,
    decode_fixed_builtin, parse_from_outcome, parse_raw_argv, preflight_unapproved_route_with,
    validate_fixed_builtin,
};

pub(crate) struct Resolved {
    dispatch: Dispatch,
    active: Option<crate::pins_cmd::ActiveUpdates>,
    paths: Option<ConfigPaths>,
}

impl Resolved {
    pub(crate) fn dispatch(&self) -> &Dispatch {
        &self.dispatch
    }

    pub(crate) fn into_dispatch(self) -> Dispatch {
        self.dispatch
    }

    /// Best-effort active-digest recording, after parse and herdr re-exec.
    /// Returns the warning line `main` prints, if recording failed.
    pub(crate) fn record_active(&self) -> Option<String> {
        let active = self.active.as_ref()?;
        match crate::pins_cmd::record_active(self.paths.as_ref(), active) {
            Ok(()) => None,
            Err(error) => Some(crate::pins_cmd::record_active_warning(&error, active)),
        }
    }
}

pub(crate) trait TerminalSource {
    fn detect(&mut self) -> Option<&mut dyn ApprovalTerminal>;
}

#[derive(Default)]
struct DetectOnDemand {
    probed: bool,
    terminal: Option<StdTerminal>,
}

impl TerminalSource for DetectOnDemand {
    fn detect(&mut self) -> Option<&mut dyn ApprovalTerminal> {
        if !self.probed {
            self.terminal = StdTerminal::detect();
            self.probed = true;
        }
        self.terminal
            .as_mut()
            .map(|terminal| terminal as &mut dyn ApprovalTerminal)
    }
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum ResolveOutcome {
    Resolved(Resolved),
    Clap(clap::Error),
}

pub(crate) fn resolve(argv: &[OsString], project: &Result<ProjectDir>) -> Result<Resolved> {
    let mut render = std::io::stderr();
    let mut terminals = DetectOnDemand::default();
    match resolve_with(
        argv,
        project,
        ResolveSeams {
            load: &crate::config::load_for_dispatch,
            capture_show: &crate::config_cmd::capture_show_header,
            terminals: &mut terminals,
            render: &mut render,
            now_ms: crate::pins_cmd::now_ms(),
        },
    )? {
        ResolveOutcome::Resolved(resolved) => Ok(resolved),
        ResolveOutcome::Clap(error) => error.exit(),
    }
}

pub(crate) type ShowCapture<'a> =
    &'a dyn Fn(
        &std::result::Result<ConfigPaths, anyhow::Error>,
    ) -> std::result::Result<crate::config_cmd::ConfigShowHeader, anyhow::Error>;

pub(crate) struct ResolveSeams<'a> {
    pub(crate) load: &'a dyn Fn(&ConfigPaths) -> std::result::Result<ConfigReport, LoadFailure>,
    pub(crate) capture_show: ShowCapture<'a>,
    pub(crate) terminals: &'a mut dyn TerminalSource,
    pub(crate) render: &'a mut dyn std::io::Write,
    pub(crate) now_ms: i64,
}

#[allow(clippy::large_enum_variant)]
enum ProbeClass {
    ConfigFree(ConfigFreeDispatch),
    ConfigShow,
    Other,
}

/// Classify the shared tool-less probe parse. `None` when decode or validation
/// failed: the full path then produces the exact clap text/status.
fn classify_probe(
    parsed: &RawParse,
    probe: crate::config::CatalogRef<'_>,
    probe_command: &mut Option<clap::Command>,
) -> Option<ProbeClass> {
    let (name, sub) = parsed.matches.subcommand()?;
    if name == crate::launch_target::DIRECT_RUN_VERB {
        return None;
    }
    let cmd = decode_fixed_builtin(&parsed.matches)?;
    let mut command = build_command(probe);
    let cmd = validate_fixed_builtin(&mut command, &parsed.matches, sub, name, cmd).ok()?;
    *probe_command = Some(command);
    match classify_builtin(cmd) {
        BuiltinRoute::ConfigFree(dispatch) => Some(ProbeClass::ConfigFree(dispatch)),
        BuiltinRoute::NeedsConfig(super::ConfiguredBuiltin::ConfigShow) => {
            Some(ProbeClass::ConfigShow)
        }
        BuiltinRoute::NeedsConfig(_) => Some(ProbeClass::Other),
    }
}

pub(crate) fn resolve_with(
    argv: &[OsString],
    project: &Result<ProjectDir>,
    seams: ResolveSeams<'_>,
) -> Result<ResolveOutcome> {
    let probe_error = anyhow::anyhow!("the route is classified without a catalog");
    let probe: crate::config::CatalogRef<'_> = Err(&probe_error);
    let probe_parse = parse_raw_argv(argv.to_vec(), probe);
    let mut probe_command: Option<clap::Command> = None;

    // 1. Classify from the shared tool-less parse. Never loads, discovers, or
    //    probes a terminal.
    let mut show_route = false;
    if let RawArgv::Matches(parsed) = &probe_parse
        && let Some(class) = classify_probe(parsed, probe, &mut probe_command)
    {
        match class {
            ProbeClass::ConfigFree(dispatch) => {
                return Ok(ResolveOutcome::Resolved(Resolved {
                    dispatch: dispatch.into(),
                    active: None,
                    paths: None,
                }));
            }
            ProbeClass::ConfigShow => show_route = true,
            ProbeClass::Other => {}
        }
    }

    // 2. One discovery pass. Only `config show` observes the header presence,
    //    and it does so in this pass before the load.
    let paths_obs: std::result::Result<ConfigPaths, anyhow::Error> = project
        .as_ref()
        .map_err(|error| anyhow::anyhow!("{error:#}"))
        .and_then(ConfigPaths::discover);
    let show_observation = if show_route {
        ConfigShowObservation::Observed((seams.capture_show)(&paths_obs))
    } else {
        ConfigShowObservation::NotRequested
    };
    let mut config = match &paths_obs {
        Ok(paths) => (seams.load)(paths),
        Err(error) => Err(LoadFailure::from(anyhow::anyhow!("{error:#}"))),
    };

    // 3. Pin gate: only for a typed UnapprovedSources refusal. Preflight reuses
    //    the probe parse; terminal detection stays lazy inside the gate.
    if config.as_ref().err().is_some_and(|failure| {
        failure
            .error()
            .downcast_ref::<crate::config_pins::UnapprovedSources>()
            .is_some()
    }) {
        let candidates = crate::pins_cmd::verb_candidates(&config);
        let route = match &probe_parse {
            RawArgv::Matches(parsed) => {
                let mut command = probe_command.take().unwrap_or_else(|| build_command(probe));
                preflight_unapproved_route_with(parsed, candidates, &mut command)
            }
            RawArgv::Clap(_) | RawArgv::Error(_) => None,
        };
        config = crate::pins_cmd::gate_with_load(
            config,
            route,
            paths_obs.as_ref().ok(),
            seams.terminals,
            seams.render,
            seams.now_ms,
            seams.load,
        );
    }

    // 4. Parse with the carried state; clap help/version is an outcome.
    let ctx = BuiltinContext {
        show: show_observation,
    };
    match parse_from_outcome(argv.iter().cloned(), config, &ctx)? {
        ParseOutcome::Clap(error) => Ok(ResolveOutcome::Clap(error)),
        ParseOutcome::Dispatch(dispatch) => {
            let active = match &dispatch {
                Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { report, .. }) => {
                    crate::pins_cmd::ActiveUpdates::of(report)
                }
                _ => None,
            };
            let paths = if active.is_some() {
                paths_obs.ok()
            } else {
                None
            };
            Ok(ResolveOutcome::Resolved(Resolved {
                dispatch,
                active,
                paths,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::PreRuntimeDispatch;
    use crate::config_pins::prompt::{Answer, ApprovalTerminal};
    use crate::launch_target::LaunchTarget;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;

    struct Counters {
        loads: Cell<usize>,
        captures: Cell<usize>,
        detects: Cell<usize>,
        reads: Cell<usize>,
    }

    impl Counters {
        fn new() -> Rc<Self> {
            Rc::new(Self {
                loads: Cell::new(0),
                captures: Cell::new(0),
                detects: Cell::new(0),
                reads: Cell::new(0),
            })
        }
    }

    struct ScriptedTerminal {
        counters: Rc<Counters>,
        answers: Rc<RefCell<VecDeque<Answer>>>,
        enabled: bool,
    }

    impl TerminalSource for ScriptedTerminal {
        fn detect(&mut self) -> Option<&mut dyn ApprovalTerminal> {
            self.counters.detects.set(self.counters.detects.get() + 1);
            self.enabled.then_some(self as &mut dyn ApprovalTerminal)
        }
    }

    impl ApprovalTerminal for ScriptedTerminal {
        fn verify_foreground(&mut self) -> std::io::Result<()> {
            Ok(())
        }

        fn discard_pending_input(&mut self) -> std::io::Result<()> {
            Ok(())
        }

        fn read_answer(&mut self) -> std::io::Result<Answer> {
            self.counters.reads.set(self.counters.reads.get() + 1);
            Ok(self
                .answers
                .borrow_mut()
                .pop_front()
                .unwrap_or(Answer::NoAnswer))
        }
    }

    struct World {
        _root: tempfile::TempDir,
        home: PathBuf,
        checkout: PathBuf,
        project: ProjectDir,
    }

    impl World {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let base = root.path().canonicalize().unwrap();
            let home = base.join("home");
            let checkout = base.join("checkout");
            std::fs::create_dir_all(home.join(".config/agent-vm")).unwrap();
            std::fs::create_dir_all(&checkout).unwrap();
            let project = ProjectDir::from_path_for_tests(&checkout).unwrap();
            Self {
                _root: root,
                home,
                checkout,
                project,
            }
        }

        fn paths(&self) -> ConfigPaths {
            ConfigPaths::for_test_captured(self.home.clone(), &self.project)
        }

        fn project_config_path(&self) -> PathBuf {
            crate::project_config::path(&self.home, &self.project)
        }

        fn write_project_config(&self, body: &str) {
            let path = self.project_config_path();
            let store = path.parent().unwrap();
            std::fs::create_dir_all(store).unwrap();
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(store, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(path, body).unwrap();
        }

        fn write_source(&self, relative: &str, body: &str) -> PathBuf {
            let path = self.checkout.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, body).unwrap();
            path
        }

        fn write_user_config(&self, body: &str) {
            std::fs::write(self.home.join(".config/agent-vm/config.toml"), body).unwrap();
        }
    }

    fn env_guard(home: &Path) -> crate::test_env::EnvGuard {
        let mut env = crate::test_env::guard();
        for name in [
            "AGENT_VM_MEMORY_GIB",
            "AGENT_VM_CPUS",
            "AGENT_VM_ROOT_DISK_GIB",
            "AGENT_VM_IMAGE_TAG",
            "MSB_INTERCEPT_SNI",
            "HERDR_ENV",
            "HERDR_AGENT",
        ] {
            env.remove_var(name);
        }
        env.set_var("HOME", home);
        env
    }

    fn argv(tokens: &[&str]) -> Vec<OsString> {
        tokens.iter().map(OsString::from).collect()
    }

    fn resolve_real(
        world: &World,
        tokens: &[&str],
        counters: &Rc<Counters>,
        terminal: Option<ScriptedTerminal>,
    ) -> Result<ResolveOutcome> {
        let project = Ok(ProjectDir::from_path_for_tests(&world.checkout).unwrap());
        let load_count = Rc::clone(counters);
        let loader = move |paths: &ConfigPaths| {
            load_count.loads.set(load_count.loads.get() + 1);
            crate::config::load_for_dispatch(paths)
        };
        let capture_count = Rc::clone(counters);
        let capture_show = move |paths: &std::result::Result<ConfigPaths, anyhow::Error>| {
            capture_count.captures.set(capture_count.captures.get() + 1);
            crate::config_cmd::capture_show_header(paths)
        };
        let mut render = Vec::new();
        let default_terminal = ScriptedTerminal {
            counters: Rc::clone(counters),
            answers: Rc::new(RefCell::new(VecDeque::new())),
            enabled: false,
        };
        let mut terminal = terminal.unwrap_or(default_terminal);
        resolve_with(
            &argv(tokens),
            &project,
            ResolveSeams {
                load: &loader,
                capture_show: &capture_show,
                terminals: &mut terminal,
                render: &mut render,
                now_ms: 1_000,
            },
        )
    }

    fn expect_err(outcome: Result<ResolveOutcome>) -> anyhow::Error {
        match outcome {
            Err(error) => error,
            Ok(ResolveOutcome::Resolved(_)) => panic!("expected an error, got a resolved route"),
            Ok(ResolveOutcome::Clap(error)) => panic!("expected an error, got clap: {error}"),
        }
    }

    fn phase_name(dispatch: &Dispatch) -> &'static str {
        match dispatch {
            Dispatch::PreRuntime(_) => "pre",
            Dispatch::MsbPassthrough(_) => "msb",
            Dispatch::AsyncRuntime(_) => "async",
        }
    }

    fn assert_resolved(outcome: ResolveOutcome) -> Resolved {
        match outcome {
            ResolveOutcome::Resolved(resolved) => resolved,
            ResolveOutcome::Clap(error) => panic!("unexpected clap outcome: {error}"),
        }
    }

    #[test]
    fn config_free_routes_load_nothing_and_never_probe_a_terminal() {
        let world = World::new();
        let mut env = env_guard(&world.home);
        env.set_var("MSB_INTERCEPT_SNI", "api.github.com");
        let state_dir = world.home.join("state");
        let state_dir = state_dir.to_string_lossy().into_owned();
        let digest = format!("sha256:{}", "a".repeat(64));
        let approve_expect = format!("repo={digest}");
        let cases: Vec<(Vec<&str>, &str)> = vec![
            (
                vec![
                    "agent-vm",
                    "_intercept-hook",
                    "--state-dir",
                    &state_dir,
                    "--allowed-repo",
                    "o/r",
                ],
                "pre",
            ),
            (
                vec![
                    "agent-vm",
                    "_notify-click",
                    "--session",
                    "0a1b2c3d",
                    "--project",
                    "/tmp",
                    "--state-dir",
                    "/tmp",
                ],
                "pre",
            ),
            (vec!["agent-vm", "clipboard", "get"], "pre"),
            (vec!["agent-vm", "secret", "ls"], "pre"),
            (vec!["agent-vm", "access"], "pre"),
            (vec!["agent-vm", "tools", "print"], "pre"),
            (vec!["agent-vm", "image", "pins"], "pre"),
            (vec!["agent-vm", "config", "rm"], "pre"),
            (vec!["agent-vm", "config", "edit"], "pre"),
            (vec!["agent-vm", "config", "diff"], "pre"),
            (
                vec!["agent-vm", "config", "approve", "--expect", &approve_expect],
                "pre",
            ),
            (vec!["agent-vm", "config", "repos", "show"], "pre"),
            (vec!["agent-vm", "doctor", "--reset-msb-db"], "pre"),
            (vec!["agent-vm", "msb", "--version"], "msb"),
        ];
        for (tokens, expected_phase) in cases {
            let counters = Counters::new();
            let terminal = ScriptedTerminal {
                counters: Rc::clone(&counters),
                answers: Rc::new(RefCell::new(VecDeque::new())),
                enabled: true,
            };
            let resolved =
                assert_resolved(resolve_real(&world, &tokens, &counters, Some(terminal)).unwrap());
            assert_eq!(
                phase_name(resolved.dispatch()),
                expected_phase,
                "{tokens:?}"
            );
            assert_eq!(counters.loads.get(), 0, "{tokens:?} loaded config");
            assert_eq!(counters.detects.get(), 0, "{tokens:?} detected terminal");
            assert_eq!(counters.reads.get(), 0, "{tokens:?} prompted");
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum ExpectedRoute {
        Doctor,
        ConfigShow,
        ImageShow,
        Setup,
        ImagePull,
        ImageSetDefault,
        ImageBuild,
        ImageImport,
        Launch,
        Clap(clap::error::ErrorKind, i32),
    }

    #[test]
    fn configured_routes_load_exactly_once() {
        use crate::image_cmd::ImageAsync;
        let world = World::new();
        let _env = env_guard(&world.home);
        world.write_user_config("[[tools]]\nname = \"mytool\"\ncommand = \"my-agent\"\n");
        let cases: Vec<(Vec<&str>, ExpectedRoute)> = vec![
            (vec!["agent-vm", "doctor"], ExpectedRoute::Doctor),
            (
                vec!["agent-vm", "config", "show"],
                ExpectedRoute::ConfigShow,
            ),
            (vec!["agent-vm", "image", "show"], ExpectedRoute::ImageShow),
            (vec!["agent-vm", "setup"], ExpectedRoute::Setup),
            (vec!["agent-vm", "image", "pull"], ExpectedRoute::ImagePull),
            (
                vec![
                    "agent-vm",
                    "image",
                    "set-default",
                    "--image",
                    "localhost:1/p:latest",
                ],
                ExpectedRoute::ImageSetDefault,
            ),
            (
                vec![
                    "agent-vm",
                    "image",
                    "build",
                    "--tag",
                    "localhost:1/p:latest",
                ],
                ExpectedRoute::ImageBuild,
            ),
            (
                vec![
                    "agent-vm",
                    "image",
                    "import",
                    "--docker",
                    "localhost:1/p:latest",
                ],
                ExpectedRoute::ImageImport,
            ),
            (
                vec!["agent-vm", "--help"],
                ExpectedRoute::Clap(clap::error::ErrorKind::DisplayHelp, 0),
            ),
            (
                vec!["agent-vm", "--version"],
                ExpectedRoute::Clap(clap::error::ErrorKind::DisplayVersion, 0),
            ),
            (
                vec!["agent-vm", "help", "doctor"],
                ExpectedRoute::Clap(clap::error::ErrorKind::DisplayHelp, 0),
            ),
            (
                vec!["agent-vm", "unknown-verb"],
                ExpectedRoute::Clap(clap::error::ErrorKind::InvalidSubcommand, 2),
            ),
            (vec!["agent-vm", "mytool"], ExpectedRoute::Launch),
            (vec!["agent-vm", "run", "echo"], ExpectedRoute::Launch),
            (vec!["agent-vm", "--", "echo"], ExpectedRoute::Launch),
        ];
        for (tokens, expected) in cases {
            let counters = Counters::new();
            let terminal = ScriptedTerminal {
                counters: Rc::clone(&counters),
                answers: Rc::new(RefCell::new(VecDeque::new())),
                enabled: true,
            };
            let outcome = resolve_real(&world, &tokens, &counters, Some(terminal)).unwrap();
            match expected {
                ExpectedRoute::Clap(kind, exit) => {
                    let ResolveOutcome::Clap(error) = outcome else {
                        panic!("{tokens:?} must be a clap outcome");
                    };
                    assert_eq!(error.kind(), kind, "{tokens:?}");
                    assert_eq!(error.exit_code(), exit, "{tokens:?}");
                }
                ExpectedRoute::Launch => {
                    let resolved = assert_resolved(outcome);
                    assert!(
                        matches!(
                            resolved.dispatch(),
                            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { .. })
                        ),
                        "{tokens:?} must dispatch as a launch"
                    );
                }
                other => {
                    let resolved = assert_resolved(outcome);
                    match (other, resolved.dispatch()) {
                        (
                            ExpectedRoute::Doctor,
                            Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { .. }),
                        )
                        | (
                            ExpectedRoute::ConfigShow,
                            Dispatch::PreRuntime(PreRuntimeDispatch::ConfigShow { .. }),
                        )
                        | (
                            ExpectedRoute::ImageShow,
                            Dispatch::PreRuntime(PreRuntimeDispatch::ImageShow { .. }),
                        ) => {}
                        (
                            ExpectedRoute::Setup,
                            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Setup { .. }),
                        ) => {}
                        (
                            ExpectedRoute::ImagePull,
                            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image {
                                verb: ImageAsync::Pull(_),
                                ..
                            }),
                        )
                        | (
                            ExpectedRoute::ImageSetDefault,
                            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image {
                                verb: ImageAsync::SetDefault(_),
                                ..
                            }),
                        )
                        | (
                            ExpectedRoute::ImageBuild,
                            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image {
                                verb: ImageAsync::Build(_),
                                ..
                            }),
                        )
                        | (
                            ExpectedRoute::ImageImport,
                            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Image {
                                verb: ImageAsync::Import(_),
                                ..
                            }),
                        ) => {}
                        (expected, actual) => panic!(
                            "{tokens:?} resolved to the wrong phase: expected {expected:?}, got {}",
                            phase_name(actual)
                        ),
                    }
                }
            }
            assert_eq!(counters.loads.get(), 1, "{tokens:?} loads");
            assert_eq!(counters.detects.get(), 0, "{tokens:?} detects no terminal");
            assert_eq!(counters.reads.get(), 0, "{tokens:?} prompts nothing");
        }
    }

    #[test]
    fn config_show_presence_observation_runs_only_for_the_show_route() {
        let world = World::new();
        let _env = env_guard(&world.home);
        world.write_user_config("[[tools]]\nname = \"mytool\"\ncommand = \"my-agent\"\n");
        let show_counters = Counters::new();
        assert_resolved(
            resolve_real(
                &world,
                &["agent-vm", "config", "show"],
                &show_counters,
                None,
            )
            .unwrap(),
        );
        assert_eq!(show_counters.captures.get(), 1);
        for tokens in [
            vec!["agent-vm", "doctor"],
            vec!["agent-vm", "image", "show"],
            vec!["agent-vm", "setup"],
            vec!["agent-vm", "image", "pull"],
            vec!["agent-vm", "--help"],
            vec!["agent-vm", "mytool"],
        ] {
            let counters = Counters::new();
            let outcome = resolve_real(&world, &tokens, &counters, None).unwrap();
            match outcome {
                ResolveOutcome::Resolved(resolved) => {
                    let _ = resolved.dispatch();
                }
                ResolveOutcome::Clap(_) => {}
            }
            assert_eq!(
                counters.captures.get(),
                0,
                "{tokens:?} observed show presence"
            );
        }
    }

    #[test]
    fn help_and_version_are_clap_outcomes_with_expected_text() {
        let world = World::new();
        let _env = env_guard(&world.home);
        let counters = Counters::new();
        let outcome = resolve_real(&world, &["agent-vm", "--help"], &counters, None).unwrap();
        let ResolveOutcome::Clap(error) = outcome else {
            panic!("help must be a clap outcome");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
        assert_eq!(error.exit_code(), 0);
        let text = error.to_string();
        assert!(text.contains("doctor"), "{text}");
        assert!(text.contains("clipboard"), "{text}");
        assert!(!text.contains(crate::cli::CONFIG_BROKEN_NOTE), "{text}");

        let counters = Counters::new();
        let outcome = resolve_real(&world, &["agent-vm", "--version"], &counters, None).unwrap();
        let ResolveOutcome::Clap(error) = outcome else {
            panic!("version must be a clap outcome");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(error.exit_code(), 0);

        // Broken catalog help still lists the built-ins and explains the absent
        // tool list.
        world.write_user_config("not valid toml [[[");
        let counters = Counters::new();
        let outcome = resolve_real(&world, &["agent-vm", "--help"], &counters, None).unwrap();
        let ResolveOutcome::Clap(error) = outcome else {
            panic!("help must be a clap outcome");
        };
        assert_eq!(error.exit_code(), 0);
        assert!(error.to_string().contains(crate::cli::CONFIG_BROKEN_NOTE));
        assert_eq!(counters.loads.get(), 1);
    }

    #[test]
    fn broken_catalog_unknown_and_doctro_carry_the_config_error_and_hint() {
        let world = World::new();
        let _env = env_guard(&world.home);
        world.write_user_config("not valid toml [[[");
        for tokens in [
            vec!["agent-vm", "doctro"],
            vec!["agent-vm", "help", "doctro"],
        ] {
            let counters = Counters::new();
            let error = expect_err(resolve_real(&world, &tokens, &counters, None));
            let text = format!("{error:#}");
            assert!(
                text.contains("invalid TOML") || text.contains("config:"),
                "{text}"
            );
            assert!(text.contains("doctor"), "{text}");
            assert_eq!(counters.loads.get(), 1, "{tokens:?}");
            assert_eq!(counters.detects.get(), 0);
        }
    }

    #[test]
    fn misplaced_launch_options_are_usage_errors_on_healthy_and_broken_catalogs() {
        let world = World::new();
        let _env = env_guard(&world.home);
        for broken in [false, true] {
            if broken {
                world.write_user_config("not valid toml [[[");
            } else {
                world.write_user_config("");
            }
            for tokens in [
                vec!["agent-vm", "--image", "x", "clipboard", "get"],
                vec!["agent-vm", "--image", "x", "image", "pins"],
                vec!["agent-vm", "--image", "x", "config", "rm"],
                vec!["agent-vm", "--image", "x", "doctor", "--reset-msb-db"],
                vec!["agent-vm", "--image", "x", "tools", "print"],
            ] {
                let counters = Counters::new();
                let error = expect_err(resolve_real(&world, &tokens, &counters, None));
                let clap_error = error
                    .downcast_ref::<clap::Error>()
                    .unwrap_or_else(|| panic!("{tokens:?} must be a clap usage error: {error:#}"));
                assert_eq!(clap_error.kind(), clap::error::ErrorKind::ArgumentConflict);
                assert_eq!(clap_error.exit_code(), 2);
                let text = clap_error.to_string();
                assert!(text.contains("--image"), "{text}");
                assert_eq!(counters.loads.get(), 1, "{tokens:?}");
                assert_eq!(counters.detects.get(), 0);
            }
        }

        // A launch still accepts launch options; tool options after the verb are
        // forwarded verbatim.
        world.write_user_config("[[tools]]\nname = \"mytool\"\ncommand = \"my-agent\"\n");
        let counters = Counters::new();
        let resolved = assert_resolved(
            resolve_real(
                &world,
                &["agent-vm", "--image", "x", "mytool"],
                &counters,
                None,
            )
            .unwrap(),
        );
        assert!(matches!(
            resolved.dispatch(),
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { .. })
        ));
        let counters = Counters::new();
        let resolved = assert_resolved(
            resolve_real(
                &world,
                &["agent-vm", "mytool", "--image", "x"],
                &counters,
                None,
            )
            .unwrap(),
        );
        let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch {
            target: LaunchTarget::Tool { tool_args, .. },
            ..
        }) = resolved.into_dispatch()
        else {
            panic!("mytool is a launch");
        };
        assert_eq!(tool_args, ["--image", "x"]);
    }

    #[test]
    fn config_show_carries_the_header_and_loaded_report_from_the_resolution_pass() {
        let world = World::new();
        let _env = env_guard(&world.home);
        world.write_project_config(
            "image = \"localhost:1/p:latest\"\n[[tools]]\nname = \"sentinel\"\ncommand = \"true\"\n",
        );
        let counters = Counters::new();
        let resolved = assert_resolved(
            resolve_real(&world, &["agent-vm", "config", "show"], &counters, None).unwrap(),
        );
        assert_eq!(counters.loads.get(), 1);
        let Dispatch::PreRuntime(PreRuntimeDispatch::ConfigShow {
            route: crate::config_cmd::ConfigShowRoute::Observed { header, config },
        }) = resolved.into_dispatch()
        else {
            panic!("config show must carry its observed route");
        };
        assert!(header.found);
        let crate::config::ConfigState::Loaded(report) = config else {
            panic!("the report loaded");
        };
        assert!(report.images().project().is_some());
        assert!(report.catalog().is_ok());

        // Discovery refusal and the no-HOME refusal keep the exact `config show:`
        // text and do not load.
        let failing_project: Result<ProjectDir, anyhow::Error> = Err(anyhow::anyhow!("no project"));
        let counters = Counters::new();
        let load_count = Rc::clone(&counters);
        let loader = move |paths: &ConfigPaths| {
            load_count.loads.set(load_count.loads.get() + 1);
            crate::config::load_for_dispatch(paths)
        };
        let capture_count = Rc::clone(&counters);
        let capture_show = move |paths: &std::result::Result<ConfigPaths, anyhow::Error>| {
            capture_count.captures.set(capture_count.captures.get() + 1);
            crate::config_cmd::capture_show_header(paths)
        };
        let mut render = Vec::new();
        let mut terminal = ScriptedTerminal {
            counters: Rc::clone(&counters),
            answers: Rc::new(RefCell::new(VecDeque::new())),
            enabled: false,
        };
        let outcome = resolve_with(
            &argv(&["agent-vm", "config", "show"]),
            &failing_project,
            ResolveSeams {
                load: &loader,
                capture_show: &capture_show,
                terminals: &mut terminal,
                render: &mut render,
                now_ms: 1_000,
            },
        )
        .unwrap();
        let resolved = assert_resolved(outcome);
        let Dispatch::PreRuntime(PreRuntimeDispatch::ConfigShow {
            route: crate::config_cmd::ConfigShowRoute::Refused(error),
        }) = resolved.into_dispatch()
        else {
            panic!("project failure must be carried as Refused");
        };
        assert!(
            format!("{error:#}").starts_with("config show:"),
            "{error:#}"
        );
        assert_eq!(counters.loads.get(), 0);
    }

    #[test]
    fn doctor_carries_the_resolution_state_and_catalog_failure() {
        let world = World::new();
        let _env = env_guard(&world.home);
        world.write_project_config("[[tools]]\nname = \"solo-sentinel\"\ncommand = \"true\"\n");
        let counters = Counters::new();
        let resolved = assert_resolved(
            resolve_real(&world, &["agent-vm", "doctor"], &counters, None).unwrap(),
        );
        assert_eq!(counters.loads.get(), 1);
        let Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { config }) = resolved.into_dispatch()
        else {
            panic!("doctor must carry its resolution state");
        };
        assert!(config.catalog().is_ok());

        world.write_project_config(
            "image = \"localhost:1/p:latest\"\n[[tools]]\nname = \"t\"\ncommand = \"t\"\ntools = [\"missing\"]\n",
        );
        let counters = Counters::new();
        let resolved = assert_resolved(
            resolve_real(&world, &["agent-vm", "doctor"], &counters, None).unwrap(),
        );
        assert_eq!(counters.loads.get(), 1);
        let Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { config }) = resolved.into_dispatch()
        else {
            panic!("doctor must carry its resolution state");
        };
        assert!(config.catalog().is_err());
        assert!(config.images().project().is_some());
    }

    // -----------------------------------------------------------------------
    // V4: pin gate through the resolver seam
    // -----------------------------------------------------------------------

    const SOURCE: &str = "# pinned\n";
    const OTHER_SOURCE: &str = "# pinned changed\n";

    fn project_with_source(source: &Path, dockerfile: bool) -> String {
        let dockerfile_line = if dockerfile {
            "dockerfile = \"Dockerfile\"\n"
        } else {
            ""
        };
        format!(
            "{dockerfile_line}[[tools]]\nname = \"lint\"\ncommand = \"true\"\n\
             [[sources]]\nname = \"repo\"\npath = {source:?}\n"
        )
    }

    fn approve_all(world: &World) {
        let paths = world.paths();
        let error = crate::config::load(&paths).expect_err("pending source refuses");
        let refusal = error
            .downcast::<crate::config_pins::UnapprovedSources>()
            .unwrap();
        let store = crate::config_pins::store::PinStore::at_for_tests(&world.home, &world.project);
        let mut terminal = ScriptedTerminal {
            counters: Counters::new(),
            answers: Rc::new(RefCell::new(VecDeque::from([Answer::Approve]))),
            enabled: true,
        };
        let mut transcript = Vec::new();
        crate::pins_cmd::review_and_commit(
            &store,
            &refusal.batch(),
            &mut terminal,
            &mut transcript,
            1_000,
        )
        .expect("approval commits");
    }

    fn launch_terminal(counters: &Rc<Counters>, answers: &[Answer]) -> ScriptedTerminal {
        ScriptedTerminal {
            counters: Rc::clone(counters),
            answers: Rc::new(RefCell::new(answers.iter().copied().collect())),
            enabled: true,
        }
    }

    #[test]
    fn fresh_pending_source_launch_approves_reloads_once_and_records_no_activation() {
        let world = World::new();
        let _env = env_guard(&world.home);
        let source = world.write_source("conf/agent-vm.toml", SOURCE);
        world.write_project_config(&project_with_source(&source, false));
        let counters = Counters::new();
        let terminal = launch_terminal(&counters, &[Answer::Approve]);
        let outcome =
            resolve_real(&world, &["agent-vm", "lint"], &counters, Some(terminal)).unwrap();
        let resolved = assert_resolved(outcome);
        assert_eq!(counters.loads.get(), 2, "initial + approval reload");
        assert_eq!(counters.detects.get(), 1);
        assert_eq!(counters.reads.get(), 1);
        let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { report, .. }) =
            resolved.dispatch()
        else {
            panic!("lint must dispatch as a launch");
        };
        let pin = report.sources().entries()[0].pin().unwrap();
        assert!(pin.active(), "fresh approval is active");
        assert!(crate::pins_cmd::ActiveUpdates::of(report).is_none());
        let pins_path = crate::project_config::path(&world.home, &world.project)
            .parent()
            .unwrap()
            .join(crate::config_pins::PINS_FILE);
        let before = std::fs::read(&pins_path).unwrap();
        assert!(resolved.record_active().is_none());
        assert_eq!(std::fs::read(&pins_path).unwrap(), before);
    }

    #[test]
    fn already_approved_inactive_digest_records_active_once_without_prompt() {
        let world = World::new();
        let _env = env_guard(&world.home);
        let source = world.write_source("conf/agent-vm.toml", SOURCE);
        world.write_project_config(&project_with_source(&source, false));
        approve_all(&world);
        // Approve a second digest as active, then rewind to the first approved digest.
        std::fs::write(&source, OTHER_SOURCE).unwrap();
        approve_all(&world);
        std::fs::write(&source, SOURCE).unwrap();

        let counters = Counters::new();
        let terminal = launch_terminal(&counters, &[]);
        let resolved = assert_resolved(
            resolve_real(&world, &["agent-vm", "lint"], &counters, Some(terminal)).unwrap(),
        );
        assert_eq!(counters.loads.get(), 1);
        assert_eq!(counters.detects.get(), 0);
        assert_eq!(counters.reads.get(), 0);
        assert!(resolved.active.is_some());
        assert!(resolved.record_active().is_none());
        let pins_path = crate::project_config::path(&world.home, &world.project)
            .parent()
            .unwrap()
            .join(crate::config_pins::PINS_FILE);
        let after_first = std::fs::read(&pins_path).unwrap();

        // Second identical pass: active now, load once, no prompt, no write.
        let counters = Counters::new();
        let terminal = launch_terminal(&counters, &[]);
        let resolved = assert_resolved(
            resolve_real(&world, &["agent-vm", "lint"], &counters, Some(terminal)).unwrap(),
        );
        assert_eq!(counters.loads.get(), 1);
        assert_eq!(counters.detects.get(), 0);
        assert!(resolved.active.is_none());
        assert!(resolved.record_active().is_none());
        assert_eq!(std::fs::read(&pins_path).unwrap(), after_first);
    }

    #[test]
    fn non_launch_routes_under_a_pending_source_never_gate_or_write_pin_state() {
        let world = World::new();
        let _env = env_guard(&world.home);
        let source = world.write_source("conf/agent-vm.toml", SOURCE);
        world.write_project_config(&project_with_source(&source, false));
        let store_dir = world.project_config_path().parent().unwrap().to_path_buf();
        let before: Vec<_> = std::fs::read_dir(&store_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();

        for tokens in [
            vec!["agent-vm", "doctor"],
            vec!["agent-vm", "config", "show"],
            vec!["agent-vm", "--help"],
            vec!["agent-vm", "--version"],
            vec!["agent-vm", "foo:bar"],
            vec!["agent-vm", "help", "doctor"],
            vec!["agent-vm", "image", "show"],
        ] {
            let counters = Counters::new();
            let terminal = launch_terminal(&counters, &[Answer::Approve]);
            let outcome = resolve_real(&world, &tokens, &counters, Some(terminal));
            assert_eq!(counters.loads.get(), 1, "{tokens:?}");
            assert_eq!(counters.detects.get(), 0, "{tokens:?}");
            assert_eq!(counters.reads.get(), 0, "{tokens:?}");
            match outcome {
                Ok(ResolveOutcome::Clap(error)) => {
                    assert_eq!(error.exit_code(), 0, "{tokens:?}");
                }
                Ok(ResolveOutcome::Resolved(resolved)) => {
                    let _ = resolved.dispatch();
                }
                Err(error) => {
                    let text = format!("{error:#}");
                    assert!(
                        text.contains("pinned") || text.contains("config:"),
                        "{tokens:?}: {text}"
                    );
                }
            }
        }
        let after: Vec<_> = std::fs::read_dir(&store_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(before, after, "no pin store files created");
    }

    #[test]
    fn invalid_argv_and_ineligible_terminal_never_prompt() {
        let world = World::new();
        let _env = env_guard(&world.home);
        let source = world.write_source("conf/agent-vm.toml", SOURCE);
        world.write_project_config(&project_with_source(&source, false));

        // Invalid argv under a pending source: usage error, no prompt.
        let counters = Counters::new();
        let terminal = launch_terminal(&counters, &[Answer::Approve]);
        let error = expect_err(resolve_real(
            &world,
            &["agent-vm", "--image", "x", "doctor", "--reset-msb-db"],
            &counters,
            Some(terminal),
        ));
        let clap_error = error
            .downcast_ref::<clap::Error>()
            .expect("clap usage error");
        assert_eq!(clap_error.exit_code(), 2);
        assert_eq!(counters.loads.get(), 1);
        assert_eq!(counters.detects.get(), 0);
        assert_eq!(counters.reads.get(), 0);

        // Ineligible terminal: no prompt, no pin write, refusal carried.
        let counters = Counters::new();
        let terminal = ScriptedTerminal {
            counters: Rc::clone(&counters),
            answers: Rc::new(RefCell::new(VecDeque::from([Answer::Approve]))),
            enabled: false,
        };
        let error = expect_err(resolve_real(
            &world,
            &["agent-vm", "lint"],
            &counters,
            Some(terminal),
        ));
        assert!(format!("{error:#}").contains("pinned"), "{error:#}");
        assert_eq!(counters.loads.get(), 1);
        assert_eq!(counters.detects.get(), 1);
        assert_eq!(counters.reads.get(), 0);
        assert!(
            !world
                .project_config_path()
                .parent()
                .unwrap()
                .join(crate::config_pins::PINS_FILE)
                .exists(),
            "no pin manifest is created"
        );
    }

    #[test]
    fn dockerfile_classification_survives_a_non_launch_refusal() {
        let world = World::new();
        let _env = env_guard(&world.home);
        let source = world.write_source("conf/agent-vm.toml", SOURCE);
        world.write_project_config(&project_with_source(&source, true));
        std::fs::write(world.checkout.join("Dockerfile"), "FROM scratch\n").unwrap();
        let counters = Counters::new();
        let resolved = assert_resolved(
            resolve_real(&world, &["agent-vm", "doctor"], &counters, None).unwrap(),
        );
        assert_eq!(counters.loads.get(), 1);
        assert_eq!(counters.detects.get(), 0);
        let Dispatch::PreRuntime(PreRuntimeDispatch::Doctor { config }) = resolved.into_dispatch()
        else {
            panic!("doctor carries state");
        };
        let crate::config::ConfigState::LoadFailed { failure, .. } = config else {
            panic!("pending source failed the load");
        };
        assert!(
            failure
                .slot()
                .is_some_and(crate::config::DeclaredSlot::declares_dockerfile),
            "the Dockerfile classification survives"
        );
    }

    #[test]
    fn qualified_alias_prompts_only_while_its_source_is_pending() {
        let world = World::new();
        let _env = env_guard(&world.home);
        let source = world.write_source(
            "conf/agent-vm.toml",
            "[[tools]]\nname = \"extra\"\ncommand = \"true\"\n",
        );
        world.write_project_config(&format!(
            "[[sources]]\nname = \"repo\"\npath = {source:?}\n"
        ));
        let counters = Counters::new();
        let terminal = launch_terminal(&counters, &[Answer::Approve]);
        let resolved = assert_resolved(
            resolve_real(
                &world,
                &["agent-vm", "repo:extra"],
                &counters,
                Some(terminal),
            )
            .unwrap(),
        );
        assert_eq!(counters.loads.get(), 2);
        assert_eq!(counters.detects.get(), 1);
        assert_eq!(counters.reads.get(), 1);
        assert!(matches!(
            resolved.dispatch(),
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { .. })
        ));

        // Once the source alias is approved, its qualified verb loads once and
        // never probes the terminal or prompts.
        let counters = Counters::new();
        let terminal = launch_terminal(&counters, &[Answer::Approve]);
        let resolved = assert_resolved(
            resolve_real(
                &world,
                &["agent-vm", "repo:extra"],
                &counters,
                Some(terminal),
            )
            .unwrap(),
        );
        assert_eq!(counters.loads.get(), 1);
        assert_eq!(counters.detects.get(), 0);
        assert_eq!(counters.reads.get(), 0);
        assert!(matches!(
            resolved.dispatch(),
            Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { .. })
        ));
    }
    fn hook_world() -> World {
        let world = World::new();
        world.write_user_config("[[tools]]\nname = \"other\"\ncommand = \"true\"\n");
        world.write_project_config(
            "runtime_hook = true\n\
             [[tools]]\nname = \"lint\"\ncommand = \"true\"\n",
        );
        std::fs::write(
            world.checkout.join(".agent-vm.runtime.sh"),
            "export HOOK_V=approved\n",
        )
        .unwrap();
        world
    }

    #[test]
    fn pending_runtime_hook_prompts_for_bare_and_qualified_verbs_once() {
        for tokens in [vec!["agent-vm", "lint"], vec!["agent-vm", "home:other"]] {
            let world = hook_world();
            let _env = env_guard(&world.home);
            let counters = Counters::new();
            let terminal = launch_terminal(&counters, &[Answer::Approve]);
            let resolved =
                assert_resolved(resolve_real(&world, &tokens, &counters, Some(terminal)).unwrap());
            assert_eq!(counters.loads.get(), 2, "{tokens:?}: initial + reload");
            assert_eq!(counters.detects.get(), 1, "{tokens:?}");
            assert_eq!(counters.reads.get(), 1, "{tokens:?}");
            let Dispatch::AsyncRuntime(AsyncRuntimeDispatch::Launch { report, .. }) =
                resolved.dispatch()
            else {
                panic!("{tokens:?} must dispatch as a launch");
            };
            let hook = report
                .runtime_hook()
                .expect("the approved hook is on the report");
            assert_eq!(hook.script().as_str(), "export HOOK_V=approved\n");
            assert!(hook.pin().active());
            assert!(crate::pins_cmd::ActiveUpdates::of(report).is_none());
            let store = world.project_config_path().parent().unwrap().to_path_buf();
            let names: Vec<String> = std::fs::read_dir(store)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert!(
                names.iter().any(|name| name.starts_with("pin-")),
                "{tokens:?}: approval stores a reviewed snapshot: {names:?}"
            );
        }
    }

    #[test]
    fn pending_runtime_hook_decline_eof_and_no_terminal_fail_closed() {
        for tokens in [vec!["agent-vm", "lint"], vec!["agent-vm", "home:other"]] {
            for (case, terminal) in [
                ("decline", Some(vec![Answer::Decline])),
                ("eof", Some(Vec::new())),
                ("no-terminal", None),
            ] {
                let world = hook_world();
                let _env = env_guard(&world.home);
                let counters = Counters::new();
                let terminal = terminal.map(|answers| ScriptedTerminal {
                    counters: Rc::clone(&counters),
                    answers: Rc::new(RefCell::new(answers.into_iter().collect())),
                    enabled: true,
                });
                let error = expect_err(resolve_real(&world, &tokens, &counters, terminal));
                let text = format!("{error:#}");
                match case {
                    "decline" => assert!(
                        text.contains("the pinned source change was not approved"),
                        "{tokens:?} {case}: {text}"
                    ),
                    "eof" => assert!(
                        text.contains("no answer was read (end of input)"),
                        "{tokens:?} {case}: {text}"
                    ),
                    _ => assert!(
                        text.contains("project runtime hook :runtime-hook"),
                        "{tokens:?} {case}: {text}"
                    ),
                }
                assert_eq!(counters.loads.get(), 1, "{tokens:?} {case}");
                assert_eq!(counters.detects.get(), 1, "{tokens:?} {case}");
                assert_eq!(
                    counters.reads.get(),
                    usize::from(case != "no-terminal"),
                    "{tokens:?} {case}"
                );
                let store = world.project_config_path().parent().unwrap().to_path_buf();
                assert!(
                    !store.join(crate::config_pins::PINS_FILE).exists(),
                    "{tokens:?} {case}: no pin manifest is created"
                );
            }
        }
    }
}
