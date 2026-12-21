//! `bin/agent-vm-ccusage` resolves the state root in shell, so it has to apply
//! the launcher's rules itself (#437, ADR-0050): absolute `$HOME`, a refused
//! relative `AGENT_VM_STATE_DIR`, an ignored relative or empty `XDG_STATE_HOME`
//! with a one-line notice. No VM and no network: `ccusage`, `npx`, and `npm` are
//! stubs on an isolated `PATH`. The `ccusage` stub reports the pinned version
//! (or NUL-containing malformed output when requested) and records
//! NUL-separated argv/`CLAUDE_CONFIG_DIR` records, so the tests can see both the
//! version probe and the report invocation. The `npx` and `npm` stubs fail and
//! record markers so any forbidden invocation is caught.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CCUSAGE_STUB: &str = r#"#!/bin/sh
if [ -n "${CCUSAGE_STUB_LOG:-}" ]; then
  {
    printf 'invocation\000'
    printf 'cfg\000%s\000' "${CLAUDE_CONFIG_DIR-}"
    for arg in "$@"; do
      printf 'arg\000%s\000' "$arg"
    done
    printf 'end\000'
  } >> "$CCUSAGE_STUB_LOG"
fi
if [ "${1:-}" = "--version" ]; then
  if [ -n "${CCUSAGE_STUB_VERSION_NUL:-}" ]; then
    printf '%s\000\n' "${CCUSAGE_STUB_VERSION:-ccusage 20.1.4}"
  else
    printf '%s\n' "${CCUSAGE_STUB_VERSION:-ccusage 20.1.4}"
  fi
  exit "${CCUSAGE_STUB_VERSION_EXIT:-0}"
fi
printf 'ccusage-ran\n'
"#;

const NPX_STUB: &str = r#"#!/bin/sh
printf 'npx\n' >> "${CCUSAGE_FORBIDDEN_LOG:?}"
printf 'npx-ran\n'
exit 97
"#;

const NPM_STUB: &str = r#"#!/bin/sh
printf 'npm\n' >> "${CCUSAGE_FORBIDDEN_LOG:?}"
printf 'npm-ran\n'
exit 97
"#;

struct Fixture {
    root: tempfile::TempDir,
    home: PathBuf,
    bin: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::with_home_name("home")
    }

    /// [`new`] with a distinct `$HOME` directory name, so tests can cover paths
    /// containing spaces or other legal non-comma characters.
    fn with_home_name(name: &str) -> Self {
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let home = root.path().join(name);
        std::fs::create_dir_all(&home).unwrap();
        let bin = root.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        write_stub(&bin.join("ccusage"), CCUSAGE_STUB);
        write_stub(&bin.join("npx"), NPX_STUB);
        write_stub(&bin.join("npm"), NPM_STUB);
        Self { root, home, bin }
    }

    /// The wrapper with an isolated environment: absolute `HOME`, the stub
    /// tools first on `PATH`, and the fixture as cwd. A test overrides only the
    /// variables it is about.
    fn command(&self) -> Command {
        self.command_with("bash")
    }

    /// [`command`] under a named shell, so macOS's `/bin/bash` (3.2) can be
    /// exercised next to whatever `bash` `PATH` finds.
    fn command_with(&self, shell: &str) -> Command {
        let mut cmd = Command::new(shell);
        cmd.env_clear()
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../bin/agent-vm-ccusage")
                    .canonicalize()
                    .unwrap(),
            )
            .env("PATH", format!("{}:/usr/bin:/bin", self.bin.display()))
            .env("HOME", &self.home)
            .env("CCUSAGE_STUB_LOG", self.ccusage_log())
            .env("CCUSAGE_FORBIDDEN_LOG", self.forbidden_log())
            .current_dir(self.root.path());
        cmd
    }

    fn ccusage_log(&self) -> PathBuf {
        self.root.path().join("ccusage.log")
    }

    fn forbidden_log(&self) -> PathBuf {
        self.root.path().join("forbidden.log")
    }

    fn run(&self, mut cmd: Command) -> Output {
        let _ = std::fs::remove_file(self.ccusage_log());
        let _ = std::fs::remove_file(self.forbidden_log());
        let out = cmd.output().expect("bash must be on PATH for this test");
        let forbidden = std::fs::read_to_string(self.forbidden_log()).unwrap_or_default();
        assert!(
            forbidden.is_empty(),
            "forbidden tool ran: {forbidden:?}\n{out:?}"
        );
        out
    }

    fn invocations(&self) -> Vec<Invocation> {
        match std::fs::read(self.ccusage_log()) {
            Ok(bytes) => parse_invocations(&bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(err) => panic!("reading ccusage log: {err}"),
        }
    }

    fn report_invocation(&self, out: &Output) -> Invocation {
        self.invocations()
            .into_iter()
            .find(|inv| !(inv.args.len() == 1 && inv.args[0] == "--version"))
            .unwrap_or_else(|| {
                panic!(
                    "ccusage report never ran:\nstdout: {}\nstderr: {}",
                    stdout_of(out),
                    stderr_of(out)
                )
            })
    }

    fn report_args(&self, out: &Output) -> Vec<String> {
        self.report_invocation(out).args
    }

    /// The state root a project's history would live in, with a `claude`
    /// directory the wrapper's `find` has to pick out. Returns the narrowed
    /// `projects` directory the wrapper passes to `ccusage`.
    fn seed_history(&self, state_root: &Path, project: &str) -> PathBuf {
        let projects = state_root.join(project).join("claude").join("projects");
        std::fs::create_dir_all(&projects).unwrap();
        projects
    }

    fn home_default_root(&self) -> PathBuf {
        self.home.join(".local/state/agent-vm")
    }

    fn empty_path_dir(&self) -> PathBuf {
        let dir = self.root.path().join("empty-path");
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The per-project histories the wrapper added, without the two host
    /// histories it always searches (`$HOME/.claude/projects`,
    /// `$HOME/.config/claude/projects`).
    fn state_paths(&self, out: &Output) -> Vec<PathBuf> {
        let host = [
            self.home.join(".claude/projects"),
            self.home.join(".config/claude/projects"),
        ];
        self.report_invocation(out)
            .cfg
            .into_iter()
            .filter(|path| !host.contains(path))
            .collect()
    }
}

fn write_stub(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Invocation {
    cfg: Vec<PathBuf>,
    args: Vec<String>,
}

fn parse_invocations(bytes: &[u8]) -> Vec<Invocation> {
    let mut invocations = Vec::new();
    let mut current: Option<Invocation> = None;
    let mut fields = bytes.split(|&byte| byte == 0);
    while let Some(token) = fields.next() {
        match token {
            b"" => {}
            b"invocation" => {
                assert!(current.is_none(), "nested invocation record");
                current = Some(Invocation {
                    cfg: Vec::new(),
                    args: Vec::new(),
                });
            }
            b"cfg" => {
                let value = fields.next().expect("cfg value");
                let cfg = String::from_utf8(value.to_vec()).expect("utf8 cfg");
                current.as_mut().expect("cfg outside invocation").cfg =
                    cfg.split(',').map(PathBuf::from).collect();
            }
            b"arg" => {
                let value = fields.next().expect("arg value");
                let arg = String::from_utf8(value.to_vec()).expect("utf8 arg");
                current
                    .as_mut()
                    .expect("arg outside invocation")
                    .args
                    .push(arg);
            }
            b"end" => {
                invocations.push(current.take().expect("end outside invocation"));
            }
            other => panic!(
                "unexpected token in ccusage log: {:?}",
                String::from_utf8_lossy(other)
            ),
        }
    }
    assert!(current.is_none(), "unterminated invocation record");
    invocations
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The launcher treats agent-vm's own override as configuration, not a hint: a
/// relative value is an error naming the value and the remedy, and the wrapper
/// must not run `ccusage` against some guessed root instead.
#[test]
fn a_relative_state_dir_is_refused_with_the_remedy() {
    let h = Fixture::new();
    let mut cmd = h.command();
    cmd.env("AGENT_VM_STATE_DIR", "rel-state");
    let out = h.run(cmd);

    assert_eq!(out.status.code(), Some(2), "not a refusal");
    let stderr = stderr_of(&out);
    assert!(stderr.contains("AGENT_VM_STATE_DIR"), "{stderr}");
    assert!(stderr.contains("rel-state"), "{stderr}");
    assert!(stderr.contains("not an absolute path"), "{stderr}");
    assert!(stderr.contains("unset it"), "no remedy named: {stderr}");
    assert!(
        !stdout_of(&out).contains("ccusage-ran"),
        "ccusage ran: {out:?}"
    );
    assert!(
        h.invocations().is_empty(),
        "ccusage was invoked: {:?}",
        h.invocations()
    );
}

/// Set-but-empty is a refused value, not an unset variable — the launcher
/// refuses it too, so the wrapper must not fall through to the default.
#[test]
fn an_empty_state_dir_is_refused() {
    let h = Fixture::new();
    let mut cmd = h.command();
    cmd.env("AGENT_VM_STATE_DIR", "");
    let out = h.run(cmd);

    assert_eq!(out.status.code(), Some(2), "not a refusal");
    let stderr = stderr_of(&out);
    assert!(stderr.contains("AGENT_VM_STATE_DIR"), "{stderr}");
    assert!(
        stderr.contains("''"),
        "the empty value is not named: {stderr}"
    );
    assert!(
        !stdout_of(&out).contains("ccusage-ran"),
        "ccusage ran: {out:?}"
    );
    assert!(
        h.invocations().is_empty(),
        "ccusage was invoked: {:?}",
        h.invocations()
    );
}

/// The XDG spec says to ignore an invalid value, so relative and set-but-empty
/// are not errors — but ignoring them changes the root, so one notice names the
/// value and the root used, and the histories searched are the fallback's.
#[test]
fn an_unusable_xdg_state_home_is_ignored_and_the_fallback_is_used() {
    for value in ["rel-xdg", ""] {
        let h = Fixture::new();
        let claude = h.seed_history(&h.home_default_root(), "home-default");
        let mut cmd = h.command();
        cmd.env("XDG_STATE_HOME", value);
        let out = h.run(cmd);

        assert!(
            out.status.success(),
            "not a fallback for {value:?}: {out:?}"
        );
        let stderr = stderr_of(&out);
        assert_eq!(
            stderr.lines().count(),
            1,
            "not one line for {value:?}: {stderr:?}"
        );
        assert!(stderr.contains("ignoring XDG_STATE_HOME"), "{stderr}");
        let fallback = h.home_default_root();
        assert!(
            stderr.contains(&fallback.display().to_string()),
            "the notice does not name the root it used instead: {stderr:?}"
        );
        assert_eq!(
            h.state_paths(&out),
            vec![claude],
            "the fallback root's history is not the one searched"
        );
    }
}

/// A value from the environment is not a chosen string: a newline or an ESC in
/// it must not end the notice's line, add bytes a terminal acts on, or move the
/// terminal.
#[test]
fn a_control_byte_cannot_forge_a_line() {
    let h = Fixture::new();
    for value in ["rel\nFORGED-LINE", "rel\u{1b}[31mFORGED"] {
        let mut cmd = h.command();
        cmd.env("XDG_STATE_HOME", value);
        let out = h.run(cmd);

        assert!(out.status.success(), "{out:?}");
        assert!(
            stdout_of(&out).contains("ccusage-ran"),
            "ccusage did not run: {out:?}"
        );
        let stderr = stderr_of(&out);
        assert_eq!(stderr.lines().count(), 1, "not one line: {stderr:?}");
        assert_eq!(
            stderr.matches('\n').count(),
            1,
            "more than the terminating newline: {stderr:?}"
        );
        assert!(
            !stderr.contains('\u{1b}'),
            "a raw ESC reached the terminal: {stderr:?}"
        );
        assert!(
            stderr.contains("FORGED"),
            "the value is not shown: {stderr:?}"
        );
    }
}

/// `$HOME` is the base every fallback is built from, so it gets the launcher's
/// discipline instead of silently producing a cwd-relative root.
#[test]
fn an_unusable_home_is_refused() {
    let h = Fixture::new();
    for (home, expected) in [
        (Some("rel-home"), "is not an absolute path"),
        (Some(""), "is set but empty"),
        (None, "is not set"),
    ] {
        let mut cmd = h.command();
        match home {
            Some(value) => {
                cmd.env("HOME", value);
            }
            None => {
                cmd.env_remove("HOME");
            }
        }
        let out = h.run(cmd);

        assert_eq!(out.status.code(), Some(2), "not a refusal for {home:?}");
        let stderr = stderr_of(&out);
        assert!(stderr.contains("HOME"), "{stderr}");
        assert!(stderr.contains(expected), "{home:?}: {stderr}");
        assert!(
            !stdout_of(&out).contains("ccusage-ran"),
            "ccusage ran: {out:?}"
        );
        assert!(
            h.invocations().is_empty(),
            "ccusage was invoked for {home:?}: {:?}",
            h.invocations()
        );
    }
}

/// An accepted override is used verbatim (`/agent-vm` appended for
/// `XDG_STATE_HOME`), not merely tolerated: only the selected root's history is
/// searched, the other roots' histories are not, and nothing is announced.
#[test]
fn an_absolute_override_selects_its_own_root_without_a_notice() {
    let h = Fixture::new();
    let override_root = h.root.path().join("state");
    let xdg_root = h.root.path().join("xdg");
    let from_override = h.seed_history(&override_root, "override-project");
    let from_xdg = h.seed_history(&xdg_root.join("agent-vm"), "xdg-project");
    let from_home = h.seed_history(&h.home_default_root(), "home-project");

    let mut cmd = h.command();
    cmd.env("AGENT_VM_STATE_DIR", &override_root);
    let out = h.run(cmd);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(stderr_of(&out), "", "unexpected notice");
    assert_eq!(h.state_paths(&out), vec![from_override.clone()]);

    let mut cmd = h.command();
    cmd.env("XDG_STATE_HOME", &xdg_root);
    let out = h.run(cmd);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(stderr_of(&out), "", "unexpected notice");
    assert_eq!(h.state_paths(&out), vec![from_xdg]);

    let mut cmd = h.command();
    cmd.env("AGENT_VM_STATE_DIR", &override_root);
    cmd.env("XDG_STATE_HOME", "ignored-because-the-override-wins");
    let out = h.run(cmd);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(stderr_of(&out), "", "the unused XDG value was announced");
    let searched = h.state_paths(&out);
    assert_eq!(searched, vec![from_override]);
    assert!(
        !searched.contains(&from_home),
        "the HOME default was searched under an override"
    );
}

/// The comma-skip warning is the wrapper's other measured path: it must stay one
/// line too, since the directory name comes from the filesystem.
#[test]
fn a_skipped_comma_path_cannot_forge_a_line() {
    let h = Fixture::new();
    let override_root = h.root.path().join("state");
    h.seed_history(&override_root, "hash,co\nmma");
    let selected = h.seed_history(&override_root, "kept");

    let mut cmd = h.command();
    cmd.env("AGENT_VM_STATE_DIR", &override_root);
    let out = h.run(cmd);

    assert!(out.status.success(), "{out:?}");
    let stderr = stderr_of(&out);
    assert!(stderr.contains("skipping"), "no warning: {stderr:?}");
    assert_eq!(stderr.lines().count(), 1, "not one line: {stderr:?}");
    assert_eq!(
        stderr.matches('\n').count(),
        1,
        "more than the terminating newline: {stderr:?}"
    );
    assert_eq!(h.state_paths(&out), vec![selected]);
}

/// macOS still ships Bash 3.2 at `/bin/bash`, older than the `bash` a developer
/// is likely to have first on `PATH`; the wrapper's rules must hold there too.
#[test]
fn the_rules_hold_under_the_system_bash() {
    let system_bash = Path::new("/bin/bash");
    if !system_bash.exists() {
        eprintln!("SKIPPED: /bin/bash is not present");
        return;
    }
    let h = Fixture::new();
    let claude = h.seed_history(&h.home_default_root(), "home-default");
    let mut cmd = h.command_with(system_bash.to_str().unwrap());
    cmd.env("XDG_STATE_HOME", "rel\nFORGED-LINE");
    let out = h.run(cmd);

    assert!(out.status.success(), "{out:?}");
    let stderr = stderr_of(&out);
    assert_eq!(stderr.lines().count(), 1, "not one line: {stderr:?}");
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
    assert_eq!(h.state_paths(&out), vec![claude]);
}

/// The pinned contract must hold on macOS's system Bash 3.2 too: NUL probe
/// output is refused, and arguments plus accepted paths with spaces/newlines
/// survive intact.
#[test]
fn the_pinned_contract_holds_under_the_system_bash() {
    let system_bash = Path::new("/bin/bash");
    if !system_bash.exists() {
        eprintln!("SKIPPED: /bin/bash is not present");
        return;
    }

    let h = Fixture::with_home_name("home with spaces");
    let sandbox = h.seed_history(&h.home_default_root(), "sandbox\nline");
    let args = vec![
        "daily",
        "",
        "two words",
        "semi;colon|pipe$(echo x)`tick`",
        "*",
    ];
    let mut cmd = h.command_with(system_bash.to_str().unwrap());
    cmd.args(&args);
    let out = h.run(cmd);

    assert!(out.status.success(), "{out:?}");
    assert_eq!(stderr_of(&out), "", "unexpected stderr");
    let invocations = h.invocations();
    assert_eq!(
        invocations.len(),
        2,
        "expected probe and report: {invocations:?}"
    );
    assert_eq!(invocations[0].args, vec!["--version"]);
    assert_eq!(
        invocations[1].args,
        args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>()
    );
    let expected = vec![
        h.home.join(".claude/projects"),
        h.home.join(".config/claude/projects"),
        sandbox,
    ];
    for invocation in &invocations {
        assert_eq!(invocation.cfg, expected, "unexpected config entries");
    }

    let h = Fixture::new();
    let mut cmd = h.command_with(system_bash.to_str().unwrap());
    cmd.env("CCUSAGE_STUB_VERSION_NUL", "1");
    let out = h.run(cmd);

    assert_eq!(out.status.code(), Some(2), "not a refusal: {out:?}");
    assert!(
        !stdout_of(&out).contains("ccusage-ran"),
        "ccusage ran: {out:?}"
    );
    let stderr = stderr_of(&out);
    assert_eq!(stderr.lines().count(), 1, "not one line: {stderr:?}");
    assert!(
        stderr.contains("version output contained NUL bytes"),
        "{stderr}"
    );
    let invocations = h.invocations();
    assert_eq!(
        invocations.len(),
        1,
        "expected only the probe: {invocations:?}"
    );
    assert_eq!(invocations[0].args, vec!["--version"]);
}

#[test]
fn the_pinned_local_ccusage_runs_with_forwarded_arguments() {
    let h = Fixture::new();
    let mut cmd = h.command();
    cmd.args(["claude", "daily", "--json"]);
    let out = h.run(cmd);

    assert!(out.status.success(), "{out:?}");
    assert_eq!(stderr_of(&out), "", "unexpected stderr");
    let stdout = stdout_of(&out);
    assert!(
        stdout.contains("ccusage-ran"),
        "ccusage did not run: {out:?}"
    );
    assert!(!stdout.contains("npx-ran"), "npx ran: {stdout}");
    assert!(!stdout.contains("npm-ran"), "npm ran: {stdout}");

    let invocations = h.invocations();
    assert_eq!(
        invocations.len(),
        2,
        "expected probe and report: {invocations:?}"
    );
    assert_eq!(invocations[0].args, vec!["--version"]);
    assert_eq!(invocations[1].args, vec!["claude", "daily", "--json"]);
}

#[test]
fn all_arguments_are_forwarded_verbatim() {
    let h = Fixture::new();
    let args = vec![
        "daily",
        "",
        "two words",
        "semi;colon|pipe$(echo x)`tick`",
        "*",
    ];
    let mut cmd = h.command();
    cmd.args(&args);
    let out = h.run(cmd);

    assert!(out.status.success(), "{out:?}");
    assert_eq!(h.report_args(&out), args);

    let cmd = h.command();
    let out = h.run(cmd);
    assert!(out.status.success(), "{out:?}");
    assert!(
        h.report_args(&out).is_empty(),
        "no-argument invocation gained arguments: {:?}",
        h.report_args(&out)
    );
}

#[test]
fn every_ccusage_invocation_receives_only_projects_directories() {
    let h = Fixture::new();
    std::fs::create_dir_all(h.home.join(".claude")).unwrap();
    std::fs::write(h.home.join(".claude/.credentials.json"), "{}").unwrap();
    let sandbox_projects = h.seed_history(&h.home_default_root(), "abc123");
    let sandbox_claude = sandbox_projects.parent().unwrap().to_path_buf();

    let broad_extra = h.root.path().join("broad-extra");
    let inherited = format!(
        "{},{},{}",
        h.home.join(".claude").display(),
        h.home.join(".config/claude").display(),
        broad_extra.display()
    );
    let mut cmd = h.command();
    cmd.env("CLAUDE_CONFIG_DIR", &inherited);
    let out = h.run(cmd);

    assert!(out.status.success(), "{out:?}");
    assert_eq!(stderr_of(&out), "", "unexpected stderr");

    let invocations = h.invocations();
    assert_eq!(
        invocations.len(),
        2,
        "expected probe and report: {invocations:?}"
    );
    assert_eq!(invocations[0].args, vec!["--version"]);
    assert!(
        invocations[1].args.is_empty(),
        "default invocation gained arguments"
    );

    let expected = vec![
        h.home.join(".claude/projects"),
        h.home.join(".config/claude/projects"),
        sandbox_projects.clone(),
    ];
    let forbidden = [
        h.home.join(".claude"),
        h.home.join(".config/claude"),
        sandbox_claude,
        h.home.join(".claude/.credentials.json"),
        h.root.path().join("broad-extra"),
    ];
    for invocation in &invocations {
        assert_eq!(invocation.cfg, expected, "unexpected config entries");
        for entry in &invocation.cfg {
            assert!(
                !forbidden.contains(entry),
                "broad config entry leaked: {}",
                entry.display()
            );
        }
    }
}

/// Accepted paths can contain spaces and newlines as long as they contain no
/// comma; whole entries must survive for both the probe and the report with no
/// skip warning.
#[test]
fn paths_with_spaces_and_newlines_are_passed_as_whole_entries() {
    let h = Fixture::with_home_name("home with spaces");
    let sandbox_projects =
        h.seed_history(&h.home_default_root(), "sandbox with spaces\nand newline");
    assert!(
        !sandbox_projects.display().to_string().contains(','),
        "test fixture unexpectedly contains a comma"
    );

    let mut cmd = h.command();
    cmd.args(["claude", "daily"]);
    let out = h.run(cmd);

    assert!(out.status.success(), "{out:?}");
    assert_eq!(stderr_of(&out), "", "a path was skipped or warned about");

    let invocations = h.invocations();
    assert_eq!(
        invocations.len(),
        2,
        "expected probe and report: {invocations:?}"
    );
    assert_eq!(invocations[0].args, vec!["--version"]);
    assert_eq!(invocations[1].args, vec!["claude", "daily"]);

    let expected = vec![
        h.home.join(".claude/projects"),
        h.home.join(".config/claude/projects"),
        sandbox_projects,
    ];
    for invocation in &invocations {
        assert_eq!(
            invocation.cfg, expected,
            "unexpected config entries for {:?}",
            invocation.args
        );
    }
}

#[test]
fn a_comma_in_home_is_refused_before_ccusage_runs() {
    let h = Fixture::new();
    let comma_home = h.root.path().join("home,comma");
    let mut cmd = h.command();
    cmd.env("HOME", &comma_home);
    let out = h.run(cmd);

    assert_eq!(out.status.code(), Some(2), "not a refusal");
    assert!(stdout_of(&out).is_empty(), "stdout not empty: {out:?}");
    let stderr = stderr_of(&out);
    assert_eq!(stderr.lines().count(), 1, "not one line: {stderr:?}");
    assert!(stderr.contains("comma"), "{stderr}");
    assert!(stderr.contains("CLAUDE_CONFIG_DIR"), "{stderr}");
    let rendered_home = comma_home.display().to_string().replace(',', "\\,");
    assert!(
        stderr.contains(&rendered_home),
        "rendered HOME not named: {stderr}"
    );
    assert!(
        h.invocations().is_empty(),
        "ccusage was invoked: {:?}",
        h.invocations()
    );
}

#[test]
fn a_missing_ccusage_is_refused_with_the_install_command() {
    let h = Fixture::new();
    let empty_path = h.empty_path_dir();
    let mut cmd = h.command_with("/bin/bash");
    cmd.env("PATH", &empty_path);
    cmd.env("AGENT_VM_STATE_DIR", h.root.path().join("absent-state"));
    let out = h.run(cmd);

    assert_eq!(out.status.code(), Some(2), "not a refusal: {out:?}");
    let stderr = stderr_of(&out);
    assert!(stderr.contains("ccusage is not installed"), "{stderr}");
    assert!(stderr.contains("npm install -g ccusage@20.1.4"), "{stderr}");
    assert!(
        !stdout_of(&out).contains("ccusage-ran"),
        "ccusage ran: {out:?}"
    );
    assert!(
        h.invocations().is_empty(),
        "ccusage was invoked: {:?}",
        h.invocations()
    );
}

#[test]
fn a_version_mismatch_is_refused_with_the_install_command() {
    let h = Fixture::new();
    let mut cmd = h.command();
    cmd.env("CCUSAGE_STUB_VERSION", "ccusage 19.9.9");
    let out = h.run(cmd);

    assert_eq!(out.status.code(), Some(2), "not a refusal: {out:?}");
    let stderr = stderr_of(&out);
    assert!(
        stderr.contains("does not report 'ccusage 20.1.4'"),
        "{stderr}"
    );
    assert!(stderr.contains("npm install -g ccusage@20.1.4"), "{stderr}");
    assert!(
        !stdout_of(&out).contains("ccusage-ran"),
        "ccusage ran: {out:?}"
    );
    let invocations = h.invocations();
    assert_eq!(
        invocations.len(),
        1,
        "expected only the probe: {invocations:?}"
    );
    assert_eq!(invocations[0].args, vec!["--version"]);

    let mut cmd = h.command();
    cmd.env("CCUSAGE_STUB_VERSION", "ccusage 20.1.4\nFORGED");
    let out = h.run(cmd);

    assert_eq!(out.status.code(), Some(2), "not a refusal: {out:?}");
    let stderr = stderr_of(&out);
    assert_eq!(stderr.lines().count(), 1, "not one line: {stderr:?}");
    assert!(
        !stderr.contains("FORGED"),
        "measured output was echoed: {stderr}"
    );
    assert!(
        stderr.contains("does not report 'ccusage 20.1.4'"),
        "{stderr}"
    );
    assert!(
        !stdout_of(&out).contains("ccusage-ran"),
        "ccusage ran: {out:?}"
    );
    let invocations = h.invocations();
    assert_eq!(
        invocations.len(),
        1,
        "expected only the probe: {invocations:?}"
    );
    assert_eq!(invocations[0].args, vec!["--version"]);
}

/// Command substitution drops NUL bytes, so `ccusage 20.1.4\0\n` used to look
/// like a matching version. The probe must reject NUL-containing output before
/// the report runs and must not echo the measured bytes.
#[test]
fn a_nul_containing_version_is_refused_without_echoing_it() {
    let h = Fixture::new();
    let mut cmd = h.command();
    cmd.env("CCUSAGE_STUB_VERSION_NUL", "1");
    let out = h.run(cmd);

    assert_eq!(out.status.code(), Some(2), "not a refusal: {out:?}");
    assert!(
        !stdout_of(&out).contains("ccusage-ran"),
        "ccusage ran: {out:?}"
    );
    let stderr = stderr_of(&out);
    assert_eq!(stderr.lines().count(), 1, "not one line: {stderr:?}");
    assert_eq!(
        stderr,
        "agent-vm-ccusage: installed ccusage does not report 'ccusage 20.1.4' (version output contained NUL bytes); install it with: npm install -g ccusage@20.1.4\n",
        "measured output was echoed or message changed: {stderr:?}"
    );
    let invocations = h.invocations();
    assert_eq!(
        invocations.len(),
        1,
        "expected only the probe: {invocations:?}"
    );
    assert_eq!(invocations[0].args, vec!["--version"]);
}

#[test]
fn a_failing_version_probe_is_refused_with_the_install_command() {
    let h = Fixture::new();
    let mut cmd = h.command();
    cmd.env("CCUSAGE_STUB_VERSION_EXIT", "1");
    let out = h.run(cmd);

    assert_eq!(out.status.code(), Some(2), "not a refusal: {out:?}");
    let stderr = stderr_of(&out);
    assert!(stderr.contains("ccusage --version failed"), "{stderr}");
    assert!(stderr.contains("npm install -g ccusage@20.1.4"), "{stderr}");
    assert!(
        !stdout_of(&out).contains("ccusage-ran"),
        "ccusage ran: {out:?}"
    );
    let invocations = h.invocations();
    assert_eq!(
        invocations.len(),
        1,
        "expected only the probe: {invocations:?}"
    );
    assert_eq!(invocations[0].args, vec!["--version"]);
}
