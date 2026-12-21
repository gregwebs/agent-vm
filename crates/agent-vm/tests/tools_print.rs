//! Black-box tests for `agent-vm tools print` (#510).
//!
//! Why black-box: the claims are about the *compiled executable* — that the output
//! is the binary's own catalog rather than any config file's, and that the verb needs
//! no msb, no state directory and no runtime. A unit test of the renderer cannot
//! observe dispatch order or the process environment, so every run below also
//! asserts that the decoy `msb` never ran and the state directory was never created.

use std::{
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

mod support;

use support::run_with_timeout;

fn agent_vm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-vm"))
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn assert_success(out: &Output) {
    assert!(
        out.status.success(),
        "agent-vm failed ({}): {}",
        out.status,
        stderr_of(out)
    );
    assert_eq!(stderr_of(out), "", "a successful print says nothing");
}

/// One isolated `$HOME`, project cwd and state dir, plus the decoy msb and the
/// empty `PATH` that would expose either of them being used.
struct Harness {
    _base: tempfile::TempDir,
    project: tempfile::TempDir,
    home: PathBuf,
    state: PathBuf,
    msb_ran: PathBuf,
    decoy_msb: PathBuf,
    empty_path: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        let home = base.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let empty_path = base.path().join("empty-path");
        std::fs::create_dir(&empty_path).unwrap();
        // Deliberately *not* created: the assertion is that no run creates it.
        let state = base.path().join("state");
        let msb_ran = base.path().join("msb-ran");
        let decoy_msb = base.path().join("msb");
        // The shell's own redirection, not `touch`: `PATH` below is empty, so an
        // external command would fail and the marker would never appear — and an
        // oracle that cannot fire passes whatever the binary does.
        std::fs::write(&decoy_msb, "#!/bin/sh\n: > \"$MSB_DECOY_MARKER\"\nexit 1\n").unwrap();
        std::fs::set_permissions(&decoy_msb, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            _base: base,
            project: support::project_tempdir(),
            home,
            state,
            msb_ran,
            decoy_msb,
            empty_path,
        }
    }

    /// The environment every run gets, for `program`. Shared with the decoy self-test so
    /// that self-test cannot pass under wiring the real runs never receive.
    fn command_for(&self, program: &Path) -> Command {
        let mut cmd = Command::new(program);
        cmd.env_clear()
            // An empty PATH: nothing this verb legitimately does can spawn a
            // program, and the decoy msb below is reached only through MSB_PATH.
            .env("PATH", &self.empty_path)
            .env("HOME", &self.home)
            .env("AGENT_VM_STATE_DIR", &self.state)
            .env("MSB_PATH", &self.decoy_msb)
            .env("MSB_DECOY_MARKER", &self.msb_ran)
            .env("COLUMNS", "100")
            .current_dir(self.project.path());
        cmd
    }

    fn command(&self) -> Command {
        self.command_for(&agent_vm_bin())
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut cmd = self.command();
        cmd.args(args);
        let out = run_with_timeout(cmd, Duration::from_secs(30));
        self.assert_needed_nothing(out)
    }

    fn run_without_home(&self, args: &[&str]) -> Output {
        let mut cmd = self.command();
        cmd.env_remove("HOME").args(args);
        let out = run_with_timeout(cmd, Duration::from_secs(30));
        self.assert_needed_nothing(out)
    }

    /// A6 for every case: the MSB prologue and state creation are both observable
    /// side effects, and this verb must reach neither.
    fn assert_needed_nothing(&self, out: Output) -> Output {
        assert!(
            !self.msb_ran.exists(),
            "`tools print` entered the MSB prologue: {}",
            stderr_of(&out)
        );
        assert!(
            !self.state.exists(),
            "`tools print` created the state directory: {}",
            stderr_of(&out)
        );
        out
    }

    fn user_config(&self) -> PathBuf {
        self.home.join(".config/agent-vm/config.toml")
    }

    fn write_user_config(&self, text: &str) {
        write(&self.user_config(), text);
    }

    fn write_project_config(&self, text: &str) {
        write(
            &support::project_config_path(&self.home, self.project.path()),
            text,
        );
    }
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// The tool names a printed document declares. The no-argument starter also
/// carries the `default_tools` header (#749); a named subset is blocks only.
fn printed_names(document: &str) -> Vec<String> {
    let parsed: toml::Table = toml::from_str(document).expect("the output is TOML");
    let mut keys: Vec<&str> = parsed.keys().map(String::as_str).collect();
    keys.retain(|key| *key != "default_tools");
    assert_eq!(keys, ["tools"], "only tool declarations and the header");
    declared_names(&parsed)
}

/// The tool names a config declares, in file order.
/// `-h`'s `Commands:` block as `(verb, description)` rows.
///
/// Clap sizes every column by the longest verb, so one extra verb changes the
/// padding of the whole transcript (`#749` E3: a *user*-pasted `shell` is
/// qualified, `home:shell`). The block's *content* is the contract, so the rows
/// are compared rather than the rendered text. A command line starts with exactly
/// two spaces; a wrapped description continues with more indentation.
fn command_rows(help: &str) -> Vec<(String, String)> {
    let block = match help.split_once("Commands:\n") {
        Some((_, rest)) => match rest.split_once("\n\n") {
            Some((block, _)) => block,
            None => rest,
        },
        None => return Vec::new(),
    };
    let mut rows: Vec<(String, String)> = Vec::new();
    for line in block.lines() {
        let command = line.starts_with("  ") && !line.starts_with("   ");
        if command {
            let rest = line.trim_start();
            let (verb, description) = match rest.split_once(char::is_whitespace) {
                Some((verb, description)) => (verb, description.trim()),
                None => (rest, ""),
            };
            rows.push((verb.to_owned(), description.to_owned()));
        } else if let Some((_, description)) = rows.last_mut() {
            if !description.is_empty() {
                description.push(' ');
            }
            description.push_str(line.trim());
        }
    }
    rows
}

/// The catalog verbs `-h` offers, in order: the `Commands:` rows minus the fixed
/// built-ins, which no config file can add or remove.
fn catalog_verbs(help: &str) -> Vec<String> {
    const BUILTINS: [&str; 11] = [
        "setup",
        "msb",
        "clipboard",
        "doctor",
        "secret",
        "image",
        "tools",
        "access",
        "config",
        "run",
        "help",
    ];
    command_rows(help)
        .into_iter()
        .map(|(verb, _)| verb)
        .filter(|verb| !BUILTINS.contains(&verb.as_str()))
        .collect()
}

fn declared_names(config: &toml::Table) -> Vec<String> {
    config["tools"]
        .as_array()
        .expect("`tools` is an array of tables")
        .iter()
        .map(|tool| {
            tool["name"]
                .as_str()
                .expect("every block names its tool")
                .to_owned()
        })
        .collect()
}

/// The `>>` command a guidance text prints, as the argv it names: the tools after
/// `print` and before `>>`, minus the ones the file already declares — which is
/// what the sentence beside the command tells the reader to do. The destination
/// must be this harness's own user config, so `~` needs no substitution: `HOME`
/// is the harness.
fn append_advice(advice: &str, config: &Path) -> Vec<String> {
    let line = advice
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("agent-vm tools print ") && line.contains(" >> "))
        .unwrap_or_else(|| panic!("the guidance prints an append command: {advice}"));
    let (command, destination) = line.split_once(" >> ").expect("the append names a file");
    assert_eq!(
        destination, "~/.config/agent-vm/config.toml",
        "the printed destination is the file this test edits"
    );
    assert!(
        advice.contains("Name only tools the file does not declare"),
        "the omission rule is part of the procedure: {advice}"
    );
    let text = std::fs::read_to_string(config).unwrap();
    let declared: Vec<String> = toml::from_str::<toml::Table>(&text)
        .expect("the fixture is TOML")
        .get("tools")
        .and_then(toml::Value::as_array)
        .map(|tools| {
            tools
                .iter()
                .filter_map(|tool| tool.get("name").and_then(toml::Value::as_str))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    command
        .strip_prefix("agent-vm tools print ")
        .expect("the command starts with the verb")
        .split_whitespace()
        .filter(|name| !declared.iter().any(|declared| declared == name))
        .map(str::to_owned)
        .collect()
}

/// Apply a printed `>>` command: run the printer with those names and append its
/// stdout to the file, which is what `>>` is.
fn append_printed(harness: &Harness, names: &[String], config: &Path) {
    assert!(
        !names.is_empty(),
        "the advice must name something to append"
    );
    let mut args: Vec<&str> = vec!["tools", "print"];
    args.extend(names.iter().map(String::as_str));
    let out = harness.run(&args);
    assert_success(&out);
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(config)
        .expect("the fixture exists")
        .write_all(stdout_of(&out).as_bytes())
        .expect("the append lands");
}

#[test]
fn prints_every_starter_tool() {
    let harness = Harness::new();
    let out = harness.run(&["tools", "print"]);
    assert_success(&out);
    let document = stdout_of(&out);
    assert_eq!(
        printed_names(&document),
        [
            "dsh", "pi", "codex", "opencode", "claude", "copilot", "shell"
        ]
    );
    assert!(
        !document.contains("name = \"agy\""),
        "agy is named-only: {document}"
    );

    // The header names this exact build, the same string `--version` reports, so a
    // pasted catalog can be traced to the release that printed it.
    let version = harness.run(&["--version"]);
    assert_success(&version);
    let build = stdout_of(&version)
        .trim_end()
        .strip_prefix("agent-vm ")
        .expect("--version prints the binary name first")
        .to_owned();
    assert_eq!(
        document.lines().next().unwrap(),
        format!(
            "# Built-in tool definitions of agent-vm {build}, printed by `agent-vm tools print`."
        )
    );
}

/// A5 and A6: no configuration and no environment decides the output. Each state
/// below is one a user really hits — their own catalog, a typo, a dangling
/// reference (a *loadable* file whose catalog fails to resolve) and no `$HOME`.
#[test]
fn output_ignores_every_config_state() {
    let harness = Harness::new();
    let clean_out = harness.run(&["tools", "print"]);
    assert_success(&clean_out);
    let clean = stdout_of(&clean_out);
    assert_eq!(
        printed_names(&clean),
        [
            "dsh", "pi", "codex", "opencode", "claude", "copilot", "shell"
        ]
    );

    harness.write_user_config("[[tools]]\nname = \"mine\"\ncommand = \"x\"\n");
    harness.write_project_config("[[tools]]\nname = \"theirs\"\ncommand = \"y\"\n");
    let declared = harness.run(&["tools", "print"]);
    assert_success(&declared);
    assert_eq!(stdout_of(&declared), clean);

    harness.write_user_config("[[tools]\n");
    let unparseable = harness.run(&["tools", "print"]);
    assert_success(&unparseable);
    assert_eq!(stdout_of(&unparseable), clean);

    harness.write_user_config("[[tools]]\nname = \"mine\"\ncommand = \"x\"\ntools = [\"nope\"]\n");
    let unresolvable = harness.run(&["tools", "print"]);
    assert_success(&unresolvable);
    assert_eq!(stdout_of(&unresolvable), clean);

    let without_home = harness.run_without_home(&["tools", "print"]);
    assert_success(&without_home);
    assert_eq!(stdout_of(&without_home), clean);
}

/// The decoy's marker *is* the A6 oracle, so prove the decoy can write it under the
/// very environment a `tools print` run gets: `PATH` cleared to an empty directory.
/// Without this the decoy silently fails to mark itself and every A6 assertion
/// passes no matter what the binary does. The command comes from `command_for`, the
/// same construction the real runs use, so dropping the marker export there fails
/// here rather than silently disarming the oracle.
#[test]
fn the_decoy_msb_writes_its_marker_without_a_path() {
    let harness = Harness::new();
    let out = run_with_timeout(
        harness.command_for(&harness.decoy_msb),
        Duration::from_secs(30),
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "the decoy must fail its caller: {}",
        stderr_of(&out)
    );
    assert!(
        harness.msb_ran.exists(),
        "the decoy ran but left no marker: the msb oracle is vacuous"
    );
}

#[test]
fn named_tools_print_in_the_requested_order() {
    let harness = Harness::new();
    let out = harness.run(&["tools", "print", "shell", "codex"]);
    assert_success(&out);
    assert_eq!(printed_names(&stdout_of(&out)), ["shell", "codex"]);
}

/// A1 from the user's side: the paste is not merely valid TOML, it is what turns
/// the six agents into launch verbs. With no config file the only catalog verb is
/// the `shell` fallback (#750); the paste adds the six agents, the declared
/// `home:shell`, and keeps the bare `shell` affordance.
#[test]
fn pasted_output_is_the_same_verb_list() {
    let pasted_harness = Harness::new();
    let printed = stdout_of(&pasted_harness.run(&["tools", "print"]));
    // #749: the printed declarations are the launch verbs, so the paste needs no
    // line above them; #750: the file itself is what makes them launchable.
    pasted_harness.write_user_config(&printed);

    let with_paste = pasted_harness.run(&["-h"]);
    assert_success(&with_paste);
    let defaults_harness = Harness::new();
    let with_defaults = defaults_harness.run(&["-h"]);
    assert_success(&with_defaults);
    // #749 E3: the pasted `shell` declaration is qualified, so the bare `shell`
    // is still the fallback beside it.
    assert_eq!(
        catalog_verbs(&stdout_of(&with_paste)),
        [
            "dsh",
            "pi",
            "codex",
            "opencode",
            "claude",
            "copilot",
            "home:shell",
            "shell"
        ]
    );
    assert_eq!(catalog_verbs(&stdout_of(&with_defaults)), ["shell"]);
}

/// **AC2, from the user's side.** With no config, `agent-vm pi` exits 2 with the
/// two commands that declare it, and reaches neither the runtime nor any state —
/// the isolated `HOME` here has no config, no approval and a decoy `msb`, so a
/// launch or an approval prompt would be visible.
#[test]
fn an_unconfigured_template_verb_is_refused_without_launching() {
    let harness = Harness::new();
    for (verb, append) in [
        ("pi", "pi claude codex"),
        ("claude", "claude"),
        ("dsh", "dsh"),
        ("agy", "agy"),
    ] {
        let out = harness.run(&[verb]);
        assert_eq!(out.status.code(), Some(2), "{verb}: {}", stderr_of(&out));
        assert!(
            stdout_of(&out).is_empty(),
            "{verb}: a refusal writes nothing to stdout: {}",
            stdout_of(&out)
        );
        let stderr = stderr_of(&out);
        assert!(
            stderr.contains(&format!(
                "\"{verb}\" is not configured: agent-vm launches only tools a config file \
                 declares."
            )),
            "{verb}: {stderr}"
        );
        assert!(
            stderr.contains(
                "mkdir -p ~/.config/agent-vm && agent-vm tools print \
                 > ~/.config/agent-vm/config.toml"
            ),
            "{verb}: {stderr}"
        );
        assert!(
            stderr.contains(&format!(
                "agent-vm tools print {append} >> ~/.config/agent-vm/config.toml"
            )),
            "{verb}: {stderr}"
        );
        // **R5**: only the named-only template adds the line that says the new-file
        // command above does not declare it.
        assert_eq!(
            stderr.contains("`agy` is not in the no-argument starter"),
            verb == "agy",
            "{verb}: {stderr}"
        );
    }
}

/// **R3, R6.** The named-only template is a real append: appended to the starter's
/// own output it is a launch verb, and `doctor` describes it with the four hosts,
/// the four ignored destinations and its pane hint.
#[test]
fn the_named_only_template_appends_to_the_starter_and_launches() {
    let harness = Harness::new();
    let starter = harness.run(&["tools", "print"]);
    assert_success(&starter);
    let appended = harness.run(&["tools", "print", "agy"]);
    assert_success(&appended);
    write(
        &harness.user_config(),
        &format!("{}{}", stdout_of(&starter), stdout_of(&appended)),
    );

    let help = harness.run(&["-h"]);
    assert_success(&help);
    assert_eq!(
        catalog_verbs(&stdout_of(&help)),
        [
            "dsh",
            "pi",
            "codex",
            "opencode",
            "claude",
            "copilot",
            "home:shell",
            "agy",
            "shell"
        ]
    );

    let doctor = harness.run(&["doctor"]);
    assert_eq!(doctor.status.code(), Some(0), "{}", stderr_of(&doctor));
    let stdout = stdout_of(&doctor);
    let rows: Vec<&str> = stdout
        .lines()
        .filter(|line| {
            line.contains(
                "agy -> \"agy\"; args=2; credentials=antigravity; \
                 provisions=antigravity; persist=0; source=",
            )
        })
        .collect();
    assert_eq!(rows.len(), 1, "one agy row:\n{stdout}");
    assert!(
        rows[0].ends_with(
            "; env=1; herdr_agent=agy; network_requests=cloudcode-pa.googleapis.com,\
             daily-cloudcode-pa.googleapis.com,oauth2.googleapis.com,\
             www.googleapis.com; ignore_egress=aicode.googleapis.com,\
             lh3.googleusercontent.com,play.googleapis.com,www.gstatic.com"
        ),
        "{}",
        rows[0]
    );
}

/// Help, version and invalid argv are never launches and never approval
/// prompts: each exits on its own status with no runtime call, no state dir and
/// nothing written to `$HOME`. The isolated harness above makes every one of
/// those observably false if it happened.
#[test]
fn help_version_and_invalid_argv_never_launch() {
    let harness = Harness::new();
    for (argv, status) in [
        (vec!["--help"], Some(0)),
        (vec!["--version"], Some(0)),
        (vec!["nope"], Some(2)),
        (vec!["--no-such-option"], Some(2)),
    ] {
        let out = harness.run(&argv);
        assert_eq!(out.status.code(), status, "{argv:?}: {}", stderr_of(&out));
        assert!(
            !stdout_of(&out).contains("==> Launching")
                && !stderr_of(&out).contains("==> Launching"),
            "{argv:?}: {}",
            stderr_of(&out)
        );
    }
}

/// The state USAGE warns about, edited the way it says to edit it: a file that
/// already holds a real `[network]` grant and a valid top-level `tools = []`, which
/// a bare `>>` would turn into an invalid document (taking the grant with it).
#[test]
fn the_documented_edit_keeps_a_config_that_already_says_tools_empty() {
    let harness = Harness::new();
    let printed = stdout_of(&harness.run(&["tools", "print"]));

    let config = harness.user_config();
    // Top-level keys come before the first table header, so `tools = []` sits above
    // `[network]`; below it, TOML would read a *network* setting of that name.
    harness.write_user_config("tools = []\n\n[network]\nallow_lan = true\n");
    let accepted = harness.run(&["-h"]);
    assert_success(&accepted);
    assert!(
        !stdout_of(&accepted).contains("could not be read"),
        "the starting file must be one a user really has: {}",
        stdout_of(&accepted)
    );

    // The sequence the starter's own header states: drop the `tools = []` line,
    // then put the printed section **above** every table — its `default_tools`
    // header is a top-level key, and below `[network]` TOML would read it as a
    // network setting (the printer and the reader agree on that placement).
    let kept: String = std::fs::read_to_string(&config)
        .unwrap()
        .lines()
        .filter(|line| line.trim() != "tools = []")
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write(&config, format!("{printed}\n{kept}")).unwrap();

    let merged = harness.run(&["-h"]);
    assert_success(&merged);
    assert_eq!(
        catalog_verbs(&stdout_of(&merged)),
        [
            "dsh",
            "pi",
            "codex",
            "opencode",
            "claude",
            "copilot",
            "home:shell",
            "shell"
        ],
        "the documented edit produces the starter's verb list"
    );

    // `-h` equality proves the catalog loads; it cannot tell the documented edit
    // from an overwrite that drops everything else, so pin the rest of the file.
    let edited = std::fs::read_to_string(&config).unwrap();
    let parsed: toml::Table = toml::from_str(&edited).expect("the edited file is TOML");
    assert_eq!(
        parsed
            .get("network")
            .and_then(|network| network.get("allow_lan"))
            .and_then(toml::Value::as_bool),
        Some(true),
        "the documented edit must keep the file's other settings: {edited}"
    );
    assert_eq!(
        declared_names(&parsed),
        [
            "dsh", "pi", "codex", "opencode", "claude", "copilot", "shell"
        ],
        "the edit must declare every starter tool: {edited}"
    );
}

/// The other state USAGE's recipe covers, and the one no test reached: a file that
/// already declares its **own** `[[tools]]` blocks. An array of tables can be
/// followed by more blocks, so the documented move is a plain `>>` of the names the
/// file lacks — no edit first. A user in this state is the one who most needs the
/// shipped definitions back, and a wrong recipe leaves them with a config that no
/// longer loads.
#[test]
fn appending_the_names_a_config_lacks_keeps_the_tools_it_declares() {
    let harness = Harness::new();
    let config = harness.user_config();
    harness.write_user_config("[[tools]]\nname = \"mine\"\ncommand = \"x\"\n");

    let printed = stdout_of(&harness.run(&["tools", "print", "codex"]));
    let document = std::fs::read_to_string(&config).unwrap();
    // `default_tools` is a top-level key, so it goes above the file's first
    // table header, not after it.
    let document = format!("{document}{printed}");
    std::fs::write(&config, document).unwrap();

    let listed = harness.run(&["-h"]);
    assert_success(&listed);
    let help = stdout_of(&listed);
    assert!(
        !help.contains("could not be read"),
        "the appended file must load: {help}"
    );
    // The launch verbs a catalog resolves appear as `  <name>  Launch …` lines below
    // `Commands:`. Later sections indent too, so compare only the two names of
    // interest, in the order the file declares them.
    let commands: Vec<&str> = help
        .split("Commands:\n")
        .nth(1)
        .expect("the help lists commands")
        .lines()
        .filter(|line| line.starts_with("  "))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert_eq!(
        commands
            .iter()
            .copied()
            .filter(|verb| ["mine", "codex"].contains(verb))
            .collect::<Vec<_>>(),
        ["mine", "codex"],
        "the file's own tool must survive the append: {help}"
    );

    // The appended block is the shipped definition, not merely a name: `codex`'s
    // `network_requests` are what authorizing it grants on launch (#735), which is
    // the whole reason this command exists (#506).
    let edited = std::fs::read_to_string(&config).unwrap();
    let parsed: toml::Table = toml::from_str(&edited).expect("the appended file is TOML");
    assert_eq!(declared_names(&parsed), ["mine", "codex"]);
    let codex = &parsed["tools"].as_array().unwrap()[1];
    assert_eq!(codex["command"].as_str(), Some("codex"));
    let requests: Vec<&str> = codex["network_requests"]
        .as_array()
        .expect("codex declares its egress grants")
        .iter()
        .filter_map(toml::Value::as_str)
        .collect();
    assert_eq!(
        requests,
        ["api.openai.com", "auth.openai.com", "chatgpt.com"],
        "the appended definition must stay whole: {edited}"
    );
    assert_eq!(
        codex["env"]["CODEX_HOME"].as_str(),
        Some("/agent-vm-state/codex")
    );
}

/// The Major: the advice is a procedure, and this runs the procedure. A file
/// holding a valid `[network]` table and no tools is supported, `doctor` reaches the
/// "no tools declared" note for it, and the printed `>>` line is what a reader does
/// next. The no-argument starter must never be offered there: its top-level
/// `default_tools` header would land inside `[network]`, and the next run would
/// refuse the whole file.
#[test]
fn the_existing_file_advice_keeps_a_file_that_ends_in_a_table() {
    let harness = Harness::new();
    let config = harness.user_config();
    harness.write_user_config("[network]\nallow_lan = true\n");

    let doctor = harness.run(&["doctor"]);
    assert_eq!(doctor.status.code(), Some(0), "{}", stderr_of(&doctor));
    let advice = stdout_of(&doctor);
    assert!(
        advice.contains("note: no config file declares a tool"),
        "doctor must reach the state the advice is for: {advice}"
    );
    assert!(
        !advice.contains("agent-vm tools print >>"),
        "the starter is never an append: {advice}"
    );

    append_printed(&harness, &append_advice(&advice, &config), &config);

    let edited = std::fs::read_to_string(&config).unwrap();
    let parsed: toml::Table = toml::from_str(&edited)
        .unwrap_or_else(|error| panic!("the followed advice must stay TOML: {error}\n{edited}"));
    assert_eq!(
        parsed
            .get("network")
            .and_then(|network| network.get("allow_lan"))
            .and_then(toml::Value::as_bool),
        Some(true),
        "the followed advice must keep the file's own settings: {edited}"
    );
    // `default_tools` is the separate edit: the append adds blocks and no header.
    assert!(
        !parsed.contains_key("default_tools"),
        "an append cannot carry a top-level key: {edited}"
    );
    assert_eq!(
        declared_names(&parsed),
        ["dsh", "pi", "codex", "opencode", "claude", "copilot"],
        "the example names every starter tool and nothing else: {edited}"
    );

    let after = harness.run(&["doctor"]);
    assert_eq!(after.status.code(), Some(0), "{}", stdout_of(&after));
    // The six declarations plus the fallback the binary always offers; no
    // `home:shell`, because the append declared no shell of its own.
    assert!(
        stdout_of(&after).contains("resolved: declared tools"),
        "{}",
        stdout_of(&after)
    );
    assert!(
        !stdout_of(&after).contains("home:shell"),
        "{}",
        stdout_of(&after)
    );
}

/// AC2's second half: the append example for `pi` names `pi claude codex`, and a
/// file that already declares `claude` must not copy that verbatim. The advice says
/// which names to leave out; following that sentence is the procedure this runs.
#[test]
fn the_existing_file_advice_leaves_out_a_name_the_file_declares() {
    let harness = Harness::new();
    let config = harness.user_config();
    harness.write_user_config("[[tools]]\nname = \"claude\"\ncommand = \"claude\"\n");

    let refused = harness.run(&["pi"]);
    assert_eq!(refused.status.code(), Some(2), "{}", stderr_of(&refused));
    let advice = stderr_of(&refused);
    assert!(
        advice.contains("agent-vm tools print pi claude codex >>"),
        "the append example carries the closure: {advice}"
    );

    let names = append_advice(&advice, &config);
    assert_eq!(names, ["pi", "codex"], "the file already declares `claude`");
    append_printed(&harness, &names, &config);

    let edited = std::fs::read_to_string(&config).unwrap();
    let parsed: toml::Table = toml::from_str(&edited)
        .unwrap_or_else(|error| panic!("the followed advice must stay TOML: {error}\n{edited}"));
    assert_eq!(declared_names(&parsed), ["claude", "pi", "codex"]);
    let after = harness.run(&["doctor"]);
    assert_eq!(after.status.code(), Some(0), "{}", stdout_of(&after));
    assert!(
        stdout_of(&after).contains("resolved: declared tools"),
        "the appended closure resolves: {}",
        stdout_of(&after)
    );

    // Why the omission sentence is load-bearing: the same command with the name the
    // file already declares is a config error the next run refuses.
    let verbatim = Harness::new();
    let verbatim_config = verbatim.user_config();
    verbatim.write_user_config("[[tools]]\nname = \"claude\"\ncommand = \"claude\"\n");
    append_printed(
        &verbatim,
        &["pi".to_owned(), "claude".to_owned(), "codex".to_owned()],
        &verbatim_config,
    );
    let broken = verbatim.run(&["doctor"]);
    assert_eq!(broken.status.code(), Some(1), "{}", stdout_of(&broken));
    assert!(
        stdout_of(&broken).contains("duplicate tool name"),
        "{}",
        stdout_of(&broken)
    );
}

/// R8: the sub-help is where a reader learns the default and the request order, so
/// it is pinned rather than left to the short summary clap derives from it.
#[test]
fn the_sub_help_states_the_default_the_order_and_the_target_file() {
    let harness = Harness::new();
    let out = harness.run(&["tools", "print", "--help"]);
    assert_success(&out);
    // clap wraps to `COLUMNS`, so compare on collapsed whitespace.
    let help = stdout_of(&out)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for expected in [
        "With no NAME, prints the starter — every built-in tool but `agy`, which prints only when named — and a `default_tools` header",
        "Named tools print in the order given",
        "adopting this starter opts a direct command in too",
        "edit the one the file already has rather than writing a second",
        "~/.config/agent-vm/config.toml",
    ] {
        assert!(help.contains(expected), "{expected:?} missing from: {help}");
    }
}

/// A3 and A4: a rejected name is not a partial document on stdout.
#[test]
fn an_unknown_or_repeated_name_fails_with_empty_stdout() {
    let harness = Harness::new();

    let unknown = harness.run(&["tools", "print", "codex", "nope"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert_eq!(
        stdout_of(&unknown),
        "",
        "nothing is written before a refusal"
    );
    let text = stderr_of(&unknown);
    assert!(
        text.contains("no built-in tool is named \"nope\""),
        "{text}"
    );
    assert!(
        text.contains("dsh, pi, codex, opencode, claude, copilot, agy, shell"),
        "{text}"
    );

    let repeated = harness.run(&["tools", "print", "codex", "codex"]);
    assert_eq!(repeated.status.code(), Some(1));
    assert_eq!(stdout_of(&repeated), "");
    assert!(
        stderr_of(&repeated).contains("\"codex\" is named more than once"),
        "{}",
        stderr_of(&repeated)
    );
}
