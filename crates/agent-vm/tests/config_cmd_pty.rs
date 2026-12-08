//! `agent-vm config approve` under a real terminal (#739 part B).
//!
//! The in-crate rows drive the prompt with a fake terminal; these drive the
//! **real binary** under a pty through `support/pty.rs`, so the foreground
//! conjunction, the question bytes and the store commit are observed together.
//! The store is asserted byte-wise: an answered review records exactly the
//! digest it printed, and a declined one records nothing.
#![cfg(unix)]
#![allow(dead_code)]

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

fn agent_vm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-vm"))
}

#[path = "support/pty.rs"]
mod pty;
#[path = "support/source_pins.rs"]
mod source_pins;
#[path = "support/mod.rs"]
mod support;

use pty::{Pty, PtyOutput, PtyStdio};

const PROMPT: &[u8] = b"[y/N] ";

/// The two questions this suite answers, matched **in full**. `[y/N] ` alone is a
/// suffix that a partially rendered question already satisfies, so a row that
/// answers on it cannot tell whether the whole question was drawn before its bytes.
const APPROVE_ONE: &str = "Approve 1 pinned source change for this project? [y/N] ";
const REEDIT: &str = "Edit the project config again? [y/N] ";

const INTERACTION: Duration = Duration::from_secs(30);

fn write(path: &Path, contents: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

struct Harness {
    _home: tempfile::TempDir,
    _state: tempfile::TempDir,
    _project: tempfile::TempDir,
    /// `config edit`'s scratch root and the fixtures it runs.
    _tmp: tempfile::TempDir,
    fixtures: tempfile::TempDir,
    home_root: PathBuf,
    project_root: PathBuf,
    state_root: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let state = tempfile::tempdir_in("/tmp").unwrap();
        let project = support::project_tempdir();
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let fixtures = tempfile::tempdir_in("/tmp").unwrap();
        let home_root = home.path().canonicalize().unwrap();
        let state_root = state.path().canonicalize().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        Self {
            _home: home,
            _state: state,
            _project: project,
            _tmp: tmp,
            fixtures,
            home_root,
            project_root,
            state_root,
        }
    }

    fn project_config(&self) -> PathBuf {
        support::project_config_path(&self.home_root, &self.project_root)
    }

    fn source(&self) -> PathBuf {
        self.project_root.join("conf/agent-vm.toml")
    }

    fn store_dir(&self) -> PathBuf {
        source_pins::store_dir(&self.home_root, &self.project_root)
    }

    fn write_fixture(&self, source: &[u8]) -> String {
        write(&self.source(), source);
        write(
            &self.project_config(),
            b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
        );
        source_pins::sha256_hex(source)
    }

    fn base_command(&self) -> Command {
        let mut cmd = Command::new(agent_vm_bin());
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &self.home_root)
            .env("AGENT_VM_STATE_DIR", &self.state_root)
            .env("TMPDIR", self._tmp.path())
            .env("MSB_PATH", "/nonexistent/msb")
            .env("GIT_CEILING_DIRECTORIES", env!("CARGO_TARGET_TMPDIR"))
            .current_dir(&self.project_root);
        cmd
    }
}

/// Spawn `config approve` under a fresh pty and wait for its question.
fn review(h: &Harness) -> (Pty, ConfigGate, String) {
    let mut gate = ConfigGate::new(h.fixtures.path());
    gate.only(&["input-discarded"]);
    let mut cmd = h.base_command();
    cmd.args(["config", "approve"])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    gate.attach(&mut cmd);
    let mut pty = Pty::spawn_controlling(
        &mut cmd,
        PROMPT,
        PtyStdio {
            stdout: PtyOutput::Terminal,
            stderr: PtyOutput::Terminal,
        },
    )
    .expect("spawn `config approve` under a pty");
    // The review's heading, not its trailing prompt: the whole question is what
    // [`send_answer`] matches, and this wait must leave it unconsumed.
    let printed = wait_for(&mut pty, "==> source", INTERACTION);
    (pty, gate, printed)
}

/// The one way this suite answers a question: match the **whole** question as a
/// fresh occurrence and write exactly once.
///
/// The old helper resent the answer every 50 ms until the child consumed it, so it
/// could not distinguish an answer the run read after its flush from one delivered
/// before it, and a row built on it proved nothing about the boundary it named.
/// Rows whose subject *is* the boundary (the queued-input and foreground rows)
/// interpose at the run's own checkpoints and write there instead.
fn at_answer_boundary(gate: &mut ConfigGate) {
    let discarded = gate.wait_for("input-discarded", INTERACTION);
    release(discarded);
}

fn send_answer(gate: &mut ConfigGate, pty: &mut Pty, question: &str, reply: &str) -> String {
    let printed = wait_for(pty, question, INTERACTION);
    assert!(
        printed.contains(question),
        "the whole question is rendered before the answer: {printed}"
    );
    // Then the flush, and only then the answer: the run reports this boundary after
    // it flushed the question and discarded every byte queued before it, so these
    // bytes are the first input it can read. Writing on the question's text alone
    // races that flush, and a byte that loses the race is discarded.
    at_answer_boundary(gate);
    pty.write_all(reply.as_bytes());
    printed
}

#[test]
fn approve_reviews_then_records() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    let digest = h.write_fixture(source);
    let (mut pty, mut gate, printed) = review(&h);
    assert!(
        printed.contains("==> source") && printed.contains("never approved"),
        "the review is shown before the question: {printed}"
    );
    assert!(
        printed.contains(&format!("current sha256:{digest}")),
        "the review names the digest the answer approves: {printed}"
    );

    send_answer(&mut gate, &mut pty, APPROVE_ONE, "y\r");
    let (status, after) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(0), "{printed}{after}");
    assert!(after.contains("==> approved repo "), "{after}");
    let store = h.store_dir();
    let manifest =
        String::from_utf8(source_pins::manifest_bytes(&store).expect("a manifest")).unwrap();
    assert!(manifest.contains(&digest), "{manifest}");
    assert!(
        source_pins::entries(&store)
            .iter()
            .any(|entry| entry.starts_with("pin-") && entry.ends_with(".toml")),
        "the approved bytes are kept for the next review"
    );
}

#[test]
fn approve_decline_records_nothing() {
    let h = Harness::new();
    h.write_fixture(b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n");
    let (mut pty, mut gate, printed) = review(&h);
    assert!(printed.contains("==> source"), "{printed}");
    send_answer(&mut gate, &mut pty, APPROVE_ONE, "n\r");
    let (status, after) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{printed}{after}");
    assert!(
        after.contains("not approved; nothing was recorded"),
        "{after}"
    );
    assert!(
        source_pins::manifest_bytes(&h.store_dir()).is_none(),
        "a decline wrote a manifest"
    );
    assert!(
        source_pins::entries(&h.store_dir())
            .iter()
            .all(|entry| entry == "config.toml" || entry == "config.lock"),
        "a decline created pin state: {:?}",
        source_pins::entries(&h.store_dir())
    );
}

// ===========================================================================
// `config edit` under a real terminal (#739 part C)
// ===========================================================================

#[path = "support/fixture_executable.rs"]
mod fixture_executable;

/// A fixture executable with the exact bytes given.
fn script(h: &Harness, name: &str, body: &str) -> PathBuf {
    let path = h.fixtures.path().join(name);
    fixture_executable::write_executable(&path, body);
    path
}

fn body_file(h: &Harness, name: &str, bytes: &[u8]) -> PathBuf {
    let path = h.fixtures.path().join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

impl Harness {
    /// Spawn `config edit` on a fresh controlling pty, with `$EDITOR` set to
    /// `editor` and the extra environment applied.
    ///
    /// The run is gated at the answer boundary and only there, so every answer in
    /// this suite can prove its flush completed without a row having to release
    /// stages it is not watching.
    fn spawn_edit(&self, editor: &Path, env: &[(&str, &str)]) -> (Pty, ConfigGate) {
        self.spawn_edit_watching(editor, env, &["input-discarded"])
    }

    /// The same, naming the checkpoints the row interposes at: a row that watches
    /// one boundary must not release (or stall on) the ones it is not observing.
    fn spawn_edit_watching(
        &self,
        editor: &Path,
        env: &[(&str, &str)],
        stages: &[&str],
    ) -> (Pty, ConfigGate) {
        let mut gate = ConfigGate::new(self.fixtures.path());
        gate.only(stages);
        let mut cmd = self.base_command();
        cmd.args(["config", "edit"])
            .env("EDITOR", editor)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        for (key, value) in env {
            cmd.env(key, value);
        }
        gate.attach(&mut cmd);
        let pty = Pty::spawn_controlling(
            &mut cmd,
            PROMPT,
            PtyStdio {
                stdout: PtyOutput::Terminal,
                stderr: PtyOutput::Terminal,
            },
        )
        .expect("spawn `config edit` under a pty");
        (pty, gate)
    }

    fn manifest(&self) -> Option<Vec<u8>> {
        source_pins::manifest_bytes(&self.store_dir())
    }
}

fn wait_for(pty: &mut Pty, needle: &str, deadline: Duration) -> String {
    pty.wait_for_text(needle, deadline)
}

/// Send exactly one reply and read to the child's exit.
fn answer_once(
    pty: &mut Pty,
    reply: &str,
    deadline: Duration,
) -> (std::process::ExitStatus, String) {
    pty.write_all(reply.as_bytes());
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, deadline)
        .unwrap_or_else(|error| panic!("the child did not exit: {error}\n{output:?}"));
    (status, String::from_utf8_lossy(&output).into_owned())
}

/// Send `signal` to the child's process group, which `spawn_controlling` made
/// its own group.
fn signal_group(pty: &Pty, signal: libc::c_int) {
    let pid = pty.id().expect("a live child") as libc::pid_t;
    // SAFETY: `kill` only names a process group this test started.
    let rc = unsafe { libc::kill(-pid, signal) };
    assert_eq!(
        rc,
        0,
        "kill(-{pid}, {signal}): {}",
        std::io::Error::last_os_error()
    );
}

/// The parent side of `AGENT_VM_TEST_CONFIG_GATE`.
struct ConfigGate {
    path: PathBuf,
    received: std::sync::mpsc::Receiver<std::os::unix::net::UnixStream>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    acceptor: Option<std::thread::JoinHandle<()>>,
    /// The stages this gate wants reported; absent, all of them.
    only: Option<String>,
    /// Every stage this side has read, in arrival order. A row whose claim is that
    /// a boundary is **not** reached asserts on this rather than on a message.
    observed: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl ConfigGate {
    fn new(dir: &Path) -> Self {
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        // One gate per boundary under test, and more than one can be live in a row
        // (a `config edit` and a `config rm`), so the socket name carries a counter.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        std::fs::create_dir_all(dir).unwrap();
        let path = dir.join(format!(
            "pty-cg-{}-{}.sock",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (sender, received) = std::sync::mpsc::channel();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&stop);
        let acceptor = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        if sender.send(stream).is_err() {
                            return;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => return,
                }
            }
        });
        Self {
            path,
            received,
            stop,
            acceptor: Some(acceptor),
            only: None,
            observed: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    /// The stages this side has read so far.
    fn observed(&self) -> Vec<String> {
        self.observed
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// Forget what has been read so far, for a row that answered an earlier
    /// question and now observes a later boundary of the same name.
    fn clear_observed(&self) {
        self.observed
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }

    /// Record one stage name, whichever side read it.
    fn note(&self, stage: &str) {
        self.observed
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(stage.to_owned());
    }

    fn attach(&self, command: &mut Command) {
        command.env("AGENT_VM_TEST_CONFIG_GATE", &self.path);
        if let Some(only) = &self.only {
            command.env("AGENT_VM_TEST_CONFIG_GATE_ONLY", only);
        }
    }

    /// Report only these stages: a stage no row is releasing would otherwise stall
    /// the run, so a row that watches one boundary names it.
    fn only(&mut self, stages: &[&str]) {
        self.only = Some(stages.join(","));
    }

    fn wait_for(&mut self, wanted: &str, within: Duration) -> std::os::unix::net::UnixStream {
        self.wait_for_opt(wanted, within)
            .unwrap_or_else(|| panic!("no checkpoint arrived within {within:?}"))
    }

    /// [`Self::wait_for`] with "it did not arrive" as an answer rather than a panic,
    /// for a row whose claim is that a boundary is **not** reached.
    fn wait_for_opt(
        &mut self,
        wanted: &str,
        within: Duration,
    ) -> Option<std::os::unix::net::UnixStream> {
        let deadline = std::time::Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let Ok(stream) = self.received.recv_timeout(left) else {
                return None;
            };
            let mut line = String::new();
            {
                use std::io::BufRead as _;
                std::io::BufReader::new(&stream)
                    .read_line(&mut line)
                    .expect("read a config-gate stage");
            }
            self.note(line.trim());
            if line.trim() == wanted {
                return Some(stream);
            }
            release(stream);
        }
    }
}

impl Drop for ConfigGate {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        self.stop.store(true, Ordering::SeqCst);
        if let Some(acceptor) = self.acceptor.take() {
            let _ = acceptor.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Release one stage and continue.
fn pass(gate: &mut ConfigGate, stage: &str) {
    let stream = gate.wait_for(stage, INTERACTION);
    release(stream);
}

impl ConfigGate {
    /// Release every later checkpoint until the child stops asking, so a row that
    /// expects the child to stop early still observes its real outcome when it does
    /// not: a checkpoint nobody releases would otherwise be reported as a timeout.
    fn release_rest(self) {
        let observed = std::sync::Arc::clone(&self.observed);
        std::thread::spawn(move || {
            while let Ok(stream) = self.received.recv_timeout(Duration::from_secs(1)) {
                let mut line = String::new();
                {
                    use std::io::BufRead as _;
                    let _ = std::io::BufReader::new(&stream).read_line(&mut line);
                }
                if let Ok(mut stages) = observed.lock() {
                    stages.push(line.trim().to_owned());
                }
                release(stream);
            }
            // `self` drops here, which stops the acceptor and joins it.
        });
    }
}

fn release(mut stream: std::os::unix::net::UnixStream) {
    use std::io::Write as _;
    writeln!(stream, "continue").unwrap();
    stream.flush().unwrap();
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

#[test]
fn edit_reviews_a_new_pinned_source_before_any_approval() {
    let h = Harness::new();
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.source(), source);
    let digest = source_pins::sha256_hex(source);
    let new_config = h.fixtures.path().join("new-config.toml");
    std::fs::write(
        &new_config,
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    )
    .unwrap();
    let editor = script(
        &h,
        "add-source",
        "#!/bin/sh\nfor last; do :; done\ncp \"$AGENT_VM_BODY\" \"$last\"\n",
    );
    let (mut pty, mut gate) =
        h.spawn_edit(&editor, &[("AGENT_VM_BODY", new_config.to_str().unwrap())]);
    at_answer_boundary(&mut gate);
    let printed = wait_for(&mut pty, APPROVE_ONE, INTERACTION);
    // The review is before consent: the previous source is shown, the candidate
    // digest is named, and nothing is recorded yet.
    assert!(printed.contains("==> source"), "{printed}");
    assert!(
        printed.contains(&format!("current sha256:{digest}")),
        "{printed}"
    );
    assert!(
        String::from_utf8_lossy(&std::fs::read(h.project_config()).unwrap())
            .contains("name = \"repo\""),
        "the config is live before the question"
    );
    assert!(h.manifest().is_none(), "no pin state before the answer");
    // One answer, after the flush and after the pre-consent assertions.
    pty.write_all(b"y\r");

    let (status, after) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(0), "{printed}{after}");
    let manifest = String::from_utf8_lossy(&h.manifest().expect("a manifest")).into_owned();
    assert!(manifest.contains(&digest), "{manifest}");
    assert!(
        source_pins::entries(&h.store_dir())
            .iter()
            .any(|entry| entry.starts_with("pin-") && entry.ends_with(".toml")),
        "the approved bytes are kept"
    );
}

#[test]
fn edit_reviews_a_modified_source_naming_both_digests() {
    let h = Harness::new();
    let old = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    let new = b"[[tools]]\nname = \"lint\"\ncommand = \"/usr/bin/true\"\n";
    write(&h.source(), old);
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    let mut pins = source_pins::Pins::new(&h.home_root, &h.project_root);
    pins.approve_bytes(&h.source(), old).write();
    std::fs::write(h.source(), new).unwrap();
    let old_digest = source_pins::sha256_hex(old);
    let new_digest = source_pins::sha256_hex(new);

    let editor = script(&h, "noop", "#!/bin/sh\nexit 0\n");
    let (mut pty, mut gate) = h.spawn_edit(&editor, &[]);
    at_answer_boundary(&mut gate);
    let printed = wait_for(&mut pty, APPROVE_ONE, INTERACTION);
    assert!(
        printed.contains(&format!("last approved sha256:{old_digest}")),
        "{printed}"
    );
    assert!(
        printed.contains(&format!("current sha256:{new_digest}")),
        "{printed}"
    );
    pty.write_all(b"y\r");
    let (status, after) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(0), "{printed}{after}");
    let manifest = String::from_utf8_lossy(&h.manifest().expect("a manifest")).into_owned();
    assert!(manifest.contains(&new_digest), "{manifest}");
    assert!(
        manifest.matches(&old_digest).count() >= 1,
        "the old digest stays as an approved-but-inactive version: {manifest}"
    );
}

#[test]
fn a_declined_approval_then_a_reedit_is_a_fresh_question_and_a_separate_save() {
    let h = Harness::new();
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let first = b"[[tools]]\nname = \"one\"\ncommand = \"/bin/true\"\n";
    write(&h.source(), first);
    let first_body = body_file(
        &h,
        "first.toml",
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    let second_body = body_file(
        &h,
        "second.toml",
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\ntrust = false\n",
    );
    let counter = h.fixtures.path().join("count");
    let editor = script(
        &h,
        "two-step",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" = 1 ]; then cp {first:?} \"$last\"; else cp {second:?} \"$last\"; fi\n",
            count = counter,
            first = first_body,
            second = second_body,
        ),
    );
    let (mut pty, mut gate) = h.spawn_edit(&editor, &[]);
    let printed = send_answer(&mut gate, &mut pty, APPROVE_ONE, "n\r");
    assert!(printed.contains("==> source"), "{printed}");
    // Decline: the re-edit question follows, and nothing was recorded in between.
    let after_decline = wait_for(&mut pty, "no source was approved in this run", INTERACTION);
    assert!(
        after_decline.contains("no source was approved in this run"),
        "{after_decline}"
    );
    assert!(
        h.manifest().is_none(),
        "no commit happened between the decline and the re-edit question"
    );
    // The re-edit question takes a fresh answer, and the second save is reviewed
    // and approved separately: two questions, two answers, neither reused.
    send_answer(&mut gate, &mut pty, REEDIT, "y\r");
    let second_prompt = send_answer(&mut gate, &mut pty, APPROVE_ONE, "y\r");
    assert!(second_prompt.contains("==> source"), "{second_prompt}");
    let (status, tail) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(
        status.code(),
        Some(0),
        "{after_decline}{second_prompt}{tail}"
    );
    let manifest =
        String::from_utf8_lossy(&h.manifest().expect("a manifest after the second save"))
            .into_owned();
    assert!(
        manifest.contains(&source_pins::sha256_hex(first)),
        "the second save approved the source's bytes: {manifest}"
    );
    assert!(
        std::fs::read_to_string(&counter).unwrap().trim() == "2",
        "both editors ran"
    );
}

#[test]
fn a_saved_but_unloadable_config_offers_a_fresh_snapshot() {
    let h = Harness::new();
    let broken = body_file(
        &h,
        "nope.toml",
        b"image = \"nope:image\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let good = body_file(
        &h,
        "good.toml",
        b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let seen_second = h.fixtures.path().join("seen-second.toml");
    let counter = h.fixtures.path().join("count");
    let editor = script(
        &h,
        "unloadable-then-good",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" = 1 ]; then cp {broken:?} \"$last\"; else cp \"$last\" {seen:?}; cp {good:?} \"$last\"; fi\n",
            count = counter,
            broken = broken,
            good = good,
            seen = seen_second,
        ),
    );
    let (mut pty, mut gate) = h.spawn_edit(&editor, &[]);
    let printed = send_answer(&mut gate, &mut pty, REEDIT, "y\r");
    assert!(printed.contains("saved "), "{printed}");
    assert!(printed.contains("does not load"), "{printed}");
    let (status, tail) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(0), "{printed}{tail}");
    assert!(tail.contains("saved "), "{tail}");
    // The retry re-read the store, so the second editor's input was the broken
    // bytes the first pass published, not the bytes from before the first editor.
    let second_input = std::fs::read(&seen_second).expect("the second editor recorded its input");
    assert!(
        String::from_utf8_lossy(&second_input).contains("nope:image"),
        "the retry's snapshot is the just-saved file: {:?}",
        String::from_utf8_lossy(&second_input)
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        std::fs::read(&good).unwrap()
    );
}

/// A retry that is refused **statically** after this run already published must not
/// say "nothing was written": the earlier save is live. It also keeps the operator's
/// draft, and its own refusal offers the question again.
#[test]
fn a_static_refusal_on_a_retry_says_nothing_more_was_written() {
    let h = Harness::new();
    let unloadable = body_file(&h, "retry-nope.toml", b"image = \"nope:image\"\n");
    let invalid = body_file(&h, "retry-invalid.toml", b"[[sources]\nname = \"home\"\n");
    let counter = h.fixtures.path().join("count-retry-static");
    let editor = script(
        &h,
        "retry-static-editor",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" = 1 ]; then cp {first:?} \"$last\"; else cp {second:?} \"$last\"; fi\nexit 0\n",
            count = counter,
            first = unloadable,
            second = invalid,
        ),
    );
    let (mut pty, mut gate) = h.spawn_edit(&editor, &[]);
    let printed = send_answer(&mut gate, &mut pty, REEDIT, "y\r");
    assert!(printed.contains("saved "), "{printed}");
    let second = send_answer(&mut gate, &mut pty, REEDIT, "n\r");
    assert!(
        second.contains("nothing more was written"),
        "a retry after a save says nothing more was written: {second}"
    );
    assert!(
        second.contains("the config this run saved earlier stands"),
        "{second}"
    );
    assert!(
        !second.contains("nothing was written:"),
        "the earlier save is live, so the plain sentence would be false: {second}"
    );
    let (status, tail) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{second}{tail}");
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().trim(),
        "2",
        "both editors ran"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        std::fs::read(&unloadable).unwrap(),
        "the saved bytes are still live"
    );
}

/// A no-op wrote nothing, so a refusal after it may not repeat an earlier save: the
/// static check on the retry says `nothing was written`, which is true of a run
/// whose only change was to read the file and find it already correct.
#[test]
fn a_static_refusal_after_a_no_op_claims_no_earlier_save() {
    let h = Harness::new();
    write(
        &h.source(),
        b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n",
    );
    let unchanged = b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n";
    write(&h.project_config(), unchanged);
    let invalid = body_file(
        &h,
        "noop-then-invalid.toml",
        b"[[sources]\nname = \"home\"\n",
    );
    let counter = h.fixtures.path().join("count-noop-static");
    let editor = script(
        &h,
        "noop-then-invalid-editor",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" = 2 ]; then cp {invalid:?} \"$last\"; fi\nexit 0\n",
            count = counter,
            invalid = invalid,
        ),
    );
    let (mut pty, mut gate) = h.spawn_edit(&editor, &[]);
    // The first attempt changes nothing: the review is declined, and the operator
    // asks for another edit anyway.
    send_answer(&mut gate, &mut pty, APPROVE_ONE, "n\r");
    wait_for(&mut pty, "no source was approved in this run", INTERACTION);
    send_answer(&mut gate, &mut pty, REEDIT, "y\r");
    // Either refusal sentence contains "was written", so this wait names the
    // boundary without assuming which claim the run makes; the assertions below are
    // what decide it.
    let refused = wait_for(&mut pty, "was written", INTERACTION);
    assert!(
        refused.contains("nothing was written"),
        "this run published nothing, so the plain sentence is the true one: {refused}"
    );
    assert!(
        !refused.contains("nothing more was written"),
        "and there is no earlier save to stand: {refused}"
    );
    assert!(
        !refused.contains("saved earlier"),
        "the earlier save is the one claim a no-op may not make: {refused}"
    );
    send_answer(&mut gate, &mut pty, REEDIT, "n\r");
    let (status, tail) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{refused}{tail}");
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().trim(),
        "2",
        "the retry ran a second editor: {tail}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        unchanged,
        "and nothing was published over the file"
    );
}

/// The oversize refusal must be followable. The review cannot be rendered on any
/// terminal, so "run `config approve`" would repeat this refusal; the sentence
/// prints the digest of the bytes this run read instead, and this row **executes**
/// the command it prints.
#[test]
fn the_oversize_advice_is_executed_by_approving_the_printed_digest() {
    let h = Harness::new();
    let source = format!("# {}\n", "a".repeat(5_000));
    write(&h.source(), source.as_bytes());
    let project = b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n";
    write(&h.project_config(), project);
    let noop = script(&h, "noop-oversize", "#!/bin/sh\nexit 0\n");
    let (mut pty, _gate) = h.spawn_edit(&noop, &[]);
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(
        output.contains("too large to approve interactively"),
        "{output}"
    );
    let digest = source_pins::sha256_hex(source.as_bytes());
    assert!(
        output.contains(&format!("--expect repo=sha256:{digest}")),
        "the advice names the typed alias and the exact bytes this run read: {output}"
    );
    assert!(
        !output.contains("run `agent-vm config approve` on a foreground terminal"),
        "that command repeats this refusal, so it is not the remedy: {output}"
    );
    // The advice is followed exactly as printed.
    let printed = printed_approve(&output);
    let mut approve = h.base_command();
    approve.args(printed.iter().skip(1));
    let approved = support::run_with_timeout(approve, Duration::from_secs(60));
    assert_eq!(
        approved.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&approved.stderr)
    );
    let manifest =
        String::from_utf8_lossy(&source_pins::manifest_bytes(&h.store_dir()).expect("a manifest"))
            .into_owned();
    assert!(manifest.contains(&digest), "{manifest}");
    // With those bytes approved, the same edit is healthy: nothing is pending.
    let (mut pty, _gate) = h.spawn_edit(&noop, &[]);
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(0), "{output}");
}

/// M4: `config approve --expect` decides the **complete** declared set, so a
/// project with another pinned source cannot be approved by the one-flag command
/// this advice used to print. The sentence names every source the run inspected,
/// and the row executes that line as printed.
#[test]
fn the_oversize_advice_names_the_complete_set_in_a_mixed_project() {
    let h = Harness::new();
    let oversize = format!("# {}\n", "a".repeat(5_000));
    let small = b"image = \"example.com/team/tools:1\"\n";
    write(&h.source(), oversize.as_bytes());
    write(&h.project_root.join("conf/other.toml"), small);
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n\
          [[sources]]\nname = \"other\"\npath = \"./conf/other.toml\"\n",
    );
    let noop = script(&h, "noop-oversize-mixed", "#!/bin/sh\nexit 0\n");
    let (mut pty, _gate) = h.spawn_edit(&noop, &[]);
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    let printed = printed_approve(&output).join(" ");
    for (alias, body) in [("repo", oversize.as_bytes()), ("other", small)] {
        assert!(
            printed.contains(&format!(
                "--expect {alias}=sha256:{}",
                source_pins::sha256_hex(body)
            )),
            "the advice must name {alias} or it cannot approve the batch: {printed}"
        );
    }
    assert!(
        output.contains("adds `--expect :dockerfile=sha256:HEX`"),
        "the advice says what a project with a Dockerfile needs as well: {output}"
    );
    let mut approve = h.base_command();
    approve.args(
        printed_approve(&output)
            .into_iter()
            .skip(1)
            .collect::<Vec<_>>(),
    );
    let approved = support::run_with_timeout(approve, Duration::from_secs(60));
    assert_eq!(
        approved.status.code(),
        Some(0),
        "{}: {printed}",
        String::from_utf8_lossy(&approved.stderr)
    );
    let manifest =
        String::from_utf8_lossy(&source_pins::manifest_bytes(&h.store_dir()).expect("a manifest"))
            .into_owned();
    for body in [oversize.as_bytes(), small] {
        assert!(
            manifest.contains(&source_pins::sha256_hex(body)),
            "both sources are approved: {manifest}"
        );
    }
}

/// The `agent-vm config approve ...` command one diagnostic quotes, as words.
///
/// The rows that execute the advice read it from here rather than rebuilding it,
/// so a message that stops being followable fails the row instead of passing it.
fn printed_approve(output: &str) -> Vec<String> {
    let opening = "`agent-vm config approve ";
    let start = output
        .find(opening)
        .unwrap_or_else(|| panic!("the diagnostic quotes no approve command: {output}"))
        + 1;
    let rest = &output[start..];
    let end = rest
        .find('`')
        .unwrap_or_else(|| panic!("the quoted command is not closed: {output}"));
    rest[..end].split_whitespace().map(str::to_owned).collect()
}

/// Wait for the child's exit, returning its status and everything it printed.
fn wait_for_exit_text(pty: &mut Pty, deadline: Duration) -> (std::process::ExitStatus, String) {
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, deadline)
        .unwrap_or_else(|error| panic!("the child did not exit: {error}\n{}", pty.transcript()));
    (status, String::from_utf8_lossy(&output).into_owned())
}

/// Wait for `path` to exist, or fail with the child's output.
fn wait_for_file(path: &Path, pty: Option<&mut Pty>, what: &str) {
    let start = std::time::Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < INTERACTION,
            "{what} never appeared ({} elapsed)",
            start.elapsed().as_secs_f32()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let _ = pty;
}

/// `true` only when the child is currently stopped (e.g. by `SIGTTOU`), which is
/// the observation a bounded wait cannot make.
fn stopped_now(pid: i32) -> bool {
    let mut status = 0;
    // SAFETY: `waitpid` with WNOHANG|WUNTRACED only reports; it reaps nothing
    // that has not exited.
    let rc = unsafe {
        libc::waitpid(
            pid as libc::pid_t,
            &mut status,
            libc::WNOHANG | libc::WUNTRACED,
        )
    };
    rc == pid && libc::WIFSTOPPED(status)
}

/// The identity the live config has, for "nothing was published" assertions.
fn live_identity(h: &Harness) -> (u64, u64, Vec<u8>) {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::symlink_metadata(h.project_config()).unwrap();
    (
        metadata.dev(),
        metadata.ino(),
        std::fs::read(h.project_config()).unwrap(),
    )
}

/// Replace `lock` with a fresh, empty lock file whose inode cannot be the old one's.
///
/// The replacement is written beside the lock and renamed over it, so both files
/// exist at once and the filesystem has no number to hand back. Unlinking first
/// lets it reuse the old number, and a row whose precondition is "a different
/// inode" would then have displaced nothing.
fn replace_the_lock(lock: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let staged = lock.with_extension("peer");
    std::fs::write(&staged, b"").unwrap();
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::rename(&staged, lock).unwrap();
}

#[test]
fn an_interrupt_observed_by_a_zero_exit_editor_publishes_nothing() {
    let h = Harness::new();
    let seed = b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    write(&h.project_config(), seed);
    let before = live_identity(&h);
    let changed = body_file(
        &h,
        "changed.toml",
        b"image = \"example.com/changed:1\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let started = h.fixtures.path().join("started");
    let got = h.fixtures.path().join("got-int");
    let editor = script(
        &h,
        "handled-int",
        &format!(
            "#!/bin/sh\nfor last; do :; done\ncp {body:?} \"$last\"\ntrap ': > {got:?}; exit 0' INT\n: > {started:?}\nwhile [ ! -e {got:?} ]; do sleep 0.02; done\nexit 0\n",
            body = changed,
            got = got,
            started = started,
        ),
    );
    let (mut pty, _gate) = h.spawn_edit(&editor, &[]);
    wait_for_file(&started, Some(&mut pty), "the editor's ready marker");
    // The editor handles the delivered group SIGINT and exits 0; the parent must
    // still refuse to publish, which is the whole point of catching it.
    signal_group(&pty, libc::SIGINT);
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(
        output.contains("the editor was interrupted by SIGINT"),
        "{output}"
    );
    assert!(output.contains("nothing was saved"), "{output}");
    assert!(got.exists(), "the editor observed the signal");
    assert_eq!(live_identity(&h), before, "nothing was published");
    // The changed bytes survive in the kept directory.
    let kept: Vec<PathBuf> = std::fs::read_dir(h._tmp.path())
        .unwrap()
        .filter_map(|entry| {
            let entry = entry.unwrap();
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("agent-vm-config-")
                .then(|| entry.path())
        })
        .collect();
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert!(kept[0].join("config.toml").exists());

    // A fresh invocation with an editor that does nothing succeeds: the veto was
    // about that delivery, not about the file.
    let noop = script(&h, "noop-again", "#!/bin/sh\nexit 0\n");
    let (mut second, _gate) = h.spawn_edit(&noop, &[]);
    let (status, output) = wait_for_exit_text(&mut second, INTERACTION);
    assert_eq!(status.code(), Some(0), "{output}");
}

#[test]
fn an_interrupt_between_the_guard_and_the_spawn_publishes_nothing() {
    let h = Harness::new();
    let seed = b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    write(&h.project_config(), seed);
    let before = live_identity(&h);
    let changed = body_file(
        &h,
        "changed-window.toml",
        b"image = \"example.com/window:1\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let editor = script(
        &h,
        "window",
        &format!(
            "#!/bin/sh\nfor last; do :; done\ncp {body:?} \"$last\"\nexit 0\n",
            body = changed
        ),
    );
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &editor)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    gate.attach(&mut cmd);
    let mut pty = Pty::spawn_controlling(
        &mut cmd,
        PROMPT,
        PtyStdio {
            stdout: PtyOutput::Terminal,
            stderr: PtyOutput::Terminal,
        },
    )
    .unwrap();
    let mut gate = gate;
    // The guard is installed and no scratch directory, editor or question exists
    // yet: a delivery here is the window the reset used to erase.
    let checkpoint = gate.wait_for("editor-guard-installed", INTERACTION);
    signal_group(&pty, libc::SIGINT);
    release(checkpoint);
    // A mutant that lost the delivery runs on to later stages: releasing them lets
    // this row report what it published instead of stalling at a checkpoint.
    gate.release_rest();
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(
        output.contains("SIGINT arrived before the editor started"),
        "the delivery is reported as what it is: no editor was interrupted: {output}"
    );
    assert_eq!(
        live_identity(&h),
        before,
        "the window's signal vetoed publication"
    );
}

/// The decision's own boundary: the first editor exited 0 and its arrival check
/// returned, the interrupt arrives at that instant, and the operator answers the
/// approval and then asks for another edit. A retry that cleared arrivals — the
/// flags this replaced did, with no bound on the window — would start a second
/// editor and publish its zero-exit result as though no interrupt had arrived.
#[test]
fn an_interrupt_after_the_decision_refuses_the_reedit_before_a_second_editor() {
    let h = Harness::new();
    // A config that loads and names one unapproved pinned source: the first
    // attempt has something to publish and a question to ask after it.
    write(
        &h.source(),
        b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n",
    );
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let changed = body_file(
        &h,
        "decided.toml",
        b"image = \"example.com/decided:1\"\n[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    // The counter makes "did a second editor start?" an observation. A second run
    // fails instead of writing: a mutant that starts it publishes or asks again, and
    // this row must fail on the counter it names rather than on a question nobody
    // answers.
    let counter = h.fixtures.path().join("count-decided");
    let editor = script(
        &h,
        "decided-editor",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" != 1 ]; then exit 3; fi\ncp {body:?} \"$last\"\nexit 0\n",
            count = counter,
            body = changed,
        ),
    );
    let (mut pty, mut gate) =
        h.spawn_edit_watching(&editor, &[], &["editor-decided", "input-discarded"]);
    let decided = gate.wait_for("editor-decided", INTERACTION);
    signal_group(&pty, libc::SIGINT);
    release(decided);
    // The first attempt publishes and asks; the operator declines the review and
    // then asks for another edit, which is what a cleared arrival would honour.
    send_answer(&mut gate, &mut pty, APPROVE_ONE, "n\r");
    wait_for(&mut pty, "no source was approved in this run", INTERACTION);
    send_answer(&mut gate, &mut pty, REEDIT, "y\r");
    // A mutant that honours the answer reaches another `editor-decided` (and
    // possibly another question): releasing every later checkpoint lets it reach
    // the editor count this row is about instead of parking at a gate nobody
    // releases.
    gate.release_rest();
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().trim(),
        "1",
        "the interrupt counts against the retry, so no second editor ran: {output}"
    );
    assert!(
        output.contains("SIGINT arrived before the editor started"),
        "{output}"
    );
    assert!(
        output.contains("nothing more was saved"),
        "the first attempt really published: {output}"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        std::fs::read(&changed).unwrap(),
        "the first attempt's bytes are live and no second attempt replaced them"
    );
}

#[test]
fn a_default_disposition_editor_killed_by_the_signal_is_reported_by_signal() {
    let h = Harness::new();
    let seed = b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    write(&h.project_config(), seed);
    let before = live_identity(&h);
    let started = h.fixtures.path().join("started-default");
    let editor = script(
        &h,
        "default-death",
        &format!(
            "#!/bin/sh\n: > {started:?}\nexec sleep 30\n",
            started = started
        ),
    );
    let (mut pty, _gate) = h.spawn_edit(&editor, &[]);
    // The editor must have started: the guard is installed just before that, and
    // a signal before it would be a different (unguarded) window.
    wait_for_file(&started, Some(&mut pty), "the editor's ready marker");
    signal_group(&pty, libc::SIGINT);
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(
        output.contains("the editor died of SIGINT"),
        "the status names the signal, not an exit code: {output}"
    );
    assert_eq!(live_identity(&h), before, "nothing was published");
}

#[test]
fn sigquit_vetoes_publication_and_the_disposition_is_restored() {
    let h = Harness::new();
    let seed = b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    write(&h.project_config(), seed);
    let before = live_identity(&h);
    let changed = body_file(
        &h,
        "quit.toml",
        b"image = \"example.com/quit:1\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let started = h.fixtures.path().join("started-quit");
    let got = h.fixtures.path().join("got-quit");
    let editor = script(
        &h,
        "handled-quit",
        &format!(
            "#!/bin/sh\nfor last; do :; done\ncp {body:?} \"$last\"\ntrap ': > {got:?}; exit 0' QUIT\n: > {started:?}\nwhile [ ! -e {got:?} ]; do sleep 0.02; done\nexit 0\n",
            body = changed,
            got = got,
            started = started,
        ),
    );
    let (mut pty, _gate) = h.spawn_edit(&editor, &[]);
    wait_for_file(&started, Some(&mut pty), "the editor's ready marker");
    signal_group(&pty, libc::SIGQUIT);
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(
        output.contains("the editor was interrupted by SIGQUIT"),
        "{output}"
    );
    assert_eq!(live_identity(&h), before);
}

#[test]
fn the_second_editor_of_one_invocation_is_still_guarded() {
    let h = Harness::new();
    let seed = b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    write(&h.project_config(), seed);
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.source(), source);
    let pending = body_file(
        &h,
        "pending.toml",
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    let changed = body_file(
        &h,
        "second.toml",
        b"image = \"example.com/second:1\"\n[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    let started = h.fixtures.path().join("started-2");
    let got = h.fixtures.path().join("got-2");
    let counter = h.fixtures.path().join("count-2");
    let editor = script(
        &h,
        "two-editors",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" = 1 ]; then cp {pending:?} \"$last\"; else cp {changed:?} \"$last\"; trap ': > {got:?}; exit 0' INT; : > {started:?}; while [ ! -e {got:?} ]; do sleep 0.02; done; fi\nexit 0\n",
            count = counter,
            pending = pending,
            changed = changed,
            got = got,
            started = started,
        ),
    );
    let (mut pty, mut gate) = h.spawn_edit(&editor, &[]);
    send_answer(&mut gate, &mut pty, APPROVE_ONE, "n\r");
    send_answer(&mut gate, &mut pty, REEDIT, "y\r");
    wait_for_file(&started, Some(&mut pty), "the second editor's ready marker");
    signal_group(&pty, libc::SIGINT);
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(
        output.contains("the editor was interrupted by SIGINT"),
        "{output}"
    );
    assert!(
        output.contains("nothing more was saved"),
        "a retry after a publish says nothing more was saved: {output}"
    );
    assert!(got.exists(), "the second editor observed the signal");
}

#[test]
fn an_approved_source_whose_catalog_fails_only_after_the_approval_exits_one() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\ntools = [\"nope\"]\n";
    write(&h.source(), source);
    let digest = source_pins::sha256_hex(source);
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    let noop = script(&h, "noop", "#!/bin/sh\nexit 0\n");
    let (mut pty, mut gate) = h.spawn_edit(&noop, &[]);
    let printed = send_answer(&mut gate, &mut pty, APPROVE_ONE, "y\r");
    assert!(
        printed.contains(&format!("current sha256:{digest}")),
        "{printed}"
    );
    let (status, tail) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{printed}{tail}");
    assert!(
        tail.contains("names no tool in this configuration file"),
        "the catalog failure after the approval is the reported reason: {tail}"
    );
    let manifest =
        String::from_utf8_lossy(&h.manifest().expect("the approval was recorded")).into_owned();
    assert!(manifest.contains(&digest), "pins recorded: {manifest}");
}

/// Spawn `config edit` under a pty with the debug gate attached, so a row can
/// interpose at a named boundary.
fn spawn_gated_edit(h: &Harness, editor: &Path) -> (Pty, ConfigGate) {
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", editor)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    gate.attach(&mut cmd);
    let pty = Pty::spawn_controlling(
        &mut cmd,
        PROMPT,
        PtyStdio {
            stdout: PtyOutput::Terminal,
            stderr: PtyOutput::Terminal,
        },
    )
    .expect("spawn `config edit` under a pty");
    (pty, gate)
}

/// Walk a gated edit to the answer boundary and send exactly one answer: each
/// earlier checkpoint is released in the order the run reaches it.
fn answer_the_review(gate: &mut ConfigGate, pty: &mut Pty, reply: &str) {
    pass(gate, "editor-guard-installed");
    pass(gate, "scratch-created");
    pass(gate, "saved-advisory-checked");
    wait_for(pty, "[y/N] ", INTERACTION);
    pass(gate, "question-rendered");
    pass(gate, "input-discarded");
    pty.write_all(reply.as_bytes());
}

/// A source whose bytes drift **after** the approval was recorded leaves the reload
/// with a pending batch it may not ask about again, and the report must carry what
/// this run recorded next to the pending fact.
#[test]
fn a_source_that_drifts_after_the_commit_refuses_as_pending_without_a_second_question() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.source(), source);
    let digest = source_pins::sha256_hex(source);
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    let noop = script(&h, "noop-drift", "#!/bin/sh\nexit 0\n");
    let (mut pty, mut gate) = spawn_gated_edit(&h, &noop);
    answer_the_review(&mut gate, &mut pty, "y\r");
    let checkpoint = gate.wait_for("approval-recorded", INTERACTION);
    // The reviewed source changes after the commit point and before the reload.
    write(
        &h.source(),
        b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n# drifted\n",
    );
    release(checkpoint);
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(
        output.contains("a pinned source is still pending"),
        "{output}"
    );
    assert!(
        output.contains("1 source(s) were approved and recorded in this run"),
        "the pending report carries what this run recorded: {output}"
    );
    assert!(
        output.contains("no second question was asked in this run"),
        "{output}"
    );
    // The approval that was recorded is the one the operator answered for.
    let manifest =
        String::from_utf8_lossy(&h.manifest().expect("the approval was recorded")).into_owned();
    assert!(manifest.contains(&digest), "{manifest}");
}

/// A `config rm` whose marker is staged **after** the approval commit is noticed by
/// the reload: the marker check is not a pre-commit-only preflight, and the message
/// says both what this run recorded and that the removal is pending.
#[test]
fn a_removal_marker_after_the_commit_is_reported_with_what_was_recorded() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.source(), source);
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    let noop = script(&h, "noop-removal", "#!/bin/sh\nexit 0\n");
    let (mut pty, mut gate) = spawn_gated_edit(&h, &noop);
    answer_the_review(&mut gate, &mut pty, "y\r");
    let checkpoint = gate.wait_for("approval-recorded", INTERACTION);
    // A removal starts after the commit and is paused with its marker live.
    let removal_gate = ConfigGate::new(h.fixtures.path());
    let mut rm = h.base_command();
    removal_gate.attach(&mut rm);
    rm.args(["config", "rm"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let removal = rm.spawn().unwrap();
    let mut removal_gate = removal_gate;
    let marked = removal_gate.wait_for("marked", INTERACTION);
    release(checkpoint);
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(
        output.contains("an interrupted `agent-vm config rm` staged its source pin removal"),
        "the reload reports the pending removal: {output}"
    );
    assert!(
        output.contains("1 source(s) were approved and recorded in this run"),
        "and what this run recorded: {output}"
    );
    // The removal has more state changes to reach; answering every later
    // checkpoint is what makes this row about the marker rather than a wedge.
    release(marked);
    removal_gate.release_rest();
    let _ = removal.wait_with_output();
}

#[test]
fn a_replacement_after_the_commit_refuses_the_reload_and_keeps_the_approval() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.source(), source);
    let digest = source_pins::sha256_hex(source);
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    let noop = script(&h, "noop-reload", "#!/bin/sh\nexit 0\n");
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &noop)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    gate.attach(&mut cmd);
    let mut pty = Pty::spawn_controlling(
        &mut cmd,
        PROMPT,
        PtyStdio {
            stdout: PtyOutput::Terminal,
            stderr: PtyOutput::Terminal,
        },
    )
    .unwrap();
    let mut gate = gate;
    pass(&mut gate, "editor-guard-installed");
    pass(&mut gate, "saved-advisory-checked");
    wait_for(&mut pty, "[y/N] ", INTERACTION);
    // The answer must be written only after the input flush, or it is the queued
    // input the flush is there to discard.
    pass(&mut gate, "question-rendered");
    pass(&mut gate, "input-discarded");
    pty.write_all(b"y\r");
    let checkpoint = gate.wait_for("approval-recorded", INTERACTION);
    // A peer publishes a replacement after the commit and before the reload.
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\ntrust = false\n# peer\n",
    );
    release(checkpoint);
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{output}");
    assert!(
        output.contains("the config changed after this run read it"),
        "this run published nothing, so `after it was saved` would be false: {output}"
    );
    assert!(
        output.contains("1 source(s) were approved and recorded in this run"),
        "the conflict carries what this run recorded, and nothing it did not: {output}"
    );
    assert!(
        !output.contains("a new approval is needed"),
        "this path never read the replacement, so it cannot say what it needs: {output}"
    );
    assert!(
        output.contains("this run did not approve or validate the current bytes"),
        "it says what it knows: {output}"
    );
    let manifest =
        String::from_utf8_lossy(&h.manifest().expect("the original approval was recorded"))
            .into_owned();
    assert!(manifest.contains(&digest), "{manifest}");
}

#[test]
fn losing_the_foreground_after_the_reedit_question_is_refused_before_the_flush() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.source(), source);
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    // A tiny C helper, started by the editor so it is in this session with the
    // pty as its controlling terminal: it waits for a marker, becomes its own
    // process group, and takes the foreground.
    let helper_src = h.fixtures.path().join("foreground.c");
    std::fs::write(
        &helper_src,
        r#"#include <unistd.h>
#include <signal.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>

/* A report is written under a temporary name and renamed into place, so the test
   observing the name sees the whole content and never a truncation. */
static void report(const char *path, const char *text) {
    char tmp[4096];
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fputs(text, f);
    fclose(f);
    rename(tmp, path);
}

int main(int argc, char **argv) {
    if (argc < 3) return 64;
    while (access(argv[1], F_OK) != 0) usleep(20000);
    /* A non-interactive shell redirects a background job's stdin from /dev/null,
       so the terminal is reached through the controlling terminal, not fd 0. */
    int tty = open("/dev/tty", O_RDWR);
    if (tty < 0) { report(argv[2], "no controlling terminal\n"); return 74; }
    /* Taking the foreground from a background group raises SIGTTOU; ignoring it
       is what lets the call happen instead of stopping this helper. */
    signal(SIGTTOU, SIG_IGN);
    signal(SIGTTIN, SIG_IGN);
    setpgid(0, 0);
    if (tcsetpgrp(tty, getpgrp()) != 0) {
        char text[64];
        snprintf(text, sizeof text, "failed %d\n", errno);
        report(argv[2], text);
        return 75;
    }
    report(argv[2], "took\n");
    sleep(5);
    return 0;
}
"#,
    )
    .unwrap();
    let helper = h.fixtures.path().join("foreground");
    let compiled = std::process::Command::new("cc")
        .arg("-O0")
        .arg("-o")
        .arg(&helper)
        .arg(&helper_src)
        .status()
        .expect("a C compiler is required by this project's build");
    assert!(compiled.success(), "compiling the foreground helper");
    let marker = h.fixtures.path().join("steal");
    let took = h.fixtures.path().join("took");
    let started = h.fixtures.path().join("helper-started");
    let editor = script(
        &h,
        "steal-foreground",
        &format!(
            "#!/bin/sh\n{helper:?} {marker:?} {took:?} &\n: > {started:?}\nexit 0\n",
            helper = helper,
            marker = marker,
            took = took,
        ),
    );
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &editor)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    gate.attach(&mut cmd);
    let mut pty = Pty::spawn_controlling(
        &mut cmd,
        PROMPT,
        PtyStdio {
            stdout: PtyOutput::Terminal,
            stderr: PtyOutput::Terminal,
        },
    )
    .unwrap();
    let pid = pty.id().expect("a live child") as i32;
    let mut gate = gate;
    pass(&mut gate, "editor-guard-installed");
    pass(&mut gate, "saved-advisory-checked");
    // The **approval** question is answered normally; the row is about the question
    // that follows it, so the foreground is stolen at the re-edit boundary.
    pass(&mut gate, "question-rendered");
    pass(&mut gate, "input-discarded");
    pty.write_all(b"n\r");
    wait_for(&mut pty, "no source was approved", INTERACTION);
    // The approval question's own flush was entered and completed; this row is about
    // the re-edit question's, so the record starts empty from here.
    gate.clear_observed();
    let checkpoint = gate.wait_for("question-rendered", INTERACTION);
    assert!(started.exists(), "the editor started the helper");
    std::fs::write(&marker, b"go").unwrap();
    wait_for_file(&took, None, "the helper taking the foreground");
    assert_eq!(
        std::fs::read_to_string(&took).unwrap(),
        "took\n",
        "the helper took the terminal's foreground group"
    );
    release(checkpoint);
    // The run's own boundary immediately before the flush. The row's claim is that
    // the flush is never entered, so this asserts on the observed stage and not on
    // the refusal sentence: a run that reaches this checkpoint has discarded queued
    // input while backgrounded, whatever it then says.
    let flush = gate.wait_for_opt("input-flush", Duration::from_secs(2));
    if let Some(stream) = flush {
        release(stream);
    }
    assert!(
        !gate.observed().iter().any(|stage| stage == "input-flush"),
        "the run entered the input flush while backgrounded: {:?}",
        pty.transcript()
    );
    let mut output = Vec::new();
    let status = pty
        .wait_for_exit(&mut output, INTERACTION)
        .unwrap_or_else(|error| {
            panic!(
                "the child neither refused nor stopped: {error}
{}",
                pty.transcript()
            )
        });
    let text = String::from_utf8_lossy(&output).into_owned();
    assert_eq!(status.code(), Some(1), "{text}");
    assert!(
        text.contains("is not the terminal's foreground process group"),
        "the explicit foreground sentence is printed: {text}"
    );
    assert!(
        !text.contains("no answer was read"),
        "no answer was read is a different outcome: {text}"
    );
    assert!(!stopped_now(pid), "the child never stopped at the flush");
    assert!(h.manifest().is_none(), "nothing was recorded");
}

#[test]
fn queued_input_before_the_flush_cannot_answer_the_reedit_question() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.source(), source);
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    // The counter makes "was a second editor started?" an observation rather than
    // a reading of the message.
    let counter = h.fixtures.path().join("count-queued");
    let noop = script(
        &h,
        "noop-queued",
        &format!(
            "#!/bin/sh\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nexit 0\n",
            count = counter,
        ),
    );
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &noop)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    gate.attach(&mut cmd);
    let mut pty = Pty::spawn_controlling(
        &mut cmd,
        PROMPT,
        PtyStdio {
            stdout: PtyOutput::Terminal,
            stderr: PtyOutput::Terminal,
        },
    )
    .unwrap();
    let mut gate = gate;
    pass(&mut gate, "editor-guard-installed");
    pass(&mut gate, "saved-advisory-checked");
    // The **approval** question: one fresh answer at its own boundary.
    pass(&mut gate, "question-rendered");
    pass(&mut gate, "input-discarded");
    pty.write_all(b"n\r");
    let declined = wait_for(&mut pty, "no source was approved", INTERACTION);
    assert!(
        h.manifest().is_none(),
        "a decline records nothing: {declined}"
    );

    // The **re-edit** question is the boundary this row is about. A `y` typed
    // before its input flush must not answer it.
    let rendered = gate.wait_for("question-rendered", INTERACTION);
    pty.write_all(b"y\r");
    release(rendered);
    let discarded = gate.wait_for("input-discarded", INTERACTION);
    // Exactly one fresh answer, sent only after the flush completed.
    pty.write_all(b"n\r");
    release(discarded);
    // A mutant that skipped the flush answers from the queued `y` and runs a second
    // editor. Releasing every later checkpoint lets it reach the counter this row
    // names instead of parking at a gate nobody releases, and the counter is
    // asserted before the exit status so the failure names the extra editor.
    gate.release_rest();
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap_or_default().trim(),
        "1",
        "the prequeued `y` was flushed instead of starting a second editor: {output}"
    );
    assert_eq!(status.code(), Some(1), "{declined}{output}");
}

#[test]
fn no_exclusive_lock_is_held_while_the_question_waits() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    write(&h.source(), source);
    // Seed `config.lock` with a real save first (the no-op branch below never
    // calls the mutating writer, so nothing else would create it), and `pins.lock`
    // with the oracle, so "absent" cannot be mistaken for "free".
    let seed_body = body_file(
        &h,
        "seed.toml",
        b"# seeded\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let seed_editor = script(
        &h,
        "seed-lock",
        &format!("#!/bin/sh\nfor last; do :; done\ncp {seed_body:?} \"$last\"\n"),
    );
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    {
        let mut cmd = h.base_command();
        cmd.args(["config", "edit"]).env("EDITOR", &seed_editor);
        let out = support::run_with_timeout(cmd, Duration::from_secs(60));
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let mut pins = source_pins::Pins::new(&h.home_root, &h.project_root);
    pins.approve_bytes(&h.source(), source);
    pins.write();
    let other = h.project_root.join("conf/second.toml");
    write(
        &other,
        b"[[tools]]\nname = \"two\"\ncommand = \"/bin/true\"\n",
    );
    write(
        &h.project_config(),
        b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n[[sources]]\nname = \"second\"\npath = \"./conf/second.toml\"\n",
    );
    let noop = script(&h, "noop-lock", "#!/bin/sh\nexit 0\n");
    let gate = ConfigGate::new(h.fixtures.path());
    let mut cmd = h.base_command();
    cmd.args(["config", "edit"])
        .env("EDITOR", &noop)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    gate.attach(&mut cmd);
    let mut pty = Pty::spawn_controlling(
        &mut cmd,
        PROMPT,
        PtyStdio {
            stdout: PtyOutput::Terminal,
            stderr: PtyOutput::Terminal,
        },
    )
    .unwrap();
    let mut gate = gate;
    pass(&mut gate, "editor-guard-installed");
    pass(&mut gate, "saved-advisory-checked");
    let checkpoint = gate.wait_for("question-rendered", INTERACTION);
    let config_lock = h.store_dir().join("config.lock");
    let pins_lock = h.store_dir().join("pins.lock");
    assert!(config_lock.exists() && pins_lock.exists());
    for lock in [&config_lock, &pins_lock] {
        let file = std::fs::OpenOptions::new().read(true).open(lock).unwrap();
        use std::os::fd::AsRawFd as _;
        // SAFETY: `flock` only takes a descriptor this test owns.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(
            rc,
            0,
            "{}: a lock is held across the question",
            lock.display()
        );
        // SAFETY: as above.
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    }
    release(checkpoint);
    pass(&mut gate, "input-discarded");
    pty.write_all(b"n\r");
    let declined = wait_for(&mut pty, "no source was approved", INTERACTION);
    wait_for(&mut pty, "Edit the project config again?", INTERACTION);
    pass(&mut gate, "question-rendered");
    pass(&mut gate, "input-discarded");
    pty.write_all(b"n\r");
    let (status, output) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{declined}{output}");
}

/// A peer replaces the saved file with **the same bytes in a new inode** while the
/// re-edit question waits. The digest still matches the revision this run
/// published; the identity does not, and the retry must refuse rather than start an
/// editor on the operator's file that is now the peer's.
#[test]
fn a_same_content_peer_rename_during_the_reedit_is_refused_on_identity() {
    let h = Harness::new();
    // Live but unloadable: that is what offers the re-edit question after a save.
    let unloadable = body_file(
        &h,
        "nope-identity.toml",
        b"image = \"nope:image\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let counter = h.fixtures.path().join("count-identity");
    let editor = script(
        &h,
        "identity-editor",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" = 1 ]; then cp {body:?} \"$last\"; fi\nexit 0\n",
            count = counter,
            body = unloadable,
        ),
    );
    let (mut pty, mut gate) = h.spawn_edit(&editor, &[]);
    let printed = wait_for(&mut pty, "Edit the project config again?", INTERACTION);
    assert!(printed.contains("saved "), "{printed}");
    // The flush has completed before the peer's rename, and the answer below is
    // sent once, after it: the interposition is the point of the row, the answer
    // still has to be the first input the run can read.
    at_answer_boundary(&mut gate);

    let bytes = std::fs::read(h.project_config()).expect("the save is live");
    let peer = h.fixtures.path().join("peer-rename.toml");
    std::fs::write(&peer, &bytes).unwrap();
    std::fs::rename(&peer, h.project_config()).unwrap();
    let peer_identity = live_identity(&h);

    // One answer, written once, after the whole question — and deliberately after
    // the peer's interposition, which is the boundary this row is about.
    pty.write_all(b"y\r");
    let (status, tail) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{printed}{tail}");
    assert!(
        tail.contains("the config changed while you were editing"),
        "the refusal names the file that moved: {tail}"
    );
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().trim(),
        "1",
        "no second editor was started on the peer's file: {tail}"
    );
    let after = live_identity(&h);
    assert_eq!(
        (after.0, after.1),
        (peer_identity.0, peer_identity.1),
        "the peer's inode is untouched"
    );
    assert_eq!(after.2, bytes);
}

/// The retry boundary is the whole store, not only the file: a peer that replaces
/// **only** `config.lock` leaves `config.toml`'s identity and digest untouched, so
/// a comparison on the revision alone would start a second editor under a
/// coordination epoch this run never published in.
#[test]
fn a_peer_that_replaces_only_the_lock_refuses_the_reedit() {
    use std::os::unix::fs::MetadataExt as _;
    let h = Harness::new();
    // Live but unloadable: that is what offers the re-edit question after a save.
    let unloadable = body_file(
        &h,
        "nope-lock.toml",
        b"image = \"nope:image\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    // A second editor would publish this, so the refusal is observed as an exit
    // status rather than as another question.
    let loadable = body_file(
        &h,
        "loadable-lock.toml",
        b"image = \"example.com/lock:1\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let counter = h.fixtures.path().join("count-lock");
    let editor = script(
        &h,
        "lock-editor",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" = 1 ]; then cp {first:?} \"$last\"; else cp {second:?} \"$last\"; fi\nexit 0\n",
            count = counter,
            first = unloadable,
            second = loadable,
        ),
    );
    let (mut pty, mut gate) = h.spawn_edit(&editor, &[]);
    let printed = wait_for(&mut pty, "Edit the project config again?", INTERACTION);
    assert!(printed.contains("saved "), "{printed}");
    at_answer_boundary(&mut gate);

    let live_before = live_identity(&h);
    let lock = h.store_dir().join("config.lock");
    let lock_before = std::fs::metadata(&lock)
        .expect("the save bootstrapped config.lock")
        .ino();
    replace_the_lock(&lock);
    let lock_after = std::fs::metadata(&lock).unwrap().ino();
    assert_ne!(lock_before, lock_after, "the lock is a different inode");

    pty.write_all(b"y\r");
    let (status, tail) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{printed}{tail}");
    assert!(
        tail.contains("the config.lock changed while you were editing"),
        "the refusal names the lock that moved, not the config: {tail}"
    );
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().trim(),
        "1",
        "no second editor was started under the peer's lock: {tail}"
    );
    assert_eq!(
        live_identity(&h),
        live_before,
        "only the lock was replaced, so the file's identity and bytes still match"
    );
    assert_eq!(
        std::fs::metadata(&lock).unwrap().ino(),
        lock_after,
        "the peer's lock is untouched"
    );
}

/// The window between the save returning and the advisory reading the store.
///
/// `save` releases `config.lock` before it returns, so the advisory's snapshot is
/// an **observation**: taken late enough to name a lock this run never held. A row
/// that replaced the lock after the advisory (the row above) passes with that gap
/// open; here the peer replaces it *inside* the gap, so an implementation that
/// adopted the observation as the retry base would accept the peer's epoch and
/// start a second editor. Only the writer's receipt refuses.
#[test]
fn a_lock_replaced_before_the_advisory_refuses_the_reedit() {
    use std::os::unix::fs::MetadataExt as _;
    let h = Harness::new();
    // Live but unloadable: that is what offers the re-edit question after a save.
    let unloadable = body_file(
        &h,
        "nope-window.toml",
        b"image = \"nope:image\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    // A second editor would publish this, so the refusal is observed as an exit
    // status rather than as another question.
    let loadable = body_file(
        &h,
        "loadable-window.toml",
        b"image = \"example.com/window:1\"\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let counter = h.fixtures.path().join("count-window");
    let editor = script(
        &h,
        "window-editor",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" = 1 ]; then cp {first:?} \"$last\"; else cp {second:?} \"$last\"; fi\nexit 0\n",
            count = counter,
            first = unloadable,
            second = loadable,
        ),
    );
    let (mut pty, mut gate) =
        h.spawn_edit_watching(&editor, &[], &["edit-published", "input-discarded"]);
    // The save has returned — its lock is released — and the advisory has not
    // looked yet.
    let published = gate.wait_for("edit-published", INTERACTION);
    let lock = h.store_dir().join("config.lock");
    let lock_before = std::fs::metadata(&lock)
        .expect("the save bootstrapped config.lock")
        .ino();
    replace_the_lock(&lock);
    let lock_after = std::fs::metadata(&lock).unwrap().ino();
    assert_ne!(lock_before, lock_after, "the lock is a different inode");
    release(published);

    let printed = send_answer(&mut gate, &mut pty, REEDIT, "y\r");
    assert!(printed.contains("saved "), "{printed}");
    // Every later checkpoint is released, so a run that accepts the peer's lock
    // reaches its second editor and its own exit status instead of stalling here:
    // the assertion below is the editor count, not a timeout.
    gate.release_rest();
    let (status, tail) = wait_for_exit_text(&mut pty, INTERACTION);
    // The editor count first: it is the property this row is named for, so a run
    // that accepted the peer's lock fails here and not on a later sentence.
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().trim(),
        "1",
        "no second editor was started under the lock this run never held: {printed}{tail}"
    );
    assert_eq!(status.code(), Some(1), "{printed}{tail}");
    assert!(
        tail.contains("the config.lock changed while you were editing"),
        "the refusal names the lock that moved, not the config: {tail}"
    );
    assert_eq!(
        std::fs::metadata(&lock).unwrap().ino(),
        lock_after,
        "the peer's lock is untouched"
    );
}

/// Every copy the run kept in its scratch root (`TMPDIR`), sorted so the rows can
/// compare them without depending on creation order.
fn kept_copies(h: &Harness) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(h._tmp.path()).unwrap() {
        let entry = entry.unwrap();
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with("agent-vm-config-")
        {
            continue;
        }
        found.push(std::fs::read(entry.path().join("config.toml")).unwrap_or_default());
    }
    found.sort();
    found
}

/// A retry after a **static refusal** re-reads the store even though this run
/// published nothing: the base is the snapshot the run started from, so a peer
/// that replaced the file is refused, and the draft is not published over it.
/// The refused attempt's directory is what holds the operator's bytes.
#[test]
fn a_static_refusal_refuses_a_replaced_file_and_keeps_the_draft() {
    let h = Harness::new();
    let seed = b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    write(&h.project_config(), seed);
    // Invalid TOML, so the first attempt is a static refusal that writes nothing.
    let draft = body_file(
        &h,
        "static-draft.toml",
        b"[[sources]]\nname = \"home\"\npath = \"oops\n",
    );
    // A second editor would publish this, so a run that starts one is visible in
    // the live bytes as well as in the counter.
    let good = body_file(
        &h,
        "static-good.toml",
        b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let counter = h.fixtures.path().join("count-static");
    let editor = script(
        &h,
        "static-draft-editor",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" = 1 ]; then cp {draft:?} \"$last\"; else cp {good:?} \"$last\"; fi\nexit 0\n",
            count = counter,
            draft = draft,
            good = good,
        ),
    );
    let (mut pty, mut gate) = h.spawn_edit(&editor, &[]);
    let printed = wait_for(&mut pty, "Edit the project config again?", INTERACTION);
    assert!(printed.contains("nothing was written"), "{printed}");
    at_answer_boundary(&mut gate);
    // A peer replaces the file after the refusal and before the answer.
    let peer =
        b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\n";
    std::fs::remove_file(h.project_config()).unwrap();
    write(&h.project_config(), peer);
    let peer_identity = live_identity(&h);

    // One answer, written once, after the whole question — and deliberately after
    // the peer's interposition, which is the boundary this row is about.
    pty.write_all(b"y\r");
    let (status, tail) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(1), "{printed}{tail}");
    assert!(
        tail.contains("the config changed while you were editing"),
        "the refusal names the file that moved: {tail}"
    );
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().trim(),
        "1",
        "no editor was started on a store this run did not start from: {tail}"
    );
    assert_eq!(
        live_identity(&h),
        peer_identity,
        "the peer's bytes stay live"
    );
    assert_eq!(
        kept_copies(&h),
        vec![std::fs::read(&draft).unwrap()],
        "the kept copy is the operator's rejected draft"
    );
}

/// A retry seeds the next editor from the operator's rejected bytes, not from the
/// file: a static refusal published nothing, so re-seeding from the file would
/// hand back the version the operator already corrected.
#[test]
fn a_retry_edits_the_operators_rejected_draft() {
    let h = Harness::new();
    let seed = b"[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n";
    write(&h.project_config(), seed);
    let draft = body_file(
        &h,
        "draft-only.toml",
        b"# the operator's own correction\n[[sources]]\nname = \"home\"\npath = \"oops\n",
    );
    let good = body_file(
        &h,
        "fixed.toml",
        b"# the operator's own correction\n[[sources]]\nname = \"home\"\npath = \"~/.config/agent-vm/config.toml\"\ntrust = true\nallow = true\n",
    );
    let seen = h.fixtures.path().join("seen-draft.toml");
    let counter = h.fixtures.path().join("count-draft");
    let editor = script(
        &h,
        "draft-editor",
        &format!(
            "#!/bin/sh\nfor last; do :; done\nn=0\n[ -f {count:?} ] && n=$(cat {count:?})\nn=$((n+1))\nprintf '%s' \"$n\" > {count:?}\nif [ \"$n\" = 1 ]; then cp {draft:?} \"$last\"; else cp \"$last\" {seen:?}; cp {good:?} \"$last\"; fi\nexit 0\n",
            count = counter,
            draft = draft,
            good = good,
            seen = seen,
        ),
    );
    let (mut pty, mut gate) = h.spawn_edit(&editor, &[]);
    let printed = send_answer(&mut gate, &mut pty, REEDIT, "y\r");
    assert!(printed.contains("nothing was written"), "{printed}");
    let (status, tail) = wait_for_exit_text(&mut pty, INTERACTION);
    assert_eq!(status.code(), Some(0), "{printed}{tail}");
    assert_eq!(
        std::fs::read(&seen).expect("the second editor recorded its input"),
        std::fs::read(&draft).unwrap(),
        "the retry edited the operator's rejected bytes, not the file's"
    );
    assert_eq!(
        std::fs::read(h.project_config()).unwrap(),
        std::fs::read(&good).unwrap(),
        "the second editor's bytes are what was published"
    );
}

/// The headless advice must be followable: the row **executes** it — approve on a
/// foreground terminal, then read the same project again — rather than asserting
/// the sentence.
#[test]
fn the_headless_advice_is_executed_by_approving_on_a_terminal() {
    for approved_alongside in [false, true] {
        let h = Harness::new();
        let first = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
        write(&h.project_root.join("conf/first.toml"), first);
        write(
            &h.project_root.join("conf/second.toml"),
            b"[[tools]]\nname = \"two\"\ncommand = \"/bin/true\"\n",
        );
        let declared = if approved_alongside {
            b"[[sources]]\nname = \"first\"\npath = \"./conf/first.toml\"\n[[sources]]\nname = \"second\"\npath = \"./conf/second.toml\"\n".to_vec()
        } else {
            b"[[sources]]\nname = \"first\"\npath = \"./conf/first.toml\"\n".to_vec()
        };
        write(&h.project_config(), &declared);
        if approved_alongside {
            let mut pins = source_pins::Pins::new(&h.home_root, &h.project_root);
            pins.approve_bytes(&h.project_root.join("conf/first.toml"), first)
                .write();
        }
        // The editor changes nothing, so the run saves nothing new and stops at
        // the pending source with no terminal to ask on.
        let noop = script(&h, "noop-headless", "#!/bin/sh\nexit 0\n");
        let mut cmd = h.base_command();
        cmd.args(["config", "edit"])
            .env("EDITOR", &noop)
            .stdin(Stdio::null());
        let out = support::run_with_timeout(cmd, Duration::from_secs(60));
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains("no source was approved in this run")
                && stderr.contains("agent-vm config approve")
                && stderr.contains("foreground terminal"),
            "the printed advice is the procedure this row executes: {stderr}"
        );

        // Executed, verbatim: `agent-vm config approve` on a foreground terminal.
        let (mut approve, mut gate, printed) = review(&h);
        send_answer(&mut gate, &mut approve, APPROVE_ONE, "y\r");
        let (status, tail) = wait_for_exit_text(&mut approve, INTERACTION);
        assert_eq!(status.code(), Some(0), "{printed}{tail}");

        // And the project now reads: a verb that refuses a pending source is the
        // observation, not the advice's wording.
        let mut show = h.base_command();
        show.args(["config", "show"]);
        let out = support::run_with_timeout(show, Duration::from_secs(60));
        let shown = String::from_utf8_lossy(&out.stdout).into_owned();
        assert_eq!(out.status.code(), Some(0), "{shown}");
        assert!(shown.contains("first"), "{shown}");
        if approved_alongside {
            assert!(shown.contains("second"), "{shown}");
        }
    }
}
