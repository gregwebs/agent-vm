//! #739 C1: what a crash at each removal state change leaves, and that a retried
//! `config rm` finishes it.
//!
//! The property is not "the sequence can be interrupted safely in theory". It is
//! three concrete states on disk, produced by killing the real binary at the real
//! state change rather than by calling a seam, and each of them has to satisfy all
//! four of these:
//!
//! 1. **no usable approval**: a review that was already answered cannot record
//!    across the crash, and a plain read reports the store as unavailable rather
//!    than healthy;
//! 2. **the bytes say so**: the assertions are on `config.toml`'s, `pins.json`'s,
//!    the snapshot's and the 144-byte `pins.lock` header's contents, never on
//!    whether a name exists;
//! 3. **the crash is retryable**: a second `config rm` completes the removal
//!    instead of reporting an absent config and exiting successfully;
//! 4. **nothing extra is created**: no marker, directory or lock appears for a
//!    project that had nothing.
//!
//! The gate is `AGENT_VM_TEST_CONFIG_GATE` (`src/config_gate.rs`), debug builds
//! only: the child announces the stage and blocks until the test answers, so
//! `SIGKILL` lands between the state changes and not at a guess.

#![cfg(unix)]
#![allow(dead_code)]

use std::{
    io::{BufRead, BufReader, Write as _},
    os::unix::net::{UnixListener, UnixStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver},
    },
    time::Duration,
};

fn agent_vm_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-vm"))
}

#[path = "support/fake_msb.rs"]
mod fake_msb;
#[path = "support/pty.rs"]
mod pty;
#[path = "support/source_pins.rs"]
mod source_pins;
#[path = "support/mod.rs"]
mod support;

use pty::{Pty, PtyOutput, PtyStdio};

const PROMPT: &[u8] = b"[y/N] ";
const INTERACTION: Duration = Duration::from_secs(30);
const CHILD_BOUND: Duration = Duration::from_secs(60);

/// The three crash points, in protocol order, with the store state each leaves.
const STAGES: [&str; 3] = ["marked", "config-unlinked", "manifest-unlinked"];

fn write(path: &Path, contents: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// One project, one scratch home, one fake runtime.
struct Harness {
    _home: tempfile::TempDir,
    _state: tempfile::TempDir,
    _project: tempfile::TempDir,
    home_root: PathBuf,
    project_root: PathBuf,
    state_root: PathBuf,
    /// The path the binary is given as its state directory: `rm` and `show` are
    /// pre-runtime, so neither may create it.
    state_dir: PathBuf,
    fake_msb: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let state = tempfile::tempdir_in("/tmp").unwrap();
        let project = support::project_tempdir();
        let home_root = home.path().canonicalize().unwrap();
        let state_root = state.path().canonicalize().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        let fake_msb = fake_msb::install_pair(home.path(), fake_msb::Mode::VersionOnly).path;
        let state_dir = state_root.join("must-not-be-created");
        Self {
            _home: home,
            _state: state,
            _project: project,
            home_root,
            project_root,
            state_root,
            state_dir,
            fake_msb,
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

    fn config(&self) -> PathBuf {
        self.store_dir().join("config.toml")
    }

    fn manifest(&self) -> PathBuf {
        self.store_dir().join("pins.json")
    }

    fn pins_lock(&self) -> PathBuf {
        self.store_dir().join("pins.lock")
    }

    /// A project config that reads one `trust = false` source.
    fn write_project(&self) {
        write(
            &self.project_config(),
            b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
        );
    }

    fn base_command(&self) -> Command {
        let mut cmd = Command::new(agent_vm_bin());
        cmd.env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", &self.home_root)
            .env("AGENT_VM_STATE_DIR", &self.state_dir)
            .env("MSB_PATH", &self.fake_msb)
            .env("GIT_CEILING_DIRECTORIES", env!("CARGO_TARGET_TMPDIR"))
            .current_dir(&self.project_root);
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut cmd = self.base_command();
        cmd.args(args);
        support::run_with_timeout(cmd, CHILD_BOUND)
    }

    /// Spawn `config rm` against `gate` and return the child.
    fn spawn_rm(&self, gate: &ConfigGate) -> Child {
        let mut cmd = self.base_command();
        gate.attach(&mut cmd);
        cmd.args(["config", "rm"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn `config rm`")
    }
}

/// The parent side of `AGENT_VM_TEST_CONFIG_GATE`.
struct ConfigGate {
    path: PathBuf,
    received: Receiver<UnixStream>,
    stop: Arc<AtomicBool>,
    acceptor: Option<std::thread::JoinHandle<()>>,
}

impl ConfigGate {
    fn new(dir: &Path) -> Self {
        std::fs::create_dir_all(dir).expect("create the gate directory");
        let path = dir.join(format!("cg{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("bind the gate socket");
        listener
            .set_nonblocking(true)
            .expect("nonblocking gate listener");
        let (sender, received) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let acceptor = std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        stream
                            .set_nonblocking(false)
                            .expect("blocking stage stream");
                        stream
                            .set_read_timeout(Some(CHILD_BOUND))
                            .expect("bounded stage read");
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
        }
    }

    fn attach(&self, command: &mut Command) {
        command.env("AGENT_VM_TEST_CONFIG_GATE", &self.path);
    }

    /// Receive the next stage, or `None` if the gate stayed quiet for `within`.
    fn try_next(&mut self, within: Duration) -> Option<(String, Checkpoint)> {
        let stream = self.received.recv_timeout(within).ok()?;
        Some((read_stage(&stream), Checkpoint(stream)))
    }

    /// Receive the next stage, failing the test if none arrives.
    fn expect(&mut self, within: Duration) -> (String, Checkpoint) {
        self.try_next(within)
            .unwrap_or_else(|| panic!("no config-gate checkpoint arrived within {within:?}"))
    }
}

impl Drop for ConfigGate {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(acceptor) = self.acceptor.take() {
            let _ = acceptor.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

fn read_stage(stream: &UnixStream) -> String {
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .expect("read a config-gate stage");
    line.trim().to_owned()
}

/// One paused checkpoint. Dropping it without a reply is a closed gate to the
/// child, which the child reports as an error rather than continuing silently.
struct Checkpoint(UnixStream);

impl Checkpoint {
    fn reply(mut self, reply: &str) {
        writeln!(self.0, "{reply}").expect("write the gate reply");
        self.0.flush().expect("flush the gate reply");
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

/// The observations the protocol needs at each crash point.
struct StoreBytes {
    config: Option<Vec<u8>>,
    manifest: Option<Vec<u8>>,
    snapshot: Option<Vec<u8>>,
    header: Vec<u8>,
}

impl StoreBytes {
    fn read(h: &Harness, digest: &str) -> Self {
        let snapshot = source_pins::snapshot_path(&h.store_dir(), digest);
        Self {
            config: std::fs::read(h.config()).ok(),
            manifest: std::fs::read(h.manifest()).ok(),
            snapshot: std::fs::read(snapshot).ok(),
            header: std::fs::read(h.pins_lock()).unwrap_or_default(),
        }
    }

    /// The marker `config rm` writes is a `rotating` record: nothing else this
    /// protocol leaves behind starts with that state.
    fn header_is_marker(&self) -> bool {
        let text = String::from_utf8_lossy(&self.header);
        text.starts_with("v=1 state=rotating ") && text.ends_with('\n')
    }

    fn header_is_live(&self) -> bool {
        String::from_utf8_lossy(&self.header).starts_with("v=1 state=live ")
    }
}

/// The hook word every stage the store uses for one source, so a crash row can
/// name the snapshot it expects to survive or vanish.
fn approved_fixture(h: &Harness) -> (String, Vec<u8>) {
    h.write_project();
    let body = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n".to_vec();
    write(&h.source(), &body);
    let digest = source_pins::sha256_hex(&body);
    let mut pins = source_pins::Pins::new(&h.home_root, &h.project_root);
    pins.approve_bytes(&h.source(), &body);
    pins.write();
    write(
        &h.config(),
        b"image = \"example.com/team:1\"\n\
          [[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
    );
    (digest, body)
}

/// Kill the child at `stage` and return the store as the crash left it.
fn crash_at(h: &Harness, stage: &str, gate: &mut ConfigGate) -> StoreBytes {
    let digest =
        source_pins::sha256_hex(&std::fs::read(h.source()).expect("the fixture's source bytes"));
    let mut child = h.spawn_rm(gate);
    // The protocol passes through the earlier stages first; let it, and stop it
    // only at the requested one.
    let checkpoint = loop {
        let (observed, checkpoint) = gate.expect(CHILD_BOUND);
        if observed == stage {
            break checkpoint;
        }
        checkpoint.reply("continue");
    };
    // The crash: SIGKILL while the process is sitting exactly between this state
    // change and the next one.
    child.kill().expect("kill `config rm` at the crash point");
    let status = child.wait().expect("reap `config rm`");
    assert!(!status.success(), "the killed child did not report success");
    drop(checkpoint);
    StoreBytes::read(h, &digest)
}

/// #739 C1, points 1-3: each state change, killed between, leaves the store in a
/// state that is exactly the announced one, and a retried `config rm` finishes it.
#[test]
fn a_crash_at_each_removal_state_change_leaves_the_announced_state() {
    for stage in STAGES {
        let h = Harness::new();
        let (digest, _body) = approved_fixture(&h);
        let before = StoreBytes::read(&h, &digest);
        assert!(
            before.manifest.is_some(),
            "the fixture must have approvals to revoke"
        );
        assert!(before.snapshot.is_some());
        assert!(before.header_is_live());

        let mut gate = ConfigGate::new(&h.state_root);
        let after = crash_at(&h, stage, &mut gate);
        drop(gate);

        // The marker precedes everything it announces, so it exists at all three
        // points and no reader may use the manifest behind it.
        assert!(
            after.header_is_marker(),
            "{stage}: the marker is the state a crash leaves: {:?}",
            String::from_utf8_lossy(&after.header)
        );
        match stage {
            "marked" => {
                assert_eq!(
                    after.config.as_deref(),
                    before.config.as_deref(),
                    "the config is untouched before its unlink"
                );
                assert_eq!(
                    after.manifest, before.manifest,
                    "the approvals' bytes are still on disk at the first state change"
                );
                assert_eq!(after.snapshot, before.snapshot);
            }
            "config-unlinked" => {
                assert!(after.config.is_none(), "the config left the first unlink");
                assert_eq!(
                    after.manifest, before.manifest,
                    "the manifest bytes are still on disk"
                );
                assert_eq!(after.snapshot, before.snapshot);
            }
            "manifest-unlinked" => {
                assert!(after.config.is_none());
                assert!(after.manifest.is_none(), "the manifest left the unlink");
                assert_eq!(
                    after.snapshot, before.snapshot,
                    "the sweep has not run yet, so the snapshot bytes are still there"
                );
            }
            other => panic!("unknown stage {other}"),
        }

        // The retry completes the removal rather than reporting an absent config
        // and exiting 0 with the approvals still staged.
        let retried = h.run(&["config", "rm"]);
        let stderr = stderr_of(&retried);
        assert_eq!(retried.status.code(), Some(0), "{stage}: {stderr}");
        let finished = StoreBytes::read(&h, &digest);
        assert!(
            finished.header_is_live(),
            "{stage}: the marker was finalized: {:?}",
            String::from_utf8_lossy(&finished.header)
        );
        assert!(finished.config.is_none());
        assert!(finished.manifest.is_none(), "{stage}: {stderr}");
        assert!(
            finished.snapshot.is_none(),
            "{stage}: the retry swept the snapshot bytes: {stderr}"
        );
        if stage == "marked" {
            assert!(
                stderr.contains("config: removed"),
                "{stage}: the retry removed the config that was still there: {stderr}"
            );
        } else {
            assert!(
                stderr.contains("finished the source pin removal"),
                "{stage}: the retry must say what it finished, not that nothing happened: {stderr}"
            );
            assert!(
                !stderr.contains("nothing was removed"),
                "{stage}: the retry reported a removal it did not do: {stderr}"
            );
        }
        assert!(
            !h.state_dir.exists(),
            "{stage}: `config` created its state directory"
        );
    }
}

/// #789 F3: the crash the finding describes — a kill after the marker is
/// finalized and inside the sweep.
///
/// The removal is complete there (no `pins.json`, a `live` header) and its
/// cleanup is not, and unlike the three points above there is no marker left to
/// adopt. So the retry cannot come from the marker: it has to be a command that
/// looks for the leftovers themselves.
#[test]
fn a_kill_inside_the_sweep_is_swept_by_the_next_removal() {
    let h = Harness::new();
    let (digest, _body) = approved_fixture(&h);
    let before = StoreBytes::read(&h, &digest);
    assert!(
        before.snapshot.is_some(),
        "the fixture must have a snapshot to leave behind"
    );

    let mut gate = ConfigGate::new(&h.state_root);
    let mut child = h.spawn_rm(&gate);
    let checkpoint = loop {
        let (observed, checkpoint) = gate.expect(CHILD_BOUND);
        if observed == "sweep-started" {
            break checkpoint;
        }
        checkpoint.reply("continue");
    };
    child.kill().expect("kill `config rm` inside the sweep");
    child.wait().expect("reap `config rm`");
    drop(checkpoint);

    let crashed = StoreBytes::read(&h, &digest);
    assert!(
        crashed.header_is_live(),
        "the marker was finalized before the sweep: {:?}",
        String::from_utf8_lossy(&crashed.header)
    );
    assert!(crashed.config.is_none(), "the config left its unlink");
    assert!(crashed.manifest.is_none(), "the manifest left its unlink");
    assert!(
        crashed.snapshot.is_some(),
        "the crash landed before the snapshot was swept"
    );

    // The retry: no marker to adopt, no config to unlink, and the leftovers are
    // the only thing left to finish.
    let retried = h.run(&["config", "rm"]);
    let stderr = stderr_of(&retried);
    assert_eq!(retried.status.code(), Some(0), "{stderr}");
    assert_eq!(
        reported_removals(&stderr),
        1,
        "the retry reports the one removal it made: {stderr}"
    );
    assert!(
        !stderr.contains("nothing was removed"),
        "the retry did not report the store as untouched: {stderr}"
    );
    assert!(
        !stderr.contains("could not be removed") && !stderr.contains("cleanup pass"),
        "every name was removed and the pass saw the end: {stderr}"
    );
    let finished = StoreBytes::read(&h, &digest);
    assert!(
        finished.snapshot.is_none(),
        "the retry swept the snapshot the crash left: {stderr}"
    );
    assert_eq!(
        finished.header, crashed.header,
        "the retry adopts a finalized store and does not rotate again"
    );
}

/// #789 F3: the 2,048-name bound is a delay, not a failure.
///
/// The revocation is complete once `pins.json` and the marker are gone, so a pass
/// that stops at the bound exits 0 and names another pass instead of exiting 1 with
/// manual-cleanup advice over a removal that already happened. It may not promise
/// that a rerun finishes: a rerun walks the directory again from its first entry.
#[test]
fn a_sweep_stopped_at_its_bound_is_resumed_instead_of_failing_the_removal() {
    let h = Harness::new();
    let (digest, _body) = approved_fixture(&h);
    // Snapshot-shaped names past the bound: not a store this release writes, but
    // exactly the directory the finding measured.
    for index in 0..2_100u32 {
        let name = format!("pin-{}-{index:064x}.toml", source_pins::STORE_ID);
        write(&h.store_dir().join(name), b"planted snapshot\n");
    }
    let planted = leftover_snapshots(&h);
    assert_eq!(planted, 2_101, "2,100 planted plus the fixture's own");

    let first = h.run(&["config", "rm"]);
    let stderr = stderr_of(&first);
    assert_eq!(first.status.code(), Some(0), "{stderr}");
    let removed = reported_removals(&stderr);
    assert!(
        (2_040..=2_048).contains(&removed),
        "the pass removes what its bound allows and no more: {removed} of {planted} in {stderr}"
    );
    assert!(
        stderr.contains("the bounded cleanup pass stopped at its bound")
            && stderr.contains("rerun `agent-vm config rm` in this project to try another"),
        "a bounded pass reports another pass, not a failure: {stderr}"
    );
    assert!(
        !stderr.contains("quiesce every agent-vm process")
            && !stderr.contains("could not be removed"),
        "the revocation is finished, so nothing is left for the operator to do by hand: {stderr}"
    );
    let after_first = leftover_snapshots(&h);
    assert_eq!(
        after_first,
        planted - removed,
        "the count it printed is the number of files that actually left: {stderr}"
    );
    assert!(StoreBytes::read(&h, &digest).manifest.is_none());

    // The rerun is the resume path: no config, no marker, leftovers only, and it
    // reports its own pass rather than claiming the directory is now empty.
    let second = h.run(&["config", "rm"]);
    let stderr = stderr_of(&second);
    assert_eq!(second.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("`pin-*.toml` snapshot file(s)") && !stderr.contains("nothing was removed"),
        "the rerun reports the pass it made: {stderr}"
    );
    assert_eq!(
        leftover_snapshots(&h),
        0,
        "the second pass finished the sweep: {stderr}"
    );
}

/// The count in the product's own removal line, so the assertion is about the
/// number an operator reads rather than one this test assumes.
fn reported_removals(stderr: &str) -> usize {
    let line = stderr
        .lines()
        .find(|line| line.contains("`pin-*.toml` snapshot file(s)"))
        .unwrap_or_else(|| panic!("a snapshot removal is reported: {stderr}"));
    line.strip_prefix("config: removed ")
        .and_then(|rest| rest.split(' ').next())
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("the removal line carries a count: {stderr}"))
}

/// How many `pin-*.toml` names the store directory holds.
fn leftover_snapshots(h: &Harness) -> usize {
    source_pins::entries(&h.store_dir())
        .iter()
        .filter(|entry| entry.starts_with("pin-") && entry.ends_with(".toml"))
        .count()
}

/// #739 C1: a replacement `config.toml` published over a live marker does not
/// make the removed approvals readable again. The peer here is a file the test
/// writes, which is exactly what a peer's publication leaves in the store.
#[test]
fn a_replacement_config_over_a_live_marker_is_refused_by_every_reader() {
    for stage in STAGES {
        let h = Harness::new();
        let (digest, _body) = approved_fixture(&h);
        let before = StoreBytes::read(&h, &digest);
        let config_bytes = before.config.clone().expect("the fixture's config bytes");
        let mut gate = ConfigGate::new(&h.state_root);
        crash_at(&h, stage, &mut gate);
        drop(gate);

        // The peer's replacement: the same config, published while the marker is
        // live. `image set-default` would be refused here (its writer's own test),
        // and the read that follows must refuse too.
        write(&h.config(), &config_bytes);
        let shown = h.run(&["config", "show"]);
        let stderr = stderr_of(&shown);
        let stdout = stdout_of(&shown);
        assert_eq!(shown.status.code(), Some(1), "{stage}: {stderr}");
        assert!(
            stderr.contains("could not be used") && stderr.contains("agent-vm config rm"),
            "{stage}: the read must fail closed and say how to finish it: {stderr}"
        );
        assert!(
            stderr.contains("deletes this project's config file"),
            "{stage}: the read must say the retry deletes the config it just asked for: {stderr}"
        );
        assert!(
            !stdout.contains("pin=approved"),
            "{stage}: a revoked approval was still reported: {stdout}"
        );
        // A read writes nothing: the marker and the peer's bytes are as they were.
        assert!(StoreBytes::read(&h, &digest).header_is_marker(), "{stage}");

        // The removal still removes the peer's config, and finishes the pin half.
        let retried = h.run(&["config", "rm"]);
        let stderr = stderr_of(&retried);
        assert_eq!(retried.status.code(), Some(0), "{stage}: {stderr}");
        assert!(
            stderr.contains("config: removed"),
            "{stage}: the peer's config was removed: {stderr}"
        );
        let finished = StoreBytes::read(&h, &digest);
        assert!(finished.header_is_live(), "{stage}");
        assert!(finished.manifest.is_none(), "{stage}");
        assert!(finished.snapshot.is_none(), "{stage}");
    }
}

/// #739 C1: a review that was already answered before the crash cannot record
/// approvals afterwards, at every crash point.
///
/// The peer is a real launch under a pty: it renders the first-use review, the
/// operator answers `y`, and the gate holds it between the answer and the commit.
/// Then `config rm` is killed at `stage`, and the peer is released. It must refuse
/// and leave the store exactly as the crash did — the approval it just reviewed is
/// not recorded.
#[test]
fn an_answered_first_use_review_cannot_record_across_the_crash() {
    for stage in STAGES {
        let h = Harness::new();
        h.write_project();
        write(
            &h.source(),
            b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n",
        );
        write(
            &h.config(),
            b"image = \"example.com/team:1\"\n\
              [[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n",
        );
        assert!(!h.manifest().exists(), "the fixture is a first use");

        let digest = source_pins::sha256_hex(
            &std::fs::read(h.source()).expect("the fixture's source bytes"),
        );
        let mut gate = ConfigGate::new(&h.state_root);
        // The peer: review, answer, block before the commit.
        let mut cmd = h.base_command();
        gate.attach(&mut cmd);
        cmd.args(["--image", "localhost:1/unused:latest", "lint"]);
        let mut pty = Pty::spawn_controlling(
            &mut cmd,
            PROMPT,
            PtyStdio {
                stdout: PtyOutput::Terminal,
                stderr: PtyOutput::Terminal,
            },
        )
        .expect("spawn the reviewing peer under a pty");
        let printed = String::from_utf8_lossy(
            &pty.wait_for_prompt(INTERACTION)
                .expect("the first-use review question"),
        )
        .into_owned();
        assert!(
            printed.contains("==> source") || printed.contains("has not been approved"),
            "{stage}: the peer reviewed before the crash: {printed}"
        );
        let peer = loop {
            pty.write_all(b"y\r");
            if let Some((observed, checkpoint)) = gate.try_next(Duration::from_millis(100)) {
                if observed == "approval-pending" {
                    break checkpoint;
                }
                // The question's own boundaries (`question-rendered`,
                // `input-discarded`) are passed here; the fence this row holds is
                // the commit's `approval-pending`.
                checkpoint.reply("continue");
            }
        };

        // The crash, at this stage.
        let mut child = h.spawn_rm(&gate);
        let checkpoint = loop {
            let (observed, checkpoint) = gate.expect(CHILD_BOUND);
            if observed == stage {
                break checkpoint;
            }
            checkpoint.reply("continue");
        };
        child.kill().expect("kill `config rm` at the crash point");
        child.wait().expect("reap `config rm`");
        drop(checkpoint);
        let crashed = StoreBytes::read(&h, &digest);
        assert!(crashed.header_is_marker(), "{stage}");

        // Release the peer: the approving commit it already answered for must be
        // refused, and nothing may be recorded.
        peer.reply("continue");
        let mut output = Vec::new();
        let status = loop {
            match pty.wait_for_exit(&mut output, Duration::from_millis(200)) {
                Ok(status) => break status,
                Err(error) if error.kind() == std::io::ErrorKind::TimedOut => continue,
                Err(error) => panic!("driving the peer to its refusal: {error}"),
            }
        };
        let reported = String::from_utf8_lossy(&output).into_owned();
        assert!(
            !status.success(),
            "{stage}: the peer recorded an approval across the crash: {reported}"
        );
        assert!(
            reported.contains("agent-vm config rm"),
            "{stage}: the refusal names the removal that must be finished: {reported}"
        );
        let after = StoreBytes::read(&h, &digest);
        assert_eq!(
            after.manifest, crashed.manifest,
            "{stage}: the refused review wrote a manifest"
        );
        assert!(
            after.header_is_marker(),
            "{stage}: the refused review rotated the marker: {:?}",
            String::from_utf8_lossy(&after.header)
        );
        assert!(
            source_pins::entries(&h.store_dir())
                .iter()
                .all(|entry| !entry.starts_with("pin-")),
            "{stage}: the refused review stored a snapshot"
        );

        // And the project is recoverable through the documented command.
        let retried = h.run(&["config", "rm"]);
        assert_eq!(
            retried.status.code(),
            Some(0),
            "{stage}: {}",
            stderr_of(&retried)
        );
        assert!(StoreBytes::read(&h, &digest).snapshot.is_none());
    }
}

/// #789 F5: a failure of the **test seam** is not a failure of the pin store.
///
/// The gate is debug-only, and the message a debug build prints when it cannot be
/// driven used to be `WriteError::Unreadable`'s — "the source pin store could not
/// be read" — which is a false diagnosis about a store that was never the reason.
/// A release build has no seam at all, so the same environment removes the config
/// and never mentions it.
#[test]
fn a_gate_that_cannot_be_driven_names_the_test_seam_not_the_pin_store() {
    let h = Harness::new();
    let (_digest, _body) = approved_fixture(&h);
    // Nothing listens at this path: the seam's first `connect` is the failure.
    let unlistening = h.state_root.join("no-such-gate.sock");
    assert!(!unlistening.exists());
    let mut cmd = h.base_command();
    cmd.env("AGENT_VM_TEST_CONFIG_GATE", &unlistening)
        .args(["config", "rm"]);
    let out = support::run_with_timeout(cmd, CHILD_BOUND);
    let stderr = stderr_of(&out);
    if !cfg!(debug_assertions) {
        // No seam: the removal is an ordinary one and must not name a test knob.
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        assert!(
            !stderr.contains("AGENT_VM_TEST_CONFIG_GATE"),
            "a release build has no gate to report: {stderr}"
        );
        return;
    }
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("AGENT_VM_TEST_CONFIG_GATE")
            && stderr.contains("this is a test-seam failure, not a fault in the source pin store"),
        "the seam is named as the failure: {stderr}"
    );
    assert!(
        !stderr.contains("the source pin store could not be read"),
        "the store was never the reason: {stderr}"
    );
    assert!(
        stderr.contains(
            "test seam failed at its marked checkpoint (No such file or directory (os error 2))"
        ),
        "the seam's own error and the stage it was at are what is reported: {stderr}"
    );
    assert!(
        stderr.contains("its removal marker is written"),
        "the state the failure left is reported, not that nothing happened: {stderr}"
    );
    assert!(
        !stderr.contains("nothing was removed from this project"),
        "the marker was written before the seam failed: {stderr}"
    );
}

/// `rm` on a project that has nothing still creates nothing: no marker, no store
/// directory, no lock, and it says so.
#[test]
fn a_project_with_nothing_is_not_marked() {
    let h = Harness::new();
    let out = h.run(&["config", "rm"]);
    let stderr = stderr_of(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("nothing was removed"), "{stderr}");
    assert!(
        !h.home_root.join(".config/agent-vm/projects").exists(),
        "rm created the projects directory"
    );
    assert!(
        !h.project_config().exists(),
        "rm created a project config path"
    );
    assert!(!h.state_dir.exists(), "rm created its state directory");
}

/// #739 finding 1/B: neither `config approve` nor `config diff` may read or
/// write across a live removal marker.
///
/// `config rm` is paused after its marker is written and before the config is
/// unlinked, so the config still exists and a naive `approve` would see an
/// ordinary project. Both commands must refuse, name the unfinished removal,
/// and leave the marker, manifest and snapshot bytes exactly as the paused
/// removal left them.
#[test]
fn diff_and_approve_refuse_across_a_live_removal_marker() {
    let h = Harness::new();
    let (digest, _body) = approved_fixture(&h);
    let mut gate = ConfigGate::new(&h.state_root);
    let mut child = h.spawn_rm(&gate);
    let (stage, checkpoint) = gate.expect(CHILD_BOUND);
    assert_eq!(stage, "marked");
    let before = StoreBytes::read(&h, &digest);
    assert!(before.header_is_marker(), "the removal is announced");

    let diff = h.run(&["config", "diff"]);
    let stderr = stderr_of(&diff);
    assert_eq!(diff.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("interrupted `agent-vm config rm`"),
        "diff names the unfinished removal: {stderr}"
    );
    assert!(
        !stderr.contains("nothing to review") && !stderr.contains("differ from"),
        "diff must not report an ordinary project: {stderr}"
    );

    let approve = h.run(&[
        "config",
        "approve",
        "--expect",
        &format!("repo=sha256:{digest}"),
    ]);
    let stderr = stderr_of(&approve);
    assert_eq!(approve.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("interrupted `agent-vm config rm`"),
        "approve names the unfinished removal: {stderr}"
    );
    assert!(
        !stderr.contains("nothing was approved by this command")
            && !stderr.contains("==> approved"),
        "approve must not commit across the removal: {stderr}"
    );

    let after = StoreBytes::read(&h, &digest);
    assert!(after.header_is_marker(), "both refusals wrote nothing");
    assert_eq!(
        after.manifest, before.manifest,
        "the manifest bytes survived"
    );
    assert_eq!(
        after.snapshot, before.snapshot,
        "the snapshot bytes survived"
    );
    assert_eq!(
        after.config, before.config,
        "the config the removal announced is untouched"
    );

    checkpoint.reply("continue");
    // The removal still passes through its later stages; answer each one so it
    // finishes instead of blocking on a gate this test is no longer watching.
    while let Some((_, checkpoint)) = gate.try_next(Duration::from_millis(500)) {
        checkpoint.reply("continue");
    }
    let status = child.wait().expect("reap `config rm`");
    assert!(status.success(), "the paused removal finishes");
}

/// #739 finding 1, the window **after** the check: a project config replaced
/// between the revision verification and the manifest rename.
///
/// The earlier row replaces the config *before* the commit starts, so it never
/// exercised the interval the correctness review found: the pin key is only the
/// source path, so an approval recorded against a live R' is inherited by R' even
/// when R' declares the same source with `allow = true` and that file's image,
/// mounts, network, defaults and tools become authority the operator never
/// reviewed.
///
/// Two properties, both from the real binary:
///
/// 1. **the writer is excluded**: at the pause the commit holds `config.lock`
///    *and* `pins.lock`, so no `ProjectConfigStore::save` can publish there. A
///    mutant that drops the pair leaves `config.lock` free at this point.
/// 2. **the replacement cannot be approved under**: the config published in the
///    window is caught by the final revision check, so the approval is refused
///    and a launch under R' gains nothing from the source.
#[test]
fn a_config_replaced_after_verification_refuses_and_records_no_approval() {
    use std::os::fd::AsRawFd as _;

    let h = Harness::new();
    h.write_project();
    write(
        &h.source(),
        b"image = \"localhost:1/repo:latest\"\n\
          [[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n",
    );
    let digest = source_pins::sha256_hex(&std::fs::read(h.source()).expect("the source bytes"));

    let mut gate = ConfigGate::new(&h.state_root);
    let mut cmd = h.base_command();
    gate.attach(&mut cmd);
    cmd.args([
        "config",
        "approve",
        "--expect",
        &format!("repo=sha256:{digest}"),
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let child = cmd.spawn().expect("spawn `config approve`");

    // The pause: the review is answered, the store is classified and the reviewed
    // revision has been verified; nothing has been published.
    let checkpoint = loop {
        let (observed, checkpoint) = gate.expect(CHILD_BOUND);
        if observed == "revision-verified" {
            break checkpoint;
        }
        checkpoint.reply("continue");
    };

    // Property 1: the pair is held here, so the config writer cannot publish a
    // replacement in this interval. A `flock` from this process is a real second
    // holder: `flock` is per open file description, not per process.
    for held in [h.config().with_file_name("config.lock"), h.pins_lock()] {
        let peer = match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&held)
        {
            Ok(peer) => peer,
            Err(error) => panic!(
                "{}: the paused commit never took it ({error})",
                held.display()
            ),
        };
        assert_eq!(
            unsafe { libc::flock(peer.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            -1,
            "{} is not held by the paused commit",
            held.display()
        );
    }

    // Property 2: R' names the same source path and digest, and declares it
    // `allow = true`, so the approval the review is about to record would make
    // that source's authority live. A same-user write is the one replacement no
    // lock can stop (ADR-0078's accepted residual), so the final revision check
    // is what has to catch it.
    let r_prime = b"[[sources]]\nname = \"repo\"\npath = \"./conf/agent-vm.toml\"\n\
                    trust = false\nallow = true\n";
    write(&h.config(), r_prime);
    checkpoint.reply("continue");

    let refused = child.wait_with_output().expect("reap `config approve`");
    let stderr = stderr_of(&refused);
    assert_eq!(
        refused.status.code(),
        Some(1),
        "the approval was recorded under a config nobody reviewed: {stderr}"
    );
    assert!(
        stderr.contains("this project's config was replaced"),
        "the refusal names the replaced config: {stderr}"
    );
    assert!(
        !h.manifest().exists(),
        "a refused approval publishes no manifest"
    );

    // And a launch under R' gains nothing: the source is still unreviewed, so the
    // load refuses before the authority-bearing tier is built, and neither the
    // source's image nor its tool reaches the launch.
    let show = h.run(&["config", "show"]);
    let shown = stdout_of(&show) + &stderr_of(&show);
    assert_eq!(show.status.code(), Some(1), "{shown}");
    assert!(
        shown.contains("not approved") || shown.contains("config approve"),
        "R' is refused as an unapproved source: {shown}"
    );
    assert!(
        !shown.contains("localhost:1/repo:latest"),
        "R' adopted the source's image: {shown}"
    );
    let launched = h.run(&["lint"]);
    let launch_notes = stdout_of(&launched) + &stderr_of(&launched);
    assert_eq!(launched.status.code(), Some(1), "{launch_notes}");
    assert!(
        !launch_notes.contains("localhost:1/repo:latest"),
        "a launch under R' gained the source's authority: {launch_notes}"
    );
}

/// #863 B08 / D4: the store directory renamed aside and replaced at its path by
/// a copy with the same bytes, between the first revision check and the rename.
///
/// The reviewed revision is re-read **through the store descriptor the commit's
/// locks were taken in**, so the copy at the store's old path is not the file
/// this commit is looking at: the commit re-checks the held store's live name
/// instead and reports the store as replaced (`Displaced`), not the config
/// (`ConfigReplaced`). HEAD's pathname re-read sees only the copy and blames the
/// config.
#[test]
fn a_store_replaced_by_a_same_bytes_copy_after_verification_is_displaced() {
    let h = Harness::new();
    h.write_project();
    write(
        &h.source(),
        b"image = \"localhost:1/repo:latest\"\n\
          [[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n",
    );
    let digest = source_pins::sha256_hex(&std::fs::read(h.source()).expect("the source bytes"));

    let mut gate = ConfigGate::new(&h.state_root);
    let mut cmd = h.base_command();
    gate.attach(&mut cmd);
    cmd.args([
        "config",
        "approve",
        "--expect",
        &format!("repo=sha256:{digest}"),
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let child = cmd.spawn().expect("spawn `config approve`");

    // The pause: the review is answered, the store is classified and the reviewed
    // revision has been verified; nothing has been published.
    let checkpoint = loop {
        let (observed, checkpoint) = gate.expect(CHILD_BOUND);
        if observed == "revision-verified" {
            break checkpoint;
        }
        checkpoint.reply("continue");
    };

    // A peer moves the store aside and puts a same-bytes copy of `config.toml` at
    // the store's old path: every byte and both declarations are unchanged.
    use std::os::unix::fs::PermissionsExt as _;
    let store = h.store_dir();
    let aside = store.with_extension("aside");
    std::fs::rename(&store, &aside).expect("move the store aside");
    std::fs::create_dir(&store).expect("recreate the store path");
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o700)).expect("store mode");
    let copy = store.join("config.toml");
    write(
        &copy,
        &std::fs::read(aside.join("config.toml")).expect("the reviewed bytes"),
    );
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600)).expect("config mode");
    checkpoint.reply("continue");

    let refused = child.wait_with_output().expect("reap `config approve`");
    let stderr = stderr_of(&refused);
    assert_eq!(
        refused.status.code(),
        Some(1),
        "the approval was recorded against a store that is no longer at its path: {stderr}"
    );
    assert!(
        stderr.contains("the source pin store was replaced while it was open"),
        "the refusal names the replaced store: {stderr}"
    );
    assert!(
        !stderr.contains("this project's config was replaced"),
        "the refusal blames the config, not the store: {stderr}"
    );
    assert!(
        !store.join("pins.json").exists() && !aside.join("pins.json").exists(),
        "a refused approval publishes no manifest"
    );
}
