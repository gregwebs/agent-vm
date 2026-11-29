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
const INTERACTION: Duration = Duration::from_secs(30);

fn write(path: &Path, contents: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
}

struct Harness {
    _home: tempfile::TempDir,
    _state: tempfile::TempDir,
    _project: tempfile::TempDir,
    home_root: PathBuf,
    project_root: PathBuf,
    state_root: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let state = tempfile::tempdir_in("/tmp").unwrap();
        let project = support::project_tempdir();
        let home_root = home.path().canonicalize().unwrap();
        let state_root = state.path().canonicalize().unwrap();
        let project_root = project.path().canonicalize().unwrap();
        Self {
            _home: home,
            _state: state,
            _project: project,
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
            .env("MSB_PATH", "/nonexistent/msb")
            .env("GIT_CEILING_DIRECTORIES", env!("CARGO_TARGET_TMPDIR"))
            .current_dir(&self.project_root);
        cmd
    }
}

/// Spawn `config approve` under a fresh pty and wait for its question.
fn review(h: &Harness) -> (Pty, String) {
    let mut cmd = h.base_command();
    cmd.args(["config", "approve"])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    let mut pty = Pty::spawn_controlling(
        &mut cmd,
        PROMPT,
        PtyStdio {
            stdout: PtyOutput::Terminal,
            stderr: PtyOutput::Terminal,
        },
    )
    .expect("spawn `config approve` under a pty");
    let printed = pty
        .wait_for_prompt(INTERACTION)
        .expect("the review question appears");
    (pty, String::from_utf8_lossy(&printed).into_owned())
}

/// Answer an already-visible prompt and read to the child's exit.
fn answer(pty: &mut Pty, reply: &str) -> (std::process::ExitStatus, String) {
    let mut output = Vec::new();
    let start = std::time::Instant::now();
    loop {
        pty.write_all(reply.as_bytes());
        match pty.wait_for_exit(&mut output, Duration::from_millis(50)) {
            Ok(status) => return (status, String::from_utf8_lossy(&output).into_owned()),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                assert!(
                    start.elapsed() < INTERACTION,
                    "the child never consumed the answer within {INTERACTION:?}: {error}"
                );
            }
            Err(error) => panic!("driving the pty answer: {error}"),
        }
    }
}

#[test]
fn approve_reviews_then_records() {
    let h = Harness::new();
    let source = b"[[tools]]\nname = \"lint\"\ncommand = \"/bin/true\"\n";
    let digest = h.write_fixture(source);
    let (mut pty, printed) = review(&h);
    assert!(
        printed.contains("==> source") && printed.contains("never approved"),
        "the review is shown before the question: {printed}"
    );
    assert!(
        printed.contains(&format!("current sha256:{digest}")),
        "the review names the digest the answer approves: {printed}"
    );

    let (status, after) = answer(&mut pty, "y\r");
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
    let (mut pty, printed) = review(&h);
    assert!(printed.contains("==> source"), "{printed}");
    let (status, after) = answer(&mut pty, "n\r");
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
