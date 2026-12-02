//! `agent-vm clipboard {get,put}` — file-backed clipboard exchange
//! between host and the agent inside the per-project sandbox.
//!
//! Design: per-project `<state>/clipboard.txt` is bind-mounted at
//! `/agent-vm-state/clipboard.txt` inside the guest. The agent
//! reads/writes that path directly; the user on the host runs
//! `agent-vm clipboard {get,put}` from the project dir to exchange.
//!
//! `get` prints the file's content to stdout. `put` reads stdin (or
//! a single positional arg) into the file. Both also exchange with
//! the system clipboard when `--sys`/`-s` is passed — host-side it's
//! `xclip` (X11) or `wl-copy`/`wl-paste` (Wayland) or
//! `pbcopy`/`pbpaste` (macOS), whichever is on PATH.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result};
use clap::{Args as ClapArgs, Subcommand};

use crate::host_paths::{GuestStateDir, MAX_GUEST_STATE_FILE_BYTES};
use crate::project::ProjectDir;
use crate::session::ProjectSession;

const CLIPBOARD_FILE: &str = "clipboard.txt";

#[derive(ClapArgs)]
pub struct Args {
    #[command(subcommand)]
    op: Op,
}

#[derive(Subcommand)]
enum Op {
    /// Print the project clipboard's contents to stdout.
    Get {
        /// Also mirror the value to the host system clipboard.
        #[arg(long, short = 's')]
        sys: bool,
    },
    /// Read stdin (or VALUE) into the project clipboard.
    Put {
        /// Single-string value to put; otherwise stdin is read.
        value: Option<String>,
        /// Also pull from the host system clipboard before writing
        /// (instead of from stdin / `value`).
        #[arg(long, short = 's')]
        sys: bool,
    },
}

pub fn run(args: Args, project: Result<ProjectDir>) -> Result<()> {
    // `main`'s one capture (ADR-0073 D5): a second read could name a second
    // project, and the clipboard file belongs to the first.
    let project = project?;
    let session = ProjectSession::for_project(&project)?;
    let guest = open_guest_state_dir(&session)?;

    match args.op {
        Op::Get { sys } => {
            let bytes = read_clipboard(&guest)?;
            std::io::stdout()
                .write_all(&bytes)
                .context("writing to stdout")?;
            if sys {
                send_to_system_clipboard(&bytes).context("syncing to system clipboard")?;
            }
        }
        Op::Put { value, sys } => {
            let bytes = if sys {
                read_from_system_clipboard().context("reading system clipboard")?
            } else if let Some(v) = value {
                v.into_bytes()
            } else {
                read_bounded(std::io::stdin(), MAX_GUEST_STATE_FILE_BYTES, "stdin")?
            };
            write_clipboard(&guest, &bytes)?;
        }
    }
    Ok(())
}

/// Probe `state_dir` with `O_NOFOLLOW` before `ensure_dirs` can create
/// subdirectories through a guest- or attacker-planted symlink.
fn open_guest_state_dir(session: &ProjectSession) -> Result<GuestStateDir> {
    let existing = GuestStateDir::open_if_present(&session.state_dir)?;
    // Clipboard runs inside the guest with no launch catalog in hand;
    // the compiled-in link list is enough for the state dirs it needs.
    session.ensure_dirs(&crate::guest_home::links(&[]))?;
    match existing {
        Some(guest) => Ok(guest),
        None => GuestStateDir::open(&session.state_dir),
    }
}

fn read_clipboard(guest: &GuestStateDir) -> Result<Vec<u8>> {
    Ok(guest.read(Path::new(CLIPBOARD_FILE))?.unwrap_or_default())
}

fn write_clipboard(guest: &GuestStateDir, bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 > MAX_GUEST_STATE_FILE_BYTES {
        anyhow::bail!("clipboard input exceeds the {MAX_GUEST_STATE_FILE_BYTES}-byte limit");
    }
    guest.atomic_write(Path::new(CLIPBOARD_FILE), bytes, 0o600)
}

fn read_bounded(reader: impl Read, max: u64, source: &str) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader
        .take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {source}"))?;
    if buf.len() as u64 > max {
        anyhow::bail!("{source} exceeds the {max}-byte limit");
    }
    Ok(buf)
}

/// First executable system-clipboard tool on PATH writes `bytes` via
/// stdin. Silently no-op if no tool is available.
fn send_to_system_clipboard(bytes: &[u8]) -> Result<()> {
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("pbcopy", &[]),
    ];
    for &(cmd, args) in candidates {
        let Some(mut command) = system_clipboard_command(cmd, args) else {
            continue;
        };
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawning {cmd}"))?;
        if let Some(mut sin) = child.stdin.take() {
            sin.write_all(bytes).ok();
        }
        let _ = child.wait();
        return Ok(());
    }
    eprintln!(
        "warning: no system clipboard tool found on PATH (wl-copy / xclip / pbcopy); skipping --sys"
    );
    Ok(())
}

fn read_from_system_clipboard() -> Result<Vec<u8>> {
    let candidates: &[(&str, &[&str])] = &[
        ("wl-paste", &["--no-newline"]),
        ("xclip", &["-o", "-selection", "clipboard"]),
        ("pbpaste", &[]),
    ];
    for &(cmd, args) in candidates {
        let Some(mut command) = system_clipboard_command(cmd, args) else {
            continue;
        };
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("running {cmd}"))?;
        let mut stdout = child
            .stdout
            .take()
            .with_context(|| format!("capturing stdout from {cmd}"))?;
        let source = format!("system clipboard output from {cmd}");
        let bytes = match read_bounded(&mut stdout, MAX_GUEST_STATE_FILE_BYTES, &source) {
            Ok(bytes) => {
                drop(stdout);
                bytes
            }
            Err(err) => {
                drop(stdout);
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        };
        let status = child.wait().with_context(|| format!("waiting for {cmd}"))?;
        if status.success() {
            return Ok(bytes);
        }
    }
    anyhow::bail!(
        "no system clipboard tool found on PATH (wl-paste / xclip / pbpaste); pass input on stdin or as a positional arg"
    );
}

fn which(cmd: &str) -> Option<PathBuf> {
    if cmd.is_empty() || cmd.contains('/') {
        return None;
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let full = dir.join(cmd);
        let Ok(meta) = std::fs::metadata(&full) else {
            continue;
        };
        if meta.is_file() && (meta.permissions().mode() & 0o111 != 0) {
            return Some(full);
        }
    }
    None
}

fn system_clipboard_command(cmd: &str, args: &[&str]) -> Option<Command> {
    let bin = which(cmd)?;
    let mut command = Command::new(&bin);
    command.args(args);
    Some(command)
}

#[cfg(test)]
mod tests {
    use std::ffi::{CString, OsString};
    use std::fs;
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::symlink;

    use super::*;

    fn test_session(state_dir: PathBuf) -> ProjectSession {
        ProjectSession {
            project_dir: state_dir.parent().unwrap_or(&state_dir).to_path_buf(),
            project_hash: "0123456789ab".to_owned(),
            state_dir,
            sandbox_name: "agent-vm-0123456789ab-test".to_owned(),
        }
    }

    fn make_fifo(path: &Path, mode: libc::mode_t) {
        let c_path = CString::new(path.as_os_str().as_bytes()).expect("fifo path has no NUL");
        // SAFETY: `c_path` is a live, NUL-terminated path and `mode` is a valid permission mask.
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), mode) };
        assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());
    }

    #[test]
    fn open_guest_state_dir_rejects_symlink_without_creating_subdirs() {
        let root = tempfile::tempdir().unwrap();

        let victim = root.path().join("victim");
        fs::create_dir(&victim).unwrap();
        let existing_sym_state = root.path().join("state-existing-sym");
        symlink(&victim, &existing_sym_state).unwrap();
        assert!(
            open_guest_state_dir(&test_session(existing_sym_state)).is_err(),
            "symlinked state_dir to existing dir must fail closed"
        );
        assert_eq!(
            fs::read_dir(&victim).unwrap().count(),
            0,
            "victim directory must remain untouched (no subdirs created)"
        );

        let missing_target = root.path().join("missing-target");
        let dangling_sym_state = root.path().join("state-dangling-sym");
        symlink(&missing_target, &dangling_sym_state).unwrap();
        let err = open_guest_state_dir(&test_session(dangling_sym_state))
            .err()
            .expect("dangling state_dir symlink must fail closed");
        assert!(
            err.chain().any(|cause| {
                matches!(
                    cause.downcast_ref::<rustix::io::Errno>(),
                    Some(&rustix::io::Errno::LOOP | &rustix::io::Errno::NOTDIR)
                )
            }),
            "expected ELOOP or ENOTDIR for dangling state_dir symlink, got: {err:#}"
        );
        assert!(!missing_target.exists());

        let absent_state = root.path().join("state-absent");
        let guest = open_guest_state_dir(&test_session(absent_state.clone()))
            .expect("absent state_dir should be provisioned and opened");
        assert!(absent_state.is_dir());
        assert_eq!(read_clipboard(&guest).unwrap(), Vec::<u8>::new());

        let reopened = open_guest_state_dir(&test_session(absent_state))
            .expect("existing real state_dir should reopen cleanly");
        assert_eq!(read_clipboard(&reopened).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn read_clipboard_returns_empty_when_absent() {
        let root = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(root.path()).unwrap();
        assert_eq!(read_clipboard(&guest).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn read_clipboard_rejects_symlinks_and_non_regular_files() {
        let root = tempfile::tempdir().unwrap();
        let state_dir = root.path().join("state");
        fs::create_dir(&state_dir).unwrap();
        let guest = GuestStateDir::open(&state_dir).unwrap();
        let entry = state_dir.join(CLIPBOARD_FILE);

        let canary = root.path().join("canary");
        fs::write(&canary, b"HOST_SECRET").unwrap();
        symlink(&canary, &entry).unwrap();
        assert!(read_clipboard(&guest).is_err());
        fs::remove_file(&entry).unwrap();

        symlink(root.path().join("missing"), &entry).unwrap();
        assert!(read_clipboard(&guest).is_err());
        fs::remove_file(&entry).unwrap();

        make_fifo(&entry, 0o600);
        let fifo_err = read_clipboard(&guest).unwrap_err();
        assert!(
            fifo_err.to_string().contains("not a regular file"),
            "unexpected FIFO error: {fifo_err:#}"
        );
        fs::remove_file(&entry).unwrap();

        fs::create_dir(&entry).unwrap();
        let dir_err = read_clipboard(&guest).unwrap_err();
        assert!(
            dir_err.to_string().contains("not a regular file"),
            "unexpected directory error: {dir_err:#}"
        );
    }

    #[test]
    fn read_clipboard_enforces_size_cap() {
        let root = tempfile::tempdir().unwrap();
        let guest = GuestStateDir::open(root.path()).unwrap();
        let entry = root.path().join(CLIPBOARD_FILE);
        let max_len = usize::try_from(MAX_GUEST_STATE_FILE_BYTES).unwrap();

        let exact = vec![b'a'; max_len];
        fs::write(&entry, &exact).unwrap();
        assert_eq!(read_clipboard(&guest).unwrap(), exact);

        let oversized = vec![b'b'; max_len + 1];
        fs::write(&entry, &oversized).unwrap();
        let err = read_clipboard(&guest).unwrap_err();
        assert!(
            err.to_string().contains("size limit"),
            "unexpected oversize error: {err:#}"
        );
    }

    #[test]
    fn write_clipboard_enforces_size_cap_and_replaces_symlink_safely() {
        let root = tempfile::tempdir().unwrap();
        let state_dir = root.path().join("state");
        fs::create_dir(&state_dir).unwrap();
        let guest = GuestStateDir::open(&state_dir).unwrap();
        let entry = state_dir.join(CLIPBOARD_FILE);
        let max_len = usize::try_from(MAX_GUEST_STATE_FILE_BYTES).unwrap();

        let oversized = vec![b'c'; max_len + 1];
        let err = write_clipboard(&guest, &oversized).unwrap_err();
        assert!(
            err.to_string().contains("byte limit"),
            "unexpected oversize error: {err:#}"
        );
        assert!(!entry.exists());

        let canary = root.path().join("canary");
        fs::write(&canary, b"UNTOUCHED").unwrap();
        symlink(&canary, &entry).unwrap();

        write_clipboard(&guest, b"replacement").unwrap();

        let meta = fs::symlink_metadata(&entry).unwrap();
        assert!(meta.file_type().is_file());
        assert!(!meta.file_type().is_symlink());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(read_clipboard(&guest).unwrap(), b"replacement");
        assert_eq!(fs::read(&canary).unwrap(), b"UNTOUCHED");
    }

    #[test]
    fn which_requires_executable_regular_file_and_rejects_invalid_inputs() {
        let mut env = crate::test_env::guard();

        assert_eq!(which(""), None);
        assert_eq!(which("dir/cmd"), None);

        env.remove_var("PATH");
        assert_eq!(which("tool"), None);

        env.set_var("PATH", "");
        assert_eq!(which("tool"), None);

        let root = tempfile::tempdir().unwrap();
        let dir1 = root.path().join("dir1");
        let dir2 = root.path().join("dir2");
        fs::create_dir_all(&dir1).unwrap();
        fs::create_dir_all(&dir2).unwrap();

        let non_exec = dir1.join("tool");
        fs::write(&non_exec, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).unwrap();

        let exec_dir = dir1.join("subdir");
        fs::create_dir(&exec_dir).unwrap();
        fs::set_permissions(&exec_dir, fs::Permissions::from_mode(0o755)).unwrap();

        let fifo = dir1.join("fifo-tool");
        make_fifo(&fifo, 0o755);

        let dangling = dir1.join("dangling-tool");
        symlink(root.path().join("missing"), &dangling).unwrap();

        env.set_var("PATH", &dir1);
        assert_eq!(which("tool"), None);
        assert_eq!(which("subdir"), None);
        assert_eq!(which("fifo-tool"), None);
        assert_eq!(which("dangling-tool"), None);

        let real_exec = dir2.join("tool");
        crate::test_fixtures::write_executable(&real_exec, "#!/bin/sh\n");

        let path_1_2 = std::env::join_paths([&dir1, &dir2]).unwrap();
        env.set_var("PATH", &path_1_2);
        assert_eq!(which("tool"), Some(real_exec.clone()));

        let link_exec = dir1.join("linked-tool");
        symlink(&real_exec, &link_exec).unwrap();
        assert_eq!(which("linked-tool"), Some(link_exec));

        let link_non_exec = dir1.join("linked-non-exec");
        symlink(&non_exec, &link_non_exec).unwrap();
        assert_eq!(which("linked-non-exec"), None);

        let link_dir = dir1.join("linked-dir");
        symlink(&exec_dir, &link_dir).unwrap();
        assert_eq!(which("linked-dir"), None);

        let mut leading_empty = OsString::from(":");
        leading_empty.push(dir2.as_os_str());
        env.set_var("PATH", &leading_empty);
        assert_eq!(which("tool"), Some(real_exec));

        env.set_var("PATH", ":");
        assert_eq!(which("tool"), None);
    }

    #[test]
    fn system_clipboard_command_sets_program_to_resolved_path() {
        let mut env = crate::test_env::guard();
        let root = tempfile::tempdir().unwrap();
        let dir1 = root.path().join("dir1");
        let dir2 = root.path().join("dir2");
        fs::create_dir_all(&dir1).unwrap();
        fs::create_dir_all(&dir2).unwrap();

        let decoy = dir1.join("wl-copy");
        fs::write(&decoy, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();

        let real = dir2.join("wl-copy");
        crate::test_fixtures::write_executable(&real, "#!/bin/sh\n");

        let path_env = std::env::join_paths([&dir1, &dir2]).unwrap();
        env.set_var("PATH", &path_env);

        let command = system_clipboard_command("wl-copy", &["--flag"]).expect("resolved command");
        assert_eq!(command.get_program(), real.as_os_str());
    }
}
