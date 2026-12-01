//! Black-box CLI integration tests for `agent-vm clipboard {get,put}` (issue #800).
//!
//! Runs the real compiled `agent-vm` binary with isolated `HOME`,
//! `AGENT_VM_STATE_DIR`, `cwd`, and `PATH` (strictly excluding `/usr/bin` so
//! system clipboard tools like `pbcopy`/`pbpaste` cannot satisfy `--sys`).

#[path = "support/mod.rs"]
mod support;

use std::fs::{self, File};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

const MAX_CLIPBOARD_BYTES: usize = 8 * 1024 * 1024;
const CHILD_TIMEOUT: Duration = Duration::from_secs(15);

struct ClipboardFixture {
    _root: TempDir,
    home: PathBuf,
    state_root: PathBuf,
    cwd: TempDir,
    state_dir: PathBuf,
    bin_primary: PathBuf,
    bin_secondary: PathBuf,
}

impl ClipboardFixture {
    fn new() -> Self {
        let root = tempfile::tempdir_in(support::workspace_tmpdir()).expect("create fixture root");
        let home = root.path().join("home");
        let state_root = root.path().join("state");
        let bin_primary = root.path().join("bin1");
        let bin_secondary = root.path().join("bin2");
        fs::create_dir_all(&home).expect("create home");
        fs::create_dir_all(&state_root).expect("create state_root");
        fs::create_dir_all(&bin_primary).expect("create bin1");
        fs::create_dir_all(&bin_secondary).expect("create bin2");

        let cwd = support::project_tempdir();
        let canonical_cwd = cwd.path().canonicalize().expect("canonicalize cwd");
        let hex: String = Sha256::digest(canonical_cwd.as_os_str().as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let state_dir = state_root.join(&hex[..12]);

        Self {
            _root: root,
            home,
            state_root,
            cwd,
            state_dir,
            bin_primary,
            bin_secondary,
        }
    }

    fn command(&self, args: &[&str], path_env: &str) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agent-vm"));
        cmd.args(args)
            .current_dir(self.cwd.path())
            .env_clear()
            .env("HOME", &self.home)
            .env("AGENT_VM_STATE_DIR", &self.state_root)
            .env("XDG_STATE_HOME", self._root.path().join("xdg-state"))
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("TMPDIR", self._root.path())
            .env("PATH", path_env);
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        let cmd = self.command(args, "");
        support::run_with_timeout(cmd, CHILD_TIMEOUT)
    }

    fn run_with_path(&self, args: &[&str], path_env: &str) -> Output {
        let cmd = self.command(args, path_env);
        support::run_with_timeout(cmd, CHILD_TIMEOUT)
    }

    fn run_stdin_small(&self, args: &[&str], input: &str) -> Output {
        let cmd = self.command(args, "");
        support::run_with_input(cmd, Some(input), CHILD_TIMEOUT)
    }

    fn run_stdin_file(&self, args: &[&str], payload: &[u8]) -> Output {
        let payload_path = self._root.path().join("stdin-payload.bin");
        fs::write(&payload_path, payload).expect("write stdin payload file");
        let file = File::open(&payload_path).expect("open stdin payload file");
        let mut cmd = self.command(args, "");
        cmd.stdin(Stdio::from(file));
        support::run_with_timeout(cmd, CHILD_TIMEOUT)
    }
}

fn write_script(path: &Path, body: &str, mode: u32) {
    fs::write(path, body).expect("write test script");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod test script");
}

#[test]
fn clipboard_get_absent_returns_empty_stdout_and_stderr_and_exits_zero() {
    let f = ClipboardFixture::new();
    let out = f.run(&["clipboard", "get"]);
    assert!(
        out.status.success(),
        "expected exit 0, got {:?}; stderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty(), "expected empty stdout");
    assert!(
        out.stderr.is_empty(),
        "expected empty stderr, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn clipboard_put_and_get_round_trip_via_arg_and_stdin() {
    let f = ClipboardFixture::new();

    let put_arg = f.run(&["clipboard", "put", "hello-arg"]);
    assert!(
        put_arg.status.success(),
        "put arg failed: {}",
        String::from_utf8_lossy(&put_arg.stderr)
    );
    let get_arg = f.run(&["clipboard", "get"]);
    assert!(get_arg.status.success());
    assert_eq!(get_arg.stdout, b"hello-arg");

    let clipboard_file = f.state_dir.join("clipboard.txt");
    let meta = fs::symlink_metadata(&clipboard_file).expect("stat clipboard.txt");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let put_small = f.run_stdin_small(&["clipboard", "put"], "hello-stdin\nline2");
    assert!(put_small.status.success());
    let get_small = f.run(&["clipboard", "get"]);
    assert!(get_small.status.success());
    assert_eq!(get_small.stdout, b"hello-stdin\nline2");

    // Exact 8 MiB payload via Stdio::from(file) + run_with_timeout.
    let exact_max = vec![b'x'; MAX_CLIPBOARD_BYTES];
    let put_max = f.run_stdin_file(&["clipboard", "put"], &exact_max);
    assert!(
        put_max.status.success(),
        "put 8 MiB failed: {}",
        String::from_utf8_lossy(&put_max.stderr)
    );
    let get_max = f.run(&["clipboard", "get"]);
    assert!(
        get_max.status.success(),
        "get 8 MiB failed: {}",
        String::from_utf8_lossy(&get_max.stderr)
    );
    assert_eq!(get_max.stdout.len(), MAX_CLIPBOARD_BYTES);
    assert_eq!(get_max.stdout, exact_max);
}

#[test]
fn clipboard_get_rejects_symlink_to_host_secret_and_dev_zero_without_spawning_sys() {
    let f = ClipboardFixture::new();
    // Provision real state_dir first.
    assert!(f.run(&["clipboard", "get"]).status.success());

    let canary = f._root.path().join("host-secret");
    fs::write(&canary, b"SECRET_HOST_CREDENTIAL").expect("write host canary");
    let clipboard_file = f.state_dir.join("clipboard.txt");
    symlink(&canary, &clipboard_file).expect("symlink clipboard.txt -> canary");

    let sys_marker = f._root.path().join("sys-invoked");
    let wl_copy = f.bin_primary.join("wl-copy");
    write_script(
        &wl_copy,
        &format!("#!/bin/sh\nprintf 'ran' > '{}'\n", sys_marker.display()),
        0o755,
    );
    let isolated_path = f.bin_primary.to_string_lossy().into_owned();

    let out = f.run(&["clipboard", "get"]);
    assert!(!out.status.success(), "symlinked clipboard.txt must fail");
    assert!(
        out.stdout.is_empty(),
        "symlink failure must emit zero stdout bytes"
    );

    let out_sys = f.run_with_path(&["clipboard", "get", "--sys"], &isolated_path);
    assert!(
        !out_sys.status.success(),
        "symlinked clipboard.txt with --sys must fail"
    );
    assert!(out_sys.stdout.is_empty());
    assert!(
        !sys_marker.exists(),
        "--sys clipboard helper must never run when read_clipboard fails"
    );

    // Symlink to /dev/zero must fail closed without OOM/hang.
    fs::remove_file(&clipboard_file).expect("remove canary symlink");
    symlink(Path::new("/dev/zero"), &clipboard_file).expect("symlink clipboard.txt -> /dev/zero");
    let out_zero = f.run(&["clipboard", "get"]);
    assert!(!out_zero.status.success(), "/dev/zero symlink must fail");
    assert!(out_zero.stdout.is_empty());

    // Symlinked state_dir itself (existing target and dangling) must fail closed
    // before ensure_dirs mutates the target.
    let f_sym_state = ClipboardFixture::new();
    let victim_dir = f_sym_state._root.path().join("victim");
    fs::create_dir_all(&victim_dir).expect("create victim dir");
    symlink(&victim_dir, &f_sym_state.state_dir).expect("symlink state_dir -> victim");

    assert!(!f_sym_state.run(&["clipboard", "get"]).status.success());
    assert!(
        !f_sym_state
            .run(&["clipboard", "put", "nope"])
            .status
            .success()
    );
    assert_eq!(
        fs::read_dir(&victim_dir).expect("read victim dir").count(),
        0,
        "symlinked state_dir target must remain completely untouched"
    );

    let f_dangling_state = ClipboardFixture::new();
    let missing_target = f_dangling_state._root.path().join("does-not-exist");
    symlink(&missing_target, &f_dangling_state.state_dir).expect("dangling state_dir symlink");
    assert!(!f_dangling_state.run(&["clipboard", "get"]).status.success());
    assert!(
        !f_dangling_state
            .run(&["clipboard", "put", "nope"])
            .status
            .success()
    );
    assert!(
        !missing_target.exists(),
        "dangling state_dir symlink target must not be created"
    );
}

#[test]
fn clipboard_get_rejects_fifo_and_directory_without_blocking() {
    let f = ClipboardFixture::new();
    assert!(f.run(&["clipboard", "get"]).status.success());

    let clipboard_file = f.state_dir.join("clipboard.txt");
    let fifo_cstr = std::ffi::CString::new(clipboard_file.as_os_str().as_bytes())
        .expect("fifo path has no NUL");
    // SAFETY: `fifo_cstr` is a live, NUL-terminated path and `0o600` is a valid permission mask.
    let rc = unsafe { libc::mkfifo(fifo_cstr.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed: {}", std::io::Error::last_os_error());

    let out_fifo = f.run(&["clipboard", "get"]);
    assert!(
        !out_fifo.status.success(),
        "FIFO at clipboard.txt must fail"
    );
    assert!(out_fifo.stdout.is_empty());

    fs::remove_file(&clipboard_file).expect("remove fifo");
    fs::create_dir(&clipboard_file).expect("create directory at clipboard.txt");
    let out_dir = f.run(&["clipboard", "get"]);
    assert!(
        !out_dir.status.success(),
        "directory at clipboard.txt must fail"
    );
    assert!(out_dir.stdout.is_empty());
}

#[test]
fn clipboard_enforces_size_cap_on_get_and_put() {
    let f = ClipboardFixture::new();
    assert!(f.run(&["clipboard", "put", "prior"]).status.success());

    let clipboard_file = f.state_dir.join("clipboard.txt");
    let oversized = vec![b'z'; MAX_CLIPBOARD_BYTES + 1];
    fs::write(&clipboard_file, &oversized).expect("write oversized clipboard.txt");

    let out_get = f.run(&["clipboard", "get"]);
    assert!(
        !out_get.status.success(),
        "get on oversized clipboard.txt must fail"
    );
    assert!(out_get.stdout.is_empty());

    assert!(f.run(&["clipboard", "put", "prior"]).status.success());
    let out_put = f.run_stdin_file(&["clipboard", "put"], &oversized);
    assert!(
        !out_put.status.success(),
        "put on oversized stdin must fail"
    );
    let out_after = f.run(&["clipboard", "get"]);
    assert!(out_after.status.success());
    assert_eq!(
        out_after.stdout, b"prior",
        "rejected oversized put must leave prior clipboard untouched"
    );
}

#[test]
fn clipboard_put_replaces_symlink_without_modifying_target() {
    let f = ClipboardFixture::new();
    assert!(f.run(&["clipboard", "get"]).status.success());

    let canary = f._root.path().join("canary");
    fs::write(&canary, b"UNTOUCHED").expect("write canary");
    let clipboard_file = f.state_dir.join("clipboard.txt");
    symlink(&canary, &clipboard_file).expect("symlink clipboard.txt -> canary");

    let out = f.run(&["clipboard", "put", "replacement"]);
    assert!(
        out.status.success(),
        "put replacing symlink failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let meta = fs::symlink_metadata(&clipboard_file).expect("lstat clipboard.txt");
    assert!(
        meta.file_type().is_file(),
        "clipboard.txt must be regular file"
    );
    assert!(!meta.file_type().is_symlink());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::read(&clipboard_file).expect("read clipboard.txt"),
        b"replacement"
    );
    assert_eq!(
        fs::read(&canary).expect("read canary"),
        b"UNTOUCHED",
        "symlink target must remain unmodified"
    );
}

#[test]
fn clipboard_sys_skips_non_executable_and_runs_executable_fallback() {
    let f = ClipboardFixture::new();
    assert!(f.run(&["clipboard", "put", "seed-bytes"]).status.success());

    let decoy_marker = f._root.path().join("non-exec-ran");
    let real_capture = f._root.path().join("exec-capture");
    let decoy_wl_copy = f.bin_primary.join("wl-copy");
    let real_wl_copy = f.bin_secondary.join("wl-copy");

    write_script(
        &decoy_wl_copy,
        &format!("#!/bin/sh\nprintf 'bad' > '{}'\n", decoy_marker.display()),
        0o644,
    );
    write_script(
        &real_wl_copy,
        &format!("#!/bin/sh\n/bin/cat > '{}'\n", real_capture.display()),
        0o755,
    );

    let combined_path = format!("{}:{}", f.bin_primary.display(), f.bin_secondary.display());
    let out = f.run_with_path(&["clipboard", "get", "--sys"], &combined_path);
    assert!(
        out.status.success(),
        "clipboard get --sys failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!decoy_marker.exists(), "0644 decoy must not be executed");
    assert_eq!(
        fs::read(&real_capture).expect("read captured sys bytes"),
        b"seed-bytes"
    );

    // Only 0644 wl-copy on PATH -> warning + skip, exit 0.
    let only_primary = f.bin_primary.to_string_lossy().into_owned();
    let out_warn = f.run_with_path(&["clipboard", "get", "--sys"], &only_primary);
    assert!(out_warn.status.success());
    let stderr_warn = String::from_utf8_lossy(&out_warn.stderr);
    assert!(
        stderr_warn.contains("no system clipboard tool found on PATH"),
        "expected no-tool warning on stderr, got: {stderr_warn}"
    );
    assert!(!decoy_marker.exists());

    // Only 0644 wl-paste on PATH -> put --sys exits non-zero.
    let decoy_wl_paste = f.bin_primary.join("wl-paste");
    write_script(
        &decoy_wl_paste,
        "#!/bin/sh\nprintf 'should-not-run'\n",
        0o644,
    );
    let out_paste = f.run_with_path(&["clipboard", "put", "--sys"], &only_primary);
    assert!(
        !out_paste.status.success(),
        "0644 wl-paste must not satisfy put --sys"
    );

    // 0644 wl-paste in primary + 0755 wl-paste in secondary -> skips 0644, uses secondary.
    let real_wl_paste = f.bin_secondary.join("wl-paste");
    write_script(
        &real_wl_paste,
        "#!/bin/sh\nprintf 'from-real-wl-paste'\n",
        0o755,
    );
    let out_paste_fallback = f.run_with_path(&["clipboard", "put", "--sys"], &combined_path);
    assert!(
        out_paste_fallback.status.success(),
        "put --sys fallback failed: {}",
        String::from_utf8_lossy(&out_paste_fallback.stderr)
    );
    let get_after_sys_put = f.run(&["clipboard", "get"]);
    assert!(get_after_sys_put.status.success());
    assert_eq!(get_after_sys_put.stdout, b"from-real-wl-paste");
}

#[test]
fn clipboard_sys_put_enforces_exact_size_cap_boundary() {
    let f = ClipboardFixture::new();
    let wl_paste = f.bin_primary.join("wl-paste");
    let isolated_path = f.bin_primary.to_string_lossy().into_owned();

    // Pure /bin/sh builtins: 16 doublings => 65536 bytes; 128 writes => exact 8 MiB (8,388,608).
    write_script(
        &wl_paste,
        "#!/bin/sh\n\
         s='a'\n\
         i=0\n\
         while [ \"$i\" -lt 16 ]; do\n\
           s=\"$s$s\"\n\
           i=$((i + 1))\n\
         done\n\
         n=0\n\
         while [ \"$n\" -lt 128 ]; do\n\
           printf '%s' \"$s\"\n\
           n=$((n + 1))\n\
         done\n",
        0o755,
    );
    let out_exact = f.run_with_path(&["clipboard", "put", "--sys"], &isolated_path);
    assert!(
        out_exact.status.success(),
        "exact 8 MiB --sys output must succeed: {}",
        String::from_utf8_lossy(&out_exact.stderr)
    );
    let saved = fs::read(f.state_dir.join("clipboard.txt")).expect("read clipboard.txt");
    assert_eq!(saved.len(), MAX_CLIPBOARD_BYTES);

    // 8 MiB + 1 byte (8,388,609) must fail closed and leave prior 8 MiB file untouched.
    write_script(
        &wl_paste,
        "#!/bin/sh\n\
         s='b'\n\
         i=0\n\
         while [ \"$i\" -lt 16 ]; do\n\
           s=\"$s$s\"\n\
           i=$((i + 1))\n\
         done\n\
         n=0\n\
         while [ \"$n\" -lt 128 ]; do\n\
           printf '%s' \"$s\"\n\
           n=$((n + 1))\n\
         done\n\
         printf 'b'\n",
        0o755,
    );
    let out_over = f.run_with_path(&["clipboard", "put", "--sys"], &isolated_path);
    assert!(
        !out_over.status.success(),
        "8 MiB + 1 --sys output must fail closed"
    );
    let stderr = String::from_utf8_lossy(&out_over.stderr);
    assert!(
        stderr.contains("exceeds the"),
        "expected size-limit error on stderr, got: {stderr}"
    );
    let after = fs::read(f.state_dir.join("clipboard.txt")).expect("read clipboard.txt after");
    assert_eq!(after.len(), MAX_CLIPBOARD_BYTES);
    assert!(after.iter().all(|&b| b == b'a'));
}

#[test]
fn clipboard_sys_put_rejects_oversized_tool_output() {
    let f = ClipboardFixture::new();
    let wl_paste = f.bin_primary.join("wl-paste");
    // Pure /bin/sh builtins: 16 doublings => 65536 bytes; 129 writes => 8,454,144 (> 8 MiB).
    write_script(
        &wl_paste,
        "#!/bin/sh\n\
         s='a'\n\
         i=0\n\
         while [ \"$i\" -lt 16 ]; do\n\
           s=\"$s$s\"\n\
           i=$((i + 1))\n\
         done\n\
         n=0\n\
         while [ \"$n\" -lt 129 ]; do\n\
           printf '%s' \"$s\"\n\
           n=$((n + 1))\n\
         done\n",
        0o755,
    );

    let isolated_path = f.bin_primary.to_string_lossy().into_owned();
    let out = f.run_with_path(&["clipboard", "put", "--sys"], &isolated_path);
    assert!(
        !out.status.success(),
        "oversized --sys output must fail closed"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("exceeds the"),
        "expected size-limit error on stderr, got: {stderr}"
    );
    assert!(
        !f.state_dir.join("clipboard.txt").exists(),
        "rejected oversized --sys put must not create clipboard.txt"
    );
}

#[test]
fn clipboard_sys_put_falls_through_when_candidate_exits_nonzero() {
    let f = ClipboardFixture::new();
    let failing_wl_paste = f.bin_primary.join("wl-paste");
    let working_xclip = f.bin_secondary.join("xclip");

    write_script(
        &failing_wl_paste,
        "#!/bin/sh\nprintf 'stale-partial'\nexit 1\n",
        0o755,
    );
    write_script(
        &working_xclip,
        "#!/bin/sh\n\
         if [ \"$1\" = '-o' ] && [ \"$2\" = '-selection' ] && [ \"$3\" = 'clipboard' ]; then\n\
           printf 'from-xclip-fallback'\n\
         else\n\
           exit 2\n\
         fi\n",
        0o755,
    );

    let combined_path = format!("{}:{}", f.bin_primary.display(), f.bin_secondary.display());
    let out = f.run_with_path(&["clipboard", "put", "--sys"], &combined_path);
    assert!(
        out.status.success(),
        "put --sys should fall through from failing wl-paste to xclip; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let get_out = f.run(&["clipboard", "get"]);
    assert!(get_out.status.success());
    assert_eq!(get_out.stdout, b"from-xclip-fallback");
}
