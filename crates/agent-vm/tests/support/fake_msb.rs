//! A complete fake runtime **pair** for agent-vm's boot-free harnesses.
//!
//! Harnesses include this with `#[path = "support/fake_msb.rs"] mod fake_msb;`
//! rather than through `support`, so only test crates that spawn a fake runtime
//! compile it. Each crate uses a different subset, hence the `dead_code`
//! allowance.
//!
//! The pair matters: 0.7.4's runtime resolver refuses an `msb` with no adjacent
//! `libkrunfw` ("has no matching libkrunfw"), so a version-only script is not a
//! usable launch seam. [`install_pair`] always writes the platform-named
//! library beside the executable. The library's contents are never read — the
//! resolver checks existence — so no real runtime capability is faked.
//!
//! Three script modes keep each harness's negative oracle calibrated:
//!
//! - [`Mode::VersionOnly`] answers any invocation with the version line.
//! - [`Mode::StrictAcquisition`] answers `--version`, logs every other argv and
//!   exits 93. Boot-free acquisition tests assert no non-version invocation
//!   happened (no VM, no Docker, no host download).
//! - [`Mode::LaunchSeam`] additionally answers `__launch-protocol` with the
//!   exact launch contract a credential-bearing create requires, then fails
//!   every other invocation with 93. It reaches builder/create and the SDK's
//!   native cache consumption, and **never** fakes a successful VM. It also
//!   records its parent's exec-time environment (see
//!   [`parent_exec_environ_log`]), which is the only view that separates a
//!   re-exec from an in-process `setenv`.
//!
//! Docker/buildx/curl/wget decoys stay separate: a host fallback would be a
//! different program, and conflating it with the runtime would hide it.

#![allow(dead_code)]

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

#[path = "fixture_executable.rs"]
mod fixture_executable;

/// What the vendored runtime prints for `msb --version`. `point_at_msb`
/// refuses any other version, so this is the one literal to change when the
/// `vendor/microsandbox` pin moves to a new version. It cannot come from
/// `msb_install::expected_msb_version()`: these are black-box tests that spawn
/// the compiled binary and do not link the crate. If it drifts, every harness
/// fails at `point_at_msb`.
pub const VERSION_LINE: &str = "msb 0.8.7";

/// Launch capabilities of the packaged runtime with `net` enabled. Both fakes
/// share this source; the contract test compares it to the bundled CLI handler.
const PROTOCOL_JSON: &str = r#"{"storage_reader":true,"protected_guest_state":true,"header_fields":true,"header_credentials":true,"network_intercept":true,"auto_publish":true,"file_secret_sources":true,"protocols":[2,1],"required_restore_backing":true,"tcp_accept_queue_size":true,"tcp_nagle":true,"max_inbound_tcp_connections":true,"http_deny_message":true,"http_deny_json":true,"http_connect_proxy":true,"http_connect_proxy_auth":true,"proxy_from_env":true,"guest_clock":true,"fs_state_limit":true,"configuration_retention":true,"nested_virt":false,"exec_limits":true,"multi_tenant":true,"deferred_command_bindings":true,"restored_exec_limits":true}"#;

/// How the fake runtime answers an invocation other than `--version`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Answer everything with the version line (the historical fixture).
    VersionOnly,
    /// Log and fail 93 (a strict acquisition decoy: nothing may launch).
    StrictAcquisition,
    /// Answer the launch-protocol probe, then log and fail 93 for everything
    /// else, so builder/create and native cache consumption are reached.
    LaunchSeam,
}

/// The installed pair and its observation logs.
#[derive(Clone, Debug)]
pub struct FakeMsb {
    pub path: PathBuf,
    /// Every non-`--version` argv, one per line.
    pub invocations: PathBuf,
    /// The environment of every invocation (newline-separated `KEY=VALUE`).
    pub environ: PathBuf,
    /// The adjacent runtime library the resolver requires.
    pub library: PathBuf,
}

/// Write `contents` to `path` as a mode-0755 executable.
///
/// [`fixture_executable::write_executable`] writes the file from a child
/// process, so this process never holds a descriptor for it and a sibling
/// test's `fork` cannot duplicate one into an `exec` of the fixture (issue
/// #357).
pub fn write_executable(path: &Path, contents: &str) {
    fixture_executable::write_executable(path, contents);
}

/// Install the complete `msb` + `libkrunfw` pair in `dir` in `mode`.
///
/// Logs are siblings of the executable (`msb-invocations.log`,
/// `msb-environ.log`) by default; use [`install_pair_with_logs`] to point them
/// elsewhere.
pub fn install_pair(dir: &Path, mode: Mode) -> FakeMsb {
    install_pair_with_logs(
        dir,
        mode,
        &dir.join("msb-invocations.log"),
        &dir.join("msb-environ.log"),
    )
}

/// Where [`Mode::LaunchSeam`] records its parent's **exec-time** environment.
///
/// The fixture's own `env` log is the environment it inherited, which a launcher
/// that assigned the variable instead of re-execing itself would fill just as
/// well. A process's exec image holds only what was passed to the `execve` that
/// started it, and herdr reads the label there. Linux keeps that block in
/// `/proc/<pid>/environ`; macOS has no `/proc` and exposes it through `ps -E`,
/// appended to the command line. Either way the log is whitespace-separated
/// `KEY=VALUE` tokens, so a caller splits on whitespace and not on newlines.
///
/// Written per invocation, and only for [`Mode::LaunchSeam`]; probe errors land
/// in the same log, so an unreadable parent is a visible assertion message
/// rather than a silently empty file.
pub fn parent_exec_environ_log(msb: &Path) -> PathBuf {
    msb.with_file_name("msb-parent-exec-environ.log")
}

/// [`install_pair`] with explicit log paths (e.g. a harness-owned call log).
pub fn install_pair_with_logs(
    dir: &Path,
    mode: Mode,
    invocations: &Path,
    environ: &Path,
) -> FakeMsb {
    let path = dir.join("msb");
    let parent_environ = parent_exec_environ_log(&path);
    let parent_probe = if cfg!(target_os = "linux") {
        format!(
            "tr '\\000' '\\n' < \"/proc/$PPID/environ\" >> '{log}' 2>> '{log}'\n",
            log = parent_environ.display()
        )
    } else {
        format!(
            "ps -E -ww -o command= -p \"$PPID\" >> '{log}' 2>> '{log}'\n",
            log = parent_environ.display()
        )
    };
    let script = match mode {
        Mode::VersionOnly => format!("#!/bin/sh\necho '{VERSION_LINE}'\nexit 0\n"),
        Mode::StrictAcquisition => format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"--version\" ]; then echo '{VERSION_LINE}'; exit 0; fi\n\
             printf '%s\\n' \"$*\" >> '{log}'\n\
             exit 93\n",
            log = invocations.display()
        ),
        Mode::LaunchSeam => format!(
            "#!/bin/sh\n\
             echo \"$*\" >> '{log}'\n\
             env >> '{environ}'\n\
             {parent_probe}\
             if [ \"$1\" = \"--version\" ]; then echo '{VERSION_LINE}'; exit 0; fi\n\
             if [ \"$1\" = \"__launch-protocol\" ]; then\n\
             \x20 echo '{PROTOCOL_JSON}'\n\
             \x20 exit 0\n\
             fi\n\
             exit 93\n",
            log = invocations.display(),
            environ = environ.display(),
            parent_probe = parent_probe
        ),
    };
    write_executable(&path, &script);
    // Name is platform-specific (`libkrunfw.5.dylib` on macOS,
    // `libkrunfw.so.<version>` elsewhere); nothing reads its contents.
    let library = dir.join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS));
    if !library.exists() {
        std::fs::write(&library, b"fixture").expect("write the adjacent libkrunfw fixture");
    }
    FakeMsb {
        path,
        invocations: invocations.to_path_buf(),
        environ: environ.to_path_buf(),
        library,
    }
}

/// Install a **real** `msb` fixture binary that the SDK recognises as a modern
/// runtime, then fails every actual launch.
///
/// A shell script cannot satisfy the SDK's launch-contract selection: it reads
/// the Cargo version from an embedded `__msbver` (Mach-O) / `.msbver` (ELF)
/// section and otherwise falls back to a previous-launch contract that rejects
/// 0.7.x. Without a real binary, `create` fails before the runtime and the
/// native cache consumption the barrier tests order against is never reached.
///
/// So this fixture is compiled once per harness with `rustc` (available wherever
/// Cargo is) from a source this module owns. It answers `--version` and
/// `__launch-protocol` exactly, logs every invocation, and exits 93 for
/// everything else — it never fakes a successful VM.
pub fn install_launch_binary(dir: &Path, invocations: &Path, environ: &Path) -> FakeMsb {
    let source = dir.join("msb-fixture.rs");
    let binary = dir.join("msb");
    let literal = |path: &Path| format!("{:?}", path.to_string_lossy());
    let version_literal = format!("{VERSION_LINE:?}");
    let runtime_version = VERSION_LINE
        .strip_prefix("msb ")
        .expect("VERSION_LINE is `<program> <version>`");
    let body = format!(
        r##"
#[used]
#[cfg_attr(target_os = "macos", unsafe(link_section = "__TEXT,__msbver"))]
#[cfg_attr(any(target_os = "linux", target_os = "windows"), unsafe(link_section = ".msbver"))]
static MSB_VERSION: [u8; {version_len}] = {version_bytes:?};

const PROTOCOL_JSON: &str = {protocol_json:?};

fn main() {{
    // Keep the embedded section reachable through linker garbage collection.
    let _ = std::hint::black_box(&MSB_VERSION);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let first = args.first().cloned().unwrap_or_default();
    if let Ok(mut log) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open({invocations})
    {{
        use std::io::Write as _;
        let _ = writeln!(log, "{{}}", args.join(" "));
    }}
    if let Ok(mut log) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open({environ})
    {{
        use std::io::Write as _;
        for (key, value) in std::env::vars() {{
            let _ = writeln!(log, "{{key}}={{value}}");
        }}
    }}
    if first == "--version" {{
        println!("{{}}", {version_literal});
        return;
    }}
    if first == "__launch-protocol" {{
        println!("{{}}", PROTOCOL_JSON);
        return;
    }}
    // One line per **real launch invocation**, written to stderr, which the
    // launcher inherits. That puts the runtime's launch and the launcher's own
    // report on one stream, so a harness can order them causally instead of
    // inferring create from a debug line the launcher prints beforehand. The
    // `--version` and `__launch-protocol` probes never write it.
    eprintln!("MSB-LAUNCH {{}}", args.join(" "));
    // A real launch (the SDK's `machine` entry point) must fail: this fixture
    // is evidence of cache consumption, never of a working VM.
    std::process::exit(93);
}}
"##,
        protocol_json = PROTOCOL_JSON,
        version_len = runtime_version.len(),
        version_bytes = runtime_version.as_bytes(),
        invocations = literal(invocations),
        environ = literal(environ),
        version_literal = version_literal,
    );
    std::fs::write(&source, body).expect("write the runtime fixture source");
    let output = std::process::Command::new("rustc")
        .arg("--edition")
        .arg("2021")
        .arg("-O")
        .arg("-o")
        .arg(&binary)
        .arg(&source)
        .output()
        .expect("rustc is required to build the launch-runtime fixture");
    assert!(
        output.status.success(),
        "building the launch-runtime fixture failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let library = dir.join(microsandbox_utils::libkrunfw_filename(std::env::consts::OS));
    if !library.exists() {
        std::fs::write(&library, b"fixture").expect("write the adjacent libkrunfw fixture");
    }
    FakeMsb {
        path: binary,
        invocations: invocations.to_path_buf(),
        environ: environ.to_path_buf(),
        library,
    }
}

/// Write `dir/msb` in [`Mode::LaunchSeam`] and return its path.
///
/// Harnesses that only need `--version` are satisfied, and a harness that later
/// reaches the runtime can complete the launch-protocol probe instead of failing
/// for a fixture reason.
pub fn write(dir: &Path) -> PathBuf {
    install_pair(dir, Mode::LaunchSeam).path
}

/// Write an executable decoy for a host fallback program (`docker`, `buildx`,
/// `curl`, `wget`), logging every call to `log` and failing with `code`.
pub fn write_decoy(path: &Path, log: &Path, code: i32) {
    write_executable(
        path,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> '{log}'\nexit {code}\n",
            log = log.display()
        ),
    );
}

/// Create `dir` (0700) if needed, for fixtures that write into it directly.
pub fn ensure_private_dir(dir: &Path) {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => panic!("create {}: {error}", dir.display()),
    }
}

/// Run a freshly installed fixture, retrying the kernel's `ETXTBSY` race.
///
/// `execve` refuses a file that is still open for writing by any process,
/// including a write descriptor another thread duplicated across `fork`.
/// [`write_executable`] writes from a child process, so these fixtures no
/// longer carry that descriptor; this bounds whatever kernel-timing race
/// remains — fixtures written by another program, such as a copied binary —
/// instead of turning a parallel test into an intermittent failure. Every
/// other error is final, and a retry never masks a fixture that did run.
pub fn output_retrying_busy(mut command: std::process::Command) -> std::process::Output {
    const ATTEMPTS: usize = 50;
    const DELAY: std::time::Duration = std::time::Duration::from_millis(10);
    let mut attempt = 0;
    loop {
        attempt += 1;
        match command.output() {
            Ok(output) => return output,
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) && attempt < ATTEMPTS => {
                std::thread::sleep(DELAY);
            }
            Err(error) => panic!("running the fixture failed after {attempt} attempts: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one host probe this fixture models: the exact expression the vendored
    /// `__launch-protocol` handler runs for `nested_virt`, which is discovered on
    /// the host rather than advertised as a constant.
    const NESTED_VIRT_PROBE: &str =
        "Some(microsandbox_runtime::nested_virt_supported().unwrap_or(false))";

    /// The handler wraps that expression across lines, so the comparison ignores
    /// layout and reads the expression.
    fn without_whitespace(expression: &str) -> String {
        expression.split_whitespace().collect()
    }

    /// Require `value` to be [`NESTED_VIRT_PROBE`] and nothing else.
    ///
    /// The fake answers a fixed `false` here, so this oracle guards which
    /// expression the runtime runs, not what it returns. Merely mentioning the
    /// probe would also accept `Some(false && …nested_virt_supported()…)`, which
    /// advertises a hard `false` on a capable host.
    fn assert_host_probe(name: &str, value: &str) {
        assert_eq!(
            without_whitespace(value),
            NESTED_VIRT_PROBE,
            "{name} is host-probed by an unreviewed expression: {value}"
        );
    }

    #[test]
    fn host_probe_is_the_reviewed_expression() {
        assert_host_probe(
            "nested_virt",
            "Some(
                 microsandbox_runtime::nested_virt_supported().unwrap_or(false)
             )",
        );
        // The shape the replaced `contains("nested_virt_supported()")` predicate
        // accepted: a probe short-circuited to `false` on every host.
        let broken =
            "Some(false && microsandbox_runtime::nested_virt_supported().unwrap_or(false))";
        assert!(
            std::panic::catch_unwind(|| assert_host_probe("nested_virt", broken)).is_err(),
            "a probe that advertises a hard `false` must not pass as host-probed"
        );
    }

    #[test]
    fn field_splitter_refuses_a_truncated_literal() {
        // What an early `})` inside the vendored literal would leave the caller
        // with: everything after it, including whole capabilities, never read.
        // The caller cuts at the first `})`, so the splitter is the only place
        // that can notice.
        assert!(
            std::panic::catch_unwind(|| split_fields("nested_virt: Some(match host {")).is_err(),
            "a literal that does not end at depth 0 must not split into fields"
        );
    }

    #[test]
    fn every_mode_installs_a_complete_pair() {
        for mode in [Mode::VersionOnly, Mode::StrictAcquisition, Mode::LaunchSeam] {
            let dir = tempfile::tempdir().unwrap();
            let fixture = install_pair(dir.path(), mode);
            assert!(fixture.path.exists());
            assert!(
                fixture.library.exists(),
                "{mode:?} must install the adjacent libkrunfw"
            );
            let output = output_retrying_busy({
                let mut command = std::process::Command::new(&fixture.path);
                command.arg("--version");
                command
            });
            assert!(output.status.success());
            assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), VERSION_LINE);
        }
    }

    #[test]
    fn strict_acquisition_fails_every_non_version_call_and_logs_it() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = install_pair(dir.path(), Mode::StrictAcquisition);
        let output = output_retrying_busy({
            let mut command = std::process::Command::new(&fixture.path);
            command.arg("image");
            command
        });
        assert_eq!(output.status.code(), Some(93));
        assert_eq!(
            std::fs::read_to_string(&fixture.invocations)
                .unwrap()
                .trim(),
            "image"
        );
    }

    #[test]
    fn launch_capabilities_match_the_bundled_net_runtime_handler() {
        let source = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../vendor/microsandbox/crates/cli/bin/main.rs"),
        )
        .unwrap();
        let helper = source.split_once("fn own_launch_capabilities()").unwrap().1;
        let function_body = helper.split_once('{').unwrap().1;
        let after_literal = function_body.split_once("LaunchCapabilities {").unwrap().1;
        let mut brace_depth = 0usize;
        let mut end = None;
        for (index, character) in after_literal.char_indices() {
            match character {
                '{' => brace_depth += 1,
                '}' if brace_depth == 0 => {
                    end = Some(index);
                    break;
                }
                '}' => brace_depth -= 1,
                _ => {}
            }
        }
        let fields = &after_literal[..end.expect("'LaunchCapabilities' has a closing brace")];
        let mut actual = serde_json::Map::new();
        let mut net_gated = 0;
        // Capabilities the runtime discovers on the host instead of advertising
        // a constant. The fake answers a fixed `false` there, so this oracle
        // checks that the field exists and that the probe behind it is the
        // expected one, not its value.
        let mut host_probed = Vec::new();
        for field in split_fields(fields) {
            let (name, value) = field.split_once(':').expect("a `name: value` field");
            let name = name.trim();
            let value = value.trim();
            let parsed = if value == "cfg!(feature = \"net\")" {
                // The fixture models the packaged net-enabled binary, not a
                // minimal no-net build. Never silently accept other cfgs.
                net_gated += 1;
                serde_json::Value::Bool(true)
            } else if value == "Some(cfg!(feature = \"net\"))" {
                net_gated += 1;
                serde_json::Value::Bool(true)
            } else if value == "microsandbox_filesystem::agentd::EMBEDDED_STORAGE_READER" {
                // The packaged fixture models the embedded-agent build.
                serde_json::Value::Bool(true)
            } else if let Some(array) = value.strip_prefix("vec!") {
                serde_json::from_str(array).expect("literal protocol array")
            } else if matches!(value, "true" | "false") {
                serde_json::from_str(value).unwrap()
            } else if value.starts_with("Some(") {
                assert_host_probe(name, value);
                host_probed.push(name);
                continue;
            } else {
                panic!("unknown capability expression: {name}: {value}");
            };
            assert!(actual.insert(name.to_owned(), parsed).is_none());
        }
        assert_eq!(
            net_gated, 14,
            "review feature-gating changes at a vendor bump"
        );
        assert_eq!(
            host_probed,
            ["nested_virt"],
            "the host-probed capability set changed; review the fake's fixture"
        );
        let mut expected =
            serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(PROTOCOL_JSON)
                .unwrap();
        for name in host_probed {
            assert!(
                expected
                    .remove(name)
                    .is_some_and(|value| value.is_boolean()),
                "the fake must still advertise {name} as a boolean"
            );
        }
        assert_eq!(
            serde_json::Value::Object(actual),
            serde_json::Value::Object(expected)
        );
    }

    /// Split the `LaunchCapabilities { … }` literal into top-level fields.
    ///
    /// A line-based split cannot read a field whose value spans lines (a host
    /// probe is written as `Some(\n …\n)`), so this counts the delimiters inside
    /// a value and only splits on the commas between fields.
    fn split_fields(fields: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut depth = 0usize;
        let mut start = 0usize;
        for (index, character) in fields.char_indices() {
            match character {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    depth = depth
                        .checked_sub(1)
                        .expect("the LaunchCapabilities literal is unbalanced")
                }
                ',' if depth == 0 => {
                    out.push(&fields[start..index]);
                    start = index + 1;
                }
                _ => {}
            }
        }
        out.push(&fields[start..]);
        out.retain(|field| !field.trim().is_empty());
        // Requiring depth 0 at the end turns an unbalanced or truncated literal
        // into a failure instead of a shorter, silently unchecked capability list.
        assert_eq!(
            depth, 0,
            "the LaunchCapabilities literal must end at bracket depth 0"
        );
        out
    }

    #[test]
    fn launch_seam_answers_the_protocol_and_never_fakes_a_vm() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = install_pair(dir.path(), Mode::LaunchSeam);
        let protocol = output_retrying_busy({
            let mut command = std::process::Command::new(&fixture.path);
            command.arg("__launch-protocol");
            command
        });
        assert!(protocol.status.success());
        let body: serde_json::Value = serde_json::from_slice(&protocol.stdout).unwrap();
        assert_eq!(
            body,
            serde_json::from_str::<serde_json::Value>(PROTOCOL_JSON).unwrap()
        );
        let launch = output_retrying_busy({
            let mut command = std::process::Command::new(&fixture.path);
            command.arg("__run");
            command
        });
        assert_eq!(launch.status.code(), Some(93));
        let log = std::fs::read_to_string(&fixture.invocations).unwrap();
        assert!(log.contains("__launch-protocol"), "{log}");
        assert!(log.contains("__run"), "{log}");
    }
}
