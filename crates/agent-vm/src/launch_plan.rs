//! Pre-boot launch planning, I/O execution mode, and RAII resource ownership.
//!
//! [`LaunchPlan::prepare`] assembles the complete pre-boot specification
//! (`SandboxConfig`, [`PreparedExecution`], and [`PreparedResources`]) before
//! `Sandbox::create_*` is called. [`ExecutionMode`] unifies the launch's
//! program guard, direct-terminal policy, and guest stdin ownership into four
//! closed variants, and [`PreparedExecution`] couples each mode to the exact
//! bootstrap rendered for it by [`AgentShellLine::render`] so a bootstrap
//! rendered for one mode cannot be executed under another.
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]

use std::collections::BTreeSet;
use std::env;
use std::marker::PhantomData;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use microsandbox::sandbox::Sandbox;
use vstd::prelude::*;

use crate::boot_image::{BootImage, ImageLabel};
use crate::config;
use crate::credential_provider;
use crate::credential_resolver::{
    CredentialPreflight, CredentialSessions, LaunchCredentials, MissingCredentialPolicy,
};
use crate::direct_terminal::DirectIo;
use crate::image_contract;
use crate::launch_mounts::{
    BuilderParts, CoreBind, ExtraBind, ExtraBindAccess, LaunchMountDeclarations, LaunchMountInputs,
    LaunchMounts, LaunchProject, RootfsPatch, RootfsPatches,
};
use crate::launch_notice::LaunchNotices;
use crate::launch_target::{LaunchTarget, ProgramGuard};
use crate::one_line;
use crate::project::ProjectDir;
use crate::run::{
    Args, GUEST_ALWAYS_ENV, boot_notice, creds_notice, git_identity_notice,
    guest_path_is_cmdline_safe, image_config_env, launch_banner, reap_stale_project_sandboxes,
    repo_scope_notice,
};
use crate::session::ProjectSession;
use crate::session_control::LiveSession;
use crate::shell::guest_script_word;
use crate::user;

/// Bash snippet (one logical line) that removes **only** IPv6 `nameserver`
/// entries from the guest's `/etc/resolv.conf`.
///
/// microsandbox's agentd writes both an IPv4 and an IPv6 gateway-DNS
/// `nameserver` line at boot. The IPv6 entry is unresponsive in at least
/// one nested-libkrun config (the gateway times out on v6 DNS queries —
/// PLAN.md item B3 / upstream microsandbox issue #5). glibc's
/// `getaddrinfo` quietly falls through to the working v4 server, but a
/// strict async resolver (codex's hickory) returns `EAI_AGAIN`
/// ("Try again") and hangs at startup with "failed to lookup address
/// information", even though `getent hosts <host>` resolves instantly.
///
/// The sed address `/^nameserver .*:/` deletes a line iff it starts with
/// `nameserver ` *and* its value contains a colon. Every IPv6 literal
/// contains a colon; no IPv4 dotted-quad does — so v4 `nameserver` lines,
/// `# comments` (the `^nameserver` anchor won't match a leading `#`),
/// `search` and `options` lines are all left intact. `2>/dev/null
/// || true` keeps a read-only or absent resolv.conf from aborting the
/// prelude.
///
/// This is the cheaper of the two B3 options: a microsandbox-side
/// `network.dns(disable_ipv6)` knob would mean a submodule change to
/// agentd's resolv.conf writer; stripping one line in the launcher
/// prelude is self-contained and has no upstream-merge dependency.
pub(crate) const STRIP_IPV6_NAMESERVERS: &str =
    "sed -i '/^nameserver .*:/d' /etc/resolv.conf 2>/dev/null || true";

/// Run the image's seed entry points. A tool layer that bakes state which the
/// guest's runtime persistence symlinks would shadow (the claude LSP plugin tree
/// under `~/.claude`, whose symlink into the state dir hides it) drops an
/// executable under `/opt/agent-vm/seed.d/`; the claude tool layer installs
/// `10-claude-plugins` there. Tool-agnostic by design: the launcher names no
/// tool (epic #78), and an image that supplies neither entry point runs nothing.
///
/// Both clauses are optional image content, not lineage or migration promises:
/// the `seed.d/*` loop and the named `/opt/agent-vm/seed-claude-plugins.sh`
/// script run on **every** launch (the latter executes after the loop, so an
/// image may supply either or both). Each hook must therefore be idempotent —
/// it is re-run on every boot — and both are inert when absent.
pub(crate) const RUN_IMAGE_SEED_HOOKS: &str = concat!(
    "for _h in /opt/agent-vm/seed.d/*; do [ -x \"$_h\" ] && \"$_h\"; done\n",
    "[ -x /opt/agent-vm/seed-claude-plugins.sh ] && /opt/agent-vm/seed-claude-plugins.sh",
    "; true",
);

/// Closed 4-variant launch I/O and bootstrap policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExecutionMode {
    /// Catalog tool or interactive shell attached to a host terminal.
    ToolAttach,
    /// Catalog tool or interactive shell with streamed output (no PTY).
    ToolStream,
    /// Direct command attached to a host PTY.
    DirectPty,
    /// Direct command with streamed I/O and host stdin reserved for the program.
    DirectStream,
}

impl ExecutionMode {
    /// Resolve the execution mode for a direct command from its resolved
    /// direct-terminal policy.
    pub(crate) fn for_direct(terminal: DirectIo) -> Self {
        match terminal {
            DirectIo::Pty => Self::DirectPty,
            DirectIo::Stream => Self::DirectStream,
        }
    }

    /// Resolve the execution mode for a catalog tool or interactive shell from
    /// whether host stdin is a terminal.
    pub(crate) fn for_tool(stdin_is_terminal: bool) -> Self {
        if stdin_is_terminal {
            Self::ToolAttach
        } else {
            Self::ToolStream
        }
    }

    /// Resolve the execution mode directly from a [`LaunchTarget`] and whether
    /// host stdin is a terminal.
    #[cfg(test)]
    pub(crate) fn for_target(target: &LaunchTarget, stdin_is_terminal: bool) -> Self {
        match target {
            LaunchTarget::Direct { terminal, .. } => Self::for_direct(*terminal),
            LaunchTarget::Tool { .. } => Self::for_tool(stdin_is_terminal),
        }
    }

    pub(crate) fn is_direct(self) -> bool {
        matches!(self, Self::DirectPty | Self::DirectStream)
    }

    pub(crate) fn program_guard(self) -> ProgramGuard {
        if self.is_direct() {
            ProgramGuard::Direct
        } else {
            ProgramGuard::ImageContract
        }
    }

    pub(crate) fn reserves_stdin(self) -> bool {
        matches!(self, Self::DirectStream)
    }

    pub(crate) fn prompt_mode(
        self,
        setting: &crate::env_flag::FlagValue,
    ) -> crate::notify::PromptMode {
        match self {
            Self::DirectPty if crate::access_prompt::can_prompt(setting) => {
                crate::notify::PromptMode::AfterPromptGrace
            }
            _ => crate::notify::PromptMode::Immediate,
        }
    }
}

/// Type-level mode tags for [`ShellArgv`] so a payload rendered for one
/// [`ExecutionMode`] cannot be wrapped in another [`PreparedExecution`] variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ToolAttachMode;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ToolStreamMode;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirectPtyMode;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DirectStreamMode;

/// Guest `bash -c` bootstrap payload tagged at compile time with the execution
/// mode `M` it was rendered for. Constructible only by [`AgentShellLine::render`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ShellArgv<M> {
    line: String,
    _mode: PhantomData<M>,
}

impl<M> ShellArgv<M> {
    fn new(line: String) -> Self {
        Self {
            line,
            _mode: PhantomData,
        }
    }

    pub(crate) fn into_bash_argv(self) -> Vec<String> {
        vec!["-c".into(), self.line]
    }

    #[cfg(test)]
    pub(crate) fn as_str(&self) -> &str {
        &self.line
    }
}

/// Closed 4-variant dispatch pairing an [`ExecutionMode`] with the exact
/// [`ShellArgv`] rendered for it by [`AgentShellLine::render`].
///
/// `SessionRunner::run` matches directly on this enum, so a bootstrap rendered
/// for one direct terminal policy cannot be executed under another and no
/// runtime check or bare `?` is needed after `LaunchTeardown::new`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PreparedExecution {
    ToolAttach(ShellArgv<ToolAttachMode>),
    ToolStream(ShellArgv<ToolStreamMode>),
    DirectPty(ShellArgv<DirectPtyMode>),
    DirectStream(ShellArgv<DirectStreamMode>),
}

impl PreparedExecution {
    pub(crate) fn mode(&self) -> ExecutionMode {
        match self {
            Self::ToolAttach(_) => ExecutionMode::ToolAttach,
            Self::ToolStream(_) => ExecutionMode::ToolStream,
            Self::DirectPty(_) => ExecutionMode::DirectPty,
            Self::DirectStream(_) => ExecutionMode::DirectStream,
        }
    }

    #[cfg(test)]
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::ToolAttach(argv) => argv.as_str(),
            Self::ToolStream(argv) => argv.as_str(),
            Self::DirectPty(argv) => argv.as_str(),
            Self::DirectStream(argv) => argv.as_str(),
        }
    }
}

/// In-guest `bash -c` bootstrap renderer.
///
/// Wraps the guest invocation in a small bash prelude that:
/// 1. Strips IPv6 nameservers from `/etc/resolv.conf` ([`STRIP_IPV6_NAMESERVERS`])
///    and runs optional image seed hooks ([`RUN_IMAGE_SEED_HOOKS`]).
/// 2. Supplies `/dev/null` stdin when the guest does not own host stdin
///    (`[ -t 0 ] || exec < /dev/null`), or isolates setup in `{ ... } </dev/null`
///    for [`ExecutionMode::DirectStream`] so host stdin belongs exclusively to the
///    program (ADR-0052).
/// 3. Sources `.agent-vm.runtime.sh` from the project root if present.
/// 4. Runs the program-presence guard ([`ProgramGuard::Direct`] or
///    [`ProgramGuard::ImageContract`]) and `exec`s the command.
pub(crate) struct AgentShellLine<'a> {
    pub(crate) mode: ExecutionMode,
    pub(crate) project_guest_path: &'a str,
    pub(crate) image: &'a str,
    pub(crate) command: &'a str,
    pub(crate) args: &'a [String],
}

impl AgentShellLine<'_> {
    /// Setup, the hook, the guard, then `exec` with the configured argv, bound
    /// structurally to `self.mode` as a [`PreparedExecution`].
    pub(crate) fn render(&self) -> PreparedExecution {
        let line =
            self.render_with_setup(&format!("{STRIP_IPV6_NAMESERVERS}\n{RUN_IMAGE_SEED_HOOKS}"));
        match self.mode {
            ExecutionMode::ToolAttach => PreparedExecution::ToolAttach(ShellArgv::new(line)),
            ExecutionMode::ToolStream => PreparedExecution::ToolStream(ShellArgv::new(line)),
            ExecutionMode::DirectPty => PreparedExecution::DirectPty(ShellArgv::new(line)),
            ExecutionMode::DirectStream => PreparedExecution::DirectStream(ShellArgv::new(line)),
        }
    }

    /// [`Self::render`] with the setup text substituted. The production setup
    /// edits `/etc/resolv.conf`, so host tests pass host-safe text instead (#258).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn render_with_setup(&self, setup: &str) -> String {
        let hook = self.project_hook();
        let guard = self.program_guard();
        let exec = self.exec_line();
        if self.mode.reserves_stdin() {
            // A **group, not a subshell**: a hook's exports, `cd` and `exit`
            // keep their meaning. Bash saves fd 0 for the group, restores it
            // before `exec`, and closes its saved copy first — on bash 3.2
            // too, unlike a reserved descriptor (ADR-0052). So no setup child
            // inherits a copy of the command's input, and the program's `exec`
            // is the only command that runs with it on fd 0.
            format!("{{\n{setup}\n{hook}\n{guard}\n}} </dev/null{exec}")
        } else {
            // Byte-identical to every pre-#399 launch: setup, then the
            // redirect that supplies /dev/null, then the hook, the guard and
            // the program's own `exec`.
            format!("{setup}\n[ -t 0 ] || exec < /dev/null\n{hook}\n{guard}{exec}")
        }
    }

    /// The project-runtime hook, unchanged from #258/#398: sourced after the
    /// image seed hooks so its `PATH` export counts for the guard, and a
    /// non-zero status aborts the launch with that status.
    fn project_hook(&self) -> String {
        let path = guest_script_word(self.project_guest_path);
        format!(
            "_hook={path}/.agent-vm.runtime.sh\n\
             if [ -f \"$_hook\" ]; then\n\
             \techo \"==> sourcing $_hook\" >&2\n\
             \tcd {path} && . \"$_hook\" || {{ rc=$?; echo \"==> .agent-vm.runtime.sh failed (exit $rc)\" >&2; exit $rc; }}\n\
             fi",
        )
    }

    /// The final `exec` of the configured command and argv.
    pub(crate) fn exec_line(&self) -> String {
        let mut out = String::from("; exec -- ");
        out.push_str(&guest_script_word(self.command));
        for a in self.args {
            out.push(' ');
            out.push_str(&guest_script_word(a));
        }
        out
    }

    /// The external-program presence guard, placed **after** the project
    /// runtime hook so a hook's `PATH` export counts, and immediately before
    /// `exec`.
    pub(crate) fn program_guard(&self) -> String {
        match self.mode.program_guard() {
            ProgramGuard::ImageContract => self.image_contract_guard(),
            ProgramGuard::Direct => self.direct_guard(),
        }
    }

    /// Direct-launch guard: a real `PATH` search after the hook, keeping the
    /// looked-up pathname bytes intact, then 127 (not found) versus 126 (found
    /// but not executable).
    ///
    /// Clearing the hash before the lookup stops a hook's stale hash entry from
    /// deciding resolution (`type -P` answers from the hash table). Nothing the
    /// guard runs itself repopulates the table — the lookup is a command
    /// substitution and only builtins follow — but a hook's `DEBUG` trap runs
    /// between the guard's own commands: one that fires after the lookup can
    /// `hash -p` the looked-up name and make `exec` run a pathname the checks
    /// never saw, so the clear is repeated after the checks. A trap can fire
    /// between that last clear and `exec` too, where code the hook can run
    /// substitutes a program regardless. `|| builtin :` discards `hash -r`'s one
    /// failure mode — a hook's `set +h`, where the table is ignored anyway —
    /// because a hook's `set -e` would otherwise abort with a bare status 1 and
    /// no direct diagnostic.
    fn direct_guard(&self) -> String {
        let command = guest_script_word(self.command);
        let not_found = guest_script_word(&format!(
            "agent-vm: executable not found: {}",
            config::escape_str(self.command)
        ));
        let not_executable = guest_script_word(&format!(
            "agent-vm: not executable: {}",
            config::escape_str(self.command)
        ));
        format!(
            "builtin hash -r 2>/dev/null || builtin :\n\
             _avm_command={command}\n\
             _avm_external=\n\
             _avm_lookup_status=0\n\
             case \"$_avm_command\" in\n\
             \t*/*) _avm_external=$_avm_command ;;\n\
             \t*)\n\
             \t\tif _avm_external=$(\n\
             \t\t\tbuiltin type -P -- \"$_avm_command\"\n\
             \t\t\t_avm_status=$?\n\
             \t\t\tbuiltin printf '.'\n\
             \t\t\texit \"$_avm_status\"\n\
             \t\t); then _avm_lookup_status=0; else _avm_lookup_status=$?; fi\n\
             \t\t_avm_external=${{_avm_external%.}}\n\
             \t\t_avm_external=${{_avm_external%$'\\n'}}\n\
             \t\t;;\n\
             esac\n\
             if [ \"$_avm_lookup_status\" -ne 0 ] || [ -z \"$_avm_external\" ] || [ ! -e \"$_avm_external\" ]; then\n\
             \tbuiltin printf '%s\\n' {not_found} >&2\n\
             \texit {missing}\n\
             fi\n\
             if [ -d \"$_avm_external\" ] || [ ! -x \"$_avm_external\" ]; then\n\
             \tbuiltin printf '%s\\n' {not_executable} >&2\n\
             \texit {unrunnable}\n\
             fi\n\
             builtin hash -r 2>/dev/null || builtin :\n\
             unset _avm_command _avm_external _avm_lookup_status",
            missing = crate::launch_target::DIRECT_NOT_FOUND_EXIT,
            unrunnable = crate::launch_target::DIRECT_NOT_EXECUTABLE_EXIT,
        )
    }

    /// The catalog-tool guard; [`Self::program_guard`] documents its placement,
    /// lookup and diagnostic.
    fn image_contract_guard(&self) -> String {
        let command = guest_script_word(self.command);
        let message = guest_script_word(&image_contract::missing_program_message(
            self.image,
            self.command,
        ));
        format!(
            "builtin hash -r 2>/dev/null || builtin :\n\
             _avm_command={command}\n\
             _avm_external=\n\
             case \"$_avm_command\" in\n\
             \t*/*) _avm_external=$_avm_command ;;\n\
             \t*) _avm_external=$(builtin type -P -- \"$_avm_command\") || _avm_external= ;;\n\
             esac\n\
             if [ -z \"$_avm_external\" ] || [ ! -f \"$_avm_external\" ] || [ ! -x \"$_avm_external\" ]; then\n\
             \tprintf '%s\\n' {message} >&2\n\
             \texit {exit}\n\
             fi\n\
             builtin hash -r 2>/dev/null || builtin :\n\
             unset _avm_command _avm_external",
            exit = image_contract::MISSING_PROGRAM_EXIT,
        )
    }
}

/// Narrow 2-adapter image-acquisition seam for [`LaunchPlan::prepare`].
pub(crate) enum ImageAcquisition {
    Production(Box<crate::boot_plan::BootPlan>),
    #[cfg(test)]
    TestStub(Box<TestImageStub>),
}

impl ImageAcquisition {
    fn boot(&self) -> &BootImage {
        match self {
            Self::Production(plan) => plan.boot(),
            #[cfg(test)]
            Self::TestStub(stub) => &stub.boot,
        }
    }
}

/// In-memory image stub for exercising [`LaunchPlan::prepare`] without
/// touching `msb.db` or an OCI registry.
#[cfg(test)]
pub(crate) struct TestImageStub {
    pub(crate) boot: BootImage,
    pub(crate) sdk_reference: String,
    pub(crate) pull_policy: microsandbox::sandbox::PullPolicy,
    pub(crate) is_local_registry: bool,
    pub(crate) image_env: Option<Vec<String>>,
    pub(crate) request_labels: Option<(String, std::collections::HashMap<String, String>)>,
    pub(crate) on_drop: Option<Box<dyn FnOnce() + Send>>,
}

#[cfg(test)]
impl Drop for TestImageStub {
    fn drop(&mut self) {
        if let Some(hook) = self.on_drop.take() {
            hook();
        }
    }
}

enum ImageSource {
    Production {
        built: Option<crate::image_pin::BuiltImage>,
        boot: BootImage,
    },
    #[cfg(test)]
    TestStub(Box<TestImageStub>),
}

impl ImageSource {
    fn should_reap_stale_sandboxes(&self) -> bool {
        match self {
            Self::Production { .. } => true,
            #[cfg(test)]
            Self::TestStub(_) => false,
        }
    }
}

enum PreparedImage {
    Production(Box<crate::image_pin::PreparedSelection>),
    #[cfg(test)]
    Stub(Box<TestImageStub>),
}

impl PreparedImage {
    fn sdk_reference(&self) -> &str {
        match self {
            Self::Production(selected) => selected.sdk_reference(),
            #[cfg(test)]
            Self::Stub(stub) => &stub.sdk_reference,
        }
    }

    fn pull_policy(&self) -> microsandbox::sandbox::PullPolicy {
        match self {
            Self::Production(selected) => selected.pull_policy(),
            #[cfg(test)]
            Self::Stub(stub) => stub.pull_policy,
        }
    }

    fn registry_is_insecure(&self, sdk_image: &str) -> bool {
        match self {
            Self::Production(selected) => selected.registry_is_insecure(sdk_image),
            #[cfg(test)]
            Self::Stub(stub) => stub.is_local_registry,
        }
    }

    /// Resolve the image's OCI `ENV` entries for `sentinelEnv: false` checks.
    ///
    /// `Stub` returns its configured `Option` directly and never falls back to
    /// the host OCI `GlobalCache`, so tests verifying fail-closed `None`
    /// behavior remain isolated from whatever images exist on the host.
    async fn resolve_image_env(&self, sdk_image: &str) -> Option<Vec<String>> {
        match self {
            Self::Production(selected) => match selected.image_env() {
                Some(image_env) => Some(image_env.to_vec()),
                None => image_config_env(sdk_image).await,
            },
            #[cfg(test)]
            Self::Stub(stub) => stub.image_env.clone(),
        }
    }

    fn request_labels(&self) -> Option<crate::image_requests::LabelSource<'_>> {
        match self {
            Self::Production(selected) => selected.request_labels(),
            #[cfg(test)]
            Self::Stub(stub) => stub.request_labels.as_ref().map(|(selection, labels)| {
                crate::image_requests::LabelSource {
                    selection: selection.clone(),
                    labels,
                }
            }),
        }
    }
}

/// RAII guard so the Phase-5 host-cred mutation check runs on every exit path,
/// including an unbooted [`LaunchPlan`] drop.
pub(crate) struct SnapshotGuard(Option<crate::secrets::HostCredsSnapshot>);

impl Drop for SnapshotGuard {
    fn drop(&mut self) {
        if let Some(snap) = self.0.take() {
            crate::secrets::verify_snapshot(&snap);
        }
    }
}

/// Opaque handle holding the image publication barrier until `Sandbox::create_*`
/// finishes consuming the cache.
///
/// The inner [`PreparedImage`] is retained solely for its `Drop` release of the
/// shared image cache publication barrier once `Sandbox::create_*` returns.
pub(crate) struct ImageBarrier(#[allow(dead_code)] PreparedImage);

/// Ordered pre-boot resource owner used while `prepare` is still fallible.
///
/// Field declaration order IS the drop order: image barrier -> credential
/// resources -> live session/socket, whether the launch aborts before or after
/// boot transfers the live session into it. `live` is `None` only until boot
/// installs it.
struct PendingResources {
    prepared_image: PreparedImage,
    _snap_guard: SnapshotGuard,
    launch_credentials: LaunchCredentials,
    credential_source: Option<Arc<dyn crate::credential_resolver::CredentialSource>>,
    credential_sessions: CredentialSessions,
    live: Option<LiveSession>,
}

/// Pre-boot host resources owned by [`LaunchPlan`] until `boot(plan)` consumes
/// them or `Drop` releases them cleanly on abort.
///
/// Field declaration order IS the Rust drop order (top-to-bottom), matching
/// reverse creation order on abort:
/// 1. `prepared_image` releases the image cache publication barrier first so
///    other launches are never blocked across credential teardown.
/// 2. `_snap_guard` runs the Phase-5 host-credential mutation check next.
/// 3. `launch_credentials`, `credential_source`, and `credential_sessions`
///    close SecretSpec sessions (which may block per ADR-0055) after the image
///    barrier is free.
/// 4. `live` unlinks the session socket last (ADR-0064).
pub(crate) struct PreparedResources {
    prepared_image: PreparedImage,
    _snap_guard: SnapshotGuard,
    launch_credentials: LaunchCredentials,
    credential_source: Option<Arc<dyn crate::credential_resolver::CredentialSource>>,
    credential_sessions: CredentialSessions,
    live: LiveSession,
}

/// Unpacked [`PreparedResources`] handed to `boot(plan)`.
pub(crate) struct BootResources {
    pub(crate) live: LiveSession,
    pub(crate) credential_sessions: CredentialSessions,
    pub(crate) credential_source: Option<Arc<dyn crate::credential_resolver::CredentialSource>>,
    pub(crate) launch_credentials: LaunchCredentials,
    pub(crate) _snap_guard: SnapshotGuard,
    pub(crate) image_barrier: ImageBarrier,
}

impl PreparedResources {
    fn into_boot_resources(self) -> BootResources {
        BootResources {
            live: self.live,
            credential_sessions: self.credential_sessions,
            credential_source: self.credential_source,
            launch_credentials: self.launch_credentials,
            _snap_guard: self._snap_guard,
            image_barrier: ImageBarrier(self.prepared_image),
        }
    }
}

/// Test-only pinned host-derived inputs. Production builds compile none of this.
#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct LaunchPins {
    pub(crate) sandbox_name: String,
    pub(crate) credential_hook_executable: PathBuf,
}

/// Inputs required to assemble a [`LaunchPlan`].
pub(crate) struct LaunchInputs<'a> {
    pub(crate) target: LaunchTarget,
    pub(crate) image: ImageAcquisition,
    pub(crate) user_network: Option<&'a crate::user_network::UserNetwork>,
    pub(crate) user_mounts: Option<&'a crate::config_mounts::UserMounts>,
    pub(crate) set_scopes: &'a crate::config_sets::scope::SetScopes,
    pub(crate) credential_preflight: CredentialPreflight,
    pub(crate) resources: crate::resources::ResourceCeiling,
    pub(crate) trusted_sources: Vec<PathBuf>,
    pub(crate) args: Args,
    pub(crate) project: &'a ProjectDir,
    pub(crate) stdin_is_terminal: bool,
    #[cfg(test)]
    pub(crate) pins: Option<LaunchPins>,
}

/// Whether the GitHub repo gate may use the process foreground terminal.
/// Production always detects; the test-only `AbsentTerminal` variant exercises
/// the deterministic noninteractive refusal through `resolve_for_launch_with`.
enum RepoApproval {
    Detect,
    #[cfg(test)]
    AbsentTerminal,
}

/// Assembled pre-boot specification for a single launch.
pub(crate) struct LaunchPlan {
    config: microsandbox::sandbox::SandboxConfig,
    execution: PreparedExecution,
    #[cfg(test)]
    notices: Vec<String>,
    resources: PreparedResources,
    session: ProjectSession,
    network_plan: crate::network::Plan,
    label: ImageLabel,
    image_display: String,
    acquisition_reference: String,
    project_guest_path: String,
    exec_user: String,
    inner_cmd: String,
    command_display: String,
    access_prompt_setting: crate::env_flag::FlagValue,
    access_prompt_warning: Option<String>,
    notify_settings: crate::notify::Settings,
    resources_ceiling: crate::resources::ResourceCeiling,
    project_path: PathBuf,
}

/// Unpacked [`LaunchPlan`] consumed by `run::boot`.
pub(crate) struct BootParts {
    pub(crate) config: microsandbox::sandbox::SandboxConfig,
    pub(crate) execution: PreparedExecution,
    pub(crate) resources: BootResources,
    pub(crate) session: ProjectSession,
    pub(crate) network_plan: crate::network::Plan,
    pub(crate) label: ImageLabel,
    pub(crate) image_display: String,
    pub(crate) acquisition_reference: String,
    pub(crate) project_guest_path: String,
    pub(crate) exec_user: String,
    pub(crate) inner_cmd: String,
    pub(crate) command_display: String,
    pub(crate) access_prompt_setting: crate::env_flag::FlagValue,
    pub(crate) access_prompt_warning: Option<String>,
    pub(crate) notify_settings: crate::notify::Settings,
    pub(crate) resources_ceiling: crate::resources::ResourceCeiling,
    pub(crate) project_path: PathBuf,
}

verus! {

/// The exact fifth-host decision: a declared request matches iff its measured
/// host bytes are exactly `www.googleapis.com` and its measured port is 443.
/// The `&str`/`NonZeroU16` measurements and the declaration provenance stay in
/// [`tool_egress_declares_antigravity_web`]'s trusted adapter.
pub(crate) fn antigravity_web_request(host_bytes: &[u8], port: u16) -> (result: bool)
    ensures result == (host_bytes@ =~= b"www.googleapis.com"@ && port == 443),
{
    crate::secrets::exact_bytes_equal(host_bytes, b"www.googleapis.com") && port == 443
}

} // verus!

/// True iff the launch's declared tool requests include
/// `www.googleapis.com:443`. Reads only `authorized_tool_egress` so a user
/// `[network]` grant never widens credential substitution.
fn tool_egress_declares_antigravity_web(
    egress: Option<crate::egress_policy::AuthorizedToolEgress<'_>>,
) -> bool {
    egress.is_some_and(|egress| {
        egress.requests.iter().any(|request| {
            antigravity_web_request(request.name().as_str().as_bytes(), request.port().get())
        })
    })
}

impl LaunchPlan {
    /// Assemble the complete pre-boot plan, stopping immediately before
    /// `Sandbox::create_with_pull_progress*`.
    pub(crate) async fn prepare<W: std::io::Write>(
        inputs: LaunchInputs<'_>,
        notices: &mut LaunchNotices<W>,
    ) -> Result<Self> {
        Self::prepare_with_repo_approval(inputs, notices, RepoApproval::Detect).await
    }

    async fn prepare_with_repo_approval<W: std::io::Write>(
        inputs: LaunchInputs<'_>,
        notices: &mut LaunchNotices<W>,
        repo_approval: RepoApproval,
    ) -> Result<Self> {
        #[cfg(test)]
        let mut notices = notices.record();
        #[cfg(test)]
        let pins = inputs.pins.clone();

        let (grant, invocation) = inputs.target.into_parts(inputs.stdin_is_terminal);
        let mode = invocation.mode();
        let provisioned = grant.provisioned();
        let boot = inputs.image.boot().clone();
        let config_mount_policy = inputs.args.config_mount_policy();
        let git_mount_mode = inputs.args.git_mount_mode();
        // ADR-0088: the declared ignores travel beside the authorized requests and
        // reach only the refusal feed. Taking them from the same grant is what makes
        // "the tool that declared it" the label a row prints.
        let ignores = grant.ignored().clone();
        let network_plan = crate::network::Plan::from_args(
            inputs.args.network,
            inputs.user_network,
            Some(inputs.set_scopes),
            grant.authorized_tool_egress(),
        )?;
        let label = boot.label();
        let missing_credential_policy = if inputs.args.allow_missing_credentials {
            MissingCredentialPolicy::Warn
        } else {
            MissingCredentialPolicy::Fail
        };
        let home_links = crate::guest_home::links(grant.persist());

        let root_mode =
            user::should_run_root(inputs.args.root, env::var("AGENT_VM_ROOT").ok().as_deref());
        let guest_identity = user::resolve_guest_identity(root_mode)?;

        let session = ProjectSession::for_project(inputs.project)?;
        #[cfg(test)]
        let sandbox_name = pins.as_ref().map_or_else(
            || session.sandbox_name.clone(),
            |pins| pins.sandbox_name.clone(),
        );
        #[cfg(not(test))]
        let sandbox_name = session.sandbox_name.clone();
        let mounts = LaunchMounts::prepare(LaunchMountInputs {
            project: LaunchProject::new(inputs.project, &session)?,
            guest_identity: guest_identity.as_ref(),
            home_links: &home_links,
            declarations: LaunchMountDeclarations {
                user: inputs.user_mounts,
                tool: grant.mounts(),
                sets: Some(&inputs.set_scopes.mounts),
                config_policy: config_mount_policy,
                git_mode: git_mount_mode,
                cli: &inputs.args.mount,
            },
            trusted_sources: inputs.trusted_sources,
        })?;
        let project_guest_path = mounts.project_guest_path().to_owned();
        let project_host_path = mounts.project_host_path().to_owned();
        let remap_reason = mounts.remap_reason();
        let authority_home = crate::config::host_home_dir()?;
        let repo_inputs = crate::github_repos::LaunchRepoInputs {
            no_git: inputs.args.no_git,
            cli_repos: &inputs.args.repo,
            project: inputs.project,
            home: authority_home.as_deref(),
            repo_scan_roots: mounts.repo_scan_roots(),
        };
        let resolved_repos = match repo_approval {
            RepoApproval::Detect => crate::github_repos::resolve_for_launch(repo_inputs)?,
            #[cfg(test)]
            RepoApproval::AbsentTerminal => {
                let mut render = std::io::sink();
                crate::github_repos::resolve_for_launch_with(
                    repo_inputs,
                    None,
                    &mut render,
                    crate::github_repos::current_unix_ms(),
                )?
            }
        };

        let image_source = match inputs.image {
            ImageAcquisition::Production(boot_plan) => {
                let plan = boot_plan.prepare_runtime(&mut notices.raw_writer())?;
                crate::msb_preflight::ensure_db_not_ahead().await?;
                crate::msb_install::ensure_socket_paths_fit(&sandbox_name)?;
                let built = match plan.build() {
                    Some(build) => {
                        notices.emit(build.notice())?;
                        Some(build.build(plan.runtime(), &label).await?)
                    }
                    None => None,
                };
                ImageSource::Production { built, boot }
            }
            #[cfg(test)]
            ImageAcquisition::TestStub(stub) => {
                crate::msb_install::ensure_socket_paths_fit(&sandbox_name)?;
                ImageSource::TestStub(stub)
            }
        };

        session.migrate_legacy_pi_home()?;
        notices.emit(launch_banner(&session))?;
        notices.emit(boot_notice(&label, &inputs.resources))?;
        let pi_report = crate::pi_credential_inspection::inspect_project(&session.state_dir);
        if let Some(warning) = pi_report.launch_warning() {
            notices.emit_block(warning)?;
        }
        session.ensure_dirs(&home_links)?;
        if !root_mode {
            session
                .provision_guest_home(&home_links)
                .context("provisioning non-root guest HOME")?;
        }
        let finalized = mounts.finalize_for_session()?;
        if image_source.should_reap_stale_sandboxes() {
            reap_stale_project_sandboxes(&session.project_hash).await;
        }

        let image_display = match &image_source {
            ImageSource::Production { boot, .. } => boot.contract_display(),
            #[cfg(test)]
            ImageSource::TestStub(stub) => stub.boot.contract_display(),
        };

        if let Some(reason) = remap_reason {
            notices.emit(format!(
                "==> Project path {} {reason}; mounting at /workspace instead",
                one_line::text(project_host_path.as_str())
            ))?;
        }

        for line in finalized.notices() {
            notices.emit(line.as_str())?;
        }

        for warning in resolved_repos.warnings {
            notices.emit(warning)?;
        }
        if let Some(notice) = resolved_repos.no_git_override_notice {
            notices.emit(notice)?;
        }
        let allowed_repos = resolved_repos.allowed_repos;
        let use_github = !allowed_repos.is_empty();
        notices.emit(repo_scope_notice(&allowed_repos))?;

        let (launch_credentials, credential_source, credential_sessions) = inputs
            .credential_preflight
            .resolve(missing_credential_policy)?;

        let creds = crate::secrets::refresh(
            &session.state_dir,
            &project_guest_path,
            &crate::secrets::CredentialProvisioning {
                provisioned,
                replaced: launch_credentials.replaced(),
                github_egress: use_github,
            },
            finalized.pi_home_host_root(),
        )
        .context("snapshotting host credentials")?;

        let launch_providers = credential_provider::LaunchProviders {
            provisioned,
            wired: creds.wired(),
        };
        let replaced = launch_credentials.replaced();

        for provider in grant.required().iter() {
            if replaced.contains(provider) {
                continue;
            }
            if creds.token_file(provider).is_none()
                && let Some(message) = credential_provider::missing_credential_error(provider)
            {
                bail!("{message}");
            }
        }

        notices.emit(creds_notice(&creds))?;
        let _snap_guard = SnapshotGuard(creds.snapshot.clone());

        let host_identity = crate::secrets::discover_host_git_identity();
        notices.emit(git_identity_notice(host_identity.as_ref()))?;
        crate::secrets::write_guest_gh_config(
            &session.state_dir,
            creds.gh_token_file.is_some(),
            host_identity.as_ref(),
        )
        .context("writing guest gh/git config")?;

        let prepared = match image_source {
            ImageSource::Production { built, boot } => {
                let selected = match &built {
                    Some(built) => crate::image_pin::prepare_unpinned(built, &label).await,
                    None => crate::image_pin::prepare_selected(&boot, inputs.project).await,
                }
                .context("preparing the boot image")?;
                PreparedImage::Production(Box::new(selected))
            }
            #[cfg(test)]
            ImageSource::TestStub(stub) => PreparedImage::Stub(stub),
        };
        let mut resources = PendingResources {
            prepared_image: prepared,
            _snap_guard,
            launch_credentials,
            credential_source,
            credential_sessions,
            live: None,
        };

        let sdk_image = resources.prepared_image.sdk_reference().to_owned();
        let acquisition_reference = sdk_image.clone();
        let is_local_registry = resources.prepared_image.registry_is_insecure(&sdk_image);
        let krun_workdir = if guest_path_is_cmdline_safe(&project_guest_path) {
            project_guest_path.clone()
        } else {
            "/".to_string()
        };
        let mut builder = Sandbox::builder(&sandbox_name)
            .image(sdk_image.as_str())
            .root_disk(crate::defaults::root_disk_mib(inputs.args.root_disk))
            .registry(|r| if is_local_registry { r.insecure() } else { r })
            .pull_policy(resources.prepared_image.pull_policy())
            .workdir(krun_workdir);
        builder = inputs.resources.apply_to(builder);
        let BuilderParts {
            core_binds,
            extra_binds,
            rootfs_patches,
        } = finalized.into_builder_parts();
        for CoreBind { guest, host } in core_binds {
            builder = builder.volume(guest, |m| m.bind(host));
        }

        let exec_user = guest_identity
            .as_ref()
            .map_or(user::ROOT_USER_SPEC, |gi| gi.user_spec.as_str())
            .to_owned();
        builder = builder.user(exec_user.clone());

        for ExtraBind {
            guest,
            host,
            access,
        } in extra_binds
        {
            let guest = guest
                .to_str()
                .context("--mount guest path must be UTF-8")?
                .to_owned();
            builder = match access {
                ExtraBindAccess::Writable => {
                    builder.volume(guest, move |m| m.bind(host).follow_root_symlinks(true))
                }
                ExtraBindAccess::ReadOnly => builder.volume(guest, move |m| {
                    m.bind(host).follow_root_symlinks(true).readonly()
                }),
            };
        }
        let RootfsPatches {
            mount_mkdirs,
            session: session_patches,
        } = rootfs_patches;
        builder = builder.patch(|mut patch| {
            for path in mount_mkdirs {
                patch = patch.mkdir(path, None);
            }
            patch
        });
        let mut builder = builder.patch(|mut patch| {
            for op in session_patches {
                patch = match op {
                    RootfsPatch::Mkdir(path) => patch.mkdir(path, None),
                    RootfsPatch::Symlink {
                        target,
                        link,
                        replace,
                    } => patch.symlink(target, link, replace),
                    RootfsPatch::Append { path, content } => patch.append(path, content),
                };
            }
            patch
        });

        for note in resources.launch_credentials.notes() {
            notices.emit(format!("warning: {note}"))?;
        }
        for withheld in resources.launch_credentials.withheld() {
            notices.emit(format!("warning: {}", withheld.notice()))?;
        }

        #[cfg(test)]
        let executable = match &pins {
            Some(pins) => pins.credential_hook_executable.clone(),
            None => std::env::current_exe()
                .context("resolving agent-vm executable for credential hook")?,
        };
        #[cfg(not(test))]
        let executable =
            std::env::current_exe().context("resolving agent-vm executable for credential hook")?;
        let declares_antigravity_web =
            tool_egress_declares_antigravity_web(grant.authorized_tool_egress());
        let credential_plan = crate::credential_injection::Plan::new(
            executable,
            crate::credential_injection::Inputs {
                creds: &creds,
                state_dir: &session.state_dir,
                allowed_repos: &allowed_repos,
                provisioned,
                launch: &resources.launch_credentials,
                declares_antigravity_web,
            },
        )?;

        // One synchronous, infallible boot call: socket publish before store
        // read/adoption, controller from the post-adoption baseline, and the
        // credential narrowing fixed before policy application (ADR-0064 AC9).
        // Install the live session in the ordered owner before any fallible
        // notice output, so a deferred notice write failure aborts the launch
        // with image -> credentials -> socket drop order.
        let egress = crate::session_egress::SessionEgress::boot(
            crate::session_egress::SessionEgressInputs {
                session: &session,
                project: inputs.project,
                plan: network_plan,
                ignores,
                credential_plan: &credential_plan,
            },
        );
        let (live, network_plan, warnings) = egress.into_parts();
        resources.live = Some(live);
        for warning in warnings {
            notices.emit(warning)?;
        }
        network_plan
            .emit_launch_notices_to(&mut notices.raw_writer())
            .context("writing launch networking notices")?;
        if let Some(source) = resources.prepared_image.request_labels() {
            crate::image_requests::report_before_boot(
                source,
                &label,
                |request| network_plan.covers(request),
                |line| notices.emit(line),
            )?;
        }
        builder = network_plan.apply_to(builder);
        builder = credential_plan.apply_to(builder)?;

        if resources.launch_credentials.needs_image_env_check() {
            let image_env = resources.prepared_image.resolve_image_env(&sdk_image).await;
            match image_env {
                Some(image_env) => {
                    let image_env: BTreeSet<String> = image_env.into_iter().collect();
                    if let Some(name) = resources
                        .launch_credentials
                        .unset_names_in_image_env(&image_env)
                        .into_iter()
                        .next()
                    {
                        bail!(
                            "the boot image defines the environment variable `{name}`, which an \
                             authorized credential declares `sentinelEnv: false` (it must be unset in \
                             the guest). An image `ENV` cannot be removed through the sandbox builder; \
                             rename the variable in credentials.yaml"
                        );
                    }
                }
                None => {
                    bail!(
                        "the boot image's environment could not be read, so agent-vm cannot verify that a \
                         `sentinelEnv: false` variable is unset in the guest for `{image_display}`. Use an OCI \
                         image so agent-vm can read its environment. Alternatively declare \
                         `sentinelEnv: true` in credentials.yaml"
                    );
                }
            }
        }

        let identity: Vec<(&'static str, String)> = match &guest_identity {
            Some(gi) => user::guest_identity_env(gi).into_iter().collect(),
            None => user::root_identity_env().into_iter().collect(),
        };
        let provider_env = credential_provider::provider_guest_env(launch_providers);
        let assembled = resources
            .launch_credentials
            .assemble_guest_env(crate::credential_resolver::GuestEnvSources {
                tool_env: grant.guest_env(),
                path: None,
                identity: &identity,
                always: GUEST_ALWAYS_ENV,
                provider: &provider_env,
            })
            .context("assembling the credential-owned guest environment")?;
        for (key, value) in &assembled {
            builder = builder.env(key, value);
        }

        // ADR-0069: read access_prompt and notify settings once for all 4 modes
        // before PromptMode is chosen or the session starts. Typo warnings are
        // carried on `LaunchPlan` and emitted best-effort by the session runner
        // right before `start_notifier` so `AGENT_VM_DEBUG_CONFIG=1` and
        // pre-create stderr ordering remain byte-for-byte identical.
        let (access_prompt_setting, access_prompt_warning) = crate::access_prompt::read_setting();
        let notify_settings = crate::notify::read_settings();

        let inner_cmd = invocation.program().to_owned();
        let command_display = invocation.display().to_owned();
        let inner_argv = invocation.argv();
        let execution = AgentShellLine {
            mode,
            project_guest_path: &project_guest_path,
            image: &image_display,
            command: &inner_cmd,
            args: inner_argv,
        }
        .render();

        let config = builder.build().await.context("preparing sandbox config")?;
        if let Some(dump) = crate::debug_config::sandbox_config(&config, label.is_redacted())? {
            notices.emit_block(dump)?;
            let guest_command = if inner_argv.is_empty() {
                inner_cmd.clone()
            } else {
                format!("{inner_cmd} {}", inner_argv.join(" "))
            };
            notices.emit(format!("[debug] guest command: {guest_command}"))?;
        }

        #[cfg(test)]
        let recorded_notices = notices.finish();

        let PendingResources {
            prepared_image,
            _snap_guard,
            launch_credentials,
            credential_source,
            credential_sessions,
            live,
        } = resources;
        let live = live.expect("boot installed live");

        Ok(Self {
            config,
            execution,
            #[cfg(test)]
            notices: recorded_notices,
            resources: PreparedResources {
                prepared_image,
                _snap_guard,
                launch_credentials,
                credential_source,
                credential_sessions,
                live,
            },
            session,
            network_plan,
            label,
            image_display,
            acquisition_reference,
            project_guest_path,
            exec_user,
            inner_cmd,
            command_display,
            access_prompt_setting,
            access_prompt_warning,
            notify_settings,
            resources_ceiling: inputs.resources,
            project_path: inputs.project.path().to_owned(),
        })
    }

    #[cfg(test)]
    pub(crate) fn config(&self) -> &microsandbox::sandbox::SandboxConfig {
        &self.config
    }

    #[cfg(test)]
    pub(crate) fn mode(&self) -> ExecutionMode {
        self.execution.mode()
    }

    #[cfg(test)]
    pub(crate) fn execution(&self) -> &PreparedExecution {
        &self.execution
    }

    #[cfg(test)]
    pub(crate) fn notices(&self) -> &[String] {
        &self.notices
    }

    #[cfg(test)]
    pub(crate) fn session(&self) -> &ProjectSession {
        &self.session
    }

    #[cfg(test)]
    pub(crate) fn session_id(&self) -> &crate::refusal::SessionId {
        self.resources.live.session_id()
    }

    #[cfg(test)]
    pub(crate) fn live_allowances(&self) -> &Arc<crate::allowances::LiveAllowances> {
        self.resources.live.allowances()
    }

    #[cfg(test)]
    pub(crate) fn access_prompt_warning(&self) -> Option<&str> {
        self.access_prompt_warning.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn notify_warnings(&self) -> &[String] {
        &self.notify_settings.warnings
    }

    pub(crate) fn into_boot_parts(self) -> BootParts {
        BootParts {
            config: self.config,
            execution: self.execution,
            resources: self.resources.into_boot_resources(),
            session: self.session,
            network_plan: self.network_plan,
            label: self.label,
            image_display: self.image_display,
            acquisition_reference: self.acquisition_reference,
            project_guest_path: self.project_guest_path,
            exec_user: self.exec_user,
            inner_cmd: self.inner_cmd,
            command_display: self.command_display,
            access_prompt_setting: self.access_prompt_setting,
            access_prompt_warning: self.access_prompt_warning,
            notify_settings: self.notify_settings,
            resources_ceiling: self.resources_ceiling,
            project_path: self.project_path,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use clap::Parser as _;
    use microsandbox::sandbox::PullPolicy;

    use super::*;
    use crate::boot_image::{ConfiguredTiers, ImageRef};
    use crate::config::{USER_CONFIG_DIR_RELATIVE, starter_launch_catalog};
    use crate::credential_resolver::{CredentialSource, RequestProvenance, RequestedServices};
    use crate::credential_yaml::CREDENTIALS_FILE_NAME;
    use crate::direct_terminal::DirectIo;
    use crate::launch_target::{CatalogGrant, DirectCommand};
    use crate::secret_store::{Resolved, ServiceName};
    use crate::test_fixtures::{assert_absent, chain};

    mod driven;
    mod ignore_acceptance;
    use crate::config_sets::scope::SetScopes;

    struct FixtureRoot {
        path: PathBuf,
        _temp: Option<tempfile::TempDir>,
    }

    impl FixtureRoot {
        fn temp(root: tempfile::TempDir) -> Self {
            Self {
                path: root.path().to_owned(),
                _temp: Some(root),
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    struct TestEnv {
        _guard: crate::test_env::EnvGuard,
        _root: FixtureRoot,
        _root_lock: Option<std::fs::File>,
        home: PathBuf,
        state: PathBuf,
        config: PathBuf,
        msb_home: PathBuf,
        security: PathBuf,
        project: ProjectDir,
        update_launch_goldens: bool,
    }

    impl TestEnv {
        /// Isolates state writes and the session/mount/runtime stores under the
        /// fixture root; production protection still measures the real account
        /// home and host reads by design.
        fn new() -> Self {
            let root = Self::scratch_root();
            let project_dir = root.path().join("project");
            Self::from_scratch_root(Self::temp_root(root), project_dir, None, true)
        }

        fn new_with_project_path(project_dir: PathBuf) -> Self {
            let root = Self::scratch_root();
            Self::from_scratch_root(Self::temp_root(root), project_dir, None, true)
        }

        fn temp_root(root: tempfile::TempDir) -> FixtureRoot {
            FixtureRoot::temp(root)
        }

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        fn new_fixed(root: &Path, lock_path: &Path) -> Self {
            use std::os::fd::AsRawFd as _;
            let lock = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(lock_path)
                .expect("a fixed-root lock file");
            assert_eq!(
                unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) },
                0,
                "taking the fixed-root advisory lock"
            );
            if root.exists() {
                std::fs::remove_dir_all(root).expect("clearing the fixed fixture root");
            }
            std::fs::create_dir_all(root).expect("creating the fixed fixture root");
            let project_dir = root.join("project");
            Self::from_scratch_root(
                FixtureRoot {
                    path: root.to_owned(),
                    _temp: None,
                },
                project_dir,
                Some(lock),
                false,
            )
        }

        fn scratch_root() -> tempfile::TempDir {
            // A launch derives the runtime's control socket under this root
            // (`…/state/agent-vm/msb-home/run/sandboxes/<24hex>/control.sock` is
            // 78 bytes past it), and `sun_path` is 103 bytes on macOS, so the
            // fixture's own root has to be short. Inheriting a per-user `$TMPDIR`
            // (`/var/folders/…`) made prepare refuse before boot (#897).
            //
            // `/var/tmp` is short and is not one of the guest's tmpfs prefixes,
            // so a project rooted there is mirrored at its own path on every
            // platform; `/tmp` is remapped to `/workspace` on Linux and would
            // change the goldens. `from_scratch_root` falls back to `/tmp` when
            // `ensure_socket_paths_fit` still fails.
            tempfile::Builder::new()
                .prefix("avm-lp-")
                .tempdir_in("/var/tmp")
                .or_else(|_| {
                    tempfile::Builder::new()
                        .prefix("avm-lp-")
                        .tempdir_in("/tmp")
                })
                .expect("a short fixture root under /var/tmp or /tmp")
        }

        fn from_scratch_root(
            root: FixtureRoot,
            project_dir: PathBuf,
            lock: Option<std::fs::File>,
            allow_fallback: bool,
        ) -> Self {
            let home = root.path().join("home");
            let state = root.path().join("state");
            let state_root = state.join("agent-vm");
            let config = root.path().join("config");
            let msb_home = root.path().join("msb");
            let security = root.path().join("no-keychain/security");
            for dir in [&home, &state, &state_root, &config, &msb_home] {
                std::fs::create_dir_all(dir).unwrap();
            }
            std::fs::create_dir_all(&project_dir).unwrap();
            std::fs::create_dir_all(security.parent().unwrap()).unwrap();
            // 44 is `errSecItemNotFound`: the reader treats it as "no item", so
            // no test ever reads a developer's real keychain (#492, R12).
            std::fs::write(&security, "#!/bin/sh\nexit 44\n").unwrap();
            std::fs::set_permissions(&security, std::fs::Permissions::from_mode(0o755)).unwrap();
            let mut guard = crate::test_env::guard();
            let update_launch_goldens = std::env::var_os("UPDATE_LAUNCH_GOLDENS").is_some();
            guard.set_var("HOME", &home);
            guard.set_var("XDG_STATE_HOME", &state);
            guard.set_var("XDG_CONFIG_HOME", &config);
            guard.set_var("MSB_HOME", &msb_home);
            guard.set_var("AGENT_VM_STATE_DIR", &state_root);
            for name in [
                "AGENT_VM_ROOT",
                "AGENT_VM_SHARE_MSB_CACHE",
                "AGENT_VM_MSB_CACHE_DIR",
                "MSB_CONFIG_PATH",
                "AGENT_VM_MEMORY_GIB",
                "AGENT_VM_CPUS",
                "AGENT_VM_ROOT_DISK_GIB",
                "AGENT_VM_IMAGE_TAG",
                "HTTPS_PROXY",
                "https_proxy",
                "HTTP_PROXY",
                "http_proxy",
                "ALL_PROXY",
                "all_proxy",
                "NO_PROXY",
                "no_proxy",
            ] {
                guard.remove_var(name);
            }
            guard.remove_var(crate::access_prompt::SETTING);
            guard.remove_var(crate::notify::NO_NOTIFICATIONS_SETTING);
            guard.remove_var(crate::notify::terminal::TERMINAL_SETTING);
            guard.remove_var("AGENT_VM_DEBUG_CONFIG");
            guard.remove_var("AGENT_VM_TEST_CREDENTIAL");
            let project = ProjectDir::from_path_for_tests(&project_dir).unwrap();
            let env = Self {
                _guard: guard,
                _root: root,
                _root_lock: lock,
                home,
                state,
                config,
                msb_home,
                security,
                project,
                update_launch_goldens,
            };
            let session = ProjectSession::for_project(&env.project).unwrap();
            assert!(session.state_dir.starts_with(env._root.path()));
            assert!(session.mount_store_dir().starts_with(env._root.path()));
            assert!(session.sessions_dir().starts_with(env._root.path()));
            assert!(
                crate::msb_install::msb_home_dir()
                    .unwrap()
                    .starts_with(env._root.path())
            );
            // The production preflight names the byte budget; asserting it here
            // makes an over-long fixture fail as itself instead of as an opaque
            // prepare error deep in the launch (#897).
            if let Err(error) = crate::msb_install::ensure_socket_paths_fit("launch-plan-fixture") {
                assert!(
                    allow_fallback,
                    "the fixed fixture root must satisfy the runtime's control-socket budget: {error}"
                );
                drop(env);
                let fallback = tempfile::Builder::new()
                    .prefix("avm-lp-")
                    .tempdir_in("/tmp")
                    .expect("a short fixture root under /tmp");
                let canonical = fallback.path().canonicalize().unwrap();
                assert!(
                    crate::guest_paths::guest_path_is_safe(&canonical),
                    "the fixture root is too long for the runtime's control-socket budget \
                     and /tmp is a guest tmpfs prefix on this platform: {error}"
                );
                return Self::from_scratch_root(Self::temp_root(fallback), project_dir, None, true);
            }
            // The synthetic host identity, but **not** the provider logins: a
            // launch that has no cached identity shells out to `gh api user` /
            // `git config`, which is a host round trip no unit test may make.
            // Logins are opt-in (`seed_fake_logins`) because writing them adds a
            // credential surface the credential-free tests assert against.
            env.seed_host_git_identity();
            env
        }

        /// The workspace `target/tmp` root for unit-side project fixtures.
        ///
        /// `CARGO_TARGET_TMPDIR` does not exist for a binary's unit tests, so this
        /// is the same directory by hand. It is deliberately *not* the integration
        /// targets' `$CARGO_TARGET_DIR/tmp` (§5.1 step 2, §9 risk 7): the fixture
        /// derives `GIT_CEILING_DIRECTORIES` from this root, so git can never
        /// ascend from a unit-side project into this checkout.
        fn workspace_tmp_root() -> PathBuf {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp")
        }

        fn project_config(&self) -> PathBuf {
            crate::project_config::path(&self.home, &self.project)
        }

        fn user_config(&self) -> PathBuf {
            self.home
                .join(crate::config::USER_CONFIG_DIR_RELATIVE)
                .join("config.toml")
        }

        fn write_user_config(&self, contents: &str) {
            let path = self.user_config();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, contents).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        fn write_project_config(&self, contents: &str) {
            let path = self.project_config();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, contents).unwrap();
        }

        /// The synthetic host git identity every fixture launch sees.
        ///
        /// `TestEnv::new` calls this unconditionally: the existing nine
        /// `prepare_*` tests need the cache hit, and without a cached identity
        /// `prepare` shells out to `gh api user` / `git config`, a host round trip
        /// no unit test may make. It lives under `$XDG_STATE_HOME/agent-vm/cache`,
        /// outside the project state dir the launch allocates.
        fn seed_host_git_identity(&self) {
            let cache = self.state.join("agent-vm/cache");
            std::fs::create_dir_all(&cache).unwrap();
            std::fs::write(
                cache.join("host-git-identity"),
                "Test User\ntest@example.invalid\n\n",
            )
            .unwrap();
        }

        /// Fake-but-well-formed host logins for every built-in provider.
        ///
        /// `claude` and `copilot` hard-bail without a usable one; codex,
        /// opencode and shell do not, but get them anyway so every tool sees the
        /// same host. Synthetic bytes only: no real credential is ever read
        /// (`CONTRIBUTING.md`).
        fn seed_fake_logins(&self) {
            for (relative, body) in [
                (
                    ".claude/.credentials.json",
                    r#"{"claudeAiOauth":{"accessToken":"fake"}}"#,
                ),
                (
                    ".cache/claude-vm/copilot-token.json",
                    r#"{"access_token":"fake"}"#,
                ),
                (
                    ".codex/auth.json",
                    r#"{"tokens":{"access_token":"fake","refresh_token":"fake","account_id":"00000000-0000-0000-0000-000000000000"}}"#,
                ),
                (
                    ".local/share/opencode/auth.json",
                    r#"{"openai":{"access":"fake","refresh":"fake"}}"#,
                ),
            ] {
                let path = self.home.join(relative);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, body).unwrap();
            }
        }

        /// Drop every proxy variable a developer's shell might carry, so what a
        /// test measures about hostname grants is the fixture's own.
        fn clear_proxies(&mut self) {
            for variable in [
                "HTTPS_PROXY",
                "https_proxy",
                "HTTP_PROXY",
                "http_proxy",
                "ALL_PROXY",
                "all_proxy",
                "NO_PROXY",
                "no_proxy",
            ] {
                self._guard.remove_var(variable);
            }
        }

        /// Reset the ambient environment **from the source**, before each launch.
        ///
        /// `Harness::base_command` emptied the child's environment; an in-process
        /// launch inherits the developer's shell instead, so every variable the
        /// launch path reads is derived here rather than listed from memory:
        ///
        /// 1. `AGENT_VM_*` plus `XDG_STATE_HOME`/`XDG_CACHE_HOME`
        ///    ([`crate::host_paths::is_launcher_config_env`]);
        /// 2. the host-CLI child allow-list ([`crate::host_cli`], the 17 names);
        /// 3. the non-prefixed names the launch path reads directly, from
        ///    `git grep -hEo '(std::)?env::(var|var_os)\("[A-Za-z_][A-Za-z0-9_]*"\)|…'`
        ///    (55 names at `bff68052`, 19 of them neither `AGENT_VM_*` nor `XDG_*`);
        /// 4. the two that change what a *unit run does* rather than a launch:
        ///    `UPDATE_LAUNCH_GOLDENS` (rewrites `tests/fixtures/config-launch`)
        ///    and `AGENT_VM_TEST_DEFAULT_IMAGE` (changes the recommended boot
        ///    reference in every debug build; covered by rule 1, named here);
        /// 5. the dynamic set: every service name the fixture `credentials.yaml`
        ///    selects, plus `GH_TOKEN`/`GITHUB_TOKEN`/`GH_CONFIG_DIR` —
        ///    `EnvCapture::take_with` reads *by name from the file*.
        ///
        /// Then the fixture's own baseline is restored, including `PATH` (a
        /// child's `PATH` is the launcher's own `PATH_VALUE`, but host-CLI
        /// children still need one). `TMPDIR` is not restored from the ambient
        /// environment: it is set to [`fixture_tmpdir`], a process-wide `/tmp`
        /// sibling of the fixture roots. Nested tempdirs therefore stay inside
        /// the 103-byte socket-path limit, the developer's `TMPDIR` never reaches
        /// the launch or a host-CLI child, and an unguarded test running in
        /// parallel never has its tempdir deleted with one case's `TempDir`.
        fn reset_for_case(&mut self) {
            let path = std::env::var_os("PATH");
            let tmpdir = fixture_tmpdir();
            self._guard
                .remove_matching(crate::host_paths::is_launcher_config_env);
            for variable in crate::host_cli::ENV_ALLOW_LIST {
                self._guard.remove_var(variable);
            }
            for variable in LAUNCH_PATH_ENV_NAMES {
                self._guard.remove_var(variable);
            }
            for variable in [
                "UPDATE_LAUNCH_GOLDENS",
                "GH_TOKEN",
                "GITHUB_TOKEN",
                "GH_CONFIG_DIR",
            ] {
                self._guard.remove_var(variable);
            }
            self._guard.set_var("HOME", &self.home);
            self._guard.set_var("XDG_STATE_HOME", &self.state);
            self._guard.set_var("XDG_CONFIG_HOME", &self.config);
            self._guard.set_var("MSB_HOME", &self.msb_home);
            self._guard
                .set_var("AGENT_VM_TEST_SECURITY", &self.security);
            self._guard
                .set_var("GIT_CEILING_DIRECTORIES", Self::workspace_tmp_root());
            if let Some(path) = path {
                self._guard.set_var("PATH", path);
            }
            self._guard.set_var("TMPDIR", tmpdir);
        }

        /// One launch through the real pre-boot chain.
        ///
        /// `config::load` → `cli::parse_from_refusing_exit` → `Dispatch::Launch`
        /// → `LaunchPlan::prepare` over a [`TestImageStub`], stopping there: no
        /// `boot`, no import, no runtime. `values` is the fixture's credential
        /// map (`EnvCapture::take_with` over it), so a named service is selected
        /// for real without removing the process environment.
        async fn attempt(
            &mut self,
            argv: &[&str],
            stub: TestImageStub,
            values: &mut BTreeMap<String, OsString>,
        ) -> (Result<LaunchPlan>, Vec<u8>) {
            self.attempt_with_env(argv, &[], stub, values).await
        }

        /// [`Self::attempt`] with ambient variables the case itself sets.
        ///
        /// `reset_for_case` derives the launch path's variables from the
        /// source, so a case about one of them (the herdr label, a stale
        /// selection variable) must set it *after* the reset rather than
        /// through the guard beforehand.
        async fn attempt_with_env(
            &mut self,
            argv: &[&str],
            envs: &[(&'static str, &'static str)],
            stub: TestImageStub,
            values: &mut BTreeMap<String, OsString>,
        ) -> (Result<LaunchPlan>, Vec<u8>) {
            let (result, sink, _) = self.attempt_with_boot(argv, envs, Some(stub), values).await;
            (result, sink)
        }

        /// [`Self::attempt`] with the real boot-image selection instead of a
        /// fixed stub.
        ///
        /// The selection runs through `image_pin::select_boot_image` on the dispatch's
        /// own configured tiers and parsed `Args` (the same call
        /// `boot_plan::for_launch_with` makes), and the returned image is both
        /// the plan's `stub.boot` and a value the case asserts against.
        async fn attempt_selected(
            &mut self,
            argv: &[&str],
            envs: &[(&'static str, &'static str)],
            values: &mut BTreeMap<String, OsString>,
        ) -> (Result<LaunchPlan>, Vec<u8>, Option<BootImage>) {
            self.attempt_with_boot(argv, envs, None, values).await
        }

        async fn attempt_with_boot(
            &mut self,
            argv: &[&str],
            envs: &[(&'static str, &'static str)],
            stub: Option<TestImageStub>,
            values: &mut BTreeMap<String, OsString>,
        ) -> (Result<LaunchPlan>, Vec<u8>, Option<BootImage>) {
            self.reset_for_case();
            for (key, value) in envs {
                self._guard.set_var(key, value);
            }
            let home = self.home.clone();
            let project = &self.project;
            let outcome = Self::dispatch(&home, project, argv, stub, values).await;
            if self.update_launch_goldens {
                self._guard.set_var("UPDATE_LAUNCH_GOLDENS", "1");
            }
            outcome
        }

        /// [`Self::attempt`] in a **different captured project**.
        ///
        /// The project is captured once per command in production, so a case
        /// about a project's location (moved, copied, a sibling) cannot reuse the
        /// fixture's capture. Everything else — the reset, the real load, the
        /// refusing parse and `prepare` — is the same chain.
        async fn attempt_in(
            &mut self,
            project: &ProjectDir,
            argv: &[&str],
            stub: TestImageStub,
            values: &mut BTreeMap<String, OsString>,
        ) -> (Result<LaunchPlan>, Vec<u8>) {
            self.reset_for_case();
            let home = self.home.clone();
            let (result, sink, _) = Self::dispatch(&home, project, argv, Some(stub), values).await;
            if self.update_launch_goldens {
                self._guard.set_var("UPDATE_LAUNCH_GOLDENS", "1");
            }
            (result, sink)
        }

        async fn dispatch(
            home: &Path,
            project: &ProjectDir,
            argv: &[&str],
            stub: Option<TestImageStub>,
            values: &mut BTreeMap<String, OsString>,
        ) -> (Result<LaunchPlan>, Vec<u8>, Option<BootImage>) {
            let mut sink = Vec::new();
            let paths = crate::config::ConfigPaths::for_test_captured(home.to_path_buf(), project);
            // The `Result` passes through unchanged: a broken catalog keeps its
            // deferred-error path rather than becoming a dispatch panic.
            let config = crate::config::load(&paths);
            let dispatch = match crate::cli::parse_from_refusing_exit(argv.iter().copied(), config)
            {
                Ok(dispatch) => dispatch,
                Err(error) => return (Err(error), sink, None),
            };
            let crate::cli::Dispatch::Launch {
                target,
                images,
                user_network,
                user_mounts,
                set_scopes,
                resources,
                trusted_sources,
                args,
                ..
            } = dispatch
            else {
                panic!("the fixture argv is not a launch: {argv:?}");
            };
            let (stub, selected) = match stub {
                Some(stub) => (stub, None),
                None => {
                    let selected = match args.image.requested().and_then(|requested| {
                        crate::image_pin::select_boot_image(
                            requested,
                            ConfiguredTiers::Read(&images),
                            project,
                        )
                    }) {
                        Ok(selected) => selected,
                        Err(error) => return (Err(error), sink, None),
                    };
                    let mut stub = stub_image();
                    stub.boot = selected.clone();
                    stub.sdk_reference = selected.reference().as_str().to_string();
                    (stub, Some(selected))
                }
            };
            // Taken before the target moves: the grant owns the names.
            let requested = target.requested_services();
            let preflight = CredentialPreflight::for_launch_test(requested, |name| {
                values.remove(name.as_str())
            });
            let result = {
                let mut notices = LaunchNotices::new(&mut sink);
                LaunchPlan::prepare(
                    LaunchInputs {
                        target,
                        image: ImageAcquisition::TestStub(Box::new(stub)),
                        user_network: user_network.as_deref(),
                        user_mounts: user_mounts.as_ref(),
                        set_scopes: &set_scopes,
                        credential_preflight: preflight,
                        resources,
                        trusted_sources: trusted_sources.to_vec(),
                        args: *args,
                        project,
                        // Deterministic: no case depends on the harness's tty.
                        stdin_is_terminal: false,
                        pins: None,
                    },
                    &mut notices,
                )
                .await
            };
            (result, sink, selected)
        }

        fn args(&self, extra: &[&str]) -> Args {
            #[derive(clap::Parser)]
            struct Cli {
                #[command(flatten)]
                args: Args,
            }
            let mut argv = vec!["agent-vm"];
            argv.extend_from_slice(extra);
            Cli::parse_from(argv).args
        }

        fn write_alpha_credential(
            &mut self,
            env_name: &'static str,
            sentinel_env: bool,
        ) -> CredentialPreflight {
            let cred_dir = self.home.join(USER_CONFIG_DIR_RELATIVE);
            std::fs::create_dir_all(&cred_dir).unwrap();
            std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            let cred_file = cred_dir.join(CREDENTIALS_FILE_NAME);
            std::fs::write(
                &cred_file,
                format!(
                    "credentials:\n  - service: alpha\n    source: env\n    apiKey:\n      \
                     name: {env_name}\n      sentinelEnv: {sentinel_env}\n      inject: \
                     [{{domain: api.alpha.example, scheme: bearer}}]\n"
                ),
            )
            .unwrap();
            std::fs::set_permissions(&cred_file, std::fs::Permissions::from_mode(0o600)).unwrap();
            self._guard.set_var(env_name, "secret-val");

            let mut requested = RequestedServices::new();
            requested.insert(
                ServiceName::parse("alpha").unwrap(),
                RequestProvenance::Selected,
            );
            CredentialPreflight::capture(requested)
        }
    }

    /// The non-prefixed names the launch path reads directly (§5.1 step 3).
    ///
    /// Derived by the `git grep` in §5.1 at `bff68052`: 55 names, minus the
    /// `AGENT_VM_*`/`XDG_*` ones rule 1 already removes. Re-run that grep when a
    /// case is added; a new environment read in the launch path is a plan defect,
    /// not a fixture defect.
    const LAUNCH_PATH_ENV_NAMES: [&str; 19] = [
        "CREDENTIAL_ENV_TEST_INERT",
        "CREDENTIAL_ENV_TEST_SELECTED",
        "EDITOR",
        "HARNESS_BIN_DIR",
        "HERDR_AGENT",
        "HERDR_ENV",
        "HOME",
        "LOGNAME",
        "MSB_HOME",
        "MSB_LIBKRUNFW_PATH",
        "MSB_INTERCEPT_SNI",
        "MSB_PATH",
        "PATH",
        "S1_EVIDENCE",
        "TERM",
        "TMPDIR",
        "UPDATE_HELP_FIXTURES",
        "USER",
        "VISUAL",
    ];

    /// The short process-wide temp root every fixture launch is handed as
    /// `TMPDIR`; created once under `/tmp` and kept for the test binary's
    /// lifetime.
    fn fixture_tmpdir() -> &'static Path {
        static ROOT: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
        ROOT.get_or_init(|| {
            tempfile::Builder::new()
                .prefix("avm-fixture-tmp-")
                .tempdir_in("/tmp")
                .expect("the fixture temp root is creatable under /tmp")
        })
        .path()
    }

    fn stub_image() -> TestImageStub {
        TestImageStub {
            boot: BootImage::launch_build(
                ImageRef::from_override("example/app:dev".to_string()).unwrap(),
                PathBuf::from("Dockerfile"),
            ),
            sdk_reference: "example/app:dev".to_string(),
            pull_policy: PullPolicy::IfMissing,
            is_local_registry: false,
            image_env: Some(vec!["PATH=/usr/local/bin:/usr/bin:/bin".to_string()]),
            request_labels: None,
            on_drop: None,
        }
    }

    fn tool_target() -> LaunchTarget {
        let mut catalog = starter_launch_catalog().unwrap();
        let entry = catalog.take_entry("shell").unwrap();
        LaunchTarget::Tool {
            entry: Box::new(entry),
            tool_args: Vec::new(),
        }
    }

    fn direct_target(terminal: DirectIo) -> LaunchTarget {
        LaunchTarget::Direct {
            command: DirectCommand::from_os_args(vec!["echo".into(), "hi".into()]).unwrap(),
            terminal,
            grant: CatalogGrant::none_for_tests(),
        }
    }

    async fn prepare_with_sink(
        env: &TestEnv,
        target: LaunchTarget,
        stub: TestImageStub,
        args: Args,
        preflight: CredentialPreflight,
        stdin_is_terminal: bool,
    ) -> (Result<LaunchPlan>, Vec<u8>) {
        prepare_with_sink_for_repo_approval(
            env,
            target,
            stub,
            args,
            preflight,
            stdin_is_terminal,
            RepoApproval::Detect,
        )
        .await
    }

    async fn prepare_with_sink_without_repo_terminal(
        env: &TestEnv,
        target: LaunchTarget,
        stub: TestImageStub,
        args: Args,
        preflight: CredentialPreflight,
        stdin_is_terminal: bool,
    ) -> (Result<LaunchPlan>, Vec<u8>) {
        prepare_with_sink_for_repo_approval(
            env,
            target,
            stub,
            args,
            preflight,
            stdin_is_terminal,
            RepoApproval::AbsentTerminal,
        )
        .await
    }

    async fn prepare_with_sink_for_repo_approval(
        env: &TestEnv,
        target: LaunchTarget,
        stub: TestImageStub,
        args: Args,
        preflight: CredentialPreflight,
        stdin_is_terminal: bool,
        repo_approval: RepoApproval,
    ) -> (Result<LaunchPlan>, Vec<u8>) {
        let mut sink = Vec::new();
        let result = {
            let mut notices = LaunchNotices::new(&mut sink);
            let resources = match args.resource_ceiling() {
                Ok(resources) => resources,
                Err(err) => return (Err(err), sink),
            };
            let set_scopes = SetScopes::empty();
            LaunchPlan::prepare_with_repo_approval(
                LaunchInputs {
                    target,
                    image: ImageAcquisition::TestStub(Box::new(stub)),
                    user_network: None,
                    user_mounts: None,
                    set_scopes: &set_scopes,
                    credential_preflight: preflight,
                    resources,
                    trusted_sources: Vec::new(),
                    args,
                    project: &env.project,
                    stdin_is_terminal,
                    pins: None,
                },
                &mut notices,
                repo_approval,
            )
            .await
        };
        (result, sink)
    }

    async fn prepare_with(
        env: &TestEnv,
        target: LaunchTarget,
        stub: TestImageStub,
        args: Args,
        preflight: CredentialPreflight,
        stdin_is_terminal: bool,
    ) -> Result<(LaunchPlan, Vec<u8>)> {
        let (result, sink) =
            prepare_with_sink(env, target, stub, args, preflight, stdin_is_terminal).await;
        Ok((result?, sink))
    }

    fn plant_provisioning_refusal(env: &TestEnv) {
        let session = ProjectSession::for_project(&env.project).unwrap();
        let guest_home = session.guest_home_dir();
        std::fs::create_dir_all(&guest_home).unwrap();
        let outside = env._root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, guest_home.join(".config")).unwrap();
    }

    /// Write `allowances.json` into this TestEnv's host configuration directory
    /// at the trusted mode the reader requires.
    fn write_allowances_file(env: &TestEnv, contents: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = env.home.join(crate::config::USER_CONFIG_DIR_RELATIVE);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join(crate::allowances::FILE);
        std::fs::write(&file, contents).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn allowance_record_json(
        project: &ProjectDir,
        destination: &str,
        recorded_ms: i64,
    ) -> serde_json::Value {
        let id = crate::image_pin::ProjectId::of(project);
        serde_json::json!({
            "project": id.as_str(),
            "path": project.path().to_str().unwrap(),
            "destination": destination,
            "recorded_ms": recorded_ms,
        })
    }

    fn assert_no_post_provision_notices(streamed: &str) {
        for prefix in [
            "==> Project path ",
            "==> Git metadata:",
            "==> Mounts:",
            "==> Mounting ",
        ] {
            assert!(
                !streamed.lines().any(|line| line.starts_with(prefix)),
                "post-provision notice {prefix:?} emitted before provisioning failed: {streamed}"
            );
        }
    }

    /// A real linked worktree under an off-tmpfs fixture root, so automatic Git
    /// metadata is accepted (unlike a `/tmp` project on Linux).
    fn linked_worktree_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        use std::process::{Command, Stdio};
        // Other cases temporarily reset the process environment under guard;
        // hold it so the git spawns reliably see `PATH`.
        let _guard = crate::test_env::guard();
        let root = crate::test_fixtures::fixture_root("launch-plan-git-notice");
        let base = root.path().canonicalize().unwrap();
        let home = base.join("git-home");
        let main = base.join("main");
        let worktree = base.join("wt");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&main).unwrap();
        std::fs::create_dir_all(&worktree).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let out = Command::new("git")
                .env_clear()
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .env("HOME", &home)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_SYSTEM", "/dev/null")
                .current_dir(dir)
                .stdin(Stdio::null())
                .args([
                    "-c",
                    "init.defaultBranch=main",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "fixture git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&main, &["init", "-q"]);
        git(&main, &["config", "user.name", "gm"]);
        git(&main, &["config", "user.email", "gm@example.invalid"]);
        std::fs::write(main.join("tracked.txt"), "seed\n").unwrap();
        git(&main, &["add", "tracked.txt"]);
        git(&main, &["commit", "-q", "-m", "seed"]);
        git(
            &main,
            &[
                "worktree",
                "add",
                "-q",
                worktree.to_str().unwrap(),
                "-b",
                "wt",
            ],
        );
        (
            root,
            worktree.canonicalize().unwrap(),
            main.join(".git").canonicalize().unwrap(),
        )
    }

    /// A catalog from one throwaway user config, resolved without touching the
    /// developer's `$HOME` or cwd (the pattern `setup.rs`'s tests use).
    fn catalog_from_user(body: &str) -> crate::config::LaunchCatalog {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("config.toml");
        std::fs::write(&user, body).unwrap();
        std::fs::set_permissions(&user, std::fs::Permissions::from_mode(0o600)).unwrap();
        crate::config::load(&crate::config::ConfigPaths::for_test(
            Some(user),
            dir.path().join("absent-project.toml"),
        ))
        .expect("the fixture config parses")
        .into_launch_catalog()
        .expect("the fixture catalog resolves")
    }

    fn target_of(catalog: &mut crate::config::LaunchCatalog, name: &str) -> LaunchTarget {
        LaunchTarget::Tool {
            entry: Box::new(catalog.take_entry(name).expect("a declared verb")),
            tool_args: Vec::new(),
        }
    }

    /// T-grant-2 (ADR-0088 A5): an ignore declaration changes nothing a launch
    /// assembles for egress. The whole `network::Plan` (which `apply_to` turns
    /// into the sandbox's policy and TLS ports) and the live policy plan it
    /// produces are equal with and without it, and the two grants a launch really
    /// makes — the tool's own `network_requests` and `--allow-egress` — are still
    /// in it.
    #[tokio::test]
    async fn ignore_egress_leaves_the_assembled_network_policy_identical() {
        let mut env = TestEnv::new();
        env.clear_proxies();
        let body = |ignores: &str| {
            format!(
                "[[tools]]\nname = \"g\"\ncommand = \"g\"\n\
                 network_requests = [\"api.example.com\"]\n{ignores}"
            )
        };
        let ignore_line = "ignore_egress = [\"cdn.example.net\", \"other.example\"]\n";

        let mut without = catalog_from_user(&body(""));
        let (plan, sink) = prepare_with(
            &env,
            target_of(&mut without, "g"),
            stub_image(),
            env.args(&["--allow-egress", "cdn.example.net"]),
            CredentialPreflight::none(),
            false,
        )
        .await
        .expect("the launch prepares without ignores");
        let without_notices = String::from_utf8_lossy(&sink).into_owned();
        let parts = plan.into_boot_parts();
        let without_plan = format!("{:?}", parts.network_plan);
        let without_policy = format!("{:?}", parts.network_plan.live_policy_plan(None).policy());
        drop(parts);

        let mut with = catalog_from_user(&body(ignore_line));
        let (plan, sink) = prepare_with(
            &env,
            target_of(&mut with, "g"),
            stub_image(),
            env.args(&["--allow-egress", "cdn.example.net"]),
            CredentialPreflight::none(),
            false,
        )
        .await
        .expect("the launch prepares with ignores");
        assert_eq!(
            without_notices,
            String::from_utf8_lossy(&sink),
            "an ignore adds no notice of its own"
        );
        let parts = plan.into_boot_parts();
        let with_plan = format!("{:?}", parts.network_plan);
        let with_policy = format!("{:?}", parts.network_plan.live_policy_plan(None).policy());

        assert_eq!(without_plan, with_plan, "the whole plan is unchanged");
        assert_eq!(without_policy, with_policy, "so is the policy plan");
        for expected in ["api.example.com", "cdn.example.net"] {
            assert!(
                with_plan.contains(expected),
                "the plan still contains {expected}: {with_plan}"
            );
            assert!(
                with_policy.contains(expected),
                "the policy still contains {expected}: {with_policy}"
            );
        }

        // The positive control for everything above: this launch really did carry
        // the declaration to its refusal feed. Without it the equality could hold
        // on two launches that both lost the ignore set.
        let live = parts.resources.live;
        let refusals = live.refusals().expect("a live refusal feed");
        let mut dirty = false;
        for name in ["other.example", "not-ignored.example"] {
            assert!(
                refusals
                    .ingest(
                        &crate::refusal::tests::dns_query_now(name),
                        &mut dirty,
                        crate::refusal::feed::now_ms(),
                    )
                    .is_some()
            );
        }
        let snapshot = refusals.snapshot();
        let row = |name: &str| {
            snapshot
                .entries
                .iter()
                .find(|entry| entry.destination_cell().contains(name))
                .unwrap_or_else(|| panic!("no row for {name}: {snapshot:?}"))
        };
        assert_eq!(
            row("other.example")
                .ignored
                .as_ref()
                .map(|mark| mark.tool.as_str()),
            Some("g"),
            "the launch's feed ignores a name its declaration named"
        );
        assert!(
            row("not-ignored.example").ignored.is_none(),
            "and announces one it did not"
        );
        live.finish().await;
    }

    #[tokio::test]
    async fn prepare_produces_sandbox_config_and_mode_for_all_four_variants() {
        let env = TestEnv::new();
        for (target, stdin_is_terminal, expected_mode, expected_fragment) in [
            (
                tool_target(),
                true,
                ExecutionMode::ToolAttach,
                "[ -t 0 ] || exec < /dev/null",
            ),
            (
                tool_target(),
                false,
                ExecutionMode::ToolStream,
                "[ -t 0 ] || exec < /dev/null",
            ),
            (
                direct_target(DirectIo::Pty),
                true,
                ExecutionMode::DirectPty,
                "[ -t 0 ] || exec < /dev/null",
            ),
            (
                direct_target(DirectIo::Stream),
                false,
                ExecutionMode::DirectStream,
                "} </dev/null; exec -- ",
            ),
        ] {
            let (plan, _sink) = prepare_with(
                &env,
                target,
                stub_image(),
                env.args(&["--no-git"]),
                CredentialPreflight::none(),
                stdin_is_terminal,
            )
            .await
            .unwrap();
            assert_eq!(plan.mode(), expected_mode);
            assert_eq!(plan.execution().mode(), expected_mode);
            assert!(
                plan.execution().as_str().contains(expected_fragment),
                "{expected_mode:?}: {}",
                plan.execution().as_str()
            );
            assert!(
                matches!(
                    &plan.config().spec.image,
                    microsandbox_types::RootfsSource::Oci(oci) if oci.reference == "example/app:dev"
                ),
                "unexpected rootfs image: {:?}",
                plan.config().spec.image
            );
        }
    }

    #[tokio::test]
    async fn prepare_applies_base_network_and_credential_overlay_and_emits_image_requests_after_network_notices()
     {
        let mut env = TestEnv::new();
        let preflight = env.write_alpha_credential("ALPHA_OVERLAY_ENV", true);
        let store = serde_json::json!({
            "v": 1,
            "records": [
                allowance_record_json(&env.project, "api.recorded.example", 1_000),
                allowance_record_json(&env.project, "not a valid host!!!", 2_000),
            ],
        });
        write_allowances_file(&env, &serde_json::to_string(&store).unwrap());

        let mut stub = stub_image();
        let mut labels = HashMap::new();
        labels.insert(
            format!(
                "{}image.example",
                crate::image_requests::REQUEST_LABEL_PREFIX
            ),
            "api.example.com".to_string(),
        );
        stub.request_labels = Some(("example/app:dev".to_string(), labels));

        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            stub,
            env.args(&["--no-git", "--publish", "8080:80"]),
            preflight,
            false,
        )
        .await
        .unwrap();

        let notices = plan.notices();
        let banner_pos = notices
            .iter()
            .position(|l| l.starts_with("==> agent-vm-"))
            .expect("launch_banner");
        let boot_pos = notices
            .iter()
            .position(|l| l.starts_with("==> Boot image:"))
            .expect("boot_notice");
        let repo_pos = notices
            .iter()
            .position(|l| l.starts_with("==> GitHub repo scope"))
            .expect("repo_scope_notice");
        let creds_pos = notices
            .iter()
            .position(|l| l.starts_with("==> Agent credentials:"))
            .expect("creds_notice");
        let git_id_pos = notices
            .iter()
            .position(|l| l.starts_with("==> Git author identity:"))
            .expect("git_identity_notice");
        let deferred_pos = notices
            .iter()
            .position(|l| l.starts_with("warning:") && l.contains("not applied"))
            .expect("deferred adoption warning");
        let net_pos = notices
            .iter()
            .position(|l| l.contains("Publishing host") && l.contains(":8080"))
            .expect("network_plan published-port notice");
        let header_pos = notices
            .iter()
            .position(|l| l.starts_with("==> Egress authority: 1 project allowance(s) from"))
            .expect("recorded-allowance header");
        let hostname_pos = notices
            .iter()
            .position(|l| l.starts_with("==> Egress policy: allowing TLS to api.recorded.example"))
            .expect("recorded-allowance network line after the header");
        let req_pos = notices
            .iter()
            .position(|l| l.starts_with("==> Image network requests"))
            .expect("image_requests report");
        assert!(banner_pos < boot_pos);
        assert!(boot_pos < repo_pos);
        assert!(repo_pos < creds_pos);
        assert!(creds_pos < git_id_pos);
        assert!(git_id_pos < deferred_pos);
        assert!(
            deferred_pos < net_pos,
            "deferred warnings precede network output: {notices:?}"
        );
        assert!(
            net_pos < header_pos,
            "published-port notice precedes the recorded-allowance header: {notices:?}"
        );
        assert!(
            header_pos < hostname_pos,
            "post-header network lines follow the header: {notices:?}"
        );
        assert!(
            hostname_pos < req_pos,
            "the last expected network line precedes image-request reporting: {notices:?}"
        );

        let network_str = serde_json::to_value(&plan.config().spec.network)
            .unwrap()
            .to_string();
        assert!(
            network_str.contains("8080"),
            "published port missing from SandboxConfig network: {network_str}"
        );
        assert!(
            network_str.contains("api.alpha.example"),
            "authorized credential overlay missing from SandboxConfig network: {network_str}"
        );
        assert!(
            plan.config()
                .spec
                .env
                .iter()
                .any(|entry| entry.key == "ALPHA_OVERLAY_ENV"),
            "authorized credential sentinel env missing from SandboxConfig env: {:?}",
            plan.config().spec.env
        );
    }

    /// R9: credential-plan construction happens before boot and preempts later
    /// store, network, and image-request notices, and leaves no session/refusal
    /// artifact because the session is not created until boot.
    #[tokio::test]
    async fn prepare_credential_plan_failure_preempts_later_notices() {
        let env = TestEnv::new();
        let store = serde_json::json!({"v": 2, "records": []});
        write_allowances_file(&env, &serde_json::to_string(&store).unwrap());
        let mut stub = stub_image();
        let mut labels = HashMap::new();
        labels.insert(
            format!(
                "{}image.example",
                crate::image_requests::REQUEST_LABEL_PREFIX
            ),
            "api.example.com".to_string(),
        );
        stub.request_labels = Some(("example/app:dev".to_string(), labels));
        let _fault = crate::credential_injection::fail_plan_for_tests();

        let (result, sink) = prepare_with_sink(
            &env,
            direct_target(DirectIo::Stream),
            stub,
            env.args(&["--no-git", "--publish", "8080:80"]),
            CredentialPreflight::none(),
            false,
        )
        .await;
        let error = result
            .err()
            .expect("the injected credential-plan failure aborts prepare");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("injected credential plan failure"),
            "unexpected credential-plan error: {rendered}"
        );
        let streamed = String::from_utf8_lossy(&sink);
        assert!(
            streamed.contains("==> agent-vm-"),
            "pre-boot notices streamed before the credential-plan failure: {streamed}"
        );
        for later in [
            "project allowances not applied",
            "Publishing host",
            "Egress authority",
            "Egress policy",
            "Image network requests",
        ] {
            assert!(
                !streamed.contains(later),
                "credential-plan failure preempts {later:?}: {streamed}"
            );
        }
        let session = ProjectSession::for_project(&env.project).unwrap();
        assert!(
            !session.sessions_dir().exists(),
            "credential-plan failure occurs before the session exists: {}",
            session.sessions_dir().display()
        );
    }

    /// R8: a deferred launch-notice write error after boot aborts the launch and
    /// drops image barrier -> credential resources -> live session/socket. The
    /// injected credential source's only owning `Arc` is transferred into the
    /// preflight; destructors only record observations and never panic.
    #[tokio::test]
    async fn prepare_notice_write_failure_after_boot_drops_image_then_credentials_then_socket() {
        struct FailingNoticeSink {
            sessions_dir: PathBuf,
            captured: Arc<Mutex<Option<PathBuf>>>,
        }

        impl std::io::Write for FailingNoticeSink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let text = String::from_utf8_lossy(buf);
                if text.contains("project allowances not applied") {
                    if let Ok(entries) = std::fs::read_dir(&self.sessions_dir) {
                        for entry in entries.flatten() {
                            let path = entry.path();
                            if path
                                .file_name()
                                .and_then(|name| name.to_str())
                                .is_some_and(|name| name.ends_with(".sock"))
                            {
                                *self.captured.lock().unwrap() = Some(path);
                                break;
                            }
                        }
                    }
                    return Err(std::io::Error::other(
                        "injected deferred notice write failure",
                    ));
                }
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        struct RecordingCredentialSource {
            events: Arc<Mutex<Vec<(&'static str, bool)>>>,
            socket_path: Arc<Mutex<Option<PathBuf>>>,
        }

        impl CredentialSource for RecordingCredentialSource {
            fn resolve(&self, _service: &ServiceName) -> Resolved {
                Resolved::Missing
            }
        }

        impl Drop for RecordingCredentialSource {
            fn drop(&mut self) {
                let present = self
                    .socket_path
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_some_and(|path| path.exists());
                self.events
                    .lock()
                    .unwrap()
                    .push(("credential_source", present));
            }
        }

        let env = TestEnv::new();
        let newer = serde_json::json!({"v": 2, "records": []});
        write_allowances_file(&env, &serde_json::to_string(&newer).unwrap());

        let events: Arc<Mutex<Vec<(&'static str, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let socket_path: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));

        let events_image = Arc::clone(&events);
        let socket_image = Arc::clone(&socket_path);
        let mut stub = stub_image();
        stub.on_drop = Some(Box::new(move || {
            let present = socket_image
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|path| path.exists());
            events_image
                .lock()
                .unwrap()
                .push(("prepared_image", present));
        }));

        let source: Arc<dyn CredentialSource> = Arc::new(RecordingCredentialSource {
            events: Arc::clone(&events),
            socket_path: Arc::clone(&socket_path),
        });
        let preflight =
            CredentialPreflight::for_launch_test_with_source(RequestedServices::new(), source);

        let sessions_dir = ProjectSession::for_project(&env.project)
            .unwrap()
            .sessions_dir();
        let mut sink = FailingNoticeSink {
            sessions_dir,
            captured: Arc::clone(&socket_path),
        };
        let mut notices = LaunchNotices::new(&mut sink);
        let args = env.args(&["--no-git"]);
        let resources = args.resource_ceiling().unwrap();
        let set_scopes = SetScopes::empty();
        let result = LaunchPlan::prepare(
            LaunchInputs {
                target: direct_target(DirectIo::Stream),
                image: ImageAcquisition::TestStub(Box::new(stub)),
                user_network: None,
                user_mounts: None,
                set_scopes: &set_scopes,
                credential_preflight: preflight,
                resources,
                trusted_sources: Vec::new(),
                args,
                project: &env.project,
                stdin_is_terminal: false,
                pins: None,
            },
            &mut notices,
        )
        .await;
        let error = result
            .err()
            .expect("the injected deferred notice write failure aborts prepare");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("injected deferred notice write failure"),
            "the injected error marker reaches the returned error chain: {rendered}"
        );
        let observed = events.lock().unwrap().clone();
        assert_eq!(
            observed
                .iter()
                .map(|(resource, _)| *resource)
                .collect::<Vec<_>>(),
            vec!["prepared_image", "credential_source"],
            "image barrier drops before credential resources: {observed:?}"
        );
        assert!(
            observed.iter().all(|(_, present)| *present),
            "the socket was still present at both destructors: {observed:?}"
        );
        let path = socket_path
            .lock()
            .unwrap()
            .clone()
            .expect("the failing sink captured the published socket path");
        assert!(
            !path.exists(),
            "the socket is unlinked after prepare returns: {}",
            path.display()
        );
    }

    /// R8: a SDK create failure (including a join error) releases the image
    /// barrier before closing credential sessions, with no await between them,
    /// and drops the live session/socket last. The injected create failure goes
    /// through `run::boot`'s production handoff.
    #[tokio::test]
    async fn boot_failed_create_releases_image_barrier_before_credential_close_and_socket() {
        struct RecordingCredentialSource;

        impl CredentialSource for RecordingCredentialSource {
            fn resolve(&self, _service: &ServiceName) -> Resolved {
                Resolved::Missing
            }
        }

        let env = TestEnv::new();
        let events: Arc<Mutex<Vec<(&'static str, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let socket_path: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));

        let events_image = Arc::clone(&events);
        let socket_image = Arc::clone(&socket_path);
        let mut stub = stub_image();
        stub.on_drop = Some(Box::new(move || {
            let present = socket_image
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|path| path.exists());
            events_image
                .lock()
                .unwrap()
                .push(("prepared_image", present));
        }));

        let events_close = Arc::clone(&events);
        let socket_close = Arc::clone(&socket_path);
        let close_observer: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let present = socket_close
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|path| path.exists());
            events_close
                .lock()
                .unwrap()
                .push(("credential_sessions", present));
        });
        let source: Arc<dyn CredentialSource> = Arc::new(RecordingCredentialSource);
        let preflight = CredentialPreflight::for_launch_test_with_source_and_close_observer(
            RequestedServices::new(),
            source,
            close_observer,
        );

        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            stub,
            env.args(&["--no-git"]),
            preflight,
            false,
        )
        .await
        .unwrap();
        let path = plan
            .session()
            .sessions_dir()
            .join(format!("{}.sock", plan.session_id().as_str()));
        *socket_path.lock().unwrap() = Some(path.clone());
        assert!(path.exists(), "prepare published the live socket");

        let _fault = crate::run::fail_create_for_tests("injected create failure");
        let error = crate::run::boot_for_tests(plan)
            .await
            .expect_err("the injected create failure aborts the launch");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("injected create failure"),
            "the expected create error propagates: {rendered}"
        );

        let observed = events.lock().unwrap().clone();
        assert_eq!(
            observed
                .iter()
                .map(|(resource, _)| *resource)
                .collect::<Vec<_>>(),
            vec!["prepared_image", "credential_sessions"],
            "image barrier releases before credential sessions close: {observed:?}"
        );
        assert!(
            observed.iter().all(|(_, present)| *present),
            "the socket was still present at both earlier observations: {observed:?}"
        );
        assert!(
            !path.exists(),
            "the socket is unlinked on return: {}",
            path.display()
        );
    }

    /// R8: the common SDK-return boundary releases the image barrier and closes
    /// credential sessions before the fallible `CreateReturned` checkpoint. A
    /// checkpoint error therefore returns after both cleanups, with the socket
    /// still present at each observation and absent on return.
    #[tokio::test]
    async fn boot_create_returned_checkpoint_failure_returns_after_cleanup() {
        struct RecordingCredentialSource;

        impl CredentialSource for RecordingCredentialSource {
            fn resolve(&self, _service: &ServiceName) -> Resolved {
                Resolved::Missing
            }
        }

        let env = TestEnv::new();
        let events: Arc<Mutex<Vec<(&'static str, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let socket_path: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));

        let events_image = Arc::clone(&events);
        let socket_image = Arc::clone(&socket_path);
        let mut stub = stub_image();
        stub.on_drop = Some(Box::new(move || {
            let present = socket_image
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|path| path.exists());
            events_image
                .lock()
                .unwrap()
                .push(("prepared_image", present));
        }));

        let events_close = Arc::clone(&events);
        let socket_close = Arc::clone(&socket_path);
        let close_observer: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let present = socket_close
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|path| path.exists());
            events_close
                .lock()
                .unwrap()
                .push(("credential_sessions", present));
        });
        let source: Arc<dyn CredentialSource> = Arc::new(RecordingCredentialSource);
        let preflight = CredentialPreflight::for_launch_test_with_source_and_close_observer(
            RequestedServices::new(),
            source,
            close_observer,
        );

        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            stub,
            env.args(&["--no-git"]),
            preflight,
            false,
        )
        .await
        .unwrap();
        let path = plan
            .session()
            .sessions_dir()
            .join(format!("{}.sock", plan.session_id().as_str()));
        *socket_path.lock().unwrap() = Some(path.clone());
        assert!(path.exists(), "prepare published the live socket");

        let entry_events = Arc::new(Mutex::new(None));
        let entry_events_observer = Arc::clone(&entry_events);
        let events_entry = Arc::clone(&events);
        let _entry_observer = crate::run::observe_checkpoint_entry_for_tests(move || {
            *entry_events_observer.lock().unwrap() = Some(events_entry.lock().unwrap().clone());
        });
        let _fault = crate::run::fail_create_for_tests("injected create failure");
        let _checkpoint_fault = crate::run::fail_create_returned_for_tests(
            "injected create-returned checkpoint failure",
        );
        let mut render = crate::run::hold_render_completion_for_tests();
        let mut boot = Box::pin(crate::run::boot_for_tests(plan));
        let mut waits = 0;
        loop {
            assert!(
                futures::poll!(boot.as_mut()).is_pending(),
                "boot stays pending while the renderer is gated"
            );
            if events.lock().unwrap().len() == 2 {
                break;
            }
            waits += 1;
            assert!(
                waits < 10_000,
                "the CreateReturned checkpoint error returns after image barrier and credential cleanup before the renderer wait"
            );
            tokio::task::yield_now().await;
        }
        assert!(
            futures::poll!(boot.as_mut()).is_pending(),
            "the boundary waits for the gated renderer"
        );
        let before_render_release = events.lock().unwrap().clone();
        assert_eq!(
            before_render_release
                .iter()
                .map(|(resource, _)| *resource)
                .collect::<Vec<_>>(),
            vec!["prepared_image", "credential_sessions"],
            "the CreateReturned checkpoint error returns after image barrier and credential cleanup before the renderer wait: {before_render_release:?}"
        );
        assert!(
            before_render_release.iter().all(|(_, present)| *present),
            "the socket was still present at both cleanup observations before releasing the renderer: {before_render_release:?}"
        );
        render.release();
        let error = tokio::time::timeout(std::time::Duration::from_secs(5), boot)
            .await
            .expect("boot completes after releasing the renderer")
            .expect_err("the injected checkpoint failure aborts the launch");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("injected create-returned checkpoint failure"),
            "the expected checkpoint error propagates: {rendered}"
        );

        let at_entry = entry_events
            .lock()
            .unwrap()
            .clone()
            .expect("the checkpoint entry observer ran");
        assert_eq!(
            at_entry
                .iter()
                .map(|(resource, _)| *resource)
                .collect::<Vec<_>>(),
            vec!["prepared_image", "credential_sessions"],
            "the CreateReturned checkpoint error returns after image barrier and credential cleanup: {at_entry:?}"
        );
        let observed = events.lock().unwrap().clone();
        assert_eq!(
            observed
                .iter()
                .map(|(resource, _)| *resource)
                .collect::<Vec<_>>(),
            vec!["prepared_image", "credential_sessions"],
            "the CreateReturned checkpoint error returns after image barrier and credential cleanup: {observed:?}"
        );
        assert!(
            observed.iter().all(|(_, present)| *present),
            "the socket was still present at both cleanup observations: {observed:?}"
        );
        assert!(
            !path.exists(),
            "the socket is unlinked on return: {}",
            path.display()
        );
    }

    /// R8: an `Ok` create result goes through the result-generic SDK-return
    /// boundary; at the fallible `CreateReturned` checkpoint entry, both the
    /// image barrier release and credential close are already observed.
    #[tokio::test]
    async fn ok_create_returned_boundary_observes_cleanup_at_checkpoint_entry() {
        struct RecordingCredentialSource;

        impl CredentialSource for RecordingCredentialSource {
            fn resolve(&self, _service: &ServiceName) -> Resolved {
                Resolved::Missing
            }
        }

        let env = TestEnv::new();
        let events: Arc<Mutex<Vec<(&'static str, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let socket_path: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));

        let events_image = Arc::clone(&events);
        let socket_image = Arc::clone(&socket_path);
        let mut stub = stub_image();
        stub.on_drop = Some(Box::new(move || {
            let present = socket_image
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|path| path.exists());
            events_image
                .lock()
                .unwrap()
                .push(("prepared_image", present));
        }));

        let events_close = Arc::clone(&events);
        let socket_close = Arc::clone(&socket_path);
        let close_observer: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let present = socket_close
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|path| path.exists());
            events_close
                .lock()
                .unwrap()
                .push(("credential_sessions", present));
        });
        let source: Arc<dyn CredentialSource> = Arc::new(RecordingCredentialSource);
        let preflight = CredentialPreflight::for_launch_test_with_source_and_close_observer(
            RequestedServices::new(),
            source,
            close_observer,
        );

        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            stub,
            env.args(&["--no-git"]),
            preflight,
            false,
        )
        .await
        .unwrap();
        let path = plan
            .session()
            .sessions_dir()
            .join(format!("{}.sock", plan.session_id().as_str()));
        *socket_path.lock().unwrap() = Some(path.clone());
        assert!(path.exists(), "prepare published the live socket");

        let parts = plan.into_boot_parts();
        let crate::launch_plan::BootResources {
            credential_sessions,
            image_barrier,
            live,
            ..
        } = parts.resources;
        type EventLog = Vec<(&'static str, bool)>;
        let entry_events: Arc<Mutex<Option<EventLog>>> = Arc::new(Mutex::new(None));
        let recorded_entry = Arc::clone(&entry_events);
        let events_entry = Arc::clone(&events);
        let checkpoint = move || -> anyhow::Result<()> {
            *recorded_entry.lock().unwrap() = Some(events_entry.lock().unwrap().clone());
            Err(anyhow::anyhow!(
                "injected create-returned checkpoint failure"
            ))
        };
        let (render_release, mut render_release_rx) = tokio::sync::watch::channel(false);
        let render_task = tokio::spawn(async move {
            let _ = render_release_rx.wait_for(|released| *released).await;
        });
        let mut boundary = Box::pin(crate::run::finish_sdk_return_for_tests(
            Ok::<(), anyhow::Error>(()),
            image_barrier,
            credential_sessions,
            render_task,
            checkpoint,
        ));
        assert!(
            futures::poll!(boundary.as_mut()).is_pending(),
            "the boundary waits for the gated renderer"
        );
        let before_render_release = events.lock().unwrap().clone();
        assert_eq!(
            before_render_release
                .iter()
                .map(|(resource, _)| *resource)
                .collect::<Vec<_>>(),
            vec!["prepared_image", "credential_sessions"],
            "both cleanups happen before the CreateReturned checkpoint entry (before the renderer completes): {before_render_release:?}"
        );
        assert!(
            before_render_release.iter().all(|(_, present)| *present),
            "the socket was still present at both cleanup observations before releasing the renderer: {before_render_release:?}"
        );
        assert!(
            entry_events.lock().unwrap().is_none(),
            "the checkpoint has not run while the renderer is still pending"
        );
        let _ = render_release.send(true);
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(5), boundary)
            .await
            .expect("the boundary completes after the renderer finishes");
        let error = outcome.expect_err("the injected checkpoint failure is returned");
        assert!(
            format!("{error:#}").contains("injected create-returned checkpoint failure"),
            "{error:#}"
        );

        let at_entry = entry_events
            .lock()
            .unwrap()
            .clone()
            .expect("the checkpoint closure ran");
        assert_eq!(
            at_entry
                .iter()
                .map(|(resource, _)| *resource)
                .collect::<Vec<_>>(),
            vec!["prepared_image", "credential_sessions"],
            "both cleanups happen before the CreateReturned checkpoint entry: {at_entry:?}"
        );
        assert!(
            at_entry.iter().all(|(_, present)| *present),
            "the socket was still present at both checkpoint-entry observations: {at_entry:?}"
        );
        assert!(path.exists(), "the live session still owns the socket");
        drop(live);
    }

    #[tokio::test]
    async fn prepare_starts_live_session_and_adopts_recorded_allowances() {
        let env = TestEnv::new();
        let store = crate::allowances::host_store_handle();
        let entry = crate::egress_policy::Allowance::parse("api.recorded.example").unwrap();
        crate::allowances::ProjectRecord::new(store, &env.project)
            .record(&entry, 1_000)
            .await
            .unwrap();

        let mut stub = stub_image();
        let mut labels = HashMap::new();
        labels.insert(
            format!(
                "{}image.unadopted",
                crate::image_requests::REQUEST_LABEL_PREFIX
            ),
            "api.unadopted.example".to_string(),
        );
        stub.request_labels = Some(("example/app:dev".to_string(), labels));

        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            stub,
            env.args(&["--no-git"]),
            CredentialPreflight::none(),
            false,
        )
        .await
        .unwrap();

        let socket_path = plan
            .session()
            .sessions_dir()
            .join(format!("{}.sock", plan.session_id().as_str()));
        assert!(
            socket_path.exists(),
            "LiveSession socket must exist after prepare: {}",
            socket_path.display()
        );
        assert!(
            plan.live_allowances().holds(&entry),
            "ADR-0064: LiveSession must adopt boot recorded allowance"
        );
        let network_json = serde_json::to_value(&plan.config().spec.network)
            .unwrap()
            .to_string();
        assert!(
            network_json.contains("api.recorded.example"),
            "recorded allowance must be adopted into SandboxConfig network: {network_json}"
        );
        let notices = plan.notices();
        let recorded_pos = notices
            .iter()
            .position(|l| l.contains("api.recorded.example"))
            .expect("recorded allowance notice");
        let req_pos = notices
            .iter()
            .position(|l| l.contains("api.unadopted.example"))
            .expect("image_requests notice");
        assert!(
            recorded_pos < req_pos,
            "network/recorded allowance notices must precede image_requests notices: {notices:?}"
        );
    }

    #[tokio::test]
    async fn prepare_captures_prompt_and_notify_typo_warnings_for_all_execution_modes() {
        let mut env = TestEnv::new();
        env._guard.set_var(crate::access_prompt::SETTING, "bogus");
        env._guard
            .set_var(crate::notify::NO_NOTIFICATIONS_SETTING, "bogus");
        env._guard
            .set_var(crate::notify::terminal::TERMINAL_SETTING, "bogus");

        for (target, stdin_is_terminal, expected_mode) in [
            (tool_target(), true, ExecutionMode::ToolAttach),
            (tool_target(), false, ExecutionMode::ToolStream),
            (direct_target(DirectIo::Pty), true, ExecutionMode::DirectPty),
            (
                direct_target(DirectIo::Stream),
                false,
                ExecutionMode::DirectStream,
            ),
        ] {
            let (plan, _sink) = prepare_with(
                &env,
                target,
                stub_image(),
                env.args(&["--no-git"]),
                CredentialPreflight::none(),
                stdin_is_terminal,
            )
            .await
            .unwrap();
            assert_eq!(plan.mode(), expected_mode);
            let prompt_warning = plan
                .access_prompt_warning()
                .expect("access_prompt typo warning captured");
            assert!(
                prompt_warning.contains(crate::access_prompt::SETTING),
                "{expected_mode:?} unexpected access_prompt warning: {prompt_warning}"
            );
            let notify_joined = plan.notify_warnings().join("\n");
            assert!(
                notify_joined.contains(crate::notify::NO_NOTIFICATIONS_SETTING),
                "{expected_mode:?} missed notify warning: {notify_joined}"
            );
            assert!(
                notify_joined.contains(crate::notify::terminal::TERMINAL_SETTING),
                "{expected_mode:?} missed notify terminal warning: {notify_joined}"
            );
            let pre_create = plan.notices().join("\n");
            assert!(
                !pre_create.contains(crate::access_prompt::SETTING)
                    && !pre_create.contains(crate::notify::NO_NOTIFICATIONS_SETTING),
                "{expected_mode:?} emitted post-create typo warnings prematurely: {pre_create}"
            );
        }
    }

    #[tokio::test]
    async fn prepare_checks_sentinel_env_false_against_stub_image_env() {
        let mut env = TestEnv::new();

        // 1. Collision: image defines the credential env var -> error, and
        //    pre-failure notices were already streamed to the live sink.
        let preflight = env.write_alpha_credential("ALPHA_TEST_ENV", false);
        let mut stub = stub_image();
        stub.image_env = Some(vec![
            "PATH=/usr/bin:/bin".to_string(),
            "ALPHA_TEST_ENV=baked-in-image".to_string(),
        ]);
        let (result, sink) = prepare_with_sink(
            &env,
            direct_target(DirectIo::Stream),
            stub,
            env.args(&["--no-git"]),
            preflight,
            false,
        )
        .await;
        let err = match result {
            Ok(_) => panic!("expected sentinelEnv: false collision to fail"),
            Err(err) => err,
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("sentinelEnv: false") && msg.contains("ALPHA_TEST_ENV"),
            "unexpected error: {msg}"
        );
        let streamed = String::from_utf8_lossy(&sink);
        assert!(
            streamed.contains("==> agent-vm-"),
            "banner must stream before partial failure: {streamed}"
        );
        assert!(
            streamed.contains("==> Boot image:"),
            "boot notice must stream before partial failure: {streamed}"
        );
        assert!(
            streamed.contains("==> GitHub repo scope"),
            "repo scope notice must stream before partial failure: {streamed}"
        );
        assert!(
            streamed.contains("==> Agent credentials:"),
            "creds notice must stream before partial failure: {streamed}"
        );
        assert!(
            streamed.contains("==> Git author identity:"),
            "git identity notice must stream before partial failure: {streamed}"
        );

        // 2. Non-colliding: image env does not define ALPHA_TEST_ENV -> passes
        //    and does not inject a sentinel env entry.
        let preflight = env.write_alpha_credential("ALPHA_TEST_ENV", false);
        let mut stub = stub_image();
        stub.image_env = Some(vec!["PATH=/usr/bin:/bin".to_string()]);
        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            stub,
            env.args(&["--no-git"]),
            preflight,
            false,
        )
        .await
        .expect("non-colliding sentinelEnv: false must succeed");
        assert!(
            !plan
                .config()
                .spec
                .env
                .iter()
                .any(|entry| entry.key == "ALPHA_TEST_ENV"),
            "sentinelEnv: false must not inject guest env var: {:?}",
            plan.config().spec.env
        );

        // 3. Fail-closed: stub image_env: None must fail closed without
        //    falling back to the host OCI GlobalCache.
        let preflight = env.write_alpha_credential("ALPHA_TEST_ENV", false);
        let mut stub = stub_image();
        stub.image_env = None;
        let err = match prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            stub,
            env.args(&["--no-git"]),
            preflight,
            false,
        )
        .await
        {
            Ok(_) => panic!("expected image_env: None to fail closed for sentinelEnv: false"),
            Err(err) => err,
        };
        let msg = format!("{err:#}");
        assert!(
            msg.contains("the boot image's environment could not be read"),
            "unexpected fail-closed error: {msg}"
        );
    }

    #[tokio::test]
    async fn prepare_disarms_notice_recording_on_early_error() {
        let env = TestEnv::new();
        let mut sink = Vec::new();
        let mut notices = LaunchNotices::new(&mut sink);
        let args = env.args(&["--no-git", "--allow-egress", "not a valid host!!!"]);
        let resources = args.resource_ceiling().unwrap();
        let set_scopes = SetScopes::empty();
        let result = LaunchPlan::prepare(
            LaunchInputs {
                target: direct_target(DirectIo::Stream),
                image: ImageAcquisition::TestStub(Box::new(stub_image())),
                user_network: None,
                user_mounts: None,
                set_scopes: &set_scopes,
                credential_preflight: CredentialPreflight::none(),
                resources,
                trusted_sources: Vec::new(),
                args,
                project: &env.project,
                stdin_is_terminal: false,
                pins: None,
            },
            &mut notices,
        )
        .await;
        assert!(result.is_err());
        assert!(
            !notices.is_recording(),
            "failed prepare must disarm LaunchNotices recording via RAII guard"
        );
    }

    #[tokio::test]
    async fn prepare_refuses_invalid_network_and_mount_before_creating_session_state() {
        for bad_args in [
            &["--no-git", "--allow-egress", "not a valid host!!!"][..],
            &["--no-git", "--mount", "relative/host:/guest"][..],
        ] {
            let env = TestEnv::new();
            let expected_session = ProjectSession::for_project(&env.project).unwrap();
            let (result, _sink) = prepare_with_sink(
                &env,
                direct_target(DirectIo::Stream),
                stub_image(),
                env.args(bad_args),
                CredentialPreflight::none(),
                false,
            )
            .await;
            assert!(result.is_err(), "expected refusal for {bad_args:?}");
            assert!(
                !expected_session.state_dir.exists(),
                "refused {bad_args:?} must not create state_dir: {}",
                expected_session.state_dir.display()
            );
            assert!(
                !expected_session.sessions_dir().exists(),
                "refused {bad_args:?} must not start LiveSession: {}",
                expected_session.sessions_dir().display()
            );
        }
    }

    #[tokio::test]
    async fn prepare_orders_network_mount_and_unapproved_repo_refusals() {
        let env = TestEnv::new();
        let session = ProjectSession::for_project(&env.project).unwrap();
        let assert_clean = |sink: &[u8]| {
            assert_absent(&session.state_dir);
            assert_absent(&session.sessions_dir());
            assert_absent(&session.mount_store_dir());
            assert!(
                sink.is_empty(),
                "no notices before these barriers: {}",
                String::from_utf8_lossy(sink)
            );
        };

        let network_args = ["--no-git", "--allow-egress", "not a valid host!!!"];
        let (result, sink) = prepare_with_sink_without_repo_terminal(
            &env,
            direct_target(DirectIo::Stream),
            stub_image(),
            env.args(&network_args),
            CredentialPreflight::none(),
            false,
        )
        .await;
        let network_chain = chain(&result.err().expect("network refusal"));
        assert_clean(&sink);

        let both_args = [
            "--no-git",
            "--allow-egress",
            "not a valid host!!!",
            "--mount",
            "relative/host:/guest",
        ];
        let (result, sink) = prepare_with_sink_without_repo_terminal(
            &env,
            direct_target(DirectIo::Stream),
            stub_image(),
            env.args(&both_args),
            CredentialPreflight::none(),
            false,
        )
        .await;
        let both_chain = chain(&result.err().expect("network and mount refusal"));
        assert_eq!(both_chain, network_chain, "network error must win");
        assert!(
            both_chain
                .iter()
                .all(|frame| !frame.contains("--mount host path")
                    && !frame.contains("must be absolute")),
            "{both_chain:?}"
        );
        assert_clean(&sink);

        let mount_args = ["--no-git", "--mount", "relative/host:/guest"];
        let (result, sink) = prepare_with_sink_without_repo_terminal(
            &env,
            direct_target(DirectIo::Stream),
            stub_image(),
            env.args(&mount_args),
            CredentialPreflight::none(),
            false,
        )
        .await;
        let mount_chain = chain(&result.err().expect("mount refusal"));
        assert_eq!(
            mount_chain.first().map(String::as_str),
            Some("parsing --mount")
        );
        assert_clean(&sink);

        let git_dir = env.project.path().join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(
            git_dir.join("config"),
            "[remote \"origin\"]\n\turl = https://github.com/org/private-repo.git\n",
        )
        .unwrap();
        let repo_store = crate::project_config::project_dir(&env.home, &env.project)
            .join(crate::github_repos::GITHUB_REPOS_FILE);
        let (result, sink) = prepare_with_sink_without_repo_terminal(
            &env,
            direct_target(DirectIo::Stream),
            stub_image(),
            env.args(&[]),
            CredentialPreflight::none(),
            false,
        )
        .await;
        let error = result.err().expect("unapproved repo refusal");
        let expected_repo_refusal = format!(
            "unapproved GitHub repositories detected for {} (non-interactive launch refused before \
             VM creation):\n  new (unapproved, 1):\n    + org/private-repo (remote \"origin\" in \
             .git/config)\nRun `agent-vm config repos approve --expect org/private-repo` to approve, \
             or pass `--no-git` (optionally with `--repo OWNER/REPO`).",
            crate::one_line::quoted_path(env.project.path())
        );
        assert_eq!(chain(&error), vec![expected_repo_refusal]);
        assert_absent(&repo_store);
        assert_clean(&sink);

        let (result, sink) = prepare_with_sink_without_repo_terminal(
            &env,
            direct_target(DirectIo::Stream),
            stub_image(),
            env.args(&["--mount", "relative/host:/guest"]),
            CredentialPreflight::none(),
            false,
        )
        .await;
        let mixed_chain = chain(&result.err().expect("mount and repo refusal"));
        assert_eq!(mixed_chain, mount_chain, "mount refusal must win");
        assert!(
            mixed_chain
                .iter()
                .all(|frame| !frame.contains("org/private-repo")
                    && !frame.contains("agent-vm config repos approve")),
            "{mixed_chain:?}"
        );
        assert_absent(&repo_store);
        assert_clean(&sink);
    }

    #[tokio::test]
    async fn prepare_emits_mount_notices_after_boot_notice() {
        {
            let env = TestEnv::new();
            let extra = env._root.path().join("extra");
            std::fs::create_dir_all(&extra).unwrap();
            let mount_spec = format!("{}:/extra-data:ro", extra.display());
            let args = env.args(&["--no-git", "--mount", &mount_spec]);
            let (_plan, sink) = prepare_with(
                &env,
                direct_target(DirectIo::Stream),
                stub_image(),
                args,
                CredentialPreflight::none(),
                false,
            )
            .await
            .expect("prepare succeeds");
            let streamed = String::from_utf8_lossy(&sink);
            let lines: Vec<&str> = streamed.lines().collect();
            let boot = lines
                .iter()
                .position(|line| line.starts_with("==> Boot image:"))
                .expect("boot notice");
            let mounts = lines
                .iter()
                .position(|line| *line == "==> Mounts: 1 (--mount)")
                .expect("mounts header");
            let expected_bind = format!(
                "==> Mounting {} -> /extra-data (read-only)",
                extra.canonicalize().unwrap().display()
            );
            let bind = lines
                .iter()
                .position(|line| *line == expected_bind)
                .unwrap_or_else(|| panic!("missing bind line {expected_bind:?}: {streamed}"));
            let scope = lines
                .iter()
                .position(|line| line.starts_with("==> GitHub repo scope: <none>"))
                .expect("repo scope notice");
            assert!(
                boot < mounts && mounts < bind && bind < scope,
                "notice order: boot={boot} mounts={mounts} bind={bind} scope={scope}: {streamed}"
            );
        }

        // Controlled provisioning refusal: the boot notice is emitted, but the
        // remap/Git/mount notices (which belong after provisioning) are not.
        {
            let env = TestEnv::new();
            plant_provisioning_refusal(&env);
            let extra = env._root.path().join("extra");
            std::fs::create_dir_all(&extra).unwrap();
            let mount_spec = format!("{}:/extra-data:ro", extra.display());
            let args = env.args(&["--no-git", "--mount", &mount_spec]);
            let (result, sink) = prepare_with_sink(
                &env,
                direct_target(DirectIo::Stream),
                stub_image(),
                args,
                CredentialPreflight::none(),
                false,
            )
            .await;
            let error = result.err().expect("provisioning refusal");
            let rendered = format!("{error:#}");
            assert!(
                rendered.contains("provisioning non-root guest HOME"),
                "{rendered}"
            );
            assert!(rendered.contains("symlink"), "{rendered}");
            let streamed = String::from_utf8_lossy(&sink);
            assert!(
                streamed
                    .lines()
                    .any(|line| line.starts_with("==> Boot image:")),
                "boot notice must precede the provisioning refusal: {streamed}"
            );
            assert_no_post_provision_notices(&streamed);
            let session = ProjectSession::for_project(&env.project).unwrap();
            assert!(
                !session.sessions_dir().exists(),
                "a pre-boot provisioning failure leaves no .sessions artifact: {}",
                session.sessions_dir().display()
            );
        }
    }

    #[tokio::test]
    async fn prepare_remap_notice_timing_is_after_provisioning() {
        // A control character forces the remap notice on every platform,
        // including macOS where `/tmp` canonicalizes to `/private/tmp`.
        let remap_root = crate::test_fixtures::fixture_root("launch-plan-remap-notice");
        let project_dir = remap_root.path().join("project\tremap");
        std::fs::create_dir_all(&project_dir).unwrap();

        {
            let env = TestEnv::new_with_project_path(project_dir.clone());
            let (plan, sink) = prepare_with(
                &env,
                direct_target(DirectIo::Stream),
                stub_image(),
                env.args(&["--no-git"]),
                CredentialPreflight::none(),
                false,
            )
            .await
            .expect("remap prepare succeeds");
            drop(plan);
            let streamed = String::from_utf8_lossy(&sink);
            let lines: Vec<&str> = streamed.lines().collect();
            let boot = lines
                .iter()
                .position(|line| line.starts_with("==> Boot image:"))
                .expect("boot notice");
            let remap = lines
                .iter()
                .position(|line| {
                    line.starts_with("==> Project path ")
                        && line.contains("contains control characters")
                        && line.ends_with("; mounting at /workspace instead")
                })
                .unwrap_or_else(|| panic!("missing remap notice: {streamed}"));
            assert!(
                boot < remap,
                "remap notice order: boot={boot} remap={remap}: {streamed}"
            );
            assert!(
                !lines
                    .iter()
                    .any(|line| line.starts_with("==> Git metadata:")
                        || line.starts_with("==> Mounts:")
                        || line.starts_with("==> Mounting ")),
                "unexpected mount/Git notice in remap scenario: {streamed}"
            );
        }

        {
            let env = TestEnv::new_with_project_path(project_dir);
            plant_provisioning_refusal(&env);
            let (result, sink) = prepare_with_sink(
                &env,
                direct_target(DirectIo::Stream),
                stub_image(),
                env.args(&["--no-git"]),
                CredentialPreflight::none(),
                false,
            )
            .await;
            let error = result.err().expect("provisioning refusal");
            let rendered = format!("{error:#}");
            assert!(
                rendered.contains("provisioning non-root guest HOME"),
                "{rendered}"
            );
            let streamed = String::from_utf8_lossy(&sink);
            assert!(
                streamed
                    .lines()
                    .any(|line| line.starts_with("==> Boot image:")),
                "boot notice must precede the provisioning refusal: {streamed}"
            );
            assert_no_post_provision_notices(&streamed);
        }
    }

    #[tokio::test]
    async fn prepare_git_metadata_notice_timing_is_after_provisioning() {
        let (_notice_root, worktree, common) = linked_worktree_fixture();
        let expected_git_notice =
            "==> Git metadata: linked worktree, read-only (--git-mount=rw|off to change)";
        let expected_bind = format!(
            "==> Mounting {} (read-only)",
            crate::one_line::path(&common)
        );

        {
            let env = TestEnv::new_with_project_path(worktree.clone());
            let (plan, sink) = prepare_with(
                &env,
                direct_target(DirectIo::Stream),
                stub_image(),
                env.args(&["--no-git"]),
                CredentialPreflight::none(),
                false,
            )
            .await
            .expect("linked worktree prepare succeeds");
            drop(plan);
            let streamed = String::from_utf8_lossy(&sink);
            let lines: Vec<&str> = streamed.lines().collect();
            let boot = lines
                .iter()
                .position(|line| line.starts_with("==> Boot image:"))
                .expect("boot notice");
            let git = lines
                .iter()
                .position(|line| *line == expected_git_notice)
                .unwrap_or_else(|| panic!("missing Git metadata notice: {streamed}"));
            let mounts = lines
                .iter()
                .position(|line| *line == "==> Mounts: 1")
                .unwrap_or_else(|| panic!("missing mounts header: {streamed}"));
            let bind = lines
                .iter()
                .position(|line| *line == expected_bind)
                .unwrap_or_else(|| panic!("missing bind line {expected_bind:?}: {streamed}"));
            assert!(
                boot < git && git < mounts && mounts < bind,
                "notice order: boot={boot} git={git} mounts={mounts} bind={bind}: {streamed}"
            );
            assert!(
                !lines
                    .iter()
                    .any(|line| line.starts_with("==> Project path ")),
                "unexpected remap notice: {streamed}"
            );
        }

        {
            let env = TestEnv::new_with_project_path(worktree);
            plant_provisioning_refusal(&env);
            let (result, sink) = prepare_with_sink(
                &env,
                direct_target(DirectIo::Stream),
                stub_image(),
                env.args(&["--no-git"]),
                CredentialPreflight::none(),
                false,
            )
            .await;
            let error = result.err().expect("provisioning refusal");
            let rendered = format!("{error:#}");
            assert!(
                rendered.contains("provisioning non-root guest HOME"),
                "{rendered}"
            );
            let streamed = String::from_utf8_lossy(&sink);
            assert!(
                streamed
                    .lines()
                    .any(|line| line.starts_with("==> Boot image:")),
                "boot notice must precede the provisioning refusal: {streamed}"
            );
            assert_no_post_provision_notices(&streamed);
        }
    }

    #[tokio::test]
    async fn prepare_applies_ordered_core_extra_binds_and_both_patch_batches() {
        let fixture_root = crate::test_fixtures::fixture_root("launch-plan-patches");
        let base = fixture_root.path().canonicalize().unwrap();
        let project_dir = base.join("project\tremap");
        let extra_dir = base.join("extra-dir");
        let extra_file = base.join("extra-file");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::create_dir_all(&extra_dir).unwrap();
        std::fs::write(&extra_file, "leaf\n").unwrap();

        let env = TestEnv::new_with_project_path(project_dir);
        let dir_spec = format!("{}:/gmnt-dir", extra_dir.display());
        let file_spec = format!("{}:/gmnt-file/deep/leaf.txt:ro", extra_file.display());
        let args = env.args(&[
            "--root", "--no-git", "--mount", &dir_spec, "--mount", &file_spec,
        ]);
        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            stub_image(),
            args,
            CredentialPreflight::none(),
            false,
        )
        .await
        .expect("patch plan prepares");

        let patches = serde_json::to_value(&plan.config().spec.patches).unwrap();
        let mkdir = |path: &str| serde_json::json!({"Mkdir": {"path": path, "mode": null}});
        let symlink = |target: &str, link: &str| serde_json::json!({"Symlink": {"target": target, "link": link, "replace": true}});
        let expected = serde_json::json!([
            mkdir("/gmnt-dir"),
            mkdir("/gmnt-file"),
            mkdir("/gmnt-file/deep"),
            mkdir("/workspace"),
            mkdir("/root/.local"),
            mkdir("/root/.local/share"),
            mkdir("/root/.config"),
            symlink("/agent-vm-state/claude", "/root/.claude"),
            symlink("/agent-vm-state/claude.json", "/root/.claude.json"),
            symlink("/agent-vm-state/opencode", "/root/.local/share/opencode"),
            symlink("/agent-vm-state/opencode-config", "/root/.config/opencode"),
            symlink("/agent-vm-state/copilot", "/root/.copilot"),
            symlink("/agent-vm-state/gitconfig", "/root/.gitconfig"),
            symlink("/agent-vm-state/gh-config", "/root/.config/gh"),
            symlink("/agent-vm-state/bash_history", "/root/.bash_history"),
            symlink("/agent-vm-state/pi", "/root/.pi"),
        ]);
        assert_eq!(patches, expected);

        use microsandbox::sandbox::VolumeMount;
        let mut binds: Vec<(String, String, bool, bool)> = plan
            .config()
            .spec
            .mounts
            .iter()
            .filter_map(|mount| match mount {
                VolumeMount::Bind {
                    host,
                    guest,
                    options,
                    follow_root_symlinks,
                    ..
                } => Some((
                    host.to_string_lossy().into_owned(),
                    guest.clone(),
                    options.readonly,
                    *follow_root_symlinks,
                )),
                _ => None,
            })
            .collect();
        binds.sort();
        let session = ProjectSession::for_project(&env.project).unwrap();
        let mut expected_binds = vec![
            (
                env.project.path().to_string_lossy().into_owned(),
                "/workspace".to_string(),
                false,
                false,
            ),
            (
                session
                    .state_dir
                    .canonicalize()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                "/agent-vm-state".to_string(),
                false,
                false,
            ),
            (
                extra_dir
                    .canonicalize()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                "/gmnt-dir".to_string(),
                false,
                true,
            ),
            (
                extra_file
                    .canonicalize()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                "/gmnt-file/deep/leaf.txt".to_string(),
                true,
                true,
            ),
        ];
        expected_binds.sort();
        assert_eq!(binds, expected_binds);
    }

    #[tokio::test]
    async fn prepare_emits_debug_config_json_and_guest_command() {
        let mut env = TestEnv::new();
        env._guard.set_var("AGENT_VM_DEBUG_CONFIG", "1");
        // Set typo env vars too so we verify post-create typo warnings do not
        // appear ahead of `[debug] sandbox config JSON:`.
        env._guard.set_var(crate::access_prompt::SETTING, "bogus");
        env._guard
            .set_var(crate::notify::NO_NOTIFICATIONS_SETTING, "bogus");

        // 1. Direct command with non-empty argv + unredacted image.
        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            stub_image(),
            env.args(&["--no-git"]),
            CredentialPreflight::none(),
            false,
        )
        .await
        .unwrap();
        let notices = plan.notices();
        let json_pos = notices
            .iter()
            .position(|l| l.starts_with("[debug] sandbox config JSON: "))
            .expect("debug sandbox config JSON block");
        let cmd_pos = notices
            .iter()
            .position(|l| l == "[debug] guest command: echo hi")
            .expect("debug guest command with argv");
        assert!(json_pos < cmd_pos);
        let parsed: serde_json::Value = serde_json::from_str(
            notices[json_pos]
                .strip_prefix("[debug] sandbox config JSON: ")
                .unwrap(),
        )
        .expect("debug sandbox config JSON must parse");
        assert_eq!(
            parsed.pointer("/image/Oci/reference"),
            Some(&serde_json::Value::String("example/app:dev".to_string()))
        );
        assert!(
            !notices[..json_pos]
                .iter()
                .any(|l| l.contains(crate::access_prompt::SETTING)
                    || l.contains(crate::notify::NO_NOTIFICATIONS_SETTING)),
            "typo warnings must not precede debug config JSON"
        );

        // 2. Empty argv (direct command with no args) + redacted default-tier image.
        let mut redacted_stub = stub_image();
        redacted_stub.boot =
            crate::image_pin::select_boot_image(None, ConfiguredTiers::Unreadable, &env.project)
                .unwrap();
        assert!(redacted_stub.boot.label().is_redacted());
        let bare_direct = LaunchTarget::Direct {
            command: DirectCommand::from_os_args(vec!["true".into()]).unwrap(),
            terminal: DirectIo::Stream,
            grant: CatalogGrant::none_for_tests(),
        };
        let (plan, _sink) = prepare_with(
            &env,
            bare_direct,
            redacted_stub,
            env.args(&["--no-git"]),
            CredentialPreflight::none(),
            false,
        )
        .await
        .unwrap();
        let notices = plan.notices();
        let json_block = notices
            .iter()
            .find(|l| l.starts_with("[debug] sandbox config JSON: "))
            .expect("redacted debug JSON block");
        let parsed: serde_json::Value = serde_json::from_str(
            json_block
                .strip_prefix("[debug] sandbox config JSON: ")
                .unwrap(),
        )
        .expect("redacted debug JSON must parse");
        assert_eq!(
            parsed.pointer("/image/Oci/reference"),
            Some(&serde_json::Value::String(
                crate::debug_config::REDACTED_REFERENCE.to_string()
            ))
        );
        assert!(
            !json_block.contains("example/app:dev"),
            "redacted default-tier image ref must not leak into debug JSON: {json_block}"
        );
        assert!(
            notices.iter().any(|l| l == "[debug] guest command: true"),
            "empty-argv command must emit bare command without trailing space: {notices:?}"
        );
    }

    #[tokio::test]
    async fn prepare_preserves_pull_policy_and_insecure_registry_from_image_adapter() {
        let env = TestEnv::new();

        let mut insecure_stub = stub_image();
        insecure_stub.pull_policy = PullPolicy::Always;
        insecure_stub.is_local_registry = true;
        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            insecure_stub,
            env.args(&["--no-git"]),
            CredentialPreflight::none(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(plan.config().spec.pull_policy, PullPolicy::Always);
        let config_debug = format!("{:?}", plan.config());
        assert!(
            config_debug.contains("insecure: true"),
            "insecure registry flag missing from SandboxConfig: {config_debug}"
        );

        let mut secure_stub = stub_image();
        secure_stub.pull_policy = PullPolicy::IfMissing;
        secure_stub.is_local_registry = false;
        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            secure_stub,
            env.args(&["--no-git"]),
            CredentialPreflight::none(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(plan.config().spec.pull_policy, PullPolicy::IfMissing);
        let config_debug = format!("{:?}", plan.config());
        assert!(
            config_debug.contains("insecure: false"),
            "insecure registry access must never be unconditional: {config_debug}"
        );
    }

    #[tokio::test]
    async fn dropping_unbooted_launch_plan_releases_image_barrier_before_live_session() {
        let env = TestEnv::new();
        let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let expected_socket_holder: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));

        let events_hook = Arc::clone(&events);
        let socket_hook = Arc::clone(&expected_socket_holder);
        let mut stub = stub_image();
        stub.on_drop = Some(Box::new(move || {
            let socket_path = socket_hook
                .lock()
                .unwrap()
                .clone()
                .expect("socket path recorded before drop");
            assert!(
                socket_path.exists(),
                "image barrier must drop BEFORE LiveSession unlinks its socket"
            );
            events_hook.lock().unwrap().push("image_barrier");
        }));

        let (plan, _sink) = prepare_with(
            &env,
            direct_target(DirectIo::Stream),
            stub,
            env.args(&["--no-git"]),
            CredentialPreflight::none(),
            false,
        )
        .await
        .unwrap();

        let socket_path = plan
            .session()
            .sessions_dir()
            .join(format!("{}.sock", plan.session_id().as_str()));
        *expected_socket_holder.lock().unwrap() = Some(socket_path.clone());
        assert!(socket_path.exists());

        drop(plan);

        assert_eq!(*events.lock().unwrap(), vec!["image_barrier"]);
        assert!(
            !socket_path.exists(),
            "dropping unbooted LaunchPlan must unlink LiveSession socket: {}",
            socket_path.display()
        );
    }

    #[tokio::test]
    async fn prepared_resources_drop_order_releases_image_barrier_before_credentials_and_live_session()
     {
        struct RecordingCredentialSource {
            events: Arc<Mutex<Vec<&'static str>>>,
            socket_path: PathBuf,
        }

        impl CredentialSource for RecordingCredentialSource {
            fn resolve(&self, _service: &ServiceName) -> Resolved {
                Resolved::Missing
            }
        }

        impl Drop for RecordingCredentialSource {
            fn drop(&mut self) {
                assert!(
                    self.socket_path.exists(),
                    "credential source must drop BEFORE LiveSession unlinks its socket"
                );
                self.events.lock().unwrap().push("credential_source");
            }
        }

        let env = TestEnv::new();
        let session = ProjectSession::for_project(&env.project).unwrap();
        let network_plan =
            crate::network::Plan::from_args(env.args(&["--no-git"]).network, None, None, None)
                .unwrap();
        let live = LiveSession::start(
            &session,
            crate::session_control::LiveSetup {
                project: &env.project,
                store: crate::allowances::host_store_handle(),
                plan: network_plan.live_policy_plan(None),
                ignores: crate::ignores::DeclaredIgnores::default(),
                adopted: &[],
                narrowing: crate::effective_egress::EgressNarrowing::default(),
            },
        );
        let socket_path = session
            .sessions_dir()
            .join(format!("{}.sock", live.session_id().as_str()));
        assert!(socket_path.exists());

        let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let events_img = Arc::clone(&events);
        let socket_img = socket_path.clone();
        let mut stub = stub_image();
        stub.on_drop = Some(Box::new(move || {
            assert!(
                socket_img.exists(),
                "image barrier must drop BEFORE LiveSession unlinks its socket"
            );
            events_img.lock().unwrap().push("prepared_image");
        }));

        let (launch_credentials, _, credential_sessions) = CredentialPreflight::none()
            .resolve(MissingCredentialPolicy::Fail)
            .unwrap();
        let resources = PreparedResources {
            prepared_image: PreparedImage::Stub(Box::new(stub)),
            _snap_guard: SnapshotGuard(None),
            launch_credentials,
            credential_source: Some(Arc::new(RecordingCredentialSource {
                events: Arc::clone(&events),
                socket_path: socket_path.clone(),
            })),
            credential_sessions,
            live,
        };

        drop(resources);

        assert_eq!(
            *events.lock().unwrap(),
            vec!["prepared_image", "credential_source"]
        );
        assert!(!socket_path.exists());
    }

    #[test]
    fn agent_shell_line_render_binds_each_execution_mode_structurally() {
        for (mode, expects_reserved_stdin) in [
            (ExecutionMode::ToolAttach, false),
            (ExecutionMode::ToolStream, false),
            (ExecutionMode::DirectPty, false),
            (ExecutionMode::DirectStream, true),
        ] {
            let execution = AgentShellLine {
                mode,
                project_guest_path: "/work/proj",
                image: "stub-image",
                command: "cat",
                args: &[],
            }
            .render();
            assert_eq!(execution.mode(), mode);
            let argv = match execution {
                PreparedExecution::ToolAttach(a) => {
                    assert_eq!(mode, ExecutionMode::ToolAttach);
                    a.into_bash_argv()
                }
                PreparedExecution::ToolStream(a) => {
                    assert_eq!(mode, ExecutionMode::ToolStream);
                    a.into_bash_argv()
                }
                PreparedExecution::DirectPty(a) => {
                    assert_eq!(mode, ExecutionMode::DirectPty);
                    a.into_bash_argv()
                }
                PreparedExecution::DirectStream(a) => {
                    assert_eq!(mode, ExecutionMode::DirectStream);
                    a.into_bash_argv()
                }
            };
            assert_eq!(argv.len(), 2);
            assert_eq!(argv[0], "-c");
            if expects_reserved_stdin {
                assert!(argv[1].contains("} </dev/null; exec -- "));
            } else {
                assert!(argv[1].contains("[ -t 0 ] || exec < /dev/null"));
            }
        }
    }

    #[test]
    fn antigravity_web_request_kernel_pins_exact_host_and_port() {
        assert_eq!(crate::secrets::ANTIGRAVITY_WEB_HOST, "www.googleapis.com");
        assert!(antigravity_web_request(b"www.googleapis.com", 443));
        assert!(!antigravity_web_request(b"www.googleapis.com", 8443));
        assert!(!antigravity_web_request(b"www.googleapis.com.", 443));
        assert!(!antigravity_web_request(b"other.googleapis.com", 443));
    }

    #[test]
    fn antigravity_web_flag_reads_declared_requests_only() {
        use crate::egress_policy::AuthorizedToolEgress;
        use crate::network_requests::NetworkRequests;

        let check = |raw: &[&str]| {
            let requests =
                NetworkRequests::parse(&raw.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                    .unwrap();
            tool_egress_declares_antigravity_web(Some(AuthorizedToolEgress {
                tool_name: "fixture",
                requests: &requests,
            }))
        };
        // Pi's list: no www.
        assert!(!check(&[
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.sandbox.googleapis.com",
            "oauth2.googleapis.com",
            "pi.dev",
        ]));
        // agy's list: www on 443.
        assert!(check(&[
            "cloudcode-pa.googleapis.com",
            "daily-cloudcode-pa.googleapis.com",
            "oauth2.googleapis.com",
            "www.googleapis.com",
        ]));
        // www on a non-443 port does not match.
        assert!(!check(&["tcp://www.googleapis.com:8443"]));
        assert!(!tool_egress_declares_antigravity_web(None));
    }
}
