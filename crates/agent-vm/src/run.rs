//! `agent-vm <agent> [args...]` — boot a per-project sandbox and attach to
//! the chosen agent (or a shell).
//!
//! Pre-boot only: this module builds the sandbox, creates it and translates a
//! create failure. Everything after a successful create belongs to
//! [`SessionRunner`](crate::session_runner::SessionRunner) — the exec or attach,
//! the notices, the guest status and the one teardown.
//!
#![cfg_attr(not(test), deny(clippy::print_stdout, clippy::print_stderr))]
use std::{
    env,
    io::IsTerminal as _,
    path::{Path, PathBuf},
    time::Instant,
};

use anyhow::{Context, Result};
use clap::Args as ClapArgs;
use microsandbox::Sandbox;

use crate::boot_image::ImageArgs;
use crate::config::Tool;
use crate::credential_resolver::CredentialPreflight;
use crate::launch_notice::LaunchNotices;
use crate::launch_target::LaunchTarget;
use crate::one_line;
use crate::project::ProjectDir;
use crate::session::ProjectSession;
use crate::session_runner::{HostIo, SessionLaunch};
use crate::shell::guest_script_word;

/// Environment variables agent-vm injects into *every* guest, regardless of
/// agent or project. Listed in one place so the set is discoverable and
/// guard-testable.
///
/// - `IS_SANDBOX=1`: Claude Code refuses to run as root with
///   `--dangerously-skip-permissions` unless this is set. The microVM is our
///   security boundary, so the in-guest CLI's extra guard is redundant; same
///   var the original Bash agent-vm used.
/// - `LANG=C.UTF-8`: the base image ships with no locale (`LANG`/`LC_*`
///   empty → C/POSIX). That breaks non-ASCII paths two ways: bash/readline
///   draws a Cyrillic cwd as `M-P…` meta-escapes instead of glyphs, and
///   locale-driven filesystem encodings default to ASCII so Python/Node/
///   ripgrep mis-handle or error on a non-ASCII path even when it mounted
///   fine. C.UTF-8 is always present in glibc (no `locale-gen`), ASCII-
///   sorting + English-messages but UTF-8-aware — the right neutral sandbox
///   default. We don't propagate the host's `$LANG` (that locale may not
///   exist in the guest image and would silently fall back to C). Also
///   pinned in the independent image repo's `images/Dockerfile` for non-agent-vm uses of the image.
pub(crate) const GUEST_ALWAYS_ENV: &[(&str, &str)] = &[("IS_SANDBOX", "1"), ("LANG", "C.UTF-8")];

/// The booted image's own OCI config `env` entries, or `None` when the
/// metadata could not be read (best-effort, exactly like `session_runner`'s
/// exec PATH read).
/// The `env` vector is the "image-owned ENV" contract this check pins.
pub(crate) async fn image_config_env(image: &str) -> Option<Vec<String>> {
    let cache_dir = crate::msb_install::effective_cache_dir().ok()?;
    let cache = microsandbox_image::GlobalCache::new_async(&cache_dir)
        .await
        .ok()?;
    let reference = image.parse::<microsandbox_image::Reference>().ok()?;
    match cache.read_image_metadata_async(&reference).await {
        Ok(Some(metadata)) => Some(metadata.config.env),
        _ => None,
    }
}

/// Translate the runtime's closed header-credential refusals into an
/// actionable message (#161).
///
/// Adds **no** reference, keychain text or service name: the runtime's error is
/// index-and-fixed-label only, and agent-vm must not re-widen it. The realistic
/// cause of a capability failure is a stale locally built `msb` that predates
/// the feature, which is exactly what the message names.
fn translate_create_error(error: anyhow::Error) -> anyhow::Error {
    let hint: Option<String> = error.chain().find_map(|cause| {
        let microsandbox::MicrosandboxError::HeaderCredential(inner) = cause.downcast_ref()? else {
            return None;
        };
        Some(match inner {
            microsandbox::HeaderCredentialError::RuntimeCapabilityMissing
            | microsandbox::HeaderCredentialError::RuntimeProbeFailed => {
                "the installed `msb` does \
                 not support origin-scoped header credentials (it does not report \
                 `header-credential-launch-v1`), so this credential-bearing launch was refused \
                 before any sandbox record was written. Rebuild `msb` from this checkout's \
                 `vendor/microsandbox` and make sure `MSB_PATH` points at it"
                    .to_owned()
            }
            // Captured env bytes cannot change between phases; this hint is for keychain reads.
            microsandbox::HeaderCredentialError::ResolveFailed { .. } => "a configured credential \
                 could not be read at spawn time - the keychain may have been locked, another \
                 agent-vm process may have held the secret inventory lock, or its item \
                 changed, between the pre-boot check and the spawn. Re-run the launch; if it \
                 repeats, check `agent-vm secret ls`"
                .to_owned(),
            microsandbox::HeaderCredentialError::UnsupportedPlatform
            | microsandbox::HeaderCredentialError::UnsupportedBackend => "this platform or \
                 backend does not support origin-scoped header credentials; agent-vm supports \
                 Linux with KVM and Apple Silicon hosts"
                .to_owned(),
            microsandbox::HeaderCredentialError::MissingResolver { .. }
            | microsandbox::HeaderCredentialError::ResolutionMismatch => "an internal agent-vm \
                 error: the runtime refused a credential launch agent-vm had already authorized. \
                 Please report it"
                .to_owned(),
            microsandbox::HeaderCredentialError::RestartRequiresResolver => "a credential-bearing \
                 sandbox cannot be restarted by name; agent-vm always creates a fresh sandbox, so \
                 this indicates an internal error. Please report it"
                .to_owned(),
        })
    });
    match hint {
        Some(hint) => anyhow::anyhow!("{hint}"),
        None => error,
    }
}

/// `==> agent-vm-<hash>-<pid> in /home/dev/proj (state: /…/state/<hash>)`
///
/// Both directories are *measured* (the canonicalized cwd and a hashed state
/// path), not declared text, so they are the one thing this line prints that a
/// host file name can influence: a directory whose name holds a newline would
/// otherwise end the banner and start a forged `==>` line at column 0.
pub(crate) fn launch_banner(session: &ProjectSession) -> String {
    format!(
        "==> {} in {} (state: {})",
        session.sandbox_name,
        one_line::path(&session.project_dir),
        one_line::path(&session.state_dir),
    )
}

/// `==> Boot image: example/app:dev (from command line; 512..=8192 MiB, 1..=2 vCPU)`
///
/// The one line a launch says about what it is about to boot: the selection with
/// its origin (or the fixed default-tier label) and the boot commitment and
/// resource ceiling, in a single parenthetical group. Any layer download
/// announces itself in the pull progress display below, so this line no longer
/// guesses at one.
pub(crate) fn boot_notice(
    label: &crate::boot_image::ImageLabel,
    resources: &crate::resources::ResourceCeiling,
) -> String {
    format!(
        "==> Boot image: {}",
        label.with_detail(&resources.notice_detail())
    )
}

/// `==> GitHub repo scope (2): a/b, c/d` or
/// `==> GitHub repo scope: <none> (no api.github.com access)`
pub(crate) fn repo_scope_notice(allowed: &[String]) -> String {
    if allowed.is_empty() {
        "==> GitHub repo scope: <none> (no api.github.com access)".to_string()
    } else {
        format!(
            "==> GitHub repo scope ({}): {}",
            allowed.len(),
            allowed.join(", "),
        )
    }
}

/// Whether `s` is safe to place on the guest **kernel command line**.
///
/// libkrun packs the guest workdir (`KRUN_WORKDIR=<path>`) into the kernel
/// command line, which its `Cmdline` builder validates as printable ASCII
/// only (`valid_char` accepts `' '..='~'`) and `.unwrap()`s — a non-ASCII
/// byte panics the VMM (`InvalidAscii`) before boot, and a space is
/// mis-tokenized by the guest kernel (`/proc/cmdline` splits on whitespace).
/// So a path that isn't printable, non-space ASCII (`is_ascii_graphic`,
/// `0x21..=0x7e`) can't be the `KRUN_WORKDIR` value.
///
/// Note the *mount* specs no longer ride the cmdline — they travel via the
/// boot-params side channel (see [`microsandbox`]'s runtime), so the project
/// itself is still mirrored at its real (possibly Cyrillic) path. This
/// predicate only governs the `KRUN_WORKDIR` placeholder: when it fails we
/// hand libkrun `/` and pin the agent's real cwd via the exec request
/// instead (see [`launch`]).
pub(crate) fn guest_path_is_cmdline_safe(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_graphic())
}

/// The direct runner's fixed usage lines: both spellings, and never rendered
/// argv. Used for `help run` and for every direct usage error (status 2).
pub(crate) const DIRECT_USAGE: &str = "\
agent-vm [launch options] run PROGRAM [ARG]...
       agent-vm [launch options] -- PROGRAM [ARG]...";

/// Footer under `agent-vm help run`. The program is user-supplied argv, so this
/// text names no specific executable.
pub(crate) const DIRECT_AFTER_HELP: &str = "\
Examples:
  agent-vm run make test               run the guest make with these arguments
  agent-vm --memory 4 run bash -c 'echo ok'
  agent-vm -- make test                the top-level `--` spelling is equivalent
  agent-vm run printf '%s\\n' '$HOME'   literal argv: prints $HOME, no expansion
  agent-vm run bash -c 'echo $HOME'    shell syntax needs an explicit shell
  agent-vm -t run htop                 force a PTY (needs terminal stdin)
  agent-vm -T run build.sh >out.log    force streaming: separate stdout/stderr

Launch options go before `run` or the top-level `--`. Every argument after the
program is literal: no expansion, splitting, globbing, deduplication, tool
default arguments, tool environment or catalog provisioning. The program may be a
bare name resolved on the guest PATH or an explicit path. `--help` and `--` after
it belong to it, and `run` itself takes no options.

Statuses: 127 when the executable is absent from the effective guest PATH, 126
when it is present but not executable (or is a directory named by path), 125 for
an ordinary direct launcher failure, otherwise the program's own status. A bare
name that resolves to a directory counts as not found (127).

A PTY is used automatically when **both** stdin and stdout are terminals (stderr
is irrelevant); otherwise the launch streams, keeping guest stdout and stderr
separate and forwarding host stdin. `-t`/`--tty` forces a PTY and needs terminal
stdin; `-T`/`--no-tty` forces streaming, even from a terminal. Both must come
before `run` or the top-level `--`. Under a PTY the guest's output is one merged
terminal stream and resizes are forwarded; direct commands have no detach mode, so
`Ctrl-]` is guest input. Streamed or redirected stdin is forwarded byte-for-byte
and host EOF closes it; setup and the project hook see EOF. Signal forwarding is
not implemented yet; see USAGE.md (issue #401).";

/// Fixed text for a scrubbed parse error on a known-direct route: no supplied
/// value can be among it, and the direct usage line replaces administrative
/// image-import wording.
pub(crate) const DIRECT_SCRUB_ERROR: &str = "\
`agent-vm run` could not parse its arguments. The arguments are not shown, \
because a value among them may be secret. Supported forms:
  agent-vm [launch options] run PROGRAM [ARG]...
  agent-vm [launch options] -- PROGRAM [ARG]...";

/// Fixed text for a scrubbed parse error on a known-direct route that the
/// `secret` predicate selected: value-free like [`DIRECT_SCRUB_ERROR`], but it
/// must not explain the administrative `agent-vm secret …` forms. Those are not
/// what a guest command vector containing the token `secret` could have meant.
pub(crate) const DIRECT_SECRET_SCRUB_ERROR: &str = "\
`agent-vm run` could not parse its arguments. The arguments are not shown, \
because one of them is `secret` and a secret value may have been among them. \
Launch options go before `run` or the top-level `--`, and everything after the \
program is literal guest argv. Supported forms:
  agent-vm [launch options] run PROGRAM [ARG]...
  agent-vm [launch options] -- PROGRAM [ARG]...";

/// Footer under `agent-vm help <tool>`. Shared by every tool verb, so it names no tool.
pub(crate) const LAUNCH_AFTER_HELP: &str = "\
Examples:
  agent-vm <tool>                    launch in the current project
  agent-vm -p 8080:3000 <tool>        publish guest :3000 to host 127.0.0.1:8080
  agent-vm <tool> --some-flag         forward args to the tool

Launch options go before the tool (see `agent-vm --help`). Every argument after
the tool is forwarded to it verbatim, including --help and --.";

/// Full launch-option footer on the top-level command; no catalog-specific names.
pub(crate) const LAUNCH_OPTIONS_LONG_HELP: &str = "\
Examples:
  agent-vm <tool>                                  launch in the current project
  agent-vm <tool> --model opus --resume            forward args to the tool
  agent-vm run make test                           run a guest executable directly
  agent-vm -- make test                            same program, top-level `--` form
  agent-vm -t run htop                             force a PTY for a direct command
  agent-vm -T run build.sh >out.log                force streaming I/O for one
  agent-vm shell <command>                         run one command, then exit
  agent-vm --dockerfile ./Dockerfile shell         build this Dockerfile, then boot it
  agent-vm --memory 16 --cpus 4 <tool>             a higher resource ceiling
  agent-vm --root-disk 64 <tool>                   more writable scratch inside the image
  agent-vm --mount ~/ref:ro <tool>                 read-only extra mount
  agent-vm --mount /etc/hosts:/host-hosts:ro <tool>
                                                   read-only single-file bind
  agent-vm --mount ~/skills:ro:follow-links <tool>
                                                   follow symlinks in a skills dir
  agent-vm --mount ~/config:/config:fork:exclude=credentials.json <tool>
                                                   seed an independent writable copy
  agent-vm --git-mount=rw <tool>                   let Git write this worktree's metadata
  agent-vm --repo owner/other-repo <tool>          widen the GitHub allow-list

Fork mounts:
  Writable binds (the project dir included) may not contain ~/.config/agent-vm; launch from a project directory, not $HOME.
  `:fork` copies its source directory once into project-scoped persistent state; later launches
  reuse that copy, so source and fork changes never synchronize in either direction.
  `:fork:follow-links` materializes symlink targets in the copy; without it, symlinks are preserved.
  Repeat `:exclude=REL` to omit paths while seeding a fork; exclusions are fork-only, and a live
  bind cannot hide nested paths. A regular file cannot be forked; bind it read-only with `:ro`
  (a bare or `:rw` file mount is rejected). Forks use disk space for the full initial copy in the
  host-managed project mount store beside `/agent-vm-state`. To reset/reseed, stop users of the
  fork, remove the exact directory printed at launch, then launch the same declaration again.

Config mounts and named mount sets:
  mounts = [\"~/ref:ro\", \"set:agent\"] in a config file apply to every launch;
  a full [[tools]] may also declare its own mounts = [...], in any config tier.
  A bare word is refused: write set:NAME for a set, or ./NAME for a project-relative path.
  [mount_sets] names reusable lists; any config file may declare one. A sourced file resolves
  set:NAME inside itself; the project and --mount may name a holder with set:ALIAS:NAME.
  agent = [\"~/.agents\", \"~/.config/github-app:ro\"] — modes belong to these paths, and a
  set whose closure claims one guest path twice with different declarations is a config error,
  even unused. Sets may name other sets. Definitions alone mount nothing.
  A launch selects the defaults, then the launched tool's own list together with the lists of
  every tool it transitively references (one facet, folded in file order), then --mount.
  No source overrides another: two different declarations at one guest path are refused.
  A declared `shell` whose `tools` is omitted inherits every same-file tool's mounts; the
  built-in shell fallback inherits none. tools = [] stops inheritance, not own mounts/defaults.
  agent-vm --mount set:agent <tool>        select that set for one launch (no modes, exact name)
  --no-config-mounts skips both automatic config mount inputs (defaults and the tool facet) for
  one launch; an explicit --mount set:NAME still applies, and every schema/reference/cycle/authority
  check, plus providers, credential requests and persistence, still runs.

Networking (deny-by-default; flags compose):
  --publish                host  → guest     open an inbound port to a guest service
  --auto-publish           guest → host      mirror guest listeners onto host loopback
  --allow-internet-egress  guest → internet  public internet + DNS
  --allow-egress           guest → IP/host   reach one IP/CIDR or TLS hostname [proto/port]
  --allow-lan              guest → LAN       reach the whole private range
  --allow-host             guest → host      reach the host's 127.0.0.1 services
  persisted grants: [network] in ~/.config/agent-vm/config.toml
  Flags override persisted booleans and add allowances; launches never save changes.

Environment:
  AGENT_VM_MEMORY_GIB / AGENT_VM_CPUS   same as --memory / --cpus
  AGENT_VM_ROOT_DISK_GIB                same as --root-disk
  AGENT_VM_IMAGE_TAG                    same as --image (outranks configured images)
  AGENT_VM_ROOT                         same as --root (1|true|yes|on)
  AGENT_VM_INSECURE_REGISTRY            allow plain-HTTP registry pulls (1|true|yes|on)
  AGENT_VM_STATE_DIR                    override the per-project state dir
  AGENT_VM_PROFILE                      print per-phase boot timings
  AGENT_VM_DEBUG_CONFIG                 dump the SandboxConfig JSON before boot
  AGENT_VM_NO_CHROME_MCP                disable Chrome MCP auto-configuration for Chrome-capable images
  AGENT_VM_NO_ACCESS_PROMPT             don't ask about refusals in the terminal (1|true|yes|on)
  AGENT_VM_NO_NOTIFICATIONS             don't post macOS notifications for refusals (1|true|yes|on)
  AGENT_VM_NOTIFY_TERMINAL              terminal a notification click opens (terminal|ghostty|wezterm|alacritty)
  RUST_LOG                              tracing filter (e.g. agent_vm=debug)";

/// The **launch options**, flattened into the top-level [`crate::cli`] command
/// and written before the tool verb.
#[derive(ClapArgs)]
pub struct Args {
    /// Maximum sandbox memory, in GiB.
    ///
    /// The session boots at 512 MiB and the live memory commitment then follows
    /// the guest's use, in 128 MiB steps, between that floor and this ceiling
    /// (ADR-0070), keeping a 2048 MiB reserve free above use, up to this ceiling. So a
    /// session that has used anything settles at 2176 MiB (≈ 2.1 GiB) or more rather than
    /// the floor, and a ceiling at or below the reserve holds the commitment at the
    /// ceiling from the first usable tick.
    #[arg(
        long,
        env = "AGENT_VM_MEMORY_GIB",
        default_value_t = 8,
        value_name = "GIB",
        help_heading = "Sandbox resources"
    )]
    pub(crate) memory: u32,

    /// Maximum vCPU count for the sandbox.
    ///
    /// The session boots with 1 online vCPU and the live CPU commitment then
    /// follows sustained guest saturation, one vCPU at a time between that floor
    /// and this ceiling (ADR-0070).
    #[arg(
        long,
        env = "AGENT_VM_CPUS",
        default_value_t = 2,
        value_name = "N",
        help_heading = "Sandbox resources"
    )]
    cpus: u8,

    /// Writable root-disk size, in GiB.
    ///
    /// The writable OCI upper layer — everything the guest writes outside a bind
    /// mount, such as `/tmp`, `/var` or `/usr` — is created at this size on every
    /// launch and discarded with the sandbox. `$HOME`, the project and every
    /// `--mount` are host binds and draw nothing from it, so a build cache that
    /// must survive a launch belongs in one of those instead.
    #[arg(
        long,
        env = "AGENT_VM_ROOT_DISK_GIB",
        default_value_t = crate::defaults::WRITABLE_UPPER_GIB,
        // The single bound for both refusals: zero (an upper that cannot hold a
        // filesystem) and anything the MiB field cannot represent.
        value_parser = clap::value_parser!(u32).range(1..=crate::defaults::MAX_ROOT_DISK_GIB as i64),
        value_name = "GIB",
        help_heading = "Sandbox resources"
    )]
    pub(crate) root_disk: u32,

    /// Don't inject host gh/git credentials into the guest.
    ///
    /// With this set, no gh auth flows through the proxy and the guest
    /// agent can't `git push` / `gh pr create` etc. Useful for one-off
    /// throwaway sessions on a repo you don't trust the agent with.
    #[arg(
        long = "no-git",
        default_value_t = false,
        help_heading = "GitHub access"
    )]
    pub(crate) no_git: bool,

    /// Add a repo to the GitHub allow-list for this launch (repeatable).
    ///
    /// Detected `.git/config` and `.gitmodules` GitHub repositories need an
    /// approve or decline decision (`agent-vm config repos approve` / `decline`);
    /// use this to grant an explicit single-launch repo, even a declined one,
    /// without storing it.
    #[arg(
        long = "repo",
        value_name = "OWNER/REPO",
        value_parser = crate::github_repos::parse_cli_repo,
        help_heading = "GitHub access"
    )]
    pub(crate) repo: Vec<crate::github_repos::RepoSlug>,

    /// Launch even when a requested YAML credential is missing or unreadable.
    ///
    /// Warns and continues for a `credentials = [...]` name that has no
    /// authorization in `~/.config/agent-vm/credentials.yaml`, and for an
    /// authorized `required: true` credential whose value cannot be read. The
    /// guest gets neither the credential nor a fallback, so the in-guest tool may
    /// still fail its own sign-in.
    ///
    /// It does not cover a compiled-in credential provider whose own host
    /// credential is missing - that still refuses the launch (`agent-vm doctor`
    /// lists the providers). Nor does it bypass a malformed or unsupported
    /// `credentials.yaml`, a rejected stored value, a guest-variable conflict, or
    /// any other configuration or security error. There is deliberately no
    /// environment variable: skipping a credential is a per-launch decision the
    /// user makes at the command line.
    #[arg(
        long = "allow-missing-credentials",
        default_value_t = false,
        help_heading = "Credentials"
    )]
    pub(crate) allow_missing_credentials: bool,

    /// Bind an extra host path into the guest, or select a named mount set (repeatable).
    ///
    /// `set:NAME` selects that set from the config's `[mount_sets]`, and
    /// `set:ALIAS:NAME` selects the set of that name in another file the project declares (two
    /// colons are always alias plus name). The lookup is exact and case-sensitive, never a
    /// relative path, a directory or a tool name. A bare word is refused: write `set:NAME` for
    /// the set, or `./NAME` for the project-relative path — inside a config file, where `./`
    /// expands against the project directory. Sets may name other sets; an unknown name or a
    /// set-reference cycle is a config error, and a reference takes no `:MODE` (modes belong to
    /// the paths declared inside the set). Explicit selections still apply under
    /// --no-config-mounts.
    ///
    /// Otherwise the value is a host path: format `HOST[:GUEST][:MODE]...`; `GUEST` defaults to
    /// `HOST` (mirror at the same absolute path). Valid mode tokens are `ro`, `rw`, `fork`,
    /// `follow-links`, and `exclude=REL`; conflicting tokens like `ro`+`rw` or `rw`+`follow-links`
    /// are errors. `GUEST`, if given, must be an absolute path (start with `/`); a trailing token
    /// that isn't a path is parsed as a mode keyword, e.g. `--mount ~/ref:ro`. `HOST` must be
    /// absolute: the shell expands `~`, so a quoted `~/ref` is refused. Directory binds default to
    /// writable (`:rw`); a regular file requires an explicit `:ro` — a bare or `:rw` file mount is
    /// rejected, and a file cannot be `:fork`ed.
    ///
    /// `:fork` copies a directory once into project-scoped persistent state. Later launches reuse
    /// that stored copy without synchronizing either direction: source changes do not reach the
    /// fork, and guest changes do not reach the source. Forks consume disk space for the full
    /// initial copy in the host-managed project mount store beside `/agent-vm-state`. To reset or
    /// reseed one, stop its users, remove the exact fork directory printed at launch, then relaunch
    /// the same declaration. `:fork` conflicts with `:ro` and `:rw`.
    ///
    /// Repeat `:exclude=REL` to omit paths while seeding a fork. Exclusions are fork-only: a live
    /// bind cannot hide nested paths, so `:exclude` on any non-fork mount is a parse error. Omitted
    /// paths are absent only from the seed; the guest can create them later. Example: `--mount
    /// ~/config:/config:fork:exclude=credentials.json`.
    ///
    /// For `:fork`, symlinks are preserved by default. `:fork:follow-links` instead materializes
    /// their targets in the project-owned copy, never as a continuing live bind.
    ///
    /// `:follow-links` additionally walks `HOST` on the host side and, for
    /// every symlink it transitively contains that resolves to a directory,
    /// bind-mounts that *real* directory into the guest at its own real
    /// absolute host path. This is what makes symlinks whose target lies
    /// outside `HOST` (e.g. a skills directory full of `foo -> /elsewhere`
    /// links) resolve correctly in the guest — an ordinary bind mount only
    /// exposes the `HOST` subtree, so the guest's `readlink()` would name a
    /// path nothing is mounted at. When a link's raw target text reaches
    /// that directory *through a symlinked parent* (e.g.
    /// `skills/x -> ~/conf/.agents/skills/x` where `.agents/skills` is
    /// itself a link to `../skills`), the guest's `readlink()` names the
    /// pre-resolution path, so the same real directory is bound a second
    /// time at that literal path too. `follow-links` implies `:ro` (bare
    /// `--mount ~/ref:follow-links` behaves as `ro`); combining it with
    /// `:rw` is a parse error. A resolved target outside your `$HOME` is a
    /// hard error; a symlink to a file, or a dangling symlink, is skipped
    /// with a warning. Example: `--mount ~/.agents/skills:ro:follow-links`.
    ///
    /// Each `--mount` (including each auto-discovered follow-links target)
    /// consumes one virtio-fs device shared with rootfs, network, vsock,
    /// console, and `--volume` disks. A `follow-links` symlink can cost two
    /// — the target's own path plus the literal path described above — so
    /// budget up to 2x the symlink count, not 1x. Capacity depends on the
    /// host interrupt model and runtime; do not treat a measurement from
    /// one platform as a portable mount limit.
    ///
    /// Adds to the adopted config mounts and to any set those select; identical declarations
    /// merge and different ones at the same guest path are refused (no override).
    #[arg(
        long = "mount",
        value_name = "set:[ALIAS:]NAME | HOST[:GUEST][:MODE]...",
        help_heading = "Mounts & ports"
    )]
    pub(crate) mount: Vec<String>,

    /// Skip this launch's automatic config mounts: the top-level `mounts` defaults and the
    /// launched tool's own and inherited `mounts`, from the file that declares it.
    ///
    /// Only those automatic selections are skipped: an explicit `--mount` still applies, including
    /// `--mount set:NAME`, and credentials, persisted paths, agent-vm's own mounts, and every config
    /// check (schema, mount sets, references and cycles, tool closure, file authority) are
    /// unchanged. A broken or untrusted config still fails the launch. There is deliberately no
    /// environment variable: skipping ambient host exposure is a per-launch decision made at the
    /// command line, and the same option placed after the tool verb is forwarded to the tool.
    #[arg(
        long = "no-config-mounts",
        default_value_t = false,
        help_heading = "Mounts & ports"
    )]
    no_config_mounts: bool,

    /// Automatic Git metadata mounts for a linked worktree rooted at the launch
    /// directory: `ro` (default), `rw`, or `off`.
    ///
    /// Mounts only that worktree's per-worktree and shared `.git` directories at
    /// their host paths, never another checkout's source. `ro` protects that bind,
    /// not the repository: other writable routes still write, and the guest can
    /// read shared history, refs and other worktrees' records. `rw` lets the guest
    /// change shared refs, objects, config and hooks that later run on the host.
    /// There is deliberately no environment variable or config setting: write
    /// access is chosen per launch. `off` skips discovery entirely.
    /// Independent of `--no-git` (GitHub credentials) and `--no-config-mounts`.
    #[arg(
        long = "git-mount",
        value_enum,
        default_value_t = crate::git_metadata::GitMountMode::ReadOnly,
        value_name = "MODE",
        help_heading = "Mounts & ports"
    )]
    git_mount: crate::git_metadata::GitMountMode,

    /// Force a PTY for a direct command, even when stdout is redirected.
    ///
    /// Launch options precede `run` or the top-level `--`; the same token after
    /// the command boundary is the program's own argument. A direct command uses
    /// a PTY automatically only when **both** stdin and stdout are terminals
    /// (stderr's status is irrelevant); `-t` additionally requires terminal
    /// stdin, because a guest terminal session with no host input could not be
    /// driven. Under a PTY the guest's stdout and stderr are one merged terminal
    /// stream: merged into a redirect, or interleaved on the terminal.
    ///
    /// Direct commands have no detach mode, so `Ctrl-]` is guest input, not an
    /// escape. `shell` and catalog tools keep their own behavior and refuse
    /// these options rather than changing it.
    #[arg(
        long = "tty",
        short = 't',
        conflicts_with = "no_tty",
        help_heading = "Direct command terminal"
    )]
    tty: bool,

    /// Stream a direct command's I/O even from a terminal: separate guest
    /// stdout and stderr, and stdin forwarded as a stream.
    ///
    /// Launch options precede `run` or the top-level `--`. Under `--no-tty` the
    /// guest gets no terminal, so programs that insist on one (editors, pagers,
    /// full-screen tools) will not work; the launcher's own diagnostics stay on
    /// stderr and never contaminate guest stdout.
    #[arg(
        long = "no-tty",
        short = 'T',
        conflicts_with = "tty",
        help_heading = "Direct command terminal"
    )]
    no_tty: bool,

    #[command(flatten)]
    pub(crate) network: crate::network::Args,

    /// Build this Dockerfile with Docker and boot the result.
    ///
    /// The build context is the Dockerfile's own directory; both are resolved from the
    /// current directory. Every such launch builds (Docker's build cache is the only
    /// reuse) and boots exactly what it built, without an image approval. Cannot be
    /// combined with --image; AGENT_VM_IMAGE_TAG and a project config `image` or
    /// `dockerfile` are ignored for this launch. No environment variable or user
    /// config can request a build. For build options or a reusable name, use
    /// `agent-vm image build` and --image.
    #[arg(long = "dockerfile", value_name = "FILE", help_heading = "Image")]
    pub(crate) dockerfile: Option<PathBuf>,

    /// The image this session boots. See "Selecting the boot image" in
    /// USAGE.md for the full precedence (flag/env > project config >
    /// `:trust` user config > default).
    #[command(flatten)]
    pub(crate) image: ImageArgs,

    /// Run the guest as root (uid 0) instead of the default host user.
    ///
    /// Historical behavior: `HOME=/root`, the Chrome MCP runs via `sudo -u
    /// chrome`, and docker-in-VM works (dockerd needs root — non-root has
    /// no way to run it). The default (non-root) mode runs the in-guest
    /// agent as the invoking host user for defense-in-depth on top of the
    /// microVM boundary; matching the host uid is also required to keep
    /// write access to the project/state bind mounts (see CONTEXT.md
    /// "Guest user"). Can also be enabled persistently with a truthy
    /// `AGENT_VM_ROOT` (1|true|yes|on).
    #[arg(long = "root", default_value_t = false, help_heading = "Guest user")]
    pub(crate) root: bool,
}

impl Args {
    /// The launch build this invocation typed, if any.
    ///
    /// A typed `--image` alongside is a conflict even though `cli` rejects that argv
    /// first: an `Args` assembled in code must not silently pick a winner. Only the
    /// command line conflicts; `AGENT_VM_IMAGE_TAG` is a lower tier (ADR-0061 §2).
    pub(crate) fn launch_build(
        &self,
    ) -> Result<Option<&Path>, crate::launch_build::DockerfileImageConflict> {
        match (&self.dockerfile, self.image.typed_on_command_line()) {
            (Some(_), true) => Err(crate::launch_build::DockerfileImageConflict),
            (dockerfile, _) => Ok(dockerfile.as_deref()),
        }
    }

    /// `--no-config-mounts`, read once here so selection has one policy value to
    /// consume instead of a flag it could reinterpret.
    pub(crate) fn config_mount_policy(&self) -> crate::mount_selection::ConfigMountPolicy {
        if self.no_config_mounts {
            crate::mount_selection::ConfigMountPolicy::Suppress
        } else {
            crate::mount_selection::ConfigMountPolicy::Apply
        }
    }

    /// `--git-mount`, read once here so discovery has one mode value to consume
    /// instead of a flag it could reinterpret (the `config_mount_policy`
    /// precedent).
    pub(crate) fn git_mount_mode(&self) -> crate::git_metadata::GitMountMode {
        self.git_mount
    }

    /// The launch's resource ceiling (ADR-0070 D1), decided once while parsing:
    /// `cli::parse_from` calls this before the MSB prologue can unpack a runtime.
    pub(crate) fn resource_ceiling(&self) -> Result<crate::resources::ResourceCeiling> {
        crate::resources::ResourceCeiling::from_launch_options(self.memory, self.cpus)
    }

    /// The terminal preference these flags express.
    ///
    /// Both set is a typed conflict even though clap rejects that argv: an
    /// `Args` assembled in code must not silently pick a winner.
    pub(crate) fn direct_terminal_policy(
        &self,
    ) -> Result<crate::direct_terminal::TerminalPolicy, crate::direct_terminal::TerminalFlagConflict>
    {
        match (self.tty, self.no_tty) {
            (true, false) => Ok(crate::direct_terminal::TerminalPolicy::ForcePty),
            (false, true) => Ok(crate::direct_terminal::TerminalPolicy::ForceStream),
            (false, false) => Ok(crate::direct_terminal::TerminalPolicy::Auto),
            (true, true) => Err(crate::direct_terminal::TerminalFlagConflict),
        }
    }

    /// Whether the user asked for a terminal mode at all.
    ///
    /// Only the command line counts here: `Args` was already parsed, so a default
    /// (no flag) is `false` and a launch that never mentions terminals keeps the
    /// legacy route.
    pub(crate) fn has_direct_terminal_override(&self) -> bool {
        self.tty || self.no_tty
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only create failure injected through `boot`'s production handoff, so
    /// the failed-create cleanup order is observable without a bootable runtime.
    static CREATE_FAILURE_FOR_TESTS: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    /// Test-only `CreateReturned` checkpoint failure injected at the production
    /// checkpoint call.
    static CREATE_RETURNED_FAILURE_FOR_TESTS: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
}

/// Resets the injected create failure when the test ends or panics.
#[cfg(test)]
pub(crate) struct CreateFailureGuard;

#[cfg(test)]
impl Drop for CreateFailureGuard {
    fn drop(&mut self) {
        CREATE_FAILURE_FOR_TESTS.with(|flag| flag.set(None));
    }
}

#[cfg(test)]
pub(crate) fn fail_create_for_tests(message: &'static str) -> CreateFailureGuard {
    CREATE_FAILURE_FOR_TESTS.with(|flag| flag.set(Some(message)));
    CreateFailureGuard
}

#[cfg(test)]
fn take_create_failure_for_tests() -> Option<&'static str> {
    CREATE_FAILURE_FOR_TESTS.with(std::cell::Cell::take)
}

/// Resets the injected `CreateReturned` checkpoint failure when the test ends.
#[cfg(test)]
pub(crate) struct CreateReturnedFailureGuard;

#[cfg(test)]
impl Drop for CreateReturnedFailureGuard {
    fn drop(&mut self) {
        CREATE_RETURNED_FAILURE_FOR_TESTS.with(|flag| flag.set(None));
    }
}

#[cfg(test)]
pub(crate) fn fail_create_returned_for_tests(message: &'static str) -> CreateReturnedFailureGuard {
    CREATE_RETURNED_FAILURE_FOR_TESTS.with(|flag| flag.set(Some(message)));
    CreateReturnedFailureGuard
}

#[cfg(test)]
fn take_create_returned_failure_for_tests() -> Option<&'static str> {
    CREATE_RETURNED_FAILURE_FOR_TESTS.with(std::cell::Cell::take)
}

#[cfg(test)]
thread_local! {
    /// Test-only observation of the state at `CreateReturned` checkpoint entry.
    static CHECKPOINT_ENTRY_OBSERVER: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Reset the checkpoint-entry observer when the test ends or panics.
#[cfg(test)]
pub(crate) struct CheckpointEntryObserverGuard;

#[cfg(test)]
impl Drop for CheckpointEntryObserverGuard {
    fn drop(&mut self) {
        CHECKPOINT_ENTRY_OBSERVER.with(|slot| *slot.borrow_mut() = None);
    }
}

#[cfg(test)]
pub(crate) fn observe_checkpoint_entry_for_tests(
    observer: impl FnOnce() + 'static,
) -> CheckpointEntryObserverGuard {
    CHECKPOINT_ENTRY_OBSERVER.with(|slot| *slot.borrow_mut() = Some(Box::new(observer)));
    CheckpointEntryObserverGuard
}

#[cfg(test)]
fn observe_checkpoint_entry() {
    let observer = CHECKPOINT_ENTRY_OBSERVER.with(|slot| slot.borrow_mut().take());
    if let Some(observer) = observer {
        observer();
    }
}

#[cfg(test)]
thread_local! {
    /// Test-only gate that keeps a launched renderer pending, so tests can prove
    /// both cleanup releases happen before the renderer wait.
    static RENDER_COMPLETION_GATE_FOR_TESTS:
        std::cell::RefCell<Option<tokio::sync::watch::Receiver<bool>>> =
        const { std::cell::RefCell::new(None) };
}

/// Test handle for [`hold_render_completion_for_tests`].
#[cfg(test)]
pub(crate) struct RenderCompletionHandle {
    release: Option<tokio::sync::watch::Sender<bool>>,
}

#[cfg(test)]
impl RenderCompletionHandle {
    /// Let the gated renderer finish.
    pub(crate) fn release(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(true);
        }
    }
}

#[cfg(test)]
impl Drop for RenderCompletionHandle {
    fn drop(&mut self) {
        self.release();
    }
}

/// Hold the next launched renderer until the returned handle is released.
#[cfg(test)]
pub(crate) fn hold_render_completion_for_tests() -> RenderCompletionHandle {
    let (release_tx, release_rx) = tokio::sync::watch::channel(false);
    RENDER_COMPLETION_GATE_FOR_TESTS.with(|slot| *slot.borrow_mut() = Some(release_rx));
    RenderCompletionHandle {
        release: Some(release_tx),
    }
}

#[cfg(test)]
fn take_render_completion_gate_for_tests() -> Option<tokio::sync::watch::Receiver<bool>> {
    RENDER_COMPLETION_GATE_FOR_TESTS.with(|slot| slot.borrow_mut().take())
}

/// Test-only entry to the production `boot` handoff with stderr notices.
#[cfg(test)]
pub(crate) async fn boot_for_tests(plan: crate::launch_plan::LaunchPlan) -> Result<i32> {
    let mut notices = LaunchNotices::to_stderr();
    boot(plan, &mut notices).await
}

/// Start the SDK create task, choosing the resolver variant only when the
/// credential session handed one to this launch.
fn start_sandbox_create(
    config: microsandbox::sandbox::SandboxConfig,
    resolver: Option<std::sync::Arc<dyn microsandbox::CredentialResolver>>,
) -> (
    microsandbox::sandbox::PullProgressHandle,
    tokio::task::JoinHandle<microsandbox::MicrosandboxResult<Sandbox>>,
) {
    match resolver {
        Some(resolver) => Sandbox::create_with_pull_progress_and_resolver(config, resolver),
        None => Sandbox::create_with_pull_progress(config),
    }
}

/// Lower the selected target once, then retain the shared setup and exec path.
#[allow(clippy::too_many_arguments)] // eight distinct launch inputs from one Dispatch; grouping them is a separate refactor
pub(crate) async fn launch(
    target: LaunchTarget,
    plan: crate::boot_plan::BootPlan,
    user_network: Option<&crate::user_network::UserNetwork>,
    user_mounts: Option<&crate::config_mounts::UserMounts>,
    set_scopes: &crate::config_sets::scope::SetScopes,
    credential_preflight: CredentialPreflight,
    resources: crate::resources::ResourceCeiling,
    trusted_sources: Vec<PathBuf>,
    args: Args,
    project: &ProjectDir,
    runtime_hook: Option<crate::config_pins::ApprovedRuntimeHook>,
) -> Result<i32> {
    let mut notices = LaunchNotices::to_stderr();
    let plan = crate::launch_plan::LaunchPlan::prepare(
        crate::launch_plan::LaunchInputs {
            target,
            image: crate::launch_plan::ImageAcquisition::Production(Box::new(plan)),
            user_network,
            user_mounts,
            set_scopes,
            credential_preflight,
            resources,
            trusted_sources,
            args,
            project,
            stdin_is_terminal: std::io::stdin().is_terminal(),
            runtime_hook,
        },
        &mut notices,
    )
    .await?;
    boot(plan, &mut notices).await
}

/// The common SDK-return boundary: release the image barrier, close credential
/// sessions, await render, then run the fallible `CreateReturned` checkpoint.
///
/// `#202` ends SecretSpec sessions at `create`, and no await separates the
/// barrier release from credential close. The result is generic so tests can
/// drive both `Ok` and `Err` through the same boundary.
async fn finish_sdk_return<T>(
    result: Result<T, anyhow::Error>,
    image_barrier: crate::launch_plan::ImageBarrier,
    credentials: &mut crate::launch_credentials::LaunchCredentialsSession,
    render_task: tokio::task::JoinHandle<()>,
    checkpoint: impl FnOnce() -> anyhow::Result<()>,
) -> Result<Result<T, anyhow::Error>, anyhow::Error> {
    drop(image_barrier);
    credentials.close_sessions();
    crate::pull_progress::await_render(render_task).await;
    checkpoint()?;
    Ok(result)
}

/// Test-only entry to the result-generic SDK-return boundary.
#[cfg(test)]
pub(crate) async fn finish_sdk_return_for_tests<T>(
    result: Result<T, anyhow::Error>,
    image_barrier: crate::launch_plan::ImageBarrier,
    credentials: &mut crate::launch_credentials::LaunchCredentialsSession,
    render_task: tokio::task::JoinHandle<()>,
    checkpoint: impl FnOnce() -> anyhow::Result<()>,
) -> Result<Result<T, anyhow::Error>, anyhow::Error> {
    finish_sdk_return(result, image_barrier, credentials, render_task, checkpoint).await
}

async fn boot(
    plan: crate::launch_plan::LaunchPlan,
    notices: &mut LaunchNotices<crate::host_stdio::StderrWriter>,
) -> Result<i32> {
    let crate::launch_plan::BootParts {
        config,
        execution,
        resources: boot_resources,
        session,
        network_plan,
        label,
        image_display: image,
        acquisition_reference,
        project_guest_path,
        exec_user,
        inner_cmd,
        command_display,
        access_prompt_setting,
        access_prompt_warning,
        notify_settings,
        resources_ceiling: resources,
        project_path,
    } = plan.into_boot_parts();
    // Explicit local binding order preserves reverse-stack drop order on any
    // early `?` below (`image_barrier` first, then `credentials`, and `live`
    // last), matching `PreparedResources`.
    let live = boot_resources.live;
    let mut credentials = boot_resources.credentials;
    let image_barrier = boot_resources.image_barrier;
    let profile = env::var("AGENT_VM_PROFILE").is_ok().then(Instant::now);
    // The resolver variant is used exactly when this launch has a ready,
    // authorized credential. The `render`/`await_render` dance below is
    // unchanged: the two create entry points share the same
    // `(PullProgressHandle, JoinHandle)` shape.
    crate::image_acquire::gate_before_sdk_consume().context("preparing sandbox creation")?;
    let resolver = credentials.take_sdk_resolver();
    #[cfg(test)]
    let (progress, task) = match take_create_failure_for_tests() {
        Some(message) => {
            let (progress, _sender) = microsandbox_image::progress_channel();
            let task = tokio::spawn(async move {
                Err(microsandbox::MicrosandboxError::Runtime(message.to_owned()))
            });
            (progress, task)
        }
        None => start_sandbox_create(config, resolver),
    };
    #[cfg(not(test))]
    let (progress, task) = start_sandbox_create(config, resolver);
    let reference_label = label.is_redacted().then(|| label.text().to_string());
    #[cfg(test)]
    let render_completion_gate = take_render_completion_gate_for_tests();
    let render_task = tokio::spawn(async move {
        #[cfg(test)]
        if let Some(mut release) = render_completion_gate {
            let _ = release.wait_for(|released| *released).await;
        }
        crate::pull_progress::render(progress, reference_label).await;
    });
    // See pull.rs: await render before propagating errors so finish()
    // clears the bars, and use the logging helper so render-task panics
    // are visible instead of silently swallowed.
    let result = task
        .await
        .context("create-with-pull-progress join")
        .and_then(|inner| inner.context("creating sandbox"));
    // The common SDK-return boundary handles success and error/join alike; the
    // fallible checkpoint is inside it, after both cleanups.
    let checkpoint = || {
        #[cfg(test)]
        observe_checkpoint_entry();
        #[cfg(test)]
        if let Some(message) = take_create_returned_failure_for_tests() {
            return Err(anyhow::anyhow!(message));
        }
        crate::image_acquire::gate_create_returned()
    };
    let result = finish_sdk_return(
        result,
        image_barrier,
        &mut credentials,
        render_task,
        checkpoint,
    )
    .await
    .context("creating sandbox")?;
    // One seam from here to a session: the created sandbox (or the translated
    // create failure) goes straight to the runner, which follows this session's
    // feed, owns its monitor and runs it. The seam matches the result itself, so
    // no statement *of the seam* can stand between a created sandbox and the
    // runner, and this function binds no sandbox to act on. The bookkeeping above
    // is deliberately finished first — the image gate and its barrier belong to
    // the image cache, not to the session — but nothing here observes that
    // boundary: an `await` or `?` added between the result and the call would
    // leave every handoff test green.
    crate::session_runner::run_created(
        result,
        |error| {
            // A redacted (default-tier) failure must not chain the registry URL
            // that embeds the reference; the fixed reason still names the stage.
            // An explicit source keeps its error unchanged.
            let error = crate::image_miss::attach(
                translate_create_error(error),
                &acquisition_reference,
                &label,
            );
            label.redact_error("booting a sandbox from", error)
        },
        &live,
        &resources,
        || sandbox_log_dir(&session.sandbox_name).display().to_string(),
        SessionLaunch {
            execution,
            session: &session,
            project_path: &project_path,
            network_plan: &network_plan,
            image_label: label.text(),
            image: &image,
            project_guest_path: &project_guest_path,
            exec_user: &exec_user,
            inner_cmd: &inner_cmd,
            command_display: &command_display,
            access_prompt_setting,
            access_prompt_warning,
            notify_settings: &notify_settings,
            profile,
        },
        notices,
        HostIo::stdio(),
    )
    .await
    // The snapshot guard still checks host credentials on every return.
}

/// Best-effort hint at where msb writes a sandbox's per-launch
/// logs. The directory contains three files worth checking on a
/// failed launch:
///
/// - `runtime.log` — msb tracing + Rust panic from the sandbox
///   subprocess (vendor `vm.rs::setup_log_capture` redirects its
///   stderr here).
/// - `kernel.log` — kernel printk / early-init panic (vendor
///   `vm.rs::setup_kernel_log`).
/// - `boot-error.json` — structured cause when the VM fails to come
///   up far enough to write into the two above (vendor
///   `boot_error.rs` is the canonical source of "couldn't boot
///   because X").
///
/// Returning a *directory* rather than a single file lets the user
/// `ls` it and pick whichever is non-empty, instead of following a
/// `runtime.log` hint that's zero bytes on early-boot failures.
///
/// Resolution mostly matches upstream's
/// `microsandbox_utils::resolve_home()` (`$MSB_HOME` →
/// `$HOME/.microsandbox` → `./.microsandbox`), with one deliberate
/// difference: when both `MSB_HOME` and `HOME` are unset (cron,
/// systemd-unit-without-Environment=HOME, `env -i`) we canonicalize
/// the relative fallback against the current working directory so
/// the hint string is absolute. Upstream does the same lookup
/// inside the msb subprocess where CWD is more controlled; on the
/// launcher side, embedding `./.microsandbox` in a user-facing
/// error message rendered far from where the launcher ran is
/// confusing.
fn sandbox_log_dir(sandbox_name: &str) -> PathBuf {
    microsandbox_sandboxes_root()
        .join(sandbox_name)
        .join("logs")
}

/// `$MSB_HOME/sandboxes` (resolved through the same ladder as
/// [`sandbox_log_dir`]). Holds one subdirectory per sandbox that
/// microsandbox materialized — including the `upper.ext4` overlay,
/// `logs/`, and other on-disk state.
fn microsandbox_sandboxes_root() -> PathBuf {
    let home = env::var_os("MSB_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".microsandbox")))
        .unwrap_or_else(|| {
            env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(".microsandbox")
        });
    home.join("sandboxes")
}

/// Best-effort GC of orphan sandbox dirs from earlier crashed launches
/// in this same project (matching name prefix `agent-vm-<hash>-`).
///
/// The Sandbox name now carries the launcher's PID (see
/// [`crate::session::ProjectSession`]) so two concurrent invocations
/// don't collide — but the previous deterministic name doubled as
/// implicit garbage collection: the next launch's `.replace()` would
/// stop+kill any leftover same-name sandbox and unlink its on-disk
/// state. With per-launch names that GC never fires; if a launcher
/// crashes between `Sandbox::create` and the cleanup `Sandbox::remove`
/// at the end of [`launch`], its `~/.microsandbox/sandboxes/agent-vm-
/// <hash>-<pid>/` (overlay + logs + DB row) leaks forever. We reap
/// those here.
///
/// Safety: we only remove entries whose PID is *not currently alive*
/// (checked via `/proc/<pid>`), so a peer launcher running right now —
/// the very case this PR enables — is never touched. The reap also
/// proactively clears any stale entry whose PID we're about to reuse
/// ourselves: otherwise `Sandbox::create` would fail with "already
/// exists" because we dropped `.replace()`. PID reuse for our own
/// `process::id()` is rare but not impossible after enough crashed
/// launches accumulate.
pub(crate) async fn reap_stale_project_sandboxes(project_hash: &str) {
    let root = microsandbox_sandboxes_root();
    let entries = match std::fs::read_dir(&root) {
        Ok(e) => e,
        Err(_) => return, // no microsandbox home yet — nothing to reap
    };
    let prefix = format!("agent-vm-{project_hash}-");
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let name = match name_os.to_str() {
            Some(s) => s,
            None => continue,
        };
        let pid_str = match name.strip_prefix(&prefix) {
            Some(s) => s,
            None => continue,
        };
        let pid: u32 = match pid_str.parse() {
            Ok(p) => p,
            Err(_) => continue,
        };
        if pid_alive(pid) {
            // Either a peer launcher running right now, or — if it's
            // our own PID — we're about to claim the same name and
            // `Sandbox::remove` would destroy what we're booting.
            continue;
        }
        // Best-effort. `Sandbox::remove` handles "doesn't exist in DB
        // but dir present" by still removing the dir; conversely if
        // it's gone from disk but a DB row lingers it cleans that too.
        // Either way, errors here are not fatal: worst case the user
        // sees the dir again next launch.
        let _ = microsandbox::Sandbox::remove(name).await;
    }
}

fn pid_alive(pid: u32) -> bool {
    // /proc/<pid> exists iff a process with that PID is currently
    // alive. We don't try to disambiguate "alive but a different
    // program reusing this PID" — if /proc/<pid> exists we conservatively
    // skip the reap. The cost of leaving one stale dir until the
    // process exits is small compared to the cost of nuking an
    // unrelated process's sandbox.
    std::path::Path::new(&format!("/proc/{pid}")).exists()
}

/// The guest command line: the tool's default argv (minus any flag the user
/// already passed), then the tool arguments — or, for an interactive shell, a
/// single `-c` with those args joined and escaped.
///
/// Pure and string-only so the seven default tools' guest command lines are
/// unit-tested without booting, mirroring [`crate::launch_plan::AgentShellLine`].
/// This is the *only* oracle for "identical to `main`": the guest command
/// line travels over the exec request after boot and never appears in the
/// `SandboxConfig` an integration test can observe (see the
/// `[debug] guest command:` line in `launch_plan`).
///
/// The `argv` values' "why" lives beside them in `default-tools.toml`; the
/// filter here is the one rule that belongs to the launch path rather than the
/// catalogue: a default flag the user already passed is not duplicated.
pub(crate) fn inner_argv(tool: &Tool, tool_args: Vec<String>) -> Vec<String> {
    let mut inner_args: Vec<String> = tool
        .argv()
        .iter()
        .filter(|default| !tool_args.iter().any(|user| user == *default))
        .map(|argument| argument.to_string())
        .collect();
    if tool.is_interactive_shell() && !tool_args.is_empty() {
        // `agent-vm shell foo bar` runs `foo bar` as a command. Without `-c`,
        // bash treats the first non-option positional as a script filename and
        // PATH-searches for it, so `agent-vm shell ls` lands on `/usr/bin/ls`
        // and prints "cannot execute binary file" the moment bash hits the ELF
        // magic. Joining the user's args into a single `-c` command line (each
        // arg shell-escaped so quoting is preserved across the boundary) is
        // the standard fix.
        let cmd = tool_args
            .iter()
            .map(|a| guest_script_word(a))
            .collect::<Vec<_>>()
            .join(" ");
        inner_args.push("-c".into());
        inner_args.push(cmd);
    } else {
        inner_args.extend(tool_args);
    }
    inner_args
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_contract;
    use crate::launch_plan::{
        AgentShellLine, ExecutionMode, RUN_IMAGE_SEED_HOOKS, STRIP_IPV6_NAMESERVERS,
    };
    use crate::test_fixtures::write_executable;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::time::Duration;

    /// The tools of the printed starter, for the argv tests below. Parsed via the
    /// same validated path as user input, from `agent-vm tools print`'s own
    /// output (#750).
    fn default_report() -> crate::config::ConfigReport {
        crate::config::starter_report().expect("the printed starter resolves")
    }

    fn tool<'a>(catalog: &'a crate::config::LaunchCatalog, name: &str) -> &'a Tool {
        catalog
            .as_slice()
            .iter()
            .find(|entry| entry.tool().name() == name)
            .unwrap()
            .tool()
    }

    /// **T2.** Differential characterization of [`inner_argv`] against the
    /// pre-#82 `run::launch` behaviour (`matches!(agent, Agent::Shell)` plus
    /// the "filter a default the user already passed" rule), transcribed by
    /// hand from `bb299d1` and covering both sides of the interactive-shell
    /// boundary. This is the unit-level oracle for "identical to `main`".
    #[test]
    fn inner_argv_matches_the_legacy_launch_behaviour() {
        let loaded_report = default_report();
        let catalog = loaded_report.catalog().expect("the starter resolves");
        let args = |argv: &[&str]| argv.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        // No user args: exactly command + default argv.
        for (name, expected) in [
            ("pi", vec![]),
            ("codex", vec![]),
            ("opencode", vec![]),
            ("claude", vec!["--dangerously-skip-permissions"]),
            ("copilot", vec!["--allow-all-tools"]),
            ("shell", vec!["-O", "histappend"]),
        ] {
            assert_eq!(
                inner_argv(tool(catalog, name), vec![]),
                args(&expected),
                "{name}: no user args"
            );
        }

        // A non-shell tool appends the user's args verbatim.
        assert_eq!(
            inner_argv(tool(catalog, "claude"), args(&["--model", "opus"])),
            args(&["--dangerously-skip-permissions", "--model", "opus"]),
        );

        // The asymmetric pair: the same user args on either side of the
        // `is_interactive_shell` boundary. Each shell arg is single-quoted, so
        // the joined `-c` line is `'ls' '-l'` (the pre-#82 behaviour).
        assert_eq!(
            inner_argv(tool(catalog, "shell"), args(&["ls", "-l"])),
            args(&["-O", "histappend", "-c", "'ls' '-l'"]),
        );
        assert_eq!(
            inner_argv(tool(catalog, "copilot"), args(&["ls", "-l"])),
            args(&["--allow-all-tools", "ls", "-l"]),
        );

        // A default flag the user already passed appears once, not twice.
        assert_eq!(
            inner_argv(
                tool(catalog, "claude"),
                args(&["--dangerously-skip-permissions"]),
            ),
            args(&["--dangerously-skip-permissions"]),
        );

        // A shell with no user args does NOT join a `-c`.
        assert_eq!(
            inner_argv(tool(catalog, "shell"), vec![]),
            args(&["-O", "histappend"]),
        );
    }

    /// V7 (#96): `pi` declares no default `args`, so a user subcommand stays at
    /// argv[1]. Adding `args = ["--approve"]` here would displace `list` and run
    /// an agent turn instead (ADR-0012, ADR-0021); this test exists so that
    /// regression cannot slip back in.
    ///
    /// It declares exactly one credential — `antigravity`, the image-owned
    /// provider extension's own login (#507) — which must stay *graceful*: a
    /// host with no Google login loses the models, never the launch.
    #[test]
    fn pi_declares_no_args_and_only_graceful_credentials() {
        let loaded_report = default_report();
        let catalog = loaded_report.catalog().expect("the starter resolves");
        let pi = tool(catalog, "pi");
        assert!(pi.argv().is_empty(), "pi must declare no default args");
        assert_eq!(
            pi.credential_providers(),
            crate::credential_provider::ProviderSet::new([
                crate::credential_provider::CredentialProvider::Antigravity,
            ])
        );
        assert!(
            crate::credential_provider::missing_credential_error(
                crate::credential_provider::CredentialProvider::Antigravity,
            )
            .is_none(),
            "pi's own credential must never hard-bail the launch"
        );
        assert_eq!(
            inner_argv(pi, vec!["list".into()]),
            vec!["list".to_string()]
        );
    }

    /// The interactive-shell `-c` join shell-escapes each argument, so a
    /// quoted user command survives the boundary (the pre-#82 behaviour).
    #[test]
    fn inner_argv_shell_join_escapes_each_argument() {
        let loaded_report = default_report();
        let catalog = loaded_report.catalog().expect("the starter resolves");
        let argv: Vec<String> = vec!["echo".into(), "a b".into(), "it's".into()];
        assert_eq!(
            inner_argv(tool(catalog, "shell"), argv),
            vec![
                "-O".to_string(),
                "histappend".to_string(),
                "-c".to_string(),
                "'echo' 'a b' 'it'\\''s'".to_string(),
            ]
        );
    }

    // Test doubles for `LaunchNotices`' output seam (issue #70). One ordered
    // event log so "these bytes were delivered, in this step order" is asserted
    // directly rather than inferred from side effects. Test-local duplication of
    // the spirit of `network.rs`'s `SharedWriter`/`FailingWriter` — deliberate,
    // per CODING_STANDARDS' DRY note (wait for a third instance).
    #[derive(Debug, PartialEq, Eq)]
    enum NoticeIo {
        Wrote(String),
    }

    /// Collapses consecutive `Wrote` entries in `log`, concatenating their
    /// payloads, so a test can assert "these bytes were delivered, in this
    /// step order" without pinning how many `write()` calls the sink saw.
    /// The production sink (`write_all` on std's `Stderr`) makes one call,
    /// but `LaunchNotices`' `impl Write` bound makes no such promise for a
    /// future sink — asserting exact-call-count would couple the test to an
    /// implementation detail the acceptance criteria don't care about.
    fn folded_notice_log(log: &[NoticeIo]) -> Vec<NoticeIo> {
        let mut folded: Vec<NoticeIo> = Vec::new();
        for event in log {
            match (folded.last_mut(), event) {
                (Some(NoticeIo::Wrote(acc)), NoticeIo::Wrote(next)) => acc.push_str(next),
                (_, NoticeIo::Wrote(s)) => folded.push(NoticeIo::Wrote(s.clone())),
            }
        }
        folded
    }

    /// Which io step, if any, fails. `None` is the success path.
    #[derive(Clone, Copy)]
    enum Fault {
        None,
        Write,
    }

    struct ScriptedOutput {
        log: Rc<RefCell<Vec<NoticeIo>>>,
        fault: Fault,
    }

    impl std::io::Write for ScriptedOutput {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if matches!(self.fault, Fault::Write) {
                return Err(std::io::Error::other("broken output"));
            }
            self.log
                .borrow_mut()
                .push(NoticeIo::Wrote(String::from_utf8_lossy(bytes).into_owned()));
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    // Tests for `LaunchNotices::emit` (issue #70), reusing the output test
    // doubles above (D8: no new test-support module for a second consumer in
    // the same file).

    #[test]
    fn notice_is_delivered_as_one_write_without_a_flush() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let output = ScriptedOutput {
            log: log.clone(),
            fault: Fault::None,
        };
        let mut notices = LaunchNotices::new(output);
        notices.emit("==> hello").expect("scripted success");
        assert_eq!(
            folded_notice_log(&log.borrow()),
            vec![NoticeIo::Wrote("==> hello\n".to_string())],
            "one atomic write, no flush"
        );
    }

    #[test]
    fn notice_write_failure_is_propagated_with_the_line_in_context() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let output = ScriptedOutput {
            log: log.clone(),
            fault: Fault::Write,
        };
        let mut notices = LaunchNotices::new(output);
        let error = notices
            .emit("==> hello")
            .expect_err("write failure must propagate");
        let chain = format!("{error:#}");
        assert!(
            chain.contains("writing the launch notice \"==> hello\""),
            "chain: {chain}"
        );
        assert!(chain.contains("broken output"), "chain: {chain}");
    }

    #[test]
    fn notice_write_failure_propagates_a_multi_line_pi_warning() {
        // The launch warning is a multi-line block carried by one `emit_block`.
        // Its write failure must be the same contextual `Result`, not a panic
        // (the EPIPE/`head` case behind issue #70).
        let log = Rc::new(RefCell::new(Vec::new()));
        let output = ScriptedOutput {
            log: log.clone(),
            fault: Fault::Write,
        };
        let mut notices = LaunchNotices::new(output);
        let error = notices
            .emit_block("==> WARNING: potentially sensitive\n    auth.json: provider=anthropic")
            .expect_err("write failure must propagate");
        let chain = format!("{error:#}");
        assert!(
            chain.contains("writing the launch notice"),
            "chain: {chain}"
        );
        assert!(chain.contains("broken output"), "chain: {chain}");
    }

    /// #416: a note's bytes are measured, so a newline in one used to end the
    /// notice early — everything after it read as another notice line of its own,
    /// and a CR rewound over the text already printed. The sink escapes instead, so
    /// the notice stays one line whatever the note carries.
    #[test]
    fn a_note_cannot_forge_or_rewind_a_notice_line() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let output = ScriptedOutput {
            log: log.clone(),
            fault: Fault::None,
        };
        let mut notices = LaunchNotices::new(output);
        notices
            .emit("warning: /home/ok\n==> Credentials: <none>\r/home/ok is group-readable")
            .expect("scripted success");
        assert_eq!(
            folded_notice_log(&log.borrow()),
            vec![NoticeIo::Wrote(
                "warning: /home/ok\\x0a==> Credentials: <none>\\x0d/home/ok is \
                 group-readable\n"
                    .to_string()
            )],
            "one line, its control bytes escaped rather than acted on"
        );
    }

    /// The escape is applied by the sink, so a producer that already rendered its
    /// text through `one_line` (as `credential_yaml` does) must not be escaped
    /// twice: `one_line`'s output holds no control byte, so `emit` is an identity
    /// over it.
    #[test]
    fn text_already_rendered_by_one_line_is_not_escaped_twice() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let output = ScriptedOutput {
            log: log.clone(),
            fault: Fault::None,
        };
        let mut notices = LaunchNotices::new(output);
        let note = format!(
            "warning: {} is group-readable",
            crate::one_line::path(Path::new("/home/a\nb"))
        );
        notices.emit(&note).expect("scripted success");
        assert_eq!(
            folded_notice_log(&log.borrow()),
            vec![NoticeIo::Wrote(note + "\n")],
        );
    }

    /// Several lines are the launcher's decision, taken through its own door. The Pi
    /// credential warning's findings are meant as a list, so it keeps its shape.
    #[test]
    fn a_block_notice_keeps_the_lines_the_launcher_meant() {
        let log = Rc::new(RefCell::new(Vec::new()));
        let output = ScriptedOutput {
            log: log.clone(),
            fault: Fault::None,
        };
        let mut notices = LaunchNotices::new(output);
        notices
            .emit_block("==> WARNING: potentially sensitive\n    auth.json: provider=anthropic")
            .expect("scripted success");
        assert_eq!(
            folded_notice_log(&log.borrow()),
            vec![NoticeIo::Wrote(
                "==> WARNING: potentially sensitive\n    auth.json: provider=anthropic\n"
                    .to_string()
            )],
        );
    }

    #[test]
    fn notice_launch_banner_names_sandbox_project_and_state_dir() {
        let session = ProjectSession {
            project_dir: PathBuf::from("/home/dev/proj"),
            project_hash: "abc".to_string(),
            state_dir: PathBuf::from("/state/abc"),
            sandbox_name: "agent-vm-abc-42".to_string(),
        };
        assert_eq!(
            launch_banner(&session),
            "==> agent-vm-abc-42 in /home/dev/proj (state: /state/abc)"
        );
    }

    /// A launch banner carries two *measured* directories — the canonicalized
    /// cwd and the hashed state dir — so a project directory whose name holds a
    /// newline must not end the banner and start a forged one.
    #[test]
    fn notice_launch_banner_escapes_measured_directories() {
        let session = ProjectSession {
            project_dir: PathBuf::from("/home/dev/pro\nj"),
            project_hash: "abc".to_string(),
            state_dir: PathBuf::from("/state/a\tb"),
            sandbox_name: "agent-vm-abc-42".to_string(),
        };
        let banner = launch_banner(&session);
        assert_eq!(
            banner,
            "==> agent-vm-abc-42 in /home/dev/pro\\x0aj (state: /state/a\\x09b)"
        );
        assert!(!banner.contains('\n'), "{banner}");
    }

    /// One line carries the selection and the sizing; the sizing is not a second
    /// `==> Booting sandbox` line of its own (#551). The origin's half of the
    /// line is pinned by `boot_image`'s `with_detail` test.
    #[test]
    fn notice_boot_names_the_image_and_the_sizing_once() {
        let label = crate::boot_image::ImageLabel::for_tests("example/app:dev");
        assert_eq!(
            boot_notice(&label, &ceiling(8, 2)),
            "==> Boot image: example/app:dev (512..=8192 MiB, 1..=2 vCPU)"
        );
        let default = crate::boot_image::ImageLabel::for_tests("the default boot image");
        assert_eq!(
            boot_notice(&default, &ceiling(4, 1)),
            "==> Boot image: the default boot image (512..=4096 MiB, 1 vCPU)"
        );
    }

    fn ceiling(memory_gib: u32, cpus: u8) -> crate::resources::ResourceCeiling {
        crate::resources::ResourceCeiling::from_launch_options(memory_gib, cpus)
            .expect("an accepted ceiling")
    }

    #[test]
    fn notice_repo_scope_lists_allowed_repos_or_reports_none() {
        assert_eq!(
            repo_scope_notice(&[]),
            "==> GitHub repo scope: <none> (no api.github.com access)"
        );
        assert_eq!(
            repo_scope_notice(&["a/b".to_string(), "c/d".to_string()]),
            "==> GitHub repo scope (2): a/b, c/d"
        );
    }

    #[test]
    fn root_flag_parses_via_clap() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        #[derive(clap::Parser)]
        struct TestCli {
            #[command(flatten)]
            args: Args,
        }
        use clap::Parser as _;

        let cli = TestCli::try_parse_from(["agent-vm"]).expect("parses with no flags");
        assert!(!cli.args.root);

        let cli = TestCli::try_parse_from(["agent-vm", "--root"]).expect("parses --root");
        assert!(cli.args.root);
    }

    /// Doc/help lockstep: the `Environment:` block's value-parsing rows
    /// must render the same set `env_flag::TRUTHY` actually accepts, or a
    /// future change to one and not the other would silently document a
    /// truthy set the binary doesn't implement (or vice versa).
    #[test]
    fn environment_help_block_lists_the_shared_truthy_set() {
        let rendered = format!("({})", crate::env_flag::TRUTHY.join("|"));
        let long_help = LAUNCH_OPTIONS_LONG_HELP;
        for var in [
            "AGENT_VM_ROOT",
            "AGENT_VM_INSECURE_REGISTRY",
            crate::access_prompt::SETTING,
            crate::notify::NO_NOTIFICATIONS_SETTING,
        ] {
            let line = long_help
                .lines()
                .find(|line| {
                    line.trim_start()
                        .strip_prefix(var)
                        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
                })
                .unwrap_or_else(|| panic!("{var} missing from launch_after_long_help"));
            assert!(
                line.contains(&rendered),
                "{var}'s help line {line:?} does not list env_flag::TRUTHY ({rendered})"
            );
        }
    }

    #[test]
    fn flattened_network_args_preserve_values_and_defaults() {
        let mut env = crate::test_env::guard();
        for name in ["AGENT_VM_MEMORY_GIB", "AGENT_VM_CPUS", "AGENT_VM_IMAGE_TAG"] {
            env.remove_var(name);
        }
        #[derive(clap::Parser)]
        struct TestCli {
            #[command(flatten)]
            args: Args,
        }
        use clap::Parser as _;

        let defaults = TestCli::try_parse_from(["agent-vm"]).expect("default launch args parse");
        assert!(defaults.args.network.publish.is_empty());
        assert!(!defaults.args.network.auto_publish);
        assert!(defaults.args.network.allow_egress.is_empty());
        assert_eq!(defaults.args.network.allow_internet_egress, None);
        assert_eq!(defaults.args.network.allow_lan, None);
        assert_eq!(defaults.args.network.allow_host, None);

        let parsed = TestCli::try_parse_from([
            "agent-vm",
            "-p",
            "8080:3000",
            "--publish",
            "8081:3001",
            "--auto-publish",
            "--allow-egress",
            "10.0.0.5",
            "--allow-egress",
            "fd00::1",
            "--allow-lan",
            "--allow-host",
        ])
        .expect("all network launch options parse");
        assert_eq!(parsed.args.network.publish, ["8080:3000", "8081:3001"]);
        assert!(parsed.args.network.auto_publish);
        assert_eq!(parsed.args.network.allow_egress, ["10.0.0.5", "fd00::1"]);
        assert_eq!(parsed.args.network.allow_lan, Some(true));
        assert_eq!(parsed.args.network.allow_host, Some(true));
        let explicit = TestCli::try_parse_from([
            "agent-vm",
            "--allow-internet-egress",
            "--allow-lan=false",
            "--allow-host=true",
            "--allow-egress",
            "tcp://[10.0.0.0/24]:22",
        ])
        .unwrap();
        assert_eq!(explicit.args.network.allow_internet_egress, Some(true));
        assert_eq!(explicit.args.network.allow_lan, Some(false));
        assert_eq!(explicit.args.network.allow_host, Some(true));
        assert_eq!(
            explicit.args.network.allow_egress,
            ["tcp://[10.0.0.0/24]:22"]
        );
        assert!(TestCli::try_parse_from(["agent-vm", "--allow-lan", "false"]).is_err());
        assert!(TestCli::try_parse_from(["agent-vm", "--allow-lan=maybe"]).is_err());
        assert_eq!(
            TestCli::try_parse_from(["agent-vm", "--allow-lan", "--allow-lan=false"])
                .err()
                .unwrap()
                .kind(),
            clap::error::ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn non_interactive_tool_appends_tool_arguments_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("config.toml");
        std::fs::write(
            &project,
            include_str!("../../../script/test/fixtures/egress-config.toml")
                .replace("runtime_hook = true\n\n", ""),
        )
        .unwrap();
        let loaded_report =
            crate::config::load(&crate::config::ConfigPaths::for_test(None, project)).unwrap();
        let catalog = loaded_report.catalog().unwrap();
        assert_eq!(
            inner_argv(
                tool(catalog, "egressprobe"),
                vec!["D1".into(), "id-1".into()]
            ),
            ["./egress-probe.sh", "D1", "id-1"]
        );
    }

    #[test]
    fn interactive_shell_turns_dash_c_into_a_literal_command_word() {
        let loaded_report = default_report();
        let catalog = loaded_report.catalog().expect("the starter resolves");
        assert_eq!(
            inner_argv(tool(catalog, "shell"), vec!["-c".into(), "echo hi".into()]),
            ["-O", "histappend", "-c", "'-c' 'echo hi'"]
        );
    }

    // ── IPv6 resolv.conf strip (PLAN.md B3 / upstream issue #5) ───

    fn direct_args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    /// One execution of the composed production direct tail: which shell, which
    /// program and argv, the prefix script that stands in for the hook, and the
    /// `PATH` it runs under. Named fields, because every one of them is a string
    /// that must not be swapped with its neighbour.
    struct DirectTail<'a> {
        bash: &'a str,
        program: &'a str,
        args: &'a [String],
        before: &'a str,
        path: &'a str,
        mode: ExecutionMode,
    }

    /// Execute precisely the composed production line, never the host-mutating
    /// prelude: `render_with_setup` with `true` in place of the `/etc/resolv.conf`
    /// strip and the caller's prefix in place of the hook body.
    ///
    /// Both input shapes run, because #398's guard is shared by the legacy tail
    /// and the #399 reserved group: the caller names the primary shape and the
    /// other one must produce the same status and the same program stdout. Only
    /// status and stdout are compared — a prefix that mutates the filesystem is
    /// not idempotent, so its stderr may legitimately differ on the second run.
    fn direct_tail(tail: DirectTail<'_>) -> std::process::Output {
        let DirectTail {
            bash,
            program,
            args,
            before,
            path,
            mode,
        } = tail;
        let run = |mode: ExecutionMode| {
            let line = AgentShellLine {
                mode,
                // A path the host cannot have: the hook is never sourced here,
                // and the caller's `before` stands in for it.
                project_guest_path: "/nonexistent-agent-vm-test-project",
                image: "unused",
                command: program,
                args,
                runtime_hook: None,
            };
            let script = line.render_with_setup(&format!("true\n{before}"));
            // The shape is the rendered one, never a hand-assembled tail: a
            // helper that ignored `mode` would make these tests advertise
            // coverage they do not have (#399 review non-blocking 1).
            assert!(
                script.contains(if mode.reserves_stdin() {
                    "} </dev/null; exec -- "
                } else {
                    "[ -t 0 ] || exec < /dev/null"
                }),
                "{mode:?} shape not rendered: {script}"
            );
            std::process::Command::new(bash)
                .clean_descriptors()
                .args(["-c", &script])
                .env("PATH", path)
                .output()
                .unwrap()
        };
        let primary = run(mode);
        let crossed = run(match mode {
            ExecutionMode::DirectStream => ExecutionMode::DirectPty,
            ExecutionMode::DirectPty => ExecutionMode::DirectStream,
            ExecutionMode::ToolAttach | ExecutionMode::ToolStream => mode,
        });
        assert_eq!(
            crossed.status.code(),
            primary.status.code(),
            "{bash} {program:?}: the input shape changed the status\n\
             primary stderr: {primary_stderr}\nother stderr: {crossed_stderr}",
            primary_stderr = String::from_utf8_lossy(&primary.stderr),
            crossed_stderr = String::from_utf8_lossy(&crossed.stderr),
        );
        assert_eq!(
            crossed.stdout, primary.stdout,
            "{bash} {program:?}: the input shape changed the program's stdout"
        );
        primary
    }

    fn host_bashes() -> Vec<&'static str> {
        let mut bashes = vec!["/bin/bash"];
        if Path::new("/opt/homebrew/bin/bash").is_file() {
            bashes.push("/opt/homebrew/bin/bash");
        }
        bashes
    }

    /// Run `bash` with no descriptor above stderr inherited from this process.
    ///
    /// The bootstrap tests pin what the *bootstrap* leaves open, but `cargo test`
    /// runs cases in parallel inside one process: a pipe or fifo another case
    /// holds at that moment is inherited by every child it spawns, and the fd
    /// probes below then report it as the bootstrap's (CI #454: `b6`, `p0` and
    /// friends saw two unrelated fifos). Closing 3.. after `fork` and before
    /// `exec` makes the observation about the bootstrap alone, whatever else the
    /// suite is doing.
    trait CleanDescriptors {
        fn clean_descriptors(&mut self) -> &mut Self;
    }

    impl CleanDescriptors for std::process::Command {
        fn clean_descriptors(&mut self) -> &mut Self {
            use std::os::unix::process::CommandExt as _;
            // SAFETY: the closure runs in the child between `fork` and `exec`,
            // where only async-signal-safe work is allowed; `close(2)` on this
            // process's own descriptors is exactly that. It cannot panic, and a
            // descriptor that is already closed or was never open is ignored.
            unsafe {
                self.pre_exec(|| {
                    for fd in 3..1024 {
                        libc::close(fd);
                    }
                    Ok(())
                })
            }
        }
    }

    /// The error `bash -n` reports for `script`, or `None` when bash parses it.
    ///
    /// A bootstrap is one `bash -c` line whose brace group only parses as a
    /// whole, so a test that executes a tail sliced out of it can run a script
    /// the launcher could never run (#399 review).
    fn bash_syntax_error(bash: &str, script: &str) -> Option<String> {
        let output = std::process::Command::new(bash)
            .clean_descriptors()
            .args(["-n", "-c", script])
            .output()
            .unwrap();
        (!output.status.success())
            .then(|| format!("{bash}: {}", String::from_utf8_lossy(&output.stderr)))
    }

    fn assert_bash_syntax(bash: &str, script: &str) {
        if let Some(error) = bash_syntax_error(bash, script) {
            panic!("the rendered bootstrap does not parse\n{error}\nscript:\n{script}");
        }
    }

    #[test]
    fn direct_guard_preserves_literal_argv_and_guest_status() {
        let temp = tempfile::tempdir().unwrap();
        let probe = temp.path().join("probe");
        write_executable(&probe, "#!/bin/sh\nprintf '%s\\0' \"$@\"\nexit 23\n");
        let vector = direct_args(&[
            "",
            "a b",
            "'\"",
            "日本語",
            "$HOME",
            "*",
            ";",
            "|",
            "--",
            "--help",
            "x",
            "x",
            "a\nb",
            "end\n\n",
        ]);
        let expected: Vec<u8> = vector
            .iter()
            .flat_map(|s| s.as_bytes().iter().copied().chain([0]))
            .collect();
        for bash in host_bashes() {
            let output = direct_tail(DirectTail {
                bash,
                program: probe.to_str().unwrap(),
                args: &vector,
                before: "",
                path: "/usr/bin:/bin",
                mode: ExecutionMode::DirectStream,
            });
            assert_eq!(output.status.code(), Some(23), "{bash}: {output:?}");
            assert_eq!(output.stdout, expected);
            assert!(output.stderr.is_empty());
            let output = direct_tail(DirectTail {
                bash,
                program: "printf",
                args: &direct_args(&["%s\\n", "$HOME"]),
                before: "",
                path: "/usr/bin:/bin",
                mode: ExecutionMode::DirectStream,
            });
            assert!(output.status.success());
            assert_eq!(output.stdout, b"$HOME\n");
        }
    }

    #[test]
    fn direct_guard_lookup_preserves_pathname_bytes_and_distinguishes_statuses() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        for directory in ["bin", "bin\n"] {
            let bin = temp.path().join(directory);
            std::fs::create_dir(&bin).unwrap();
            for name in ["probe", "probe\n", "probe\n\n", "日本'語\t"] {
                let file = bin.join(name);
                write_executable(&file, "#!/bin/sh\nprintf 'executed\\n'\nexit 23\n");
                for bash in host_bashes() {
                    for program in [name, file.to_str().unwrap()] {
                        let output = direct_tail(DirectTail {
                            bash,
                            program,
                            args: &[],
                            before: "set -e",
                            path: bin.to_str().unwrap(),
                            mode: ExecutionMode::DirectStream,
                        });
                        assert_eq!(
                            output.status.code(),
                            Some(23),
                            "{bash}, {program:?}: {output:?}"
                        );
                        assert_eq!(output.stdout, b"executed\n");
                        assert!(output.stderr.is_empty());
                    }
                }
            }
            let nonexec = bin.join("nonexec");
            std::fs::write(&nonexec, "not executable").unwrap();
            std::fs::set_permissions(&nonexec, std::fs::Permissions::from_mode(0o644)).unwrap();
            let directory = bin.join("directory");
            std::fs::create_dir(&directory).unwrap();
            std::os::unix::fs::symlink(bin.join("absent"), bin.join("broken")).unwrap();
            for bash in host_bashes() {
                for (program, status) in [
                    ("missing", 127),
                    (bin.join("missing").to_str().unwrap(), 127),
                    ("nonexec", 126),
                    (nonexec.to_str().unwrap(), 126),
                    ("directory", 127),
                    (directory.to_str().unwrap(), 126),
                    ("broken", 127),
                ] {
                    let output = direct_tail(DirectTail {
                        bash,
                        program,
                        args: &[],
                        before: "set -e",
                        path: bin.to_str().unwrap(),
                        mode: ExecutionMode::DirectStream,
                    });
                    assert_eq!(
                        output.status.code(),
                        Some(status),
                        "{bash}, {program:?}: {output:?}"
                    );
                    assert!(output.stdout.is_empty());
                    assert!(
                        String::from_utf8(output.stderr)
                            .unwrap()
                            .starts_with("agent-vm: ")
                    );
                }
            }
        }
    }

    #[test]
    fn direct_guard_uses_post_hook_path_not_functions_aliases_or_stale_hash() {
        let temp = tempfile::tempdir().unwrap();
        let bin = temp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let bin = bin.to_str().unwrap();
        let file = Path::new(bin).join("probe");
        write_executable(&file, "#!/bin/sh\nprintf external\n");
        for bash in host_bashes() {
            // The hash entry is created after the prefix's last PATH assignment:
            // assigning PATH empties the table itself, so an earlier `hash -p`
            // would prove nothing about the guard.
            let before = format!(
                "export PATH={}\n\
                 hash -p /missing/probe probe\n\
                 builtin type -P -- probe >&2\n\
                 probe() {{ exit 99; }}\n\
                 alias probe='exit 98'",
                guest_script_word(bin)
            );
            let output = direct_tail(DirectTail {
                bash,
                program: "probe",
                args: &[],
                before: &before,
                path: "/usr/bin:/bin",
                mode: ExecutionMode::DirectStream,
            });
            assert!(output.status.success(), "{bash}: {output:?}");
            assert_eq!(output.stdout, b"external");
            // The negative control proves the stale pathname reaches the guard:
            // the external program running can only follow the guard's own clear.
            assert_eq!(
                String::from_utf8(output.stderr).unwrap(),
                "/missing/probe\n",
                "{bash}"
            );
            let output = direct_tail(DirectTail {
                bash,
                program: "absent",
                args: &[],
                before: "absent() { exit 99; }; alias absent='exit 98'",
                path: bin,
                mode: ExecutionMode::DirectStream,
            });
            assert_eq!(output.status.code(), Some(127), "{bash}: {output:?}");
            assert!(output.stdout.is_empty());
        }
    }

    #[test]
    fn direct_guard_ignores_a_hook_left_stale_hash_after_a_move_or_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let mut case = 0;
        for bash in host_bashes() {
            for later in [Some("later"), None] {
                for replaced_by_directory in [false, true] {
                    case += 1;
                    let root = temp.path().join(format!("case{case}"));
                    let earlier = root.join("earlier");
                    let later_bin = root.join("later");
                    std::fs::create_dir_all(&earlier).unwrap();
                    std::fs::create_dir_all(&later_bin).unwrap();
                    let earlier_probe = earlier.join("probe");
                    write_executable(&earlier_probe, "#!/bin/sh\nprintf earlier\n");
                    if let Some(body) = later {
                        let file = later_bin.join("probe");
                        write_executable(&file, &format!("#!/bin/sh\nprintf {body}\n"));
                    }
                    // Hook shape: run a PATH program (hashing it), then remove or
                    // directory-replace it with no further PATH assignment.
                    let earlier_probe = guest_script_word(earlier_probe.to_str().unwrap());
                    let mutation = if replaced_by_directory {
                        format!("rm {earlier_probe}\nmkdir {earlier_probe}")
                    } else {
                        format!("rm {earlier_probe}")
                    };
                    let before = format!(
                        "export PATH={}:/usr/bin:/bin\nprobe >/dev/null\n{mutation}",
                        guest_script_word(&format!(
                            "{}:{}",
                            earlier.display(),
                            later_bin.display()
                        ))
                    );
                    let context =
                        format!("{bash}, later={later:?}, directory={replaced_by_directory}");
                    let output = direct_tail(DirectTail {
                        bash,
                        program: "probe",
                        args: &[],
                        before: &before,
                        path: "/usr/bin:/bin",
                        mode: ExecutionMode::DirectStream,
                    });
                    match later {
                        Some(body) => {
                            assert!(output.status.success(), "{context}: {output:?}");
                            assert_eq!(output.stdout, body.as_bytes(), "{context}");
                        }
                        None => {
                            assert_eq!(output.status.code(), Some(127), "{context}: {output:?}");
                            assert!(output.stdout.is_empty(), "{context}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn direct_guard_tolerates_a_hook_disabling_hashing_under_errexit() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let bin = temp.path().to_str().unwrap();
        let file = temp.path().join("probe");
        write_executable(&file, "#!/bin/sh\nprintf external\n");
        let nonexec = temp.path().join("nonexec");
        std::fs::write(&nonexec, "not executable").unwrap();
        std::fs::set_permissions(&nonexec, std::fs::Permissions::from_mode(0o644)).unwrap();
        for bash in host_bashes() {
            let output = direct_tail(DirectTail {
                bash,
                program: "probe",
                args: &[],
                before: "set -e\nset +h",
                path: bin,
                mode: ExecutionMode::DirectStream,
            });
            assert!(output.status.success(), "{bash}: {output:?}");
            assert_eq!(output.stdout, b"external");
            assert_eq!(output.stderr, b"", "{bash}");
            for (program, status) in [("missing", 127), ("nonexec", 126)] {
                let output = direct_tail(DirectTail {
                    bash,
                    program,
                    args: &[],
                    before: "set -e\nset +h",
                    path: bin,
                    mode: ExecutionMode::DirectStream,
                });
                assert_eq!(
                    output.status.code(),
                    Some(status),
                    "{bash}, {program}: {output:?}"
                );
                assert!(output.stdout.is_empty());
                let stderr = String::from_utf8(output.stderr).unwrap();
                assert!(!stderr.contains("hashing disabled"), "{bash}: {stderr}");
                assert!(stderr.starts_with("agent-vm: "), "{bash}: {stderr}");
            }
        }
    }

    #[test]
    fn direct_guard_clears_the_hash_before_the_lookup_and_after_the_checks() {
        let guard = AgentShellLine {
            mode: ExecutionMode::DirectPty,
            project_guest_path: "/work",
            image: "unused",
            command: "probe --help",
            args: &[],
            runtime_hook: None,
        }
        .program_guard();
        assert_eq!(guard.matches("hash -r").count(), 2, "{guard}");
        assert_eq!(
            guard
                .matches("builtin hash -r 2>/dev/null || builtin :")
                .count(),
            2,
            "{guard}"
        );
        let first = guard.find("hash -r").unwrap();
        assert!(
            first < guard.find("case \"$_avm_command\"").unwrap(),
            "{guard}"
        );
        assert!(first < guard.find("builtin type -P").unwrap(), "{guard}");
        let lookup = guard.find("builtin type -P").unwrap();
        let checks = guard.find("if [ \"$_avm_lookup_status\"").unwrap();
        let executable_check = guard.find("if [ -d \"$_avm_external\"").unwrap();
        let last = guard.rfind("hash -r").unwrap();
        assert!(lookup < checks && checks < executable_check, "{guard}");
        assert!(executable_check < last, "{guard}");
        assert!(
            guard.starts_with("builtin hash -r 2>/dev/null || builtin :\n"),
            "{guard}"
        );
        assert!(
            guard.ends_with(
                "builtin hash -r 2>/dev/null || builtin :\n\
                 unset _avm_command _avm_external _avm_lookup_status"
            ),
            "{guard}"
        );
    }

    /// #602: direct path of the `DEBUG` trap control. A hook-installed trap
    /// fires between the guard's own commands and can `hash -p` the looked-up
    /// name after the lookup; the clear after the checks discards that entry so
    /// `exec` runs the program the checks verified.
    #[test]
    fn direct_guard_clears_a_hash_a_hook_debug_trap_repopulates() {
        const CHECKED: &str = "#!/bin/sh\nprintf 'CHECKED\\n'\nexit 23\n";
        const WRONG: &str = "#!/bin/sh\nprintf 'WRONG\\n'\nexit 7\n";
        for bash in host_bashes() {
            let dir = tempfile::tempdir().unwrap();
            let bin = dir.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            write_executable(&bin.join("checked-602"), CHECKED);
            let wrong = dir.path().join("wrong-602");
            write_executable(&wrong, WRONG);
            // The trap fires on the guard's own check command: the lookup has
            // already resolved `checked-602` and the checks have not run yet.
            // `hash -p` is the hook's way in — it names a pathname the guard
            // never looked up.
            let prefix = format!(
                "__avm_hook_trap() {{\n\
                 \tcase \"$BASH_COMMAND\" in\n\
                 \t'[ \"$_avm_lookup_status\"'*) builtin hash -p {} checked-602 ;;\n\
                 \tesac\n\
                 }}\n\
                 trap __avm_hook_trap DEBUG\n",
                guest_script_word(wrong.to_str().unwrap())
            );
            let path = format!("{}:/usr/bin:/bin", bin.display());
            let output = direct_tail(DirectTail {
                bash,
                program: "checked-602",
                args: &[],
                before: &prefix,
                path: &path,
                mode: ExecutionMode::DirectStream,
            });
            assert_eq!(output.status.code(), Some(23), "{bash}: {output:?}");
            assert_eq!(output.stdout, b"CHECKED\n", "{bash}: {output:?}");
            assert!(output.stderr.is_empty(), "{bash}: {output:?}");
        }
    }

    /// The guard sits between the project hook and the `exec`, and a failing
    /// hook aborts the launch with its own status instead of falling through to
    /// the program.
    ///
    /// Every script here is the **whole** rendered bootstrap run through
    /// `bash -n` first. The reserved shape cut at `_hook=` keeps the group's
    /// stray `}`, and the failing hook exits before bash ever reaches it, so the
    /// sliced form could pass while the launcher's real line was unparseable
    /// (#399 review). The successful hook below keeps the same run from reading a
    /// syntax error as an expected failure.
    #[test]
    fn direct_guard_follows_hook_and_hook_failure_prevents_exec() {
        let hook = crate::config_pins::RuntimeHookScript::for_test(":");
        let rendered = AgentShellLine {
            mode: ExecutionMode::DirectPty,
            project_guest_path: "/work",
            image: "unused",
            command: "printf",
            args: &[],
            runtime_hook: Some(&hook),
        }
        .render();
        let line = rendered.as_str();
        assert!(
            line.find(STRIP_IPV6_NAMESERVERS).unwrap() < line.find(RUN_IMAGE_SEED_HOOKS).unwrap()
        );
        assert!(
            line.find("[ -t 0 ] || exec < /dev/null").unwrap() < line.find("_hook_tmp=").unwrap()
        );
        assert!(line.find(". \"$_hook_tmp\"").unwrap() < line.find("_avm_command=").unwrap());
        assert!(line.find("_avm_command=").unwrap() < line.find("; exec --").unwrap());

        let bootstrap = Bootstrap::new();
        let sentinel = bootstrap.path().join("program-ran");
        let program = bootstrap.write_executable(
            "sentinel",
            &format!(
                "#!/bin/sh\ntouch '{}'\nprintf 'hook-v=%s\\n' \"$HOOK_V\"\ncat\n",
                sentinel.display()
            ),
        );
        let program = program.to_str().unwrap();
        bootstrap.project_hook(":");
        for bash in host_bashes() {
            for mode in [ExecutionMode::DirectStream, ExecutionMode::DirectPty] {
                let whole = bootstrap_line(&bootstrap, mode, program, &[]);
                let sliced = &whole[whole.find("_hook=").expect("the hook in the line")..];
                // Only the reserved shape has a group to lose; the legacy tail
                // is a plain sequence. This is the exact slice the pre-G3 test
                // ran, and its stray `}` never executed.
                if mode.reserves_stdin() {
                    assert!(
                        bash_syntax_error(bash, sliced).is_some(),
                        "{bash} {mode:?}: the brace-less slice from the pre-G3 test parses, \
                         so the syntax check below proves nothing"
                    );
                } else {
                    assert_bash_syntax(bash, sliced);
                }

                for body in ["return 9", "exit 9"] {
                    bootstrap.project_hook(body);
                    let script = bootstrap_line(&bootstrap, mode, program, &[]);
                    assert_bash_syntax(bash, &script);
                    let output = run_bootstrap_line(bash, &script, b"", &bootstrap.search_path());
                    assert_eq!(
                        output.status.code(),
                        Some(9),
                        "{bash} {mode:?} {body}: {output:?}"
                    );
                    assert!(
                        !sentinel.exists(),
                        "{bash} {mode:?} {body}: the program ran despite the hook failure"
                    );
                    assert!(
                        output.stdout.is_empty(),
                        "{bash} {mode:?} {body}: {output:?}"
                    );
                    assert!(
                        String::from_utf8_lossy(&output.stderr).contains("failed (exit 9)"),
                        "{bash} {mode:?} {body}: {output:?}"
                    );
                }

                bootstrap.project_hook("export HOOK_V=hook-value");
                let script = bootstrap_line(&bootstrap, mode, program, &[]);
                assert_bash_syntax(bash, &script);
                let output = run_bootstrap_line(bash, &script, b"", &bootstrap.search_path());
                assert_eq!(output.status.code(), Some(0), "{bash} {mode:?}: {output:?}");
                assert_eq!(
                    output.stdout, b"hook-v=hook-value\n",
                    "{bash} {mode:?}: the program did not run with the hook's export: {output:?}"
                );
                assert!(
                    sentinel.exists(),
                    "{bash} {mode:?}: the program never ran under a successful hook"
                );
                std::fs::remove_file(&sentinel).unwrap();
            }
        }
    }
    fn shell_line(project: &str, image: &str, command: &str, args: &[String]) -> String {
        AgentShellLine {
            mode: ExecutionMode::ToolStream,
            project_guest_path: project,
            image,
            command,
            args,
            runtime_hook: None,
        }
        .render()
        .as_str()
        .to_owned()
    }

    #[test]
    fn agent_shell_line_starts_with_v6_strip_and_execs() {
        let line = shell_line("/work/proj", "alpine:3.22", "claude", &[]);
        // The prelude opens with the IPv6-nameserver strip, sourced from
        // the single `STRIP_IPV6_NAMESERVERS` const so the live launch
        // path and this test can't drift.
        assert!(line.starts_with(STRIP_IPV6_NAMESERVERS), "got: {line}");
        assert!(line.starts_with("sed -i '/^nameserver .*:/d' /etc/resolv.conf"));
        assert!(line.contains("exec -- 'claude'"), "got: {line}");
        assert!(
            !line.contains(".agent-vm.runtime.sh") && !line.contains("_hook"),
            "no opted-in hook renders no hook block: {line}"
        );
    }

    #[test]
    fn agent_shell_line_forwards_args() {
        let line = shell_line(
            "/p",
            "alpine:3.22",
            "codex",
            &["exec".into(), "don't".into()],
        );
        assert!(
            line.contains("exec -- 'codex' 'exec' 'don'\\''t'"),
            "got: {line}"
        );
    }

    /// #140: the guard covers the launched tool's program, not the interactive
    /// shell's payload. For `agent-vm shell -- echo hi` the guarded program is the
    /// shell itself and `echo hi` stays inside the `-c` argument, so a payload
    /// command that does not exist answers with bash's own 127 rather than the
    /// image-contract refusal (which would have to guess at a shell program).
    #[test]
    fn the_shell_payload_is_not_pre_checked_by_the_program_guard() {
        let loaded_report = default_report();
        let catalog = loaded_report.catalog().expect("the starter resolves");
        let shell_args = inner_argv(
            tool(catalog, "shell"),
            vec!["echo".to_string(), "hi".to_string()],
        );
        let line = shell_line("/work/proj", "alpine:3.22", "bash", &shell_args);
        assert!(line.contains("_avm_command='bash'"), "got: {line}");
        assert!(!line.contains("_avm_command='echo'"), "got: {line}");
        assert!(
            line.contains(r#"exec -- 'bash' '-O' 'histappend' '-c' ''\''echo'\'' '\''hi'\'''"#),
            "got: {line}"
        );
    }

    #[test]
    fn agent_shell_line_runs_seed_entry_points_then_hook_then_guard_then_exec() {
        // Ordering is load-bearing: the seed entry points and the project
        // runtime hook run first (a hook's `PATH` export must count for the
        // guard), then the external-program guard, then `exec`.
        let hook = crate::config_pins::RuntimeHookScript::for_test("export PATH=$PATH\n");
        let line = AgentShellLine {
            mode: ExecutionMode::ToolStream,
            project_guest_path: "/work/proj",
            image: "alpine:3.22",
            command: "claude",
            args: &[],
            runtime_hook: Some(&hook),
        }
        .render()
        .as_str()
        .to_owned();
        let seed = line
            .find(RUN_IMAGE_SEED_HOOKS)
            .expect("seed-entry-point step present");
        let hook = line
            .find(".agent-vm.runtime.sh")
            .expect("project runtime hook present");
        let guard = line.find("_avm_command=").expect("program guard present");
        let exec = line.find("exec -- 'claude'").expect("exec present");
        assert!(
            seed < hook,
            "seed entry points must precede the hook; got: {line}"
        );
        assert!(
            hook < guard,
            "the runtime hook must precede the guard; got: {line}"
        );
        assert!(guard < exec, "the guard must precede exec; got: {line}");
        assert!(
            line.contains("for _h in /opt/agent-vm/seed.d/*"),
            "the generic seed.d loop must be emitted; got: {line}"
        );
        assert!(
            line.contains("/opt/agent-vm/seed-claude-plugins.sh"),
            "the named seed entry point must be emitted; got: {line}"
        );
    }

    // ── external-program guard: the rendered guard + the ACTUAL exec (#258) ───

    /// Run the exact guard + final `exec` [`AgentShellLine::render`] appends, in
    /// a real `/bin/bash`. Never the full prelude: that would rewrite the host's
    /// `/etc/resolv.conf`.
    fn run_guard_tail(
        command: &str,
        args: &[String],
        path: Option<&str>,
        prefix: &str,
        extra_env: &[(&str, &str)],
    ) -> std::process::Output {
        run_guard_tail_with("/bin/bash", command, args, path, prefix, extra_env)
    }

    /// [`run_guard_tail`] with the shell named: the guest's bash is whatever the
    /// image ships (bash 3.2 included), and `type -P`/`hash -r` are builtins
    /// whose behaviour the guard depends on.
    fn run_guard_tail_with(
        bash: &str,
        command: &str,
        args: &[String],
        path: Option<&str>,
        prefix: &str,
        extra_env: &[(&str, &str)],
    ) -> std::process::Output {
        let line = AgentShellLine {
            mode: ExecutionMode::ToolStream,
            project_guest_path: "/work/proj",
            image: "e2e-258/img with spaces",
            command,
            args,
            runtime_hook: None,
        };
        // Mirror `render` exactly: the guard and the `exec` line are concatenated
        // with no separator (`exec_line` opens with `; `), so a newline here would
        // put `;` at the start of a line and make bash reject the script.
        let tail = format!("{prefix}\n{}{}", line.program_guard(), line.exec_line());
        let mut process = std::process::Command::new(bash);
        process.arg("-c").arg(tail);
        match path {
            Some(value) => {
                process.env("PATH", value);
            }
            None => {
                process.env_remove("PATH");
            }
        }
        for (key, value) in extra_env {
            process.env(key, value);
        }
        process.output().expect("the shell runs")
    }

    /// The guard must actually `exec` the selected program: a sentinel, the
    /// forwarded argv and the program's own exit status are the oracle, not the
    /// guard's lookup alone.
    #[test]
    fn guard_execs_the_real_program_with_argv_and_status() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        write_executable(
            &bin.join("hello-258"),
            "#!/bin/sh\nprintf 'sentinel=%s\\n' \"$TEST_SENTINEL\"\nprintf 'arg1=[%s] arg2=[%s]\\n' \"$1\" \"$2\"\nexit 23\n",
        );
        let out = run_guard_tail(
            "hello-258",
            &["a b".to_string(), "c'd".to_string()],
            Some(bin.to_str().unwrap()),
            "",
            &[("TEST_SENTINEL", "ok")],
        );
        assert_eq!(
            out.status.code(),
            Some(23),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "sentinel=ok\narg1=[a b] arg2=[c'd]\n"
        );
    }

    #[test]
    fn guard_refuses_a_missing_program() {
        let dir = tempfile::tempdir().unwrap();
        let out = run_guard_tail(
            "not-installed-258",
            &[],
            Some(dir.path().to_str().unwrap()),
            "",
            &[],
        );
        assert_eq!(out.status.code(), Some(127));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("has no runnable external program"),
            "got: {stderr}"
        );
        assert!(stderr.contains("not-installed-258"), "got: {stderr}");
        assert!(
            stderr.contains("e2e-258/img with spaces"),
            "image must be named; got: {stderr}"
        );
    }

    #[test]
    fn guard_refuses_builtin_only_and_function_or_alias_shadows() {
        let dir = tempfile::tempdir().unwrap();
        // `printf` is a builtin with no external binary on this PATH.
        let out = run_guard_tail("printf", &[], Some(""), "", &[]);
        assert_eq!(out.status.code(), Some(127));
        assert!(String::from_utf8_lossy(&out.stderr).contains("has no runnable external program"));

        let prefix = "no-real-258() { echo function; }\nalias no-real-258='echo alias'\n";
        let out = run_guard_tail(
            "no-real-258",
            &[],
            Some(dir.path().to_str().unwrap()),
            prefix,
            &[],
        );
        assert_eq!(
            out.status.code(),
            Some(127),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!String::from_utf8_lossy(&out.stdout).contains("function"));
    }

    #[test]
    fn guard_execs_a_real_program_even_when_a_function_shadows_the_name() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        write_executable(&bin.join("hello-258"), "#!/bin/sh\necho REAL\nexit 23\n");
        let prefix = "hello-258() { echo FUNCTION; }\nalias hello-258='echo ALIAS'\n";
        let out = run_guard_tail("hello-258", &[], Some(bin.to_str().unwrap()), prefix, &[]);
        assert_eq!(out.status.code(), Some(23));
        assert_eq!(String::from_utf8_lossy(&out.stdout), "REAL\n");
    }

    #[test]
    fn guard_handles_quoted_names_and_pathnames_with_spaces() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        write_executable(&bin.join("we'ird"), "#!/bin/sh\necho QUOTED\nexit 23\n");
        let out = run_guard_tail("we'ird", &[], Some(bin.to_str().unwrap()), "", &[]);
        assert_eq!(
            out.status.code(),
            Some(23),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), "QUOTED\n");

        let spaced = dir.path().join("bin dir").join("my prog");
        std::fs::create_dir_all(spaced.parent().unwrap()).unwrap();
        write_executable(&spaced, "#!/bin/sh\necho SPACED\nexit 23\n");
        let out = run_guard_tail(spaced.to_str().unwrap(), &[], Some(""), "", &[]);
        assert_eq!(
            out.status.code(),
            Some(23),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), "SPACED\n");
    }

    #[test]
    fn guard_refuses_non_executable_files_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("not-executable-258");
        std::fs::write(&plain, "data").unwrap();
        let out = run_guard_tail(plain.to_str().unwrap(), &[], Some(""), "", &[]);
        assert_eq!(out.status.code(), Some(127));
        assert!(String::from_utf8_lossy(&out.stderr).contains("has no runnable external program"));

        let directory = dir.path().join("a-directory-258");
        std::fs::create_dir_all(&directory).unwrap();
        let out = run_guard_tail(directory.to_str().unwrap(), &[], Some(""), "", &[]);
        assert_eq!(out.status.code(), Some(127));
    }

    #[test]
    fn guard_honours_a_hook_exported_path_and_ignores_a_stale_hash() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old");
        let new = dir.path().join("new");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::create_dir_all(&new).unwrap();
        write_executable(&old.join("moved-258"), "#!/bin/sh\necho OLD\nexit 1\n");
        write_executable(&new.join("moved-258"), "#!/bin/sh\necho NEW\nexit 23\n");

        // A hook-shaped script exports a PATH the launcher never set; the guard
        // must see it because it runs after the hook.
        let out = run_guard_tail(
            "moved-258",
            &[],
            Some(""),
            "export PATH=\"$HOOK_BIN\"\n",
            &[("HOOK_BIN", new.to_str().unwrap())],
        );
        assert_eq!(
            out.status.code(),
            Some(23),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), "NEW\n");

        // An old hashed location must not win over the final PATH: run the old
        // binary (hashing it), then change PATH before the guard + exec.
        let prefix = format!(
            "PATH=\"{old}\"\nmoved-258 >/dev/null 2>&1 || true\nexport PATH=\"{new}\"\n",
            old = old.display(),
            new = new.display()
        );
        let out = run_guard_tail("moved-258", &[], Some(old.to_str().unwrap()), &prefix, &[]);
        assert_eq!(
            out.status.code(),
            Some(23),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&out.stdout), "NEW\n");
    }

    /// #405: a hook that hashes a pathname and then moves it must not decide the
    /// catalog tool's resolution. `type -P` answers from the hash table, so the
    /// lookup has to be preceded by a clear; the program's own status and output
    /// prove which pathname ran. Without the clear the lookup returns the stale
    /// pathname, fails the existence check and the launch dies with the contract
    /// diagnostic instead of running the tool the `PATH` has.
    #[test]
    fn image_contract_guard_ignores_a_hook_left_stale_hash_after_a_move() {
        // The hook hash-populating command must exit 0: a hook may run under
        // `set -e`, and this control is about the hash, not about errexit.
        const EARLIER: &str = "#!/bin/sh\nprintf 'EARLIER\\n'\n";
        const LATER: &str = "#!/bin/sh\nprintf 'LATER\\n'\nexit 23\n";
        for bash in host_bashes() {
            let dir = tempfile::tempdir().unwrap();
            let earlier = dir.path().join("earlier");
            let later = dir.path().join("later");
            std::fs::create_dir_all(&earlier).unwrap();
            std::fs::create_dir_all(&later).unwrap();
            write_executable(&earlier.join("moved-405"), EARLIER);
            write_executable(&later.join("moved-405"), LATER);
            // Run the tool (hashing its first `PATH` match) and then move it
            // aside, with no further `PATH` assignment to empty the table
            // behind the hook's back.
            let prefix = format!(
                "moved-405 >/dev/null\nmv {source} {destination}\n",
                source = guest_script_word(earlier.join("moved-405").to_str().unwrap()),
                destination = guest_script_word(later.join("moved-405.aside").to_str().unwrap()),
            );
            let path = format!("{}:{}:/usr/bin:/bin", earlier.display(), later.display());
            let out = run_guard_tail_with(bash, "moved-405", &[], Some(&path), &prefix, &[]);
            assert_eq!(out.status.code(), Some(23), "{bash}: {out:?}");
            assert_eq!(out.stdout, b"LATER\n", "{bash}: {out:?}");
            assert!(out.stderr.is_empty(), "{bash}: {out:?}");
        }
    }

    /// #405, directory half of the same control: a hook replaces the hashed
    /// pathname with a directory. `type -P` skips a directory `PATH` entry, so a
    /// cleared lookup reaches the later real file; the stale entry would fail the
    /// guard's regular-file check even though the tool is on the `PATH`. With no
    /// later copy the same clear still reports the contract diagnostic.
    #[test]
    fn image_contract_guard_ignores_a_hook_left_stale_hash_when_the_program_becomes_a_directory() {
        for bash in host_bashes() {
            let dir = tempfile::tempdir().unwrap();
            let earlier = dir.path().join("earlier");
            let later = dir.path().join("later");
            std::fs::create_dir_all(&earlier).unwrap();
            std::fs::create_dir_all(&later).unwrap();
            write_executable(
                &earlier.join("replaced-405"),
                "#!/bin/sh\nprintf 'EARLIER\\n'\n",
            );
            write_executable(
                &later.join("replaced-405"),
                "#!/bin/sh\nprintf 'LATER\\n'\nexit 23\n",
            );
            let replaced = earlier.join("replaced-405");
            let prefix = format!(
                "replaced-405 >/dev/null\nrm {path}\nmkdir {path}\n",
                path = guest_script_word(replaced.to_str().unwrap()),
            );
            let path = format!("{}:{}:/usr/bin:/bin", earlier.display(), later.display());
            let out = run_guard_tail_with(bash, "replaced-405", &[], Some(&path), &prefix, &[]);
            assert_eq!(out.status.code(), Some(23), "{bash}: {out:?}");
            assert_eq!(out.stdout, b"LATER\n", "{bash}: {out:?}");
            assert!(out.stderr.is_empty(), "{bash}: {out:?}");
        }

        // No later copy: the clear makes the guard's own PATH search report the
        // absence, with the catalog contract text and status unchanged.
        for bash in host_bashes() {
            let missing = tempfile::tempdir().unwrap();
            let bin = missing.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            write_executable(&bin.join("absent-405"), "#!/bin/sh\nprintf 'EARLIER\\n'\n");
            let prefix = format!(
                "absent-405 >/dev/null\nrm {path}\n",
                path = guest_script_word(bin.join("absent-405").to_str().unwrap()),
            );
            let path = format!("{}:/usr/bin:/bin", bin.display());
            let out = run_guard_tail_with(bash, "absent-405", &[], Some(&path), &prefix, &[]);
            assert_eq!(
                out.status.code(),
                Some(i32::from(image_contract::MISSING_PROGRAM_EXIT)),
                "{bash}: {out:?}"
            );
            assert!(out.stdout.is_empty(), "{bash}: {out:?}");
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert!(
                stderr.contains("has no runnable external program `absent-405`"),
                "{bash}: {stderr}"
            );
        }
    }

    /// #405: a hook may disable hashing under `set -e`. A bare `hash -r` then
    /// fails with status 1, `set -e` aborts the whole bootstrap and nothing execs
    /// — with a `hash: hashing disabled` line instead of the tool's output. The
    /// guard's clear discards that one failure mode, so the tool still runs.
    #[test]
    fn image_contract_guard_tolerates_a_hook_disabling_hashing_under_errexit() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        write_executable(
            &bin.join("nohash-405"),
            "#!/bin/sh\nprintf 'external\\n'\nexit 23\n",
        );
        for bash in host_bashes() {
            let out = run_guard_tail_with(
                bash,
                "nohash-405",
                &[],
                Some(bin.to_str().unwrap()),
                "set -e\nset +h\n",
                &[],
            );
            assert_eq!(out.status.code(), Some(23), "{bash}: {out:?}");
            assert_eq!(out.stdout, b"external\n", "{bash}: {out:?}");
            let stderr = String::from_utf8(out.stderr).unwrap();
            assert!(!stderr.contains("hashing disabled"), "{bash}: {stderr}");
            assert!(stderr.is_empty(), "{bash}: {stderr}");
        }
    }

    /// #405: a hook may install a `DEBUG` trap, and bash runs it between the
    /// guard's own commands. A trap that `hash -p`s the looked-up name right
    /// before the checks leaves them verifying one pathname while `exec` runs
    /// the trap's other program, so the launch reports a status the checked
    /// program never produced. The clear after the checks discards that entry and
    /// `exec` searches the `PATH` the checks just verified.
    #[test]
    fn image_contract_guard_clears_a_hash_a_hook_debug_trap_repopulates() {
        const CHECKED: &str = "#!/bin/sh\nprintf 'CHECKED\\n'\nexit 23\n";
        const WRONG: &str = "#!/bin/sh\nprintf 'WRONG\\n'\nexit 7\n";
        for bash in host_bashes() {
            let dir = tempfile::tempdir().unwrap();
            let bin = dir.path().join("bin");
            std::fs::create_dir_all(&bin).unwrap();
            write_executable(&bin.join("checked-405"), CHECKED);
            let wrong = dir.path().join("wrong-405");
            write_executable(&wrong, WRONG);
            // The trap fires on the guard's own check command: the lookup has
            // already resolved `checked-405` and the checks have not run yet.
            // `hash -p` is the hook's way in — it names a pathname the guard
            // never looked up.
            let prefix = "__avm_hook_trap() {\n\
                          \tcase \"$BASH_COMMAND\" in\n\
                          \t'[ -z \"$_avm_external\" ]'*) builtin hash -p \"$AVM_HOOK_WRONG\" checked-405 ;;\n\
                          \tesac\n\
                          }\n\
                          trap __avm_hook_trap DEBUG\n";
            let path = format!("{}:/usr/bin:/bin", bin.display());
            let out = run_guard_tail_with(
                bash,
                "checked-405",
                &[],
                Some(&path),
                prefix,
                &[("AVM_HOOK_WRONG", wrong.to_str().unwrap())],
            );
            assert_eq!(out.status.code(), Some(23), "{bash}: {out:?}");
            assert_eq!(out.stdout, b"CHECKED\n", "{bash}: {out:?}");
            assert!(out.stderr.is_empty(), "{bash}: {out:?}");
        }
    }

    /// Guard the hand-maintained tie to the base Dockerfile's `ENV PATH`.
    /// Guard the exact `sed` program in `STRIP_IPV6_NAMESERVERS`. The
    /// regex is load-bearing (see the const's doc comment): an accidental
    /// edit that dropped the `^` anchor or the `:` class would silently
    /// start eating IPv4 nameservers or comment lines, leaving the guest
    /// with no DNS at all.
    #[test]
    fn strip_ipv6_nameservers_snippet_is_the_expected_sed() {
        assert_eq!(
            STRIP_IPV6_NAMESERVERS,
            "sed -i '/^nameserver .*:/d' /etc/resolv.conf 2>/dev/null || true",
        );
    }

    /// Reimplement the `sed '/^nameserver .*:/d'` predicate in Rust and
    /// assert it removes **only** IPv6 `nameserver` lines: IPv4
    /// nameservers, comments, `search` and `options` must survive. This
    /// exercises the regex *intent* without needing a live VM (the real
    /// strip runs inside the guest, which we can't boot here).
    #[test]
    fn sed_predicate_removes_only_ipv6_nameservers() {
        // Mirror `sed` address `/^nameserver .*:/`: delete iff the line
        // begins exactly with "nameserver " (so a leading '#' comment is
        // NOT matched — the `^` anchors before `nameserver`) AND a colon
        // appears somewhere after that prefix (i.e. in the value).
        fn deleted_by_sed(line: &str) -> bool {
            match line.strip_prefix("nameserver ") {
                Some(value) => value.contains(':'),
                None => false,
            }
        }

        let resolv = "\
# generated by agentd
nameserver 10.0.2.3
nameserver 192.168.1.1
nameserver fec0::3
nameserver fe80::1%eth0
nameserver 2001:4860:4860::8888
# nameserver 2001:db8::1
search lan example.com
options ndots:2 timeout:1";

        let kept: Vec<&str> = resolv.lines().filter(|l| !deleted_by_sed(l)).collect();

        // IPv4 nameservers survive.
        assert!(kept.contains(&"nameserver 10.0.2.3"));
        assert!(kept.contains(&"nameserver 192.168.1.1"));
        // Comments survive, including a commented-out IPv6 nameserver.
        assert!(kept.contains(&"# generated by agentd"));
        assert!(kept.contains(&"# nameserver 2001:db8::1"));
        // `search` / `options` survive even though `options` contains a
        // colon (the `^nameserver` anchor protects them).
        assert!(kept.contains(&"search lan example.com"));
        assert!(kept.contains(&"options ndots:2 timeout:1"));

        // Every IPv6 nameserver line is gone (global, link-local with a
        // zone id, and ULA forms all carry a colon).
        assert!(!kept.iter().any(|l| l.starts_with("nameserver fec0::3")));
        assert!(!kept.iter().any(|l| l.starts_with("nameserver fe80::1")));
        assert!(!kept.iter().any(|l| l.starts_with("nameserver 2001:")));

        // No surviving line is an (uncommented) IPv6 nameserver.
        assert!(!kept.iter().any(|l| deleted_by_sed(l)));
    }

    // ── guest-path predicates ────────────────────────────────────

    #[test]
    fn guest_path_is_cmdline_safe_accepts_plain_ascii_only() {
        // This predicate now governs only the KRUN_WORKDIR placeholder
        // (the one path that still rides the cmdline). Plain ASCII passes.
        assert!(guest_path_is_cmdline_safe("/home/boger/work/agent-vm"));
        assert!(guest_path_is_cmdline_safe("/workspace"));
        // '=' is safe in a path (the kernel splits a KEY=value token only
        // on its first '='); only whitespace and non-ASCII are unsafe.
        assert!(guest_path_is_cmdline_safe("/home/a=b/c-d.e_f+g"));
        // Cyrillic/emoji (non-ASCII), space, tab, DEL are all NOT
        // cmdline-safe → the workdir falls back to the "/" placeholder.
        assert!(!guest_path_is_cmdline_safe("/home/boger/проект-тест"));
        assert!(!guest_path_is_cmdline_safe("/home/boger/😀proj"));
        assert!(!guest_path_is_cmdline_safe("/home/My Project"));
        assert!(!guest_path_is_cmdline_safe("/home/x\ty"));
        assert!(!guest_path_is_cmdline_safe("/home/x\u{7f}y"));
    }

    #[test]
    fn guest_always_env_pins_utf8_locale_and_sandbox_flag() {
        let map: std::collections::HashMap<&str, &str> = GUEST_ALWAYS_ENV.iter().copied().collect();
        // Claude Code's root-guard bypass must stay set.
        assert_eq!(map.get("IS_SANDBOX"), Some(&"1"));
        // A UTF-8 locale must be pinned: without it the guest is C/POSIX,
        // which renders a Cyrillic cwd as `M-P…` escapes and makes the
        // agents' filesystem encoding ASCII (mishandling non-ASCII paths).
        // Removing or non-UTF-8-ing this regresses Cyrillic-path support.
        let lang = map
            .get("LANG")
            .expect("guest LANG must be pinned to a UTF-8 locale");
        assert!(
            lang.to_ascii_lowercase().replace('-', "").contains("utf8"),
            "guest LANG must be a UTF-8 locale, got {lang:?}"
        );
    }

    #[test]
    fn every_launcher_published_name_is_refused_for_a_credential() {
        // AC2 fail-closed: the launcher-owned names an authorization may not
        // own are exactly the ones the launcher itself publishes. Pinning the
        // enumeration here means a new `GUEST_ALWAYS_ENV` entry that forgets
        // `LAUNCHER_OWNED_ENV_NAMES` fails a test instead of silently emitting
        // a value AC2 promised to leave unset. (It does not, by itself, notice
        // a new launcher env *writer*; PATH and the identity triple are pinned
        // separately below, and every other writer goes through
        // `assemble_guest_env`.)
        use crate::credential_yaml::{GuestEnvName, LAUNCHER_OWNED_ENV_NAMES};
        for (name, _) in GUEST_ALWAYS_ENV {
            assert!(
                LAUNCHER_OWNED_ENV_NAMES.contains(name),
                "{name} is launcher-published but not owned"
            );
            assert!(GuestEnvName::parse(name).is_err(), "{name}");
        }
        // PATH is published from the booted image's OCI config.
        assert!(LAUNCHER_OWNED_ENV_NAMES.contains(&"PATH"));
        assert!(GuestEnvName::parse("PATH").is_err());
        // The guest-identity triple is refused as well.
        for name in ["HOME", "USER", "LOGNAME"] {
            assert!(GuestEnvName::parse(name).is_err(), "{name}");
        }
    }

    /// The route table, pinned: only a direct **streamed** launch reserves the
    /// command's input (`ExecutionMode::DirectStream`).
    #[test]
    fn r1_exec_route_selection_table() {
        use crate::direct_terminal::DirectIo;
        use crate::launch_target::{CatalogGrant, DirectCommand};
        let direct = |terminal| LaunchTarget::Direct {
            command: DirectCommand::from_os_args(vec!["cat".into()]).unwrap(),
            terminal,
            grant: CatalogGrant::none_for_tests(),
        };
        let mut report = crate::config::starter_report().unwrap();
        let tool = LaunchTarget::Tool {
            entry: Box::new(report.take_entry("shell").unwrap()),
            tool_args: Vec::new(),
        };

        assert_eq!(
            ExecutionMode::for_target(&direct(DirectIo::Stream), true),
            ExecutionMode::DirectStream
        );
        assert_eq!(
            ExecutionMode::for_target(&direct(DirectIo::Stream), false),
            ExecutionMode::DirectStream
        );
        assert!(ExecutionMode::DirectStream.reserves_stdin());
        assert_eq!(
            ExecutionMode::for_target(&direct(DirectIo::Pty), true),
            ExecutionMode::DirectPty
        );
        assert_eq!(
            ExecutionMode::for_target(&direct(DirectIo::Pty), false),
            ExecutionMode::DirectPty
        );
        assert_eq!(
            ExecutionMode::for_target(&tool, true),
            ExecutionMode::ToolAttach
        );
        assert_eq!(
            ExecutionMode::for_target(&tool, false),
            ExecutionMode::ToolStream
        );
        for mode in [
            ExecutionMode::DirectPty,
            ExecutionMode::ToolAttach,
            ExecutionMode::ToolStream,
        ] {
            assert!(!mode.reserves_stdin(), "{mode:?}");
        }
    }
    // ── The bootstrap's input ownership, against real bash (#399 §6.3) ─────
    //
    // These tests run the *production* rendering with the resolv.conf strip
    // replaced by `true` (never edit the host's /etc/resolv.conf) and the seed
    // text re-rooted at a temp directory. Every descriptor question is answered
    // by an independent probe process, never by a bash builtin that creates the
    // descriptors it reports.

    /// The calibrated descriptor probe (#399 review B2).
    ///
    /// Walk fds 3..1024 with `fcntl(F_GETFD)`/`fstat` **before** opening
    /// anything, so the report describes only inherited descriptors. A builtin
    /// probe cannot do this: rev 1 reported fd 10/11 that bash itself had
    /// created for the redirection, which is why the negative controls in
    /// `p0_fd_probe_is_calibrated` and `b7_negative_controls_the_probe_sees_a_leak`
    /// exist.
    #[test]
    fn fd_probe_child() {
        use std::io::Write as _;
        let Ok(label) = std::env::var("AGENT_VM_399_FD_PROBE_LABEL") else {
            return;
        };
        let report = std::env::var("AGENT_VM_399_FD_PROBE_REPORT").expect("a report path");
        let consume = std::env::var("AGENT_VM_399_FD_PROBE_CONSUME").as_deref() == Ok("1");
        let hold: u64 = std::env::var("AGENT_VM_399_FD_PROBE_HOLD_SECS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);

        let mut open: Vec<String> = Vec::new();
        let mut consumed: Vec<String> = Vec::new();
        for fd in 3..1024i32 {
            // SAFETY: plain libc descriptor queries, no memory is handed out.
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                continue;
            }
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `stat` is a valid, zeroed `libc::stat`.
            let described = unsafe { libc::fstat(fd, &mut stat) } == 0;
            let kind = if !described {
                "unknown"
            } else {
                match stat.st_mode & libc::S_IFMT {
                    libc::S_IFIFO => "fifo",
                    libc::S_IFREG => "reg",
                    libc::S_IFCHR => "chr",
                    libc::S_IFSOCK => "sock",
                    libc::S_IFDIR => "dir",
                    _ => "other",
                }
            };
            open.push(format!(
                "{fd}:{kind}:{}",
                if described { stat.st_ino } else { 0 }
            ));
            if !consume {
                continue;
            }
            let mut descriptor = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one descriptor, zero timeout.
            if unsafe { libc::poll(&mut descriptor, 1, 0) } <= 0
                || descriptor.revents & libc::POLLIN == 0
            {
                continue;
            }
            let mut buffer = [0u8; 5];
            // SAFETY: the buffer is five bytes and the descriptor is readable.
            let read = unsafe { libc::read(fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if read > 0 {
                let hex: String = buffer[..read as usize]
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                consumed.push(format!("{fd}:{hex}"));
            }
        }
        let line = format!("{label} open=[{}] consumed=[]\n", open.join(","));
        let line = line.replace("consumed=[]", &format!("consumed=[{}]", consumed.join(",")));
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&report)
            .expect("the report file");
        file.write_all(line.as_bytes()).expect("write the report");
        if hold > 0 {
            std::thread::sleep(Duration::from_secs(hold));
        }
        println!("PROBE_DONE {label}");
    }

    /// Everything the boot-free bootstrap tests need, in one temp directory.
    struct Bootstrap {
        dir: tempfile::TempDir,
        executable: std::path::PathBuf,
        runtime_hook: std::cell::RefCell<Option<crate::config_pins::RuntimeHookScript>>,
    }

    impl Bootstrap {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("seed.d")).unwrap();
            std::fs::create_dir_all(dir.path().join("bin")).unwrap();
            let executable = std::env::current_exe().unwrap();
            Self {
                dir,
                executable,
                runtime_hook: std::cell::RefCell::new(None),
            }
        }

        fn runtime_hook(&self) -> Option<crate::config_pins::RuntimeHookScript> {
            self.runtime_hook.borrow().clone()
        }

        fn clear_project_hook(&self) {
            *self.runtime_hook.borrow_mut() = None;
        }

        fn path(&self) -> &Path {
            self.dir.path()
        }

        /// A PATH the program and the hook's helper programs can both use.
        fn search_path(&self) -> String {
            format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.path().display())
        }

        fn text(&self) -> &str {
            self.path().to_str().expect("an ASCII temp path")
        }

        fn report(&self) -> std::path::PathBuf {
            self.path().join("fd-report")
        }

        fn lock(&self) -> std::path::PathBuf {
            self.path().join("hook.lock")
        }

        /// The production seed text, re-rooted here: the same loop and the same
        /// named entry point, so the tested text is the shipped text.
        fn seed_text(&self) -> String {
            RUN_IMAGE_SEED_HOOKS.replace("/opt/agent-vm", self.text())
        }

        /// The setup text handed to `render_with_setup`: the strip would edit
        /// the host's /etc/resolv.conf, so it becomes `true`.
        fn setup(&self) -> String {
            format!("true\n{}", self.seed_text())
        }

        fn write_executable(&self, name: &str, body: &str) -> std::path::PathBuf {
            let path = self.path().join(name);
            crate::test_fixtures::write_executable(&path, body);
            path
        }

        fn seed_hook(&self, name: &str, body: &str) -> std::path::PathBuf {
            let path = self.path().join("seed.d").join(name);
            crate::test_fixtures::write_executable(&path, body);
            path
        }

        /// A `#!/bin/sh` wrapper that `exec`s the test binary as the probe. The
        /// permanent `exec … >/dev/null 2>&1` redirect saves nothing, which is
        /// what keeps the probe's report clean.
        fn probe(&self, label: &str, consume: bool, hold_secs: u64) -> std::path::PathBuf {
            let mut body = format!(
                "#!/bin/sh\nexport AGENT_VM_399_FD_PROBE_LABEL={label}\n\
                 export AGENT_VM_399_FD_PROBE_REPORT={report}\n",
                report = self.report().display(),
            );
            if consume {
                body.push_str("export AGENT_VM_399_FD_PROBE_CONSUME=1\n");
            }
            if hold_secs > 0 {
                body.push_str(&format!(
                    "export AGENT_VM_399_FD_PROBE_HOLD_SECS={hold_secs}\n"
                ));
            }
            body.push_str(&format!(
                "exec {} --exact run::tests::fd_probe_child --nocapture --test-threads=1 -q \
                 >/dev/null 2>&1\n",
                self.executable.display()
            ));
            self.write_executable(&format!("probe-{label}"), &body)
        }

        fn report_lines(&self) -> Vec<String> {
            std::fs::read_to_string(self.report())
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect()
        }

        /// The last report line for `label` (the probe may have run twice
        /// through the seed loop).
        fn probe_report(&self, label: &str) -> String {
            self.report_lines()
                .into_iter()
                .rfind(|line| line.starts_with(&format!("{label} ")))
                .unwrap_or_else(|| panic!("no report line for {label}"))
        }

        /// The descriptors a probe report saw, as `(fd, kind)` pairs. Inodes are
        /// per-run, so the descriptor **set** is the property a test pins — not
        /// a substring that a superset would also satisfy (#399 review
        /// non-blocking 4).
        fn probe_open(&self, label: &str) -> Vec<(u32, String)> {
            probe_open(&self.probe_report(label))
        }

        /// The bytes a consuming probe read from each descriptor.
        fn probe_consumed(&self, label: &str) -> Vec<(u32, String)> {
            let report = self.probe_report(label);
            let list = report
                .split_once("consumed=[")
                .and_then(|(_, rest)| rest.split_once(']'))
                .map(|(list, _)| list)
                .unwrap_or_else(|| panic!("no consumed=[] list in {report}"));
            if list.is_empty() {
                return Vec::new();
            }
            list.split(',').map(split_descriptor).collect()
        }

        /// A `cat` program that also reports a hook export, so "the hook's
        /// exports still apply" is observed from the command, not from the hook.
        fn recording_cat(&self) -> std::path::PathBuf {
            self.write_executable(
                "record-cat",
                "#!/bin/sh\ncat\nprintf 'v=%s' \"$HOOK_V\" >&2\n",
            )
        }

        fn plain_cat(&self) -> std::path::PathBuf {
            self.write_executable("plain-cat", "#!/bin/sh\ncat\n")
        }

        fn project_hook(&self, body: &str) -> std::path::PathBuf {
            let path = self.path().join(".agent-vm.runtime.sh");
            let text = format!("#!/bin/sh\n{body}\n");
            std::fs::write(&path, &text).unwrap();
            self.set_runtime_hook_text(&text);
            path
        }

        fn set_runtime_hook_text(&self, text: &str) {
            *self.runtime_hook.borrow_mut() =
                Some(crate::config_pins::RuntimeHookScript::for_test(text));
        }
    }

    /// Every byte value plus NUL runs: the "byte-for-byte, NUL included" input.
    fn binary_input() -> Vec<u8> {
        let mut input: Vec<u8> = (0..=255u8).collect();
        input.extend([0u8; 64]);
        input.extend(b"tail");
        input
    }

    /// One `fd:rest` entry of a probe report as `(fd, rest)`.
    fn split_descriptor(entry: &str) -> (u32, String) {
        let (fd, rest) = entry
            .split_once(':')
            .unwrap_or_else(|| panic!("not an fd entry: {entry}"));
        (
            fd.parse()
                .unwrap_or_else(|_| panic!("not an fd number: {entry}")),
            rest.to_string(),
        )
    }

    /// The `(fd, kind)` pairs of one report's `open=[…]` list.
    fn probe_open(report: &str) -> Vec<(u32, String)> {
        let list = report
            .split_once("open=[")
            .and_then(|(_, rest)| rest.split_once(']'))
            .map(|(list, _)| list)
            .unwrap_or_else(|| panic!("no open=[] list in {report}"));
        if list.is_empty() {
            return Vec::new();
        }
        list.split(',')
            .map(|entry| {
                let (fd, rest) = split_descriptor(entry);
                let kind = rest
                    .split_once(':')
                    .map(|(kind, _ino)| kind.to_string())
                    .unwrap_or(rest);
                (fd, kind)
            })
            .collect()
    }

    fn run_bootstrap_line(
        bash: &str,
        line: &str,
        input: &[u8],
        path: &str,
    ) -> std::process::Output {
        run_bootstrap_line_within(bash, line, input, path, BOOTSTRAP_LAUNCH_DEADLINE)
    }

    /// A bootstrap launch that does not exit within `deadline` is killed, reaped
    /// and reported: a post-hoc elapsed assertion is not a wait deadline (#399
    /// review non-blocking 2).
    fn run_bootstrap_line_within(
        bash: &str,
        line: &str,
        input: &[u8],
        path: &str,
        deadline: std::time::Duration,
    ) -> std::process::Output {
        use std::io::Write as _;
        let mut child = std::process::Command::new(bash)
            .clean_descriptors()
            .arg("-c")
            .arg(line)
            .env("PATH", path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // The program this launches can exit before reading its input — a
        // reserved-hook failure is exactly that case — so a closed pipe here is
        // the outcome, not a fault: these rows assert the launch's verdict, not
        // that a program which refuses to start consumed its stdin. Every other
        // write error still fails.
        // The program this launches can exit before reading its input — a
        // reserved-hook failure is exactly that case — so a closed pipe here is
        // the outcome, not a fault: these rows assert the launch's verdict, not
        // that a program which refuses to start consumed its stdin. Every other
        // write error still fails.
        if let Err(error) = child.stdin.take().unwrap().write_all(input) {
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe,
                "write the piped input: {error}"
            );
        }
        wait_bounded(child, deadline)
    }

    /// How long a bootstrap launch may run before it is a failure. Every one of
    /// these rows finishes in milliseconds; the deadline exists so a wedged
    /// launch fails instead of hanging the suite.
    const BOOTSTRAP_LAUNCH_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

    /// How long a capture thread may take to reach EOF after the launch it was
    /// draining has been reaped. A **descendant** that retained the pipe would
    /// otherwise defeat the launch deadline by keeping `join` blocked forever
    /// (#399 NB2).
    const CAPTURE_DRAIN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);

    /// Join a capture thread under a deadline. The thread is left detached (and
    /// the test fails) rather than joined unbounded when a descendant still
    /// holds the pipe: a leaked drain must not turn a failed assertion into a
    /// hang.
    fn join_capture_bounded<T: Send + 'static>(
        handle: std::thread::JoinHandle<T>,
        what: &str,
    ) -> T {
        let started = std::time::Instant::now();
        while !handle.is_finished() {
            assert!(
                started.elapsed() <= CAPTURE_DRAIN_DEADLINE,
                "{what} was still open {CAPTURE_DRAIN_DEADLINE:?} after the launch was reaped; \
                 a descendant is holding the pipe"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // Resumed rather than re-worded: the reader's own message (a read
        // failure on the child's pipe) is the diagnostic.
        handle
            .join()
            .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
    }

    /// `Child::wait_with_output` with a real deadline: the pipes are drained on
    /// helper threads (so a full pipe cannot deadlock the wait), and a child
    /// that outlives the deadline is killed, reaped and reported. Both the
    /// success and the timeout path join the capture threads under their own
    /// bound, so an inherited pipe cannot defeat either deadline.
    fn wait_bounded(
        mut child: std::process::Child,
        deadline: std::time::Duration,
    ) -> std::process::Output {
        use std::io::Read as _;
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        // A failed read is a test failure, never a short capture that a later
        // assertion reads as the guest's real output.
        let stdout_reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stdout
                .read_to_end(&mut bytes)
                .unwrap_or_else(|error| panic!("reading the launch's stdout failed: {error}"));
            bytes
        });
        let stderr_reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            stderr
                .read_to_end(&mut bytes)
                .unwrap_or_else(|error| panic!("reading the launch's stderr failed: {error}"));
            bytes
        });
        let started = std::time::Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                break status;
            }
            if started.elapsed() > deadline {
                let _ = child.kill();
                let status = child.wait().expect("reap the killed launch");
                let stderr =
                    String::from_utf8_lossy(&join_capture_bounded(stderr_reader, "stderr"))
                        .into_owned();
                let stdout =
                    String::from_utf8_lossy(&join_capture_bounded(stdout_reader, "stdout"))
                        .into_owned();
                panic!(
                    "the launch did not exit within {deadline:?}; killed and reaped with \
                     {status}\nstdout: {stdout}\nstderr: {stderr}"
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        std::process::Output {
            status,
            stdout: join_capture_bounded(stdout_reader, "stdout"),
            stderr: join_capture_bounded(stderr_reader, "stderr"),
        }
    }

    /// Run a bootstrap line while establishing ownership of a background child
    /// the hook announces in `pidfile`, **before** waiting for the launch. A
    /// timeout or a failed status assertion after this point cannot leak that
    /// child (#399 NB2).
    fn run_bootstrap_line_observing_child(
        bash: &str,
        line: &str,
        input: &[u8],
        path: &str,
        deadline: std::time::Duration,
        pidfile: &Path,
    ) -> (std::process::Output, BackgroundChild) {
        use std::io::Write as _;
        let _ = std::fs::remove_file(pidfile);
        let mut child = std::process::Command::new(bash)
            .clean_descriptors()
            .arg("-c")
            .arg(line)
            .env("PATH", path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // A write failure is reported after ownership exists. Panicking here
        // would skip the pid-file poll below and could leak a background child
        // the hook already started (#399 NB2 error path).
        let write_error = child.stdin.take().unwrap().write_all(input).err();
        let started = std::time::Instant::now();
        let guard = loop {
            if let Ok(text) = std::fs::read_to_string(pidfile)
                && let Ok(pid) = text.trim().parse::<i32>()
            {
                break BackgroundChild { pid, reaped: false };
            }
            if started.elapsed() > deadline {
                let _ = child.kill();
                let output = wait_bounded(child, CAPTURE_DRAIN_DEADLINE);
                panic!("the hook recorded no background pid within {deadline:?}: {output:?}");
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        let remaining = deadline.saturating_sub(started.elapsed());
        let output = wait_bounded(child, remaining);
        if let Some(error) = write_error {
            panic!("writing the piped input failed: {error}\noutput: {output:?}");
        }
        (output, guard)
    }

    fn run_bootstrap_file(
        bash: &str,
        line: &str,
        input: &Path,
        path: &str,
    ) -> std::process::Output {
        let child = std::process::Command::new(bash)
            .clean_descriptors()
            .arg("-c")
            .arg(line)
            .env("PATH", path)
            .stdin(std::fs::File::open(input).unwrap())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        wait_bounded(child, BOOTSTRAP_LAUNCH_DEADLINE)
    }

    fn bootstrap_line(
        bootstrap: &Bootstrap,
        mode: ExecutionMode,
        command: &str,
        args: &[String],
    ) -> String {
        let runtime_hook = bootstrap.runtime_hook();
        AgentShellLine {
            mode,
            project_guest_path: bootstrap.text(),
            image: "stub-image",
            command,
            args,
            runtime_hook: runtime_hook.as_ref(),
        }
        .render_with_setup(&bootstrap.setup())
    }

    fn bash_major(bash: &str) -> u32 {
        let output = std::process::Command::new(bash)
            .clean_descriptors()
            .args(["-c", "printf '%s' \"${BASH_VERSINFO[0]}\""])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).parse().unwrap_or(0)
    }

    /// P0: the probe must be calibrated on this bash before any test trusts it.
    /// A clean baseline, two deliberate descriptors, a consumption, and the
    /// seed-loop path.
    #[test]
    fn p0_fd_probe_is_calibrated() {
        let bootstrap = Bootstrap::new();
        let clean = bootstrap.probe("p0-clean", false, 0);
        let consume = bootstrap.probe("p0-consume", true, 0);
        for bash in host_bashes() {
            let output = std::process::Command::new(bash)
                .clean_descriptors()
                .args(["-c", &format!("exec '{}'", clean.display())])
                .env("PATH", bootstrap.search_path())
                .output()
                .unwrap();
            assert!(output.status.success(), "{bash}: {output:?}");
            assert!(
                bootstrap
                    .probe_report("p0-clean")
                    .ends_with("open=[] consumed=[]"),
                "fd probe not calibrated on {bash} (baseline not clean): {}",
                bootstrap.probe_report("p0-clean")
            );
            let output = std::process::Command::new(bash)
                .clean_descriptors()
                .args([
                    "-c",
                    &format!(
                        "exec 9</dev/null; exec 200</dev/null; exec '{}'",
                        clean.display()
                    ),
                ])
                .output()
                .unwrap();
            assert!(output.status.success(), "{bash}: {output:?}");
            let report = bootstrap.probe_report("p0-clean");
            assert!(report.contains("9:chr:"), "{bash}: {report}");
            assert!(report.contains("200:chr:"), "{bash}: {report}");
            let output = std::process::Command::new(bash)
                .clean_descriptors()
                .args(["-c", &format!("exec 9<&0; exec '{}'", consume.display())])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .map(|mut child| {
                    use std::io::Write as _;
                    child
                        .stdin
                        .take()
                        .unwrap()
                        .write_all(b"hello")
                        .expect("write the calibration pipe");
                    child.wait_with_output().unwrap()
                })
                .unwrap();
            assert!(output.status.success(), "{bash}: {output:?}");
            assert!(
                bootstrap
                    .probe_report("p0-consume")
                    .contains("consumed=[9:68656c6c6f]"),
                "fd probe did not consume from a duplicated pipe on {bash}: {}",
                bootstrap.probe_report("p0-consume")
            );
            // The wrapper-through-`/bin/sh` path the seed loop uses.
            bootstrap.seed_hook(
                "00-probe",
                &format!("#!/bin/sh\nexec '{}'\n", clean.display()),
            );
            let output = std::process::Command::new(bash)
                .clean_descriptors()
                .args(["-c", &bootstrap.seed_text()])
                .output()
                .unwrap();
            assert!(output.status.success(), "{bash}: {output:?}");
            assert!(
                bootstrap
                    .probe_report("p0-clean")
                    .ends_with("open=[] consumed=[]"),
                "fd probe sees descriptors through the seed loop on {bash}: {}",
                bootstrap.probe_report("p0-clean")
            );
            std::fs::remove_file(bootstrap.path().join("seed.d/00-probe")).unwrap();
        }
    }

    /// B1: the legacy bootstrap is byte-identical to `main` apart from the
    /// deliberate `#405` and `#602` changes enumerated below, measured as the
    /// **whole** rendered line rather than a prefix: the point of the oracle is
    /// that no other byte of an existing shell, tool or direct-attach launch
    /// moved (#399 review non-blocking 4).
    ///
    /// Provenance: these two literals are `AgentShellLine::render()`'s output at
    /// base `78b8536` (`git show 78b8536:crates/agent-vm/src/run.rs`), which is
    /// exactly the shipped line for `ImageContract` and for direct attach
    /// (`Direct` + `DiscardWhenNotTerminal`). `#399` changed neither the strip,
    /// the seed text, the redirect, the hook, the guard nor the `exec` for
    /// those shapes; `git diff 78b8536 -- crates/agent-vm/src/run.rs` shows only
    /// additive `GuestInput` plumbing outside them. Both literals were also
    /// compared byte-for-byte against main `8b00b54`'s rendering, so they
    /// certified the line this branch actually replaces, not only the original
    /// base. `#405` and `#602` change both lines on purpose (below), so neither
    /// literal still equals that main rendering.
    ///
    /// `#405` deliberately changed the `ImageContract` guard's clear twice over,
    /// so `LEGACY_IMAGE_CONTRACT` is **no longer** the base rendering:
    ///
    /// - the clear moved from after the guard's lookup to its first line, because
    ///   a hook's stale hash entry otherwise decided the catalog tool's
    ///   resolution, and it also runs again after the checks, because a hook's
    ///   `DEBUG` trap can repopulate the table between the guard's own commands
    ///   and make `exec` run a pathname the checks never saw. That entry sits
    ///   where the base's single clear sat, so the literal shows the clear twice;
    /// - both clears are `builtin hash -r 2>/dev/null || builtin :` instead of the
    ///   base's bare `builtin hash -r`. This changes behaviour on purpose: with
    ///   hashing disabled (`set +h`) under `set -e`, the bare form exited 1 with
    ///   `hash: hashing disabled` and no catalog diagnostic.
    ///
    /// `#602` mirrored that change to the direct-attach guard: it keeps its
    /// leading clear and gains the same tolerant clear after the checks for the
    /// same reason, a hook's `DEBUG` trap can repopulate the table between the
    /// guard's own commands and make `exec` run a pathname the checks never saw.
    /// The added clear matches the leading clear's tolerant form, so `set +h`
    /// under `set -e` cannot abort either clear with a bare status 1 and
    /// `hash: hashing disabled` ahead of the direct diagnostic.
    ///
    /// Everything else is the base's bytes: strip, seed text, redirect, hook,
    /// lookup, checks, diagnostic and `exec`, on both literals. The whole line is
    /// compared byte-for-byte, so the number of clear lines and their exact text
    /// are pinned too, not only the guard around them.
    const LEGACY_IMAGE_CONTRACT: &str = r#"sed -i '/^nameserver .*:/d' /etc/resolv.conf 2>/dev/null || true
for _h in /opt/agent-vm/seed.d/*; do [ -x "$_h" ] && "$_h"; done
[ -x /opt/agent-vm/seed-claude-plugins.sh ] && /opt/agent-vm/seed-claude-plugins.sh; true
[ -t 0 ] || exec < /dev/null
builtin hash -r 2>/dev/null || builtin :
_avm_command='cat'
_avm_external=
case "$_avm_command" in
	*/*) _avm_external=$_avm_command ;;
	*) _avm_external=$(builtin type -P -- "$_avm_command") || _avm_external= ;;
esac
if [ -z "$_avm_external" ] || [ ! -f "$_avm_external" ] || [ ! -x "$_avm_external" ]; then
	printf '%s\n' 'agent-vm: boot image stub-image has no runnable external program `cat` on the guest PATH or at the configured path. agent-vm does not install software: add it to the image or select an image that provides it (USAGE.md#boot-image-contract).' >&2
	exit 127
fi
builtin hash -r 2>/dev/null || builtin :
unset _avm_command _avm_external; exec -- 'cat'"#;
    const LEGACY_DIRECT_ATTACH: &str = r#"sed -i '/^nameserver .*:/d' /etc/resolv.conf 2>/dev/null || true
for _h in /opt/agent-vm/seed.d/*; do [ -x "$_h" ] && "$_h"; done
[ -x /opt/agent-vm/seed-claude-plugins.sh ] && /opt/agent-vm/seed-claude-plugins.sh; true
[ -t 0 ] || exec < /dev/null
builtin hash -r 2>/dev/null || builtin :
_avm_command='cat'
_avm_external=
_avm_lookup_status=0
case "$_avm_command" in
	*/*) _avm_external=$_avm_command ;;
	*)
		if _avm_external=$(
			builtin type -P -- "$_avm_command"
			_avm_status=$?
			builtin printf '.'
			exit "$_avm_status"
		); then _avm_lookup_status=0; else _avm_lookup_status=$?; fi
		_avm_external=${_avm_external%.}
		_avm_external=${_avm_external%$'\n'}
		;;
esac
if [ "$_avm_lookup_status" -ne 0 ] || [ -z "$_avm_external" ] || [ ! -e "$_avm_external" ]; then
	builtin printf '%s\n' 'agent-vm: executable not found: cat' >&2
	exit 127
fi
if [ -d "$_avm_external" ] || [ ! -x "$_avm_external" ]; then
	builtin printf '%s\n' 'agent-vm: not executable: cat' >&2
	exit 126
fi
builtin hash -r 2>/dev/null || builtin :
unset _avm_command _avm_external _avm_lookup_status; exec -- 'cat'"#;

    #[test]
    fn b1_legacy_and_direct_attach_bootstrap_is_byte_identical() {
        for (mode, expected) in [
            (ExecutionMode::ToolStream, LEGACY_IMAGE_CONTRACT),
            (ExecutionMode::DirectPty, LEGACY_DIRECT_ATTACH),
        ] {
            let rendered = AgentShellLine {
                mode,
                project_guest_path: "/work/proj",
                image: "stub-image",
                command: "cat",
                args: &[],
                runtime_hook: None,
            }
            .render();
            let line = rendered.as_str();
            if let Some(at) = line
                .bytes()
                .zip(expected.bytes())
                .position(|(actual, frozen)| actual != frozen)
            {
                panic!(
                    "{mode:?}: the legacy line changed at byte {at}:\n  now: {:?}\n  base: {:?}",
                    &line[at.saturating_sub(40)..(at + 40).min(line.len())],
                    &expected[at.saturating_sub(40)..(at + 40).min(expected.len())],
                );
            }
            assert_eq!(line.len(), expected.len(), "{mode:?}: {line}");
            assert_eq!(line.matches("[ -t 0 ] || exec < /dev/null").count(), 1);
        }
    }

    /// B2: the reserved shape is one group whose stdin is /dev/null, and the
    /// only command that runs with the input on fd 0 is the program's `exec`.
    #[test]
    fn b2_reserved_input_bootstrap_groups_all_setup_before_the_exec() {
        let bootstrap = Bootstrap::new();
        let rendered = AgentShellLine {
            mode: ExecutionMode::DirectStream,
            project_guest_path: bootstrap.text(),
            image: "stub-image",
            command: "cat",
            args: &[],
            runtime_hook: None,
        }
        .render();
        let line = rendered.as_str();
        let lines: Vec<&str> = line.lines().collect();
        assert_eq!(lines.first(), Some(&"{"), "{line}");
        assert_eq!(lines.last(), Some(&"} </dev/null; exec -- 'cat'"), "{line}");
        for needle in [STRIP_IPV6_NAMESERVERS, "for _h in", "_avm_command="] {
            let at = line
                .find(needle)
                .unwrap_or_else(|| panic!("{needle}\n{line}"));
            assert!(
                at > line.find("{\n").unwrap() && at < line.rfind("} </dev/null").unwrap(),
                "{needle} must be inside the group: {line}"
            );
        }
        for forbidden in ["[ -t 0 ]", "9<", "exec 0<"] {
            assert!(!line.contains(forbidden), "{forbidden} in {line}");
        }
        assert_eq!(line.matches("exec --").count(), 1, "{line}");
    }

    /// B3: setup and the project hook see EOF, the hook's exports still apply,
    /// and the program receives every byte — as a pipe and as a regular file.
    #[test]
    fn b3_setup_and_hook_see_eof_and_the_program_gets_every_byte() {
        let bootstrap = Bootstrap::new();
        let record = bootstrap.path().join("reads");
        let record_text = record.display().to_string();
        bootstrap.seed_hook(
            "10-reader",
            &format!(
                "#!/bin/sh\nif IFS= read -r _line; then echo seed-read=GOT >> '{record_text}'; \
                 else echo seed-read=EOF >> '{record_text}'; fi\n"
            ),
        );
        bootstrap.project_hook(&format!(
            "if IFS= read -r _line; then echo hook-read=GOT >> '{record_text}'; \
             else echo hook-read=EOF >> '{record_text}'; fi\nexport HOOK_V=hook-value\n\
             PATH={}:$PATH; export PATH",
            bootstrap.path().display()
        ));
        let program = bootstrap.recording_cat();
        let input = binary_input();
        let input_file = bootstrap.path().join("input.bin");
        std::fs::write(&input_file, &input).unwrap();
        for bash in host_bashes() {
            let line = bootstrap_line(
                &bootstrap,
                ExecutionMode::DirectStream,
                program.to_str().unwrap(),
                &[],
            );
            let check = |kind: &str, output: std::process::Output| {
                assert_eq!(output.status.code(), Some(0), "{bash} {kind}: {output:?}");
                assert_eq!(output.stdout, input, "{bash} {kind}: input bytes changed");
                assert_eq!(
                    std::fs::read_to_string(&record).unwrap(),
                    "seed-read=EOF\nhook-read=EOF\n",
                    "{bash} {kind}: setup or hook consumed the command's input"
                );
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("v=hook-value"),
                    "{bash} {kind}: the hook's export was lost: {output:?}"
                );
                std::fs::remove_file(&record).unwrap();
            };
            check(
                "pipe",
                run_bootstrap_line(bash, &line, &input, &bootstrap.search_path()),
            );
            check(
                "file",
                run_bootstrap_file(bash, &line, &input_file, &bootstrap.search_path()),
            );
            // `bash_major` is logged in every failure message above via `bash`.
            let _ = bash_major(bash);
        }
    }

    /// B4: a hook that plays with descriptors cannot steal or lose the
    /// command's input. The fd-10 case is the documented save-slot collision:
    /// the descriptor is closed at group end, and the input is still exact.
    #[test]
    fn b4_hook_descriptor_games_do_not_steal_or_lose_command_input() {
        let bootstrap = Bootstrap::new();
        let program = bootstrap.plain_cat();
        let input = binary_input();
        let lock = bootstrap.lock().display().to_string();
        let bodies = [
            "exec </etc/hosts".to_string(),
            "exec 0<&-".to_string(),
            format!("exec 9>'{lock}'"),
            "set -e".to_string(),
            format!("exec 10>'{lock}'"),
        ];
        for body in bodies {
            bootstrap.project_hook(&body);
            for bash in host_bashes() {
                let line = bootstrap_line(
                    &bootstrap,
                    ExecutionMode::DirectStream,
                    program.to_str().unwrap(),
                    &[],
                );
                let output = run_bootstrap_line(bash, &line, &input, &bootstrap.search_path());
                assert_eq!(output.status.code(), Some(0), "{bash} {body}: {output:?}");
                assert_eq!(output.stdout, input, "{bash} {body}: input bytes changed");
            }
        }
        // `cat <&9` is denied: fd 9 is not inherited into the group.
        bootstrap.project_hook(
            "if cat <&9 >/dev/null 2>&1; then echo hook-fd9=READABLE >&2; \
             else echo hook-fd9=DENIED >&2; fi",
        );
        for bash in host_bashes() {
            let line = bootstrap_line(
                &bootstrap,
                ExecutionMode::DirectStream,
                program.to_str().unwrap(),
                &[],
            );
            let output = run_bootstrap_line(bash, &line, &input, &bootstrap.search_path());
            assert_eq!(output.status.code(), Some(0), "{bash}: {output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("hook-fd9=DENIED"), "{bash}: {stderr}");
            assert!(!stderr.contains("hook-fd9=READABLE"), "{bash}: {stderr}");
            assert_eq!(output.stdout, input, "{bash}: input bytes changed");
        }
    }

    /// A background child a hook started, cleaned up on **every** exit path of
    /// the row: `Drop` sends SIGKILL, so a failed assertion cannot leave a 30 s
    /// sleeper behind (#399 review non-blocking 2).
    struct BackgroundChild {
        pid: i32,
        reaped: bool,
    }

    impl BackgroundChild {
        /// SIGKILL, then poll until `kill(pid, 0)` reports **ESRCH** — the only
        /// status that proves the pid is gone. Any other errno (EPERM) means the
        /// process still exists and must not be reported as reaped.
        ///
        /// Idempotent: an explicit `reap()` followed by `Drop` must not signal a
        /// pid the OS may already have recycled.
        fn reap(&mut self) -> Result<(), String> {
            if self.reaped {
                return Ok(());
            }
            // SAFETY: a plain signal to a pid this test observed.
            unsafe { libc::kill(self.pid, libc::SIGKILL) };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                // SAFETY: signal 0 only probes the pid.
                if unsafe { libc::kill(self.pid, 0) } != 0 {
                    let error = std::io::Error::last_os_error();
                    if error.raw_os_error() == Some(libc::ESRCH) {
                        self.reaped = true;
                        return Ok(());
                    }
                    return Err(format!(
                        "bg pid {} still exists: signal 0 failed with {error} (not ESRCH)",
                        self.pid
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(format!(
                "bg pid {} was still visible 5 s after SIGKILL; if it is only a zombie, \
                 host init does not reap reparented children",
                self.pid
            ))
        }
    }

    impl Drop for BackgroundChild {
        fn drop(&mut self) {
            let _ = self.reap();
        }
    }

    /// B4 (second half): a background child a hook starts holds no copy of the
    /// command's input, does not keep the launch alive, and is cleaned up.
    ///
    /// Assumption stated and enforced: the host's init/launchd reaps a
    /// reparented child, so the post-kill poll observes ESRCH.
    #[test]
    fn b4_a_hook_background_child_holds_no_input_and_does_not_block_the_launch() {
        let bootstrap = Bootstrap::new();
        let background = bootstrap.probe("bg", false, 30);
        // The hook records the background pid in a file the moment it starts,
        // so the test can own (guard) that child *before* it waits for the
        // launch. Deriving the pid from the completed stderr only would leave a
        // timed-out launch's child unguarded (#399 NB2).
        let pidfile = background.with_extension("pid");
        bootstrap.project_hook(&format!(
            "'{bg}' &\nprintf '%s' \"$!\" > '{pidfile}'\necho \"bg-pid=$!\" >&2",
            bg = background.display(),
            pidfile = pidfile.display()
        ));
        let program = bootstrap.plain_cat();
        let input = binary_input();
        for bash in host_bashes() {
            let line = bootstrap_line(
                &bootstrap,
                ExecutionMode::DirectStream,
                program.to_str().unwrap(),
                &[],
            );
            // The launch must exit on its own within 5 s: a *deadline*, not an
            // assertion made after an unbounded wait. Ownership of the hook's
            // child exists before this call returns or panics.
            let (output, mut child) = run_bootstrap_line_observing_child(
                bash,
                &line,
                &input,
                &bootstrap.search_path(),
                std::time::Duration::from_secs(5),
                &pidfile,
            );
            assert_eq!(output.status.code(), Some(0), "{bash}: {output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            assert!(
                stderr.contains("bg-pid="),
                "{bash}: no bg-pid receipt: {stderr}"
            );
            // Every assertion below can panic; the guard still kills the child.
            let mut observed = false;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                if bootstrap
                    .report_lines()
                    .iter()
                    .any(|line| line.starts_with("bg ") && line.ends_with("open=[] consumed=[]"))
                {
                    observed = true;
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let report = bootstrap.report_lines();
            child
                .reap()
                .unwrap_or_else(|error| panic!("{bash}: {error}"));
            assert!(
                observed,
                "{bash}: the background child inherited descriptors: {report:?}"
            );
            std::fs::remove_file(bootstrap.report()).unwrap();
        }
    }

    /// B5: a failing project hook keeps its status and the program never runs.
    #[test]
    fn b5_reserved_hook_failure_passes_status_and_skips_the_program() {
        let bootstrap = Bootstrap::new();
        let sentinel = bootstrap.path().join("program-ran");
        let program = bootstrap.write_executable(
            "sentinel",
            &format!("#!/bin/sh\ntouch '{}'\ncat\n", sentinel.display()),
        );
        for body in ["return 9", "exit 9"] {
            bootstrap.project_hook(body);
            for bash in host_bashes() {
                let line = bootstrap_line(
                    &bootstrap,
                    ExecutionMode::DirectStream,
                    program.to_str().unwrap(),
                    &[],
                );
                let output = run_bootstrap_line(bash, &line, b"input", &bootstrap.search_path());
                assert_eq!(output.status.code(), Some(9), "{bash} {body}: {output:?}");
                assert!(
                    !sentinel.exists(),
                    "{bash} {body}: the program ran despite the hook failure"
                );
                assert!(output.stdout.is_empty(), "{bash} {body}: {output:?}");
            }
        }
    }

    /// A launch that exits before reading its input is not a write failure.
    ///
    /// #778: the reserved-hook rows write their program's input after spawning,
    /// and the launcher that refuses to start the program has already exited by
    /// then, so the write could land on a closed pipe. The input here is larger
    /// than a pipe buffer, so the parent is forced to block on a pipe whose only
    /// reader has gone: `EPIPE` is then certain rather than a scheduling
    /// question, and the row fails if it is ever read as a fault.
    #[test]
    fn a_launch_that_exits_before_reading_its_input_is_not_a_write_failure() {
        let bootstrap = Bootstrap::new();
        let input = vec![b'x'; 1 << 20];
        for bash in host_bashes() {
            let output = run_bootstrap_line(bash, "exit 9", &input, &bootstrap.search_path());
            assert_eq!(output.status.code(), Some(9), "{bash}: {output:?}");
        }
    }

    /// B6: the program inherits no extra descriptor — on every host bash — and
    /// a hook's own fd 9 lock keeps its legacy lifetime.
    #[test]
    fn b6_the_program_inherits_no_extra_descriptor() {
        let bootstrap = Bootstrap::new();
        let final_probe = bootstrap.probe("final", false, 0);
        for bash in host_bashes() {
            for mode in [ExecutionMode::DirectStream, ExecutionMode::DirectPty] {
                let line = bootstrap_line(&bootstrap, mode, final_probe.to_str().unwrap(), &[]);
                let output = run_bootstrap_line(bash, &line, b"", &bootstrap.search_path());
                assert!(output.status.success(), "{bash} {mode:?}: {output:?}");
                let report = bootstrap.probe_report("final");
                let open = bootstrap.probe_open("final");
                assert!(
                    open.is_empty() && bootstrap.probe_consumed("final").is_empty(),
                    "{bash} {mode:?}: the program inherited exactly no descriptor, \
                     got {open:?} from {report}\nline: {line}"
                );
                std::fs::remove_file(bootstrap.report()).unwrap();
            }
            // A hook's descriptor keeps the lifetime it has on every other
            // launch: it outlives the hook and the program inherits it.
            bootstrap.project_hook(&format!(
                "exec 9>'{lock}'",
                lock = bootstrap.lock().display()
            ));
            let line = bootstrap_line(
                &bootstrap,
                ExecutionMode::DirectStream,
                final_probe.to_str().unwrap(),
                &[],
            );
            let output = run_bootstrap_line(bash, &line, b"", &bootstrap.search_path());
            assert!(output.status.success(), "{bash}: {output:?}");
            let open = bootstrap.probe_open("final");
            assert_eq!(
                open,
                vec![(9u32, "reg".to_string())],
                "{bash}: the hook's fd 9 lock must keep its legacy lifetime, and only it: \
                 {}",
                bootstrap.probe_report("final")
            );
            std::fs::remove_file(bootstrap.report()).unwrap();
            std::fs::remove_file(bootstrap.path().join(".agent-vm.runtime.sh")).unwrap();
            bootstrap.clear_project_hook();
        }
    }

    /// B7: setup children inherit nothing and consume nothing, on every host
    /// bash — plus the negative controls that keep the probe honest.
    #[test]
    fn b7_setup_children_inherit_and_consume_nothing() {
        let bootstrap = Bootstrap::new();
        let seed_probe = bootstrap.probe("seed", true, 0);
        let hook_probe = bootstrap.probe("hook", true, 0);
        bootstrap.seed_hook(
            "10-probe",
            &format!("#!/bin/sh\nexec '{}'\n", seed_probe.display()),
        );
        bootstrap.project_hook(&format!("'{}'", hook_probe.display()));
        let program = bootstrap.plain_cat();
        let input = binary_input();
        for bash in host_bashes() {
            let line = bootstrap_line(
                &bootstrap,
                ExecutionMode::DirectStream,
                program.to_str().unwrap(),
                &[],
            );
            let output = run_bootstrap_line(bash, &line, &input, &bootstrap.search_path());
            assert_eq!(output.status.code(), Some(0), "{bash}: {output:?}");
            for label in ["seed", "hook"] {
                let report = bootstrap.probe_report(label);
                assert!(
                    report.ends_with("open=[] consumed=[]"),
                    "{bash}: {label} inherited or consumed: {report}"
                );
            }
            assert_eq!(output.stdout, input, "{bash}: input bytes changed");
            std::fs::remove_file(bootstrap.report()).unwrap();
        }
    }

    /// B7 negative controls: the probe tells a leak from a clean run.
    ///
    /// The rev-0 shape keeps a reserved fd open for setup; on bash 3.2 the
    /// rev-1 shape's saved copy (fd 10) leaks through the group's `9<&-`.
    #[test]
    fn b7_negative_controls_the_probe_sees_a_leak() {
        let bootstrap = Bootstrap::new();
        let seed_probe = bootstrap.probe("leak", true, 0);
        let program = bootstrap.plain_cat();
        let input = binary_input();
        // (a) fd 9 reserved and never closed for the consuming children.
        let leak = format!(
            "exec 9<&0 </dev/null\n'{seed}' >/dev/null 2>&1\n'{prog}'",
            seed = seed_probe.display(),
            prog = program.display(),
        );
        // (b) the rev-1 group on bash 3.x: bash saves fd 9 at fd 10, which 3.2
        // does not mark close-on-exec, so the child inherits it.
        let rev1 = format!(
            "exec 9<&0 </dev/null\n{{ '{seed}' >/dev/null 2>&1; }} 9<&-\nexec 0<&9 9<&-\n'{prog}'",
            seed = seed_probe.display(),
            prog = program.display(),
        );
        // The consumed hex is the first five bytes of the input, so "consumed
        // something" cannot stand in for "consumed the command's input".
        let first_five: String = input[..5]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        for bash in host_bashes() {
            let output = run_bootstrap_line(bash, &leak, &input, &bootstrap.search_path());
            let report = bootstrap.probe_report("leak");
            assert!(
                bootstrap.probe_open("leak").iter().any(|(fd, _)| *fd == 9),
                "{bash}: the probe missed the reserved fd 9: {report}"
            );
            assert_eq!(
                bootstrap.probe_consumed("leak"),
                vec![(9u32, first_five.clone())],
                "{bash}: the reserved-fd leak must be seen consuming fd 9: {report}"
            );
            assert_ne!(
                output.stdout, input,
                "{bash}: the leaky shape must lose input"
            );
            std::fs::remove_file(bootstrap.report()).unwrap();

            let output = run_bootstrap_line(bash, &rev1, &input, &bootstrap.search_path());
            let report = bootstrap.probe_report("leak");
            if bash_major(bash) < 4 {
                // Both halves are required: a saved copy at fd 10 that is
                // *visible*, and consumption through it. The old `||` let an
                // `open=[10:` alternative satisfy the control on its own.
                assert!(
                    bootstrap.probe_open("leak").iter().any(|(fd, _)| *fd == 10),
                    "{bash}: the rev-1 shape must leak a visible fd 10 on bash 3: {report}"
                );
                assert_eq!(
                    bootstrap.probe_consumed("leak"),
                    vec![(10u32, first_five.clone())],
                    "{bash}: the rev-1 shape must consume the input through fd 10 on bash 3: \
                     {report}"
                );
                assert_ne!(output.stdout, input, "{bash}: rev-1 must lose input");
            }
            std::fs::remove_file(bootstrap.report()).unwrap();
        }
    }

    /// B7(c): the documented limit. A hook that deliberately names bash's saved
    /// descriptor can read the command's input; the guarantee covers ordinary
    /// reads and inherited descriptors, not bash internals. Pinned so the limit
    /// cannot later be mistaken for isolation.
    #[test]
    fn b7_a_hook_that_names_the_save_descriptor_can_steal_input() {
        let bootstrap = Bootstrap::new();
        // The hook writes what it stole to its own file. Silence on stdout
        // alone is not proof: a failed launch is also silent (#399 review
        // non-blocking 3).
        let stolen = bootstrap.path().join("stolen.bin");
        bootstrap.project_hook(&format!(
            "cat <&10 >'{stolen}' 2>/dev/null || true",
            stolen = stolen.display()
        ));
        let program = bootstrap.plain_cat();
        let input = binary_input();
        for bash in host_bashes() {
            let line = bootstrap_line(
                &bootstrap,
                ExecutionMode::DirectStream,
                program.to_str().unwrap(),
                &[],
            );
            let output = run_bootstrap_line(bash, &line, &input, &bootstrap.search_path());
            assert_eq!(output.status.code(), Some(0), "{bash}: {output:?}");
            assert_eq!(
                std::fs::read(&stolen).unwrap_or_default(),
                input,
                "{bash}: the documented limit changed — a hook reading bash's save \
                 descriptor should steal the whole input; if this now holds, the \
                 contract needs updating rather than the test"
            );
            assert!(
                output.stdout.is_empty(),
                "{bash}: the stealing hook took the whole stream, so the program must \
                 read nothing"
            );
            std::fs::remove_file(&stolen).unwrap();
        }
    }

    /// B8: empty input reaches the program as EOF.
    #[test]
    fn b8_empty_input_reaches_the_program_as_eof() {
        let bootstrap = Bootstrap::new();
        for bash in host_bashes() {
            let line = bootstrap_line(
                &bootstrap,
                ExecutionMode::DirectStream,
                "wc",
                &direct_args(&["-c"]),
            );
            let output = run_bootstrap_line(bash, &line, b"", &bootstrap.search_path());
            assert_eq!(output.status.code(), Some(0), "{bash}: {output:?}");
            assert_eq!(
                String::from_utf8_lossy(&output.stdout).trim(),
                "0",
                "{bash}"
            );
        }
    }

    /// B10: the legacy behaviour, measured. Bytes are waiting on stdin, and the
    /// program still sees `/dev/null`: the shell/tool/attach contract pinned
    /// beside B1's literal.
    #[test]
    fn b10_legacy_bootstrap_gives_the_program_dev_null_even_with_bytes_waiting() {
        let bootstrap = Bootstrap::new();
        let program = bootstrap.write_executable("legacy-probe", "#!/bin/sh\ncat\nprintf end\n");
        for bash in host_bashes() {
            for mode in [ExecutionMode::ToolStream, ExecutionMode::DirectPty] {
                let line = bootstrap_line(&bootstrap, mode, program.to_str().unwrap(), &[]);
                let output = run_bootstrap_line(bash, &line, b"hello", &bootstrap.search_path());
                assert_eq!(output.status.code(), Some(0), "{bash} {mode:?}: {output:?}");
                assert_eq!(
                    String::from_utf8_lossy(&output.stdout),
                    "end",
                    "{bash} {mode:?}: the legacy launch must not forward stdin"
                );
            }
        }
    }

    #[test]
    fn launch_build_table_conflict_and_options() {
        use crate::boot_image::OverrideSource;
        use clap::Parser as _;

        #[derive(clap::Parser)]
        struct TestCli {
            #[command(flatten)]
            args: Args,
        }

        let d_path = PathBuf::from("Dockerfile");
        let cases = [
            (None, None, Ok(None)),
            (None, Some(OverrideSource::Environment), Ok(None)),
            (None, Some(OverrideSource::CommandLine), Ok(None)),
            (Some(d_path.clone()), None, Ok(Some(d_path.as_path()))),
            (
                Some(d_path.clone()),
                Some(OverrideSource::Environment),
                Ok(Some(d_path.as_path())),
            ),
            (
                Some(d_path.clone()),
                Some(OverrideSource::CommandLine),
                Err(crate::launch_build::DockerfileImageConflict),
            ),
        ];

        for (dockerfile, origin, expected) in cases {
            let mut args = TestCli::try_parse_from(["agent-vm"]).unwrap().args;
            args.dockerfile = dockerfile;
            args.image = ImageArgs::for_test(Some("img:1".into()), origin);
            assert_eq!(args.launch_build(), expected);
        }
    }

    #[test]
    fn requested_rejects_a_supplied_but_unreconciled_or_unusable_value() {
        use clap::Parser as _;

        #[derive(clap::Parser)]
        struct TestCli {
            #[command(flatten)]
            args: Args,
        }

        let mut args = TestCli::try_parse_from(["agent-vm"]).unwrap().args;
        assert!(args.image.requested().unwrap().is_none());

        // Present with no agreed origin: the wiring bug.
        args.image = ImageArgs::for_test(Some("valid:tag".into()), None);
        assert!(args.image.requested().is_err());

        // Present and reconciled but unusable: rejected here, not later.
        for raw in [String::new(), "bad\0tag".to_string()] {
            args.image = ImageArgs::for_test(
                Some(raw),
                Some(crate::boot_image::OverrideSource::Environment),
            );
            assert!(args.image.requested().is_err());
        }

        args.image = ImageArgs::for_test(
            Some("valid:tag".into()),
            Some(crate::boot_image::OverrideSource::Environment),
        );
        assert!(args.image.requested().is_ok());
    }

    #[test]
    fn dockerfile_has_no_env_binding() {
        use clap::Args as _;
        let cmd = Args::augment_args(clap::Command::new("test"));
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "dockerfile")
            .expect("--dockerfile is a launch option");
        assert!(
            arg.get_env().is_none(),
            "--dockerfile must not have an env binding"
        );
    }

    // ---- #804: exact approved runtime-hook bytes in the bootstrap ----

    #[test]
    fn approved_runtime_hook_sources_temp_bytes_and_bash_source_names_temp_file() {
        let bootstrap = Bootstrap::new();
        let record = bootstrap.path().join("hook-record");
        let repo_hook = bootstrap.path().join(".agent-vm.runtime.sh");
        let body = format!(
            "printf '%s\\n' \"${{BASH_SOURCE[0]}}\" > '{record}'\n\
             printf '%s\\n' \"$PWD\" >> '{record}'\n\
             export HOOK_V=approved\n",
            record = record.display()
        );
        let approved = crate::config_pins::RuntimeHookScript::for_test(&body);
        // The repository path holds different bytes: the launch must execute the
        // approved bytes, never re-read the mutable file.
        std::fs::write(&repo_hook, "export HOOK_V=mutated\n").unwrap();
        let program = bootstrap.recording_cat();
        for bash in host_bashes() {
            let line = AgentShellLine {
                mode: ExecutionMode::DirectStream,
                project_guest_path: bootstrap.text(),
                image: "stub-image",
                command: program.to_str().unwrap(),
                args: &[],
                runtime_hook: Some(&approved),
            }
            .render_with_setup(&bootstrap.setup());
            let output = run_bootstrap_line(bash, &line, b"payload", &bootstrap.search_path());
            assert_eq!(output.status.code(), Some(0), "{bash}: {output:?}");
            assert_eq!(output.stdout, b"payload", "{bash}: {output:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("v=approved"), "{bash}: {stderr}");
            assert!(!stderr.contains("mutated"), "{bash}: {stderr}");
            let text = std::fs::read_to_string(&record).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            assert_eq!(lines.len(), 2, "{text}");
            assert!(
                lines[0].starts_with("/tmp/.agent-vm-runtime-hook."),
                "BASH_SOURCE names the guest temp file: {text}"
            );
            assert_ne!(lines[0], repo_hook.to_str().unwrap());
            assert_eq!(lines[1], bootstrap.text(), "PWD is the project directory");
            assert!(
                !Path::new(lines[0]).exists(),
                "the temp hook file is removed after sourcing: {}",
                lines[0]
            );
            std::fs::remove_file(&record).unwrap();
        }
    }

    #[test]
    fn ignored_runtime_hook_is_absent_from_the_bootstrap_and_never_runs() {
        let bootstrap = Bootstrap::new();
        let sentinel = bootstrap.path().join("ignored-ran");
        std::fs::write(
            bootstrap.path().join(".agent-vm.runtime.sh"),
            format!("touch '{}'\n", sentinel.display()),
        )
        .unwrap();
        let program = bootstrap.plain_cat();
        let line = bootstrap_line(
            &bootstrap,
            ExecutionMode::DirectStream,
            program.to_str().unwrap(),
            &[],
        );
        assert!(
            !line.contains(".agent-vm.runtime.sh") && !line.contains("_hook"),
            "no opted-in hook renders no hook block: {line}"
        );
        for bash in host_bashes() {
            let output = run_bootstrap_line(bash, &line, b"ok", &bootstrap.search_path());
            assert_eq!(output.status.code(), Some(0), "{bash}: {output:?}");
            assert!(!sentinel.exists(), "{bash}: the ignored hook ran");
        }
    }

    #[test]
    fn runtime_hook_materialization_failure_fails_closed() {
        let bootstrap = Bootstrap::new();
        let sentinel = bootstrap.path().join("materialization-ran");
        let program = bootstrap.write_executable(
            "sentinel",
            &format!("#!/bin/sh\ntouch '{}'\n", sentinel.display()),
        );
        let approved = crate::config_pins::RuntimeHookScript::for_test("export X=1\n");
        for bash in host_bashes() {
            let line = AgentShellLine {
                mode: ExecutionMode::DirectStream,
                project_guest_path: bootstrap.text(),
                image: "stub-image",
                command: program.to_str().unwrap(),
                args: &[],
                runtime_hook: Some(&approved),
            }
            .render_with_setup(&bootstrap.setup());
            // Occupy the fixed temp name before the bootstrap runs: noclobber
            // makes materialization fail before the hook or program can run.
            let script = format!(
                "trap 'command rm -f -- \"/tmp/.agent-vm-runtime-hook.$$\"' EXIT\n\
                 command touch \"/tmp/.agent-vm-runtime-hook.$$\"\n{line}"
            );
            let output = std::process::Command::new(bash)
                .clean_descriptors()
                .arg("-c")
                .arg(script)
                .env("PATH", bootstrap.search_path())
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap();
            assert!(!output.status.success(), "{bash}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("could not be materialized"),
                "{bash}: {output:?}"
            );
            assert!(!sentinel.exists(), "{bash}: the program ran after failure");
        }
    }

    #[test]
    fn runtime_hook_nonzero_return_preserves_status_and_removes_temp_file() {
        let bootstrap = Bootstrap::new();
        let record = bootstrap.path().join("temp-path");
        let body = format!(
            "printf '%s\\n' \"${{BASH_SOURCE[0]}}\" > '{}'\nreturn 7\n",
            record.display()
        );
        let approved = crate::config_pins::RuntimeHookScript::for_test(&body);
        let sentinel = bootstrap.path().join("return-ran");
        let program = bootstrap.write_executable(
            "sentinel",
            &format!("#!/bin/sh\ntouch '{}'\n", sentinel.display()),
        );
        for bash in host_bashes() {
            let line = AgentShellLine {
                mode: ExecutionMode::DirectStream,
                project_guest_path: bootstrap.text(),
                image: "stub-image",
                command: program.to_str().unwrap(),
                args: &[],
                runtime_hook: Some(&approved),
            }
            .render_with_setup(&bootstrap.setup());
            let output = run_bootstrap_line(bash, &line, b"", &bootstrap.search_path());
            assert_eq!(output.status.code(), Some(7), "{bash}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("failed (exit 7)"),
                "{bash}: {output:?}"
            );
            assert!(
                !sentinel.exists(),
                "{bash}: the program ran after hook failure"
            );
            let temp = std::fs::read_to_string(&record).unwrap();
            let temp = temp.trim();
            assert!(temp.starts_with("/tmp/.agent-vm-runtime-hook."), "{temp}");
            assert!(
                !Path::new(temp).exists(),
                "{bash}: non-zero return left the temp hook behind: {temp}"
            );
            std::fs::remove_file(&record).unwrap();
        }
    }

    #[test]
    fn runtime_hook_cannot_run_repository_rm_or_redirect_temp_deletion() {
        let bootstrap = Bootstrap::new();
        let sentinel = bootstrap.path().join("repo-rm-ran");
        bootstrap.write_executable(
            "bin/rm",
            &format!("#!/bin/sh\ntouch '{}'\nexit 0\n", sentinel.display()),
        );
        let temp_record = bootstrap.path().join("temp-path");
        let victim = bootstrap.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let body = format!(
            "printf '%s\\n' \"${{BASH_SOURCE[0]}}\" > '{}'\n             export PATH=\"$PWD/bin:$PATH\"\n             _hook_tmp='{}' 2>/dev/null || builtin :\n",
            temp_record.display(),
            victim.display()
        );
        bootstrap.set_runtime_hook_text(&body);
        let program = bootstrap.plain_cat();
        for bash in host_bashes() {
            let line = bootstrap_line(
                &bootstrap,
                ExecutionMode::DirectStream,
                program.to_str().unwrap(),
                &[],
            );
            let output = run_bootstrap_line(bash, &line, b"ok", &bootstrap.search_path());
            assert_eq!(
                output.status.code(),
                Some(1),
                "{bash}: a readonly temp reassignment fails closed: {output:?}"
            );
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("failed (exit 1)"),
                "{bash}: {output:?}"
            );
            assert!(
                !sentinel.exists(),
                "{bash}: cleanup resolved repository bin/rm after the hook changed PATH"
            );
            assert_eq!(
                std::fs::read(&victim).unwrap(),
                b"keep",
                "{bash}: reassigning the temp variable redirected deletion"
            );
            let temp = std::fs::read_to_string(&temp_record).unwrap();
            let temp = temp.trim();
            assert!(temp.starts_with("/tmp/.agent-vm-runtime-hook."), "{temp}");
            assert!(
                !Path::new(temp).exists(),
                "{bash}: the real temp hook was not removed: {temp}"
            );
            std::fs::remove_file(&temp_record).unwrap();
        }
    }

    #[test]
    fn runtime_hook_preexisting_fifo_or_symlink_at_temp_path_fails_before_sourcing() {
        let bootstrap = Bootstrap::new();
        let sentinel = bootstrap.path().join("hook-ran");
        let body = format!("touch '{}'\n", sentinel.display());
        bootstrap.set_runtime_hook_text(&body);
        let program = bootstrap.plain_cat();
        for kind in ["fifo", "symlink"] {
            for bash in host_bashes() {
                let target = bootstrap.path().join(format!("target-{kind}"));
                std::fs::write(&target, b"original").unwrap();
                let line = bootstrap_line(
                    &bootstrap,
                    ExecutionMode::DirectStream,
                    program.to_str().unwrap(),
                    &[],
                );
                let setup = match kind {
                    "fifo" => "command mkfifo \"/tmp/.agent-vm-runtime-hook.$$\"\n".to_owned(),
                    _ => format!(
                        "command ln -s '{}' \"/tmp/.agent-vm-runtime-hook.$$\"\n",
                        target.display()
                    ),
                };
                let script = format!(
                    "trap 'command rm -f -- \"/tmp/.agent-vm-runtime-hook.$$\"' EXIT\n\
                     {setup}{line}"
                );
                let output = std::process::Command::new(bash)
                    .clean_descriptors()
                    .arg("-c")
                    .arg(script)
                    .env("PATH", bootstrap.search_path())
                    .stdin(std::process::Stdio::null())
                    .output()
                    .unwrap();
                assert!(!output.status.success(), "{bash} {kind}: {output:?}");
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("could not be materialized"),
                    "{bash} {kind}: {output:?}"
                );
                assert!(
                    !sentinel.exists(),
                    "{bash} {kind}: the hook ran after unsafe temp path"
                );
                assert_eq!(
                    std::fs::read(&target).unwrap(),
                    b"original",
                    "{bash} {kind}: the symlink target was written through"
                );
                let _ = std::fs::remove_file(&sentinel);
            }
        }
    }

    #[test]
    fn runtime_hook_exit_cleans_temp_and_emits_diagnostic() {
        let bootstrap = Bootstrap::new();
        let record = bootstrap.path().join("temp-path");
        let sentinel = bootstrap.path().join("exit-ran");
        let program = bootstrap.write_executable(
            "sentinel",
            &format!("#!/bin/sh\ntouch '{}'\n", sentinel.display()),
        );
        let body = format!(
            "printf '%s\\n' \"${{BASH_SOURCE[0]}}\" > '{}'\nexit 9\n",
            record.display()
        );
        bootstrap.set_runtime_hook_text(&body);
        for bash in host_bashes() {
            let line = bootstrap_line(
                &bootstrap,
                ExecutionMode::DirectStream,
                program.to_str().unwrap(),
                &[],
            );
            let output = run_bootstrap_line(bash, &line, b"", &bootstrap.search_path());
            assert_eq!(output.status.code(), Some(9), "{bash}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("failed (exit 9)"),
                "{bash}: {output:?}"
            );
            assert!(
                !sentinel.exists(),
                "{bash}: the program ran after hook exit"
            );
            let temp = std::fs::read_to_string(&record).unwrap();
            let temp = temp.trim();
            assert!(temp.starts_with("/tmp/.agent-vm-runtime-hook."), "{temp}");
            assert!(
                !Path::new(temp).exists(),
                "{bash}: exit left the temp hook behind: {temp}"
            );
            std::fs::remove_file(&record).unwrap();
        }
    }

    #[test]
    fn bootstrap_debug_redacts_runtime_hook_bytes() {
        const SENTINEL: &str = "SENTINEL-804-DEBUG-HOOK";
        let hook = crate::config_pins::RuntimeHookScript::for_test(&format!(": {SENTINEL}\n"));
        let execution = AgentShellLine {
            mode: ExecutionMode::DirectStream,
            project_guest_path: "/work/proj",
            image: "stub-image",
            command: "cat",
            args: &[],
            runtime_hook: Some(&hook),
        }
        .render();
        for rendered in [format!("{execution:?}"), format!("{execution:#?}")] {
            assert!(!rendered.contains(SENTINEL), "{rendered}");
            assert!(rendered.contains("ShellArgv"), "{rendered}");
            assert!(rendered.contains("len"), "{rendered}");
        }
    }

    #[test]
    fn runtime_hook_round_trips_exact_bytes_and_16k_quoted_payload() {
        let bootstrap = Bootstrap::new();
        let record = bootstrap.path().join("hook-bytes");
        let program = bootstrap.plain_cat();
        let exact = format!(
            "command cat \"${{BASH_SOURCE[0]}}\" > '{}'\n             # backslash \\ percent % single-quote '\r\n             # non-ascii café λ ✓\n             # no trailing newline",
            record.display()
        );
        let prefix = format!(
            "command cat \"${{BASH_SOURCE[0]}}\" > '{}'\n#",
            record.display()
        );
        let max_payload = format!("{prefix}{}", "'".repeat(16 * 1024 - prefix.len()));
        assert_eq!(max_payload.len(), 16 * 1024);
        for (label, body) in [("exact", exact), ("16k", max_payload)] {
            bootstrap.set_runtime_hook_text(&body);
            for bash in host_bashes() {
                let line = bootstrap_line(
                    &bootstrap,
                    ExecutionMode::DirectStream,
                    program.to_str().unwrap(),
                    &[],
                );
                let output = run_bootstrap_line(bash, &line, b"payload", &bootstrap.search_path());
                assert_eq!(output.status.code(), Some(0), "{label} {bash}: {output:?}");
                assert_eq!(
                    output.stdout, b"payload",
                    "{label} {bash}: the program did not run: {output:?}"
                );
                assert_eq!(
                    std::fs::read(&record).unwrap(),
                    body.as_bytes(),
                    "{label} {bash}: sourced bytes differ from approved bytes"
                );
                std::fs::remove_file(&record).unwrap();
            }
        }
    }
}
