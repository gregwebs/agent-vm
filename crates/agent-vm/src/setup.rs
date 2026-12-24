//! `agent-vm setup` — acquire the selected OCI image and verify it under
//! microsandbox.
//!
//! Standard-image releases belong to the independent agent-vm-images repo. Setup
//! acquires the selected reference natively (no VM, no Docker) and then verifies
//! the tools it declares by booting **one** throwaway `agent-vm-setup-verify`
//! sandbox. `--no-verify` stops after acquisition, so setup is boot-free in that
//! mode but never generally.
//!
//! # Acquisition is OCI-only
//!
//! A local rootfs directory or disk image is a supported *launch* target
//! (`agent-vm --image PATH <tool>`), but not an acquisition target: setup has
//! nothing to fetch and cannot verify a host path under microsandbox's registry
//! policy. A CLI/env local target therefore fails with fixed advice to use a
//! local launch. Config-file images are already OCI-only.
//!
//! Local source builds and cache-only image imports are separate root
//! workflows; setup intentionally acquires the selected registry image.
//!
//! # Which image it verifies
//!
//! Setup verifies *the boot image this configuration would select*
//! ([`crate::boot_plan::for_setup`], the same selection a launch makes):
//! `--image` / `AGENT_VM_IMAGE_TAG`, else the project config's `dockerfile` or
//! `image`, else an `allow = true` source's `image` (the default user config
//! among them), else this project's or the host's default record, else the
//! initial recommendation. The one exception is
//! the project config's `dockerfile` (ADR-0087): setup builds its approved bytes
//! and verifies the result, because that is the image a launch here boots. Setup
//! never prompts and writes no pin state, so a pending Dockerfile pin refuses
//! rather than asking. Any other selection never builds an image and never
//! invokes Docker; a missing program in the verified image is the image's
//! owner's to fix, not a build to run.
//!
//! # What "verify" means
//!
//! Verification probes exactly the tools the configuration *declares*
//! ([`LaunchCatalog::declarations`]). The synthesized `shell` fallback is a
//! launch affordance, not a declaration, so it is not verified; a command the
//! configuration does not name is never checked, and neither is anything when
//! the configuration cannot be built — that run boots the image, warns, and then
//! fails with the config error rather than reporting success.
//!
//! Every declared tool is required, identically on the default boot image and
//! on any image the user selected (`--image`, `AGENT_VM_IMAGE_TAG`, or a config
//! `image`): the configuration says which commands must work, so a missing or
//! broken one always fails the run. Verification runs each target's `command`
//! directly with `--version` (`sandbox.exec`, argv — never a shell string),
//! because a config `command` is not validated beyond non-empty/NUL-free and
//! must never be concatenated into a script. `--version` is the gate: a non-zero
//! exit is fatal, so a
//! present-but-broken binary fails instead of slipping through an exists-check.
//! The diagnostic then classifies *why* the command failed by probing how the
//! `command` appears on the guest — a guest `PATH` search for a bare name, a
//! direct test for a pathname — distinguishing three cases: no entry found on
//! the guest `PATH` (for a bare name) or at the configured path (for a
//! pathname), present but not a runnable executable (a non-executable file or a
//! directory), and present but `--version` failed.
//! Only the probe's literal token establishes absence; an unclassifiable probe
//! is reported as unproven, never as missing. (`command -v` is not used, because
//! a PATH search need not report a non-executable file.) A
//! presence/executability-only mode — no `--version` probe — may be offered
//! later as an alternative; it is deliberately not implemented here.
//! `--no-verify` skips the whole step for an image the user knows is fine.

use anyhow::{Context, Result, bail};
use clap::Args as ClapArgs;
use microsandbox::{ExecOutput, MicrosandboxError, Sandbox};

use crate::boot_image;
use crate::config::{self, ConfigState, LaunchCatalog};
use crate::image_acquire::{OciTarget, OciTargetError};
use crate::image_pin::{PreparedSelection, prepare_selected};
use crate::project::ProjectDir;

/// The fixed refusal for a setup target that is a local rootfs or disk path.
/// Names no value: the rejected text is user input.
const LOCAL_TARGET_REASON: &str = "`agent-vm setup` acquires and verifies OCI image references only; \
     a local rootfs or disk image is a launch target, not an acquisition target — use \
     agent-vm --image PATH <tool> to launch it";

/// The fixed refusal for a target that is not a usable OCI reference at all.
/// Never suggests a local launch: the user typed a malformed reference.
const INVALID_TARGET_REASON: &str = "`agent-vm setup` needs a valid OCI image reference to acquire \
     and verify, e.g. ghcr.io/owner/name:tag or repo@sha256:…";

/// Render this command's value-free refusal for a rejected target.
fn target_error(error: OciTargetError) -> anyhow::Error {
    match error {
        OciTargetError::LocalPath => anyhow::anyhow!(LOCAL_TARGET_REASON),
        OciTargetError::InvalidReference => anyhow::anyhow!(INVALID_TARGET_REASON),
    }
}

#[derive(ClapArgs)]
pub struct Args {
    /// Skip the post-pull verification sandbox.
    #[arg(long)]
    no_verify: bool,

    /// The boot image to verify. Defaults to the image this configuration
    /// would boot. See "Selecting the boot image" in USAGE.md.
    #[command(flatten)]
    pub(crate) image: boot_image::ImageArgs,
}

/// One in-guest command `setup` proves works. A newtype rather than a bare
/// pair: the verb names and the binary they run are both strings and would be
/// swappable at the call site.
#[derive(Debug)]
struct VerifyTarget {
    /// Every catalog verb sharing this command, in catalog order — a shared
    /// binary (`shell` and a user's `mysh` both `bash`) is verified once but
    /// reported against all its verbs.
    tools: Vec<String>,
    command: String,
}

/// The catalog tools `setup` verifies, in catalog order, deduped by `command`.
/// The scope is the *declared* entries ([`LaunchCatalog::declarations`]) — the
/// synthesized `shell` fallback is a launch affordance, not a declaration, so
/// an undeclared shipped command is never a target and every returned target is
/// required. `as_slice` (fallback included) stays the verb list for
/// `cli`/`doctor`.
fn verification_targets(catalog: &LaunchCatalog) -> Vec<VerifyTarget> {
    let mut targets: Vec<VerifyTarget> = Vec::new();
    for entry in catalog.declarations() {
        let tool = entry.tool();
        match targets
            .iter_mut()
            .find(|target| target.command == tool.command())
        {
            Some(existing) => {
                // The extra verb is still listed so the diagnostic names every
                // tool that shares the missing binary.
                existing.tools.push(tool.name().to_string());
            }
            None => targets.push(VerifyTarget {
                tools: vec![tool.name().to_string()],
                command: tool.command().to_string(),
            }),
        }
    }
    targets
}

pub async fn run(
    args: Args,
    config: ConfigState,
    plan: crate::boot_plan::RuntimePlan,
    project: &ProjectDir,
) -> Result<()> {
    // setup also reaches connect_and_migrate (via Sandbox::builder/build and
    // Sandbox::remove), so it can hit the same forward-migrated-DB crash as
    // the boot path. See src/msb_preflight.rs and issue #30.
    crate::msb_preflight::ensure_db_not_ahead().await?;

    // A configuration that could not be *loaded* leaves the configured tiers
    // unknown, so the preflight's default-tier selection is provisional and
    // establishes nothing (R3); say what that selection came from. A catalog
    // fold failure still carries readable tiers, so its selection is unchanged
    // — but equally provisional: R3 names a catalog fold failure, not just an
    // unreadable TOML, so it withholds establishment too.
    if !config.images_read() {
        println!(
            "==> Falling back to --image/AGENT_VM_IMAGE_TAG or the default boot image: \
             the configured image settings could not be read"
        );
    }
    // Resolve the verification targets *before* pulling, so a broken config
    // still pulls and boots the image — setup's recovery path must not be
    // blocked by a config typo. A catalog that could not be built leaves nothing
    // to verify: no tool was read, so no command is probed (#750).
    let (targets, failed) = match config.catalog() {
        Ok(catalog) => (verification_targets(catalog), false),
        Err(error) => {
            println!(
                "==> WARNING: tool configuration could not be read: {error:#}; \
                 run `agent-vm doctor`"
            );
            println!("==> Skipping tool verification: no tool configuration was read");
            (Vec::new(), true)
        }
    };

    // The image was decided in `main`'s preflight (`boot_plan::for_setup`), so
    // nothing here re-selects, re-checks a pin or reopens the Dockerfile.
    let boot = plan.boot().clone();
    let label = boot.label();

    let prepared = match plan.build() {
        // The project config's approved Dockerfile: built here, from the
        // admitted staging route, and verified like any other image. The
        // preflight already decided its consent against the store, so this is
        // the same approval a launch would use.
        Some(build) => {
            println!("{}", build.notice());
            let built = build.build(plan.runtime(), &label).await?;
            crate::image_pin::prepare_unpinned(&built, &label).await?
        }
        None => {
            let image = boot.reference().as_str().to_string();
            // Documented OCI-only setup policy, checked *before* the native
            // acquisition so a rejected local target causes no registry request,
            // sandbox, marker or adoption. Setup may already have created runtime
            // state by now; only `image pull` promises pre-prologue rejection.
            OciTarget::parse(&image).map_err(target_error)?;
            println!(
                "==> Acquiring {} into the microsandbox image cache",
                label.text()
            );
            // The one ordinary preparation, shared with a launch: an existing
            // approval is consumed as its approved child, an absent one acquires
            // cache-first and commits the first pin before anything is created.
            // The returned value holds the shared publication barrier across the
            // acquisition and, when verification is requested, across the SDK's
            // verify create.
            prepare_selected(&boot, project).await?
        }
    };

    if !args.no_verify {
        verify_image(&boot, &targets, prepared).await?;
    } else {
        // `--no-verify` is boot-free: nothing consumes the cache after the
        // preparation, so the barrier is released here.
        drop(prepared);
    }

    finish_run(config, failed, &label)
}

/// The terminal half of [`run`] after image preparation and verification: the
/// boot image is established either way, so a configuration failure is reported
/// in its own words (and `ready` is not claimed); otherwise `ready` is printed.
/// Split out so tests exercise the recovery return without booting a sandbox.
fn finish_run(
    config: ConfigState,
    config_failed: bool,
    label: &boot_image::ImageLabel,
) -> Result<()> {
    if config_failed {
        // The original owned load or catalog-fold error, not a rendered copy:
        // main's formatter keeps causes and downcastable marker types.
        let error = config
            .into_failure()
            .expect("a reported configuration failure is owned by the state");
        return Err(error);
    }
    println!("==> {} ready", label.text());
    Ok(())
}

async fn verify_image(
    boot: &boot_image::BootImage,
    targets: &[VerifyTarget],
    prepared: PreparedSelection,
) -> Result<()> {
    let label = boot.label();
    // The verification create must consume the bytes the preparation just
    // validated, which is the approved immutable child (`repo@digest`), not the
    // selected spelling. Any other spelling keys a different native cache entry,
    // so its `IfMissing` create would resolve the source again — unvalidated,
    // and possibly at a tag that has since moved.
    let image = prepared.sdk_reference();
    println!("==> Verifying {}", label.text());
    println!("==> Booting throwaway sandbox (this is the first VM cold-start; ~3s on a warm host)");
    // The create's registry and pull decisions come from the preparation, not
    // from a second reading of the reference: a build result is cache-only
    // (`Never`, so its `agent-vm.invalid` name is never resolved as a registry)
    // and an OCI selection keeps its existing `IfMissing`/`.insecure()` policy.
    let config = Sandbox::builder("agent-vm-setup-verify")
        .image(image)
        .registry(|r| {
            if prepared.registry_is_insecure(image) {
                r.insecure()
            } else {
                r
            }
        })
        .pull_policy(prepared.pull_policy())
        .cpus(1)
        .memory(512)
        .replace()
        .build()
        .await
        .context("preparing verify config")?;
    // The exact config handed to the SDK, behind AGENT_VM_DEBUG_CONFIG, so the
    // native setup check can assert the verification input's image reference. A
    // redacted selection renders a fixed marker instead.
    if let Some(dump) = crate::debug_config::sandbox_config(&config, label.is_redacted())? {
        eprintln!("{dump}");
    }
    let (progress, task) = Sandbox::create_with_pull_progress(config);
    let reference_label = label.is_redacted().then(|| label.text().to_string());
    let render_task = tokio::spawn(crate::pull_progress::render(progress, reference_label));
    // See pull.rs: await render before propagating errors so finish()
    // clears the bars, and use the logging helper so render-task panics
    // are visible instead of silently swallowed.
    let result = task
        .await
        .context("create-with-pull-progress join")
        .and_then(|inner| inner.context("booting verify sandbox"));
    crate::pull_progress::await_render(render_task).await;
    let sandbox = result.map_err(|error| {
        let error = label.redact_error("booting the verification sandbox from", error);
        match prepared.create_failure_hint() {
            Some(hint) => error.context(hint),
            None => error,
        }
    })?;
    // The verification create consumed the cache; the barrier is released
    // before the in-guest probes, which touch no cache metadata.
    drop(prepared);

    // Per-tool `--version` checks, run independently so the error names which
    // one fails instead of a generic && short-circuit.
    let target_count = targets.len();
    // Only the declared tools are checked. A config that declares none — or that
    // could not be built — leaves nothing to probe, so the boot is still made
    // (setup's job is the image) and the user is told how to get tools to check.
    if target_count == 0 {
        println!("==> No declared tools to check.");
        println!("{}", crate::config::starter_guidance(&[]));
    } else {
        println!("==> Checking in-VM agent versions");
    }
    for target in targets {
        // A direct argv exec (never a shell string), so a present-but-broken
        // binary fails rather than passing an exists-check.
        match sandbox.exec(&target.command, ["--version"]).await {
            Ok(out) if out.status().code == 0 => println!("    {}", out.stdout()?.trim_end()),
            outcome => {
                // Diagnostic only: classify how the declared command appears
                // on the guest, so "not found", "found but not executable"
                // and "runs but `--version` failed" are distinct.
                let presence = probe_command_presence(&sandbox, &target.command).await;
                if let Err(error) = report(&label, target, presence, outcome) {
                    sandbox.stop_and_wait().await.ok();
                    Sandbox::remove("agent-vm-setup-verify").await.ok();
                    return Err(error);
                }
            }
        }
    }

    println!("==> Stopping verify sandbox");
    sandbox.stop_and_wait().await.ok();
    Sandbox::remove("agent-vm-setup-verify").await.ok();

    Ok(())
}

/// How a declared `command` appears on the guest, from the constant probe in
/// [`PROBE_COMMAND_PRESENCE`]: a `PATH` search when the `command` is a bare
/// name, a direct test when it names a path. "The binary is missing", "the
/// entry is there but not a runnable executable" and "it runs but rejects
/// `--version`" are different user problems with different fixes: only the last
/// is a broken tool.
///
/// `command -v` is deliberately not used: a PATH search need not report a
/// non-executable file, so it would misreport [`Self::NotExecutable`] as absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandPresence {
    /// No entry of that name exists *where the probe looked*: no `PATH`
    /// directory holds a bare name, and a pathname `command` names nothing at
    /// that path. What this proves is bounded by the search — a program
    /// installed off `PATH` (say `/opt/private/foo`) is still reported here for
    /// a bare name (the literal probe token is the only thing that establishes
    /// this).
    Absent,
    /// An entry of that name exists — on `PATH` for a bare name, at the named
    /// path otherwise — but it is not a runnable executable: a non-executable
    /// file, or a directory. A directory passes `-x`, so executability alone
    /// cannot classify it.
    NotExecutable,
    /// An executable entry of that name exists, so a `--version` failure is the
    /// binary's own rather than a lookup failure.
    Executable,
    /// The probe ran but did not print one of the three literal tokens (an
    /// unknown string or extra output, or non-UTF-8 bytes). This does **not**
    /// prove absence, so the diagnostic must not report the command as missing.
    Unknown,
}

/// Classify `$1` against `$PATH` (or, when it names a path, against that path)
/// and print one of the literal tokens `executable`, `not-executable`,
/// `absent`.
///
/// A constant script; the untrusted command name travels in argv (`$1`), never
/// interpolated into the text. Two shell-equivalence points are deliberate: an
/// empty PATH element means the current directory (including a *trailing* one,
/// which word splitting on an unquoted `$PATH` would drop), and `set -f` plus a
/// hand-rolled split keep a metacharacter in `$PATH` from being
/// pathname-expanded. `command -v` is not used (see [`CommandPresence`]).
const PROBE_COMMAND_PRESENCE: &str = r#"name=$1
# A command containing a slash is a path, not a PATH lookup. Test it directly;
# a directory is `-x` but is not a runnable command.
case $name in
    */*)
        if [ ! -e "$name" ] && [ ! -L "$name" ]; then printf absent; exit 0; fi
        if [ -d "$name" ]; then printf not-executable; exit 0; fi
        if [ -x "$name" ]; then printf executable; exit 0; fi
        printf not-executable
        exit 0
        ;;
esac
set -f
found=0
remaining=$PATH
while :; do
    case $remaining in
        *:*)
            dir=${remaining%%:*}
            remaining=${remaining#*:}
            more=1
            ;;
        *)
            dir=$remaining
            more=0
            ;;
    esac
    [ -n "$dir" ] || dir=.
    if [ -e "$dir/$name" ] || [ -L "$dir/$name" ]; then
        found=1
        if [ -x "$dir/$name" ] && [ ! -d "$dir/$name" ]; then
            printf executable
            exit 0
        fi
    fi
    [ "$more" -eq 1 ] || break
done
if [ "$found" -eq 1 ]; then printf not-executable; else printf absent; fi
"#;

/// Map the probe's stdout to a [`CommandPresence`]. Only a literal token
/// establishes a state; anything else (empty output, an unknown token, extra
/// output) is [`CommandPresence::Unknown`], never [`CommandPresence::Absent`].
fn classify_command_presence(stdout: &str) -> CommandPresence {
    match stdout.trim() {
        "executable" => CommandPresence::Executable,
        "not-executable" => CommandPresence::NotExecutable,
        "absent" => CommandPresence::Absent,
        _ => CommandPresence::Unknown,
    }
}

/// Run [`PROBE_COMMAND_PRESENCE`] in the guest. `None` means the probe itself
/// could not run (a dead sandbox or agentd), a transport failure rather than a
/// statement about the command; a probe that ran but produced no literal token
/// (including non-UTF-8 bytes) is [`CommandPresence::Unknown`].
async fn probe_command_presence(sandbox: &Sandbox, command: &str) -> Option<CommandPresence> {
    let out = sandbox
        .exec("sh", ["-c", PROBE_COMMAND_PRESENCE, "sh", command])
        .await
        .ok()?;
    if out.status().code != 0 {
        // The probe itself failed; nothing it printed is trustworthy.
        return Some(CommandPresence::Unknown);
    }
    match out.stdout() {
        Ok(stdout) => Some(classify_command_presence(&stdout)),
        Err(_) => Some(CommandPresence::Unknown),
    }
}

/// Compose the fatal diagnostic from how the declared command appears on the
/// guest (`presence`) and the `--version` outcome. Every target is a
/// configuration-declared tool, so any failure bails: the configuration says
/// the command must work, `setup` never installs software, and severity does
/// not depend on image provenance (ADR-0035).
///
/// The message separates three cases — no entry found on the guest `PATH` or at
/// the configured path, present but not a runnable executable,
/// present-but-broken — so the user knows whether to add
/// the program, fix its mode or its path entry, or fix the tool. `command
/// --version` stays the gate; a presence/executability-only mode may be offered
/// later as an alternative, but is deliberately not implemented here.
///
/// `label` is the safe name of the image `setup` verified (an escaped explicit
/// reference, or the fixed default-tier label), so the diagnostic can name the
/// image this configuration boots without echoing a record-sourced reference,
/// and point at the tool declaration that must supply the command.
///
/// When `presence` cannot establish a state — `None` (a transport failure) or
/// [`CommandPresence::Unknown`] (the probe printed no literal token) — the
/// message renders the `--version` failure itself and never claims the command
/// is missing.
fn report(
    label: &boot_image::ImageLabel,
    target: &VerifyTarget,
    presence: Option<CommandPresence>,
    outcome: Result<ExecOutput, MicrosandboxError>,
) -> Result<()> {
    let verbs = target
        .tools
        .iter()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ");
    // Never the raw `command`: it is not validated beyond non-empty/NUL-free, so
    // printing it unescaped could inject terminal control sequences.
    let command = config::escape_str(&target.command);
    let failure = match &outcome {
        Ok(out) => {
            let code = out.status().code;
            // The evidence the pre-change bail carried, kept here so the
            // "present but `--version` exited N" case is not just a verdict.
            // Escaped: it is in-guest tool output, not a trusted value.
            let mut output = out.stdout().unwrap_or_default().trim().to_string();
            if output.is_empty() {
                output = out.stderr().unwrap_or_default().trim().to_string();
            }
            if output.is_empty() {
                format!("present but `--version` exited {code}")
            } else {
                format!(
                    "present but `--version` exited {code}; output: {}",
                    config::escape_str(&output)
                )
            }
        }
        Err(error) => format!("not runnable (`--version` could not start: {error})"),
    };

    // `Unknown` and the transport `None` both leave the command unproven:
    // render the raw failure, never "not found".
    let because = match presence {
        // A bare name is resolved by scanning the guest `PATH`, so the probe
        // can only show that no entry is there — a program installed off
        // `PATH` (say `/opt/private/foo`) is still reported absent. A `command`
        // containing a slash is tested directly at that path, so its absence
        // is a statement about that path alone. Neither case is permission to
        // claim the image does not carry the program.
        Some(CommandPresence::Absent) if target.command.contains('/') => {
            "not found at the configured path".to_string()
        }
        Some(CommandPresence::Absent) => "not found on the guest `PATH`".to_string(),
        Some(CommandPresence::NotExecutable) => {
            "present in the image but not executable: a matching entry exists, but it \
             is not a runnable program (a non-executable file or a directory)"
                .to_string()
        }
        Some(CommandPresence::Executable) => {
            format!("{failure} — the binary is broken in this image")
        }
        Some(CommandPresence::Unknown) | None => failure,
    };
    // `label` is escaped for an explicit source and a fixed phrase for the
    // default tier, so it is safe before it reaches a terminal.
    bail!(
        "{verbs}: command {command} is {because} — this configuration boots {}. \
         agent-vm does not install tools; add the program to your image or change the \
         tool's command, pull a newer tag (`agent-vm image pull`), or report at \
         https://github.com/wirenboard/agent-vm/issues",
        label.text()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConfigPaths, ConfigReport};

    /// A typed error that proves the terminal recovery branch moves the owned
    /// error instead of re-rendering it as text.
    #[derive(Debug)]
    struct SeededSetupError;

    impl std::fmt::Display for SeededSetupError {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("seeded setup error")
        }
    }

    impl std::error::Error for SeededSetupError {}

    fn assert_seeded_setup_error(error: &anyhow::Error, outer: &str) {
        assert!(
            error.downcast_ref::<SeededSetupError>().is_some(),
            "the typed error must survive, not just its text: {error:#}"
        );
        let chain: Vec<String> = error.chain().map(ToString::to_string).collect();
        assert_eq!(chain.len(), 2, "{chain:?}");
        assert!(chain[0].contains(outer), "{chain:?}");
        assert!(chain[1].contains("seeded setup error"), "{chain:?}");
    }

    /// The printed starter's report, loaded without touching the developer's
    /// `$HOME` or cwd (#750).
    fn default_report() -> ConfigReport {
        config::starter_report().expect("the printed starter resolves")
    }

    /// A report from a throwaway project file.
    fn report_from(body: &str) -> ConfigReport {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("config.toml");
        std::fs::write(&project, body).unwrap();
        let report = config::load(&ConfigPaths::for_test(
            Some(dir.path().join("no-user-config.toml")),
            project,
        ))
        .expect("the fixture config parses");
        assert!(report.catalog().is_ok(), "the fixture catalog resolves");
        report
    }

    /// `(verbs, command)` for each target, in order.
    fn summary(targets: &[VerifyTarget]) -> Vec<(String, String)> {
        targets
            .iter()
            .map(|target| (target.tools.join(","), target.command.clone()))
            .collect()
    }

    // -- which commands `setup` verifies ----------------------------------

    #[test]
    fn the_starter_verifies_every_declared_tool_including_dsh() {
        let report = default_report();
        assert_eq!(
            summary(&verification_targets(report.catalog().unwrap())),
            vec![
                ("dsh".to_string(), "dsh".to_string()),
                ("pi".to_string(), "pi".to_string()),
                ("codex".to_string(), "codex".to_string()),
                ("opencode".to_string(), "opencode".to_string()),
                ("claude".to_string(), "claude".to_string()),
                ("copilot".to_string(), "copilot".to_string()),
                ("shell".to_string(), "bash".to_string()),
            ]
        );
    }

    /// The starter declares `home:shell`, so `bash` is a real declared target
    /// *and* the bare `shell` verb is the synthesized fallback — two entries, one
    /// command, and only the declaration is verified.
    #[test]
    fn the_default_shell_is_a_declaration_beside_the_fallback() {
        let report = default_report();
        let catalog = report.catalog().unwrap();
        assert!(
            catalog.has_shell_fallback(),
            "a user-declared `shell` stays qualified, so the bare verb is the fallback"
        );
        assert!(
            verification_targets(catalog)
                .iter()
                .any(|target| target.command == "bash" && target.tools == ["shell"]),
            "the declared shell is still a target"
        );
    }

    /// The scope is the *declared* tools: undeclared shipped commands are not
    /// targets, and neither is the synthesized `shell` fallback — it is a
    /// launch affordance, not a declaration.
    /// **#395.** A definition hidden by a launch-name conflict is not a verb *or*
    /// a verification target, even when a winning project helper references it:
    /// `setup` verifies every declared tool's command (#749): nothing is hidden
    /// any more, so the project's `pi` and the user's `home:pi` are both targets —
    /// and the `bash` fallback still is not one.
    #[test]
    fn every_declaration_is_a_verification_target_but_the_fallback_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user.toml");
        let project = dir.path().join("project.toml");
        std::fs::write(
            &user,
            "[[tools]]\nname = \"pi\"\ncommand = \"user-pi\"\ncredentials = [\"openai\"]\n",
        )
        .unwrap();
        std::fs::write(
            &project,
            "[[tools]]\nname = \"pi\"\ncommand = \"hidden-command\"\ncredentials = [\"anthropic\"]\n\
             [[tools]]\nname = \"helper\"\ncommand = \"helper\"\ntools = [\"pi\"]\n",
        )
        .unwrap();
        let loaded_report =
            config::load(&ConfigPaths::for_test(Some(user), project)).expect("the two tiers parse");
        let catalog = loaded_report.catalog().expect("the two tiers resolve");

        assert_eq!(
            summary(&verification_targets(catalog)),
            vec![
                ("pi".to_string(), "user-pi".to_string()),
                ("pi".to_string(), "hidden-command".to_string()),
                ("helper".to_string(), "helper".to_string()),
            ],
            "every declaration is a target; the `bash` fallback is not"
        );
        assert!(catalog.has_shell_fallback());
    }

    #[test]
    fn only_declared_tools_are_verified() {
        let report = report_from("[[tools]]\nname = \"mytool\"\ncommand = \"my-agent\"\n");
        let catalog = report.catalog().unwrap();
        assert!(catalog.has_shell_fallback(), "the fallback is synthesized");
        assert_eq!(
            summary(&verification_targets(catalog)),
            vec![("mytool".to_string(), "my-agent".to_string())],
            "undeclared shipped commands and the `shell` fallback must not be targets"
        );
    }

    #[test]
    fn a_config_redeclaring_a_shipped_tool_is_still_required() {
        // There is no per-command downgrade: a config that copies `claude` to
        // change `args` declares it like any other tool, so a missing `claude`
        // is fatal. (The old rule reached the same verdict on the default image
        // by keying severity on the command; the new rule reaches it because
        // every declared tool is required.)
        let loaded_report =
            report_from("[[tools]]\nname = \"claude\"\ncommand = \"claude\"\nargs = [\"--x\"]\n");
        let targets = verification_targets(loaded_report.catalog().unwrap());
        let claude = targets
            .iter()
            .find(|target| target.command == "claude")
            .expect("claude is verified");
        assert_eq!(claude.tools, vec!["claude".to_string()]);
        assert!(
            report(
                &boot_image::ImageLabel::for_tests("the default boot image"),
                claude,
                Some(CommandPresence::Absent),
                not_runnable(),
            )
            .is_err(),
            "a missing redeclared shipped tool must be fatal"
        );
    }

    #[test]
    fn tools_sharing_a_command_dedupe_and_list_every_verb() {
        // Two *declared* tools share `bash`, so there is one target that names
        // every verb. (Neither is named `shell`, so the synthesized fallback
        // also exists — and must not appear among the verbs.)
        let loaded_report = report_from(
            "[[tools]]\nname = \"mysh\"\ncommand = \"bash\"\n\
             [[tools]]\nname = \"othersh\"\ncommand = \"bash\"\n",
        );
        let targets = verification_targets(loaded_report.catalog().unwrap());
        let bash: Vec<&VerifyTarget> = targets
            .iter()
            .filter(|target| target.command == "bash")
            .collect();
        assert_eq!(bash.len(), 1, "one target per command");
        assert_eq!(
            bash[0].tools,
            vec!["mysh".to_string(), "othersh".to_string()]
        );
    }

    // -- `report` is fatal for every declared target ----------------------

    fn target(tools: &[&str], command: &str) -> VerifyTarget {
        VerifyTarget {
            tools: tools.iter().map(|name| (*name).to_string()).collect(),
            command: command.to_string(),
        }
    }

    /// A `--version` exec the sandbox could not even start (a dead sandbox is
    /// indistinguishable from a spawn failure here — see `report`'s doc).
    fn not_runnable() -> Result<ExecOutput, MicrosandboxError> {
        Err(MicrosandboxError::InvalidConfig("test".to_string()))
    }

    /// Case 1 of the three-case diagnostic: no entry found on the guest
    /// `PATH` (the command is a bare name). The message names the image and
    /// says agent-vm does not install tools, rather than advising a removed
    /// `layer` declaration.
    #[test]
    fn report_bails_for_a_missing_declared_command() {
        let err = report(
            &boot_image::ImageLabel::for_tests("the default boot image"),
            &target(&["codex"], "codex"),
            Some(CommandPresence::Absent),
            not_runnable(),
        )
        .expect_err("a missing declared command must be fatal");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("codex"), "{rendered}");
        assert!(
            rendered.contains("not found on the guest `PATH`"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("not found at the configured path"),
            "a bare name was searched on `PATH`, not tested as a path: {rendered}"
        );
        assert!(
            rendered.contains("the default boot image"),
            "the diagnostic names the image: {rendered}"
        );
        assert!(rendered.contains("does not install tools"), "{rendered}");
        assert!(!rendered.contains("layer"), "{rendered}");
    }

    /// D4: a `command` naming a path is tested directly at that path, so its
    /// absence is a statement about that path alone. The message must name the
    /// configured path and must not claim a `PATH` search the probe never ran
    /// (nor that nothing in the image carries the program).
    #[test]
    fn report_names_the_configured_path_for_a_pathname_command() {
        let err = report(
            &boot_image::ImageLabel::for_tests("example/image:test"),
            &target(&["mytool"], "/opt/private/my-agent"),
            Some(CommandPresence::Absent),
            not_runnable(),
        )
        .expect_err("a pathname command that names nothing is fatal");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("not found at the configured path"),
            "{rendered}"
        );
        assert!(
            !rendered.contains("PATH"),
            "a pathname command is tested directly, never on `PATH`: {rendered}"
        );
    }

    /// The new rule: a missing declared command is fatal on *any* image,
    /// including one the user selected — severity no longer depends on image
    /// provenance. (The old rule only warned here.)
    #[test]
    fn a_missing_declared_command_is_fatal_on_a_user_selected_image() {
        let err = report(
            &boot_image::ImageLabel::for_tests("localhost:5000/e2e:selected"),
            &target(&["mytool"], "my-agent"),
            Some(CommandPresence::Absent),
            not_runnable(),
        )
        .expect_err("a declared command is required on any image");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("my-agent"), "{rendered}");
        assert!(
            rendered.contains("not found on the guest `PATH`"),
            "{rendered}"
        );
        assert!(
            rendered.contains("localhost:5000/e2e:selected"),
            "the diagnostic names the selected image: {rendered}"
        );
        assert!(rendered.contains("does not install tools"), "{rendered}");
    }

    /// Case 2 of the three-case diagnostic: present but not executable. The
    /// message must not claim the command is missing, nor that a binary is
    /// broken — the file is there, only its mode is wrong.
    #[test]
    fn report_bails_for_a_not_executable_declared_command() {
        let err = report(
            &boot_image::ImageLabel::for_tests("example/image:test"),
            &target(&["mytool"], "my-agent"),
            Some(CommandPresence::NotExecutable),
            not_runnable(),
        )
        .expect_err("a non-executable declared command must be fatal");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("not executable"), "{rendered}");
        assert!(
            !rendered.contains("not found on the guest `PATH`"),
            "{rendered}"
        );
        assert!(!rendered.contains("broken"), "{rendered}");
        assert!(
            rendered.contains("not a runnable program"),
            "the wording is location-agnostic, true for a PATH lookup and a \
             pathname command alike: {rendered}"
        );
        assert!(
            !rendered.contains("PATH"),
            "must not claim PATH membership the pathname probe never established: {rendered}"
        );
    }

    /// Case 3 of the three-case diagnostic: present and executable, but
    /// `--version` failed. The message says "broken" rather than "not found".
    #[test]
    fn report_bails_for_a_broken_declared_command() {
        let err = report(
            &boot_image::ImageLabel::for_tests("example/image:test"),
            &target(&["claude"], "claude"),
            Some(CommandPresence::Executable),
            not_runnable(),
        )
        .expect_err("a broken declared command must be fatal");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("broken"), "{rendered}");
        assert!(
            !rendered.contains("not found on the guest `PATH`"),
            "{rendered}"
        );
    }

    /// A probe that could not run (a dead sandbox) is a transport failure, not
    /// a statement that the command is missing or not executable.
    #[test]
    fn report_renders_a_transport_failure_when_presence_is_unknown() {
        let err = report(
            &boot_image::ImageLabel::for_tests("example/image:test"),
            &target(&["claude"], "claude"),
            None,
            not_runnable(),
        )
        .expect_err("an unproven declared command must be fatal");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("could not start"), "{rendered}");
        assert!(
            !rendered.contains("not found on the guest `PATH`"),
            "{rendered}"
        );
        assert!(!rendered.contains("not executable"), "{rendered}");
    }

    // -- the presence probe: token mapping and the shell script -----------

    #[test]
    fn classify_command_presence_maps_the_probe_tokens() {
        assert_eq!(
            classify_command_presence("executable"),
            CommandPresence::Executable
        );
        assert_eq!(
            classify_command_presence("not-executable"),
            CommandPresence::NotExecutable
        );
        assert_eq!(classify_command_presence("absent"), CommandPresence::Absent);
        // Only a literal token establishes a state: empty or unknown output is
        // Unknown, never Absent (an image-provided `sh` that prints extra output
        // must not make an installed tool look missing).
        assert_eq!(
            classify_command_presence("executable\n"),
            CommandPresence::Executable
        );
        assert_eq!(classify_command_presence(""), CommandPresence::Unknown);
        assert_eq!(classify_command_presence("junk"), CommandPresence::Unknown);
        assert_eq!(
            classify_command_presence("absent but with extra output"),
            CommandPresence::Unknown
        );
    }

    /// Run the real [`PROBE_COMMAND_PRESENCE`] script under the host `/bin/sh`
    /// with a verbatim `PATH` and working directory, returning the raw token and
    /// its classification. The probe is plain POSIX sh that the guest agentd
    /// runs the same way, so this exercises the actual scan without a VM.
    fn run_presence_probe(
        cwd: &std::path::Path,
        path: &str,
        name: &str,
    ) -> (String, CommandPresence) {
        let out = std::process::Command::new("/bin/sh")
            .args(["-c", PROBE_COMMAND_PRESENCE, "sh", name])
            .env("PATH", path)
            .current_dir(cwd)
            .output()
            .expect("run the presence probe");
        assert!(out.status.success(), "probe failed: {out:?}");
        let stdout = String::from_utf8(out.stdout).expect("probe stdout is UTF-8");
        (
            stdout.trim().to_string(),
            classify_command_presence(&stdout),
        )
    }

    /// Assert the raw token and the classification independently, so a mapping
    /// bug is never reported as a script bug or vice versa.
    fn assert_probe(
        cwd: &std::path::Path,
        path: &str,
        name: &str,
        want_token: &str,
        want: CommandPresence,
    ) {
        let (token, got) = run_presence_probe(cwd, path, name);
        assert_eq!(
            token, want_token,
            "raw probe token for {name} on PATH={path}"
        );
        assert_eq!(got, want, "classification for {name} on PATH={path}");
    }

    fn write_mode(path: &std::path::Path, mode: u32, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn the_probe_script_classifies_absent_not_executable_and_executable() {
        let dir = tempfile::tempdir().unwrap();
        write_mode(&dir.path().join("exe-tool"), 0o755, "#!/bin/sh\nexit 0\n");
        write_mode(&dir.path().join("noexec-tool"), 0o644, "not a program\n");
        let path = dir.path().to_str().unwrap();

        assert_probe(
            dir.path(),
            path,
            "exe-tool",
            "executable",
            CommandPresence::Executable,
        );
        assert_probe(
            dir.path(),
            path,
            "noexec-tool",
            "not-executable",
            CommandPresence::NotExecutable,
        );
        assert_probe(
            dir.path(),
            path,
            "missing-tool",
            "absent",
            CommandPresence::Absent,
        );
    }

    /// F2: shell-equivalence of the PATH split. A trailing (or interior) empty
    /// element means the current directory — word splitting on an unquoted
    /// `$PATH` would drop the trailing one — and a metacharacter must not be
    /// pathname-expanded. Both reproduced the reviewer's failures before the
    /// fix.
    #[test]
    fn the_probe_preserves_empty_path_elements_and_disables_globbing() {
        let cwd = tempfile::tempdir().unwrap();
        write_mode(&cwd.path().join("here-tool"), 0o755, "#!/bin/sh\nexit 0\n");

        // Trailing empty element -> current directory.
        assert_probe(
            cwd.path(),
            "/nonexistent-e2e-path:",
            "here-tool",
            "executable",
            CommandPresence::Executable,
        );
        // Interior empty element -> current directory.
        assert_probe(
            cwd.path(),
            ":/also-nonexistent-e2e-path",
            "here-tool",
            "executable",
            CommandPresence::Executable,
        );
        // A glob metacharacter must not expand: `/bi?` must not match `/bin`.
        // `ls` exists under the literal `/bin`, so a globbing probe would report
        // `executable` where a direct exec finds nothing.
        assert_probe(cwd.path(), "/bi?", "ls", "absent", CommandPresence::Absent);
    }

    /// F3: a `command` containing a slash is a path, not a PATH lookup, and a
    /// directory is never a runnable command.
    #[test]
    fn the_probe_classifies_pathname_commands_and_directories() {
        let dir = tempfile::tempdir().unwrap();
        let abs = dir.path().join("abs-tool");
        write_mode(&abs, 0o755, "#!/bin/sh\nexit 0\n");
        let abs = abs.to_str().unwrap();
        let subdir = dir.path().join("dir-tool");
        std::fs::create_dir(&subdir).unwrap();
        let subdir = subdir.to_str().unwrap();
        // The PATH is irrelevant for a pathname command; pass an empty one.
        let nowhere = "";

        assert_probe(
            dir.path(),
            nowhere,
            abs,
            "executable",
            CommandPresence::Executable,
        );
        assert_probe(
            dir.path(),
            nowhere,
            "/no/such/e2e-path-command",
            "absent",
            CommandPresence::Absent,
        );
        // A directory named on PATH is not a runnable program.
        assert_probe(
            dir.path(),
            dir.path().to_str().unwrap(),
            "dir-tool",
            "not-executable",
            CommandPresence::NotExecutable,
        );
        // ... nor is a directory named as a path.
        assert_probe(
            dir.path(),
            nowhere,
            subdir,
            "not-executable",
            CommandPresence::NotExecutable,
        );
    }

    /// `setup`'s terminal recovery branch preserves the original owned error:
    /// both a chained load error and a retained catalog-fold error keep their
    /// downcast type and cause chain, and a healthy config reaches `ready`.
    #[test]
    fn the_terminal_config_failure_keeps_the_original_error() {
        let label = boot_image::ImageLabel::for_tests("example/image:tag");
        let load_error = || anyhow::Error::new(SeededSetupError).context("outer load");
        let error = finish_run(ConfigState::load_failed(load_error()), true, &label)
            .expect_err("a failed load is reported after recovery");
        assert_seeded_setup_error(&error, "outer load");

        let report = report_from("[[tools]]\nname = \"t\"\ncommand = \"t\"\n")
            .with_catalog_error_for_test(
                anyhow::Error::new(SeededSetupError).context("outer fold"),
            );
        let error = finish_run(ConfigState::Loaded(Box::new(report)), true, &label)
            .expect_err("a retained fold error is reported after recovery");
        assert_seeded_setup_error(&error, "outer fold");

        let report = report_from("[[tools]]\nname = \"t\"\ncommand = \"t\"\n");
        finish_run(ConfigState::Loaded(Box::new(report)), false, &label)
            .expect("a healthy config finishes setup");
    }

    /// F4: a probe that ran but printed no literal token is Unknown, not Absent,
    /// and `report` must not claim such a command is missing.
    #[test]
    fn report_does_not_claim_missing_when_presence_is_unknown() {
        let err = report(
            &boot_image::ImageLabel::for_tests("example/image:test"),
            &target(&["mytool"], "my-agent"),
            Some(CommandPresence::Unknown),
            not_runnable(),
        )
        .expect_err("an unproven declared command must be fatal");
        let rendered = format!("{err:#}");
        assert!(rendered.contains("could not start"), "{rendered}");
        assert!(
            !rendered.contains("not found on the guest `PATH`"),
            "{rendered}"
        );
        assert!(!rendered.contains("not executable"), "{rendered}");
    }
}
