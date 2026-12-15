//! `agent-vm image build` — explicitly build a user Dockerfile and import the result
//! into the local image cache (#260).
//!
//! It does **not** choose, adopt or boot an image, and the only record it changes
//! besides the cache is the invoking project's approval of its own `--tag` (#391): it exports
//! one anonymous OCI archive with `docker buildx build`, hands that archive to
//! the native importer under `--tag`, then approves the content it published.
//! Running the result is a separate `agent-vm --image REF shell` operation (see
//! CONTEXT.md → *Boot image* / *Launcher*).
//!
//! ```text
//! docker buildx build            (Docker owns Dockerfile/FROM/layers/cache)
//!   --platform linux/<host>      (host architecture, even on macOS)
//!   --output type=oci,dest=-     (anonymous single image; no Docker -t)
//!         │  stdout → private 0600 file under MSB_HOME/tmp
//!         ▼
//! microsandbox_image::load_archive(cache, archive, tags=[result])
//!         │  materializes content, publishes --tag (restored on failure)
//!         ▼
//! read back (shared barrier, cache only) → approve --tag (stderr old/new)
//!         ▼
//! result ref is launchable via `agent-vm --image result shell`
//! ```
//!
//! Publication and approval run through one workflow,
//! [`crate::image_pin::ApprovedPublication`], which owns the exclusive-to-shared
//! barrier handoff. The launch build ([`crate::launch_build`]) reuses this
//! export with null stdin, after its [`probe`] (ADR-0071).

use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::image_acquire::ImageAdapter;
use crate::image_pin::{ApprovedPublication, ImageAuthority};
use crate::image_publish::ResultReference;
use anyhow::{Context, Result};
use clap::Args as ClapArgs;
use clap::builder::TypedValueParser as _;
use vstd::prelude::*;

use crate::config::escape_str;
// One name for Docker's reported manifest digest across the crate: the same type
// `image_pin` calls `ManifestDigest`.
use crate::image_acquire::ValidatedDigest as ManifestDigest;

/// The fixed hint appended when Docker itself cannot be run. OCI export support
/// varies by buildx driver; a classic image-store driver may reject it, while an
/// isolated `docker-container` builder supports the export but cannot always
/// resolve local-daemon-only `FROM` tags. agent-vm never changes or creates a
/// builder for the user.
const DOCKER_STAGE_HINT: &str = "\
this needs a working Docker with buildx, and a builder that supports `--output \
type=oci` (select one explicitly with --builder). To use images that only exist \
in the local Docker daemon, build externally and import them with \
`agent-vm image import --docker REF --tag REF`";

/// One OCI archive on stdout. `dest=-` avoids CSV quoting problems with commas /
/// non-UTF-8 staging paths in `type=oci,dest=<path>`.
const EXPORT_OUTPUT: &str = "type=oci,dest=-";

/// The launch-build probe (ADR-0071). `store=false` with no name writes no
/// Docker-store image; `oci-mediatypes=true` makes the docker driver report the
/// OCI manifest digest the export writes (without it, that driver reports a
/// Docker-format manifest's digest).
const PROBE_OUTPUT: &str = "type=image,oci-mediatypes=true,store=false";

#[derive(ClapArgs)]
pub(crate) struct Args {
    /// Import the built image under this reference in agent-vm's own image
    /// cache — not a Docker-store tag. The reference is mutable: it names the
    /// result a later build or import replaces.
    #[arg(short = 't', long, value_name = "REF")]
    tag: ResultReference,

    /// Dockerfile to build; resolved by Docker relative to the current
    /// directory. Defaults to Docker's own lookup in the context.
    #[arg(short = 'f', long = "file", value_name = "DOCKERFILE")]
    dockerfile: Option<PathBuf>,

    #[command(flatten)]
    options: BuildOptions,

    /// Build context path. Passed to Docker untouched.
    #[arg(value_name = "CONTEXT", default_value = ".")]
    context: OsString,
}

/// The user-tunable part of `docker buildx build`. A launch build uses the
/// default (none): options belong to `image build` (ADR-0061).
#[derive(ClapArgs, Default)]
pub(crate) struct BuildOptions {
    /// Set a build-time variable (`KEY[=VALUE]`), passed verbatim to Docker.
    /// A bare `KEY` reads the host environment as Docker normally does.
    #[arg(long = "build-arg", value_name = "KEY[=VALUE]")]
    pub(crate) build_args: Vec<OsString>,

    /// Add a named build context (`NAME=PATH`) the Dockerfile can read with
    /// `FROM`, `COPY --from` or `RUN --mount=from`; passed verbatim to Docker.
    #[arg(
        long = "build-context",
        value_name = "NAME=PATH",
        value_parser = clap::builder::OsStringValueParser::new().try_map(BuildContext::parse)
    )]
    pub(crate) build_contexts: Vec<BuildContext>,

    /// Build only up to this Dockerfile stage.
    #[arg(long, value_name = "STAGE")]
    pub(crate) target: Option<OsString>,

    /// Buildx builder instance to use for this build.
    #[arg(long, value_name = "NAME")]
    pub(crate) builder: Option<OsString>,

    /// Always attempt to pull newer base images.
    #[arg(long)]
    pub(crate) pull: bool,

    /// Do not use Docker's builder cache.
    #[arg(long = "no-cache")]
    pub(crate) no_cache: bool,

    /// Buildx progress output mode (`auto`, `plain`, `tty`, `rawjson`).
    #[arg(long, value_name = "MODE")]
    pub(crate) progress: Option<OsString>,
}

/// One `--build-context NAME=PATH` value, accepted only in that shape.
///
/// agent-vm checks just the shape it documents — a `=` with something on both
/// sides — because a value without one can only ever be a Docker error. NAME's
/// grammar (an image reference Docker normalizes, so `alpine` and
/// `docker.io/library/alpine` are one name) and PATH's forms (a local
/// directory, `docker-image://`, `oci-layout://`, a URL) stay Docker's: a copy
/// of either would be a second grammar that drifts. The original bytes are
/// kept, so non-UTF-8 values reach Docker as `--build-arg` values do.
///
/// Every accepted value is forwarded; agent-vm does not read the Dockerfile to
/// prove it is used. BuildKit silently ignores an unreferenced context, and
/// deciding "referenced" means Docker's whole Dockerfile and frontend grammar.
#[derive(Clone, Debug)]
pub(crate) struct BuildContext(OsString);

impl BuildContext {
    /// The measurement half of the contracted decision (ADR-0018): the first
    /// `=` — Docker splits there too, and a reference cannot hold one, so any
    /// later `=` belongs to PATH — reduced to the three facts the kernel reads.
    fn parse(raw: OsString) -> std::result::Result<Self, BuildContextError> {
        let bytes = raw.as_bytes();
        let separator = bytes.iter().position(|&byte| byte == b'=');
        let facts = BuildContextFacts {
            has_separator: separator.is_some(),
            name_nonempty: separator.is_some_and(|index| index > 0),
            path_nonempty: separator.is_some_and(|index| index + 1 < bytes.len()),
        };
        if build_context_is_acceptable(facts) {
            return Ok(Self(raw));
        }
        // The rejection *reason* is a diagnostic derived from the same
        // measurement, not a second boundary decision.
        Err(match separator {
            None => BuildContextError::MissingSeparator,
            Some(0) => BuildContextError::EmptyName,
            Some(_) => BuildContextError::EmptyPath,
        })
    }

    fn as_os_str(&self) -> &OsStr {
        &self.0
    }
}

/// Why a `--build-context` value is not `NAME=PATH`. Names no value: clap
/// already renders the rejected token beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuildContextError {
    MissingSeparator,
    EmptyName,
    EmptyPath,
}

impl std::fmt::Display for BuildContextError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::MissingSeparator => "expected NAME=PATH",
            Self::EmptyName => "NAME is empty; expected NAME=PATH",
            Self::EmptyPath => "PATH is empty; expected NAME=PATH",
        })
    }
}

impl std::error::Error for BuildContextError {}

verus! {

/// The three already-measured facts the `--build-context` decision reads. Named
/// fields rather than adjacent `bool` parameters, so an argument swap cannot
/// invert the decision.
pub(crate) struct BuildContextFacts {
    pub(crate) has_separator: bool,
    pub(crate) name_nonempty: bool,
    pub(crate) path_nonempty: bool,
}

/// The `NAME=PATH` acceptance decision, contracted (ADR-0018): accept **iff**
/// there is a `=` with at least one byte on each side. Docker's context-name
/// grammar, PATH's forms and what the build does with an accepted value are not
/// re-decided here; `build_command` passes the original bytes.
pub(crate) fn build_context_is_acceptable(facts: BuildContextFacts) -> (accepted: bool)
    ensures
        accepted == (facts.has_separator && facts.name_nonempty && facts.path_nonempty),
{ facts.has_separator && facts.name_nonempty && facts.path_nonempty }

} // verus!

/// Docker's inputs for one anonymous host-platform OCI export.
pub(crate) struct DockerBuild<'a> {
    pub(crate) dockerfile: Option<&'a OsStr>,
    pub(crate) context: &'a OsStr,
    pub(crate) options: &'a BuildOptions,
}

/// Where Docker sends the built image: the only part of the argv the launch-build
/// probe and the export do not share (ADR-0071 §4).
#[derive(Clone, Copy)]
enum Output<'a> {
    /// One OCI archive on stdout.
    OciArchive,
    /// The launch-build probe: no image written anywhere, the manifest digest in
    /// `metadata`.
    Probe { metadata: &'a Path },
}

/// Build the user's Dockerfile and import the result under `--tag`. Returns the
/// process exit code.
pub(crate) async fn run(args: Args, project: Result<crate::project::ProjectDir>) -> Result<i32> {
    crate::msb_preflight::ensure_db_not_ahead().await?;
    let authority = ImageAuthority::host()?;
    run_with_authority(authority, args, project).await
}

/// [`run`] over an injected authority, so in-process tests can supply tempdir
/// roots and an in-memory archive-exporter adapter.
pub(crate) async fn run_with_authority(
    authority: ImageAuthority,
    args: Args,
    project: Result<crate::project::ProjectDir>,
) -> Result<i32> {
    // `main`'s one capture (ADR-0073 D5), taken before the build: this command
    // approves its result under the project it started in, however Docker
    // changes what `getcwd` reports, and a second read could name a second one.
    let project = project?;
    let adapter = authority.acquisition().adapter().clone();
    // HOME and a readable pin store are checked before Docker runs or the
    // archive is published (R9): a damaged store must not cost a build.
    let publication = ApprovedPublication::begin_with(authority, &args.tag, &project).await?;
    let staging = publication.stage()?;
    let build = DockerBuild {
        dockerfile: args.dockerfile.as_deref().map(Path::as_os_str),
        context: &args.context,
        options: &args.options,
    };
    let exit = export_archive_with(
        adapter.as_ref(),
        &build,
        staging.writer()?,
        Stdio::inherit(),
    )
    .await
    .with_context(|| {
        format!(
            "running `docker buildx build` for --tag {}; {DOCKER_STAGE_HINT}",
            escape_str(args.tag.as_str())
        )
    })?;
    if exit != 0 {
        // A nonzero exporter status is a failure even if complete bytes were
        // written: never import an archive from a command that reported
        // failure. No retry.
        let _ = writeln!(
            std::io::stderr(),
            "docker buildx build failed (exit {exit}); the build result was not imported; {DOCKER_STAGE_HINT}"
        );
        return Ok(exit);
    }

    publication
        .publish_and_approve(staging.path(), "importing build result", || {
            // Committed. The completion notice and its own I/O are reporting,
            // not part of the commit: the command exits 0 either way.
            let shown = args.tag.shell_arg();
            let shell_note = crate::shell::note_parenthetical(&[&shown]);
            Some(format!(
                "Imported build result as {shown}; launch it with `--image {shown}`{shell_note}"
            ))
        })
        .await
}

/// Run `docker buildx build …` with `archive` as stdout and stderr inherited.
/// `stdin` is the caller's decision: `image build` inherits it (Docker's own
/// `-f -`/context-on-stdin), while a launch build passes `Stdio::null()` so a
/// direct command's input is never consumed (ADR-0061 §9, ADR-0052).
pub(crate) async fn export_archive_with(
    adapter: &dyn ImageAdapter,
    build: &DockerBuild<'_>,
    archive: std::fs::File,
    stdin: Stdio,
) -> std::io::Result<i32> {
    run_tool(
        adapter,
        build_command(build, Output::OciArchive),
        stdin,
        crate::image_acquire::ToolOutput::File(archive),
    )
    .await
}

/// Run the launch-build probe: the build itself, with no image written anywhere
/// and Docker's reported manifest digest in `metadata` (ADR-0071). stdin and
/// stdout are `/dev/null`; stderr is the user's.
///
/// A non-zero exit is Docker's verdict on the build and the caller's failure to
/// report (ADR-0061 §11). Only after a zero exit does the metadata matter.
pub(crate) async fn probe_with(
    adapter: &dyn ImageAdapter,
    build: &DockerBuild<'_>,
    metadata: &Path,
) -> std::io::Result<ProbeRun> {
    let exit = run_tool(
        adapter,
        build_command(build, Output::Probe { metadata }),
        // ADR-0061 §9: a launch build never consumes the guest's input.
        Stdio::null(),
        // The image exporter writes nothing there; the launcher's stdout stays the
        // guest's (R18).
        crate::image_acquire::ToolOutput::Null,
    )
    .await?;
    if exit != 0 {
        return Ok(ProbeRun::Failed(exit));
    }
    let reported = std::fs::read(metadata)
        .map_err(ProbeUnreported::Unreadable)
        .and_then(|bytes| reported_digest(&bytes));
    Ok(ProbeRun::Built(reported))
}

/// The project route's build: the same `docker` discovery and environment
/// (ADR-0087 Decision 3), a **held** context directory, and staged pathnames.
///
/// `context` is the descriptor the load admitted, never a lexical route: the
/// child `fchdir`s to it and is given context `.`, so a rename of the route it
/// was named by cannot change which directory Docker reads. `dockerfile` is the
/// staging capability, not a path: each spawn renders `-f` from it, so the
/// pathname is re-proved for the spawn that uses it (M14/R19).
pub(crate) struct HeldBuild<'a> {
    dockerfile: &'a crate::image_staging::StagedDockerfile,
    context: std::os::fd::BorrowedFd<'a>,
    options: &'a BuildOptions,
}

impl<'a> HeldBuild<'a> {
    pub(crate) fn new(
        dockerfile: &'a crate::image_staging::StagedDockerfile,
        context: std::os::fd::BorrowedFd<'a>,
        options: &'a BuildOptions,
    ) -> Self {
        Self {
            dockerfile,
            context,
            options,
        }
    }
}

/// The S1 harness's child-exec barrier (spec R25).
///
/// The harness installs the child end of a socket pair before the spawn; the
/// held build's `pre_exec` signals after `fchdir` and waits for one release byte
/// immediately before `exec`. Only a debug build arms it: the arming state and
/// the async-signal-safe helpers compile away under `--release`, so the closure
/// performs only `fchdir` there.
///
/// The protocol and the errnos are compiled under **both** profiles (M12, the
/// release-build regression): `pre_exec` cannot allocate after `fork`, so a
/// failure crosses back as a bare errno and [`barrier_failure`] names it in the
/// parent. Those two halves must agree in every profile a build can produce, so
/// the errnos live outside the debug-only state rather than disappearing with it.
pub(crate) mod child_exec_barrier {
    use std::os::fd::RawFd;

    /// The line the child writes once it is in the held directory.
    #[cfg(debug_assertions)]
    pub(crate) const READY: &[u8] = b"exec\n";
    /// The controller's release byte: exec.
    #[cfg(debug_assertions)]
    pub(crate) const GO: u8 = b'g';
    /// The errno a child returns when it cannot signal readiness. A bare number
    /// because `pre_exec` may not allocate (M12); `EPIPE` says "nobody is
    /// listening", which is what a dead controller end is.
    pub(crate) const SIGNAL_FAILED_ERRNO: i32 = libc::EPIPE;
    /// The errno a child returns when the controller aborts it before exec.
    pub(crate) const ABORTED_ERRNO: i32 = libc::ECANCELED;

    /// The process-global channel: one held spawn at a time, for tests only.
    #[cfg(debug_assertions)]
    static CHILD_END: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

    /// Arm the barrier for the next held spawn; the caller owns the controller
    /// end and must keep the descriptor open until the child is released.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn install(fd: RawFd) {
        CHILD_END.store(fd, std::sync::atomic::Ordering::SeqCst);
    }

    #[cfg(all(test, debug_assertions))]
    pub(crate) fn disarm() {
        CHILD_END.store(-1, std::sync::atomic::Ordering::SeqCst);
    }

    /// The armed descriptor, or `None` when nothing is armed. Statically `None`
    /// in a release build, which has no barrier to attribute an errno to.
    pub(crate) fn armed() -> Option<RawFd> {
        #[cfg(debug_assertions)]
        {
            match CHILD_END.load(std::sync::atomic::Ordering::SeqCst) {
                -1 => None,
                fd => Some(fd),
            }
        }
        #[cfg(not(debug_assertions))]
        {
            None
        }
    }

    /// Serializes the tests that drive the one process-global channel: the abort
    /// test and the S1 harness share this lock, so a run of one can never cross
    /// wires with a run of the other. A poisoned lock is recovered: the guard
    /// that held it disarms on drop, so the poison cannot mean a live barrier.
    #[cfg(all(test, debug_assertions))]
    pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        match ONE.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// An armed channel held for the length of one spawn: it keeps the child end
    /// open until the spawn has happened and disarms on drop, so an error path
    /// cannot leave a stale descriptor armed for the next test.
    #[cfg(all(test, debug_assertions))]
    pub(crate) struct Armed {
        _child: std::os::unix::net::UnixStream,
    }

    #[cfg(all(test, debug_assertions))]
    impl Armed {
        pub(crate) fn new(child: std::os::unix::net::UnixStream) -> Self {
            use std::os::fd::AsRawFd as _;
            install(child.as_raw_fd());
            Self { _child: child }
        }
    }

    #[cfg(all(test, debug_assertions))]
    impl Drop for Armed {
        fn drop(&mut self) {
            disarm();
        }
    }
}

/// The project route's export: the same `type=oci,dest=-` output as
/// [`export_archive`], with the child in the held context directory.
#[cfg(all(test, debug_assertions))]
pub(crate) async fn export_held(
    build: &HeldBuild<'_>,
    archive: std::fs::File,
) -> std::io::Result<i32> {
    export_held_with(&crate::image_acquire::ProductionAdapter, build, archive).await
}

pub(crate) async fn export_held_with(
    adapter: &dyn ImageAdapter,
    build: &HeldBuild<'_>,
    archive: std::fs::File,
) -> std::io::Result<i32> {
    run_tool(
        adapter,
        held_command(build, Output::OciArchive)?,
        Stdio::null(),
        crate::image_acquire::ToolOutput::File(archive),
    )
    .await
}

/// The project route's probe: the build itself with no image written anywhere,
/// with the child in the held context directory. Only a zero exit makes the
/// probe metadata — which the caller reads through the staging capability —
/// matter.
#[cfg(all(test, debug_assertions))]
pub(crate) async fn probe_held(build: &HeldBuild<'_>, metadata: &Path) -> std::io::Result<i32> {
    probe_held_with(&crate::image_acquire::ProductionAdapter, build, metadata).await
}

pub(crate) async fn probe_held_with(
    adapter: &dyn ImageAdapter,
    build: &HeldBuild<'_>,
    metadata: &Path,
) -> std::io::Result<i32> {
    run_tool(
        adapter,
        held_command(build, Output::Probe { metadata })?,
        Stdio::null(),
        crate::image_acquire::ToolOutput::Null,
    )
    .await
}

/// Run `command` through the injected archive-exporter adapter with the
/// caller's `stdin`/`stdout` and stderr inherited, returning Docker's exit
/// status and naming any armed child-exec barrier failure on the parent side.
async fn run_tool(
    adapter: &dyn ImageAdapter,
    command: tokio::process::Command,
    stdin: Stdio,
    stdout: crate::image_acquire::ToolOutput,
) -> std::io::Result<i32> {
    adapter
        .run_tool(crate::image_acquire::ToolInvocation {
            command,
            stdin,
            stdout,
            stderr: Stdio::inherit(),
        })
        .await
        .map_err(barrier_failure)
}

/// Name a child-exec barrier failure on the parent side (M12).
///
/// `pre_exec` runs between `fork` and `exec`, where allocating — as
/// `io::Error::other` with a string payload does — can deadlock a
/// multithreaded parent inside the allocator. So the child returns a bare errno
/// and the sentence lives here, where allocation is ordinary.
fn barrier_failure(error: std::io::Error) -> std::io::Error {
    match barrier_reason(error.raw_os_error()) {
        Some(reason) => std::io::Error::new(error.kind(), format!("{reason}: {error}")),
        None => error,
    }
}

/// The sentence for one barrier errno, or `None` when it is not the barrier's.
///
/// Only a spawn that had a barrier armed can carry one of these errnos: an
/// unrelated `EPIPE` from a plain spawn is its own error, and a release build
/// arms nothing at all, so the mapper claims nothing there.
fn barrier_reason(errno: Option<i32>) -> Option<&'static str> {
    child_exec_barrier::armed()?;
    match errno {
        Some(child_exec_barrier::SIGNAL_FAILED_ERRNO) => {
            Some("the child-exec barrier's signal failed")
        }
        Some(child_exec_barrier::ABORTED_ERRNO) => {
            Some("the child-exec barrier was aborted before exec")
        }
        _ => None,
    }
}

/// Docker's verdict on the launch-build probe. A nonzero exit is the build's own
/// failure (ADR-0061 §11): Docker reports a failing step and a rejected exporter
/// alike.
#[derive(Debug)]
pub(crate) enum ProbeRun {
    Failed(i32),
    /// Built; what the metadata said. Only `Ok` can lead to skipping the export.
    Built(Result<ManifestDigest, ProbeUnreported>),
}

/// Why a successful probe named no usable digest. Rendered only in a debug line.
#[derive(Debug)]
pub(crate) enum ProbeUnreported {
    /// The metadata file is missing or unreadable.
    Unreadable(std::io::Error),
    /// Not JSON, or `containerimage.digest` is not a string.
    Malformed(serde_json::Error),
    /// The key is absent.
    NoDigest,
    /// [`ManifestDigest::parse`] refused it.
    InvalidDigest,
}

impl std::fmt::Display for ProbeUnreported {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable(error) => {
                write!(
                    formatter,
                    "the probe metadata file could not be read: {error}"
                )
            }
            Self::Malformed(error) => {
                write!(
                    formatter,
                    "the probe metadata is not the expected build record: {error}"
                )
            }
            Self::NoDigest => {
                write!(
                    formatter,
                    "the probe metadata names no containerimage.digest"
                )
            }
            Self::InvalidDigest => write!(
                formatter,
                "the probe metadata's containerimage.digest is not a usable digest"
            ),
        }
    }
}

/// The one field of Docker's `--metadata-file` this launcher reads. Every other
/// key (`buildx.build.provenance`, `containerimage.descriptor`, `image.name`) is
/// ignored by serde's default.
#[derive(serde::Deserialize)]
struct ProbeMetadata {
    #[serde(rename = "containerimage.digest")]
    digest: Option<String>,
}

/// The pure half: the digest a probe's metadata bytes report.
pub(crate) fn reported_digest(metadata: &[u8]) -> Result<ManifestDigest, ProbeUnreported> {
    let parsed: ProbeMetadata =
        serde_json::from_slice(metadata).map_err(ProbeUnreported::Malformed)?;
    let digest = parsed.digest.ok_or(ProbeUnreported::NoDigest)?;
    ManifestDigest::parse(&digest).map_err(|_| ProbeUnreported::InvalidDigest)
}

/// `docker buildx build` for the typed and explicit routes: agent-vm's bounded
/// option surface plus the flags that make the output one anonymous
/// host-platform OCI image. Values cross `Command::arg`, never a shell.
/// `output` is the one thing that varies between the launch-build probe and the
/// export (ADR-0071 §4).
fn build_command(build: &DockerBuild<'_>, output: Output<'_>) -> tokio::process::Command {
    map_command(build.dockerfile, build.context, build.options, output)
}

/// The project route's command: the same argv as [`build_command`], with context
/// `.` plus one `pre_exec` `fchdir` to the held directory.
///
/// A pathname argument is deliberately not rendered from the held route here: the
/// staging chain owns those renders (R19), and this seam only decides the working
/// directory and the context operand.
fn held_command(
    build: &HeldBuild<'_>,
    output: Output<'_>,
) -> std::io::Result<tokio::process::Command> {
    let context = build.context.try_clone_to_owned()?;
    // One render per spawn: the staged entry is re-proved for the child that is
    // about to read it, never handed over as a pathname a caller kept.
    let dockerfile = build
        .dockerfile
        .render()
        .map_err(|error| std::io::Error::other(format!("{error:#}")))?;
    let mut command = map_command(
        Some(dockerfile.as_os_str()),
        OsStr::new("."),
        build.options,
        output,
    );
    #[cfg(debug_assertions)]
    let barrier = child_exec_barrier::armed();
    // SAFETY: this closure runs between `fork` and `exec` and calls only
    // async-signal-safe functions on descriptors it owns: `fchdir(2)` into the
    // held context, and — only when the debug-build S1 harness armed it — one
    // `write(2)` of the ready line and one blocking `read(2)` of the release
    // byte. It allocates nothing, locks nothing and logs nothing.
    unsafe {
        command.as_std_mut().pre_exec(move || {
            if libc::fchdir(context.as_raw_fd()) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            #[cfg(debug_assertions)]
            if let Some(fd) = barrier {
                // M12: the child may not allocate after `fork`, so a failure can
                // only carry an errno; [`barrier_failure`] names it in the parent.
                if !write_all(fd, child_exec_barrier::READY) {
                    return Err(std::io::Error::from_raw_os_error(
                        child_exec_barrier::SIGNAL_FAILED_ERRNO,
                    ));
                }
                if read_one(fd) != Some(child_exec_barrier::GO) {
                    return Err(std::io::Error::from_raw_os_error(
                        child_exec_barrier::ABORTED_ERRNO,
                    ));
                }
            }
            Ok(())
        });
    }
    Ok(command)
}

/// Debug-build-only helpers for the barrier: raw syscalls only, because they run
/// between `fork` and `exec`.
#[cfg(debug_assertions)]
fn write_all(fd: i32, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is a live slice this call owns and `fd` is a
        // descriptor this process holds for the child's lifetime.
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written <= 0 {
            return false;
        }
        bytes = &bytes[written as usize..];
    }
    true
}

#[cfg(debug_assertions)]
fn read_one(fd: i32) -> Option<u8> {
    let mut byte = 0_u8;
    loop {
        // SAFETY: `byte` is a live `u8`, the length is 1, and `fd` is as above.
        let read = unsafe { libc::read(fd, std::ptr::from_mut(&mut byte).cast(), 1) };
        if read == 1 {
            return Some(byte);
        }
        if read == 0 {
            return None;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return None;
        }
    }
}

/// One `docker buildx build` argv for every route. `dockerfile` and `context` are
/// the only values the routes answer differently.
fn map_command(
    dockerfile: Option<&OsStr>,
    context: &OsStr,
    options: &BuildOptions,
    output: Output<'_>,
) -> tokio::process::Command {
    let build = DockerBuild {
        dockerfile,
        context,
        options,
    };
    let build = &build;
    let mut command = tokio::process::Command::new("docker");
    command.args(["buildx", "build"]);
    if let Some(builder) = &build.options.builder {
        command.arg("--builder").arg(builder);
    }
    if let Some(dockerfile) = build.dockerfile {
        command.arg("-f").arg(dockerfile);
    }
    for build_arg in &build.options.build_args {
        command.arg("--build-arg").arg(build_arg);
    }
    for build_context in &build.options.build_contexts {
        command
            .arg("--build-context")
            .arg(build_context.as_os_str());
    }
    if let Some(target) = &build.options.target {
        command.arg("--target").arg(target);
    }
    if build.options.pull {
        command.arg("--pull");
    }
    if build.options.no_cache {
        command.arg("--no-cache");
    }
    if let Some(progress) = &build.options.progress {
        command.arg("--progress").arg(progress);
    }
    command
        .arg("--platform")
        .arg(host_linux_platform())
        // Disable attestations so the export is one runnable image rather than
        // an index with auxiliary attestation manifests the importer would have
        // to ignore.
        .arg("--provenance=false")
        .arg("--sbom=false");
    match output {
        Output::OciArchive => {
            command.arg("--output").arg(EXPORT_OUTPUT);
        }
        Output::Probe { metadata } => {
            // `--metadata-file` takes a plain path, so a comma or a non-UTF-8
            // staging path needs no CSV handling: it is one `OsStr` argument.
            command
                .arg("--output")
                .arg(PROBE_OUTPUT)
                .arg("--metadata-file")
                .arg(metadata);
        }
    }
    command.arg(build.context);
    command
}

// Only a debug build can run this evidence: the barrier it synchronizes on is
// compiled away under `--release`, so the harness has nothing to wait for there.
#[cfg(all(test, debug_assertions))]
mod s1_held_context;

/// M12: the held spawn's child-exec barrier may not allocate after `fork`, so a
/// failure crosses back as a bare errno and the parent names it. This drives the
/// *production* seam — `probe_held`, the real `pre_exec` and `run_status` — with
/// a stand-in `docker` that must never be executed when the barrier aborts.
#[cfg(all(test, debug_assertions))]
mod child_exec_barrier_abort {
    use super::*;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(
            &path,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
        )
        .unwrap();
        path
    }

    /// Abort the child after its readiness line: the spawn must fail with the
    /// parent-side sentence, and the stand-in `docker` must never run.
    #[test]
    fn an_aborted_held_spawn_is_named_by_the_parent() {
        let _serialized = child_exec_barrier::test_lock();
        let mut env = crate::test_env::guard();
        let root = tempfile::tempdir().unwrap();
        let bin = root.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let ran = root.path().join("docker-ran");
        write_script(
            &bin,
            "docker",
            &format!(
                "#!/bin/sh
touch {}
exit 0
",
                ran.to_str().expect("a UTF-8 fixture path")
            ),
        );
        env.set_var(
            "PATH",
            format!(
                "{}:/usr/bin:/bin",
                bin.to_str().expect("a UTF-8 fixture path")
            ),
        );

        // The production staging path, so `-f` is the capability a launch passes:
        // the runtime state is materialized and the leaf staged as a launch does.
        let context_dir = root.path().join("context");
        std::fs::create_dir(&context_dir).unwrap();
        let context = std::fs::File::open(&context_dir).unwrap();
        let state = root.path().join("state");
        std::fs::create_dir(&state).unwrap();
        env.set_var("AGENT_VM_STATE_DIR", &state);
        env.remove_var("AGENT_VM_SHARE_MSB_CACHE");
        let held = crate::config_pins::HeldContext::new(
            std::fs::File::open(&context_dir).unwrap().into(),
            context_dir.clone(),
        );
        let admitted = crate::image_staging::AdmittedStagingRoot::for_project(&held, None).unwrap();
        let runtime = admitted.materialize_runtime_state().unwrap();
        let staging = runtime.stage().unwrap();
        let staged = staging.write_dockerfile(b"FROM scratch\n").unwrap();
        let metadata = staging.metadata_arg().unwrap();
        let options = BuildOptions::default();
        let build = HeldBuild::new(&staged, context.as_fd(), &options);

        let (controller, child) = UnixStream::pair().unwrap();
        // Bounded waits: a controller that is never read from fails its own
        // deadline instead of parking the suite.
        controller
            .set_read_timeout(Some(Duration::from_secs(60)))
            .expect("read timeout");
        controller
            .set_write_timeout(Some(Duration::from_secs(60)))
            .expect("write timeout");
        let _armed = child_exec_barrier::Armed::new(child);

        let abort = std::thread::spawn(move || {
            use std::io::{BufRead as _, Write as _};
            let mut reader = std::io::BufReader::new(&controller);
            let mut line = String::new();
            reader.read_line(&mut line).expect("the readiness line");
            assert_eq!(line.as_bytes(), child_exec_barrier::READY);
            (&controller).write_all(b"x").expect("abort the child");
            (&controller).flush().unwrap();
        });
        let error = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(probe_held(&build, &metadata))
            .expect_err("an aborted barrier fails the spawn");
        abort.join().expect("the controller ran");
        let shown = error.to_string();
        assert!(
            shown.contains("the child-exec barrier was aborted before exec"),
            "{shown}"
        );
        assert!(!ran.exists(), "an aborted spawn never exec'd docker");
    }

    /// The two errnos the child can return map to their own sentences **while a
    /// barrier is armed**; with none armed they are ordinary spawn errors, and so
    /// is every other errno. This is the parent half of the agreement the
    /// release build checks by compiling: a release profile arms nothing, so it
    /// must attribute nothing.
    #[test]
    fn barrier_errnos_are_named_only_while_a_barrier_is_armed() {
        let _serialized = child_exec_barrier::test_lock();
        let shown =
            |errno: i32| barrier_failure(std::io::Error::from_raw_os_error(errno)).to_string();
        let plain = |errno: i32| std::io::Error::from_raw_os_error(errno).to_string();
        // No barrier: the barrier's own errnos are what they are on the wire.
        assert_eq!(
            shown(child_exec_barrier::ABORTED_ERRNO),
            plain(child_exec_barrier::ABORTED_ERRNO)
        );
        assert_eq!(
            shown(child_exec_barrier::SIGNAL_FAILED_ERRNO),
            plain(child_exec_barrier::SIGNAL_FAILED_ERRNO)
        );

        let (_controller, child) = UnixStream::pair().unwrap();
        let _armed = child_exec_barrier::Armed::new(child);
        assert!(
            shown(child_exec_barrier::ABORTED_ERRNO)
                .contains("the child-exec barrier was aborted before exec"),
            "{}",
            shown(child_exec_barrier::ABORTED_ERRNO)
        );
        assert!(
            shown(child_exec_barrier::SIGNAL_FAILED_ERRNO)
                .contains("the child-exec barrier's signal failed"),
            "{}",
            shown(child_exec_barrier::SIGNAL_FAILED_ERRNO)
        );
        // Armed, but not the barrier's errno: passed through unchanged.
        assert_eq!(shown(libc::ENOENT), plain(libc::ENOENT));
    }
}

/// The Linux platform Docker should export for: the host architecture, even on
/// macOS (the guest is always Linux). Derived from the runtime's own mapping so
/// there is no second architecture table.
fn host_linux_platform() -> String {
    let platform = microsandbox_image::Platform::host_linux();
    format!("{}/{}", platform.os, platform.arch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use std::os::unix::ffi::OsStringExt as _;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        args: Args,
    }

    fn parse(argv: &[&str]) -> Result<Args, clap::Error> {
        TestCli::try_parse_from(argv).map(|cli| cli.args)
    }

    // -- CLI surface -------------------------------------------------------

    #[test]
    fn tag_is_required() {
        assert!(parse(&["t"]).is_err());
        assert!(parse(&["t", "ctx"]).is_err());
    }

    #[test]
    fn defaults_are_a_dot_context_and_no_optional_flags() {
        let args = parse(&["t", "--tag", "my-app:dev"]).expect("minimal invocation parses");
        assert_eq!(args.context, OsString::from("."));
        assert!(args.dockerfile.is_none());
        assert!(args.options.build_args.is_empty());
        assert!(args.options.build_contexts.is_empty());
        assert!(args.options.target.is_none());
        assert!(args.options.builder.is_none());
        assert!(!args.options.pull);
        assert!(!args.options.no_cache);
        assert!(args.options.progress.is_none());
    }

    #[test]
    fn out_of_surface_options_are_usage_errors() {
        for argv in [
            vec!["t", "--tag", "a:1", "--platform", "linux/amd64"],
            vec!["t", "--tag", "a:1", "--output", "type=docker"],
            vec!["t", "--tag", "a:1", "--load"],
            vec!["t", "--tag", "a:1", "--push"],
            vec!["t", "--tag", "a:1", "ctx-a", "ctx-b"],
            vec!["t", "--tag", "a:1", "--unknown-flag"],
            vec!["t", "--tag", "a:1", "ctx", "--", "trailing"],
        ] {
            assert!(parse(&argv).is_err(), "{argv:?} must be a usage error");
        }
    }

    // -- command construction ---------------------------------------------

    fn argv_of(command: &tokio::process::Command) -> Vec<OsString> {
        command
            .as_std()
            .get_args()
            .map(|arg| arg.to_os_string())
            .collect()
    }

    /// Every value following a `--build-context` flag, in argv order. The whole
    /// sequence is the oracle: a presence-only check cannot see an extra pair
    /// or a deduplicated one.
    fn build_context_values(argv: &[OsString]) -> Vec<OsString> {
        argv.windows(2)
            .filter(|window| window[0] == "--build-context")
            .map(|window| window[1].clone())
            .collect()
    }

    fn docker_build_from_args<'a>(args: &'a Args) -> DockerBuild<'a> {
        DockerBuild {
            dockerfile: args.dockerfile.as_deref().map(Path::as_os_str),
            context: &args.context,
            options: &args.options,
        }
    }

    #[test]
    fn owned_output_and_platform_flags_are_always_present() {
        let args = parse(&["t", "--tag", "a:1"]).expect("parses");
        let build = docker_build_from_args(&args);
        let argv = argv_of(&build_command(&build, Output::OciArchive));
        let render = |argv: &[OsString]| {
            argv.iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
        };
        let rendered = render(&argv);

        assert_eq!(
            rendered
                .iter()
                .filter(|arg| arg.starts_with("linux/"))
                .count(),
            1,
            "exactly one host platform flag: {rendered:?}"
        );
        assert_eq!(
            rendered.iter().filter(|arg| **arg == "--platform").count(),
            1
        );
        assert!(rendered.iter().any(|arg| arg == "type=oci,dest=-"));
        assert!(rendered.iter().any(|arg| arg == "--provenance=false"));
        assert!(rendered.iter().any(|arg| arg == "--sbom=false"));
        // No output alias, no load/push, no injected base image.
        assert!(!rendered.iter().any(|arg| arg == "-t" || arg == "--tag"));
        assert!(
            !rendered
                .iter()
                .any(|arg| arg.contains("BASE_IMAGE") || arg.contains("type=docker"))
        );
    }

    #[test]
    fn optional_arguments_reach_docker_as_distinct_values() {
        let args = parse(&[
            "t",
            "--tag",
            "a:1",
            "-f",
            "Containerfile",
            "--build-arg",
            "A=one two",
            "--build-arg",
            "B=",
            "--build-arg",
            "C=a=b",
            "--build-context",
            "bin=out dir",
            "--build-context",
            "y=a=b",
            "--build-context",
            "alpine=docker-image://alpine:3.20",
            "--build-context",
            "x=a",
            "--build-context",
            "x=b",
            "--build-context",
            "alpine=a",
            "--build-context",
            "docker.io/library/alpine:latest=b",
            "--target",
            "stage",
            "--builder",
            "mybuilder",
            "--pull",
            "--no-cache",
            "--progress",
            "plain",
            "the context",
        ])
        .expect("parses");
        let build = docker_build_from_args(&args);
        let rendered: Vec<String> = argv_of(&build_command(&build, Output::OciArchive))
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();

        assert_eq!(rendered[0..2], ["buildx", "build"]);
        assert!(rendered.contains(&"--builder".to_string()));
        assert!(rendered.contains(&"mybuilder".to_string()));
        assert!(rendered.windows(2).any(|w| w == ["-f", "Containerfile"]));
        assert!(
            rendered
                .windows(2)
                .any(|w| w == ["--build-arg", "A=one two"]),
            "a value with a space is one argv element: {rendered:?}"
        );
        assert!(rendered.windows(2).any(|w| w == ["--build-arg", "B="]));
        assert!(rendered.windows(2).any(|w| w == ["--build-arg", "C=a=b"]));
        assert!(rendered.windows(2).any(|w| w == ["--target", "stage"]));
        let argv = argv_of(&build_command(&build, Output::OciArchive));
        assert_eq!(
            build_context_values(&argv),
            vec![
                OsString::from("bin=out dir"),
                OsString::from("y=a=b"),
                OsString::from("alpine=docker-image://alpine:3.20"),
                OsString::from("x=a"),
                OsString::from("x=b"),
                OsString::from("alpine=a"),
                OsString::from("docker.io/library/alpine:latest=b"),
            ],
            "the typed sequence, forwarded once each and in order: {rendered:?}"
        );
        assert!(rendered.contains(&"--pull".to_string()));
        assert!(rendered.contains(&"--no-cache".to_string()));
        assert!(rendered.windows(2).any(|w| w == ["--progress", "plain"]));
        assert_eq!(rendered.last().unwrap(), "the context");
    }

    #[test]
    fn no_dockerfile_flag_when_the_option_is_omitted() {
        let args = parse(&["t", "--tag", "a:1"]).expect("parses");
        let build = docker_build_from_args(&args);
        let rendered: Vec<String> = argv_of(&build_command(&build, Output::OciArchive))
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(!rendered.contains(&"-f".to_string()));
    }

    #[test]
    fn launch_build_argv_has_only_owned_flags_plus_file_and_context() {
        let options = BuildOptions::default();
        let build = DockerBuild {
            dockerfile: Some(OsStr::new("/abs/Dockerfile")),
            context: OsStr::new("/abs"),
            options: &options,
        };
        // Both runs of a launch build carry only these, plus their own output group.
        for argv in [
            argv_of(&build_command(&build, Output::OciArchive)),
            argv_of(&build_command(
                &build,
                Output::Probe {
                    metadata: Path::new("/abs/probe.json"),
                },
            )),
        ] {
            let rendered: Vec<String> = argv
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            assert_eq!(rendered[0..2], ["buildx", "build"]);
            assert_eq!(
                rendered
                    .windows(2)
                    .find(|w| w[0] == "-f")
                    .map(|w| w[1].as_str()),
                Some("/abs/Dockerfile")
            );
            assert_eq!(rendered.last().map(String::as_str), Some("/abs"));
            assert!(!rendered.iter().any(|arg| arg == "-t"
                || arg == "--tag"
                || arg == "--builder"
                || arg == "--build-context"
                || arg == "--progress"));
        }
    }

    /// The one contiguous occurrence of `group` in `argv`, as an index.
    fn group_at(argv: &[OsString], group: &[OsString]) -> usize {
        let positions: Vec<usize> = (0..=argv.len().saturating_sub(group.len()))
            .filter(|&index| argv[index..index + group.len()] == *group)
            .collect();
        assert_eq!(
            positions.len(),
            1,
            "the group {group:?} must occur exactly once in {argv:?}"
        );
        positions[0]
    }

    /// `argv` with its one `group` removed, plus where the group was.
    fn without_group(argv: &[OsString], group: &[OsString]) -> (Vec<OsString>, usize) {
        let index = group_at(argv, group);
        let mut rest = argv.to_vec();
        rest.drain(index..index + group.len());
        (rest, index)
    }

    fn group(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    /// The launch-build probe and the export differ in exactly one place: the
    /// output group (R2, Q10, ADR-0071 §4). Every other flag — builder, build
    /// args, contexts, target, pull, no-cache, progress, platform, provenance,
    /// SBOM, file, context — is shared because it comes from one function.
    #[test]
    fn probe_and_export_differ_only_in_their_output_group() {
        const METADATA: &str = "/tmp/lb/probe.json";
        let launch_options = BuildOptions::default();
        let launch = DockerBuild {
            dockerfile: Some(OsStr::new("/abs/Dockerfile")),
            context: OsStr::new("/abs"),
            options: &launch_options,
        };
        let full_args = parse(&[
            "t",
            "--tag",
            "a:1",
            "-f",
            "Containerfile",
            "--build-arg",
            "A=one two",
            "--build-context",
            "bin=out dir",
            "--target",
            "stage",
            "--builder",
            "mybuilder",
            "--pull",
            "--no-cache",
            "--progress",
            "plain",
            "the context",
        ])
        .expect("parses");
        let full = docker_build_from_args(&full_args);

        for (name, build) in [("launch default", &launch), ("every option", &full)] {
            let export = argv_of(&build_command(build, Output::OciArchive));
            let probe = argv_of(&build_command(
                build,
                Output::Probe {
                    metadata: Path::new(METADATA),
                },
            ));
            let (export_rest, export_at) =
                without_group(&export, &group(&["--output", EXPORT_OUTPUT]));
            let (probe_rest, probe_at) = without_group(
                &probe,
                &group(&["--output", PROBE_OUTPUT, "--metadata-file", METADATA]),
            );
            assert_eq!(
                export_rest, probe_rest,
                "{name}: the two runs share the whole argv apart from their output group"
            );
            assert_eq!(
                export_at, probe_at,
                "{name}: the output group sits at the same position"
            );
            assert_eq!(
                export_at,
                export_rest.len() - 1,
                "{name}: the output group is immediately before the context: {export_rest:?}"
            );
        }
    }

    /// The probe writes no image and hands Docker the metadata path as one whole
    /// argv element, however odd that path is.
    #[test]
    fn probe_output_writes_no_image_and_passes_the_metadata_path_whole() {
        let options = BuildOptions::default();
        let build = DockerBuild {
            dockerfile: Some(OsStr::new("/abs/Dockerfile")),
            context: OsStr::new("/abs"),
            options: &options,
        };
        for raw in [
            OsString::from("/m d,ir/probe.json"),
            OsString::from_vec(b"/m\x80dir/probe.json".to_vec()),
        ] {
            let metadata = PathBuf::from(&raw);
            let argv = argv_of(&build_command(
                &build,
                Output::Probe {
                    metadata: &metadata,
                },
            ));
            let output = vec![
                OsString::from("--output"),
                OsString::from(PROBE_OUTPUT),
                OsString::from("--metadata-file"),
                raw.clone(),
            ];
            let (rest, at) = without_group(&argv, &output);
            assert_eq!(
                at,
                rest.len() - 1,
                "{raw:?}: the probe group precedes the context"
            );
            let rendered: Vec<String> = argv
                .iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            let output_value = &rendered[at + 1];
            assert!(
                output_value.contains("store=false"),
                "{raw:?}: the probe writes no Docker-store image: {output_value}"
            );
            assert!(
                output_value.contains("oci-mediatypes=true"),
                "{raw:?}: the probe reports the OCI manifest digest: {output_value}"
            );
            for absent in ["-t", "--tag", "--load", "--push"] {
                assert!(
                    !argv.iter().any(|arg| arg == absent),
                    "{raw:?}: a probe names no destination ({absent}): {rendered:?}"
                );
            }
            for absent in ["type=docker", "name="] {
                assert!(
                    !rendered.iter().any(|arg| arg.contains(absent)),
                    "{raw:?}: a probe has no {absent}: {rendered:?}"
                );
            }
        }
    }

    /// Only the documented key counts, and no odd JSON panics.
    #[test]
    fn reported_digest_reads_only_containerimage_digest() {
        let digest = format!("sha256:d435b1ad{}", "0".repeat(56));
        // A trimmed metadata file of the shape Docker writes: unknown keys are
        // ignored, including the descriptor's own digest.
        let colima = format!(
            r#"{{
  "buildx.build.provenance": {{"buildType": "https://mobyproject.org/buildkit@v1", "materials": []}},
  "buildx.build.ref": "colima/colima/abc123",
  "containerimage.config.digest": "{digest}",
  "containerimage.descriptor": {{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "{digest}", "size": 1583, "platform": {{"architecture": "arm64", "os": "linux"}}}},
  "containerimage.digest": "{digest}",
  "image.name": "moby-dangling@{digest}"
}}"#
        );
        assert_eq!(
            reported_digest(colima.as_bytes()).unwrap().as_str(),
            digest,
            "the documented key, whatever else the record holds"
        );

        // Uppercase hex is folded, as every other digest path does.
        let upper = format!(
            "{{\"containerimage.digest\":\"sha256:{}\"}}",
            "AB".repeat(32)
        );
        assert_eq!(
            reported_digest(upper.as_bytes()).unwrap().as_str(),
            format!("sha256:{}", "ab".repeat(32))
        );

        let descriptor_only = format!(
            "{{\"containerimage.descriptor\":{{\"digest\":\"sha256:{}\"}}}}",
            "0".repeat(64)
        );
        let table: [(&[u8], &str, bool); 6] = [
            (b"{}", "no digest", false),
            (descriptor_only.as_bytes(), "descriptor only", false),
            (b"{\"containerimage.digest\":5}", "not a string", true),
            (b"[]", "not an object", true),
            (b"not json", "not JSON", true),
            (b"", "empty", true),
        ];
        for (bytes, why, malformed) in table {
            match reported_digest(bytes) {
                Err(ProbeUnreported::NoDigest) if !malformed => {}
                Err(ProbeUnreported::Malformed(_)) if malformed => {}
                other => panic!(
                    "{why}: expected {} , got {other:?}",
                    if malformed { "Malformed" } else { "NoDigest" }
                ),
            }
        }
        match reported_digest(b"{\"containerimage.digest\":\"sha256:abc\"}") {
            Err(ProbeUnreported::InvalidDigest) => {}
            other => panic!("a malformed digest is its own reason, got {other:?}"),
        }
    }

    // -- build contexts ----------------------------------------------------

    #[test]
    fn build_context_needs_a_name_and_a_path() {
        for (raw, reason) in [
            ("x", "expected NAME=PATH"),
            ("=p", "NAME is empty; expected NAME=PATH"),
            ("=", "NAME is empty; expected NAME=PATH"),
            ("n=", "PATH is empty; expected NAME=PATH"),
        ] {
            let error = match parse(&["t", "--tag", "a:1", "--build-context", raw]) {
                Ok(_) => panic!("{raw} must be a usage error"),
                Err(error) => error,
            };
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ValueValidation,
                "{raw}"
            );
            assert_eq!(error.exit_code(), 2, "{raw}");
            let rendered = error.to_string();
            assert!(
                rendered.contains("--build-context <NAME=PATH>"),
                "{raw}: {rendered}"
            );
            assert!(rendered.contains(reason), "{raw}: {rendered}");
        }
        // A second `=` belongs to PATH, and a one-byte PATH is enough.
        for raw in ["a=b", "y==", "a==b"] {
            let args = parse(&["t", "--tag", "a:1", "--build-context", raw])
                .unwrap_or_else(|error| panic!("{raw} must be accepted: {error}"));
            assert_eq!(args.options.build_contexts.len(), 1, "{raw}");
        }
    }

    #[test]
    fn build_context_decision_table() {
        // The erased kernel over all eight fact rows: acceptance is exactly the
        // conjunction, so no row can lean on Docker's name or path grammar.
        for bits in 0..8 {
            let facts = BuildContextFacts {
                has_separator: bits & 1 != 0,
                name_nonempty: bits & 2 != 0,
                path_nonempty: bits & 4 != 0,
            };
            assert_eq!(
                build_context_is_acceptable(facts),
                bits == 7,
                "row {bits:03b}"
            );
        }
    }

    #[test]
    fn build_context_bytes_reach_docker_unjudged() {
        for raw in [
            OsString::from_vec(b"n\x80=p\x81".to_vec()),
            OsString::from("Bad Name=."),
        ] {
            let args = TestCli::try_parse_from([
                OsString::from("t"),
                OsString::from("--tag"),
                OsString::from("a:1"),
                OsString::from("--build-context"),
                raw.clone(),
            ])
            .unwrap_or_else(|error| panic!("{raw:?} must be accepted: {error}"))
            .args;
            let build = docker_build_from_args(&args);
            let argv = argv_of(&build_command(&build, Output::OciArchive));
            assert_eq!(
                build_context_values(&argv),
                vec![raw],
                "the identical bytes reach Docker"
            );
        }
    }

    #[test]
    fn usage_names_every_build_option() {
        use clap::CommandFactory as _;
        #[derive(Parser)]
        struct OptionsCli {
            #[command(flatten)]
            options: BuildOptions,
        }
        // USAGE.md is the canonical option surface (ADR-0035), and the
        // launch-build section enumerates what it lacks; both must name every flag.
        let usage = include_str!("../../../USAGE.md");
        let after = |marker: &str| &usage[usage.find(marker).expect(marker)..];
        let synopsis = {
            let block = after("The bounded option surface is:");
            &block[..block.find("\n```\n").expect("synopsis fence")]
        };
        let launch = {
            let block = after("- **No build options.**");
            &block[..block.find(';').expect("launch list end")]
        };
        for long in OptionsCli::command()
            .get_arguments()
            .filter_map(clap::Arg::get_long)
        {
            let flag = format!("--{long}");
            assert!(synopsis.contains(&flag), "USAGE synopsis lacks {flag}");
            assert!(
                launch.contains(&format!("`{flag}`")),
                "launch-build list lacks {flag}"
            );
        }
    }

    #[test]
    fn platform_matches_the_running_host() {
        let expected = match std::env::consts::ARCH {
            "x86_64" => "linux/amd64",
            "aarch64" => "linux/arm64",
            other => panic!("unexpected test architecture {other}"),
        };
        assert_eq!(host_linux_platform(), expected);
    }

    /// The archive-exporter adapter seam: an in-process build over tempdir roots
    /// and the in-memory adapter, with no fake Docker subprocess and no socket
    /// gate, publishes and approves exactly the fixture archive.
    #[tokio::test]
    async fn in_memory_archive_exporter_builds_and_approves_in_process() {
        use crate::image_acquire::test_adapter::{FixtureImage, MemoryImageAdapter};

        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let cache = root.path().join("cache");
        let project_dir = root.path().join("project");
        std::fs::create_dir_all(&project_dir).unwrap();
        let project = crate::project::ProjectDir::from_path_for_tests(&project_dir).unwrap();
        let adapter = MemoryImageAdapter::new();
        let fixture = FixtureImage::from_marker("adapter-build");
        adapter.set_tool_archive(&fixture);
        let authority = ImageAuthority::rooted(home.clone(), cache.clone(), adapter.clone());
        let args = Args {
            tag: "app:dev".parse().unwrap(),
            dockerfile: None,
            options: BuildOptions::default(),
            context: std::ffi::OsString::from("."),
        };
        let code = run_with_authority(authority, args, Ok(project))
            .await
            .unwrap();
        assert_eq!(code, 0);
        let calls = adapter.tool_log();
        assert_eq!(calls.len(), 1, "one archive export: {calls:?}");
        assert_eq!(calls[0].argv.first().map(String::as_str), Some("buildx"));
        let store: serde_json::Value = serde_json::from_slice(
            &std::fs::read(home.join(".config/agent-vm/image-pins.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            store["pins"][0]["manifest_digest"],
            serde_json::json!(fixture.manifest_digest)
        );
        let cached = microsandbox_image::GlobalCache::new(&cache)
            .unwrap()
            .image_metadata_path(&"docker.io/library/app:dev".parse().unwrap());
        assert!(cached.exists(), "the result was published into the cache");
    }
}
