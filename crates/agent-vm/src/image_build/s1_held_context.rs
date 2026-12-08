//! S1 (spec R25, ADR-0087 Decision 2): the evidence run against the **real**
//! Docker client and buildx.
//!
//! # What this proves
//!
//! For the probe and the export **separately**: a baseline build of the held
//! context directory, then a build in which the controller renames the lexical
//! route that directory was named by and replaces it with a directory holding a
//! different sentinel — after the child's `fchdir` signal and before its release.
//! The displaced build must produce the baseline image, or fail attributably
//! after that barrier. The evidence is the probe metadata digest and the exported
//! OCI archive's manifest and layer: the sentinel inside the layer is the
//! original one, never the replacement.
//!
//! It runs through the production seam it is titled for: [`super::HeldBuild`],
//! [`super::probe_held`], [`super::export_held`] and
//! [`crate::image_staging::ProjectStaging`], i.e. the same
//! `Command::new("docker")` discovery, the same argv builder, the same
//! `pre_exec` `fchdir` and the same context `.` a launch uses. A fake client is
//! not evidence and this test never substitutes one: it fails when Docker is
//! missing.
//!
//! # Running it
//!
//! `#[ignore]`d because it needs a working Docker and buildx:
//!
//! ```text
//! cargo test -p agent-vm --locked --bin agent-vm s1_held_context -- --ignored --nocapture --test-threads=1
//! ```
//!
//! One test thread is required: the barrier is a debug-build process global
//! (`super::child_exec_barrier`), so two concurrent held builds would share one
//! signal channel. `S1_EVIDENCE=/path/to/file` also writes the transcript there.

use std::io::{BufRead as _, Read as _, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use super::{BuildOptions, HeldBuild, child_exec_barrier, export_held, probe_held};
use crate::image_staging::ProjectStaging;

const SENTINEL_A: &str = "S1-SENTINEL-A-846";
const SENTINEL_B: &str = "S1-SENTINEL-B-846";
/// A context whose one copied file carries the sentinel into the image layer.
const DOCKERFILE: &[u8] = b"FROM scratch\nCOPY sentinel /sentinel\n";

/// The S1 invocation's options: **no cache** (spec R25/S1, H6), so a baseline is
/// a real build and a displaced run cannot be answered from a cached `COPY`.
fn evidence_options() -> BuildOptions {
    BuildOptions {
        no_cache: true,
        // With the cache off, each build writes its own config timestamp, so two
        // builds of identical content would report different manifest digests
        // and the probe/export comparison would prove nothing. `SOURCE_DATE_EPOCH`
        // is BuildKit's documented way to pin it.
        build_args: vec![std::ffi::OsString::from("SOURCE_DATE_EPOCH=0")],
        ..BuildOptions::default()
    }
}

struct Fixture {
    base: tempfile::TempDir,
    provenance: String,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let base = tempfile::tempdir().expect("create the S1 fixture");
        let context = base.path().join(name);
        std::fs::create_dir(&context).expect("create the context");
        std::fs::write(context.join("sentinel"), format!("{SENTINEL_A}\n"))
            .expect("write the sentinel");
        // BuildKit keeps a copied file's mtime in the layer, so an unpinned mtime
        // would make two identical builds differ. Pin it for the comparison.
        let touched = Command::new("touch")
            .args(["-t", "200001010000"])
            .arg(context.join("sentinel"))
            .status()
            .expect("touch the sentinel");
        assert!(touched.success(), "touch failed");
        Self {
            base,
            provenance: String::new(),
        }
    }

    fn context(&self, name: &str) -> PathBuf {
        self.base.path().join(name)
    }

    /// The staging leaf, through the **production** constructors: `MSB_HOME` is
    /// this fixture's base (so admission walks the real route), the held context
    /// is the build's own directory, and the runtime state is materialized and
    /// staged exactly as a launch does. No test-only constructor exists (M14).
    fn staging(&self, context: &str) -> ProjectStaging {
        let mut env = crate::test_env::guard();
        env.set_var("AGENT_VM_STATE_DIR", self.base.path());
        let held = crate::config_pins::HeldContext::new(
            std::fs::File::open(self.context(context))
                .expect("open the held context")
                .into(),
            self.context(context),
        );
        let admitted = crate::image_staging::AdmittedStagingRoot::for_project(&held, None)
            .expect("admit the staging route");
        let runtime = admitted
            .materialize_runtime_state()
            .expect("materialize the runtime state");
        runtime.stage().expect("create the staging leaf")
    }

    fn record_provenance(&mut self) -> String {
        let mut out = String::new();
        for args in [
            vec!["version", "--format", "{{json .}}"],
            vec!["buildx", "version"],
            vec!["context", "show"],
        ] {
            let output = Command::new("docker")
                .args(&args)
                .output()
                .expect("docker is required for S1 evidence");
            out.push_str(&format!(
                "$ docker {}\n{}\n{}\n",
                args.join(" "),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        // H6: the *resolved* paths, not only the version strings, so the
        // evidence names which client and plugin produced it. `command -v` is
        // the shell's own resolution; the buildx plugin path is what the CLI
        // would exec.
        for script in [
            "command -v docker",
            "command -v docker-buildx || true",
            "ls -l \"$(command -v docker)\"",
            "docker info --format '{{.ClientInfo.Plugins}}' 2>/dev/null || true",
        ] {
            let output = Command::new("/bin/sh")
                .args(["-c", script])
                .output()
                .expect("a shell is required for S1 provenance");
            out.push_str(&format!(
                "$ {script}\n{}\n{}\n",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        self.provenance = out.clone();
        out
    }
}

/// One probe of `context`, with the barrier armed when `displace` is `Some`.
///
/// The controller runs on a blocking thread and the probe stays on this async
/// task, so nothing here needs a `'static` borrow of the fixture.
async fn probe(fixture: &Fixture, name: &str, displace: Option<(&Path, &Path)>) -> String {
    let staging = fixture.staging(name);
    let staged = staging.write_dockerfile(DOCKERFILE).expect("stage bytes");
    let metadata = staging.metadata_arg().expect("the metadata path");
    let context = std::fs::File::open(fixture.context(name)).expect("open the held context");
    let options = evidence_options();
    let build = HeldBuild::new(&staged, context.as_fd(), &options);
    let exit = match displace {
        None => probe_held(&build, &metadata).await.expect("probe"),
        Some((route, held)) => {
            let (mut barrier, child) = armed();
            let (route, held) = (route.to_path_buf(), held.to_path_buf());
            let controller = tokio::task::spawn_blocking(move || {
                barrier.wait_ready();
                displace_route(&route, &held);
                barrier.release();
                child
            });
            let exit = probe_held(&build, &metadata).await.expect("probe");
            controller.await.expect("controller thread");
            exit
        }
    };
    if exit != 0 {
        return format!("FAILED(exit {exit})");
    }
    // The production consumer: metadata is read through the staging capability,
    // which revalidates the chain first.
    match staging
        .read_probe_metadata()
        .expect("the staging chain is intact")
    {
        Ok(bytes) => match super::reported_digest(&bytes) {
            Ok(digest) => digest.to_string(),
            Err(reason) => format!("PROBE-UNREPORTED({reason})"),
        },
        Err(reason) => format!("PROBE-UNREPORTED({reason})"),
    }
}

/// One export of `context`, with the barrier armed when `displace` is `Some`.
async fn export(
    fixture: &Fixture,
    name: &str,
    displace: Option<(&Path, &Path)>,
) -> (String, Vec<u8>) {
    let staging = fixture.staging(name);
    let staged = staging.write_dockerfile(DOCKERFILE).expect("stage bytes");
    let context = std::fs::File::open(fixture.context(name)).expect("open the held context");
    let options = evidence_options();
    let build = HeldBuild::new(&staged, context.as_fd(), &options);
    let writer = staging.export_writer().expect("export writer");
    let exit = match displace {
        None => export_held(&build, writer).await.expect("export"),
        Some((route, held)) => {
            let (mut barrier, child) = armed();
            let (route, held) = (route.to_path_buf(), held.to_path_buf());
            let controller = tokio::task::spawn_blocking(move || {
                barrier.wait_ready();
                displace_route(&route, &held);
                barrier.release();
                child
            });
            let exit = export_held(&build, writer).await.expect("export");
            controller.await.expect("controller thread");
            exit
        }
    };
    let archive = std::fs::read(staging.archive_for_publish().expect("the staged archive"))
        .expect("read the archive");
    (format!("exit {exit}"), archive)
}

/// Rename the lexical route and put a directory holding the other sentinel there.
fn displace_route(route: &Path, held: &Path) {
    std::fs::rename(route, held).expect("rename the lexical route");
    std::fs::create_dir(route).expect("recreate the lexical route");
    std::fs::write(route.join("sentinel"), format!("{SENTINEL_B}\n"))
        .expect("write the replacement sentinel");
}

/// The OCI index manifest digest and the concatenated layer contents of one
/// exported archive.
fn archive_facts(archive: &[u8]) -> (String, Vec<u8>) {
    let mut tar = tar::Archive::new(archive);
    let mut index = Vec::new();
    let mut layers = Vec::new();
    for entry in tar.entries().expect("read the archive") {
        let mut entry = entry.expect("archive entry");
        let path = entry.path().expect("entry path").to_path_buf();
        let mut blob = Vec::new();
        entry
            .read_to_end(&mut blob)
            .expect("read the archive entry");
        if path == Path::new("index.json") {
            index = blob;
            continue;
        }
        if path
            .parent()
            .is_some_and(|parent| parent.ends_with("blobs/sha256"))
        {
            // A layer is gzip'd; the config and manifest blobs are not, and
            // `gzip -dc` failing on them is how this tells them apart without a
            // second media-type table.
            let blob_path = std::env::temp_dir().join(format!(
                "s1-layer-{}.gz",
                path.file_name().unwrap_or_default().to_string_lossy()
            ));
            std::fs::write(&blob_path, &blob).expect("write layer blob");
            let decompressed = Command::new("gzip")
                .arg("-dc")
                .arg(&blob_path)
                .output()
                .expect("gzip -dc");
            let _ = std::fs::remove_file(&blob_path);
            if decompressed.status.success() {
                layers.extend_from_slice(&decompressed.stdout);
            }
        }
    }
    let digest = serde_json::from_slice::<serde_json::Value>(&index)
        .ok()
        .and_then(|index| index["manifests"][0]["digest"].as_str().map(str::to_owned))
        .unwrap_or_else(|| "MISSING".to_owned());
    (digest, layers)
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// The test's side of the barrier: a controller over a socket pair whose child
/// end is armed for the next held spawn.
mod barrier {
    use super::*;

    pub(super) struct Controller {
        stream: UnixStream,
    }

    pub(super) fn pair() -> (Controller, child_exec_barrier::Armed) {
        let (controller, child) = UnixStream::pair().expect("socket pair");
        controller
            .set_read_timeout(Some(Duration::from_secs(300)))
            .expect("read timeout");
        controller
            .set_write_timeout(Some(Duration::from_secs(300)))
            .expect("write timeout");
        (
            Controller { stream: controller },
            child_exec_barrier::Armed::new(child),
        )
    }

    impl Controller {
        pub(super) fn wait_ready(&mut self) {
            let mut line = String::new();
            let mut reader = std::io::BufReader::new(&self.stream);
            reader.read_line(&mut line).expect("read the barrier line");
            assert_eq!(
                line.as_bytes(),
                child_exec_barrier::READY,
                "the child signalled {line:?}"
            );
        }

        pub(super) fn release(&mut self) {
            self.stream
                .write_all(&[child_exec_barrier::GO])
                .expect("release the child");
            self.stream.flush().expect("flush the release");
        }
    }
}

fn armed() -> (barrier::Controller, child_exec_barrier::Armed) {
    barrier::pair()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "S1 evidence: requires a real Docker client and buildx"]
// The barrier is one process-global channel, so the runs are serialized; holding
// the guard across the awaits is the point of the lock.
#[allow(clippy::await_holding_lock)]
async fn the_real_client_builds_the_held_context_across_a_lexical_displacement() {
    let _serialized = child_exec_barrier::test_lock();
    let mut provenance_fixture = Fixture::new("context");
    let provenance = provenance_fixture.record_provenance();
    drop(provenance_fixture);

    // Each run gets its own fixture: a displaced run renames its context route.
    let baseline_probe = {
        let fixture = Fixture::new("context");
        probe(&fixture, "context", None).await
    };
    assert!(
        baseline_probe.starts_with("sha256:"),
        "the baseline probe must report a digest: {baseline_probe}"
    );
    let (baseline_status, baseline_archive) = {
        let fixture = Fixture::new("context");
        export(&fixture, "context", None).await
    };
    let (baseline_manifest, baseline_layers) = archive_facts(&baseline_archive);
    assert_eq!(baseline_status, "exit 0", "the baseline export failed");
    assert_eq!(
        baseline_manifest, baseline_probe,
        "the baseline export is not the image the probe reported"
    );
    assert!(
        contains(&baseline_layers, SENTINEL_A),
        "the baseline layer does not carry the original sentinel"
    );

    // Probe: the lexical route is displaced after `fchdir` and before `exec`.
    let displaced_probe = {
        let fixture = Fixture::new("context");
        let route = fixture.context("context");
        let held = fixture.base.path().join("context.held");
        probe(&fixture, "context", Some((route.as_path(), held.as_path()))).await
    };
    assert_eq!(
        displaced_probe, baseline_probe,
        "the displaced probe did not build the held context"
    );

    // Export: the same displacement, separately for the export.
    let (displaced_status, displaced_archive) = {
        let fixture = Fixture::new("context");
        let route = fixture.context("context");
        let held = fixture.base.path().join("context.held");
        export(&fixture, "context", Some((route.as_path(), held.as_path()))).await
    };
    let (displaced_manifest, displaced_layers) = archive_facts(&displaced_archive);
    assert_eq!(displaced_status, "exit 0", "the displaced export failed");
    assert_eq!(
        displaced_manifest, baseline_probe,
        "the displaced export is not the baseline image"
    );
    assert!(
        contains(&displaced_layers, SENTINEL_A) && !contains(&displaced_layers, SENTINEL_B),
        "the displaced layer is not the original context's bytes"
    );

    let evidence = format!(
        "== provenance ==\n{provenance}\n\
         == probe ==\nbaseline: {baseline_probe}\ndisplaced: {displaced_probe}\n\
         == export ==\nbaseline: {baseline_status} manifest {baseline_manifest} layer has A: {}\n\
         displaced: {displaced_status} manifest {displaced_manifest} layer has A: {} B: {}\n",
        contains(&baseline_layers, SENTINEL_A),
        contains(&displaced_layers, SENTINEL_A),
        contains(&displaced_layers, SENTINEL_B),
    );
    if let Some(path) = std::env::var_os("S1_EVIDENCE") {
        std::fs::write(&path, &evidence).expect("write the evidence file");
    }
    eprintln!("{evidence}");
}
