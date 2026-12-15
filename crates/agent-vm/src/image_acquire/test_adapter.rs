//! In-memory registry and archive-exporter adapter for in-process tests.
//!
//! The adapter serves prebuilt OCI archive bytes as registry pulls (still
//! materialized by the real native cache) and answers the Docker CLI commands
//! with in-memory archive/digest fixtures. No network listener, fake `docker`
//! binary or debug socket checkpoint is involved.
#![cfg(test)]

use super::*;

use microsandbox_image::{ImageLoadOptions, PullResult};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// One OCI archive served by the in-memory registry.
#[derive(Clone)]
pub(crate) struct FixtureImage {
    pub(crate) bytes: Arc<Vec<u8>>,
    pub(crate) manifest_digest: String,
}

impl FixtureImage {
    /// Write a fresh archive fixture with `marker` and return its in-memory
    /// bytes plus its measured manifest digest.
    pub(crate) fn from_marker(marker: &str) -> Self {
        Self::from_spec(crate::image_publish::test_archive::ArchiveSpec {
            marker: marker.to_owned(),
            ..Default::default()
        })
    }

    pub(crate) fn foreign_platform(marker: &str) -> Self {
        use crate::image_publish::test_archive::{ArchiveSpec, PlatformSpec};
        Self::from_spec(ArchiveSpec {
            marker: marker.to_owned(),
            config_platform: PlatformSpec::Foreign,
            descriptor_platform: PlatformSpec::Host,
            ..Default::default()
        })
    }

    pub(crate) fn from_spec(spec: crate::image_publish::test_archive::ArchiveSpec) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let written = crate::image_publish::test_archive::write(&dir.path().join("a.tar"), &spec);
        let bytes = std::fs::read(&written.path).unwrap();
        Self {
            bytes: Arc::new(bytes),
            manifest_digest: written.manifest_digest,
        }
    }
}

/// One step of a pull script. Steps are consumed in order for the requested
/// reference (or the `*` wildcard queue when no exact key matches).
#[derive(Clone)]
pub(crate) enum PullStep {
    Serve(FixtureImage),
    Fail(&'static str),
    Pause {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        then: Box<PullStep>,
    },
}

impl PullStep {
    pub(crate) fn pause(
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
        then: PullStep,
    ) -> Self {
        Self::Pause {
            entered,
            release,
            then: Box::new(then),
        }
    }
}

/// One recorded tool invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ToolCall {
    pub(crate) argv: Vec<String>,
}

pub(crate) struct MemoryImageAdapter {
    steps: Mutex<HashMap<String, VecDeque<PullStep>>>,
    wildcard: Mutex<VecDeque<PullStep>>,
    pulls: AtomicUsize,
    archive_for_tools: Mutex<Option<Arc<Vec<u8>>>>,
    probe_digest: Mutex<Option<String>>,
    tool_exit: AtomicI32,
    tool_log: Mutex<Vec<ToolCall>>,
    archive_counter: AtomicUsize,
}

impl MemoryImageAdapter {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            steps: Mutex::new(HashMap::new()),
            wildcard: Mutex::new(VecDeque::new()),
            pulls: AtomicUsize::new(0),
            archive_for_tools: Mutex::new(None),
            probe_digest: Mutex::new(None),
            tool_exit: AtomicI32::new(0),
            tool_log: Mutex::new(Vec::new()),
            archive_counter: AtomicUsize::new(0),
        })
    }

    /// Queue pull steps for one exact reference spelling (the canonical whole
    /// reference requested by the caller).
    pub(crate) fn queue(&self, reference: &str, steps: impl IntoIterator<Item = PullStep>) {
        let mut queues = self.steps.lock().unwrap();
        queues
            .entry(reference.to_owned())
            .or_default()
            .extend(steps);
    }

    /// Queue pull steps that apply to any reference.
    pub(crate) fn queue_any(&self, steps: impl IntoIterator<Item = PullStep>) {
        self.wildcard.lock().unwrap().extend(steps);
    }

    pub(crate) fn pull_count(&self) -> usize {
        self.pulls.load(Ordering::SeqCst)
    }

    pub(crate) fn set_tool_archive(&self, image: &FixtureImage) {
        *self.archive_for_tools.lock().unwrap() = Some(Arc::clone(&image.bytes));
    }

    pub(crate) fn set_probe_digest(&self, digest: &str) {
        *self.probe_digest.lock().unwrap() = Some(digest.to_owned());
    }

    pub(crate) fn tool_log(&self) -> Vec<ToolCall> {
        self.tool_log.lock().unwrap().clone()
    }

    fn next_step(&self, reference: &str) -> Option<PullStep> {
        {
            let mut queues = self.steps.lock().unwrap();
            if let Some(queue) = queues.get_mut(reference)
                && let Some(step) = queue.pop_front()
            {
                return Some(step);
            }
        }
        self.wildcard.lock().unwrap().pop_front()
    }

    async fn run_step(
        &self,
        request: &PullRequest<'_>,
        step: PullStep,
    ) -> Result<PullResult, AcquireError> {
        match step {
            PullStep::Serve(image) => self.materialize(request, &image).await,
            PullStep::Fail(reason) => Err(AcquireError::Native {
                stage: AcquireStage::Pull,
                source: ImageError::Io(std::io::Error::other(reason)),
            }),
            PullStep::Pause {
                entered,
                release,
                then,
            } => {
                entered.notify_one();
                release.notified().await;
                Box::pin(self.run_step(request, *then)).await
            }
        }
    }

    async fn materialize(
        &self,
        request: &PullRequest<'_>,
        image: &FixtureImage,
    ) -> Result<PullResult, AcquireError> {
        let archive_dir = request.cache_dir.join(".agent-vm-test-archives");
        std::fs::create_dir_all(&archive_dir).map_err(|error| AcquireError::Native {
            stage: AcquireStage::CachePreparation,
            source: ImageError::Io(error),
        })?;
        let index = self.archive_counter.fetch_add(1, Ordering::SeqCst);
        let archive_path = archive_dir.join(format!("pull-{index}.tar"));
        std::fs::write(&archive_path, image.bytes.as_slice()).map_err(|error| {
            AcquireError::Native {
                stage: AcquireStage::CachePreparation,
                source: ImageError::Io(error),
            }
        })?;
        let loaded = microsandbox_image::load_archive(
            request.cache_dir,
            &archive_path,
            ImageLoadOptions {
                tags: vec![request.reference.to_string()],
                progress: None,
            },
        )
        .await
        .map_err(|source| AcquireError::Native {
            stage: AcquireStage::Pull,
            source,
        })?;
        let metadata = loaded
            .into_iter()
            .next()
            .ok_or(AcquireError::Identity)?
            .metadata;
        let manifest_digest = metadata
            .manifest_digest
            .parse()
            .map_err(|_| AcquireError::Identity)?;
        let layer_diff_ids = metadata
            .layers
            .iter()
            .map(|layer| layer.diff_id.parse().map_err(|_| AcquireError::Identity))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PullResult {
            layer_diff_ids,
            config: metadata.config.clone(),
            manifest_digest,
            cached: false,
        })
    }

    fn write_archive(&self, output: &ToolOutput) {
        let Some(bytes) = self.archive_for_tools.lock().unwrap().clone() else {
            return;
        };
        match output {
            ToolOutput::File(file) => {
                use std::io::Write as _;
                let mut file = file;
                file.write_all(bytes.as_slice()).unwrap();
            }
            ToolOutput::Inherit | ToolOutput::Null => {}
        }
    }

    fn answer_probe(&self, metadata_path: &Path) {
        let digest = self.probe_digest.lock().unwrap().clone();
        if let Some(digest) = digest {
            let body = serde_json::json!({"containerimage.digest": digest});
            std::fs::write(metadata_path, serde_json::to_vec(&body).unwrap()).unwrap();
        }
    }
}

impl ImageAdapter for MemoryImageAdapter {
    fn pull<'a>(
        &'a self,
        request: PullRequest<'a>,
    ) -> AdapterFuture<'a, Result<PullResult, AcquireError>> {
        Box::pin(async move {
            self.pulls.fetch_add(1, Ordering::SeqCst);
            let reference = request.reference.to_string();
            if let Some(step) = self.next_step(&reference) {
                self.run_step(&request, step).await
            } else if let Some(step) = self.next_step("*") {
                self.run_step(&request, step).await
            } else {
                Err(AcquireError::NotCached)
            }
        })
    }

    fn run_tool<'a>(
        &'a self,
        invocation: ToolInvocation,
    ) -> AdapterFuture<'a, std::io::Result<i32>> {
        Box::pin(async move {
            let ToolInvocation {
                command,
                stdin: _,
                stdout,
                stderr: _,
            } = invocation;
            let argv: Vec<String> = command
                .as_std()
                .get_args()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect();
            self.tool_log
                .lock()
                .unwrap()
                .push(ToolCall { argv: argv.clone() });
            if argv.first().is_some_and(|arg| arg == "buildx") {
                let is_probe = argv.iter().any(|arg| arg.contains("type=image"));
                if is_probe {
                    if let Some(index) = argv.iter().position(|arg| arg == "--metadata-file")
                        && let Some(path) = argv.get(index + 1)
                    {
                        self.answer_probe(Path::new(path));
                    }
                } else {
                    self.write_archive(&stdout);
                }
            } else if argv.first().is_some_and(|arg| arg == "image")
                && argv.get(1).is_some_and(|arg| arg == "save")
            {
                if let Some(index) = argv.iter().position(|arg| arg == "--output")
                    && let Some(path) = argv.get(index + 1)
                {
                    let output = ToolOutput::File(std::fs::File::create(path)?);
                    self.write_archive(&output);
                }
            } else {
                return Err(std::io::Error::other(format!(
                    "unexpected tool invocation: {argv:?}"
                )));
            }
            Ok(self.tool_exit.load(Ordering::SeqCst))
        })
    }
}
