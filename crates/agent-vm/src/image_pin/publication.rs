//! The result reference an explicit `image build`/`image import` names is the one
//! reference that command approves (#391). The command that supplied the bytes is
//! the consent: nothing is asked, but the change is rendered before it is
//! committed.
//!
//! # One workflow owns the barrier handoff
//!
//! [`ApprovedPublication::publish_and_approve`] calls
//! [`crate::image_publish::ImageTarget::publish`], which holds the cache's
//! exclusive barrier and releases it before returning the barrier-free
//! [`Published`] token. Only then does the workflow take the shared read-back
//! barrier through `approve_published`. No caller orders these locks: the
//! low-level approval is private to this module, and the workflow owns both
//! phases in one method.
//!
//! # Why the read-back is cache-only
//!
//! A miss must never become a registry pull: that would replace the alias this
//! command just published and approve bytes the operator never supplied.

use std::path::Path;

use anyhow::{Context as _, Result, anyhow};

use super::completion::{CommitReport, finish_publication};
use super::*;
use crate::image_publish::{ImageTarget, PublishPurpose, Published, ResultReference, Staging};

/// One explicit `image build`/`image import` publication workflow.
///
/// [`Self::begin`] resolves the cache target and checks the approval store
/// before any Docker work or staging. [`Self::publish_and_approve`] owns the
/// `EX → drop → SH` barrier handoff, the result approval, and the completion
/// report in one call.
pub(crate) struct ApprovedPublication {
    authority: ImageAuthority,
    target: ImageTarget,
    result: ResultReference,
    scope: PublicationScope,
}

impl ApprovedPublication {
    /// The rooted form for in-process callers. No ambient `$HOME`/`$MSB_HOME`
    /// is read and no database preflight runs.
    pub(crate) async fn begin_with(
        authority: ImageAuthority,
        result: &ResultReference,
        project: &ProjectDir,
    ) -> Result<Self> {
        let target = authority.image_target()?;
        let scope = publication_preflight(&authority, result, project)?;
        Ok(Self {
            authority,
            target,
            result: result.clone(),
            scope,
        })
    }

    /// Stage an archive for this publication; only verbs that write one need it.
    pub(crate) fn stage(&self) -> Result<Staging> {
        self.target.stage()
    }

    /// Publish `archive`, release the exclusive barrier, read the result back
    /// under the shared barrier, approve it, and finish the command.
    ///
    /// The `EX -> drop -> SH` transition stays inside this method:
    /// `ImageTarget::publish` releases the exclusive guard before it returns,
    /// and the shared read-back runs only afterwards. The notice closure runs
    /// after the commit; its result is reporting, never part of the commit.
    pub(crate) async fn publish_and_approve(
        self,
        archive: &Path,
        publish_context: &'static str,
        notice: impl FnOnce() -> Option<String>,
    ) -> Result<i32> {
        let published = self
            .target
            .publish(archive, &self.result, PublishPurpose::Approval)
            .await
            .context(publish_context)?;
        #[allow(clippy::disallowed_methods)]
        // this workflow is the explicit verbs' approval decision (#391).
        let report = approve_published(&self.authority, &published, &self.scope).await?;
        Ok(finish_publication(report, notice()))
    }
}

/// The key a publication preflight checked, carried to the approval that
/// follows the Docker run: a build/import approves under the project and
/// result key its own preflight checked, however long Docker ran in between.
pub(crate) struct PublicationScope {
    key: PinKey,
}

/// A bounded advisory check before any Docker work or publication: refuse early
/// when HOME is unusable or the store is unreadable/damaged/locked. A pass does
/// not promise the later commit can be saved (write permission, capacity,
/// revisions and concurrent writers are only known at commit). The observation
/// is discarded: the predecessor is re-read after the read-back.
fn publication_preflight(
    authority: &ImageAuthority,
    result: &ResultReference,
    project: &ProjectDir,
) -> Result<PublicationScope> {
    let target = OciTarget::parse(result.as_str())
        .map_err(|_| anyhow!("the result reference is not a usable OCI target"))?;
    let key = PinKey::new(&ProjectId::of(project), &target)?;
    authority.lookup(&key).map(drop).context(
        "checking the project image approval before publishing; nothing was built or imported",
    )?;
    Ok(PublicationScope { key })
}

/// Approve the published result and claim Output for it.
///
/// The returned report covers only **post-rename** reporting; a `?` here is a
/// precommit failure, which is why the ordinary "approval was not updated"
/// context still wraps it.
async fn approve_published(
    authority: &ImageAuthority,
    published: &Published,
    scope: &PublicationScope,
) -> Result<CommitReport> {
    let label = ImageLabel::for_result_reference(&published.target().canonical().whole());
    approve(authority, published, &label, scope)
        .await
        .with_context(|| crate::image_publish::approval_not_updated(label.text()))
}

async fn approve(
    authority: &ImageAuthority,
    published: &Published,
    label: &ImageLabel,
    scope: &PublicationScope,
) -> Result<CommitReport> {
    let prepared = acquire_or_render(
        authority,
        published.target(),
        label,
        Rendering::Publication,
        AcquireMode::CachedOnly,
    )
    .await?;
    if prepared.image().acquired_digest() != published.digest() {
        return Err(moved_before_approval());
    }
    let candidate = ValidatedCandidate::from_image(prepared.image(), &scope.key.project)?;
    if candidate.key != scope.key {
        return Err(anyhow!(
            "internal error: the published result is not the reference the preflight checked"
        ));
    }
    store::candidate_ready()?;
    let approval = match authority.lookup(&candidate.key)? {
        Some(pin) if pin.digest == candidate.digest => Approval::equivalent(&pin, &candidate),
        Some(pin) => {
            if same_cached_content(authority, &pin, &candidate, label).await? {
                adopt_provenance(authority, &pin, published, label).await?;
                Approval::equivalent(&pin, &candidate)
            } else {
                approval::approve_publication(&candidate, Some(pin), label.text())?
            }
        }
        None => approval::approve_publication(&candidate, None, label.text())?,
    };
    // Committed under the read-back's shared barrier, like a launch's first pin:
    // no exclusive publisher can intervene. A concurrent refresh (also shared)
    // may move the alias; the frozen `repo@digest` candidate and the CAS cover it.
    // Build and import share one Output slot and never select Boot.
    let report = match commit(
        authority,
        &candidate,
        &approval,
        DefaultAction::None,
        RoleClaim::Claim(Role::Output),
    )? {
        store::CommitOutcome::Committed(completion) => completion.report,
        store::CommitOutcome::Conflict => {
            return Err(anyhow!(
                "image approval is stale; retry the explicit operation"
            ));
        }
    };
    drop(prepared);
    Ok(report)
}

/// An equivalent publication keeps the approved digest, so that entry is the one
/// a launch boots and the one that must learn where its content came from.
async fn adopt_provenance(
    authority: &ImageAuthority,
    pin: &ApprovedPin,
    published: &Published,
    label: &ImageLabel,
) -> Result<()> {
    let approved = pin.immutable_reference()?;
    let target = OciTarget::parse(approved.as_str()).map_err(|_| approval_unusable())?;
    let approved = target
        .canonical()
        .with_digest(&pin.digest)
        .map_err(|_| approval_unusable())?;
    authority
        .acquisition()
        .adopt_provenance(&approved, published.target().canonical())
        .await
        .map_err(|error| render_failure(label, Rendering::Publication, target.source_text(), error))
}

/// Cache-only equivalence: an approved digest whose content is not in this cache
/// is not evidence of equality, so it is a replacement — never a registry fetch.
async fn same_cached_content(
    authority: &ImageAuthority,
    pin: &ApprovedPin,
    candidate: &ValidatedCandidate,
    label: &ImageLabel,
) -> Result<bool> {
    let approved = pin.immutable_reference()?;
    let target = OciTarget::parse(approved.as_str()).map_err(|_| approval_unusable())?;
    match authority
        .acquisition()
        .acquire(&target, label, AcquireMode::CachedOnly)
        .await
    {
        Ok(prepared) => {
            let identity = prepared.image().content_identity();
            Ok(content_is_equivalent(ContentFacts {
                config_equal: identity.config_digest == candidate.identity.config_digest,
                layers_equal: identity.diff_ids == candidate.identity.diff_ids,
            }))
        }
        Err(AcquireError::NotCached) => Ok(false),
        Err(error) => Err(render_failure(
            label,
            Rendering::Publication,
            target.source_text(),
            error,
        )),
    }
}

fn moved_before_approval() -> anyhow::Error {
    anyhow!(
        "the result reference changed in the image cache before it could be approved (another \
         publication or acquisition moved it); re-run the command"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_acquire::test_adapter::MemoryImageAdapter;
    use crate::image_publish::test_archive;

    fn fixture_archive(root: &Path, marker: &str) -> (std::path::PathBuf, String) {
        let written = test_archive::write(
            &root.join(format!("{marker}.tar")),
            &test_archive::ArchiveSpec {
                marker: marker.to_owned(),
                ..Default::default()
            },
        );
        (written.path, written.manifest_digest)
    }

    /// R2/D1: the read-back is pinned to what publication reported, not to
    /// whatever the cache key names now. A concurrent alias overwrite between
    /// publication and approval must refuse, not approve C under T.
    #[tokio::test]
    async fn a_result_moved_before_read_back_is_not_approved_in_process() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path().join("home");
        let cache = root.path().join("cache");
        let project_dir = root.path().join("project");
        std::fs::create_dir_all(&project_dir).unwrap();
        let project = crate::project::ProjectDir::from_path_for_tests(&project_dir).unwrap();
        let authority =
            ImageAuthority::rooted(home.clone(), cache.clone(), MemoryImageAdapter::new());
        let (c_archive, c_digest) = fixture_archive(root.path(), "moved-c");
        let (b_archive, b_digest) = fixture_archive(root.path(), "moved-b");
        let other: ResultReference = "app:other".parse().unwrap();
        let tag: ResultReference = "app:subject".parse().unwrap();
        let target = authority.image_target().unwrap();

        // Materialize C under `:other` and B under `:subject`.
        target
            .publish(&c_archive, &other, PublishPurpose::Approval)
            .await
            .unwrap();
        let published = target
            .publish(&b_archive, &tag, PublishPurpose::Approval)
            .await
            .unwrap();
        assert_eq!(published.digest().as_str(), b_digest);

        let scope = publication_preflight(&authority, &tag, &project).unwrap();
        let other_key = other.as_str().parse().unwrap();
        let subject_key = tag.as_str().parse().unwrap();
        let cache = microsandbox_image::GlobalCache::new(&authority.cache_dir()).unwrap();
        let c_metadata = cache.image_metadata_path(&other_key);
        let b_metadata = cache.image_metadata_path(&subject_key);
        assert_ne!(c_metadata, b_metadata, "the two references have two keys");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&c_metadata).unwrap())
                .unwrap()["manifest_digest"],
            serde_json::json!(c_digest)
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&b_metadata).unwrap())
                .unwrap()["manifest_digest"],
            serde_json::json!(b_digest)
        );
        std::fs::copy(&c_metadata, &b_metadata).unwrap();

        #[allow(clippy::disallowed_methods)] // the test drives the workflow step directly
        let error = approve_published(&authority, &published, &scope)
            .await
            .expect_err("a moved result must not be approved");
        let shown = format!("{error:#}");
        assert!(
            shown.contains("changed in the image cache before it could be approved"),
            "{shown}"
        );
        assert!(shown.contains("approval was not updated"), "{shown}");
        let key = PinKey::new(
            &ProjectId::of(&project),
            &OciTarget::parse(tag.as_str()).unwrap(),
        )
        .unwrap();
        assert!(
            authority.lookup(&key).unwrap().is_none(),
            "nothing is approved for T"
        );
    }
}
