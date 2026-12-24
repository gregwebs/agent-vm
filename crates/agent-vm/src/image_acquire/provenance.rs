//! Whether the SDK will serve a cached entry.
//!
//! agent-vm reads cache content regardless of `pull_auth`; the SDK's create
//! serves only `Anonymous` and `LocalArchive` entries without going to the
//! registry. Entries cached by an earlier release record nothing, which reads as
//! `Unknown`. agent-vm never stamps such an entry on its own: nothing proves it
//! was not fetched with credentials.

use microsandbox_image::{CacheAuthProvenance, GlobalCache, PullOptions, PullPolicy, Registry};

use super::reference::CanonicalOciReference;
use super::{
    AcquireError, AcquireStage, ContentIdentity, ImageAcquisition, PinnedReference, ReferenceGuard,
    read_pull_auth,
};

impl ImageAcquisition {
    fn cache(&self) -> Result<GlobalCache, AcquireError> {
        GlobalCache::new(&self.cache_dir()?).map_err(|source| AcquireError::Native {
            stage: AcquireStage::CachePreparation,
            source,
        })
    }

    /// The SDK's own cache-only read, as `PullPolicy::Never` performs it.
    pub(crate) fn sdk_serves(&self, reference: &PinnedReference) -> Result<bool, AcquireError> {
        let options = PullOptions {
            pull_policy: PullPolicy::Never,
            ..Default::default()
        };
        Ok(matches!(
            Registry::pull_cached(&self.cache()?, reference.reference(), &options),
            Ok(Some(_))
        ))
    }

    /// Give an `approved` entry with no record the one `published` carries, only
    /// if both hold the same config and layers: the operator has then supplied
    /// that content. The caller holds the shared publication barrier.
    pub(crate) async fn adopt_provenance(
        &self,
        approved: &PinnedReference,
        published: &CanonicalOciReference,
    ) -> Result<(), AcquireError> {
        let cache = self.cache()?;
        let reference = approved.reference();
        let _guard = ReferenceGuard::acquire_quiet(&cache.image_metadata_path(reference)).await?;
        let read = |reference| {
            cache
                .read_image_metadata(reference)
                .map_err(|source| AcquireError::Native {
                    stage: AcquireStage::CanonicalPublication,
                    source,
                })
        };
        let (Some(stored), Some(supplied)) = (read(reference)?, read(published.reference())?)
        else {
            return Ok(());
        };
        let Some(incoming) = read_pull_auth(&cache, published.reference()) else {
            return Ok(());
        };
        if ContentIdentity::of(&stored) == ContentIdentity::of(&supplied)
            && supplies_missing_provenance(read_pull_auth(&cache, reference), incoming)
        {
            cache
                .write_image_metadata_with_provenance_async(reference, &stored, incoming)
                .await
                .map_err(|source| AcquireError::Native {
                    stage: AcquireStage::CanonicalPublication,
                    source,
                })?;
        }
        Ok(())
    }

    pub(crate) fn lacks_provenance(
        &self,
        reference: &PinnedReference,
    ) -> Result<bool, AcquireError> {
        Ok(read_pull_auth(&self.cache()?, reference.reference())
            == Some(CacheAuthProvenance::Unknown))
    }
}

/// Whether rewriting an otherwise identical entry makes it servable. Only fills
/// an absent record; an `Authenticated` one is never relaxed.
pub(super) fn supplies_missing_provenance(
    stored: Option<CacheAuthProvenance>,
    incoming: CacheAuthProvenance,
) -> bool {
    stored == Some(CacheAuthProvenance::Unknown) && incoming.allows_unauthenticated_cache_hit()
}
