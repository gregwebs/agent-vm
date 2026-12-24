//! How a receipt's content arrived, so that restoring it after an archive alias
//! also restores whether the SDK may serve it.
//!
//! A file of its own, beside the receipt, rather than a receipt field: receipts
//! are `deny_unknown_fields` and an unreadable one is a hard error, so a field
//! would break every approved image on a downgrade. An older agent-vm never
//! opens this directory.
//!
//! A record only ever tightens: `Authenticated` replaces anything, otherwise the
//! first one stands. No record means `Unknown`. Callers hold the acquired
//! reference's guard to write. A present but unreadable record is an error, as
//! for receipts, because overwriting it could relax it.

use std::path::{Path, PathBuf};

use microsandbox_image::{CacheAuthProvenance, Platform};
use serde::{Deserialize, Serialize};

use super::receipt::{
    ContentIdentity, MAX_RECEIPT_BYTES, Receipt, ReceiptError, create_private_directory,
};
use super::reference::PinnedReference;

pub(super) const PROVENANCE_DIRECTORY: &str = "agent-vm-content-provenance";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    /// A record left behind by other content under this key says nothing.
    content: ContentIdentity,
    pull_auth: CacheAuthProvenance,
}

fn path(cache_dir: &Path, acquired: &PinnedReference) -> PathBuf {
    let receipt = Receipt::path(cache_dir, acquired, &Platform::host_linux());
    let mut path = cache_dir.join(PROVENANCE_DIRECTORY);
    path.extend(receipt.file_name());
    path
}

pub(super) fn read(
    cache_dir: &Path,
    acquired: &PinnedReference,
    content: &ContentIdentity,
) -> Result<Option<CacheAuthProvenance>, ReceiptError> {
    let Some(bytes) = crate::host_paths::read_optional_bounded_regular_file_no_follow(
        &path(cache_dir, acquired),
        MAX_RECEIPT_BYTES,
    )
    .map_err(|_| ReceiptError::Io)?
    else {
        return Ok(None);
    };
    let record: Record = serde_json::from_slice(&bytes).map_err(|_| ReceiptError::Corrupt)?;
    Ok((record.content == *content).then_some(record.pull_auth))
}

/// Add what was `observed` about this content to its record.
pub(super) fn learn(
    cache_dir: &Path,
    acquired: &PinnedReference,
    content: ContentIdentity,
    observed: CacheAuthProvenance,
) -> Result<(), ReceiptError> {
    let recorded = read(cache_dir, acquired, &content)?;
    let tightens = observed == CacheAuthProvenance::Authenticated && recorded != Some(observed);
    if observed.is_unknown() || (recorded.is_some() && !tightens) {
        return Ok(());
    }
    let bytes = serde_json::to_vec(&Record {
        content,
        pull_auth: observed,
    })
    .map_err(|_| ReceiptError::Encode)?;
    create_private_directory(&cache_dir.join(PROVENANCE_DIRECTORY))?;
    crate::host_paths::atomic_write(&path(cache_dir, acquired), &bytes, 0o600)
        .map_err(|_| ReceiptError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image_acquire::reference::{CanonicalOciReference, ValidatedDigest};
    use CacheAuthProvenance::{Anonymous, Authenticated, LocalArchive, Unknown};

    fn acquired() -> PinnedReference {
        let digest = ValidatedDigest::parse(&format!("sha256:{}", "a".repeat(64))).unwrap();
        CanonicalOciReference::parse("localhost:5000/a:tag")
            .unwrap()
            .with_digest(&digest)
            .unwrap()
    }

    fn content(config: &str) -> ContentIdentity {
        ContentIdentity {
            config_digest: config.to_owned(),
            diff_ids: Vec::new(),
        }
    }

    #[test]
    fn a_record_is_learned_once_and_only_tightens() {
        let directory = tempfile::tempdir().unwrap();
        for (observed, recorded) in [
            (Unknown, None),
            (LocalArchive, Some(LocalArchive)),
            (Anonymous, Some(LocalArchive)),
            (Unknown, Some(LocalArchive)),
            (Authenticated, Some(Authenticated)),
            (Anonymous, Some(Authenticated)),
            (LocalArchive, Some(Authenticated)),
            (Unknown, Some(Authenticated)),
        ] {
            learn(directory.path(), &acquired(), content("c"), observed).unwrap();
            assert_eq!(
                read(directory.path(), &acquired(), &content("c")).unwrap(),
                recorded,
                "after observing {observed:?}"
            );
        }
    }

    #[test]
    fn a_record_of_other_content_says_nothing() {
        let directory = tempfile::tempdir().unwrap();
        learn(directory.path(), &acquired(), content("c"), Anonymous).unwrap();
        assert_eq!(
            read(directory.path(), &acquired(), &content("d")).unwrap(),
            None
        );
    }

    #[test]
    fn an_unreadable_record_is_an_error_and_is_not_overwritten() {
        let directory = tempfile::tempdir().unwrap();
        learn(directory.path(), &acquired(), content("c"), Authenticated).unwrap();
        let path = path(directory.path(), &acquired());
        std::fs::write(&path, b"{}").unwrap();
        assert_eq!(
            learn(directory.path(), &acquired(), content("c"), Anonymous),
            Err(ReceiptError::Corrupt)
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
    }
}
