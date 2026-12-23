//! Cache entries written before the SDK recorded `pull_auth` read as `Unknown`,
//! which the SDK refuses to serve. Each test ends at the SDK's own cache read,
//! not at agent-vm's: the two disagreeing is the failure these cover.

use std::path::Path;

use microsandbox_image::{CacheAuthProvenance, GlobalCache, PullOptions, PullPolicy, Registry};

use super::in_process_tests::{authority_with, boot_for, project_at, write_fixture_archive};
use super::*;
use crate::image_acquire::test_adapter::{FixtureImage, MemoryImageAdapter, PullStep};
use crate::image_publish::{PublishPurpose, ResultReference};

/// What the old pin left behind: the same entries, with no `pull_auth`.
fn strip_provenance(cache_dir: &Path) {
    for entry in std::fs::read_dir(cache_dir.join("manifests")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("pull_auth");
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
    }
}

/// The SDK's warm path for `PullPolicy::Never` and unauthenticated `IfMissing`.
async fn sdk_serves(cache_dir: &Path, reference: &str) -> bool {
    Registry::pull_cached_async(
        &GlobalCache::new(cache_dir).unwrap(),
        &reference.parse().unwrap(),
        &PullOptions {
            pull_policy: PullPolicy::Never,
            ..Default::default()
        },
    )
    .await
    .unwrap()
    .is_some()
}

async fn publish_and_approve(
    authority: &ImageAuthority,
    archive: &Path,
    result: &ResultReference,
    project: &ProjectDir,
) {
    ApprovedPublication::begin_with(authority.clone(), result, project)
        .await
        .unwrap()
        .publish_and_approve(archive, "importing image", || None)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_registry_pin_cached_without_provenance_is_reacquired_by_digest() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path());
    let adapter = MemoryImageAdapter::new();
    let authority = authority_with(
        root.path(),
        &root.path().join("home"),
        "cache",
        adapter.clone(),
    );
    let tag = "registry.test/images:legacy";
    let fixture = FixtureImage::from_marker("legacy-registry");
    adapter.queue(tag, [PullStep::Serve(fixture.clone())]);
    drop(
        authority
            .prepare_selected(&boot_for(tag), &project)
            .await
            .unwrap(),
    );
    strip_provenance(&authority.cache_dir());

    adapter.queue_any([PullStep::Serve(fixture.clone())]);
    let prepared = authority
        .prepare_selected(&boot_for(tag), &project)
        .await
        .unwrap();

    assert_eq!(
        prepared.sdk_reference(),
        format!("registry.test/images@{}", fixture.manifest_digest),
        "the approval is unchanged"
    );
    assert!(sdk_serves(&authority.cache_dir(), prepared.sdk_reference()).await);
    assert_eq!(adapter.pull_count(), 2);
}

#[tokio::test]
async fn a_local_result_cached_without_provenance_names_the_rebuild_step() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path());
    let adapter = MemoryImageAdapter::new();
    let authority = authority_with(
        root.path(),
        &root.path().join("home"),
        "cache",
        adapter.clone(),
    );
    let fixture = FixtureImage::from_marker("legacy-local");
    let archive = write_fixture_archive(root.path(), "a.tar", &fixture);
    let result: ResultReference = "app:dev".parse().unwrap();
    publish_and_approve(&authority, &archive, &result, &project).await;
    strip_provenance(&authority.cache_dir());

    adapter.queue_any([PullStep::Fail("Not authorized")]);
    let error = match authority
        .prepare_selected(&boot_for("app:dev"), &project)
        .await
    {
        Ok(_) => panic!("nothing can supply a local image"),
        Err(error) => format!("{error:#}"),
    };

    assert!(error.contains("earlier agent-vm release"), "{error}");
    assert!(error.contains("agent-vm image import"), "{error}");
    assert!(error.contains("agent-vm image build"), "{error}");
    let pinned = format!("docker.io/library/app@{}", fixture.manifest_digest);
    assert!(
        !sdk_serves(&authority.cache_dir(), &pinned).await,
        "a failed reacquisition must not make the entry servable"
    );

    // The step the message names: identical content, published again.
    publish_and_approve(&authority, &archive, &result, &project).await;
    let pulls = adapter.pull_count();
    let prepared = authority
        .prepare_selected(&boot_for("app:dev"), &project)
        .await
        .unwrap();
    assert!(sdk_serves(&authority.cache_dir(), prepared.sdk_reference()).await);
    assert_eq!(adapter.pull_count(), pulls);
}

#[tokio::test]
#[allow(clippy::disallowed_methods)] // the launch-build decision under test
async fn a_launch_build_cached_without_provenance_is_exported_again() {
    let root = tempfile::tempdir().unwrap();
    let authority = authority_with(
        root.path(),
        &root.path().join("home"),
        "cache",
        MemoryImageAdapter::new(),
    );
    let fixture = FixtureImage::from_marker("legacy-launch-build");
    let archive = write_fixture_archive(root.path(), "a.tar", &fixture);
    let result: ResultReference = "agent-vm.invalid/dockerfile/legacy:latest".parse().unwrap();
    let label = ImageLabel::for_result_reference(result.as_str());
    let digest = crate::image_acquire::ValidatedDigest::parse(&fixture.manifest_digest).unwrap();
    let origin = crate::launch_build::BuildOrigin::Typed("Dockerfile".into());
    let publish = async || {
        UnpinnedPublication::begin_with(authority.clone())
            .unwrap()
            .publish_unpinned(
                &archive,
                &result,
                PublishPurpose::LaunchBuild { origin: &origin },
                &label,
            )
            .await
            .unwrap()
    };
    publish().await;
    strip_provenance(&authority.cache_dir());

    assert!(
        matches!(
            authority
                .cached_unpinned(&result, &digest, &label)
                .await
                .unwrap(),
            ProbedCache::Miss
        ),
        "an entry the SDK cannot serve is not a probe hit"
    );
    let built = publish().await;
    let prepared = authority.prepare_unpinned(&built, &label).await.unwrap();
    assert!(sdk_serves(&authority.cache_dir(), prepared.sdk_reference()).await);
}

/// Same config and layers under another manifest digest: what another builder or
/// compression, or a switch between `image build` and a Docker save, produces.
fn equivalent_fixtures(marker: &str) -> (FixtureImage, FixtureImage) {
    use crate::image_publish::test_archive::ArchiveSpec;
    let spec = ArchiveSpec {
        marker: marker.to_owned(),
        ..Default::default()
    };
    let other = FixtureImage::from_spec(ArchiveSpec {
        manifest_annotation: Some("rebuilt".to_owned()),
        ..spec.clone()
    });
    let first = FixtureImage::from_spec(spec);
    assert_ne!(first.manifest_digest, other.manifest_digest);
    (first, other)
}

async fn record_provenance(cache_dir: &Path, reference: &str, provenance: CacheAuthProvenance) {
    let cache = GlobalCache::new(cache_dir).unwrap();
    let reference = reference.parse().unwrap();
    let metadata = cache.read_image_metadata(&reference).unwrap().unwrap();
    cache
        .write_image_metadata_with_provenance_async(&reference, &metadata, provenance)
        .await
        .unwrap();
}

#[tokio::test]
async fn rerunning_an_import_with_another_manifest_digest_heals_the_approved_image() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path());
    let adapter = MemoryImageAdapter::new();
    let authority = authority_with(
        root.path(),
        &root.path().join("home"),
        "cache",
        adapter.clone(),
    );
    let (old, new) = equivalent_fixtures("legacy-rebuilt");
    let result: ResultReference = "app:dev".parse().unwrap();
    let archive = write_fixture_archive(root.path(), "a.tar", &old);
    publish_and_approve(&authority, &archive, &result, &project).await;
    strip_provenance(&authority.cache_dir());

    let archive = write_fixture_archive(root.path(), "b.tar", &new);
    publish_and_approve(&authority, &archive, &result, &project).await;
    let prepared = authority
        .prepare_selected(&boot_for("app:dev"), &project)
        .await
        .unwrap();

    assert_eq!(
        prepared.sdk_reference(),
        format!("docker.io/library/app@{}", old.manifest_digest),
        "equivalent content keeps the approval"
    );
    assert!(sdk_serves(&authority.cache_dir(), prepared.sdk_reference()).await);
    assert_eq!(adapter.pull_count(), 0);
}

#[tokio::test]
async fn an_equivalent_import_never_relaxes_an_authenticated_approval() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path());
    let authority = authority_with(
        root.path(),
        &root.path().join("home"),
        "cache",
        MemoryImageAdapter::new(),
    );
    let (old, new) = equivalent_fixtures("authenticated-rebuilt");
    let result: ResultReference = "app:dev".parse().unwrap();
    let archive = write_fixture_archive(root.path(), "a.tar", &old);
    publish_and_approve(&authority, &archive, &result, &project).await;
    let approved = format!("docker.io/library/app@{}", old.manifest_digest);
    record_provenance(
        &authority.cache_dir(),
        &approved,
        CacheAuthProvenance::Authenticated,
    )
    .await;

    let archive = write_fixture_archive(root.path(), "b.tar", &new);
    publish_and_approve(&authority, &archive, &result, &project).await;

    assert!(!sdk_serves(&authority.cache_dir(), &approved).await);
}

/// An archive that names itself as `pinned` overwrites that entry.
async fn overwrite_with_archive_alias(
    authority: &ImageAuthority,
    root: &Path,
    project: &ProjectDir,
    pinned: &str,
) {
    let alias = FixtureImage::from_marker("archive-alias");
    let archive = write_fixture_archive(root, "alias.tar", &alias);
    publish_and_approve(authority, &archive, &"other:dev".parse().unwrap(), project).await;
    let cache = GlobalCache::new(&authority.cache_dir()).unwrap();
    let alias_metadata = cache
        .read_image_metadata(&"other:dev".parse().unwrap())
        .unwrap()
        .unwrap();
    cache
        .write_image_metadata_with_provenance_async(
            &pinned.parse().unwrap(),
            &alias_metadata,
            CacheAuthProvenance::LocalArchive,
        )
        .await
        .unwrap();
}

/// Pin a registry image whose entry says `provenance`, launch from the warm
/// cache, lose the entry to an archive alias, and launch again with the registry
/// unreachable.
async fn relaunch_offline_after_alias(provenance: CacheAuthProvenance) -> OfflineRelaunch {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path());
    let adapter = MemoryImageAdapter::new();
    let authority = authority_with(
        root.path(),
        &root.path().join("home"),
        "cache",
        adapter.clone(),
    );
    let tag = "registry.test/images:restored";
    let fixture = FixtureImage::from_marker("restored");
    adapter.queue(tag, [PullStep::Serve(fixture.clone())]);
    let boot = boot_for(tag);
    let prepare = async || authority.prepare_selected(&boot, &project).await;
    drop(prepare().await.unwrap());
    let pinned = format!("registry.test/images@{}", fixture.manifest_digest);
    // The in-memory registry loads archives, so say what a real pull records.
    record_provenance(&authority.cache_dir(), &pinned, provenance).await;
    // A launch from an unrecorded entry would fetch it again.
    if !provenance.is_unknown() {
        drop(prepare().await.unwrap());
    }
    overwrite_with_archive_alias(&authority, root.path(), &project, &pinned).await;

    let launched = prepare().await;

    OfflineRelaunch {
        credential_hint: launched.ok().map(|prepared| {
            assert_eq!(prepared.sdk_reference(), pinned);
            prepared.create_failure_hint().is_some()
        }),
        pulls: adapter.pull_count(),
        served: sdk_serves(&authority.cache_dir(), &pinned).await,
    }
}

#[derive(Debug, PartialEq)]
struct OfflineRelaunch {
    /// `None` when preparation failed.
    credential_hint: Option<bool>,
    pulls: usize,
    served: bool,
}

const SERVED_FROM_CACHE: OfflineRelaunch = OfflineRelaunch {
    credential_hint: Some(false),
    pulls: 1,
    served: true,
};

#[tokio::test]
async fn repair_restores_an_anonymous_image_as_servable() {
    assert_eq!(
        relaunch_offline_after_alias(CacheAuthProvenance::Anonymous).await,
        SERVED_FROM_CACHE
    );
}

#[tokio::test]
async fn repair_restores_a_local_image_as_servable() {
    assert_eq!(
        relaunch_offline_after_alias(CacheAuthProvenance::LocalArchive).await,
        SERVED_FROM_CACHE
    );
}

#[tokio::test]
async fn repair_keeps_a_credentialed_image_credentialed() {
    assert_eq!(
        relaunch_offline_after_alias(CacheAuthProvenance::Authenticated).await,
        OfflineRelaunch {
            credential_hint: Some(true),
            pulls: 1,
            served: false,
        }
    );
}

#[tokio::test]
async fn repair_leaves_an_image_of_unknown_origin_to_the_registry() {
    assert_eq!(
        relaunch_offline_after_alias(CacheAuthProvenance::Unknown).await,
        OfflineRelaunch {
            credential_hint: None,
            pulls: 2,
            served: false,
        }
    );
}

/// Nothing recorded how this content arrived, so the record of whatever overwrote
/// the key must not carry over to it.
#[tokio::test]
async fn repaired_content_does_not_inherit_the_provenance_that_overwrote_it() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path());
    let adapter = MemoryImageAdapter::new();
    let authority = authority_with(
        root.path(),
        &root.path().join("home"),
        "cache",
        adapter.clone(),
    );
    let tag = "registry.test/images:private";
    let fixture = FixtureImage::from_marker("private-registry");
    adapter.queue(tag, [PullStep::Serve(fixture.clone())]);
    drop(
        authority
            .prepare_selected(&boot_for(tag), &project)
            .await
            .unwrap(),
    );
    let pinned = format!("registry.test/images@{}", fixture.manifest_digest);
    record_provenance(
        &authority.cache_dir(),
        &pinned,
        CacheAuthProvenance::Authenticated,
    )
    .await;
    overwrite_with_archive_alias(&authority, root.path(), &project, &pinned).await;

    adapter.queue_any([PullStep::Fail("Not authorized")]);
    assert!(
        authority
            .prepare_selected(&boot_for(tag), &project)
            .await
            .is_err(),
        "only the registry can say how the restored content may be served"
    );
    assert!(!sdk_serves(&authority.cache_dir(), &pinned).await);

    adapter.queue_any([PullStep::Serve(fixture.clone())]);
    let prepared = authority
        .prepare_selected(&boot_for(tag), &project)
        .await
        .unwrap();
    assert_eq!(prepared.sdk_reference(), pinned);
    assert!(sdk_serves(&authority.cache_dir(), &pinned).await);
    let pulls = adapter.pull_count();
    drop(prepared);
    drop(
        authority
            .prepare_selected(&boot_for(tag), &project)
            .await
            .unwrap(),
    );
    assert_eq!(
        adapter.pull_count(),
        pulls,
        "one re-fetch, not one per launch"
    );
}

/// The SDK returns to the registry for such an image, so a failed create has to
/// say why a cached image needed one.
#[tokio::test]
async fn only_a_credentialed_image_explains_a_failed_create() {
    let root = tempfile::tempdir().unwrap();
    let project = project_at(root.path());
    let adapter = MemoryImageAdapter::new();
    let authority = authority_with(
        root.path(),
        &root.path().join("home"),
        "cache",
        adapter.clone(),
    );
    let tag = "registry.test/images:hint";
    let fixture = FixtureImage::from_marker("hint");
    adapter.queue(tag, [PullStep::Serve(fixture.clone())]);
    let prepare = async || {
        authority
            .prepare_selected(&boot_for(tag), &project)
            .await
            .unwrap()
    };
    assert_eq!(prepare().await.create_failure_hint(), None);

    record_provenance(
        &authority.cache_dir(),
        &format!("registry.test/images@{}", fixture.manifest_digest),
        CacheAuthProvenance::Authenticated,
    )
    .await;
    let hint = prepare().await.create_failure_hint().unwrap();
    assert!(hint.contains("registry"), "{hint}");
}
