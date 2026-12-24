//! In-process coverage for the image authority and acquisition seams.
//!
//! These tests run over tempdir `(home_dir, cache_dir)` roots and the in-memory
//! registry/archive-exporter adapter in `image_acquire::test_adapter`. They
//! replace the subprocess/socket-gated CAS, rollback, active-set retirement and
//! publication-concurrency rows: real async tasks, real `flock`s and real
//! native cache validation, with no process or debug socket boundary.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::*;
use crate::boot_image::{BootImage, ConfiguredTiers};
use crate::image_acquire::OciTarget;
use crate::image_acquire::test_adapter::{FixtureImage, MemoryImageAdapter, PullStep};

pub(super) fn project_at(root: &Path) -> ProjectDir {
    let dir = root.join("project");
    std::fs::create_dir_all(&dir).unwrap();
    ProjectDir::from_path_for_tests(&dir).unwrap()
}

pub(super) fn boot_for(reference: &str) -> BootImage {
    let requested = crate::boot_image::env_override(Some(reference))
        .unwrap()
        .expect("an explicit override is present");
    crate::boot_image::select(Some(requested), ConfiguredTiers::Unreadable, || {
        panic!("an explicit override must not read the default slot")
    })
    .unwrap()
}

pub(super) fn authority_with(
    root: &Path,
    home: &Path,
    cache_name: &str,
    adapter: Arc<MemoryImageAdapter>,
) -> ImageAuthority {
    let _ = root;
    ImageAuthority::rooted(home.to_path_buf(), root.join(cache_name), adapter)
}

pub(super) fn write_fixture_archive(root: &Path, name: &str, fixture: &FixtureImage) -> PathBuf {
    let path = root.join(name);
    std::fs::write(&path, fixture.bytes.as_slice()).unwrap();
    path
}

fn store_json(home: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(home.join(".config/agent-vm/image-pins.json")).unwrap())
        .unwrap()
}

fn pin_digest_for(home: &Path, reference: &str) -> Option<(String, u64)> {
    let value = store_json(home);
    value["pins"].as_array()?.iter().find_map(|record| {
        (record["reference"] == reference).then(|| {
            (
                record["manifest_digest"].as_str().unwrap().to_owned(),
                record["revision"].as_u64().unwrap(),
            )
        })
    })
}

fn record_for<'a>(
    store: &'a serde_json::Value,
    project: &ProjectId,
    reference: &str,
) -> Option<&'a serde_json::Value> {
    let id = project.as_str();
    store["pins"]
        .as_array()?
        .iter()
        .find(|record| record["project"] == id && record["reference"] == reference)
}

/// A first-pin CAS conflict: two authorities with separate caches share one
/// HOME, freeze different candidates, and the loser consumes the winner's
/// frozen digest instead of overwriting it.
#[tokio::test]
async fn first_pin_cas_conflict_consumes_the_winner_frozen_digest() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let project = project_at(root.path());
    let tag = "registry.test/images:race";
    let a = FixtureImage::from_marker("cas-winner-a");
    let b = FixtureImage::from_marker("cas-loser-b");

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let loser_adapter = MemoryImageAdapter::new();
    loser_adapter.queue(
        tag,
        [PullStep::pause(
            Arc::clone(&entered),
            Arc::clone(&release),
            PullStep::Serve(b.clone()),
        )],
    );
    loser_adapter.queue_any([PullStep::Serve(a.clone())]);
    let winner_adapter = MemoryImageAdapter::new();
    winner_adapter.queue(tag, [PullStep::Serve(a.clone())]);
    let loser = authority_with(root.path(), &home, "loser-cache", loser_adapter.clone());
    let winner = authority_with(root.path(), &home, "winner-cache", winner_adapter.clone());

    let root_path = root.path().to_path_buf();
    let loser_task = tokio::spawn({
        let loser = loser.clone();
        async move {
            let project = project_at(&root_path);
            loser.prepare_selected(&boot_for(tag), &project).await
        }
    });
    entered.notified().await;

    let winner_selected = winner
        .prepare_selected(&boot_for(tag), &project)
        .await
        .expect("the winner commits the first pin");
    assert_eq!(
        winner_selected.sdk_reference(),
        format!("registry.test/images@{}", a.manifest_digest)
    );
    let winner_pin = pin_digest_for(&home, tag).expect("the winner committed one approval");
    assert_eq!(winner_pin.0, a.manifest_digest);

    release.notify_one();
    let loser_selected = loser_task
        .await
        .unwrap()
        .expect("the loser consumes the winner's frozen digest");
    assert_eq!(
        loser_selected.sdk_reference(),
        format!("registry.test/images@{}", a.manifest_digest),
        "the loser must boot the winner's digest, not its own candidate"
    );
    assert_eq!(
        pin_digest_for(&home, tag),
        Some(winner_pin.clone()),
        "exactly one approval exists and the winner stands"
    );
    assert_eq!(store_json(&home)["pins"].as_array().unwrap().len(), 1);
    assert_eq!(
        loser_adapter.pull_count(),
        2,
        "loser acquired B then the winner's A"
    );
    assert_eq!(winner_adapter.pull_count(), 1);
}

/// A refresh frozen against an old approval loses to a peer that retires and
/// reinserts the same reference with a new lifetime; no candidate commits.
#[tokio::test]
async fn refresh_cas_rejects_a_retired_and_reinserted_lifetime() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let project = project_at(root.path());
    let x_tag = "registry.test/images:x";
    let y_tag = "registry.test/images:y";
    let o_tag = "registry.test/images:o";
    let a = FixtureImage::from_marker("retire-reinsert-a");
    let b = FixtureImage::from_marker("retire-reinsert-b");
    let y = FixtureImage::from_marker("retire-reinsert-y");
    let o = FixtureImage::from_marker("retire-reinsert-o");

    let authority_adapter = MemoryImageAdapter::new();
    let authority = authority_with(root.path(), &home, "cache", authority_adapter.clone());
    let peer_adapter = MemoryImageAdapter::new();
    let peer = authority_with(root.path(), &home, "peer-cache", peer_adapter.clone());

    // X holds Boot at A; Output is unresolved, so X stays while Y takes Boot.
    authority_adapter.queue(x_tag, [PullStep::Serve(a.clone())]);
    authority
        .prepare_selected(&boot_for(x_tag), &project)
        .await
        .unwrap();
    let (a_digest, a_revision) = pin_digest_for(&home, x_tag).unwrap();
    assert_eq!(a_digest, a.manifest_digest);

    authority_adapter.queue(y_tag, [PullStep::Serve(y.clone())]);
    authority
        .prepare_selected(&boot_for(y_tag), &project)
        .await
        .unwrap();
    assert!(
        pin_digest_for(&home, x_tag).is_some(),
        "X is protected by unresolved Output"
    );

    // Freeze a refresh of X at B and pause it during the native pull.
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    authority_adapter.queue(
        x_tag,
        [
            PullStep::pause(
                Arc::clone(&entered),
                Arc::clone(&release),
                PullStep::Serve(b.clone()),
            ),
            PullStep::Serve(b.clone()),
        ],
    );
    let snapshot = authority.observe_refresh_scope(&project).unwrap();
    let plan = authority
        .plan_refresh(
            RefreshRequest {
                ambient: AmbientRefresh::Selected(boot_for(x_tag)),
                filter: Some(OciTarget::parse(x_tag).unwrap()),
                offer: None,
            },
            &project,
            snapshot,
        )
        .unwrap();
    let target = plan.into_targets().into_iter().next().unwrap();
    let root_path = root.path().to_path_buf();
    let refresh_task = tokio::spawn({
        let authority = authority.clone();
        async move {
            let project = project_at(&root_path);
            authority.refresh_target(target, &project).await
        }
    });
    entered.notified().await;

    // Peer resolves Output with O, retiring X, then reinserts X at A with a new
    // global allocation.
    let archive = write_fixture_archive(root.path(), "o.tar", &o);
    let publication = ApprovedPublication::begin_with(
        peer.clone(),
        &o_tag
            .parse::<crate::image_publish::ResultReference>()
            .unwrap(),
        &project,
    )
    .await
    .unwrap();
    publication
        .publish_and_approve(&archive, "importing image", || None)
        .await
        .unwrap();
    assert!(pin_digest_for(&home, x_tag).is_none(), "the peer retired X");
    peer_adapter.queue(x_tag, [PullStep::Serve(a.clone())]);
    peer.prepare_selected(&boot_for(x_tag), &project)
        .await
        .expect("the peer reinserts X");
    let (reinserted_digest, reinserted_revision) = pin_digest_for(&home, x_tag).unwrap();
    assert_eq!(reinserted_digest, a_digest);
    assert!(reinserted_revision > a_revision);
    let peer_bytes = std::fs::read(home.join(".config/agent-vm/image-pins.json")).unwrap();

    release.notify_one();
    let error = match refresh_task.await.unwrap() {
        Ok(_) => panic!("the frozen predecessor is stale"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains("stale"),
        "a stale refresh names the stale approval: {error:#}"
    );
    assert_eq!(
        std::fs::read(home.join(".config/agent-vm/image-pins.json")).unwrap(),
        peer_bytes,
        "no B approval or default change committed"
    );
}

/// A failed postvalidation restores the previous reference metadata byte for
/// byte and leaves the previous content consumable cache-first.
#[tokio::test]
async fn postvalidation_failure_restores_previous_metadata() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let tag = "registry.test/images:rollback";
    let a = FixtureImage::from_marker("rollback-a");
    let c = FixtureImage::foreign_platform("rollback-c");
    let adapter = MemoryImageAdapter::new();
    adapter.queue(tag, [PullStep::Serve(a.clone()), PullStep::Serve(c)]);
    let authority = authority_with(root.path(), &home, "cache", adapter.clone());
    let target = OciTarget::parse(tag).unwrap();
    let label = ImageLabel::for_tests(tag);

    let prepared = authority
        .acquisition()
        .acquire(&target, &label, AcquireMode::ResolveCurrent)
        .await
        .expect("A is acquired and validated");
    assert_eq!(
        prepared.image().acquired_digest().as_str(),
        a.manifest_digest
    );
    let metadata_path = microsandbox_image::GlobalCache::new(&authority.cache_dir())
        .unwrap()
        .image_metadata_path(&tag.parse().unwrap());
    let before = std::fs::read(&metadata_path).unwrap();
    drop(prepared);

    let error = authority
        .acquisition()
        .acquire(&target, &label, AcquireMode::ResolveCurrent)
        .await
        .expect_err("foreign platform validation fails");
    let rendered = error.redacted_message();
    assert!(rendered.contains("restored"), "{rendered}");
    assert_eq!(
        std::fs::read(&metadata_path).unwrap(),
        before,
        "the previous reference metadata is restored byte for byte"
    );
    let still_there = authority
        .acquisition()
        .acquire(&target, &label, AcquireMode::CachedOnly)
        .await
        .expect("the restored entry is consumable cache-first");
    assert_eq!(
        still_there.image().acquired_digest().as_str(),
        a.manifest_digest
    );
}

/// Two concurrent publications of the same archive serialize on the exclusive
/// publication barrier, approve once, and leave one complete cache entry.
#[tokio::test]
async fn concurrent_publications_serialize_and_approve_once() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let project = project_at(root.path());
    let adapter = MemoryImageAdapter::new();
    let authority = authority_with(root.path(), &home, "cache", adapter);
    let fixture = FixtureImage::from_marker("concurrent-publication");
    let archive = write_fixture_archive(root.path(), "same.tar", &fixture);
    let tag: crate::image_publish::ResultReference = "app:dev".parse().unwrap();

    let first = ApprovedPublication::begin_with(authority.clone(), &tag, &project)
        .await
        .unwrap();
    let second = ApprovedPublication::begin_with(authority.clone(), &tag, &project)
        .await
        .unwrap();
    let (first, second) = tokio::join!(
        first.publish_and_approve(&archive, "importing image", || None),
        second.publish_and_approve(&archive, "importing image", || None),
    );
    assert_eq!(first.unwrap(), 0);
    assert_eq!(second.unwrap(), 0);
    let pins = store_json(&home);
    let records = pins["pins"].as_array().unwrap();
    assert_eq!(records.len(), 1, "one approval record: {pins}");
    assert_eq!(
        records[0]["manifest_digest"],
        serde_json::json!(fixture.manifest_digest)
    );
    let cached = authority
        .acquisition()
        .acquire(
            &OciTarget::parse("docker.io/library/app:dev").unwrap(),
            &ImageLabel::for_tests("app:dev"),
            AcquireMode::CachedOnly,
        )
        .await
        .unwrap();
    assert_eq!(
        cached.image().acquired_digest().as_str(),
        fixture.manifest_digest
    );
}

/// The active image set keeps an unheld Boot approval while Output is unknown,
/// then retires it when another reference resolves Output.
#[tokio::test]
async fn active_image_set_retires_a_displaced_approval_only_after_output_resolves() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let project = project_at(root.path());
    let adapter = MemoryImageAdapter::new();
    let authority = authority_with(root.path(), &home, "cache", adapter.clone());
    let x_tag = "registry.test/images:x";
    let y_tag = "registry.test/images:y";
    let o_tag = "registry.test/images:o";
    let x = FixtureImage::from_marker("active-x");
    let y = FixtureImage::from_marker("active-y");
    let o = FixtureImage::from_marker("active-o");
    adapter.queue(x_tag, [PullStep::Serve(x.clone())]);
    adapter.queue(y_tag, [PullStep::Serve(y)]);
    adapter.queue(o_tag, [PullStep::Serve(o.clone())]);

    authority
        .prepare_selected(&boot_for(x_tag), &project)
        .await
        .unwrap();
    authority
        .prepare_selected(&boot_for(y_tag), &project)
        .await
        .unwrap();
    let project_id = ProjectId::of(&project);
    let store = store_json(&home);
    let x_record =
        record_for(&store, &project_id, x_tag).expect("X is retained while Output is unknown");
    assert!(
        x_record.get("roles").is_none(),
        "X holds no role: {x_record}"
    );
    assert_eq!(
        record_for(&store, &project_id, y_tag).unwrap()["roles"],
        "boot"
    );

    // Resolving Output with O retires the unheld, both-known-absent X in the
    // same save.
    let archive = write_fixture_archive(root.path(), "o.tar", &o);
    let publication = ApprovedPublication::begin_with(
        authority.clone(),
        &o_tag
            .parse::<crate::image_publish::ResultReference>()
            .unwrap(),
        &project,
    )
    .await
    .unwrap();
    publication
        .publish_and_approve(&archive, "importing image", || None)
        .await
        .unwrap();
    let store = store_json(&home);
    assert!(
        record_for(&store, &project_id, x_tag).is_none(),
        "X retired: {store}"
    );
    assert_eq!(
        record_for(&store, &project_id, o_tag).unwrap()["roles"],
        "output"
    );
    assert_eq!(
        record_for(&store, &project_id, y_tag).unwrap()["roles"],
        "boot"
    );
    assert!(
        store["sequence"].as_u64().unwrap() >= 2,
        "the save persisted a global sequence: {store}"
    );
}

/// Two concurrent acquisitions of the same tag contend on the real reference
/// guard: the first publishes B, and the second (a genuine native pull of a
/// foreign-platform C whose validation fails) restores B byte for byte before
/// any later reader can see it.
#[tokio::test]
async fn concurrent_acquisition_rollback_preserves_the_winners_bytes() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let tag = "registry.test/images:coordinated";
    let a = FixtureImage::from_marker("coordinated-a");
    let b = FixtureImage::from_marker("coordinated-b");
    let foreign = FixtureImage::foreign_platform("coordinated-c");
    let adapter = MemoryImageAdapter::new();
    adapter.queue(tag, [PullStep::Serve(a.clone())]);
    let authority = authority_with(root.path(), &home, "cache", adapter.clone());
    let target = OciTarget::parse(tag).unwrap();
    let label = ImageLabel::for_tests(tag);
    let seeded = authority
        .acquisition()
        .acquire(&target, &label, AcquireMode::ResolveCurrent)
        .await
        .unwrap();
    assert_eq!(seeded.image().acquired_digest().as_str(), a.manifest_digest);
    let metadata_path = microsandbox_image::GlobalCache::new(&authority.cache_dir())
        .unwrap()
        .image_metadata_path(target.reference());
    let snapshot = std::fs::read(&metadata_path).unwrap();
    drop(seeded);

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    adapter.queue(
        tag,
        [
            PullStep::pause(
                Arc::clone(&entered),
                Arc::clone(&release),
                PullStep::Serve(b.clone()),
            ),
            PullStep::Serve(foreign),
        ],
    );
    let first = tokio::spawn({
        let authority = authority.clone();
        let label = label.clone();
        async move {
            let target = OciTarget::parse(tag).unwrap();
            authority
                .acquisition()
                .acquire(&target, &label, AcquireMode::ResolveCurrent)
                .await
        }
    });
    entered.notified().await;
    assert_eq!(
        std::fs::read(&metadata_path).unwrap(),
        snapshot,
        "the first writer has not published while paused at native pull"
    );
    let second = tokio::spawn({
        let authority = authority.clone();
        let label = label.clone();
        async move {
            let target = OciTarget::parse(tag).unwrap();
            authority
                .acquisition()
                .acquire(&target, &label, AcquireMode::ResolveCurrent)
                .await
        }
    });
    // Give the second task time to block on the held reference guard without
    // allowing it to finish.
    for _ in 0..20 {
        tokio::task::yield_now().await;
        if second.is_finished() {
            panic!("the second acquisition must wait for the reference guard");
        }
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert!(
        !second.is_finished(),
        "the second acquisition must contend on the reference guard"
    );

    release.notify_one();
    let first = first
        .await
        .unwrap()
        .expect("the first acquisition publishes B");
    assert_eq!(first.image().acquired_digest().as_str(), b.manifest_digest);
    let winner_bytes = std::fs::read(&metadata_path).unwrap();
    assert_ne!(winner_bytes, snapshot, "B is published under the tag");

    let second = second.await.unwrap();
    let error = match second {
        Ok(_) => panic!("the foreign platform must fail validation"),
        Err(error) => error,
    };
    let rendered = error.redacted_message();
    assert!(rendered.contains("restored"), "{rendered}");
    assert_eq!(
        std::fs::read(&metadata_path).unwrap(),
        winner_bytes,
        "the loser restored the winner's B bytes, never the old A snapshot"
    );
    let consumable = authority
        .acquisition()
        .acquire(&target, &label, AcquireMode::CachedOnly)
        .await
        .unwrap();
    assert_eq!(
        consumable.image().acquired_digest().as_str(),
        b.manifest_digest
    );
}

/// A failed native acquisition commits no approval and leaves the authority
/// untouched.
#[tokio::test]
async fn failed_acquisition_never_commits_a_first_pin() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let project = project_at(root.path());
    let tag = "registry.test/images:unavailable";
    let adapter = MemoryImageAdapter::new();
    adapter.queue(tag, [PullStep::Fail("registry unavailable")]);
    let authority = authority_with(root.path(), &home, "cache", adapter.clone());
    let error = match authority.prepare_selected(&boot_for(tag), &project).await {
        Ok(_) => panic!("a failed acquisition must not prepare an image"),
        Err(error) => error,
    };
    assert!(
        format!("{error:#}").contains("acquiring the image"),
        "{error:#}"
    );
    assert_eq!(adapter.pull_count(), 1);
    assert!(
        !home.join(".config/agent-vm/image-pins.json").exists()
            || pin_digest_for(&home, tag).is_none(),
        "a failed acquisition records no approval"
    );
}
