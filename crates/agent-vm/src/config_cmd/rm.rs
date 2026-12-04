//! `agent-vm config rm`: remove this project's config and its source approvals.
//!
//! Unlinking a config is not a revocation barrier (#739 findings 3 and 4), so
//! removal is one protocol with three state changes and one lock order:
//!
//! 1. the pin store's removal marker is written under `pins.lock`, while
//!    `config.lock` is held: from here every approval in the store is unreadable
//!    and no commit can extend one;
//! 2. `config.toml` is compare-and-unlinked under `config.lock`;
//! 3. `pins.json` and every stored snapshot are deleted under `pins.lock`, again
//!    with `config.lock` still held, and the marker is finalized.
//!
//! The order is announce-then-destroy (#739 C1). A crash after step 1 leaves no
//! usable approval, and a retried `config rm` finishes step 3 rather than reporting
//! an absent config and exiting successfully — which is what a marker written
//! *after* the unlink could not prevent.
//!
//! Step 3's snapshot sweep is bounded, and the bound is the one part of a removal
//! that may still be unfinished when it exits 0: every approval is unreachable once
//! `pins.json` and the marker are final, so what is left is hygiene over bytes
//! nothing names. Two states need a resume and only one of them has a marker — a
//! pass stopped at the bound, and a crash *after* the finalize — so the retry that
//! resumes them looks for the leftovers themselves ([`sweep_leftovers`], #789 F3).
//!
//! The store directory and both lock inodes stay (ADR-0078 decision 7). An absent
//! project is not created by `rm`: no marker, no directory, no lock, and the sweep
//! it may run needs a `pins.lock` that is already there.
//!
//! A marker that is live also refuses a replacement `config.toml` publication
//! ([`crate::project_config_writer`]), so a peer that would otherwise publish into
//! the half-removed store is told the removal is pending instead.

use std::io::Write as _;

use anyhow::{Context as _, Result};

use crate::config_pins::store::{
    Damage, LeftoverSweep, PinMark, PinObservation, PinRemove, PinStart, PinStore, Problem,
    WriteError,
};
use crate::project_config_writer::{ConfigRemove, ProjectConfigStore};

pub(crate) fn run(project: Result<crate::project::ProjectDir>) -> Result<i32> {
    let paths = super::paths(&project, "rm")?;
    let project = project?;
    let Some(home) = paths.home.as_deref() else {
        return Err(anyhow::anyhow!(
            "config rm: $HOME is unavailable, so this project has no config store to remove from"
        ));
    };
    let Some(tier) = paths.project.as_ref() else {
        return Err(anyhow::anyhow!(
            "config rm: $HOME is unavailable, so this project has no config store to remove from"
        ));
    };
    let config_path = tier.config.clone();
    let store = ProjectConfigStore::for_project(home, &project);
    let snapshot = store
        .snapshot_raw()
        .context("reading this project's config store")?;
    let pins = PinStore::new(tier.clone());
    let observation = observe_pins(&pins, &config_path)?;

    // Both halves of the protocol are recorded, not propagated: `rm` must report a
    // failure *after* the config is gone, in the same words, rather than lose the
    // fact that the first state change happened.
    let mark: std::cell::RefCell<Option<PinMark>> = std::cell::RefCell::new(None);
    let finished: std::cell::RefCell<Option<PinOutcome>> = std::cell::RefCell::new(None);
    let outcome = store.remove(
        &snapshot,
        || {
            let start = pins
                .mark_removal(observation_of(&observation))
                .map_err(|error| {
                    anyhow::anyhow!(
                        "config: {}: staging the source pin removal failed ({}), so nothing was removed from this project",
                        crate::one_line::quoted_path(&config_path),
                        write_error_line(&error)
                    )
                })?;
            *mark.borrow_mut() = match start {
                PinStart::NoStore => None,
                PinStart::Marked(mark) => Some(mark),
            };
            Ok(())
        },
        || {
            let Some(staged) = *mark.borrow() else {
                anyhow::bail!(
                    "config: {}: the config was removed but the source pin store was not staged for removal",
                    crate::one_line::quoted_path(&config_path)
                );
            };
            *finished.borrow_mut() = Some(finish_pins(&pins, &staged));
            Ok(())
        },
    )?;
    let mut err = std::io::stderr().lock();
    match outcome {
        ConfigRemove::Absent => {
            // No config to unlink. If a marker is live the previous `rm` died
            // between its state changes, and this invocation is that removal's
            // retry: finish it instead of reporting that nothing happened.
            if let Observation::Pending = observation {
                return complete_pending(&pins, &config_path, &mut err);
            }
            // Otherwise this may still be a removal the sweep did not outlive: a
            // kill after the marker was finalized, or a pass its bound stopped,
            // leaves snapshot bytes with no marker left to resume them. This is
            // the command that resumes them (#789 F3).
            return sweep_leftovers(&pins, &config_path, &mut err);
        }
        ConfigRemove::Refused(conflict) => {
            writeln!(
                err,
                "config: {}: {}; nothing was removed",
                crate::one_line::quoted_path(&config_path),
                conflict.reason()
            )
            .context("writing `config rm` output")?;
            return Ok(1);
        }
        ConfigRemove::Removed => {}
    }
    writeln!(
        err,
        "config: removed {}",
        crate::one_line::quoted_path(&config_path)
    )
    .context("writing `config rm` output")?;

    let Some(pins) = finished.into_inner() else {
        return Err(anyhow::anyhow!(
            "config rm: the config was removed but the source pin store was not reset"
        ));
    };
    match pins {
        PinOutcome::Done {
            had_manifest,
            swept,
            warnings,
            cleanup_complete,
            dir,
            staged,
        } => {
            for warning in &warnings {
                writeln!(err, "warning: {warning}").context("writing `config rm` output")?;
            }
            if had_manifest {
                writeln!(
                    err,
                    "config: reset the source pin approvals in {}",
                    crate::one_line::quoted_path(&dir)
                )
                .context("writing `config rm` output")?;
            }
            if !staged {
                writeln!(
                    err,
                    "config: finished a source pin removal that an earlier `config rm` started and did not complete"
                )
                .context("writing `config rm` output")?;
            }
            if !cleanup_complete {
                writeln!(
                    err,
                    "config: the removal is complete, but its bounded snapshot cleanup removed {swept} leftover `pin-*.toml` file(s) and stopped at its bound; rerun `agent-vm config rm` in this project to sweep the rest",
                )
                .context("writing `config rm` output")?;
            }
            Ok(0)
        }
        PinOutcome::Failed { dir, reason } => {
            writeln!(
                err,
                "config: the source pin store in {} could not be reset ({reason}); the project config was removed",
                crate::one_line::quoted_path(&dir)
            )
            .context("writing `config rm` output")?;
            Ok(1)
        }
    }
}

/// The pin store's removal state, read before anything changes.
enum Observation {
    /// Healthy: the marker this removal writes must still describe it.
    Fresh(crate::config_pins::store::ObservedStore),
    /// A previous `config rm` staged its marker and did not finish.
    Pending,
    /// Only the pinned bytes are damaged: mark and repair without a generation
    /// fence, because no commit can land across them.
    Fenceless,
}

fn observe_pins(pins: &PinStore, config_path: &std::path::Path) -> Result<Observation> {
    match pins.observe() {
        Ok(observed) => Ok(Observation::Fresh(observed)),
        Err(Problem::Damaged(Damage::InterruptedRotation)) => Ok(Observation::Pending),
        Err(Problem::Damaged(_)) => Ok(Observation::Fenceless),
        // An untrusted, newer, unreadable or unsettled store is not this removal's
        // to delete bytes in, and nothing was removed yet.
        Err(problem) => Err(anyhow::anyhow!(
            "config: {}: {}; nothing was removed",
            crate::one_line::quoted_path(config_path),
            problem.line()
        )),
    }
}

fn observation_of(observation: &Observation) -> PinObservation<'_> {
    match observation {
        Observation::Fresh(observed) => PinObservation::Observed(observed),
        Observation::Pending | Observation::Fenceless => PinObservation::Fenceless,
    }
}

enum PinOutcome {
    Done {
        had_manifest: bool,
        swept: usize,
        warnings: Vec<String>,
        cleanup_complete: bool,
        dir: std::path::PathBuf,
        /// Whether this invocation wrote the marker (`false`: it adopted one a
        /// crashed `config rm` left).
        staged: bool,
    },
    Failed {
        dir: std::path::PathBuf,
        reason: String,
    },
}

fn finish_pins(pins: &PinStore, mark: &PinMark) -> PinOutcome {
    let dir = store_dir(pins);
    match pins.finish_removal(mark) {
        Ok(PinRemove::Removed {
            had_manifest,
            swept,
            warnings,
            cleanup_complete,
        }) => PinOutcome::Done {
            had_manifest,
            swept,
            warnings,
            cleanup_complete,
            dir,
            staged: mark.staged,
        },
        Ok(PinRemove::Absent) => PinOutcome::Failed {
            dir,
            reason: "the source pin store directory is gone".to_owned(),
        },
        Err(error) => PinOutcome::Failed {
            dir,
            reason: error.line(),
        },
    }
}

/// Finish a removal whose marker outlived the `config.toml` it announced.
fn complete_pending(
    pins: &PinStore,
    config_path: &std::path::Path,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let dir = store_dir(pins);
    match pins.complete_interrupted_removal() {
        Ok(PinRemove::Removed {
            swept,
            warnings,
            cleanup_complete,
            ..
        }) => {
            for warning in &warnings {
                writeln!(err, "warning: {warning}").context("writing `config rm` output")?;
            }
            writeln!(
                err,
                "config: no project config for this project at {}; finished the source pin removal an earlier `config rm` started, so the approvals in {} are gone",
                crate::one_line::quoted_path(config_path),
                crate::one_line::quoted_path(&dir)
            )
            .context("writing `config rm` output")?;
            if !cleanup_complete {
                writeln!(
                    err,
                    "config: that removal's bounded snapshot cleanup removed {swept} leftover `pin-*.toml` file(s) and stopped at its bound; rerun `agent-vm config rm` in this project to sweep the rest",
                )
                .context("writing `config rm` output")?;
            }
            Ok(0)
        }
        Ok(PinRemove::Absent) => {
            writeln!(
                err,
                "config: no project config for this project at {}; nothing was removed",
                crate::one_line::quoted_path(config_path)
            )
            .context("writing `config rm` output")?;
            Ok(0)
        }
        Err(error) => {
            writeln!(
                err,
                "config: the source pin store in {} could not be reset ({}); the interrupted removal is still pending",
                crate::one_line::quoted_path(&dir),
                write_error_line(&error)
            )
            .context("writing `config rm` output")?;
            Ok(1)
        }
    }
}

/// Sweep what a finished removal left behind, and say what was swept.
///
/// The resume half of the removal's bounded cleanup (#789 F3): a kill after the
/// marker was finalized, or a pass its bound stopped, leaves `pin-*.toml` files
/// that no marker and no `pins.json` any more, so this is the invocation that
/// finishes them. Exit 0 either way — every approval is already gone, and what
/// is left is bytes no approval names — with the next run named when the pass
/// stopped at the bound.
fn sweep_leftovers(
    pins: &PinStore,
    config_path: &std::path::Path,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let dir = store_dir(pins);
    match pins.sweep_leftovers() {
        Ok(LeftoverSweep::Swept {
            swept,
            warnings,
            complete,
        }) => {
            for warning in &warnings {
                writeln!(err, "warning: {warning}").context("writing `config rm` output")?;
            }
            if swept > 0 {
                writeln!(
                    err,
                    "config: no project config for this project at {}; swept {swept} leftover source pin snapshot file(s) an earlier removal did not finish",
                    crate::one_line::quoted_path(config_path)
                )
                .context("writing `config rm` output")?;
            } else if complete {
                write_nothing_removed(err, config_path)?;
            }
            if !complete {
                writeln!(
                    err,
                    "config: the bounded snapshot cleanup of {} did not finish; rerun `agent-vm config rm` in this project to sweep the rest",
                    crate::one_line::quoted_path(&dir)
                )
                .context("writing `config rm` output")?;
            }
            Ok(0)
        }
        Ok(LeftoverSweep::NoStore | LeftoverSweep::Untouched | LeftoverSweep::InUse) => {
            write_nothing_removed(err, config_path)?;
            Ok(0)
        }
        Err(error) => {
            writeln!(
                err,
                "config: the source pin store in {} could not be swept for leftovers ({}); nothing was removed",
                crate::one_line::quoted_path(&dir),
                write_error_line(&error)
            )
            .context("writing `config rm` output")?;
            Ok(1)
        }
    }
}

/// The one sentence `config rm` has always given a project with nothing: reused
/// where a resumed sweep found nothing, so the wording has one owner.
fn write_nothing_removed(
    err: &mut impl std::io::Write,
    config_path: &std::path::Path,
) -> Result<()> {
    writeln!(
        err,
        "config: no project config for this project at {}; nothing was removed",
        crate::one_line::quoted_path(config_path)
    )
    .context("writing `config rm` output")
}

/// The store directory, for this command's messages.
fn store_dir(pins: &PinStore) -> std::path::PathBuf {
    pins.store_dir().to_path_buf()
}

fn write_error_line(error: &WriteError) -> String {
    error.line()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_pins::store::ObservedStoreState;
    use crate::project::ProjectDir;
    use crate::project_config::{ProjectTierPaths, RouteAnchor};

    fn tier(home: &std::path::Path, project: &std::path::Path) -> ProjectTierPaths {
        let captured = ProjectDir::from_path_for_tests(project).unwrap();
        ProjectTierPaths {
            config: crate::project_config::path(home, &captured),
            route: RouteAnchor::Captured {
                home: home.to_path_buf(),
                root: project.to_path_buf(),
                root_id: captured.identity(),
            },
        }
    }

    /// #739 finding 3: `rm` does not skip the pin store merely because it holds
    /// no manifest. The directory a removed config lived in is fenced, and the
    /// marker is what leaves a first-use review observed before the removal
    /// unable to record approvals after it.
    #[test]
    fn an_absent_manifest_is_still_fenced_by_rm() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let tier = tier(home.path(), project.path());
        let store_dir = tier.config.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&store_dir).unwrap();

        let pins = PinStore::new(tier.clone());
        let observed = pins.observe().unwrap();
        assert!(matches!(
            observed.state,
            ObservedStoreState::Absent { lock: None }
        ));
        let PinStart::Marked(mark) = pins
            .mark_removal(PinObservation::Observed(&observed))
            .unwrap()
        else {
            panic!("an existing store directory is marked, not skipped");
        };
        assert!(mark.staged, "this invocation wrote the marker");
        assert!(!mark.had_manifest, "there was no manifest to delete");
        // The marker alone makes the store unusable, before anything is deleted.
        assert!(matches!(
            pins.observe(),
            Err(Problem::Damaged(Damage::InterruptedRotation))
        ));

        let PinRemove::Removed {
            had_manifest,
            cleanup_complete,
            warnings,
            ..
        } = pins.finish_removal(&mark).unwrap()
        else {
            panic!("the removal completes");
        };
        assert!(!had_manifest);
        assert!(cleanup_complete);
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!store_dir.join(crate::config_pins::PINS_FILE).exists());
        assert!(matches!(
            pins.observe().unwrap().state,
            ObservedStoreState::Absent { lock: Some(_) }
        ));
    }

    /// A retried `config rm` adopts the marker a crashed one left, and finishes
    /// the removal without staging a second generation.
    #[test]
    fn a_retried_removal_adopts_the_live_marker() {
        let home = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let tier = tier(home.path(), project.path());
        std::fs::create_dir_all(tier.config.parent().unwrap()).unwrap();
        let pins = PinStore::new(tier);
        let observed = pins.observe().unwrap();
        let PinStart::Marked(mark) = pins
            .mark_removal(PinObservation::Observed(&observed))
            .unwrap()
        else {
            panic!("a marker is written");
        };

        // The process died here: no finish, no unlink, just the marker.
        let Observation::Pending = observe_pins(&pins, std::path::Path::new("/nowhere")).unwrap()
        else {
            panic!("the marker makes the store read as an interrupted removal");
        };
        let completed = pins.complete_interrupted_removal().unwrap();
        let PinRemove::Removed {
            cleanup_complete, ..
        } = completed
        else {
            panic!("the retry completes the removal");
        };
        assert!(cleanup_complete);
        assert_eq!(
            std::fs::read(tier_lock(&pins)).unwrap(),
            crate::config_pins::store::encode_lock_header(
                &crate::config_pins::store::LockHeader::Live(mark.next)
            )
        );
        assert!(matches!(
            pins.observe().unwrap().state,
            ObservedStoreState::Absent { lock: Some(_) }
        ));
    }

    fn tier_lock(pins: &PinStore) -> std::path::PathBuf {
        pins.store_dir().join(crate::config_pins::LOCK_FILE)
    }
}
