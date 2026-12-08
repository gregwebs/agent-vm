//! `agent-vm config rm`: remove this project's config and its source approvals.
//!
//! Unlinking a config is not a revocation barrier (#739 findings 3 and 4), so
//! removal is one protocol with three state changes and one lock order:
//!
//! 1. the pin store's removal marker is written under `pins.lock`, while
//!    `config.lock` is held: from here every approval in the store is unreadable
//!    and no commit can extend one;
//! 2. `config.toml` is compare-and-unlinked under `config.lock`;
//! 3. `pins.json` is deleted under `pins.lock`, again with `config.lock` still
//!    held, the marker is finalized, and one bounded pass attempts the stored
//!    snapshots.
//!
//! The order is announce-then-destroy (#739 C1). A crash after step 1 leaves no
//! usable approval, and a retried `config rm` finishes step 3 rather than reporting
//! an absent config and exiting successfully — which is what a marker written
//! *after* the unlink could not prevent.
//!
//! Step 3's snapshot sweep is bounded, and the bound is the one part of a removal
//! that may still be unfinished when it exits 0: every approval is unreachable
//! once `pins.json` is gone, so what is left is hygiene over bytes nothing names,
//! whether or not the marker was finalized. Two states need a retry and only one
//! of them has a marker — a pass stopped at the bound, and a crash *after* the
//! finalize — so the retry that redoes them walks the directory itself
//! ([`sweep_leftovers`], #789 F3).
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
    SweepPass, SweepStop, WriteError,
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
                    // A seam that failed at the `marked` checkpoint failed *after*
                    // writing the marker, so approvals are already unreadable and
                    // the sentence may not say nothing happened. Every other failure
                    // here is a refusal that unlinked nothing.
                    let state = if matches!(
                        &error,
                        WriteError::TestGate {
                            stage: "marked",
                            ..
                        }
                    ) {
                        "its removal marker is written, so no approval in this store can be read or recorded until `agent-vm config rm` finishes it"
                    } else {
                        "nothing was unlinked from this project"
                    };
                    anyhow::anyhow!(
                        "config: {}: staging the source pin removal failed ({}); {state}",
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
            "config rm: the config was removed but the pinned-file store was not reset"
        ));
    };
    match pins {
        PinOutcome::Done {
            had_manifest,
            swept,
            warnings,
            dir,
            staged,
            finalized,
        } => {
            for warning in &warnings {
                writeln!(err, "warning: {warning}").context("writing `config rm` output")?;
            }
            if had_manifest {
                writeln!(
                    err,
                    "config: reset the pinned-file approvals in {}",
                    crate::one_line::quoted_path(&dir)
                )
                .context("writing `config rm` output")?;
            }
            if !staged {
                // Only a header this invocation established may be called
                // finished; otherwise the warning above is the whole account of
                // what the marker says now.
                let outcome = if finalized {
                    "finished a pinned-file removal that an earlier `config rm` started and did not complete"
                } else {
                    "adopted the source pin removal marker an earlier `config rm` left, but did not finalize it"
                };
                writeln!(err, "config: {outcome}").context("writing `config rm` output")?;
            }
            write_sweep_report(&mut err, &dir, &swept)?;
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
        swept: SweepPass,
        warnings: Vec<String>,
        dir: std::path::PathBuf,
        /// Whether this invocation wrote the marker (`false`: it adopted one a
        /// crashed `config rm` left).
        staged: bool,
        /// Whether this invocation established a finalized header.
        finalized: bool,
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
            // Reported by `complete_pending`, which reads `PinRemove` itself.
            deleted_manifest: _,
            swept,
            warnings,
            finalized,
        }) => PinOutcome::Done {
            had_manifest,
            swept,
            warnings,
            dir,
            staged: mark.staged,
            finalized,
        },
        Ok(PinRemove::Absent) => PinOutcome::Failed {
            dir,
            reason: "the source pin store directory is gone".to_owned(),
        },
        // Every failure that reaches here is one that stopped the removal before
        // its revocation: a seam failure at the cleanup stage, which runs after
        // it, is a warning beside a completed removal instead (#789 F5).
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
            had_manifest,
            deleted_manifest,
            swept,
            warnings,
            finalized,
        }) => {
            for warning in &warnings {
                writeln!(err, "warning: {warning}").context("writing `config rm` output")?;
            }
            // What the marker allowed is stated as what happened: a header this
            // invocation did not finalize is not described as finalized, and a
            // manifest that was already gone is not described as deleted.
            let outcome = match (finalized, had_manifest, deleted_manifest) {
                (true, _, _) => {
                    "finished the source pin removal an earlier `config rm` started, so the approvals in"
                }
                (false, _, true) => {
                    "deleted the manifest an earlier `config rm` staged, but did not finalize its marker, so the approvals in"
                }
                (false, true, false) => {
                    "found the manifest an earlier `config rm` staged already gone, and did not finalize its marker, so the approvals in"
                }
                (false, false, false) => {
                    "found no manifest and did not finalize the removal marker an earlier `config rm` staged, so the approvals in"
                }
            };
            writeln!(
                err,
                "config: no project config for this project at {}; {outcome} {} are gone",
                crate::one_line::quoted_path(config_path),
                crate::one_line::quoted_path(&dir)
            )
            .context("writing `config rm` output")?;
            write_sweep_report(err, &dir, &swept)?;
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
/// retries that pass. Exit 0 either way — every approval is already gone, and what
/// is left is bytes no approval names — with the next run named when the pass
/// stopped short.
fn sweep_leftovers(
    pins: &PinStore,
    config_path: &std::path::Path,
    err: &mut impl std::io::Write,
) -> Result<i32> {
    let dir = store_dir(pins);
    match pins.sweep_leftovers() {
        Ok(LeftoverSweep::Swept { swept, warnings }) => {
            for warning in &warnings {
                writeln!(err, "warning: {warning}").context("writing `config rm` output")?;
            }
            if swept.removed() > 0 {
                // The leading sentence says only what was observed: bytes nothing
                // names are gone, and why they were there is not observable.
                writeln!(
                    err,
                    "config: no project config for this project at {}; the source pin store in {} held no manifest and no removal marker",
                    crate::one_line::quoted_path(config_path),
                    crate::one_line::quoted_path(&dir)
                )
                .context("writing `config rm` output")?;
            } else if swept.complete() {
                write_nothing_removed(err, config_path)?;
            }
            write_sweep_report(err, &dir, &swept)?;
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

/// The one place a bounded cleanup pass is described (#789 F3 review).
///
/// Successes only are reported as removals, a failed unlink is counted apart from
/// a failed listing, and the bound is described as a **pass** that stopped: a
/// rerun walks the directory again from its first entry, so it can make no
/// progress at all and this may not promise that it will.
fn write_sweep_report(
    err: &mut impl std::io::Write,
    dir: &std::path::Path,
    swept: &SweepPass,
) -> Result<()> {
    if swept.snapshots > 0 {
        writeln!(
            err,
            "config: removed {} `pin-*.toml` snapshot file(s) from {}",
            swept.snapshots,
            crate::one_line::quoted_path(dir)
        )
        .context("writing `config rm` output")?;
    }
    if swept.temporaries > 0 {
        writeln!(
            err,
            "config: removed {} abandoned pin-store temporary(ies) from {}",
            swept.temporaries,
            crate::one_line::quoted_path(dir)
        )
        .context("writing `config rm` output")?;
    }
    if swept.unlinks_failed > 0 {
        writeln!(
            err,
            "config: {} pin store name(s) in {} could not be removed",
            swept.unlinks_failed,
            crate::one_line::quoted_path(dir)
        )
        .context("writing `config rm` output")?;
    }
    let why = match swept.stop {
        SweepStop::End | SweepStop::NotRun => return Ok(()),
        SweepStop::Bound => "stopped at its bound".to_owned(),
        SweepStop::ReadFailed => format!(
            "stopped on a read error after {} failed listing(s)",
            swept.read_errors
        ),
    };
    if swept.removed() == 0 {
        // A rerun is not a cursor over the directory: a store whose marker a
        // failed finalization left unreadable is not enumerated at all, so the
        // sentence may not promise that the next attempt walks these names.
        writeln!(
            err,
            "config: the bounded cleanup pass removed nothing and {why}; a rerun may walk {} again and may also remove nothing, and a store whose marker cannot be read is not walked at all",
            crate::one_line::quoted_path(dir)
        )
    } else {
        writeln!(
            err,
            "config: the bounded cleanup pass {why}; rerun `agent-vm config rm` in this project to try another bounded pass"
        )
    }
    .context("writing `config rm` output")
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
            deleted_manifest,
            swept,
            finalized,
            warnings,
        } = pins.finish_removal(&mark).unwrap()
        else {
            panic!("the removal completes");
        };
        assert!(!had_manifest);
        assert!(!deleted_manifest, "there was no manifest to delete");
        assert!(finalized, "the marker is finalized");
        assert_eq!(swept.snapshots + swept.temporaries, 0, "nothing to sweep");
        assert_eq!(swept.stop, SweepStop::End, "the pass saw the end");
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
            swept, finalized, ..
        } = completed
        else {
            panic!("the retry completes the removal");
        };
        assert!(finalized);
        assert!(swept.complete(), "{swept:?}");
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

    /// The report may state only the termination the pass had and the count that
    /// kind of loss produced: a failed unlink is reported by its own count and does
    /// not turn a completed walk into a stop, while a failed listing is named as a
    /// read error and never as a name that could not be removed. The temporary line
    /// names the pin store, because its prefix also stages the manifest.
    #[test]
    fn a_sweep_report_names_the_reason_and_the_kind_of_loss() {
        let dir = std::path::Path::new("/store");
        let mut removed = Vec::new();
        write_sweep_report(
            &mut removed,
            dir,
            &SweepPass {
                snapshots: 2,
                temporaries: 1,
                unlinks_failed: 1,
                read_errors: 0,
                stop: SweepStop::End,
            },
        )
        .unwrap();
        let text = String::from_utf8(removed).unwrap();
        assert!(
            text.contains("removed 2 `pin-*.toml` snapshot file(s)"),
            "{text}"
        );
        assert!(
            text.contains("removed 1 abandoned pin-store temporary(ies)"),
            "{text}"
        );
        assert!(text.contains("1 pin store name(s) in"), "{text}");
        assert!(
            !text.contains("stopped") && !text.contains("read error"),
            "the walk reached the end, so no pass stopped: {text}"
        );

        let mut lost = Vec::new();
        write_sweep_report(
            &mut lost,
            dir,
            &SweepPass {
                snapshots: 0,
                temporaries: 0,
                unlinks_failed: 0,
                read_errors: 2,
                stop: SweepStop::ReadFailed,
            },
        )
        .unwrap();
        let text = String::from_utf8(lost).unwrap();
        assert!(
            text.contains("stopped on a read error after 2 failed listing(s)"),
            "{text}"
        );
        assert!(
            !text.contains("could not be removed"),
            "a listing the walk could not read is not a named file it failed to remove: {text}"
        );
    }

    fn tier_lock(pins: &PinStore) -> std::path::PathBuf {
        pins.store_dir().join(crate::config_pins::LOCK_FILE)
    }
}
