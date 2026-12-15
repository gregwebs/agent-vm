//! `agent-vm config edit`: edit this project's config in `$VISUAL`/`$EDITOR`.
//!
//! # A surface over two existing transitions
//!
//! There is no second publication path and no second consent path. The flow is a
//! surface over [`ProjectConfigStore::save`] and
//! [`crate::pins_cmd::review_and_commit`], and every byte it validates or approves
//! is the byte it published:
//!
//! 1. refuse a live removal marker, then take a read-only snapshot;
//! 2. resolve the editor **before** any scratch exists, so a refusal creates
//!    nothing;
//! 3. copy the snapshot's bytes (or the seed, when the file is absent) into a
//!    private scratch directory and run the editor on that copy;
//! 4. read the copy back through one verified descriptor;
//! 5. refuse statically what needs no store to judge
//!    ([`crate::config::check_project_candidate`]);
//! 6. publish only changed bytes, which returns the **published revision** `R`;
//! 7. re-read with `R` as the expectation, so this run never reports or approves a
//!    peer's bytes, then build the catalog;
//! 8. if the only obstacle is a pending pinned source whose batch carries `R`,
//!    review and commit it on a real foreground terminal, then reload once.
//!
//! # Three facts, reported separately
//!
//! What this run **wrote**, what its approval commit **recorded**, and what its
//! last validation **observed** are independent. A receipt that failed to print
//! does not undo a record; a `saved` sentence says what launches do *as of that
//! read*, not what the next launch will find. A matching read is evidence about
//! that read, which is why nothing here claims the file stays live.
//!
//! # The edited copy
//!
//! The operator's bytes are the artifact worth keeping, so every failure after the
//! directory exists keeps the whole scratch directory and prints its path — a
//! spawn that never ran the editor included, because the run cannot tell how much
//! of the editor's work happened before it failed. Byte equality with the seed
//! authorizes nothing: a real `vi` leaves a recovery swap while the named file
//! still matches. The directory is deleted only when the whole run succeeded, and
//! the one finalizer reports a failed deletion rather than swallowing it in a
//! `Drop`.

use std::cell::Cell;
use std::ffi::{OsStr, OsString};
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, anyhow};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};

use super::{editor, paths};
use crate::config::{self, ConfigPaths, MAX_CONFIG_FILE_BYTES};
use crate::config_pins::ProjectRevision;
use crate::config_pins::UnapprovedSources;
use crate::config_pins::prompt::{self, Answer, REEDIT_QUESTION};
use crate::config_pins::store::PinStore;
use crate::project::ProjectDir;
use crate::project_config::{CONFIG_FILE, HOME_SOURCES_SEED};
use crate::project_config_writer::{
    ConfigSave, ConfigSnapshot, NoLiveRemoval, ProjectConfigStore, PublicationReceipt,
};

pub(crate) fn run(project: Result<ProjectDir>) -> Result<i32> {
    let paths = paths(&project, "edit")?;
    let project = project.map_err(|error| anyhow!("config edit: {error:#}"))?;
    let (Some(home), Some(tier)) = (paths.home.as_deref(), paths.project.as_ref()) else {
        // `ConfigPaths::discover` answers `Ok` with no project when `$HOME` is
        // unset, so this verb needs its own branch rather than a `paths` failure.
        return Err(anyhow!(
            "config edit: $HOME is unset, so there is no project config store to edit; set HOME \
             to the home directory that holds this project's config"
        ));
    };
    let store = ProjectConfigStore::for_project(home, &project);
    let no_removal = ProjectConfigStore::refuse_live_removal(tier, "edit")?;
    let config_path = tier.config.clone();
    let mut err = std::io::stderr();

    // The editor is resolved before any scratch exists: a refusal here must not
    // have created a directory or a byte.
    let visual = std::env::var_os("VISUAL");
    let editor_variable = std::env::var_os("EDITOR");
    let command = editor::editor_command(
        visual.as_deref(),
        editor_variable.as_deref(),
        Some(&editor::StdTerminal),
    )?;

    let snapshot = store
        .snapshot_for_edit(&no_removal)
        .context("reading this project's config store")?;
    // One installation for the whole invocation: `signal-hook-registry` keeps its
    // slot after `unregister`, so a second `register` for the same signal would
    // not reinstall the OS handler. The arrival counts are never cleared instead,
    // and the dispositions are restored once, on the way out.
    let signals = EditorSignals::install()?;
    // Installation opens the first attempt's window at zero and this is the first
    // thing after it, so a delivery between here and the spawn is counted and
    // survives the scratch work in between. The gate is that boundary, which is
    // why it is before the scratch root is admitted.
    crate::config_gate::checkpoint(crate::config_gate::Stage::EditorGuardInstalled)?;
    // The store's own directory holds `config.toml`, `config.lock` and
    // `pins.json`; the edited copy may live in neither it nor anything under it.
    let store_dir = store
        .config_path()
        .parent()
        .expect("the store's config.toml names a file in the store directory");
    let root = ScratchRoot::admit(store_dir)?;
    // The approval question needs a real foreground terminal, and so does the
    // re-edit question; `detect()` is only the preflight, because each question
    // re-verifies the foreground itself.
    let mut terminal = crate::config_pins::prompt::StdTerminal::detect();

    let base = snapshot;
    // The base a post-publish retry must still find, as the **receipt** the writer
    // returned: the route levels and `config.lock` it verified while holding that
    // lock, plus the revision it wrote. `None` until this invocation publishes,
    // because a pre-save retry keeps the original snapshot.
    //
    // It is deliberately not the snapshot the advisory below reads. That snapshot is
    // an observation: it is taken after the writer released its lock, so a peer that
    // replaced only `config.lock` in that interval keeps the file revision and moves
    // the coordination epoch — and a retry compared against the observation would
    // accept an epoch this run never held. A receipt cannot go stale that way.
    let mut cas: Option<PublicationReceipt> = None;
    // The operator's bytes from the previous attempt. A retry offers these to the
    // next editor instead of the file's: a static refusal published nothing, and a
    // refused save published none of them, so re-seeding from the file would throw
    // away the correction this run exists to carry.
    let mut draft: Option<Vec<u8>> = None;
    let mut attempt = 0usize;
    // Whether this run wrote the store's config, ever: a no-op published nothing,
    // so no failure sentence may say `saved` or `nothing more`.
    let mut wrote_ever = false;
    let mut asked: Option<ProjectRevision> = None;

    loop {
        // Which snapshot this attempt edits. Every attempt after the first re-reads
        // the store and requires it to describe the same store, lock and file this
        // run started from — or published, when it published: a peer rename with
        // identical bytes is still a different file, and replacing only
        // `config.lock` starts a different coordination epoch. Either would
        // authorize an editor on, or a publication over, a base this run never held.
        let attempt_base = if attempt == 0 {
            base.clone()
        } else {
            let fresh = store
                .snapshot()
                .context("re-reading this project's config store")?;
            // Which of the three moved is named, not merely that one did: the
            // config's bytes and `config.lock` are separate facts, and a sentence
            // that said "the config was replaced" for a replaced lock reported
            // something this run never saw.
            let change = match &cas {
                Some(receipt) => receipt.change_since(&fresh),
                None => fresh.change_since(&base),
            };
            if let Some(change) = change {
                say(
                    &mut err,
                    format_args!(
                        "config edit: {}: {}, so no editor was started on it",
                        crate::one_line::quoted_path(&config_path),
                        change.reason()
                    ),
                )?;
                return Ok(1);
            }
            fresh
        };

        let mut scratch = Scratch::create(&root)?;
        // The directory exists and the editor has not been handed its path: what the
        // hand-off check below is for.
        crate::config_gate::checkpoint(crate::config_gate::Stage::ScratchCreated)?;
        let seed = match draft.take() {
            Some(draft) => draft,
            None => match attempt_base.bytes() {
                Some(bytes) => bytes.as_bytes().to_vec(),
                None => HOME_SOURCES_SEED.as_bytes().to_vec(),
            },
        };
        let buffer = scratch.buffer_path();
        scratch.seed(&seed)?;
        // Hand-off: the name the editor is about to be given must resolve to the
        // directory this run created. The hand-back check lives inside `run_editor`,
        // before it reads, because a check after the read cannot keep the promise
        // its sentence makes — and nothing after the read depends on the name: the
        // bytes are in memory, and the publication goes through the config store.
        scratch.verify_name("the edited copy was not read")?;

        match run_editor(&command, &buffer, &signals, &mut err, wrote_ever, &scratch) {
            EditorOutcome::Edited(bytes) => {
                match publish_and_report(
                    &store,
                    &paths,
                    &config_path,
                    &attempt_base,
                    &bytes,
                    &mut terminal,
                    &mut err,
                    &mut cas,
                    &mut wrote_ever,
                    &mut asked,
                )? {
                    Step::Done(status) => {
                        if status == 0 {
                            scratch.discard()?;
                        }
                        return Ok(status);
                    }
                    // A pre-save retry keeps the original snapshot; a post-save one
                    // is handled by `cas` at the top of the loop.
                    Step::Retry => {
                        // Nothing is cleared here: the attempt's own check moved the
                        // base to the counts it read, so a delivery after that check
                        // — while the operator answered the question that asked for
                        // this retry — is above the next attempt's base and vetoes it
                        // before its editor runs.
                        draft = Some(bytes);
                        attempt += 1;
                        continue;
                    }
                }
            }
            EditorOutcome::Stop => return Ok(1),
        }
    }
}

/// What the run does after one editor attempt.
enum Step {
    /// The run is over with this exit status.
    Done(i32),
    /// Ask again: a fresh snapshot and a fresh editor.
    Retry,
}

/// One attempt's editor result. Every `Stop` has already been reported and has
/// kept the edited copy.
enum EditorOutcome {
    Edited(Vec<u8>),
    Stop,
}

/// Run the editor on `buffer` and read the copy back.
///
/// The verb is prefixed once, here: every message this function prints carries
/// `config edit: ` exactly once, so a fragment it reports must not carry it as
/// well.
fn run_editor(
    command: &editor::EditorCommand,
    buffer: &Path,
    signals: &EditorSignals,
    err: &mut std::io::Stderr,
    wrote_ever: bool,
    buffer_holder: &Scratch,
) -> EditorOutcome {
    // No attempt clears a count, so an interrupt recorded after the previous
    // attempt's own check — while the operator chose whether to edit again — is
    // still here, and it vetoes this attempt before an editor exists at all.
    if let Some(signal) = signals.pending() {
        let _ = say(
            err,
            format_args!(
                "config edit: {} arrived before the editor started; nothing{} was saved",
                signal_name(signal),
                if wrote_ever { " more" } else { "" }
            ),
        );
        return EditorOutcome::Stop;
    }
    let argv = command.argv_with(buffer.as_os_str());
    let mut child = match Command::new(&argv[0]).args(&argv[1..]).spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = say(
                err,
                format_args!("config edit: running the editor failed: {error}"),
            );
            return EditorOutcome::Stop;
        }
    };
    let status = loop {
        match child.wait() {
            Ok(status) => break status,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                // A failed wait is not proof the editor is gone, so it is killed
                // and reaped before this process restores dispositions.
                let _ = child.kill();
                let _ = child.wait();
                let _ = say(
                    err,
                    format_args!("config edit: waiting for the editor failed: {error}"),
                );
                return EditorOutcome::Stop;
            }
        }
    };
    // The decision point: a recorded arrival, then the child's own status. An
    // arrival set during this attempt vetoes publication **even when the editor
    // exited 0**, because this host's `vi` handles a delivered group `SIGINT` and
    // exits 0 and the operator still asked to stop.
    // A direct child's signalled wait status is its own evidence, and it is
    // reported as the signal it died of even when this process also recorded a
    // delivery: an exit code would state a cause nobody observed. The arrival
    // counts are consulted second, and they are what vetoes publication for an
    // editor that handled the signal and exited 0.
    if let Some(signal) = status.signal() {
        let _ = say(
            err,
            format_args!(
                "config edit: the editor died of {}; nothing{} was saved",
                signal_name(signal),
                if wrote_ever { " more" } else { "" }
            ),
        );
        return EditorOutcome::Stop;
    }
    // Close this attempt's window at exactly the counts this call reads, so the
    // next attempt's window opens where this one closed: a delivery after this
    // read is above the next base rather than erased by it.
    let arrived = signals.close_attempt();
    // The boundary a test interposes at: the editor has exited and its arrival
    // check has returned, and nothing after this point is this attempt's.
    if let Err(error) = crate::config_gate::checkpoint(crate::config_gate::Stage::EditorDecided) {
        let _ = say(err, format_args!("config edit: {error:#}"));
        return EditorOutcome::Stop;
    }
    if let Some(signal) = arrived {
        let _ = say(
            err,
            format_args!(
                "config edit: the editor was interrupted by {}; nothing{} was saved",
                signal_name(signal),
                if wrote_ever { " more" } else { "" }
            ),
        );
        return EditorOutcome::Stop;
    }
    if !status.success() {
        let _ = say(
            err,
            format_args!(
                "config edit: the editor exited {}; nothing{} was saved",
                status
                    .code()
                    .map_or_else(|| "on a signal".to_owned(), |code| code.to_string()),
                if wrote_ever { " more" } else { "" }
            ),
        );
        return EditorOutcome::Stop;
    }
    // Hand-back, and here rather than after the read: the editor's exit is the last
    // moment this run can establish that the name still reaches the directory it
    // handed over, and the read-back is the first thing that would use it. Running
    // it before the read is also what keeps it from being skipped by a read-back
    // error, and it is what makes "the edited copy was not read" true.
    if let Err(error) = buffer_holder.verify_name("the edited copy was not read") {
        let _ = say(err, format_args!("{error:#}"));
        return EditorOutcome::Stop;
    }
    match buffer_holder.read_buffer() {
        Ok(bytes) => EditorOutcome::Edited(bytes),
        Err(error) => {
            // A fragment by contract (see [`Scratch::read_buffer`]): the statement
            // names the copy and the defect, and the one prefix above names the
            // verb, so the refusal reads as one sentence.
            let _ = say(err, format_args!("config edit: {error:#}"));
            EditorOutcome::Stop
        }
    }
}

/// Everything after a successful read-back: static check, publish, validate.
#[allow(clippy::too_many_arguments)]
fn publish_and_report(
    store: &ProjectConfigStore,
    paths: &ConfigPaths,
    config_path: &Path,
    base: &ConfigSnapshot,
    bytes: &[u8],
    terminal: &mut Option<crate::config_pins::prompt::StdTerminal>,
    err: &mut std::io::Stderr,
    cas: &mut Option<PublicationReceipt>,
    wrote_ever: &mut bool,
    asked: &mut Option<ProjectRevision>,
) -> Result<Step> {
    // The static check runs before anything is published, and says so.
    if let Err(refusal) = config::check_project_candidate(paths, bytes) {
        // A retry after this run already published has written something, so the
        // refusal may not say "nothing was written": what it may say is that this
        // attempt wrote nothing more, and that the earlier save still stands.
        // A retry after this run really wrote the config has written something,
        // so the refusal may not say "nothing was written": what it may say is that
        // this attempt wrote nothing more, and that the earlier save still stands —
        // which the retry verified when it re-read the store and found the same
        // route, lock and file this run published under.
        let written = if *wrote_ever {
            "nothing more was written; the config this run saved earlier stands"
        } else {
            "nothing was written"
        };
        say(
            err,
            format_args!(
                "config edit: {written}: {refusal:#}\n{}",
                no_retry_hint(terminal)
            ),
        )?;
        return Ok(if offer_reedit(terminal, err)? {
            Step::Retry
        } else {
            Step::Done(1)
        });
    }

    // The no-op branch never calls the mutating writer: `save` can bootstrap
    // `config.lock` before it reaches `Unchanged`, so "nothing was written" must
    // not be inferred from an untouched inode. An unchanged **absent** file still
    // calls `save`, because creating the config is what was asked for.
    let unchanged = base
        .bytes()
        .is_some_and(|existing| existing.as_bytes() == bytes);
    let published = if unchanged {
        match base.revision() {
            Some(revision) => Some((revision, None)),
            None => publish(store, base, bytes, err)?,
        }
    } else {
        publish(store, base, bytes, err)?
    };
    let Some((revision, receipt)) = published else {
        // `publish` reported the refusal or error; the copy is kept by the caller.
        return Ok(if offer_reedit(terminal, err)? {
            Step::Retry
        } else {
            Step::Done(1)
        });
    };
    // A retry is bounded by what the writer actually published under. A no-op
    // returned no receipt, so `cas` keeps whatever base this attempt started from:
    // nothing was published, so there is no epoch to adopt.
    if let Some(receipt) = &receipt {
        *wrote_ever = true;
        *cas = Some(receipt.clone());
    }
    // What this run may say it wrote. A no-op is `unchanged`: the writer was not
    // called for it, and every sentence below states this rather than `saved`.
    let wrote = if receipt.is_none() {
        Wrote::Unchanged
    } else if base.revision().is_none() && bytes == HOME_SOURCES_SEED.as_bytes() {
        // An absent file saved back from its seed: `save` had to run — creating the
        // config was the point — and the outcome table names that case `created`.
        Wrote::Created
    } else {
        Wrote::Saved
    };

    // The boundary a replacement has to land at to be classified by the advisory:
    // this run's revision is published (or was already the file's) and the store has
    // not been re-read.
    crate::config_gate::checkpoint(crate::config_gate::Stage::EditPublished)?;
    // Early advisory check: a peer's replacement here is a conflict, reported as
    // such. It is advisory only, because a replacement between it and the verified
    // read below is still possible and that read is what must catch it. The
    // removal marker is re-checked here so a config with no pinned sources cannot
    // skip it by never reading pins.
    //
    // Its snapshot is **not** what a retry is compared against. It is taken after
    // the writer released `config.lock`, so it can already name a lock this run
    // never held; `cas` was set from the writer's receipt for exactly that reason.
    let no_removal = match advisory(store, paths, &revision, wrote) {
        Ok(no_removal) => no_removal,
        Err(Advisory::Conflict(message)) => {
            say(err, format_args!("{message}"))?;
            return Ok(Step::Done(1));
        }
        // The file is live and the removal will delete it, so the message states
        // what this run wrote as well as the Part A sentence: "nothing was
        // written" would be false here.
        Err(Advisory::Removal(error)) => {
            say(
                err,
                format_args!(
                    "config: {} {}; {error:#}",
                    wrote.clause(),
                    crate::one_line::quoted_path(config_path)
                ),
            )?;
            return Ok(Step::Done(1));
        }
    };
    crate::config_gate::checkpoint(crate::config_gate::Stage::SavedAdvisoryChecked)?;

    match validate(paths, &revision, no_removal) {
        Validation::Loads => {
            say(
                err,
                format_args!(
                    "config: {} {}",
                    wrote.clause(),
                    crate::one_line::quoted_path(config_path)
                ),
            )?;
            Ok(Step::Done(0))
        }
        Validation::Conflict => {
            say(
                err,
                format_args!(
                    "config edit: {}: the config changed after {}, so this run validated and \
                     approved nothing further",
                    crate::one_line::quoted_path(config_path),
                    wrote.earlier()
                ),
            )?;
            Ok(Step::Done(1))
        }
        Validation::Load(error) | Validation::Catalog(error) => {
            say(
                err,
                format_args!(
                    "config: {} {}, but it does not load: {error:#}; launches will refuse as of that \
                     read",
                    wrote.clause(),
                    crate::one_line::quoted_path(config_path)
                ),
            )?;
            Ok(if offer_reedit(terminal, err)? {
                Step::Retry
            } else {
                Step::Done(1)
            })
        }
        Validation::Pending(unapproved) => approve_then_reload(
            paths,
            config_path,
            &revision,
            wrote,
            unapproved,
            terminal,
            err,
            asked,
        ),
    }
}

/// Ask about a pending batch whose revision is the one this run published, commit
/// exactly what was shown, and reload once.
#[allow(clippy::too_many_arguments)]
fn approve_then_reload(
    paths: &ConfigPaths,
    config_path: &Path,
    revision: &ProjectRevision,
    wrote: Wrote,
    unapproved: Box<UnapprovedSources>,
    terminal: &mut Option<crate::config_pins::prompt::StdTerminal>,
    err: &mut std::io::Stderr,
    asked: &mut Option<ProjectRevision>,
) -> Result<Step> {
    let Some(prompt_terminal) = terminal.as_mut() else {
        say(
            err,
            format_args!(
                "config: {} {}; no source was approved in this run — run `agent-vm config \
                 approve` on a foreground terminal",
                wrote.clause(),
                crate::one_line::quoted_path(config_path)
            ),
        )?;
        return Ok(Step::Done(1));
    };
    // One question per published revision. A second pending result is reported,
    // never asked twice.
    if asked.as_ref() == Some(revision) {
        say(
            err,
            format_args!(
                "config: {} {}; a pinned source is still pending, and this run already asked \
                 once — run `agent-vm config approve` on a foreground terminal",
                wrote.clause(),
                crate::one_line::quoted_path(config_path)
            ),
        )?;
        return Ok(Step::Done(1));
    }
    *asked = Some(*revision);

    let pin_store = PinStore::new(
        paths
            .project
            .clone()
            .expect("a pending pinned source implies a project tier"),
    );
    let outcome = crate::pins_cmd::review_and_commit_typed(
        &pin_store,
        &unapproved.batch(),
        prompt_terminal,
        err,
        crate::pins_cmd::now_ms(),
    );
    let commit = match outcome {
        crate::pins_cmd::ReviewedOutcome::Approved { recorded, receipt } => Commit::Recorded {
            count: recorded,
            receipt,
        },
        crate::pins_cmd::ReviewedOutcome::NothingToReview => Commit::Nothing,
        crate::pins_cmd::ReviewedOutcome::Failed(error) => {
            say(
                err,
                format_args!(
                    "config: {} {}; no source was approved: {error:#}",
                    wrote.clause(),
                    crate::one_line::quoted_path(config_path)
                ),
            )?;
            return Ok(Step::Done(1));
        }
        crate::pins_cmd::ReviewedOutcome::TooLarge(too_large) => {
            // M4: `config approve --expect` needs the complete set for this
            // project, so a one-flag command would refuse exactly the batch this
            // run just read. The sources this run inspected are the complete set
            // it can honestly spell; the Dockerfile is named separately because
            // an edit run does not read it.
            let flags = unapproved
                .entries()
                .iter()
                .map(|entry| format!("--expect {}={}", entry.subject.alias(), entry.hash))
                .collect::<Vec<_>>()
                .join(" ");
            say(
                err,
                format_args!(
                    "config: {} {}; the review of {} ({}) is too large to approve interactively ({}), \
                     so no pinned file was approved in this run — the same review cannot be \
                     rendered on any terminal, but the bytes this run read can be approved without \
                     rendering them: `agent-vm config approve {flags}` is the complete set for this \
                     project's pinned sources; a project that also declares a `dockerfile` adds \
                     `--expect :dockerfile=sha256:HEX` to it",
                    wrote.clause(),
                    crate::one_line::quoted_path(config_path),
                    too_large.subject.quoted_path(),
                    too_large.subject.alias(),
                    too_large.cap.clause(),
                ),
            )?;
            return Ok(Step::Done(1));
        }
        crate::pins_cmd::ReviewedOutcome::Declined | crate::pins_cmd::ReviewedOutcome::NoAnswer => {
            // Nothing was recorded, so there is nothing to reload and nothing to
            // report about the saved bytes beyond the state the operator chose.
            say(
                err,
                format_args!(
                    "config: {} {}; no source was approved in this run — run `agent-vm config \
                     approve` on a foreground terminal",
                    wrote.clause(),
                    crate::one_line::quoted_path(config_path)
                ),
            )?;
            return Ok(if offer_reedit(terminal, err)? {
                Step::Retry
            } else {
                Step::Done(1)
            });
        }
    };
    crate::config_gate::checkpoint(crate::config_gate::Stage::ApprovalRecorded)?;
    // The reload rechecks the removal marker. The early check ran before the
    // question, so a `config rm` started while the operator answered would delete
    // the very file this run has just approved; reporting the approvals without
    // the pending removal would describe a store that is about to lose its config.
    let tier = paths
        .project
        .as_ref()
        .expect("`config edit` runs only with a project tier (`run` checks it)");
    let no_removal = match ProjectConfigStore::refuse_live_removal(tier, "edit") {
        Ok(fence) => fence,
        Err(error) => {
            say(
                err,
                format_args!(
                    "config: {} {}; {}; {error:#}",
                    wrote.clause(),
                    crate::one_line::quoted_path(config_path),
                    commit.recorded()
                ),
            )?;
            return Ok(Step::Done(1));
        }
    };
    // Exactly one reload, through the same expectation: the bytes a launch will
    // read are read from disk rather than taken from the approval, and a source
    // that drifted after the commit refuses as pending again without a second
    // question. What the commit recorded is reported separately from what this
    // reload observed, because they are different facts and either can be the
    // reason the run stopped.
    let observed = validate(paths, revision, no_removal);
    match observed {
        Validation::Loads => {
            say(
                err,
                format_args!(
                    "config: {} {}; {}",
                    wrote.clause(),
                    crate::one_line::quoted_path(config_path),
                    commit.recorded()
                ),
            )?;
            Ok(Step::Done(if commit.receipt_failed() { 1 } else { 0 }))
        }
        Validation::Conflict => {
            say(
                err,
                format_args!(
                    "config edit: {}: the config changed after {}; {}; this run did not approve or \
                     validate the current bytes",
                    crate::one_line::quoted_path(config_path),
                    wrote.earlier(),
                    commit.recorded()
                ),
            )?;
            Ok(Step::Done(1))
        }
        Validation::Load(error) | Validation::Catalog(error) => {
            say(
                err,
                format_args!(
                    "config: {} {}, but it does not load: {error:#}; {}; launches will refuse as of that read",
                    wrote.clause(),
                    crate::one_line::quoted_path(config_path),
                    commit.recorded()
                ),
            )?;
            Ok(Step::Done(1))
        }
        Validation::Pending(unapproved) => {
            say(
                err,
                format_args!(
                    "config: {} {}; a pinned source is still pending ({} candidate(s)); {}; no \
                     second question was asked in this run — run `agent-vm config approve` on a \
                     foreground terminal",
                    wrote.clause(),
                    crate::one_line::quoted_path(config_path),
                    unapproved.pending().len(),
                    commit.recorded()
                ),
            )?;
            Ok(Step::Done(1))
        }
    }
}

/// What this run wrote to the store's config: the one fact its sentences may state
/// about a write.
///
/// A verified no-op wrote nothing, so a failure sentence about it says `unchanged`;
/// `saved` is reserved for a run that really replaced the file. A sentence about a
/// later read that disagrees uses [`Self::earlier`], because "after it was saved" is
/// only true when it was.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wrote {
    /// The bytes already matched the file: this run published nothing.
    Unchanged,
    /// The absent file was created from the seed that declares `home`.
    Created,
    /// The operator's bytes replaced the file.
    Saved,
}

impl Wrote {
    /// The word that heads a sentence about the store's config.
    fn clause(self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Created => "created",
            Self::Saved => "saved",
        }
    }

    /// What a later read that disagrees may say happened before it.
    fn earlier(self) -> &'static str {
        match self {
            Self::Unchanged => "this run read it",
            Self::Created => "it was created",
            Self::Saved => "it was saved",
        }
    }
}

/// What this invocation's approval commit did: its own fact, reported as such.
///
/// Three facts are kept apart for the whole run — what was written, what the commit
/// recorded, and what the last validation observed — so no sentence can infer one
/// from another, and a later failure cannot claim an approval this run never
/// recorded.
enum Commit {
    /// The review found nothing left to approve, so nothing was committed.
    Nothing,
    /// `count` sources were recorded; `receipt` is the error that stopped their
    /// receipt being printed, when there was one.
    Recorded {
        count: usize,
        receipt: Option<anyhow::Error>,
    },
}

impl Commit {
    /// This run's commit as a clause that fits after any other observation.
    fn recorded(&self) -> String {
        match self {
            Self::Nothing => "no source was approved in this run".to_owned(),
            Self::Recorded {
                count,
                receipt: None,
            } => {
                format!("{count} source(s) were approved and recorded in this run")
            }
            Self::Recorded {
                count,
                receipt: Some(error),
            } => format!(
                "{count} source(s) were approved and recorded in this run, but the receipt could \
                 not be printed: {error:#}"
            ),
        }
    }

    /// Whether this run recorded approvals whose receipt could not be printed, which
    /// is a failure even when everything the reload read is healthy.
    fn receipt_failed(&self) -> bool {
        matches!(
            self,
            Self::Recorded {
                receipt: Some(_),
                ..
            }
        )
    }
}

/// Report a `save` refusal or error, in the shape the outcome table states, and
/// answer the revision it published with whether it really wrote the file.
fn publish(
    store: &ProjectConfigStore,
    base: &ConfigSnapshot,
    bytes: &[u8],
    err: &mut std::io::Stderr,
) -> Result<Option<(ProjectRevision, Option<PublicationReceipt>)>> {
    let config_path = store.config_path();
    match store.save(base, bytes) {
        Ok(ConfigSave::Created(receipt)) | Ok(ConfigSave::Replaced(receipt)) => {
            Ok(Some((*receipt.revision(), Some(receipt))))
        }
        // The writer held the lock and found the bytes already there, so it published
        // nothing and there is no receipt to hand back.
        Ok(ConfigSave::Unchanged(revision)) => Ok(Some((revision, None))),
        Ok(ConfigSave::Refused(conflict)) => {
            say(
                err,
                format_args!(
                    "config: {}: the config was not replaced: {}; a coordination file or the store \
                     directory may have been created by the attempt",
                    crate::one_line::quoted_path(config_path),
                    conflict.reason()
                ),
            )?;
            Ok(None)
        }
        Err(error) => {
            say(
                err,
                format_args!(
                    "config: {}: the config was not replaced: {error:#}; a coordination file or the \
                     store directory may have been created by the attempt",
                    crate::one_line::quoted_path(config_path)
                ),
            )?;
            Ok(None)
        }
    }
}

/// Why the early advisory check stopped the run.
enum Advisory {
    /// The published revision cannot be established any more, which is a conflict
    /// and not a verdict on anything: the bytes were not decoded.
    Conflict(String),
    /// A `config rm` removal marker is live: the Part A sentence, reported after
    /// what this run wrote.
    Removal(anyhow::Error),
}

/// The advisory post-save check: the store still describes `revision`, and no
/// `config rm` marker is live.
///
/// It reports a conflict and nothing more. What bounds a retry is the writer's
/// receipt, because this check's own snapshot is an observation taken after the
/// writer released its lock.
fn advisory(
    store: &ProjectConfigStore,
    paths: &ConfigPaths,
    revision: &ProjectRevision,
    wrote: Wrote,
) -> std::result::Result<NoLiveRemoval, Advisory> {
    // The removal marker is checked **first**: it is the fact that outranks every
    // revision question here, because the removal deletes this config. A marker that
    // is live while the file is already unlinked cannot be read back into a revision
    // comparison, so checking it second reported a conflict only.
    let tier = paths
        .project
        .as_ref()
        .expect("`config edit` runs only with a project tier (`run` checks it)");
    let no_removal =
        ProjectConfigStore::refuse_live_removal(tier, "edit").map_err(Advisory::Removal)?;
    // A store that cannot be read back at all has not established that the published
    // revision is gone — it has established nothing about it, which is the same
    // answer the verified read gives for an unverifiable replacement: a conflict,
    // never a generic error and never a verdict on bytes that were not decoded.
    let fresh = store.snapshot_for_edit(&no_removal).map_err(|error| {
        Advisory::Conflict(format!(
            "config edit: {}: the config could not be read back as the revision this run \
             published, so this run validated and approved nothing further: {error:#}",
            crate::one_line::quoted_path(store.config_path())
        ))
    })?;
    if fresh.revision() != Some(*revision) {
        return Err(Advisory::Conflict(format!(
            "config edit: {}: the config changed after {}, so this run validated and approved \
             nothing further",
            crate::one_line::quoted_path(store.config_path()),
            wrote.earlier()
        )));
    }
    Ok(no_removal)
}

/// What one validation pass observed.
enum Validation {
    /// The published bytes load and the catalog retained by that load built.
    Loads,
    /// The typed pin refusal, carrying the revision it read.
    Pending(Box<UnapprovedSources>),
    /// The bytes read were not the published revision.
    Conflict,
    /// The load itself refused, for a reason other than pending pins.
    Load(anyhow::Error),
    /// The bytes load but the launch catalog does not build.
    Catalog(anyhow::Error),
}

/// Load with `published` as the expected revision; the load also builds and
/// retains the catalog, and this checks it — one helper for both passes, so the
/// reload cannot skip the second half. It spends the witness the reload's own
/// marker check returned; a marker staged after that check is not excluded from
/// either pass. The tier `debug_assert!` guards a witness taken for another tier
/// in test and debug builds only — a programming error, not enforcement — so a
/// release build skips it ([`NoLiveRemoval`]).
fn validate(paths: &ConfigPaths, published: &ProjectRevision, fence: NoLiveRemoval) -> Validation {
    if let Some(tier) = &paths.project {
        debug_assert!(
            fence.is_for(&tier.config),
            "a removal-marker proof is spent on the tier it was taken for"
        );
    }
    // Consuming the witness, not holding a guard: nothing here waits on `drop`.
    drop(fence);
    let report = match config::load_expecting(paths, Some(published)) {
        Ok(report) => report,
        Err(error) => {
            return match error.downcast::<UnapprovedSources>() {
                Ok(unapproved) if unapproved.batch().revision == Some(*published) => {
                    Validation::Pending(Box::new(unapproved))
                }
                // A pending batch for any other revision cannot start a review:
                // the operator was shown nothing about those bytes.
                Ok(_) => Validation::Conflict,
                Err(error) if error.downcast_ref::<config::RevisionConflict>().is_some() => {
                    Validation::Conflict
                }
                Err(error) => Validation::Load(error),
            };
        }
    };
    if report.revision() != Some(published) {
        return Validation::Conflict;
    }
    if report.catalog().is_ok() {
        Validation::Loads
    } else {
        Validation::Catalog(
            report
                .into_catalog_error()
                .expect("a failed catalog borrow owns its error"),
        )
    }
}

/// Offer the re-edit question, and answer whether the operator asked for another
/// editor.
fn offer_reedit(
    terminal: &mut Option<crate::config_pins::prompt::StdTerminal>,
    err: &mut std::io::Stderr,
) -> Result<bool> {
    let Some(terminal) = terminal.as_mut() else {
        return Ok(false);
    };
    match prompt::ask(terminal, err, REEDIT_QUESTION) {
        Ok(Answer::Approve) => Ok(true),
        Ok(Answer::Decline | Answer::NoAnswer) => Ok(false),
        Err(error) => {
            say(
                err,
                format_args!("config edit: asking about another edit failed: {error}"),
            )?;
            Ok(false)
        }
    }
}

/// The sentence a refusal adds when no question could be asked.
fn no_retry_hint(terminal: &Option<crate::config_pins::prompt::StdTerminal>) -> &'static str {
    if terminal.is_some() {
        ""
    } else {
        " (no terminal on this run, so the edited copy was not offered for re-edit)"
    }
}

fn say(err: &mut std::io::Stderr, text: std::fmt::Arguments<'_>) -> Result<()> {
    writeln!(err, "{text}").context("writing `config edit` output")
}

fn signal_name(signal: i32) -> String {
    let name = match signal {
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGTERM => "SIGTERM",
        libc::SIGHUP => "SIGHUP",
        _ => return format!("signal {signal}"),
    };
    name.to_owned()
}

// ---------------------------------------------------------------------------
// Scratch
// ---------------------------------------------------------------------------

/// A name as a route: the canonical route of its deepest ancestor that exists,
/// plus the names below that ancestor which do not exist yet.
///
/// Comparing routes rather than spellings is what makes a symlink and a directory
/// that has not been created yet one question instead of two: both sides are
/// resolved as far as they exist before any name is compared.
struct Route {
    base: PathBuf,
    missing: Vec<OsString>,
}

impl Route {
    fn of(path: &Path) -> Self {
        let mut route = Self {
            base: PathBuf::from("/"),
            missing: Vec::new(),
        };
        for ancestor in path.ancestors() {
            let Ok(canonical) = std::fs::canonicalize(ancestor) else {
                continue;
            };
            route.base = canonical;
            route.missing = path
                .strip_prefix(ancestor)
                .map(|rest| rest.iter().map(OsStr::to_os_string).collect())
                .unwrap_or_default();
            break;
        }
        route
    }

    /// Whether this route is `store`'s route or anything beneath it.
    fn is_within(&self, store: &Self) -> bool {
        // A canonical base holds no `.`, `..` or link, so its names are the whole
        // route below it. The store's own missing names must be the first of
        // them: a store that does not exist yet is still a route an existing name
        // can be beneath, and a root *above* an uncreated store is not.
        let Ok(below) = self.base.strip_prefix(&store.base) else {
            return false;
        };
        let names: Vec<&OsStr> = below
            .iter()
            .chain(self.missing.iter().map(OsString::as_os_str))
            .collect();
        let store_names: Vec<&OsStr> = store.missing.iter().map(OsString::as_os_str).collect();
        names.starts_with(&store_names)
    }
}

/// Why `root` cannot be admitted, when it is the project's config store or
/// anything beneath it.
///
/// The store's directory is the one holding `config.toml`, `config.lock` and
/// `pins.json`, so a scratch directory there would sit inside the writer's own
/// coordination state. The refusal is decided on routes, so a symlink into the
/// store and a name in a store that has not been created yet arrive here; a `..`
/// is resolved by the canonical route of the deepest existing ancestor before
/// any name is compared. The sentence quotes the root as `$TMPDIR` spells it,
/// because that is the knob the remedy asks the operator to change.
fn store_refusal(root: &Path, store_dir: &Path) -> Option<String> {
    if !Route::of(root).is_within(&Route::of(store_dir)) {
        return None;
    }
    Some(format!(
        "config edit: {} is this project's config store {} or inside it, as TMPDIR spells it; \
         set TMPDIR to a directory outside the store, or unset it to use /tmp",
        crate::one_line::quoted_path(root),
        crate::one_line::quoted_path(store_dir)
    ))
}

/// The owner the root's **own parent** is judged to have.
///
/// A non-root test cannot create a directory owned by another user, so the one
/// refusal that names a foreign owner would otherwise have no fixture. The
/// override is asked once, for the directory above the root; every directory
/// above that is judged by its real owner.
fn parent_owner(measured: u32) -> u32 {
    #[cfg(debug_assertions)]
    if let Some(uid) = std::env::var("AGENT_VM_TEST_PARENT_OWNER")
        .ok()
        .and_then(|value| value.parse().ok())
    {
        return uid;
    }
    measured
}

/// The remedy every admission refusal ends with, so the rule is stated once.
///
/// It constrains `$TMPDIR` **itself** as well as its parents: the root must be the
/// system sticky directory or one only this user can write to, and no part of the
/// route may be the project's config store or beneath it.
const ADMISSION_REMEDY: &str = "set TMPDIR to a directory outside this project's config store that is either \
     the system sticky directory or one only you can write to, whose parents only root or you own \
     and only they can write to, or unset it to use /tmp for a fresh attempt";

/// Why a directory above `root` cannot hand it the name it was given, or `None`
/// when every one of them is admitted.
///
/// The root's own owner and mode decide whether the edited copy may live *there*;
/// each directory above it decides whether the root's **name** can be swapped for
/// another directory while this run holds it. Admission is the same answer at both
/// ends, with one class the root itself never needs: a directory owned by root
/// with no group or other write. Root is trusted with the whole tree, and it owns
/// the containment of every `$TMPDIR` a stock system offers (`/`, `/private`,
/// `/private/var/folders`), so refusing a root-owned ancestor would refuse the
/// ordinary path — while a `0777` `$TMPDIR` above an otherwise private root would
/// still let a peer rename that root.
///
/// The walk is over the **resolved** route, so a symlinked parent is judged as the
/// directory it leads to: admitted when that directory is admitted, and refused as
/// the store when it leads there (by [`store_refusal`], before this runs). A `..`
/// cannot reach here, because a canonical route holds none.
fn parent_refusal(root: &Path) -> Option<String> {
    admit_walk(&Route::of(root), root, true)
}

/// The owner/mode walk both callers share, over a route resolved **once**.
///
/// `missing_is_admitted` is what separates the two questions: at admission a root
/// that does not exist yet has no run to protect, and that answer is right; at a
/// live hand-off or hand-back the directory is this run's own, so an unresolved
/// route is a refusal. Resolving the path again inside this walk would let the
/// second lookup answer differently from the first (#829).
fn admit_walk(route: &Route, root: &Path, missing_is_admitted: bool) -> Option<String> {
    if !route.missing.is_empty() {
        if missing_is_admitted {
            return None;
        }
        return Some(format!(
            "config edit: {} is not admitted, because the route to it no longer resolves; \
             {ADMISSION_REMEDY}",
            crate::one_line::quoted_path(root)
        ));
    }
    let euid = crate::host_paths::current_euid();
    for (depth, ancestor) in route.base.ancestors().skip(1).enumerate() {
        let Ok(stat) = rustix::fs::statat(rustix::fs::CWD, ancestor, AtFlags::SYMLINK_NOFOLLOW)
        else {
            return Some(format!(
                "config edit: {} is not admitted, because the directory above it, {}, cannot be \
                 read; {ADMISSION_REMEDY}",
                crate::one_line::quoted_path(root),
                crate::one_line::quoted_path(ancestor)
            ));
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Some(format!(
                "config edit: {} is not admitted, because the directory above it, {}, is not a \
                 plain directory; {ADMISSION_REMEDY}",
                crate::one_line::quoted_path(root),
                crate::one_line::quoted_path(ancestor)
            ));
        }
        let mode = crate::config_authority::raw_mode_u32(stat.st_mode) & 0o7777;
        let owner = if depth == 0 {
            parent_owner(stat.st_uid)
        } else {
            stat.st_uid
        };
        let system_sticky = owner == 0 && mode & 0o1000 != 0;
        let foreign = owner != 0 && owner != euid;
        let writable = mode & 0o022 != 0;
        if system_sticky || (!foreign && !writable) {
            continue;
        }
        let why = if foreign {
            format!("is owned by another user ({owner})")
        } else {
            format!("is writable by the group or by others (mode {mode:04o})")
        };
        return Some(format!(
            "config edit: {} is not admitted, because the directory above it, {}, {why}; \
             {ADMISSION_REMEDY}",
            crate::one_line::quoted_path(root),
            crate::one_line::quoted_path(ancestor)
        ));
    }
    None
}

/// The admitted directory a scratch directory is created in.
///
/// Admitted means the system sticky directory (`/tmp`: root-owned and sticky) or a
/// directory this euid owns with no group or other write, and never the project's
/// config store or anything beneath it. Its **parents** are admitted by
/// [`parent_refusal`], because a name a peer can replace above the root reaches the
/// editor even when every mode of the root itself is right. A path that is merely
/// "not the store" is not enough: on a `0777` non-sticky root a leaf can be
/// replaced while our descriptor still reads the original, which is why the name
/// handed to the editor is verified against the descriptor at hand-off and again
/// at hand-back.
struct ScratchRoot {
    fd: OwnedFd,
    path: PathBuf,
}

impl ScratchRoot {
    fn admit(store_dir: &Path) -> Result<Self> {
        let spelled = std::env::var_os("TMPDIR")
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
        // Before the root is resolved as itself, so a name that leads into the
        // store is refused for *that* reason — and so the refusal does not wait
        // for the store to exist.
        if let Some(refusal) = store_refusal(&spelled, store_dir) {
            return Err(anyhow!(refusal));
        }
        let path = std::fs::canonicalize(&spelled).map_err(|error| {
            anyhow!(
                "config edit: resolving the temporary directory {} failed ({error}); set TMPDIR \
                 to a private directory, or unset it to use /tmp",
                crate::one_line::quoted_path(&spelled)
            )
        })?;
        let fd = rustix::fs::open(
            &path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|error| {
            anyhow!(
                "config edit: opening the temporary directory {} failed ({error})",
                crate::one_line::quoted_path(&path)
            )
        })?;
        let stat = rustix::fs::fstat(&fd).map_err(|error| anyhow!(error))?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
            return Err(anyhow!(
                "config edit: {} is not a directory; set TMPDIR to one, or unset it to use /tmp",
                crate::one_line::quoted_path(&path)
            ));
        }
        let mode = crate::config_authority::raw_mode_u32(stat.st_mode) & 0o7777;
        let euid = crate::host_paths::current_euid();
        let system_sticky = stat.st_uid == 0 && mode & 0o1000 != 0;
        let ours = stat.st_uid == euid && mode & 0o022 == 0;
        if !system_sticky && !ours {
            return Err(anyhow!(
                "config edit: {} is not a private or system sticky directory the edited copy may \
                 live in (mode {mode:04o}); set TMPDIR to a directory only you can write to, or \
                 unset it to use /tmp",
                crate::one_line::quoted_path(&path)
            ));
        }
        if let Some(refusal) = parent_refusal(&path) {
            return Err(anyhow!(refusal));
        }
        Ok(Self { fd, path })
    }
}

/// Why `path` cannot be reached as a plain directory route, or `None` when every
/// component of it is a real directory.
///
/// A `statat` of the whole path follows a symlinked component, so a peer that
/// replaces an ancestor **above** the admitted root with a symlink to the moved
/// original keeps every `(device, inode)` the other checks compare while the
/// editor's path traverses a name the peer controls. Walking the components is
/// what makes each one a checked fact.
fn route_displacement(path: &Path) -> Option<&'static str> {
    let mut walked = PathBuf::from("/");
    for component in path.components() {
        match component {
            std::path::Component::RootDir => continue,
            std::path::Component::Normal(name) => walked.push(name),
            // `.` and `..` are not a route this run handed to anyone.
            _ => {
                return Some(
                    "no longer names the scratch directory this run created, because its path \
                     became relative",
                );
            }
        }
        let Ok(stat) = rustix::fs::statat(rustix::fs::CWD, &walked, AtFlags::SYMLINK_NOFOLLOW)
        else {
            return Some(
                "no longer names the scratch directory this run created, because a parent \
                 directory was replaced",
            );
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {}
            FileType::Symlink => {
                return Some(
                    "is no longer reachable without following a symbolic link, because a parent \
                     directory was replaced",
                );
            }
            _ => {
                return Some(
                    "no longer names the scratch directory this run created, because a parent \
                     directory was replaced",
                );
            }
        }
    }
    None
}

/// One private scratch directory holding the edited copy.
struct Scratch {
    tempdir: Option<tempfile::TempDir>,
    /// The directory's own descriptor: every read-back is `openat` from it.
    dir: OwnedFd,
    /// A copy of the admitted root's descriptor, for the name checks.
    root: OwnedFd,
    name: OsString,
    path: PathBuf,
    /// Whether the whole directory must survive this invocation.
    keep: bool,
}

impl Scratch {
    fn create(root: &ScratchRoot) -> Result<Self> {
        let tempdir = tempfile::Builder::new()
            .prefix("agent-vm-config-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&root.path)
            .map_err(|error| {
                anyhow!(
                    "config edit: creating a private directory in {} failed ({error})",
                    crate::one_line::quoted_path(&root.path)
                )
            })?;
        let path = tempdir.path().to_path_buf();
        let name = path
            .file_name()
            .map(OsStr::to_os_string)
            .ok_or_else(|| anyhow!("config edit: the scratch directory has no name"))?;
        let dir = rustix::fs::open(
            &path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|error| anyhow!(error))?;
        let stat = rustix::fs::fstat(&dir).map_err(|error| anyhow!(error))?;
        // The builder's mode is subject to nothing but its own explicit request,
        // which is why the default (`0777 & !umask`, measured `0755`) is replaced;
        // it is still verified, not assumed.
        let mode = crate::config_authority::raw_mode_u32(stat.st_mode);
        if mode & 0o777 != 0o700 {
            return Err(anyhow!(
                "config edit: the scratch directory {} was created with mode {mode:04o}, not \
                 owner-only; nothing was edited",
                crate::one_line::quoted_path(&path)
            ));
        }
        if stat.st_uid != crate::host_paths::current_euid() {
            return Err(anyhow!(
                "config edit: the scratch directory {} is not owned by this user; nothing was \
                 edited",
                crate::one_line::quoted_path(&path)
            ));
        }
        let scratch = Self {
            tempdir: Some(tempdir),
            dir,
            // A second descriptor of the admitted root, and close-on-exec like the
            // first: the editor is a child this process runs, and it has no use for
            // a handle on the directory its copy lives in.
            root: rustix::fs::openat(
                &root.fd,
                ".",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|error| anyhow!(error))?,
            name,
            path,
            keep: true,
        };
        scratch.verify_name("nothing was edited")?;
        Ok(scratch)
    }

    fn buffer_path(&self) -> PathBuf {
        self.path.join(CONFIG_FILE)
    }

    /// Create and seed the buffer, `0600`, relative to the directory descriptor.
    fn seed(&self, bytes: &[u8]) -> Result<()> {
        let path = self.buffer_path();
        let mode = Mode::from_raw_mode(0o600);
        let fd = rustix::fs::openat(
            &self.dir,
            CONFIG_FILE,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        )
        .map_err(|error| {
            anyhow!(
                "config edit: creating {} failed ({error})",
                crate::one_line::quoted_path(&path)
            )
        })?;
        let mut file = std::fs::File::from(fd);
        // A umask can only clear bits, so an exact `fchmod` is what makes `0600`
        // true whatever the mask is; the editor then always has its own write bit.
        rustix::fs::fchmod(&file, mode).map_err(|error| {
            anyhow!(
                "config edit: setting the mode of {} failed ({error})",
                crate::one_line::quoted_path(&path)
            )
        })?;
        file.write_all(bytes).context("seeding the edited copy")?;
        file.flush().context("seeding the edited copy")?;
        Ok(())
    }

    /// The path name handed to the editor must resolve, through the root this run
    /// admitted, to the directory this process created — at hand-off and again at
    /// hand-back — and the route above it must still satisfy the rule that admitted
    /// it.
    ///
    /// The descriptor is not enough on its own: a parent that is renamed or replaced
    /// leaves `statat(root_fd, name)` still finding the original directory while the
    /// absolute path the editor was given now resolves to another name, so the bytes
    /// read through the descriptor would not be the bytes the editor wrote. And the
    /// identities are not enough either: a peer can put a directory that resolves the
    /// same route *and is writable by others* above the held copy, which every
    /// identity check accepts. Admission refused that route, so the hand-off asks the
    /// same predicate that answered then (#829).
    /// `consequence` is what the refusal stopped, and the caller supplies it
    /// because only the caller knows which point it is: a hand-off and a hand-back
    /// both refuse *before* the read, while the creation check has not offered to
    /// read anything. A sentence that names the wrong consequence is the review's
    /// finding against the first version of this check.
    fn verify_name(&self, consequence: &'static str) -> Result<()> {
        if let Some(why) = self.displacement() {
            return Err(anyhow!(
                "config edit: {} {why}; {consequence}",
                crate::one_line::quoted_path(&self.path)
            ));
        }
        if let Some(refusal) = self.admission() {
            return Err(anyhow!("{refusal}; {consequence}"));
        }
        Ok(())
    }

    /// Why the route above this run's scratch directory is no longer the route
    /// [`ScratchRoot::admit`] accepted, or `None` when it still is.
    ///
    /// The same [`parent_refusal`] the admission asks, asked again: a walk that only
    /// required each ancestor to be a directory would accept a route a peer
    /// replaced with one that resolves the same names while being writable by
    /// others, which is the property the admission rule exists to establish. The
    /// scratch directory's own mode is not the question — it is `0700` by
    /// construction and verified where it is created — so this judges the way to
    /// it.
    ///
    /// [`parent_refusal`] answers `None` for a path that does not resolve yet,
    /// because a root that does not exist has no run to protect. That is the right
    /// answer at admission and the wrong one at a live hand-off or hand-back: there
    /// the directory is this run's own, so a route that no longer resolves is a
    /// refusal rather than an admission. The route is resolved **once**, here, and
    /// the same answer is used for the whole walk, so the two lookups cannot
    /// disagree.
    fn admission(&self) -> Option<String> {
        admit_walk(&Route::of(&self.path), &self.path, false)
    }

    /// Why the path handed to the editor no longer names the directory this run
    /// created, or `None` when every check agrees that it does.
    ///
    /// **Every** failed lookup is a displacement. An identity that cannot be
    /// measured is not a verified identity, and the `.ok()?` that used to answer
    /// `None` for a missing lookup treated a renamed-away leaf — and, on the
    /// success path, a peer's replacement directory at the same name — as the
    /// directory this run created.
    ///
    /// Four facts have to agree, because each can be true on its own: the leaf
    /// name under the held root descriptor, every component of the absolute route
    /// being a real directory (a `statat` of the whole path follows a symlinked
    /// ancestor, which a peer above the admitted root can substitute), the
    /// directory that route names, and that directory's parent being the one this
    /// run admitted.
    fn displacement(&self) -> Option<&'static str> {
        let identity = |named: &rustix::fs::Stat| (named.st_dev, named.st_ino);
        let Ok(ours) = rustix::fs::fstat(&self.dir) else {
            return Some("cannot be verified, because reading the held directory failed");
        };
        let Ok(named) =
            rustix::fs::statat(&self.root, self.name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW)
        else {
            return Some(
                "no longer names the scratch directory this run created, because its name was \
                 removed from the temporary directory",
            );
        };
        if identity(&named) != identity(&ours) {
            return Some("was replaced by another name after the scratch directory was created");
        }
        if let Some(why) = route_displacement(&self.path) {
            return Some(why);
        }
        let Ok(absolute) = rustix::fs::statat(
            rustix::fs::CWD,
            self.path.as_path(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) else {
            return Some(
                "no longer names the scratch directory this run created, because a parent \
                 directory was replaced",
            );
        };
        if identity(&absolute) != identity(&ours) {
            return Some(
                "no longer names the scratch directory this run created, because a parent \
                 directory was replaced",
            );
        }
        let Some(parent) = self.path.parent() else {
            return Some("has no parent directory to verify");
        };
        let (Ok(root), Ok(admitted)) = (
            rustix::fs::statat(rustix::fs::CWD, parent, AtFlags::SYMLINK_NOFOLLOW),
            rustix::fs::fstat(&self.root),
        ) else {
            return Some(
                "is no longer under the temporary directory this run admitted, because a parent \
                 directory was replaced",
            );
        };
        if identity(&root) != identity(&admitted) {
            return Some(
                "is no longer under the temporary directory this run admitted, because a parent \
                 directory was replaced",
            );
        }
        None
    }

    /// One verified descriptor, one bounded read: no second open, and a
    /// replacement (an editor's atomic rename) is re-opened the same way.
    ///
    /// Every message here is a **fragment** that [`run_editor`] prefixes with the
    /// verb, so none of them carries `config edit: ` itself: the prefix has one
    /// owner, and a second one in the message printed it twice.
    fn read_buffer(&self) -> Result<Vec<u8>> {
        let path = self.buffer_path();
        let opened = match crate::host_paths::open_regular_no_follow_at_classified_checkpointed(
            &self.dir,
            OsStr::new(CONFIG_FILE),
            &path,
            || {},
            || {},
        )? {
            crate::host_paths::OpenNoFollowOutcome::File(opened) => opened,
            crate::host_paths::OpenNoFollowOutcome::Symlink => {
                return Err(anyhow!(
                    "the edited copy {} is a symbolic link, so it is not the file the editor was \
                     given; the directory is kept",
                    crate::one_line::quoted_path(&path),
                ));
            }
            crate::host_paths::OpenNoFollowOutcome::NotRegular(kind) => {
                return Err(anyhow!(
                    "the edited copy {} is not a regular file ({kind:?}), so it is not the file \
                     the editor was given; the directory is kept",
                    crate::one_line::quoted_path(&path)
                ));
            }
            crate::host_paths::OpenNoFollowOutcome::NotFound => {
                return Err(anyhow!(
                    "the edited copy {} is gone, so this directory does not hold your bytes; the \
                     directory is kept",
                    crate::one_line::quoted_path(&path)
                ));
            }
        };
        let facts = opened.facts();
        if facts.uid != self.expected_owner() {
            return Err(anyhow!(
                "the edited copy {} is owned by another user; the directory is kept",
                crate::one_line::quoted_path(&path)
            ));
        }
        if facts.nlink != 1 {
            // A deliberately hard-linked buffer is an explicit compatibility
            // limit: an editor that leaves a second name is not one whose final
            // write is the file we read.
            return Err(anyhow!(
                "the edited copy {} has {} names; it must be one link, so the file read is the \
                 file the editor wrote; the directory is kept",
                crate::one_line::quoted_path(&path),
                facts.nlink
            ));
        }
        match opened.read_bounded_measured(MAX_CONFIG_FILE_BYTES) {
            Ok((bytes, size_now))
                if size_now == Some(facts.size) && bytes.len() as u64 == facts.size =>
            {
                Ok(bytes)
            }
            Ok(_) => Err(anyhow!(
                "the edited copy {} changed while it was being read; the directory is kept",
                crate::one_line::quoted_path(&path)
            )),
            Err(crate::host_paths::ReadBoundedError::TooLarge) => Err(anyhow!(
                "the edited copy {} exceeds {MAX_CONFIG_FILE_BYTES} byte(s), which this store's \
                 readers refuse; the directory is kept",
                crate::one_line::quoted_path(&path)
            )),
            Err(crate::host_paths::ReadBoundedError::Io(error)) => Err(error),
        }
    }

    /// Delete this run's directory through the descriptors that hold it.
    ///
    /// The entries go by name under the **directory's** descriptor and the
    /// directory goes by name under the **admitted root's** descriptor, so no
    /// operation acts on the pathname the editor was given: a peer that renamed
    /// this directory away and put another one in its place cannot have that one
    /// deleted. The caller has already verified the name still denotes this
    /// directory, and removing the name can still only succeed while it is empty.
    fn delete(&self) -> Result<()> {
        let mut entries = rustix::fs::Dir::read_from(&self.dir)
            .map_err(|error| anyhow!("reading the scratch directory failed ({error})"))?;
        let mut names: Vec<(OsString, bool)> = Vec::new();
        for entry in &mut entries {
            let entry =
                entry.map_err(|error| anyhow!("reading the scratch directory failed ({error})"))?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            names.push((
                OsStr::from_bytes(name).to_os_string(),
                entry.file_type() == FileType::Directory,
            ));
        }
        drop(entries);
        for (name, is_dir) in names {
            let flags = if is_dir {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            };
            match rustix::fs::unlinkat(&self.dir, name.as_os_str(), flags) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                // A name that cannot go stays, and the directory with it: the run
                // reports both rather than escalating to a recursive delete it
                // cannot bind to this directory.
                Err(error) => {
                    return Err(anyhow!(
                        "removing {} failed ({error})",
                        crate::one_line::quoted_path(&self.path.join(&name))
                    ));
                }
            }
        }
        match rustix::fs::unlinkat(&self.root, self.name.as_os_str(), AtFlags::REMOVEDIR) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(error) => Err(anyhow!("removing the directory failed ({error})")),
        }
    }

    /// The owner the edited copy must have. A debug build may be told to expect
    /// another one, because a non-root test cannot create a file owned by a
    /// different user and that refusal would otherwise have no fixture.
    fn expected_owner(&self) -> u32 {
        #[cfg(debug_assertions)]
        if let Some(uid) = std::env::var("AGENT_VM_TEST_SCRATCH_OWNER")
            .ok()
            .and_then(|value| value.parse().ok())
        {
            return uid;
        }
        crate::host_paths::current_euid()
    }

    /// Delete the directory after a fully successful run, reporting a failed
    /// deletion rather than letting `TempDir::drop` swallow it.
    fn discard(&mut self) -> Result<()> {
        self.keep = false;
        Ok(())
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let Some(tempdir) = self.tempdir.take() else {
            return;
        };
        // `TempDir` deletes by pathname, which is not bound to the directory this
        // run created: a peer that renamed it away and put its own directory in the
        // same place would lose that one to this run's cleanup. It is disarmed on
        // every path, and the deletion below goes through the descriptors instead.
        let _ = tempdir.keep();
        // A parent replaced during the run means this path no longer names the
        // directory this process created: deleting by that name could remove a
        // peer's directory. The path is still printed — it is where the bytes were
        // created, and the operator reads it in the refusal above — but the sentence
        // withholds any claim that it still reaches them.
        if let Some(why) = self.displacement() {
            let _ = writeln!(
                std::io::stderr(),
                "config edit: the edited copy is still held, but {} {why}: that name is not \
                 verified to reach it, and the directory is not deleted",
                crate::one_line::quoted_path(&self.path)
            );
            return;
        }
        // The same claim is withheld when the route above it stopped being one this
        // run may hand an operator: the identities above still resolve, but a peer
        // can now replace what the name reaches.
        if let Some(refusal) = self.admission() {
            let _ = writeln!(
                std::io::stderr(),
                "{refusal}; the edited copy is still held, but that name is not verified to \
                 reach it any more, and the directory is not deleted"
            );
            return;
        }
        if self.keep {
            // The path is named here so every failure that keeps the directory
            // prints it exactly once.
            let _ = writeln!(
                std::io::stderr(),
                "config edit: the edited copy is kept in {}",
                crate::one_line::quoted_path(&self.path)
            );
            return;
        }
        match self.delete() {
            Ok(()) => {}
            Err(error) => {
                // Named either way; the failure is reported instead of swallowed.
                let _ = writeln!(
                    std::io::stderr(),
                    "config edit: cleaning up {} failed ({error:#}); the directory is still there",
                    crate::one_line::quoted_path(&self.path)
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Signals
// ---------------------------------------------------------------------------

/// A catching disposition for `SIGINT` and `SIGQUIT`, installed once per
/// invocation, with one **monotonic arrival count** per signal and a per-attempt
/// base into it.
///
/// A parent that **ignores** a signal cannot observe it, and this host's
/// `/usr/bin/vi` handles a delivered group `SIGINT` and exits 0 — so `SIG_IGN`
/// would make "never publish an interrupted buffer" unimplementable. A catching
/// handler is narrower in code and strictly stronger in contract: this process
/// survives and records the delivery, and the editor still gets normal
/// dispositions because a caught handler is reset to `SIG_DFL` across `exec`.
///
/// A count is never cleared, because clearing cannot be made safe: the window
/// between a read and a clear is where a delivery disappears, and it is unbounded
/// by human response time. Each attempt's window instead opens at the count its
/// predecessor's check read, so an arrival between two attempts is above the next
/// attempt's base and counts against it.
///
/// Only a delivery this process recorded, or a direct child's signalled wait
/// status, is observable. Not observable: a signal sent only to the
/// child and handled there (it inherits the catcher between `fork` and `exec`), a
/// key an editor consumes internally, a signal pending under a mask this process
/// did not set, or anything after the wait ends.
struct EditorSignals {
    arrivals: Vec<(libc::c_int, std::sync::Arc<std::sync::atomic::AtomicUsize>)>,
    /// Where the current attempt's window opens in each count. Only
    /// [`Self::close_attempt`] moves it, and the read that moves it is the read
    /// that checks, so the two boundaries are one instant.
    base: Vec<Cell<usize>>,
    registrations: Vec<signal_hook::SigId>,
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl EditorSignals {
    fn install() -> Result<Self> {
        let mut guard = Self {
            arrivals: Vec::new(),
            base: Vec::new(),
            registrations: Vec::new(),
            previous: Vec::new(),
        };
        for signal in [libc::SIGINT, libc::SIGQUIT] {
            // SAFETY: `sigaction` with a null `act` only reads the disposition into
            // `old`, a live local of the right type.
            let mut old = std::mem::MaybeUninit::<libc::sigaction>::zeroed();
            if unsafe { libc::sigaction(signal, std::ptr::null(), old.as_mut_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .context("reading the previous interrupt disposition");
            }
            guard.previous.push((signal, unsafe { old.assume_init() }));
            let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let bumped = std::sync::Arc::clone(&count);
            // SAFETY: the handler body is one atomic add, which is
            // async-signal-safe, and it owns everything it touches. `register` is
            // unsafe because the caller must keep the body signal-safe.
            match unsafe {
                signal_hook::low_level::register(signal, move || {
                    bumped.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                })
            } {
                Ok(id) => guard.registrations.push(id),
                // A partial installation restores what it did install through
                // `Drop`, and refuses rather than editing without a veto.
                Err(error) => {
                    return Err(error).context("installing the editor's signal handler");
                }
            }
            guard.arrivals.push((signal, count));
            guard.base.push(Cell::new(0));
        }
        Ok(guard)
    }

    /// The first signal this attempt's window has recorded, if any.
    ///
    /// The first attempt's window opens at installation, and no attempt clears a
    /// count: a delivery recorded between the installation and the first spawn is
    /// never erased by setup work.
    fn pending(&self) -> Option<libc::c_int> {
        self.arrivals
            .iter()
            .zip(&self.base)
            .find_map(|((signal, count), base)| {
                (count.load(std::sync::atomic::Ordering::SeqCst) > base.get()).then_some(*signal)
            })
    }

    /// Close this attempt's window: report the first arrival since it opened, and
    /// open the next attempt's window at exactly the counts this call read — one
    /// read per signal, used for both, so there is no gap between the check and
    /// the move for a delivery to fall into.
    fn close_attempt(&self) -> Option<libc::c_int> {
        let mut arrived = None;
        for ((signal, count), base) in self.arrivals.iter().zip(&self.base) {
            let now = count.load(std::sync::atomic::Ordering::SeqCst);
            if now > base.get() && arrived.is_none() {
                arrived = Some(*signal);
            }
            base.set(now);
        }
        arrived
    }
}

impl Drop for EditorSignals {
    fn drop(&mut self) {
        for id in self.registrations.drain(..) {
            signal_hook::low_level::unregister(id);
        }
        // `unregister` leaves signal-hook's own action installed, which swallows
        // the signal. Restoring the captured action is what puts the process back
        // the way it was found.
        for (signal, action) in &self.previous {
            // SAFETY: `action` was captured from this process's own `sigaction`
            // for this signal, and the pointer is valid for the call.
            unsafe {
                libc::sigaction(*signal, action, std::ptr::null_mut());
            }
        }
    }
}

#[cfg(test)]
mod tests;
