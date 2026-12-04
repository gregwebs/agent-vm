//! The debug-build-only checkpoint seam for the config pin protocol.
//!
//! #739's removal has three state changes — the pin store's marker, the unlink of
//! `config.toml`, and the unlink of `pins.json` before the marker is finalized —
//! and the property under test is what a crash *between* them leaves behind. Filing
//! that under an in-process fault would test a rollback the process never gets to
//! run, so the test kills the process at one of these points and inspects the bytes.
//!
//! The removal's fourth point is the cleanup that follows the finalize
//! ([`Stage::SweepStarted`], #789 F3): the revocation is complete there and its
//! hygiene is not, which is a different retry path from the three above.
//!
//! The first stage on the protocol's other side belongs to the approvals: a review
//! may have been answered before a removal starts, and the property is that it
//! cannot record afterwards. Pausing a peer between its answer and its commit is
//! what lets a test put a crash exactly there.
//!
//! A release binary ignores `AGENT_VM_TEST_CONFIG_GATE` entirely; with no gate
//! configured every call is a no-op. `AGENT_VM_TEST_CONFIG_GATE_ONLY` narrows the
//! stream to the named stages, so a test that watches one boundary is not stalled by
//! the ones it does not release. Stages report a name only — never a path,
//! generation or store id — so a gate can neither forge state nor finish a removal.
//!
//! The stage list is closed here, so production cannot invent a test-only stage or
//! relax the bounded handshake after the fact, and a stage name the test does not
//! expect is a test failure rather than an ignored line.

/// One point a crash can be interposed at. Ordered as the protocol reaches them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    /// The marker is written and the config has not been unlinked: the approvals
    /// are unreachable, and the config they were recorded for is still there.
    Marked,
    /// `config.toml` is unlinked and `pins.json` is not: the approvals are
    /// unreachable and the config is gone.
    ConfigUnlinked,
    /// `pins.json` is unlinked and the marker is not finalized.
    ManifestUnlinked,
    /// The marker is finalized and the bounded snapshot sweep has not started: the
    /// removal is complete and the leftover `pin-*.toml` bytes are not. A kill
    /// here is the state the next `config rm` has to resume.
    SweepStarted,
    /// An approval this process rendered and the operator answered is about to be
    /// recorded: the review is complete and the commit has not started.
    ApprovalPending,
    /// The reviewed config revision was just verified under `config.lock` and
    /// `pins.lock`, and nothing has been published: a replacement that lands now
    /// is what the held pair and the final check are for.
    RevisionVerified,
    /// `config edit` installed its catching handlers and has not created its
    /// scratch directory or spawned the editor: a signal delivered now must still
    /// veto the publication, which is the window that separates "catch before
    /// spawn" from "catch after".
    EditorGuardInstalled,
    /// `config edit` created and verified its private directory and has not handed
    /// its path to the editor. A parent renamed or replaced now leaves the held
    /// descriptor reading the original while the absolute path names another
    /// directory, so the hand-off check is what must refuse.
    ScratchCreated,
    /// `config edit` published its revision, re-checked the store and the removal
    /// marker, and has not yet run the verified read. A peer's replacement that
    /// lands here is what the expectation at that read is for.
    SavedAdvisoryChecked,
    /// `config edit`'s review commit has returned and the one reload has not
    /// started: a replacement that lands now must be reported as a revision
    /// conflict with the approvals this run recorded still standing.
    ApprovalRecorded,
    /// `config edit` wrote or found its published revision and has not taken the
    /// early advisory snapshot: a replacement that lands here is what that
    /// snapshot's classification is for.
    EditPublished,
    /// `config edit` handed its path to the editor and the editor exited: the
    /// attempt's arrival check has returned and the read-back has not started, so
    /// an interrupt delivered now is above the next attempt's base rather than
    /// erased by it.
    EditorDecided,
    /// A question was rendered and flushed and the foreground has not been
    /// verified again. A process group that changes here must be refused before
    /// any input is discarded or read.
    QuestionRendered,
    /// The foreground was verified again and the queued input has not been
    /// discarded yet: a process group that changed here must be refused **before**
    /// the flush, and a test that means "the flush was never entered" says so by
    /// this stage never arriving rather than by reading the refusal sentence.
    InputFlush,
    /// The queued input was just discarded and the answer has not been read: a
    /// byte written before this point must not answer the question.
    InputDiscarded,
}

impl Stage {
    /// The stage's name on the wire. It is also what a pin-store refusal reports
    /// (#789 F5), so a message says which state the protocol had reached.
    pub(crate) fn wire(self) -> &'static str {
        match self {
            Self::Marked => "marked",
            Self::ConfigUnlinked => "config-unlinked",
            Self::ManifestUnlinked => "manifest-unlinked",
            Self::SweepStarted => "sweep-started",
            Self::ApprovalPending => "approval-pending",
            Self::RevisionVerified => "revision-verified",
            Self::EditorGuardInstalled => "editor-guard-installed",
            Self::ScratchCreated => "scratch-created",
            Self::SavedAdvisoryChecked => "saved-advisory-checked",
            Self::ApprovalRecorded => "approval-recorded",
            Self::EditPublished => "edit-published",
            Self::EditorDecided => "editor-decided",
            Self::QuestionRendered => "question-rendered",
            Self::InputFlush => "input-flush",
            Self::InputDiscarded => "input-discarded",
        }
    }
}

#[cfg(debug_assertions)]
pub(crate) fn checkpoint(stage: Stage) -> anyhow::Result<()> {
    use std::io::{BufRead, BufReader, Write};

    let Ok(path) = std::env::var("AGENT_VM_TEST_CONFIG_GATE") else {
        return Ok(());
    };
    // A test that needs one boundary names it, so the stages it is not watching
    // cannot stall a run it is not releasing. Absent, every stage is reported.
    if let Ok(only) = std::env::var("AGENT_VM_TEST_CONFIG_GATE_ONLY")
        && !only.split(',').any(|name| name == stage.wire())
    {
        return Ok(());
    }
    let mut stream = std::os::unix::net::UnixStream::connect(&path)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(60)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(60)))?;
    writeln!(stream, "{}", stage.wire())?;
    stream.flush()?;
    let mut reply = String::new();
    BufReader::new(stream).read_line(&mut reply)?;
    if reply.trim() != "continue" {
        anyhow::bail!(
            "the config gate refused to continue at {} (the crash window is the point)",
            stage.wire()
        );
    }
    Ok(())
}

#[cfg(not(debug_assertions))]
pub(crate) fn checkpoint(_stage: Stage) -> anyhow::Result<()> {
    Ok(())
}
