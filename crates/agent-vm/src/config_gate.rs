//! The debug-build-only checkpoint seam for the config pin protocol.
//!
//! #739's removal has three state changes — the pin store's marker, the unlink of
//! `config.toml`, and the unlink of `pins.json` before the marker is finalized —
//! and the property under test is what a crash *between* them leaves behind. Filing
//! that under an in-process fault would test a rollback the process never gets to
//! run, so the test kills the process at one of these points and inspects the bytes.
//!
//! The fourth stage belongs to the other side of the same protocol: a review may
//! have been answered before a removal starts, and the property is that it cannot
//! record afterwards. Pausing a peer between its answer and its commit is what lets
//! a test put a crash exactly there.
//!
//! A release binary ignores `AGENT_VM_TEST_CONFIG_GATE` entirely; with no gate
//! configured every call is a no-op. Stages report a name only — never a path,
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
    /// An approval this process rendered and the operator answered is about to be
    /// recorded: the review is complete and the commit has not started.
    ApprovalPending,
    /// The reviewed config revision was just verified under `config.lock` and
    /// `pins.lock`, and nothing has been published: a replacement that lands now
    /// is what the held pair and the final check are for.
    RevisionVerified,
}

impl Stage {
    #[cfg(debug_assertions)]
    fn wire(self) -> &'static str {
        match self {
            Self::Marked => "marked",
            Self::ConfigUnlinked => "config-unlinked",
            Self::ManifestUnlinked => "manifest-unlinked",
            Self::ApprovalPending => "approval-pending",
            Self::RevisionVerified => "revision-verified",
        }
    }
}

#[cfg(debug_assertions)]
pub(crate) fn checkpoint(stage: Stage) -> anyhow::Result<()> {
    use std::io::{BufRead, BufReader, Write};

    let Ok(path) = std::env::var("AGENT_VM_TEST_CONFIG_GATE") else {
        return Ok(());
    };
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
