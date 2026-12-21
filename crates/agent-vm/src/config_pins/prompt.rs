//! The interactive approval prompt for pending pinned sources (#736).
//!
//! Approval is a foreground-only, terminal-only action (D3), reached from a
//! launch, `config approve` and `config edit`, so this module is split in two: the sequence of decisions in [`run`], which is
//! pure over its inputs and therefore testable without a terminal, and the
//! [`ApprovalTerminal`] operations it depends on, which the real implementation
//! performs on file descriptors 0 and 2 and the tests fake.
//!
//! # What the sequence guarantees
//!
//! * The review is rendered, and refused as a whole, **before** any terminal
//!   question: a cap crossing prints the refusal and returns, so an unanswered
//!   `[y/N]` can never follow a partial diff.
//! * A source another reviewer approved between inspection and the locked diff
//!   read is dropped rather than re-asked, so a concurrent approval is not a
//!   second question.
//! * Foreground membership is verified twice: before the question is printed,
//!   and again immediately before stdin is read, because a job can be
//!   backgrounded during the write.
//! * Input is flushed immediately before the read, so bytes typed before the
//!   diff appeared cannot answer this question.
//! * [`read_answer`] reads one byte at a time and stops at the answer's LF, so
//!   nothing past the answer is consumed from the terminal.
//! * Only `y`/`yes` approves. Empty input, EOF, a control byte, a missing final
//!   newline and an over-long line all fail closed, and an absent answer is
//!   reported as [`Outcome::NoAnswer`] rather than as a decline.
//!
//! [`ask`] is the one question sequence — verify foreground, render and flush,
//! verify again, discard queued input, read — so `run` and `config edit`'s
//! re-edit question cannot drift apart.
//!
//! The only store state this module reads is the [`DiffState`] its caller
//! already collected; it never opens the store, prompts inside a lock, or
//! writes anything. The terminal key decoder in [`crate::terminal_keys`] is
//! used through [`ApprovalTerminal::read_key`] by the GitHub repository
//! selector; this module's `[y/N]` prompt uses `read_answer` lines instead.

use std::io::{self, Read, Write};

use super::PendingSource;
use super::diff::{PendingReview, TooLarge, render_review};
use super::store::DiffState;
use crate::secret::SignalGuard;
use crate::terminal_keys::{
    BRACKETED_PASTE_DISABLE, BRACKETED_PASTE_ENABLE, Key, KeyRead, read_key,
};

/// Longest answer line accepted, **including** its terminating LF, so a long
/// whitespace-padded prefix can never be truncated down to its first byte.
pub(crate) const MAX_ANSWER_BYTES: usize = 64;

/// Fallback terminal size for line-based fakes whose terminal has no size.
pub(crate) const DEFAULT_TERMINAL_COLUMNS: u16 = 80;
pub(crate) const DEFAULT_TERMINAL_ROWS: u16 = 24;

/// Terminal geometry measured from one `TIOCGWINSZ` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TerminalSize {
    pub(crate) rows: u16,
    pub(crate) cols: u16,
}

/// What the user's answer was, with "nothing was typed" kept apart from "no".
// The variant names are the ones spec R9 and the phase-3 plan name, and they
// are what the caller reads; renaming `NoAnswer` would only satisfy the lint.
#[allow(clippy::enum_variant_names)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Approve,
    Decline,
    /// End of input before any byte: no question was answered at all.
    NoAnswer,
}

/// The exact set one answered review covers.
///
/// The commit may insert **only** `approved`: those are the candidates the
/// operator was shown. A candidate another writer approved between the
/// inspection and the locked diff read is not shown (there is nothing to ask),
/// so it is a `witnesses` entry instead: not approvable by this answer, but a
/// digest whose survival the commit verifies under the write lock. A peer that
/// evicts a witness between the answer and the commit refuses the whole batch
/// (#739 finding 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reviewed {
    pub(crate) approved: Vec<(super::PinRecordKey, super::ContentHash)>,
    pub(crate) witnesses: Vec<(super::PinRecordKey, super::ContentHash)>,
}

/// The outcome of one interactive review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// Nothing needed approval: no pending sources, or every candidate was
    /// already approved by a concurrent writer.
    NothingToReview,
    /// At least one diff crossed an interactive cap. No diff was printed, the
    /// question was never asked, and nothing was approved.
    TooLarge(TooLarge),
    /// The operator approved exactly this set.
    Approved(Reviewed),
    Declined,
    NoAnswer,
}

/// The terminal operations approval needs, faked in unit tests.
pub(crate) trait ApprovalTerminal {
    /// Fails unless stdin and stderr are the same terminal and this process is
    /// its foreground process group. Fail-closed: any error or failed check is
    /// an error, never an approval.
    fn verify_foreground(&mut self) -> io::Result<()>;

    /// Discards input queued before the question, so a previously typed answer
    /// cannot answer it.
    fn discard_pending_input(&mut self) -> io::Result<()>;

    /// Reads one answer line without consuming anything past it.
    fn read_answer(&mut self) -> io::Result<Answer>;

    /// Enters raw single-key mode. Defaults to a no-op for line-based fakes.
    fn enter_raw_mode(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// Restores the terminal attributes saved by [`Self::enter_raw_mode`].
    fn leave_raw_mode(&mut self) -> io::Result<()> {
        Ok(())
    }

    /// Reads one key in raw mode. Terminal implementations override this.
    fn read_key(&mut self) -> io::Result<Key> {
        Err(io::Error::other("terminal does not support key input"))
    }

    /// Terminal geometry. Defaults to a fixed size for line-based fakes;
    /// `StdTerminal` overrides this with TIOCGWINSZ on stderr (fd 2).
    fn terminal_size(&mut self) -> io::Result<TerminalSize> {
        Ok(TerminalSize {
            rows: DEFAULT_TERMINAL_ROWS,
            cols: DEFAULT_TERMINAL_COLUMNS,
        })
    }

    /// Whether more input bytes are already queued on the terminal.
    fn input_pending(&mut self) -> io::Result<bool> {
        Ok(false)
    }
}

/// Render one review and ask about it.
///
/// `render` is the transcript sink: production passes stderr, tests pass a
/// recorder or a writer that fails on the first byte. `state` is the review the
/// caller read under the store's `LOCK_SH`, and `pending` are the exact
/// candidate bytes inspection collected.
pub(crate) fn run(
    pending: &[PendingSource],
    state: &DiffState,
    terminal: &mut dyn ApprovalTerminal,
    render: &mut dyn Write,
) -> io::Result<Outcome> {
    let (reviews, witnesses) = reviews(pending, state);
    if reviews.is_empty() {
        return Ok(Outcome::NothingToReview);
    }

    let transcript = match render_review(&reviews) {
        Ok(transcript) => transcript,
        Err(too_large) => {
            render.write_all(refusal(&too_large).as_bytes())?;
            render.flush()?;
            return Ok(Outcome::TooLarge(too_large));
        }
    };
    render.write_all(transcript.as_bytes())?;
    render.flush()?;

    Ok(match ask(terminal, render, &question(&reviews))? {
        Answer::Approve => Outcome::Approved(Reviewed {
            approved: reviews
                .iter()
                .map(|review| (review.key.clone(), review.candidate_hash))
                .collect(),
            witnesses,
        }),
        Answer::Decline => Outcome::Declined,
        Answer::NoAnswer => Outcome::NoAnswer,
    })
}

/// Render one question and read one answer, in the one order this project asks
/// about anything.
///
/// The sequence *is* the guarantee, which is why it is not a caller's job:
///
/// 1. foreground before the question exists, so a process that lost the terminal
///    during a review never prints `[y/N]`;
/// 2. the question, flushed before anything can read;
/// 3. foreground again, as late as possible — a job backgrounded while the
///    question was written must not read an answer the shell is about to consume;
/// 4. queued input discarded, so bytes typed before the question appeared cannot
///    answer it;
/// 5. one answer read.
///
/// `render` is a parameter so a test can observe the order on a fake terminal and
/// a writer that fails on its first byte; production passes stderr.
pub(crate) fn ask(
    terminal: &mut dyn ApprovalTerminal,
    render: &mut dyn Write,
    question: &str,
) -> io::Result<Answer> {
    terminal.verify_foreground()?;
    render.write_all(question.as_bytes())?;
    render.flush()?;
    // Debug-only and a no-op without a configured gate: the boundary a test must
    // be able to interpose at, because a job backgrounded while the question was
    // written must be refused here and not merely "not read".
    crate::config_gate::checkpoint(crate::config_gate::Stage::QuestionRendered)
        .map_err(io::Error::other)?;
    terminal.verify_foreground()?;
    // The boundary immediately before the flush: a test that means "the flush was
    // never entered" observes this stage never arriving, which the refusal sentence
    // alone cannot establish.
    crate::config_gate::checkpoint(crate::config_gate::Stage::InputFlush)
        .map_err(io::Error::other)?;
    terminal.discard_pending_input()?;
    crate::config_gate::checkpoint(crate::config_gate::Stage::InputDiscarded)
        .map_err(io::Error::other)?;
    terminal.read_answer()
}

/// The one re-edit question a failed `config edit` asks.
#[cfg_attr(not(test), allow(dead_code))] // `config edit`'s re-edit question
pub(crate) const REEDIT_QUESTION: &str = "Edit the project config again? [y/N] ";

/// Split the pending candidates into the ones a review shows and the ones the
/// locked read already approved.
///
/// A candidate approved between the inspection and this read is the same change
/// answered by another writer, so asking again would be a second prompt. It is
/// kept as a witness: the commit re-verifies that approval under its lock, and a
/// peer that evicts it refuses the batch rather than silently inserting the
/// candidate the operator was never shown.
pub(crate) fn reviews<'a>(
    pending: &'a [PendingSource],
    state: &'a DiffState,
) -> (
    Vec<PendingReview<'a>>,
    Vec<(super::PinRecordKey, super::ContentHash)>,
) {
    let mut shown = Vec::new();
    let mut witnesses = Vec::new();
    for source in pending {
        let review = PendingReview::of(source, state);
        if state
            .current
            .is_approved(review.key, &review.candidate_hash)
        {
            witnesses.push((review.key.clone(), review.candidate_hash));
        } else {
            shown.push(review);
        }
    }
    (shown, witnesses)
}

/// The refusal an oversized review prints instead of itself.
///
/// It names the pinned file by its typed alias and its escaped path, plus the
/// exact candidate digest, so a reviewer knows which pending version could not be
/// shown. It deliberately prints **no** `config approve` command: an approval is
/// the exact set of every declared pin, and a review that could not even render one
/// candidate cannot spell that set. `config diff` prints the whole set from the
/// inventory it inspected, and the refusal that follows this review appends it too.
fn refusal(too_large: &TooLarge) -> String {
    format!(
        concat!(
            "==> this review is too large to approve interactively: {} for {} \"{}\" (current {}), so no part of it was shown.\n",
            "Nothing was approved. Review it another way, e.g. `agent-vm config diff {}`, which\n",
            "names every declared pin's digest: an approval must name them all.\n"
        ),
        too_large.cap.clause(),
        too_large.subject.alias(),
        too_large.subject.escaped_path(),
        too_large.candidate,
        too_large.subject.alias()
    )
}

/// The one question, worded by the kinds of pinned files the review shows.
fn question(reviews: &[PendingReview<'_>]) -> String {
    let count = reviews.len();
    let dockerfiles = reviews
        .iter()
        .filter(|review| review.subject.is_dockerfile())
        .count();
    match (count, dockerfiles) {
        (1, 1) => "Approve the project dockerfile change for this project? [y/N] ".to_owned(),
        (1, _) => "Approve 1 pinned source change for this project? [y/N] ".to_owned(),
        (count, 0) => format!("Approve {count} pinned source changes for this project? [y/N] "),
        (count, _) => format!(
            "Approve {count} pinned changes (sources and the project dockerfile) for this \
             project? [y/N] "
        ),
    }
}

/// Read one answer line from `input`, consuming nothing past it.
///
/// One `read` per byte, stopping at LF, is what keeps the terminal's queue
/// intact for whatever runs next. A reader that would block on a second byte
/// must not be asked for one.
///
/// The 64-byte bound counts the terminating LF with the answer, so the whole
/// line the terminal delivered is what the cap bounds. Trailing whitespace is
/// trimmed only for spaces and tabs (after one optional CR): every other
/// control byte stays in the line and therefore never forms a yes.
pub(crate) fn read_answer(input: &mut impl Read) -> io::Result<Answer> {
    let mut line = Vec::with_capacity(MAX_ANSWER_BYTES);
    // Every byte consumed, the LF included, counted against the bound.
    let mut consumed = 0_usize;
    loop {
        let mut byte = [0_u8; 1];
        match input.read(&mut byte) {
            Ok(0) if consumed == 0 => return Ok(Answer::NoAnswer),
            // A line that ends at EOF without its LF is not a complete answer.
            Ok(0) => return Ok(Answer::Decline),
            Ok(_) => {
                consumed += 1;
                if consumed > MAX_ANSWER_BYTES {
                    return Ok(Answer::Decline);
                }
                if byte[0] == b'\n' {
                    break;
                }
                line.push(byte[0]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    if let Some(stripped) = line.strip_suffix(b"\r") {
        line = stripped.to_vec();
    }
    // Deliberately not `trim_ascii`: vertical tab, form feed and every other
    // control byte are not whitespace this contract accepts.
    while matches!(line.last(), Some(b' ' | b'\t')) {
        line.pop();
    }
    while matches!(line.first(), Some(b' ' | b'\t')) {
        line.remove(0);
    }
    let approved = line.eq_ignore_ascii_case(b"y") || line.eq_ignore_ascii_case(b"yes");
    Ok(if approved {
        Answer::Approve
    } else {
        Answer::Decline
    })
}

/// The real terminal: this process's own stdin and stderr.
pub(crate) struct StdTerminal {
    saved_termios: Option<libc::termios>,
    signal_guard: Option<SignalGuard>,
}

impl Drop for StdTerminal {
    fn drop(&mut self) {
        let _ = self.restore_raw_mode();
    }
}

impl StdTerminal {
    /// The preflight gate: `Some` only when a review here can be asked and
    /// answered on this process's foreground terminal.
    pub(crate) fn detect() -> Option<Self> {
        foreground_terminal().ok().map(|()| Self {
            saved_termios: None,
            signal_guard: None,
        })
    }

    fn enter_raw_mode(&mut self) -> io::Result<()> {
        if self.saved_termios.is_some() {
            return Ok(());
        }
        // Arm the termination-signal guard first so a caught signal restores the
        // terminal before reproducing the signal's default disposition.
        let signals = SignalGuard::enable().map_err(|error| io::Error::other(error.to_string()))?;
        // SAFETY: `tcgetattr` initializes `attrs`, a live local of the right type.
        let mut attrs: libc::termios = unsafe {
            let mut attrs = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut attrs) != 0 {
                return Err(io::Error::last_os_error());
            }
            attrs
        };
        let original = attrs;
        attrs.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
        attrs.c_cc[libc::VMIN] = 1;
        attrs.c_cc[libc::VTIME] = 0;
        enable_paste_after_raw_mode(
            RawModeAttributes {
                original: &original,
                raw: &attrs,
            },
            |attrs| {
                // SAFETY: `attrs` is a valid termios for the terminal verified by
                // `verify_foreground`.
                if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, attrs) } != 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            },
            write_stderr,
            || {
                // SAFETY: `STDIN_FILENO` is the terminal this raw mode was entered on.
                unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) };
            },
        )?;
        self.saved_termios = Some(original);
        self.signal_guard = Some(signals);
        Ok(())
    }

    fn restore_raw_mode(&mut self) -> io::Result<()> {
        let Some(original) = self.saved_termios else {
            return Ok(());
        };
        let result = disable_paste_and_restore_attributes(
            &original,
            |original| {
                // SAFETY: `original` is the termios saved from the same descriptor.
                if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, original) } != 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            },
            write_stderr,
            || {
                // Discard unread input before and after restoring canonical mode
                // so a tail past the abort/error byte is never echoed or replayed
                // to the shell.
                // SAFETY: `STDIN_FILENO` is the terminal this raw mode was entered on.
                unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) };
            },
        );
        if result.is_ok() {
            self.saved_termios = None;
            self.signal_guard = None;
        }
        result
    }
}

struct RawModeAttributes<'a, A> {
    original: &'a A,
    raw: &'a A,
}

/// Enter raw mode, then enable bracketed paste. If the paste write fails, the
/// original attributes are restored before the error propagates.
fn enable_paste_after_raw_mode<A>(
    attrs: RawModeAttributes<'_, A>,
    mut set_attributes: impl FnMut(&A) -> io::Result<()>,
    mut write_control: impl FnMut(&[u8]) -> io::Result<()>,
    mut flush_input: impl FnMut(),
) -> io::Result<()> {
    set_attributes(attrs.raw)?;
    if let Err(paste) = write_control(BRACKETED_PASTE_ENABLE) {
        // Never leave the terminal raw when paste could not be enabled.
        if let Err(restore) = set_attributes(attrs.original) {
            return Err(io::Error::new(
                paste.kind(),
                format!("{paste}; additionally failed to restore the terminal: {restore}"),
            ));
        }
        flush_input();
        return Err(paste);
    }
    Ok(())
}

/// Disable bracketed paste before leaving raw mode and restore the original
/// attributes even if the paste write fails.
fn disable_paste_and_restore_attributes<A>(
    original: &A,
    mut set_attributes: impl FnMut(&A) -> io::Result<()>,
    mut write_control: impl FnMut(&[u8]) -> io::Result<()>,
    mut flush_input: impl FnMut(),
) -> io::Result<()> {
    let paste = write_control(BRACKETED_PASTE_DISABLE);
    flush_input();
    let termios = match set_attributes(original) {
        Ok(()) => {
            flush_input();
            Ok(())
        }
        Err(error) => Err(error),
    };
    match (paste, termios) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(paste), Ok(())) => Err(io::Error::new(
            paste.kind(),
            format!("failed to disable bracketed paste: {paste}"),
        )),
        (Ok(()), Err(termios)) => Err(termios),
        (Err(paste), Err(termios)) => Err(io::Error::new(
            termios.kind(),
            format!(
                "failed to disable bracketed paste: {paste}; additionally failed to restore \
                 the terminal attributes: {termios}"
            ),
        )),
    }
}

/// Write fixed terminal control bytes to stderr (the verified terminal).
fn write_stderr(bytes: &[u8]) -> io::Result<()> {
    let mut rest = bytes;
    while !rest.is_empty() {
        // SAFETY: the pointer and length describe `rest`, a live local with valid
        // bytes for the duration of this call.
        let written = unsafe { libc::write(libc::STDERR_FILENO, rest.as_ptr().cast(), rest.len()) };
        if written > 0 {
            rest = &rest[written as usize..];
            continue;
        }
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
    Ok(())
}

impl ApprovalTerminal for StdTerminal {
    fn verify_foreground(&mut self) -> io::Result<()> {
        foreground_terminal()
    }

    fn discard_pending_input(&mut self) -> io::Result<()> {
        // SAFETY: `STDIN_FILENO` was just verified to be a terminal by
        // `verify_foreground`, and `TCIFLUSH` only acts on that terminal's input
        // queue.
        if unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn read_answer(&mut self) -> io::Result<Answer> {
        read_answer(&mut StdinBytes)
    }

    fn enter_raw_mode(&mut self) -> io::Result<()> {
        StdTerminal::enter_raw_mode(self)
    }

    fn leave_raw_mode(&mut self) -> io::Result<()> {
        self.restore_raw_mode()
    }

    fn terminal_size(&mut self) -> io::Result<TerminalSize> {
        // SAFETY: `ioctl` with `TIOCGWINSZ` initializes `size`, a live local of
        // the right type, on the verified terminal descriptor.
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, &mut size) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(TerminalSize {
            rows: size.ws_row,
            cols: size.ws_col,
        })
    }

    fn input_pending(&mut self) -> io::Result<bool> {
        loop {
            let mut pollfd = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `poll` reads one initialized pollfd and does not block
            // with a zero timeout.
            let ready = unsafe { libc::poll(&mut pollfd, 1, 0) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if ready == 0 {
                return Ok(false);
            }
            return Ok(pollfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0);
        }
    }

    fn read_key(&mut self) -> io::Result<Key> {
        match read_key(self.signal_guard.as_ref())? {
            KeyRead::Key(key) => Ok(key),
            KeyRead::Signal(signal) => match self.restore_raw_mode() {
                Ok(()) => {
                    // The terminal is restored and the previous signal
                    // dispositions are back; emulate the default action the
                    // process had before the guard was installed.
                    let _ = signal_hook::low_level::emulate_default_handler(signal);
                    Err(io::Error::other(format!(
                        "terminal input was interrupted by signal {signal}"
                    )))
                }
                Err(restore) => Err(io::Error::new(
                    restore.kind(),
                    format!(
                        "terminal input was interrupted by signal {signal}, and restoring the \
                         terminal failed: {restore}"
                    ),
                )),
            },
        }
    }
}

/// Descriptors 0 and 2 as one foreground terminal.
fn foreground_terminal() -> io::Result<()> {
    for fd in [libc::STDIN_FILENO, libc::STDERR_FILENO] {
        // SAFETY: `isatty` only inspects the descriptor, which this process owns.
        if unsafe { libc::isatty(fd) } != 1 {
            return Err(io::Error::other("not a terminal"));
        }
    }
    // SAFETY: `fstat` writes into two `stat` values that are live locals of the
    // right type, each naming a descriptor this process owns.
    let (input, output) = unsafe {
        let mut input: libc::stat = std::mem::zeroed();
        let mut output: libc::stat = std::mem::zeroed();
        if libc::fstat(libc::STDIN_FILENO, &mut input) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::fstat(libc::STDERR_FILENO, &mut output) != 0 {
            return Err(io::Error::last_os_error());
        }
        (input, output)
    };
    if input.st_dev != output.st_dev || input.st_rdev != output.st_rdev {
        return Err(io::Error::other("stderr is a different terminal"));
    }
    // SAFETY: `tcgetpgrp` and `getpgrp` take no pointer and only read process
    // and terminal state.
    let foreground = unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) };
    if foreground == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    if foreground != unsafe { libc::getpgrp() } {
        return Err(io::Error::other(
            "this process is not the terminal's foreground process group",
        ));
    }
    Ok(())
}

/// Stdin as an unbuffered reader: one `read(2)` per call, so no answer byte
/// after the LF is taken from the terminal.
struct StdinBytes;

impl Read for StdinBytes {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            // SAFETY: the pointer and length describe `buffer`, which the caller
            // of `Read::read` owns for the duration of the call.
            let count =
                unsafe { libc::read(libc::STDIN_FILENO, buffer.as_mut_ptr().cast(), buffer.len()) };
            if count >= 0 {
                return Ok(count as usize);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

#[cfg(test)]
mod tests;
