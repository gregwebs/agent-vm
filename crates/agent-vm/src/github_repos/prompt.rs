//! Interactive cursor-and-mark selector for newly discovered GitHub repositories
//! (#962, #981).
//!
//! Reuses [`crate::config_pins::prompt::ApprovalTerminal`] for foreground
//! checks, input-queue flushing, raw-mode key reading (including bracketed
//! paste), terminal geometry, and terminal restoration, so fakes drive the
//! selector in unit tests and the real terminal is exercised through a PTY.
//!
//! Pending repositories and a final `Done — confirm and finish` row render
//! inline under the header and redraw in place with ANSI cursor-up and
//! erase-line sequences. Long lists scroll in a terminal-height viewport that
//! keeps the cursor and Done visible (#982); an unknown row count (`rows == 0`)
//! falls back to the full list. A one-row terminal fails closed before raw mode
//! at startup, and a later change to one row fails closed before the key is
//! handled. Every row is clipped to `cols - 1` columns; a terminal too narrow for a
//! row's fixed prefix or the Done row fails closed before raw mode. Provenance
//! is ASCII-escaped through
//! [`crate::config::escape_str`] and only fixed ANSI sequences and validated
//! ASCII slugs reach the frame. Any width change after the first frame aborts
//! the selector instead of redrawing on a reflowing terminal. Marked
//! repositories are approved and unmarked repositories are declined when Enter
//! on Done finishes; there is no summary `[y/N]` confirmation. When the
//! terminal supports bracketed paste, pasted content cannot mark or finish; the
//! selector also refuses Enter on Done when input was already queued before the
//! key read or remains queued after it, so a burst ending in Enter cannot finish
//! while its bytes are already queued. A large bracketed paste split across PTY
//! writes right after the `\r` that precedes a forged close marker can leave
//! nothing queued before or after the Enter read and still finish.
//!
//! The initial frame is drawn in cooked mode with ECHO on before queued input
//! is flushed and raw mode entered. Text typed in that window echoes and can
//! shift the cursor, so the first redraw's cursor-up may be offset until the
//! next full frame. The checkpoint order (`QuestionRendered`/`InputFlush`/
//! `InputDiscarded`) is deliberately kept rather than reordered to hide it.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::Path;

use vstd::prelude::*;

use super::RepoSlug;
use super::parse::DetectedRepo;
use crate::config_pins::prompt::ApprovalTerminal;
use crate::one_line;
use crate::terminal_keys::Key;

/// Maximum number of undecided repositories rendered in a single interactive
/// prompt. Larger batches fail closed before printing or reading stdin.
pub(crate) const MAX_PROMPT_REPOS: usize = 64;

/// The final row: Enter on it finishes immediately (marked = approved,
/// unmarked = declined).
const DONE_LABEL: &str = "Done — confirm and finish";
const HINT: &str = "Selector: [x] = approve, [ ] = decline. Up/Down move cursor; \
                    Tab/Space/Enter toggle mark; a marks all; n clears all; \
                    Enter on Done saves; Esc aborts.";
const ERASE_LINE: &str = "\x1b[2K";
const CLIP_MARKER: &str = "...";
const CURSOR_COLUMNS: usize = 2;
const MARK_COLUMNS: usize = 3;
const AFTER_MARK_COLUMNS: usize = 1;
const REPO_PREFIX_COLUMNS: usize = CURSOR_COLUMNS + MARK_COLUMNS + AFTER_MARK_COLUMNS;

/// Result of running the interactive GitHub repository selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Decided {
        approved: Vec<RepoSlug>,
        declined: Vec<RepoSlug>,
    },
    /// Esc, Ctrl-C, or EOF ended the selector before finishing. Read failures
    /// return an `io::Error` instead.
    Aborted,
    TooLarge {
        count: usize,
        cap: usize,
    },
    /// The terminal has fewer columns than the fixed selector rows require
    /// (`columns == None` means the terminal reported zero/unusable width).
    TerminalTooNarrow {
        needed: usize,
        columns: Option<u16>,
    },
    /// A one-row terminal cannot show one body row plus the trailing cursor
    /// line. It fails closed before raw mode at startup, or before the key is
    /// handled when the height later changes to one row.
    TerminalTooShort {
        needed_rows: usize,
        rows: u16,
    },
    /// The terminal width changed after the first frame was drawn. The selector
    /// fails closed rather than redrawing on a reflowing terminal; height-only
    /// changes reflow the viewport on the next redraw, except a change to one
    /// row, which fails closed before the key is handled.
    TerminalResized {
        was: u16,
        now: u16,
    },
}

enum Walked {
    Finished,
    Aborted,
    Refused(Outcome),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Continue,
    Ignore,
    Finish,
    Abort,
}

verus! {

/// Inclusive marker width reserved when a provenance tail is clipped.
pub(crate) const CLIP_MARKER_COLUMNS: usize = 3;

/// Columns around a rendered provenance value: `" ("` and `")"`.
pub(crate) const PROVENANCE_WRAP_COLUMNS: usize = 3;

/// Selector input vocabulary the pure step kernel sees.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Structural)]
pub(crate) enum SelectorInput {
    Enter,
    Up,
    Down,
    Tab,
    Space,
    MarkAll,
    ClearAll,
    Escape,
    Abort,
    Eof,
    Unsupported,
}

/// Selector action decided by [`selector_step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Structural)]
pub(crate) enum Action {
    Continue,
    Ignore,
    Toggle(usize),
    MarkAll,
    ClearAll,
    Finish,
    Abort,
}

/// Inputs to one selector key decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SelectorFacts {
    pub(crate) cursor: usize,
    pub(crate) len: usize,
    /// False when input bytes were queued before or after the key read;
    /// Finish requires this to be true.
    pub(crate) input_was_idle: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StepResult {
    pub(crate) next: usize,
    pub(crate) action: Action,
}

/// ADR-0018 kernel: cursor movement and action for one selector key.
///
/// `cursor == len` is the Done row. Marks never move with the cursor, Toggle is
/// only ever the current repo row, Finish only happens on Enter at Done with
/// input idle before and after the read, and Escape/Abort/Eof always abort.
pub(crate) fn selector_step(facts: SelectorFacts, key: SelectorInput) -> (out: StepResult)
    requires facts.cursor <= facts.len,
    ensures
        out.next <= facts.len,
        out.action == Action::Finish ==> facts.cursor == facts.len
            && key == SelectorInput::Enter && facts.input_was_idle,
        match out.action {
            Action::Toggle(index) => index < facts.len && index == facts.cursor,
            _ => true,
        },
        (key == SelectorInput::Escape || key == SelectorInput::Abort || key == SelectorInput::Eof)
            ==> out.action == Action::Abort,
        (key == SelectorInput::Up || key == SelectorInput::Down) ==> out.action == Action::Continue,
        key == SelectorInput::Up ==> out.next as int == if facts.cursor == 0 {
            0
        } else {
            facts.cursor - 1
        },
        key == SelectorInput::Down ==> out.next as int == if facts.cursor < facts.len {
            (facts.cursor + 1) as int
        } else {
            facts.len as int
        },
        key == SelectorInput::MarkAll ==> out.action == Action::MarkAll
            && out.next == facts.cursor as int,
        key == SelectorInput::ClearAll ==> out.action == Action::ClearAll
            && out.next == facts.cursor as int,
        key == SelectorInput::Unsupported ==> out.action == Action::Ignore
            && out.next == facts.cursor as int,
        ((key == SelectorInput::Enter && facts.cursor == facts.len && !facts.input_was_idle)
            || key == SelectorInput::Unsupported)
            ==> out.action == Action::Ignore && out.next == facts.cursor as int,
        ((key == SelectorInput::Tab || key == SelectorInput::Space)
            && facts.cursor == facts.len)
            ==> out.action == Action::Ignore && out.next == facts.cursor as int,
        (key == SelectorInput::Enter && facts.cursor < facts.len)
            ==> out.action == Action::Toggle(facts.cursor) && out.next == facts.cursor as int,
{
    let next = if key == SelectorInput::Up {
        if facts.cursor == 0 { 0 } else { facts.cursor - 1 }
    } else if key == SelectorInput::Down {
        if facts.cursor < facts.len { facts.cursor + 1 } else { facts.len }
    } else {
        facts.cursor
    };
    let action = if key == SelectorInput::Up || key == SelectorInput::Down {
        Action::Continue
    } else if key == SelectorInput::Enter {
        if facts.cursor == facts.len {
            if facts.input_was_idle { Action::Finish } else { Action::Ignore }
        } else {
            Action::Toggle(facts.cursor)
        }
    } else if key == SelectorInput::Tab || key == SelectorInput::Space {
        if facts.cursor < facts.len { Action::Toggle(facts.cursor) } else { Action::Ignore }
    } else if key == SelectorInput::MarkAll {
        Action::MarkAll
    } else if key == SelectorInput::ClearAll {
        Action::ClearAll
    } else if key == SelectorInput::Escape || key == SelectorInput::Abort
        || key == SelectorInput::Eof
    {
        Action::Abort
    } else {
        Action::Ignore
    };
    StepResult { next, action }
}

/// Width inputs for [`fit_provenance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RowWidths {
    pub(crate) prefix: usize,
    pub(crate) provenance: usize,
    pub(crate) cols: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FitResult {
    pub(crate) keep: usize,
    pub(crate) clipped: bool,
}

/// ADR-0018 kernel: how much ASCII-escaped provenance fits after a fixed row
/// prefix while keeping the whole row within `cols - 1` columns.
///
/// The fixed prefix is never truncated; if the provenance fits with its
/// `" (...)"` wrapper it is shown whole, otherwise the tail is clipped and
/// ends with the fixed `...` marker. If no provenance (even with the marker)
/// fits, the separator/provenance is omitted (`keep == 0`).
pub(crate) fn fit_provenance(widths: RowWidths) -> (fit: FitResult)
    requires
        widths.cols >= 1,
        widths.prefix <= widths.cols - 1,
    ensures
        fit.keep <= widths.provenance,
        widths.prefix + fit.keep <= widths.cols - 1,
        fit.clipped == (fit.keep < widths.provenance),
        fit.keep > 0 ==> widths.prefix + PROVENANCE_WRAP_COLUMNS + fit.keep
            + (if fit.clipped { CLIP_MARKER_COLUMNS } else { 0 }) <= widths.cols - 1,
{
    let budget = widths.cols - 1 - widths.prefix;
    if widths.provenance == 0 {
        FitResult { keep: 0, clipped: false }
    } else if budget >= PROVENANCE_WRAP_COLUMNS
        && widths.provenance <= budget - PROVENANCE_WRAP_COLUMNS
    {
        FitResult { keep: widths.provenance, clipped: false }
    } else if budget > PROVENANCE_WRAP_COLUMNS + CLIP_MARKER_COLUMNS {
        let keep = budget - PROVENANCE_WRAP_COLUMNS - CLIP_MARKER_COLUMNS;
        if keep < widths.provenance {
            FitResult { keep, clipped: true }
        } else {
            FitResult { keep: widths.provenance, clipped: false }
        }
    } else {
        FitResult { keep: 0, clipped: true }
    }
}

/// Inputs to [`viewport_start`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ViewportFacts {
    pub(crate) total: usize,
    pub(crate) capacity: usize,
    pub(crate) cursor: usize,
    /// Previous window start; may be stale after growth or fallback.
    pub(crate) start: usize,
}

/// ADR-0018 kernel: window capacity that fits the available body rows.
pub(crate) fn viewport_capacity(total: usize, available_rows: usize) -> (capacity: usize)
    requires total >= 1, available_rows >= 1,
    ensures
        capacity >= 1,
        capacity <= total,
        capacity <= available_rows,
        capacity as int == (if (total as int) < (available_rows as int) {
            total as int
        } else {
            available_rows as int
        }),
{
    if total < available_rows { total } else { available_rows }
}

/// ADR-0018 kernel: minimal-scroll window start keeping the cursor visible.
///
/// Clamps a stale start to `total - capacity` before applying the three-arm
/// rule, so height growth, shrink, and fallback transitions stay in bounds.
pub(crate) fn viewport_start(facts: ViewportFacts) -> (next: usize)
    requires
        facts.total >= 1,
        facts.capacity >= 1,
        facts.capacity <= facts.total,
        facts.cursor < facts.total,
    ensures
        next <= facts.total - facts.capacity,
        next <= facts.cursor,
        (facts.cursor as int) < (next as int) + (facts.capacity as int),
        next as int == (if (facts.cursor as int) < (if facts.start <= facts.total - facts.capacity {
            facts.start as int
        } else {
            (facts.total - facts.capacity) as int
        }) {
            facts.cursor as int
        } else if (facts.cursor as int) >= (if facts.start <= facts.total - facts.capacity {
            facts.start as int
        } else {
            (facts.total - facts.capacity) as int
        }) + (facts.capacity as int) {
            facts.cursor as int + 1 - (facts.capacity as int)
        } else {
            if facts.start <= facts.total - facts.capacity {
                facts.start as int
            } else {
                (facts.total - facts.capacity) as int
            }
        }),
        (facts.capacity == facts.total) ==> (next == 0),
{
    let max_start = facts.total - facts.capacity;
    let start = if facts.start <= max_start { facts.start } else { max_start };
    if facts.cursor < start {
        facts.cursor
    } else if facts.cursor - start >= facts.capacity {
        facts.cursor - (facts.capacity - 1)
    } else {
        start
    }
}

} // verus!

struct Selector {
    marks: Vec<bool>,
    cursor: usize,
}

impl Selector {
    fn new(len: usize) -> Self {
        Self {
            marks: vec![false; len],
            cursor: 0,
        }
    }

    fn handle(&mut self, key: Key, input_was_idle: bool) -> Step {
        let class = match key {
            Key::Enter => SelectorInput::Enter,
            Key::Up => SelectorInput::Up,
            Key::Down => SelectorInput::Down,
            Key::Tab => SelectorInput::Tab,
            Key::Char(' ') => SelectorInput::Space,
            Key::Char('a' | 'A') => SelectorInput::MarkAll,
            Key::Char('n' | 'N') => SelectorInput::ClearAll,
            Key::Escape => SelectorInput::Escape,
            Key::Abort => SelectorInput::Abort,
            Key::Eof => SelectorInput::Eof,
            Key::Char(_) | Key::Unsupported => SelectorInput::Unsupported,
        };
        let facts = SelectorFacts {
            cursor: self.cursor,
            len: self.marks.len(),
            input_was_idle,
        };
        let result = selector_step(facts, class);
        self.cursor = result.next;
        match result.action {
            Action::Continue => Step::Continue,
            Action::Ignore => Step::Ignore,
            Action::Toggle(index) => {
                self.marks[index] = !self.marks[index];
                Step::Continue
            }
            Action::MarkAll => {
                self.marks.fill(true);
                Step::Continue
            }
            Action::ClearAll => {
                self.marks.fill(false);
                Step::Continue
            }
            Action::Finish => Step::Finish,
            Action::Abort => Step::Abort,
        }
    }
}

/// Render pending repositories, let the operator mark decisions, then finish on
/// Done + Enter with marked = approved and unmarked = declined.
pub(crate) fn run(
    project_path: &Path,
    approved: &[RepoSlug],
    pending: &[DetectedRepo],
    terminal: &mut dyn ApprovalTerminal,
    render: &mut dyn Write,
) -> io::Result<Outcome> {
    if pending.len() > MAX_PROMPT_REPOS {
        return Ok(Outcome::TooLarge {
            count: pending.len(),
            cap: MAX_PROMPT_REPOS,
        });
    }

    writeln!(
        render,
        "GitHub repositories detected for {} require host approval:",
        one_line::quoted_path(project_path),
    )?;
    if !approved.is_empty() {
        let list = approved
            .iter()
            .map(RepoSlug::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(render, "  already approved ({}): {list}", approved.len())?;
    }
    writeln!(render, "  new (undecided, {}):", pending.len())?;
    render.flush()?;

    terminal.verify_foreground()?;
    let size = terminal.terminal_size()?;
    if let Err(outcome) = validate_columns(pending, size.cols) {
        return Ok(outcome);
    }
    let columns = size.cols;
    let capacity = match viewport_capacity_for(pending.len(), size.rows) {
        Ok(capacity) => capacity,
        Err(outcome) => return Ok(outcome),
    };

    writeln!(render, "{HINT}")?;
    let mut selector = Selector::new(pending.len());
    let initial = Viewport {
        start: 0,
        len: capacity,
    };
    render_selector(render, pending, &selector, columns, initial, None)?;
    let mut frame = FrameState { on_screen: initial };

    crate::config_gate::checkpoint(crate::config_gate::Stage::QuestionRendered)
        .map_err(io::Error::other)?;
    terminal.verify_foreground()?;
    crate::config_gate::checkpoint(crate::config_gate::Stage::InputFlush)
        .map_err(io::Error::other)?;
    terminal.discard_pending_input()?;
    crate::config_gate::checkpoint(crate::config_gate::Stage::InputDiscarded)
        .map_err(io::Error::other)?;
    terminal.enter_raw_mode()?;
    let walked = walk(
        &mut selector,
        pending,
        terminal,
        render,
        columns,
        &mut frame,
    );
    let restored = terminal.leave_raw_mode();
    let walked = match (walked, restored) {
        (Err(error), Ok(())) => return Err(error),
        (Err(error), Err(restore)) => {
            return Err(io::Error::new(
                restore.kind(),
                format!("{error}; additionally failed to restore the terminal: {restore}"),
            ));
        }
        (Ok(_), Err(error)) => return Err(error),
        (Ok(walked), Ok(())) => walked,
    };
    let walked = match walked {
        Walked::Refused(outcome) => return Ok(outcome),
        other => other,
    };
    if matches!(walked, Walked::Aborted) {
        return Ok(Outcome::Aborted);
    }

    let mut approved_slugs = Vec::new();
    let mut declined_slugs = Vec::new();
    for (repo, marked) in pending.iter().zip(selector.marks.iter().copied()) {
        if marked {
            approved_slugs.push(repo.slug.clone());
        } else {
            declined_slugs.push(repo.slug.clone());
        }
    }

    writeln!(
        render,
        "GitHub repository decisions for {}:",
        one_line::quoted_path(project_path),
    )?;
    writeln!(render, "  approve ({}):", approved_slugs.len())?;
    for slug in &approved_slugs {
        writeln!(render, "    + {}", slug.as_str())?;
    }
    writeln!(render, "  decline ({}):", declined_slugs.len())?;
    for slug in &declined_slugs {
        writeln!(render, "    - {}", slug.as_str())?;
    }
    render.flush()?;

    Ok(Outcome::Decided {
        approved: approved_slugs,
        declined: declined_slugs,
    })
}

fn display_columns(text: &str) -> usize {
    text.chars().count()
}

fn required_columns(pending: &[DetectedRepo]) -> usize {
    let done_width = CURSOR_COLUMNS + display_columns(DONE_LABEL);
    let mut widest = done_width;
    for repo in pending {
        widest = widest.max(REPO_PREFIX_COLUMNS + repo.slug.as_str().len());
    }
    widest + 1
}

fn validate_columns(pending: &[DetectedRepo], columns: u16) -> Result<(), Outcome> {
    let needed = required_columns(pending);
    if usize::from(columns) < needed {
        return Err(Outcome::TerminalTooNarrow {
            needed,
            columns: (columns > 0).then_some(columns),
        });
    }
    Ok(())
}

fn viewport_capacity_for(pending_len: usize, rows: u16) -> Result<usize, Outcome> {
    let total = pending_len + 1;
    match rows {
        // An unknown row count (`rows == 0`) cannot size a viewport, so render
        // the full list; width remains the fail-closed authority.
        0 => Ok(total),
        1 => Err(Outcome::TerminalTooShort {
            needed_rows: 2,
            rows: 1,
        }),
        rows => Ok(viewport_capacity(total, usize::from(rows) - 1)),
    }
}

fn repo_row(repo: &DetectedRepo, marked: bool, active: bool, columns: u16) -> String {
    let mut row = String::new();
    row.push_str(if active { "> " } else { "  " });
    row.push_str(if marked { "[x]" } else { "[ ]" });
    row.push(' ');
    row.push_str(repo.slug.as_str());
    let prefix_columns = REPO_PREFIX_COLUMNS + repo.slug.as_str().len();
    let escaped = crate::config::escape_str(&repo.provenance);
    let fit = fit_provenance(RowWidths {
        prefix: prefix_columns,
        provenance: escaped.len(),
        cols: usize::from(columns),
    });
    if fit.keep > 0 {
        row.push_str(" (");
        // `escape_str` emits ASCII only, so the slice is always a char boundary.
        row.push_str(&escaped[..fit.keep]);
        if fit.clipped {
            row.push_str(CLIP_MARKER);
        }
        row.push(')');
    }
    row
}

#[derive(Clone, Copy)]
struct Viewport {
    start: usize,
    len: usize,
}

struct FrameState {
    /// Viewport on screen for the current frame; the next redraw moves up by
    /// its `len` and clamps from its `start`.
    on_screen: Viewport,
}

fn render_selector(
    render: &mut dyn Write,
    pending: &[DetectedRepo],
    selector: &Selector,
    columns: u16,
    viewport: Viewport,
    previous_rows: Option<usize>,
) -> io::Result<()> {
    let total = pending.len() + 1;
    debug_assert!(viewport.len >= 1 && viewport.start + viewport.len <= total);
    let mut frame = String::new();
    if let Some(previous_rows) = previous_rows {
        let _ = write!(frame, "\x1b[{previous_rows}A");
    }
    for index in viewport.start..viewport.start + viewport.len {
        if index < pending.len() {
            let row = repo_row(
                &pending[index],
                selector.marks[index],
                selector.cursor == index,
                columns,
            );
            let _ = write!(frame, "\r{ERASE_LINE}{row}\n");
        } else {
            let done_marker = if selector.cursor == index { "> " } else { "  " };
            let _ = write!(frame, "\r{ERASE_LINE}{done_marker}{DONE_LABEL}\n");
        }
    }
    if let Some(previous_rows) = previous_rows
        && viewport.len < previous_rows
    {
        frame.push_str("\x1b[J");
    }
    render.write_all(frame.as_bytes())?;
    render.flush()
}

fn walk(
    selector: &mut Selector,
    pending: &[DetectedRepo],
    terminal: &mut dyn ApprovalTerminal,
    render: &mut dyn Write,
    locked_columns: u16,
    frame: &mut FrameState,
) -> io::Result<Walked> {
    loop {
        // Record whether input was already queued before this key read starts.
        // For Enter on Done, both a queued burst ending in Enter and trailing
        // bytes after Enter make the key non-idle.
        let input_pending_before = terminal.input_pending()?;
        let key = terminal.read_key()?;
        // Re-measure before acting on every key: a width change must fail
        // closed before any redraw or store write; height updates the viewport,
        // but a one-row height refuses before the key is handled.
        let size = terminal.terminal_size()?;
        if size.cols != locked_columns {
            return Ok(Walked::Refused(Outcome::TerminalResized {
                was: locked_columns,
                now: size.cols,
            }));
        }
        let capacity = match viewport_capacity_for(pending.len(), size.rows) {
            Ok(capacity) => capacity,
            Err(outcome) => return Ok(Walked::Refused(outcome)),
        };
        let input_was_idle = if key == Key::Enter && selector.cursor == selector.marks.len() {
            let input_pending_after = terminal.input_pending()?;
            !input_pending_before && !input_pending_after
        } else {
            true
        };
        match selector.handle(key, input_was_idle) {
            Step::Ignore => {}
            Step::Continue => {
                let start = viewport_start(ViewportFacts {
                    total: pending.len() + 1,
                    capacity,
                    cursor: selector.cursor,
                    start: frame.on_screen.start,
                });
                let next = Viewport {
                    start,
                    len: capacity,
                };
                render_selector(
                    render,
                    pending,
                    selector,
                    locked_columns,
                    next,
                    Some(frame.on_screen.len),
                )?;
                frame.on_screen = next;
            }
            Step::Finish => return Ok(Walked::Finished),
            Step::Abort => return Ok(Walked::Aborted),
        }
    }
}
