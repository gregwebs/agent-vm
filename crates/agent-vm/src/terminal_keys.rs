//! Shared terminal key decoder for the GitHub repository selector (#981).
//!
//! The selector is the only caller: it reads keys through
//! [`crate::config_pins::prompt::ApprovalTerminal::read_key`], which wraps this
//! decoder. The config-pin `[y/N]` prompt reads answer lines through
//! `read_answer` instead and does not use this decoder.
//!
//! The decoder distinguishes a lone Esc (100 ms follow-up timeout) from escape
//! sequences, consumes the full tail of unsupported CSI/SS3 sequences so
//! trailing bytes never become keys, and handles bracketed paste
//! (`CSI 200 ~` / `CSI 201 ~`) when the terminal supports it. Ctrl-C (`0x03`)
//! and Ctrl-D (`0x04`) abort from every state, including inside a pending
//! escape sequence or paste.
//!
//! The bounded parse kernel [`decode_step`] is machine-checked (ADR-0018):
//! exact arrow classification, abort-byte precedence, the escape-sequence byte
//! bound, drain suppression (`Drain` never emits a character and ends only on
//! a CSI final byte/abort/Eof/Esc), and paste suppression hold over all byte
//! classes. [`decode_key`] is the thin I/O adapter that reads bytes through
//! [`KeySource`].

use std::io;
use std::time::Duration;

use vstd::prelude::*;

use crate::secret::SignalGuard;

/// Follow-up window that distinguishes a lone Esc from an escape sequence.
pub(crate) const ESC_FOLLOWUP_TIMEOUT: Duration = Duration::from_millis(100);

/// Enable bracketed paste on the terminal (`CSI ?2004 h`).
pub(crate) const BRACKETED_PASTE_ENABLE: &[u8] = b"\x1b[?2004h";

/// Disable bracketed paste on the terminal (`CSI ?2004 l`).
pub(crate) const BRACKETED_PASTE_DISABLE: &[u8] = b"\x1b[?2004l";

/// One key read by an interactive prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key {
    Enter,
    Up,
    Down,
    Tab,
    /// Lone Esc: abort in the selector.
    Escape,
    Char(char),
    /// Ctrl-C.
    Abort,
    /// Ctrl-D or read EOF.
    Eof,
    /// Any other key or escape sequence: ignored by the selector.
    Unsupported,
}

/// What one key read produced.
pub(crate) enum KeyRead {
    Key(Key),
    Signal(libc::c_int),
}

/// What one byte read produced.
pub(crate) enum ByteRead {
    Byte(u8),
    Eof,
    Timeout,
    Signal(libc::c_int),
}

/// How long a key-source read waits for its next byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyTimeout {
    Block,
    After(Duration),
}

/// Byte source for [`decode_key`], faked in unit tests.
pub(crate) trait KeySource {
    fn next(&mut self, timeout: KeyTimeout) -> io::Result<ByteRead>;
}

/// The real stdin byte source, watching the signal guard's self-pipe.
pub(crate) struct TerminalKeySource<'a>(Option<&'a SignalGuard>);

impl KeySource for TerminalKeySource<'_> {
    fn next(&mut self, timeout: KeyTimeout) -> io::Result<ByteRead> {
        read_byte(self.0, timeout)
    }
}

verus! {

/// Inclusive bound on bytes consumed by one pending escape sequence. Reaching it
/// without a final byte enters [`DecodeState::Drain`], which discards bytes up
/// to the next CSI final byte and never emits a character.
pub(crate) const MAX_ESCAPE_SEQUENCE_BYTES: usize = 32;

/// Exact bracketed-paste opener and closer.
pub(crate) const PASTE_OPEN: [u8; 6] = [0x1b, b'[', b'2', b'0', b'0', b'~'];
pub(crate) const PASTE_CLOSE: [u8; 6] = [0x1b, b'[', b'2', b'0', b'1', b'~'];

pub(crate) const CSI_AFTER_ESC_CONSUMED: usize = 2;
pub(crate) const CSI_PASTE2_CONSUMED: usize = 3;
pub(crate) const CSI_PASTE20_CONSUMED: usize = 4;
pub(crate) const CSI_PASTE200_CONSUMED: usize = 5;
/// Length of [`PASTE_CLOSE`].
pub(crate) const PASTE_CLOSE_LEN: usize = 6;

/// The one byte class the parse kernel emits; `decode_key` maps it to [`Key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ByteClass {
    Enter,
    Up,
    Down,
    Tab,
    Escape,
    Abort,
    Eof,
    Char(u8),
    Unsupported,
}

/// Decoder state across one key read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DecodeState {
    Ground,
    /// After `ESC`.
    Escape,
    /// After `ESC [`: the only state where `A`/`B` are Up/Down.
    CsiAfterEsc,
    /// After `ESC [ 2`: a possible bracketed-paste opener.
    CsiPaste2,
    /// After `ESC [ 2 0`: a possible bracketed-paste opener.
    CsiPaste20,
    /// After `ESC [ 2 0 0`: a possible bracketed-paste opener.
    CsiPaste200,
    /// Any other in-progress CSI, with its consumed byte count.
    Csi { consumed: usize },
    /// After `ESC O`: the only other state where `A`/`B` are Up/Down.
    Ss3AfterEsc,
    /// Inside a bracketed paste; `matched` bytes of `PASTE_CLOSE` currently
    /// match.
    Paste { matched: usize },
    /// Failed/oversized escape sequence: discard bytes until a CSI final byte
    /// (`0x40..=0x7e`) or an abort byte; never emit `Char`.
    Drain { consumed: usize },
}

/// Bytes consumed by a pending escape sequence, bounded by
/// [`MAX_ESCAPE_SEQUENCE_BYTES`].
pub(crate) open spec fn consumed_of(state: DecodeState) -> nat {
    match state {
        DecodeState::Ground => 0,
        DecodeState::Escape => 1,
        DecodeState::CsiAfterEsc => CSI_AFTER_ESC_CONSUMED as nat,
        DecodeState::CsiPaste2 => CSI_PASTE2_CONSUMED as nat,
        DecodeState::CsiPaste20 => CSI_PASTE20_CONSUMED as nat,
        DecodeState::CsiPaste200 => CSI_PASTE200_CONSUMED as nat,
        DecodeState::Csi { consumed } => consumed as nat,
        DecodeState::Ss3AfterEsc => 2,
        DecodeState::Paste { matched } => matched as nat,
        DecodeState::Drain { consumed } => consumed as nat,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecodeStep {
    pub(crate) next: DecodeState,
    pub(crate) emitted: Option<ByteClass>,
}

/// ADR-0018 kernel: one byte through the decoder state machine.
///
/// The kernel proves the escape-sequence bound, exact arrow classification
/// (only `ESC [ A` / `ESC [ B` / `ESC O A` / `ESC O B`), abort-byte precedence
/// from every state, fail-closed Esc in pending sequences, paste suppression
/// (paste bytes emit only nothing or an abort/Eof), and drain suppression
/// (drained bytes never emit a character; only a CSI final byte completes the
/// drain as `Unsupported`).
#[allow(clippy::manual_range_contains, clippy::needless_return)]
pub(crate) fn decode_step(state: DecodeState, byte: u8) -> (out: DecodeStep)
    requires consumed_of(state) <= MAX_ESCAPE_SEQUENCE_BYTES,
    ensures
        consumed_of(out.next) <= MAX_ESCAPE_SEQUENCE_BYTES,
        (out.emitted == Some(ByteClass::Up))
            <==> (((state == DecodeState::CsiAfterEsc || state == DecodeState::Ss3AfterEsc)
                && byte == b'A')),
        (out.emitted == Some(ByteClass::Down))
            <==> (((state == DecodeState::CsiAfterEsc || state == DecodeState::Ss3AfterEsc)
                && byte == b'B')),
        byte == 0x03 ==> out.emitted == Some(ByteClass::Abort) && out.next == DecodeState::Ground,
        byte == 0x04 ==> out.emitted == Some(ByteClass::Eof) && out.next == DecodeState::Ground,
        ((state == DecodeState::Escape || state == DecodeState::CsiAfterEsc
            || state == DecodeState::CsiPaste2 || state == DecodeState::CsiPaste20
            || state == DecodeState::CsiPaste200 || matches!(state, DecodeState::Csi { .. })
            || state == DecodeState::Ss3AfterEsc || matches!(state, DecodeState::Drain { .. }))
            && byte == 0x1b)
            ==> out.emitted == Some(ByteClass::Escape) && out.next == DecodeState::Ground,
        matches!(state, DecodeState::Paste { .. }) ==> match out.emitted {
            None => true,
            Some(ByteClass::Abort) => true,
            Some(ByteClass::Eof) => true,
            _ => false,
        },
        (match state {
            DecodeState::Csi { consumed } => {
                0x20 <= byte && byte <= 0x3f
                    && consumed + 1 >= MAX_ESCAPE_SEQUENCE_BYTES
            }
            _ => false,
        }) ==> out.emitted == None && out.next == (DecodeState::Drain {
            consumed: MAX_ESCAPE_SEQUENCE_BYTES,
        }),
        matches!(state, DecodeState::Drain { .. }) ==> match out.emitted {
            None | Some(ByteClass::Abort) | Some(ByteClass::Eof)
                | Some(ByteClass::Escape) | Some(ByteClass::Unsupported) => true,
            _ => false,
        },
        (matches!(state, DecodeState::Drain { .. }) && 0x40 <= byte && byte <= 0x7e)
            ==> out.emitted == Some(ByteClass::Unsupported) && out.next == DecodeState::Ground,
{
    match state {
        DecodeState::Ground => {
            if byte == 0x03 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Abort) };
            }
            if byte == 0x04 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Eof) };
            }
            if byte == b'\r' || byte == b'\n' {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Enter) };
            }
            if byte == 0x09 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Tab) };
            }
            if byte == 0x1b {
                return DecodeStep { next: DecodeState::Escape, emitted: None };
            }
            if 0x20 <= byte && byte <= 0x7e {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Char(byte)) };
            }
            return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Unsupported) };
        }
        DecodeState::Escape => {
            if byte == 0x03 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Abort) };
            }
            if byte == 0x04 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Eof) };
            }
            if byte == 0x1b {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Escape) };
            }
            if byte == PASTE_OPEN[1] {
                return DecodeStep { next: DecodeState::CsiAfterEsc, emitted: None };
            }
            if byte == b'O' {
                return DecodeStep { next: DecodeState::Ss3AfterEsc, emitted: None };
            }
            return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Unsupported) };
        }
        DecodeState::CsiAfterEsc => {
            if byte == 0x03 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Abort) };
            }
            if byte == 0x04 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Eof) };
            }
            if byte == 0x1b {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Escape) };
            }
            if byte == b'A' {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Up) };
            }
            if byte == b'B' {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Down) };
            }
            if byte == PASTE_OPEN[2] {
                return DecodeStep { next: DecodeState::CsiPaste2, emitted: None };
            }
            if (0x20 <= byte && byte <= 0x2f) || (0x30 <= byte && byte <= 0x3f) {
                return DecodeStep {
                    next: DecodeState::Csi { consumed: CSI_AFTER_ESC_CONSUMED + 1 },
                    emitted: None,
                };
            }
            return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Unsupported) };
        }
        DecodeState::CsiPaste2 => {
            if byte == 0x03 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Abort) };
            }
            if byte == 0x04 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Eof) };
            }
            if byte == 0x1b {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Escape) };
            }
            if byte == PASTE_OPEN[3] {
                return DecodeStep { next: DecodeState::CsiPaste20, emitted: None };
            }
            if (0x20 <= byte && byte <= 0x3f)
                && CSI_PASTE2_CONSUMED + 1 < MAX_ESCAPE_SEQUENCE_BYTES
            {
                return DecodeStep {
                    next: DecodeState::Csi {
                        consumed: CSI_PASTE2_CONSUMED + 1,
                    },
                    emitted: None,
                };
            }
            return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Unsupported) };
        }
        DecodeState::CsiPaste20 => {
            if byte == 0x03 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Abort) };
            }
            if byte == 0x04 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Eof) };
            }
            if byte == 0x1b {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Escape) };
            }
            if byte == PASTE_OPEN[4] {
                return DecodeStep { next: DecodeState::CsiPaste200, emitted: None };
            }
            if (0x20 <= byte && byte <= 0x3f)
                && CSI_PASTE20_CONSUMED + 1 < MAX_ESCAPE_SEQUENCE_BYTES
            {
                return DecodeStep {
                    next: DecodeState::Csi {
                        consumed: CSI_PASTE20_CONSUMED + 1,
                    },
                    emitted: None,
                };
            }
            return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Unsupported) };
        }
        DecodeState::CsiPaste200 => {
            if byte == 0x03 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Abort) };
            }
            if byte == 0x04 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Eof) };
            }
            if byte == 0x1b {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Escape) };
            }
            if byte == PASTE_OPEN[5] {
                return DecodeStep { next: DecodeState::Paste { matched: 0 }, emitted: None };
            }
            if (0x20 <= byte && byte <= 0x3f)
                && CSI_PASTE200_CONSUMED + 1 < MAX_ESCAPE_SEQUENCE_BYTES
            {
                return DecodeStep {
                    next: DecodeState::Csi {
                        consumed: CSI_PASTE200_CONSUMED + 1,
                    },
                    emitted: None,
                };
            }
            return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Unsupported) };
        }
        DecodeState::Csi { consumed } => {
            if byte == 0x03 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Abort) };
            }
            if byte == 0x04 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Eof) };
            }
            if byte == 0x1b {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Escape) };
            }
            if 0x40 <= byte && byte <= 0x7e {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Unsupported) };
            }
            if 0x20 <= byte && byte <= 0x3f {
                if consumed + 1 >= MAX_ESCAPE_SEQUENCE_BYTES {
                    return DecodeStep {
                        next: DecodeState::Drain { consumed: MAX_ESCAPE_SEQUENCE_BYTES },
                        emitted: None,
                    };
                }
                return DecodeStep { next: DecodeState::Csi { consumed: consumed + 1 }, emitted: None };
            }
            return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Unsupported) };
        }
        DecodeState::Ss3AfterEsc => {
            if byte == 0x03 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Abort) };
            }
            if byte == 0x04 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Eof) };
            }
            if byte == 0x1b {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Escape) };
            }
            if byte == b'A' {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Up) };
            }
            if byte == b'B' {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Down) };
            }
            return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Unsupported) };
        }
        DecodeState::Paste { matched } => {
            if byte == 0x03 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Abort) };
            }
            if byte == 0x04 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Eof) };
            }
            if matched < PASTE_CLOSE_LEN && byte == PASTE_CLOSE[matched] {
                if matched + 1 == PASTE_CLOSE_LEN {
                    return DecodeStep { next: DecodeState::Ground, emitted: None };
                }
                return DecodeStep { next: DecodeState::Paste { matched: matched + 1 }, emitted: None };
            }
            let next_matched = if byte == PASTE_CLOSE[0] { 1 } else { 0 };
            return DecodeStep { next: DecodeState::Paste { matched: next_matched }, emitted: None };
        }
        DecodeState::Drain { consumed } => {
            if byte == 0x03 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Abort) };
            }
            if byte == 0x04 {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Eof) };
            }
            if byte == 0x1b {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Escape) };
            }
            if 0x40 <= byte && byte <= 0x7e {
                return DecodeStep { next: DecodeState::Ground, emitted: Some(ByteClass::Unsupported) };
            }
            let next_consumed = if consumed < MAX_ESCAPE_SEQUENCE_BYTES {
                consumed + 1
            } else {
                consumed
            };
            return DecodeStep { next: DecodeState::Drain { consumed: next_consumed }, emitted: None };
        }
    }
}

} // verus!

const _: () = assert!(PASTE_CLOSE_LEN == PASTE_CLOSE.len());

/// Decode one key from `source`, reading follow-up bytes through typed timeouts.
pub(crate) fn decode_key(source: &mut impl KeySource) -> io::Result<KeyRead> {
    let mut state = DecodeState::Ground;
    loop {
        // Only a lone Esc uses the 100 ms window. Once `ESC [` / `ESC O` has
        // arrived the input is certainly a sequence, so block until its next
        // byte (or fail closed into Drain) instead of re-entering Ground.
        let timeout = match state {
            DecodeState::Escape => KeyTimeout::After(ESC_FOLLOWUP_TIMEOUT),
            _ => KeyTimeout::Block,
        };
        let byte = match source.next(timeout)? {
            ByteRead::Byte(byte) => byte,
            ByteRead::Signal(signal) => return Ok(KeyRead::Signal(signal)),
            ByteRead::Timeout => match state {
                DecodeState::Ground => return Ok(KeyRead::Key(Key::Eof)),
                DecodeState::Escape => return Ok(KeyRead::Key(Key::Escape)),
                // A timeout mid-sequence fails closed into Drain and keeps
                // reading so a late final byte can never become a live key.
                // A paste-prefix state keeps waiting for the rest of the
                // opener so a split paste cannot fail open.
                DecodeState::CsiPaste2
                | DecodeState::CsiPaste20
                | DecodeState::CsiPaste200
                | DecodeState::Paste { .. } => continue,
                _ => {
                    state = DecodeState::Drain {
                        consumed: MAX_ESCAPE_SEQUENCE_BYTES,
                    };
                    continue;
                }
            },
            ByteRead::Eof => match state {
                DecodeState::Ground => return Ok(KeyRead::Key(Key::Eof)),
                DecodeState::Escape => return Ok(KeyRead::Key(Key::Escape)),
                DecodeState::Paste { .. } => return Ok(KeyRead::Key(Key::Eof)),
                _ => return Ok(KeyRead::Key(Key::Unsupported)),
            },
        };
        let step = decode_step(state, byte);
        state = step.next;
        if let Some(class) = step.emitted {
            return Ok(KeyRead::Key(match class {
                ByteClass::Enter => Key::Enter,
                ByteClass::Up => Key::Up,
                ByteClass::Down => Key::Down,
                ByteClass::Tab => Key::Tab,
                ByteClass::Escape => Key::Escape,
                ByteClass::Abort => Key::Abort,
                ByteClass::Eof => Key::Eof,
                ByteClass::Char(byte) => Key::Char(byte as char),
                ByteClass::Unsupported => Key::Unsupported,
            }));
        }
    }
}

/// Read one decoded key from stdin, preserving caught-signal termination.
pub(crate) fn read_key(signals: Option<&SignalGuard>) -> io::Result<KeyRead> {
    decode_key(&mut TerminalKeySource(signals))
}

enum Ready {
    Input,
    Signal(libc::c_int),
    Timeout,
}

fn wait_for_input(signals: Option<&SignalGuard>, timeout: KeyTimeout) -> io::Result<Ready> {
    let timeout_ms: i32 = match timeout {
        KeyTimeout::Block => -1,
        KeyTimeout::After(duration) => i32::try_from(duration.as_millis()).unwrap_or(i32::MAX),
    };
    loop {
        if let Some(signals) = signals
            && let Some(signal) = signals.pending()
        {
            return Ok(Ready::Signal(signal));
        }
        let mut pollfds = [
            libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: signals.map_or(-1, SignalGuard::read_fd),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let count = if signals.is_some() { 2 } else { 1 };
        // SAFETY: `poll` reads the initialized pollfd entries in this slice.
        let ready = unsafe { libc::poll(pollfds.as_mut_ptr(), count, timeout_ms) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if ready == 0 {
            return Ok(Ready::Timeout);
        }
        if count == 2
            && pollfds[1].revents != 0
            && let Some(signals) = signals
            && let Some(signal) = signals.pending()
        {
            return Ok(Ready::Signal(signal));
        }
        if pollfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            return Ok(Ready::Input);
        }
    }
}

fn read_byte(signals: Option<&SignalGuard>, timeout: KeyTimeout) -> io::Result<ByteRead> {
    loop {
        match wait_for_input(signals, timeout)? {
            Ready::Timeout => return Ok(ByteRead::Timeout),
            Ready::Signal(signal) => return Ok(ByteRead::Signal(signal)),
            Ready::Input => {
                let mut byte = [0_u8; 1];
                // SAFETY: the pointer and length describe `byte`, a live local.
                let count = unsafe { libc::read(libc::STDIN_FILENO, byte.as_mut_ptr().cast(), 1) };
                if count == 1 {
                    return Ok(ByteRead::Byte(byte[0]));
                }
                if count == 0 {
                    return Ok(ByteRead::Eof);
                }
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if error.raw_os_error() == Some(libc::EIO) {
                    return Ok(ByteRead::Eof);
                }
                return Err(error);
            }
        }
    }
}

#[cfg(test)]
mod tests;
