use std::collections::VecDeque;
use std::io;
use std::time::Duration;

use super::*;

#[derive(Clone, Debug)]
enum Read {
    Byte(u8),
    Eof,
    Timeout,
    Signal(i32),
    Error,
}

struct ScriptedSource {
    reads: VecDeque<Read>,
    timeouts: Vec<KeyTimeout>,
}

impl ScriptedSource {
    fn new(reads: &[Read]) -> Self {
        Self {
            reads: reads
                .iter()
                .map(|read| match read {
                    Read::Byte(byte) => Read::Byte(*byte),
                    Read::Eof => Read::Eof,
                    Read::Timeout => Read::Timeout,
                    Read::Signal(signal) => Read::Signal(*signal),
                    Read::Error => Read::Error,
                })
                .collect(),
            timeouts: Vec::new(),
        }
    }
}

impl KeySource for ScriptedSource {
    fn next(&mut self, timeout: KeyTimeout) -> io::Result<ByteRead> {
        self.timeouts.push(timeout);
        match self.reads.pop_front().expect("script exhausted") {
            Read::Byte(byte) => Ok(ByteRead::Byte(byte)),
            Read::Eof => Ok(ByteRead::Eof),
            Read::Timeout => Ok(ByteRead::Timeout),
            Read::Signal(signal) => Ok(ByteRead::Signal(signal)),
            Read::Error => Err(io::Error::other("read failed")),
        }
    }
}

fn decode(reads: &[Read]) -> (io::Result<KeyRead>, Vec<KeyTimeout>) {
    let mut source = ScriptedSource::new(reads);
    let result = decode_key(&mut source);
    (result, source.timeouts)
}

fn key(reads: &[Read]) -> Key {
    match decode(reads).0.unwrap() {
        KeyRead::Key(key) => key,
        KeyRead::Signal(signal) => panic!("unexpected signal {signal}"),
    }
}

fn bytes(raw: &[u8]) -> Vec<Read> {
    raw.iter().copied().map(Read::Byte).collect()
}

// ── Ground-state keys ────────────────────────────────────────────────────────

#[test]
fn ground_bytes_decode_to_the_selector_vocabulary() {
    assert_eq!(key(&bytes(b"\r")), Key::Enter);
    assert_eq!(key(&bytes(b"\n")), Key::Enter);
    assert_eq!(key(&bytes(b"\t")), Key::Tab);
    assert_eq!(key(&bytes(b" ")), Key::Char(' '));
    assert_eq!(key(&bytes(b"a")), Key::Char('a'));
    assert_eq!(key(&bytes(b"A")), Key::Char('A'));
    assert_eq!(key(&bytes(b"~")), Key::Char('~'));
    assert_eq!(key(&bytes(&[0x03])), Key::Abort);
    assert_eq!(key(&bytes(&[0x04])), Key::Eof);
    assert_eq!(key(&bytes(&[0x7f])), Key::Unsupported);
    assert_eq!(key(&bytes(&[0x08])), Key::Unsupported);
    assert_eq!(key(&bytes(&[0x00])), Key::Unsupported);
    assert_eq!(key(&bytes(&[0x80])), Key::Unsupported);
    assert_eq!(key(&[Read::Eof]), Key::Eof);
    assert_eq!(key(&[Read::Timeout]), Key::Eof);
}

// ── Escape decoding ──────────────────────────────────────────────────────────

#[test]
fn lone_esc_waits_the_followup_window_then_aborts() {
    let (result, timeouts) = decode(&[Read::Byte(0x1b), Read::Timeout]);
    assert!(matches!(result.unwrap(), KeyRead::Key(Key::Escape)));
    assert_eq!(
        timeouts,
        vec![KeyTimeout::Block, KeyTimeout::After(ESC_FOLLOWUP_TIMEOUT)]
    );
    assert_eq!(ESC_FOLLOWUP_TIMEOUT, Duration::from_millis(100));
    assert_eq!(
        key(&[Read::Byte(0x1b), Read::Eof]),
        Key::Escape,
        "EOF after Esc still aborts"
    );
}

#[test]
fn esc_esc_aborts_without_reprocessing_the_second_esc() {
    assert_eq!(key(&bytes(&[0x1b, 0x1b])), Key::Escape);
    let (result, timeouts) = decode(&bytes(&[0x1b, 0x1b]));
    assert!(matches!(result.unwrap(), KeyRead::Key(Key::Escape)));
    assert_eq!(timeouts.len(), 2, "the second Esc emits and stops reading");
}

#[test]
fn abort_and_eof_bytes_win_after_esc() {
    assert_eq!(key(&bytes(&[0x1b, 0x03])), Key::Abort);
    assert_eq!(key(&bytes(&[0x1b, 0x04])), Key::Eof);
}

#[test]
fn alt_key_is_unsupported_and_its_byte_is_consumed() {
    let mut source = ScriptedSource::new(&bytes(&[0x1b, b'x', b'y']));
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Unsupported)
    ));
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Char('y'))
    ));
}

// ── CSI and SS3 ──────────────────────────────────────────────────────────────

#[test]
fn exact_arrows_decode_and_ss3_arrows_match_csi() {
    assert_eq!(key(&bytes(b"\x1b[A")), Key::Up);
    assert_eq!(key(&bytes(b"\x1b[B")), Key::Down);
    assert_eq!(key(&bytes(b"\x1bOA")), Key::Up);
    assert_eq!(key(&bytes(b"\x1bOB")), Key::Down);
}

#[test]
fn unsupported_csi_and_ss3_sequences_consume_their_tail() {
    for sequence in [
        &b"\x1b[C"[..],
        b"\x1b[D",
        b"\x1b[5~",
        b"\x1b[1A",
        b"\x1b[1;5B",
        b"\x1bOM",
    ] {
        let mut reads = bytes(sequence);
        reads.push(Read::Byte(b'z'));
        let mut source = ScriptedSource::new(&reads);
        let first = decode_key(&mut source).unwrap();
        assert!(
            matches!(first, KeyRead::Key(Key::Unsupported)),
            "sequence {sequence:?}"
        );
        assert!(matches!(
            decode_key(&mut source).unwrap(),
            KeyRead::Key(Key::Char('z'))
        ));
    }
}

#[test]
fn abort_bytes_inside_csi_and_ss3_are_never_swallowed() {
    assert_eq!(key(&bytes(b"\x1b[\x03")), Key::Abort);
    assert_eq!(key(&bytes(b"\x1bO\x04")), Key::Eof);
    assert_eq!(key(&bytes(b"\x1b[\x1b")), Key::Escape);
    assert_eq!(key(&bytes(b"\x1bO\x1b")), Key::Escape);
}

#[test]
fn control_and_malformed_bytes_inside_csi_end_it_as_unsupported() {
    let mut source = ScriptedSource::new(&bytes(&[0x1b, b'[', 0x01, b'x']));
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Unsupported)
    ));
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Char('x'))
    ));
}

#[test]
fn csi_and_ss3_timeouts_and_eof_mid_sequence_are_unsupported() {
    for state_bytes in [&b"\x1b["[..], b"\x1bO"] {
        let mut reads = bytes(state_bytes);
        reads.push(Read::Eof);
        let (result, _) = decode(&reads);
        assert!(
            matches!(result.unwrap(), KeyRead::Key(Key::Unsupported)),
            "EOF mid sequence {state_bytes:?}"
        );
    }

    // After ESC [ / ESC O the adapter blocks, so the follow-up read asks for
    // Block; a late final byte enters Drain and is consumed as Unsupported.
    for op in *b"[O" {
        let mut reads = bytes(&[0x1b, op]);
        reads.push(Read::Timeout);
        reads.push(Read::Byte(b'A'));
        reads.push(Read::Byte(b'x'));
        let mut source = ScriptedSource::new(&reads);
        assert!(matches!(
            decode_key(&mut source).unwrap(),
            KeyRead::Key(Key::Unsupported)
        ));
        assert!(matches!(
            decode_key(&mut source).unwrap(),
            KeyRead::Key(Key::Char('x'))
        ));
        assert_eq!(source.timeouts[0], KeyTimeout::Block);
        assert_eq!(source.timeouts[1], KeyTimeout::After(ESC_FOLLOWUP_TIMEOUT));
        assert_eq!(source.timeouts[2], KeyTimeout::Block);
        assert_eq!(source.timeouts[3], KeyTimeout::Block);
    }
}

#[test]
fn oversized_csi_enters_drain_and_never_exposes_a_late_final_byte() {
    let mut reads = bytes(b"\x1b[");
    // ESC [ is 2 bytes; 30 parameter bytes reach MAX_ESCAPE_SEQUENCE_BYTES = 32
    // without a final byte, entering Drain.
    reads.extend(std::iter::repeat_n(Read::Byte(b'1'), 30));
    reads.push(Read::Byte(b'A'));
    reads.push(Read::Byte(b'x'));
    let mut source = ScriptedSource::new(&reads);
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Unsupported)
    ));
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Char('x'))
    ));
}

#[test]
fn delayed_final_byte_after_csi_or_ss3_never_becomes_a_character() {
    for op in *b"[O" {
        let mut reads = bytes(&[0x1b, op]);
        reads.push(Read::Timeout);
        reads.push(Read::Byte(b'A'));
        let mut source = ScriptedSource::new(&reads);
        let decoded = match decode_key(&mut source).unwrap() {
            KeyRead::Key(key) => key,
            KeyRead::Signal(signal) => panic!("unexpected signal {signal}"),
        };
        assert!(
            matches!(decoded, Key::Unsupported),
            "late A after ESC {op:?} must not be a character or key: {decoded:?}"
        );
    }
}

#[test]
fn split_paste_opener_waits_and_still_suppresses_pasted_content() {
    let mut reads = bytes(b"\x1b[20");
    reads.push(Read::Timeout);
    reads.extend(bytes(b"0~a\x1b[B\r"));
    reads.extend(bytes(b"\x1b[201~"));
    reads.push(Read::Byte(b'x'));
    let mut source = ScriptedSource::new(&reads);
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Char('x'))
    ));
}

// ── Bracketed paste ──────────────────────────────────────────────────────────

fn paste_with(content: &[u8], tail: &[u8]) -> Vec<Read> {
    let mut reads = bytes(b"\x1b[200~");
    reads.extend(bytes(content));
    reads.extend(bytes(b"\x1b[201~"));
    reads.extend(bytes(tail));
    reads
}

#[test]
fn pasted_keys_and_enter_are_ignored_until_a_real_key_arrives() {
    let mut source = ScriptedSource::new(&paste_with(b"a \r\x1b[B\x1b[A\t", b"n"));
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Char('n'))
    ));

    let mut source = ScriptedSource::new(&paste_with(b"a\r", b"\x1b[B"));
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Down)
    ));
}

#[test]
fn paste_close_marker_split_across_reads_is_recognised() {
    let mut reads = bytes(b"\x1b[200~ignored");
    for byte in b"\x1b[201~" {
        reads.push(Read::Byte(*byte));
    }
    reads.push(Read::Byte(b'x'));
    let mut source = ScriptedSource::new(&reads);
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Char('x'))
    ));
}

#[test]
fn partial_close_marker_mismatch_resets_and_keeps_ignoring_paste() {
    let mut reads = bytes(b"\x1b[200~text\x1b[201noise\x1b[201~");
    reads.push(Read::Byte(b'x'));
    let mut source = ScriptedSource::new(&reads);
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Char('x'))
    ));
}

#[test]
fn abort_and_eof_bytes_inside_paste_still_abort() {
    let mut reads = bytes(b"\x1b[200~abc");
    reads.push(Read::Byte(0x03));
    let mut source = ScriptedSource::new(&reads);
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Abort)
    ));

    let mut reads = bytes(b"\x1b[200~abc");
    reads.push(Read::Byte(0x04));
    let mut source = ScriptedSource::new(&reads);
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Eof)
    ));

    let mut reads = bytes(b"\x1b[200~abc");
    reads.push(Read::Eof);
    let mut source = ScriptedSource::new(&reads);
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Eof)
    ));
}

#[test]
fn paste_escapes_that_are_not_the_close_marker_are_ignored() {
    let mut reads = bytes(b"\x1b[200~a\x1b[31mred\x1b[2~");
    reads.extend(bytes(b"\x1b[201~"));
    reads.push(Read::Byte(b'z'));
    let mut source = ScriptedSource::new(&reads);
    assert!(matches!(
        decode_key(&mut source).unwrap(),
        KeyRead::Key(Key::Char('z'))
    ));
}

// ── Signals and errors ───────────────────────────────────────────────────────

#[test]
fn signal_propagates_from_ground_and_from_a_pending_sequence() {
    let (result, _) = decode(&[Read::Signal(libc::SIGTERM)]);
    assert!(matches!(result.unwrap(), KeyRead::Signal(signal) if signal == libc::SIGTERM));

    let mut reads = bytes(b"\x1b[");
    reads.push(Read::Signal(libc::SIGTERM));
    let (result, _) = decode(&reads);
    assert!(matches!(result.unwrap(), KeyRead::Signal(signal) if signal == libc::SIGTERM));
}

#[test]
fn read_errors_propagate() {
    for reads in [
        vec![Read::Error],
        vec![Read::Byte(0x1b), Read::Error],
        vec![Read::Byte(0x1b), Read::Byte(b'['), Read::Error],
    ] {
        let (result, _) = decode(&reads);
        assert!(result.is_err());
    }
}

// ── Erased kernel oracle ─────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OracleState {
    Ground,
    Escape,
    CsiAfterEsc,
    CsiPaste2,
    CsiPaste20,
    CsiPaste200,
    Csi(usize),
    Ss3AfterEsc,
    Paste(usize),
    Drain(usize),
}

fn to_oracle(state: DecodeState) -> OracleState {
    match state {
        DecodeState::Ground => OracleState::Ground,
        DecodeState::Escape => OracleState::Escape,
        DecodeState::CsiAfterEsc => OracleState::CsiAfterEsc,
        DecodeState::CsiPaste2 => OracleState::CsiPaste2,
        DecodeState::CsiPaste20 => OracleState::CsiPaste20,
        DecodeState::CsiPaste200 => OracleState::CsiPaste200,
        DecodeState::Csi { consumed } => OracleState::Csi(consumed),
        DecodeState::Ss3AfterEsc => OracleState::Ss3AfterEsc,
        DecodeState::Paste { matched } => OracleState::Paste(matched),
        DecodeState::Drain { consumed } => OracleState::Drain(consumed),
    }
}

fn oracle_csi_tail(consumed: usize, byte: u8) -> (OracleState, Option<ByteClass>) {
    if byte == 0x03 {
        return (OracleState::Ground, Some(ByteClass::Abort));
    }
    if byte == 0x04 {
        return (OracleState::Ground, Some(ByteClass::Eof));
    }
    if byte == 0x1b {
        return (OracleState::Ground, Some(ByteClass::Escape));
    }
    if (0x40..=0x7e).contains(&byte) {
        return (OracleState::Ground, Some(ByteClass::Unsupported));
    }
    if (0x20..=0x3f).contains(&byte) {
        if consumed + 1 >= MAX_ESCAPE_SEQUENCE_BYTES {
            return (OracleState::Drain(MAX_ESCAPE_SEQUENCE_BYTES), None);
        }
        return (OracleState::Csi(consumed + 1), None);
    }
    (OracleState::Ground, Some(ByteClass::Unsupported))
}

fn oracle_step(state: OracleState, byte: u8) -> (OracleState, Option<ByteClass>) {
    match state {
        OracleState::Ground => {
            if byte == 0x03 {
                (OracleState::Ground, Some(ByteClass::Abort))
            } else if byte == 0x04 {
                (OracleState::Ground, Some(ByteClass::Eof))
            } else if byte == b'\r' || byte == b'\n' {
                (OracleState::Ground, Some(ByteClass::Enter))
            } else if byte == 0x09 {
                (OracleState::Ground, Some(ByteClass::Tab))
            } else if byte == 0x1b {
                (OracleState::Escape, None)
            } else if (0x20..=0x7e).contains(&byte) {
                (OracleState::Ground, Some(ByteClass::Char(byte)))
            } else {
                (OracleState::Ground, Some(ByteClass::Unsupported))
            }
        }
        OracleState::Escape => {
            if byte == 0x03 {
                (OracleState::Ground, Some(ByteClass::Abort))
            } else if byte == 0x04 {
                (OracleState::Ground, Some(ByteClass::Eof))
            } else if byte == 0x1b {
                (OracleState::Ground, Some(ByteClass::Escape))
            } else if byte == b'[' {
                (OracleState::CsiAfterEsc, None)
            } else if byte == b'O' {
                (OracleState::Ss3AfterEsc, None)
            } else {
                (OracleState::Ground, Some(ByteClass::Unsupported))
            }
        }
        OracleState::CsiAfterEsc => {
            if byte == 0x03 {
                (OracleState::Ground, Some(ByteClass::Abort))
            } else if byte == 0x04 {
                (OracleState::Ground, Some(ByteClass::Eof))
            } else if byte == 0x1b {
                (OracleState::Ground, Some(ByteClass::Escape))
            } else if byte == b'A' {
                (OracleState::Ground, Some(ByteClass::Up))
            } else if byte == b'B' {
                (OracleState::Ground, Some(ByteClass::Down))
            } else if byte == b'2' {
                (OracleState::CsiPaste2, None)
            } else if (0x20..=0x3f).contains(&byte) {
                (OracleState::Csi(3), None)
            } else {
                (OracleState::Ground, Some(ByteClass::Unsupported))
            }
        }
        OracleState::CsiPaste2 => {
            if byte == b'0' {
                (OracleState::CsiPaste20, None)
            } else {
                oracle_csi_tail(3, byte)
            }
        }
        OracleState::CsiPaste20 => {
            if byte == b'0' {
                (OracleState::CsiPaste200, None)
            } else {
                oracle_csi_tail(4, byte)
            }
        }
        OracleState::CsiPaste200 => {
            if byte == b'~' {
                (OracleState::Paste(0), None)
            } else {
                oracle_csi_tail(5, byte)
            }
        }
        OracleState::Csi(consumed) => oracle_csi_tail(consumed, byte),
        OracleState::Ss3AfterEsc => {
            if byte == 0x03 {
                (OracleState::Ground, Some(ByteClass::Abort))
            } else if byte == 0x04 {
                (OracleState::Ground, Some(ByteClass::Eof))
            } else if byte == 0x1b {
                (OracleState::Ground, Some(ByteClass::Escape))
            } else if byte == b'A' {
                (OracleState::Ground, Some(ByteClass::Up))
            } else if byte == b'B' {
                (OracleState::Ground, Some(ByteClass::Down))
            } else {
                (OracleState::Ground, Some(ByteClass::Unsupported))
            }
        }
        OracleState::Paste(matched) => {
            if byte == 0x03 {
                (OracleState::Ground, Some(ByteClass::Abort))
            } else if byte == 0x04 {
                (OracleState::Ground, Some(ByteClass::Eof))
            } else if matched < PASTE_CLOSE.len() && byte == PASTE_CLOSE[matched] {
                if matched + 1 == PASTE_CLOSE.len() {
                    (OracleState::Ground, None)
                } else {
                    (OracleState::Paste(matched + 1), None)
                }
            } else if byte == PASTE_CLOSE[0] {
                (OracleState::Paste(1), None)
            } else {
                (OracleState::Paste(0), None)
            }
        }
        OracleState::Drain(consumed) => {
            if byte == 0x03 {
                (OracleState::Ground, Some(ByteClass::Abort))
            } else if byte == 0x04 {
                (OracleState::Ground, Some(ByteClass::Eof))
            } else if byte == 0x1b {
                (OracleState::Ground, Some(ByteClass::Escape))
            } else if (0x40..=0x7e).contains(&byte) {
                (OracleState::Ground, Some(ByteClass::Unsupported))
            } else {
                (
                    OracleState::Drain(if consumed < MAX_ESCAPE_SEQUENCE_BYTES {
                        consumed + 1
                    } else {
                        consumed
                    }),
                    None,
                )
            }
        }
    }
}

#[test]
fn decode_step_matches_independent_oracle_over_state_and_byte_space() {
    let states = [
        DecodeState::Ground,
        DecodeState::Escape,
        DecodeState::CsiAfterEsc,
        DecodeState::CsiPaste2,
        DecodeState::CsiPaste20,
        DecodeState::CsiPaste200,
        DecodeState::Csi { consumed: 3 },
        DecodeState::Csi { consumed: 31 },
        DecodeState::Csi { consumed: 32 },
        DecodeState::Ss3AfterEsc,
        DecodeState::Paste { matched: 0 },
        DecodeState::Paste { matched: 1 },
        DecodeState::Paste { matched: 2 },
        DecodeState::Paste { matched: 3 },
        DecodeState::Paste { matched: 4 },
        DecodeState::Paste { matched: 5 },
        DecodeState::Drain { consumed: 0 },
        DecodeState::Drain { consumed: 31 },
        DecodeState::Drain { consumed: 32 },
    ];
    for state in states {
        for byte in 0_u8..=255 {
            let step = decode_step(state, byte);
            let expected = oracle_step(to_oracle(state), byte);
            assert_eq!(
                (to_oracle(step.next), step.emitted),
                expected,
                "state {state:?} byte {byte:#04x}"
            );
        }
    }
}

#[test]
fn decode_step_contract_properties_hold_over_all_bytes() {
    let states = [
        DecodeState::Ground,
        DecodeState::Escape,
        DecodeState::CsiAfterEsc,
        DecodeState::CsiPaste2,
        DecodeState::CsiPaste20,
        DecodeState::CsiPaste200,
        DecodeState::Csi { consumed: 3 },
        DecodeState::Csi { consumed: 31 },
        DecodeState::Csi { consumed: 32 },
        DecodeState::Ss3AfterEsc,
        DecodeState::Paste { matched: 0 },
        DecodeState::Paste { matched: 5 },
        DecodeState::Drain { consumed: 0 },
        DecodeState::Drain { consumed: 32 },
    ];
    for state in states {
        for byte in 0_u8..=255 {
            let step = decode_step(state, byte);
            assert!(
                matches!(
                    step.next,
                    DecodeState::Ground
                        | DecodeState::Escape
                        | DecodeState::CsiAfterEsc
                        | DecodeState::CsiPaste2
                        | DecodeState::CsiPaste20
                        | DecodeState::CsiPaste200
                        | DecodeState::Ss3AfterEsc
                ) || matches!(step.next, DecodeState::Csi { consumed } if consumed <= MAX_ESCAPE_SEQUENCE_BYTES)
                    || matches!(step.next, DecodeState::Paste { matched } if matched <= 5)
                    || matches!(step.next, DecodeState::Drain { consumed } if consumed <= MAX_ESCAPE_SEQUENCE_BYTES)
            );
            if byte == 0x03 {
                assert_eq!(step.emitted, Some(ByteClass::Abort));
            }
            if byte == 0x04 {
                assert_eq!(step.emitted, Some(ByteClass::Eof));
            }
            if matches!(state, DecodeState::Paste { .. }) {
                assert!(matches!(
                    step.emitted,
                    None | Some(ByteClass::Abort) | Some(ByteClass::Eof)
                ));
            }
            if matches!(state, DecodeState::Drain { .. }) {
                assert!(matches!(
                    step.emitted,
                    None | Some(ByteClass::Abort)
                        | Some(ByteClass::Eof)
                        | Some(ByteClass::Escape)
                        | Some(ByteClass::Unsupported)
                ));
                if (0x40..=0x7e).contains(&byte) {
                    assert_eq!(step.emitted, Some(ByteClass::Unsupported));
                    assert!(matches!(step.next, DecodeState::Ground));
                }
            }
            if matches!(state, DecodeState::Csi { consumed: 31 | 32 })
                && (0x20..=0x3f).contains(&byte)
            {
                assert_eq!(step.emitted, None);
                assert!(matches!(
                    step.next,
                    DecodeState::Drain {
                        consumed: MAX_ESCAPE_SEQUENCE_BYTES
                    }
                ));
            }
        }
    }
}

#[test]
fn pending_escape_sequence_states_never_emit_a_character() {
    let states = [
        DecodeState::Escape,
        DecodeState::CsiAfterEsc,
        DecodeState::CsiPaste2,
        DecodeState::CsiPaste20,
        DecodeState::CsiPaste200,
        DecodeState::Csi { consumed: 3 },
        DecodeState::Csi { consumed: 32 },
        DecodeState::Ss3AfterEsc,
        DecodeState::Drain { consumed: 0 },
        DecodeState::Drain { consumed: 32 },
    ];
    for state in states {
        for byte in 0_u8..=255 {
            let step = decode_step(state, byte);
            assert!(
                !matches!(step.emitted, Some(ByteClass::Char(_))),
                "state {state:?} byte {byte:#04x} emitted a character: {:?}",
                step.emitted
            );
        }
    }
}
