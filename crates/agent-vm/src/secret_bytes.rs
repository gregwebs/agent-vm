//! A fixed, wiping owner for bytes that must not linger after the read (#809).
//!
//! `Vec` is the wrong shape for credential input twice over. Growth reallocates,
//! and a moving reallocation releases a block still holding the earlier bytes:
//! wiping the owner cannot reach what it no longer owns. And a plain `String`
//! also carries a spare-capacity tail nothing accounts for. So this owner takes
//! its storage in one of two ways and then never changes the allocation: `used`
//! is only a logical length, and shrinking it neither frees nor moves anything.
//! Drop clears the whole initialised storage.
//!
//! The two ways are the storage rule this module owns:
//!
//! * **Reserved** ([`SecretBytes::try_with_limit`]): the whole storage is
//!   allocated and initialised before a caller writes the first credential byte.
//! * **Adopted** ([`SecretBytes::from_string`]): an already-parsed `String`'s
//!   allocation *becomes* the storage, so no byte is copied — and nothing was
//!   initialised in advance, because the parser allocated it.
//!
//! Which credential bytes reach this owner, and everything the guarantee does
//! not reach, are stated with the module that owns the reads:
//! [`crate::host_credential`]. Nothing here depends on the rest of the crate, so
//! both the credential reader and the descriptor and process layers can own
//! their bytes through it without depending on each other.

use std::{
    fmt,
    io::{self, Read},
    ops::Deref,
};

/// The one initialised byte store named credential reads keep their bytes in.
///
/// `#[must_use]`: an owner that is dropped immediately has wiped bytes the
/// caller asked for, which is always a mistake rather than a tight scope.
#[must_use]
#[derive(Default)]
pub(crate) struct SecretBytes {
    /// Length fixed before any credential byte is written. Never resized after
    /// a reservation, and never resized at all once adopted.
    storage: Vec<u8>,
    /// Logical length. Set at construction — 0 when reserved, the string's
    /// length when adopted — and moved only by `read_from`, `append`,
    /// `truncate` and `try_build_exact`.
    used: usize,
    /// A test-only observation of *this* buffer's own Drop (#809 §8.2).
    #[cfg(test)]
    probe: Option<std::sync::mpsc::Sender<bool>>,
}

impl SecretBytes {
    /// Reserve `limit` initialised bytes, or fail without allocating.
    ///
    /// The limit is the caller's own arithmetic (a cap plus its sentinel), so an
    /// invalid one is an `InvalidInput` here rather than a panic or an abort.
    pub(crate) fn try_with_limit(limit: usize) -> io::Result<Self> {
        if limit > isize::MAX as usize {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut out = Self::default();
        out.storage
            .try_reserve_exact(limit)
            .map_err(io::Error::other)?;
        out.storage.resize(limit, 0);
        Ok(out)
    }

    /// Read until the storage is full or the source ends.
    ///
    /// "Full" is the caller's sentinel: a full store means one byte more than
    /// the caller's cap arrived, which the caller reports as oversized. A short
    /// read, `EINTR` and `Ok(0)` are all handled in place, so no byte ever
    /// leaves this allocation on the way in.
    pub(crate) fn read_from(&mut self, mut src: impl Read) -> io::Result<()> {
        while !self.is_full() {
            match src.read(&mut self.storage[self.used..]) {
                Ok(0) => break,
                Ok(read) => self.used += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Adopt an already-allocated `String`'s bytes without copying them.
    ///
    /// This is how a parsed `Value::String` becomes owned here: the parsed
    /// allocation *is* the storage, so the retained bytes and the wiped bytes are
    /// the same block. No resize, reserve or clone may follow.
    pub(crate) fn from_string(text: String) -> Self {
        let storage = text.into_bytes();
        let used = storage.len();
        Self {
            storage,
            used,
            #[cfg(test)]
            probe: None,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.storage[..self.used]
    }

    /// Move the allocation out after clearing the logical tail.
    ///
    /// A reader may have removed a terminator by reducing `used`; that byte
    /// must stay with this allocation until it is cleared, even when a caller
    /// subsequently takes the accepted prefix into another wiping owner.
    pub(crate) fn into_vec(mut self) -> Vec<u8> {
        self.clear_unused();
        self.storage.truncate(self.used);
        std::mem::take(&mut self.storage)
    }

    fn clear_unused(&mut self) {
        use zeroize::Zeroize as _;
        self.storage[self.used..].zeroize();
    }

    pub(crate) fn is_full(&self) -> bool {
        self.used == self.storage.len()
    }

    /// Shrink the logical length. Storage keeps its size, so the bytes stay in
    /// place (and are still wiped on drop) until a later read overwrites them.
    pub(crate) fn truncate(&mut self, len: usize) {
        self.used = self.used.min(len);
    }

    /// Append into already-reserved space, or refuse without touching storage.
    ///
    /// Gated like its only caller, `host_credential::mac_keychain`'s hex decode:
    /// on a non-macOS release build that module is not compiled, so an ungated
    /// `append` would be dead code there and trip the denied warnings gate.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let end = self
            .used
            .checked_add(bytes.len())
            .filter(|end| *end <= self.storage.len())
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        self.storage[self.used..end].copy_from_slice(bytes);
        self.used = end;
        Ok(())
    }

    /// Reserve `bytes.len()` and append; a copy of caller-owned input only.
    ///
    /// Test-only: no production path may copy a credential into a second owner.
    #[cfg(test)]
    pub(crate) fn try_copy(bytes: &[u8]) -> io::Result<Self> {
        let mut out = Self::try_with_limit(bytes.len())?;
        out.append(bytes)?;
        Ok(out)
    }

    /// Build a value of exactly `len` bytes from a writer that must fill it.
    ///
    /// `used` moves only after `fill` succeeds, but the storage is initialised
    /// and wiped either way — so a failed fill leaves its partial bytes owned by
    /// this guard, not by the allocator.
    pub(crate) fn try_build_exact(
        len: usize,
        fill: impl FnOnce(&mut [u8]) -> anyhow::Result<()>,
    ) -> anyhow::Result<Self> {
        let mut out = Self::try_with_limit(len)?;
        fill(&mut out.storage)?;
        out.used = len;
        Ok(out)
    }

    /// Observe this buffer's own Drop: `true` when its initialised storage was
    /// all zero, sent after the wipe and before the allocation is freed.
    ///
    /// Only the owner is observed. The test that calls this holds the receiver,
    /// so a passing check is a statement about this allocation's cleared bytes,
    /// not about an allocator, a scan or a copy.
    ///
    /// Arming an owner with no storage is a test bug, not a pass: an empty slice
    /// is vacuously all zero, so "nothing was allocated" would otherwise read as
    /// "wiped". A test that must show *no* allocation asserts the absence of the
    /// probe instead of arming one.
    #[cfg(test)]
    pub(crate) fn watch_wipe(&mut self) -> std::sync::mpsc::Receiver<bool> {
        assert!(
            !self.storage.is_empty(),
            "nothing allocated to observe: an empty owner cannot report a wipe"
        );
        let (send, receive) = std::sync::mpsc::channel();
        self.probe = Some(send);
        receive
    }

    /// The whole initialised storage, logical length included and beyond.
    ///
    /// A drain case needs to see bytes past `used`: a shorter tail must overwrite
    /// the prefix without leaving the old suffix behind.
    #[cfg(test)]
    pub(crate) fn initialized_bytes(&self) -> &[u8] {
        &self.storage
    }
}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.storage.as_mut_slice().zeroize();
        // After the clear and before the allocation goes back, so the
        // observation cannot race the wipe or read freed memory.
        #[cfg(test)]
        if let Some(probe) = self.probe.take() {
            let _ = probe.send(self.storage.iter().all(|&byte| byte == 0));
        }
    }
}

impl zeroize::ZeroizeOnDrop for SecretBytes {}

// Hand-written: a byte count is what a diagnostic may keep, the bytes never.
impl fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretBytes(<redacted>)")
    }
}

/// The size a reader must reserve for a `cap`-byte limit plus its sentinel.
///
/// Separate from the allocation so an arithmetic or representability failure is
/// a redacted read failure the caller already handles, never an abort.
pub(crate) fn checked_read_limit(cap: u64) -> io::Result<usize> {
    let limit = cap
        .checked_add(1)
        .and_then(|limit| usize::try_from(limit).ok())
        .filter(|limit| *limit <= isize::MAX as usize)
        .ok_or(io::Error::from(io::ErrorKind::InvalidInput))?;
    Ok(limit)
}

/// Compile pin: the value is a `ZeroizeOnDrop` owner, not a plain container.
///
/// One definition for every test module that used to keep its own copy.
#[cfg(test)]
pub(crate) fn assert_wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_owner_starts_empty_and_wipes_its_whole_storage() {
        let mut owner = SecretBytes::try_with_limit(8).unwrap();
        assert!(owner.as_bytes().is_empty());
        assert!(!owner.is_full());
        assert_eq!(owner.initialized_bytes().len(), 8, "initialised before use");
        owner.append(b"SECRET").unwrap();
        assert_eq!(owner.as_bytes(), b"SECRET");
        assert_eq!(owner.initialized_bytes(), b"SECRET\0\0");
        let wiped = owner.watch_wipe();
        drop(owner);
        assert_eq!(wiped.try_recv(), Ok(true), "the whole storage must clear");
    }

    #[test]
    fn truncation_keeps_the_bytes_in_place_and_still_wipes_them() {
        let mut owner = SecretBytes::try_with_limit(4).unwrap();
        owner.append(b"TAIL").unwrap();
        owner.truncate(1);
        assert_eq!(owner.as_bytes(), b"T");
        assert_eq!(
            owner.initialized_bytes(),
            b"TAIL",
            "truncation is logical only: the suffix is still the owner's to wipe"
        );
        let wiped = owner.watch_wipe();
        drop(owner);
        assert_eq!(wiped.try_recv(), Ok(true));
    }

    #[test]
    fn moving_storage_zeroes_a_removed_terminator_before_the_move() {
        let mut owner = SecretBytes::try_with_limit(4).unwrap();
        owner.append(b"ok\n").unwrap();
        owner.truncate(2);
        owner.clear_unused();
        assert_eq!(owner.initialized_bytes(), b"ok\0\0");
        assert_eq!(owner.into_vec(), b"ok");
    }

    #[test]
    fn reading_stops_at_the_limit_and_never_reallocates() {
        let mut owner = SecretBytes::try_with_limit(3).unwrap();
        let reserved = owner.initialized_bytes().as_ptr();
        owner.read_from(&b"abcdef"[..]).unwrap();
        assert_eq!(owner.as_bytes(), b"abc");
        assert!(owner.is_full());
        assert_eq!(owner.initialized_bytes().as_ptr(), reserved, "no growth");
    }

    #[test]
    fn a_short_source_is_not_full_and_an_eintr_is_retried() {
        struct InterruptThenEnd(u8);
        impl Read for InterruptThenEnd {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(io::Error::from(io::ErrorKind::Interrupted)),
                    2 => {
                        buf[0] = b'Z';
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }
        let mut owner = SecretBytes::try_with_limit(4).unwrap();
        owner.read_from(InterruptThenEnd(0)).unwrap();
        assert_eq!(owner.as_bytes(), b"Z");
        assert!(!owner.is_full());
    }

    #[test]
    fn append_refuses_past_the_reservation_without_writing() {
        let mut owner = SecretBytes::try_with_limit(2).unwrap();
        owner.append(b"AB").unwrap();
        assert!(owner.append(b"C").is_err());
        assert_eq!(owner.as_bytes(), b"AB");
        assert_eq!(owner.initialized_bytes(), b"AB");
    }

    #[test]
    fn an_invalid_limit_is_rejected_before_any_allocation() {
        for cap in [u64::MAX, isize::MAX as u64, (isize::MAX as u64) + 1] {
            let error = checked_read_limit(cap).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{cap}");
        }
        assert_eq!(checked_read_limit(0).unwrap(), 1);
        assert_eq!(checked_read_limit(7).unwrap(), 8);
        assert_eq!(
            SecretBytes::try_with_limit(usize::MAX).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn a_failed_fill_reports_its_error_and_a_full_fill_sets_the_length() {
        let error = SecretBytes::try_build_exact(4, |dst| {
            dst[..2].copy_from_slice(b"AB");
            anyhow::bail!("injected fill fault")
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "injected fill fault");

        // The successful path sets the logical length from the fill.
        let owner = SecretBytes::try_build_exact(4, |dst| {
            dst.copy_from_slice(b"ABCD");
            Ok(())
        })
        .unwrap();
        assert_eq!(owner.as_bytes(), b"ABCD");
    }

    #[test]
    fn debug_never_prints_the_bytes() {
        let owner = SecretBytes::try_copy(b"CANARY-809").unwrap();
        let printed = format!("{owner:?}");
        assert_eq!(printed, "SecretBytes(<redacted>)");
        assert!(!printed.contains("CANARY"));
    }

    #[test]
    fn adopted_string_bytes_are_the_same_allocation() {
        let text = String::from("ADOPTED");
        let pointer = text.as_ptr();
        let owner = SecretBytes::from_string(text);
        assert_eq!(owner.as_bytes(), b"ADOPTED");
        assert_eq!(owner.as_bytes().as_ptr(), pointer, "no copy, no resize");
        assert_eq!(owner.initialized_bytes().len(), 7);
    }

    #[test]
    #[should_panic(expected = "nothing allocated to observe")]
    fn arming_an_empty_owner_panics_instead_of_reporting_a_wipe() {
        let mut owner = SecretBytes::default();
        let _ = owner.watch_wipe();
    }
}
