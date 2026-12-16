//! Fixed-capacity text, so that building a comment, a log prefix or a marker
//! allocates nothing (docs/linux-agent-security-spec.md §18, §34).

use core::fmt;

/// Up to `N` bytes of UTF-8 text; `N` is at most 255. Unused bytes are zero,
/// so equal texts compare equal.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Text<const N: usize> {
    buf: [u8; N],
    len: u8,
}

impl<const N: usize> Text<N> {
    pub(crate) const EMPTY: Self = Text {
        buf: [0; N],
        len: 0,
    };

    /// The text `s`. One that does not fit gives an empty text; every
    /// caller's fits by construction.
    pub(crate) fn new(s: &str) -> Self {
        let mut text = Self::EMPTY;
        // Cannot fail for the lengths the callers pass.
        let _ = fmt::Write::write_str(&mut text, s);
        text
    }

    pub(crate) fn as_str(&self) -> &str {
        self.buf
            .get(..usize::from(self.len))
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or("")
    }
}

impl<const N: usize> fmt::Write for Text<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let start = usize::from(self.len);
        let end = start.checked_add(s.len()).ok_or(fmt::Error)?;
        let len = u8::try_from(end).map_err(|_| fmt::Error)?;
        self.buf
            .get_mut(start..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = len;
        Ok(())
    }
}

impl<const N: usize> fmt::Debug for Text<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}
