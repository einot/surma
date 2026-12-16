//! The table marker's text (docs/linux-agent-security-spec.md §25 "Comments,
//! log prefixes and the marker", §42 Table marker; ADR 0002 section 4 and
//! revision R5).

use core::fmt::Write as _;

use surma_ipc::ruleset::Mode;

use crate::HELPER_SCHEMA;
use crate::text::Text;

/// The longest marker (§25).
const MARKER_MAX: usize = 112;

/// What the marker records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Marker {
    pub generation: u64,
    pub schema: u16,
    pub mode: Mode,
    pub failsafe: bool,
    pub digest: [u8; 32],
}

/// An encoded marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MarkerText(Text<MARKER_MAX>);

impl MarkerText {
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl Marker {
    /// `surma1 g=<G> s=<S> m=<M> f=<F> d=<D>` (§25).
    pub fn encode(&self) -> MarkerText {
        let mut text = Text::EMPTY;
        let mode = match self.mode {
            Mode::Enforce => 'e',
            Mode::Audit => 'a',
        };
        // The longest marker is MARKER_MAX bytes, so no write can fail.
        let _ = write!(
            text,
            "surma1 g={} s={} m={mode} f={} d=",
            self.generation,
            self.schema,
            u8::from(self.failsafe),
        );
        for byte in self.digest {
            let _ = write!(text, "{byte:02x}");
        }
        MarkerText(text)
    }

    /// Reads a marker; `None` means unreadable. A marker of another schema may
    /// carry appended fields, one of the current schema may not. A text longer
    /// than 112 bytes is unreadable in every schema (ADR 0002 R5).
    pub fn parse(text: &[u8]) -> Option<Marker> {
        if text.len() > MARKER_MAX || !text.iter().all(|byte| (0x20..=0x7E).contains(byte)) {
            return None;
        }
        let rest = text.strip_prefix(b"surma1 g=")?;
        let (generation, rest) = decimal(rest)?;
        let rest = rest.strip_prefix(b" s=")?;
        let (schema, rest) = decimal(rest)?;
        let schema = u16::try_from(schema).ok().filter(|&s| s >= 1)?;
        let rest = rest.strip_prefix(b" m=")?;
        let (mode, rest) = match rest.split_first()? {
            (b'e', rest) => (Mode::Enforce, rest),
            (b'a', rest) => (Mode::Audit, rest),
            _ => return None,
        };
        let rest = rest.strip_prefix(b" f=")?;
        let (failsafe, rest) = match rest.split_first()? {
            (b'0', rest) => (false, rest),
            (b'1', rest) => (true, rest),
            _ => return None,
        };
        let rest = rest.strip_prefix(b" d=")?;
        let (hex, appended) = rest.split_at_checked(64)?;
        let mut digest = [0u8; 32];
        let (pairs, _) = hex.as_chunks::<2>();
        for (out, &[high, low]) in digest.iter_mut().zip(pairs) {
            *out = nibble(high)?.wrapping_mul(16).wrapping_add(nibble(low)?);
        }
        if !appended.is_empty() && (schema == HELPER_SCHEMA || !appended.starts_with(b" ")) {
            return None;
        }
        Some(Marker {
            generation,
            schema,
            mode,
            failsafe,
            digest,
        })
    }
}

/// A decimal number without sign or leading zeros, and what follows it.
fn decimal(text: &[u8]) -> Option<(u64, &[u8])> {
    let n = text.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let (digits, rest) = text.split_at_checked(n)?;
    if digits.is_empty() || (digits.len() > 1 && digits.first() == Some(&b'0')) {
        return None;
    }
    let value = digits.iter().try_fold(0u64, |value, &digit| {
        value
            .checked_mul(10)?
            .checked_add(u64::from(digit.wrapping_sub(b'0')))
    })?;
    Some((value, rest))
}

/// A lowercase hex digit.
fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(digit.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}
