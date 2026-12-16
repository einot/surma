//! Lowercase hex output and the `.hex` text format of the regression inputs.

use std::fmt::Write;

/// Lowercase hex of `b`. The only way input bytes appear in a message.
pub fn to_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes a string of an even number of hex digits.
pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Err("odd number of hex digits".to_string());
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for &[hi, lo] in b.as_chunks::<2>().0 {
        let (Some(h), Some(l)) = (nibble(hi), nibble(lo)) else {
            return Err("not a hex digit".to_string());
        };
        out.push(h << 4 | l);
    }
    Ok(out)
}

/// The `.hex` format: lines whose first non-blank character is `#` are
/// dropped, then all whitespace, and an even number of hex digits remains.
pub fn from_hex_text(text: &str) -> Result<Vec<u8>, String> {
    let mut digits = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with('#') {
            continue;
        }
        digits.extend(line.chars().filter(|c| !c.is_whitespace()));
    }
    from_hex(&digits)
}
