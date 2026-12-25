//! The entries of `/etc/surma/ruleset-keys/` and
//! `/etc/surma/identity/host-id` (docs/linux-agent-security-spec.md §9;
//! ADR 0004 D4; ADR 0005 D2, D8): their parsers, and [`host_id_from_random`]
//! and [`host_id_text`], with which `surma-host-id` makes the host ID and the
//! content of its file.

use surma_ipc::ruleset::PublicKey;

use crate::conf::parse_decimal;

/// The length of a key file without its optional LF: 64 lowercase
/// hexadecimal digits.
const KEY_FILE_LEN: usize = 64;
/// The length of the canonical UUID text, 8-4-4-4-12 digits with hyphens.
const HOST_ID_LEN: usize = 36;
/// The offsets of the hyphens in the UUID text.
const HYPHENS: [usize; 4] = [8, 13, 18, 23];
/// The digits of the UUID text by their value.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
/// The bits of a UUID that are random in version 4: all but the upper four of
/// byte 6 and the upper two of byte 8 (RFC 9562, section 5.4).
const UUID_RANDOM: u128 = 0xffff_ffff_ffff_0fff_3fff_ffff_ffff_ffff;
/// The other six bits: version 0100 and variant 10.
const UUID_VERSION_4: u128 = 0x0000_0000_0000_4000_8000_0000_0000_0000;

/// The key ID of an entry named `<id>.pub`, with *id* decimal 0-255 without
/// a leading zero (ADR 0004 D4). `b"7.pub"` gives `Some(7)`.
pub fn parse_key_name(name: &[u8]) -> Option<u8> {
    let id = name.strip_suffix(b".pub")?;
    u8::try_from(parse_decimal(id)?).ok()
}

/// A key file: exactly 64 lowercase hexadecimal digits, optionally followed
/// by one LF, that pass `PublicKey::from_bytes` (ADR 0004 D4).
pub fn parse_key_file(text: &[u8]) -> Option<PublicKey> {
    let digits = text.strip_suffix(b"\n").unwrap_or(text);
    if digits.len() != KEY_FILE_LEN {
        return None;
    }
    let mut key = [0u8; 32];
    decode_hex(digits.iter().copied(), &mut key)?;
    PublicKey::from_bytes(&key)
}

/// The host ID: the canonical lowercase UUID text, optionally followed by one
/// LF, its bytes in text order (ADR 0004 D4). `None` also for the all-zero
/// UUID.
pub fn parse_host_id(text: &[u8]) -> Option<[u8; 16]> {
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    if text.len() != HOST_ID_LEN {
        return None;
    }
    for (i, &b) in text.iter().enumerate() {
        if HYPHENS.contains(&i) != (b == b'-') {
            return None;
        }
    }
    let mut id = [0u8; 16];
    let digits = text.iter().copied().filter(|&b| b != b'-');
    decode_hex(digits, &mut id)?;
    (id != [0; 16]).then_some(id)
}

/// The version 4 UUID (RFC 9562, section 5.4) made of 16 random bytes: the
/// version and variant bits are set, the other 122 are kept (ADR 0005 D8). It
/// is never all zero.
pub fn host_id_from_random(random: [u8; 16]) -> [u8; 16] {
    let bits = u128::from_be_bytes(random);
    ((bits & UUID_RANDOM) | UUID_VERSION_4).to_be_bytes()
}

/// The content of `host-id`: the canonical lowercase UUID text and one LF
/// (ADR 0004 D4). `parse_host_id` reads it back.
pub fn host_id_text(id: &[u8; 16]) -> [u8; 37] {
    // The last byte keeps the LF.
    let mut text = [b'\n'; 37];
    let mut digits = id.iter().flat_map(|&byte| [byte >> 4, byte & 0x0f]);
    for (i, out) in text.iter_mut().enumerate().take(HOST_ID_LEN) {
        if HYPHENS.contains(&i) {
            *out = b'-';
            continue;
        }
        // 32 places for the 32 digits, each below 16: there always is one.
        let digit = digits.next().map(usize::from);
        if let Some(c) = digit.and_then(|digit| HEX_DIGITS.get(digit)) {
            *out = *c;
        }
    }
    text
}

/// Fills `out` from lowercase hexadecimal digits, two per byte. `None` if a
/// digit is not lowercase hexadecimal or there are too few.
fn decode_hex(mut digits: impl Iterator<Item = u8>, out: &mut [u8]) -> Option<()> {
    for byte in out {
        let high = hex_digit(digits.next()?)?;
        let low = hex_digit(digits.next()?)?;
        *byte = high.checked_mul(16)? | low;
    }
    Some(())
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => c.checked_sub(b'0'),
        b'a'..=b'f' => c.checked_sub(b'a')?.checked_add(10),
        _ => None,
    }
}
