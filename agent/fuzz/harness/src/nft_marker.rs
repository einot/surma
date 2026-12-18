//! The `nft_marker` target: `Marker::parse` and `Marker::encode` against a
//! recogniser written from the rules of the spec (docs/linux-agent-security-spec.md
//! §25 "Comments, log prefixes and the marker", §42 Table marker; ADR 0002
//! section 4 and revision R5).

use surma_ipc::ruleset::Mode;
use surma_nft::Marker;

use crate::hex::to_hex;
use crate::spec::check_tables;

/// The longest marker.
const MAX_LEN: usize = 112;

/// A decimal number: non-empty, no leading `0` unless exactly `0`, and a
/// value that fits in a u64, checked without overflow.
fn number(t: &[u8]) -> Option<(u64, &[u8])> {
    let n = t.iter().take_while(|b| b.is_ascii_digit()).count();
    let (digits, rest) = t.split_at(n);
    if digits.is_empty() || (digits.len() > 1 && digits.first() == Some(&b'0')) {
        return None;
    }
    let mut value = 0u64;
    for d in digits {
        value = value
            .checked_mul(10)?
            .checked_add(u64::from(d.checked_sub(b'0')?))?;
    }
    Some((value, rest))
}

fn lower_hex(d: u8) -> Option<u8> {
    match d {
        b'0'..=b'9' => d.checked_sub(b'0'),
        b'a'..=b'f' => d.checked_sub(b'a')?.checked_add(10),
        _ => None,
    }
}

/// The marker the rules describe, if `t` is one.
fn recognise(t: &[u8]) -> Option<Marker> {
    if t.len() > MAX_LEN || !t.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return None;
    }
    let rest = t.strip_prefix(b"surma1 g=")?;
    let (generation, rest) = number(rest)?;
    let rest = rest.strip_prefix(b" s=")?;
    let (schema, rest) = number(rest)?;
    let schema = u16::try_from(schema).ok().filter(|s| *s >= 1)?;
    let rest = rest.strip_prefix(b" m=")?;
    let (mode, rest) = match rest.split_first()? {
        (b'e', r) => (Mode::Enforce, r),
        (b'a', r) => (Mode::Audit, r),
        _ => return None,
    };
    let rest = rest.strip_prefix(b" f=")?;
    let (failsafe, rest) = match rest.split_first()? {
        (b'0', r) => (false, r),
        (b'1', r) => (true, r),
        _ => return None,
    };
    let rest = rest.strip_prefix(b" d=")?;
    if rest.len() < 64 {
        return None;
    }
    let (hex, tail) = rest.split_at(64);
    let mut digest = [0u8; 32];
    for (out, pair) in digest.iter_mut().zip(hex.chunks_exact(2)) {
        let (Some(&high), Some(&low)) = (pair.first(), pair.get(1)) else {
            return None;
        };
        let high = lower_hex(high)?;
        let low = lower_hex(low)?;
        *out = high.checked_mul(16)?.checked_add(low)?;
    }
    // The current schema takes nothing after the digest; another schema may
    // append fields, each after a space.
    if !tail.is_empty() && (schema == 1 || !tail.starts_with(b" ")) {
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

/// What `Marker::parse` gives, for the seed check.
pub(crate) fn observe(data: &[u8]) -> Option<Marker> {
    Marker::parse(data)
}

/// `nft_marker`: `parse` returns `Some` exactly when the rules match, with
/// equal fields; `encode` writes the marker's text.
pub fn nft_marker(data: &[u8]) {
    check_tables();
    let got = Marker::parse(data);
    let want = recognise(data);
    oracle!(
        got == want,
        "Marker::parse gave {got:?}, the rules say {want:?}: {}",
        to_hex(data)
    );
    let Some(m) = got else { return };
    let text = m.encode();
    let text = text.as_str();
    oracle!(
        text.len() <= MAX_LEN,
        "an encoded marker of {} bytes: {}",
        text.len(),
        to_hex(data)
    );
    let mode = match m.mode {
        Mode::Enforce => 'e',
        Mode::Audit => 'a',
    };
    let expected = format!(
        "surma1 g={} s={} m={mode} f={} d={}",
        m.generation,
        m.schema,
        u8::from(m.failsafe),
        to_hex(&m.digest)
    );
    oracle!(
        text == expected,
        "Marker::encode wrote {}, the rules say {}: {}",
        to_hex(text.as_bytes()),
        to_hex(expected.as_bytes()),
        to_hex(data)
    );
}
