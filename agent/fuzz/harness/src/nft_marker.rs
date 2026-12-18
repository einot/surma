//! The `nft_marker` target: `Marker::parse` and `Marker::encode` against a
//! recogniser written from the rules of the spec (docs/linux-agent-security-spec.md
//! §25 "Comments, log prefixes and the marker", §42 Table marker; ADR 0002
//! section 4 and revision R5).

use surma_ipc::ruleset::Mode;
use surma_nft::Marker;

use crate::hex::to_hex;
use crate::nft_seeds::NftObserved;
use crate::spec::check_tables;

/// The longest marker.
const MAX_LEN: usize = 112;

/// Oracle for the marker grammar: spec §25 (Comments, log prefixes and the marker),
/// §42 (Table marker); ADR 0002 section 4 and revision R5 (112-byte limit binds reading).
fn recognise(t: &[u8]) -> Option<Marker> {
    if t.len() > 112 || t.iter().any(|b| !(0x20..=0x7E).contains(b)) {
        return None;
    }
    let rest = t.strip_prefix(b"surma1 g=")?;
    let (generation, rest) = decimal(rest)?;
    let rest = rest.strip_prefix(b" s=")?;
    let (schema, rest) = decimal(rest)?;
    let schema = u16::try_from(schema).ok().filter(|s| *s != 0)?;
    let rest = rest.strip_prefix(b" m=")?;
    let (m, rest) = rest.split_first()?;
    let mode = match m {
        b'e' => Mode::Enforce,
        b'a' => Mode::Audit,
        _ => return None,
    };
    let rest = rest.strip_prefix(b" f=")?;
    let (f, rest) = rest.split_first()?;
    let failsafe = match f {
        b'0' => false,
        b'1' => true,
        _ => return None,
    };
    let rest = rest.strip_prefix(b" d=")?;
    let (hex, tail) = rest.split_at_checked(64)?;
    let mut digest = [0u8; 32];
    for (out, pair) in digest.iter_mut().zip(hex.as_chunks::<2>().0) {
        *out = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    let tail_ok = if schema == 1 {
        tail.is_empty()
    } else {
        tail.is_empty() || tail.first() == Some(&b' ')
    };
    if !tail_ok {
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

/// A non-empty run of decimal digits without a leading zero (`0` alone is fine), at most
/// 2^64-1; returns the value and what follows the run.
fn decimal(t: &[u8]) -> Option<(u64, &[u8])> {
    let n = t.iter().take_while(|b| b.is_ascii_digit()).count();
    let (digits, rest) = t.split_at(n);
    if digits.is_empty() || (digits.len() > 1 && digits.first() == Some(&b'0')) {
        return None;
    }
    let mut v: u64 = 0;
    for d in digits {
        v = v.checked_mul(10)?.checked_add(u64::from(*d - b'0'))?;
    }
    Some((v, rest))
}

/// One lowercase hex digit.
fn nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// A marker (or none) for an oracle message: the digest is printed as hex.
fn describe(m: &Option<Marker>) -> String {
    let Some(m) = m else {
        return "none".to_owned();
    };
    let mode = match m.mode {
        Mode::Enforce => "enforce",
        Mode::Audit => "audit",
    };
    format!(
        "generation {} schema {} mode {mode} failsafe {} digest {}",
        m.generation,
        m.schema,
        m.failsafe,
        to_hex(&m.digest)
    )
}

/// The encode checks, for a marker that was read. Returns the text that
/// `Marker::encode` wrote.
fn check_encode(data: &[u8], m: &Marker) -> String {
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
    text.to_owned()
}

/// `nft_marker`: `parse` returns `Some` exactly when the rules match, with
/// equal fields; `encode` writes the marker's text. Returns what `parse`
/// gave and, for a marker that was read, the text `encode` wrote, for the
/// corpus tool's check of a seed.
pub fn nft_marker(data: &[u8]) -> NftObserved {
    check_tables();
    let got = Marker::parse(data);
    let want = recognise(data);
    oracle!(
        got == want,
        "Marker::parse gave {}, the rules say {}: {}",
        describe(&got),
        describe(&want),
        to_hex(data)
    );
    NftObserved::Marker(got.map(|m| {
        let text = check_encode(data, &m);
        (m, text)
    }))
}
