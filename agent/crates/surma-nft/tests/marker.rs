//! The table marker's text (spec §25 "Comments, log prefixes and the marker",
//! §42 Table marker; ADR 0002 section 4).

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use surma_ipc::ruleset::Mode;
use surma_nft::Marker;

const REFERENCE: &str = "surma1 g=42 s=1 m=e f=0 \
     d=6a12cb3bd8343d9a759983969b3971a44ba03006fbcc0307600c82e47bca542f";

fn reference_marker() -> Marker {
    Marker {
        generation: 42,
        schema: 1,
        mode: Mode::Enforce,
        failsafe: false,
        digest: vector_digest("reference"),
    }
}

fn digest_hex() -> String {
    hex_of(&vector_digest("reference"))
}

/// A text made of the given fields after `surma1`, one space apart.
fn text(fields: &[&str]) -> String {
    format!("surma1 {}", fields.join(" "))
}

fn assert_unreadable(t: &str) {
    assert_eq!(Marker::parse(t.as_bytes()), None, "accepted {t:?}");
}

#[test]
fn the_reference_example_encodes_and_parses() {
    assert_eq!(reference_marker().encode().as_str(), REFERENCE);
    assert_eq!(
        Marker::parse(REFERENCE.as_bytes()),
        Some(reference_marker())
    );
}

#[test]
fn zero_generation_audit_and_failsafe() {
    let m = Marker {
        generation: 0,
        schema: 1,
        mode: Mode::Audit,
        failsafe: true,
        digest: [0; 32],
    };
    let want = format!("surma1 g=0 s=1 m=a f=1 d={}", "0".repeat(64));
    assert_eq!(m.encode().as_str(), want);
    assert_eq!(Marker::parse(want.as_bytes()), Some(m));
}

/// The longest marker is 112 characters.
#[test]
fn the_largest_values_give_112_characters() {
    let m = Marker {
        generation: u64::MAX,
        schema: u16::MAX,
        mode: Mode::Enforce,
        failsafe: true,
        digest: [0xff; 32],
    };
    let encoded = m.encode();
    let s = encoded.as_str();
    assert_eq!(
        s,
        format!(
            "surma1 g=18446744073709551615 s=65535 m=e f=1 d={}",
            "f".repeat(64)
        )
    );
    assert_eq!(s.len(), 112);
    assert_eq!(Marker::parse(s.as_bytes()), Some(m));
}

#[test]
fn every_encoding_parses_back_to_itself() {
    for generation in [0, 1, 9, 10, 100, u64::from(u32::MAX), u64::MAX] {
        for schema in [1, 2, 10, u16::MAX] {
            for mode in [Mode::Enforce, Mode::Audit] {
                for failsafe in [false, true] {
                    let mut digest = [0x0f; 32];
                    digest[0] = 0xa0;
                    let m = Marker {
                        generation,
                        schema,
                        mode,
                        failsafe,
                        digest,
                    };
                    let e = m.encode();
                    assert_eq!(Marker::parse(e.as_str().as_bytes()), Some(m));
                }
            }
        }
    }
}

#[test]
fn leading_zeros_signs_and_zero_schema_are_unreadable() {
    let d = format!("d={}", digest_hex());
    for g in ["g=042", "g=00", "g=+42", "g=-1", "g=", "g=4 2", "g=0x2a"] {
        assert_unreadable(&text(&[g, "s=1", "m=e", "f=0", &d]));
    }
    for s in ["s=01", "s=0", "s=00", "s=+1", "s=", "s=65536"] {
        assert_unreadable(&text(&["g=42", s, "m=e", "f=0", &d]));
    }
}

#[test]
fn a_generation_above_u64_is_unreadable() {
    let d = format!("d={}", digest_hex());
    for g in ["g=18446744073709551616", "g=99999999999999999999"] {
        assert_unreadable(&text(&[g, "s=1", "m=e", "f=0", &d]));
    }
}

#[test]
fn mode_and_failsafe_take_only_their_letters_and_digits() {
    let d = format!("d={}", digest_hex());
    for m in ["m=x", "m=E", "m=A", "m=", "m=ea", "m=1"] {
        assert_unreadable(&text(&["g=42", "s=1", m, "f=0", &d]));
    }
    for f in ["f=2", "f=", "f=00", "f=01", "f=true"] {
        assert_unreadable(&text(&["g=42", "s=1", "m=e", f, &d]));
    }
}

#[test]
fn the_digest_is_exactly_64_lowercase_hex_digits() {
    let good = digest_hex();
    let upper = good.to_uppercase();
    let short = good[..63].to_string();
    let long = format!("{good}0");
    let not_hex = format!("{}g", &good[..63]);
    for d in [upper, short, long, not_hex, String::new()] {
        assert_unreadable(&text(&["g=42", "s=1", "m=e", "f=0", &format!("d={d}")]));
    }
}

#[test]
fn fields_are_separated_by_one_space_in_order_and_none_is_missing() {
    let d = format!("d={}", digest_hex());
    let d = d.as_str();
    let (g, s, m, f) = ("g=42", "s=1", "m=e", "f=0");
    for fields in [
        // Missing.
        vec![s, m, f, d],
        vec![g, m, f, d],
        vec![g, s, f, d],
        vec![g, s, m, d],
        vec![g, s, m, f],
        // Reordered.
        vec![s, g, m, f, d],
        vec![g, s, f, m, d],
        vec![g, s, m, d, f],
        // Extra, repeated.
        vec![g, s, m, f, d, "x=1"],
        vec![g, s, m, f, d, d],
        vec![g, g, s, m, f, d],
        // A doubled space.
        vec![g, "", s, m, f, d],
        vec!["", g, s, m, f, d],
    ] {
        assert_unreadable(&text(&fields));
    }
}

#[test]
fn nothing_may_surround_a_current_schema_marker() {
    for t in [
        format!("{REFERENCE} "),
        format!("{REFERENCE}\n"),
        format!("{REFERENCE}\0"),
        format!("{REFERENCE}x"),
        format!(" {REFERENCE}"),
        REFERENCE.replacen(' ', "\t", 1),
        String::new(),
        "surma1".to_string(),
    ] {
        assert_unreadable(&t);
    }
}

#[test]
fn another_encoding_name_is_unreadable() {
    assert_unreadable(&REFERENCE.replacen("surma1", "surma2", 1));
    assert_unreadable(&REFERENCE.replacen("surma1", "SURMA1", 1));
    assert_unreadable(&REFERENCE.replacen("surma1 ", "", 1));
}

#[test]
fn invalid_utf8_is_unreadable() {
    let mut appended = REFERENCE.as_bytes().to_vec();
    appended.push(0xff);
    assert_eq!(Marker::parse(&appended), None);

    let mut inside = REFERENCE.as_bytes().to_vec();
    inside[9] = 0xc3;
    assert_eq!(Marker::parse(&inside), None);

    assert_eq!(Marker::parse(&[0xff, 0xfe, 0x00]), None);
}

/// Spec §42: a later schema may add fields after the ones every schema has.
#[test]
fn another_schema_may_append_fields() {
    let base = format!("surma1 g=42 s=2 m=e f=0 d={}", digest_hex());
    let want = Marker {
        schema: 2,
        ..reference_marker()
    };
    for t in [
        base.clone(),
        format!("{base} x=1"),
        format!("{base} x=1 y=anything at all"),
        format!("{base} "),
    ] {
        assert_eq!(Marker::parse(t.as_bytes()), Some(want), "{t:?}");
    }
}

/// Spec §25: every marker byte is printable ASCII, appended fields included.
#[test]
fn a_later_schema_field_with_a_byte_outside_printable_ascii_is_unreadable() {
    let base = format!("surma1 g=42 s=2 m=e f=0 d={}", digest_hex());
    let appendages: [&[u8]; 4] = [b" x=\t1", b" x=\x7f", b" x=\xff", " é".as_bytes()];
    for appendage in appendages {
        let mut t = base.as_bytes().to_vec();
        t.extend_from_slice(appendage);
        assert_eq!(Marker::parse(&t), None, "accepted {appendage:?}");
    }
}

/// Spec §25, ADR 0002 revision R5: the 112-byte limit binds reading, in every
/// schema.
#[test]
fn a_marker_longer_than_112_bytes_is_unreadable() {
    let base = format!("surma1 g=42 s=2 m=e f=0 d={}", digest_hex());
    let want = Marker {
        schema: 2,
        ..reference_marker()
    };
    let at_limit = format!("{base} x={}", "a".repeat(112 - base.len() - 3));
    assert_eq!(at_limit.len(), 112);
    assert_eq!(Marker::parse(at_limit.as_bytes()), Some(want));

    let over = format!("{at_limit}a");
    assert_eq!(over.len(), 113);
    assert_unreadable(&over);
    assert_unreadable(&format!("{base} x={}", "a".repeat(1000)));
}

/// What follows the digest starts with a space, or the marker is unreadable.
#[test]
fn another_schema_appends_only_after_a_space() {
    let base = format!("surma1 g=42 s=2 m=e f=0 d={}", digest_hex());
    for t in [
        format!("{base}x"),
        format!("{base}0"),
        format!("{base}\t"),
        format!("{base},x=1"),
    ] {
        assert_unreadable(&t);
    }
}
