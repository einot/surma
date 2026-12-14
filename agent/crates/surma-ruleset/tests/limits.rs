//! The `MAX_ICMP_TYPES` limit of spec §20 ("Limits", "Validation"): the sum,
//! over all `RuleRecord`s, of the number of types set in `icmp_types`, where a
//! record counts only if it has two or more types. The first record that
//! brings the sum above the limit is rejected with `limit_exceeded`, as the
//! last check of that record.
//!
//! Rulesets are built from the bytes of vector `minimal` by replacing its rule
//! records, so the layout asserted here is the one of §20 (a `RuleRecord` is
//! 122 bytes: `layer` at 36, `protocol` at 39, `src` at 40, `dst` at 61, the
//! port ranges at 82 and 86, `icmp_types` at 90).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use surma_ruleset::{
    DEFAULT_LIMITS, HEADER_SIZE, Limits, RULE_RECORD_SIZE, SET_DECL_SIZE, SET_ELEMENT_SIZE,
    Validator, decode,
};

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/ruleset/vectors.txt"
));

const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const LOG_DROP: u8 = 4;
const FULL: [u8; 32] = [0xff; 32];

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn minimal() -> Vec<u8> {
    let mut lines = VECTORS.lines();
    while let Some(l) = lines.next() {
        if l == "vector minimal" {
            let r = lines.next().unwrap();
            return hex(r.strip_prefix("ruleset ").unwrap());
        }
    }
    panic!("no vector minimal");
}

/// The bytes of `bitmap` for the given types: type `t` is bit `t % 8`, least
/// significant first, of byte `t / 8`.
fn types(list: &[u8]) -> [u8; 32] {
    let mut b = [0u8; 32];
    for &t in list {
        b[usize::from(t / 8)] |= 1 << (t % 8);
    }
    b
}

/// An ICMP ACCEPT record with index `i`, both matches ANY and any port.
fn rule(i: u32, protocol: u8, bitmap: [u8; 32]) -> Vec<u8> {
    let m = minimal();
    let mut r = m[m.len() - RULE_RECORD_SIZE..].to_vec();
    r[0..4].copy_from_slice(&i.to_le_bytes());
    r[39] = protocol;
    r[40..82].fill(0);
    r[82..86].copy_from_slice(&[0, 0, 0xff, 0xff]);
    r[86..90].copy_from_slice(&[0, 0, 0xff, 0xff]);
    r[90..122].copy_from_slice(&bitmap);
    r
}

/// `minimal` with its rule replaced by `rules`.
fn ruleset(rules: &[Vec<u8>]) -> Vec<u8> {
    let m = minimal();
    let mut b = m[..HEADER_SIZE + SET_DECL_SIZE + SET_ELEMENT_SIZE].to_vec();
    b[42..46].copy_from_slice(&u32::try_from(rules.len()).unwrap().to_le_bytes());
    for r in rules {
        b.extend_from_slice(r);
    }
    b
}

fn lists(l: &[[u8; 32]]) -> Vec<u8> {
    let rules: Vec<Vec<u8>> = l
        .iter()
        .enumerate()
        .map(|(i, b)| rule(u32::try_from(i).unwrap(), ICMP, *b))
        .collect();
    ruleset(&rules)
}

fn limit(n: u32) -> Limits {
    Limits {
        max_icmp_types: n,
        ..DEFAULT_LIMITS
    }
}

fn code(b: &[u8], lim: Limits) -> String {
    match decode(b, lim) {
        Ok(_) => "ok".to_string(),
        Err(e) => e.code.as_str().to_string(),
    }
}

#[test]
fn default_limits_are_the_values_of_the_spec() {
    assert_eq!(DEFAULT_LIMITS.max_sets, 1024);
    assert_eq!(DEFAULT_LIMITS.max_set_elements, 16384);
    assert_eq!(DEFAULT_LIMITS.max_rules, 4096);
    assert_eq!(DEFAULT_LIMITS.max_icmp_types, 4096);
}

#[test]
fn at_the_limit_is_accepted_and_one_over_is_rejected() {
    let b = lists(&[types(&[1, 2, 3]), types(&[4, 5, 6])]);
    assert_eq!(code(&b, limit(6)), "ok");
    assert_eq!(code(&b, limit(5)), "limit_exceeded");
}

#[test]
fn a_repeated_list_counts_each_time() {
    let b = lists(&[types(&[1, 2, 3]), types(&[1, 2, 3])]);
    assert_eq!(code(&b, limit(6)), "ok");
    assert_eq!(code(&b, limit(5)), "limit_exceeded");
}

#[test]
fn log_drop_counts_once() {
    let mut r = rule(0, ICMP, types(&[1, 2, 3]));
    r[38] = LOG_DROP;
    let b = ruleset(&[r]);
    assert_eq!(code(&b, limit(3)), "ok");
    assert_eq!(code(&b, limit(2)), "limit_exceeded");
}

#[test]
fn one_type_and_no_type_count_nothing_also_with_limit_zero() {
    let b = ruleset(&[
        rule(0, ICMP, types(&[8])),
        rule(1, ICMP, [0; 32]),
        rule(2, ICMPV6, types(&[128])),
        rule(3, ICMP, types(&[255])),
        rule(4, ICMP, types(&[0])),
    ]);
    assert_eq!(code(&b, limit(0)), "ok");
    assert_eq!(code(&b, limit(1)), "ok");

    let two = lists(&[types(&[8, 9])]);
    assert_eq!(code(&two, limit(0)), "limit_exceeded");
    assert_eq!(code(&two, limit(1)), "limit_exceeded");
    assert_eq!(code(&two, limit(2)), "ok");
}

#[test]
fn the_first_record_over_the_limit_wins_over_a_later_invalid_record() {
    let l = types(&[1, 2, 3]);
    let mut third = rule(2, ICMP, l);
    third[36] = 0; // bad_layer
    let b = ruleset(&[rule(0, ICMP, l), rule(1, ICMP, l), third]);
    assert_eq!(code(&b, limit(5)), "limit_exceeded");
    assert_eq!(code(&b, limit(100)), "bad_layer");
}

#[test]
fn bad_icmp_types_is_checked_before_the_limit() {
    // The minimal rule is TCP: a type list on it is bad_icmp_types, even when
    // the list would also exceed the limit.
    let m = minimal();
    let mut b = m.clone();
    let off = m.len() - RULE_RECORD_SIZE + 90;
    b[off..off + 32].copy_from_slice(&types(&[1, 2, 3]));
    for n in [0, 2, 100] {
        assert_eq!(code(&b, limit(n)), "bad_icmp_types", "limit {n}");
    }
}

#[test]
fn the_default_limit_is_4096_types() {
    let sixteen = vec![FULL; 16];
    assert_eq!(code(&lists(&sixteen), DEFAULT_LIMITS), "ok");
    let mut over = sixteen;
    over.push(types(&[1, 2]));
    assert_eq!(code(&lists(&over), DEFAULT_LIMITS), "limit_exceeded");
}

#[test]
fn the_streaming_validator_rejects_the_record_that_passes_the_limit() {
    let l = types(&[1, 2, 3]);
    let b = lists(&[l, l, l]);
    let mut val = Validator::new(limit(6));
    val.header(b[..HEADER_SIZE].try_into().unwrap()).unwrap();
    let mut off = HEADER_SIZE;
    val.set_decl(b[off..off + SET_DECL_SIZE].try_into().unwrap())
        .unwrap();
    off += SET_DECL_SIZE;
    val.element(b[off..off + SET_ELEMENT_SIZE].try_into().unwrap())
        .unwrap();
    off += SET_ELEMENT_SIZE;
    for i in 0..2 {
        let s = off + i * RULE_RECORD_SIZE;
        val.rule(b[s..s + RULE_RECORD_SIZE].try_into().unwrap())
            .unwrap();
    }
    let s = off + 2 * RULE_RECORD_SIZE;
    let e = val
        .rule(b[s..s + RULE_RECORD_SIZE].try_into().unwrap())
        .unwrap_err();
    assert_eq!(e.code.as_str(), "limit_exceeded");
}
