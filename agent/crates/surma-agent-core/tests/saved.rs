//! `SavedRuleset`: the saved file of ADR 0004 D4 `ruleset.bin` (spec §19 record
//! sizes, §20 header, §42 Reboots).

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
use surma_agent_core::{MAX_SAVED_RULESET, SavedRuleset};
use surma_ipc::Operation;

/// The file of a vector: the ruleset bytes, then its signature.
fn file_of(name: &str) -> Vec<u8> {
    let mut file = vector_bytes(name);
    file.extend_from_slice(&vector_signature(name));
    file
}

/// The messages a file must give, cut at the spec §19 sizes: the header (46
/// bytes), then sets (35), elements (20) and rules (122), then the signature
/// (64 bytes). The counts are those of the header, bytes 36 to 46.
fn expected(name: &str) -> Vec<(Operation, Vec<u8>)> {
    let b = vector_bytes(name);
    let n_sets = usize::from(u16::from_le_bytes([b[36], b[37]]));
    let n_elements = usize::try_from(u32::from_le_bytes([b[38], b[39], b[40], b[41]])).unwrap();
    let n_rules = usize::try_from(u32::from_le_bytes([b[42], b[43], b[44], b[45]])).unwrap();
    assert_eq!(b.len(), 46 + 35 * n_sets + 20 * n_elements + 122 * n_rules);

    let mut out = vec![(Operation::SyncBegin, b[..46].to_vec())];
    let mut at = 46;
    for (op, size, n) in [
        (Operation::SyncSet, 35, n_sets),
        (Operation::SyncElement, 20, n_elements),
        (Operation::SyncRule, 122, n_rules),
    ] {
        for _ in 0..n {
            out.push((op, b[at..at + size].to_vec()));
            at += size;
        }
    }
    out.push((Operation::SyncCommit, vector_signature(name)));
    out
}

fn generation_of(name: &str) -> u64 {
    let b = vector_bytes(name);
    u64::from_le_bytes(b[26..34].try_into().unwrap())
}

fn check(name: &str) {
    let file = file_of(name);
    let want = expected(name);
    let saved = SavedRuleset::new(file.clone()).expect("the file is accepted");

    assert_eq!(saved.generation(), generation_of(name));
    assert_eq!(saved.message_count(), want.len());
    let mut joined = Vec::new();
    for (i, (op, bytes)) in want.iter().enumerate() {
        let (got_op, got) = saved.message(i).expect("a message");
        assert_eq!(got_op, *op, "{name} message {i}");
        assert_eq!(got, bytes.as_slice(), "{name} message {i}");
        joined.extend_from_slice(got);
    }
    assert!(saved.message(want.len()).is_none());
    assert_eq!(joined, file, "the messages concatenate to the file");
}

#[test]
fn saved_minimal_splits_into_messages() {
    let file = file_of("minimal");
    let saved = SavedRuleset::new(file.clone()).expect("the file is accepted");
    assert_eq!(saved.generation(), 42);
    assert_eq!(saved.message_count(), 5);

    let sizes = [
        (Operation::SyncBegin, 46),
        (Operation::SyncSet, 35),
        (Operation::SyncElement, 20),
        (Operation::SyncRule, 122),
        (Operation::SyncCommit, 64),
    ];
    let mut joined = Vec::new();
    for (i, (op, size)) in sizes.into_iter().enumerate() {
        let (got_op, got) = saved.message(i).expect("a message");
        assert_eq!(got_op, op, "message {i}");
        assert_eq!(got.len(), size, "message {i}");
        joined.extend_from_slice(got);
    }
    assert_eq!(saved.message(4).unwrap().1, vector_signature("minimal"));
    assert!(saved.message(5).is_none());
    assert_eq!(joined, file);
    check("minimal");
}

#[test]
fn saved_reference_concatenates_back() {
    check("reference");
    let saved = SavedRuleset::new(file_of("reference")).unwrap();
    assert!(saved.message_count() > 5, "the reference ruleset is larger");
}

#[test]
fn saved_length_rule() {
    let file = file_of("minimal");

    let shorter = file[..file.len() - 1].to_vec();
    assert!(SavedRuleset::new(shorter).is_none(), "one byte shorter");

    let mut longer = file.clone();
    longer.push(0);
    assert!(SavedRuleset::new(longer).is_none(), "one byte longer");

    assert!(SavedRuleset::new(Vec::new()).is_none(), "no bytes");
    // One byte less than HEADER_SIZE + SIGNATURE_SIZE.
    assert!(
        SavedRuleset::new(file[..109].to_vec()).is_none(),
        "109 bytes"
    );
}

#[test]
fn saved_bad_header() {
    for name in ["zero_host_id", "unsupported_format", "unknown_feature"] {
        assert!(SavedRuleset::new(file_of(name)).is_none(), "{name}");
    }
}

#[test]
fn saved_limit_constant() {
    // 46 + 1024 * 35 + 16384 * 20 + 4096 * 122 + 64
    assert_eq!(MAX_SAVED_RULESET, 863_342);
}
