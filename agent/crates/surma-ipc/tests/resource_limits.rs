//! The maximum ruleset size of spec §44 ("Resource tests": maximum ruleset
//! size at MAX_SETS, MAX_SET_ELEMENTS, MAX_RULES), with the limits of §20
//! ("Limits": 1024 sets, 65536 elements, 4096 rules), the buffers of §18
//! ("Allocation"), the order of checks of §19 and the staging order of §23.
//!
//! A valid ruleset at exactly the limits is built from the records of
//! `minimal` and staged over IPC. It cannot be signed here (ADR 0001
//! assumption 43: the test has no signing dependency), so SYNC_COMMIT with an
//! all-zero signature must answer `bad_signature` (§17 number 29): that shows
//! that every record was accepted, that the count and generation checks
//! passed, and that the digest over the whole encoding was reached. The same
//! is done before and after a commit of `minimal`, which swaps the two record
//! buffers (§18), so that both are exercised at full capacity.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use surma_ipc::{State, StatusCode};

const SETS: usize = 1024;
const ELEMENTS_PER_SET: usize = 64;
const ELEMENTS: usize = SETS * ELEMENTS_PER_SET;
const RULES: usize = 4096;

/// A RulesetHeader (§19) based on `minimal`'s, with the generation and the
/// three counts replaced.
fn header(generation: u64, sets: usize, elements: usize, rules: usize) -> Vec<u8> {
    let mut h = min_hdr().to_vec();
    h[26..34].copy_from_slice(&generation.to_le_bytes());
    h[36..38].copy_from_slice(&u16::try_from(sets).unwrap().to_le_bytes());
    h[38..42].copy_from_slice(&u32::try_from(elements).unwrap().to_le_bytes());
    h[42..46].copy_from_slice(&u32::try_from(rules).unwrap().to_le_bytes());
    h
}

/// SetDecl `i` (§20): set_id `i`, IPv4, name `s0000`, `s0001`, ...
fn set_decl(i: usize) -> Vec<u8> {
    let mut s = min_set().to_vec();
    s[0..2].copy_from_slice(&u16::try_from(i).unwrap().to_le_bytes());
    s[3..35].fill(0);
    let name = format!("s{i:04}");
    s[3..3 + name.len()].copy_from_slice(name.as_bytes());
    s
}

/// SetElement `j` of set `set`: the IPv4 prefix 10.<set high>.<set low>.<j>/32,
/// so that the elements of a set ascend strictly and never overlap.
fn set_element(set: usize, j: usize) -> Vec<u8> {
    let id = u16::try_from(set).unwrap();
    let [hi, lo] = id.to_be_bytes();
    let mut e = min_elem().to_vec();
    e[0..2].copy_from_slice(&id.to_le_bytes());
    e[3] = 32;
    e[4..8].copy_from_slice(&[10, hi, lo, u8::try_from(j).unwrap()]);
    e
}

/// RuleRecord `i`: `minimal`'s rule with its index and its source set
/// replaced; every rule is in layer PLATFORM, so the layer order holds.
fn rule(i: usize) -> Vec<u8> {
    let mut r = min_rule().to_vec();
    r[0..4].copy_from_slice(&u32::try_from(i).unwrap().to_le_bytes());
    r[41..43].copy_from_slice(&u16::try_from(i % SETS).unwrap().to_le_bytes());
    r
}

/// The canonical encoding (§19) of a valid ruleset at exactly the limits.
fn max_ruleset(generation: u64) -> Vec<u8> {
    let mut b = header(generation, SETS, ELEMENTS, RULES);
    b.reserve(35 * SETS + 20 * ELEMENTS + 122 * RULES);
    for i in 0..SETS {
        b.extend_from_slice(&set_decl(i));
    }
    for set in 0..SETS {
        for j in 0..ELEMENTS_PER_SET {
            b.extend_from_slice(&set_element(set, j));
        }
    }
    for i in 0..RULES {
        b.extend_from_slice(&rule(i));
    }
    b
}

/// The same ruleset with another generation.
fn with_generation(bytes: &[u8], generation: u64) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[26..34].copy_from_slice(&generation.to_le_bytes());
    b
}

/// SYNC_BEGIN and every record; each response must be OK.
fn stage_in_full(rig: &mut Rig, bytes: &[u8], label: &str) {
    if let Err(r) = rig.stage_records(bytes) {
        panic!("{label}: staging stopped at {r:?}");
    }
    assert_eq!(rig.m.state(), State::Staging, "{label}");
}

/// SYNC_COMMIT with an all-zero signature: REJECTED bad_signature (29), IDLE.
fn commit_is_bad_signature(rig: &mut Rig, label: &str) {
    let r = rig.commit(&[0u8; 64]);
    let id = rig.id;
    r.expect_rejected(OP_SYNC_COMMIT, id, REJ_BAD_SIGNATURE);
    assert!(r.heartbeat, "{label}");
    assert_eq!(rig.m.state(), State::Idle, "{label}");
    assert_eq!(rig.m.last_request_id(), id, "{label}");
}

/// Headers announcing one more set, element or rule than the limits are
/// REJECTED limit_exceeded (7) at SYNC_BEGIN, whatever else the rig holds.
fn over_the_limits_is_limit_exceeded(rig: &mut Rig) {
    for (label, h) in [
        ("1025 sets", header(43, SETS + 1, ELEMENTS, RULES)),
        ("65537 elements", header(43, SETS, ELEMENTS + 1, RULES)),
        ("4097 rules", header(43, SETS, ELEMENTS, RULES + 1)),
    ] {
        let commits = rig.b.commits.len();
        let r = rig.begin(&h);
        let id = rig.id;
        assert_eq!(r.status, StatusCode::Rejected, "{label}");
        assert_eq!(r.reason(), REJ_LIMIT_EXCEEDED, "{label}");
        r.expect_rejected(OP_SYNC_BEGIN, id, REJ_LIMIT_EXCEEDED);
        assert!(r.heartbeat, "{label}");
        assert_eq!(rig.m.state(), State::Idle, "{label}");
        assert_eq!(rig.m.last_request_id(), id, "{label}");
        assert_eq!(rig.b.commits.len(), commits, "{label}");
    }
}

#[test]
fn the_maximum_ruleset_is_built_with_the_limits_as_counts() {
    let bytes = max_ruleset(1);
    assert_eq!(counts(&bytes), (1024, 65536, 4096));
    assert_eq!(bytes.len(), 46 + 35 * 1024 + 20 * 65536 + 122 * 4096);
    let recs = records(&bytes);
    assert_eq!(recs.sets.len(), 1024);
    assert_eq!(recs.elements.len(), 65536);
    assert_eq!(recs.rules.len(), 4096);
    assert_eq!(&bytes[10..26], &HOST_ID);
}

#[test]
fn a_ruleset_at_the_limits_stages_in_both_buffers_and_fails_only_at_the_signature() {
    let max_1 = max_ruleset(1);
    let max_43 = with_generation(&max_1, 43);
    let minimal = snap_of_vector(vector("minimal"));
    let mut rig = Rig::idle();

    // 1. Generation 1, table absent, nothing committed: every record is OK
    // and only the signature fails.
    stage_in_full(&mut rig, &max_1, "first staging");
    commit_is_bad_signature(&mut rig, "first commit");
    assert!(rig.m.committed().is_none());
    assert!(rig.b.commits.is_empty());

    // 2. `minimal` (generation 42) commits; the buffers swap roles.
    let r = rig.full(min_bytes(), min_sig());
    assert!(r.is_ok(), "commit of minimal: {r:?}");
    assert_eq!(rig.b.commits.len(), 1);
    assert_eq!(rig.committed_snap().as_ref(), Some(&minimal));

    // 3. Generation 43 passes the generation rule after `minimal`. Every
    // record is OK once more, and a record past the announced count is
    // unexpected_record (30) and discards the staged ruleset.
    stage_in_full(&mut rig, &max_43, "second staging");
    let mut extra = min_rule().to_vec();
    extra[0..4].copy_from_slice(&4096u32.to_le_bytes());
    let r = rig.op(OP_SYNC_RULE, &extra);
    let id = rig.id;
    r.expect_rejected(OP_SYNC_RULE, id, REJ_UNEXPECTED_RECORD);
    assert!(r.heartbeat);
    assert_eq!(rig.m.state(), State::Idle);

    stage_in_full(&mut rig, &max_43, "third staging");
    commit_is_bad_signature(&mut rig, "second commit");
    assert_eq!(rig.committed_snap().as_ref(), Some(&minimal));
    assert_eq!(rig.b.commits.len(), 1, "only minimal was ever applied");

    // 4. One over each limit is refused at SYNC_BEGIN.
    over_the_limits_is_limit_exceeded(&mut rig);
    assert_eq!(rig.committed_snap().as_ref(), Some(&minimal));
}

#[test]
fn headers_one_over_each_limit_are_limit_exceeded_at_sync_begin() {
    let mut rig = Rig::idle();
    over_the_limits_is_limit_exceeded(&mut rig);
    assert!(rig.m.committed().is_none());
}
