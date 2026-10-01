//! The generation rule of spec §19 ("Order of checks", cases a-d of condition
//! 2, and the paragraphs after it) and the reload after a service restart
//! (§42 "Startup", "Generations"; ADR 0001, Amendment of 2026-09-30,
//! assumptions 22, 32-35, 38 and 39).
//!
//! The rule, for a ruleset with generation G and digest D:
//!
//! 1. this helper process has committed no ruleset, or G is greater than the
//!    generation of the ruleset it committed last; and
//! 2. one of: (a) the table is absent; (b) the table's schema is outdated and
//!    G >= the marker's generation; (c) the table is present with the current
//!    schema and G > the marker's generation; (d) the table is present with
//!    the current schema, nothing is committed, G equals the marker's
//!    generation and D equals the marker's digest.
//!
//! At SYNC_BEGIN, D is unknown and case d is evaluated without its digest
//! condition; at SYNC_COMMIT the whole rule is evaluated again, with D, after
//! the record count and before the key and the signature. Every refusal is
//! `bad_generation` (REJECTED 5).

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

/// `minimal`'s SYNC_BEGIN payload with the generation (bytes 26..34) replaced.
fn header_with_gen(g: u64) -> Vec<u8> {
    let mut h = min_hdr().to_vec();
    h[26..34].copy_from_slice(&g.to_le_bytes());
    h
}

/// Sends SYNC_BEGIN with generation `g`. `None` if accepted (the staging is
/// then aborted so that the rig is IDLE again), `Some(n)` if REJECTED `n`.
fn begin_outcome(rig: &mut Rig, g: u64) -> Option<u8> {
    let r = rig.begin(&header_with_gen(g));
    if r.is_ok() {
        assert_eq!(rig.m.state(), State::Staging);
        let a = rig.op(OP_SYNC_ABORT, &[]);
        assert!(a.is_ok());
        assert_eq!(rig.m.state(), State::Idle);
        None
    } else {
        assert_eq!(r.status, StatusCode::Rejected, "generation {g}: {r:?}");
        assert_eq!(rig.m.state(), State::Idle);
        Some(r.reason())
    }
}

const ACCEPT: Option<u8> = None;
const REFUSE: Option<u8> = Some(REJ_BAD_GENERATION);

fn garbage_digest() -> [u8; 32] {
    [0xaa; 32]
}

// ---------------------------------------------------------------------------
// SYNC_BEGIN, by table state (cases a-d, condition 1)
// ---------------------------------------------------------------------------

#[test]
fn table_absent_nothing_committed_accepts_any_non_zero_generation() {
    for marker in [0u64, 42, 9999, u64::MAX] {
        for g in [1u64, 2, 41, 42, 43, 1 << 40, u64::MAX] {
            let mut rig = Rig::idle();
            // The marker is ignored when the table is absent.
            rig.b.set_absent();
            rig.b.marker_generation = marker;
            rig.b.marker_digest = garbage_digest();
            assert_eq!(
                begin_outcome(&mut rig, g),
                ACCEPT,
                "absent, marker {marker}, generation {g}"
            );
        }
    }
}

#[test]
fn generation_zero_is_bad_generation_whatever_the_table() {
    let mut rig = Rig::idle();
    assert_eq!(begin_outcome(&mut rig, 0), REFUSE);
    rig.b.set_outdated(0, [0; 32]);
    assert_eq!(begin_outcome(&mut rig, 0), REFUSE);
    rig.b.set_present(0, [0; 32]);
    assert_eq!(begin_outcome(&mut rig, 0), REFUSE);
}

#[test]
fn schema_outdated_marker_42_case_b() {
    let mut rig = Rig::idle();
    rig.b.set_outdated(42, e7_digest());
    assert_eq!(begin_outcome(&mut rig, 1), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 41), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 42), ACCEPT, "equal is accepted");
    assert_eq!(begin_outcome(&mut rig, 43), ACCEPT);
    assert_eq!(begin_outcome(&mut rig, u64::MAX), ACCEPT);
}

#[test]
fn present_marker_42_cases_c_and_d_at_sync_begin() {
    for digest in [e7_digest(), garbage_digest(), [0; 32]] {
        let mut rig = Rig::idle();
        rig.b.set_present(42, digest);
        assert_eq!(begin_outcome(&mut rig, 1), REFUSE);
        assert_eq!(begin_outcome(&mut rig, 41), REFUSE);
        // Case d is evaluated without its digest condition at SYNC_BEGIN:
        // an equal generation is accepted tentatively, whatever the digest.
        assert_eq!(begin_outcome(&mut rig, 42), ACCEPT, "tentative (case d)");
        // Case c.
        assert_eq!(begin_outcome(&mut rig, 43), ACCEPT);
        assert_eq!(begin_outcome(&mut rig, u64::MAX), ACCEPT);
    }
}

#[test]
fn after_a_commit_condition_1_needs_a_greater_generation_than_the_committed_one() {
    // Table absent (another tool deleted it): condition 1 still applies.
    let mut rig = Rig::with_minimal_committed();
    rig.b.set_absent();
    assert_eq!(begin_outcome(&mut rig, 41), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 42), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 1), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 43), ACCEPT);

    // Present with an older or equal marker.
    let mut rig = Rig::with_minimal_committed();
    rig.b.set_present(10, garbage_digest());
    assert_eq!(begin_outcome(&mut rig, 42), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 43), ACCEPT);

    // Present with the marker of the committed ruleset: no case d, because
    // something is committed (X15).
    let mut rig = Rig::with_minimal_committed();
    rig.b.set_present(42, e7_digest());
    assert_eq!(begin_outcome(&mut rig, 42), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 41), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 43), ACCEPT);

    // Schema outdated: case b would accept an equal generation, condition 1
    // does not.
    let mut rig = Rig::with_minimal_committed();
    rig.b.set_outdated(10, garbage_digest());
    assert_eq!(begin_outcome(&mut rig, 42), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 43), ACCEPT);

    // Condition 2 is still needed: a greater generation than the committed
    // one is refused if the marker is newer (case c).
    let mut rig = Rig::with_minimal_committed();
    rig.b.set_present(50, garbage_digest());
    assert_eq!(begin_outcome(&mut rig, 43), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 50), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 51), ACCEPT);
    // ...and case b needs G >= marker.
    let mut rig = Rig::with_minimal_committed();
    rig.b.set_outdated(50, garbage_digest());
    assert_eq!(begin_outcome(&mut rig, 49), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 50), ACCEPT);
}

#[test]
fn the_committed_generation_is_the_last_one_committed_not_the_highest_seen() {
    // Commit 42, then 43 (audit_mode); afterwards 43 and 42 are refused.
    let mut rig = Rig::with_minimal_committed();
    let a = vector("audit_mode");
    let r = rig.full(&a.ruleset, &a.signature);
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    assert_eq!(begin_outcome(&mut rig, 43), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 42), REFUSE);
    assert_eq!(begin_outcome(&mut rig, 44), ACCEPT);
}

// ---------------------------------------------------------------------------
// SYNC_COMMIT: the rule is evaluated again, with the digest
// ---------------------------------------------------------------------------

/// Stages all of `minimal` with the table absent (every step OK).
fn staged_minimal_with_table_absent() -> Rig {
    let mut rig = Rig::idle();
    rig.b.set_absent();
    if let Err(r) = rig.stage_records(min_bytes()) {
        panic!("staging: {r:?}");
    }
    assert_eq!(rig.m.state(), State::Staging);
    rig
}

fn commit_refused_with_bad_generation(mut rig: Rig, label: &str) {
    let r = rig.commit(min_sig());
    let id = r.request_id();
    r.expect_rejected(OP_SYNC_COMMIT, id, REJ_BAD_GENERATION);
    assert_eq!(rig.m.state(), State::Idle, "{label}");
    assert!(
        rig.b.commits.is_empty(),
        "{label}: commit must not be called"
    );
    assert!(rig.m.committed().is_none(), "{label}");
}

#[test]
fn the_rule_is_checked_again_at_commit_present_marker_42_with_another_digest() {
    let mut rig = staged_minimal_with_table_absent();
    rig.b.set_present(42, garbage_digest());
    commit_refused_with_bad_generation(rig, "marker 42, digest differs");
}

#[test]
fn the_rule_is_checked_again_at_commit_present_marker_50() {
    let mut rig = staged_minimal_with_table_absent();
    rig.b.set_present(50, e7_digest());
    commit_refused_with_bad_generation(rig, "marker 50");
    let mut rig = staged_minimal_with_table_absent();
    rig.b.set_present(43, garbage_digest());
    commit_refused_with_bad_generation(rig, "marker 43");
}

#[test]
fn the_rule_is_checked_again_at_commit_schema_outdated_marker_above_g() {
    let mut rig = staged_minimal_with_table_absent();
    rig.b.set_outdated(50, e7_digest());
    commit_refused_with_bad_generation(rig, "outdated marker 50");
}

#[test]
fn at_commit_the_table_may_have_changed_to_a_state_that_accepts() {
    // Absent at BEGIN, present with an older marker at COMMIT: case c.
    let mut rig = staged_minimal_with_table_absent();
    rig.b.set_present(41, garbage_digest());
    let r = rig.commit(min_sig());
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");

    // Present with marker 42 and the matching digest at COMMIT: case d.
    let mut rig = staged_minimal_with_table_absent();
    rig.b.set_present(42, e7_digest());
    let r = rig.commit(min_sig());
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    assert_eq!(rig.b.commits.len(), 1);

    // Schema outdated with marker 42 or 41: case b.
    for m in [41u64, 42] {
        let mut rig = staged_minimal_with_table_absent();
        rig.b.set_outdated(m, garbage_digest());
        let r = rig.commit(min_sig());
        assert_eq!(r.status, StatusCode::Ok, "outdated marker {m}: {r:?}");
    }
}

#[test]
fn at_commit_a_table_that_became_absent_is_accepted_case_a() {
    let mut rig = Rig::idle();
    rig.b.set_present(41, [0; 32]);
    assert!(rig.stage_records(min_bytes()).is_ok());
    rig.b.set_absent();
    let r = rig.commit(min_sig());
    assert_eq!(r.status, StatusCode::Ok);
}

// ---------------------------------------------------------------------------
// Case d in detail (the reload)
// ---------------------------------------------------------------------------

fn reload_rig(marker_digest: [u8; 32]) -> Rig {
    let mut rig = Rig::new();
    rig.b.set_present(42, marker_digest);
    rig.ok_hello();
    rig
}

#[test]
fn equal_generation_with_a_digest_that_differs_in_any_single_byte_fails_at_commit() {
    for i in 0..32 {
        for delta in [0x01u8, 0xff] {
            let mut d = e7_digest();
            d[i] ^= delta;
            let mut rig = reload_rig(d);
            // Accepted tentatively at SYNC_BEGIN, and every record is accepted:
            // the refusal comes at SYNC_COMMIT, never at SYNC_BEGIN.
            assert!(
                rig.stage_records(min_bytes()).is_ok(),
                "byte {i}: refused before the commit"
            );
            assert_eq!(rig.m.state(), State::Staging);
            commit_refused_with_bad_generation(rig, &format!("digest byte {i} ^ {delta:#x}"));
        }
    }
}

#[test]
fn the_digest_is_compared_before_the_signature_key_and_signature() {
    // Different digest and a bad signature: bad_generation (5), not 29.
    let mut d = e7_digest();
    d[0] ^= 1;
    let mut rig = reload_rig(d);
    assert!(rig.stage_records(min_bytes()).is_ok());
    let mut sig = min_sig().to_vec();
    sig[0] ^= 1;
    let r = rig.commit(&sig);
    assert_eq!(r.status, StatusCode::Rejected);
    assert_eq!(r.reason(), REJ_BAD_GENERATION);

    // Different digest and an unknown key: bad_generation, not unknown_key.
    let mut cfg = config();
    cfg.keys = Vec::new();
    let mut rig = Rig::with(cfg);
    rig.b.set_present(42, d);
    rig.ok_hello();
    assert!(rig.stage_records(min_bytes()).is_ok());
    let r = rig.commit(min_sig());
    assert_eq!(r.reason(), REJ_BAD_GENERATION);

    // The count check comes first: too few records is bad_length (8).
    let mut rig = reload_rig(d);
    assert!(rig.begin(min_hdr()).is_ok());
    let r = rig.commit(min_sig());
    assert_eq!(r.reason(), REJ_BAD_LENGTH);
}

#[test]
fn equal_generation_with_a_matching_digest_but_a_bad_signature_is_bad_signature() {
    let mut rig = reload_rig(e7_digest());
    assert!(rig.stage_records(min_bytes()).is_ok());
    let mut sig = min_sig().to_vec();
    sig[0] = 0xc3;
    let r = rig.commit(&sig);
    assert_eq!(r.status, StatusCode::Rejected);
    assert_eq!(r.reason(), REJ_BAD_SIGNATURE);
    assert!(rig.b.commits.is_empty());
    assert!(rig.m.committed().is_none());
}

#[test]
fn a_schema_outdated_table_accepts_the_equal_generation_even_when_the_digest_differs() {
    // ADR assumption 39: case b is unchanged.
    let mut rig = Rig::idle();
    rig.b.set_outdated(42, garbage_digest());
    let r = rig.full(min_bytes(), min_sig());
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    assert_eq!(rig.b.commits.len(), 1);
    assert_eq!(rig.b.commits[0].generation, 42);
    assert!(rig.m.committed().is_some());
}

#[test]
fn the_digest_is_ignored_when_the_table_is_absent() {
    for d in [garbage_digest(), [0u8; 32], e7_digest()] {
        let mut rig = Rig::idle();
        rig.b.set_absent();
        rig.b.marker_digest = d;
        rig.b.marker_generation = 77;
        let r = rig.full(min_bytes(), min_sig());
        assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    }
}

#[test]
fn the_digest_is_ignored_when_the_table_is_schema_outdated() {
    for d in [garbage_digest(), [0u8; 32], e7_digest()] {
        let mut rig = Rig::idle();
        rig.b.set_outdated(41, d);
        let r = rig.full(min_bytes(), min_sig());
        assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    }
}

#[test]
fn equal_generation_and_matching_digest_with_a_committed_ruleset_is_refused_at_begin() {
    let mut rig = Rig::with_minimal_committed();
    // Another tool replaced the table with one whose marker is the committed
    // ruleset's: case d does not apply because a ruleset is committed.
    rig.b.set_present(42, e7_digest());
    let r = rig.begin(min_hdr());
    let id = r.request_id();
    r.expect_rejected(OP_SYNC_BEGIN, id, REJ_BAD_GENERATION);
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(
        rig.committed_snap(),
        Some(snap_of_vector(vector("minimal")))
    );
}

#[test]
fn a_reload_that_gets_apply_failed_leaves_nothing_committed_and_a_retry_succeeds() {
    let mut rig = reload_rig(e7_digest());
    rig.b.commit_errno = Some(5);
    let r = rig.full(min_bytes(), min_sig());
    let id = r.request_id();
    r.expect(0x94, SESSION, id, ST_APPLY_FAILED, 0, 5);
    assert_eq!(rig.m.state(), State::Idle);
    assert!(rig.m.committed().is_none(), "committed() stays None");
    assert_eq!(rig.b.commits.len(), 1);

    // The same reload again: nothing was committed, so case d still applies.
    rig.b.commit_errno = None;
    let r = rig.full(min_bytes(), min_sig());
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    assert_eq!(rig.b.commits.len(), 2);
    assert_eq!(
        rig.committed_snap(),
        Some(snap_of_vector(vector("minimal")))
    );
}

#[test]
fn after_one_successful_reload_a_second_identical_one_is_refused() {
    let mut rig = reload_rig(e7_digest());
    let r = rig.full(min_bytes(), min_sig());
    assert_eq!(r.status, StatusCode::Ok);
    // The table view still shows the marker of the reloaded ruleset.
    let r = rig.begin(min_hdr());
    let id = r.request_id();
    r.expect_rejected(OP_SYNC_BEGIN, id, REJ_BAD_GENERATION);
    assert_eq!(rig.m.state(), State::Idle);
    // And so is a full sequence from a view that shows the table absent.
    rig.b.set_absent();
    let r = rig.begin(min_hdr());
    assert_eq!(r.status, StatusCode::Rejected);
    assert_eq!(r.reason(), REJ_BAD_GENERATION);
    assert_eq!(rig.b.commits.len(), 1);
}

#[test]
fn a_reload_is_an_ordinary_commit_with_a_commit_result() {
    let mut rig = reload_rig(e7_digest());
    let r = rig.full(min_bytes(), min_sig());
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(r.payload_len(), 44);
    assert_eq!(&r.body()[..8], &42u64.to_le_bytes());
    assert_eq!(hx(&r.body()[8..]), E7_DIGEST_HEX);
    assert_eq!(rig.b.commits.len(), 1);
    assert_eq!(rig.b.commits[0], snap_of_vector(vector("minimal")));
}

#[test]
fn a_ruleset_newer_than_the_marker_passes_case_c_and_is_not_a_reload() {
    // `audit_mode` has generation 43 and is signed; the marker says 42 with
    // minimal's digest. Case c applies (G > marker).
    let mut rig = reload_rig(e7_digest());
    let a = vector("audit_mode");
    let r = rig.full(&a.ruleset, &a.signature);
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    assert_eq!(rig.b.commits[0].generation, 43);
}

#[test]
fn a_ruleset_older_than_the_marker_is_refused_at_begin_with_nothing_committed() {
    // X23: marker generation 43, ruleset generation 42.
    let mut rig = reload_rig(e7_digest());
    rig.b.set_present(43, e7_digest());
    let r = rig.begin(min_hdr());
    let id = r.request_id();
    r.expect_rejected(OP_SYNC_BEGIN, id, REJ_BAD_GENERATION);
    assert_eq!(rig.m.state(), State::Idle);
    assert!(rig.m.committed().is_none());
}
