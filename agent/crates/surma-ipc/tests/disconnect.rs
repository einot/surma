//! `Machine::disconnect`: what the end of a connection resets and what it
//! keeps (ADR 0005 D5, "A connection ends" and its table; "Public
//! interfaces", `surma-ipc`), with the sessions of spec §21, the request IDs
//! of §22 and the states of §23. The generation rule and `STARTUP_COMPLETE`
//! "once" (§19) count for the life of the helper's process, over all its
//! connections (§23, "States"). §24 says which messages restart the
//! heartbeat timer.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::fmt::Debug;

use common::*;
use surma_ipc::State;

/// A session ID that differs from S.
const OTHER: [u8; 16] = [0x5a; 16];

/// A labelled starting state: a name for assertion messages and a function
/// that builds a rig in that state.
type Scenario = (&'static str, fn() -> Rig);

/// The connection ends. The rig counts request IDs itself, and a new
/// connection starts again from 1 (§22).
fn disconnect(rig: &mut Rig) {
    rig.m.disconnect();
    rig.id = 0;
}

/// The state and the last consumed request ID of a machine without a
/// connection (§23, "States": Reset).
fn assert_reset(rig: &Rig, label: &str) {
    assert_eq!(rig.m.state(), State::NoSession, "{label}");
    assert_eq!(rig.m.last_request_id(), 0, "{label}");
}

/// The header of `minimal` with another generation (§19 "Ruleset header":
/// bytes 26 to 33, little-endian).
fn header_with_generation(generation: u64) -> Vec<u8> {
    let mut header = min_hdr().to_vec();
    header[26..34].copy_from_slice(&generation.to_le_bytes());
    header
}

/// The requests that stage `minimal`, in staging order.
fn minimal_records() -> [(u8, &'static [u8]); 4] {
    [
        (OP_SYNC_BEGIN, min_hdr()),
        (OP_SYNC_SET, min_set()),
        (OP_SYNC_ELEMENT, min_elem()),
        (OP_SYNC_RULE, min_rule()),
    ]
}

// ---------------------------------------------------------------------------
// What is reset
// ---------------------------------------------------------------------------

#[test]
fn disconnect_on_a_new_machine_leaves_it_waiting_for_hello_1() {
    let mut rig = Rig::new();
    disconnect(&mut rig);
    assert_reset(&rig, "new machine");
    assert!(rig.m.committed().is_none());
    assert_eq!(rig.b.mutating_calls(), 0);

    let r = rig.send(&hello_msg(1));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_HELLO, 1)));
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.m.last_request_id(), 1);
}

#[test]
fn disconnect_from_idle_ends_the_session_and_a_new_one_starts_at_id_1() {
    let mut rig = Rig::idle();
    rig.ok(OP_PING, &[]);
    assert_eq!(rig.m.last_request_id(), 2);

    disconnect(&mut rig);
    assert_reset(&rig, "from IDLE");

    // The old session ID is unknown now (§21): all-zero session in the
    // response, and nothing is consumed (§22).
    let r = rig.send(&rq(OP_PING, 3, &[]));
    r.expect(OP_PING | 0x80, ZERO16, 3, ST_BAD_SESSION, 0, 0);
    assert!(!r.heartbeat);
    assert_reset(&rig, "after the old session's PING");

    // A new connection chooses a new session ID, with request IDs from 1.
    let r = rig.send(&msg(OP_HELLO, ZERO16, 1, &hello_payload(1, OTHER)));
    r.expect(OP_HELLO | 0x80, OTHER, 1, ST_OK, 0, 0);
    assert!(r.heartbeat);
    assert_eq!(rig.m.state(), State::Idle);

    let r = rig.send(&msg(OP_PING, OTHER, 2, &[]));
    r.expect(OP_PING | 0x80, OTHER, 2, ST_OK, 0, 0);

    let r = rig.send(&rq(OP_PING, 3, &[]));
    r.expect(OP_PING | 0x80, ZERO16, 3, ST_BAD_SESSION, 0, 0);
    assert_eq!(rig.m.last_request_id(), 2);
}

#[test]
fn after_disconnect_a_request_before_hello_is_bad_state_without_heartbeat() {
    let mut rig = Rig::idle();
    rig.ok(OP_PING, &[]);
    disconnect(&mut rig);

    let r = rig.send(&msg(OP_PING, ZERO16, 1, &[]));
    r.expect(OP_PING | 0x80, ZERO16, 1, ST_BAD_STATE, 0, 0);
    // No session exists once it has been handled (§24).
    assert!(!r.heartbeat);
    assert_eq!(rig.m.state(), State::NoSession);
    assert_eq!(rig.m.last_request_id(), 1);

    let r = rig.send(&hello_msg(2));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_HELLO, 2)));
    assert!(r.heartbeat);
    assert_eq!(rig.m.state(), State::Idle);
}

#[test]
fn disconnect_from_staging_discards_the_staged_ruleset() {
    for staged in 1..=4 {
        let label = format!("after {staged} staging requests");
        let mut rig = Rig::idle();
        for (op, payload) in &minimal_records()[..staged] {
            rig.ok(*op, payload);
        }
        assert_eq!(rig.m.state(), State::Staging, "{label}");

        disconnect(&mut rig);
        assert_reset(&rig, &label);
        assert!(rig.b.commits.is_empty(), "{label}");
        assert!(rig.m.committed().is_none(), "{label}");

        rig.ok_hello();
        let r = rig.commit(min_sig());
        r.expect(OP_SYNC_COMMIT | 0x80, SESSION, 2, ST_BAD_STATE, 0, 0);
        assert!(rig.b.commits.is_empty(), "{label}");

        let r = rig.full(min_bytes(), min_sig());
        assert!(r.is_ok(), "{label}: {r:?}");
        let minimal = snap_of_vector(vector("minimal"));
        assert_eq!(rig.b.commits, vec![minimal], "{label}");
    }
}

#[test]
fn disconnect_after_request_id_u64_max_allows_hello_1_again() {
    let mut rig = Rig::idle();
    let r = rig.send(&rq(OP_PING, u64::MAX, &[]));
    assert!(r.is_ok());
    assert_eq!(rig.m.last_request_id(), u64::MAX);

    disconnect(&mut rig);
    assert_reset(&rig, "after u64::MAX");

    let r = rig.send(&hello_msg(1));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_HELLO, 1)));
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.m.last_request_id(), 1);
}

// ---------------------------------------------------------------------------
// What is kept
// ---------------------------------------------------------------------------

/// Commits `minimal` (generation 42), disconnects, and checks that the
/// committed ruleset still bounds the generation (§19, condition 1).
fn committed_ruleset_is_kept(table_present: bool) {
    let label = format!("table present: {table_present}");
    let mut rig = Rig::with_minimal_committed();
    if table_present {
        rig.b.set_present(42, e7_digest());
    }
    let minimal = snap_of_vector(vector("minimal"));
    assert_eq!(rig.committed_snap().as_ref(), Some(&minimal), "{label}");

    disconnect(&mut rig);
    assert_reset(&rig, &label);
    assert_eq!(rig.committed_snap().as_ref(), Some(&minimal), "{label}");

    rig.ok_hello();
    for generation in [42, 41] {
        let r = rig.begin(&header_with_generation(generation));
        let id = rig.id;
        r.expect_rejected(OP_SYNC_BEGIN, id, REJ_BAD_GENERATION);
        assert_eq!(rig.m.state(), State::Idle, "{label}: {generation}");
    }
    let r = rig.begin(&header_with_generation(43));
    assert!(r.is_ok(), "{label}: {r:?}");
    assert_eq!(rig.m.state(), State::Staging, "{label}");
    assert_eq!(rig.committed_snap().as_ref(), Some(&minimal), "{label}");
    assert_eq!(rig.b.commits.len(), 1, "{label}");
}

#[test]
fn the_committed_ruleset_is_kept_with_the_table_absent() {
    assert_eq!(header_with_generation(42), min_hdr().to_vec());
    committed_ruleset_is_kept(false);
}

#[test]
fn the_committed_ruleset_is_kept_with_the_table_present() {
    committed_ruleset_is_kept(true);
}

#[test]
fn the_committed_ruleset_is_kept_when_disconnecting_from_staging() {
    // The table stays absent, so only the committed ruleset can refuse a
    // generation (§19, condition 1).
    let mut rig = Rig::with_minimal_committed();
    rig.ok(OP_SYNC_BEGIN, &header_with_generation(43));
    assert_eq!(rig.m.state(), State::Staging);
    let minimal = snap_of_vector(vector("minimal"));

    disconnect(&mut rig);
    assert_reset(&rig, "from STAGING with a committed ruleset");
    assert_eq!(rig.committed_snap().as_ref(), Some(&minimal));

    rig.ok_hello();
    for generation in [42, 41] {
        let r = rig.begin(&header_with_generation(generation));
        let id = rig.id;
        r.expect_rejected(OP_SYNC_BEGIN, id, REJ_BAD_GENERATION);
        assert_eq!(rig.m.state(), State::Idle, "{generation}");
    }
    let r = rig.begin(&header_with_generation(43));
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(rig.m.state(), State::Staging);
    assert_eq!(rig.committed_snap().as_ref(), Some(&minimal));
    assert_eq!(rig.b.commits.len(), 1);
}

#[test]
fn an_accepted_startup_complete_is_not_forgotten_from_staging() {
    // SYNC_BEGIN stays allowed in IDLE after STARTUP_COMPLETE (§23).
    let mut rig = Rig::idle();
    rig.ok(OP_STARTUP_COMPLETE, &[1]);
    rig.ok(OP_SYNC_BEGIN, min_hdr());
    assert_eq!(rig.m.state(), State::Staging);

    disconnect(&mut rig);
    assert_reset(&rig, "from STAGING after STARTUP_COMPLETE");
    rig.ok_hello();

    let r = rig.op(OP_STARTUP_COMPLETE, &[1]);
    r.expect(OP_STARTUP_COMPLETE | 0x80, SESSION, 2, ST_BAD_STATE, 0, 0);
    assert_eq!(rig.b.startups.len(), 1);
    assert_eq!(rig.m.state(), State::Idle);
    assert!(rig.b.commits.is_empty());
}

#[test]
fn an_accepted_startup_complete_is_not_forgotten() {
    let mut rig = Rig::idle();
    rig.ok(OP_STARTUP_COMPLETE, &[1]);
    assert_eq!(rig.b.startups.len(), 1);

    disconnect(&mut rig);
    rig.ok_hello();

    // "Once" (§19) counts for the life of the process (§23).
    let r = rig.op(OP_STARTUP_COMPLETE, &[1]);
    r.expect(OP_STARTUP_COMPLETE | 0x80, SESSION, 2, ST_BAD_STATE, 0, 0);
    assert_eq!(rig.b.startups.len(), 1);
    assert_eq!(rig.m.state(), State::Idle);
}

#[test]
fn failsafe_leave_after_disconnect_reapplies_the_committed_ruleset() {
    let mut rig = Rig::idle_with(config_failsafe());
    let r = rig.full(min_bytes(), min_sig());
    assert!(r.is_ok(), "commit of minimal: {r:?}");
    rig.ok(OP_FAILSAFE_ENTER, &[]);

    disconnect(&mut rig);
    rig.ok_hello();
    rig.ok(OP_FAILSAFE_LEAVE, &[]);

    assert_eq!(rig.b.leaves, vec![snap_of_vector(vector("minimal"))]);
    assert_eq!(rig.b.enters, 1);
    assert_eq!(rig.b.commits.len(), 1);
}

// ---------------------------------------------------------------------------
// Calling it twice
// ---------------------------------------------------------------------------

fn new_machine() -> Rig {
    Rig::new()
}

/// NO_SESSION with a consumed request ID.
fn no_session_with_consumed_id() -> Rig {
    let mut rig = Rig::new();
    let r = rig.send(&msg(OP_PING, ZERO16, 7, &[]));
    r.expect(OP_PING | 0x80, ZERO16, 7, ST_BAD_STATE, 0, 0);
    rig
}

fn idle() -> Rig {
    Rig::idle()
}

fn staging() -> Rig {
    let mut rig = Rig::idle();
    rig.ok(OP_SYNC_BEGIN, min_hdr());
    rig
}

fn startup_accepted() -> Rig {
    let mut rig = Rig::idle();
    rig.ok(OP_STARTUP_COMPLETE, &[1]);
    rig
}

fn committed() -> Rig {
    Rig::with_minimal_committed()
}

fn committed_and_staging() -> Rig {
    let mut rig = Rig::with_minimal_committed();
    rig.ok(OP_SYNC_BEGIN, &header_with_generation(43));
    rig
}

/// The responses to a fixed sequence on a new connection.
fn probe(rig: &mut Rig) -> Vec<String> {
    let next = header_with_generation(43);
    let requests = [
        msg(OP_PING, ZERO16, 1, &[]),
        hello_msg(2),
        rq(OP_SYNC_COMMIT, 3, min_sig()),
        rq(OP_STARTUP_COMPLETE, 4, &[1]),
        rq(OP_SYNC_BEGIN, 5, &next),
        rq(OP_SYNC_SET, 6, min_set()),
        rq(OP_SYNC_ELEMENT, 7, min_elem()),
        rq(OP_SYNC_RULE, 8, min_rule()),
        rq(OP_SYNC_ABORT, 9, &[]),
        rq(OP_GET_STATUS, 10, &[]),
    ];
    requests.iter().map(|m| hx(&rig.send(m).raw)).collect()
}

#[test]
fn a_second_disconnect_changes_nothing() {
    let scenarios: [Scenario; 7] = [
        ("new", new_machine),
        ("NO_SESSION, ID consumed", no_session_with_consumed_id),
        ("IDLE", idle),
        ("STAGING", staging),
        ("STARTUP_COMPLETE accepted", startup_accepted),
        ("committed", committed),
        ("committed and STAGING", committed_and_staging),
    ];
    for (label, scenario) in scenarios {
        let mut once = scenario();
        let mut twice = scenario();
        disconnect(&mut once);
        disconnect(&mut twice);
        disconnect(&mut twice);

        assert_reset(&once, label);
        assert_reset(&twice, label);
        assert_eq!(once.committed_snap(), twice.committed_snap(), "{label}");

        assert_eq!(probe(&mut once), probe(&mut twice), "{label}");
        assert_eq!(once.m.state(), twice.m.state(), "{label}");
        assert_eq!(once.committed_snap(), twice.committed_snap(), "{label}");
        assert_eq!(once.b.commits, twice.b.commits, "{label}");
        assert_eq!(once.b.startups, twice.b.startups, "{label}");
    }
}

// ---------------------------------------------------------------------------
// Record buffers
// ---------------------------------------------------------------------------

/// `record_capacity()` as an unordered pair.
fn assert_same_pair<T: PartialEq + Debug>(now: &[T; 2], before: &[T; 2], label: &str) {
    let same = now == before || (now[0] == before[1] && now[1] == before[0]);
    assert!(
        same,
        "{label}: record_capacity changed from {before:?} to {now:?}"
    );
}

#[test]
fn record_capacity_is_unchanged_by_disconnect_in_every_state() {
    let scenarios: [Scenario; 5] = [
        ("NO_SESSION", new_machine),
        ("IDLE", idle),
        ("STAGING", staging),
        ("committed", committed),
        ("committed and STAGING", committed_and_staging),
    ];
    for (label, scenario) in scenarios {
        let mut rig = scenario();
        let before = rig.m.record_capacity();
        disconnect(&mut rig);
        assert_same_pair(&rig.m.record_capacity(), &before, label);
    }

    // STAGING after each kind of record.
    for staged in 1..=4 {
        let mut rig = Rig::idle();
        for (op, payload) in &minimal_records()[..staged] {
            rig.ok(*op, payload);
        }
        let before = rig.m.record_capacity();
        disconnect(&mut rig);
        let label = format!("after {staged} staging requests");
        assert_same_pair(&rig.m.record_capacity(), &before, &label);
    }
}

#[test]
fn record_capacity_is_unchanged_by_many_rounds_of_staging_and_disconnect() {
    let mut rig = Rig::new();
    let at_construction = rig.m.record_capacity();
    // Generation 43 passes the generation rule before and after the commit of
    // `minimal`, which has generation 42.
    let next = header_with_generation(43);

    for committed in [false, true] {
        if committed {
            rig.ok_hello();
            let r = rig.full(min_bytes(), min_sig());
            assert!(r.is_ok(), "commit of minimal: {r:?}");
            disconnect(&mut rig);
        }
        for round in 0..200 {
            let label = format!("committed: {committed}, round {round}");
            rig.ok_hello();
            rig.ok(OP_SYNC_BEGIN, &next);
            for (op, payload) in &minimal_records()[1..] {
                rig.ok(*op, payload);
            }
            disconnect(&mut rig);
            assert_same_pair(&rig.m.record_capacity(), &at_construction, &label);
        }
    }
}
