//! The authorization state machine: spec §23 (states, the state-check
//! table, the transition table, "Staging order") and §24 steps 10-13, with
//! ADR 0001 assumptions 19 and 20 (any non-OK response in STAGING discards
//! the staged ruleset; record-order violations are REJECTED, not BAD_STATE).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use surma_ipc::{State, StatusCode, Transport};

// ---------------------------------------------------------------------------
// E. The full (state, operation) matrix of §23 "State check"
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum At {
    NoSession,
    Idle,
    Staging,
}

fn rig_at(at: At, failsafe: bool) -> Rig {
    let cfg = if failsafe {
        config_failsafe()
    } else {
        config()
    };
    match at {
        At::NoSession => Rig::with(cfg),
        At::Idle => Rig::idle_with(cfg),
        At::Staging => {
            let mut r = Rig::idle_with(cfg);
            assert!(r.begin(min_hdr()).is_ok());
            assert_eq!(r.m.state(), State::Staging);
            r
        }
    }
}

/// In STAGING, stage what must precede the operation so that its record is
/// the next one expected.
fn prelude(rig: &mut Rig, op: u8) {
    if matches!(op, OP_SYNC_ELEMENT | OP_SYNC_RULE | OP_SYNC_COMMIT) {
        rig.ok(OP_SYNC_SET, min_set());
    }
    if matches!(op, OP_SYNC_RULE | OP_SYNC_COMMIT) {
        rig.ok(OP_SYNC_ELEMENT, min_elem());
    }
    if op == OP_SYNC_COMMIT {
        rig.ok(OP_SYNC_RULE, min_rule());
    }
}

/// The §23 "State check" table, with the default table view (absent), no
/// committed ruleset and no failsafe active.
fn expected(at: At, op: u8, failsafe: bool) -> (StatusCode, State) {
    use StatusCode::{BadState, Ok as OkS, Unsupported};
    match at {
        At::NoSession => {
            if op == OP_HELLO {
                (OkS, State::Idle)
            } else {
                (BadState, State::NoSession)
            }
        }
        At::Idle => match op {
            OP_HELLO => (BadState, State::Idle),
            OP_PING | OP_GET_STATUS => (OkS, State::Idle),
            OP_SYNC_BEGIN => (OkS, State::Staging),
            OP_SYNC_SET | OP_SYNC_ELEMENT | OP_SYNC_RULE | OP_SYNC_COMMIT | OP_SYNC_ABORT => {
                (BadState, State::Idle)
            }
            OP_STARTUP_COMPLETE => (OkS, State::Idle),
            OP_FAILSAFE_ENTER => {
                if failsafe {
                    (OkS, State::Idle)
                } else {
                    (Unsupported, State::Idle)
                }
            }
            OP_FAILSAFE_LEAVE => {
                if failsafe {
                    (BadState, State::Idle)
                } else {
                    (Unsupported, State::Idle)
                }
            }
            _ => panic!("not a request code"),
        },
        At::Staging => match op {
            OP_PING | OP_GET_STATUS => (OkS, State::Staging),
            OP_SYNC_SET | OP_SYNC_ELEMENT | OP_SYNC_RULE => (OkS, State::Staging),
            OP_SYNC_COMMIT | OP_SYNC_ABORT => (OkS, State::Idle),
            OP_HELLO | OP_SYNC_BEGIN | OP_STARTUP_COMPLETE | OP_FAILSAFE_ENTER
            | OP_FAILSAFE_LEAVE => (BadState, State::Idle),
            _ => panic!("not a request code"),
        },
    }
}

#[test]
fn the_full_state_operation_matrix() {
    for failsafe in [false, true] {
        for at in [At::NoSession, At::Idle, At::Staging] {
            for op in REQUEST_CODES {
                let mut rig = rig_at(at, failsafe);
                if matches!(at, At::Staging) {
                    prelude(&mut rig, op);
                }
                rig.b.clear_log();
                let header_session = if matches!(at, At::NoSession) {
                    ZERO16
                } else {
                    SESSION
                };
                let id = rig.next_id();
                let r = rig.send(&msg(op, header_session, id, &sample_payload(op)));
                let (status, next) = expected(at, op, failsafe);
                let ctx = format!("{at:?} / op {op:#04x} / failsafe {failsafe}");
                assert_eq!(r.status, status, "{ctx}: status");
                assert_eq!(rig.m.state(), next, "{ctx}: next state");
                // Every message here passed steps 1-9, so its ID is consumed
                // (§22). It restarts the heartbeat timer only if a session
                // exists once it has been handled (§24, §41, ADR 0001
                // assumption 40): in the NoSession rows that is the HELLO
                // that returned OK and no other message.
                let heartbeat = !matches!(at, At::NoSession) || status == StatusCode::Ok;
                assert_eq!(r.heartbeat, heartbeat, "{ctx}: heartbeat");
                assert_eq!(rig.m.last_request_id(), id, "{ctx}: ID consumed");
                assert_eq!(r.op(), op | 0x80, "{ctx}");
                assert_eq!(r.request_id(), id, "{ctx}");

                // No state-changing Backend method was called unless OK.
                let ok = status == StatusCode::Ok;
                assert_eq!(
                    rig.b.commits.len(),
                    usize::from(ok && op == OP_SYNC_COMMIT),
                    "{ctx}: commit calls"
                );
                assert_eq!(
                    rig.b.startups.len(),
                    usize::from(ok && op == OP_STARTUP_COMPLETE),
                    "{ctx}: startup_complete calls"
                );
                assert_eq!(
                    rig.b.enters,
                    usize::from(ok && op == OP_FAILSAFE_ENTER),
                    "{ctx}: failsafe_enter calls"
                );
                assert_eq!(rig.b.leaves.len(), 0, "{ctx}: failsafe_leave calls");
                assert_eq!(
                    rig.b.status_calls,
                    usize::from(ok && op == OP_GET_STATUS),
                    "{ctx}: status calls"
                );
                if !ok {
                    assert_eq!(rig.b.mutating_calls(), 0, "{ctx}");
                }
                // ADR 0001: `table` "may be called while checking SYNC_BEGIN,
                // SYNC_COMMIT, STARTUP_COMPLETE and FAILSAFE_LEAVE", so not
                // for any other operation.
                if !matches!(
                    op,
                    OP_SYNC_BEGIN | OP_SYNC_COMMIT | OP_STARTUP_COMPLETE | OP_FAILSAFE_LEAVE
                ) {
                    assert_eq!(rig.b.table_calls, 0, "{ctx}: table() calls");
                }
            }
        }
    }
}

#[test]
fn hello_in_idle_or_staging_with_a_zero_header_session_is_bad_session() {
    for at in [At::Idle, At::Staging] {
        let mut rig = rig_at(at, false);
        let id = rig.next_id();
        let r = rig.send(&hello_msg(id));
        r.expect(0x81, ZERO16, id, ST_BAD_SESSION, 0, 0);
        assert!(!r.heartbeat);
        // Staging is discarded by any non-OK response; IDLE stays IDLE.
        assert_eq!(rig.m.state(), State::Idle);
    }
}

#[test]
fn committing_in_staging_makes_the_ruleset_committed_and_goes_idle() {
    let mut rig = rig_at(At::Staging, false);
    prelude(&mut rig, OP_SYNC_COMMIT);
    assert!(rig.m.committed().is_none());
    let r = rig.commit(min_sig());
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(
        rig.committed_snap(),
        Some(snap_of_vector(vector("minimal")))
    );
}

// ---------------------------------------------------------------------------
// Staging is discarded by every rejection
// ---------------------------------------------------------------------------

/// `minimal` committed (generation 42), then the header of `audit_mode`
/// (generation 43) staged: STAGING, last consumed request ID 7.
fn staging_over_committed() -> Rig {
    let mut rig = Rig::with_minimal_committed();
    assert_eq!(rig.m.last_request_id(), 6);
    let a = vector("audit_mode");
    let r = rig.begin(&a.ruleset[..46]);
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(rig.m.state(), State::Staging);
    assert_eq!(rig.m.last_request_id(), 7);
    rig
}

struct Injected {
    label: &'static str,
    msg: Vec<u8>,
    transport: Transport,
    status: StatusCode,
}

fn inj(label: &'static str, m: Vec<u8>, status: StatusCode) -> Injected {
    Injected {
        label,
        msg: m,
        transport: Transport::default(),
        status,
    }
}

fn injected_cases() -> Vec<Injected> {
    let a = vector("audit_mode");
    let recs = records(&a.ruleset);
    let mut bad_set = recs.sets[0].to_vec();
    bad_set[3] = b'P'; // uppercase name: bad_name
    let ping = rq(OP_PING, 8, &[]);
    let with = |tr: Transport, status: StatusCode, label: &'static str| Injected {
        label,
        msg: ping.clone(),
        transport: tr,
        status,
    };
    vec![
        // X1, X2, X7, X8, X9, X10, X11 of §24, in STAGING.
        inj("X1 too short", vec![1, 2], StatusCode::BadMessage),
        with(
            Transport {
                truncated: true,
                ..Transport::default()
            },
            StatusCode::BadMessage,
            "X2 truncated",
        ),
        with(
            Transport {
                control_truncated: true,
                ..Transport::default()
            },
            StatusCode::BadMessage,
            "X3 control truncated",
        ),
        with(
            Transport {
                ancillary: true,
                ..Transport::default()
            },
            StatusCode::BadMessage,
            "X4 ancillary",
        ),
        inj(
            "X5 too long",
            raw_msg(1, OP_PING, 0, SESSION, 8, 227, &[0; 227]),
            StatusCode::BadMessage,
        ),
        inj(
            "X6 length mismatch",
            raw_msg(1, OP_PING, 0, SESSION, 8, 1, &[]),
            StatusCode::BadMessage,
        ),
        inj(
            "X7 version",
            raw_msg(2, OP_PING, 0, SESSION, 8, 0, &[]),
            StatusCode::BadVersion,
        ),
        inj(
            "X8 operation",
            raw_msg(1, 0x7f, 0, SESSION, 8, 0, &[]),
            StatusCode::BadOperation,
        ),
        inj(
            "X9 flags",
            raw_msg(1, OP_PING, 1, SESSION, 8, 0, &[]),
            StatusCode::BadFlags,
        ),
        inj(
            "X10 session",
            msg(OP_PING, ZERO16, 8, &[]),
            StatusCode::BadSession,
        ),
        inj(
            "X11 request ID",
            rq(OP_PING, 7, &[]),
            StatusCode::BadRequestId,
        ),
        // Rejections at step 10 and later.
        inj(
            "SYNC_BEGIN in STAGING",
            rq(OP_SYNC_BEGIN, 8, &a.ruleset[..46]),
            StatusCode::BadState,
        ),
        inj(
            "HELLO carrying S",
            msg(OP_HELLO, SESSION, 8, &hello_payload(1, SESSION)),
            StatusCode::BadState,
        ),
        inj(
            "STARTUP_COMPLETE",
            rq(OP_STARTUP_COMPLETE, 8, &[1]),
            StatusCode::BadState,
        ),
        inj(
            "FAILSAFE_ENTER",
            rq(OP_FAILSAFE_ENTER, 8, &[]),
            StatusCode::BadState,
        ),
        inj(
            "PING with a 1-byte payload",
            rq(OP_PING, 8, &[0]),
            StatusCode::BadLength,
        ),
        inj(
            "GET_STATUS with a 1-byte payload",
            rq(OP_GET_STATUS, 8, &[0]),
            StatusCode::BadLength,
        ),
        inj(
            "SYNC_SET with a short payload",
            rq(OP_SYNC_SET, 8, &recs.sets[0][..34]),
            StatusCode::BadLength,
        ),
        inj(
            "a REJECTED record (rule before any set)",
            rq(OP_SYNC_RULE, 8, recs.rules[0]),
            StatusCode::Rejected,
        ),
        inj(
            "a REJECTED record (bad set name)",
            rq(OP_SYNC_SET, 8, &bad_set),
            StatusCode::Rejected,
        ),
        inj(
            "SYNC_COMMIT before the records",
            rq(OP_SYNC_COMMIT, 8, &a.signature),
            StatusCode::Rejected,
        ),
    ]
}

#[test]
fn every_rejection_in_staging_returns_to_idle_and_discards_the_staged_ruleset() {
    let minimal = snap_of_vector(vector("minimal"));
    for case in injected_cases() {
        let mut rig = staging_over_committed();
        let r = rig.send_t(&case.msg, case.transport);
        assert_eq!(r.status, case.status, "{}: status", case.label);
        assert_eq!(rig.m.state(), State::Idle, "{}: state", case.label);
        // The staged ruleset is gone: SYNC_SET is now BAD_STATE.
        let r = rig.send(&rq(OP_SYNC_SET, 1000, min_set()));
        r.expect(0x91, SESSION, 1000, ST_BAD_STATE, 0, 0);
        assert_eq!(rig.m.state(), State::Idle, "{}", case.label);
        // The committed ruleset is unchanged and nothing more was applied.
        assert_eq!(
            rig.committed_snap().as_ref(),
            Some(&minimal),
            "{}: committed()",
            case.label
        );
        assert_eq!(rig.b.commits.len(), 1, "{}: commit calls", case.label);
    }
}

#[test]
fn ping_and_get_status_keep_staging_and_the_sequence_still_commits() {
    let mut rig = staging_over_committed();
    let a = vector("audit_mode");
    let recs = records(&a.ruleset);

    let r = rig.op(OP_PING, &[]);
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(rig.m.state(), State::Staging);
    let r = rig.op(OP_GET_STATUS, &[]);
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(rig.m.state(), State::Staging);

    rig.ok(OP_SYNC_SET, recs.sets[0]);
    assert_eq!(rig.op(OP_PING, &[]).status, StatusCode::Ok);
    rig.ok(OP_SYNC_ELEMENT, recs.elements[0]);
    assert_eq!(rig.op(OP_GET_STATUS, &[]).status, StatusCode::Ok);
    rig.ok(OP_SYNC_RULE, recs.rules[0]);
    assert_eq!(rig.m.state(), State::Staging);
    assert_eq!(rig.op(OP_PING, &[]).status, StatusCode::Ok);

    let r = rig.commit(&a.signature);
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.b.commits.len(), 2);
    assert_eq!(rig.committed_snap(), Some(snap_of_vector(a)));
    assert_eq!(rig.committed_snap().unwrap().generation, 43);
}

// ---------------------------------------------------------------------------
// SYNC_ABORT
// ---------------------------------------------------------------------------

#[test]
fn abort_in_staging_is_ok_goes_idle_and_discards() {
    let mut rig = Rig::idle();
    assert!(rig.begin(min_hdr()).is_ok());
    rig.ok(OP_SYNC_SET, min_set());
    let r = rig.op(OP_SYNC_ABORT, &[]);
    assert_eq!(r.status, StatusCode::Ok);
    r.expect(0x95, SESSION, r.request_id(), ST_OK, 0, 0);
    assert_eq!(rig.m.state(), State::Idle);
    // A later SYNC_SET is BAD_STATE.
    let r = rig.op(OP_SYNC_SET, min_set());
    assert_eq!(r.status, StatusCode::BadState);
    // And a later SYNC_COMMIT is BAD_STATE too.
    let r = rig.commit(min_sig());
    assert_eq!(r.status, StatusCode::BadState);
    assert!(rig.b.commits.is_empty(), "commit is never called");
    assert!(rig.m.committed().is_none());
    // A fresh staging works after an abort.
    let r = rig.full(min_bytes(), min_sig());
    assert!(r.is_ok());
}

#[test]
fn abort_in_idle_and_in_no_session_is_bad_state() {
    let mut rig = Rig::idle();
    let r = rig.op(OP_SYNC_ABORT, &[]);
    r.expect(0x95, SESSION, r.request_id(), ST_BAD_STATE, 0, 0);
    assert_eq!(rig.m.state(), State::Idle);

    let mut rig = Rig::new();
    let r = rig.send(&msg(OP_SYNC_ABORT, ZERO16, 1, &[]));
    r.expect(0x95, ZERO16, 1, ST_BAD_STATE, 0, 0);
    assert!(
        !r.heartbeat,
        "no session exists, so no heartbeat (§24, §41)"
    );
    assert_eq!(rig.m.state(), State::NoSession);
    assert!(rig.b.commits.is_empty());
}

#[test]
fn abort_leaves_the_committed_ruleset_alone() {
    let mut rig = staging_over_committed();
    let r = rig.op(OP_SYNC_ABORT, &[]);
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(
        rig.committed_snap(),
        Some(snap_of_vector(vector("minimal")))
    );
    assert_eq!(rig.b.commits.len(), 1);
}

// ---------------------------------------------------------------------------
// Staging order (§23), with `reference`: 5 sets, 8 elements, 12 rules
// ---------------------------------------------------------------------------

const N_SETS: usize = 5;
const N_ELEMENTS: usize = 8;
const N_RULES: usize = 12;

/// HELLO, SYNC_BEGIN for `reference`, then the first `s` sets, `e` elements
/// and `r` rules; every step must be OK.
fn staged(s: usize, e: usize, r: usize) -> Rig {
    let v = vector("reference");
    let recs = records(&v.ruleset);
    assert_eq!(
        (recs.sets.len(), recs.elements.len(), recs.rules.len()),
        (N_SETS, N_ELEMENTS, N_RULES)
    );
    let mut rig = Rig::idle();
    assert!(rig.begin(recs.header).is_ok());
    for x in &recs.sets[..s] {
        rig.ok(OP_SYNC_SET, x);
    }
    for x in &recs.elements[..e] {
        rig.ok(OP_SYNC_ELEMENT, x);
    }
    for x in &recs.rules[..r] {
        rig.ok(OP_SYNC_RULE, x);
    }
    assert_eq!(rig.m.state(), State::Staging);
    rig
}

/// A valid extra set (id 5, IPv4) beyond the announced five.
fn extra_set() -> Vec<u8> {
    let mut v = vec![0u8; 35];
    v[0] = 5;
    v[2] = 4;
    v[3..12].copy_from_slice(b"extra_set");
    v
}

/// A valid extra element (set 4, 192.0.2.0/24), sorting after the others.
fn extra_element() -> Vec<u8> {
    let mut v = vec![0u8; 20];
    v[0] = 4;
    v[2] = 4;
    v[3] = 24;
    v[4..8].copy_from_slice(&[192, 0, 2, 0]);
    v
}

/// A valid extra rule: rule 11 of `reference` renumbered 12.
fn extra_rule() -> Vec<u8> {
    let v = vector("reference");
    let recs = records(&v.ruleset);
    let mut r = recs.rules[N_RULES - 1].to_vec();
    r[0..4].copy_from_slice(&12u32.to_le_bytes());
    r
}

/// Sends `m` as `op`, expects REJECTED with `number`, IDLE, and that a new
/// SYNC_BEGIN with a full sequence then commits.
fn rejected_then_recovers(mut rig: Rig, op: u8, payload: &[u8], number: u8, label: &str) {
    let r = rig.op(op, payload);
    let id = r.request_id();
    r.expect_rejected(op, id, number);
    assert!(r.heartbeat, "{label}");
    assert_eq!(rig.m.state(), State::Idle, "{label}");
    // The staged ruleset is gone.
    let r = rig.op(OP_SYNC_SET, min_set());
    assert_eq!(r.status, StatusCode::BadState, "{label}");
    assert!(rig.b.commits.is_empty(), "{label}");
    // A new SYNC_BEGIN and a full sequence commit successfully.
    let v = vector("reference");
    let r = rig.full(&v.ruleset, &v.signature);
    assert_eq!(r.status, StatusCode::Ok, "{label}: recovery: {r:?}");
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.b.commits.len(), 1, "{label}");
    assert_eq!(
        rig.committed_snap(),
        Some(snap_of_vector(v)),
        "{label}: committed"
    );
}

#[test]
fn set_after_n_sets_is_unexpected_record() {
    rejected_then_recovers(
        staged(N_SETS, 0, 0),
        OP_SYNC_SET,
        &extra_set(),
        REJ_UNEXPECTED_RECORD,
        "SET after n_sets",
    );
}

#[test]
fn set_after_an_element_is_unexpected_record() {
    rejected_then_recovers(
        staged(N_SETS, 1, 0),
        OP_SYNC_SET,
        &extra_set(),
        REJ_UNEXPECTED_RECORD,
        "SET after an element",
    );
}

#[test]
fn set_after_a_rule_is_unexpected_record() {
    rejected_then_recovers(
        staged(N_SETS, N_ELEMENTS, 1),
        OP_SYNC_SET,
        &extra_set(),
        REJ_UNEXPECTED_RECORD,
        "SET after a rule",
    );
}

#[test]
fn element_before_all_sets_is_unexpected_record() {
    let v = vector("reference");
    let recs = records(&v.ruleset);
    for n in [0, 1, 2, N_SETS - 1] {
        rejected_then_recovers(
            staged(n, 0, 0),
            OP_SYNC_ELEMENT,
            recs.elements[0],
            REJ_UNEXPECTED_RECORD,
            &format!("ELEMENT after {n} of {N_SETS} sets"),
        );
    }
}

#[test]
fn element_after_n_elements_is_unexpected_record() {
    rejected_then_recovers(
        staged(N_SETS, N_ELEMENTS, 0),
        OP_SYNC_ELEMENT,
        &extra_element(),
        REJ_UNEXPECTED_RECORD,
        "ELEMENT after n_elements",
    );
}

#[test]
fn element_after_a_rule_is_unexpected_record() {
    rejected_then_recovers(
        staged(N_SETS, N_ELEMENTS, 1),
        OP_SYNC_ELEMENT,
        &extra_element(),
        REJ_UNEXPECTED_RECORD,
        "ELEMENT after a rule",
    );
}

#[test]
fn rule_before_all_elements_is_unexpected_record() {
    let v = vector("reference");
    let recs = records(&v.ruleset);
    for (s, e) in [
        (0, 0),
        (3, 0),
        (N_SETS, 0),
        (N_SETS, 3),
        (N_SETS, N_ELEMENTS - 1),
    ] {
        rejected_then_recovers(
            staged(s, e, 0),
            OP_SYNC_RULE,
            recs.rules[0],
            REJ_UNEXPECTED_RECORD,
            &format!("RULE after {s} sets and {e} elements"),
        );
    }
}

#[test]
fn rule_after_n_rules_is_unexpected_record() {
    rejected_then_recovers(
        staged(N_SETS, N_ELEMENTS, N_RULES),
        OP_SYNC_RULE,
        &extra_rule(),
        REJ_UNEXPECTED_RECORD,
        "RULE after n_rules",
    );
}

#[test]
fn commit_before_all_announced_records_is_bad_length() {
    let v = vector("reference");
    for (s, e, r) in [
        (0, 0, 0),
        (3, 0, 0),
        (N_SETS, 0, 0),
        (N_SETS, 4, 0),
        (N_SETS, N_ELEMENTS, 0),
        (N_SETS, N_ELEMENTS, N_RULES - 1),
    ] {
        rejected_then_recovers(
            staged(s, e, r),
            OP_SYNC_COMMIT,
            &v.signature,
            REJ_BAD_LENGTH,
            &format!("COMMIT after {s}/{e}/{r} records"),
        );
    }
}

#[test]
fn a_fully_staged_reference_ruleset_commits() {
    let v = vector("reference");
    let mut rig = staged(N_SETS, N_ELEMENTS, N_RULES);
    let r = rig.commit(&v.signature);
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(r.body().len(), 40);
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.committed_snap(), Some(snap_of_vector(v)));
}
