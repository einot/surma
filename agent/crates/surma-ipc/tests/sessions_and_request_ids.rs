//! Sessions (spec §21, "Rules"), request IDs (§22, "Rules") and the
//! parser steps 8 and 9 of §24, including the HELLO payload checks of §19
//! and the BAD_PAYLOAD reasons of §17. Also the heartbeat before a session
//! exists (§24 "Checks and statuses", §41; ADR 0001 assumption 40): a message
//! that passes steps 1-9 in NO_SESSION consumes its request ID but restarts
//! the helper's timer only if it is the HELLO that establishes the session.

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
// C. Sessions
// ---------------------------------------------------------------------------

#[test]
fn before_hello_a_non_zero_session_is_bad_session_for_every_operation() {
    for op in REQUEST_CODES {
        let mut rig = Rig::new();
        // Includes HELLO with header session S.
        let r = rig.send(&msg(op, SESSION, 1, &sample_payload(op)));
        r.expect(op | 0x80, ZERO16, 1, ST_BAD_SESSION, 0, 0);
        assert_eq!(r.status, StatusCode::BadSession);
        assert!(!r.heartbeat, "op {op:#x}");
        assert_eq!(rig.m.state(), State::NoSession);
        assert_eq!(rig.m.last_request_id(), 0, "nothing consumed");
        assert_eq!(rig.b.mutating_calls(), 0);
    }
}

#[test]
fn before_hello_any_single_non_zero_byte_in_the_session_is_bad_session() {
    for i in 0..16 {
        let mut rig = Rig::new();
        let mut s = [0u8; 16];
        s[i] = 1;
        let r = rig.send(&msg(OP_PING, s, 1, &[]));
        r.expect(0x82, ZERO16, 1, ST_BAD_SESSION, 0, 0);
    }
}

#[test]
fn before_hello_a_non_hello_request_with_zero_session_is_bad_state() {
    for op in REQUEST_CODES {
        if op == OP_HELLO {
            continue;
        }
        let mut rig = Rig::new();
        let r = rig.send(&msg(op, ZERO16, 1, &sample_payload(op)));
        r.expect(op | 0x80, ZERO16, 1, ST_BAD_STATE, 0, 0);
        assert_eq!(r.status, StatusCode::BadState);
        // The message passed steps 1-9, but no session exists once it has been
        // handled, so it does not restart the helper's timer (§24, §41, ADR
        // 0001 assumption 40). Its request ID is consumed all the same (§22).
        assert!(!r.heartbeat, "op {op:#x}: no session, no heartbeat");
        assert_eq!(rig.m.state(), State::NoSession);
        assert_eq!(rig.m.last_request_id(), 1, "the ID is consumed");
        assert_eq!(rig.b.mutating_calls(), 0);
        assert_eq!(rig.b.status_calls, 0);
    }
}

/// HELLO requests that fail at step 11 or 13, with the expected response.
fn bad_hellos() -> Vec<(&'static str, Vec<u8>, u8, u8)> {
    // (label, request with request_id 1, status, reason)
    vec![
        (
            "protocol_version 0",
            msg(OP_HELLO, ZERO16, 1, &hello_payload(0, SESSION)),
            ST_BAD_PAYLOAD,
            1,
        ),
        (
            "protocol_version 2",
            msg(OP_HELLO, ZERO16, 1, &hello_payload(2, SESSION)),
            ST_BAD_PAYLOAD,
            1,
        ),
        (
            "zero session",
            msg(OP_HELLO, ZERO16, 1, &hello_payload(1, ZERO16)),
            ST_BAD_PAYLOAD,
            2,
        ),
        (
            "both wrong: reason 1 first",
            msg(OP_HELLO, ZERO16, 1, &hello_payload(2, ZERO16)),
            ST_BAD_PAYLOAD,
            1,
        ),
        (
            "payload_len 17",
            msg(OP_HELLO, ZERO16, 1, &hello_payload(1, SESSION)[..17]),
            ST_BAD_LENGTH,
            0,
        ),
        (
            "payload_len 19",
            {
                let mut p = hello_payload(1, SESSION);
                p.push(0);
                msg(OP_HELLO, ZERO16, 1, &p)
            },
            ST_BAD_LENGTH,
            0,
        ),
        (
            "payload_len 0",
            msg(OP_HELLO, ZERO16, 1, &[]),
            ST_BAD_LENGTH,
            0,
        ),
    ]
}

#[test]
fn hello_payload_errors_consume_the_id_and_stay_in_no_session() {
    for (label, req, status, reason) in bad_hellos() {
        let mut rig = Rig::new();
        let r = rig.send(&req);
        // The message passed step 8, but no session exists: zero session. A
        // HELLO that is rejected does not establish one, so it consumes its
        // ID but does not restart the heartbeat timer (§24, §41).
        r.expect(0x81, ZERO16, 1, status, reason, 0);
        assert!(!r.heartbeat, "{label}");
        assert_eq!(rig.m.state(), State::NoSession, "{label}");
        assert_eq!(rig.m.last_request_id(), 1, "{label}: ID consumed");

        // The same ID is no longer valid, even for a correct HELLO.
        let r = rig.send(&hello_msg(1));
        r.expect(0x81, ZERO16, 1, ST_BAD_REQUEST_ID, 0, 0);
        assert_eq!(rig.m.state(), State::NoSession);

        // A later valid HELLO with a greater ID succeeds.
        let r = rig.send(&hello_msg(2));
        assert_eq!(hx(&r.raw), hx(&ok_resp(OP_HELLO, 2)), "{label}");
        assert_eq!(rig.m.state(), State::Idle, "{label}");
        assert_eq!(rig.m.last_request_id(), 2);
    }
}

#[test]
fn a_rejected_hello_does_not_use_up_the_one_allowed_hello() {
    // Several failures in a row, then success.
    let mut rig = Rig::new();
    for (i, (_, req, _, _)) in bad_hellos().into_iter().enumerate() {
        // Re-stamp the request ID to i + 1.
        let mut req = req;
        req[20..28].copy_from_slice(&u64::try_from(i + 1).unwrap().to_le_bytes());
        let r = rig.send(&req);
        assert!(!r.is_ok());
        assert!(!r.heartbeat, "a rejected HELLO restarts nothing");
        assert_eq!(rig.m.state(), State::NoSession);
    }
    let r = rig.send(&hello_msg(100));
    assert!(r.is_ok());
    assert!(r.heartbeat, "the HELLO that establishes the session does");
    assert_eq!(rig.m.state(), State::Idle);
}

#[test]
fn before_a_session_exists_only_the_accepted_hello_restarts_the_heartbeat() {
    // §24 "Checks and statuses" and §41 (helper bullet); ADR 0001 assumption
    // 40: `Outcome::heartbeat` is true iff the message passed steps 1-9 and a
    // session exists once `handle` has returned. Request-ID consumption (§22)
    // is unaffected, so before HELLO the two differ.
    let mut rig = Rig::new();

    // 1. A PING with the zero session passes steps 1-9 and is BAD_STATE.
    let r = rig.send(&msg(OP_PING, ZERO16, 1, &[]));
    r.expect(0x82, ZERO16, 1, ST_BAD_STATE, 0, 0);
    assert_eq!(r.status, StatusCode::BadState);
    assert!(!r.heartbeat, "1: BAD_STATE before HELLO");
    assert_eq!(rig.m.last_request_id(), 1, "1: consumed");
    assert_eq!(rig.m.state(), State::NoSession);

    // 2. A HELLO with protocol_version 2 is BAD_PAYLOAD (reason 1).
    let r = rig.send(&msg(OP_HELLO, ZERO16, 2, &hello_payload(2, SESSION)));
    r.expect(0x81, ZERO16, 2, ST_BAD_PAYLOAD, 1, 0);
    assert_eq!(r.status, StatusCode::BadPayload);
    assert!(!r.heartbeat, "2: rejected HELLO");
    assert_eq!(rig.m.last_request_id(), 2, "2: consumed");
    assert_eq!(rig.m.state(), State::NoSession);

    // 3. A HELLO with payload_len 17 is BAD_LENGTH.
    let short = hello_payload(1, SESSION);
    let r = rig.send(&msg(OP_HELLO, ZERO16, 3, &short[..17]));
    r.expect(0x81, ZERO16, 3, ST_BAD_LENGTH, 0, 0);
    assert_eq!(r.status, StatusCode::BadLength);
    assert!(!r.heartbeat, "3: HELLO with payload_len 17");
    assert_eq!(rig.m.last_request_id(), 3, "3: consumed");
    assert_eq!(rig.m.state(), State::NoSession);

    // 4. A valid HELLO establishes the session and restarts the timer.
    let r = rig.send(&hello_msg(4));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_HELLO, 4)));
    assert_eq!(r.status, StatusCode::Ok);
    assert!(r.heartbeat, "4: the accepted HELLO");
    assert_eq!(rig.m.last_request_id(), 4);
    assert_eq!(rig.m.state(), State::Idle);

    // 5. From the accepted HELLO on, every message that passes steps 1-9
    // restarts the timer, whatever its status: SYNC_ABORT in IDLE is BAD_STATE.
    let r = rig.send(&rq(OP_SYNC_ABORT, 5, &[]));
    r.expect(0x95, SESSION, 5, ST_BAD_STATE, 0, 0);
    assert_eq!(r.status, StatusCode::BadState);
    assert!(r.heartbeat, "5: BAD_STATE inside the session");
    assert_eq!(rig.m.last_request_id(), 5, "5: consumed");
    assert_eq!(rig.m.state(), State::Idle);
}

#[test]
fn the_hello_response_carries_the_new_session_id() {
    let mut rig = Rig::new();
    let r = rig.send(&e_request(1));
    assert_eq!(hx(&r.raw), hx(&e_response(1)));
    assert_eq!(r.session(), SESSION);
    assert_eq!(rig.m.state(), State::Idle);

    // Another session value is stored as sent.
    let other: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let mut rig = Rig::new();
    let r = rig.send(&msg(OP_HELLO, ZERO16, 1, &hello_payload(1, other)));
    r.expect(0x81, other, 1, ST_OK, 0, 0);
    // Requests now need `other`, not S.
    let r = rig.send(&msg(OP_PING, SESSION, 2, &[]));
    r.expect(0x82, ZERO16, 2, ST_BAD_SESSION, 0, 0);
    let r = rig.send(&msg(OP_PING, other, 2, &[]));
    r.expect(0x82, other, 2, ST_OK, 0, 0);
}

#[test]
fn a_session_id_that_is_all_ones_is_valid() {
    let mut rig = Rig::new();
    let ff = [0xffu8; 16];
    let r = rig.send(&msg(OP_HELLO, ZERO16, 1, &hello_payload(1, ff)));
    assert!(r.is_ok());
    let r = rig.send(&msg(OP_PING, ff, 2, &[]));
    assert!(r.is_ok());
}

#[test]
fn after_hello_a_zero_session_is_bad_session() {
    let mut rig = Rig::idle();
    for op in REQUEST_CODES {
        let r = rig.send(&msg(op, ZERO16, 5, &sample_payload(op)));
        r.expect(op | 0x80, ZERO16, 5, ST_BAD_SESSION, 0, 0);
        assert!(!r.heartbeat);
    }
    assert_eq!(rig.m.last_request_id(), 1);
    assert_eq!(rig.m.state(), State::Idle);
}

#[test]
fn after_hello_s_with_any_single_byte_altered_is_bad_session() {
    for i in 0..16 {
        for delta in [0x01u8, 0x80, 0xff] {
            let mut rig = Rig::idle();
            let mut s = SESSION;
            s[i] ^= delta;
            let r = rig.send(&msg(OP_PING, s, 5, &[]));
            r.expect(0x82, ZERO16, 5, ST_BAD_SESSION, 0, 0);
            assert!(!r.heartbeat, "byte {i} ^ {delta:#x}");
            assert_eq!(rig.m.last_request_id(), 1);
        }
    }
}

#[test]
fn a_second_hello_with_zero_header_is_bad_session() {
    let mut rig = Rig::idle();
    let r = rig.send(&hello_msg(2));
    r.expect(0x81, ZERO16, 2, ST_BAD_SESSION, 0, 0);
    assert!(!r.heartbeat);
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.m.last_request_id(), 1);
    // The session is unchanged.
    let r = rig.send(&rq(OP_PING, 2, &[]));
    assert!(r.is_ok());
}

#[test]
fn a_second_hello_carrying_s_in_the_header_is_bad_state() {
    let mut rig = Rig::idle();
    let r = rig.send(&msg(OP_HELLO, SESSION, 2, &hello_payload(1, SESSION)));
    r.expect(0x81, SESSION, 2, ST_BAD_STATE, 0, 0);
    assert!(r.heartbeat);
    assert_eq!(rig.m.last_request_id(), 2);
    assert_eq!(rig.m.state(), State::Idle);

    // A second HELLO with a new session value cannot replace S.
    let other = [9u8; 16];
    let r = rig.send(&msg(OP_HELLO, SESSION, 3, &hello_payload(1, other)));
    r.expect(0x81, SESSION, 3, ST_BAD_STATE, 0, 0);
    let r = rig.send(&msg(OP_PING, other, 4, &[]));
    assert_eq!(r.status, StatusCode::BadSession);
    let r = rig.send(&rq(OP_PING, 4, &[]));
    assert!(r.is_ok());
}

#[test]
fn hello_in_staging_is_bad_state_or_bad_session_and_discards_staging() {
    for header_session in [SESSION, ZERO16] {
        let mut rig = Rig::idle();
        let r = rig.begin(min_hdr());
        assert!(r.is_ok());
        assert_eq!(rig.m.state(), State::Staging);
        let r = rig.send(&msg(
            OP_HELLO,
            header_session,
            10,
            &hello_payload(1, SESSION),
        ));
        assert!(!r.is_ok());
        assert_eq!(rig.m.state(), State::Idle);
    }
}

// ---------------------------------------------------------------------------
// D. Request IDs
// ---------------------------------------------------------------------------

#[test]
fn hello_with_request_id_zero_is_bad_request_id() {
    let mut rig = Rig::new();
    let r = rig.send(&msg(OP_HELLO, ZERO16, 0, &hello_payload(1, SESSION)));
    r.expect(0x81, ZERO16, 0, ST_BAD_REQUEST_ID, 0, 0);
    assert!(!r.heartbeat);
    assert_eq!(rig.m.state(), State::NoSession);
    assert_eq!(rig.m.last_request_id(), 0);
}

#[test]
fn hello_with_request_id_1_is_ok() {
    let mut rig = Rig::new();
    let r = rig.send(&hello_msg(1));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_HELLO, 1)));
    assert_eq!(rig.m.last_request_id(), 1);
}

#[test]
fn a_first_request_id_of_1000_is_ok() {
    let mut rig = Rig::new();
    let r = rig.send(&hello_msg(1000));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_HELLO, 1000)));
    assert_eq!(rig.m.last_request_id(), 1000);
    assert_eq!(rig.m.state(), State::Idle);
    // The first request after HELLO needs only an ID greater than HELLO's.
    assert!(rig.send(&rq(OP_PING, 1001, &[])).is_ok());
    assert_eq!(
        rig.send(&rq(OP_PING, 1001, &[])).status,
        StatusCode::BadRequestId
    );
}

#[test]
fn ids_must_strictly_increase_and_gaps_are_allowed() {
    let mut rig = Rig::new();
    assert!(rig.send(&hello_msg(5)).is_ok());
    assert_eq!(rig.m.last_request_id(), 5);
    // 5 and 4 are not greater than the last consumed ID.
    for id in [5u64, 4, 1, 0] {
        let r = rig.send(&rq(OP_PING, id, &[]));
        r.expect(0x82, SESSION, id, ST_BAD_REQUEST_ID, 0, 0);
        assert!(!r.heartbeat, "ID {id}");
        assert_eq!(rig.m.last_request_id(), 5, "nothing consumed");
    }
    // 6 is OK, then 100 (a gap).
    let r = rig.send(&rq(OP_PING, 6, &[]));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_PING, 6)));
    let r = rig.send(&rq(OP_PING, 100, &[]));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_PING, 100)));
    assert_eq!(rig.m.last_request_id(), 100);
    let r = rig.send(&rq(OP_PING, 99, &[]));
    assert_eq!(r.status, StatusCode::BadRequestId);
    assert_eq!(rig.m.last_request_id(), 100);
}

#[test]
fn rejections_at_steps_2_to_9_consume_nothing() {
    let mut rig = Rig::new();
    assert!(rig.send(&hello_msg(5)).is_ok());
    let bad: Vec<(&str, Vec<u8>, Transport)> = vec![
        (
            "truncated",
            rq(OP_PING, 6, &[]),
            Transport {
                truncated: true,
                ..Transport::default()
            },
        ),
        (
            "ctrunc",
            rq(OP_PING, 6, &[]),
            Transport {
                control_truncated: true,
                ..Transport::default()
            },
        ),
        (
            "ancillary",
            rq(OP_PING, 6, &[]),
            Transport {
                ancillary: true,
                ..Transport::default()
            },
        ),
        (
            "mismatch",
            raw_msg(1, OP_PING, 0, SESSION, 6, 3, &[]),
            Transport::default(),
        ),
        (
            "version",
            raw_msg(2, OP_PING, 0, SESSION, 6, 0, &[]),
            Transport::default(),
        ),
        (
            "operation",
            raw_msg(1, 0x7f, 0, SESSION, 6, 0, &[]),
            Transport::default(),
        ),
        (
            "flags",
            raw_msg(1, OP_PING, 1, SESSION, 6, 0, &[]),
            Transport::default(),
        ),
        (
            "session",
            msg(OP_PING, ZERO16, 6, &[]),
            Transport::default(),
        ),
        ("stale", rq(OP_PING, 5, &[]), Transport::default()),
    ];
    for (label, m, tr) in &bad {
        let r = rig.send_t(m, *tr);
        assert!(!r.is_ok(), "{label}");
        assert!(!r.heartbeat, "{label}");
        assert_eq!(rig.m.last_request_id(), 5, "{label}: nothing consumed");
    }
    // The same ID 6 is still accepted.
    let r = rig.send(&rq(OP_PING, 6, &[]));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_PING, 6)));
    assert_eq!(rig.m.last_request_id(), 6);
}

#[test]
fn rejections_at_step_10_or_later_consume_the_id() {
    // BAD_STATE with ID 9, then PING with ID 9.
    let mut rig = Rig::idle();
    let r = rig.send(&rq(OP_SYNC_SET, 9, min_set()));
    r.expect(0x91, SESSION, 9, ST_BAD_STATE, 0, 0);
    assert_eq!(rig.m.last_request_id(), 9);
    let r = rig.send(&rq(OP_PING, 9, &[]));
    r.expect(0x82, SESSION, 9, ST_BAD_REQUEST_ID, 0, 0);
    assert!(rig.send(&rq(OP_PING, 10, &[])).is_ok());

    // BAD_LENGTH (step 11).
    let mut rig = Rig::idle();
    let r = rig.send(&rq(OP_PING, 9, &[0]));
    r.expect(0x82, SESSION, 9, ST_BAD_LENGTH, 0, 0);
    assert_eq!(rig.m.last_request_id(), 9);
    assert_eq!(
        rig.send(&rq(OP_PING, 9, &[])).status,
        StatusCode::BadRequestId
    );

    // UNSUPPORTED (step 10).
    let mut rig = Rig::idle();
    assert_eq!(
        rig.send(&rq(OP_FAILSAFE_ENTER, 9, &[])).status,
        StatusCode::Unsupported
    );
    assert_eq!(rig.m.last_request_id(), 9);
    assert_eq!(
        rig.send(&rq(OP_PING, 9, &[])).status,
        StatusCode::BadRequestId
    );

    // BAD_PAYLOAD (step 13).
    let mut rig = Rig::idle();
    assert_eq!(
        rig.send(&rq(OP_STARTUP_COMPLETE, 9, &[0])).status,
        StatusCode::BadPayload
    );
    assert_eq!(
        rig.send(&rq(OP_PING, 9, &[])).status,
        StatusCode::BadRequestId
    );

    // REJECTED (step 13).
    let mut rig = Rig::idle();
    let mut bad = min_hdr().to_vec();
    bad[0] = 2; // format_version 2
    assert_eq!(
        rig.send(&rq(OP_SYNC_BEGIN, 9, &bad)).status,
        StatusCode::Rejected
    );
    assert_eq!(
        rig.send(&rq(OP_PING, 9, &[])).status,
        StatusCode::BadRequestId
    );
    assert_eq!(rig.m.last_request_id(), 9);
}

#[test]
fn u64_max_is_accepted_once_and_then_nothing_passes() {
    let mut rig = Rig::idle();
    let r = rig.send(&rq(OP_PING, u64::MAX, &[]));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_PING, u64::MAX)));
    assert!(r.heartbeat);
    assert_eq!(rig.m.last_request_id(), u64::MAX);

    // The same ID again, and every other message, is BAD_REQUEST_ID, and
    // none of them restarts the heartbeat timer.
    let mut attempts: Vec<Vec<u8>> = vec![
        rq(OP_PING, u64::MAX, &[]),
        rq(OP_PING, u64::MAX - 1, &[]),
        rq(OP_PING, 0, &[]),
        rq(OP_PING, 1, &[]),
        rq(OP_PING, 1 << 63, &[]),
    ];
    for op in REQUEST_CODES {
        attempts.push(rq(op, u64::MAX, &sample_payload(op)));
        attempts.push(rq(op, 2, &sample_payload(op)));
    }
    for m in &attempts {
        let r = rig.send(m);
        assert_eq!(r.status, StatusCode::BadRequestId, "{}", hx(m));
        assert!(!r.heartbeat);
        assert_eq!(rig.m.last_request_id(), u64::MAX);
    }
    assert_eq!(rig.m.state(), State::Idle);
}

#[test]
fn u64_max_as_the_hello_id_is_accepted_and_ends_the_useful_life_of_the_session() {
    let mut rig = Rig::new();
    let r = rig.send(&hello_msg(u64::MAX));
    assert_eq!(hx(&r.raw), hx(&ok_resp(OP_HELLO, u64::MAX)));
    assert_eq!(rig.m.state(), State::Idle);
    let r = rig.send(&rq(OP_PING, u64::MAX, &[]));
    assert_eq!(r.status, StatusCode::BadRequestId);
    assert!(!r.heartbeat);
    let r = rig.send(&rq(OP_PING, 1, &[]));
    assert_eq!(r.status, StatusCode::BadRequestId);
}

#[test]
fn an_id_one_below_u64_max_leaves_exactly_one_more_id() {
    let mut rig = Rig::idle();
    assert!(rig.send(&rq(OP_PING, u64::MAX - 1, &[])).is_ok());
    assert!(rig.send(&rq(OP_PING, u64::MAX, &[])).is_ok());
    assert_eq!(
        rig.send(&rq(OP_PING, u64::MAX, &[])).status,
        StatusCode::BadRequestId
    );
}
