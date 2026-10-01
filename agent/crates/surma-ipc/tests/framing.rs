//! Framing, header checks and the order of the parser's checks: spec §16
//! (Receiving: the three facts about `recvmsg()`), §17 (Header, Version,
//! Flags, Operation codes, Responses, status and BAD_MESSAGE tables), §24
//! (steps 2-11 and their order; "Checks and statuses") and §41 / §24 (which
//! messages restart the heartbeat: those that pass steps 1-9 and after which a
//! session exists; before HELLO only the HELLO that establishes it, ADR 0001
//! assumption 40).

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

fn t(truncated: bool, control_truncated: bool, ancillary: bool) -> Transport {
    Transport {
        truncated,
        control_truncated,
        ancillary,
    }
}

/// A rig in IDLE with last consumed request ID 1; session S.
fn idle() -> Rig {
    let rig = Rig::idle();
    assert_eq!(rig.m.last_request_id(), 1);
    assert_eq!(rig.m.state(), State::Idle);
    rig
}

fn expect_bad_message(rig: &mut Rig, m: &[u8], tr: Transport, op: u8, id: u64, reason: u8) {
    let r = rig.send_t(m, tr);
    r.expect(op, ZERO16, id, ST_BAD_MESSAGE, reason, 0);
    assert_eq!(r.status, StatusCode::BadMessage);
    assert!(!r.heartbeat, "BAD_MESSAGE is not a valid message");
    assert_eq!(rig.m.last_request_id(), 1, "nothing consumed");
    assert_eq!(rig.m.state(), State::Idle);
}

// ---------------------------------------------------------------------------
// Transport flags (steps 2 and 3), checked before the length
// ---------------------------------------------------------------------------

#[test]
fn transport_flags_come_before_ancillary_data_and_before_the_length() {
    let ping = rq(OP_PING, 9, &[]);
    let five = vec![1, 2, 0, 0, 0];
    let v2 = raw_msg(2, OP_PING, 0, SESSION, 9, 0, &[]);
    let long = raw_msg(1, OP_PING, 0, SESSION, 9, 227, &[0; 227]);
    let short29 = ping[..29].to_vec();
    // (message, transport, response op, response request_id, reason)
    let cases: Vec<(Vec<u8>, Transport, u8, u64, u8)> = vec![
        // MSG_TRUNC plus ancillary data gives TRUNCATED.
        (ping.clone(), t(true, false, true), 0x82, 9, BM_TRUNCATED),
        // MSG_CTRUNC plus ancillary data gives CONTROL_TRUNCATED.
        (
            ping.clone(),
            t(false, true, true),
            0x82,
            9,
            BM_CONTROL_TRUNCATED,
        ),
        // Both truncation flags: MSG_TRUNC is checked first.
        (ping.clone(), t(true, true, false), 0x82, 9, BM_TRUNCATED),
        (ping.clone(), t(true, true, true), 0x82, 9, BM_TRUNCATED),
        (ping.clone(), t(false, false, true), 0x82, 9, BM_ANCILLARY),
        (ping.clone(), t(true, false, false), 0x82, 9, BM_TRUNCATED),
        (
            ping.clone(),
            t(false, true, false),
            0x82,
            9,
            BM_CONTROL_TRUNCATED,
        ),
        // Ancillary data on a 5-byte message: ANCILLARY_DATA, op 0xFF, id 0.
        (five.clone(), t(false, false, true), 0xff, 0, BM_ANCILLARY),
        (five.clone(), t(true, false, false), 0xff, 0, BM_TRUNCATED),
        (
            five.clone(),
            t(false, true, false),
            0xff,
            0,
            BM_CONTROL_TRUNCATED,
        ),
        (vec![], t(true, false, true), 0xff, 0, BM_TRUNCATED),
        (vec![], t(false, false, true), 0xff, 0, BM_ANCILLARY),
        (short29, t(true, false, false), 0xff, 0, BM_TRUNCATED),
        // The transport flags also come before the version check.
        (v2, t(false, false, true), 0xff, 9, BM_ANCILLARY),
        // ...and before TOO_LONG.
        (long, t(false, false, true), 0x82, 9, BM_ANCILLARY),
    ];
    for (i, (m, tr, op, id, reason)) in cases.iter().enumerate() {
        let mut rig = idle();
        let r = rig.send_t(m, *tr);
        assert_eq!(
            hx(&r.raw),
            hx(&resp(*op, ZERO16, *id, ST_BAD_MESSAGE, *reason, 0)),
            "case {i}"
        );
        assert_eq!(r.status, StatusCode::BadMessage, "case {i}");
        assert!(!r.heartbeat, "case {i}");
        assert_eq!(rig.m.last_request_id(), 1, "case {i}");
    }
}

// ---------------------------------------------------------------------------
// Length (step 4)
// ---------------------------------------------------------------------------

#[test]
fn empty_message_is_too_short() {
    let mut rig = idle();
    expect_bad_message(&mut rig, &[], Transport::default(), 0xff, 0, BM_TOO_SHORT);
}

#[test]
fn every_length_below_30_is_too_short_with_op_ff_and_id_0() {
    let full = rq(OP_PING, 0x0102_0304_0506_0708, &[]);
    for len in 0..30 {
        let mut rig = idle();
        expect_bad_message(
            &mut rig,
            &full[..len],
            Transport::default(),
            0xff,
            0,
            BM_TOO_SHORT,
        );
    }
}

#[test]
fn a_29_byte_message_is_too_short_even_though_bytes_20_to_27_exist() {
    let mut full = rq(OP_PING, 0x1122_3344_5566_7788, &[]);
    full.truncate(29);
    assert_eq!(full.len(), 29);
    let mut rig = idle();
    let r = rig.send(&full);
    r.expect(0xff, ZERO16, 0, ST_BAD_MESSAGE, BM_TOO_SHORT, 0);
    assert!(!r.heartbeat);
}

#[test]
fn a_256_byte_message_is_not_too_long_so_bad_operation_wins() {
    let m = raw_msg(1, 0x7f, 0, SESSION, 9, 226, &[0; 226]);
    assert_eq!(m.len(), 256);
    let mut rig = idle();
    let r = rig.send(&m);
    r.expect(0xff, ZERO16, 9, ST_BAD_OPERATION, 0, 0);
    assert_eq!(r.status, StatusCode::BadOperation);
    assert!(!r.heartbeat);
}

#[test]
fn a_well_framed_256_byte_ping_passes_framing_and_fails_the_payload_length() {
    let m = raw_msg(1, OP_PING, 0, SESSION, 9, 226, &[0; 226]);
    assert_eq!(m.len(), 256);
    let mut rig = idle();
    let r = rig.send(&m);
    r.expect(0x82, SESSION, 9, ST_BAD_LENGTH, 0, 0);
    assert!(r.heartbeat);
    assert_eq!(rig.m.last_request_id(), 9);
}

#[test]
fn a_257_byte_message_is_too_long() {
    let m = raw_msg(1, OP_PING, 0, SESSION, 9, 227, &[0; 227]);
    assert_eq!(m.len(), 257);
    let mut rig = idle();
    expect_bad_message(&mut rig, &m, Transport::default(), 0x82, 9, BM_TOO_LONG);
    // TOO_LONG comes before LENGTH_MISMATCH.
    let m = raw_msg(1, OP_PING, 0, SESSION, 9, 5, &[0; 227]);
    expect_bad_message(&mut rig, &m, Transport::default(), 0x82, 9, BM_TOO_LONG);
    // Much longer messages too.
    let m = raw_msg(1, OP_PING, 0, SESSION, 9, 0, &[0; 1000]);
    expect_bad_message(&mut rig, &m, Transport::default(), 0x82, 9, BM_TOO_LONG);
}

#[test]
fn length_mismatch_when_payload_len_is_too_large_or_too_small() {
    let mut rig = idle();
    // payload_len 1, no payload (X6).
    let m = raw_msg(1, OP_PING, 0, SESSION, 9, 1, &[]);
    expect_bad_message(
        &mut rig,
        &m,
        Transport::default(),
        0x82,
        9,
        BM_LENGTH_MISMATCH,
    );
    // payload_len 0 with one payload byte.
    let m = raw_msg(1, OP_PING, 0, SESSION, 9, 0, &[0]);
    expect_bad_message(
        &mut rig,
        &m,
        Transport::default(),
        0x82,
        9,
        BM_LENGTH_MISMATCH,
    );
    // A HELLO-sized message that says 19 or 17.
    let m = raw_msg(1, OP_HELLO, 0, ZERO16, 9, 19, &[0; 18]);
    expect_bad_message(
        &mut rig,
        &m,
        Transport::default(),
        0x81,
        9,
        BM_LENGTH_MISMATCH,
    );
    let m = raw_msg(1, OP_HELLO, 0, ZERO16, 9, 17, &[0; 18]);
    expect_bad_message(
        &mut rig,
        &m,
        Transport::default(),
        0x81,
        9,
        BM_LENGTH_MISMATCH,
    );
    // The mismatch is decided at step 4, before the version: op is 0xFF then.
    let m = raw_msg(2, OP_PING, 0, SESSION, 9, 1, &[]);
    expect_bad_message(
        &mut rig,
        &m,
        Transport::default(),
        0xff,
        9,
        BM_LENGTH_MISMATCH,
    );
    // And before the operation check: an unknown operation also gives 0xFF.
    let m = raw_msg(1, 0x7f, 0, SESSION, 9, 1, &[]);
    expect_bad_message(
        &mut rig,
        &m,
        Transport::default(),
        0xff,
        9,
        BM_LENGTH_MISMATCH,
    );
    // A mismatch of one in every direction, for every request code.
    for op in REQUEST_CODES {
        let size = payload_size_of(op);
        let payload = sample_payload(op);
        let too_big = raw_msg(
            1,
            op,
            0,
            SESSION,
            9,
            u16::try_from(size + 1).unwrap(),
            &payload,
        );
        expect_bad_message(
            &mut rig,
            &too_big,
            Transport::default(),
            op | 0x80,
            9,
            BM_LENGTH_MISMATCH,
        );
        if size > 0 {
            let too_small = raw_msg(
                1,
                op,
                0,
                SESSION,
                9,
                u16::try_from(size - 1).unwrap(),
                &payload,
            );
            expect_bad_message(
                &mut rig,
                &too_small,
                Transport::default(),
                op | 0x80,
                9,
                BM_LENGTH_MISMATCH,
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Version, operation and flags (steps 5-7)
// ---------------------------------------------------------------------------

#[test]
fn versions_0_2_and_255_are_bad_version_with_op_ff() {
    for version in [0u8, 2, 255] {
        let mut rig = idle();
        let m = raw_msg(version, OP_PING, 0, SESSION, 9, 0, &[]);
        let r = rig.send(&m);
        r.expect(0xff, ZERO16, 9, ST_BAD_VERSION, 0, 0);
        assert_eq!(r.status, StatusCode::BadVersion);
        assert!(!r.heartbeat);
        assert_eq!(rig.m.last_request_id(), 1);
    }
}

#[test]
fn every_byte_that_is_not_a_request_code_is_bad_operation_with_op_ff() {
    let mut rig = idle();
    let mut rejected = 0;
    for b in 0..=255u8 {
        if REQUEST_CODES.contains(&b) {
            continue;
        }
        let m = raw_msg(1, b, 0, SESSION, 9, 0, &[]);
        let r = rig.send(&m);
        r.expect(0xff, ZERO16, 9, ST_BAD_OPERATION, 0, 0);
        assert_eq!(r.status, StatusCode::BadOperation, "operation {b:#04x}");
        assert!(!r.heartbeat);
        rejected += 1;
    }
    assert_eq!(rejected, 256 - 12);
    assert_eq!(rig.m.last_request_id(), 1);
    // Response codes sent as requests are among them.
    for b in REQUEST_CODES {
        let m = raw_msg(1, b | 0x80, 0, SESSION, 9, 0, &[]);
        let r = rig.send(&m);
        assert_eq!(r.status, StatusCode::BadOperation);
    }
}

#[test]
fn every_request_code_gets_past_step_6() {
    // With a flag bit set, a request code is rejected by step 7, never by step 6.
    for op in REQUEST_CODES {
        let mut rig = idle();
        let m = raw_msg(
            1,
            op,
            1,
            SESSION,
            9,
            u16::try_from(payload_size_of(op)).unwrap(),
            &sample_payload(op),
        );
        let r = rig.send(&m);
        r.expect(op | 0x80, ZERO16, 9, ST_BAD_FLAGS, 0, 0);
    }
}

#[test]
fn each_of_the_16_flag_bits_alone_is_bad_flags_with_the_request_op() {
    for op in REQUEST_CODES {
        for bit in 0..16u32 {
            let mut rig = idle();
            let flags = 1u16 << bit;
            let m = raw_msg(
                1,
                op,
                flags,
                SESSION,
                9,
                u16::try_from(payload_size_of(op)).unwrap(),
                &sample_payload(op),
            );
            let r = rig.send(&m);
            r.expect(op | 0x80, ZERO16, 9, ST_BAD_FLAGS, 0, 0);
            assert_eq!(r.status, StatusCode::BadFlags);
            assert!(!r.heartbeat);
            assert_eq!(rig.m.last_request_id(), 1, "op {op:#x} flag bit {bit}");
        }
    }
}

#[test]
fn all_flag_bits_set_is_bad_flags() {
    let mut rig = idle();
    let m = raw_msg(1, OP_PING, 0xffff, SESSION, 9, 0, &[]);
    let r = rig.send(&m);
    r.expect(0x82, ZERO16, 9, ST_BAD_FLAGS, 0, 0);
}

// ---------------------------------------------------------------------------
// Adjacent pairs of checks, steps 5-11: the earlier check decides
// ---------------------------------------------------------------------------

#[test]
fn step_4_beats_step_5() {
    // Bad version and a length mismatch: the framing error wins.
    let mut rig = idle();
    let m = raw_msg(2, OP_PING, 0, SESSION, 9, 1, &[]);
    expect_bad_message(
        &mut rig,
        &m,
        Transport::default(),
        0xff,
        9,
        BM_LENGTH_MISMATCH,
    );
}

#[test]
fn step_5_beats_step_6() {
    let mut rig = idle();
    let m = raw_msg(2, 0x7f, 0, SESSION, 9, 0, &[]);
    let r = rig.send(&m);
    r.expect(0xff, ZERO16, 9, ST_BAD_VERSION, 0, 0);
}

#[test]
fn step_6_beats_step_7() {
    let mut rig = idle();
    let m = raw_msg(1, 0x7f, 1, SESSION, 9, 0, &[]);
    let r = rig.send(&m);
    r.expect(0xff, ZERO16, 9, ST_BAD_OPERATION, 0, 0);
}

#[test]
fn step_7_beats_step_8() {
    let mut rig = idle();
    let m = raw_msg(1, OP_PING, 1, ZERO16, 9, 0, &[]);
    let r = rig.send(&m);
    r.expect(0x82, ZERO16, 9, ST_BAD_FLAGS, 0, 0);
}

#[test]
fn step_8_beats_step_9() {
    // Wrong session and a stale request ID (1 was consumed by HELLO).
    let mut rig = idle();
    let m = msg(OP_PING, ZERO16, 1, &[]);
    let r = rig.send(&m);
    r.expect(0x82, ZERO16, 1, ST_BAD_SESSION, 0, 0);
    assert!(!r.heartbeat);
}

#[test]
fn step_9_beats_step_10() {
    // A stale ID on an operation that is not allowed in IDLE.
    let mut rig = idle();
    let r = rig.send(&rq(OP_SYNC_SET, 1, min_set()));
    r.expect(0x91, SESSION, 1, ST_BAD_REQUEST_ID, 0, 0);
    assert!(!r.heartbeat);
    assert_eq!(rig.m.last_request_id(), 1);
}

#[test]
fn step_10_beats_step_11() {
    // IDLE does not allow SYNC_SET, and the payload length is also wrong.
    let mut rig = idle();
    let m = raw_msg(1, OP_SYNC_SET, 0, SESSION, 9, 0, &[]);
    let r = rig.send(&m);
    r.expect(0x91, SESSION, 9, ST_BAD_STATE, 0, 0);
    assert!(r.heartbeat);

    // The §19 conditions belong to step 10: STARTUP_COMPLETE while the table
    // is present is BAD_STATE even with a wrong payload length.
    let mut rig = idle();
    rig.b.set_present(1, [0; 32]);
    let m = raw_msg(1, OP_STARTUP_COMPLETE, 0, SESSION, 9, 0, &[]);
    let r = rig.send(&m);
    r.expect(0xa0, SESSION, 9, ST_BAD_STATE, 0, 0);

    // So does configuration: no failsafe policy is UNSUPPORTED before BAD_LENGTH.
    let mut rig = idle();
    let m = raw_msg(1, OP_FAILSAFE_ENTER, 0, SESSION, 9, 1, &[0]);
    let r = rig.send(&m);
    r.expect(0xa1, SESSION, 9, ST_UNSUPPORTED, 0, 0);
    assert!(r.heartbeat);

    // BAD_STATE for a failed FAILSAFE_LEAVE condition comes before BAD_LENGTH.
    let mut rig = Rig::idle_with(config_failsafe());
    let m = raw_msg(1, OP_FAILSAFE_LEAVE, 0, SESSION, 9, 1, &[0]);
    let r = rig.send(&m);
    r.expect(0xa2, SESSION, 9, ST_BAD_STATE, 0, 0);

    // A payload of the wrong size where the state does allow the operation
    // is BAD_LENGTH.
    let mut rig = idle();
    let m = raw_msg(1, OP_SYNC_BEGIN, 0, SESSION, 9, 45, &[0; 45]);
    let r = rig.send(&m);
    r.expect(0x90, SESSION, 9, ST_BAD_LENGTH, 0, 0);
    assert_eq!(rig.m.state(), State::Idle);
}

// ---------------------------------------------------------------------------
// Response session_id rule (§17)
// ---------------------------------------------------------------------------

#[test]
fn the_response_session_is_zero_up_to_step_8_and_s_from_step_9() {
    // Steps 2-8: zero.
    let mut rig = idle();
    let r = rig.send_t(&rq(OP_PING, 9, &[]), t(true, false, false));
    assert_eq!(r.session(), ZERO16);
    let r = rig.send(&raw_msg(2, OP_PING, 0, SESSION, 9, 0, &[]));
    assert_eq!(r.session(), ZERO16);
    let r = rig.send(&raw_msg(1, 0x7f, 0, SESSION, 9, 0, &[]));
    assert_eq!(r.session(), ZERO16);
    let r = rig.send(&raw_msg(1, OP_PING, 1, SESSION, 9, 0, &[]));
    assert_eq!(r.session(), ZERO16);
    let r = rig.send(&msg(OP_PING, ZERO16, 9, &[]));
    assert_eq!(r.session(), ZERO16);
    let mut wrong = SESSION;
    wrong[7] ^= 0x40;
    let r = rig.send(&msg(OP_PING, wrong, 9, &[]));
    assert_eq!(r.status, StatusCode::BadSession);
    assert_eq!(r.session(), ZERO16);

    // Step 9 and later: S.
    let r = rig.send(&rq(OP_PING, 1, &[])); // stale ID
    r.expect(0x82, SESSION, 1, ST_BAD_REQUEST_ID, 0, 0);
    let r = rig.send(&rq(OP_SYNC_ABORT, 9, &[])); // BAD_STATE
    r.expect(0x95, SESSION, 9, ST_BAD_STATE, 0, 0);
    let r = rig.send(&rq(OP_PING, 10, &[0])); // BAD_LENGTH
    r.expect(0x82, SESSION, 10, ST_BAD_LENGTH, 0, 0);
    let r = rig.send(&rq(OP_PING, 11, &[])); // OK
    assert_eq!(r.session(), SESSION);
}

#[test]
fn before_hello_no_session_exists_so_every_response_carries_zero() {
    let mut rig = Rig::new();
    // BAD_STATE at step 10 passed the session check but no session exists.
    let r = rig.send(&msg(OP_PING, ZERO16, 1, &[]));
    r.expect(0x82, ZERO16, 1, ST_BAD_STATE, 0, 0);
    // No session exists once it has been handled: no heartbeat (§24, §41).
    assert!(!r.heartbeat);
    // A rejected HELLO does not establish one.
    let r = rig.send(&msg(OP_HELLO, ZERO16, 2, &hello_payload(2, SESSION)));
    r.expect(0x81, ZERO16, 2, ST_BAD_PAYLOAD, 1, 0);
    assert!(!r.heartbeat);
}

// ---------------------------------------------------------------------------
// Invariants of every response (§17)
// ---------------------------------------------------------------------------

#[test]
fn every_response_has_version_1_flags_0_and_a_consistent_length() {
    let mut rig = Rig::new();
    let mut msgs: Vec<(Vec<u8>, Transport)> = vec![
        (vec![], Transport::default()),
        (vec![1], t(false, false, true)),
        (hello_msg(1), Transport::default()),
        (rq(OP_PING, 2, &[]), Transport::default()),
        (rq(OP_GET_STATUS, 3, &[]), Transport::default()),
        (rq(OP_SYNC_BEGIN, 4, min_hdr()), Transport::default()),
        (rq(OP_PING, 1, &[]), Transport::default()),
        (
            raw_msg(9, OP_PING, 0, SESSION, 5, 0, &[]),
            Transport::default(),
        ),
        (rq(OP_SYNC_ABORT, 6, &[]), Transport::default()),
        (rq(OP_SYNC_ABORT, 7, &[]), Transport::default()),
        (rq(OP_FAILSAFE_ENTER, 8, &[]), Transport::default()),
    ];
    msgs.push((rq(OP_GET_STATUS, 9, &[]), Transport::default()));
    for (m, tr) in &msgs {
        let r = rig.send_t(m, *tr);
        assert_eq!(r.raw[0], 1);
        assert_eq!(&r.raw[2..4], &[0, 0]);
        assert_eq!(usize::from(r.payload_len()), r.raw.len() - 30);
        assert_eq!(r.raw[30], r.status.code());
    }
    // The bodies of OK responses: GET_STATUS 77 bytes, payload_len 81.
    let r = rig.send(&rq(OP_GET_STATUS, 10, &[]));
    assert_eq!(r.raw.len(), 111);
    assert_eq!(r.payload_len(), 81);
    assert_eq!(r.op(), 0x83);
}

// ---------------------------------------------------------------------------
// L. Heartbeat (§24, §41): true iff the message passed steps 1-9 and a session
// exists once it has been handled. The first two tests run inside a session
// (HELLO accepted); the last one covers the time before one exists.
// ---------------------------------------------------------------------------

fn heartbeat_case(label: &str, m: &[u8], tr: Transport, status: StatusCode, heartbeat: bool) {
    let mut rig = idle();
    let r = rig.send_t(m, tr);
    assert_eq!(r.status, status, "{label}: status");
    assert_eq!(r.heartbeat, heartbeat, "{label}: heartbeat");
}

#[test]
fn heartbeat_is_false_for_a_rejection_at_each_of_steps_2_to_9() {
    let n = Transport::default();
    let ping = rq(OP_PING, 9, &[]);
    heartbeat_case(
        "step 2 MSG_TRUNC",
        &ping,
        t(true, false, false),
        StatusCode::BadMessage,
        false,
    );
    heartbeat_case(
        "step 2 MSG_CTRUNC",
        &ping,
        t(false, true, false),
        StatusCode::BadMessage,
        false,
    );
    heartbeat_case(
        "step 3 ancillary",
        &ping,
        t(false, false, true),
        StatusCode::BadMessage,
        false,
    );
    heartbeat_case(
        "step 4 too short",
        &[1, 2],
        n,
        StatusCode::BadMessage,
        false,
    );
    heartbeat_case(
        "step 4 too long",
        &raw_msg(1, OP_PING, 0, SESSION, 9, 227, &[0; 227]),
        n,
        StatusCode::BadMessage,
        false,
    );
    heartbeat_case(
        "step 4 length mismatch",
        &raw_msg(1, OP_PING, 0, SESSION, 9, 1, &[]),
        n,
        StatusCode::BadMessage,
        false,
    );
    heartbeat_case(
        "step 5 version",
        &raw_msg(2, OP_PING, 0, SESSION, 9, 0, &[]),
        n,
        StatusCode::BadVersion,
        false,
    );
    heartbeat_case(
        "step 6 operation",
        &raw_msg(1, 0x7f, 0, SESSION, 9, 0, &[]),
        n,
        StatusCode::BadOperation,
        false,
    );
    heartbeat_case(
        "step 7 flags",
        &raw_msg(1, OP_PING, 1, SESSION, 9, 0, &[]),
        n,
        StatusCode::BadFlags,
        false,
    );
    heartbeat_case(
        "step 8 session",
        &msg(OP_PING, ZERO16, 9, &[]),
        n,
        StatusCode::BadSession,
        false,
    );
    heartbeat_case(
        "step 9 request ID",
        &rq(OP_PING, 1, &[]),
        n,
        StatusCode::BadRequestId,
        false,
    );
}

#[test]
fn heartbeat_is_true_for_every_message_that_passed_step_9() {
    let n = Transport::default();
    heartbeat_case("OK", &rq(OP_PING, 9, &[]), n, StatusCode::Ok, true);
    heartbeat_case(
        "step 10 BAD_STATE",
        &rq(OP_SYNC_ABORT, 9, &[]),
        n,
        StatusCode::BadState,
        true,
    );
    heartbeat_case(
        "step 10 UNSUPPORTED",
        &rq(OP_FAILSAFE_ENTER, 9, &[]),
        n,
        StatusCode::Unsupported,
        true,
    );
    heartbeat_case(
        "step 11 BAD_LENGTH",
        &rq(OP_PING, 9, &[0]),
        n,
        StatusCode::BadLength,
        true,
    );
    heartbeat_case(
        "step 13 BAD_PAYLOAD",
        &rq(OP_STARTUP_COMPLETE, 9, &[3]),
        n,
        StatusCode::BadPayload,
        true,
    );
    let mut bad_format = min_hdr().to_vec();
    bad_format[0] = 2;
    heartbeat_case(
        "step 13 REJECTED",
        &rq(OP_SYNC_BEGIN, 9, &bad_format),
        n,
        StatusCode::Rejected,
        true,
    );

    // Step 14: the kernel refuses.
    let mut rig = Rig::idle_with(config_failsafe());
    rig.b.enter_errno = Some(1);
    let r = rig.send(&rq(OP_FAILSAFE_ENTER, 9, &[]));
    assert_eq!(r.status, StatusCode::ApplyFailed);
    assert!(r.heartbeat);
}

#[test]
fn before_a_session_exists_a_rejected_hello_consumes_its_id_but_gives_no_heartbeat() {
    // A HELLO that fails its payload checks passed steps 1-9, but it does not
    // establish a session, so it does not restart the helper's timer (§24,
    // §41, ADR 0001 assumption 40). Its request ID is consumed (§22).
    let mut rig = Rig::new();
    let r = rig.send(&msg(OP_HELLO, ZERO16, 1, &hello_payload(2, SESSION)));
    assert_eq!(r.status, StatusCode::BadPayload);
    assert!(!r.heartbeat);
    assert_eq!(rig.m.last_request_id(), 1);
    assert_eq!(rig.m.state(), State::NoSession);

    // A HELLO with request_id 0 fails step 9: no heartbeat, nothing consumed.
    let r = rig.send(&msg(OP_HELLO, ZERO16, 0, &hello_payload(1, SESSION)));
    assert_eq!(r.status, StatusCode::BadRequestId);
    assert!(!r.heartbeat);
    assert_eq!(rig.m.last_request_id(), 1);

    // The HELLO that is accepted does restart it.
    let r = rig.send(&hello_msg(2));
    assert_eq!(r.status, StatusCode::Ok);
    assert!(r.heartbeat);
    assert_eq!(rig.m.state(), State::Idle);
}
