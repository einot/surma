//! The normative worked examples of spec §24 (E1-E9 and X1-X24), which every
//! implementation "SHALL produce exactly". Also covers §17 (Responses),
//! §19 (generation rule, cases a-d; Startup and failsafe), §21, §22, §23, §41
//! (which messages restart the heartbeat: "Consumed") and ADR 0001's
//! Amendment of 2026-09-30 (E9, X21-X24).
//!
//! Every expected byte string is the spec's hex, written in the spec's own
//! notation (see `common::sp`).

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
// A1. E1-E8 in sequence
// ---------------------------------------------------------------------------

/// E3-E7 built by slicing `minimal` (bytes 0..46, 46..81, 81..101, 101..223
/// and the `signature` line), as the Network Agent does (§19).
fn request_from_minimal(n: usize) -> Vec<u8> {
    let (op, payload): (u8, Vec<u8>) = match n {
        3 => (OP_SYNC_BEGIN, min_bytes()[0..46].to_vec()),
        4 => (OP_SYNC_SET, min_bytes()[46..81].to_vec()),
        5 => (OP_SYNC_ELEMENT, min_bytes()[81..101].to_vec()),
        6 => (OP_SYNC_RULE, min_bytes()[101..223].to_vec()),
        7 => (OP_SYNC_COMMIT, min_sig().to_vec()),
        _ => panic!("E{n} is not a SYNC step"),
    };
    rq(op, u64::try_from(n).unwrap(), &payload)
}

#[test]
fn minimal_slices_equal_the_field_by_field_hex_of_the_spec() {
    let v = vector("minimal");
    assert_eq!(v.ruleset.len(), 223);
    assert_eq!(hx(&v.ruleset[0..46]), hx(&e_payload(3)), "E3 payload");
    assert_eq!(hx(&v.ruleset[46..81]), hx(&e_payload(4)), "E4 payload");
    assert_eq!(hx(&v.ruleset[81..101]), hx(&e_payload(5)), "E5 payload");
    assert_eq!(hx(&v.ruleset[101..223]), hx(&e_payload(6)), "E6 payload");
    assert_eq!(hx(&v.signature), E7_SIG_HEX, "E7 signature");
    assert_eq!(hx(&v.digest), E7_DIGEST_HEX, "E7 digest");
    // The payload sizes of E3-E6 are the §19 sizes.
    assert_eq!(e_payload(3).len(), 46);
    assert_eq!(e_payload(4).len(), 35);
    assert_eq!(e_payload(5).len(), 20);
    assert_eq!(e_payload(6).len(), 122);
    assert_eq!(e_payload(7).len(), 64);
    // The full requests built from the slices equal the spec's requests.
    for n in 3..=7 {
        assert_eq!(
            hx(&request_from_minimal(n)),
            hx(&e_request(n)),
            "E{n} request"
        );
    }
}

#[test]
fn e1_to_e8_in_sequence() {
    let mut rig = Rig::new();
    let req_lens = [48, 30, 76, 65, 50, 152, 94, 30];
    let resp_lens = [34, 34, 34, 34, 34, 34, 74, 111];
    let states = [
        State::Idle,
        State::Idle,
        State::Staging,
        State::Staging,
        State::Staging,
        State::Staging,
        State::Idle,
        State::Idle,
    ];
    assert_eq!(rig.m.state(), State::NoSession);
    assert_eq!(rig.m.last_request_id(), 0);
    assert!(rig.m.committed().is_none());
    for n in 1..=8usize {
        let req = if (3..=7).contains(&n) {
            request_from_minimal(n)
        } else {
            e_request(n)
        };
        assert_eq!(req.len(), req_lens[n - 1], "E{n} request length");
        let r = rig.send(&req);
        assert_eq!(hx(&r.raw), hx(&e_response(n)), "E{n} response bytes");
        assert_eq!(r.raw.len(), resp_lens[n - 1], "E{n} response length");
        assert_eq!(r.status, StatusCode::Ok, "E{n} status");
        assert!(r.heartbeat, "E{n} heartbeat");
        assert_eq!(rig.m.state(), states[n - 1], "E{n} state");
        assert_eq!(
            rig.m.last_request_id(),
            u64::try_from(n).unwrap(),
            "E{n} last request ID"
        );
        if n == 6 {
            assert!(rig.b.commits.is_empty(), "no commit before E7");
            assert!(rig.m.committed().is_none());
        }
        if n == 7 {
            // commit was called exactly once, with decode(minimal); the
            // machine now holds the same ruleset.
            assert_eq!(rig.b.commits.len(), 1);
            let want = snap_of_vector(vector("minimal"));
            assert_eq!(rig.b.commits[0], want, "view given to commit");
            assert_eq!(rig.committed_snap(), Some(want), "committed()");
            assert_eq!(hx(&rig.b.commits[0].digest), E7_DIGEST_HEX);
        }
    }
    assert_eq!(rig.b.status_calls, 1, "status() called once by E8");
    assert_eq!(rig.b.commits.len(), 1);
}

// ---------------------------------------------------------------------------
// A2. X1-X24
// ---------------------------------------------------------------------------

/// A fresh run of E1..=En under the common setup (table absent, nothing
/// committed).
fn after_e(n: usize) -> Rig {
    let mut rig = Rig::new();
    for k in 1..=n {
        let r = rig.send(&e_request(k));
        assert_eq!(hx(&r.raw), hx(&e_response(k)), "E{k} while setting up");
    }
    rig
}

/// The state after E1-E8 for the rejected-message examples: IDLE, session S,
/// last consumed ID 8, generation 42 committed, the helper's view of the
/// table present with the current schema, marker generation 42, E7's digest.
fn after_e8() -> Rig {
    let mut rig = after_e(8);
    rig.b.set_present(42, e7_digest());
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.m.last_request_id(), 8);
    rig
}

struct Want {
    resp: &'static str,
    status: StatusCode,
    consumed: bool,
    last_id: u64,
    state: State,
}

fn check(rig: &mut Rig, req: &[u8], t: Transport, w: &Want) -> Reply {
    let r = rig.send_t(req, t);
    assert_eq!(hx(&r.raw), hx(&sp(w.resp)), "response bytes");
    assert_eq!(r.status, w.status, "status");
    assert_eq!(r.heartbeat, w.consumed, "consumed / heartbeat");
    assert_eq!(rig.m.last_request_id(), w.last_id, "last request ID");
    assert_eq!(rig.m.state(), w.state, "state");
    r
}

fn trunc() -> Transport {
    Transport {
        truncated: true,
        ..Transport::default()
    }
}
fn ctrunc() -> Transport {
    Transport {
        control_truncated: true,
        ..Transport::default()
    }
}
fn anc() -> Transport {
    Transport {
        ancillary: true,
        ..Transport::default()
    }
}

/// The 30-byte PING with request_id 9 of X2-X4.
fn x2_request() -> Vec<u8> {
    sp("01 02 0000 S 0900000000000000 0000")
}

#[test]
fn x1_too_short() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &sp("01 02"),
        Transport::default(),
        &Want {
            resp: "01 ff 0000 00x16 0000000000000000 0400 01 04 0000",
            status: StatusCode::BadMessage,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
}

#[test]
fn x2_truncated() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &x2_request(),
        trunc(),
        &Want {
            resp: "01 82 0000 00x16 0900000000000000 0400 01 01 0000",
            status: StatusCode::BadMessage,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
}

#[test]
fn x3_control_truncated() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &x2_request(),
        ctrunc(),
        &Want {
            resp: "01 82 0000 00x16 0900000000000000 0400 01 02 0000",
            status: StatusCode::BadMessage,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
}

#[test]
fn x4_ancillary_data() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &x2_request(),
        anc(),
        &Want {
            resp: "01 82 0000 00x16 0900000000000000 0400 01 03 0000",
            status: StatusCode::BadMessage,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
}

#[test]
fn x5_too_long() {
    let mut rig = after_e8();
    let req = sp("01 02 0000 S 0900000000000000 e300 00x227");
    assert_eq!(req.len(), 257);
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 82 0000 00x16 0900000000000000 0400 01 05 0000",
            status: StatusCode::BadMessage,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
}

#[test]
fn x6_length_mismatch() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &sp("01 02 0000 S 0900000000000000 0100"),
        Transport::default(),
        &Want {
            resp: "01 82 0000 00x16 0900000000000000 0400 01 06 0000",
            status: StatusCode::BadMessage,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
}

#[test]
fn x7_bad_version() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &sp("02 02 0000 S 0900000000000000 0000"),
        Transport::default(),
        &Want {
            resp: "01 ff 0000 00x16 0900000000000000 0400 02 00 0000",
            status: StatusCode::BadVersion,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
}

#[test]
fn x8_bad_operation_7f_00_and_82() {
    for op in [0x7fu8, 0x00, 0x82] {
        let mut rig = after_e8();
        let req = sp(&format!("01 {op:02x} 0000 S 0900000000000000 0000"));
        check(
            &mut rig,
            &req,
            Transport::default(),
            &Want {
                resp: "01 ff 0000 00x16 0900000000000000 0400 03 00 0000",
                status: StatusCode::BadOperation,
                consumed: false,
                last_id: 8,
                state: State::Idle,
            },
        );
    }
}

#[test]
fn x9_bad_flags() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &sp("01 02 0100 S 0900000000000000 0000"),
        Transport::default(),
        &Want {
            resp: "01 82 0000 00x16 0900000000000000 0400 04 00 0000",
            status: StatusCode::BadFlags,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
}

#[test]
fn x10_bad_session_and_second_hello() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &sp("01 02 0000 00x16 0900000000000000 0000"),
        Transport::default(),
        &Want {
            resp: "01 82 0000 00x16 0900000000000000 0400 05 00 0000",
            status: StatusCode::BadSession,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
    // A second HELLO (E1's request with request_id 9).
    check(
        &mut rig,
        &sp("01 01 0000 00x16 0900000000000000 1200 0100 S"),
        Transport::default(),
        &Want {
            resp: "01 81 0000 00x16 0900000000000000 0400 05 00 0000",
            status: StatusCode::BadSession,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
}

#[test]
fn x11_bad_request_id() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &sp("01 02 0000 S 0800000000000000 0000"),
        Transport::default(),
        &Want {
            resp: "01 82 0000 S 0800000000000000 0400 06 00 0000",
            status: StatusCode::BadRequestId,
            consumed: false,
            last_id: 8,
            state: State::Idle,
        },
    );
}

#[test]
fn x12_bad_state_abort_in_idle() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &sp("01 15 0000 S 0900000000000000 0000"),
        Transport::default(),
        &Want {
            resp: "01 95 0000 S 0900000000000000 0400 07 00 0000",
            status: StatusCode::BadState,
            consumed: true,
            last_id: 9,
            state: State::Idle,
        },
    );
    assert_eq!(rig.b.mutating_calls(), 1, "only E7's commit");
}

#[test]
fn x13_bad_length() {
    let mut rig = after_e8();
    let req = sp("01 02 0000 S 0900000000000000 0100 00");
    assert_eq!(req.len(), 31);
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 82 0000 S 0900000000000000 0400 08 00 0000",
            status: StatusCode::BadLength,
            consumed: true,
            last_id: 9,
            state: State::Idle,
        },
    );
}

#[test]
fn x14_bad_payload_startup_reason_then_startup_still_allowed() {
    let mut rig = after_e(1);
    check(
        &mut rig,
        &sp("01 20 0000 S 0200000000000000 0100 03"),
        Transport::default(),
        &Want {
            resp: "01 a0 0000 S 0200000000000000 0400 09 03 0000",
            status: StatusCode::BadPayload,
            consumed: true,
            last_id: 2,
            state: State::Idle,
        },
    );
    assert!(rig.b.startups.is_empty(), "startup_complete not called");
    // STARTUP_COMPLETE is still allowed afterwards.
    check(
        &mut rig,
        &sp("01 20 0000 S 0300000000000000 0100 01"),
        Transport::default(),
        &Want {
            resp: "01 a0 0000 S 0300000000000000 0400 00 00 0000",
            status: StatusCode::Ok,
            consumed: true,
            last_id: 3,
            state: State::Idle,
        },
    );
    assert_eq!(rig.b.startups.len(), 1);
}

#[test]
fn x15_bad_generation_equal_to_committed() {
    let mut rig = after_e8();
    let mut req = sp("01 10 0000 S 0900000000000000 2e00");
    req.extend(e_payload(3));
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 90 0000 S 0900000000000000 0400 0a 05 0000",
            status: StatusCode::Rejected,
            consumed: true,
            last_id: 9,
            state: State::Idle,
        },
    );
    assert_eq!(rig.b.commits.len(), 1, "commit not called again");
    assert_eq!(
        rig.committed_snap(),
        Some(snap_of_vector(vector("minimal")))
    );
}

#[test]
fn x16_unexpected_record_then_bad_state() {
    let mut rig = after_e(3);
    assert_eq!(rig.m.state(), State::Staging);
    let mut req = sp("01 13 0000 S 0400000000000000 7a00");
    req.extend(e_payload(6));
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 93 0000 S 0400000000000000 0400 0a 1e 0000",
            status: StatusCode::Rejected,
            consumed: true,
            last_id: 4,
            state: State::Idle,
        },
    );
    // A following SYNC_SET is BAD_STATE.
    let mut req = sp("01 11 0000 S 0500000000000000 2300");
    req.extend(e_payload(4));
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 91 0000 S 0500000000000000 0400 07 00 0000",
            status: StatusCode::BadState,
            consumed: true,
            last_id: 5,
            state: State::Idle,
        },
    );
    assert!(rig.b.commits.is_empty());
}

#[test]
fn x17_bad_length_commit_before_all_records() {
    let mut rig = after_e(5);
    let mut req = sp("01 14 0000 S 0600000000000000 4000");
    req.extend(e_payload(7));
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 94 0000 S 0600000000000000 0400 0a 08 0000",
            status: StatusCode::Rejected,
            consumed: true,
            last_id: 6,
            state: State::Idle,
        },
    );
    assert!(rig.b.commits.is_empty());
    assert!(rig.m.committed().is_none());
}

#[test]
fn x18_bad_signature() {
    let mut rig = after_e(6);
    let mut req = e_request(7);
    assert_eq!(req[30], 0xc2);
    req[30] = 0xc3;
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 94 0000 S 0700000000000000 0400 0a 1d 0000",
            status: StatusCode::Rejected,
            consumed: true,
            last_id: 7,
            state: State::Idle,
        },
    );
    assert!(rig.m.committed().is_none(), "nothing committed");
    assert!(rig.b.commits.is_empty(), "commit not called");
}

#[test]
fn x19_unsupported_without_failsafe_policy() {
    let mut rig = after_e8();
    check(
        &mut rig,
        &sp("01 21 0000 S 0900000000000000 0000"),
        Transport::default(),
        &Want {
            resp: "01 a1 0000 S 0900000000000000 0400 0b 00 0000",
            status: StatusCode::Unsupported,
            consumed: true,
            last_id: 9,
            state: State::Idle,
        },
    );
    assert_eq!(rig.b.enters, 0);
}

#[test]
fn x20_apply_failed_enobufs() {
    let mut rig = after_e(6);
    rig.b.commit_errno = Some(105);
    check(
        &mut rig,
        &e_request(7),
        Transport::default(),
        &Want {
            resp: "01 94 0000 S 0700000000000000 0400 0c 00 6900",
            status: StatusCode::ApplyFailed,
            consumed: true,
            last_id: 7,
            state: State::Idle,
        },
    );
    assert_eq!(rig.b.commits.len(), 1, "commit called once");
    assert!(rig.m.committed().is_none(), "nothing committed");
}

// ---------------------------------------------------------------------------
// A3. E9: reload after a restart
// ---------------------------------------------------------------------------

/// The E9 setup: table present with the current schema, marker generation 42,
/// E7's digest, failsafe inactive, nothing committed.
fn e9_rig() -> Rig {
    let mut rig = Rig::new();
    rig.b.set_present(42, e7_digest());
    rig
}

#[test]
fn e9_reload_after_restart() {
    let mut rig = e9_rig();
    for n in 1..=7usize {
        let r = rig.send(&e_request(n));
        assert_eq!(hx(&r.raw), hx(&e_response(n)), "E{n} under the E9 setup");
        assert_eq!(r.status, StatusCode::Ok, "E{n}");
        assert!(r.heartbeat);
    }
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.b.commits.len(), 1, "commit called exactly once");
    assert_eq!(rig.b.commits[0].generation, 42);
    assert_eq!(hx(&rig.b.commits[0].digest), E7_DIGEST_HEX);
    let want = snap_of_vector(vector("minimal"));
    assert_eq!(rig.b.commits[0], want);
    assert_eq!(rig.committed_snap(), Some(want), "committed() after reload");

    // E3 sent again with request_id 8 is rejected, as in X15.
    let mut req = sp("01 10 0000 S 0800000000000000 2e00");
    req.extend(e_payload(3));
    let r = rig.send(&req);
    assert_eq!(
        hx(&r.raw),
        hx(&sp("01 90 0000 S 0800000000000000 0400 0a 05 0000"))
    );
    assert_eq!(r.status, StatusCode::Rejected);
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.b.commits.len(), 1);
}

// ---------------------------------------------------------------------------
// A4. X21-X24
// ---------------------------------------------------------------------------

fn x21(flip_first_signature_byte: bool) {
    let mut rig = Rig::new();
    let mut digest = e7_digest();
    assert_eq!(digest[31], 0x50);
    digest[31] = 0x51;
    rig.b.set_present(42, digest);
    // E1 and E3-E6 are answered as shown (E3 is accepted tentatively).
    for n in [1usize, 3, 4, 5, 6] {
        let r = rig.send(&e_request(n));
        assert_eq!(hx(&r.raw), hx(&e_response(n)), "E{n}");
    }
    let mut req = e_request(7);
    if flip_first_signature_byte {
        req[30] = 0xc3;
    }
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 94 0000 S 0700000000000000 0400 0a 05 0000",
            status: StatusCode::Rejected,
            consumed: true,
            last_id: 7,
            state: State::Idle,
        },
    );
    assert!(
        rig.b.commits.is_empty(),
        "the backend is not asked to apply"
    );
    assert!(rig.m.committed().is_none(), "nothing committed");
}

#[test]
fn x21_equal_generation_different_digest() {
    x21(false);
}

#[test]
fn x21_digest_is_compared_before_the_signature() {
    x21(true);
}

#[test]
fn x22_equal_generation_table_absent_while_committed() {
    let mut rig = after_e8();
    rig.b.set_absent();
    let mut req = sp("01 10 0000 S 0900000000000000 2e00");
    req.extend(e_payload(3));
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 90 0000 S 0900000000000000 0400 0a 05 0000",
            status: StatusCode::Rejected,
            consumed: true,
            last_id: 9,
            state: State::Idle,
        },
    );
    assert_eq!(
        rig.committed_snap(),
        Some(snap_of_vector(vector("minimal")))
    );
}

#[test]
fn x23_ruleset_older_than_the_table() {
    let mut rig = Rig::new();
    rig.b.set_present(43, e7_digest());
    let r = rig.send(&e_request(1));
    assert_eq!(hx(&r.raw), hx(&e_response(1)));
    let mut req = sp("01 10 0000 S 0300000000000000 2e00");
    req.extend(e_payload(3));
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 90 0000 S 0300000000000000 0400 0a 05 0000",
            status: StatusCode::Rejected,
            consumed: true,
            last_id: 3,
            state: State::Idle,
        },
    );
    assert!(rig.m.committed().is_none());
    // STARTUP_COMPLETE is not allowed while the table is present.
    check(
        &mut rig,
        &sp("01 20 0000 S 0400000000000000 0100 01"),
        Transport::default(),
        &Want {
            resp: "01 a0 0000 S 0400000000000000 0400 07 00 0000",
            status: StatusCode::BadState,
            consumed: true,
            last_id: 4,
            state: State::Idle,
        },
    );
    assert!(rig.b.startups.is_empty());
    assert!(rig.b.commits.is_empty());
}

fn x24_up_to_e6() -> Rig {
    let mut rig = e9_rig();
    for n in [1usize, 3, 4, 5, 6] {
        let r = rig.send(&e_request(n));
        assert_eq!(hx(&r.raw), hx(&e_response(n)), "E{n}");
    }
    assert_eq!(rig.m.state(), State::Staging);
    rig
}

#[test]
fn x24_table_changed_while_staging_marker_43() {
    let mut rig = x24_up_to_e6();
    rig.b.set_present(43, e7_digest());
    check(
        &mut rig,
        &e_request(7),
        Transport::default(),
        &Want {
            resp: "01 94 0000 S 0700000000000000 0400 0a 05 0000",
            status: StatusCode::Rejected,
            consumed: true,
            last_id: 7,
            state: State::Idle,
        },
    );
    assert!(rig.m.committed().is_none());
    assert!(rig.b.commits.is_empty());
}

#[test]
fn x24_table_absent_at_commit_is_accepted_case_a() {
    let mut rig = x24_up_to_e6();
    rig.b.set_absent();
    let r = rig.send(&e_request(7));
    assert_eq!(hx(&r.raw), hx(&e_response(7)));
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.b.commits.len(), 1);
    assert!(rig.m.committed().is_some());
}

// ---------------------------------------------------------------------------
// The closing sentence of §24
// ---------------------------------------------------------------------------

#[test]
fn x10_request_after_e3_discards_the_staged_ruleset() {
    let mut rig = after_e(3);
    assert_eq!(rig.m.state(), State::Staging);
    check(
        &mut rig,
        &sp("01 02 0000 00x16 0900000000000000 0000"),
        Transport::default(),
        &Want {
            resp: "01 82 0000 00x16 0900000000000000 0400 05 00 0000",
            status: StatusCode::BadSession,
            consumed: false,
            last_id: 3,
            state: State::Idle,
        },
    );
    // The staged ruleset is gone: a SYNC_SET is now BAD_STATE.
    let mut req = sp("01 11 0000 S 0a00000000000000 2300");
    req.extend(e_payload(4));
    check(
        &mut rig,
        &req,
        Transport::default(),
        &Want {
            resp: "01 91 0000 S 0a00000000000000 0400 07 00 0000",
            status: StatusCode::BadState,
            consumed: true,
            last_id: 10,
            state: State::Idle,
        },
    );
}
