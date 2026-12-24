//! `Client`, the minimal Network Agent (ADR 0004 D7; spec §17 Responses and
//! Response checks in the Network Agent, §19, §41; ADR 0005 "Behaviour per
//! call"), against a fake channel that answers with scripted responses.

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

use std::cell::Cell;
use std::rc::Rc;

use common::*;
use surma_agent_core::{
    Answer, ChannelIo, Client, HEARTBEAT_INTERVAL, Held, Lost, Phase, Received, Saved,
};
use surma_ipc::{MAX_IPC_MESSAGE, Operation, StartupReason, Transport};
use surma_nft::Millis;

const START: u64 = 1_000;

struct Rig {
    client: Client,
    io: FakeIo,
    clock: Rc<Cell<u64>>,
    /// The number of requests the latest `turn` sent.
    delta: usize,
}

/// A client created at `START`; the clock reads `START`.
fn rig(saved: Saved) -> Rig {
    let clock = Rc::new(Cell::new(START));
    let io = FakeIo::new(&clock, &new_log());
    let client = Client::new(SESSION, saved, Millis(START)).unwrap();
    Rig {
        client,
        io,
        clock,
        delta: 0,
    }
}

impl Rig {
    /// Exactly one `Client::turn`.
    fn turn(&mut self) -> Result<(), Lost> {
        let before = self.sent();
        let result = self.client.turn(&mut self.io);
        self.delta = self.sent() - before;
        result
    }

    fn at(&mut self, t: u64) {
        self.clock.set(t);
    }

    fn sent(&self) -> usize {
        self.io.sent.len()
    }

    fn last(&self) -> &[u8] {
        self.io.sent.last().unwrap()
    }

    fn last_op(&self) -> u8 {
        self.last()[1]
    }

    fn last_id(&self) -> u64 {
        u64::from_le_bytes(self.last()[20..28].try_into().unwrap())
    }

    fn last_payload(&self) -> Vec<u8> {
        self.last()[30..].to_vec()
    }

    fn take(&mut self) -> Option<Answer> {
        self.client.take_answer()
    }

    /// The response to the last request, with this status triple and body.
    fn reply(&self, triple: (u8, u8, u16), body: &[u8]) -> Vec<u8> {
        resp(self.last_op() | 0x80, SESSION, self.last_id(), triple, body)
    }

    /// Delivers the response to the last request and makes one turn.
    fn answer3(&mut self, triple: (u8, u8, u16), body: &[u8]) -> Result<(), Lost> {
        let response = self.reply(triple, body);
        self.io.push(response);
        self.turn()
    }

    fn answer(&mut self, status: u8, body: &[u8]) -> Result<(), Lost> {
        self.answer3((status, 0, 0), body)
    }

    /// Delivers `message` and makes one turn.
    fn deliver(&mut self, message: Vec<u8>) -> Result<(), Lost> {
        self.io.push(message);
        self.turn()
    }

    /// Answers OK; the turn that received it sent the next request.
    fn ok(&mut self) {
        assert_eq!(self.answer(ST_OK, &[]), Ok(()));
        assert_eq!(self.delta, 1, "the next request goes out in the same turn");
    }

    fn expect_sent(&self, n: usize) {
        assert_eq!(self.delta, n, "requests sent by the last turn");
    }
}

/// The 81 bytes of a Status (spec §19) with this `table_state`.
fn status_body(table_state: u8) -> Vec<u8> {
    let mut b = vec![0u8; 81];
    b[9] = table_state;
    b[55] = 1;
    b[57] = 1;
    b[67..69].copy_from_slice(&1024u16.to_le_bytes());
    b[69..73].copy_from_slice(&16384u32.to_le_bytes());
    b[73..77].copy_from_slice(&4096u32.to_le_bytes());
    b[77..81].copy_from_slice(&4096u32.to_le_bytes());
    b
}

/// The 40 bytes of a CommitResult (spec §19).
fn commit_body(generation: u64, digest: &[u8; 32]) -> Vec<u8> {
    let mut b = generation.to_le_bytes().to_vec();
    b.extend_from_slice(digest);
    b
}

/// The CommitResult of `minimal`.
fn minimal_commit() -> Vec<u8> {
    commit_body(42, &vector_digest("minimal"))
}

/// A rig whose HELLO and GET_STATUS were answered, the Status holding
/// `table_state`; whatever the client sent next is the last request.
fn after_status(saved: Saved, table_state: u8) -> Rig {
    let mut r = rig(saved);
    assert_eq!(r.turn(), Ok(()));
    r.expect_sent(1);
    assert_eq!(r.last_op(), OP_HELLO);
    r.ok();
    assert_eq!(r.last_op(), OP_GET_STATUS);
    let body = status_body(table_state);
    assert_eq!(r.answer(ST_OK, &body), Ok(()));
    assert!(r.delta <= 1);
    r
}

/// A rig in a restore of `minimal` (table absent), the `SYNC_COMMIT`
/// outstanding.
fn at_commit() -> Rig {
    commit_rig(2)
}

/// As `at_commit`, the Status holding `table_state` (2 restores, 1 reloads).
fn commit_rig(table_state: u8) -> Rig {
    let mut r = after_status(saved_of(Kind::Present), table_state);
    for _ in 0..4 {
        assert_ne!(r.last_op(), OP_SYNC_COMMIT);
        r.ok();
    }
    assert_eq!(r.last_op(), OP_SYNC_COMMIT);
    r
}

fn commit_ok(generation: u64, digest: &[u8; 32]) -> Result<(), Lost> {
    let mut r = at_commit();
    r.answer(ST_OK, &commit_body(generation, digest))
}

// ---------------------------------------------------------------------------
// Basics
// ---------------------------------------------------------------------------

#[test]
fn new_refuses_an_all_zero_session() {
    assert!(Client::new([0; 16], Saved::Missing, Millis(0)).is_none());
    assert!(Client::new(SESSION, Saved::Missing, Millis(0)).is_some());
}

#[test]
fn hello_first() {
    let mut r = rig(Saved::Missing);
    assert_eq!(r.turn(), Ok(()));
    r.expect_sent(1);
    assert_eq!(r.io.sent, [hello_msg(1)]);
    // Request ID 1, a zero header session, protocol 1 and the session.
    assert_eq!(r.last_id(), 1);
    assert_eq!(r.last()[4..20], ZERO16);
    assert_eq!(r.last_payload(), hello_payload(1, SESSION));

    r.ok();
    assert_eq!(r.io.sent, [hello_msg(1), rq(OP_GET_STATUS, 2, &[])]);
}

// ---------------------------------------------------------------------------
// The branch table (D7)
// ---------------------------------------------------------------------------

#[test]
fn branch_table() {
    // (table_state, saved, phase, first request)
    let rows = [
        (2, Kind::Present, Phase::Restore, OP_SYNC_BEGIN),
        (3, Kind::Present, Phase::Restore, OP_SYNC_BEGIN),
        (1, Kind::Present, Phase::Reload, OP_SYNC_BEGIN),
    ];
    for (table_state, kind, phase, op) in rows {
        let r = after_status(saved_of(kind), table_state);
        assert_eq!(r.client.phase(), phase, "{table_state} {kind:?}");
        assert_eq!(r.last_op(), op, "{table_state} {kind:?}");
        r.expect_sent(1);
        assert_eq!(r.sent(), 3);
    }

    let reasons = [
        (Kind::Missing, StartupReason::NoRuleset, 1),
        (Kind::Invalid, StartupReason::RulesetInvalid, 2),
    ];
    for table_state in [2, 3] {
        for (kind, reason, byte) in reasons {
            let r = after_status(saved_of(kind), table_state);
            let phase = Phase::StartupComplete(reason);
            assert_eq!(r.client.phase(), phase, "{table_state} {kind:?}");
            assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
            assert_eq!(r.last_payload(), [byte]);
            r.expect_sent(1);
        }
    }

    for kind in [Kind::Missing, Kind::Invalid] {
        let r = after_status(saved_of(kind), 1);
        assert_eq!(r.client.phase(), Phase::Steady, "{kind:?}");
        assert_eq!(r.last_op(), OP_GET_STATUS, "nothing was sent");
        assert_eq!(r.sent(), 2);
        r.expect_sent(0);
    }
}

// ---------------------------------------------------------------------------
// Restore and reload
// ---------------------------------------------------------------------------

#[test]
fn restore_sends_the_file_in_order_and_checks_the_commit_result() {
    let want = saved_minimal();
    let mut r = after_status(saved_of(Kind::Present), 2);
    for i in 0..want.message_count() {
        let (op, payload) = want.message(i).unwrap();
        assert_eq!(r.last_op(), op.code(), "message {i}");
        assert_eq!(r.last_payload(), payload, "message {i}");
        assert_eq!(r.last_id(), 3 + u64::try_from(i).unwrap(), "message {i}");
        if i + 1 < want.message_count() {
            r.ok();
        }
    }
    assert_eq!(r.last_op(), OP_SYNC_COMMIT);

    assert_eq!(r.answer(ST_OK, &minimal_commit()), Ok(()));
    r.expect_sent(0);
    assert_eq!(r.client.phase(), Phase::Steady);

    let digest = vector_digest("minimal");
    assert_eq!(commit_ok(42, &digest), Ok(()));
    assert_eq!(commit_ok(43, &digest), Err(Lost::BadResponse));
    assert_eq!(commit_ok(41, &digest), Err(Lost::BadResponse));
    assert_eq!(commit_ok(42, &[0x11; 32]), Err(Lost::BadResponse));
}

#[test]
fn restore_rejected_stops_and_sends_startup_complete_2() {
    // REJECTED at SYNC_SET (reason 13, undeclared_set).
    let mut r = after_status(saved_of(Kind::Present), 2);
    r.ok();
    assert_eq!(r.last_op(), OP_SYNC_SET);
    assert_eq!(r.answer3((ST_REJECTED, 13, 0), &[]), Ok(()));
    r.expect_sent(1);
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    assert_eq!(r.last_payload(), [2]);
    let invalid = Phase::StartupComplete(StartupReason::RulesetInvalid);
    assert_eq!(r.client.phase(), invalid);
    assert_eq!(r.answer(ST_OK, &[]), Ok(()));
    r.expect_sent(0);
    assert_eq!(r.client.phase(), Phase::Steady);
    // HELLO, GET_STATUS, BEGIN, SET, STARTUP_COMPLETE.
    assert_eq!(r.sent(), 5);

    // APPLY_FAILED at SYNC_COMMIT (errno 5).
    let mut r = at_commit();
    assert_eq!(r.answer3((ST_APPLY_FAILED, 0, 5), &[]), Ok(()));
    r.expect_sent(1);
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    assert_eq!(r.last_payload(), [2]);
    assert_eq!(r.answer(ST_OK, &[]), Ok(()));
    r.expect_sent(0);
    assert_eq!(r.client.phase(), Phase::Steady);
}

#[test]
fn reload_rejected_goes_steady_without_startup_complete() {
    // REJECTED at SYNC_BEGIN (reason 5, bad_generation).
    let mut r = after_status(saved_of(Kind::Present), 1);
    assert_eq!(r.client.phase(), Phase::Reload);
    assert_eq!(r.last_op(), OP_SYNC_BEGIN);
    let sent = r.sent();
    assert_eq!(r.answer3((ST_REJECTED, 5, 0), &[]), Ok(()));
    assert_eq!(r.client.phase(), Phase::Steady);
    assert_eq!(r.sent(), sent, "no STARTUP_COMPLETE");
    r.expect_sent(0);

    // APPLY_FAILED at SYNC_COMMIT.
    let mut r = commit_rig(1);
    let sent = r.sent();
    assert_eq!(r.answer3((ST_APPLY_FAILED, 0, 5), &[]), Ok(()));
    assert_eq!(r.client.phase(), Phase::Steady);
    assert_eq!(r.sent(), sent, "no STARTUP_COMPLETE");
    r.expect_sent(0);

    // A reload that commits.
    let mut r = commit_rig(1);
    assert_eq!(r.answer(ST_OK, &minimal_commit()), Ok(()));
    assert_eq!(r.client.phase(), Phase::Steady);
    r.expect_sent(0);
}

#[test]
fn reload_other_status_ends_the_connection() {
    let mut r = after_status(saved_of(Kind::Present), 1);
    for _ in 0..3 {
        r.ok();
    }
    assert_eq!(r.last_op(), OP_SYNC_RULE);
    assert_eq!(r.answer(ST_BAD_STATE, &[]), Err(Lost::BadResponse));
}

// ---------------------------------------------------------------------------
// STARTUP_COMPLETE
// ---------------------------------------------------------------------------

#[test]
fn startup_complete_answers() {
    for status in [ST_OK, ST_BAD_STATE] {
        let mut r = after_status(Saved::Missing, 2);
        assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
        assert_eq!(r.answer(status, &[]), Ok(()));
        r.expect_sent(0);
        assert_eq!(r.client.phase(), Phase::Steady, "status {status}");
    }

    // Every other status, with a reason and a detail that spec §17 allows
    // for it, so that each fails only because of its status.
    let others = [
        (1, 1, 0),
        (2, 0, 0),
        (3, 0, 0),
        (4, 0, 0),
        (5, 0, 0),
        (6, 0, 0),
        (8, 0, 0),
        (9, 1, 0),
        (10, 1, 0),
        (11, 0, 0),
        (12, 0, 5),
    ];
    for triple in others {
        let mut r = after_status(Saved::Missing, 2);
        let result = r.answer3(triple, &[]);
        // ADR 0005 "Behaviour per call": status 2, BAD_VERSION, is its own loss.
        let want = if triple.0 == 2 {
            Lost::Version
        } else {
            Lost::BadResponse
        };
        assert_eq!(result, Err(want), "status {}", triple.0);
    }
}

// ---------------------------------------------------------------------------
// Timing
// ---------------------------------------------------------------------------

#[test]
fn ping_after_one_second_idle_in_steady() {
    let mut r = after_status(Saved::Missing, 1);
    assert_eq!(r.client.phase(), Phase::Steady);
    // The last send, GET_STATUS, was at START.
    let sent = r.sent();

    r.at(START + 999);
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.sent(), sent, "no PING at 999");
    r.at(START + 1_000);
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.sent(), sent + 1);
    assert_eq!(r.last_op(), OP_PING);

    // Nothing is sent while the PING is outstanding.
    r.at(START + 1_500);
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.sent(), sent + 1);

    // The next PING is one second after the last send, not the response.
    assert_eq!(r.answer(ST_OK, &[]), Ok(()));
    assert_eq!(r.sent(), sent + 1);
    r.at(START + 1_999);
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.sent(), sent + 1, "no PING at last send + 999");
    r.at(START + 2_000);
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.sent(), sent + 2);
    assert_eq!(r.last_op(), OP_PING);
}

/// D7 Answers (A40): an answer is recorded for a status other than OK, or for
/// SYNC_COMMIT and STARTUP_COMPLETE. A PING answered OK is none of these.
#[test]
fn a_ping_answered_ok_records_no_answer() {
    let mut r = after_status(Saved::Missing, 1);
    assert_eq!(r.client.phase(), Phase::Steady);
    assert_eq!(r.take(), None);

    for n in 1..=3 {
        r.at(START + 1_000 * n);
        assert_eq!(r.turn(), Ok(()));
        r.expect_sent(1);
        assert_eq!(r.last_op(), OP_PING, "PING {n}");
        assert_eq!(r.answer(ST_OK, &[]), Ok(()));
        r.expect_sent(0);
        assert_eq!(r.take(), None, "PING {n}");
    }
    assert_eq!(r.client.phase(), Phase::Steady);
}

#[test]
fn response_timeout() {
    let mut r = rig(Saved::Missing);
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.sent(), 1);
    r.at(START + 4_999);
    assert_eq!(r.turn(), Ok(()));
    r.at(START + 5_000);
    assert_eq!(r.turn(), Err(Lost::NoAnswer));

    // A response that arrives in the turn at the deadline is accepted.
    let mut r = rig(Saved::Missing);
    assert_eq!(r.turn(), Ok(()));
    let response = r.reply((ST_OK, 0, 0), &[]);
    r.io.push(response);
    r.at(START + 5_000);
    assert_eq!(r.turn(), Ok(()));
    r.expect_sent(1);
}

// ---------------------------------------------------------------------------
// Response checks (spec §17)
// ---------------------------------------------------------------------------

/// A rig whose GET_STATUS (request ID 2) is outstanding.
fn status_outstanding() -> Rig {
    let mut r = rig(Saved::Missing);
    assert_eq!(r.turn(), Ok(()));
    r.expect_sent(1);
    r.ok();
    assert_eq!(r.last_op(), OP_GET_STATUS);
    r
}

fn good_status() -> Vec<u8> {
    resp(0x83, SESSION, 2, (0, 0, 0), &status_body(1))
}

/// `good_status` with a change.
fn changed(change: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut m = good_status();
    change(m.as_mut_slice());
    m
}

/// An OK response to the GET_STATUS with this body.
fn status_resp(body: &[u8]) -> Vec<u8> {
    resp(0x83, SESSION, 2, (0, 0, 0), body)
}

fn transport(truncated: bool, control_truncated: bool, ancillary: bool) -> Transport {
    Transport {
        truncated,
        control_truncated,
        ancillary,
    }
}

#[test]
fn response_checks() {
    let body = status_body(1);
    let mut long = body.clone();
    long.push(0);
    let mut bad_bool = body.clone();
    bad_bool[10] = 2;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("payload_len", changed(|m| m[28] += 1)),
        ("version", changed(|m| m[0] = 2)),
        ("flags", changed(|m| m[2] = 1)),
        ("operation", changed(|m| m[1] = 0x82)),
        ("request ID", changed(|m| m[20] = 3)),
        ("zero session", changed(|m| m[4..20].fill(0))),
        ("status 13", resp(0x83, SESSION, 2, (13, 0, 0), &[])),
        ("short body", status_resp(&body[..80])),
        ("long body", status_resp(&long)),
        ("table_state 4", status_resp(&status_body(4))),
        ("boolean 2", status_resp(&bad_bool)),
    ];
    for (name, message) in cases {
        let mut r = status_outstanding();
        let want = if name == "version" {
            Lost::Version
        } else {
            Lost::BadResponse
        };
        assert_eq!(r.deliver(message), Err(want), "{name}");
    }

    // The minimum length of 34, isolated: the answer to a STARTUP_COMPLETE,
    // whose OK body is empty, so that nothing but the length can fail it. The
    // 33 bytes have a header that says payload_len 3, so length == HEADER_SIZE
    // + payload_len holds, and everything else is valid for the request.
    let mut r = after_status(Saved::Missing, 2);
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    let short = msg(OP_STARTUP_COMPLETE | 0x80, SESSION, r.last_id(), &[0, 0, 0]);
    assert_eq!(short.len(), 33);
    assert_eq!(r.deliver(short), Err(Lost::BadResponse), "length < 34");

    // The good response is accepted.
    let mut r = status_outstanding();
    assert_eq!(r.deliver(good_status()), Ok(()));

    let transports = [
        ("truncated", transport(true, false, false)),
        ("control_truncated", transport(false, true, false)),
        ("ancillary", transport(false, false, true)),
    ];
    for (name, t) in transports {
        let mut r = status_outstanding();
        r.io.inbox.push_back(Scripted::Message(good_status(), t));
        assert_eq!(r.turn(), Err(Lost::BadResponse), "{name}");
    }
}

#[test]
fn response_checks_on_the_session_of_a_non_ok_response() {
    // BAD_STATE is a named answer to STARTUP_COMPLETE; only the session fails.
    let cases = [
        (SESSION, Ok(())),
        (ZERO16, Ok(())),
        ([0x55; 16], Err(Lost::BadResponse)),
    ];
    for (session, want) in cases {
        let mut r = after_status(Saved::Missing, 2);
        assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
        let m = resp(0xa0, session, 3, (ST_BAD_STATE, 0, 0), &[]);
        assert_eq!(r.deliver(m), want, "{session:?}");
    }
}

#[test]
fn a_message_when_nothing_is_outstanding_fails() {
    let mut r = after_status(Saved::Missing, 1);
    assert_eq!(r.client.phase(), Phase::Steady);
    let m = resp(0x82, SESSION, 3, (0, 0, 0), &[]);
    assert_eq!(r.deliver(m), Err(Lost::BadResponse));
}

#[test]
fn operation_0xff_only_marks_an_error() {
    // Accepted with a non-OK status and an all-zero session.
    let mut r = after_status(Saved::Missing, 2);
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    let m = resp(0xff, ZERO16, 3, (ST_BAD_STATE, 0, 0), &[]);
    assert_eq!(r.deliver(m), Ok(()));
    assert_eq!(r.client.phase(), Phase::Steady);

    // Not with status OK, though everything else is valid.
    let mut r = rig(Saved::Missing);
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.last_op(), OP_HELLO);
    let m = resp(0xff, SESSION, 1, (ST_OK, 0, 0), &[]);
    assert_eq!(r.deliver(m), Err(Lost::BadResponse));
}

#[test]
fn a_reason_out_of_range_for_its_status_fails() {
    // REJECTED has reasons 1 to 30 (spec §17).
    for reason in [0, 31] {
        let mut r = after_status(saved_of(Kind::Present), 2);
        assert_eq!(r.last_op(), OP_SYNC_BEGIN);
        let result = r.answer3((ST_REJECTED, reason, 0), &[]);
        assert_eq!(result, Err(Lost::BadResponse), "reason {reason}");
    }

    // OK has reason 0.
    let mut r = after_status(Saved::Missing, 2);
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    let result = r.answer3((ST_OK, 1, 0), &[]);
    assert_eq!(result, Err(Lost::BadResponse));
}

#[test]
fn a_detail_that_is_not_allowed_fails() {
    // REJECTED has detail 0; only APPLY_FAILED carries an errno.
    let mut r = after_status(saved_of(Kind::Present), 2);
    assert_eq!(r.last_op(), OP_SYNC_BEGIN);
    let result = r.answer3((ST_REJECTED, 5, 1), &[]);
    assert_eq!(result, Err(Lost::BadResponse));
}

#[test]
fn status_fields_out_of_range_fail() {
    // (offset in the Status, value): enforcement_mode 3, protected 2,
    // failsafe_active 2, drift_detected 2, table_state 0 and 4.
    let fields = [(8, 3), (10, 2), (11, 2), (16, 2), (9, 0), (9, 4)];
    for (offset, value) in fields {
        let mut body = status_body(1);
        body[offset] = value;
        let mut r = status_outstanding();
        let result = r.deliver(status_resp(&body));
        assert_eq!(result, Err(Lost::BadResponse), "{offset} = {value}");
    }
}

// ---------------------------------------------------------------------------
// Channel errors and wake_at
// ---------------------------------------------------------------------------

#[test]
fn channel_errors() {
    let mut r = rig(Saved::Missing);
    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn(), Err(Lost::Closed));

    let mut r = rig(Saved::Missing);
    r.io.inbox.push_back(Scripted::Errno(5));
    assert_eq!(r.turn(), Err(Lost::RecvFailed(5)));

    let mut r = rig(Saved::Missing);
    r.io.send_script.push_back(Err(5));
    assert_eq!(r.turn(), Err(Lost::SendFailed(5)));
}

/// A channel whose one message is longer than the buffer it was given.
struct Oversized;

impl ChannelIo for Oversized {
    fn now(&mut self) -> Millis {
        Millis(START)
    }

    fn recv(&mut self, _buf: &mut [u8; MAX_IPC_MESSAGE]) -> Result<Received, u16> {
        Ok(Received::Message {
            len: MAX_IPC_MESSAGE + 1,
            transport: Transport::CLEAN,
        })
    }

    fn send(&mut self, _message: &[u8]) -> Result<(), u16> {
        Ok(())
    }
}

/// ADR 0005 "Behaviour per call": errno 90 is `EMSGSIZE`.
#[test]
fn a_received_length_beyond_the_buffer_is_a_receive_failure() {
    let mut client = Client::new(SESSION, Saved::Missing, Millis(START)).unwrap();
    assert_eq!(client.turn(&mut Oversized), Err(Lost::RecvFailed(90)));
}

// ---------------------------------------------------------------------------
// Why the connection was lost (ADR 0005 "Behaviour per call")
// ---------------------------------------------------------------------------

#[test]
fn a_wrong_version_is_judged_before_every_other_check() {
    let wrong_byte = |op: u8, id: u64| {
        let mut m = resp(op, SESSION, id, (ST_OK, 0, 0), &[]);
        m[0] = 2;
        m
    };
    let bad_version = |op: u8, id: u64| resp(op, SESSION, id, (2, 0, 0), &[]);

    // (a) Nothing is outstanding.
    for message in [wrong_byte(0x82, 3), bad_version(0x82, 3)] {
        let mut r = after_status(Saved::Missing, 1);
        assert_eq!(r.client.phase(), Phase::Steady);
        assert_eq!(r.deliver(message), Err(Lost::Version));
        assert_eq!(r.take(), None);
    }

    // (b) A truncated transport.
    for message in [wrong_byte(0x83, 2), bad_version(0x83, 2)] {
        let mut r = status_outstanding();
        let t = transport(true, false, false);
        r.io.inbox.push_back(Scripted::Message(message, t));
        assert_eq!(r.turn(), Err(Lost::Version));
        assert_eq!(r.take(), None);
    }

    // (c) A wrong request ID.
    for message in [wrong_byte(0x83, 3), bad_version(0x83, 3)] {
        let mut r = status_outstanding();
        assert_eq!(r.deliver(message), Err(Lost::Version));
        assert_eq!(r.take(), None);
    }
}

#[test]
fn a_short_message_is_judged_by_the_bytes_it_has() {
    // 31 bytes: the first is right, byte 30 is BAD_VERSION.
    let mut up_to_status = vec![1u8; 30];
    up_to_status.push(2);
    let cases = [
        (vec![2], Lost::Version),
        (up_to_status, Lost::Version),
        (vec![1], Lost::BadResponse),
        (Vec::new(), Lost::BadResponse),
    ];
    for (message, want) in cases {
        let mut r = status_outstanding();
        let len = message.len();
        assert_eq!(r.deliver(message), Err(want), "length {len}");
        assert_eq!(r.take(), None, "length {len}");
    }
}

#[test]
fn retry_after_is_longer_for_a_version_mismatch() {
    assert_eq!(Lost::Version.retry_after(), Millis(60_000));
    let others = [
        Lost::Closed,
        Lost::RecvFailed(5),
        Lost::SendFailed(5),
        Lost::NoAnswer,
        Lost::BadResponse,
    ];
    for lost in others {
        assert_eq!(lost.retry_after(), Millis(1_000), "{lost:?}");
    }
}

// ---------------------------------------------------------------------------
// What the Helper holds (ADR 0005 "Behaviour per call")
// ---------------------------------------------------------------------------

/// A Status with these values of what the Helper holds.
fn held_body(table_state: u8, held: Held) -> Vec<u8> {
    let mut b = status_body(table_state);
    b[0..8].copy_from_slice(&held.generation.to_le_bytes());
    b[11] = u8::from(held.failsafe_active);
    b[23..55].copy_from_slice(&held.digest);
    b
}

/// A generation and 32 digest bytes that all differ.
fn some_held(failsafe_active: bool) -> Held {
    Held {
        generation: 0x0102_0304_0506_0708,
        digest: std::array::from_fn(|i| 0x40 + u8::try_from(i).unwrap()),
        failsafe_active,
    }
}

#[test]
fn held_is_what_the_status_reported() {
    for failsafe_active in [false, true] {
        let want = some_held(failsafe_active);
        let mut r = rig(Saved::Missing);
        assert_eq!(r.client.held(), None);
        assert_eq!(r.turn(), Ok(()));
        assert_eq!(r.client.held(), None);
        r.ok();
        assert_eq!(r.client.held(), None, "GET_STATUS is outstanding");
        assert_eq!(r.answer(ST_OK, &held_body(1, want)), Ok(()));
        assert_eq!(r.client.held(), Some(want));
    }

    // Generation 0 is reported too.
    let r = after_status(Saved::Missing, 1);
    let nothing = Held {
        generation: 0,
        digest: [0; 32],
        failsafe_active: false,
    };
    assert_eq!(r.client.held(), Some(nothing));
}

#[test]
fn a_status_that_fails_a_check_sets_nothing_held() {
    let mut bad_bool = held_body(1, some_held(false));
    bad_bool[10] = 2;
    for body in [held_body(4, some_held(true)), bad_bool] {
        let mut r = status_outstanding();
        assert_eq!(r.deliver(status_resp(&body)), Err(Lost::BadResponse));
        assert_eq!(r.client.held(), None);
    }
}

#[test]
fn a_later_commit_does_not_change_held() {
    let want = Held {
        generation: 0,
        digest: [0; 32],
        failsafe_active: true,
    };
    let mut r = rig(saved_of(Kind::Present));
    assert_eq!(r.turn(), Ok(()));
    r.ok();
    assert_eq!(r.answer(ST_OK, &held_body(2, want)), Ok(()));
    for _ in 0..4 {
        r.ok();
    }
    assert_eq!(r.last_op(), OP_SYNC_COMMIT);
    assert_eq!(r.answer(ST_OK, &minimal_commit()), Ok(()));
    assert_eq!(r.client.phase(), Phase::Steady);
    assert_eq!(r.client.held(), Some(want));
}

#[test]
fn a_helper_that_holds_a_ruleset_is_only_pinged() {
    for table_state in 1..=3 {
        for kind in [Kind::Present, Kind::Missing, Kind::Invalid] {
            let case = format!("{table_state} {kind:?}");
            let mut r = rig(saved_of(kind));
            assert_eq!(r.turn(), Ok(()));
            r.ok();
            let body = held_body(table_state, some_held(false));
            assert_eq!(r.answer(ST_OK, &body), Ok(()), "{case}");
            assert_eq!(r.delta, 0, "{case}");
            assert_eq!(r.client.phase(), Phase::Steady, "{case}");
            assert_eq!(r.take(), None, "{case}");

            for n in 1..=2 {
                r.at(START + HEARTBEAT_INTERVAL.0 * n);
                assert_eq!(r.turn(), Ok(()), "{case}");
                assert_eq!(r.delta, 1, "{case}");
                assert_eq!(r.last_op(), OP_PING, "{case}");
                assert_eq!(r.answer(ST_OK, &[]), Ok(()), "{case}");
                assert_eq!(r.delta, 0, "{case}");
                assert_eq!(r.take(), None, "{case}");
            }
        }
    }
}

#[test]
fn a_held_ruleset_does_not_excuse_a_bad_table_state() {
    let mut r = status_outstanding();
    let body = held_body(4, some_held(false));
    assert_eq!(r.deliver(status_resp(&body)), Err(Lost::BadResponse));
}

#[test]
fn wake_at_values() {
    // A request to send now.
    let mut r = rig(Saved::Missing);
    assert_eq!(r.client.wake_at(), Some(Millis(0)));

    // Outstanding: the response deadline.
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.client.wake_at(), Some(Millis(START + 5_000)));

    // Steady: the next PING.
    let r = after_status(Saved::Missing, 1);
    assert_eq!(r.client.phase(), Phase::Steady);
    assert_eq!(r.client.wake_at(), Some(Millis(START + 1_000)));
}

// ---------------------------------------------------------------------------
// Answers (ADR 0004 D7 Answers)
// ---------------------------------------------------------------------------

#[test]
fn a_new_client_has_no_answer() {
    let mut r = rig(Saved::Missing);
    assert_eq!(r.take(), None);
}

#[test]
fn ok_hello_and_status_record_nothing() {
    let mut r = rig(Saved::Missing);
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.take(), None);
    r.ok();
    assert_eq!(r.take(), None);
    assert_eq!(r.last_op(), OP_GET_STATUS);
    assert_eq!(r.answer(ST_OK, &status_body(2)), Ok(()));
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    assert_eq!(r.take(), None);
}

#[test]
fn startup_complete_ok_is_recorded_with_its_reason() {
    let mut r = after_status(Saved::Missing, 2);
    assert_eq!(r.take(), None);
    assert_eq!(r.answer(ST_OK, &[]), Ok(()));
    r.expect_sent(0);
    let phase = Phase::StartupComplete(StartupReason::NoRuleset);
    let want = ans(phase, Operation::StartupComplete, 0, 0, 0);
    assert_eq!(r.take(), Some(want));
    assert_eq!(r.take(), None);
    assert_eq!(r.client.phase(), Phase::Steady);
}

#[test]
fn startup_complete_bad_state_is_recorded() {
    let mut r = after_status(Saved::Invalid, 2);
    assert_eq!(r.answer(ST_BAD_STATE, &[]), Ok(()));
    r.expect_sent(0);
    let phase = Phase::StartupComplete(StartupReason::RulesetInvalid);
    let want = ans(phase, Operation::StartupComplete, 7, 0, 0);
    assert_eq!(r.take(), Some(want));
    assert_eq!(r.take(), None);
    assert_eq!(r.client.phase(), Phase::Steady);
}

#[test]
fn restore_rejected_is_recorded() {
    let mut r = after_status(saved_of(Kind::Present), 2);
    assert_eq!(r.answer3((ST_REJECTED, 5, 0), &[]), Ok(()));
    r.expect_sent(1);
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    let want = ans(Phase::Restore, Operation::SyncBegin, 10, 5, 0);
    assert_eq!(r.take(), Some(want));
    assert_eq!(r.take(), None);
    let invalid = Phase::StartupComplete(StartupReason::RulesetInvalid);
    assert_eq!(r.client.phase(), invalid);
}

#[test]
fn restore_apply_failed_is_recorded_with_its_errno() {
    let mut r = after_status(saved_of(Kind::Present), 2);
    for _ in 0..4 {
        r.ok();
        assert_eq!(r.take(), None);
    }
    assert_eq!(r.last_op(), OP_SYNC_COMMIT);
    assert_eq!(r.answer3((ST_APPLY_FAILED, 0, 22), &[]), Ok(()));
    let want = ans(Phase::Restore, Operation::SyncCommit, 12, 0, 22);
    assert_eq!(r.take(), Some(want));
    assert_eq!(r.take(), None);
}

#[test]
fn restore_commit_ok_is_recorded_once() {
    let mut r = after_status(saved_of(Kind::Present), 2);
    for _ in 0..4 {
        r.ok();
        assert_eq!(r.take(), None);
    }
    assert_eq!(r.answer(ST_OK, &minimal_commit()), Ok(()));
    r.expect_sent(0);
    let want = ans(Phase::Restore, Operation::SyncCommit, 0, 0, 0);
    assert_eq!(r.take(), Some(want));
    assert_eq!(r.take(), None);
    assert_eq!(r.client.phase(), Phase::Steady);
}

#[test]
fn reload_rejected_is_recorded() {
    let mut r = after_status(saved_of(Kind::Present), 1);
    assert_eq!(r.answer3((ST_REJECTED, 5, 0), &[]), Ok(()));
    r.expect_sent(0);
    let want = ans(Phase::Reload, Operation::SyncBegin, 10, 5, 0);
    assert_eq!(r.take(), Some(want));
    assert_eq!(r.take(), None);
    assert_eq!(r.client.phase(), Phase::Steady);
}

#[test]
fn reload_commit_ok_is_recorded() {
    let mut r = after_status(saved_of(Kind::Present), 1);
    for _ in 0..4 {
        r.ok();
        assert_eq!(r.take(), None);
    }
    assert_eq!(r.answer(ST_OK, &minimal_commit()), Ok(()));
    r.expect_sent(0);
    let want = ans(Phase::Reload, Operation::SyncCommit, 0, 0, 0);
    assert_eq!(r.take(), Some(want));
    assert_eq!(r.take(), None);
    assert_eq!(r.client.phase(), Phase::Steady);
}

#[test]
fn an_answer_that_ends_the_connection_is_recorded() {
    let mut r = rig(Saved::Missing);
    assert_eq!(r.turn(), Ok(()));
    // BAD_OPERATION as an error response, with an all-zero session ID.
    let m = resp(0xff, ZERO16, 1, (3, 0, 0), &[]);
    assert_eq!(r.deliver(m), Err(Lost::BadResponse));
    let want = ans(Phase::Hello, Operation::Hello, 3, 0, 0);
    assert_eq!(r.take(), Some(want));
    assert_eq!(r.take(), None);
}

#[test]
fn a_response_failing_the_checks_records_nothing() {
    // (a) status 13.
    let mut r = after_status(Saved::Missing, 2);
    let result = r.answer3((13, 0, 0), &[]);
    assert_eq!(result, Err(Lost::BadResponse));
    assert_eq!(r.take(), None);

    // (b) REJECTED with reason 0.
    let mut r = after_status(saved_of(Kind::Present), 2);
    let result = r.answer3((ST_REJECTED, 0, 0), &[]);
    assert_eq!(result, Err(Lost::BadResponse));
    assert_eq!(r.take(), None);

    // (c) a valid OK response delivered with the truncated flag.
    let mut r = after_status(Saved::Missing, 2);
    let m = r.reply((ST_OK, 0, 0), &[]);
    let t = transport(true, false, false);
    r.io.inbox.push_back(Scripted::Message(m, t));
    assert_eq!(r.turn(), Err(Lost::BadResponse));
    assert_eq!(r.take(), None);
}

#[test]
fn at_most_two_answers_are_held_oldest_first() {
    // (1) The restore's SYNC_BEGIN is REJECTED.
    let mut r = after_status(saved_of(Kind::Present), 2);
    assert_eq!(r.answer3((ST_REJECTED, 5, 0), &[]), Ok(()));
    // (2) STARTUP_COMPLETE answers BAD_STATE.
    assert_eq!(r.answer(ST_BAD_STATE, &[]), Ok(()));
    r.expect_sent(0);
    assert_eq!(r.client.phase(), Phase::Steady);
    // (3) A PING after the heartbeat interval answers BAD_STATE, which ends
    // the connection. Nothing was taken in between.
    r.at(START + HEARTBEAT_INTERVAL.0);
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.last_op(), OP_PING);
    assert_eq!(r.answer(ST_BAD_STATE, &[]), Err(Lost::BadResponse));

    let phase = Phase::StartupComplete(StartupReason::RulesetInvalid);
    let second = ans(phase, Operation::StartupComplete, 7, 0, 0);
    let third = ans(Phase::Steady, Operation::Ping, 7, 0, 0);
    assert_eq!(r.take(), Some(second));
    assert_eq!(r.take(), Some(third));
    assert_eq!(r.take(), None);
}
