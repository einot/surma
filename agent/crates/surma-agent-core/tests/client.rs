//! `Client`, the minimal Network Agent (ADR 0004 D7; spec §17 Responses and
//! Response checks in the Network Agent, §19, §41), against a fake channel
//! that answers with scripted responses.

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
use surma_agent_core::{Answer, Client, Exit, HEARTBEAT_INTERVAL, Phase, Saved};
use surma_ipc::{Operation, StartupReason, Transport};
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
    fn turn(&mut self) -> Result<(), Exit> {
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
    fn answer3(&mut self, triple: (u8, u8, u16), body: &[u8]) -> Result<(), Exit> {
        let response = self.reply(triple, body);
        self.io.push(response);
        self.turn()
    }

    fn answer(&mut self, status: u8, body: &[u8]) -> Result<(), Exit> {
        self.answer3((status, 0, 0), body)
    }

    /// Delivers `message` and makes one turn.
    fn deliver(&mut self, message: Vec<u8>) -> Result<(), Exit> {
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

fn commit_ok(generation: u64, digest: &[u8; 32]) -> Result<(), Exit> {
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
    assert_eq!(commit_ok(43, &digest), Err(Exit::ClientResponse));
    assert_eq!(commit_ok(41, &digest), Err(Exit::ClientResponse));
    assert_eq!(commit_ok(42, &[0x11; 32]), Err(Exit::ClientResponse));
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
fn reload_other_status_exits_23() {
    let mut r = after_status(saved_of(Kind::Present), 1);
    for _ in 0..3 {
        r.ok();
    }
    assert_eq!(r.last_op(), OP_SYNC_RULE);
    assert_eq!(r.answer(ST_BAD_STATE, &[]), Err(Exit::ClientResponse));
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
        assert_eq!(result, Err(Exit::ClientResponse), "status {}", triple.0);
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
    assert_eq!(r.turn(), Err(Exit::ClientResponse));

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
        assert_eq!(r.deliver(message), Err(Exit::ClientResponse), "{name}");
    }

    // The minimum length of 34, isolated: the answer to a STARTUP_COMPLETE,
    // whose OK body is empty, so that nothing but the length can fail it. The
    // 33 bytes have a header that says payload_len 3, so length == HEADER_SIZE
    // + payload_len holds, and everything else is valid for the request.
    let mut r = after_status(Saved::Missing, 2);
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    let short = msg(OP_STARTUP_COMPLETE | 0x80, SESSION, r.last_id(), &[0, 0, 0]);
    assert_eq!(short.len(), 33);
    assert_eq!(r.deliver(short), Err(Exit::ClientResponse), "length < 34");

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
        assert_eq!(r.turn(), Err(Exit::ClientResponse), "{name}");
    }
}

#[test]
fn response_checks_on_the_session_of_a_non_ok_response() {
    // BAD_STATE is a named answer to STARTUP_COMPLETE; only the session fails.
    let cases = [
        (SESSION, Ok(())),
        (ZERO16, Ok(())),
        ([0x55; 16], Err(Exit::ClientResponse)),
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
    assert_eq!(r.deliver(m), Err(Exit::ClientResponse));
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
    assert_eq!(r.deliver(m), Err(Exit::ClientResponse));
}

#[test]
fn a_reason_out_of_range_for_its_status_fails() {
    // REJECTED has reasons 1 to 30 (spec §17).
    for reason in [0, 31] {
        let mut r = after_status(saved_of(Kind::Present), 2);
        assert_eq!(r.last_op(), OP_SYNC_BEGIN);
        let result = r.answer3((ST_REJECTED, reason, 0), &[]);
        assert_eq!(result, Err(Exit::ClientResponse), "reason {reason}");
    }

    // OK has reason 0.
    let mut r = after_status(Saved::Missing, 2);
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    let result = r.answer3((ST_OK, 1, 0), &[]);
    assert_eq!(result, Err(Exit::ClientResponse));
}

#[test]
fn a_detail_that_is_not_allowed_fails() {
    // REJECTED has detail 0; only APPLY_FAILED carries an errno.
    let mut r = after_status(saved_of(Kind::Present), 2);
    assert_eq!(r.last_op(), OP_SYNC_BEGIN);
    let result = r.answer3((ST_REJECTED, 5, 1), &[]);
    assert_eq!(result, Err(Exit::ClientResponse));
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
        assert_eq!(result, Err(Exit::ClientResponse), "{offset} = {value}");
    }
}

// ---------------------------------------------------------------------------
// Channel errors and wake_at
// ---------------------------------------------------------------------------

#[test]
fn channel_errors() {
    let mut r = rig(Saved::Missing);
    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn(), Err(Exit::ChannelClosed));

    let mut r = rig(Saved::Missing);
    r.io.inbox.push_back(Scripted::Errno(5));
    assert_eq!(r.turn(), Err(Exit::ChannelFailed));

    let mut r = rig(Saved::Missing);
    r.io.send_script.push_back(Err(5));
    assert_eq!(r.turn(), Err(Exit::ChannelFailed));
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
fn an_answer_that_ends_the_process_is_recorded() {
    let mut r = rig(Saved::Missing);
    assert_eq!(r.turn(), Ok(()));
    // BAD_VERSION as an error response, with an all-zero session ID.
    let m = resp(0xff, ZERO16, 1, (2, 0, 0), &[]);
    assert_eq!(r.deliver(m), Err(Exit::ClientResponse));
    let want = ans(Phase::Hello, Operation::Hello, 2, 0, 0);
    assert_eq!(r.take(), Some(want));
    assert_eq!(r.take(), None);
}

#[test]
fn a_response_failing_the_checks_records_nothing() {
    // (a) status 13.
    let mut r = after_status(Saved::Missing, 2);
    let result = r.answer3((13, 0, 0), &[]);
    assert_eq!(result, Err(Exit::ClientResponse));
    assert_eq!(r.take(), None);

    // (b) REJECTED with reason 0.
    let mut r = after_status(saved_of(Kind::Present), 2);
    let result = r.answer3((ST_REJECTED, 0, 0), &[]);
    assert_eq!(result, Err(Exit::ClientResponse));
    assert_eq!(r.take(), None);

    // (c) a valid OK response delivered with the truncated flag.
    let mut r = after_status(Saved::Missing, 2);
    let m = r.reply((ST_OK, 0, 0), &[]);
    let t = transport(true, false, false);
    r.io.inbox.push_back(Scripted::Message(m, t));
    assert_eq!(r.turn(), Err(Exit::ClientResponse));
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
    // the process. Nothing was taken in between.
    r.at(START + HEARTBEAT_INTERVAL.0);
    assert_eq!(r.turn(), Ok(()));
    assert_eq!(r.last_op(), OP_PING);
    assert_eq!(r.answer(ST_BAD_STATE, &[]), Err(Exit::ClientResponse));

    let phase = Phase::StartupComplete(StartupReason::RulesetInvalid);
    let second = ans(phase, Operation::StartupComplete, 7, 0, 0);
    let third = ans(Phase::Steady, Operation::Ping, 7, 0, 0);
    assert_eq!(r.take(), Some(second));
    assert_eq!(r.take(), Some(third));
    assert_eq!(r.take(), None);
}
