//! `AgentLoop`, the Network Agent's own schedule: reconnecting and waking
//! (ADR 0005 "Behaviour per call"), against a fake channel and clock.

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
    AgentLoop, BEAT_INTERVAL, Client, Lost, Phase, RECONNECT_INTERVAL, Saved,
    VERSION_RETRY_INTERVAL,
};
use surma_ipc::{Operation, StartupReason};
use surma_nft::Millis;

const START: u64 = 1_000;

struct Rig {
    agent: AgentLoop,
    io: FakeIo,
    clock: Rc<Cell<u64>>,
}

/// A new loop at `START`; the clock reads `START`.
fn rig() -> Rig {
    let clock = Rc::new(Cell::new(START));
    let io = FakeIo::new(&clock, &new_log());
    Rig {
        agent: AgentLoop::new(Millis(START)),
        io,
        clock,
    }
}

impl Rig {
    fn at(&mut self, t: u64) {
        self.clock.set(t);
    }

    fn connect(&mut self, saved: Saved) {
        let now = Millis(self.clock.get());
        let client = Client::new(SESSION, saved, now).unwrap();
        self.agent.connected(client);
    }

    fn turn(&mut self) -> Option<Lost> {
        self.agent.turn(&mut self.io)
    }

    fn deliver(&mut self, message: Vec<u8>) -> Option<Lost> {
        self.io.push(message);
        self.turn()
    }

    /// The response to the last request, with this status triple and body.
    fn reply(&self, triple: (u8, u8, u16), body: &[u8]) -> Vec<u8> {
        let last = self.io.sent.last().unwrap();
        let id = u64::from_le_bytes(last[20..28].try_into().unwrap());
        resp(last[1] | 0x80, SESSION, id, triple, body)
    }

    fn answer(&mut self, triple: (u8, u8, u16), body: &[u8]) -> Option<Lost> {
        let response = self.reply(triple, body);
        self.deliver(response)
    }

    fn last_op(&self) -> u8 {
        self.io.sent.last().unwrap()[1]
    }

    fn may_connect(&self, t: u64) -> bool {
        self.agent.may_connect(Millis(t))
    }

    fn wake_at(&self, t: u64) -> Millis {
        self.agent.wake_at(Millis(t))
    }
}

/// The 81 bytes of a Status (spec §19) with this `table_state`, generation 0.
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

/// Connects and answers HELLO and GET_STATUS; whatever the client sent next
/// is the last request.
fn after_status(r: &mut Rig, saved: Saved, table_state: u8) {
    r.connect(saved);
    assert_eq!(r.turn(), None);
    assert_eq!(r.last_op(), OP_HELLO);
    assert_eq!(r.answer((ST_OK, 0, 0), &[]), None);
    assert_eq!(r.last_op(), OP_GET_STATUS);
    assert_eq!(r.answer((ST_OK, 0, 0), &status_body(table_state)), None);
}

/// A loop whose connection ended with `Lost::Version` in a turn at `t`.
fn lost_by_version(t: u64) -> Rig {
    let mut r = rig();
    r.connect(Saved::Missing);
    r.at(t);
    assert_eq!(r.deliver(vec![2]), Some(Lost::Version));
    r
}

#[test]
fn the_intervals() {
    assert_eq!(RECONNECT_INTERVAL, Millis(1_000));
    assert_eq!(VERSION_RETRY_INTERVAL, Millis(60_000));
    assert_eq!(BEAT_INTERVAL, Millis(10_000));
}

#[test]
fn a_new_loop_is_not_connected_and_may_connect_at_once() {
    let mut r = rig();
    assert!(r.may_connect(START));
    assert!(!r.may_connect(START - 1));
    assert!(r.agent.client().is_none());
    assert!(r.agent.client_mut().is_none());
    assert_eq!(r.agent.take_answer(), None);

    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn(), None);
    assert_eq!(r.io.inbox.len(), 1, "nothing was received");
    assert!(log_of(&r.io.log).is_empty(), "no recv and no send");
    assert!(r.io.sent.is_empty());
}

#[test]
fn a_failed_connect_is_retried_after_one_second() {
    let mut r = rig();
    r.agent.connect_failed(Millis(5_000));
    assert!(!r.may_connect(5_000));
    assert!(!r.may_connect(5_999));
    assert!(r.may_connect(6_000));
    assert!(r.agent.client().is_none());
}

#[test]
fn a_connected_loop_may_not_connect_and_drives_its_client() {
    let mut r = rig();
    r.connect(Saved::Missing);
    assert!(!r.may_connect(START));
    assert!(!r.may_connect(START + 100_000));
    assert_eq!(r.agent.client().unwrap().phase(), Phase::Hello);
    assert_eq!(r.agent.client_mut().unwrap().phase(), Phase::Hello);
    assert_eq!(r.turn(), None);
    assert_eq!(r.io.sent, [hello_msg(1)]);
    assert!(r.agent.client().is_some());
}

#[test]
fn each_loss_drops_the_client_and_sets_the_next_connect() {
    const LOST_AT: u64 = 50_000;
    let cases = [
        (Lost::Closed, 1_000),
        (Lost::RecvFailed(5), 1_000),
        (Lost::SendFailed(5), 1_000),
        (Lost::NoAnswer, 1_000),
        (Lost::BadResponse, 1_000),
        (Lost::Version, 60_000),
    ];
    for (lost, wait) in cases {
        let mut r = rig();
        r.connect(Saved::Missing);
        // The loss happens in the turn at LOST_AT.
        match lost {
            Lost::Closed => r.io.inbox.push_back(Scripted::Closed),
            Lost::RecvFailed(errno) => r.io.inbox.push_back(Scripted::Errno(errno)),
            Lost::SendFailed(errno) => r.io.send_script.push_back(Err(errno)),
            Lost::NoAnswer => {
                // HELLO is sent 5 s earlier and never answered.
                r.at(LOST_AT - 5_000);
                assert_eq!(r.turn(), None);
            }
            Lost::BadResponse => {
                // HELLO is outstanding, its deadline not yet passed.
                r.at(LOST_AT - 1_000);
                assert_eq!(r.turn(), None);
                r.io.push(vec![1]);
            }
            Lost::Version => r.io.push(vec![2]),
        }
        r.at(LOST_AT);
        assert_eq!(r.turn(), Some(lost), "{lost:?}");
        assert!(r.agent.client().is_none(), "{lost:?}");
        assert!(r.agent.client_mut().is_none(), "{lost:?}");
        assert!(!r.may_connect(LOST_AT), "{lost:?}");
        assert!(!r.may_connect(LOST_AT + wait - 1), "{lost:?}");
        assert!(r.may_connect(LOST_AT + wait), "{lost:?}");

        // Once ended, a turn calls nothing.
        let calls = log_of(&r.io.log).len();
        assert_eq!(r.turn(), None, "{lost:?}");
        assert_eq!(log_of(&r.io.log).len(), calls, "{lost:?}");
    }
}

#[test]
fn the_answer_that_ended_the_connection_is_kept() {
    let mut r = rig();
    r.connect(Saved::Missing);
    assert_eq!(r.turn(), None);
    // BAD_OPERATION as an error response, with an all-zero session ID.
    let m = resp(0xff, ZERO16, 1, (3, 0, 0), &[]);
    assert_eq!(r.deliver(m), Some(Lost::BadResponse));

    let want = ans(Phase::Hello, Operation::Hello, 3, 0, 0);
    assert_eq!(r.agent.take_answer(), Some(want));
    assert_eq!(r.agent.take_answer(), None);
}

/// A loop whose connection ended with two answers not taken: the restore's
/// SYNC_BEGIN was REJECTED, then STARTUP_COMPLETE answered BAD_OPERATION.
fn lost_with_two_answers() -> Rig {
    let mut r = rig();
    after_status(&mut r, saved_of(Kind::Present), 2);
    assert_eq!(r.last_op(), OP_SYNC_BEGIN);
    assert_eq!(r.answer((ST_REJECTED, 5, 0), &[]), None);
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    assert_eq!(r.answer((3, 0, 0), &[]), Some(Lost::BadResponse));
    r
}

#[test]
fn kept_answers_come_out_oldest_first_and_delay_no_reconnect() {
    let mut r = lost_with_two_answers();
    assert!(r.may_connect(START + 1_000), "with answers not yet taken");

    let first = ans(Phase::Restore, Operation::SyncBegin, ST_REJECTED, 5, 0);
    let phase = Phase::StartupComplete(StartupReason::RulesetInvalid);
    let second = ans(phase, Operation::StartupComplete, 3, 0, 0);
    assert_eq!(r.agent.take_answer(), Some(first));
    assert_eq!(r.agent.take_answer(), Some(second));
    assert_eq!(r.agent.take_answer(), None);
}

#[test]
fn a_new_connection_discards_the_answers_left() {
    let mut r = lost_with_two_answers();
    r.at(START + 1_000);
    r.connect(Saved::Missing);
    assert_eq!(r.agent.take_answer(), None);

    // Nor do they come back when the new connection ends.
    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn(), Some(Lost::Closed));
    assert_eq!(r.agent.take_answer(), None);
}

#[test]
fn a_connected_loop_gives_its_clients_answers() {
    let mut r = rig();
    after_status(&mut r, Saved::Missing, 2);
    assert_eq!(r.last_op(), OP_STARTUP_COMPLETE);
    assert_eq!(r.agent.take_answer(), None);
    assert_eq!(r.answer((ST_OK, 0, 0), &[]), None);

    let phase = Phase::StartupComplete(StartupReason::NoRuleset);
    let want = ans(phase, Operation::StartupComplete, 0, 0, 0);
    assert_eq!(r.agent.take_answer(), Some(want));
    assert_eq!(r.agent.take_answer(), None);
    assert!(r.agent.client().is_some());
}

#[test]
fn wake_at_is_the_next_connect_when_not_connected() {
    let mut r = rig();
    assert_eq!(r.wake_at(START), Millis(START));
    // It may lie in the past.
    assert_eq!(r.wake_at(START + 500), Millis(START));

    r.agent.connect_failed(Millis(START));
    assert_eq!(r.wake_at(START), Millis(START + 1_000));
    assert_eq!(r.wake_at(START + 999), Millis(START + 1_000));
}

#[test]
fn wake_at_is_at_most_the_beat_interval_away_after_a_version_mismatch() {
    const LOST_AT: u64 = 50_000;
    let r = lost_by_version(LOST_AT);
    let next = LOST_AT + 60_000;
    for passed in (0..=60_000).step_by(500) {
        let now = LOST_AT + passed;
        let want = next.min(now + 10_000);
        assert_eq!(r.wake_at(now), Millis(want), "{passed} ms after");
    }
}

#[test]
fn wake_at_is_the_clients_time_when_connected() {
    // A request to send now: the client's time is 0, in the past.
    let mut r = rig();
    r.connect(Saved::Missing);
    assert_eq!(r.wake_at(START), Millis(0));

    // Outstanding: the response deadline.
    assert_eq!(r.turn(), None);
    assert_eq!(r.wake_at(START), Millis(START + 5_000));

    // Steady: the next PING.
    let mut r = rig();
    after_status(&mut r, Saved::Missing, 1);
    assert_eq!(r.agent.client().unwrap().phase(), Phase::Steady);
    assert_eq!(r.wake_at(START), Millis(START + 1_000));
}

#[test]
fn wake_at_caps_the_clients_time_at_the_beat_interval() {
    // The response deadline is 35,000, more than 10 s after `now`.
    let mut r = rig();
    r.connect(Saved::Missing);
    r.at(30_000);
    assert_eq!(r.turn(), None);
    assert_eq!(r.wake_at(1_000), Millis(11_000));
}
