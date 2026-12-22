//! `HelperLoop` (ADR 0004 D5, D8 and D12 b at loop level; spec §4, §41, §53),
//! over fake I/O and a fake backend.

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
use surma_agent_core::{Exit, HelperBackend, HelperLoop, Notice, SavedRuleset};
use surma_ipc::Machine;
use surma_ipc::ruleset::DEFAULT_LIMITS;
use surma_nft::{Millis, NftBackend};

struct Rig {
    lp: HelperLoop<FakeBackend>,
    io: FakeIo,
    clock: Rc<Cell<u64>>,
    log: Log,
}

/// A loop created at `now`, over a backend that is not ready, has no deadline
/// and is not fatal.
fn rig(now: u64) -> Rig {
    let clock = Rc::new(Cell::new(now));
    let log = new_log();
    let backend = FakeBackend::new(&clock, &log);
    let machine = Machine::new(config());
    Rig {
        lp: HelperLoop::new(machine, backend, Millis(now)),
        io: FakeIo::new(&clock, &log),
        clock,
        log,
    }
}

impl Rig {
    fn turn_at(&mut self, t: u64) -> Result<(), Exit> {
        self.clock.set(t);
        self.lp.turn(&mut self.io, false)
    }

    fn turn_with(&mut self, t: u64, message: Vec<u8>) -> Result<(), Exit> {
        self.io.push(message);
        self.turn_at(t)
    }

    fn backend(&mut self) -> &mut FakeBackend {
        self.lp.backend_mut()
    }

    fn watchdogs(&self) -> usize {
        self.io.count(Notice::Watchdog)
    }
}

fn ping(id: u64) -> Vec<u8> {
    rq(OP_PING, id, &[])
}

fn get_status(id: u64) -> Vec<u8> {
    rq(OP_GET_STATUS, id, &[])
}

fn position(log: &Log, entry: &str) -> usize {
    let entries = log_of(log);
    entries.iter().position(|e| e == entry).unwrap()
}

/// What happened after the last `send`.
fn after_last_send(log: &Log) -> Vec<String> {
    let entries = log_of(log);
    let at = entries.iter().rposition(|e| e == "send").unwrap();
    entries[at + 1..].to_vec()
}

// ---------------------------------------------------------------------------
// Turn order
// ---------------------------------------------------------------------------

#[test]
fn ready_is_sent_at_the_first_turn_when_ready() {
    let mut r = rig(0);
    r.backend().ready = true;
    assert_eq!(r.turn_at(0), Ok(()));
    assert_eq!(r.io.notices, [Notice::Ready, Notice::Watchdog]);
    assert!(r.lp.ready_sent());
}

#[test]
fn no_ready_until_the_backend_is_ready_then_once() {
    let mut r = rig(0);
    r.backend().ready_on = Some(Method::Status);

    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(()));
    assert_eq!(r.io.notices, [Notice::Watchdog]);
    assert!(!r.lp.ready_sent());

    assert_eq!(r.turn_with(100, get_status(2)), Ok(()));
    assert_eq!(r.io.sent.len(), 2);
    assert_eq!(r.io.notices, [Notice::Watchdog, Notice::Ready]);
    assert_eq!(after_last_send(&r.log), ["notify:Ready"]);
    assert!(r.lp.ready_sent());

    for t in [200, 300, 400] {
        assert_eq!(r.turn_at(t), Ok(()));
    }
    assert_eq!(r.io.count(Notice::Ready), 1);
    assert_eq!(r.io.tries(Notice::Ready), 1);
}

#[test]
fn pass_runs_on_events_or_a_due_deadline_only() {
    let mut r = rig(0);
    assert_eq!(r.turn_at(0), Ok(()));
    assert!(r.lp.backend().service_calls.is_empty());

    r.backend().deadline = Some(Millis(500));
    assert_eq!(r.turn_at(499), Ok(()));
    assert!(r.lp.backend().service_calls.is_empty());
    assert_eq!(r.turn_at(500), Ok(()));
    assert_eq!(r.lp.backend().service_calls, [500]);

    r.clock.set(600);
    assert_eq!(r.lp.turn(&mut r.io, true), Ok(()));
    assert_eq!(r.lp.backend().service_calls, [500, 600]);
}

#[test]
fn pass_before_message() {
    let mut r = rig(0);
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(()));
    r.log.borrow_mut().clear();

    r.backend().deadline = Some(Millis(0));
    assert_eq!(r.turn_with(100, get_status(2)), Ok(()));
    let service = position(&r.log, "service");
    let handled = position(&r.log, "backend:status");
    assert!(service < handled, "{:?}", log_of(&r.log));
}

// ---------------------------------------------------------------------------
// Fatal and channel errors
// ---------------------------------------------------------------------------

#[test]
fn fatal_after_a_pass_exits_30() {
    let mut r = rig(0);
    r.backend().fatal_on = Some(Method::Service);
    r.clock.set(0);
    assert_eq!(r.lp.turn(&mut r.io, true), Err(Exit::BackendFatal));
}

#[test]
fn fatal_while_handling_exits_30_without_a_response() {
    let mut r = rig(0);
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(()));
    assert_eq!(r.io.sent.len(), 1);

    r.backend().fatal_on = Some(Method::Status);
    assert_eq!(r.turn_with(100, get_status(2)), Err(Exit::BackendFatal));
    assert_eq!(r.io.sent.len(), 1, "nothing is sent");
}

#[test]
fn closed_exits_20() {
    let mut r = rig(0);
    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn_at(0), Err(Exit::ChannelClosed));
}

#[test]
fn recv_errno_exits_21() {
    let mut r = rig(0);
    r.io.inbox.push_back(Scripted::Errno(5));
    assert_eq!(r.turn_at(0), Err(Exit::ChannelFailed));
}

#[test]
fn send_errno_exits_21() {
    let mut r = rig(0);
    r.io.send_script.push_back(Err(5));
    assert_eq!(r.turn_with(0, hello_msg(1)), Err(Exit::ChannelFailed));
}

// ---------------------------------------------------------------------------
// Heartbeat
// ---------------------------------------------------------------------------

#[test]
fn heartbeat_from_loop_entry() {
    let mut r = rig(0);
    assert_eq!(r.turn_at(0), Ok(()));
    assert_eq!(r.turn_at(4_999), Ok(()));
    assert_eq!(r.turn_at(5_000), Err(Exit::HelperHeartbeat));

    // HELLO answered at 1_000 moves the deadline to 6_000.
    let mut r = rig(0);
    assert_eq!(r.turn_with(1_000, hello_msg(1)), Ok(()));
    assert_eq!(r.turn_at(5_999), Ok(()));
    assert_eq!(r.turn_at(6_000), Err(Exit::HelperHeartbeat));

    // A rejected message before HELLO does not move it.
    let mut r = rig(0);
    assert_eq!(r.turn_with(1_000, vec![0; 3]), Ok(()));
    assert_eq!(r.io.sent.len(), 1, "the message was answered");
    assert_eq!(r.turn_at(4_999), Ok(()));
    assert_eq!(r.turn_at(5_000), Err(Exit::HelperHeartbeat));
}

#[test]
fn heartbeat_judged_after_the_waiting_message() {
    let mut r = rig(0);
    assert_eq!(r.turn_with(5_000, hello_msg(1)), Ok(()));
    assert_eq!(r.io.sent.len(), 1);
    assert_eq!(r.turn_at(9_999), Ok(()));
    assert_eq!(r.turn_at(10_000), Err(Exit::HelperHeartbeat));
}

// ---------------------------------------------------------------------------
// Watchdog
// ---------------------------------------------------------------------------

#[test]
fn watchdog_every_ten_seconds() {
    let mut r = rig(0);
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(()));
    assert_eq!(r.watchdogs(), 1);
    assert_eq!(r.turn_with(4_000, ping(2)), Ok(()));
    assert_eq!(r.watchdogs(), 1);
    assert_eq!(r.turn_with(8_000, ping(3)), Ok(()));
    assert_eq!(r.watchdogs(), 1);
    assert_eq!(r.turn_at(9_999), Ok(()));
    assert_eq!(r.watchdogs(), 1);
    assert_eq!(r.turn_at(10_000), Ok(()));
    assert_eq!(r.watchdogs(), 2);
}

#[test]
fn a_watchdog_notify_error_is_ignored() {
    let mut r = rig(0);
    r.io.watchdog_script.push_back(Err(111));
    assert_eq!(r.turn_at(0), Ok(()));
    assert_eq!(r.io.tries(Notice::Watchdog), 1);
    assert_eq!(r.watchdogs(), 0);

    // It is not retried before the next interval.
    assert_eq!(r.turn_at(4_000), Ok(()));
    assert_eq!(r.io.tries(Notice::Watchdog), 1);
}

// ---------------------------------------------------------------------------
// READY retry
// ---------------------------------------------------------------------------

#[test]
fn ready_retry_on_eagain() {
    let mut r = rig(0);
    r.backend().ready = true;
    r.io.ready_script.push_back(Err(11));

    assert_eq!(r.turn_at(0), Ok(()));
    assert_eq!(r.io.count(Notice::Ready), 0);
    assert_eq!(r.io.tries(Notice::Ready), 1);
    assert_eq!(r.lp.wake_at(), Millis(100));

    assert_eq!(r.turn_at(99), Ok(()));
    assert_eq!(r.io.tries(Notice::Ready), 1, "not before 100");

    assert_eq!(r.turn_at(100), Ok(()));
    assert_eq!(r.io.tries(Notice::Ready), 2);
    assert_eq!(r.io.count(Notice::Ready), 1);
    assert!(r.lp.ready_sent());
}

/// Runs the loop with every READY refused with EAGAIN, one turn at each of
/// `turns`, with a HELLO at 1_000 and a PING at 4_000.
fn refused_ready(turns: &[u64]) -> (Rig, Vec<Result<(), Exit>>) {
    let mut r = rig(0);
    r.backend().ready = true;
    r.io.ready_default = Err(11);
    let mut results = Vec::new();
    for t in turns {
        match *t {
            1_000 => r.io.push(hello_msg(1)),
            4_000 => r.io.push(ping(2)),
            _ => {}
        }
        results.push(r.turn_at(*t));
    }
    (r, results)
}

#[test]
fn ready_gives_up_after_five_seconds() {
    // Turns every 100 ms up to 4_900, then at 4_999: all Ok.
    let mut turns: Vec<u64> = (0..=4_900).step_by(100).collect();
    turns.push(4_999);
    // The retry after the attempt at 4_900 is due exactly at 5_000.
    let (mut r, results) = refused_ready(&turns);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    let tries = r.io.tries(Notice::Ready);
    assert_eq!(r.turn_at(5_000), Err(Exit::ReadyFailed));
    assert_eq!(r.io.tries(Notice::Ready), tries, "no attempt at 5_000");

    // The limit is judged on every R before any attempt: here the retry
    // after the attempt at 4_000 has long been due.
    let (mut r, results) = refused_ready(&[0, 1_000, 4_000]);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    let tries = r.io.tries(Notice::Ready);
    assert_eq!(r.turn_at(5_000), Err(Exit::ReadyFailed));
    assert_eq!(r.io.tries(Notice::Ready), tries, "no attempt at 5_000");

    // And here the retry, after the attempt at 4_950, is not due until 5_050.
    let (mut r, results) = refused_ready(&[0, 1_000, 4_000]);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    let before = r.io.tries(Notice::Ready);
    assert_eq!(r.turn_at(4_950), Ok(()));
    let tries = r.io.tries(Notice::Ready);
    assert_eq!(tries, before + 1, "an attempt at 4_950");
    assert_eq!(r.turn_at(5_000), Err(Exit::ReadyFailed));
    assert_eq!(r.io.tries(Notice::Ready), tries, "no attempt at 5_000");
}

/// D5 R step 1: where the READY limit and the heartbeat fall due together,
/// the limit is judged first. Loop created at 0, so the heartbeat is due at
/// 5_000; the first refused READY was at 0, so the limit is due at 5_000.
#[test]
fn ready_limit_is_judged_before_the_heartbeat() {
    // Through the pass step (the first R of a turn).
    let (mut r, results) = refused_ready(&[0]);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(r.turn_at(5_000), Err(Exit::ReadyFailed));

    // Through the message step, which begins with its own R: the heartbeat is
    // judged only after B.2, so the limit still comes first. The step is
    // called alone, as `combined_step` does after the pass and a client turn.
    let (mut r, results) = refused_ready(&[0]);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    r.clock.set(5_000);
    assert_eq!(r.lp.message(&mut r.io), Err(Exit::ReadyFailed));
}

/// D5 A.2 and B.2.2, spec §35: a backend that is ready but turns fatal sends
/// no READY, no notice of any kind and no response. READY would be due
/// otherwise: the backend becomes ready in the very call that makes it fatal,
/// so a READY sent by an R that ran before the fatal check, or after it,
/// would show.
#[test]
fn a_ready_backend_that_turns_fatal_sends_nothing() {
    // It turns fatal in a pass (A.2: no R after it).
    let mut r = rig(0);
    r.backend().ready_on = Some(Method::Service);
    r.backend().fatal_on = Some(Method::Service);
    r.io.push(hello_msg(1));
    r.clock.set(0);
    assert_eq!(r.lp.turn(&mut r.io, true), Err(Exit::BackendFatal));
    assert!(r.lp.backend().ready());
    assert!(r.io.attempts.is_empty(), "{:?}", r.io.attempts);
    assert!(r.io.sent.is_empty(), "no response");
    assert!(!r.lp.ready_sent());

    // It turns fatal while a message is handled (B.2.2: nothing sent, no R).
    let mut r = rig(0);
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(()));
    assert_eq!(r.io.sent.len(), 1);
    let attempts = r.io.attempts.len();
    r.backend().ready_on = Some(Method::Status);
    r.backend().fatal_on = Some(Method::Status);
    assert_eq!(r.turn_with(100, get_status(2)), Err(Exit::BackendFatal));
    assert!(r.lp.backend().ready());
    assert_eq!(r.io.attempts.len(), attempts, "no notice after the fatal");
    assert_eq!(r.io.sent.len(), 1, "no response");
    assert!(!r.lp.ready_sent());
}

#[test]
fn ready_other_error_exits_31() {
    let mut r = rig(0);
    r.backend().ready = true;
    r.io.ready_default = Err(111);
    assert_eq!(r.turn_at(0), Err(Exit::ReadyFailed));
}

// ---------------------------------------------------------------------------
// wake_at and turn
// ---------------------------------------------------------------------------

#[test]
fn wake_at_is_the_minimum() {
    // The heartbeat deadline.
    let mut r = rig(0);
    assert_eq!(r.turn_at(0), Ok(()));
    assert_eq!(r.lp.wake_at(), Millis(5_000));

    // The next watchdog (sent at 0, so due at 10_000).
    let mut r = rig(0);
    assert_eq!(r.turn_at(0), Ok(()));
    assert_eq!(r.turn_with(4_000, hello_msg(1)), Ok(()));
    assert_eq!(r.turn_with(8_000, ping(2)), Ok(()));
    assert_eq!(r.lp.wake_at(), Millis(10_000));

    // The backend's deadline.
    r.backend().deadline = Some(Millis(9_000));
    assert_eq!(r.lp.wake_at(), Millis(9_000));

    // The READY retry time.
    let mut r = rig(0);
    r.backend().ready = true;
    r.io.ready_script.push_back(Err(11));
    assert_eq!(r.turn_at(0), Ok(()));
    assert_eq!(r.lp.wake_at(), Millis(100));

    // First failure + 5_000, earlier than the retry time 5_050.
    let (r, results) = refused_ready(&[0, 1_000, 4_000, 4_950]);
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(r.lp.wake_at(), Millis(5_000));
}

type Run = (
    Vec<Vec<u8>>,
    Vec<Notice>,
    Vec<Result<(), Exit>>,
    Vec<String>,
);

fn scripted_run(use_turn: bool) -> Run {
    let mut r = rig(0);
    r.backend().ready = true;
    r.backend().deadline = Some(Millis(150));
    let steps = [
        (0, Some(hello_msg(1)), false),
        (100, Some(get_status(2)), true),
        (200, Some(ping(3)), false),
        (300, None, true),
    ];
    let mut results = Vec::new();
    for (t, message, events) in steps {
        r.clock.set(t);
        if let Some(m) = message {
            r.io.push(m);
        }
        let result = if use_turn {
            r.lp.turn(&mut r.io, events)
        } else {
            let a = r.lp.pass(&mut r.io, events);
            if a.is_ok() {
                r.lp.message(&mut r.io)
            } else {
                a
            }
        };
        results.push(result);
    }
    let sent = r.io.sent.clone();
    let notices = r.io.notices.clone();
    (sent, notices, results, log_of(&r.log))
}

#[test]
fn turn_is_pass_then_message() {
    let by_turn = scripted_run(true);
    let by_steps = scripted_run(false);
    assert!(by_turn.2.iter().all(Result::is_ok), "{:?}", by_turn.2);
    assert_eq!(by_turn, by_steps);
}

// ---------------------------------------------------------------------------
// D12 (b), loop level
// ---------------------------------------------------------------------------

#[test]
fn no_ready_before_the_commit_after_failsafe_enter() {
    let clock = Rc::new(Cell::new(0));
    let log = new_log();
    let kernel = Fake { applied: 0 };
    let backend = NftBackend::new(host(), DEFAULT_LIMITS, kernel).unwrap();
    let machine = Machine::new(config_failsafe());
    let mut lp = HelperLoop::new(machine, backend, Millis(0));
    let mut io = FakeIo::new(&clock, &log);

    let saved = saved_minimal();
    let mut requests = vec![
        hello_msg(1),
        rq(OP_FAILSAFE_ENTER, 2, &[]),
        rq(OP_STARTUP_COMPLETE, 3, &[1]),
    ];
    for i in 0..saved.message_count() {
        let (op, payload) = saved.message(i).unwrap();
        requests.push(rq(op.code(), 4 + u64::try_from(i).unwrap(), payload));
    }
    assert_eq!(requests.len(), 8);

    // HELLO, FAILSAFE_ENTER and the five SYNC_* steps are OK (0); the early
    // STARTUP_COMPLETE is out of state (BAD_STATE, 7).
    let want = [0u8, 0, 7, 0, 0, 0, 0, 0];
    let last = requests.len() - 1;
    for (i, request) in requests.into_iter().enumerate() {
        clock.set(10 * u64::try_from(i).unwrap());
        io.push(request);
        assert_eq!(lp.turn(&mut io, false), Ok(()), "request {i}");
        assert_eq!(io.sent[i][30], want[i], "response {i}");
        if i < last {
            assert_eq!(io.count(Notice::Ready), 0, "after request {i}");
            assert!(!lp.backend().ready(), "ready after request {i}");
        }
    }

    // Ready is the next notice after the SYNC_COMMIT response.
    assert_eq!(io.count(Notice::Ready), 1);
    assert_eq!(after_last_send(&log), ["notify:Ready"]);
    assert!(lp.ready_sent());
}
