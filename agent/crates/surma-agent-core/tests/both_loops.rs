//! `HelperLoop` and `AgentLoop` against each other over an in-memory channel
//! (ADR 0005 "Behaviour per call" and "Test plan"; spec §4, §19, §23): a
//! restore, readiness after the commit, a refused restore, and a reconnect
//! that finds the ruleset held.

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
    AgentLoop, Answer, BOOT_WAIT_DEFAULT, Client, Disconnect, Held, HelperLoop, Lost, Notice, Phase,
};
use surma_ipc::ruleset::DEFAULT_LIMITS;
use surma_ipc::{Config, Machine, Operation, StartupReason};
use surma_nft::{Millis, NftBackend};

/// The most rounds a test waits for the client to become Steady.
const ROUNDS: usize = 60;

/// One round: the helper's turn, then the agent's; neither connection may end.
fn round(
    helper: &mut HelperLoop<NftBackend<Fake>>,
    agent: &mut AgentLoop,
    hio: &mut FakeIo,
    cio: &mut FakeIo,
) {
    assert_eq!(helper.turn(hio, false), Ok(None));
    assert_eq!(agent.turn(cio), None);
}

fn phase(agent: &AgentLoop) -> Phase {
    agent.client().unwrap().phase()
}

/// Rounds until the client is Steady; neither connection may end.
fn run_to_steady(
    helper: &mut HelperLoop<NftBackend<Fake>>,
    agent: &mut AgentLoop,
    hio: &mut FakeIo,
    cio: &mut FakeIo,
) {
    for _ in 0..ROUNDS {
        if phase(agent) == Phase::Steady {
            break;
        }
        round(helper, agent, hio, cio);
        while agent.take_answer().is_some() {}
    }
    assert_eq!(phase(agent), Phase::Steady);
}

#[test]
fn a_reconnect_finds_the_ruleset_held() {
    let clock = Rc::new(Cell::new(0));
    let log = new_log();
    let kernel = Fake { applied: 0 };
    let backend = NftBackend::new(host(), DEFAULT_LIMITS, kernel).unwrap();
    let machine = Machine::new(config());
    let mut helper = HelperLoop::new(machine, backend, true, Millis(0), BOOT_WAIT_DEFAULT);
    let mut agent = AgentLoop::new(Millis(0));

    // The first connection restores `minimal`.
    assert!(agent.may_connect(Millis(0)));
    let (mut hio, mut cio) = linked(&clock, &log);
    helper.accepted(Millis(0));
    let saved = saved_of(Kind::Present);
    agent.connected(Client::new(SESSION, saved, Millis(0)).unwrap());
    run_to_steady(&mut helper, &mut agent, &mut hio, &mut cio);
    assert_eq!(helper.backend().kernel().applied, 1);

    // Both sides see the end of the connection.
    hio.inbox.push_back(Scripted::Closed);
    assert_eq!(helper.turn(&mut hio, false), Ok(Some(Disconnect::Closed)));
    assert!(!helper.is_connected());
    cio.inbox.push_back(Scripted::Closed);
    assert_eq!(agent.turn(&mut cio), Some(Lost::Closed));
    assert!(agent.client().is_none());

    assert!(!helper.may_accept(Millis(99)));
    assert!(helper.may_accept(Millis(100)));
    assert!(!agent.may_connect(Millis(999)));
    assert!(agent.may_connect(Millis(1_000)));

    // The second connection.
    clock.set(1_000);
    let (mut hio, mut cio) = linked(&clock, &log);
    helper.accepted(Millis(1_000));
    let second_session = [0xb0; 16];
    let saved = saved_of(Kind::Present);
    agent.connected(Client::new(second_session, saved, Millis(1_000)).unwrap());
    run_to_steady(&mut helper, &mut agent, &mut hio, &mut cio);

    let hello = &hio.sent[0];
    assert_eq!(hello[1], OP_HELLO | 0x80);
    assert_eq!(hello[20..28], 1u64.to_le_bytes());
    assert_eq!(hello[30], ST_OK);

    let want = Held {
        generation: 42,
        digest: vector_digest("minimal"),
        failsafe_active: false,
    };
    assert_eq!(agent.client().unwrap().held(), Some(want));

    // Some seconds in Steady.
    for now in [2_000, 3_000, 4_000] {
        clock.set(now);
        assert_eq!(helper.turn(&mut hio, false), Ok(None));
        assert_eq!(agent.turn(&mut cio), None);
    }
    assert_eq!(phase(&agent), Phase::Steady);
    let operations: Vec<u8> = cio.sent.iter().map(|m| m[1]).collect();
    assert_eq!(operations[..2], [OP_HELLO, OP_GET_STATUS]);
    // No SYNC_* and no STARTUP_COMPLETE: only PING after that.
    assert!(operations[2..].iter().all(|op| *op == OP_PING));
}

#[test]
fn restore_end_to_end_ready_after_commit() {
    let clock = Rc::new(Cell::new(0));
    let log = new_log();
    let kernel = Fake { applied: 0 };
    let backend = NftBackend::new(host(), DEFAULT_LIMITS, kernel).unwrap();
    let machine = Machine::new(config());
    let mut helper = HelperLoop::new(machine, backend, true, Millis(0), BOOT_WAIT_DEFAULT);
    let mut agent = AgentLoop::new(Millis(0));
    let (mut hio, mut cio) = linked(&clock, &log);
    helper.accepted(Millis(0));
    let saved = saved_of(Kind::Present);
    agent.connected(Client::new(SESSION, saved, Millis(0)).unwrap());

    // (helper responses sent, the last one's operation, the log before READY)
    let mut at_ready = None;
    for _ in 0..ROUNDS {
        if phase(&agent) == Phase::Steady {
            break;
        }
        round(&mut helper, &mut agent, &mut hio, &mut cio);
        while agent.take_answer().is_some() {}
        if at_ready.is_none() && hio.count(Notice::Ready) == 1 {
            let entries = log_of(&log);
            let at = entries.iter().position(|e| e == "notify:Ready").unwrap();
            let last = hio.sent.last().unwrap();
            at_ready = Some((hio.sent.len(), last[1], last[30], entries[at - 1].clone()));
        }
    }
    assert_eq!(phase(&agent), Phase::Steady);

    // HELLO, GET_STATUS and the five SYNC_* messages were answered; READY
    // followed the SYNC_COMMIT response at once.
    let (answered, op, status, before) = at_ready.expect("READY was sent");
    assert_eq!(answered, 7);
    assert_eq!(op, OP_SYNC_COMMIT | 0x80);
    assert_eq!(status, ST_OK);
    assert_eq!(before, "send");

    assert_eq!(hio.count(Notice::Ready), 1);
    assert!(helper.ready_sent());
    assert_eq!(helper.backend().kernel().applied, 1, "one batch");
}

/// Runs the restore of `minimal` over a helper configured with `config`, the
/// table absent, until the client is Steady. After every round, collects the
/// agent's answers in order. Returns them and `helper.ready_sent()`.
fn restore_run(config: Config) -> (Vec<Answer>, bool) {
    let clock = Rc::new(Cell::new(0));
    let log = new_log();
    let kernel = Fake { applied: 0 };
    let backend = NftBackend::new(host(), DEFAULT_LIMITS, kernel).unwrap();
    let machine = Machine::new(config);
    let mut helper = HelperLoop::new(machine, backend, true, Millis(0), BOOT_WAIT_DEFAULT);
    let mut agent = AgentLoop::new(Millis(0));
    let (mut hio, mut cio) = linked(&clock, &log);
    helper.accepted(Millis(0));
    let saved = saved_of(Kind::Present);
    agent.connected(Client::new(SESSION, saved, Millis(0)).unwrap());

    let mut answers = Vec::new();
    for _ in 0..ROUNDS {
        if phase(&agent) == Phase::Steady {
            break;
        }
        round(&mut helper, &mut agent, &mut hio, &mut cio);
        while let Some(a) = agent.take_answer() {
            answers.push(a);
        }
    }
    assert_eq!(phase(&agent), Phase::Steady);
    (answers, helper.ready_sent())
}

#[test]
fn a_successful_restore_records_one_answer() {
    let (answers, ready) = restore_run(config());
    let want = ans(Phase::Restore, Operation::SyncCommit, 0, 0, 0);
    assert_eq!(answers, [want]);
    assert!(ready);
}

/// The helper's host ID differs from `minimal`'s: the restore is rejected at
/// SYNC_BEGIN (reason 4, `bad_host_id`), and STARTUP_COMPLETE follows.
#[test]
fn a_refused_restore_then_startup_complete_is_recorded_in_order() {
    let mut other = config();
    other.host_id = [0x77; 16];
    assert_ne!(other.host_id, HOST_ID);

    let (answers, ready) = restore_run(other);
    let rejected = ans(Phase::Restore, Operation::SyncBegin, 10, 4, 0);
    let phase = Phase::StartupComplete(StartupReason::RulesetInvalid);
    let complete = ans(phase, Operation::StartupComplete, 0, 0, 0);
    assert_eq!(answers, [rejected, complete]);
    assert!(ready, "readiness follows the accepted STARTUP_COMPLETE");
}
