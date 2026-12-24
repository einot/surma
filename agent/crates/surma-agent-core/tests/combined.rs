//! `combined_step` (ADR 0004 D6; ADR 0005 "Behaviour per call" and
//! "Implementation steps"; spec §41, §53): the helper loop and the client over
//! an in-memory channel, and the two loops across a reconnect.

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
    AgentLoop, Answer, BOOT_WAIT_DEFAULT, Client, Disconnect, Exit, Held, HelperBackend,
    HelperLoop, Lost, Notice, Phase, Saved, combined_step,
};
use surma_ipc::ruleset::DEFAULT_LIMITS;
use surma_ipc::{Config, Machine, Operation, StartupReason};
use surma_nft::{Millis, NftBackend};

const T0: u64 = 10_000;

struct World {
    helper: HelperLoop<FakeBackend>,
    client: Client,
    hio: FakeIo,
    cio: FakeIo,
    clock: Rc<Cell<u64>>,
}

/// A helper over `Mock` reporting the table absent (in `GET_STATUS` and in
/// its view), a client with no saved ruleset, and the clock fixed at `T0`.
fn world() -> World {
    let clock = Rc::new(Cell::new(T0));
    let log = new_log();
    let mut backend = FakeBackend::new(&clock, &log);
    backend.mock.status = status(2);
    let machine = Machine::new(config());
    let helper = HelperLoop::new(machine, backend, true, Millis(T0), BOOT_WAIT_DEFAULT);
    let (hio, cio) = linked(&clock, &log);
    let client = Client::new(SESSION, Saved::Missing, Millis(T0)).unwrap();
    World {
        helper,
        client,
        hio,
        cio,
        clock,
    }
}

impl World {
    fn step(&mut self) -> Result<(), Exit> {
        let (helper, client) = (&mut self.helper, &mut self.client);
        combined_step(helper, client, &mut self.hio, &mut self.cio, false)
    }

    /// The order of the separated build: the helper's turn, then the client's.
    /// The end of the helper's connection ends the step.
    fn helper_then_client(&mut self) -> Result<Option<Disconnect>, Exit> {
        if !self.helper.is_connected() {
            self.helper.accepted(Millis(self.clock.get()));
        }
        let ended = self.helper.turn(&mut self.hio, false)?;
        if ended.is_none() {
            assert_eq!(self.client.turn(&mut self.cio), Ok(()));
        }
        Ok(ended)
    }

    /// Steps until the client is steady, every step Ok.
    fn bring_up(&mut self, combined: bool) {
        for _ in 0..30 {
            if self.client.phase() == Phase::Steady {
                break;
            }
            if combined {
                assert_eq!(self.step(), Ok(()));
            } else {
                assert_eq!(self.helper_then_client(), Ok(None));
            }
        }
        assert_eq!(self.client.phase(), Phase::Steady);
        // The client's last send and the helper's last answer are at T0.
        assert!(self.cio.sent_at.iter().all(|t| *t == T0));
        assert!(self.hio.sent_at.iter().all(|t| *t == T0));
    }

    /// The pass due at `T0 + 500` takes 4_600 ms; the clock stands at `T0 +
    /// 500` when the next step begins.
    fn schedule_long_pass(&mut self) {
        let backend = self.helper.backend_mut();
        backend.deadline = Some(Millis(T0 + 500));
        backend.advance_on_service = 4_600;
        self.clock.set(T0 + 500);
    }

    /// Replaces the two ends by ones that are not connected to each other.
    fn unlink(&mut self) {
        let log = new_log();
        self.hio = FakeIo::new(&self.clock, &log);
        self.cio = FakeIo::new(&self.clock, &log);
    }
}

#[test]
fn a_long_pass_does_not_count_against_the_network_agent() {
    let mut w = world();
    w.bring_up(true);
    let client_sent = w.cio.sent.len();
    let helper_sent = w.hio.sent.len();

    w.schedule_long_pass();
    assert_eq!(w.step(), Ok(()));
    assert_eq!(w.helper.backend().service_calls, [T0 + 500]);
    assert_eq!(w.clock.get(), T0 + 5_100, "the pass took 4_600 ms");

    // The client sent its PING in that step, and the helper answered it.
    assert_eq!(w.cio.sent.len(), client_sent + 1);
    assert_eq!(w.cio.sent.last().unwrap()[1], OP_PING);
    assert_eq!(w.hio.sent.len(), helper_sent + 1);
    assert_eq!(w.hio.sent.last().unwrap()[1], OP_PING | 0x80);
    assert_eq!(w.hio.sent.last().unwrap()[30], ST_OK);

    let backend = w.helper.backend_mut();
    backend.deadline = None;
    backend.advance_on_service = 0;
    for i in 0..100 {
        w.clock.set(w.clock.get() + 100);
        assert_eq!(w.step(), Ok(()), "step {i}");
    }
}

/// Control: the same scenario in the order of the separated build ends the
/// helper's connection as silent, the failure D6 removes.
#[test]
fn the_separated_order_finds_the_agent_silent_in_the_same_scenario() {
    let mut w = world();
    w.bring_up(false);

    w.schedule_long_pass();
    assert_eq!(w.helper_then_client(), Ok(Some(Disconnect::Silent)));
}

// ---------------------------------------------------------------------------
// The end of a connection as an exit (ADR 0005 "Implementation steps", 2b)
// ---------------------------------------------------------------------------

#[test]
fn a_connection_closed_at_the_helper_is_channel_closed() {
    let mut w = world();
    w.hio.inbox.push_back(Scripted::Closed);
    assert_eq!(w.step(), Err(Exit::ChannelClosed));
}

#[test]
fn a_receive_error_at_the_helper_is_channel_failed() {
    let mut w = world();
    w.hio.inbox.push_back(Scripted::Errno(5));
    assert_eq!(w.step(), Err(Exit::ChannelFailed));
}

#[test]
fn a_send_error_at_the_helper_is_channel_failed() {
    let mut w = world();
    w.hio.send_script.push_back(Err(5));
    assert_eq!(w.step(), Err(Exit::ChannelFailed));
}

#[test]
fn a_silent_agent_is_helper_heartbeat() {
    let mut w = world();
    w.unlink();
    // The pass of the first step takes 100 ms, so the client sends its HELLO
    // 100 ms after the accept, and its wait ends 100 ms after the helper's.
    let backend = w.helper.backend_mut();
    backend.deadline = Some(Millis(T0));
    backend.advance_on_service = 100;
    assert_eq!(w.step(), Ok(()));
    assert_eq!(w.cio.sent_at, [T0 + 100]);

    w.clock.set(T0 + 4_999);
    assert_eq!(w.step(), Ok(()));
    w.clock.set(T0 + 5_000);
    assert_eq!(w.step(), Err(Exit::HelperHeartbeat));
}

#[test]
fn a_connection_closed_at_the_client_is_channel_closed() {
    let mut w = world();
    w.cio.inbox.push_back(Scripted::Closed);
    assert_eq!(w.step(), Err(Exit::ChannelClosed));
}

#[test]
fn a_receive_error_at_the_client_is_channel_failed() {
    let mut w = world();
    w.cio.inbox.push_back(Scripted::Errno(5));
    assert_eq!(w.step(), Err(Exit::ChannelFailed));
}

#[test]
fn a_send_error_at_the_client_is_channel_failed() {
    let mut w = world();
    w.cio.send_script.push_back(Err(5));
    assert_eq!(w.step(), Err(Exit::ChannelFailed));
}

#[test]
fn a_bad_response_is_client_response() {
    let mut w = world();
    // The protocol version, and nothing else.
    w.cio.push(vec![1]);
    assert_eq!(w.step(), Err(Exit::ClientResponse));
}

#[test]
fn another_protocol_version_is_client_response() {
    let mut w = world();
    w.cio.push(vec![2]);
    assert_eq!(w.step(), Err(Exit::ClientResponse));
}

#[test]
fn a_missing_answer_is_client_response() {
    let mut w = world();
    w.unlink();
    assert_eq!(w.step(), Ok(()));
    assert_eq!(w.cio.sent_at, [T0]);

    w.clock.set(T0 + 4_999);
    assert_eq!(w.step(), Ok(()));
    // The helper's heartbeat is due too; the client's turn comes first.
    w.clock.set(T0 + 5_000);
    assert_eq!(w.step(), Err(Exit::ClientResponse));
}

// ---------------------------------------------------------------------------
// The two loops across a reconnect (ADR 0005 "Behaviour per call")
// ---------------------------------------------------------------------------

/// Turns of the two loops, without `combined_step`, until the client is
/// Steady; neither connection may end.
fn run_to_steady(
    helper: &mut HelperLoop<NftBackend<Fake>>,
    agent: &mut AgentLoop,
    hio: &mut FakeIo,
    cio: &mut FakeIo,
) {
    for _ in 0..40 {
        if agent.client().unwrap().phase() == Phase::Steady {
            break;
        }
        assert_eq!(helper.turn(hio, false), Ok(None));
        assert_eq!(agent.turn(cio), None);
        while agent.take_answer().is_some() {}
    }
    assert_eq!(agent.client().unwrap().phase(), Phase::Steady);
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
    assert_eq!(agent.client().unwrap().phase(), Phase::Steady);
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
    let (mut hio, mut cio) = linked(&clock, &log);
    let saved = saved_of(Kind::Present);
    let mut client = Client::new(SESSION, saved, Millis(0)).unwrap();

    // (helper responses sent, the last one's operation, the log before READY)
    let mut at_ready = None;
    for _ in 0..40 {
        if client.phase() == Phase::Steady {
            break;
        }
        let step = combined_step(&mut helper, &mut client, &mut hio, &mut cio, false);
        assert_eq!(step, Ok(()));
        if at_ready.is_none() && hio.count(Notice::Ready) == 1 {
            let entries = log_of(&log);
            let at = entries.iter().position(|e| e == "notify:Ready").unwrap();
            let last = hio.sent.last().unwrap();
            at_ready = Some((hio.sent.len(), last[1], last[30], entries[at - 1].clone()));
        }
    }
    assert_eq!(client.phase(), Phase::Steady);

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

/// Steps the restore of `minimal` over a helper configured with `config`,
/// the table absent, until the client is Steady. After every step, collects
/// the client's answers in order. Returns them and `helper.ready_sent()`.
fn restore_run(config: Config) -> (Vec<Answer>, bool) {
    let clock = Rc::new(Cell::new(0));
    let log = new_log();
    let kernel = Fake { applied: 0 };
    let backend = NftBackend::new(host(), DEFAULT_LIMITS, kernel).unwrap();
    let machine = Machine::new(config);
    let mut helper = HelperLoop::new(machine, backend, true, Millis(0), BOOT_WAIT_DEFAULT);
    let (mut hio, mut cio) = linked(&clock, &log);
    let saved = saved_of(Kind::Present);
    let mut client = Client::new(SESSION, saved, Millis(0)).unwrap();

    let mut answers = Vec::new();
    for _ in 0..40 {
        if client.phase() == Phase::Steady {
            break;
        }
        let step = combined_step(&mut helper, &mut client, &mut hio, &mut cio, false);
        assert_eq!(step, Ok(()));
        while let Some(a) = client.take_answer() {
            answers.push(a);
        }
    }
    assert_eq!(client.phase(), Phase::Steady);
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
