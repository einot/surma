//! `HelperLoop` (ADR 0005 "Behaviour per call"; ADR 0004 D5, D8 and D12 b at
//! loop level; spec §4, §41, §53), over fake I/O and a fake backend.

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
    BOOT_WAIT_DEFAULT, ChannelIo, Disconnect, Exit, HelperBackend, HelperIo, HelperLoop, Notice,
    Received, SavedRuleset, ServiceStatus,
};
use surma_ipc::ruleset::DEFAULT_LIMITS;
use surma_ipc::{MAX_IPC_MESSAGE, Machine, State, Transport};
use surma_nft::{Millis, NftBackend};

/// What `turn` and `message` return.
type Turned = Result<Option<Disconnect>, Exit>;

struct Rig {
    lp: HelperLoop<FakeBackend>,
    io: FakeIo,
    clock: Rc<Cell<u64>>,
    log: Log,
}

/// A loop started at `now` with no connection, over a backend that is not
/// ready, has no deadline and is not fatal.
fn unconnected(now: u64) -> Rig {
    let clock = Rc::new(Cell::new(now));
    let log = new_log();
    let backend = FakeBackend::new(&clock, &log);
    let machine = Machine::new(config());
    Rig {
        lp: HelperLoop::new(machine, backend, true, Millis(now), BOOT_WAIT_DEFAULT),
        io: FakeIo::new(&clock, &log),
        clock,
        log,
    }
}

/// `unconnected(now)` with a connection accepted at `now`.
fn rig(now: u64) -> Rig {
    let mut r = unconnected(now);
    r.lp.accepted(Millis(now));
    r
}

impl Rig {
    fn turn_at(&mut self, t: u64) -> Turned {
        self.clock.set(t);
        self.lp.turn(&mut self.io, false)
    }

    fn turn_with(&mut self, t: u64, message: Vec<u8>) -> Turned {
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

fn startup_complete(id: u64) -> Vec<u8> {
    rq(OP_STARTUP_COMPLETE, id, &[1])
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

fn channel_calls(log: &Log) -> usize {
    log_of(log)
        .iter()
        .filter(|e| *e == "recv" || *e == "send")
        .count()
}

const UNPROTECTED: Notice = Notice::Status(ServiceStatus::Unprotected);

// ---------------------------------------------------------------------------
// Turn order
// ---------------------------------------------------------------------------

#[test]
fn ready_is_sent_at_the_first_turn_when_ready() {
    let mut r = rig(0);
    r.backend().ready = true;
    assert_eq!(r.turn_at(0), Ok(None));
    assert_eq!(r.io.notices, [Notice::Ready, Notice::Watchdog, UNPROTECTED]);
    assert!(r.lp.ready_sent());
}

#[test]
fn no_ready_until_the_backend_is_ready_then_once() {
    let mut r = rig(0);
    r.backend().ready_on = Some(Method::StartupComplete);

    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(None));
    assert_eq!(r.io.notices, [Notice::Watchdog, UNPROTECTED]);
    assert!(!r.lp.ready_sent());

    assert_eq!(r.turn_with(100, startup_complete(2)), Ok(None));
    assert_eq!(r.io.sent.len(), 2);
    assert_eq!(r.io.sent[1][30], ST_OK);
    assert_eq!(r.io.notices, [Notice::Watchdog, UNPROTECTED, Notice::Ready]);
    assert_eq!(after_last_send(&r.log), ["notify:Ready", "backend:status"]);
    assert!(r.lp.ready_sent());

    for t in [200, 300, 400] {
        assert_eq!(r.turn_at(t), Ok(None));
    }
    assert_eq!(r.io.count(Notice::Ready), 1);
    assert_eq!(r.io.tries(Notice::Ready), 1);
}

#[test]
fn pass_runs_on_events_or_a_due_deadline_only() {
    let mut r = rig(0);
    assert_eq!(r.turn_at(0), Ok(None));
    assert!(r.lp.backend().service_calls.is_empty());

    r.backend().deadline = Some(Millis(500));
    assert_eq!(r.turn_at(499), Ok(None));
    assert!(r.lp.backend().service_calls.is_empty());
    assert_eq!(r.turn_at(500), Ok(None));
    assert_eq!(r.lp.backend().service_calls, [500]);

    r.clock.set(600);
    assert_eq!(r.lp.turn(&mut r.io, true), Ok(None));
    assert_eq!(r.lp.backend().service_calls, [500, 600]);
}

#[test]
fn pass_before_message() {
    let mut r = rig(0);
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(None));
    r.log.borrow_mut().clear();

    r.backend().deadline = Some(Millis(0));
    assert_eq!(r.turn_with(100, startup_complete(2)), Ok(None));
    let service = position(&r.log, "service");
    let handled = position(&r.log, "backend:startup_complete");
    assert!(service < handled, "{:?}", log_of(&r.log));
}

#[test]
fn one_message_is_received_per_call() {
    let mut r = rig(0);
    r.io.push(hello_msg(1));
    r.io.push(ping(2));
    assert_eq!(r.turn_at(0), Ok(None));
    assert_eq!(r.io.sent.len(), 1);
    assert_eq!(r.io.inbox.len(), 1);
    assert_eq!(r.turn_at(10), Ok(None));
    assert_eq!(r.io.sent.len(), 2);
}

// ---------------------------------------------------------------------------
// Not connected (ADR 0005 "Behaviour per call")
// ---------------------------------------------------------------------------

#[test]
fn not_connected_runs_every_step_but_the_channel() {
    let mut r = unconnected(0);
    assert!(!r.lp.is_connected());
    r.backend().ready = true;
    r.backend().deadline = Some(Millis(500));
    r.io.push(hello_msg(1));

    assert_eq!(r.turn_at(0), Ok(None));
    assert_eq!(r.io.notices, [Notice::Ready, Notice::Watchdog, UNPROTECTED]);
    assert_eq!(r.turn_at(500), Ok(None));
    assert_eq!(r.lp.backend().service_calls, [500], "the pass runs");
    assert_eq!(r.turn_at(20_000), Ok(None), "no heartbeat, no Silent");
    assert_eq!(r.watchdogs(), 2);

    assert_eq!(channel_calls(&r.log), 0, "{:?}", log_of(&r.log));
    assert!(r.io.sent.is_empty());
    assert_eq!(r.io.inbox.len(), 1, "the message still waits");
    assert!(!r.lp.is_connected());
}

// ---------------------------------------------------------------------------
// Fatal backend and the end of a connection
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
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(None));
    assert_eq!(r.io.sent.len(), 1);

    r.backend().fatal_on = Some(Method::StartupComplete);
    assert_eq!(
        r.turn_with(100, startup_complete(2)),
        Err(Exit::BackendFatal)
    );
    assert_eq!(r.io.sent.len(), 1, "nothing is sent");
}

#[test]
fn closed_ends_the_connection() {
    let mut r = rig(0);
    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn_at(0), Ok(Some(Disconnect::Closed)));
    assert!(!r.lp.is_connected());
}

#[test]
fn recv_errno_ends_the_connection() {
    let mut r = rig(0);
    r.io.inbox.push_back(Scripted::Errno(5));
    assert_eq!(r.turn_at(0), Ok(Some(Disconnect::RecvFailed(5))));
    assert!(!r.lp.is_connected());
}

#[test]
fn send_errno_ends_the_connection() {
    let mut r = rig(0);
    r.io.send_script.push_back(Err(5));
    assert_eq!(
        r.turn_with(0, hello_msg(1)),
        Ok(Some(Disconnect::SendFailed(5)))
    );
    assert!(!r.lp.is_connected());
}

/// ADR 0005 "Behaviour per call": errno 11 (EAGAIN) is special only for the
/// notices. From `send` or `recv` it ends the connection like any other errno.
#[test]
fn eagain_from_the_channel_ends_the_connection() {
    let mut r = rig(0);
    r.io.send_script.push_back(Err(11));
    assert_eq!(
        r.turn_with(0, hello_msg(1)),
        Ok(Some(Disconnect::SendFailed(11)))
    );
    assert!(!r.lp.is_connected());
    assert_eq!(r.io.sent.len(), 1);
    assert_eq!(r.turn_at(100), Ok(None));
    assert_eq!(r.io.sent.len(), 1, "not answered a second time");

    let mut r = rig(0);
    r.io.inbox.push_back(Scripted::Errno(11));
    assert_eq!(r.turn_at(0), Ok(Some(Disconnect::RecvFailed(11))));
    assert!(!r.lp.is_connected());
}

/// ADR 0005 "Behaviour per call": whatever ends the connection, the machine is
/// disconnected, the remaining steps run as not connected and the reason is
/// returned.
#[test]
fn the_remaining_steps_run_after_every_kind_of_disconnect() {
    let cases = [
        (Disconnect::Closed, 0),
        (Disconnect::RecvFailed(5), 0),
        (Disconnect::SendFailed(5), 0),
        (Disconnect::Silent, 5_000),
    ];
    for (reason, t) in cases {
        let mut r = rig(0);
        r.backend().ready = true;
        match reason {
            Disconnect::Closed => r.io.inbox.push_back(Scripted::Closed),
            Disconnect::RecvFailed(e) => r.io.inbox.push_back(Scripted::Errno(e)),
            Disconnect::SendFailed(e) => {
                r.io.push(hello_msg(1));
                r.io.send_script.push_back(Err(e));
            }
            Disconnect::Silent => {}
        }

        assert_eq!(r.turn_at(t), Ok(Some(reason)), "{reason:?}");
        assert!(!r.lp.is_connected(), "{reason:?}");
        assert_eq!(r.lp.machine().state(), State::NoSession, "{reason:?}");
        assert_eq!(
            r.io.notices,
            [Notice::Ready, Notice::Watchdog, UNPROTECTED],
            "{reason:?}"
        );
        let entries = log_of(&r.log);
        let recv = entries.iter().position(|e| e == "recv").unwrap();
        for later in ["notify:Watchdog", "backend:status"] {
            let at = entries.iter().position(|e| e == later).unwrap();
            assert!(recv < at, "{reason:?}: {entries:?}");
        }
        assert!(!r.lp.may_accept(Millis(t + 99)), "{reason:?}");
        assert!(r.lp.may_accept(Millis(t + 100)), "{reason:?}");

        let calls = channel_calls(&r.log);
        r.io.push(ping(2));
        assert_eq!(r.turn_at(t + 10), Ok(None), "{reason:?}");
        assert_eq!(channel_calls(&r.log), calls, "{reason:?}");
    }
}

/// ADR 0005 "Behaviour per call": no state leaks from one session into the
/// next. For every reason a session is open and a staging is begun before the
/// connection ends.
#[test]
fn an_open_session_ends_with_its_connection() {
    const OTHER: [u8; 16] = [0x5a; 16];
    let cases = [
        (Disconnect::Closed, 20),
        (Disconnect::RecvFailed(5), 20),
        (Disconnect::SendFailed(5), 20),
        (Disconnect::Silent, 10_000),
    ];
    for (reason, t) in cases {
        let mut r = rig(0);
        assert_eq!(r.turn_with(0, hello_msg(1)), Ok(None), "{reason:?}");
        assert_eq!(r.io.sent[0][30], ST_OK, "{reason:?}");
        let saved = saved_minimal();
        let (op, payload) = saved.message(0).unwrap();
        assert_eq!(op.code(), OP_SYNC_BEGIN);
        let begin = rq(op.code(), 2, payload);
        assert_eq!(r.turn_with(10, begin), Ok(None), "{reason:?}");
        assert_eq!(r.io.sent[1][30], ST_OK, "{reason:?}");
        assert_eq!(r.lp.machine().state(), State::Staging, "{reason:?}");

        match reason {
            Disconnect::Closed => r.io.inbox.push_back(Scripted::Closed),
            Disconnect::RecvFailed(e) => r.io.inbox.push_back(Scripted::Errno(e)),
            Disconnect::SendFailed(e) => {
                r.io.push(ping(3));
                r.io.send_script.push_back(Err(e));
            }
            Disconnect::Silent => {}
        }
        assert_eq!(r.turn_at(t), Ok(Some(reason)), "{reason:?}");
        assert_eq!(r.lp.machine().state(), State::NoSession, "{reason:?}");

        r.clock.set(t + 100);
        r.lp.accepted(Millis(t + 100));
        let answered = r.io.sent.len();
        let hello = msg(OP_HELLO, ZERO16, 1, &hello_payload(1, OTHER));
        assert_eq!(r.turn_with(t + 100, hello), Ok(None), "{reason:?}");
        assert_eq!(r.io.sent.len(), answered + 1, "{reason:?}");
        assert_eq!(r.io.sent[answered][30], ST_OK, "{reason:?}");
        assert_eq!(r.lp.machine().state(), State::Idle, "{reason:?}");
    }
}

/// ADR 0005 D6 and "Behaviour per call": the boot wait limit (30_000 ms from
/// the start at 1_000) falls due while the SYNC_COMMIT is waiting. The commit
/// is handled first and decides the status text.
#[test]
fn the_commit_waiting_at_the_boot_wait_limit_decides_the_status_text() {
    let clock = Rc::new(Cell::new(27_000));
    let log = new_log();
    let kernel = Fake { applied: 0 };
    let backend = NftBackend::new(host(), DEFAULT_LIMITS, kernel).unwrap();
    let machine = Machine::new(config());
    let mut lp = HelperLoop::new(machine, backend, true, Millis(1_000), BOOT_WAIT_DEFAULT);
    let mut io = FakeIo::new(&clock, &log);
    lp.accepted(Millis(27_000));

    let saved = saved_minimal();
    let mut requests = vec![hello_msg(1)];
    for i in 0..saved.message_count() {
        let (op, payload) = saved.message(i).unwrap();
        requests.push(rq(op.code(), 2 + u64::try_from(i).unwrap(), payload));
    }
    let commit = requests.pop().unwrap();
    assert_eq!(commit[1], OP_SYNC_COMMIT);
    for (i, request) in requests.into_iter().enumerate() {
        clock.set(27_000 + 10 * u64::try_from(i).unwrap());
        io.push(request);
        assert_eq!(lp.message(&mut io), Ok(None), "request {i}");
        assert_eq!(io.sent[i][30], ST_OK, "response {i}");
    }
    assert_eq!(io.count(Notice::Ready), 0);
    assert_eq!(io.statuses(), [(27_000, ServiceStatus::Unprotected)]);

    // "Behaviour per call": a status text is sent only when STATUS_INTERVAL
    // (1_000 ms) has passed since the last attempt. That was at 27_000, so the
    // new text is due in this call.
    clock.set(31_000);
    io.push(commit);
    let answered = io.sent.len();
    assert_eq!(lp.message(&mut io), Ok(None));
    assert_eq!(io.sent.len(), answered + 1);
    assert_eq!(io.sent[answered][30], ST_OK);

    // The commit made the backend ready before the limit was judged, so the
    // limit is not recorded.
    assert_eq!(lp.take_limit_reached(), None);
    let connected = ServiceStatus::AgentConnected;
    let status = Notice::Status(connected);
    assert_eq!(
        after_last_send(&log),
        ["notify:Ready".to_string(), format!("notify:{status:?}")]
    );
    assert_eq!(
        &*status.datagram(),
        b"STATUS=protected, surma-agent connected"
    );
    assert_eq!(
        io.statuses(),
        [(27_000, ServiceStatus::Unprotected), (31_000, connected)]
    );
}

/// ADR 0005 "Behaviour per call": the readiness step still runs after the
/// connection has ended. The backend is never ready, so READY falls due only
/// when the boot wait limit (30_000 ms from the start at 1_000) is judged,
/// which is after the receive, the response and the heartbeat.
#[test]
fn ready_falls_due_after_every_kind_of_disconnect() {
    let cases = [
        (Disconnect::Closed, "recv"),
        (Disconnect::RecvFailed(5), "recv"),
        (Disconnect::SendFailed(5), "send"),
        (Disconnect::Silent, "recv"),
    ];
    for (reason, ending) in cases {
        let mut r = unconnected(1_000);
        // For Silent the heartbeat is due exactly at the call below.
        let accepted = if reason == Disconnect::Silent {
            26_000
        } else {
            1_000
        };
        r.lp.accepted(Millis(accepted));
        match reason {
            Disconnect::Closed => r.io.inbox.push_back(Scripted::Closed),
            Disconnect::RecvFailed(e) => r.io.inbox.push_back(Scripted::Errno(e)),
            Disconnect::SendFailed(e) => {
                r.io.push(hello_msg(1));
                r.io.send_script.push_back(Err(e));
            }
            Disconnect::Silent => {}
        }

        r.clock.set(31_000);
        assert_eq!(r.lp.message(&mut r.io), Ok(Some(reason)), "{reason:?}");
        assert_eq!(r.io.tries(Notice::Ready), 1, "{reason:?}");
        assert_eq!(r.io.count(Notice::Ready), 1, "{reason:?}");
        assert!(r.lp.ready_sent(), "{reason:?}");

        let entries = log_of(&r.log);
        let ended = entries.iter().rposition(|e| e == ending).unwrap();
        let ready = position(&r.log, "notify:Ready");
        assert!(ended < ready, "{reason:?}: {entries:?}");
        let status = format!("notify:{UNPROTECTED:?}");
        assert_eq!(
            entries[ready..],
            [
                "notify:Ready",
                "notify:Watchdog",
                "backend:status",
                status.as_str(),
            ],
            "{reason:?}: {entries:?}"
        );
    }
}

/// ADR 0005 "Behaviour per call": the response cannot be sent, and the
/// readiness gained by that message is still reported in the same call.
#[test]
fn readiness_is_reported_although_the_response_cannot_be_sent() {
    let mut r = rig(0);
    r.backend().ready_on = Some(Method::StartupComplete);
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(None));
    assert_eq!(r.io.count(Notice::Ready), 0);

    r.io.send_script.push_back(Err(5));
    assert_eq!(
        r.turn_with(100, startup_complete(2)),
        Ok(Some(Disconnect::SendFailed(5)))
    );
    assert_eq!(r.io.count(Notice::Ready), 1);
    assert_eq!(after_last_send(&r.log), ["notify:Ready", "backend:status"]);
    assert!(r.lp.ready_sent());
}

/// ADR 0005 "Behaviour per call": an `Err` of a step after the connection
/// ended wins over the reason.
#[test]
fn a_later_error_wins_over_the_disconnect() {
    // The peer closes; READY becomes due only afterwards, when the boot wait
    // limit is judged, and fails with ECONNREFUSED (111).
    let mut r = rig(0);
    r.io.ready_default = Err(111);
    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn_at(30_000), Err(Exit::ReadyFailed));
    assert!(position(&r.log, "recv") < position(&r.log, "notify:Ready"));

    // The response cannot be sent, and READY for what the message did fails.
    let mut r = rig(0);
    r.backend().ready_on = Some(Method::StartupComplete);
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(None));
    r.io.ready_default = Err(111);
    r.io.send_script.push_back(Err(5));
    assert_eq!(
        r.turn_with(100, startup_complete(2)),
        Err(Exit::ReadyFailed)
    );
}

/// ADR 0005 "Behaviour per call": of two reasons, the first is returned. The
/// heartbeat is due at 5_000 as well.
#[test]
fn the_first_reason_is_returned() {
    let mut r = rig(0);
    r.io.inbox.push_back(Scripted::Errno(5));
    assert_eq!(r.turn_at(5_000), Ok(Some(Disconnect::RecvFailed(5))));

    let mut r = rig(0);
    r.io.send_script.push_back(Err(5));
    assert_eq!(
        r.turn_with(5_000, hello_msg(1)),
        Ok(Some(Disconnect::SendFailed(5)))
    );

    let mut r = rig(0);
    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn_at(5_000), Ok(Some(Disconnect::Closed)));
}

/// A channel whose `recv` claims a length beyond the buffer.
struct Oversized(FakeIo);

impl ChannelIo for Oversized {
    fn now(&mut self) -> Millis {
        self.0.now()
    }

    fn recv(&mut self, _buf: &mut [u8; MAX_IPC_MESSAGE]) -> Result<Received, u16> {
        Ok(Received::Message {
            len: MAX_IPC_MESSAGE + 1,
            transport: Transport::CLEAN,
        })
    }

    fn send(&mut self, message: &[u8]) -> Result<(), u16> {
        self.0.send(message)
    }
}

impl HelperIo for Oversized {
    fn notify(&mut self, notice: Notice) -> Result<(), u16> {
        self.0.notify(notice)
    }
}

/// ADR 0005 "Behaviour per call": 90 is EMSGSIZE.
#[test]
fn a_length_beyond_the_buffer_is_recv_failed_90() {
    let mut r = rig(0);
    let mut io = Oversized(r.io);
    assert_eq!(r.lp.message(&mut io), Ok(Some(Disconnect::RecvFailed(90))));
    assert!(!r.lp.is_connected());
    assert!(io.0.sent.is_empty());
}

// ---------------------------------------------------------------------------
// A second connection (ADR 0005 "Behaviour per call")
// ---------------------------------------------------------------------------

#[test]
fn a_new_connection_starts_a_new_session_and_keeps_the_ruleset() {
    let clock = Rc::new(Cell::new(0));
    let log = new_log();
    let kernel = Fake { applied: 0 };
    let backend = NftBackend::new(host(), DEFAULT_LIMITS, kernel).unwrap();
    let machine = Machine::new(config());
    let mut lp = HelperLoop::new(machine, backend, true, Millis(0), BOOT_WAIT_DEFAULT);
    let mut io = FakeIo::new(&clock, &log);
    lp.accepted(Millis(0));

    let saved = saved_minimal();
    let mut requests = vec![hello_msg(1)];
    for i in 0..saved.message_count() {
        let (op, payload) = saved.message(i).unwrap();
        requests.push(rq(op.code(), 2 + u64::try_from(i).unwrap(), payload));
    }
    for (i, request) in requests.into_iter().enumerate() {
        clock.set(10 * u64::try_from(i).unwrap());
        io.push(request);
        assert_eq!(lp.message(&mut io), Ok(None), "request {i}");
        assert_eq!(io.sent[i][30], ST_OK, "response {i}");
    }
    assert_eq!(lp.machine().committed().unwrap().header.generation, 42);

    clock.set(100);
    io.inbox.push_back(Scripted::Closed);
    assert_eq!(lp.message(&mut io), Ok(Some(Disconnect::Closed)));
    assert_eq!(lp.machine().state(), State::NoSession);
    assert_eq!(lp.machine().committed().unwrap().header.generation, 42);

    clock.set(200);
    lp.accepted(Millis(200));
    assert!(lp.is_connected());
    let answered = io.sent.len();
    io.push(hello_msg(1));
    assert_eq!(lp.message(&mut io), Ok(None));
    assert_eq!(io.sent.len(), answered + 1);
    assert_eq!(io.sent[answered][30], ST_OK);
    assert_eq!(lp.machine().committed().unwrap().header.generation, 42);

    let (op, payload) = saved.message(0).unwrap();
    assert_eq!(op.code(), OP_SYNC_BEGIN);
    io.push(rq(op.code(), 2, payload));
    clock.set(210);
    assert_eq!(lp.message(&mut io), Ok(None));
    assert_eq!(io.sent[answered + 1][30], ST_REJECTED);
    assert_eq!(io.sent[answered + 1][31], 5);
}

// ---------------------------------------------------------------------------
// Accepting (ADR 0005 "Behaviour per call")
// ---------------------------------------------------------------------------

#[test]
fn may_accept_from_the_start_and_after_the_intervals() {
    let mut r = unconnected(1_000);
    assert!(!r.lp.may_accept(Millis(999)));
    assert!(r.lp.may_accept(Millis(1_000)));

    r.lp.accepted(Millis(1_000));
    assert!(r.lp.is_connected());
    assert!(!r.lp.may_accept(Millis(1_000)));
    assert!(!r.lp.may_accept(Millis(60_000)));

    let mut r = unconnected(0);
    r.lp.refused(Millis(2_000));
    assert!(!r.lp.is_connected());
    assert!(!r.lp.may_accept(Millis(2_000)));
    assert!(!r.lp.may_accept(Millis(2_099)));
    assert!(r.lp.may_accept(Millis(2_100)));

    r.lp.accept_failed(Millis(3_000));
    assert!(!r.lp.is_connected());
    assert!(!r.lp.may_accept(Millis(3_999)));
    assert!(r.lp.may_accept(Millis(4_000)));
}

#[test]
fn may_accept_100_ms_after_a_disconnect() {
    let mut r = rig(0);
    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn_at(2_000), Ok(Some(Disconnect::Closed)));
    assert!(!r.lp.may_accept(Millis(2_000)));
    assert!(!r.lp.may_accept(Millis(2_099)));
    assert!(r.lp.may_accept(Millis(2_100)));
}

// ---------------------------------------------------------------------------
// Heartbeat
// ---------------------------------------------------------------------------

#[test]
fn heartbeat_ends_a_silent_connection() {
    let mut r = rig(0);
    assert_eq!(r.turn_at(0), Ok(None));
    assert_eq!(r.turn_at(4_999), Ok(None));
    assert_eq!(r.turn_at(5_000), Ok(Some(Disconnect::Silent)));

    // HELLO answered at 1_000 moves the deadline to 6_000.
    let mut r = rig(0);
    assert_eq!(r.turn_with(1_000, hello_msg(1)), Ok(None));
    assert_eq!(r.turn_at(5_999), Ok(None));
    assert_eq!(r.turn_at(6_000), Ok(Some(Disconnect::Silent)));

    // A rejected message before HELLO does not move it.
    let mut r = rig(0);
    assert_eq!(r.turn_with(1_000, vec![0; 3]), Ok(None));
    assert_eq!(r.io.sent.len(), 1, "the message was answered");
    assert_eq!(r.turn_at(4_999), Ok(None));
    assert_eq!(r.turn_at(5_000), Ok(Some(Disconnect::Silent)));
}

#[test]
fn heartbeat_counts_from_accepted() {
    let mut r = unconnected(0);
    r.clock.set(7_000);
    r.lp.accepted(Millis(7_000));
    assert_eq!(r.turn_at(7_000), Ok(None));
    assert_eq!(r.turn_at(11_999), Ok(None));
    assert_eq!(r.turn_at(12_000), Ok(Some(Disconnect::Silent)));

    // A second connection gets a full 5 s.
    assert_eq!(r.turn_at(19_000), Ok(None));
    r.clock.set(20_000);
    r.lp.accepted(Millis(20_000));
    assert_eq!(r.turn_at(20_000), Ok(None));
    assert_eq!(r.turn_at(24_999), Ok(None));
    assert_eq!(r.turn_at(25_000), Ok(Some(Disconnect::Silent)));
}

#[test]
fn heartbeat_judged_after_the_waiting_message() {
    let mut r = rig(0);
    assert_eq!(r.turn_with(5_000, hello_msg(1)), Ok(None));
    assert_eq!(r.io.sent.len(), 1);
    assert_eq!(r.turn_at(9_999), Ok(None));
    assert_eq!(r.turn_at(10_000), Ok(Some(Disconnect::Silent)));
}

/// A connection whose last message was at 0, with a pass due at 500 that takes
/// 4_600 ms: the clock reads 5_100 when the pass has returned.
fn long_pass_due() -> Rig {
    let mut r = rig(0);
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(None));
    let backend = r.backend();
    backend.deadline = Some(Millis(500));
    backend.advance_on_service = 4_600;
    r
}

/// The heartbeat is judged with the clock as it stands after the pass (ADR 0004
/// D5; ADR 0005 "Behaviour per call"; spec §41, §53).
#[test]
fn a_long_pass_counts_against_a_silent_agent() {
    let mut r = long_pass_due();
    assert_eq!(r.turn_at(500), Ok(Some(Disconnect::Silent)));
    assert_eq!(r.lp.backend().service_calls, [500]);
    assert_eq!(r.clock.get(), 5_100);
}

/// The waiting message is handled before the heartbeat is judged, and restarts
/// the timer at the time after the pass (ADR 0004 D5; ADR 0005 "Behaviour per
/// call"; spec §41, §53).
#[test]
fn a_message_waiting_after_a_long_pass_keeps_the_connection() {
    let mut r = long_pass_due();
    assert_eq!(r.turn_with(500, ping(2)), Ok(None));
    assert_eq!(r.lp.backend().service_calls, [500]);
    assert_eq!(r.clock.get(), 5_100);
    assert_eq!(r.io.sent.len(), 2, "the message was answered");
    assert_eq!(r.io.sent[1][1], OP_PING | 0x80);
    assert_eq!(r.io.sent[1][30], ST_OK);
    assert_eq!(r.io.sent_at[1], 5_100);

    assert_eq!(r.turn_at(10_099), Ok(None));
    assert_eq!(r.turn_at(10_100), Ok(Some(Disconnect::Silent)));
}

// ---------------------------------------------------------------------------
// Watchdog
// ---------------------------------------------------------------------------

#[test]
fn watchdog_every_ten_seconds() {
    let mut r = rig(0);
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(None));
    assert_eq!(r.watchdogs(), 1);
    assert_eq!(r.turn_with(4_000, ping(2)), Ok(None));
    assert_eq!(r.watchdogs(), 1);
    assert_eq!(r.turn_with(8_000, ping(3)), Ok(None));
    assert_eq!(r.watchdogs(), 1);
    assert_eq!(r.turn_at(9_999), Ok(None));
    assert_eq!(r.watchdogs(), 1);
    assert_eq!(r.turn_at(10_000), Ok(None));
    assert_eq!(r.watchdogs(), 2);
}

#[test]
fn a_watchdog_notify_error_is_ignored() {
    let mut r = rig(0);
    r.io.watchdog_script.push_back(Err(111));
    assert_eq!(r.turn_at(0), Ok(None));
    assert_eq!(r.io.tries(Notice::Watchdog), 1);
    assert_eq!(r.watchdogs(), 0);

    // It is not retried before the next interval.
    assert_eq!(r.turn_at(4_000), Ok(None));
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

    assert_eq!(r.turn_at(0), Ok(None));
    assert_eq!(r.io.count(Notice::Ready), 0);
    assert_eq!(r.io.tries(Notice::Ready), 1);
    assert_eq!(r.lp.wake_at(Millis(0)), Millis(100));

    assert_eq!(r.turn_at(99), Ok(None));
    assert_eq!(r.io.tries(Notice::Ready), 1, "not before 100");

    assert_eq!(r.turn_at(100), Ok(None));
    assert_eq!(r.io.tries(Notice::Ready), 2);
    assert_eq!(r.io.count(Notice::Ready), 1);
    assert!(r.lp.ready_sent());
}

/// Runs the loop with every READY refused with EAGAIN, one turn at each of
/// `turns`, with a HELLO at 1_000 and a PING at 4_000.
fn refused_ready(turns: &[u64]) -> (Rig, Vec<Turned>) {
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

fn all_connected(results: &[Turned]) -> bool {
    results.iter().all(|r| *r == Ok(None))
}

#[test]
fn ready_gives_up_after_five_seconds() {
    // Turns every 100 ms up to 4_900, then at 4_999: all Ok.
    let mut turns: Vec<u64> = (0..=4_900).step_by(100).collect();
    turns.push(4_999);
    // The retry after the attempt at 4_900 is due exactly at 5_000.
    let (mut r, results) = refused_ready(&turns);
    assert!(all_connected(&results), "{results:?}");
    let tries = r.io.tries(Notice::Ready);
    assert_eq!(r.turn_at(5_000), Err(Exit::ReadyFailed));
    assert_eq!(r.io.tries(Notice::Ready), tries, "no attempt at 5_000");

    // The limit is judged on every R before any attempt: here the retry
    // after the attempt at 4_000 has long been due.
    let (mut r, results) = refused_ready(&[0, 1_000, 4_000]);
    assert!(all_connected(&results), "{results:?}");
    let tries = r.io.tries(Notice::Ready);
    assert_eq!(r.turn_at(5_000), Err(Exit::ReadyFailed));
    assert_eq!(r.io.tries(Notice::Ready), tries, "no attempt at 5_000");

    // And here the retry, after the attempt at 4_950, is not due until 5_050.
    let (mut r, results) = refused_ready(&[0, 1_000, 4_000]);
    assert!(all_connected(&results), "{results:?}");
    let before = r.io.tries(Notice::Ready);
    assert_eq!(r.turn_at(4_950), Ok(None));
    let tries = r.io.tries(Notice::Ready);
    assert_eq!(tries, before + 1, "an attempt at 4_950");
    assert_eq!(r.turn_at(5_000), Err(Exit::ReadyFailed));
    assert_eq!(r.io.tries(Notice::Ready), tries, "no attempt at 5_000");
}

/// D5 R step 1: where the READY limit and the heartbeat fall due together,
/// the limit is judged first. The connection was accepted at 0, so the
/// heartbeat is due at 5_000; the first refused READY was at 0, so the limit
/// is due at 5_000.
#[test]
fn ready_limit_is_judged_before_the_heartbeat() {
    // Through the pass step (the first R of a turn).
    let (mut r, results) = refused_ready(&[0]);
    assert!(all_connected(&results), "{results:?}");
    assert_eq!(r.turn_at(5_000), Err(Exit::ReadyFailed));

    // Through the message step, which begins with its own R: the heartbeat is
    // judged only after the receive, so the limit still comes first. The step
    // is called alone.
    let (mut r, results) = refused_ready(&[0]);
    assert!(all_connected(&results), "{results:?}");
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
    assert_eq!(r.turn_with(0, hello_msg(1)), Ok(None));
    assert_eq!(r.io.sent.len(), 1);
    let attempts = r.io.attempts.len();
    r.backend().ready_on = Some(Method::StartupComplete);
    r.backend().fatal_on = Some(Method::StartupComplete);
    assert_eq!(
        r.turn_with(100, startup_complete(2)),
        Err(Exit::BackendFatal)
    );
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
    assert_eq!(r.turn_at(0), Ok(None));
    assert_eq!(r.lp.wake_at(Millis(0)), Millis(5_000));

    // The next watchdog (sent at 0, so due at 10_000).
    let mut r = rig(0);
    assert_eq!(r.turn_at(0), Ok(None));
    assert_eq!(r.turn_with(4_000, hello_msg(1)), Ok(None));
    assert_eq!(r.turn_with(8_000, ping(2)), Ok(None));
    assert_eq!(r.lp.wake_at(Millis(8_000)), Millis(10_000));

    // The backend's deadline.
    r.backend().deadline = Some(Millis(9_000));
    assert_eq!(r.lp.wake_at(Millis(8_000)), Millis(9_000));

    // The READY retry time.
    let mut r = rig(0);
    r.backend().ready = true;
    r.io.ready_script.push_back(Err(11));
    assert_eq!(r.turn_at(0), Ok(None));
    assert_eq!(r.lp.wake_at(Millis(0)), Millis(100));

    // First failure + 5_000, earlier than the retry time 5_050.
    let (r, results) = refused_ready(&[0, 1_000, 4_000, 4_950]);
    assert!(all_connected(&results), "{results:?}");
    assert_eq!(r.lp.wake_at(Millis(4_950)), Millis(5_000));
}

/// ADR 0005 "Behaviour per call": with no connection there is no heartbeat
/// term, and the next accept counts only while it is later than `now`.
#[test]
fn wake_at_while_not_connected() {
    let mut r = unconnected(0);
    assert_eq!(r.turn_at(0), Ok(None));
    assert_eq!(r.lp.wake_at(Millis(0)), Millis(10_000));
    assert_eq!(r.turn_at(6_000), Ok(None));
    assert_eq!(r.lp.wake_at(Millis(6_000)), Millis(10_000));

    r.lp.refused(Millis(6_000));
    assert_eq!(r.lp.wake_at(Millis(6_000)), Millis(6_100));
    assert_eq!(r.lp.wake_at(Millis(6_100)), Millis(10_000));

    r.lp.accept_failed(Millis(7_000));
    assert_eq!(r.lp.wake_at(Millis(7_000)), Millis(8_000));
    assert_eq!(r.lp.wake_at(Millis(8_000)), Millis(10_000));

    // After a disconnect: the next accept, not the heartbeat at 5_000.
    let mut r = rig(0);
    assert_eq!(r.turn_at(0), Ok(None));
    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn_at(4_000), Ok(Some(Disconnect::Closed)));
    assert_eq!(r.lp.wake_at(Millis(4_000)), Millis(4_100));
    assert_eq!(r.turn_at(4_100), Ok(None));
    assert_eq!(r.lp.wake_at(Millis(4_100)), Millis(10_000));
}

type Run = (Vec<Vec<u8>>, Vec<Notice>, Vec<Turned>, Vec<String>);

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
            match r.lp.pass(&mut r.io, events) {
                Ok(()) => r.lp.message(&mut r.io),
                Err(e) => Err(e),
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
    assert!(all_connected(&by_turn.2), "{:?}", by_turn.2);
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
    let mut lp = HelperLoop::new(machine, backend, true, Millis(0), BOOT_WAIT_DEFAULT);
    let mut io = FakeIo::new(&clock, &log);
    lp.accepted(Millis(0));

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
        assert_eq!(lp.turn(&mut io, false), Ok(None), "request {i}");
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
