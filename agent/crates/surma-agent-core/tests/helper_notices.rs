//! `HelperLoop`: the boot wait limit, the notices and the status text (ADR 0005
//! D6 and "Behaviour per call"; ADR 0004 D5 for the `READY` retry; spec §4,
//! §41, §53), over fake I/O and a fake backend.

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
use surma_agent_core::{Disconnect, Exit, HelperLoop, Notice, ServiceStatus};
use surma_ipc::Machine;
use surma_nft::Millis;

/// The status of a response to a message of another protocol version (spec §17).
const BAD_VERSION: u8 = 2;

struct Rig {
    lp: HelperLoop<FakeBackend>,
    io: FakeIo,
    clock: Rc<Cell<u64>>,
}

/// A loop that is not connected, over a backend that is not ready, has no
/// deadline and is not fatal. The clock starts at `started`.
fn rig(host_id: bool, started: u64, limit: u64) -> Rig {
    let clock = Rc::new(Cell::new(started));
    let log = new_log();
    let backend = FakeBackend::new(&clock, &log);
    let machine = Machine::new(config());
    Rig {
        lp: HelperLoop::new(machine, backend, host_id, Millis(started), Millis(limit)),
        io: FakeIo::new(&clock, &log),
        clock,
    }
}

impl Rig {
    fn turn_at(&mut self, t: u64) -> Result<Option<Disconnect>, Exit> {
        self.clock.set(t);
        self.lp.turn(&mut self.io, false)
    }

    fn backend(&mut self) -> &mut FakeBackend {
        self.lp.backend_mut()
    }

    /// The clock at each attempt to send `notice`.
    fn times_of(&self, notice: Notice) -> Vec<u64> {
        self.io
            .attempts
            .iter()
            .filter(|(_, n)| *n == notice)
            .map(|(t, _)| *t)
            .collect()
    }

    fn watchdog_times(&self) -> Vec<u64> {
        self.times_of(Notice::Watchdog)
    }
}

// ---------------------------------------------------------------------------
// Boot wait limit
// ---------------------------------------------------------------------------

#[test]
fn ready_is_sent_at_the_boot_wait_limit_and_not_before() {
    let started = 7_000;
    for limit in [10_000, 30_000, 300_000] {
        for protected in [false, true] {
            let mut r = rig(true, started, limit);
            r.backend().mock.status.protected = protected;

            assert_eq!(r.turn_at(started), Ok(None));
            assert_eq!(r.turn_at(started + limit - 1), Ok(None));
            assert_eq!(r.io.tries(Notice::Ready), 0, "limit {limit}");
            assert!(!r.lp.ready_sent());
            assert_eq!(r.lp.take_limit_reached(), None);

            assert_eq!(r.turn_at(started + limit), Ok(None));
            assert_eq!(r.io.count(Notice::Ready), 1, "limit {limit}");
            assert!(r.lp.ready_sent());
            // The value is what status() reported when the limit was recorded.
            r.backend().mock.status.protected = !protected;
            assert_eq!(r.lp.take_limit_reached(), Some(protected), "limit {limit}");
            assert_eq!(r.lp.take_limit_reached(), None);

            assert_eq!(r.turn_at(started + limit + 1_000), Ok(None));
            assert_eq!(r.lp.take_limit_reached(), None);
            assert_eq!(r.io.tries(Notice::Ready), 1);
        }
    }
}

#[test]
fn a_pass_alone_does_not_judge_the_limit() {
    let started = 3_000;
    let mut r = rig(true, started, 10_000);
    r.clock.set(started + 10_000);
    assert_eq!(r.lp.pass(&mut r.io, false), Ok(()));
    assert_eq!(r.io.tries(Notice::Ready), 0);
    assert_eq!(r.lp.take_limit_reached(), None);

    assert_eq!(r.lp.message(&mut r.io), Ok(None));
    assert_eq!(r.io.count(Notice::Ready), 1);
    assert_eq!(r.lp.take_limit_reached(), Some(false));
}

#[test]
fn a_message_waiting_at_the_limit_is_handled_first() {
    let started = 2_000;
    let limit = 30_000;
    let mut r = rig(true, started, limit);
    r.clock.set(started + limit - 1_000);
    r.lp.accepted(Millis(started + limit - 1_000));
    r.io.push(hello_msg(1));
    assert_eq!(r.turn_at(started + limit - 1_000), Ok(None));
    assert_eq!(r.io.count(Notice::Ready), 0);

    r.backend().ready_on = Some(Method::StartupComplete);
    r.io.push(rq(OP_STARTUP_COMPLETE, 2, &[1]));
    assert_eq!(r.turn_at(started + limit), Ok(None));
    assert_eq!(r.io.sent.len(), 2);
    assert_eq!(r.io.sent[1][30], ST_OK);
    assert_eq!(r.io.count(Notice::Ready), 1);
    assert_eq!(r.io.tries(Notice::Ready), 1);
    assert_eq!(r.lp.take_limit_reached(), None);
}

#[test]
fn the_limit_is_recorded_even_if_ready_fails() {
    let started = 4_000;
    let limit = 10_000;
    let mut r = rig(true, started, limit);
    r.backend().mock.status.protected = true;
    r.io.ready_default = Err(111);
    assert_eq!(r.turn_at(started), Ok(None));
    assert_eq!(r.turn_at(started + limit), Err(Exit::ReadyFailed));
    assert_eq!(r.lp.take_limit_reached(), Some(true));
    assert_eq!(r.lp.take_limit_reached(), None);
}

#[test]
fn ready_at_the_limit_is_retried_on_a_full_socket() {
    let started = 4_000;
    let limit = 10_000;
    let mut r = rig(true, started, limit);
    r.io.ready_script.push_back(Err(11));

    assert_eq!(r.turn_at(started + limit), Ok(None));
    assert_eq!(r.io.tries(Notice::Ready), 1);
    assert_eq!(r.io.count(Notice::Ready), 0);
    assert_eq!(r.lp.take_limit_reached(), Some(false));

    assert_eq!(r.turn_at(started + limit + 99), Ok(None));
    assert_eq!(r.io.tries(Notice::Ready), 1);
    assert_eq!(r.turn_at(started + limit + 100), Ok(None));
    assert_eq!(r.io.tries(Notice::Ready), 2);
    assert_eq!(r.io.count(Notice::Ready), 1);
    assert!(r.lp.ready_sent());
    assert_eq!(r.lp.take_limit_reached(), None);
}

#[test]
fn a_backend_ready_before_the_limit_records_nothing() {
    let started = 6_000;
    for ready_after in [0, 5_000] {
        let mut r = rig(true, started, 10_000);
        assert_eq!(r.turn_at(started), Ok(None));
        r.backend().ready = true;
        assert_eq!(r.turn_at(started + ready_after), Ok(None));
        assert_eq!(r.io.count(Notice::Ready), 1);
        assert_eq!(r.turn_at(started + 10_000), Ok(None));
        assert_eq!(r.turn_at(started + 20_000), Ok(None));
        assert_eq!(r.lp.take_limit_reached(), None);
        assert_eq!(r.io.tries(Notice::Ready), 1);
    }
}

// ---------------------------------------------------------------------------
// ExtendStart
// ---------------------------------------------------------------------------

#[test]
fn no_extend_start_for_a_limit_up_to_the_default() {
    let started = 1_000;
    for limit in [10_000, 30_000] {
        let mut r = rig(true, started, limit);
        for offset in [0, 100, 5_000, limit - 1, limit, limit + 5_000] {
            assert_eq!(r.turn_at(started + offset), Ok(None));
        }
        assert!(r.io.extends().is_empty(), "limit {limit}");
    }
}

#[test]
fn extend_start_is_sent_once_at_the_first_call() {
    let started = 8_000;
    for limit in [31_000, 300_000] {
        for late in [0, 2_000] {
            let mut r = rig(true, started, limit);
            let first = started + late;
            for offset in [0, 100, 200, 1_000, 10_000] {
                assert_eq!(r.turn_at(first + offset), Ok(None));
            }
            assert_eq!(
                r.io.extends(),
                [(first, limit + 15_000 - late)],
                "limit {limit}, late {late}"
            );
        }
    }
}

#[test]
fn a_failed_extend_start_is_retried_with_the_value_of_that_moment() {
    let started = 8_000;
    let limit = 300_000;
    for errno in [11, 111] {
        let mut r = rig(true, started, limit);
        r.io.extend_script.push_back(Err(errno));
        for offset in [0, 99, 100, 200, 5_000] {
            assert_eq!(r.turn_at(started + offset), Ok(None), "errno {errno}");
        }
        assert_eq!(
            r.io.extends(),
            [(started, 315_000), (started + 100, 314_900)],
            "errno {errno}"
        );
    }
}

#[test]
fn no_extend_start_once_the_backend_is_ready() {
    let started = 8_000;
    let mut r = rig(true, started, 300_000);
    r.backend().ready = true;
    for offset in [0, 100, 1_000] {
        assert_eq!(r.turn_at(started + offset), Ok(None));
    }
    assert_eq!(r.io.count(Notice::Ready), 1);
    assert!(r.io.extends().is_empty(), "{:?}", r.io.extends());
}

#[test]
fn extend_start_is_not_attempted_when_its_value_is_not_positive() {
    let started = 8_000;
    let limit = 31_000;

    let mut r = rig(true, started, limit);
    r.io.ready_default = Err(11);
    assert_eq!(r.turn_at(started + 46_000), Ok(None));
    assert!(r.io.extends().is_empty(), "{:?}", r.io.extends());

    let mut r = rig(true, started, limit);
    r.io.ready_default = Err(11);
    assert_eq!(r.turn_at(started + 45_999), Ok(None));
    assert_eq!(r.io.extends(), [(started + 45_999, 1)]);
}

// ---------------------------------------------------------------------------
// Watchdog
// ---------------------------------------------------------------------------

#[test]
fn a_watchdog_on_a_full_socket_is_retried_every_100_ms() {
    let started = 9_000;
    let mut r = rig(true, started, 30_000);
    r.io.watchdog_default = Err(11);
    let mut want = Vec::new();
    for i in 0..=250 {
        let t = started + 100 * i;
        assert_eq!(r.turn_at(t), Ok(None));
        assert_eq!(r.turn_at(t + 99), Ok(None));
        want.push(t);
    }
    assert_eq!(r.watchdog_times(), want);

    r.io.watchdog_default = Ok(());
    let sent = started + 25_100;
    assert_eq!(r.turn_at(sent), Ok(None));
    want.push(sent);
    assert_eq!(r.turn_at(sent + 100), Ok(None));
    assert_eq!(r.turn_at(sent + 9_999), Ok(None));
    assert_eq!(r.watchdog_times(), want);
    assert_eq!(r.turn_at(sent + 10_000), Ok(None));
    want.push(sent + 10_000);
    assert_eq!(r.watchdog_times(), want);
}

#[test]
fn a_watchdog_with_another_error_waits_the_full_interval() {
    let started = 9_000;
    let mut r = rig(true, started, 30_000);
    r.io.watchdog_script.push_back(Err(111));
    for offset in [0, 100, 9_999] {
        assert_eq!(r.turn_at(started + offset), Ok(None));
    }
    assert_eq!(r.watchdog_times(), [started]);
    assert_eq!(r.turn_at(started + 10_000), Ok(None));
    assert_eq!(r.watchdog_times(), [started, started + 10_000]);
}

// ---------------------------------------------------------------------------
// Status text
// ---------------------------------------------------------------------------

#[test]
fn the_status_is_sent_at_the_first_call() {
    let started = 5_000;
    let mut r = rig(true, started, 300_000);
    assert_eq!(r.turn_at(started), Ok(None));
    assert_eq!(r.io.statuses(), [(started, ServiceStatus::Unprotected)]);

    let mut r = rig(false, started, 300_000);
    assert_eq!(r.turn_at(started), Ok(None));
    assert_eq!(
        r.io.statuses(),
        [(started, ServiceStatus::UnprotectedNoHostId)]
    );
}

#[test]
fn of_several_changes_within_a_second_only_the_last_is_sent() {
    let s = 5_000;
    let mut r = rig(true, s, 300_000);
    assert_eq!(r.turn_at(s), Ok(None));
    let mut want = vec![(s, ServiceStatus::Unprotected)];

    // A change within the second is sent when the second is over.
    r.backend().mock.status.protected = true;
    assert_eq!(r.turn_at(s + 200), Ok(None));
    assert_eq!(r.turn_at(s + 999), Ok(None));
    assert_eq!(r.io.statuses(), want);
    assert_eq!(r.turn_at(s + 1_000), Ok(None));
    want.push((s + 1_000, ServiceStatus::NotHeld));
    assert_eq!(r.io.statuses(), want);

    // Of two changes only the last is sent.
    r.backend().mock.status.failsafe_active = true;
    assert_eq!(r.turn_at(s + 1_200), Ok(None));
    r.backend().mock.status.failsafe_active = false;
    r.backend().mock.status.active_generation = 42;
    assert_eq!(r.turn_at(s + 1_500), Ok(None));
    assert_eq!(r.turn_at(s + 2_000), Ok(None));
    want.push((s + 2_000, ServiceStatus::WaitingForAgent));
    assert_eq!(r.io.statuses(), want);

    // A change that is undone in time sends nothing.
    r.backend().mock.status.failsafe_active = true;
    assert_eq!(r.turn_at(s + 2_200), Ok(None));
    r.backend().mock.status.failsafe_active = false;
    assert_eq!(r.turn_at(s + 2_600), Ok(None));
    assert_eq!(r.turn_at(s + 3_000), Ok(None));
    assert_eq!(r.turn_at(s + 5_000), Ok(None));
    assert_eq!(r.io.statuses(), want);
}

#[test]
fn a_failed_status_is_retried_after_a_second_with_the_current_text() {
    let s = 5_000;
    for errno in [11, 111] {
        let mut r = rig(true, s, 300_000);
        r.io.status_script.push_back(Err(errno));
        assert_eq!(r.turn_at(s), Ok(None), "errno {errno}");
        r.backend().mock.status.protected = true;
        assert_eq!(r.turn_at(s + 500), Ok(None));
        assert_eq!(r.turn_at(s + 999), Ok(None));
        assert_eq!(r.io.statuses(), [(s, ServiceStatus::Unprotected)]);
        assert_eq!(r.turn_at(s + 1_000), Ok(None));
        assert_eq!(r.turn_at(s + 2_000), Ok(None));
        assert_eq!(
            r.io.statuses(),
            [
                (s, ServiceStatus::Unprotected),
                (s + 1_000, ServiceStatus::NotHeld),
            ],
            "errno {errno}"
        );
    }
}

#[test]
fn a_failed_status_with_an_unchanged_text_is_sent_again() {
    let s = 5_000;
    let mut r = rig(true, s, 300_000);
    r.io.status_script.push_back(Err(111));
    for offset in [0, 999, 1_000, 2_000, 3_000] {
        assert_eq!(r.turn_at(s + offset), Ok(None));
    }
    assert_eq!(
        r.io.statuses(),
        [
            (s, ServiceStatus::Unprotected),
            (s + 1_000, ServiceStatus::Unprotected),
        ]
    );
}

#[test]
fn an_unchanged_status_is_not_repeated() {
    let s = 5_000;
    let mut r = rig(true, s, 300_000);
    for i in 0..=120 {
        assert_eq!(r.turn_at(s + 500 * i), Ok(None));
    }
    assert_eq!(r.io.statuses(), [(s, ServiceStatus::Unprotected)]);
}

// ---------------------------------------------------------------------------
// The peer in the status text
// ---------------------------------------------------------------------------

/// A rig whose backend is protected and holds generation 42.
fn protected_rig(started: u64) -> Rig {
    let mut r = rig(true, started, 30_000);
    r.backend().mock.status.protected = true;
    r.backend().mock.status.active_generation = 42;
    r
}

fn last_status(r: &Rig) -> ServiceStatus {
    r.io.statuses().last().unwrap().1
}

fn accept_at(r: &mut Rig, t: u64) {
    r.clock.set(t);
    r.lp.accepted(Millis(t));
}

#[test]
fn an_accepted_agent_shows_within_a_second() {
    let s = 5_000;
    let mut r = protected_rig(s);
    assert_eq!(r.turn_at(s), Ok(None));
    assert_eq!(r.io.statuses(), [(s, ServiceStatus::WaitingForAgent)]);

    accept_at(&mut r, s + 200);
    let wake = r.lp.wake_at(Millis(s + 200)).0;
    assert!(wake <= s + 1_000, "wake_at {wake}");
    assert_eq!(r.turn_at(s + 1_000), Ok(None));
    assert_eq!(
        r.io.statuses(),
        [
            (s, ServiceStatus::WaitingForAgent),
            (s + 1_000, ServiceStatus::AgentConnected),
        ]
    );
}

#[test]
fn another_version_is_shown_until_the_next_accept() {
    let s = 5_000;
    let mut r = protected_rig(s);
    assert_eq!(r.turn_at(s), Ok(None));
    assert_eq!(last_status(&r), ServiceStatus::WaitingForAgent);

    accept_at(&mut r, s + 2_000);
    let mut other = hello_msg(1);
    other[0] = 2;
    r.io.push(other);
    assert_eq!(r.turn_at(s + 2_000), Ok(None));
    assert_eq!(r.io.sent[0][30], BAD_VERSION);
    assert_eq!(last_status(&r), ServiceStatus::AgentConnected);

    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn_at(s + 4_000), Ok(Some(Disconnect::Closed)));
    assert_eq!(last_status(&r), ServiceStatus::AgentVersion);
    let sent = r.io.statuses().len();

    r.clock.set(s + 6_000);
    r.lp.refused(Millis(s + 6_000));
    assert_eq!(r.turn_at(s + 7_000), Ok(None));
    r.clock.set(s + 8_000);
    r.lp.accept_failed(Millis(s + 8_000));
    assert_eq!(r.turn_at(s + 9_500), Ok(None));
    assert_eq!(r.io.statuses().len(), sent, "{:?}", r.io.statuses());

    accept_at(&mut r, s + 11_000);
    assert_eq!(r.turn_at(s + 11_000), Ok(None));
    assert_eq!(last_status(&r), ServiceStatus::AgentConnected);
    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn_at(s + 13_000), Ok(Some(Disconnect::Closed)));
    assert_eq!(last_status(&r), ServiceStatus::WaitingForAgent);
}

#[test]
fn a_bad_version_after_a_session_is_not_another_version() {
    let s = 5_000;
    let mut r = protected_rig(s);
    accept_at(&mut r, s);
    r.io.push(hello_msg(1));
    assert_eq!(r.turn_at(s), Ok(None));
    assert_eq!(r.io.sent[0][30], ST_OK);

    let mut other = rq(OP_PING, 2, &[]);
    other[0] = 2;
    r.io.push(other);
    assert_eq!(r.turn_at(s + 1_000), Ok(None));
    assert_eq!(r.io.sent[1][30], BAD_VERSION);

    r.io.inbox.push_back(Scripted::Closed);
    assert_eq!(r.turn_at(s + 2_000), Ok(Some(Disconnect::Closed)));
    assert_eq!(last_status(&r), ServiceStatus::WaitingForAgent);
}

// ---------------------------------------------------------------------------
// No spinning
// ---------------------------------------------------------------------------

/// Which notice fails, with which errno.
#[derive(Clone, Copy, Debug)]
enum Failing {
    Nothing,
    Status(u16),
    Watchdog(u16),
    ExtendStart(u16),
    Ready,
}

struct Driven {
    /// The clock and the `Exit` of the turn that failed, if one did.
    exit: Option<(u64, Exit)>,
    /// Each disconnect, with the clock.
    ended: Vec<(u64, Disconnect)>,
}

/// Turns the loop at `first` and then at every time `wake_at` gives, until a
/// turn fails or the clock passes `until`. After every turn that returned `Ok`,
/// `wake_at` must be later than the clock.
fn drive(r: &mut Rig, first: u64, until: u64, case: &str) -> Driven {
    let mut ended = Vec::new();
    let mut t = first;
    let mut turns = 0;
    while t <= until {
        match r.turn_at(t) {
            Err(exit) => {
                return Driven {
                    exit: Some((t, exit)),
                    ended,
                };
            }
            Ok(Some(reason)) => ended.push((t, reason)),
            Ok(None) => {}
        }
        let wake = r.lp.wake_at(Millis(t)).0;
        assert!(wake > t, "{case}: wake_at {wake} at {t}");
        t = wake;
        turns += 1;
        assert!(turns < 4_000, "{case}: too many turns, at {t}");
    }
    Driven { exit: None, ended }
}

/// What a run of the matrix below must have attempted before `end`. A
/// `wake_at` that is too late leaves attempts out of these lists.
fn check_work(r: &Rig, started: u64, limit: u64, end: u64, failing: Failing, case: &str) {
    // The watchdog: every 10 s, or every 100 ms while the socket is full.
    let step = match failing {
        Failing::Watchdog(11) => 100,
        _ => 10_000,
    };
    let want: Vec<u64> = (started..end).step_by(step).collect();
    assert_eq!(r.watchdog_times(), want, "{case}: watchdog");

    // The status text never changes here: a failed one is tried every second,
    // a sent one is not repeated.
    let times: Vec<u64> = match failing {
        Failing::Status(_) => (started..end).step_by(1_000).collect(),
        _ => vec![started],
    };
    let want: Vec<(u64, ServiceStatus)> = times
        .into_iter()
        .map(|t| (t, ServiceStatus::Unprotected))
        .collect();
    assert_eq!(r.io.statuses(), want, "{case}: status");

    // ExtendStart, only above the default limit. While it fails it is tried
    // every 100 ms until READY is sent at the limit; its value stays positive
    // until then.
    let want: Vec<(u64, u64)> = if limit <= 30_000 {
        Vec::new()
    } else if matches!(failing, Failing::ExtendStart(_)) {
        (0..limit)
            .step_by(100)
            .map(|elapsed| (started + elapsed, limit + 15_000 - elapsed))
            .collect()
    } else {
        vec![(started, limit + 15_000)]
    };
    assert_eq!(r.io.extends(), want, "{case}: ExtendStart");

    // READY: at the limit; while refused, every 100 ms until the 5 s are over.
    let at_limit = started + limit;
    let want: Vec<u64> = match failing {
        Failing::Ready => (at_limit..at_limit + 5_000).step_by(100).collect(),
        _ => vec![at_limit],
    };
    assert_eq!(r.times_of(Notice::Ready), want, "{case}: READY");
}

#[test]
fn wake_at_is_always_later_than_now() {
    let started = 12_000;
    let failures = [
        Failing::Nothing,
        Failing::Status(11),
        Failing::Status(111),
        Failing::Watchdog(11),
        Failing::Watchdog(111),
        Failing::ExtendStart(11),
        Failing::ExtendStart(111),
        Failing::Ready,
    ];
    for limit in [10_000, 30_000, 60_000] {
        for connected in [false, true] {
            for failing in failures {
                let case = format!("limit {limit}, connected {connected}, {failing:?}");
                let mut r = rig(true, started, limit);
                match failing {
                    Failing::Nothing => {}
                    Failing::Status(e) => r.io.status_default = Err(e),
                    Failing::Watchdog(e) => r.io.watchdog_default = Err(e),
                    Failing::ExtendStart(e) => r.io.extend_default = Err(e),
                    Failing::Ready => r.io.ready_default = Err(11),
                }
                if connected {
                    r.lp.accepted(Millis(started));
                }
                let until = started + (limit + 10_000).max(60_000);
                let driven = drive(&mut r, started, until, &case);

                let want_exit = match failing {
                    Failing::Ready => Some((started + limit + 5_000, Exit::ReadyFailed)),
                    _ => None,
                };
                assert_eq!(driven.exit, want_exit, "{case}");
                let want_ended = if connected {
                    vec![(started + 5_000, Disconnect::Silent)]
                } else {
                    Vec::new()
                };
                assert_eq!(driven.ended, want_ended, "{case}");

                // A turn that fails at R attempts nothing at its own time.
                let end = want_exit.map_or(until + 1, |(t, _)| t);
                check_work(&r, started, limit, end, failing, &case);
            }
        }
    }
}

/// Limits that are not a multiple of the watchdog interval, below and above the
/// default, so that no other timer wakes the loop at the limit.
#[test]
fn wake_at_includes_the_boot_wait_limit() {
    let started = 12_000;
    for limit in [13_000, 47_000] {
        let case = format!("limit {limit}");

        let mut r = rig(true, started, limit);
        let until = started + 60_000;
        let driven = drive(&mut r, started, until, &case);
        assert_eq!(driven.exit, None, "{case}");
        assert!(driven.ended.is_empty(), "{case}");
        check_work(&r, started, limit, until + 1, Failing::Nothing, &case);
        assert_eq!(r.lp.take_limit_reached(), Some(false), "{case}");
        assert_eq!(r.lp.take_limit_reached(), None, "{case}");

        // Asked directly, one millisecond before the limit.
        let mut r = rig(true, started, limit);
        assert_eq!(r.turn_at(started), Ok(None), "{case}");
        let before = started + limit - 1;
        assert_eq!(r.turn_at(before), Ok(None), "{case}");
        let wake = r.lp.wake_at(Millis(before));
        assert_eq!(wake, Millis(started + limit), "{case}");
    }
}

#[test]
fn wake_at_is_the_end_of_the_status_interval_for_a_pending_text() {
    let s = 7_000;
    let mut r = rig(true, s, 30_000);
    assert_eq!(r.turn_at(s), Ok(None));
    let mut want = vec![(s, ServiceStatus::Unprotected)];

    // A change within a second of the last attempt is seen by a turn and sent
    // when the loop wakes at the time `wake_at` gives.
    r.backend().mock.status.protected = true;
    assert_eq!(r.turn_at(s + 200), Ok(None));
    assert_eq!(r.io.statuses(), want);
    let wake = r.lp.wake_at(Millis(s + 200)).0;
    assert_eq!(wake, s + 1_000);
    assert_eq!(r.turn_at(wake), Ok(None));
    want.push((s + 1_000, ServiceStatus::NotHeld));
    assert_eq!(r.io.statuses(), want);
    // Nothing is pending: the next wake is the watchdog.
    assert_eq!(r.lp.wake_at(Millis(wake)), Millis(s + 10_000));

    // The interval counts from the last attempt, not from the start.
    r.backend().mock.status.active_generation = 42;
    assert_eq!(r.turn_at(s + 3_500), Ok(None));
    want.push((s + 3_500, ServiceStatus::WaitingForAgent));
    assert_eq!(r.io.statuses(), want);

    r.backend().mock.status.failsafe_active = true;
    assert_eq!(r.turn_at(s + 3_700), Ok(None));
    assert_eq!(r.io.statuses(), want);
    let wake = r.lp.wake_at(Millis(s + 3_700)).0;
    assert_eq!(wake, s + 4_500);
    assert_eq!(r.turn_at(wake), Ok(None));
    want.push((s + 4_500, ServiceStatus::Failsafe));
    assert_eq!(r.io.statuses(), want);
}

/// The value of `ExtendStart` stops being positive while it is still unsent and
/// `READY` is still being refused.
#[test]
fn no_spinning_when_the_extend_start_value_runs_out() {
    let started = 12_000;
    let limit = 31_000;
    for errno in [11, 111] {
        let case = format!("errno {errno}");
        let mut r = rig(true, started, limit);
        r.io.extend_default = Err(errno);
        r.io.ready_default = Err(11);
        let first = started + 45_000;
        let driven = drive(&mut r, first, started + 60_000, &case);

        assert_eq!(
            driven.exit,
            Some((first + 5_000, Exit::ReadyFailed)),
            "{case}"
        );
        let want: Vec<(u64, u64)> = (0..10u64)
            .map(|i| (first + 100 * i, 1_000 - 100 * i))
            .collect();
        assert_eq!(r.io.extends(), want, "{case}");
    }
}
