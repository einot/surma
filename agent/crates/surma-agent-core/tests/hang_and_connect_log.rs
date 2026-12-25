//! The two pure judgements of the Network Agent: `HangCheck`, the watchdog
//! thread's (ADR 0005 D6, "Behaviour per call"), and `ConnectLog`, which failed
//! connects are logged (ADR 0005 D4, D7, "Behaviour per call"; "Public
//! interfaces", `surma-agent-core`; step 4a of issue #29; spec §35).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use surma_agent_core::{CONNECT_LOG_INTERVAL, ConnectFailure, ConnectLog, HUNG_TICKS, HangCheck};
use surma_nft::Millis;

/// `looks` calls of `tick` with `beat`, none of which reports a hang.
fn not_hung(check: &mut HangCheck, beat: u32, looks: u32) {
    for look in 1..=looks {
        assert!(!check.tick(beat), "look {look} of {looks} at {beat}");
    }
}

// ---------------------------------------------------------------------------
// HangCheck
// ---------------------------------------------------------------------------

#[test]
fn hang_check_reports_the_30th_unchanged_look() {
    assert_eq!(HUNG_TICKS, 30);
    let mut check = HangCheck::new(7);
    not_hung(&mut check, 7, 29);
    assert!(check.tick(7), "the 30th unchanged look");
}

#[test]
fn a_change_starts_the_count_again() {
    let mut check = HangCheck::new(7);
    not_hung(&mut check, 7, 29);
    assert!(!check.tick(8), "the look that saw the change");
    not_hung(&mut check, 8, 29);
    assert!(check.tick(8), "the 30th unchanged look at the new value");
}

/// Any other value is a change, a smaller one included.
#[test]
fn a_counter_that_wraps_around_moves() {
    let mut check = HangCheck::new(u32::MAX);
    not_hung(&mut check, u32::MAX, 29);
    assert!(!check.tick(0), "the look that saw the counter wrap");
    not_hung(&mut check, 0, 29);
    assert!(check.tick(0), "the 30th unchanged look at the new value");
}

// ---------------------------------------------------------------------------
// ConnectLog
// ---------------------------------------------------------------------------

#[test]
fn the_first_failure_is_logged() {
    let mut log = ConnectLog::new();
    assert_eq!(log.failed(ConnectFailure::Io(2), Millis(0)), Some(4));

    let mut log = ConnectLog::new();
    assert_eq!(log.failed(ConnectFailure::WrongPeer(5), Millis(0)), Some(3));
}

/// The interval counts from the time the failure was last logged, not from the
/// time it last happened, and ends at exactly 60 s.
#[test]
fn the_same_failure_is_logged_again_after_60_s() {
    assert_eq!(CONNECT_LOG_INTERVAL, Millis(60_000));
    let mut log = ConnectLog::new();
    let steps: [(u64, Option<u8>); 7] = [
        (1_000, Some(4)),
        (2_000, None),
        (60_999, None),
        (61_000, Some(4)),
        (61_001, None),
        (120_999, None),
        (121_000, Some(4)),
    ];
    for (now, want) in steps {
        let got = log.failed(ConnectFailure::Io(2), Millis(now));
        assert_eq!(got, want, "at {now}");
    }
}

#[test]
fn another_value_is_logged_at_once() {
    let mut log = ConnectLog::new();
    for (errno, now) in [(2, 0), (111, 1_000), (2, 2_000)] {
        let got = log.failed(ConnectFailure::Io(errno), Millis(now));
        assert_eq!(got, Some(4), "errno {errno} at {now}");
    }

    let mut log = ConnectLog::new();
    for (uid, now) in [(5, 0), (6, 1_000), (5, 2_000)] {
        let got = log.failed(ConnectFailure::WrongPeer(uid), Millis(now));
        assert_eq!(got, Some(3), "UID {uid} at {now}");
    }
}

/// A failure of one kind neither delays nor repeats a line of the other.
#[test]
fn the_two_kinds_are_apart() {
    let io = ConnectFailure::Io(2);
    let peer = ConnectFailure::WrongPeer(5);
    let mut log = ConnectLog::new();
    let steps: [(ConnectFailure, u64, Option<u8>); 7] = [
        (io, 0, Some(4)),
        (peer, 1_000, Some(3)),
        (io, 2_000, None),
        (peer, 3_000, None),
        (io, 60_000, Some(4)),
        (peer, 60_000, None),
        (peer, 61_000, Some(3)),
    ];
    for (step, (failure, now, want)) in steps.into_iter().enumerate() {
        let got = log.failed(failure, Millis(now));
        assert_eq!(got, want, "step {step}, at {now}");
    }
}

#[test]
fn after_connected_both_kinds_are_logged_again() {
    let io = ConnectFailure::Io(2);
    let peer = ConnectFailure::WrongPeer(5);
    let mut log = ConnectLog::new();
    assert_eq!(log.failed(io, Millis(0)), Some(4));
    assert_eq!(log.failed(peer, Millis(0)), Some(3));

    log.connected();

    assert_eq!(log.failed(io, Millis(1_000)), Some(4));
    assert_eq!(log.failed(peer, Millis(1_000)), Some(3));
}

#[test]
fn the_default_is_new() {
    let mut log = ConnectLog::default();
    assert_eq!(log.failed(ConnectFailure::Io(2), Millis(0)), Some(4));

    let mut log = ConnectLog::default();
    assert_eq!(log.failed(ConnectFailure::WrongPeer(5), Millis(0)), Some(3));
}
