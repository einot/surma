//! The Network Agent's own watchdog, `surma_agent::start_watchdog` (ADR 0005 D6
//! "Its own watchdog", "Behaviour per call" (`HangCheck`) and "Test plan").

#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use surma_agent::start_watchdog;

/// Calls of `on_hang` for the counter that never changes.
static STILL_CALLS: AtomicUsize = AtomicUsize::new(0);
/// Calls of `on_hang` for the counter that the test raises.
static MOVING_CALLS: AtomicUsize = AtomicUsize::new(0);

fn still_hung() {
    STILL_CALLS.fetch_add(1, Ordering::SeqCst);
}

fn moving_hung() {
    MOVING_CALLS.fetch_add(1, Ordering::SeqCst);
}

/// `on_hang` is called once for a counter that stands still for `HUNG_TICKS`
/// looks, one per second, and never for one that moves.
///
/// The test takes about 36 s: the watchdog looks once per second and judges
/// after 30 looks, and neither time can be set from outside, because production
/// has no way to change them. The test waits for that call, then 5 s more to
/// see that it is not repeated, and lets the moving counter be watched for at
/// least 36 s, longer than the watchdog needs to call for a still one. Both
/// watchdogs run at the same time, so that the call for the still counter shows
/// that a call for the moving one would have been there.
#[test]
fn on_hang_is_called_only_for_a_counter_that_stands_still() {
    let still = Arc::new(AtomicU32::new(0));
    let moving = Arc::new(AtomicU32::new(0));
    let start = Instant::now();
    start_watchdog(Arc::clone(&still), still_hung).unwrap();
    start_watchdog(Arc::clone(&moving), moving_hung).unwrap();

    let mut raised = Instant::now();
    let mut first_call: Option<Duration> = None;
    loop {
        std::thread::sleep(Duration::from_millis(20));
        if raised.elapsed() >= Duration::from_millis(500) {
            moving.fetch_add(1, Ordering::SeqCst);
            raised = Instant::now();
        }
        let now = start.elapsed();
        if first_call.is_none() && STILL_CALLS.load(Ordering::SeqCst) > 0 {
            first_call = Some(now);
        }
        match first_call {
            None => assert!(
                now <= Duration::from_secs(40),
                "on_hang not called for a still counter after {now:?}"
            ),
            Some(first) => {
                assert!(
                    first >= Duration::from_secs(29),
                    "on_hang called for a still counter already after {first:?}"
                );
                assert!(
                    first <= Duration::from_secs(40),
                    "on_hang called for a still counter only after {first:?}"
                );
                if now >= first + Duration::from_secs(5) && now >= Duration::from_secs(36) {
                    break;
                }
            }
        }
    }

    assert_eq!(STILL_CALLS.load(Ordering::SeqCst), 1, "a repeated call");
    assert_eq!(
        MOVING_CALLS.load(Ordering::SeqCst),
        0,
        "called for a moving counter"
    );
}
