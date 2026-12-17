//! The harness's self-check (ADR 0003, D4): once per process, before the
//! first input, a debug assertion and an integer overflow must each panic,
//! so that a build without debug assertions or overflow checks fails
//! instead of fuzzing without them. Each probe runs unconditionally; there
//! is no conditional compilation here. The probes' panics are caught with
//! a silent panic hook, because libfuzzer-sys's hook would abort the
//! process, and the previous hook is put back before the result is acted
//! on.

use std::sync::Once;

/// Printed to standard error once the self-check has passed. CI requires
/// it in each fuzz target's log.
pub(crate) const PASSED: &str =
    "surma-fuzz-harness: self-check passed: debug assertions and overflow checks are on";

pub(crate) fn run() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let debug_probe = std::panic::catch_unwind(|| {
            debug_assert!(
                std::hint::black_box(false),
                "surma-fuzz-harness self-check probe"
            )
        });
        let overflow_probe = std::panic::catch_unwind(|| {
            std::hint::black_box(std::hint::black_box(u8::MAX) + std::hint::black_box(1u8))
        });
        std::panic::set_hook(hook);
        if debug_probe.is_ok() {
            panic!("harness: self-check: debug assertions are off");
        } else if overflow_probe.is_ok() {
            panic!("harness: self-check: overflow checks are off");
        }
        eprintln!("{PASSED}");
    });
}
