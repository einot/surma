//! The Network Agent's own watchdog thread (ADR 0005 D6 Its own watchdog;
//! docs/linux-agent-security-spec.md §4 Watchdog, §33).

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use surma_agent_core::HangCheck;

/// The time between two looks at the loop's counter (ADR 0005 D6).
const LOOK_INTERVAL: Duration = Duration::from_secs(1);

/// Starts the thread that looks at `beat` once per second and calls `on_hang`
/// when [`HangCheck`] finds that the loop hangs. The thread then ends. The
/// error is why the thread could not be started (ADR 0005 D6).
///
/// The thread writes no log line and takes no lock, because the loop may hang
/// while it writes to the log.
pub fn start_watchdog(beat: Arc<AtomicU32>, on_hang: fn()) -> std::io::Result<()> {
    let thread = std::thread::Builder::new().name(String::from("watchdog"));
    // Never joined: it runs as long as the process.
    thread.spawn(move || watch(&beat, on_hang))?;
    Ok(())
}

/// The thread's loop. The counter guards no other data, so its order relative
/// to other memory does not matter.
fn watch(beat: &AtomicU32, on_hang: fn()) {
    let mut check = HangCheck::new(beat.load(Ordering::Relaxed));
    loop {
        std::thread::sleep(LOOK_INTERVAL);
        if check.tick(beat.load(Ordering::Relaxed)) {
            on_hang();
            return;
        }
    }
}
