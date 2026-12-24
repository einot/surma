//! The judgement of the Network Agent's own watchdog thread: when its loop
//! counts as hung (ADR 0005 D6; docs/linux-agent-security-spec.md §4
//! Watchdog, §33).

use crate::HUNG_TICKS;

/// Compares the loop's counter from one look to the next (ADR 0005 D6).
///
/// It counts looks, not time, so a process that was paused and continues is
/// not taken for a hung one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HangCheck {
    /// The counter at the last look.
    beat: u32,
    /// How many looks in a row found the counter unchanged.
    looks: u32,
}

impl HangCheck {
    /// Counts as the look that saw `beat` first.
    pub const fn new(beat: u32) -> HangCheck {
        HangCheck { beat, looks: 0 }
    }

    /// Called once per second with the loop's counter. True: the counter has
    /// had the same value for [`HUNG_TICKS`] calls in a row, the first call
    /// that saw it unchanged included. Any other value, a smaller one
    /// included, starts the count again, because the counter wraps around
    /// (ADR 0005 D6).
    pub fn tick(&mut self, beat: u32) -> bool {
        if beat != self.beat {
            *self = HangCheck::new(beat);
            return false;
        }
        self.looks = self.looks.saturating_add(1);
        self.looks >= HUNG_TICKS
    }
}
