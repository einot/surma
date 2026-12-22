//! The clock, the session ID and errno conversion (ADR 0004 D3 step 7, D6,
//! A19, A32; docs/linux-agent-security-spec.md §21).

use std::time::Instant;

use rustix::io::Errno;
use rustix::rand::{GetRandomFlags, getrandom};
use surma_nft::Millis;

/// `EIO`, for a failure that has no errno of its own.
pub(crate) const EIO: u16 = 5;
/// The most draws of the session ID (ADR 0004 D3 step 7).
const MAX_DRAWS: usize = 4;

/// The monotonic clock: whole milliseconds since it was created, rounded
/// down (ADR 0004 D6, A32).
pub struct Clock {
    start: Instant,
}

impl Clock {
    pub fn new() -> Clock {
        Clock {
            start: Instant::now(),
        }
    }

    pub fn now(&self) -> Millis {
        let elapsed = self.start.elapsed().as_millis();
        Millis(u64::try_from(elapsed).unwrap_or(u64::MAX))
    }
}

impl Default for Clock {
    fn default() -> Self {
        Clock::new()
    }
}

/// D3 step 7: the session ID from blocking `getrandom`, drawn again if it is
/// all zero, at most four draws in all (spec §21; ADR 0004 A19). The error
/// is the errno.
pub fn session_id() -> Result<[u8; 16], u16> {
    for _ in 0..MAX_DRAWS {
        let mut id = [0u8; 16];
        fill_random(&mut id)?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
    Err(EIO)
}

/// Fills `buf` with blocking `getrandom`, retrying `EINTR`; a retry is not
/// counted as a draw (ADR 0004 D3 step 7, A43).
fn fill_random(buf: &mut [u8]) -> Result<(), u16> {
    let mut filled: usize = 0;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match getrandom(rest, GetRandomFlags::empty()) {
            Ok(0) => return Err(EIO),
            Ok(count) => filled = filled.saturating_add(count),
            Err(Errno::INTR) => {}
            Err(error) => return Err(errno(error)),
        }
    }
    Ok(())
}

/// The errno as a positive number, or 0 if it does not fit.
pub(crate) fn errno(error: Errno) -> u16 {
    u16::try_from(error.raw_os_error()).unwrap_or(0)
}
