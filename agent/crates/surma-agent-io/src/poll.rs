//! The one `poll` of a loop's turn (ADR 0004 D6; ADR 0005 D5, D11;
//! docs/linux-agent-security-spec.md §53).

use rustix::event::{Nsecs, PollFd, PollFlags, Secs, Timespec, poll};
use rustix::io::Errno;
use surma_agent_core::Exit;
use surma_nft::Millis;

use crate::log;
use crate::sys::errno;

/// One `poll` of at most `timeout`. `Ok(true)`: a descriptor is ready or the
/// time is over. `Ok(false)`: interrupted, and the caller starts its turn
/// again. A failure or an invalid descriptor is logged and is
/// `Exit::PollInvariant` (ADR 0004 D6, D9, D10).
pub fn wait(fds: &mut [PollFd<'_>], timeout: Millis) -> Result<bool, Exit> {
    match poll(fds, Some(&timespec(timeout))) {
        Ok(_) => {}
        Err(Errno::INTR) => return Ok(false),
        Err(error) => {
            log::failure("poll_failed", errno(error));
            return Err(Exit::PollInvariant);
        }
    }
    if fds.iter().any(|fd| fd.revents().contains(PollFlags::NVAL)) {
        log::line(log::ERROR, format_args!("poll_invalid_descriptor"));
        return Err(Exit::PollInvariant);
    }
    Ok(true)
}

/// The milliseconds as the poll timeout (ADR 0004 D6).
fn timespec(timeout: Millis) -> Timespec {
    let millis = timeout.0;
    let secs = millis.checked_div(1_000).unwrap_or(0);
    let rest = millis.checked_rem(1_000).unwrap_or(0);
    let nanos = rest.saturating_mul(1_000_000);
    Timespec {
        tv_sec: Secs::try_from(secs).unwrap_or(Secs::MAX),
        tv_nsec: Nsecs::try_from(nanos).unwrap_or(0),
    }
}
