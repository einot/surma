//! The session ID (ADR 0004 D3 step 7, A19;
//! docs/linux-agent-security-spec.md §21).

use surma_agent_io::random_bytes;

/// `EIO`, for a failure that has no errno of its own.
pub(crate) const EIO: u16 = 5;
/// The most draws of the session ID (ADR 0004 D3 step 7).
const MAX_DRAWS: usize = 4;

/// D3 step 7: the session ID from blocking `getrandom`, drawn again if it is
/// all zero, at most four draws in all (spec §21; ADR 0004 A19). A retry
/// after `EINTR` is not counted as a draw (A43). The error is the errno.
pub fn session_id() -> Result<[u8; 16], u16> {
    for _ in 0..MAX_DRAWS {
        let id = random_bytes()?;
        if id != [0; 16] {
            return Ok(id);
        }
    }
    Err(EIO)
}
