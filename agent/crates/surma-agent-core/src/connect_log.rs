//! Which of the Network Agent's failed connects are logged, and at which
//! level (ADR 0005 D4 Connecting, D7 Log lines;
//! docs/linux-agent-security-spec.md §16 Accepting and connecting, §36).

use surma_nft::Millis;

use crate::CONNECT_LOG_INTERVAL;

/// The sd-daemon(3) priorities of ADR 0004 D10.
const ERROR: u8 = 3;
const WARNING: u8 = 4;

/// Why a connect to the Firewall Helper failed (ADR 0005 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectFailure {
    /// A call failed with this errno.
    Io(u16),
    /// A process with this UID, not root's, made the socket listen.
    WrongPeer(u32),
}

/// Decides which failed connects are logged, so that a helper that was
/// stopped on purpose does not fill the journal. The two kinds of failure are
/// counted apart (ADR 0005 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectLog {
    /// The last logged [`ConnectFailure::Io`] since the last connection.
    io: Option<Logged<u16>>,
    /// The last logged [`ConnectFailure::WrongPeer`] since the last
    /// connection.
    wrong_peer: Option<Logged<u32>>,
}

/// A failure that was logged: its errno or UID, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Logged<T> {
    value: T,
    at: Millis,
}

impl ConnectLog {
    /// Nothing logged yet.
    pub const fn new() -> ConnectLog {
        ConnectLog {
            io: None,
            wrong_peer: None,
        }
    }

    /// The log level if this failure is to be logged now: 4 for `Io`, 3 for
    /// `WrongPeer`. It is logged if nothing of its kind has been since `new`
    /// or the last [`ConnectLog::connected`], if its errno or UID differs from
    /// the one last logged, or if that was at least [`CONNECT_LOG_INTERVAL`]
    /// ago (ADR 0005 D4).
    pub fn failed(&mut self, failure: ConnectFailure, now: Millis) -> Option<u8> {
        match failure {
            ConnectFailure::Io(errno) => record(&mut self.io, errno, now).then_some(WARNING),
            ConnectFailure::WrongPeer(uid) => {
                record(&mut self.wrong_peer, uid, now).then_some(ERROR)
            }
        }
    }

    /// A connection was made: the next failure of either kind is logged
    /// (ADR 0005 D4).
    pub fn connected(&mut self) {
        *self = ConnectLog::new();
    }
}

impl Default for ConnectLog {
    fn default() -> ConnectLog {
        ConnectLog::new()
    }
}

/// Whether a failure with `value` is to be logged at `now`. Only then are the
/// value and the time recorded.
fn record<T: Copy + PartialEq>(last: &mut Option<Logged<T>>, value: T, now: Millis) -> bool {
    let repeated = last.is_some_and(|logged| {
        // A `now` before the logged time counts as no time passed.
        let passed = Millis(now.0.saturating_sub(logged.at.0));
        logged.value == value && passed < CONNECT_LOG_INTERVAL
    });
    if repeated {
        return false;
    }
    *last = Some(Logged { value, at: now });
    true
}
