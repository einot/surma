//! `NOTIFY_SOCKET` and the notices sent to it (ADR 0004 D8).

use alloc::vec::Vec;

/// The longest path, and the longest abstract name: the 108 bytes of
/// `sun_path`, less one for the terminating or the leading NUL.
const MAX_NOTIFY_NAME: usize = 107;

const READY: &[u8] = b"READY=1";
const WATCHDOG: &[u8] = b"WATCHDOG=1";

/// Where readiness and watchdog notices go (ADR 0004 D8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotifyTarget {
    /// `NOTIFY_SOCKET` is unset: nothing is ever sent.
    None,
    /// A socket path, starting with `/`.
    Path(Vec<u8>),
    /// An abstract socket name, without the `@`; bound with a leading NUL.
    Abstract(Vec<u8>),
}

/// Maps the value of `NOTIFY_SOCKET` (ADR 0004 D8): unset is
/// [`NotifyTarget::None`]; `/` and 0-106 more bytes is a path; `@` and 0-107
/// more bytes is an abstract name. Anything else, a NUL anywhere included,
/// is invalid: `None`.
pub fn notify_target(value: Option<&[u8]>) -> Option<NotifyTarget> {
    let value = match value {
        None => return Some(NotifyTarget::None),
        Some(value) => value,
    };
    if value.contains(&0) {
        return None;
    }
    if let Some(name) = value.strip_prefix(b"@") {
        if name.len() > MAX_NOTIFY_NAME {
            return None;
        }
        return Some(NotifyTarget::Abstract(name.to_vec()));
    }
    if value.first() != Some(&b'/') || value.len() > MAX_NOTIFY_NAME {
        return None;
    }
    Some(NotifyTarget::Path(value.to_vec()))
}

/// A notice to the service manager (ADR 0004 D8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    Ready,
    Watchdog,
}

impl Notice {
    /// The whole datagram: `READY=1` or `WATCHDOG=1`.
    pub const fn datagram(self) -> &'static [u8] {
        match self {
            Notice::Ready => READY,
            Notice::Watchdog => WATCHDOG,
        }
    }
}
