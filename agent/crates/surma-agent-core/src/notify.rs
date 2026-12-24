//! `NOTIFY_SOCKET` and the notices sent to it (ADR 0004 D8; ADR 0005 D6).

use alloc::borrow::Cow;
use alloc::format;
use alloc::vec::Vec;

use surma_nft::Millis;

use crate::ServiceStatus;

/// The longest path, and the longest abstract name: the 108 bytes of
/// `sun_path`, less one for the terminating or the leading NUL.
const MAX_NOTIFY_NAME: usize = 107;

const READY: &[u8] = b"READY=1";
const WATCHDOG: &[u8] = b"WATCHDOG=1";

/// Where the notices go (ADR 0004 D8).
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

/// A notice to the service manager (ADR 0004 D8; ADR 0005 D6; spec §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// The Helper is ready.
    Ready,
    /// The start may take this much longer, counted from now.
    ExtendStart(Millis),
    /// The loop is running.
    Watchdog,
    /// The present status text.
    Status(ServiceStatus),
}

impl Notice {
    /// The whole datagram, without a final newline: `READY=1`, `WATCHDOG=1`,
    /// `STATUS=` and the text, or `EXTEND_TIMEOUT_USEC=` and the time in
    /// microseconds, saturating, in decimal. Only the last is allocated
    /// (ADR 0005 D6).
    pub fn datagram(self) -> Cow<'static, [u8]> {
        match self {
            Notice::Ready => Cow::Borrowed(READY),
            Notice::ExtendStart(time) => {
                let micros = time.0.saturating_mul(1_000);
                Cow::Owned(format!("EXTEND_TIMEOUT_USEC={micros}").into_bytes())
            }
            Notice::Watchdog => Cow::Borrowed(WATCHDOG),
            Notice::Status(status) => Cow::Borrowed(status.datagram()),
        }
    }
}
