//! The notify socket (ADR 0004 D8; ADR 0005 D6;
//! docs/linux-agent-security-spec.md §4 Readiness, Watchdog).

use rustix::fd::OwnedFd;
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType, connect, send, socket_with,
};
use surma_agent_core::{Notice, NotifyTarget};
use surma_agent_io::errno;

/// `EIO`, for a failure that has no errno of its own.
const EIO: u16 = 5;

/// An `AF_UNIX`, `SOCK_DGRAM`, close-on-exec socket connected once to the
/// notify socket, and only written to (ADR 0004 D8).
pub struct Notifier {
    fd: OwnedFd,
}

impl Notifier {
    /// Ok(None) for NotifyTarget::None.
    pub fn connect(target: &NotifyTarget) -> Result<Option<Notifier>, u16> {
        let address = match target {
            NotifyTarget::None => return Ok(None),
            NotifyTarget::Path(path) => SocketAddrUnix::new(path.as_slice()),
            // Bound with a leading NUL (ADR 0004 D8).
            NotifyTarget::Abstract(name) => SocketAddrUnix::new_abstract_name(name),
        };
        let address = address.map_err(errno)?;
        let flags = SocketFlags::CLOEXEC;
        let fd = socket_with(AddressFamily::UNIX, SocketType::DGRAM, flags, None);
        let fd = fd.map_err(errno)?;
        connect(&fd, &address).map_err(errno)?;
        Ok(Some(Notifier { fd }))
    }

    /// One datagram of exactly [`Notice::datagram`], sent with
    /// `MSG_NOSIGNAL | MSG_DONTWAIT` (ADR 0004 D8; ADR 0005 D6); `EINTR` is
    /// retried (ADR 0004 A43). The error is the errno; `EAGAIN` (11) means
    /// the queue is full.
    pub fn send(&mut self, notice: Notice) -> Result<(), u16> {
        let datagram = notice.datagram();
        let flags = SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
        loop {
            match send(&self.fd, &datagram, flags) {
                Ok(sent) if sent == datagram.len() => return Ok(()),
                Ok(_) => return Err(EIO),
                Err(Errno::INTR) => {}
                Err(error) => return Err(errno(error)),
            }
        }
    }
}
