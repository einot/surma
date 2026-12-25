//! Connecting to the Firewall Helper (ADR 0005 D4 Connecting;
//! docs/linux-agent-security-spec.md §16 Accepting and connecting).

use std::path::Path;

use rustix::io::Errno;
use rustix::net::sockopt::socket_peercred;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType, connect, socket_with};
use surma_agent_io::{Channel, errno};

/// Why a connect failed (ADR 0005 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectError {
    /// A process with another UID made the socket listen. The connection is
    /// closed, and nothing was sent on it.
    WrongPeer { uid: u32 },
    /// A call failed: `EAGAIN` for a full queue, and a `SO_PEERCRED` that
    /// cannot be read, included.
    Io { errno: u16 },
}

/// One attempt to connect to the socket at `path`, with a new `AF_UNIX`,
/// `SOCK_SEQPACKET` socket that is close-on-exec and non-blocking. It never
/// waits and never retries (ADR 0005 D4; spec §16).
///
/// On a connecting socket `SO_PEERCRED` shows the process that called
/// `listen()`. Its UID must be `listener_uid`: 0 in production, for systemd.
/// This proves who created the socket, not that the helper answers.
///
/// The caller has seen `parent_is_visible` give true: a PID namespace of the
/// service's own could make the peer's PID 0, which rustix cannot hold
/// (ADR 0005 D3, D7).
pub fn connect_helper(path: &Path, listener_uid: u32) -> Result<Channel, ConnectError> {
    let address = SocketAddrUnix::new(path).map_err(io_error)?;
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let socket = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None);
    // Every return below except the last drops the socket, which closes it.
    let socket = socket.map_err(io_error)?;
    connect(&socket, &address).map_err(io_error)?;
    let peer = socket_peercred(&socket).map_err(io_error)?;
    let uid = peer.uid.as_raw();
    if uid != listener_uid {
        return Err(ConnectError::WrongPeer { uid });
    }
    Ok(Channel::new(socket))
}

fn io_error(error: Errno) -> ConnectError {
    ConnectError::Io {
        errno: errno(error),
    }
}
