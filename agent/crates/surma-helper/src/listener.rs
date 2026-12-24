//! The listening socket: its checks at the start, the owner of its file, and
//! accepting one connection (ADR 0005 D4; docs/linux-agent-security-spec.md
//! §15, §16 Accepting and connecting).

use std::io::ErrorKind;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::{Errno, ioctl_fionbio};
use rustix::net::sockopt::{socket_acceptconn, socket_domain, socket_peercred, socket_type};
use rustix::net::{
    AddressFamily, SocketAddrAny, SocketAddrUnix, SocketFlags, SocketType, accept_with,
};
use surma_agent_io::{Channel, errno, log};

/// The name systemd binds the socket to (ADR 0005 D4; spec §16).
pub const SOCKET_PATH: &str = "/run/surma/helper.sock";

/// Group- or world-writable: refused for the socket's directory (ADR 0005 D4).
const WRITABLE_BY_OTHERS: u32 = 0o022;

/// Any right for group or others: refused for the socket file (ADR 0005 D4).
const ANY_FOR_OTHERS: u32 = 0o077;

/// Why the listening socket was refused (ADR 0005 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListenerError {
    NotSocket,
    WrongDomain,
    WrongType,
    NotListening,
    WrongName,
    Io { errno: u16 },
}

/// The checked, non-blocking listening socket (ADR 0005 D4).
pub struct Listener {
    socket: OwnedFd,
}

impl Listener {
    /// The checks of ADR 0005 D4 on the descriptor, in this order: it is a
    /// socket, `AF_UNIX`, `SOCK_SEQPACKET`, listening, and bound to `name`,
    /// byte for byte. The first failure is the error. Then makes it
    /// non-blocking.
    pub fn new(socket: OwnedFd, name: &Path) -> Result<Listener, ListenerError> {
        let domain = match socket_domain(&socket) {
            Ok(domain) => domain,
            Err(Errno::NOTSOCK) => return Err(ListenerError::NotSocket),
            Err(error) => return Err(io_error(error)),
        };
        if domain != AddressFamily::UNIX {
            return Err(ListenerError::WrongDomain);
        }
        if socket_type(&socket).map_err(io_error)? != SocketType::SEQPACKET {
            return Err(ListenerError::WrongType);
        }
        if !socket_acceptconn(&socket).map_err(io_error)? {
            return Err(ListenerError::NotListening);
        }
        let bound = rustix::net::getsockname(&socket).map_err(io_error)?;
        if !is_named(&bound, name) {
            return Err(ListenerError::WrongName);
        }
        ioctl_fionbio(&socket, true).map_err(io_error)?;
        Ok(Listener { socket })
    }

    /// [`Listener::new`] with [`SOCKET_PATH`] on a close-on-exec duplicate of
    /// standard input, which is how systemd passes the socket (ADR 0005 D4;
    /// spec §15). Descriptor 0 stays open.
    pub fn from_stdin() -> Result<Listener, ListenerError> {
        let socket = std::io::stdin().as_fd().try_clone_to_owned();
        let socket = socket.map_err(|error| ListenerError::Io {
            errno: std_errno(&error),
        })?;
        Listener::new(socket, Path::new(SOCKET_PATH))
    }

    /// One `accept4` with `SOCK_CLOEXEC | SOCK_NONBLOCK`, then the checks of
    /// ADR 0005 D4 (spec §16): the peer's UID is `agent_uid`, without an
    /// exception for root, and only then that it has not hung up. A
    /// connection that is not returned as [`Accepted::Peer`] is closed.
    ///
    /// After [`Accepted::Nothing`], [`Accepted::WrongUid`] and
    /// [`Accepted::HungUp`] the caller calls `HelperLoop::refused`, so that
    /// `ACCEPT_INTERVAL` lies between two accepts whatever came of the first.
    ///
    /// `EAGAIN`, `EINTR` and `ECONNABORTED` are `Nothing`. A connection that
    /// could not be checked is logged and is `Nothing` too. The error is any
    /// other errno of `accept4`.
    pub fn accept(&self, agent_uid: u32) -> Result<Accepted, u16> {
        let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
        let connection = match accept_with(&self.socket, flags) {
            Ok(connection) => connection,
            Err(Errno::AGAIN | Errno::INTR | Errno::CONNABORTED) => return Ok(Accepted::Nothing),
            Err(error) => return Err(errno(error)),
        };
        // Every return below except `Peer` drops the connection, which closes it.
        let peer = match socket_peercred(&connection) {
            Ok(peer) => peer,
            Err(error) => return Ok(unchecked(error)),
        };
        let uid = peer.uid.as_raw();
        if uid != agent_uid {
            return Ok(Accepted::WrongUid { uid });
        }
        match hung_up(&connection) {
            Ok(false) => Ok(Accepted::Peer(Channel::new(connection))),
            Ok(true) => Ok(Accepted::HungUp),
            Err(error) => Ok(unchecked(error)),
        }
    }
}

/// The listening socket, for `poll` (ADR 0005 D4).
impl AsFd for Listener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

/// What came of one [`Listener::accept`] (ADR 0005 D4).
pub enum Accepted {
    /// The Network Agent's user opened the connection, and it is still open.
    Peer(Channel),
    /// No connection was waiting, or the one accepted could not be checked
    /// and is closed.
    Nothing,
    /// The peer has another UID, root's included. The connection is closed.
    WrongUid { uid: u32 },
    /// The peer has already hung up. The connection is closed.
    HungUp,
}

/// Why the socket file or its directory was refused (ADR 0005 D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketFileError {
    Missing,
    NotDirectory,
    NotSocket,
    Owner,
    Mode,
    Io { errno: u16 },
}

/// The file checks of ADR 0005 D4 (spec §16), with `lstat` only: the socket's
/// directory is a directory owned by `dir_uid`, 0 in production, and not
/// writable by group or others; the file is a socket whose mode grants
/// nothing to group or others, and whose owner is neither root nor `own_uid`.
/// Returns that owner, which is the Network Agent's UID.
pub fn socket_owner(path: &Path, dir_uid: u32, own_uid: u32) -> Result<u32, SocketFileError> {
    let parent = path.parent().ok_or(SocketFileError::NotDirectory)?;
    let directory = std::fs::symlink_metadata(parent).map_err(file_error)?;
    if !directory.file_type().is_dir() {
        return Err(SocketFileError::NotDirectory);
    }
    if directory.uid() != dir_uid {
        return Err(SocketFileError::Owner);
    }
    if directory.mode() & WRITABLE_BY_OTHERS != 0 {
        return Err(SocketFileError::Mode);
    }

    let file = std::fs::symlink_metadata(path).map_err(file_error)?;
    if !file.file_type().is_socket() {
        return Err(SocketFileError::NotSocket);
    }
    if file.mode() & ANY_FOR_OTHERS != 0 {
        return Err(SocketFileError::Mode);
    }
    let owner = file.uid();
    if owner == 0 || owner == own_uid {
        return Err(SocketFileError::Owner);
    }
    Ok(owner)
}

/// Whether `bound` is the Unix address with the path `name`. The whole
/// addresses are compared, family and terminating NUL included, because
/// rustix panics when it converts the longest path the kernel can return. An
/// empty name is refused first: it would equal an abstract address with an
/// empty name.
fn is_named(bound: &SocketAddrAny, name: &Path) -> bool {
    let name = name.as_os_str().as_bytes();
    if name.is_empty() {
        return false;
    }
    // A name that is too long or contains a NUL is no socket's path.
    SocketAddrUnix::new(name).is_ok_and(|expected| *bound == SocketAddrAny::from(expected))
}

/// Whether the peer has hung up: one `poll` that does not wait (ADR 0005 D4).
/// `POLLHUP` is reported without being asked for.
fn hung_up(connection: &OwnedFd) -> Result<bool, Errno> {
    let mut fds = [PollFd::new(connection, PollFlags::empty())];
    let zero = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut fds, Some(&zero))?;
    Ok(fds.iter().any(|fd| fd.revents().contains(PollFlags::HUP)))
}

/// A connection that could not be checked: logged, and treated as if there
/// had been none (ADR 0005 D4, D7). The caller drops it, which closes it.
fn unchecked(error: Errno) -> Accepted {
    let errno = errno(error);
    log::line(
        log::WARNING,
        format_args!("connection_unchecked errno={errno}"),
    );
    Accepted::Nothing
}

fn io_error(error: Errno) -> ListenerError {
    ListenerError::Io {
        errno: errno(error),
    }
}

/// `Missing` for a path that does not exist, otherwise `Io` with the errno.
fn file_error(error: std::io::Error) -> SocketFileError {
    if error.kind() == ErrorKind::NotFound {
        return SocketFileError::Missing;
    }
    SocketFileError::Io {
        errno: std_errno(&error),
    }
}

/// The errno as a positive number, or 0 if there is none or it does not fit.
fn std_errno(error: &std::io::Error) -> u16 {
    u16::try_from(error.raw_os_error().unwrap_or(0)).unwrap_or(0)
}
