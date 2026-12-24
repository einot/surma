//! The Linux sockets (docs/linux-agent-security-spec.md §25, §27; ADR 0002
//! "Public API for tests", revisions N3-N5 and assumptions 41-46).

use core::time::Duration;

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::io::Errno;
use rustix::net::netlink::{NETFILTER, SocketAddrNetlink};
use rustix::net::sockopt::{
    Timeout, set_socket_send_buffer_size, set_socket_send_buffer_size_force, set_socket_timeout,
    socket_send_buffer_size,
};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketAddrAny, SocketFlags, SocketType, bind, getsockname,
    recvfrom, sendto, socket_with,
};
use surma_nft::{EventSocket, Recv, Socket};

/// The nf_tables notification group: `NFNLGRP_NFTABLES` of
/// `enum nfnetlink_groups` in `include/uapi/linux/netfilter/nfnetlink.h`.
const NFNLGRP_NFTABLES: u32 = 7;
/// The group in the group mask of `sockaddr_nl`: group `n` is bit `n - 1`.
const NFTABLES_GROUP_MASK: u32 = 1 << (NFNLGRP_NFTABLES - 1);
/// The receive timeout of the command socket.
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(2);
/// `netlink_sendmsg()` accepts a datagram of at most the send buffer's size
/// less this (Linux v5.15 `net/netlink/af_netlink.c`).
const SEND_BUFFER_RESERVE: usize = 32;
/// The most datagrams from other senders that one receive discards (N5).
const MAX_DISCARDS: u32 = 64;
/// The size of `struct sockaddr_nl`.
const SOCKADDR_NL_LEN: u32 = 12;

const EIO: u16 = 5;
const EPROTO: u16 = 71;
const ENOBUFS: u16 = 105;
const EOPNOTSUPP: u16 = 95;

/// A `NETLINK_NETFILTER` socket, closed on drop.
#[derive(Debug)]
pub struct NetlinkSocket {
    fd: OwnedFd,
    /// The port ID of an event socket, read once after its bind (spec §27).
    /// `None` on a command socket.
    own_port: Option<u32>,
}

impl NetlinkSocket {
    /// The command socket: close-on-exec, bound to a port the kernel assigns,
    /// no groups, blocking with a 2-second receive timeout. The send buffer
    /// takes a datagram of `send_buffer` bytes, or this fails; the error is
    /// the errno, `ENOBUFS` (105) if the kernel gave a smaller buffer.
    pub fn command(send_buffer: usize) -> Result<Self, u16> {
        let fd = open(SocketFlags::CLOEXEC, 0)?;
        set_socket_timeout(&fd, Timeout::Recv, Some(RECEIVE_TIMEOUT)).map_err(errno)?;
        // The forced size needs CAP_NET_ADMIN in the initial user namespace.
        // Without it `SO_SNDBUF` is capped at `net.core.wmem_max`, so the size
        // is read back in either case (N4).
        match set_socket_send_buffer_size_force(&fd, send_buffer) {
            Err(Errno::PERM) => set_socket_send_buffer_size(&fd, send_buffer),
            other => other,
        }
        .map_err(errno)?;
        let required = send_buffer
            .checked_add(SEND_BUFFER_RESERVE)
            .ok_or(ENOBUFS)?;
        if socket_send_buffer_size(&fd).map_err(errno)? < required {
            return Err(ENOBUFS);
        }
        Ok(NetlinkSocket { fd, own_port: None })
    }

    /// The event socket: close-on-exec, non-blocking, bound to a port the
    /// kernel assigns and joined to the nf_tables group. The error is the
    /// errno.
    pub fn events() -> Result<Self, u16> {
        let fd = open(
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            NFTABLES_GROUP_MASK,
        )?;
        let own_port = port_of(getsockname(&fd).map_err(errno)?)?;
        Ok(NetlinkSocket {
            fd,
            own_port: Some(own_port),
        })
    }

    /// The port ID the kernel assigned (assumption 46). The error is the
    /// errno.
    pub fn port_id(&self) -> Result<u32, u16> {
        port_of(getsockname(&self.fd).map_err(errno)?)
    }
}

/// The socket's own descriptor, borrowed, for rustix's `poll` (ADR 0004 D2).
/// `rustix::fd::AsFd` is `std::os::fd::AsFd` in a build that has rustix's
/// `std` feature, as the Firewall Helper's does (ADR 0005 D11), and rustix's
/// own trait otherwise (ADR 0002 N3).
impl AsFd for NetlinkSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Socket for NetlinkSocket {
    fn send(&mut self, datagram: &[u8]) -> Result<(), u16> {
        let kernel = SocketAddrNetlink::new(0, 0);
        let sent = sendto(&self.fd, datagram, SendFlags::empty(), &kernel).map_err(errno)?;
        if sent != datagram.len() {
            return Err(EIO);
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8], wait: bool) -> Result<Recv, u16> {
        // With `TRUNC` the kernel reports the datagram's real length.
        let flags = if wait {
            RecvFlags::TRUNC
        } else {
            RecvFlags::TRUNC | RecvFlags::DONTWAIT
        };
        let mut discarded: u32 = 0;
        while discarded < MAX_DISCARDS {
            let (written, full_len, source) = match recvfrom(&self.fd, &mut *buf, flags) {
                Ok(received) => received,
                Err(Errno::INTR) => continue,
                // `EWOULDBLOCK` is the same number on Linux.
                Err(Errno::AGAIN) => return Ok(Recv::WouldBlock),
                Err(error) => return Err(errno(error)),
            };
            // Only the kernel's port ID is 0 (spec §27).
            if port_of(source.ok_or(EPROTO)?)? != 0 {
                discarded = discarded.saturating_add(1);
                continue;
            }
            return Ok(Recv::Data {
                len: written,
                truncated: full_len > buf.len(),
            });
        }
        Ok(Recv::WouldBlock)
    }
}

impl EventSocket for NetlinkSocket {
    /// A second `bind` with the socket's own port ID and an empty group mask
    /// (spec §27). The descriptor is not closed or replaced. A command socket
    /// does nothing and returns `EOPNOTSUPP`.
    fn leave(&mut self) -> Result<(), u16> {
        self.rebind(0)
    }

    /// A second `bind` with the socket's own port ID and the group's mask
    /// (spec §27). A command socket does nothing and returns `EOPNOTSUPP`.
    fn join(&mut self) -> Result<(), u16> {
        self.rebind(NFTABLES_GROUP_MASK)
    }
}

impl NetlinkSocket {
    /// One `bind` on the open descriptor, with the port ID read at the start.
    fn rebind(&self, groups: u32) -> Result<(), u16> {
        let port = self.own_port.ok_or(EOPNOTSUPP)?;
        bind(&self.fd, &SocketAddrNetlink::new(port, groups)).map_err(errno)
    }
}

/// A bound `NETLINK_NETFILTER` socket joined to the groups of `groups`.
fn open(flags: SocketFlags, groups: u32) -> Result<OwnedFd, u16> {
    let fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        flags,
        Some(NETFILTER),
    )
    .map_err(errno)?;
    bind(&fd, &SocketAddrNetlink::new(0, groups)).map_err(errno)?;
    Ok(fd)
}

/// The port ID of a netlink address, or `EPROTO` if it is not one. The family
/// and the length are checked first because rustix's conversion asserts the
/// length (N5).
fn port_of(address: SocketAddrAny) -> Result<u32, u16> {
    if address.address_family() != AddressFamily::NETLINK || address.addr_len() < SOCKADDR_NL_LEN {
        return Err(EPROTO);
    }
    let address = SocketAddrNetlink::try_from(address).map_err(|_| EPROTO)?;
    Ok(address.pid())
}

/// The errno as a positive number, or 0 if it does not fit.
fn errno(error: Errno) -> u16 {
    u16::try_from(error.raw_os_error()).unwrap_or(0)
}
