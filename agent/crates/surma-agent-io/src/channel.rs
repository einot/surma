//! The IPC channel, an accepted connection or one end of a socketpair, and
//! its transport (ADR 0004 D3 step 5, D5; ADR 0005 D4;
//! docs/linux-agent-security-spec.md §15, §16).

use std::mem::MaybeUninit;

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::io::{Errno, IoSliceMut};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvFlags, ReturnFlags, SendFlags, SocketFlags, SocketType,
    recvmsg, send, socketpair,
};
use surma_agent_core::Received;
use surma_ipc::{MAX_IPC_MESSAGE, Transport};

use crate::sys::{EIO, errno};

/// The control buffer: room for at least 8 descriptors (ADR 0004 D5, A30).
const CONTROL_SPACE: usize = rustix::cmsg_space!(ScmRights(8));

/// One end of the IPC connection: an accepted connection or one end of the
/// socketpair. It is closed on drop (spec §16; ADR 0005 D4).
pub struct Channel {
    fd: OwnedFd,
}

/// The socketpair: `AF_UNIX`, `SOCK_SEQPACKET`, close-on-exec and
/// non-blocking (ADR 0004 D3 step 5; spec §16). The error is the errno.
pub fn channel_pair() -> Result<(Channel, Channel), u16> {
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let pair = socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None);
    let (first, second) = pair.map_err(errno)?;
    Ok((Channel { fd: first }, Channel { fd: second }))
}

impl Channel {
    /// Takes a connected `AF_UNIX`, `SOCK_SEQPACKET` socket as it is: nothing
    /// is checked, and no flag is changed (ADR 0005 D4).
    pub fn new(socket: OwnedFd) -> Channel {
        Channel { fd: socket }
    }

    /// One `recvmsg` with `MSG_CMSG_CLOEXEC | MSG_DONTWAIT` into `buf` and a
    /// control buffer for at least 8 descriptors (ADR 0004 D5; spec §16
    /// Receiving). `EINTR` is retried; `EAGAIN` is `Nothing`; a return value
    /// of 0 is `Closed`. Every ancillary message is drained before
    /// returning, which closes every descriptor it carried. The error is the
    /// errno.
    pub fn recv(&mut self, buf: &mut [u8; MAX_IPC_MESSAGE]) -> Result<Received, u16> {
        let mut space = [MaybeUninit::<u8>::uninit(); CONTROL_SPACE];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let flags = RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT;
        let received = loop {
            let mut iov = [IoSliceMut::new(buf.as_mut_slice())];
            match recvmsg(&self.fd, &mut iov, &mut control, flags) {
                Ok(received) => break received,
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => return Ok(Received::Nothing),
                Err(error) => return Err(errno(error)),
            }
        };
        // Dropping each message closes the descriptors it carried (§16).
        let mut ancillary = false;
        for _message in control.drain() {
            ancillary = true;
        }
        if received.bytes == 0 {
            return Ok(Received::Closed);
        }
        let transport = Transport {
            truncated: received.flags.contains(ReturnFlags::TRUNC),
            control_truncated: received.flags.contains(ReturnFlags::CTRUNC),
            ancillary,
        };
        Ok(Received::Message {
            len: received.bytes.min(MAX_IPC_MESSAGE),
            transport,
        })
    }

    /// One `send` with `MSG_NOSIGNAL | MSG_DONTWAIT`; `EINTR` is retried and
    /// any other error returned (ADR 0004 D5; spec §16 Sending). The error is
    /// the errno.
    pub fn send(&mut self, message: &[u8]) -> Result<(), u16> {
        let flags = SendFlags::NOSIGNAL | SendFlags::DONTWAIT;
        loop {
            match send(&self.fd, message, flags) {
                Ok(sent) if sent == message.len() => return Ok(()),
                // A SEQPACKET send is whole or fails; anything else is broken.
                Ok(_) => return Err(EIO),
                Err(Errno::INTR) => {}
                Err(error) => return Err(errno(error)),
            }
        }
    }
}

/// The end's descriptor, for `poll` (ADR 0004 D6).
impl AsFd for Channel {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
