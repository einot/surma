//! `Channel` over a real `SOCK_SEQPACKET` socketpair (ADR 0004 D5 `io.recv`;
//! ADR 0005 D11, "Public interfaces", `surma-agent-io`, and Test plan; spec
//! §16): messages, truncation, `SCM_RIGHTS`, EOF and a full peer.
//!
//! These tests need only Linux. Run with `cargo test -p surma-agent-io`.

#![cfg(target_os = "linux")]
#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::mem::MaybeUninit;
use std::sync::{Mutex, PoisonError};

use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::io::IoSlice;
use rustix::net::{
    AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
    send, sendmsg, socketpair,
};
use surma_agent_core::Received;
use surma_agent_io::Channel;
use surma_ipc::{MAX_IPC_MESSAGE, Transport};

/// Every test opens descriptors and two compare the process-wide count, so
/// the tests of this file run one at a time.
static LOCK: Mutex<()> = Mutex::new(());

/// The number of entries of `/proc/self/fd`. The directory's own descriptor is
/// one of them, in every count, so it cancels out when two counts of this
/// helper are compared. Never compare a count taken another way.
fn fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

fn pair() -> (Channel, Channel) {
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let (x, y) = socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap();
    (Channel::new(x), Channel::new(y))
}

fn recv(channel: &mut Channel) -> (Result<Received, u16>, [u8; MAX_IPC_MESSAGE]) {
    let mut buf = [0u8; MAX_IPC_MESSAGE];
    let result = channel.recv(&mut buf);
    (result, buf)
}

fn clean() -> Transport {
    Transport::CLEAN
}

/// Sends one byte and these descriptors in one `sendmsg`, with a control
/// buffer of `cmsg_space!(ScmRights(64))`.
fn send_fds(to: &Channel, fds: &[BorrowedFd<'_>]) {
    let data = [IoSlice::new(b"x")];
    assert_eq!(send_fds_with(to, &data, fds), 1);
}

/// As `send_fds`, with these data buffers. Returns the number of bytes sent.
fn send_fds_with(to: &Channel, data: &[IoSlice<'_>], fds: &[BorrowedFd<'_>]) -> usize {
    let mut space = vec![MaybeUninit::<u8>::uninit(); rustix::cmsg_space!(ScmRights(64))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    assert!(control.push(SendAncillaryMessage::ScmRights(fds)));
    sendmsg(to, data, &mut control, SendFlags::empty()).unwrap()
}

fn socketpairs(n: usize) -> Vec<(OwnedFd, OwnedFd)> {
    let make = || {
        let flags = SocketFlags::CLOEXEC;
        socketpair(AddressFamily::UNIX, SocketType::STREAM, flags, None).unwrap()
    };
    (0..n).map(|_| make()).collect()
}

#[test]
fn round_trip() {
    let _guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let (mut a, mut b) = pair();

    let message: Vec<u8> = (0..30).collect();
    assert_eq!(a.send(&message), Ok(()));
    let (result, buf) = recv(&mut b);
    let want = Received::Message {
        len: 30,
        transport: clean(),
    };
    assert_eq!(result, Ok(want));
    assert_eq!(buf[..30], message[..]);

    let (result, _) = recv(&mut b);
    assert_eq!(result, Ok(Received::Nothing));
}

#[test]
fn oversize_is_truncated() {
    let _guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let (a, mut b) = pair();

    // The socket itself, not `Channel::send`, so that nothing can refuse the
    // 257 bytes before they are sent.
    assert_eq!(send(&a, &[7u8; 257], SendFlags::empty()), Ok(257));
    let (result, _) = recv(&mut b);
    let transport = Transport {
        truncated: true,
        ..clean()
    };
    let want = Received::Message {
        len: 256,
        transport,
    };
    assert_eq!(result, Ok(want));
}

#[test]
fn scm_rights_are_closed() {
    let _guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let (a, mut b) = pair();

    let before = fd_count();
    let (x, y) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    send_fds(&a, &[x.as_fd(), y.as_fd()]);
    drop((x, y));

    let (result, _) = recv(&mut b);
    let transport = Transport {
        ancillary: true,
        ..clean()
    };
    let want = Received::Message { len: 1, transport };
    assert_eq!(result, Ok(want));
    assert_eq!(fd_count(), before, "the received descriptors were closed");
}

#[test]
fn too_many_descriptors() {
    let _guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let (a, mut b) = pair();

    // 64 descriptors: more than the receive buffer holds, which is 8 to 10
    // depending on its alignment (ADR 0004 A30). 9 might arrive whole.
    let before = fd_count();
    let pairs = socketpairs(32);
    let fds: Vec<BorrowedFd<'_>> = pairs
        .iter()
        .flat_map(|(x, y)| [x.as_fd(), y.as_fd()])
        .collect();
    assert_eq!(fds.len(), 64);
    send_fds(&a, &fds);
    drop(fds);
    drop(pairs);

    let (result, _) = recv(&mut b);
    let transport = Transport {
        control_truncated: true,
        ancillary: true,
        ..clean()
    };
    let want = Received::Message { len: 1, transport };
    assert_eq!(result, Ok(want));
    assert_eq!(fd_count(), before, "every received descriptor was closed");
}

#[test]
fn peer_closed() {
    let _guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let (a, mut b) = pair();
    drop(a);
    let (result, _) = recv(&mut b);
    assert_eq!(result, Ok(Received::Closed));
}

/// A zero-length SEQPACKET message is `Closed` (spec §16 Receiving; ADR 0004
/// D5: a return value of 0 is `Closed`). The peer is still open, so this is
/// not EOF. The send is a raw `sendmsg`, since `Channel::send` need not
/// support an empty message.
#[test]
fn zero_length_message_is_closed() {
    let _guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let (a, mut b) = pair();

    let mut space: [MaybeUninit<u8>; 0] = [];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let empty = [IoSlice::new(b"")];
    let sent = sendmsg(&a, &empty, &mut control, SendFlags::empty()).unwrap();
    assert_eq!(sent, 0);

    let (result, _) = recv(&mut b);
    assert_eq!(result, Ok(Received::Closed));
}

/// As above, with two descriptors attached: still `Closed`, and the
/// descriptors that arrived with the empty message are closed (§16).
#[test]
fn zero_length_message_with_descriptors_is_closed() {
    let _guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let (a, mut b) = pair();

    let before = fd_count();
    let (x, y) = socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let empty = [IoSlice::new(b"")];
    assert_eq!(send_fds_with(&a, &empty, &[x.as_fd(), y.as_fd()]), 0);
    drop((x, y));

    let (result, _) = recv(&mut b);
    assert_eq!(result, Ok(Received::Closed));
    assert_eq!(fd_count(), before, "the received descriptors were closed");
}

#[test]
fn full_peer() {
    let _guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let (mut a, _b) = pair();

    let message = [1u8; MAX_IPC_MESSAGE];
    for _ in 0..1_000_000 {
        match a.send(&message) {
            Ok(()) => {}
            Err(errno) => {
                assert_eq!(errno, 11, "EAGAIN");
                return;
            }
        }
    }
    panic!("the peer never filled up");
}

/// `Channel::new` takes over a socket that something else made (ADR 0005,
/// "Public interfaces"): here both ends of a socketpair made with rustix.
#[test]
fn channels_from_a_socketpair_carry_a_message() {
    let _guard = LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let (x, y) = socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap();
    let mut a = Channel::new(x);
    let mut b = Channel::new(y);

    let message: Vec<u8> = (0..30).collect();
    assert_eq!(a.send(&message), Ok(()));
    let (result, buf) = recv(&mut b);
    let want = Received::Message {
        len: 30,
        transport: clean(),
    };
    assert_eq!(result, Ok(want));
    assert_eq!(buf[..30], message[..]);
}
