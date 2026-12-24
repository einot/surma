//! `wait`: one `poll` (ADR 0005 "Public interfaces", `surma-agent-io`; ADR
//! 0004 D5, the loop's poll; spec §35), over socketpairs.
//!
//! `Ok(false)` on `EINTR` and `Exit::PollInvariant` for an invalid descriptor
//! cannot be arranged without `unsafe` (a signal handler, or a descriptor
//! number that is not open), so both are left to review.
//!
//! These tests need only Linux.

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

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags};
use rustix::fd::OwnedFd;
use rustix::net::{AddressFamily, SendFlags, SocketFlags, SocketType, send, socketpair};
use surma_agent_io::wait;
use surma_nft::Millis;

fn pair() -> (OwnedFd, OwnedFd) {
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap()
}

/// Runs `body` in a thread, so that a `wait` that never returns fails the test
/// instead of hanging it.
fn limited(body: fn()) {
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        body();
        let _ = sender.send(());
    });
    match receiver.recv_timeout(Duration::from_secs(30)) {
        Ok(()) => {}
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("wait did not return in 30 s"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(thread.join().unwrap_err())
        }
    }
}

#[test]
fn nothing_to_read_until_the_timeout() {
    limited(|| {
        // The peer stays open: a closed one would be an event.
        let (a, _b) = pair();
        let mut fds = [PollFd::new(&a, PollFlags::IN)];
        let start = Instant::now();
        assert_eq!(wait(&mut fds, Millis(200)), Ok(true));
        let passed = start.elapsed();
        assert!(passed >= Duration::from_millis(200), "{passed:?}");
        assert!(fds[0].revents().is_empty(), "{:?}", fds[0].revents());
    });
}

#[test]
fn something_to_read() {
    limited(|| {
        let (a, b) = pair();
        assert_eq!(send(&b, b"x", SendFlags::empty()), Ok(1));
        let mut fds = [PollFd::new(&a, PollFlags::IN)];
        let start = Instant::now();
        assert_eq!(wait(&mut fds, Millis(10_000)), Ok(true));
        let passed = start.elapsed();
        assert!(passed < Duration::from_secs(5), "{passed:?}");
        assert!(fds[0].revents().contains(PollFlags::IN));
    });
}

#[test]
fn only_the_readable_descriptor_has_events() {
    limited(|| {
        let (quiet, _quiet_peer) = pair();
        let (readable, readable_peer) = pair();
        assert_eq!(send(&readable_peer, b"x", SendFlags::empty()), Ok(1));
        let mut fds = [
            PollFd::new(&quiet, PollFlags::IN),
            PollFd::new(&readable, PollFlags::IN),
        ];
        assert_eq!(wait(&mut fds, Millis(10_000)), Ok(true));
        assert!(fds[0].revents().is_empty(), "{:?}", fds[0].revents());
        assert_eq!(fds[1].revents(), PollFlags::IN);
    });
}
