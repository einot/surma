//! `connect_helper` against sockets that the test made (ADR 0005 D4
//! "Connecting", "Public interfaces", `surma-agent`, and "Test plan"; spec
//! §17).
//!
//! `SO_PEERCRED` on the connecting socket reports the process that called
//! `listen()`, here the test itself, so the listener's UID is the test's.
//!
//! Every test is ordinary: it needs Linux and nothing else. No test starts a
//! process.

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

mod common;

use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use common::{TempDir, accept, listening_socket, next_message, try_accept};
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, listen, socket_with,
};
use surma_agent::{Channel, ConnectError, connect_helper};
use surma_agent_core::Received;
use surma_ipc::MAX_IPC_MESSAGE;

/// The longest wait for anything that is expected to happen.
const LIMIT: Duration = Duration::from_secs(10);

/// Runs `body` in a thread, so that a call that never returns fails the test
/// instead of hanging it.
fn limited(body: fn()) {
    let (sender, receiver) = mpsc::channel();
    let thread = thread::spawn(move || {
        body();
        let _ = sender.send(());
    });
    match receiver.recv_timeout(Duration::from_secs(30)) {
        Ok(()) => {}
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("the test did not finish in 30 s"),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            std::panic::resume_unwind(thread.join().unwrap_err())
        }
    }
}

/// The channel of a connect that must succeed.
fn connected(path: &Path, listener_uid: u32) -> Channel {
    match connect_helper(path, listener_uid) {
        Ok(channel) => channel,
        Err(error) => panic!("connect_helper failed: {error:?}"),
    }
}

/// The error of a connect that must fail.
fn refused(path: &Path, listener_uid: u32) -> ConnectError {
    match connect_helper(path, listener_uid) {
        Ok(_) => panic!("connect_helper succeeded"),
        Err(error) => error,
    }
}

/// A `SOCK_SEQPACKET` socket bound to `path` that does not listen.
fn bound_socket(path: &Path) -> OwnedFd {
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let fd = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap();
    bind(&fd, &SocketAddrUnix::new(path).unwrap()).unwrap();
    fd
}

#[test]
fn the_right_listener() {
    limited(|| {
        let dir = TempDir::new("connect-right");
        let path = dir.path().join("h.sock");
        let listener = listening_socket(&path);

        let mut agent = connected(&path, dir.uid());
        let mut helper = accept(&listener, LIMIT);

        // Non-blocking: nothing to read, and the call returns.
        let mut buf = [0u8; MAX_IPC_MESSAGE];
        assert!(matches!(agent.recv(&mut buf), Ok(Received::Nothing)));

        assert_eq!(agent.send(b"to the helper"), Ok(()));
        assert_eq!(next_message(&mut helper, LIMIT), b"to the helper");
        assert_eq!(helper.send(b"to the agent"), Ok(()));
        assert_eq!(next_message(&mut agent, LIMIT), b"to the agent");
    });
}

/// The check fails with the UID that the socket showed, and nothing is sent on
/// such a connection.
#[test]
fn another_uid_is_refused() {
    limited(|| {
        let dir = TempDir::new("connect-uid");
        let path = dir.path().join("h.sock");
        let listener = listening_socket(&path);
        let own = dir.uid();

        assert_eq!(
            refused(&path, own + 1),
            ConnectError::WrongPeer { uid: own }
        );

        let mut accepted = try_accept(&listener).expect("the connection that was refused");
        let mut buf = [0u8; MAX_IPC_MESSAGE];
        let start = Instant::now();
        loop {
            match accepted.recv(&mut buf) {
                Ok(Received::Closed) => break,
                Ok(Received::Nothing) => {}
                Ok(Received::Message { len, .. }) => panic!("a message of {len} bytes was sent"),
                Err(errno) => panic!("errno {errno} instead of the end"),
            }
            assert!(start.elapsed() < LIMIT, "the connection was not closed");
            thread::sleep(Duration::from_millis(5));
        }
    });
}

#[test]
fn no_socket_file() {
    limited(|| {
        let dir = TempDir::new("connect-none");
        let path = dir.path().join("h.sock");

        // ENOENT.
        assert_eq!(refused(&path, dir.uid()), ConnectError::Io { errno: 2 });
    });
}

#[test]
fn a_socket_that_does_not_listen() {
    limited(|| {
        let dir = TempDir::new("connect-deaf");
        // ECONNREFUSED.
        let want = ConnectError::Io { errno: 111 };

        let path = dir.path().join("bound.sock");
        let bound = bound_socket(&path);
        assert_eq!(refused(&path, dir.uid()), want);
        drop(bound);

        // A listening socket that was closed, and whose file stayed.
        let path = dir.path().join("closed.sock");
        drop(listening_socket(&path));
        assert!(path.exists(), "the socket file stays");
        assert_eq!(refused(&path, dir.uid()), want);
    });
}

/// The connect never waits: with a full queue it gives `EAGAIN` at once.
#[test]
fn a_full_queue_returns_at_once() {
    limited(|| {
        let dir = TempDir::new("connect-full");
        let path = dir.path().join("h.sock");
        let listener = bound_socket(&path);
        listen(&listener, 1).unwrap();

        let mut connections = Vec::new();
        let mut failure = None;
        for _ in 0..64 {
            let start = Instant::now();
            let result = connect_helper(&path, dir.uid());
            let took = start.elapsed();
            match result {
                Ok(channel) => connections.push(channel),
                Err(error) => {
                    failure = Some((error, took));
                    break;
                }
            }
        }

        let (error, took) = failure.expect("64 connects succeeded with a backlog of 1");
        // EAGAIN.
        assert_eq!(error, ConnectError::Io { errno: 11 });
        assert!(took < Duration::from_secs(1), "the call took {took:?}");
    });
}
