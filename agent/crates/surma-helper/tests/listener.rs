//! `Listener`: the checks of the listening socket and one accept (ADR 0005 D4
//! "The Helper's start" and "Accepting", "Public interfaces", `surma-helper`,
//! and "Test plan"). Sockets the test makes; no privilege is needed.
//!
//! No test here may start a process: a child would hold copies of the clients'
//! descriptors for a moment. Those tests are in `child.rs`.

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

use std::fs::File;
use std::net::TcpListener;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::{TempDir, connect_to, listening_socket, seqpacket};
use rustix::net::{
    AddressFamily, Shutdown, SocketAddrUnix, SocketFlags, SocketType, bind, listen, shutdown,
    socket_with,
};
use surma_agent_core::Received;
use surma_agent_io::Channel;
use surma_helper::{Accepted, Listener, ListenerError};
use surma_ipc::MAX_IPC_MESSAGE;

/// A listener on a socket in a temporary directory, and the test user's uid.
struct Rig {
    dir: TempDir,
    me: u32,
    listener: Listener,
}

impl Rig {
    fn new(label: &str) -> Rig {
        let dir = TempDir::new(label);
        let me = dir.uid();
        let path = dir.path().join("helper.sock");
        let listener =
            Listener::new(listening_socket(&path), &path).expect("a correct listening socket");
        Rig { dir, me, listener }
    }

    fn path(&self) -> PathBuf {
        self.dir.path().join("helper.sock")
    }

    fn client(&self) -> Channel {
        Channel::new(connect_to(&self.path()))
    }
}

/// An `Accepted` has no `Debug`, so the outcome is compared as text.
fn describe(result: &Result<Accepted, u16>) -> String {
    match result {
        Ok(Accepted::Peer(_)) => "Peer".to_string(),
        Ok(Accepted::Nothing) => "Nothing".to_string(),
        Ok(Accepted::WrongUid { uid }) => format!("WrongUid({uid})"),
        Ok(Accepted::HungUp) => "HungUp".to_string(),
        Err(errno) => format!("Err({errno})"),
    }
}

fn expect_peer(result: Result<Accepted, u16>) -> Channel {
    match result {
        Ok(Accepted::Peer(channel)) => channel,
        other => panic!("expected Peer, got {}", describe(&other)),
    }
}

/// The next thing received, waiting at most 5 s for it.
fn receive(channel: &mut Channel) -> String {
    let start = Instant::now();
    let mut buf = [0u8; MAX_IPC_MESSAGE];
    loop {
        match channel.recv(&mut buf) {
            Ok(Received::Nothing) => {}
            Ok(Received::Closed) => return "Closed".to_string(),
            Ok(Received::Message { len, .. }) => {
                return String::from_utf8_lossy(&buf[..len]).into_owned();
            }
            Err(errno) => return format!("Err({errno})"),
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "nothing was received in 5 s"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

// ---------------------------------------------------------------------------
// Listener::new
// ---------------------------------------------------------------------------

fn refused(socket: OwnedFd, name: &std::path::Path) -> Option<ListenerError> {
    Listener::new(socket, name).err()
}

#[test]
fn what_is_no_socket_is_refused() {
    let dir = TempDir::new("notsock");
    let null = OwnedFd::from(File::open("/dev/null").unwrap());
    let got = refused(null, &dir.path().join("helper.sock"));
    assert_eq!(got, Some(ListenerError::NotSocket));
}

#[test]
fn another_address_family_is_refused() {
    let dir = TempDir::new("domain");
    let tcp = OwnedFd::from(TcpListener::bind("127.0.0.1:0").unwrap());
    let got = refused(tcp, &dir.path().join("helper.sock"));
    assert_eq!(got, Some(ListenerError::WrongDomain));
}

#[test]
fn a_stream_socket_is_refused() {
    let dir = TempDir::new("type");
    let path = dir.path().join("helper.sock");
    let stream = OwnedFd::from(UnixListener::bind(&path).unwrap());
    assert_eq!(refused(stream, &path), Some(ListenerError::WrongType));
}

/// The order of the checks: the type is judged before the listening state and
/// the name.
#[test]
fn the_type_is_judged_before_listening_and_the_name() {
    let dir = TempDir::new("order");
    let other = dir.path().join("other.sock");
    let flags = SocketFlags::CLOEXEC;
    let fd = socket_with(AddressFamily::UNIX, SocketType::STREAM, flags, None).unwrap();
    bind(&fd, &SocketAddrUnix::new(&other).unwrap()).unwrap();

    let got = refused(fd, &dir.path().join("helper.sock"));
    assert_eq!(got, Some(ListenerError::WrongType));
}

#[test]
fn a_socket_that_does_not_listen_is_refused() {
    let dir = TempDir::new("nolisten");
    let path = dir.path().join("helper.sock");
    let fd = seqpacket(SocketFlags::empty());
    bind(&fd, &SocketAddrUnix::new(&path).unwrap()).unwrap();
    assert_eq!(refused(fd, &path), Some(ListenerError::NotListening));
}

#[test]
fn another_name_is_refused() {
    let dir = TempDir::new("name");
    let fd = listening_socket(&dir.path().join("other.sock"));
    let got = refused(fd, &dir.path().join("helper.sock"));
    assert_eq!(got, Some(ListenerError::WrongName));
}

#[test]
fn an_abstract_name_is_refused() {
    let dir = TempDir::new("abstract");
    let name = format!("surma-helper-test-abstract-{}", std::process::id()).into_bytes();
    let fd = seqpacket(SocketFlags::empty());
    bind(&fd, &SocketAddrUnix::new_abstract_name(&name).unwrap()).unwrap();
    listen(&fd, 16).unwrap();

    let got = refused(fd, &dir.path().join("helper.sock"));
    assert_eq!(got, Some(ListenerError::WrongName));
}

#[test]
fn a_correct_socket_is_accepted() {
    let dir = TempDir::new("correct");
    let path = dir.path().join("helper.sock");
    let got = Listener::new(listening_socket(&path), &path);
    assert_eq!(got.err(), None);
}

// ---------------------------------------------------------------------------
// Listener::accept
// ---------------------------------------------------------------------------

/// The socket was made blocking: `Listener::new` makes it non-blocking.
#[test]
fn accept_with_nothing_waiting_does_not_block() {
    let rig = Rig::new("idle");
    let (tx, rx) = mpsc::channel();
    let Rig { dir, me, listener } = rig;
    std::thread::spawn(move || {
        let _ = tx.send(describe(&listener.accept(me)));
    });
    let got = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("accept had not returned after 5 s: the socket is still blocking");
    assert_eq!(got, "Nothing");
    drop(dir);
}

#[test]
fn a_peer_with_the_agents_uid_is_the_connection() {
    let rig = Rig::new("peer");
    let mut client = rig.client();
    let mut peer = expect_peer(rig.listener.accept(rig.me));
    assert_eq!(client.send(b"hello"), Ok(()));
    assert_eq!(receive(&mut peer), "hello");
}

#[test]
fn the_accepted_descriptor_is_nonblocking_and_close_on_exec() {
    let rig = Rig::new("flags");
    let _client = rig.client();
    let peer = expect_peer(rig.listener.accept(rig.me));

    let fd = peer.as_fd().as_raw_fd();
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
    let flags = info
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .expect("a flags line");
    let flags = u32::from_str_radix(flags.trim(), 8).unwrap();
    assert_ne!(flags & 0o4000, 0, "O_NONBLOCK, flags {flags:o}");
    assert_ne!(flags & 0o2000000, 0, "O_CLOEXEC, flags {flags:o}");
}

#[test]
fn another_uid_is_refused_and_closed() {
    let rig = Rig::new("uid");
    let mut client = rig.client();
    let got = describe(&rig.listener.accept(rig.me + 1));
    assert_eq!(got, format!("WrongUid({})", rig.me));
    assert_eq!(receive(&mut client), "Closed");
}

#[test]
fn a_peer_that_hung_up_is_not_the_connection() {
    let rig = Rig::new("hup");
    drop(rig.client());
    assert_eq!(describe(&rig.listener.accept(rig.me)), "HungUp");
}

/// The UID is judged before the hang-up.
#[test]
fn the_uid_is_judged_before_the_hang_up() {
    let rig = Rig::new("huporder");
    drop(rig.client());
    let got = describe(&rig.listener.accept(rig.me + 1));
    assert_eq!(got, format!("WrongUid({})", rig.me));
}

#[test]
fn two_clients_are_accepted_in_the_order_they_connected() {
    let rig = Rig::new("two");
    let mut first = rig.client();
    let mut second = rig.client();
    // The second sends first, so that only the order of connecting can put
    // the first one first.
    assert_eq!(second.send(b"second"), Ok(()));
    assert_eq!(first.send(b"first"), Ok(()));

    let mut peer = expect_peer(rig.listener.accept(rig.me));
    assert_eq!(receive(&mut peer), "first");
    let mut peer = expect_peer(rig.listener.accept(rig.me));
    assert_eq!(receive(&mut peer), "second");
}

/// The kernel decides whether accept then fails with EINVAL (22) or finds
/// nothing (D4). It is never a connection.
#[test]
fn a_shut_down_listener_gives_nothing_or_einval() {
    let rig = Rig::new("shutdown");
    shutdown(rig.listener.as_fd(), Shutdown::Both).unwrap();
    let got = describe(&rig.listener.accept(rig.me));
    assert!(got == "Nothing" || got == "Err(22)", "got {got}");
}
