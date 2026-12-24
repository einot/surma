//! `Notifier` over a real `AF_UNIX` datagram socket (ADR 0004 D8, D15 Tier 2;
//! ADR 0005 "Behaviour per call"): one datagram per notice, `READY=1`,
//! `WATCHDOG=1`, `EXTEND_TIMEOUT_USEC=` and the longest `STATUS=`, by path and
//! by abstract name.
//!
//! Run with `cargo test -p surma-agent -- --include-ignored`.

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

use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::TempDir;
use rustix::fd::OwnedFd;
use rustix::net::{AddressFamily, RecvFlags, SocketAddrUnix, SocketType, bind, recv, socket};
use surma_agent::Notifier;
use surma_agent_core::{Notice, NotifyTarget, ServiceStatus};
use surma_nft::Millis;

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn receiver(address: &SocketAddrUnix) -> OwnedFd {
    let fd = socket(AddressFamily::UNIX, SocketType::DGRAM, None).unwrap();
    bind(&fd, address).unwrap();
    fd
}

/// The one datagram queued on the receiver. A local datagram is queued when
/// `send` returns, so nothing needs to wait.
fn datagram(fd: &OwnedFd) -> Vec<u8> {
    let mut buf = [0u8; 128];
    let (len, full) = recv(fd, &mut buf, RecvFlags::DONTWAIT).unwrap();
    assert_eq!(len, full, "the datagram was truncated");
    buf[..len].to_vec()
}

fn send_both(target: &NotifyTarget, fd: &OwnedFd) {
    let mut notifier = Notifier::connect(target).unwrap().expect("a notifier");
    assert_eq!(notifier.send(Notice::Ready), Ok(()));
    assert_eq!(datagram(fd), b"READY=1");
    assert_eq!(notifier.send(Notice::Watchdog), Ok(()));
    assert_eq!(datagram(fd), b"WATCHDOG=1");
    let extend = Notice::ExtendStart(Millis(75_000));
    assert_eq!(notifier.send(extend), Ok(()));
    assert_eq!(datagram(fd), b"EXTEND_TIMEOUT_USEC=75000000");
    let longest = Notice::Status(ServiceStatus::NoHostId);
    assert_eq!(notifier.send(longest), Ok(()));
    assert_eq!(
        datagram(fd),
        b"STATUS=rules in place, but no usable host-id: every ruleset is refused"
    );
}

#[test]
#[ignore = "Tier 2: Linux"]
fn notify_by_path() {
    let dir = TempDir::new("notify");
    let path = dir.path().join("notify.sock");
    let bytes = path.as_os_str().as_bytes();
    let fd = receiver(&SocketAddrUnix::new(bytes).unwrap());

    let target = NotifyTarget::Path(bytes.to_vec());
    send_both(&target, &fd);
}

#[test]
#[ignore = "Tier 2: Linux"]
fn notify_by_abstract_name() {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let name = format!("surma-agent-test-{}-{n}", std::process::id()).into_bytes();
    let fd = receiver(&SocketAddrUnix::new_abstract_name(&name).unwrap());

    // The name is given without the "@" of the variable (ADR 0004 D8).
    send_both(&NotifyTarget::Abstract(name), &fd);
}

#[test]
#[ignore = "Tier 2: Linux"]
fn notify_none() {
    let got = Notifier::connect(&NotifyTarget::None);
    assert!(matches!(got, Ok(None)), "NotifyTarget::None gives Ok(None)");
}

#[test]
#[ignore = "Tier 2: Linux"]
fn notify_missing_path() {
    let dir = TempDir::new("notify-missing");
    let path = dir.path().join("nobody-listens.sock");

    let target = NotifyTarget::Path(path.as_os_str().as_bytes().to_vec());
    let got = Notifier::connect(&target);
    assert_eq!(got.err(), Some(2), "ENOENT");
}
