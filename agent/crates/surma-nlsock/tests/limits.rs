//! Tier 2: the worst-case batch at the default limits and the largest host
//! (spec §25 The batch, §27, §40, §44 "worst-case batch at the limits of §20";
//! ADR 0002 R6, N1, N4, N6, U1-U3, U5).
//!
//! These tests need a netlink send buffer of about 14.6 MB. The harness gives
//! the test user `CAP_NET_ADMIN` in the initial user namespace (ADR 0002 N1,
//! option b), so the forced send buffer works; without it
//! `NetlinkSocket::command` fails with `ENOBUFS` (105).
//!
//! The tests must be skipped until options A, B and C of T3 are implemented
//! (`docs/development.md`): every test here that uses a ruleset at the limits
//! has `worst_case` in its name, which is what the documented skip filters on.
//! They print the time of each step with `eprintln!` and assert no time: the
//! measurement of spec §40 is read from the output.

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

use std::time::Instant;

use common::*;
use surma_ipc::Backend;
use surma_ipc::ruleset::DEFAULT_LIMITS;
use surma_nft::{Host, HostConfig, NetlinkKernel, NftBackend, max_batch_len};
use surma_nlsock::NetlinkSocket;

/// 8 IPv4 and 8 IPv6 controller addresses, two ports and 64 distinct failsafe
/// prefixes: the most a host may configure (spec §25 Translation).
fn largest_host() -> Host {
    let mut addresses = Vec::new();
    for i in 1..=8u8 {
        addresses.push(v4([10, 46, 10, i]));
        addresses.push(v6(a6([
            0x2001,
            0x0db8,
            0x0046,
            0x0010,
            0,
            0,
            0,
            u16::from(i),
        ])));
    }
    let mut prefixes = Vec::new();
    for i in 0..32u8 {
        prefixes.push(prefix4([10, 47, i, 0], 24));
        prefixes.push(prefix6(
            a6([0x2001, 0x0db8, 0x0100 + u16::from(i), 0, 0, 0, 0, 0]),
            48,
        ));
    }
    Host::new(HostConfig {
        controller_addresses: addresses,
        stream_port: 9443,
        enrollment_port: 9444,
        agent_uid: AGENT_UID,
        failsafe_ssh_from: Some(prefixes),
    })
    .expect("the largest host is accepted")
}

/// A backend at the default limits on the largest host, over its own two
/// sockets, and the size of its largest batch.
fn worst_case_backend() -> (Live, usize) {
    let host = largest_host();
    let bound = max_batch_len(DEFAULT_LIMITS, &host);
    let command = NetlinkSocket::command(bound).unwrap_or_else(|errno| {
        panic!("command socket for {bound} bytes: errno {errno} (see the file comment)")
    });
    let kernel = NetlinkKernel::new(command, events_socket(), DEFAULT_LIMITS, &host);
    let backend = NftBackend::new(host, DEFAULT_LIMITS, kernel)
        .unwrap_or_else(|e| panic!("NftBackend::new failed: {e:?}"));
    (backend, bound)
}

/// The sets of the table `heavy_ruleset(1024, 16, 4096)` makes: 1024 sets of
/// 16 intervals, which are the sets not named `ICMP_<n>`, and 2048 shared ICMP
/// sets of 2 types each, `ICMP_1` to `ICMP_2048`.
fn assert_worst_case_table(backend: &mut Live) {
    let observed = read(backend);
    assert!(observed.present);
    assert!(!observed.inconsistent);
    let sets = named_sets(&observed);
    assert_eq!(sets.len(), 1024 + 2048);
    let (icmp, own): (Vec<_>, Vec<_>) =
        sets.iter().partition(|(name, _)| name.starts_with("ICMP_"));
    assert_eq!(own.len(), 1024);
    assert!(own.iter().all(|(_, intervals)| **intervals == 16));
    assert_eq!(icmp.len(), 2048);
    for n in 1..=2048 {
        assert_eq!(
            sets.get(&format!("ICMP_{n}")),
            Some(&2),
            "the shared set ICMP_{n}"
        );
    }
    assert_eq!(anonymous_sets(&observed), 4);
    // 4096 LOG_DROP records, two rules each.
    assert_eq!(chain(&observed, "platform_in").rules, 8192);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_worst_case_batch_is_accepted_by_the_kernel() {
    let _lock = setup();
    let (mut backend, bound) = worst_case_backend();

    let heavy = Rs::from_bytes(&heavy_ruleset(1024, 16, 4096));
    let start = Instant::now();
    let result = backend.commit(&heavy.view());
    eprintln!(
        "commit of the worst-case batch (bound {bound} bytes) took {:?}",
        start.elapsed()
    );
    assert_eq!(result, Ok(()));
    assert_eq!(backend.fatal(), None);

    assert_worst_case_table(&mut backend);

    assert_eq!(backend.failsafe_enter(), Ok(()));
    assert_eq!(backend.fatal(), None);
    assert_eq!(chain(&read(&mut backend), "platform_in").rules, 64);

    flush_ruleset();
}

/// Called by tests that hold the lock of `setup`. Commits a ruleset at the
/// limits, then another one at the limits with a higher generation over it, and
/// runs the self-heal pass that reads the table after them. Prints the time of
/// each step. With `listener`, a second event
/// socket is open for the whole test and never read, so that the kernel builds
/// a notification for every object of every batch (spec §40; ADR 0002 U5).
fn worst_case_replacement(listener: bool) {
    let _listener = listener.then(events_socket);
    let label = if listener {
        "with a listener"
    } else {
        "without a listener"
    };
    let (mut backend, bound) = worst_case_backend();

    let first = Rs::from_bytes(&heavy_ruleset_at(7, 1024, 16, 4096));
    let start = Instant::now();
    let result = backend.commit(&first.view());
    eprintln!(
        "worst-case replacement {label}: first commit (bound {bound} bytes) took {:?}",
        start.elapsed()
    );
    assert_eq!(result, Ok(()));
    assert_eq!(backend.fatal(), None);

    let second = Rs::from_bytes(&heavy_ruleset_at(8, 1024, 16, 4096));
    let start = Instant::now();
    let result = backend.commit(&second.view());
    eprintln!(
        "worst-case replacement {label}: second commit took {:?}",
        start.elapsed()
    );
    assert_eq!(result, Ok(()));
    assert_eq!(backend.fatal(), None);

    let start = Instant::now();
    service(&mut backend, 10_000, Some(&second));
    eprintln!(
        "worst-case replacement {label}: the pass with the read took {:?}",
        start.elapsed()
    );

    assert_eq!(backend.fatal(), None);
    let status = backend.status();
    assert!(!status.drift_detected);
    assert_eq!(status.restore_count, 0);
    assert!(status.protected);
    assert_eq!(backend.next_deadline(), None);
    let table = backend.table();
    assert_eq!(table.generation, 8);
    assert_worst_case_table(&mut backend);

    flush_ruleset();
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_worst_case_replacement_is_accepted_by_the_kernel() {
    let _lock = setup();
    worst_case_replacement(false);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_worst_case_replacement_is_accepted_with_another_listener_open() {
    let _lock = setup();
    worst_case_replacement(true);
}
