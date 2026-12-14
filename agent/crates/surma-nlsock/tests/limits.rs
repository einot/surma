//! Tier 2: the worst-case batch at the default limits and the largest host
//! (spec §25 The batch, §27, §40, §44 "worst-case batch at the configured
//! limits"; ADR 0002 R6, N1, N4, N6).
//!
//! This test needs a netlink send buffer of about 53.4 MB. The harness gives
//! the test user `CAP_NET_ADMIN` in the initial user namespace (ADR 0002 N1,
//! option b), so the forced send buffer works; without it
//! `NetlinkSocket::command` fails with `ENOBUFS` (105).
//!
//! The test must be skipped by name until ADR 0002 T3 is decided, because it
//! exhausts the host's memory (ADR 0002 T2).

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

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_worst_case_batch_is_accepted_by_the_kernel() {
    let _lock = setup();
    let host = largest_host();
    let bound = max_batch_len(DEFAULT_LIMITS, &host);
    let command = NetlinkSocket::command(bound).unwrap_or_else(|errno| {
        panic!("command socket for {bound} bytes: errno {errno} (see the file comment)")
    });
    let kernel = NetlinkKernel::new(command, events_socket(), DEFAULT_LIMITS, &host);
    let mut backend = NftBackend::new(host, DEFAULT_LIMITS, kernel)
        .unwrap_or_else(|e| panic!("NftBackend::new failed: {e:?}"));

    let heavy = Rs::from_bytes(&heavy_ruleset(1024, 64, 4096));
    let start = Instant::now();
    let result = backend.commit(&heavy.view());
    eprintln!(
        "commit of the worst-case batch (bound {bound} bytes) took {:?}",
        start.elapsed()
    );
    assert_eq!(result, Ok(()));
    assert_eq!(backend.fatal(), None);

    let observed = read(&mut backend);
    assert!(observed.present);
    assert!(!observed.inconsistent);
    let sets = named_sets(&observed);
    assert_eq!(sets.len(), 1024);
    assert!(sets.values().all(|&intervals| intervals == 64));
    // 4096 LOG_DROP records, two rules each.
    assert_eq!(chain(&observed, "platform_in").rules, 8192);

    assert_eq!(backend.failsafe_enter(), Ok(()));
    assert_eq!(backend.fatal(), None);
    assert_eq!(chain(&read(&mut backend), "platform_in").rules, 64);

    flush_ruleset();
}
