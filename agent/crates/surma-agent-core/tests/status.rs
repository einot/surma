//! `helper_status` (ADR 0005 D6 "Status text" and "Behaviour per call"): every
//! combination of host ID, `protected`, `failsafe_active`, generation and peer.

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

use common::*;
use surma_agent_core::{Notice, Peer, ServiceStatus, helper_status};

/// The table of status texts: the first row that applies.
fn expected(
    host_id: bool,
    protected: bool,
    failsafe_active: bool,
    generation: u64,
    peer: Peer,
) -> (ServiceStatus, &'static str) {
    if !protected && !host_id {
        (
            ServiceStatus::UnprotectedNoHostId,
            "UNPROTECTED, and no usable host-id: every ruleset is refused",
        )
    } else if !protected {
        (
            ServiceStatus::Unprotected,
            "UNPROTECTED, the rules are missing or cannot be confirmed",
        )
    } else if !host_id {
        (
            ServiceStatus::NoHostId,
            "rules in place, but no usable host-id: every ruleset is refused",
        )
    } else if failsafe_active {
        (ServiceStatus::Failsafe, "failsafe active")
    } else if generation == 0 {
        (
            ServiceStatus::NotHeld,
            "rules in place, but no ruleset held: changes are not repaired",
        )
    } else {
        match peer {
            Peer::OtherVersion => (
                ServiceStatus::AgentVersion,
                "protected, surma-agent has another protocol version",
            ),
            Peer::None => (
                ServiceStatus::WaitingForAgent,
                "protected, waiting for surma-agent",
            ),
            Peer::Connected => (
                ServiceStatus::AgentConnected,
                "protected, surma-agent connected",
            ),
        }
    }
}

#[test]
fn every_combination_follows_the_table() {
    let flags = [false, true];
    let peers = [Peer::None, Peer::OtherVersion, Peer::Connected];
    let mut combinations = 0;
    for host_id in flags {
        for protected in flags {
            for failsafe_active in flags {
                for generation in [0, 42] {
                    for peer in peers {
                        let mut input = status(1);
                        input.protected = protected;
                        input.failsafe_active = failsafe_active;
                        input.active_generation = generation;

                        let got = helper_status(host_id, &input, peer);
                        let (want, text) =
                            expected(host_id, protected, failsafe_active, generation, peer);
                        let case = format!(
                            "host_id {host_id} protected {protected} failsafe \
                             {failsafe_active} generation {generation} {peer:?}"
                        );
                        assert_eq!(got, want, "{case}");

                        let datagram = Notice::Status(got).datagram();
                        let want_datagram = format!("STATUS={text}");
                        assert_eq!(&*datagram, want_datagram.as_bytes(), "{case}");
                        if !protected {
                            assert!(datagram.starts_with(b"STATUS=UNPROTECTED"), "{case}");
                        }
                        combinations += 1;
                    }
                }
            }
        }
    }
    assert_eq!(combinations, 48);
}
