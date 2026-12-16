//! Whether a failsafe policy is configured is read from `Host` (spec §9 Helper
//! inputs; ADR 0002 revision R1).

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
use surma_nft::Host;

#[test]
fn a_host_has_a_failsafe_exactly_when_one_was_configured() {
    for (failsafe, want) in [
        (None, false),
        (Some(Vec::new()), true),
        (Some(failsafe_unsorted()), true),
    ] {
        let mut config = host_config();
        config.failsafe_ssh_from = failsafe.clone();
        let host = Host::new(config).unwrap();
        assert_eq!(host.has_failsafe(), want, "{failsafe:?}");
    }
}
