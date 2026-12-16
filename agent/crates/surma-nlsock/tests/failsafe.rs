//! Tier 2: the failsafe table and the helper's restart (spec §19 Startup and
//! failsafe, §25 Translation, §42 Startup, Table marker, Changes by other
//! tools, Failsafe batch; §44 nftables tests; ADR 0002 section 9).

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

use common::*;
use surma_ipc::{Backend, TableState};
use surma_nft::{BaseChain, Hook, Policy};

/// One rule per failsafe prefix of `host_config`, without duplicates, IPv4
/// first, by address and then by length (spec §25 Translation).
const FAILSAFE_RULES: [&str; 4] = [
    "ip saddr 10.46.0.0/16 tcp dport 22 counter accept comment \"failsafe-ssh\"",
    "ip saddr 10.46.0.0/24 tcp dport 22 counter accept comment \"failsafe-ssh\"",
    "ip saddr 10.46.99.0/24 tcp dport 22 counter accept comment \"failsafe-ssh\"",
    "ip6 saddr 2001:db8:46:99::/64 tcp dport 22 counter accept comment \"failsafe-ssh\"",
];

fn committed(vector: &str) -> (Live, Rs) {
    let mut backend = backend();
    let rs = Rs::vector(vector);
    assert_eq!(backend.commit(&rs.view()), Ok(()));
    (backend, rs)
}

fn input_base(policy: Policy) -> Option<BaseChain> {
    Some(BaseChain {
        hook: Hook::Input,
        priority: 0,
        policy,
    })
}

/// The table in the kernel is the failsafe table with this marker.
fn assert_failsafe_table(backend: &mut Live, marker: &str) {
    let listing = surma_listing_text();
    assert!(
        listing.contains(&format!("comment \"{marker}\"")),
        "no marker {marker} in\n{listing}"
    );
    assert_eq!(
        chain_lines(&listing, "platform_in"),
        FAILSAFE_RULES,
        "{listing}"
    );

    let observed = read(backend);
    assert!(observed.present);
    assert_eq!(observed.meta_comments, vec![marker.as_bytes().to_vec()]);
    assert!(named_sets(&observed).is_empty(), "no named sets");
    assert_eq!(
        chain_rules(&observed),
        counts(&[
            ("surma_meta", 1),
            ("platform_in", 4),
            ("platform_out", 0),
            ("tenant_in", 0),
            ("tenant_out", 0),
            ("team_in", 0),
            ("team_out", 0),
            ("input", 19),
            ("output", 11),
        ])
    );
    assert_eq!(chain(&observed, "input").base, input_base(Policy::Drop));
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_failsafe_table_is_entered_restored_and_left() {
    let _lock = setup();
    let (mut backend, reference) = committed("reference");
    let marker = marker_text(42, 1, 'e', 1, &vector_digest("reference"));

    assert_eq!(backend.failsafe_enter(), Ok(()));
    assert_failsafe_table(&mut backend, &marker);

    // The read that the batch made due finds the failsafe table equal to its
    // target: no re-apply follows (the batch raised no event).
    service(&mut backend, 10_000, Some(&reference));
    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 0);

    nft_ok(&["delete", "table", "inet", "surma"]);
    service(&mut backend, 12_000, Some(&reference));
    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 1);
    assert_failsafe_table(&mut backend, &marker);
    assert!(backend.table().failsafe_active);

    assert_eq!(backend.failsafe_leave(&reference.view()), Ok(()));
    assert_golden("after FAILSAFE_LEAVE");
    assert!(!backend.table().failsafe_active);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_failsafe_over_an_absent_table_records_generation_zero() {
    let _lock = setup();
    let mut backend = backend();

    assert_eq!(backend.failsafe_enter(), Ok(()));
    assert_eq!(backend.fatal(), None);
    assert_failsafe_table(&mut backend, &marker_text(0, 1, 'e', 1, &[0; 32]));
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_failsafe_enforces_on_an_audit_host_and_leaving_restores_audit() {
    let _lock = setup();
    let (mut backend, audit) = committed("audit_mode");
    let digest = vector_digest("audit_mode");
    assert_eq!(
        chain(&read(&mut backend), "input").base,
        input_base(Policy::Accept)
    );

    assert_eq!(backend.failsafe_enter(), Ok(()));
    assert_failsafe_table(&mut backend, &marker_text(43, 1, 'e', 1, &digest));

    assert_eq!(backend.failsafe_leave(&audit.view()), Ok(()));
    let observed = read(&mut backend);
    assert_eq!(chain(&observed, "input").base, input_base(Policy::Accept));
    assert_eq!(
        observed.meta_comments,
        vec![marker_text(43, 1, 'a', 0, &digest).into_bytes()]
    );
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_restart_during_the_failsafe_reports_it_and_re_applies_nothing() {
    let _lock = setup();
    {
        let (mut first, _reference) = committed("reference");
        assert_eq!(first.failsafe_enter(), Ok(()));
    }

    let mut second = backend();
    let table = second.table();
    assert_eq!(table.state, TableState::Present);
    assert!(table.failsafe_active);

    nft_ok(&["delete", "table", "inet", "surma"]);
    service(&mut second, 10_000, None);

    assert_eq!(second.fatal(), None);
    assert!(!table_exists(), "nothing is restored without a target");
    assert!(!read(&mut second).present);
    let status = second.status();
    assert_eq!(status.restore_count, 0);
    assert!(status.drift_detected);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn an_unreadable_marker_is_schema_outdated_with_generation_zero() {
    let _lock = setup();
    nft_ok(&["add", "table", "inet", "surma"]);
    nft_ok(&["add", "chain", "inet", "surma", "surma_meta"]);
    nft_ok(&[
        "add",
        "rule",
        "inet",
        "surma",
        "surma_meta",
        "counter",
        "comment",
        "\"garbage\"",
    ]);

    let mut backend = backend();
    let table = backend.table();
    assert_eq!(table.state, TableState::SchemaOutdated);
    assert_eq!(table.generation, 0);
    assert!(!backend.ready());

    assert_eq!(backend.failsafe_enter(), Ok(()));
    assert_failsafe_table(&mut backend, &marker_text(0, 1, 'e', 1, &[0; 32]));
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_restarted_helper_is_ready_reloads_and_then_restores() {
    let _lock = setup();
    drop(committed("reference"));

    let mut second = backend();
    assert!(second.ready());
    let table = second.table();
    assert_eq!(table.state, TableState::Present);
    assert_eq!(table.generation, 42);
    assert_eq!(table.digest, vector_digest("reference"));

    let reference = Rs::vector("reference");
    assert_eq!(second.commit(&reference.view()), Ok(()));
    // Runs the read that the commit made due, so that the deletion's event is
    // what makes the next pass read.
    service(&mut second, 8_000, Some(&reference));
    assert_eq!(second.status().restore_count, 0);

    nft_ok(&["delete", "table", "inet", "surma"]);
    service(&mut second, 10_000, Some(&reference));

    assert_eq!(second.fatal(), None);
    assert_eq!(second.status().restore_count, 1);
    assert_golden("after the re-apply of the reloaded ruleset");
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_failsafe_entered_after_a_restart_is_restored_with_the_old_markers_generation() {
    let _lock = setup();
    {
        let (mut first, _reference) = committed("reference");
        assert_eq!(first.failsafe_enter(), Ok(()));
    }

    let mut second = backend();
    assert_eq!(second.failsafe_enter(), Ok(()));
    let marker = marker_text(42, 1, 'e', 1, &vector_digest("reference"));
    assert_failsafe_table(&mut second, &marker);

    // The read that the batch made due causes no re-apply (the batch raised no
    // event).
    service(&mut second, 8_000, None);
    assert_eq!(second.fatal(), None);
    assert_eq!(second.status().restore_count, 0);

    nft_ok(&["delete", "table", "inet", "surma"]);
    service(&mut second, 10_000, None);

    assert_eq!(second.fatal(), None);
    assert_eq!(second.status().restore_count, 1);
    assert_failsafe_table(&mut second, &marker);
    assert!(second.table().failsafe_active);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_failsafe_over_a_schema_outdated_table_keeps_its_generation_and_digest() {
    let _lock = setup();
    let old_marker = marker_text(7, 2, 'e', 0, &[0x5a; 32]);
    nft_ok(&["add", "table", "inet", "surma"]);
    nft_ok(&["add", "chain", "inet", "surma", "surma_meta"]);
    nft_ok(&[
        "add",
        "rule",
        "inet",
        "surma",
        "surma_meta",
        "counter",
        "comment",
        &format!("\"{old_marker}\""),
    ]);

    let mut backend = backend();
    let table = backend.table();
    assert_eq!(table.state, TableState::SchemaOutdated);
    assert_eq!(table.generation, 7);
    assert_eq!(table.digest, [0x5a; 32]);
    assert!(!backend.ready());

    assert_eq!(backend.failsafe_enter(), Ok(()));
    assert_eq!(backend.fatal(), None);
    assert_failsafe_table(&mut backend, &marker_text(7, 1, 'e', 1, &[0x5a; 32]));
}
