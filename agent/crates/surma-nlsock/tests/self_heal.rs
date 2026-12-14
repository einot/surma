//! Tier 2: restoring the table after another tool changes it (spec §42 Changes
//! by other tools, Milestone 1a comparison; §25 Reading the table, names; §44
//! nftables tests; ADR 0002 sections 8 and 9, R2, R7).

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

use std::fmt::Write as _;

use common::*;
use surma_ipc::{ApplyError, Backend};
use surma_nft::{Millis, Socket};

/// ENOBUFS: the event socket overflowed (spec §42).
const ENOBUFS: u16 = 105;

/// `reference` committed, and a self-heal pass over the commit. The commit's
/// batch raised no event, but it made a read due (spec §42 Read after a batch),
/// and this pass runs it. A later pass has nothing due, so only an event of the
/// change under test can make it read the table.
fn committed_reference() -> (Live, Rs) {
    let mut backend = backend();
    let reference = Rs::vector("reference");
    assert_eq!(backend.commit(&reference.view()), Ok(()));
    service(&mut backend, 8_000, Some(&reference));
    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 0);
    (backend, reference)
}

/// The table is back after exactly one re-apply, and the read that the
/// re-apply's batch made due finds the table equal to the target, so it causes
/// no other (the re-apply raised no event).
fn assert_restored_once(backend: &mut Live, reference: &Rs) {
    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 1);
    assert_golden("after the re-apply");
    assert!(!backend.status().drift_detected);

    service(backend, 12_000, Some(reference));
    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 1);
    assert!(!backend.status().drift_detected);
    assert_golden("after the read that follows the re-apply");
}

/// Commits `reference`, runs one `nft` change and one self-heal pass.
fn heals(change: &[&str]) -> Live {
    let (mut backend, reference) = committed_reference();
    let before = ruleset_listing();
    nft_ok(change);
    assert_ne!(ruleset_listing(), before, "the change took effect");

    service(&mut backend, 10_000, Some(&reference));
    assert_restored_once(&mut backend, &reference);
    backend
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_deleted_table_is_restored() {
    let _lock = setup();
    heals(&["delete", "table", "inet", "surma"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_flushed_ruleset_is_restored() {
    let _lock = setup();
    heals(&["flush", "ruleset"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn an_added_rule_is_removed_again() {
    let _lock = setup();
    heals(&["add", "rule", "inet", "surma", "team_in", "accept"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_dormant_table_is_woken_and_the_host_is_protected_again() {
    let _lock = setup();
    let mut backend = heals(&["add", "table", "inet", "surma", "{ flags dormant; }"]);
    assert!(backend.status().protected);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_changed_base_chain_policy_is_restored() {
    let _lock = setup();
    heals(&["chain", "inet", "surma", "input", "{ policy accept; }"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_removed_marker_is_restored() {
    let _lock = setup();
    heals(&["flush", "chain", "inet", "surma", "surma_meta"]);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_change_lost_in_an_event_overflow_is_found_by_a_full_read() {
    let _lock = setup();
    let (mut backend, reference) = committed_reference();
    // A second socket like the backend's, to show that this much traffic does
    // overflow one.
    let mut observer = events_socket();

    let mut script = String::from("table ip bulk {\n");
    for i in 0..5_000 {
        writeln!(script, "\tchain c{i:04} {{ }}").unwrap();
    }
    script.push_str("}\n");
    let path =
        std::env::temp_dir().join(format!("surma-nlsock-overflow-{}.nft", std::process::id()));
    std::fs::write(&path, script).expect("write the nft script");
    let loaded = nft(&["-f", path.to_str().expect("a UTF-8 temp path")]);
    std::fs::remove_file(&path).expect("remove the nft script");
    assert!(
        loaded.status.success(),
        "{}",
        String::from_utf8_lossy(&loaded.stderr)
    );

    let mut buf = vec![0u8; BUF];
    assert_eq!(
        observer.recv(&mut buf, false),
        Err(ENOBUFS),
        "precondition: the event socket overflowed"
    );

    // The deletion's event is raised while the backend's socket is still full.
    nft_ok(&["delete", "table", "inet", "surma"]);
    service(&mut backend, 10_000, Some(&reference));
    assert_restored_once(&mut backend, &reference);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn only_base_chains_on_surmas_hooks_are_counted_as_foreign() {
    let _lock = setup();
    let (mut backend, reference) = committed_reference();
    assert_eq!(backend.status().foreign_base_chains, 0);

    nft_ok(&["add", "table", "ip", "f"]);
    nft_ok(&[
        "add",
        "chain",
        "ip",
        "f",
        "c_in",
        "{ type filter hook input priority 0; }",
    ]);
    nft_ok(&[
        "add",
        "chain",
        "ip",
        "f",
        "c_fwd",
        "{ type filter hook forward priority 0; }",
    ]);
    nft_ok(&["add", "chain", "ip", "f", "c_plain"]);

    service(&mut backend, 10_000, Some(&reference));

    assert_eq!(backend.fatal(), None);
    let status = backend.status();
    assert_eq!(status.foreign_base_chains, 1);
    // Another table's chains are no difference in Surma's.
    assert_eq!(status.restore_count, 0);
    assert!(!status.drift_detected);
    assert_golden("beside the foreign table");
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_set_whose_name_is_not_utf8_is_a_difference_and_is_removed() {
    let _lock = setup();
    let (mut backend, reference) = committed_reference();

    // `nft` cannot be given such a name, so the batch is written by hand:
    // NEWSET of table surma, name ff, key ipv4_addr (7) of 4 bytes, set ID 1.
    let begin = nlmsg(BATCH_BEGIN, NLM_F_REQUEST, 1, 0, &[0, 0, 0, 10]);
    let mut payload = vec![INET, 0, 0, 0];
    payload.extend_from_slice(&str_attr(1, "surma"));
    payload.extend_from_slice(&attr(2, &[0xff, 0]));
    payload.extend_from_slice(&attr(4, &7u32.to_be_bytes()));
    payload.extend_from_slice(&attr(5, &4u32.to_be_bytes()));
    payload.extend_from_slice(&attr(10, &1u32.to_be_bytes()));
    let new_set = nlmsg(
        nft_type(NEWSET),
        NLM_F_REQUEST | NLM_F_CREATE,
        2,
        0,
        &payload,
    );
    let end = nlmsg(BATCH_END, NLM_F_REQUEST, 3, 0, &[0, 0, 0, 10]);
    Foreign::open().send(&[begin, new_set, end].concat(), 0, 0);

    let observed = read(&mut backend);
    assert!(
        observed
            .sets
            .iter()
            .any(|s| !s.anonymous && s.name == "\u{FFFD}"),
        "precondition: the kernel holds the set: {:?}",
        observed.sets
    );

    service(&mut backend, 10_000, Some(&reference));

    assert_restored_once(&mut backend, &reference);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_commit_the_kernel_refuses_changes_neither_the_table_nor_the_target() {
    let _lock = setup();
    let (mut backend, armed) = breaking_backend();
    let reference = Rs::vector("reference");
    assert_eq!(backend.commit(&reference.view()), Ok(()));
    service(&mut backend, 8_000, Some(&reference));
    assert_eq!(backend.status().restore_count, 0);
    assert_golden("after the commit");

    // The kernel refuses the renamed expression with ENOENT and aborts the batch.
    // Disarmed again, so that a wrong re-apply would succeed and be seen.
    armed.set(true);
    let minimal = Rs::vector("minimal");
    assert_eq!(
        backend.commit(&minimal.view()),
        Err(ApplyError { errno: 2 })
    );
    armed.set(false);
    assert_eq!(backend.fatal(), None);
    assert_golden("after the refused commit");

    // A refused batch raises no event, but it makes a read due like an accepted
    // one (spec §42 Read after a batch), so the next pass reads a table that is
    // equal to the target without any change of it.
    assert_eq!(backend.next_deadline(), Some(Millis(0)));
    let generation = generation_now();

    service(&mut backend, 10_000, Some(&reference));

    assert_eq!(backend.fatal(), None);
    let status = backend.status();
    assert_eq!(status.restore_count, 0);
    assert!(!status.drift_detected);
    assert!(status.protected);
    assert_eq!(backend.next_deadline(), None);
    assert_eq!(generation_now(), generation, "no batch was sent");
    assert_golden("after the pass");
    let table = backend.table();
    assert_eq!(table.generation, 42);
    assert_eq!(table.digest, vector_digest("reference"));
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_refused_re_apply_keeps_the_target_until_the_table_is_free_again() {
    let _lock = setup();
    let (mut backend, reference) = committed_reference();
    let owner = own_table(true);
    assert_eq!(read(&mut backend).table_flags, 2);

    service(&mut backend, 10_000, Some(&reference));

    assert_eq!(backend.fatal(), None);
    let status = backend.status();
    assert_eq!(status.restore_count, 0);
    assert!(status.drift_detected);
    assert!(!status.protected);
    assert!(backend.next_deadline().is_some());

    let minimal = Rs::vector("minimal");
    assert_eq!(
        backend.commit(&minimal.view()),
        Err(ApplyError { errno: 1 })
    );
    assert_eq!(backend.fatal(), None);

    drop(owner);
    assert!(!table_exists());

    service(&mut backend, 20_000, Some(&reference));

    assert_eq!(backend.fatal(), None);
    let status = backend.status();
    assert_eq!(status.restore_count, 1);
    assert!(status.protected);
    assert_golden("after the re-apply of the target");
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_helpers_own_batches_raise_no_event_for_it_and_a_foreign_change_does() {
    let _lock = setup();
    let (mut backend, received) = counting_backend();
    let reference = Rs::vector("reference");
    assert_eq!(backend.commit(&reference.view()), Ok(()));
    assert_eq!(backend.fatal(), None);

    service(&mut backend, 10_000, Some(&reference));

    assert_eq!(received.get(), 0, "after the commit and one pass");
    assert_eq!(backend.status().restore_count, 0);

    assert_eq!(backend.failsafe_enter(), Ok(()));
    assert_eq!(backend.fatal(), None);
    service(&mut backend, 12_000, Some(&reference));

    assert_eq!(received.get(), 0, "after FAILSAFE_ENTER and one pass");
    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 0);

    // The same socket does receive what another process does: it is in the
    // group again after each batch.
    nft_ok(&["add", "table", "ip", "foreign"]);
    service(&mut backend, 14_000, Some(&reference));

    assert!(received.get() >= 1, "a foreign change is counted");
    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 0);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_change_in_the_window_of_an_accepted_commit_is_found_by_the_read_after_it() {
    let _lock = setup();
    let (mut backend, _breaking, interfering) = window_backend();
    let reference = Rs::vector("reference");

    // The kernel accepts the batch, and the table is deleted before the helper
    // has read the replies, while its event socket is outside the group.
    interfering.set(true);
    assert_eq!(backend.commit(&reference.view()), Ok(()));
    assert!(!interfering.get(), "the table was deleted in the window");
    assert_eq!(backend.fatal(), None);
    assert!(!table_exists(), "precondition: the change took effect");
    assert!(
        backend.status().protected,
        "the batch's outcome, until the read"
    );
    assert_eq!(backend.next_deadline(), Some(Millis(0)));

    service(&mut backend, 10_000, Some(&reference));

    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 1);
    assert!(backend.status().protected);
    assert!(!backend.status().drift_detected);
    assert_golden("after the re-apply");

    service(&mut backend, 12_000, Some(&reference));
    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 1);
    assert!(!backend.status().drift_detected);
    assert_golden("after the read that follows the re-apply");
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_change_in_the_window_of_a_refused_commit_is_found_by_the_read_after_it() {
    let _lock = setup();
    let (mut backend, breaking, interfering) = window_backend();
    let reference = Rs::vector("reference");
    assert_eq!(backend.commit(&reference.view()), Ok(()));
    service(&mut backend, 8_000, Some(&reference));
    assert_eq!(backend.status().restore_count, 0);
    assert_golden("after the commit");

    // The kernel refuses the batch and keeps the committed table; the table is
    // then deleted before the helper has read the replies.
    breaking.set(true);
    interfering.set(true);
    let minimal = Rs::vector("minimal");
    assert_eq!(
        backend.commit(&minimal.view()),
        Err(ApplyError { errno: 2 })
    );
    breaking.set(false);
    assert!(!interfering.get(), "the table was deleted in the window");
    assert_eq!(backend.fatal(), None);
    assert!(!table_exists(), "precondition: the change took effect");
    assert_eq!(backend.next_deadline(), Some(Millis(0)));

    // The target is still `reference`: the refused batch did not change it.
    service(&mut backend, 10_000, Some(&reference));

    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 1);
    assert!(backend.status().protected);
    assert!(!backend.status().drift_detected);
    assert_golden("after the re-apply of the target");
    let table = backend.table();
    assert_eq!(table.generation, 42);
    assert_eq!(table.digest, vector_digest("reference"));

    service(&mut backend, 12_000, Some(&reference));
    assert_eq!(backend.fatal(), None);
    assert_eq!(backend.status().restore_count, 1);
    assert!(!backend.status().drift_detected);
    assert_golden("after the read that follows the re-apply");
}
