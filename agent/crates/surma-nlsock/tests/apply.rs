//! Tier 2: applying rulesets through the real kernel (spec §25 Translation, The
//! batch, Outcome of a batch, Reading the table, Kernel features; §44 nftables
//! tests; ARCHITECTURE.md §13.1; ADR 0002 sections 7 and 10, N6, assumptions
//! 47 and 48).
//!
//! Left for Tier 3 (packet paths): the packet-level checks of the interval
//! boundary addresses used below (`nft get element` asks the kernel's set, not
//! the packet path's `lookup`), and "every packet above a LOG_DROP rule's log
//! rate is dropped".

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
use surma_ipc::{ApplyError, Backend, TableState};
use surma_nft::{
    AckCollector, ApplyFailure, BaseChain, Batch, Hook, Kernel, Millis, NftBackend, Plan, Policy,
    Recv, Socket, encode_batch,
};

/// Rules per chain for vector `reference` on this host: spec §25 and
/// ARCHITECTURE.md §13.1. `input` is rules 1, 2, six of rule 3 (three
/// addresses, two ports) and rules 4 to 14; `output` is rule 1, six of rule 2
/// and rules 3 to 6; `team_in` holds two rules for its one LOG_DROP record.
const REFERENCE_RULES: [(&str, u32); 9] = [
    ("surma_meta", 1),
    ("platform_in", 4),
    ("platform_out", 1),
    ("tenant_in", 2),
    ("tenant_out", 0),
    ("team_in", 5),
    ("team_out", 1),
    ("input", 19),
    ("output", 11),
];

/// Vector `minimal`: one PLATFORM IN record.
const MINIMAL_RULES: [(&str, u32); 9] = [
    ("surma_meta", 1),
    ("platform_in", 1),
    ("platform_out", 0),
    ("tenant_in", 0),
    ("tenant_out", 0),
    ("team_in", 0),
    ("team_out", 0),
    ("input", 19),
    ("output", 11),
];

fn marker_bytes(generation: u64, mode: char, vector: &str) -> Vec<Vec<u8>> {
    vec![marker_text(generation, 1, mode, 0, &vector_digest(vector)).into_bytes()]
}

fn base(hook: Hook, policy: Policy) -> Option<BaseChain> {
    Some(BaseChain {
        hook,
        priority: 0,
        policy,
    })
}

fn commit<K: Kernel>(backend: &mut NftBackend<K>, rs: &Rs) {
    assert_eq!(backend.commit(&rs.view()), Ok(()));
    assert_eq!(backend.fatal(), None);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_reference_ruleset_lists_as_the_golden_listing() {
    let _lock = setup();
    let mut backend = backend();
    commit(&mut backend, &Rs::vector("reference"));
    assert_golden("after the commit of reference");
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_table_read_back_has_the_shape_of_the_reference_ruleset() {
    let _lock = setup();
    let mut backend = backend();
    commit(&mut backend, &Rs::vector("reference"));

    let observed = read(&mut backend);
    assert!(observed.present);
    assert_eq!(observed.table_flags, 0);
    assert!(!observed.inconsistent);
    assert_eq!(chain_rules(&observed), counts(&REFERENCE_RULES));
    for c in &observed.chains {
        let expected = match c.name.as_str() {
            "input" => base(Hook::Input, Policy::Drop),
            "output" => base(Hook::Output, Policy::Accept),
            _ => None,
        };
        assert_eq!(c.base, expected, "chain {}", c.name);
    }
    assert_eq!(
        named_sets(&observed),
        counts(&[
            ("p_mgmt_hosts_v4", 1),
            ("p_mgmt_hosts_v6", 1),
            ("p_zabbix_servers_v4", 1),
            ("t_rc_nfs_servers_v4", 1),
            ("m_load_balancers_v4", 1),
        ])
    );
    assert_eq!(anonymous_sets(&observed), 4);
    assert_eq!(observed.meta_comments, marker_bytes(42, 'e', "reference"));
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_batch_the_kernel_refuses_changes_nothing() {
    let _lock = setup();
    let mut backend = backend();
    let reference = Rs::vector("reference");
    commit(&mut backend, &reference);
    let generation = generation_now();

    let host = host();
    let mut plan = Plan::new(SMALL, &host);
    plan.build_ruleset(&host, &reference.view());
    let batch = Batch {
        plan: &plan,
        sets: &reference.sets,
        elements: &reference.elements,
    };
    let mut bytes = Vec::new();
    assert_eq!(encode_batch(&batch, 1, &mut bytes), Ok(()));
    let name = b"counter\0";
    let at = bytes
        .windows(name.len())
        .position(|w| w == name)
        .expect("a counter expression");
    bytes[at..at + name.len()].copy_from_slice(b"counteX\0");

    let mut command = command_socket(SMALL, &host);
    assert_eq!(command.send(&bytes), Ok(()));
    let mut collector = AckCollector::new(1, last_rule_seq(&bytes));
    let mut buf = vec![0u8; BUF];
    loop {
        match command.recv(&mut buf, false) {
            Ok(Recv::Data { len, truncated }) => {
                assert!(!truncated);
                collector.feed(&buf[..len]);
            }
            Ok(Recv::WouldBlock) => break,
            Err(errno) => {
                collector.feed_errno(errno);
                break;
            }
        }
    }

    match collector.finish() {
        Err(ApplyFailure::Refused { errno }) => {
            eprintln!("the kernel refused the unknown expression with errno {errno}");
            assert_ne!(errno, 0);
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_golden("after the refused batch");
    assert_eq!(generation_now(), generation);
}

/// Runs `NftBackend::new` over whatever is in the kernel and checks that the
/// startup probe changed nothing and raised no event.
fn assert_startup_changes_nothing(context: &str) {
    let mut observer = events_socket();
    let generation = generation_now();
    let listing = ruleset_listing();

    let started = backend();

    assert_eq!(started.fatal(), None, "{context}");
    assert_eq!(generation_now(), generation, "{context}: generation");
    assert_eq!(
        String::from_utf8_lossy(&ruleset_listing()),
        String::from_utf8_lossy(&listing),
        "{context}: ruleset"
    );
    let mut buf = vec![0u8; BUF];
    assert_eq!(
        observer.recv(&mut buf, false),
        Ok(Recv::WouldBlock),
        "{context}: an event was raised"
    );
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_startup_probe_passes_and_changes_nothing_on_an_empty_ruleset() {
    let _lock = setup();
    assert_startup_changes_nothing("empty ruleset");
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_startup_probe_passes_and_changes_nothing_over_surmas_table() {
    let _lock = setup();
    {
        let mut first = backend();
        commit(&mut first, &Rs::vector("reference"));
    }
    assert_startup_changes_nothing("reference committed");
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn the_startup_probe_passes_and_changes_nothing_beside_a_foreign_table() {
    let _lock = setup();
    nft_ok(&["add", "table", "ip", "other"]);
    nft_ok(&["add", "chain", "ip", "other", "c_plain"]);
    assert_startup_changes_nothing("foreign table");
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_commit_makes_a_read_due_at_once_and_the_read_finds_no_drift_and_no_re_apply() {
    let _lock = setup();
    let mut backend = backend();
    let reference = Rs::vector("reference");
    commit(&mut backend, &reference);
    let generation = generation_now();

    // The helper's own batch raised no event, so the read is due because of the
    // batch (spec §42 Read after a batch).
    assert_eq!(backend.next_deadline(), Some(Millis(0)));

    service(&mut backend, 10_000, Some(&reference));

    let status = backend.status();
    assert!(!status.drift_detected);
    assert_eq!(status.restore_count, 0);
    assert!(status.protected);
    assert_eq!(backend.next_deadline(), None);
    assert_eq!(backend.fatal(), None);
    let table = backend.table();
    assert_eq!(table.state, TableState::Present);
    assert_eq!(table.generation, 42);
    assert_eq!(table.digest, vector_digest("reference"));
    assert_eq!(generation_now(), generation, "service sent no batch");
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn every_reply_has_arrived_when_many_commits_follow_each_other() {
    let _lock = setup();
    let mut backend = backend();
    let sets = [(4u8, "web".to_string())];
    let elements = [(0u16, 4u8, 24u8, a4([10, 9, 0, 0]))];
    let rules = [R::new(1, PLATFORM, IN, ACCEPT, TCP)
        .with_src(M::Set(0))
        .dport(443, 443)];

    for generation in 100..=119u64 {
        let rs = Rs::from_bytes(&ruleset_bytes(
            generation, ENFORCE, &sets, &elements, &rules,
        ));
        assert_eq!(
            backend.commit(&rs.view()),
            Ok(()),
            "generation {generation}"
        );
        assert_eq!(backend.fatal(), None, "generation {generation}");
    }
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn replacing_a_ruleset_replaces_the_marker_the_objects_and_the_mode() {
    let _lock = setup();
    let mut backend = backend();
    commit(&mut backend, &Rs::vector("reference"));

    commit(&mut backend, &Rs::vector("minimal"));
    let observed = read(&mut backend);
    assert_eq!(observed.meta_comments, marker_bytes(42, 'e', "minimal"));
    assert_eq!(chain_rules(&observed), counts(&MINIMAL_RULES));
    assert_eq!(named_sets(&observed), counts(&[("p_mgmt_hosts_v4", 1)]));
    assert_eq!(
        chain(&observed, "input").base,
        base(Hook::Input, Policy::Drop)
    );

    commit(&mut backend, &Rs::vector("audit_mode"));
    let observed = read(&mut backend);
    assert_eq!(observed.meta_comments, marker_bytes(43, 'a', "audit_mode"));
    assert_eq!(
        chain(&observed, "input").base,
        base(Hook::Input, Policy::Accept)
    );
}

/// Whether `nft get element` finds an interval containing `address` in the set.
fn contains(set: &str, address: &str) -> bool {
    let element = format!("{{ {address} }}");
    let out = nft(&["get", "element", "inet", "surma", set, &element]);
    assert!(out.status.code().is_some(), "nft was killed");
    out.status.success()
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn merged_and_top_of_family_intervals_contain_exactly_their_addresses() {
    let _lock = setup();
    let mut backend = backend();
    let sets = [
        (4u8, "adj4".to_string()),
        (6u8, "adj6".to_string()),
        (4u8, "top4".to_string()),
        (6u8, "top6".to_string()),
    ];
    let elements = [
        (0u16, 4u8, 24u8, a4([10, 1, 0, 0])),
        (0, 4, 24, a4([10, 1, 1, 0])),
        (1, 6, 48, a6([0x2001, 0x0db8, 0x000a, 0, 0, 0, 0, 0])),
        (1, 6, 48, a6([0x2001, 0x0db8, 0x000b, 0, 0, 0, 0, 0])),
        (2, 4, 24, a4([255, 255, 254, 0])),
        (2, 4, 24, a4([255, 255, 255, 0])),
        (3, 6, 64, a6([0xffff, 0xffff, 0xffff, 0xfffe, 0, 0, 0, 0])),
        (3, 6, 64, a6([0xffff, 0xffff, 0xffff, 0xffff, 0, 0, 0, 0])),
    ];
    let rules: Vec<R> = (0..4u8)
        .map(|i| {
            R::new(i + 1, PLATFORM, IN, ACCEPT, TCP)
                .with_src(M::Set(u16::from(i)))
                .dport(22, 22)
        })
        .collect();
    let rs = Rs::from_bytes(&ruleset_bytes(50, ENFORCE, &sets, &elements, &rules));
    commit(&mut backend, &rs);

    let observed = read(&mut backend);
    assert_eq!(
        named_sets(&observed),
        counts(&[("adj4", 1), ("adj6", 1), ("top4", 1), ("top6", 1)])
    );

    let inside = [
        ("adj4", "10.1.0.0"),
        ("adj4", "10.1.1.255"),
        ("adj6", "2001:db8:a::"),
        ("adj6", "2001:db8:b:ffff:ffff:ffff:ffff:ffff"),
        ("top4", "255.255.254.0"),
        ("top4", "255.255.255.255"),
        ("top6", "ffff:ffff:ffff:fffe::"),
        ("top6", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
    ];
    for (set, address) in inside {
        assert!(contains(set, address), "{address} is in {set}");
    }
    let outside = [
        ("adj4", "10.0.255.255"),
        ("adj4", "10.1.2.0"),
        ("adj6", "2001:db8:9:ffff:ffff:ffff:ffff:ffff"),
        ("adj6", "2001:db8:c::"),
        ("top4", "255.255.253.255"),
        ("top6", "ffff:ffff:ffff:fffd:ffff:ffff:ffff:ffff"),
    ];
    for (set, address) in outside {
        assert!(!contains(set, address), "{address} is not in {set}");
    }
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn a_commit_over_a_table_another_socket_owns_is_refused_and_not_drift() {
    let _lock = setup();
    // No table existed at startup, so there is no reference to differ from
    // (spec §42, ADR 0002 T8). The owned table is made after the backend,
    // because the startup probe would be refused over it.
    let mut backend = backend();
    let owner = own_table(false);
    assert_eq!(read(&mut backend).table_flags, 2);
    let listing = surma_listing();

    let reference = Rs::vector("reference");
    assert_eq!(
        backend.commit(&reference.view()),
        Err(ApplyError { errno: 1 })
    );
    assert_eq!(backend.fatal(), None);
    assert_eq!(surma_listing(), listing);

    service(&mut backend, 10_000, None);

    assert_eq!(backend.fatal(), None);
    let status = backend.status();
    assert_eq!(status.restore_count, 0);
    assert_eq!(backend.next_deadline(), None);
    assert!(!status.drift_detected);
    assert!(!status.protected);
    assert_eq!(backend.table().state, TableState::SchemaOutdated);
    assert_eq!(surma_listing(), listing);
    drop(owner);
}

#[test]
#[ignore = "Tier 2: needs Linux and CAP_NET_ADMIN in a private network namespace"]
fn lists_of_icmp_types_become_shared_sets_in_the_kernel() {
    let _lock = setup();
    let mut backend = backend();
    // In the order in which the rules are sent (spec §25 Translation): platform_in
    // holds records 0 and 1, team_in record 2. So the ICMPv6 list is ICMP_1, used
    // by two layers and by both rules of a LOG_DROP; the same types for ICMP are
    // another list, ICMP_2.
    let rules = [
        R::new(1, PLATFORM, IN, ACCEPT, ICMPV6).icmp(&[1, 2, 3]),
        R::new(2, PLATFORM, IN, ACCEPT, ICMP).icmp(&[1, 2, 3]),
        R::new(3, TEAM, IN, LOG_DROP, ICMPV6).icmp(&[1, 2, 3]),
    ];
    let rs = Rs::from_bytes(&ruleset_bytes(60, ENFORCE, &[], &[], &rules));
    commit(&mut backend, &rs);

    let observed = read(&mut backend);
    assert!(!observed.inconsistent);
    assert_eq!(
        named_sets(&observed),
        counts(&[("ICMP_1", 3), ("ICMP_2", 3)])
    );
    assert_eq!(anonymous_sets(&observed), 4);
    assert_eq!(chain(&observed, "platform_in").rules, 2);
    assert_eq!(chain(&observed, "team_in").rules, 2);

    let listing = surma_listing_text();
    let uses = |chain_name: &str, set: &str| {
        chain_lines(&listing, chain_name)
            .iter()
            .filter(|line| line.contains(set))
            .count()
    };
    assert_eq!(uses("platform_in", "@ICMP_1"), 1, "{listing}");
    assert_eq!(uses("platform_in", "@ICMP_2"), 1, "{listing}");
    assert_eq!(uses("team_in", "@ICMP_1"), 2, "{listing}");
    assert_eq!(uses("team_in", "@ICMP_2"), 0, "{listing}");
    assert_eq!(listing.matches("@ICMP_1").count(), 3, "{listing}");
    assert_eq!(listing.matches("@ICMP_2").count(), 1, "{listing}");

    for ty in ["1", "2", "3"] {
        assert!(contains("ICMP_1", ty), "type {ty} is in ICMP_1");
        assert!(contains("ICMP_2", ty), "type {ty} is in ICMP_2");
    }
    assert!(!contains("ICMP_1", "4"), "type 4 is not in ICMP_1");
    assert!(!contains("ICMP_1", "128"), "type 128 is not in ICMP_1");
    assert!(!contains("ICMP_2", "0"), "type 0 is not in ICMP_2");
    assert!(!contains("ICMP_2", "8"), "type 8 is not in ICMP_2");

    service(&mut backend, 10_000, Some(&rs));

    assert_eq!(backend.fatal(), None);
    let status = backend.status();
    assert!(!status.drift_detected);
    assert_eq!(status.restore_count, 0);
    assert!(status.protected);
    assert_eq!(backend.next_deadline(), None);
}
