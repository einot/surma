//! `encode_batch` and `max_batch_len` (spec §25 "The batch", sets and
//! comments; ADR 0002 "Netlink encoding"). Attribute numbers are those of the
//! kernel's `nf_tables.h` at v5.15.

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
use surma_ipc::ruleset::{DEFAULT_LIMITS, Mode};
use surma_nft::{Batch, CHAINS, Host, HostConfig, Marker, Plan, encode_batch, max_batch_len};

// Attribute numbers.
const TABLE: u16 = 1;
const CHAIN_NAME: u16 = 3;
const CHAIN_HOOK: u16 = 4;
const CHAIN_POLICY: u16 = 5;
const CHAIN_TYPE: u16 = 7;
const HOOK_HOOKNUM: u16 = 1;
const HOOK_PRIORITY: u16 = 2;
const RULE_CHAIN: u16 = 2;
const RULE_USERDATA: u16 = 7;
const SET_NAME: u16 = 2;
const SET_FLAGS: u16 = 3;
const SET_KEY_LEN: u16 = 5;
const ELEM_LIST_SET: u16 = 2;
const ELEM_LIST_ELEMENTS: u16 = 3;
const ELEM_KEY: u16 = 1;
const ELEM_FLAGS: u16 = 3;
const DATA_VALUE: u16 = 1;

const SET_ANONYMOUS_CONSTANT: u32 = 0x3;
const SET_INTERVAL: u32 = 0x4;
const INTERVAL_END: u32 = 0x1;

fn plan_of(host: &Host, rs: &Rs) -> Plan {
    let mut plan = Plan::new(DEFAULT_LIMITS, host);
    plan.build_ruleset(host, &rs.view());
    plan
}

fn encode(plan: &Plan, rs: &Rs, first_seq: u32) -> Vec<u8> {
    let batch = Batch {
        plan,
        sets: &rs.sets,
        elements: &rs.elements,
    };
    let mut out = Vec::new();
    encode_batch(&batch, first_seq, &mut out).unwrap();
    out
}

fn encode_rs(rs: &Rs) -> Vec<u8> {
    encode(&plan_of(&host(), rs), rs, 1)
}

/// The attributes after `nfgenmsg`.
fn attributes<'a>(m: &Msg<'a>) -> Vec<(u16, &'a [u8])> {
    attrs(&m.body[4..])
}

fn text(value: &[u8]) -> &str {
    let (nul, text) = value.split_last().expect("a string");
    assert_eq!(*nul, 0, "NUL-terminated");
    std::str::from_utf8(text).unwrap()
}

fn of_type<'m, 'a>(list: &'m [Msg<'a>], msg: u16) -> Vec<&'m Msg<'a>> {
    list.iter().filter(|m| m.ty == nft_type(msg)).collect()
}

/// (key, is an interval end) for every element of a NEWSETELEM.
fn elements_of(m: &Msg<'_>) -> Vec<(Vec<u8>, bool)> {
    let list = find(&attributes(m), ELEM_LIST_ELEMENTS).expect("elements");
    attrs(list)
        .into_iter()
        .map(|(_, element)| {
            let fields = attrs(element);
            let key = find(&fields, ELEM_KEY).expect("key");
            let value = find(&attrs(key), DATA_VALUE).expect("value").to_vec();
            let flags = find(&fields, ELEM_FLAGS).map_or(0, be32);
            (value, flags & INTERVAL_END != 0)
        })
        .collect()
}

/// The elements of one named set over all its messages, sorted.
fn set_elements(list: &[Msg<'_>], name: &str) -> Vec<(Vec<u8>, bool)> {
    let mut out: Vec<(Vec<u8>, bool)> = of_type(list, NEWSETELEM)
        .into_iter()
        .filter(|m| text(find(&attributes(m), ELEM_LIST_SET).unwrap()) == name)
        .flat_map(elements_of)
        .collect();
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------

#[test]
fn the_batch_is_framed_sequenced_and_acked_once() {
    let out = encode_rs(&Rs::vector("reference"));
    // `messages` asserts alignment and that the lengths add up.
    let list = messages(&out);
    assert_eq!(list.iter().map(|m| m.len).sum::<usize>(), out.len());

    let last = list.len() - 1;
    assert_eq!(list[0].ty, BATCH_BEGIN);
    assert_eq!(list[last].ty, BATCH_END);
    for (i, m) in list.iter().enumerate() {
        assert_eq!(m.seq, u32::try_from(i).unwrap() + 1, "message {i}");
        assert_eq!(m.pid, 0, "message {i}");
        assert!(m.flags & NLM_F_REQUEST != 0, "message {i}");
        if i != 0 && i != last {
            assert_eq!(m.ty >> 8, 10, "message {i}");
        }
    }

    let acked: Vec<usize> = list
        .iter()
        .enumerate()
        .filter(|(_, m)| m.flags & NLM_F_ACK != 0)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(acked, [last - 1]);
    assert_eq!(list[last - 1].ty, nft_type(NEWRULE));

    // Both frames name the nf_tables subsystem, big-endian.
    for frame in [&list[0], &list[last]] {
        assert_eq!(frame.body, [0, 0, 0, 10]);
    }
}

#[test]
fn sequence_numbers_start_at_the_given_one() {
    let rs = Rs::vector("minimal");
    let out = encode(&plan_of(&host(), &rs), &rs, 5_000);
    for (i, m) in messages(&out).iter().enumerate() {
        assert_eq!(m.seq, 5_000 + u32::try_from(i).unwrap());
    }
}

/// Spec §19: the helper SHALL NOT touch any other table.
#[test]
fn every_command_names_inet_surma() {
    let out = encode_rs(&Rs::vector("reference"));
    let list = messages(&out);
    for m in &list[1..list.len() - 1] {
        assert_eq!(m.body[0], INET, "family");
        assert_eq!(m.body[1], 0, "version");
        assert_eq!(find(&attributes(m), TABLE), Some(&b"surma\0"[..]));
    }
}

/// Spec §25 The batch: create, delete, create, sets, chains, rules.
#[test]
fn the_messages_are_in_the_order_of_the_spec() {
    let out = encode_rs(&Rs::vector("reference"));
    let list = messages(&out);
    let kinds: Vec<u16> = list[1..list.len() - 1]
        .iter()
        .map(|m| m.ty & 0xff)
        .collect();

    assert_eq!(&kinds[..3], [NEWTABLE, DELTABLE, NEWTABLE]);
    let mut at = 3;
    for _ in 0..5 {
        assert_eq!(&kinds[at..at + 2], [NEWSET, NEWSETELEM], "a named set");
        at += 2;
    }
    assert_eq!(&kinds[at..at + 9], [NEWCHAIN; 9]);
    at += 9;
    let mut anonymous = 0;
    while at < kinds.len() {
        if kinds[at] == NEWSET {
            assert_eq!(
                &kinds[at..at + 3],
                [NEWSET, NEWSETELEM, NEWRULE],
                "an anonymous set is just before its rule"
            );
            anonymous += 1;
            at += 3;
        } else {
            assert_eq!(kinds[at], NEWRULE);
            at += 1;
        }
    }
    assert_eq!(anonymous, 4, "the fixed parts' anonymous sets");

    for m in &list[1..list.len() - 1] {
        let base = match m.ty & 0xff {
            DELTABLE => NLM_F_REQUEST,
            NEWRULE => NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND,
            _ => NLM_F_REQUEST | NLM_F_CREATE,
        };
        assert_eq!(m.flags & !NLM_F_ACK, base, "message type {:#x}", m.ty);
    }
}

#[test]
fn rules_are_sent_in_plan_order_with_their_chain_and_comment() {
    let rs = Rs::vector("reference");
    let plan = plan_of(&host(), &rs);
    let out = encode(&plan, &rs, 1);
    let list = messages(&out);
    let sent = of_type(&list, NEWRULE);
    assert_eq!(sent.len(), plan.rules().len());

    for (i, (m, rule)) in sent.iter().zip(plan.rules()).enumerate() {
        let a = attributes(m);
        assert_eq!(
            text(find(&a, RULE_CHAIN).unwrap()),
            rule.chain().as_str(),
            "rule {i}"
        );
        // Spec §25: one userdata attribute of type 0, the text and a NUL.
        let want = rule.comment().map(|c| {
            let mut v = vec![0, u8::try_from(c.len() + 1).unwrap()];
            v.extend_from_slice(c.as_bytes());
            v.push(0);
            v
        });
        assert_eq!(
            find(&a, RULE_USERDATA).map(<[u8]>::to_vec),
            want,
            "rule {i}"
        );
    }

    let marker = marker_text(42, 1, 'e', 0, &rs.digest);
    let first = find(&attributes(sent[0]), RULE_USERDATA).unwrap();
    assert_eq!(&first[2..first.len() - 1], marker.as_bytes());
}

// ---------------------------------------------------------------------------
// Chains
// ---------------------------------------------------------------------------

#[test]
fn base_chains_have_their_hook_priority_type_and_policy() {
    for (name, input_policy) in [("minimal", 0u32), ("audit_mode", 1u32)] {
        let out = encode_rs(&Rs::vector(name));
        let list = messages(&out);
        let chains = of_type(&list, NEWCHAIN);
        assert_eq!(chains.len(), 9);
        for (m, chain) in chains.iter().zip(CHAINS) {
            let a = attributes(m);
            assert_eq!(text(find(&a, CHAIN_NAME).unwrap()), chain.as_str());
            // NF_DROP 0, NF_ACCEPT 1; NF_INET_LOCAL_IN 1, LOCAL_OUT 3.
            let base = match chain.as_str() {
                "input" => Some((1u32, input_policy)),
                "output" => Some((3, 1)),
                _ => None,
            };
            match base {
                Some((hooknum, policy)) => {
                    let hook = attrs(find(&a, CHAIN_HOOK).expect("hook"));
                    assert_eq!(be32(find(&hook, HOOK_HOOKNUM).unwrap()), hooknum);
                    assert_eq!(be32(find(&hook, HOOK_PRIORITY).unwrap()), 0);
                    assert_eq!(be32(find(&a, CHAIN_POLICY).unwrap()), policy, "{name}");
                    assert_eq!(text(find(&a, CHAIN_TYPE).unwrap()), "filter");
                }
                None => {
                    assert_eq!(find(&a, CHAIN_HOOK), None, "{chain:?}");
                    assert_eq!(find(&a, CHAIN_POLICY), None, "{chain:?}");
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Sets
// ---------------------------------------------------------------------------

#[test]
fn named_sets_are_interval_sets_and_anonymous_sets_are_constant() {
    let out = encode_rs(&Rs::vector("reference"));
    let list = messages(&out);
    let mut named = Vec::new();
    let mut anonymous = 0;
    for m in of_type(&list, NEWSET) {
        let a = attributes(m);
        let name = text(find(&a, SET_NAME).unwrap()).to_string();
        let flags = be32(find(&a, SET_FLAGS).unwrap());
        let key_len = be32(find(&a, SET_KEY_LEN).unwrap());
        if flags == SET_ANONYMOUS_CONSTANT {
            assert_eq!(name, "__set%d");
            assert_eq!(key_len, 1);
            anonymous += 1;
        } else {
            assert_eq!(flags, SET_INTERVAL, "{name}");
            named.push((name, key_len));
        }
    }
    assert_eq!(anonymous, 4);
    let want: Vec<(String, u32)> = [
        ("p_mgmt_hosts_v4", 4),
        ("p_mgmt_hosts_v6", 16),
        ("p_zabbix_servers_v4", 4),
        ("t_rc_nfs_servers_v4", 4),
        ("m_load_balancers_v4", 4),
    ]
    .into_iter()
    .map(|(n, l)| (n.to_string(), l))
    .collect();
    assert_eq!(named, want);
}

/// The fixed parts' ICMP type lists (spec §25, input rules 4, 5, 12 and 13).
#[test]
fn anonymous_sets_hold_exactly_the_types_of_their_rule() {
    let out = encode_rs(&Rs::vector("reference"));
    let list = messages(&out);
    let got: Vec<Vec<u8>> = of_type(&list, NEWSETELEM)
        .into_iter()
        .filter(|m| text(find(&attributes(m), ELEM_LIST_SET).unwrap()) == "__set%d")
        .map(|m| {
            let mut keys: Vec<u8> = elements_of(m)
                .into_iter()
                .map(|(key, is_end)| {
                    assert_eq!(key.len(), 1);
                    assert!(!is_end);
                    key[0]
                })
                .collect();
            keys.sort_unstable();
            keys
        })
        .collect();
    assert_eq!(
        got,
        [
            vec![133, 134, 135, 136],
            vec![130, 131, 132, 143],
            vec![3, 8, 11, 12],
            vec![1, 2, 3, 4, 128],
        ]
    );
}

fn start(a: [u8; 4]) -> (Vec<u8>, bool) {
    (a.to_vec(), false)
}

fn end(a: [u8; 4]) -> (Vec<u8>, bool) {
    (a.to_vec(), true)
}

#[test]
fn adjacent_prefixes_are_one_interval() {
    let out = encode_rs(&Rs::vector("adjacent_elements"));
    assert_eq!(
        set_elements(&messages(&out), "p_mgmt_hosts_v4"),
        [start([10, 46, 10, 0]), end([10, 46, 12, 0])]
    );

    let out = encode_rs(&Rs::vector("reference"));
    assert_eq!(
        set_elements(&messages(&out), "p_zabbix_servers_v4"),
        [start([10, 46, 10, 50]), end([10, 46, 10, 52])]
    );
}

#[test]
fn an_interval_that_ends_at_the_last_address_has_no_end_element() {
    let sets = [(4, "top".to_string()), (4, "everything".to_string())];
    let elements = [
        (0, 4, 32, a4([255, 255, 255, 255])),
        (1, 4, 0, a4([0, 0, 0, 0])),
    ];
    let rs = Rs::from_bytes(&ruleset_bytes(1, ENFORCE, &sets, &elements, &[]));
    let out = encode_rs(&rs);
    let list = messages(&out);
    assert_eq!(set_elements(&list, "top"), [start([255, 255, 255, 255])]);
    assert_eq!(set_elements(&list, "everything"), [start([0, 0, 0, 0])]);
}

#[test]
fn a_message_carries_at_most_256_intervals() {
    let sets = [(4, "big".to_string())];
    let elements: Vec<Elem> = (0..600u16)
        .map(|i| {
            let [hi, lo] = (i * 2).to_be_bytes();
            (0, 4, 32, a4([10, 0, hi, lo]))
        })
        .collect();
    let rs = Rs::from_bytes(&ruleset_bytes(1, ENFORCE, &sets, &elements, &[]));
    let out = encode_rs(&rs);
    let list = messages(&out);

    let mut total = 0;
    for m in of_type(&list, NEWSETELEM) {
        if text(find(&attributes(m), ELEM_LIST_SET).unwrap()) == "big" {
            let intervals = elements_of(m).iter().filter(|(_, is_end)| !is_end).count();
            assert!(intervals <= 256, "{intervals}");
            total += intervals;
        }
    }
    assert_eq!(total, 600);
    assert_eq!(set_elements(&list, "big").len(), 1200);
}

// ---------------------------------------------------------------------------
// Determinism and length
// ---------------------------------------------------------------------------

#[test]
fn the_same_input_gives_the_same_bytes() {
    let h = host();
    let rs = Rs::vector("reference");
    let plan = plan_of(&h, &rs);
    let first = encode(&plan, &rs, 1);
    assert_eq!(encode(&plan, &rs, 1), first, "encoded twice");
    assert_eq!(encode(&plan_of(&h, &rs), &rs, 1), first, "another plan");
}

fn encode_failsafe(host: &Host) -> Vec<u8> {
    let mut plan = Plan::new(DEFAULT_LIMITS, host);
    plan.build_failsafe(
        host,
        &Marker {
            generation: u64::MAX,
            schema: 1,
            mode: Mode::Enforce,
            failsafe: true,
            digest: [0xff; 32],
        },
    );
    let batch = Batch {
        plan: &plan,
        sets: &[],
        elements: &[],
    };
    let mut out = Vec::new();
    encode_batch(&batch, 1, &mut out).unwrap();
    out
}

#[test]
fn the_failsafe_batch_has_no_named_sets() {
    let out = encode_failsafe(&host());
    let list = messages(&out);
    assert_eq!(list[0].ty, BATCH_BEGIN);
    assert_eq!(list[list.len() - 1].ty, BATCH_END);
    assert_eq!(of_type(&list, NEWCHAIN).len(), 9);
    let sets = of_type(&list, NEWSET);
    assert_eq!(sets.len(), 4);
    for m in sets {
        assert_eq!(
            be32(find(&attributes(m), SET_FLAGS).unwrap()),
            SET_ANONYMOUS_CONSTANT
        );
    }
}

/// A host with the most addresses and failsafe prefixes, all IPv6.
fn largest_host() -> Host {
    Host::new(HostConfig {
        controller_addresses: (1..=16)
            .map(|i| v6(a6([0x2001, 0x0db8, 0, 0, 0, 0, 0, i])))
            .collect(),
        stream_port: 9443,
        enrollment_port: 9444,
        agent_uid: u32::MAX,
        failsafe_ssh_from: Some(
            (1..=64)
                .map(|i| prefix6(a6([0x2001, 0x0db8, i, 0, 0, 0, 0, 0]), 48))
                .collect(),
        ),
    })
    .unwrap()
}

#[test]
fn ordinary_batches_are_within_the_bound() {
    let h = host();
    let bound = max_batch_len(DEFAULT_LIMITS, &h);
    assert!(encode_rs(&Rs::vector("reference")).len() <= bound);
    assert!(encode_rs(&Rs::vector("minimal")).len() <= bound);
    assert!(encode_failsafe(&h).len() <= bound);
}

/// ADR 0002 section 5: the bound covers whatever the limits allow. 1024 sets,
/// 65536 non-adjacent IPv6 elements and 4096 LOG_DROP rules with all 256 ICMP
/// types, two set matches and the longest names and labels.
#[test]
fn the_largest_batch_the_limits_allow_is_within_the_bound() {
    let h = largest_host();
    let bound = max_batch_len(DEFAULT_LIMITS, &h);
    let rs = Rs::from_bytes(&heavy_ruleset(1024, 64, 4096));
    assert_eq!(rs.sets.len(), 1024);
    assert_eq!(rs.elements.len(), 65536);
    assert_eq!(rs.rules.len(), 4096);

    let plan = plan_of(&h, &rs);
    let len = encode(&plan, &rs, 1).len();
    assert!(len <= bound, "{len} > {bound}");
    let failsafe = encode_failsafe(&h).len();
    assert!(failsafe <= bound, "{failsafe} > {bound}");
}
