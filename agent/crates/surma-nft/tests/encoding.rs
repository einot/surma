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
use surma_ipc::ruleset::{DEFAULT_LIMITS, Family, Limits, Mode, Prefix, SetDecl};
use surma_nft::{
    AddrField, Batch, CHAINS, ChainName, Expr, Host, HostConfig, Marker, Plan, PortField,
    encode_batch, max_batch_len,
};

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

const SET_CONSTANT: u32 = 0x2;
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

/// Spec §25 The batch, ADR 0002 U2: at the limits of §20 and the largest host
/// the bound is 14,630,532 bytes.
#[test]
fn the_bound_at_the_limits_and_the_largest_host_is_14_630_532_bytes() {
    let h = largest_host();
    assert_eq!(max_batch_len(DEFAULT_LIMITS, &h), 14_630_532);
}

/// ADR 0002 U2, "The bound": the formula, written out. S, E, R and T are
/// raised to at least 16, 32, 32 and 32 (I2), L from the raised values, and
/// B is the 82 rules of the base chains of the largest host, the marker rule
/// and its 64 failsafe prefixes.
fn bound_by_the_formula(limits: Limits) -> usize {
    let s = usize::try_from(limits.max_sets.max(16)).unwrap();
    let e = usize::try_from(limits.max_set_elements.max(32)).unwrap();
    let r = usize::try_from(limits.max_rules.max(32)).unwrap();
    let t = usize::try_from(limits.max_icmp_types.max(32)).unwrap();
    let l = (t / 2).min(r);
    let b = 82 + 1 + 64;
    let mut total = 256;
    total += s * 180;
    total += e * 72 + (e / 256) * 80;
    total += 9 * 100;
    total += b * 1536;
    total += 4 * 4352;
    total += r * 2 * 1536;
    total += l * 180 + t * 16;
    total
}

fn tiny_limits() -> Limits {
    Limits {
        max_sets: 1,
        max_set_elements: 1,
        max_rules: 1,
        max_icmp_types: 1,
    }
}

#[test]
fn the_bound_follows_the_formula_of_the_adr_also_below_the_floors() {
    let h = largest_host();
    assert_eq!(bound_by_the_formula(DEFAULT_LIMITS), 14_630_532);
    assert_eq!(
        max_batch_len(DEFAULT_LIMITS, &h),
        bound_by_the_formula(DEFAULT_LIMITS)
    );

    // 16 sets, 32 elements, 32 rules and 32 types: 16 shared sets.
    assert_eq!(bound_by_the_formula(tiny_limits()), 351_236);
    assert_eq!(
        max_batch_len(tiny_limits(), &h),
        bound_by_the_formula(tiny_limits())
    );
}

/// The sets of a batch, as (name, flags, key type, key length, set ID) in the
/// order sent.
fn set_messages(list: &[Msg<'_>]) -> Vec<(String, u32, u32, u32, u32)> {
    of_type(list, NEWSET)
        .into_iter()
        .map(|m| {
            let a = attributes(m);
            (
                text(find(&a, SET_NAME).unwrap()).to_string(),
                be32(find(&a, SET_FLAGS).unwrap()),
                be32(find(&a, SET_KEY_TYPE).unwrap()),
                be32(find(&a, SET_KEY_LEN).unwrap()),
                be32(find(&a, SET_ID).unwrap()),
            )
        })
        .collect()
}

/// ADR 0002 section 5: the bound covers whatever the limits allow. 1024 sets,
/// 16384 non-adjacent IPv6 elements, and 4096 LOG_DROP rules, 2048 of them
/// with a list of two types of their own, which is 2048 shared ICMP sets and
/// 4096 types, the longest names and labels, and two set matches.
#[test]
fn the_largest_batch_the_limits_allow_is_within_the_bound() {
    let h = largest_host();
    let bound = max_batch_len(DEFAULT_LIMITS, &h);
    let rs = Rs::from_bytes(&heavy_ruleset(1024, 16, 4096));
    assert_eq!(rs.sets.len(), 1024);
    assert_eq!(rs.elements.len(), 16384);
    assert_eq!(rs.rules.len(), 4096);

    let plan = plan_of(&h, &rs);
    assert_eq!(plan.icmp_lists().len(), 2048);
    let out = encode(&plan, &rs, 1);
    assert!(out.len() <= bound, "{} > {bound}", out.len());
    let shared = set_messages(&messages(&out))
        .iter()
        .filter(|s| s.1 == SET_CONSTANT)
        .count();
    assert_eq!(shared, 2048);
    let failsafe = encode_failsafe(&h).len();
    assert!(failsafe <= bound, "{failsafe} > {bound}");
}

/// 16 records of 256 types are 4096 types, the most the limit allows, and a
/// list of 256 types is the longest. One list is one set, so the same bitmap
/// for ICMP and ICMPv6 makes two.
#[test]
fn sixteen_records_of_256_types_are_within_the_bound() {
    let h = largest_host();
    let bound = max_batch_len(DEFAULT_LIMITS, &h);
    let rules: Vec<R> = (0..16u8)
        .map(|i| {
            let protocol = if i.is_multiple_of(2) { ICMP } else { ICMPV6 };
            let mut r = R::new(i + 1, PLATFORM, IN, LOG_DROP, protocol);
            r.types = [0xff; 32];
            r
        })
        .collect();
    let rs = Rs::from_bytes(&ruleset_bytes(7, ENFORCE, &[], &[], &rules));

    let plan = plan_of(&h, &rs);
    assert_eq!(plan.icmp_lists().len(), 2);
    let out = encode(&plan, &rs, 1);
    assert!(out.len() <= bound, "{} > {bound}", out.len());
    let list = messages(&out);
    let shared = set_messages(&list)
        .into_iter()
        .filter(|s| s.1 == SET_CONSTANT)
        .map(|s| s.0)
        .collect::<Vec<_>>();
    assert_eq!(shared, ["ICMP_1", "ICMP_2"]);
}

// ---------------------------------------------------------------------------
// Sets: key types and IDs (ADR 0002 "Netlink encoding")
// ---------------------------------------------------------------------------

const SET_KEY_TYPE: u16 = 4;
const SET_ID: u16 = 10;
const ELEM_LIST_SET_ID: u16 = 4;

#[test]
fn named_sets_have_the_key_type_and_length_of_their_family() {
    let out = encode_rs(&Rs::vector("reference"));
    let list = messages(&out);
    let got: Vec<(String, u32, u32, u32)> = of_type(&list, NEWSET)
        .into_iter()
        .map(|m| {
            let a = attributes(m);
            (
                text(find(&a, SET_NAME).unwrap()).to_string(),
                be32(find(&a, SET_KEY_TYPE).unwrap()),
                be32(find(&a, SET_KEY_LEN).unwrap()),
                be32(find(&a, SET_FLAGS).unwrap()),
            )
        })
        .filter(|(name, ..)| name != "__set%d")
        .collect();
    let want: Vec<(String, u32, u32, u32)> = [
        ("p_mgmt_hosts_v4", 7, 4),
        ("p_mgmt_hosts_v6", 8, 16),
        ("p_zabbix_servers_v4", 7, 4),
        ("t_rc_nfs_servers_v4", 7, 4),
        ("m_load_balancers_v4", 7, 4),
    ]
    .into_iter()
    .map(|(n, t, l)| (n.to_string(), t, l, SET_INTERVAL))
    .collect();
    assert_eq!(got, want);
}

/// nft's `icmp_type` is 14 and `icmpv6_type` 29 (ADR 0002, not yet confirmed
/// against nftables' `datatype.h`).
#[test]
fn anonymous_icmp_sets_have_the_key_type_of_their_protocol() {
    let rs = Rs::vector("reference");
    let plan = plan_of(&host(), &rs);
    let out = encode(&plan, &rs, 1);
    let list = messages(&out);

    let mut rule = 0;
    let mut pending = None;
    let mut seen = Vec::new();
    for m in &list {
        if m.ty == nft_type(NEWSET) {
            let a = attributes(m);
            if be32(find(&a, SET_FLAGS).unwrap()) == SET_ANONYMOUS_CONSTANT {
                assert_eq!(be32(find(&a, SET_KEY_LEN).unwrap()), 1);
                pending = Some(be32(find(&a, SET_KEY_TYPE).unwrap()));
            }
        } else if m.ty == nft_type(NEWRULE) {
            if let Some(key_type) = pending.take() {
                let exprs = plan.rules()[rule].exprs();
                let want = if exprs.contains(&Expr::L4proto(1)) {
                    14
                } else {
                    assert!(exprs.contains(&Expr::L4proto(58)), "{exprs:?}");
                    29
                };
                assert_eq!(key_type, want, "rule {rule}");
                seen.push(key_type);
            }
            rule += 1;
        }
    }
    assert_eq!(seen, [29, 29, 14, 29]);
}

#[test]
fn set_ids_count_from_one_across_named_and_anonymous_sets() {
    let out = encode_rs(&Rs::vector("reference"));
    let list = messages(&out);
    let mut last = 0;
    for m in &list {
        if m.ty == nft_type(NEWSET) {
            last += 1;
            assert_eq!(be32(find(&attributes(m), SET_ID).unwrap()), last);
        } else if m.ty == nft_type(NEWSETELEM) {
            let id = find(&attributes(m), ELEM_LIST_SET_ID).unwrap();
            assert_eq!(be32(id), last);
        }
    }
    assert_eq!(last, 9, "five named and four anonymous sets");
}

// ---------------------------------------------------------------------------
// Expressions (ADR 0002 "Netlink encoding", "Expression attributes")
// ---------------------------------------------------------------------------

const NLA_F_NESTED: u16 = 0x8000;
const RULE_EXPRESSIONS: u16 = 4;

const EQ: u32 = 0;
const NEQ: u32 = 1;
const NETWORK: u32 = 1;
const TRANSPORT: u32 = 2;
const META_IIF: u32 = 4;
const META_OIF: u32 = 5;
const META_SKUID: u32 = 10;
const META_NFPROTO: u32 = 15;
const META_L4PROTO: u32 = 16;
const NF_DROP: u32 = 0;
const NF_ACCEPT: u32 = 1;
const NFT_JUMP: u32 = 0xffff_fffd;

const V4: Family = Family::Ipv4;
const V6: Family = Family::Ipv6;

/// An attribute as sent: nested exactly when its type has `NLA_F_NESTED`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Node {
    Leaf(u16, Vec<u8>),
    Nest(u16, Vec<Node>),
}

fn tree(mut b: &[u8]) -> Vec<Node> {
    let mut out = Vec::new();
    while !b.is_empty() {
        assert!(b.len() >= 4, "truncated attribute");
        let len = usize::from(u16::from_le_bytes([b[0], b[1]]));
        assert!((4..=b.len()).contains(&len), "bad attribute length {len}");
        let ty = u16::from_le_bytes([b[2], b[3]]);
        let value = &b[4..len];
        out.push(if ty & NLA_F_NESTED == 0 {
            Node::Leaf(ty, value.to_vec())
        } else {
            Node::Nest(ty & !NLA_F_NESTED, tree(value))
        });
        b = &b[len.next_multiple_of(4).min(b.len())..];
    }
    out
}

fn n32(ty: u16, v: u32) -> Node {
    Node::Leaf(ty, v.to_be_bytes().to_vec())
}

fn n64(ty: u16, v: u64) -> Node {
    Node::Leaf(ty, v.to_be_bytes().to_vec())
}

fn string(ty: u16, s: &str) -> Node {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    Node::Leaf(ty, v)
}

/// data(v): a nested attribute holding one `NFTA_DATA_VALUE`.
fn data(ty: u16, v: &[u8]) -> Node {
    Node::Nest(ty, vec![Node::Leaf(DATA_VALUE, v.to_vec())])
}

/// One `NFTA_LIST_ELEM`: the expression's name and data.
fn kexpr(name: &str, attributes: Vec<Node>) -> Node {
    Node::Nest(1, vec![string(1, name), Node::Nest(2, attributes)])
}

fn meta(key: u32) -> Node {
    kexpr("meta", vec![n32(1, 1), n32(2, key)])
}

fn cmp(op: u32, value: &[u8]) -> Node {
    kexpr("cmp", vec![n32(1, 1), n32(2, op), data(3, value)])
}

fn payload(base: u32, offset: u32, len: u32) -> Node {
    let list = vec![n32(1, 1), n32(2, base), n32(3, offset), n32(4, len)];
    kexpr("payload", list)
}

fn bitwise(mask: &[u8]) -> Node {
    let len = u32::try_from(mask.len()).unwrap();
    let zeros = vec![0; mask.len()];
    let list = vec![
        n32(1, 1),
        n32(2, 1),
        n32(3, len),
        data(4, mask),
        data(5, &zeros),
    ];
    kexpr("bitwise", list)
}

fn range(first: u16, last: u16) -> Node {
    let list = vec![
        n32(1, 1),
        n32(2, 0),
        data(3, &first.to_be_bytes()),
        data(4, &last.to_be_bytes()),
    ];
    kexpr("range", list)
}

fn lookup(set: &str, set_id: u32) -> Node {
    kexpr("lookup", vec![string(1, set), n32(2, 1), n32(4, set_id)])
}

fn ct() -> Node {
    kexpr("ct", vec![n32(1, 1), n32(2, 0)])
}

fn counter() -> Node {
    kexpr("counter", vec![n64(1, 0), n64(2, 0)])
}

fn limit() -> Node {
    let list = vec![n64(1, 5), n64(2, 60), n32(3, 5), n32(4, 0), n32(5, 0)];
    kexpr("limit", list)
}

fn log(prefix: &str) -> Node {
    kexpr("log", vec![string(2, prefix)])
}

fn immediate(code: u32, chain: Option<&str>) -> Node {
    let mut verdict = vec![n32(1, code)];
    if let Some(name) = chain {
        verdict.push(string(2, name));
    }
    let value = Node::Nest(2, vec![Node::Nest(2, verdict)]);
    kexpr("immediate", vec![n32(1, 0), value])
}

fn accept() -> Node {
    immediate(NF_ACCEPT, None)
}

fn drop_verdict() -> Node {
    immediate(NF_DROP, None)
}

fn reject_tcp_reset() -> Node {
    kexpr("reject", vec![n32(1, 1)])
}

fn reject_port_unreachable() -> Node {
    kexpr("reject", vec![n32(1, 2), Node::Leaf(2, vec![1])])
}

fn addr(field: AddrField, prefix: Prefix) -> Expr {
    Expr::Addr { field, prefix }
}

fn in_set(field: AddrField, family: Family, set_id: u16) -> Expr {
    Expr::AddrInSet {
        field,
        family,
        set_id,
    }
}

fn port(field: PortField, first: u16, last: u16) -> Expr {
    Expr::Port { field, first, last }
}

fn icmp(list: &[u8]) -> Expr {
    Expr::IcmpType { types: types(list) }
}

fn message_of_rule(list: &[Msg<'_>], rule: usize) -> usize {
    list.iter()
        .enumerate()
        .filter(|(_, m)| m.ty == nft_type(NEWRULE))
        .nth(rule)
        .map(|(i, _)| i)
        .expect("a NEWRULE for every plan rule")
}

/// The expressions of the `rule`th NEWRULE.
fn expressions(list: &[Msg<'_>], rule: usize) -> Vec<Node> {
    let m = &list[message_of_rule(list, rule)];
    tree(&m.body[4..])
        .into_iter()
        .find_map(|n| match n {
            Node::Nest(RULE_EXPRESSIONS, list) => Some(list),
            _ => None,
        })
        .expect("nested NFTA_RULE_EXPRESSIONS")
}

/// The ID of the anonymous set created immediately before the `rule`th
/// NEWRULE, if there is one.
fn anonymous_before(list: &[Msg<'_>], rule: usize) -> Option<u32> {
    let set = &list[message_of_rule(list, rule) - 2];
    if set.ty != nft_type(NEWSET) {
        return None;
    }
    let a = attributes(set);
    let flags = be32(find(&a, SET_FLAGS).unwrap());
    (flags == SET_ANONYMOUS_CONSTANT).then(|| be32(find(&a, SET_ID).unwrap()))
}

struct Sent {
    plan: Plan,
    out: Vec<u8>,
}

impl Sent {
    fn of(rs: &Rs) -> Sent {
        let plan = plan_of(&host(), rs);
        let out = encode(&plan, rs, 1);
        Sent { plan, out }
    }

    fn nth(&self, rule: usize) -> (Vec<Node>, Option<u32>) {
        let list = messages(&self.out);
        (expressions(&list, rule), anonymous_before(&list, rule))
    }

    /// What was sent for the first rule whose plan expressions are `want`.
    fn rule(&self, want: &[Expr]) -> (Vec<Node>, Option<u32>) {
        let at = self
            .plan
            .rules()
            .iter()
            .position(|r| r.exprs() == want)
            .unwrap_or_else(|| panic!("no plan rule {want:?}"));
        self.nth(at)
    }

    /// What was sent for the first rule of `chain` that has a limit.
    fn limited(&self, chain: ChainName) -> Vec<Node> {
        let at = self
            .plan
            .rules()
            .iter()
            .position(|r| r.chain() == chain && r.exprs().contains(&Expr::Limit))
            .expect("a rule with a limit");
        self.nth(at).0
    }
}

/// Records that between them give every expression form the fixed parts lack.
fn variants() -> Rs {
    let sets = [(4, "s_v4".to_string()), (6, "s_v6".to_string())];
    let elements = [
        (0, 4, 24, a4([10, 1, 1, 0])),
        (1, 6, 64, a6([0x2001, 0x0db8, 1, 0, 0, 0, 0, 0])),
    ];
    let net6 = a6([0x2001, 0x0db8, 0x0046, 0, 0, 0, 0, 0]);
    let rules = [
        R::new(1, PLATFORM, IN, ACCEPT, TCP)
            .with_src(M::Set(0))
            .dport(22, 22),
        R::new(2, PLATFORM, IN, DROP, TCP).with_src(M::Set(1)),
        R::new(3, PLATFORM, OUT, ACCEPT, UDP).with_dst(M::Set(0)),
        R::new(4, PLATFORM, OUT, ACCEPT, UDP).with_dst(M::Set(1)),
        R::new(5, TENANT, IN, ACCEPT, TCP)
            .with_src(M::Prefix4([192, 0, 2, 0], 24))
            .sport(1024, 65535)
            .dport(8000, 8080),
        R::new(6, TENANT, OUT, DROP, TCP).with_dst(M::Prefix6(net6, 48)),
        R::new(7, TENANT, IN, ACCEPT, ICMP).icmp(&[8]),
        R::new(8, TENANT, IN, ACCEPT, ICMPV6).icmp(&[128]),
        R::new(9, TEAM, IN, LOG_DROP, TCP).dport(23, 23),
        R::new(10, TEAM, OUT, REJECT, TCP).dport(25, 25),
        R::new(11, TEAM, OUT, REJECT, UDP).dport(53, 53),
        R::new(12, TEAM, IN, ACCEPT, ICMP).icmp(&[0, 8, 13]),
        R::new(13, TEAM, IN, ACCEPT, ICMPV6).icmp(&[128, 129]),
    ];
    Rs::from_bytes(&ruleset_bytes(9, ENFORCE, &sets, &elements, &rules))
}

#[test]
fn ct_state_is_a_mask_compared_with_zero() {
    let sent = Sent::of(&variants());
    for (mask, verdict, code) in [(1u32, Expr::Drop, NF_DROP), (6, Expr::Accept, NF_ACCEPT)] {
        let (got, _) = sent.rule(&[Expr::CtState(mask), verdict]);
        let want = vec![
            ct(),
            bitwise(&mask.to_ne_bytes()),
            cmp(NEQ, &[0; 4]),
            immediate(code, None),
        ];
        assert_eq!(got, want, "mask {mask}");
    }
}

#[test]
fn interface_matches_are_host_order_indexes() {
    let sent = Sent::of(&variants());
    for (expr, key) in [(Expr::Iif(1), META_IIF), (Expr::Oif(1), META_OIF)] {
        let (got, _) = sent.rule(&[expr, Expr::Accept]);
        let want = vec![meta(key), cmp(EQ, &1u32.to_ne_bytes()), accept()];
        assert_eq!(got, want, "{expr:?}");
    }
}

#[test]
fn a_jump_names_its_chain() {
    let sent = Sent::of(&variants());
    for chain in [
        ChainName::PlatformIn,
        ChainName::PlatformOut,
        ChainName::TenantIn,
        ChainName::TenantOut,
        ChainName::TeamIn,
        ChainName::TeamOut,
    ] {
        let (got, _) = sent.rule(&[Expr::Jump(chain)]);
        assert_eq!(got, [immediate(NFT_JUMP, Some(chain.as_str()))]);
    }
}

/// Full-length source addresses: IPv4 at offset 12, IPv6 at offset 8.
#[test]
fn a_full_source_address_is_a_comparison() {
    let sent = Sent::of(&variants());
    let six = controller_v6();
    for (family, nfproto, prefix, offset, bytes) in [
        (
            V4,
            2u8,
            prefix4([10, 46, 10, 5], 32),
            12,
            vec![10, 46, 10, 5],
        ),
        (V6, 10, prefix6(six, 128), 8, six.to_vec()),
    ] {
        let (got, _) = sent.rule(&[
            Expr::Nfproto(family),
            Expr::L4proto(6),
            Expr::CtState(2),
            addr(AddrField::Src, prefix),
            port(PortField::Src, 9443, 9443),
            Expr::Accept,
        ]);
        let len = u32::try_from(bytes.len()).unwrap();
        let want = vec![
            meta(META_NFPROTO),
            cmp(EQ, &[nfproto]),
            meta(META_L4PROTO),
            cmp(EQ, &[6]),
            ct(),
            bitwise(&2u32.to_ne_bytes()),
            cmp(NEQ, &[0; 4]),
            payload(NETWORK, offset, len),
            cmp(EQ, &bytes),
            payload(TRANSPORT, 0, 2),
            cmp(EQ, &9443u16.to_be_bytes()),
            accept(),
        ];
        assert_eq!(got, want, "{family:?}");
    }
}

/// Full-length destination addresses (IPv4 at 16, IPv6 at 24) and the agent's
/// UID.
#[test]
fn a_full_destination_address_and_the_socket_uid_are_comparisons() {
    let sent = Sent::of(&variants());
    let six = controller_v6();
    for (family, nfproto, prefix, offset, bytes) in [
        (
            V4,
            2u8,
            prefix4([10, 46, 10, 5], 32),
            16,
            vec![10, 46, 10, 5],
        ),
        (V6, 10, prefix6(six, 128), 24, six.to_vec()),
    ] {
        let (got, _) = sent.rule(&[
            Expr::Nfproto(family),
            Expr::L4proto(6),
            Expr::SkUid(AGENT_UID),
            addr(AddrField::Dst, prefix),
            port(PortField::Dst, 9443, 9443),
            Expr::Accept,
        ]);
        let len = u32::try_from(bytes.len()).unwrap();
        let want = vec![
            meta(META_NFPROTO),
            cmp(EQ, &[nfproto]),
            meta(META_L4PROTO),
            cmp(EQ, &[6]),
            meta(META_SKUID),
            cmp(EQ, &AGENT_UID.to_ne_bytes()),
            payload(NETWORK, offset, len),
            cmp(EQ, &bytes),
            payload(TRANSPORT, 2, 2),
            cmp(EQ, &9443u16.to_be_bytes()),
            accept(),
        ];
        assert_eq!(got, want, "{family:?}");
    }
}

#[test]
fn a_shorter_ipv4_prefix_is_masked_and_port_ranges_are_ranges() {
    let sent = Sent::of(&variants());
    let (got, _) = sent.rule(&[
        Expr::Nfproto(V4),
        Expr::L4proto(6),
        addr(AddrField::Src, prefix4([192, 0, 2, 0], 24)),
        port(PortField::Src, 1024, 65535),
        port(PortField::Dst, 8000, 8080),
        Expr::Counter,
        Expr::Accept,
    ]);
    let want = vec![
        meta(META_NFPROTO),
        cmp(EQ, &[2]),
        meta(META_L4PROTO),
        cmp(EQ, &[6]),
        payload(NETWORK, 12, 4),
        bitwise(&[0xff, 0xff, 0xff, 0]),
        cmp(EQ, &[192, 0, 2, 0]),
        payload(TRANSPORT, 0, 2),
        range(1024, 65535),
        payload(TRANSPORT, 2, 2),
        range(8000, 8080),
        counter(),
        accept(),
    ];
    assert_eq!(got, want);
}

#[test]
fn a_shorter_ipv6_prefix_is_masked() {
    let sent = Sent::of(&variants());
    let net = a6([0x2001, 0x0db8, 0x0046, 0, 0, 0, 0, 0]);
    let (got, _) = sent.rule(&[
        Expr::Nfproto(V6),
        Expr::L4proto(6),
        addr(AddrField::Dst, prefix6(net, 48)),
        Expr::Counter,
        Expr::Drop,
    ]);
    let mut mask = [0u8; 16];
    mask[..6].fill(0xff);
    let want = vec![
        meta(META_NFPROTO),
        cmp(EQ, &[10]),
        meta(META_L4PROTO),
        cmp(EQ, &[6]),
        payload(NETWORK, 24, 16),
        bitwise(&mask),
        cmp(EQ, &net),
        counter(),
        drop_verdict(),
    ];
    assert_eq!(got, want);
}

/// Input rule 5: a /10 mask splits a byte.
#[test]
fn a_prefix_that_splits_a_byte_has_a_partial_mask_byte() {
    let sent = Sent::of(&variants());
    let link_local = a6([0xfe80, 0, 0, 0, 0, 0, 0, 0]);
    let (got, set) = sent.rule(&[
        Expr::Nfproto(V6),
        Expr::L4proto(58),
        icmp(&[130, 131, 132, 143]),
        addr(AddrField::Src, prefix6(link_local, 10)),
        Expr::Accept,
    ]);
    let mut mask = [0u8; 16];
    mask[0] = 0xff;
    mask[1] = 0xc0;
    let want = vec![
        meta(META_NFPROTO),
        cmp(EQ, &[10]),
        meta(META_L4PROTO),
        cmp(EQ, &[58]),
        payload(TRANSPORT, 0, 1),
        lookup("__set%d", set.expect("an anonymous set")),
        payload(NETWORK, 8, 16),
        bitwise(&mask),
        cmp(EQ, &link_local),
        accept(),
    ];
    assert_eq!(got, want);
}

#[test]
fn a_named_set_lookup_carries_the_name_and_the_set_id_plus_one() {
    let sent = Sent::of(&variants());
    for (family, nfproto, l4, field, set_id, name, offset, len) in [
        (V4, 2u8, 6u8, AddrField::Src, 0u16, "s_v4", 12u32, 4u32),
        (V6, 10, 6, AddrField::Src, 1, "s_v6", 8, 16),
        (V4, 2, 17, AddrField::Dst, 0, "s_v4", 16, 4),
        (V6, 10, 17, AddrField::Dst, 1, "s_v6", 24, 16),
    ] {
        let at = sent
            .plan
            .rules()
            .iter()
            .position(|r| {
                r.exprs().contains(&Expr::L4proto(l4))
                    && r.exprs().contains(&in_set(field, family, set_id))
            })
            .expect("a set rule");
        let (got, _) = sent.nth(at);
        let want = [
            meta(META_NFPROTO),
            cmp(EQ, &[nfproto]),
            meta(META_L4PROTO),
            cmp(EQ, &[l4]),
            payload(NETWORK, offset, len),
            lookup(name, u32::from(set_id) + 1),
        ];
        assert_eq!(got[..want.len()], want, "{name} {field:?}");
    }
}

#[test]
fn one_icmp_type_is_a_comparison() {
    let sent = Sent::of(&variants());
    for (family, nfproto, l4, kind) in [(V4, 2u8, 1u8, 8u8), (V6, 10, 58, 128)] {
        let (got, _) = sent.rule(&[
            Expr::Nfproto(family),
            Expr::L4proto(l4),
            icmp(&[kind]),
            Expr::Counter,
            Expr::Accept,
        ]);
        let want = vec![
            meta(META_NFPROTO),
            cmp(EQ, &[nfproto]),
            meta(META_L4PROTO),
            cmp(EQ, &[l4]),
            payload(TRANSPORT, 0, 1),
            cmp(EQ, &[kind]),
            counter(),
            accept(),
        ];
        assert_eq!(got, want, "{family:?}");
    }
}

/// Spec §25: the fixed lists of `input` (rules 12 and 13 here) are anonymous
/// sets, each created just before its rule.
#[test]
fn several_icmp_types_of_a_fixed_rule_are_a_lookup_in_the_set_just_before() {
    let sent = Sent::of(&variants());
    let cases: [(Family, u8, u8, &[u8]); 2] = [
        (V4, 2, 1, &[3, 8, 11, 12]),
        (V6, 10, 58, &[1, 2, 3, 4, 128]),
    ];
    for (family, nfproto, l4, list) in cases {
        let (got, set) = sent.rule(&[
            Expr::Nfproto(family),
            Expr::L4proto(l4),
            icmp(list),
            Expr::Accept,
        ]);
        let want = vec![
            meta(META_NFPROTO),
            cmp(EQ, &[nfproto]),
            meta(META_L4PROTO),
            cmp(EQ, &[l4]),
            payload(TRANSPORT, 0, 1),
            lookup("__set%d", set.expect("an anonymous set")),
            accept(),
        ];
        assert_eq!(got, want, "{family:?}");
    }
}

/// Spec §25, ADR 0002 "Netlink encoding": a record's list is a lookup in the
/// shared set `ICMP_<index + 1>` with the set ID `number of SetDecls + index +
/// 1`, and no anonymous set precedes the rule. `variants()` has two named sets.
#[test]
fn several_icmp_types_of_a_record_are_a_lookup_in_a_shared_set() {
    let sent = Sent::of(&variants());
    let cases: [(Family, u8, u8, u16); 2] = [(V4, 2, 1, 0), (V6, 10, 58, 1)];
    for (family, nfproto, l4, index) in cases {
        let (got, anonymous) = sent.rule(&[
            Expr::Nfproto(family),
            Expr::L4proto(l4),
            Expr::IcmpTypeInSet { index },
            Expr::Counter,
            Expr::Accept,
        ]);
        let want = vec![
            meta(META_NFPROTO),
            cmp(EQ, &[nfproto]),
            meta(META_L4PROTO),
            cmp(EQ, &[l4]),
            payload(TRANSPORT, 0, 1),
            lookup(&format!("ICMP_{}", index + 1), 3 + u32::from(index)),
            counter(),
            accept(),
        ];
        assert_eq!(got, want, "{family:?}");
        assert_eq!(anonymous, None, "{family:?}");
    }
}

/// Input rule 4: the hop limit is byte 7 of the IPv6 header.
#[test]
fn the_hop_limit_is_compared() {
    let sent = Sent::of(&variants());
    let (got, set) = sent.rule(&[
        Expr::Nfproto(V6),
        Expr::L4proto(58),
        icmp(&[133, 134, 135, 136]),
        Expr::Hoplimit(255),
        Expr::Accept,
    ]);
    let want = vec![
        meta(META_NFPROTO),
        cmp(EQ, &[10]),
        meta(META_L4PROTO),
        cmp(EQ, &[58]),
        payload(TRANSPORT, 0, 1),
        lookup("__set%d", set.expect("an anonymous set")),
        payload(NETWORK, 7, 1),
        cmp(EQ, &[255]),
        accept(),
    ];
    assert_eq!(got, want);
}

#[test]
fn limit_log_and_counter() {
    let sent = Sent::of(&variants());
    let want = vec![
        meta(META_L4PROTO),
        cmp(EQ, &[6]),
        payload(TRANSPORT, 2, 2),
        cmp(EQ, &23u16.to_be_bytes()),
        limit(),
        log("SURMA-TEAM-0909090909090909 "),
    ];
    assert_eq!(sent.limited(ChainName::TeamIn), want);

    let deny = vec![limit(), log("SURMA-DENIED "), drop_verdict()];
    assert_eq!(sent.limited(ChainName::Input), deny);

    // The marker rule.
    assert_eq!(sent.nth(0).0, [counter()]);
}

#[test]
fn reject_is_a_tcp_reset_or_port_unreachable() {
    let sent = Sent::of(&variants());
    for (l4, dport, expr, kernel) in [
        (6u8, 25u16, Expr::RejectTcpReset, reject_tcp_reset()),
        (
            17,
            53,
            Expr::RejectPortUnreachable,
            reject_port_unreachable(),
        ),
    ] {
        let (got, _) = sent.rule(&[
            Expr::L4proto(l4),
            port(PortField::Dst, dport, dport),
            Expr::Counter,
            expr,
        ]);
        let want = vec![
            meta(META_L4PROTO),
            cmp(EQ, &[l4]),
            payload(TRANSPORT, 2, 2),
            cmp(EQ, &dport.to_be_bytes()),
            counter(),
            kernel,
        ];
        assert_eq!(got, want, "{expr:?}");
    }
}

fn mask_of(len: u8, bytes: usize) -> Vec<u8> {
    (0..bytes)
        .map(|i| match usize::from(len).saturating_sub(i * 8).min(8) {
            0 => 0,
            bits => 0xff << (8 - bits),
        })
        .collect()
}

fn address_load(family: Family, field: AddrField) -> Node {
    match (family, field) {
        (Family::Ipv4, AddrField::Src) => payload(NETWORK, 12, 4),
        (Family::Ipv4, AddrField::Dst) => payload(NETWORK, 16, 4),
        (Family::Ipv6, AddrField::Src) => payload(NETWORK, 8, 16),
        (Family::Ipv6, AddrField::Dst) => payload(NETWORK, 24, 16),
    }
}

/// The table "Plan expression to kernel expressions" of ADR 0002.
fn kernel_exprs(x: Expr, sets: &[SetDecl], anonymous: Option<u32>) -> Vec<Node> {
    let word = |key: u32, v: u32| vec![meta(key), cmp(EQ, &v.to_ne_bytes())];
    match x {
        Expr::Nfproto(f) => {
            let n = match f {
                Family::Ipv4 => 2,
                Family::Ipv6 => 10,
            };
            vec![meta(META_NFPROTO), cmp(EQ, &[n])]
        }
        Expr::L4proto(p) => vec![meta(META_L4PROTO), cmp(EQ, &[p])],
        Expr::Addr { field, prefix } => {
            let (bytes, full) = match prefix.family {
                Family::Ipv4 => (4, 32),
                Family::Ipv6 => (16, 128),
            };
            let mut v = vec![address_load(prefix.family, field)];
            if prefix.len < full {
                v.push(bitwise(&mask_of(prefix.len, bytes)));
            }
            v.push(cmp(EQ, &prefix.addr[..bytes]));
            v
        }
        Expr::AddrInSet {
            field,
            family,
            set_id,
        } => {
            let set = sets.iter().find(|s| s.id == set_id).expect("declared");
            vec![
                address_load(family, field),
                lookup(set.name(), u32::from(set_id) + 1),
            ]
        }
        Expr::Port { field, first, last } => {
            let offset = match field {
                PortField::Src => 0,
                PortField::Dst => 2,
            };
            let load = payload(TRANSPORT, offset, 2);
            if first == last {
                vec![load, cmp(EQ, &first.to_be_bytes())]
            } else {
                vec![load, range(first, last)]
            }
        }
        Expr::IcmpType { types } => {
            let list: Vec<u8> = (0..=255u8)
                .filter(|t| types[usize::from(t / 8)] & (1 << (t % 8)) != 0)
                .collect();
            let load = payload(TRANSPORT, 0, 1);
            match list[..] {
                [one] => vec![load, cmp(EQ, &[one])],
                _ => vec![load, lookup("__set%d", anonymous.expect("a set"))],
            }
        }
        Expr::IcmpTypeInSet { index } => {
            let id = u32::try_from(sets.len()).unwrap() + u32::from(index) + 1;
            vec![
                payload(TRANSPORT, 0, 1),
                lookup(&format!("ICMP_{}", index + 1), id),
            ]
        }
        Expr::Hoplimit(n) => vec![payload(NETWORK, 7, 1), cmp(EQ, &[n])],
        Expr::CtState(m) => vec![ct(), bitwise(&m.to_ne_bytes()), cmp(NEQ, &[0; 4])],
        Expr::Iif(i) => word(META_IIF, i),
        Expr::Oif(i) => word(META_OIF, i),
        Expr::SkUid(u) => word(META_SKUID, u),
        Expr::Counter => vec![counter()],
        Expr::Limit => vec![limit()],
        Expr::Log(p) => vec![log(p.as_str())],
        Expr::Accept => vec![accept()],
        Expr::Drop => vec![drop_verdict()],
        Expr::Jump(c) => vec![immediate(NFT_JUMP, Some(c.as_str()))],
        Expr::RejectTcpReset => vec![reject_tcp_reset()],
        Expr::RejectPortUnreachable => vec![reject_port_unreachable()],
    }
}

fn assert_every_rule(plan: &Plan, out: &[u8], sets: &[SetDecl], what: &str) {
    let list = messages(out);
    assert_eq!(of_type(&list, NEWRULE).len(), plan.rules().len(), "{what}");
    for (i, rule) in plan.rules().iter().enumerate() {
        let anonymous = anonymous_before(&list, i);
        let want: Vec<Node> = rule
            .exprs()
            .iter()
            .flat_map(|x| kernel_exprs(*x, sets, anonymous))
            .collect();
        assert_eq!(expressions(&list, i), want, "{what}, rule {i}");
    }
}

/// Every rule of every kind of plan, not only the ones picked above.
#[test]
fn every_rule_is_sent_as_the_table_says() {
    for (what, rs) in [
        ("variants", variants()),
        ("reference", Rs::vector("reference")),
        ("audit_mode", Rs::vector("audit_mode")),
    ] {
        let sent = Sent::of(&rs);
        assert_every_rule(&sent.plan, &sent.out, &rs.sets, what);
    }

    let h = host();
    let mut plan = Plan::new(DEFAULT_LIMITS, &h);
    plan.build_failsafe(
        &h,
        &Marker {
            generation: 1,
            schema: 1,
            mode: Mode::Enforce,
            failsafe: true,
            digest: [0x22; 32],
        },
    );
    let batch = Batch {
        plan: &plan,
        sets: &[],
        elements: &[],
    };
    let mut out = Vec::new();
    encode_batch(&batch, 1, &mut out).unwrap();
    assert_every_rule(&plan, &out, &[], "failsafe");
}

// ---------------------------------------------------------------------------
// Shared ICMP sets (spec §25 "The batch"; ADR 0002 U2, "Netlink encoding")
// ---------------------------------------------------------------------------

type Elements = Vec<(Vec<u8>, bool)>;

/// (set ID, elements in order) of each NEWSETELEM of the set `name`.
fn element_messages(list: &[Msg<'_>], name: &str) -> Vec<(u32, Elements)> {
    of_type(list, NEWSETELEM)
        .into_iter()
        .filter(|m| text(find(&attributes(m), ELEM_LIST_SET).unwrap()) == name)
        .map(|m| {
            let id = be32(find(&attributes(m), ELEM_LIST_SET_ID).unwrap());
            (id, elements_of(m))
        })
        .collect()
}

/// One-byte keys without the interval flag, one per type.
fn keys(list: &[u8]) -> Elements {
    list.iter().map(|t| (vec![*t], false)).collect()
}

/// Two named sets, then records with lists: `ICMP_1` is used by two rules.
fn shared_ruleset() -> Rs {
    let sets = [(4, "s_v4".to_string()), (6, "s_v6".to_string())];
    let elements = [
        (0, 4, 24, a4([10, 1, 1, 0])),
        (1, 6, 64, a6([0x2001, 0x0db8, 1, 0, 0, 0, 0, 0])),
    ];
    let rules = [
        R::new(1, PLATFORM, IN, ACCEPT, TCP)
            .with_src(M::Set(0))
            .dport(22, 22),
        R::new(2, TENANT, IN, ACCEPT, ICMP).icmp(&[13, 0, 8]),
        R::new(3, TEAM, IN, LOG_DROP, ICMPV6).icmp(&[129, 128]),
        R::new(4, TEAM, OUT, ACCEPT, ICMP).icmp(&[0, 8, 13]),
        R::new(5, TEAM, OUT, DROP, TCP).with_dst(M::Set(1)),
    ];
    Rs::from_bytes(&ruleset_bytes(9, ENFORCE, &sets, &elements, &rules))
}

/// Spec §25 The batch: after the ruleset's named sets and before the first
/// NEWCHAIN, each shared set is a NEWSET and one NEWSETELEM; its flags are
/// exactly the constant flag; key type 14 for ICMP, 29 for ICMPv6, length 1;
/// IDs continue from the ruleset's sets and the anonymous sets follow.
#[test]
fn shared_icmp_sets_follow_the_named_sets_and_come_before_the_chains() {
    let sent = Sent::of(&shared_ruleset());
    let list = messages(&sent.out);
    let kinds: Vec<u16> = list[1..list.len() - 1]
        .iter()
        .map(|m| m.ty & 0xff)
        .collect();

    assert_eq!(&kinds[..3], [NEWTABLE, DELTABLE, NEWTABLE]);
    for two in kinds[3..11].chunks(2) {
        assert_eq!(two, [NEWSET, NEWSETELEM], "a named or shared set");
    }
    assert_eq!(&kinds[11..20], [NEWCHAIN; 9]);
    for m in &list[4..12] {
        assert_eq!(m.flags & !NLM_F_ACK, NLM_F_REQUEST | NLM_F_CREATE);
    }

    let sets = set_messages(&list);
    let want = [
        ("s_v4", SET_INTERVAL, 7, 4, 1),
        ("s_v6", SET_INTERVAL, 8, 16, 2),
        ("ICMP_1", SET_CONSTANT, 14, 1, 3),
        ("ICMP_2", SET_CONSTANT, 29, 1, 4),
        ("__set%d", SET_ANONYMOUS_CONSTANT, 29, 1, 5),
        ("__set%d", SET_ANONYMOUS_CONSTANT, 29, 1, 6),
        ("__set%d", SET_ANONYMOUS_CONSTANT, 14, 1, 7),
        ("__set%d", SET_ANONYMOUS_CONSTANT, 29, 1, 8),
    ];
    assert_eq!(sets.len(), want.len());
    for (got, want) in sets.iter().zip(want) {
        assert_eq!((got.0.as_str(), got.1, got.2, got.3, got.4), want);
    }

    // The two lists, one message each, with the set's name and ID.
    let first = element_messages(&list, "ICMP_1");
    assert_eq!(first, [(3, keys(&[0, 8, 13]))]);
    let second = element_messages(&list, "ICMP_2");
    assert_eq!(second, [(4, keys(&[128, 129]))]);
}

/// Every rule of a shared list looks it up by the set's name and ID, after the
/// load of the type, and no anonymous set precedes it.
#[test]
fn rules_look_up_the_shared_set_by_name_and_id() {
    let sent = Sent::of(&shared_ruleset());
    let list = messages(&sent.out);

    let mut uses = Vec::new();
    for (i, rule) in sent.plan.rules().iter().enumerate() {
        for x in rule.exprs() {
            let Expr::IcmpTypeInSet { index } = x else {
                continue;
            };
            let want = [
                payload(TRANSPORT, 0, 1),
                lookup(&format!("ICMP_{}", index + 1), 2 + u32::from(*index) + 1),
            ];
            let got = expressions(&list, i);
            assert!(got.windows(2).any(|w| w == want), "rule {i}: {got:?}");
            assert_eq!(anonymous_before(&list, i), None, "rule {i}");
            uses.push(*index);
        }
    }
    // tenant_in, the LOG_DROP pair in team_in, team_out.
    assert_eq!(uses, [0, 1, 1, 0]);
}

/// The sets are sent in number order, which is not the order of their names
/// as text, and the tenth is `ICMP_10`.
#[test]
fn the_tenth_shared_set_is_icmp_10_and_the_sets_are_in_number_order() {
    let rs = Rs::from_bytes(&ruleset_bytes(3, ENFORCE, &[], &[], &pair_records(10)));
    let sent = Sent::of(&rs);
    let list = messages(&sent.out);

    let shared: Vec<(String, u32, u32)> = set_messages(&list)
        .into_iter()
        .filter(|s| s.1 == SET_CONSTANT)
        .map(|s| (s.0, s.2, s.4))
        .collect();
    let want: Vec<(String, u32, u32)> = (1..=10).map(|n| (format!("ICMP_{n}"), 29, n)).collect();
    assert_eq!(shared, want);

    // pair(9) is types 0 and 137.
    let tenth = element_messages(&list, "ICMP_10");
    assert_eq!(tenth, [(10, keys(&[0, 137]))]);
    let at = sent
        .plan
        .rules()
        .iter()
        .position(|r| r.exprs().contains(&Expr::IcmpTypeInSet { index: 9 }))
        .unwrap();
    assert!(expressions(&list, at).contains(&lookup("ICMP_10", 10)));
}

/// Spec §25: the four lists of `input` stay anonymous even if a record has the
/// same list; the record's list is a shared set and comes first.
#[test]
fn a_record_with_the_list_of_a_fixed_rule_does_not_use_its_anonymous_set() {
    let mut r = R::new(1, TEAM, IN, ACCEPT, ICMPV6);
    r.types = types(&[133, 134, 135, 136]);
    let rs = Rs::from_bytes(&ruleset_bytes(3, ENFORCE, &[], &[], &[r]));
    let sent = Sent::of(&rs);
    let list = messages(&sent.out);

    let flags: Vec<u32> = set_messages(&list).iter().map(|s| s.1).collect();
    let anon = SET_ANONYMOUS_CONSTANT;
    let want = [SET_CONSTANT, anon, anon, anon, anon];
    assert_eq!(flags, want);
    let shared = element_messages(&list, "ICMP_1");
    assert_eq!(shared, [(1, keys(&[133, 134, 135, 136]))]);
    assert_every_rule(&sent.plan, &sent.out, &rs.sets, "both kinds");
}

/// A list of all 256 types is one NEWSETELEM of 256 one-byte keys, ascending.
#[test]
fn a_list_of_all_256_types_is_one_message_in_ascending_order() {
    let mut r = R::new(1, TEAM, IN, DROP, ICMPV6);
    r.types = [0xff; 32];
    let rs = Rs::from_bytes(&ruleset_bytes(3, ENFORCE, &[], &[], &[r]));
    let sent = Sent::of(&rs);
    let list = messages(&sent.out);

    let sets = set_messages(&list);
    let shared: Vec<_> = sets.iter().filter(|s| s.1 == SET_CONSTANT).collect();
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].0, "ICMP_1");
    assert_eq!((shared[0].2, shared[0].3, shared[0].4), (29, 1, 1));

    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(element_messages(&list, "ICMP_1"), [(1, keys(&all))]);
}

/// The (set name, set ID) of every `lookup` among the kernel expressions of a
/// rule, in order.
fn lookups_of(exprs: &[Node]) -> Vec<(String, u32)> {
    let mut out = Vec::new();
    for e in exprs {
        let Node::Nest(1, parts) = e else { continue };
        let [Node::Leaf(1, kind), Node::Nest(2, fields)] = parts.as_slice() else {
            continue;
        };
        if text(kind) != "lookup" {
            continue;
        }
        let mut name = None;
        let mut id = None;
        for f in fields {
            match f {
                Node::Leaf(1, v) => name = Some(text(v).to_string()),
                Node::Leaf(4, v) => id = Some(be32(v)),
                _ => {}
            }
        }
        out.push((name.expect("a set name"), id.expect("a set ID")));
    }
    out
}

/// What the batch says about one set: its flags, key type and length, and the
/// keys of all its NEWSETELEM messages.
struct SentSet {
    name: String,
    flags: u32,
    key_type: u32,
    key_len: u32,
    keys: Vec<Vec<u8>>,
}

/// Spec §25 (shared ICMP sets, the batch), ADR 0002 U2: at the limits, 1024
/// named sets and 2048 records with 2048 distinct lists of two types, every
/// rule of every record looks up the set that holds exactly its record's
/// types, by name and by set ID alike, and for a LOG_DROP both rules do.
/// Neighbouring records mix directions and both protocols, so the order of
/// the rules sent is not the order of the records. The expected set is never
/// derived from an index: the rule is found by its comment, and the set by
/// what the batch says about it.
#[test]
fn at_the_limits_every_rule_looks_up_the_set_of_its_own_list() {
    use std::collections::HashMap;

    const NAMED: usize = 1024;
    const LISTS: usize = 2048;
    const ANONYMOUS: usize = 4;

    let sets: Vec<(u8, String)> = (0..NAMED).map(|i| (6, format!("s{i:030}"))).collect();
    let elements: Vec<Elem> = (0..NAMED)
        .map(|s| {
            let s = u16::try_from(s).unwrap();
            (s, 6, 128, a6([0x2001, 0x0db8, s, 0, 0, 0, 0, 0]))
        })
        .collect();
    let records: Vec<R> = (0..LISTS)
        .map(|i| {
            let protocol = if (i / 2).is_multiple_of(2) {
                ICMP
            } else {
                ICMPV6
            };
            let direction = if i.is_multiple_of(2) { IN } else { OUT };
            // Rules are grouped by layer (spec §20 Canonical order).
            let layer = [PLATFORM, TENANT, TEAM][i * 3 / LISTS];
            let action = if i.is_multiple_of(5) {
                LOG_DROP
            } else if i.is_multiple_of(2) {
                ACCEPT
            } else {
                DROP
            };
            let mut r = R::new(1, layer, direction, action, protocol)
                .with_label("x")
                .icmp(&pair(i));
            r.rule_id = u64::try_from(i + 1).unwrap().to_be_bytes();
            r
        })
        .collect();
    let rs = Rs::from_bytes(&ruleset_bytes(7, ENFORCE, &sets, &elements, &records));
    assert_eq!(rs.sets.len(), NAMED);
    assert_eq!(rs.rules.len(), LISTS);

    let out = encode_rs(&rs);
    let list = messages(&out);

    // The sets, from the messages only.
    let mut by_id: HashMap<u32, SentSet> = HashMap::new();
    let mut by_name: HashMap<String, u32> = HashMap::new();
    let mut emitted: Vec<u32> = Vec::new();
    for m in &list {
        if m.ty == nft_type(NEWSET) {
            let a = attributes(m);
            let id = be32(find(&a, SET_ID).unwrap());
            let name = text(find(&a, SET_NAME).unwrap()).to_string();
            let flags = be32(find(&a, SET_FLAGS).unwrap());
            if flags & 1 == 0 {
                assert!(by_name.insert(name.clone(), id).is_none(), "{name} twice");
            }
            let set = SentSet {
                name,
                flags,
                key_type: be32(find(&a, SET_KEY_TYPE).unwrap()),
                key_len: be32(find(&a, SET_KEY_LEN).unwrap()),
                keys: Vec::new(),
            };
            assert!(by_id.insert(id, set).is_none(), "set ID {id} twice");
            emitted.push(id);
        } else if m.ty == nft_type(NEWSETELEM) {
            let a = attributes(m);
            let id = be32(find(&a, ELEM_LIST_SET_ID).unwrap());
            let set = by_id.get_mut(&id).expect("elements follow their set");
            assert_eq!(text(find(&a, ELEM_LIST_SET).unwrap()), set.name);
            for (key, end) in elements_of(m) {
                if set.flags == SET_CONSTANT {
                    assert!(!end, "no interval end in {}", set.name);
                }
                set.keys.push(key);
            }
        }
    }
    let total = NAMED + LISTS + ANONYMOUS;
    assert_eq!(
        emitted,
        (1..=u32::try_from(total).unwrap()).collect::<Vec<_>>()
    );
    let of_flags = |flags: u32| by_id.values().filter(|s| s.flags == flags).count();
    assert_eq!(of_flags(SET_INTERVAL), NAMED);
    assert_eq!(of_flags(SET_CONSTANT), LISTS);
    assert_eq!(of_flags(SET_ANONYMOUS_CONSTANT), ANONYMOUS);

    // The rules: find each record's rules by their comment.
    let by_comment: HashMap<String, usize> = records
        .iter()
        .enumerate()
        .map(|(i, r)| (format!("x {}", hex_of(&r.rule_id)), i))
        .collect();
    let mut seen = vec![0usize; LISTS];
    let mut numbers: HashMap<String, usize> = HashMap::new();
    let mut first_use: Vec<usize> = Vec::new();
    for m in of_type(&list, NEWRULE) {
        let a = attributes(m);
        let Some(userdata) = find(&a, RULE_USERDATA) else {
            continue;
        };
        let comment = std::str::from_utf8(&userdata[2..userdata.len() - 1]).unwrap();
        let Some(&i) = by_comment.get(comment) else {
            continue;
        };
        let r = &records[i];
        seen[i] += 1;

        let layer = ["platform", "tenant", "team"][usize::from(r.layer) - 1];
        let way = if r.direction == IN { "in" } else { "out" };
        assert_eq!(
            text(find(&a, RULE_CHAIN).unwrap()),
            format!("{layer}_{way}"),
            "record {i}"
        );

        let exprs = tree(&m.body[4..])
            .into_iter()
            .find_map(|n| match n {
                Node::Nest(RULE_EXPRESSIONS, list) => Some(list),
                _ => None,
            })
            .expect("nested NFTA_RULE_EXPRESSIONS");
        let found = lookups_of(&exprs);
        assert_eq!(found.len(), 1, "record {i}: {found:?}");
        let (name, id) = &found[0];

        // By name and by ID, the same set.
        let named = *by_name.get(name).unwrap_or_else(|| panic!("no set {name}"));
        assert_eq!(named, *id, "record {i}: {name} by name and by ID");
        let set = &by_id[id];

        // Its content is the record's list, with the key type of its protocol.
        let want_type = if r.protocol == ICMP { 14 } else { 29 };
        assert_eq!(set.flags, SET_CONSTANT, "record {i}");
        assert_eq!((set.key_type, set.key_len), (want_type, 1), "record {i}");
        let mut got: Vec<u8> = set.keys.iter().map(|k| k[0]).collect();
        assert!(set.keys.iter().all(|k| k.len() == 1), "record {i}");
        got.sort_unstable();
        assert_eq!(got, type_list(&r.types), "record {i}: {name}");

        // Names and IDs follow the order of the first use in the rules sent.
        let next = numbers.len() + 1;
        let n = *numbers.entry(name.clone()).or_insert_with(|| {
            first_use.push(i);
            next
        });
        assert_eq!(*name, format!("ICMP_{n}"), "record {i}");
        assert_eq!(usize::try_from(*id).unwrap(), NAMED + n, "record {i}");
    }

    for (i, r) in records.iter().enumerate() {
        let want = if r.action == LOG_DROP { 2 } else { 1 };
        assert_eq!(seen[i], want, "rules of record {i}");
    }
    assert_eq!(numbers.len(), LISTS, "one set for each distinct list");
    assert!(
        first_use.windows(2).any(|w| w[0] > w[1]),
        "the order of the rules sent must differ from the order of the records"
    );
}
