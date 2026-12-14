//! The translation from a verified ruleset and the host configuration to a
//! `Plan` (spec §25 Translation, "Comments, log prefixes and the marker";
//! §42 Failsafe batch; ADR 0002 sections 3, 4 and "Public API").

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
use surma_ipc::ruleset::{DEFAULT_LIMITS, Family, Mode, Prefix};
use surma_nft::{
    AddrField, Address, CHAINS, ChainName, ConfigError, Expr, HELPER_SCHEMA, Host, HostConfig,
    IcmpList, MAX_CONTROLLER_ADDRESSES, MAX_FAILSAFE_PREFIXES, Marker, Plan, Policy, PortField,
};

const FAM4: Family = Family::Ipv4;
const FAM6: Family = Family::Ipv6;

fn src(prefix: Prefix) -> Expr {
    Expr::Addr {
        field: AddrField::Src,
        prefix,
    }
}

fn dst(prefix: Prefix) -> Expr {
    Expr::Addr {
        field: AddrField::Dst,
        prefix,
    }
}

fn src_set(family: Family, set_id: u16) -> Expr {
    Expr::AddrInSet {
        field: AddrField::Src,
        family,
        set_id,
    }
}

fn dst_set(family: Family, set_id: u16) -> Expr {
    Expr::AddrInSet {
        field: AddrField::Dst,
        family,
        set_id,
    }
}

fn sport(first: u16, last: u16) -> Expr {
    Expr::Port {
        field: PortField::Src,
        first,
        last,
    }
}

fn dport(first: u16, last: u16) -> Expr {
    Expr::Port {
        field: PortField::Dst,
        first,
        last,
    }
}

fn icmp(list: &[u8]) -> Expr {
    Expr::IcmpType { types: types(list) }
}

/// A record's list: the shared ICMP set `ICMP_<index + 1>`.
fn icmp_set(index: u16) -> Expr {
    Expr::IcmpTypeInSet { index }
}

fn icmp_list(family: Family, list: &[u8]) -> IcmpList {
    IcmpList {
        family,
        types: types(list),
    }
}

/// `Plan::icmp_lists()[index]` is the list `list` of the protocol of `family`.
fn assert_list(plan: &Plan, index: usize, family: Family, list: &[u8]) {
    assert_eq!(
        plan.icmp_lists().get(index),
        Some(&icmp_list(family, list)),
        "set {}",
        index + 1
    );
}

fn full(a: &Address) -> Prefix {
    let len = match a.family {
        Family::Ipv4 => 32,
        Family::Ipv6 => 128,
    };
    Prefix {
        family: a.family,
        len,
        addr: a.addr,
    }
}

fn link_local() -> Prefix {
    prefix6(a6([0xfe80, 0, 0, 0, 0, 0, 0, 0]), 10)
}

/// The `input` chain of spec §25, rules 1-14.
fn input_rows(addresses: &[Address], ports: &[u16], enforce: bool) -> Vec<Row> {
    let c = ChainName::Input;
    let mut v = vec![
        row(c, &[Expr::CtState(1), Expr::Drop], None),
        row(c, &[Expr::Iif(1), Expr::Accept], None),
    ];
    for a in addresses {
        for p in ports {
            v.push(row(
                c,
                &[
                    Expr::Nfproto(a.family),
                    Expr::L4proto(6),
                    Expr::CtState(2),
                    src(full(a)),
                    sport(*p, *p),
                    Expr::Accept,
                ],
                None,
            ));
        }
    }
    v.push(row(
        c,
        &[
            Expr::Nfproto(FAM6),
            Expr::L4proto(58),
            icmp(&[133, 134, 135, 136]),
            Expr::Hoplimit(255),
            Expr::Accept,
        ],
        None,
    ));
    v.push(row(
        c,
        &[
            Expr::Nfproto(FAM6),
            Expr::L4proto(58),
            icmp(&[130, 131, 132, 143]),
            src(link_local()),
            Expr::Accept,
        ],
        None,
    ));
    v.push(row(
        c,
        &[
            Expr::Nfproto(FAM4),
            Expr::L4proto(17),
            sport(67, 67),
            dport(68, 68),
            Expr::Accept,
        ],
        None,
    ));
    v.push(row(
        c,
        &[
            Expr::Nfproto(FAM6),
            Expr::L4proto(17),
            src(link_local()),
            sport(547, 547),
            dport(546, 546),
            Expr::Accept,
        ],
        None,
    ));
    v.push(row(c, &[Expr::Jump(ChainName::PlatformIn)], None));
    v.push(row(c, &[Expr::CtState(6), Expr::Accept], None));
    v.push(row(c, &[Expr::Jump(ChainName::TenantIn)], None));
    v.push(row(c, &[Expr::Jump(ChainName::TeamIn)], None));
    v.push(row(
        c,
        &[
            Expr::Nfproto(FAM4),
            Expr::L4proto(1),
            icmp(&[3, 8, 11, 12]),
            Expr::Accept,
        ],
        None,
    ));
    v.push(row(
        c,
        &[
            Expr::Nfproto(FAM6),
            Expr::L4proto(58),
            icmp(&[1, 2, 3, 4, 128]),
            Expr::Accept,
        ],
        None,
    ));
    v.push(if enforce {
        log_row(c, &[Expr::Limit], "SURMA-DENIED ", &[Expr::Drop], None)
    } else {
        log_row(c, &[Expr::Limit], "SURMA-WOULD-DROP ", &[], None)
    });
    v
}

/// The `output` chain of spec §25, rules 1-6.
fn output_rows(addresses: &[Address], ports: &[u16]) -> Vec<Row> {
    let c = ChainName::Output;
    let mut v = vec![row(c, &[Expr::Oif(1), Expr::Accept], None)];
    for a in addresses {
        for p in ports {
            v.push(row(
                c,
                &[
                    Expr::Nfproto(a.family),
                    Expr::L4proto(6),
                    Expr::SkUid(AGENT_UID),
                    dst(full(a)),
                    dport(*p, *p),
                    Expr::Accept,
                ],
                None,
            ));
        }
    }
    v.push(row(c, &[Expr::Jump(ChainName::PlatformOut)], None));
    v.push(row(c, &[Expr::CtState(6), Expr::Accept], None));
    v.push(row(c, &[Expr::Jump(ChainName::TenantOut)], None));
    v.push(row(c, &[Expr::Jump(ChainName::TeamOut)], None));
    v
}

fn meta_row(text: &str) -> Row {
    row(ChainName::Meta, &[Expr::Counter], Some(text))
}

/// The whole expected plan: marker rule, layer chains, base chains.
fn whole_plan(marker: &str, layers: Vec<Row>, enforce: bool) -> Vec<Row> {
    let mut v = vec![meta_row(marker)];
    v.extend(layers);
    v.extend(input_rows(&sorted_addresses(), &SORTED_PORTS, enforce));
    v.extend(output_rows(&sorted_addresses(), &SORTED_PORTS));
    v
}

fn built(host: &Host, rs: &Rs) -> Plan {
    let mut plan = Plan::new(DEFAULT_LIMITS, host);
    plan.build_ruleset(host, &rs.view());
    plan
}

/// Compares rule by rule first, so that a failure names the rule.
fn assert_rows(plan: &Plan, want: &[Row]) {
    let got = rows(plan.rules());
    for (i, (g, w)) in got.iter().zip(want).enumerate() {
        assert_eq!(g, w, "rule {i}");
    }
    assert_eq!(got.len(), want.len(), "number of rules");
}

fn assert_policies(plan: &Plan, input: Policy) {
    assert_eq!(plan.policy(ChainName::Input), Some(input));
    assert_eq!(plan.policy(ChainName::Output), Some(Policy::Accept));
    for c in [
        ChainName::Meta,
        ChainName::PlatformIn,
        ChainName::PlatformOut,
        ChainName::TenantIn,
        ChainName::TenantOut,
        ChainName::TeamIn,
        ChainName::TeamOut,
    ] {
        assert_eq!(plan.policy(c), None, "{c:?} is not a base chain");
    }
}

// ---------------------------------------------------------------------------
// Chains and constants
// ---------------------------------------------------------------------------

/// Spec §25 Translation: nine chains, always in this order.
#[test]
fn chains_are_the_nine_of_the_spec_in_order() {
    let names: Vec<&str> = CHAINS.iter().map(|c| c.as_str()).collect();
    assert_eq!(
        names,
        [
            "surma_meta",
            "platform_in",
            "platform_out",
            "tenant_in",
            "tenant_out",
            "team_in",
            "team_out",
            "input",
            "output"
        ]
    );
    assert_eq!(ChainName::Meta.as_str(), "surma_meta");
    assert_eq!(ChainName::Input.as_str(), "input");
}

#[test]
fn schema_and_bootstrap_limits_have_the_spec_values() {
    assert_eq!(HELPER_SCHEMA, 1);
    assert_eq!(MAX_CONTROLLER_ADDRESSES, 16);
    assert_eq!(MAX_FAILSAFE_PREFIXES, 64);
}

// ---------------------------------------------------------------------------
// Vectors
// ---------------------------------------------------------------------------

/// Spec §25 Translation over the shared `reference` vector: every chain,
/// expression and comment.
#[test]
fn reference_vector_translates_rule_for_rule() {
    let rs = Rs::vector("reference");
    let h = host();
    let plan = built(&h, &rs);

    let pin = ChainName::PlatformIn;
    let pout = ChainName::PlatformOut;
    let tin = ChainName::TenantIn;
    let team = ChainName::TeamIn;
    let team_out = ChainName::TeamOut;
    let telnet = Some("telnet 3b6f8d2e1c0a9475");

    let layers = vec![
        row(
            pin,
            &[
                Expr::Nfproto(FAM4),
                Expr::L4proto(6),
                src_set(FAM4, 0),
                dport(22, 22),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("mgmt-ssh 6f1c2a9e0b7d4e11"),
        ),
        row(
            pin,
            &[
                Expr::Nfproto(FAM6),
                Expr::L4proto(6),
                src_set(FAM6, 1),
                dport(22, 22),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("mgmt-ssh 6f1c2a9e0b7d4e11"),
        ),
        row(
            pin,
            &[
                Expr::Nfproto(FAM4),
                Expr::L4proto(6),
                src_set(FAM4, 2),
                dport(10050, 10050),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("zabbix-agent 90b4e2d15c3a7f08"),
        ),
        // Protocol ANY: no meta l4proto.
        row(
            pin,
            &[
                Expr::Nfproto(FAM4),
                src(prefix4([192, 0, 2, 66], 32)),
                Expr::Counter,
                Expr::Drop,
            ],
            Some("emergency-block e1d2c3b4a5968778"),
        ),
        row(
            pout,
            &[
                Expr::Nfproto(FAM4),
                Expr::L4proto(6),
                dst_set(FAM4, 2),
                dport(10051, 10051),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("zabbix-active 4c8d0f1e2a6b9357"),
        ),
        row(
            tin,
            &[
                Expr::Nfproto(FAM4),
                Expr::L4proto(6),
                src_set(FAM4, 3),
                dport(2049, 2049),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("nfs-tcp b2e5a8c1f0d34967"),
        ),
        row(
            tin,
            &[
                Expr::Nfproto(FAM4),
                Expr::L4proto(17),
                src_set(FAM4, 3),
                dport(2049, 2049),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("nfs-udp b2e5a8c1f0d34968"),
        ),
        row(
            team,
            &[
                Expr::Nfproto(FAM4),
                Expr::L4proto(6),
                src_set(FAM4, 4),
                dport(8443, 8443),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("app-https-lb 0d9e3b7a61c24f85"),
        ),
        // UDP with neither address: no family to match.
        row(
            team,
            &[
                Expr::L4proto(17),
                dport(60000, 61000),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("mosh 5a4b3c2d1e0f9a8b"),
        ),
        row(
            team,
            &[
                Expr::Nfproto(FAM6),
                Expr::L4proto(58),
                src(prefix6(a6([0x2001, 0x0db8, 0x0046, 0, 0, 0, 0, 0]), 48)),
                icmp(&[128]),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("ping6 7e21c4f9a0b3d6e8"),
        ),
        // LOG_DROP: the log rule has no verdict and no counter.
        log_row(
            team,
            &[Expr::L4proto(6), dport(23, 23), Expr::Limit],
            "SURMA-TEAM-3b6f8d2e1c0a9475 ",
            &[],
            telnet,
        ),
        row(
            team,
            &[Expr::L4proto(6), dport(23, 23), Expr::Counter, Expr::Drop],
            telnet,
        ),
        row(
            team_out,
            &[
                Expr::Nfproto(FAM4),
                Expr::L4proto(132),
                dst(prefix4([198, 51, 100, 0], 24)),
                sport(1024, 65535),
                dport(25, 25),
                Expr::Counter,
                Expr::RejectPortUnreachable,
            ],
            Some("sctp-reject c5a1e9d7b3f20864"),
        ),
    ];

    let marker = marker_text(42, 1, 'e', 0, &vector_digest("reference"));
    assert_rows(&plan, &whole_plan(&marker, layers, true));
    assert_policies(&plan, Policy::Drop);
}

fn mgmt_ssh_row() -> Row {
    row(
        ChainName::PlatformIn,
        &[
            Expr::Nfproto(FAM4),
            Expr::L4proto(6),
            src_set(FAM4, 0),
            dport(22, 22),
            Expr::Counter,
            Expr::Accept,
        ],
        Some("mgmt-ssh 6f1c2a9e0b7d4e11"),
    )
}

#[test]
fn minimal_vector_translates_in_enforce() {
    let rs = Rs::vector("minimal");
    let plan = built(&host(), &rs);
    let marker = marker_text(42, 1, 'e', 0, &vector_digest("minimal"));
    assert_rows(&plan, &whole_plan(&marker, vec![mgmt_ssh_row()], true));
    assert_policies(&plan, Policy::Drop);
}

/// Spec §19 Enforcement mode: AUDIT changes only the default deny.
#[test]
fn audit_mode_vector_logs_and_accepts_by_default() {
    let rs = Rs::vector("audit_mode");
    let plan = built(&host(), &rs);
    let marker = marker_text(43, 1, 'a', 0, &vector_digest("audit_mode"));
    assert_rows(&plan, &whole_plan(&marker, vec![mgmt_ssh_row()], false));
    assert_policies(&plan, Policy::Accept);
}

// ---------------------------------------------------------------------------
// Hand-built records
// ---------------------------------------------------------------------------

fn hand_ruleset() -> Rs {
    let sets = [(4, "s_v4".to_string()), (6, "s_v6".to_string())];
    let elements = [
        (0, 4, 24, a4([10, 1, 1, 0])),
        (1, 6, 64, a6([0x2001, 0x0db8, 1, 0, 0, 0, 0, 0])),
    ];
    let rules = [
        R::new(0x01, PLATFORM, IN, REJECT, TCP)
            .with_label("")
            .dport(8080, 8080),
        R::new(0x02, PLATFORM, IN, ACCEPT, TCP)
            .with_src(M::Prefix4([0, 0, 0, 0], 0))
            .dport(80, 80),
        R::new(0x03, PLATFORM, IN, LOG_DROP, UDP)
            .with_src(M::Set(0))
            .dport(53, 53),
        R::new(0x04, TENANT, OUT, DROP, ANY).with_dst(M::Prefix6([0; 16], 0)),
        R::new(0x05, TENANT, IN, ACCEPT, ICMP).icmp(&[0, 8, 13]),
        R::new(0x06, TENANT, IN, LOG_DROP, SCTP).with_dst(M::Set(1)),
        R::new(0x07, TEAM, IN, LOG_DROP, ICMPV6).icmp(&[128, 129]),
        R::new(0x08, TEAM, OUT, REJECT, UDP)
            .sport(1000, 1000)
            .dport(2000, 3000),
        R::new(0x09, TEAM, OUT, REJECT, ANY)
            .with_src(M::Prefix4([192, 0, 2, 0], 24))
            .with_dst(M::Set(0)),
        R::new(0x0a, TEAM, IN, ACCEPT, ICMPV6),
        R::new(0x0b, TEAM, IN, ACCEPT, TCP),
    ];
    Rs::from_bytes(&ruleset_bytes(9, ENFORCE, &sets, &elements, &rules))
}

/// Spec §25: the order and the conditions of each expression of a record rule,
/// REJECT by protocol, empty labels, /0 prefixes, ICMP type lists and the
/// LOG_DROP pair in every layer.
#[test]
fn records_translate_expression_by_expression() {
    let rs = hand_ruleset();
    let plan = built(&host(), &rs);

    let pin = ChainName::PlatformIn;
    let tin = ChainName::TenantIn;
    let tout = ChainName::TenantOut;
    let team = ChainName::TeamIn;
    let team_out = ChainName::TeamOut;

    let c3 = Some("r3 0303030303030303");
    let c6 = Some("r6 0606060606060606");
    let c7 = Some("r7 0707070707070707");
    let dns = [
        Expr::Nfproto(FAM4),
        Expr::L4proto(17),
        src_set(FAM4, 0),
        dport(53, 53),
    ];
    let sctp = [Expr::Nfproto(FAM6), Expr::L4proto(132), dst_set(FAM6, 1)];
    // The lists are shared ICMP sets, numbered in the order in which the rules
    // use them: tenant_in comes before team_in.
    let ping = [Expr::Nfproto(FAM6), Expr::L4proto(58), icmp_set(1)];
    let then = |base: &[Expr], tail: &[Expr]| [base, tail].concat();

    let layers = vec![
        // An empty label leaves the rule ID alone; REJECT of TCP is a reset.
        row(
            pin,
            &[
                Expr::L4proto(6),
                dport(8080, 8080),
                Expr::Counter,
                Expr::RejectTcpReset,
            ],
            Some("0101010101010101"),
        ),
        // A /0 prefix gives the family but no address match.
        row(
            pin,
            &[
                Expr::Nfproto(FAM4),
                Expr::L4proto(6),
                dport(80, 80),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("r2 0202020202020202"),
        ),
        log_row(
            pin,
            &then(&dns, &[Expr::Limit]),
            "SURMA-PLATFORM-0303030303030303 ",
            &[],
            c3,
        ),
        row(pin, &then(&dns, &[Expr::Counter, Expr::Drop]), c3),
        row(
            tin,
            &[
                Expr::Nfproto(FAM4),
                Expr::L4proto(1),
                icmp_set(0),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("r5 0505050505050505"),
        ),
        log_row(
            tin,
            &then(&sctp, &[Expr::Limit]),
            "SURMA-TENANT-0606060606060606 ",
            &[],
            c6,
        ),
        row(tin, &then(&sctp, &[Expr::Counter, Expr::Drop]), c6),
        row(
            tout,
            &[Expr::Nfproto(FAM6), Expr::Counter, Expr::Drop],
            Some("r4 0404040404040404"),
        ),
        log_row(
            team,
            &then(&ping, &[Expr::Limit]),
            "SURMA-TEAM-0707070707070707 ",
            &[],
            c7,
        ),
        row(team, &then(&ping, &[Expr::Counter, Expr::Drop]), c7),
        row(
            team,
            &[
                Expr::Nfproto(FAM6),
                Expr::L4proto(58),
                Expr::Counter,
                Expr::Accept,
            ],
            Some("r10 0a0a0a0a0a0a0a0a"),
        ),
        row(
            team,
            &[Expr::L4proto(6), Expr::Counter, Expr::Accept],
            Some("r11 0b0b0b0b0b0b0b0b"),
        ),
        // REJECT of anything but TCP is port-unreachable; a one-port range.
        row(
            team_out,
            &[
                Expr::L4proto(17),
                sport(1000, 1000),
                dport(2000, 3000),
                Expr::Counter,
                Expr::RejectPortUnreachable,
            ],
            Some("r8 0808080808080808"),
        ),
        row(
            team_out,
            &[
                Expr::Nfproto(FAM4),
                src(prefix4([192, 0, 2, 0], 24)),
                dst_set(FAM4, 0),
                Expr::Counter,
                Expr::RejectPortUnreachable,
            ],
            Some("r9 0909090909090909"),
        ),
    ];

    let marker = marker_text(9, 1, 'e', 0, &rs.digest);
    assert_rows(&plan, &whole_plan(&marker, layers, true));
    assert_eq!(plan.icmp_lists().len(), 2);
    assert_list(&plan, 0, FAM4, &[0, 8, 13]);
    assert_list(&plan, 1, FAM6, &[128, 129]);
}

// ---------------------------------------------------------------------------
// Shared ICMP sets (spec §25 Translation, "Shared ICMP sets"; ADR 0002 U2)
// ---------------------------------------------------------------------------

fn rs_of(rules: &[R]) -> Rs {
    Rs::from_bytes(&ruleset_bytes(5, ENFORCE, &[], &[], rules))
}

/// (chain, index) of every use of a shared ICMP set, in plan order.
fn uses(plan: &Plan) -> Vec<(ChainName, u16)> {
    plan.rules()
        .iter()
        .flat_map(|r| {
            r.exprs().iter().filter_map(move |x| match x {
                Expr::IcmpTypeInSet { index } => Some((r.chain(), *index)),
                _ => None,
            })
        })
        .collect()
}

/// A record of ICMP or ICMPv6 with the types `list`.
fn rec(id: u8, layer: u8, direction: u8, action: u8, protocol: u8, list: &[u8]) -> R {
    R::new(id, layer, direction, action, protocol).icmp(list)
}

/// The rule of the ACCEPT record `r<id>` in `chain`, with at most one ICMP
/// match.
fn icmp_row(chain: ChainName, id: u8, family: Family, l4: u8, list: Option<Expr>) -> Row {
    let mut exprs = vec![Expr::Nfproto(family), Expr::L4proto(l4)];
    exprs.extend(list);
    exprs.extend([Expr::Counter, Expr::Accept]);
    let comment = format!("r{id} {}", hex_of(&[id; 8]));
    row(chain, &exprs, Some(&comment))
}

/// Spec §25: one type is a comparison, two or more are a lookup in a shared
/// set, in the place the comparison had; no type matches any.
#[test]
fn one_type_stays_a_comparison_and_a_list_becomes_a_shared_set() {
    let rs = rs_of(&[
        rec(1, TENANT, IN, ACCEPT, ICMP, &[8]),
        rec(2, TENANT, IN, ACCEPT, ICMP, &[0, 8]),
        rec(3, TENANT, IN, ACCEPT, ICMPV6, &[128]),
        rec(4, TENANT, IN, ACCEPT, ICMPV6, &[128, 129]),
        rec(5, TENANT, IN, ACCEPT, ICMPV6, &[]),
    ]);
    let plan = built(&host(), &rs);

    let tin = ChainName::TenantIn;
    let layers = vec![
        icmp_row(tin, 1, FAM4, 1, Some(icmp(&[8]))),
        icmp_row(tin, 2, FAM4, 1, Some(icmp_set(0))),
        icmp_row(tin, 3, FAM6, 58, Some(icmp(&[128]))),
        icmp_row(tin, 4, FAM6, 58, Some(icmp_set(1))),
        icmp_row(tin, 5, FAM6, 58, None),
    ];
    let marker = marker_text(5, 1, 'e', 0, &rs.digest);
    assert_rows(&plan, &whole_plan(&marker, layers, true));
    assert_eq!(plan.icmp_lists().len(), 2);
    assert_list(&plan, 0, FAM4, &[0, 8]);
    assert_list(&plan, 1, FAM6, &[128, 129]);
}

/// The same list is one set whatever the layer, direction and action, and both
/// rules of a LOG_DROP pair use it. The order of the types in the record does
/// not matter, because it is a bitmap.
#[test]
fn one_list_in_every_layer_direction_and_action_is_one_set() {
    let rs = rs_of(&[
        rec(1, PLATFORM, IN, ACCEPT, ICMP, &[8, 0]),
        rec(2, PLATFORM, OUT, DROP, ICMP, &[0, 8]),
        rec(3, TENANT, IN, LOG_DROP, ICMP, &[8, 0]),
        rec(4, TEAM, OUT, ACCEPT, ICMP, &[0, 8]),
    ]);
    let plan = built(&host(), &rs);

    assert_eq!(plan.icmp_lists().len(), 1);
    assert_list(&plan, 0, FAM4, &[0, 8]);
    let want = [
        (ChainName::PlatformIn, 0),
        (ChainName::PlatformOut, 0),
        // The LOG_DROP pair: the log rule and the drop rule.
        (ChainName::TenantIn, 0),
        (ChainName::TenantIn, 0),
        (ChainName::TeamOut, 0),
    ];
    assert_eq!(uses(&plan), want);
}

/// Two lists are the same only with the same protocol.
#[test]
fn the_same_bitmap_for_icmp_and_icmpv6_is_two_sets() {
    let rs = rs_of(&[
        rec(1, TENANT, IN, ACCEPT, ICMP, &[8, 13]),
        rec(2, TENANT, IN, ACCEPT, ICMPV6, &[8, 13]),
        rec(3, TENANT, OUT, ACCEPT, ICMPV6, &[8, 13]),
        rec(4, TEAM, IN, ACCEPT, ICMP, &[8, 13]),
    ]);
    let plan = built(&host(), &rs);

    assert_eq!(plan.icmp_lists().len(), 2);
    assert_list(&plan, 0, FAM4, &[8, 13]);
    assert_list(&plan, 1, FAM6, &[8, 13]);
    let want = [
        (ChainName::TenantIn, 0),
        (ChainName::TenantIn, 1),
        (ChainName::TenantOut, 1),
        (ChainName::TeamIn, 0),
    ];
    assert_eq!(uses(&plan), want);
}

/// A list with one type more, or one other, is another set.
#[test]
fn different_lists_are_different_sets() {
    let rs = rs_of(&[
        rec(1, PLATFORM, IN, ACCEPT, ICMP, &[8, 13]),
        rec(2, PLATFORM, IN, ACCEPT, ICMP, &[8, 13, 14]),
        rec(3, PLATFORM, IN, ACCEPT, ICMP, &[8, 12]),
        rec(4, PLATFORM, IN, ACCEPT, ICMP, &[8, 13]),
    ]);
    let plan = built(&host(), &rs);

    assert_eq!(plan.icmp_lists().len(), 3);
    assert_list(&plan, 0, FAM4, &[8, 13]);
    assert_list(&plan, 1, FAM4, &[8, 13, 14]);
    assert_list(&plan, 2, FAM4, &[8, 12]);
    let pin = ChainName::PlatformIn;
    let want = [(pin, 0), (pin, 1), (pin, 2), (pin, 0)];
    assert_eq!(uses(&plan), want);
}

/// The sets are numbered in the order in which the rules, as they are sent,
/// first use them: chain by chain in the order of the table, not by record.
#[test]
fn the_sets_are_numbered_in_the_order_of_the_rules_not_of_the_records() {
    let rs = rs_of(&[
        rec(1, PLATFORM, OUT, ACCEPT, ICMP, &[3, 4]),
        rec(2, PLATFORM, IN, ACCEPT, ICMP, &[5, 6]),
        rec(3, TENANT, IN, ACCEPT, ICMP, &[3, 4]),
        rec(4, TEAM, IN, ACCEPT, ICMPV6, &[1, 2]),
    ]);
    let plan = built(&host(), &rs);

    // platform_in comes before platform_out.
    assert_eq!(plan.icmp_lists().len(), 3);
    assert_list(&plan, 0, FAM4, &[5, 6]);
    assert_list(&plan, 1, FAM4, &[3, 4]);
    assert_list(&plan, 2, FAM6, &[1, 2]);
    let want = [
        (ChainName::PlatformIn, 0),
        (ChainName::PlatformOut, 1),
        (ChainName::TenantIn, 1),
        (ChainName::TeamIn, 2),
    ];
    assert_eq!(uses(&plan), want);
}

/// Spec §25: the four lists of `input` stay anonymous sets of their own, even
/// if a record has the same list; the record's rule uses a shared set.
#[test]
fn the_fixed_lists_of_input_stay_anonymous_even_if_a_record_has_the_same_list() {
    let rs = rs_of(&[
        rec(1, TEAM, IN, ACCEPT, ICMPV6, &[133, 134, 135, 136]),
        rec(2, TEAM, IN, ACCEPT, ICMP, &[3, 8, 11, 12]),
        rec(3, TEAM, IN, ACCEPT, ICMPV6, &[130, 131, 132, 143]),
        rec(4, TEAM, IN, ACCEPT, ICMPV6, &[1, 2, 3, 4, 128]),
    ]);
    let plan = built(&host(), &rs);

    let team = ChainName::TeamIn;
    let layers = vec![
        icmp_row(team, 1, FAM6, 58, Some(icmp_set(0))),
        icmp_row(team, 2, FAM4, 1, Some(icmp_set(1))),
        icmp_row(team, 3, FAM6, 58, Some(icmp_set(2))),
        icmp_row(team, 4, FAM6, 58, Some(icmp_set(3))),
    ];
    // `whole_plan` has the fixed `input` rules with `IcmpType`.
    let marker = marker_text(5, 1, 'e', 0, &rs.digest);
    assert_rows(&plan, &whole_plan(&marker, layers, true));
    assert_eq!(plan.icmp_lists().len(), 4);
    assert_list(&plan, 0, FAM6, &[133, 134, 135, 136]);
    assert_list(&plan, 1, FAM4, &[3, 8, 11, 12]);
    assert_list(&plan, 2, FAM6, &[130, 131, 132, 143]);
    assert_list(&plan, 3, FAM6, &[1, 2, 3, 4, 128]);
}

/// A ruleset without lists has no shared set, and neither has the failsafe,
/// which has no records.
#[test]
fn there_are_no_shared_sets_without_lists_and_none_in_the_failsafe() {
    let h = host();
    for name in ["reference", "minimal", "audit_mode"] {
        let plan = built(&h, &Rs::vector(name));
        assert!(plan.icmp_lists().is_empty(), "{name}");
    }

    let mut plan = Plan::new(DEFAULT_LIMITS, &h);
    assert!(plan.icmp_lists().is_empty(), "a new plan");
    plan.build_ruleset(&h, &Rs::from_bytes(&heavy_ruleset(2, 1, 4096)).view());
    assert!(!plan.icmp_lists().is_empty());
    plan.build_failsafe(&h, &failsafe_marker(Mode::Enforce));
    assert!(plan.icmp_lists().is_empty(), "the failsafe");
}

/// Building again replaces the lists, as it replaces the rules.
#[test]
fn a_rebuilt_plan_keeps_no_list_of_the_one_before() {
    let h = host();
    let first = rs_of(&[rec(1, PLATFORM, IN, ACCEPT, ICMP, &[8, 13])]);
    let second = rs_of(&[rec(1, PLATFORM, IN, ACCEPT, ICMPV6, &[128, 129])]);
    let mut plan = Plan::new(DEFAULT_LIMITS, &h);

    plan.build_ruleset(&h, &first.view());
    assert_eq!(plan.icmp_lists().len(), 1);
    assert_list(&plan, 0, FAM4, &[8, 13]);
    plan.build_ruleset(&h, &second.view());
    assert_eq!(plan.icmp_lists().len(), 1);
    assert_list(&plan, 0, FAM6, &[128, 129]);
    assert_eq!(uses(&plan), [(ChainName::PlatformIn, 0)]);
    plan.build_ruleset(&h, &first.view());
    assert_eq!(plan.icmp_lists().len(), 1);
    assert_list(&plan, 0, FAM4, &[8, 13]);
    plan.build_ruleset(&h, &Rs::vector("minimal").view());
    assert!(plan.icmp_lists().is_empty());
}

/// Spec §25: at the limits of §20 there are at most 2048 shared sets, and the
/// plan holds them all: `heavy_ruleset` has 2048 distinct two-type lists, then
/// records with one type, which need none.
#[test]
fn the_largest_ruleset_has_2048_shared_sets() {
    let h = host();
    let rs = Rs::from_bytes(&heavy_ruleset(2, 1, 4096));
    let plan = built(&h, &rs);

    assert_eq!(plan.icmp_lists().len(), 2048);
    for (i, entry) in plan.icmp_lists().iter().enumerate() {
        assert_eq!(*entry, icmp_list(FAM6, &pair(i)), "set {}", i + 1);
    }
    let mut want: Vec<(ChainName, u16)> = Vec::new();
    for i in 0..2048u16 {
        // The log rule and the drop rule of each LOG_DROP record.
        want.push((ChainName::PlatformIn, i));
        want.push((ChainName::PlatformIn, i));
    }
    assert_eq!(uses(&plan), want);
}

/// Spec §20 Limits as decided on 2026-12-13 (ADR 0002 T3, U3).
#[test]
fn the_default_limits_have_the_spec_values() {
    assert_eq!(DEFAULT_LIMITS.max_sets, 1024);
    assert_eq!(DEFAULT_LIMITS.max_set_elements, 16384);
    assert_eq!(DEFAULT_LIMITS.max_rules, 4096);
    assert_eq!(DEFAULT_LIMITS.max_icmp_types, 4096);
}

// ---------------------------------------------------------------------------
// Ordering of host values
// ---------------------------------------------------------------------------

/// IPv4 sorts before IPv6 even when the IPv6 bytes are smaller; equal ports
/// appear once (spec §25 Translation).
#[test]
fn addresses_are_ordered_by_family_first_and_ports_deduplicated() {
    let low_six = a6([0x0100, 0, 0, 0, 0, 0, 0, 1]);
    let lower_six = a6([0x0064, 0xff9b, 0, 0, 0, 0, 0, 1]);
    let h = Host::new(HostConfig {
        controller_addresses: vec![
            v6(low_six),
            v4([192, 0, 2, 1]),
            v6(lower_six),
            v4([10, 0, 0, 1]),
            v6(low_six),
        ],
        stream_port: 8443,
        enrollment_port: 8443,
        agent_uid: AGENT_UID,
        failsafe_ssh_from: None,
    })
    .unwrap();
    let plan = built(&h, &Rs::vector("minimal"));
    let want = [
        v4([10, 0, 0, 1]),
        v4([192, 0, 2, 1]),
        v6(lower_six),
        v6(low_six),
    ];

    let got = rows(plan.rules());
    let input: Vec<Row> = got
        .iter()
        .filter(|r| r.0 == ChainName::Input)
        .cloned()
        .collect();
    let output: Vec<Row> = got
        .iter()
        .filter(|r| r.0 == ChainName::Output)
        .cloned()
        .collect();
    assert_eq!(input, input_rows(&want, &[8443], true));
    assert_eq!(output, output_rows(&want, &[8443]));
}

// ---------------------------------------------------------------------------
// The marker of a plan
// ---------------------------------------------------------------------------

/// Spec §25 and §42: generation, digest and mode of the ruleset, the current
/// schema, failsafe inactive.
#[test]
fn a_ruleset_plan_records_its_ruleset_in_the_marker() {
    for (name, generation, mode) in [
        ("reference", 42, Mode::Enforce),
        ("audit_mode", 43, Mode::Audit),
    ] {
        let rs = Rs::vector(name);
        let plan = built(&host(), &rs);
        assert_eq!(
            *plan.marker(),
            Marker {
                generation,
                schema: 1,
                mode,
                failsafe: false,
                digest: vector_digest(name),
            },
            "{name}"
        );
    }
}

// ---------------------------------------------------------------------------
// The failsafe plan
// ---------------------------------------------------------------------------

fn failsafe_row(prefix: Prefix) -> Row {
    row(
        ChainName::PlatformIn,
        &[
            Expr::Nfproto(prefix.family),
            Expr::L4proto(6),
            src(prefix),
            dport(22, 22),
            Expr::Counter,
            Expr::Accept,
        ],
        Some("failsafe-ssh"),
    )
}

fn failsafe_marker(mode: Mode) -> Marker {
    Marker {
        generation: 17,
        schema: 1,
        mode,
        failsafe: true,
        digest: [0xab; 32],
    }
}

/// Spec §42 Failsafe batch, §25: the same fixed parts, one rule per prefix in
/// sorted order without duplicates, nothing else, and exactly the given marker.
#[test]
fn failsafe_plan_has_the_fixed_parts_and_one_rule_per_prefix() {
    let h = host();
    let mut plan = Plan::new(DEFAULT_LIMITS, &h);
    // A previous ruleset must leave nothing behind.
    plan.build_ruleset(&h, &Rs::vector("reference").view());
    let marker = failsafe_marker(Mode::Enforce);
    plan.build_failsafe(&h, &marker);

    let layers: Vec<Row> = failsafe_sorted().into_iter().map(failsafe_row).collect();
    let text = marker_text(17, 1, 'e', 1, &[0xab; 32]);
    assert_rows(&plan, &whole_plan(&text, layers, true));
    assert_eq!(*plan.marker(), marker);
    assert_policies(&plan, Policy::Drop);
}

/// The default deny of the failsafe plan is always the ENFORCE form.
#[test]
fn failsafe_plan_is_enforcing_after_an_audit_ruleset() {
    let h = host();
    let mut plan = Plan::new(DEFAULT_LIMITS, &h);
    plan.build_ruleset(&h, &Rs::vector("audit_mode").view());
    assert_policies(&plan, Policy::Accept);
    plan.build_failsafe(&h, &failsafe_marker(Mode::Enforce));
    assert_policies(&plan, Policy::Drop);

    let input: Vec<Row> = rows(plan.rules())
        .into_iter()
        .filter(|r| r.0 == ChainName::Input)
        .collect();
    assert_eq!(input, input_rows(&sorted_addresses(), &SORTED_PORTS, true));
}

#[test]
fn failsafe_prefixes_sort_ipv4_before_ipv6() {
    let low_six = a6([0x0100, 0, 0, 0, 0, 0, 0, 0]);
    let mut cfg = host_config();
    cfg.failsafe_ssh_from = Some(vec![prefix6(low_six, 64), prefix4([192, 0, 2, 0], 24)]);
    let h = Host::new(cfg).unwrap();
    let mut plan = Plan::new(DEFAULT_LIMITS, &h);
    plan.build_failsafe(&h, &failsafe_marker(Mode::Enforce));
    let got: Vec<Row> = rows(plan.rules())
        .into_iter()
        .filter(|r| r.0 == ChainName::PlatformIn)
        .collect();
    assert_eq!(
        got,
        [
            failsafe_row(prefix4([192, 0, 2, 0], 24)),
            failsafe_row(prefix6(low_six, 64))
        ]
    );
}

// ---------------------------------------------------------------------------
// Configuration errors (ADR 0002 Public API)
// ---------------------------------------------------------------------------

fn error_of(cfg: HostConfig) -> Option<ConfigError> {
    Host::new(cfg).err()
}

fn many_addresses(n: u8) -> Vec<Address> {
    (1..=n).map(|i| v4([10, 0, 0, i])).collect()
}

fn many_prefixes(n: u8) -> Vec<Prefix> {
    (1..=n).map(|i| prefix4([10, 0, i, 0], 24)).collect()
}

fn with_addresses(a: Vec<Address>) -> HostConfig {
    let mut c = host_config();
    c.controller_addresses = a;
    c
}

fn with_prefixes(p: Vec<Prefix>) -> HostConfig {
    let mut c = host_config();
    c.failsafe_ssh_from = Some(p);
    c
}

#[test]
fn a_host_needs_between_one_and_sixteen_addresses() {
    assert_eq!(
        error_of(with_addresses(Vec::new())),
        Some(ConfigError::NoControllerAddress)
    );
    assert_eq!(error_of(with_addresses(many_addresses(16))), None);
    assert_eq!(
        error_of(with_addresses(many_addresses(17))),
        Some(ConfigError::TooManyAddresses)
    );
}

#[test]
fn an_ipv4_address_has_nothing_after_its_four_bytes() {
    for index in [4, 15] {
        let mut a = v4([10, 0, 0, 1]);
        a.addr[index] = 1;
        assert_eq!(
            error_of(with_addresses(vec![v4([10, 0, 0, 2]), a])),
            Some(ConfigError::BadAddress),
            "byte {index}"
        );
    }
    let six = v6([0xff; 16]);
    assert_eq!(error_of(with_addresses(vec![six])), None);
}

#[test]
fn a_zero_port_is_refused() {
    let mut stream = host_config();
    stream.stream_port = 0;
    assert_eq!(error_of(stream), Some(ConfigError::ZeroPort));
    let mut enrollment = host_config();
    enrollment.enrollment_port = 0;
    assert_eq!(error_of(enrollment), Some(ConfigError::ZeroPort));
}

#[test]
fn at_most_sixty_four_failsafe_prefixes() {
    assert_eq!(error_of(with_prefixes(many_prefixes(64))), None);
    assert_eq!(
        error_of(with_prefixes(many_prefixes(65))),
        Some(ConfigError::TooManyFailsafePrefixes)
    );
}

#[test]
fn a_bad_failsafe_prefix_is_refused_not_masked() {
    let mut high = prefix4([10, 0, 0, 0], 24);
    high.addr[4] = 1;
    let six_host_bits = prefix6(a6([0x2001, 0x0db8, 0, 0, 0, 0, 0, 1]), 64);
    for bad in [
        prefix4([10, 0, 0, 0], 33),
        prefix6([0; 16], 129),
        prefix4([10, 0, 0, 1], 24),
        prefix4([10, 0, 0, 0], 0),
        prefix4([0, 0, 0, 0], 0),
        prefix6([0; 16], 0),
        six_host_bits,
        high,
    ] {
        assert_eq!(
            error_of(with_prefixes(vec![prefix4([10, 1, 0, 0], 16), bad])),
            Some(ConfigError::BadPrefix),
            "{bad:?}"
        );
    }
}

/// ADR 0002 assumption 29: limits are counted as configured.
#[test]
fn limits_are_counted_before_duplicates_are_removed() {
    let mut addresses = many_addresses(16);
    addresses.push(v4([10, 0, 0, 1]));
    assert_eq!(
        error_of(with_addresses(addresses)),
        Some(ConfigError::TooManyAddresses)
    );

    let mut prefixes = many_prefixes(64);
    prefixes.push(prefix4([10, 0, 1, 0], 24));
    assert_eq!(
        error_of(with_prefixes(prefixes)),
        Some(ConfigError::TooManyFailsafePrefixes)
    );
}

/// ADR 0002 assumption 30: a configured empty list gives a failsafe table with
/// no SSH rule.
#[test]
fn an_empty_failsafe_list_is_accepted_and_admits_no_ssh() {
    let h = Host::new(with_prefixes(Vec::new())).unwrap();
    let mut plan = Plan::new(DEFAULT_LIMITS, &h);
    plan.build_failsafe(&h, &failsafe_marker(Mode::Enforce));

    assert!(
        plan.rules()
            .iter()
            .all(|r| r.chain() != ChainName::PlatformIn)
    );
    let text = marker_text(17, 1, 'e', 1, &[0xab; 32]);
    assert_rows(&plan, &whole_plan(&text, Vec::new(), true));
    assert_policies(&plan, Policy::Drop);
}

/// Checked in the order: addresses (none, too many, bad), ports, failsafe
/// prefixes (too many, bad).
#[test]
fn configuration_checks_are_made_in_order() {
    let bad_address = {
        let mut a = v4([10, 0, 0, 1]);
        a.addr[5] = 1;
        a
    };
    let bad_prefix = prefix4([10, 0, 0, 1], 24);

    let mut c = with_addresses(Vec::new());
    c.stream_port = 0;
    assert_eq!(error_of(c), Some(ConfigError::NoControllerAddress));

    let mut addresses = many_addresses(16);
    addresses.push(bad_address);
    assert_eq!(
        error_of(with_addresses(addresses)),
        Some(ConfigError::TooManyAddresses)
    );

    let mut c = with_addresses(vec![bad_address]);
    c.stream_port = 0;
    assert_eq!(error_of(c), Some(ConfigError::BadAddress));

    let mut c = with_prefixes(vec![bad_prefix]);
    c.enrollment_port = 0;
    assert_eq!(error_of(c), Some(ConfigError::ZeroPort));

    let mut prefixes = many_prefixes(64);
    prefixes.push(bad_prefix);
    assert_eq!(
        error_of(with_prefixes(prefixes)),
        Some(ConfigError::TooManyFailsafePrefixes)
    );
}

// ---------------------------------------------------------------------------
// Determinism and capacity
// ---------------------------------------------------------------------------

#[test]
fn the_same_view_always_gives_the_same_rules() {
    let h = host();
    let rs = Rs::vector("reference");
    let mut a = Plan::new(DEFAULT_LIMITS, &h);
    a.build_ruleset(&h, &rs.view());
    let first = rows(a.rules());
    a.build_ruleset(&h, &rs.view());
    assert_eq!(rows(a.rules()), first, "same plan, built twice");

    let mut b = Plan::new(DEFAULT_LIMITS, &h);
    b.build_failsafe(&h, &failsafe_marker(Mode::Enforce));
    b.build_ruleset(&h, &rs.view());
    assert_eq!(rows(b.rules()), first, "another plan");
}

/// ADR 0002: `capacity()` is the rules a plan can hold; it never grows.
#[test]
fn capacity_never_changes() {
    let h = host();
    let mut plan = Plan::new(DEFAULT_LIMITS, &h);
    let capacity = plan.capacity();
    let reference = Rs::vector("reference");
    let minimal = Rs::vector("minimal");
    // Every record a LOG_DROP: two kernel rules each, the most there can be.
    let largest = Rs::from_bytes(&heavy_ruleset(2, 1, 4096));

    let check = |plan: &Plan, what: &str| {
        assert_eq!(plan.capacity(), capacity, "{what}");
        assert!(plan.rules().len() <= capacity, "{what}");
    };

    plan.build_ruleset(&h, &reference.view());
    check(&plan, "reference");
    plan.build_failsafe(&h, &failsafe_marker(Mode::Enforce));
    check(&plan, "failsafe");
    plan.build_ruleset(&h, &minimal.view());
    check(&plan, "minimal");
    plan.build_ruleset(&h, &largest.view());
    check(&plan, "4096 LOG_DROP records");
    assert_eq!(plan.rules().len(), 1 + 2 * 4096 + 19 + 11);
    plan.build_failsafe(&h, &failsafe_marker(Mode::Enforce));
    check(&plan, "failsafe again");
    plan.build_ruleset(&h, &reference.view());
    check(&plan, "reference again");
}

// ---------------------------------------------------------------------------
// Anonymous sets (spec §25 Translation, "Shared ICMP sets")
// ---------------------------------------------------------------------------

/// The chain of every `IcmpType` expression of two or more types, in plan
/// order. Each is the anonymous set of one rule, created just before it.
fn anonymous_list_chains(plan: &Plan) -> Vec<ChainName> {
    plan.rules()
        .iter()
        .flat_map(|r| {
            r.exprs().iter().filter_map(move |x| match x {
                Expr::IcmpType { types } if type_list(types).len() >= 2 => Some(r.chain()),
                _ => None,
            })
        })
        .collect()
}

/// Spec §25: the four lists of the fixed `input` rules are the only anonymous
/// sets, for every target and whatever the records, even records with the same
/// lists as the fixed rules. A record's list is a shared set, a record's single
/// type is a comparison; neither adds an anonymous set.
#[test]
fn there_are_exactly_four_anonymous_sets_for_every_target() {
    let h = host();
    let records = [
        rec(1, PLATFORM, IN, ACCEPT, ICMP, &[0, 8]),
        rec(2, PLATFORM, OUT, LOG_DROP, ICMPV6, &[128, 129]),
        rec(3, TENANT, IN, DROP, ICMP, &[3, 8, 11, 12]),
        rec(4, TEAM, IN, ACCEPT, ICMPV6, &[133, 134, 135, 136]),
        rec(5, TEAM, OUT, ACCEPT, ICMP, &[8]),
        rec(6, TEAM, IN, LOG_DROP, ICMPV6, &[1, 2, 3, 4, 128]),
    ];
    let with_lists = |mode: u8| Rs::from_bytes(&ruleset_bytes(5, mode, &[], &[], &records));
    let without_lists = |mode: u8| {
        let only_one = [rec(1, TEAM, IN, ACCEPT, ICMP, &[8])];
        Rs::from_bytes(&ruleset_bytes(5, mode, &[], &[], &only_one))
    };

    let mut cases = vec![
        ("ENFORCE with lists", with_lists(ENFORCE)),
        ("AUDIT with lists", with_lists(AUDIT)),
        ("ENFORCE with one type only", without_lists(ENFORCE)),
        ("AUDIT with one type only", without_lists(AUDIT)),
    ];
    for name in ["minimal", "audit_mode", "reference"] {
        cases.push((name, Rs::vector(name)));
    }
    for (what, rs) in &cases {
        // A fresh plan, and one that held another ruleset with lists.
        let fresh = built(&h, rs);
        let mut reused = Plan::new(DEFAULT_LIMITS, &h);
        reused.build_ruleset(&h, &with_lists(ENFORCE).view());
        reused.build_ruleset(&h, &rs.view());
        for (which, plan) in [("fresh", &fresh), ("reused", &reused)] {
            let chains = anonymous_list_chains(plan);
            assert_eq!(chains.len(), 4, "{what}, {which}: {chains:?}");
            assert!(
                chains.iter().all(|c| *c == ChainName::Input),
                "{what}, {which}: {chains:?}"
            );
        }
    }

    // The failsafe: the same four, and no shared set, also after a ruleset
    // with lists in the same plan.
    for mode in [Mode::Enforce, Mode::Audit] {
        let mut plan = Plan::new(DEFAULT_LIMITS, &h);
        plan.build_failsafe(&h, &failsafe_marker(mode));
        let chains = anonymous_list_chains(&plan);
        assert_eq!(chains.len(), 4, "a new plan, failsafe {mode:?}");
        assert!(chains.iter().all(|c| *c == ChainName::Input));
        assert!(
            plan.icmp_lists().is_empty(),
            "a new plan, failsafe {mode:?}"
        );

        plan.build_ruleset(&h, &with_lists(ENFORCE).view());
        assert!(!plan.icmp_lists().is_empty());
        plan.build_failsafe(&h, &failsafe_marker(mode));
        let chains = anonymous_list_chains(&plan);
        assert_eq!(chains.len(), 4, "after a ruleset, failsafe {mode:?}");
        assert!(chains.iter().all(|c| *c == ChainName::Input));
        assert!(
            plan.icmp_lists().is_empty(),
            "after a ruleset, failsafe {mode:?}"
        );
        assert!(uses(&plan).is_empty(), "no lookup in a shared set");
    }
}
