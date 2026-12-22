//! Shared fixtures for the `surma-nft` integration tests (ADR 0002; spec §25,
//! §42).
//!
//! It provides the vector file loader, a hand-written builder for rulesets (the
//! record layout of spec §19 and §20), a host configuration, a comparable form
//! of plan rules, and hand-written netlink builders and parsers (ADR 0002,
//! "Netlink encoding"). Expected values come from the spec, never from the crate
//! under test.

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;

use surma_ipc::ruleset::{
    DEFAULT_LIMITS, Family, Header, Prefix, PublicKey, Rule, SetDecl, SetElement, decode,
};
use surma_ipc::{Config, RulesetView};
use surma_nft::{Address, ChainName, Expr, Host, HostConfig, PlanRule};

// ---------------------------------------------------------------------------
// Vector file
// ---------------------------------------------------------------------------

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/ruleset/vectors.txt"
));

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn hex_of(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        write!(s, "{x:02x}").unwrap();
    }
    s
}

fn vector_field(name: &str, field: &str) -> &'static str {
    let head = format!("vector {name}");
    let prefix = format!("{field} ");
    VECTORS
        .lines()
        .skip_while(|l| *l != head)
        .take_while(|l| *l != "end")
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {field} in vector {name}"))
}

pub fn vector_bytes(name: &str) -> Vec<u8> {
    hex(vector_field(name, "ruleset"))
}

pub fn vector_digest(name: &str) -> [u8; 32] {
    hex(vector_field(name, "digest")).try_into().unwrap()
}

/// The `signature` line of a vector (spec §19 SYNC_COMMIT payload).
pub fn vector_signature(name: &str) -> Vec<u8> {
    hex(vector_field(name, "signature"))
}

/// The `key <id>` line of the vector file.
pub fn vector_key(id: u8) -> [u8; 32] {
    let prefix = format!("key {id} ");
    let line = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no key {id}"));
    hex(line).try_into().unwrap()
}

// ---------------------------------------------------------------------------
// IPC requests (spec §17, §19), for tests that drive a `Machine`
// ---------------------------------------------------------------------------

/// Session ID S of spec §24.
pub const SESSION: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
/// Host ID of vector `minimal` (spec §24 "Common setup").
pub const HOST_ID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

pub const OP_HELLO: u8 = 0x01;
pub const OP_SYNC_BEGIN: u8 = 0x10;
pub const OP_SYNC_SET: u8 = 0x11;
pub const OP_SYNC_ELEMENT: u8 = 0x12;
pub const OP_SYNC_RULE: u8 = 0x13;
pub const OP_SYNC_COMMIT: u8 = 0x14;
pub const OP_STARTUP_COMPLETE: u8 = 0x20;
pub const OP_FAILSAFE_ENTER: u8 = 0x21;

pub const ST_OK: u8 = 0;
pub const ST_BAD_STATE: u8 = 7;

/// A well-framed request in session S: version 1, flags 0 (spec §17).
pub fn wire_rq(op: u8, id: u64, payload: &[u8]) -> Vec<u8> {
    wire_msg(op, SESSION, id, payload)
}

pub fn wire_msg(op: u8, session: [u8; 16], id: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![1, op, 0, 0];
    v.extend_from_slice(&session);
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// HELLO as in spec §24 E1: zero header session, payload (1, S).
pub fn wire_hello(id: u64) -> Vec<u8> {
    let mut payload = 1u16.to_le_bytes().to_vec();
    payload.extend_from_slice(&SESSION);
    wire_msg(OP_HELLO, [0; 16], id, &payload)
}

/// The records of vector `minimal`, cut at the spec §19 sizes: header 46, set
/// 35, element 20, rule 122.
pub fn minimal_records() -> [(u8, Vec<u8>); 4] {
    let b = vector_bytes("minimal");
    [
        (OP_SYNC_BEGIN, b[0..46].to_vec()),
        (OP_SYNC_SET, b[46..81].to_vec()),
        (OP_SYNC_ELEMENT, b[81..101].to_vec()),
        (OP_SYNC_RULE, b[101..223].to_vec()),
    ]
}

/// The `surma_ipc::Machine` configuration of spec §24 "Common setup", with a
/// failsafe as `host()` has.
pub fn machine_config() -> Config {
    Config {
        host_id: HOST_ID,
        keys: vec![(1, PublicKey::from_bytes(&vector_key(1)).unwrap())],
        limits: DEFAULT_LIMITS,
        failsafe_configured: host().has_failsafe(),
    }
}

// ---------------------------------------------------------------------------
// Decoded rulesets
// ---------------------------------------------------------------------------

pub struct Rs {
    pub header: Header,
    pub sets: Vec<SetDecl>,
    pub elements: Vec<SetElement>,
    pub rules: Vec<Rule>,
    pub digest: [u8; 32],
}

impl Rs {
    pub fn from_bytes(bytes: &[u8]) -> Rs {
        let r = decode(bytes, DEFAULT_LIMITS).unwrap();
        Rs {
            header: r.header,
            sets: r.sets.to_vec(),
            elements: r.elements.to_vec(),
            rules: r.rules.to_vec(),
            digest: r.digest,
        }
    }

    pub fn vector(name: &str) -> Rs {
        let rs = Rs::from_bytes(&vector_bytes(name));
        assert_eq!(rs.digest, vector_digest(name), "digest of {name}");
        rs
    }

    pub fn view(&self) -> RulesetView<'_> {
        RulesetView {
            header: self.header,
            sets: &self.sets,
            elements: &self.elements,
            rules: &self.rules,
            digest: self.digest,
        }
    }
}

// ---------------------------------------------------------------------------
// Hand-built rulesets (spec §19 header, §20 records)
// ---------------------------------------------------------------------------

pub const ENFORCE: u8 = 1;
pub const AUDIT: u8 = 2;
pub const PLATFORM: u8 = 1;
pub const TENANT: u8 = 2;
pub const TEAM: u8 = 3;
pub const IN: u8 = 1;
pub const OUT: u8 = 2;
pub const ACCEPT: u8 = 1;
pub const DROP: u8 = 2;
pub const REJECT: u8 = 3;
pub const LOG_DROP: u8 = 4;
pub const ANY: u8 = 0;
pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMPV6: u8 = 58;
pub const SCTP: u8 = 132;

/// A `Match` of spec §20.
#[derive(Clone, Copy)]
pub enum M {
    Any,
    Set(u16),
    Prefix4([u8; 4], u8),
    Prefix6([u8; 16], u8),
}

impl M {
    fn bytes(self) -> [u8; 21] {
        let mut b = [0u8; 21];
        match self {
            M::Any => {}
            M::Set(id) => {
                b[0] = 2;
                b[1..3].copy_from_slice(&id.to_le_bytes());
            }
            M::Prefix4(addr, len) => {
                b[0] = 1;
                b[3] = 4;
                b[4] = len;
                b[5..9].copy_from_slice(&addr);
            }
            M::Prefix6(addr, len) => {
                b[0] = 1;
                b[3] = 6;
                b[4] = len;
                b[5..21].copy_from_slice(&addr);
            }
        }
        b
    }
}

/// A `RuleRecord` of spec §20; the index is assigned by `ruleset_bytes`.
#[derive(Clone)]
pub struct R {
    pub rule_id: [u8; 8],
    pub label: String,
    pub layer: u8,
    pub direction: u8,
    pub action: u8,
    pub protocol: u8,
    pub src: M,
    pub dst: M,
    pub src_ports: (u16, u16),
    pub dst_ports: (u16, u16),
    pub types: [u8; 32],
}

impl R {
    pub fn new(id: u8, layer: u8, direction: u8, action: u8, protocol: u8) -> R {
        R {
            rule_id: [id; 8],
            label: format!("r{id}"),
            layer,
            direction,
            action,
            protocol,
            src: M::Any,
            dst: M::Any,
            src_ports: (0, 65535),
            dst_ports: (0, 65535),
            types: [0; 32],
        }
    }

    pub fn with_label(mut self, label: &str) -> R {
        self.label = label.to_string();
        self
    }

    pub fn with_src(mut self, src: M) -> R {
        self.src = src;
        self
    }

    pub fn with_dst(mut self, dst: M) -> R {
        self.dst = dst;
        self
    }

    pub fn sport(mut self, first: u16, last: u16) -> R {
        self.src_ports = (first, last);
        self
    }

    pub fn dport(mut self, first: u16, last: u16) -> R {
        self.dst_ports = (first, last);
        self
    }

    pub fn icmp(mut self, list: &[u8]) -> R {
        self.types = types(list);
        self
    }
}

/// An element of a set: (set_id, family, prefix_len, address).
pub type Elem = (u16, u8, u8, [u8; 16]);

pub fn ruleset_bytes(
    generation: u64,
    mode: u8,
    sets: &[(u8, String)],
    elements: &[Elem],
    rules: &[R],
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&[0x11; 16]);
    b.extend_from_slice(&generation.to_le_bytes());
    b.push(mode);
    b.push(1);
    b.extend_from_slice(&u16::try_from(sets.len()).unwrap().to_le_bytes());
    b.extend_from_slice(&u32::try_from(elements.len()).unwrap().to_le_bytes());
    b.extend_from_slice(&u32::try_from(rules.len()).unwrap().to_le_bytes());
    for (i, (family, name)) in sets.iter().enumerate() {
        b.extend_from_slice(&u16::try_from(i).unwrap().to_le_bytes());
        b.push(*family);
        let mut n = [0u8; 32];
        n[..name.len()].copy_from_slice(name.as_bytes());
        b.extend_from_slice(&n);
    }
    for (set_id, family, len, addr) in elements {
        b.extend_from_slice(&set_id.to_le_bytes());
        b.push(*family);
        b.push(*len);
        b.extend_from_slice(addr);
    }
    for (i, r) in rules.iter().enumerate() {
        b.extend_from_slice(&u32::try_from(i).unwrap().to_le_bytes());
        b.extend_from_slice(&r.rule_id);
        let mut l = [0u8; 24];
        l[..r.label.len()].copy_from_slice(r.label.as_bytes());
        b.extend_from_slice(&l);
        b.extend_from_slice(&[r.layer, r.direction, r.action, r.protocol]);
        b.extend_from_slice(&r.src.bytes());
        b.extend_from_slice(&r.dst.bytes());
        for port in [r.src_ports.0, r.src_ports.1, r.dst_ports.0, r.dst_ports.1] {
            b.extend_from_slice(&port.to_le_bytes());
        }
        b.extend_from_slice(&r.types);
    }
    b
}

/// An IPv4 address in the 16-byte form of spec §20.
pub fn a4(a: [u8; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&a);
    out
}

/// An IPv6 address from its eight groups.
pub fn a6(groups: [u16; 8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (chunk, g) in out.chunks_mut(2).zip(groups) {
        chunk.copy_from_slice(&g.to_be_bytes());
    }
    out
}

/// The ICMP type bitmap of spec §20: type t is bit t%8 of byte t/8.
pub fn types(list: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for t in list {
        out[usize::from(t / 8)] |= 1 << (t % 8);
    }
    out
}

/// The types of a bitmap, ascending (the inverse of `types`).
pub fn type_list(bitmap: &[u8; 32]) -> Vec<u8> {
    (0..=255u8)
        .filter(|t| bitmap[usize::from(t / 8)] & (1 << (t % 8)) != 0)
        .collect()
}

/// The `i`th of 2048 distinct two-type lists: (i / 128, 128 + i % 128).
pub fn pair(i: usize) -> [u8; 2] {
    assert!(i < 2048, "there are 2048 of these lists");
    [
        u8::try_from(i / 128).unwrap(),
        128 + u8::try_from(i % 128).unwrap(),
    ]
}

/// `n` PLATFORM INBOUND ACCEPT ICMPv6 records, the `i`th with the list
/// `pair(i)`, each with its own rule ID.
pub fn pair_records(n: usize) -> Vec<R> {
    (0..n)
        .map(|i| {
            let mut r = R::new(1, PLATFORM, IN, ACCEPT, ICMPV6)
                .with_label("pair")
                .icmp(&pair(i));
            r.rule_id = u64::try_from(i + 1).unwrap().to_be_bytes();
            r
        })
        .collect()
}

/// A large ruleset: `n_sets` IPv6 sets of `per_set` non-adjacent elements with
/// 31-character names, and `n_rules` PLATFORM LOG_DROP ICMPv6 records with two
/// set matches. The first 2048 records have distinct two-type lists, which is
/// 4096 types, all that `MAX_ICMP_TYPES` allows (spec §20 Limits), and each
/// list is a shared ICMP set of its own (spec §25 Translation); the others
/// have one type, which counts for nothing and needs no set. A record with all
/// 256 types, repeated, no longer decodes at the limits.
pub fn heavy_ruleset(n_sets: u16, per_set: u8, n_rules: u32) -> Vec<u8> {
    let sets: Vec<(u8, String)> = (0..n_sets).map(|i| (6, format!("s{i:030}"))).collect();
    let mut elements = Vec::new();
    for s in 0..n_sets {
        for i in 0..per_set {
            let mut addr = a6([0x2001, 0x0db8, s, 0, 0, 0, 0, 0]);
            addr[15] = i * 2;
            elements.push((s, 6, 128, addr));
        }
    }
    let rules: Vec<R> = (0..n_rules)
        .map(|i| {
            let a = u16::try_from(i % u32::from(n_sets)).unwrap();
            let b = u16::try_from((i + 1) % u32::from(n_sets)).unwrap();
            let mut r = R::new(1, PLATFORM, IN, LOG_DROP, ICMPV6)
                .with_label("abcdefghijklmnopqrstuvw")
                .with_src(M::Set(a))
                .with_dst(M::Set(b));
            r.rule_id = u64::from(i + 1).to_be_bytes();
            let n = usize::try_from(i).unwrap();
            r.types = if n < 2048 {
                types(&pair(n))
            } else {
                types(&[128])
            };
            r
        })
        .collect();
    ruleset_bytes(7, ENFORCE, &sets, &elements, &rules)
}

// ---------------------------------------------------------------------------
// Host configuration
// ---------------------------------------------------------------------------

pub const AGENT_UID: u32 = 64999;

pub fn v4(a: [u8; 4]) -> Address {
    Address {
        family: Family::Ipv4,
        addr: a4(a),
    }
}

pub fn v6(addr: [u8; 16]) -> Address {
    Address {
        family: Family::Ipv6,
        addr,
    }
}

pub fn prefix4(a: [u8; 4], len: u8) -> Prefix {
    Prefix {
        family: Family::Ipv4,
        len,
        addr: a4(a),
    }
}

pub fn prefix6(addr: [u8; 16], len: u8) -> Prefix {
    Prefix {
        family: Family::Ipv6,
        len,
        addr,
    }
}

pub fn controller_v6() -> [u8; 16] {
    a6([0x2001, 0x0db8, 0x0046, 0x0010, 0, 0, 0, 5])
}

/// The controller addresses after ordering: IPv4 first, ascending, no
/// duplicates (spec §25 Translation).
pub fn sorted_addresses() -> [Address; 3] {
    [
        v4([10, 46, 10, 5]),
        v4([10, 46, 10, 6]),
        v6(controller_v6()),
    ]
}

/// Ports (stream, enrollment) after ordering.
pub const SORTED_PORTS: [u16; 2] = [9443, 9444];

/// The failsafe prefixes as configured: unsorted, with duplicates.
pub fn failsafe_unsorted() -> Vec<Prefix> {
    let six = a6([0x2001, 0x0db8, 0x0046, 0x0099, 0, 0, 0, 0]);
    vec![
        prefix6(six, 64),
        prefix4([10, 46, 99, 0], 24),
        prefix4([10, 46, 0, 0], 24),
        prefix4([10, 46, 99, 0], 24),
        prefix4([10, 46, 0, 0], 16),
        prefix6(six, 64),
    ]
}

/// The same prefixes after ordering: IPv4 first, by address, then by length.
pub fn failsafe_sorted() -> [Prefix; 4] {
    [
        prefix4([10, 46, 0, 0], 16),
        prefix4([10, 46, 0, 0], 24),
        prefix4([10, 46, 99, 0], 24),
        prefix6(a6([0x2001, 0x0db8, 0x0046, 0x0099, 0, 0, 0, 0]), 64),
    ]
}

/// Unsorted addresses with a duplicate, unsorted ports, a failsafe policy.
pub fn host_config() -> HostConfig {
    HostConfig {
        controller_addresses: vec![
            v4([10, 46, 10, 6]),
            v6(controller_v6()),
            v4([10, 46, 10, 5]),
            v4([10, 46, 10, 6]),
        ],
        stream_port: 9444,
        enrollment_port: 9443,
        agent_uid: AGENT_UID,
        failsafe_ssh_from: Some(failsafe_unsorted()),
    }
}

pub fn host() -> Host {
    Host::new(host_config()).unwrap()
}

// ---------------------------------------------------------------------------
// Comparable plan rules
// ---------------------------------------------------------------------------

/// An expression in comparable form. `LogPrefix` has no public constructor, so
/// `Expr::Log` is compared by its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum X {
    E(Expr),
    Log(String),
}

/// (chain, expressions, comment).
pub type Row = (ChainName, Vec<X>, Option<String>);

pub fn rows(rules: &[PlanRule]) -> Vec<Row> {
    rules
        .iter()
        .map(|r| {
            let exprs = r
                .exprs()
                .iter()
                .cloned()
                .map(|x| match x {
                    Expr::Log(p) => X::Log(p.as_str().to_string()),
                    other => X::E(other),
                })
                .collect();
            (r.chain(), exprs, r.comment().map(str::to_string))
        })
        .collect()
}

pub fn row(chain: ChainName, exprs: &[Expr], comment: Option<&str>) -> Row {
    (
        chain,
        exprs.iter().cloned().map(X::E).collect(),
        comment.map(str::to_string),
    )
}

/// A rule whose expressions are `before`, a log statement, then `after`.
pub fn log_row(
    chain: ChainName,
    before: &[Expr],
    prefix: &str,
    after: &[Expr],
    comment: Option<&str>,
) -> Row {
    let mut exprs: Vec<X> = before.iter().cloned().map(X::E).collect();
    exprs.push(X::Log(prefix.to_string()));
    exprs.extend(after.iter().cloned().map(X::E));
    (chain, exprs, comment.map(str::to_string))
}

/// The marker text of spec §25, written by hand.
pub fn marker_text(
    generation: u64,
    schema: u16,
    mode: char,
    failsafe: u8,
    digest: &[u8; 32],
) -> String {
    format!(
        "surma1 g={generation} s={schema} m={mode} f={failsafe} d={}",
        hex_of(digest)
    )
}

// ---------------------------------------------------------------------------
// Netlink (ADR 0002, "Netlink encoding")
// ---------------------------------------------------------------------------

pub const NLMSG_ERROR: u16 = 2;
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_CAPPED: u16 = 0x100;
/// The command socket's kernel-assigned port ID.
pub const PORT_ID: u32 = 0x0000_3039;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_APPEND: u16 = 0x800;
pub const BATCH_BEGIN: u16 = 0x10;
pub const BATCH_END: u16 = 0x11;

pub const NEWTABLE: u16 = 0;
pub const DELTABLE: u16 = 2;
pub const NEWCHAIN: u16 = 3;
pub const DELCHAIN: u16 = 5;
pub const NEWRULE: u16 = 6;
pub const DELRULE: u16 = 8;
pub const NEWSET: u16 = 9;
pub const DELSET: u16 = 11;
pub const NEWSETELEM: u16 = 12;
pub const DELSETELEM: u16 = 14;
pub const NEWGEN: u16 = 15;

pub const INET: u8 = 1;
pub const IP: u8 = 2;
pub const IP6: u8 = 10;

/// The nlmsg type of an nf_tables message.
pub fn nft_type(msg: u16) -> u16 {
    (10 << 8) | msg
}

pub fn pad4(v: &mut Vec<u8>) {
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}

pub fn nlmsg(ty: u16, flags: u16, seq: u32, pid: u32, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&u32::try_from(16 + payload.len()).unwrap().to_le_bytes());
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(&pid.to_le_bytes());
    v.extend_from_slice(payload);
    pad4(&mut v);
    v
}

/// An `NLMSG_ERROR`: its own header (`seq`, `outer_pid`, `outer_flags`), the
/// error, the header of the request it answers (`echo_seq`, `echo_pid`), then
/// `tail` (the echoed request body, if any).
pub fn nlreply(
    error: i32,
    seq: u32,
    outer_pid: u32,
    outer_flags: u16,
    echo_seq: u32,
    echo_pid: u32,
    tail: &[u8],
) -> Vec<u8> {
    let mut p = error.to_le_bytes().to_vec();
    p.extend_from_slice(&u32::try_from(16 + tail.len()).unwrap().to_le_bytes());
    p.extend_from_slice(&nft_type(NEWRULE).to_le_bytes());
    p.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_le_bytes());
    p.extend_from_slice(&echo_seq.to_le_bytes());
    p.extend_from_slice(&echo_pid.to_le_bytes());
    p.extend_from_slice(tail);
    nlmsg(NLMSG_ERROR, outer_flags, seq, outer_pid, &p)
}

/// The `nlmsg_len` of the request a kernel-written reply answers.
pub const REQUEST_LEN: u32 = 112;

/// The acknowledgement as the kernel writes it (ADR 0002 assumption 26): our
/// port ID and `NLM_F_CAPPED` outside, the request's pid 0 in the echo. It is
/// capped: the echoed header keeps the request's length, which is more than
/// the 36 bytes of the reply hold.
pub fn kernel_ack(seq: u32) -> Vec<u8> {
    let mut reply = nlreply(0, seq, PORT_ID, NLM_F_CAPPED, seq, 0, &[]);
    reply[20..24].copy_from_slice(&REQUEST_LEN.to_le_bytes());
    reply
}

/// A refusal of the request `seq` with `errno`, as the kernel writes it: not
/// capped, so the whole request is echoed (its body zeroed here).
pub fn kernel_nak(errno: i32, seq: u32) -> Vec<u8> {
    let body = vec![0; usize::try_from(REQUEST_LEN).unwrap() - 16];
    nlreply(-errno, seq, PORT_ID, 0, seq, 0, &body)
}

/// A reply whose own header and echoed header carry the same `seq` and `pid`.
pub fn nlerr_with_tail(error: i32, seq: u32, pid: u32, tail: &[u8]) -> Vec<u8> {
    nlreply(error, seq, pid, 0, seq, pid, tail)
}

pub fn nlerr(error: i32, seq: u32, pid: u32) -> Vec<u8> {
    nlerr_with_tail(error, seq, pid, &[])
}

/// A netlink attribute, padded to 4 bytes.
pub fn attr(ty: u16, value: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(4 + value.len())
        .unwrap()
        .to_le_bytes()
        .to_vec();
    v.extend_from_slice(&ty.to_le_bytes());
    v.extend_from_slice(value);
    pad4(&mut v);
    v
}

/// A string attribute with its NUL.
pub fn str_attr(ty: u16, s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    attr(ty, &v)
}

/// An nf_tables message: header, `nfgenmsg`, attributes.
pub fn nft_msg(msg: u16, family: u8, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut p = vec![family, 0, 0, 0];
    for a in attrs {
        p.extend_from_slice(a);
    }
    nlmsg(nft_type(msg), 0, 1, 0, &p)
}

/// One parsed netlink message; `body` is what follows the 16-byte header.
pub struct Msg<'a> {
    pub len: usize,
    pub ty: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    pub body: &'a [u8],
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

pub fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b.try_into().unwrap())
}

/// Splits a datagram, asserting that every length is 4-aligned and that the
/// lengths add up to the whole buffer.
pub fn messages(buf: &[u8]) -> Vec<Msg<'_>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < buf.len() {
        assert!(buf.len() - off >= 16, "truncated header at {off}");
        let len = usize::try_from(le32(buf, off)).unwrap();
        assert!((16..=buf.len() - off).contains(&len), "bad length {len}");
        assert!(len.is_multiple_of(4), "unaligned length {len}");
        out.push(Msg {
            len,
            ty: le16(buf, off + 4),
            flags: le16(buf, off + 6),
            seq: le32(buf, off + 8),
            pid: le32(buf, off + 12),
            body: &buf[off + 16..off + len],
        });
        off += len;
    }
    out
}

/// The attributes of an attribute stream, types masked with 0x3fff.
pub fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while !b.is_empty() {
        assert!(b.len() >= 4, "truncated attribute");
        let len = usize::from(le16(b, 0));
        assert!((4..=b.len()).contains(&len), "bad attribute length {len}");
        out.push((le16(b, 2) & 0x3fff, &b[4..len]));
        let step = len.next_multiple_of(4).min(b.len());
        b = &b[step..];
    }
    out
}

pub fn find<'a>(list: &[(u16, &'a [u8])], ty: u16) -> Option<&'a [u8]> {
    list.iter().find(|(t, _)| *t == ty).map(|(_, v)| *v)
}

/// The sequence number of the last NEWRULE of a sent batch.
pub fn last_rule_seq(batch: &[u8]) -> u32 {
    messages(batch)
        .iter()
        .rev()
        .find(|m| m.ty == nft_type(NEWRULE))
        .map(|m| m.seq)
        .expect("a batch has a NEWRULE")
}
