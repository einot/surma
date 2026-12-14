//! The translation from a verified ruleset (or the failsafe policy) and the
//! host configuration to typed chains, rules and expressions
//! (docs/linux-agent-security-spec.md §25 Translation and "Comments, log
//! prefixes and the marker", §42 Failsafe batch; ADR 0002 section 3).
//!
//! A [`Plan`] is allocated once, sized from the limits and the host, and never
//! grows (§18, §34). Each rule holds its expressions, comment and log prefix
//! in place.

use alloc::vec::Vec;
use core::fmt::Write as _;

use surma_ipc::RulesetView;
use surma_ipc::ruleset::{
    ANY_PORT, Action, Direction, Family, Layer, Limits, Match, Mode, PortRange, Prefix, Protocol,
    Rule, SetDecl,
};

use crate::HELPER_SCHEMA;
use crate::config::{Address, Host, full_prefix_len};
use crate::marker::Marker;
use crate::netlink::max_batch_len;
use crate::text::Text;

/// The chains of `table inet surma` (§25).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainName {
    Meta,
    PlatformIn,
    PlatformOut,
    TenantIn,
    TenantOut,
    TeamIn,
    TeamOut,
    Input,
    Output,
}

impl ChainName {
    pub const fn as_str(self) -> &'static str {
        match self {
            ChainName::Meta => "surma_meta",
            ChainName::PlatformIn => "platform_in",
            ChainName::PlatformOut => "platform_out",
            ChainName::TenantIn => "tenant_in",
            ChainName::TenantOut => "tenant_out",
            ChainName::TeamIn => "team_in",
            ChainName::TeamOut => "team_out",
            ChainName::Input => "input",
            ChainName::Output => "output",
        }
    }
}

/// Every chain, in the order of §25.
pub const CHAINS: [ChainName; 9] = [
    ChainName::Meta,
    ChainName::PlatformIn,
    ChainName::PlatformOut,
    ChainName::TenantIn,
    ChainName::TenantOut,
    ChainName::TeamIn,
    ChainName::TeamOut,
    ChainName::Input,
    ChainName::Output,
];

/// The layer chains, in chain order, with the records each one holds.
const LAYER_CHAINS: [(ChainName, Layer, Direction); 6] = [
    (ChainName::PlatformIn, Layer::Platform, Direction::Inbound),
    (ChainName::PlatformOut, Layer::Platform, Direction::Outbound),
    (ChainName::TenantIn, Layer::Tenant, Direction::Inbound),
    (ChainName::TenantOut, Layer::Tenant, Direction::Outbound),
    (ChainName::TeamIn, Layer::Team, Direction::Inbound),
    (ChainName::TeamOut, Layer::Team, Direction::Outbound),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrField {
    Src,
    Dst,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortField {
    Src,
    Dst,
}

/// A base chain's policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Accept,
    Drop,
}

/// One expression, at the level of nft semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expr {
    Nfproto(Family),
    L4proto(u8),
    Addr {
        field: AddrField,
        prefix: Prefix,
    },
    AddrInSet {
        field: AddrField,
        family: Family,
        set_id: u16,
    },
    Port {
        field: PortField,
        first: u16,
        last: u16,
    },
    /// A bitmap as in `RuleRecord`.
    IcmpType {
        types: [u8; 32],
    },
    /// A record's list: `Plan::icmp_lists()[index]`.
    IcmpTypeInSet {
        index: u16,
    },
    Hoplimit(u8),
    /// Matches if any bit is set.
    CtState(u32),
    Iif(u32),
    Oif(u32),
    SkUid(u32),
    Counter,
    /// 5 per minute, burst 5.
    Limit,
    Log(LogPrefix),
    Accept,
    Drop,
    Jump(ChainName),
    RejectTcpReset,
    RejectPortUnreachable,
}

/// The prefix of a log statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogPrefix(Text<32>);

impl LogPrefix {
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// `SURMA-<LAYER>-<rule_id> ` (§25).
    fn record(layer: Layer, rule_id: [u8; 8]) -> LogPrefix {
        let layer = match layer {
            Layer::Platform => "PLATFORM",
            Layer::Tenant => "TENANT",
            Layer::Team => "TEAM",
        };
        let mut text = Text::EMPTY;
        // At most 32 bytes, so no write can fail.
        let _ = write!(text, "SURMA-{layer}-");
        for byte in rule_id {
            let _ = write!(text, "{byte:02x}");
        }
        let _ = text.write_char(' ');
        LogPrefix(text)
    }
}

/// `ct state` bits (ADR 0002, "Netlink encoding").
const CT_INVALID: u32 = 1;
const CT_ESTABLISHED: u32 = 2;
const CT_RELATED: u32 = 4;

/// The most expressions a rule has: seven matches and two statements.
const MAX_EXPRS: usize = 9;
/// Room for the longest comment, the marker.
const COMMENT_MAX: usize = 112;
/// The interface index of the loopback device (ADR 0002 assumption 4).
const LOOPBACK: u32 = 1;

/// The expressions of a rule being built.
#[derive(Clone, Copy)]
struct Exprs {
    list: [Expr; MAX_EXPRS],
    len: u8,
    /// An expression did not fit.
    overflow: bool,
}

impl Exprs {
    const fn new() -> Exprs {
        Exprs {
            // The unused tail always holds the same value, so that equal
            // rules compare equal.
            list: [Expr::Counter; MAX_EXPRS],
            len: 0,
            overflow: false,
        }
    }

    fn push(&mut self, expr: Expr) {
        match (
            self.list.get_mut(usize::from(self.len)),
            self.len.checked_add(1),
        ) {
            (Some(slot), Some(len)) => {
                *slot = expr;
                self.len = len;
            }
            _ => self.overflow = true,
        }
    }

    fn with(mut self, exprs: &[Expr]) -> Exprs {
        for &expr in exprs {
            self.push(expr);
        }
        self
    }

    fn of(exprs: &[Expr]) -> Exprs {
        Exprs::new().with(exprs)
    }
}

/// One kernel rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlanRule {
    chain: ChainName,
    exprs: [Expr; MAX_EXPRS],
    len: u8,
    comment: Option<Text<COMMENT_MAX>>,
}

impl PlanRule {
    pub fn chain(&self) -> ChainName {
        self.chain
    }

    pub fn exprs(&self) -> &[Expr] {
        self.exprs.get(..usize::from(self.len)).unwrap_or(&[])
    }

    pub fn comment(&self) -> Option<&str> {
        self.comment.as_ref().map(Text::as_str)
    }
}

/// One shared ICMP set (ADR 0002, U2). `Ipv4`: ICMP types; `Ipv6`: ICMPv6
/// types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IcmpList {
    pub family: Family,
    pub types: [u8; 32],
}

/// The rules of one `table inet surma`, in the order they are sent.
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    marker: Marker,
    input_policy: Policy,
    rules: Vec<PlanRule>,
    capacity: usize,
    /// The bound on the encoded batch for the limits and host of `new`.
    max_batch_len: usize,
    /// The shared ICMP sets, in order of first use. Allocated for
    /// `icmp_capacity` entries and never grown.
    icmp: Vec<IcmpList>,
    icmp_capacity: usize,
    /// The last build could not represent its input. Such a plan is never
    /// sent: a missing rule could fail open.
    incomplete: bool,
}

/// The most shared ICMP sets a valid ruleset can need: each has at least two
/// types, and each is used by at least one record (ADR 0002, U2).
pub(crate) fn icmp_set_limit(limits: Limits) -> usize {
    let types = usize::try_from(limits.max_icmp_types).unwrap_or(usize::MAX) / 2;
    let rules = usize::try_from(limits.max_rules).unwrap_or(usize::MAX);
    types.min(rules)
}

/// The name of the shared ICMP set at `index`: `ICMP_<index + 1>`.
pub(crate) fn icmp_set_name(index: usize) -> Text<32> {
    let mut text = Text::EMPTY;
    // At most 25 bytes, so no write can fail.
    let _ = write!(text, "ICMP_{}", index.saturating_add(1));
    text
}

/// The index of the shared set of this list, added if it is new. `None` if the
/// plan has no room for another, which makes it incomplete.
fn intern_icmp(lists: &mut Vec<IcmpList>, capacity: usize, list: IcmpList) -> Option<u16> {
    let index = match lists.iter().position(|l| *l == list) {
        Some(index) => index,
        None => {
            if lists.len() >= capacity || lists.len() >= lists.capacity() {
                return None;
            }
            lists.push(list);
            lists.len().saturating_sub(1)
        }
    };
    u16::try_from(index).ok()
}

/// The family of a match, `Err` if it names a set that is not declared.
fn match_family(m: Match, sets: &[SetDecl]) -> Result<Option<Family>, ()> {
    match m {
        Match::Any => Ok(None),
        Match::Prefix(p) => Ok(Some(p.family)),
        Match::Set(id) => sets
            .get(usize::from(id))
            .filter(|s| s.id == id)
            .map(|s| Some(s.family))
            .ok_or(()),
    }
}

fn address_exprs(exprs: &mut Exprs, field: AddrField, m: Match, sets: &[SetDecl]) {
    match m {
        Match::Any => {}
        // A /0 prefix gives the family only.
        Match::Prefix(prefix) if prefix.len == 0 => {}
        Match::Prefix(prefix) => exprs.push(Expr::Addr { field, prefix }),
        Match::Set(set_id) => match match_family(m, sets) {
            Ok(Some(family)) => exprs.push(Expr::AddrInSet {
                field,
                family,
                set_id,
            }),
            _ => exprs.overflow = true,
        },
    }
}

fn port_exprs(exprs: &mut Exprs, field: PortField, range: PortRange) {
    if range != ANY_PORT {
        exprs.push(Expr::Port {
            field,
            first: range.first,
            last: range.last,
        });
    }
}

/// The expressions that select a record's packets, in the order of §25.
fn record_matches(
    rule: &Rule,
    sets: &[SetDecl],
    lists: &mut Vec<IcmpList>,
    capacity: usize,
) -> Exprs {
    let mut exprs = Exprs::new();
    let protocol_family = match rule.protocol {
        Protocol::Icmp => Some(Family::Ipv4),
        Protocol::Icmpv6 => Some(Family::Ipv6),
        _ => None,
    };
    let family = match (match_family(rule.src, sets), match_family(rule.dst, sets)) {
        (Ok(src), Ok(dst)) => src.or(dst).or(protocol_family),
        _ => {
            exprs.overflow = true;
            None
        }
    };
    if let Some(family) = family {
        exprs.push(Expr::Nfproto(family));
    }
    if rule.protocol != Protocol::Any {
        exprs.push(Expr::L4proto(rule.protocol as u8));
    }
    address_exprs(&mut exprs, AddrField::Src, rule.src, sets);
    address_exprs(&mut exprs, AddrField::Dst, rule.dst, sets);
    port_exprs(&mut exprs, PortField::Src, rule.src_ports);
    port_exprs(&mut exprs, PortField::Dst, rule.dst_ports);
    let n_types = rule
        .icmp_types
        .iter()
        .map(|b| b.count_ones())
        .fold(0, u32::saturating_add);
    if n_types == 1 {
        exprs.push(Expr::IcmpType {
            types: rule.icmp_types,
        });
    } else if n_types >= 2 {
        // A list of two or more types is one shared set per distinct list.
        let family = match rule.protocol {
            Protocol::Icmp => Some(Family::Ipv4),
            Protocol::Icmpv6 => Some(Family::Ipv6),
            _ => None,
        };
        let index = family.and_then(|family| {
            let list = IcmpList {
                family,
                types: rule.icmp_types,
            };
            intern_icmp(lists, capacity, list)
        });
        match index {
            Some(index) => exprs.push(Expr::IcmpTypeInSet { index }),
            None => exprs.overflow = true,
        }
    }
    exprs
}

/// `<label> <rule_id>`, or the rule ID alone when the label is empty (§25).
fn record_comment(rule: &Rule) -> Text<COMMENT_MAX> {
    let mut text = Text::EMPTY;
    // At most 40 bytes, so no write can fail.
    if !rule.label().is_empty() {
        let _ = write!(text, "{} ", rule.label());
    }
    for byte in rule.rule_id {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The bitmap with these ICMP types.
fn types(list: &[u8]) -> [u8; 32] {
    let mut bitmap = [0u8; 32];
    for &t in list {
        if let Some(byte) = bitmap.get_mut(usize::from(t / 8)) {
            *byte |= 1u8.checked_shl(u32::from(t % 8)).unwrap_or(0);
        }
    }
    bitmap
}

/// `fe80::/10`.
const fn link_local() -> Prefix {
    Prefix {
        family: Family::Ipv6,
        len: 10,
        addr: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    }
}

/// The prefix that covers exactly this address.
const fn single(a: Address) -> Prefix {
    Prefix {
        family: a.family,
        len: full_prefix_len(a.family),
        addr: a.addr,
    }
}

const fn port(field: PortField, number: u16) -> Expr {
    Expr::Port {
        field,
        first: number,
        last: number,
    }
}

const fn source(prefix: Prefix) -> Expr {
    Expr::Addr {
        field: AddrField::Src,
        prefix,
    }
}

const TCP: u8 = Protocol::Tcp as u8;
const UDP: u8 = Protocol::Udp as u8;
const ICMP: u8 = Protocol::Icmp as u8;
const ICMPV6: u8 = Protocol::Icmpv6 as u8;

impl Plan {
    /// The shared ICMP sets; entry i is the set `ICMP_<i + 1>`. Empty for the
    /// failsafe.
    pub fn icmp_lists(&self) -> &[IcmpList] {
        &self.icmp
    }

    /// Allocates room for the largest plan the limits and the host allow.
    pub fn new(limits: Limits, host: &Host) -> Plan {
        // Every record may be a LOG_DROP, which is two rules. The marker is
        // one more.
        let records = usize::try_from(limits.max_rules)
            .unwrap_or(usize::MAX)
            .saturating_mul(2);
        let capacity = records
            .max(host.failsafe_prefixes().len())
            .saturating_add(host.base_chain_rules())
            .saturating_add(1);
        let icmp_capacity = icmp_set_limit(limits);
        Plan {
            marker: Marker {
                generation: 0,
                schema: HELPER_SCHEMA,
                mode: Mode::Enforce,
                failsafe: false,
                digest: [0; 32],
            },
            input_policy: Policy::Drop,
            rules: Vec::with_capacity(capacity),
            capacity,
            max_batch_len: max_batch_len(limits, host),
            icmp: Vec::with_capacity(icmp_capacity),
            icmp_capacity,
            incomplete: false,
        }
    }

    /// The table of a commit: the ruleset's records between the helper's own
    /// fixed parts, the default deny in the ruleset's enforcement mode.
    pub fn build_ruleset(&mut self, host: &Host, ruleset: &RulesetView<'_>) {
        let mode = ruleset.header.mode;
        self.start(
            Marker {
                generation: ruleset.header.generation,
                schema: HELPER_SCHEMA,
                mode,
                failsafe: false,
                digest: ruleset.digest,
            },
            match mode {
                Mode::Enforce => Policy::Drop,
                Mode::Audit => Policy::Accept,
            },
        );
        for (chain, layer, direction) in LAYER_CHAINS {
            for rule in ruleset
                .rules
                .iter()
                .filter(|r| r.layer == layer && r.direction == direction)
            {
                self.record(chain, rule, ruleset.sets);
            }
        }
        self.base_chains(host, mode);
    }

    /// The failsafe table (§42 Failsafe batch): the fixed parts, the default
    /// deny as in ENFORCE, and one SSH rule per failsafe prefix.
    pub fn build_failsafe(&mut self, host: &Host, marker: &Marker) {
        self.start(*marker, Policy::Drop);
        let comment = Some(Text::new("failsafe-ssh"));
        for &prefix in host.failsafe_prefixes() {
            self.push(
                ChainName::PlatformIn,
                Exprs::of(&[
                    Expr::Nfproto(prefix.family),
                    Expr::L4proto(TCP),
                    source(prefix),
                    port(PortField::Dst, 22),
                    Expr::Counter,
                    Expr::Accept,
                ]),
                comment,
            );
        }
        self.base_chains(host, Mode::Enforce);
    }

    pub fn marker(&self) -> &Marker {
        &self.marker
    }

    /// The policy of a base chain; `None` for any other chain.
    pub fn policy(&self, chain: ChainName) -> Option<Policy> {
        match chain {
            ChainName::Input => Some(self.input_policy),
            ChainName::Output => Some(Policy::Accept),
            _ => None,
        }
    }

    /// The rules in batch order: the order of [`CHAINS`], then rule order.
    pub fn rules(&self) -> &[PlanRule] {
        &self.rules
    }

    /// The rules it can hold.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) fn encoded_bound(&self) -> usize {
        self.max_batch_len
    }

    pub(crate) fn is_incomplete(&self) -> bool {
        self.incomplete
    }

    /// Empties the plan and adds the marker rule.
    fn start(&mut self, marker: Marker, input_policy: Policy) {
        self.marker = marker;
        self.input_policy = input_policy;
        self.rules.clear();
        self.icmp.clear();
        self.incomplete = false;
        self.push(
            ChainName::Meta,
            Exprs::of(&[Expr::Counter]),
            Some(Text::new(marker.encode().as_str())),
        );
    }

    fn push(&mut self, chain: ChainName, exprs: Exprs, comment: Option<Text<COMMENT_MAX>>) {
        if exprs.overflow || self.rules.len() >= self.capacity {
            self.incomplete = true;
            return;
        }
        self.rules.push(PlanRule {
            chain,
            exprs: exprs.list,
            len: exprs.len,
            comment,
        });
    }

    fn record(&mut self, chain: ChainName, rule: &Rule, sets: &[SetDecl]) {
        let matches = record_matches(rule, sets, &mut self.icmp, self.icmp_capacity);
        let comment = Some(record_comment(rule));
        let verdict = match rule.action {
            Action::Accept => Expr::Accept,
            Action::Drop => Expr::Drop,
            Action::Reject if rule.protocol == Protocol::Tcp => Expr::RejectTcpReset,
            Action::Reject => Expr::RejectPortUnreachable,
            Action::LogDrop => {
                // Two rules: an exceeded limit ends its rule without a
                // verdict, so the drop must not depend on it (§25).
                let log = Expr::Log(LogPrefix::record(rule.layer, rule.rule_id));
                self.push(chain, matches.with(&[Expr::Limit, log]), comment);
                Expr::Drop
            }
        };
        self.push(chain, matches.with(&[Expr::Counter, verdict]), comment);
    }

    fn fixed(&mut self, chain: ChainName, exprs: &[Expr]) {
        self.push(chain, Exprs::of(exprs), None);
    }

    fn base_chains(&mut self, host: &Host, mode: Mode) {
        use ChainName::{Input, Output};
        use Expr::{Accept, CtState, Jump, L4proto, Nfproto};

        self.fixed(Input, &[CtState(CT_INVALID), Expr::Drop]);
        self.fixed(Input, &[Expr::Iif(LOOPBACK), Accept]);
        for &address in host.addresses() {
            for &number in host.ports() {
                self.fixed(
                    Input,
                    &[
                        Nfproto(address.family),
                        L4proto(TCP),
                        CtState(CT_ESTABLISHED),
                        source(single(address)),
                        port(PortField::Src, number),
                        Accept,
                    ],
                );
            }
        }
        // Neighbour discovery from the local link.
        self.fixed(
            Input,
            &[
                Nfproto(Family::Ipv6),
                L4proto(ICMPV6),
                Expr::IcmpType {
                    types: types(&[133, 134, 135, 136]),
                },
                Expr::Hoplimit(255),
                Accept,
            ],
        );
        // Multicast listener discovery.
        self.fixed(
            Input,
            &[
                Nfproto(Family::Ipv6),
                L4proto(ICMPV6),
                Expr::IcmpType {
                    types: types(&[130, 131, 132, 143]),
                },
                source(link_local()),
                Accept,
            ],
        );
        // DHCPv4 and DHCPv6 replies.
        self.fixed(
            Input,
            &[
                Nfproto(Family::Ipv4),
                L4proto(UDP),
                port(PortField::Src, 67),
                port(PortField::Dst, 68),
                Accept,
            ],
        );
        self.fixed(
            Input,
            &[
                Nfproto(Family::Ipv6),
                L4proto(UDP),
                source(link_local()),
                port(PortField::Src, 547),
                port(PortField::Dst, 546),
                Accept,
            ],
        );
        self.fixed(Input, &[Jump(ChainName::PlatformIn)]);
        self.fixed(Input, &[CtState(CT_ESTABLISHED | CT_RELATED), Accept]);
        self.fixed(Input, &[Jump(ChainName::TenantIn)]);
        self.fixed(Input, &[Jump(ChainName::TeamIn)]);
        self.fixed(
            Input,
            &[
                Nfproto(Family::Ipv4),
                L4proto(ICMP),
                Expr::IcmpType {
                    types: types(&[3, 8, 11, 12]),
                },
                Accept,
            ],
        );
        self.fixed(
            Input,
            &[
                Nfproto(Family::Ipv6),
                L4proto(ICMPV6),
                Expr::IcmpType {
                    types: types(&[1, 2, 3, 4, 128]),
                },
                Accept,
            ],
        );
        // The default deny. The chain policy drops what the limit lets by.
        match mode {
            Mode::Enforce => self.fixed(
                Input,
                &[
                    Expr::Limit,
                    Expr::Log(LogPrefix(Text::new("SURMA-DENIED "))),
                    Expr::Drop,
                ],
            ),
            Mode::Audit => self.fixed(
                Input,
                &[
                    Expr::Limit,
                    Expr::Log(LogPrefix(Text::new("SURMA-WOULD-DROP "))),
                ],
            ),
        }

        self.fixed(Output, &[Expr::Oif(LOOPBACK), Accept]);
        for &address in host.addresses() {
            for &number in host.ports() {
                self.fixed(
                    Output,
                    &[
                        Nfproto(address.family),
                        L4proto(TCP),
                        Expr::SkUid(host.agent_uid()),
                        Expr::Addr {
                            field: AddrField::Dst,
                            prefix: single(address),
                        },
                        port(PortField::Dst, number),
                        Accept,
                    ],
                );
            }
        }
        self.fixed(Output, &[Jump(ChainName::PlatformOut)]);
        self.fixed(Output, &[CtState(CT_ESTABLISHED | CT_RELATED), Accept]);
        self.fixed(Output, &[Jump(ChainName::TenantOut)]);
        self.fixed(Output, &[Jump(ChainName::TeamOut)]);
    }
}
