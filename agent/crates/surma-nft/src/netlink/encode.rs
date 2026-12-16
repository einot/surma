//! A plan as one netlink batch (docs/linux-agent-security-spec.md §25 "The
//! batch"; ADR 0002 "Netlink encoding").
//!
//! Netlink and attribute headers are in host order, nf_tables integer
//! attributes big-endian, and data values raw bytes: addresses and ports in
//! network order, `ct state`, `iif`, `oif` and `skuid` as host-order `u32`.

use alloc::vec::Vec;

use surma_ipc::ruleset::{Family, Limits, Prefix, SetDecl};

use super::uapi::*;
use crate::config::{Host, address_len, full_prefix_len, net_mask};
use crate::intervals::{self, Intervals};
use crate::kernel::{ApplyFailure, Batch};
use crate::plan::{
    AddrField, CHAINS, ChainName, Expr, IcmpList, PlanRule, Policy, PortField, icmp_set_limit,
    icmp_set_name,
};

/// The most intervals in one NEWSETELEM (ADR 0002 assumption 12).
const INTERVALS_PER_MESSAGE: usize = 256;

pub(super) const TABLE_NAME: &[u8] = b"surma";

const TOO_LONG: ApplyFailure = ApplyFailure::Refused { errno: EMSGSIZE };
/// The plan, sets and elements do not describe one table.
const INVALID: ApplyFailure = ApplyFailure::Refused { errno: EINVAL };

type Encode = Result<(), ApplyFailure>;

/// Appends netlink structures to a buffer that never exceeds `limit`.
pub(super) struct Writer<'a> {
    out: &'a mut Vec<u8>,
    limit: usize,
}

impl<'a> Writer<'a> {
    /// Empties `out` and writes into it.
    pub(super) fn new(out: &'a mut Vec<u8>, limit: usize) -> Self {
        out.clear();
        Writer { out, limit }
    }

    fn bytes(&mut self, b: &[u8]) -> Encode {
        let len = self.out.len().checked_add(b.len()).ok_or(TOO_LONG)?;
        if len > self.limit {
            return Err(TOO_LONG);
        }
        self.out.extend_from_slice(b);
        Ok(())
    }

    fn pad(&mut self) -> Encode {
        while !self.out.len().is_multiple_of(4) {
            self.bytes(&[0])?;
        }
        Ok(())
    }

    /// Overwrites bytes written earlier.
    fn patch(&mut self, offset: usize, b: &[u8]) -> Encode {
        let end = offset.checked_add(b.len()).ok_or(TOO_LONG)?;
        self.out
            .get_mut(offset..end)
            .ok_or(TOO_LONG)?
            .copy_from_slice(b);
        Ok(())
    }

    /// An attribute whose value is `parts`, one after the other.
    fn attr_parts(&mut self, ty: u16, parts: &[&[u8]]) -> Encode {
        let len = parts
            .iter()
            .fold(NLA_HDRLEN, |len, p| len.saturating_add(p.len()));
        let len = u16::try_from(len).map_err(|_| TOO_LONG)?;
        self.bytes(&len.to_ne_bytes())?;
        self.bytes(&ty.to_ne_bytes())?;
        for part in parts {
            self.bytes(part)?;
        }
        self.pad()
    }

    pub(super) fn attr(&mut self, ty: u16, value: &[u8]) -> Encode {
        self.attr_parts(ty, &[value])
    }

    /// A string attribute, with its NUL.
    pub(super) fn attr_str(&mut self, ty: u16, value: &[u8]) -> Encode {
        self.attr_parts(ty, &[value, &[0]])
    }

    fn attr_be32(&mut self, ty: u16, value: u32) -> Encode {
        self.attr(ty, &value.to_be_bytes())
    }

    fn attr_be64(&mut self, ty: u16, value: u64) -> Encode {
        self.attr(ty, &value.to_be_bytes())
    }

    /// A nested attribute.
    fn nest(&mut self, ty: u16, fill: impl FnOnce(&mut Self) -> Encode) -> Encode {
        let start = self.out.len();
        self.bytes(&0u16.to_ne_bytes())?;
        self.bytes(&(ty | NLA_F_NESTED).to_ne_bytes())?;
        fill(self)?;
        let len = self.out.len().saturating_sub(start);
        let len = u16::try_from(len).map_err(|_| TOO_LONG)?;
        self.patch(start, &len.to_ne_bytes())
    }

    /// A message with its `nfgenmsg`; `nlmsg_pid` is 0.
    pub(super) fn message(
        &mut self,
        ty: u16,
        flags: u16,
        seq: u32,
        family: u8,
        res_id: u16,
        fill: impl FnOnce(&mut Self) -> Encode,
    ) -> Encode {
        let start = self.out.len();
        self.bytes(&0u32.to_ne_bytes())?;
        self.bytes(&ty.to_ne_bytes())?;
        self.bytes(&flags.to_ne_bytes())?;
        self.bytes(&seq.to_ne_bytes())?;
        self.bytes(&0u32.to_ne_bytes())?;
        self.bytes(&[family, NFNETLINK_V0])?;
        self.bytes(&res_id.to_be_bytes())?;
        fill(self)?;
        let len = self.out.len().saturating_sub(start);
        let len = u32::try_from(len).map_err(|_| TOO_LONG)?;
        self.patch(start, &len.to_ne_bytes())
    }
}

/// A batch being written: every message takes the next sequence number.
struct BatchWriter<'a> {
    writer: Writer<'a>,
    next_seq: u32,
    messages: usize,
}

impl<'a> BatchWriter<'a> {
    fn take_seq(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = seq.wrapping_add(1);
        self.messages = self.messages.saturating_add(1);
        seq
    }

    /// BATCH_BEGIN or BATCH_END.
    fn frame(&mut self, ty: u16) -> Encode {
        let seq = self.take_seq();
        self.writer.message(
            ty,
            NLM_F_REQUEST,
            seq,
            NFPROTO_UNSPEC,
            NFNL_SUBSYS_NFTABLES,
            |_| Ok(()),
        )
    }

    /// One nf_tables command about `inet surma`. Returns its sequence number.
    fn command(
        &mut self,
        msg: u16,
        flags: u16,
        fill: impl FnOnce(&mut Writer<'a>) -> Encode,
    ) -> Result<u32, ApplyFailure> {
        let seq = self.take_seq();
        self.writer.message(
            nft_type(msg),
            NLM_F_REQUEST | flags,
            seq,
            NFPROTO_INET,
            0,
            |w| {
                w.attr_str(NFTA_TABLE, TABLE_NAME)?;
                fill(w)
            },
        )?;
        Ok(seq)
    }
}

/// How a batch was numbered.
pub(super) struct Encoded {
    /// The sequence number of the last NEWRULE.
    pub(super) ack_seq: u32,
    pub(super) next_seq: u32,
    pub(super) messages: usize,
}

/// One interval's element: its key and, on an end, the flag.
fn element(w: &mut Writer<'_>, key: &[u8], end: bool) -> Encode {
    w.nest(NFTA_LIST_ELEM, |w| {
        w.nest(NFTA_SET_ELEM_KEY, |w| w.attr(NFTA_DATA_VALUE, key))?;
        if end {
            w.attr_be32(NFTA_SET_ELEM_FLAGS, NFT_SET_ELEM_INTERVAL_END)?;
        }
        Ok(())
    })
}

/// NEWSET and NEWSETELEM of a declared set.
fn named_set(b: &mut BatchWriter<'_>, batch: &Batch<'_>, set: &SetDecl, set_id: u32) -> Encode {
    let (datatype, key_len) = match set.family {
        Family::Ipv4 => (NFT_DATATYPE_IPADDR, 4),
        Family::Ipv6 => (NFT_DATATYPE_IP6ADDR, 16),
    };
    let name = set.name().as_bytes();
    b.command(NFT_MSG_NEWSET, NLM_F_CREATE, |w| {
        w.attr_str(NFTA_SET_NAME, name)?;
        w.attr_be32(NFTA_SET_FLAGS, NFT_SET_INTERVAL)?;
        w.attr_be32(NFTA_SET_KEY_TYPE, datatype)?;
        w.attr_be32(NFTA_SET_KEY_LEN, key_len)?;
        w.attr_be32(NFTA_SET_ID, set_id)
    })?;

    let elements = intervals::of_set(batch.elements, set.id);
    if elements.iter().any(|e| e.prefix.family != set.family) {
        return Err(INVALID);
    }
    let len = address_len(set.family);
    let mut list = Intervals::new(elements).peekable();
    while list.peek().is_some() {
        b.command(NFT_MSG_NEWSETELEM, NLM_F_CREATE, |w| {
            w.attr_str(NFTA_SET_ELEM_LIST_SET, name)?;
            w.attr_be32(NFTA_SET_ELEM_LIST_SET_ID, set_id)?;
            w.nest(NFTA_SET_ELEM_LIST_ELEMENTS, |w| {
                for interval in list.by_ref().take(INTERVALS_PER_MESSAGE) {
                    element(w, interval.start.get(..len).ok_or(INVALID)?, false)?;
                    if let Some(end) = interval.end {
                        element(w, end.get(..len).ok_or(INVALID)?, true)?;
                    }
                }
                Ok(())
            })
        })?;
    }
    Ok(())
}

/// The name the kernel replaces with a number of its choosing.
const ANONYMOUS_NAME: &[u8] = b"__set%d";

/// The ICMP types of a bitmap.
fn type_list(types: &[u8; 32]) -> impl Iterator<Item = u8> + '_ {
    (0..=u8::MAX).filter(|&t| {
        let bit = 1u8.checked_shl(u32::from(t % 8)).unwrap_or(0);
        types
            .get(usize::from(t / 8))
            .is_some_and(|byte| byte & bit != 0)
    })
}

/// A rule needs a set for a list of more than one type; one is a comparison.
fn needs_set(types: &[u8; 32]) -> bool {
    type_list(types).nth(1).is_some()
}

/// NEWSET and NEWSETELEM of a constant set of an ICMP type list: an anonymous
/// one (`flags` with `NFT_SET_ANONYMOUS`) or a shared one.
fn icmp_set(
    b: &mut BatchWriter<'_>,
    name: &[u8],
    flags: u32,
    types: &[u8; 32],
    datatype: u32,
    set_id: u32,
) -> Encode {
    b.command(NFT_MSG_NEWSET, NLM_F_CREATE, |w| {
        w.attr_str(NFTA_SET_NAME, name)?;
        w.attr_be32(NFTA_SET_FLAGS, flags)?;
        w.attr_be32(NFTA_SET_KEY_TYPE, datatype)?;
        w.attr_be32(NFTA_SET_KEY_LEN, 1)?;
        w.attr_be32(NFTA_SET_ID, set_id)
    })?;
    b.command(NFT_MSG_NEWSETELEM, NLM_F_CREATE, |w| {
        w.attr_str(NFTA_SET_ELEM_LIST_SET, name)?;
        w.attr_be32(NFTA_SET_ELEM_LIST_SET_ID, set_id)?;
        w.nest(NFTA_SET_ELEM_LIST_ELEMENTS, |w| {
            for t in type_list(types) {
                element(w, &[t], false)?;
            }
            Ok(())
        })
    })?;
    Ok(())
}

/// The key type of a shared or anonymous ICMP set.
fn icmp_datatype(family: Family) -> u32 {
    match family {
        Family::Ipv4 => NFT_DATATYPE_ICMP_TYPE,
        Family::Ipv6 => NFT_DATATYPE_ICMP6_TYPE,
    }
}

/// The shared ICMP sets: `ICMP_<n>` in order, constant, numbered after the
/// ruleset's sets.
fn shared_icmp_sets(b: &mut BatchWriter<'_>, lists: &[IcmpList], first_id: u32) -> Encode {
    let mut set_id = first_id;
    for (index, list) in lists.iter().enumerate() {
        let name = icmp_set_name(index);
        icmp_set(
            b,
            name.as_str().as_bytes(),
            NFT_SET_CONSTANT,
            &list.types,
            icmp_datatype(list.family),
            set_id,
        )?;
        set_id = set_id.saturating_add(1);
    }
    Ok(())
}

/// One kernel expression.
fn expression(
    w: &mut Writer<'_>,
    name: &[u8],
    data: impl FnOnce(&mut Writer<'_>) -> Encode,
) -> Encode {
    w.nest(NFTA_LIST_ELEM, |w| {
        w.attr_str(NFTA_EXPR_NAME, name)?;
        w.nest(NFTA_EXPR_DATA, data)
    })
}

/// A data attribute holding a value.
fn data(w: &mut Writer<'_>, ty: u16, value: &[u8]) -> Encode {
    w.nest(ty, |w| w.attr(NFTA_DATA_VALUE, value))
}

fn meta(w: &mut Writer<'_>, key: u32) -> Encode {
    expression(w, b"meta", |w| {
        w.attr_be32(NFTA_META_DREG, NFT_REG_1)?;
        w.attr_be32(NFTA_META_KEY, key)
    })
}

fn cmp(w: &mut Writer<'_>, op: u32, value: &[u8]) -> Encode {
    expression(w, b"cmp", |w| {
        w.attr_be32(NFTA_CMP_SREG, NFT_REG_1)?;
        w.attr_be32(NFTA_CMP_OP, op)?;
        data(w, NFTA_CMP_DATA, value)
    })
}

fn payload(w: &mut Writer<'_>, base: u32, offset: u32, len: u32) -> Encode {
    expression(w, b"payload", |w| {
        w.attr_be32(NFTA_PAYLOAD_DREG, NFT_REG_1)?;
        w.attr_be32(NFTA_PAYLOAD_BASE, base)?;
        w.attr_be32(NFTA_PAYLOAD_OFFSET, offset)?;
        w.attr_be32(NFTA_PAYLOAD_LEN, len)
    })
}

fn bitwise(w: &mut Writer<'_>, mask: &[u8]) -> Encode {
    let len = u32::try_from(mask.len()).map_err(|_| INVALID)?;
    let xor = [0u8; 16];
    let xor = xor.get(..mask.len()).ok_or(INVALID)?;
    expression(w, b"bitwise", |w| {
        w.attr_be32(NFTA_BITWISE_SREG, NFT_REG_1)?;
        w.attr_be32(NFTA_BITWISE_DREG, NFT_REG_1)?;
        w.attr_be32(NFTA_BITWISE_LEN, len)?;
        data(w, NFTA_BITWISE_MASK, mask)?;
        data(w, NFTA_BITWISE_XOR, xor)
    })
}

fn lookup(w: &mut Writer<'_>, set: &[u8], set_id: u32) -> Encode {
    expression(w, b"lookup", |w| {
        w.attr_str(NFTA_LOOKUP_SET, set)?;
        w.attr_be32(NFTA_LOOKUP_SREG, NFT_REG_1)?;
        w.attr_be32(NFTA_LOOKUP_SET_ID, set_id)
    })
}

/// Loads the source or destination address.
fn address(w: &mut Writer<'_>, field: AddrField, family: Family) -> Encode {
    let (offset, len) = match (family, field) {
        (Family::Ipv4, AddrField::Src) => (12, 4),
        (Family::Ipv4, AddrField::Dst) => (16, 4),
        (Family::Ipv6, AddrField::Src) => (8, 16),
        (Family::Ipv6, AddrField::Dst) => (24, 16),
    };
    payload(w, NFT_PAYLOAD_NETWORK_HEADER, offset, len)
}

fn prefix_match(w: &mut Writer<'_>, field: AddrField, prefix: &Prefix) -> Encode {
    let len = address_len(prefix.family);
    address(w, field, prefix.family)?;
    if prefix.len < full_prefix_len(prefix.family) {
        let mut mask = [0u8; 16];
        for (i, byte) in mask.iter_mut().enumerate() {
            *byte = net_mask(prefix.len, i);
        }
        bitwise(w, mask.get(..len).ok_or(INVALID)?)?;
    }
    cmp(w, NFT_CMP_EQ, prefix.addr.get(..len).ok_or(INVALID)?)
}

fn verdict(w: &mut Writer<'_>, code: u32, chain: Option<ChainName>) -> Encode {
    expression(w, b"immediate", |w| {
        w.attr_be32(NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT)?;
        w.nest(NFTA_IMMEDIATE_DATA, |w| {
            w.nest(NFTA_DATA_VERDICT, |w| {
                w.attr_be32(NFTA_VERDICT_CODE, code)?;
                if let Some(chain) = chain {
                    w.attr_str(NFTA_VERDICT_CHAIN, chain.as_str().as_bytes())?;
                }
                Ok(())
            })
        })
    })
}

/// Where the sets of a batch are, for the lookups of its rules.
#[derive(Clone, Copy)]
struct SetRefs<'a> {
    /// The ruleset's named sets.
    named: &'a [SetDecl],
    /// The shared ICMP sets; the first has the set ID `named.len() + 1`.
    icmp: &'a [IcmpList],
}

/// The kernel expressions of one plan expression. `anonymous` is the set ID of
/// the rule's next ICMP type list.
fn kernel_exprs(w: &mut Writer<'_>, expr: &Expr, refs: SetRefs<'_>, anonymous: &mut u32) -> Encode {
    let sets = refs.named;
    match *expr {
        Expr::Nfproto(family) => {
            let value = match family {
                Family::Ipv4 => NFPROTO_IPV4,
                Family::Ipv6 => NFPROTO_IPV6,
            };
            meta(w, NFT_META_NFPROTO)?;
            cmp(w, NFT_CMP_EQ, &[value])
        }
        Expr::L4proto(protocol) => {
            meta(w, NFT_META_L4PROTO)?;
            cmp(w, NFT_CMP_EQ, &[protocol])
        }
        Expr::Addr { field, prefix } => prefix_match(w, field, &prefix),
        Expr::AddrInSet {
            field,
            family,
            set_id,
        } => {
            let set = sets
                .get(usize::from(set_id))
                .filter(|s| s.id == set_id && s.family == family)
                .ok_or(INVALID)?;
            address(w, field, family)?;
            // Named sets are numbered first, from 1, in declaration order.
            lookup(
                w,
                set.name().as_bytes(),
                u32::from(set_id).saturating_add(1),
            )
        }
        Expr::Port { field, first, last } => {
            let offset = match field {
                PortField::Src => 0,
                PortField::Dst => 2,
            };
            payload(w, NFT_PAYLOAD_TRANSPORT_HEADER, offset, 2)?;
            if first == last {
                cmp(w, NFT_CMP_EQ, &first.to_be_bytes())
            } else {
                expression(w, b"range", |w| {
                    w.attr_be32(NFTA_RANGE_SREG, NFT_REG_1)?;
                    w.attr_be32(NFTA_RANGE_OP, NFT_RANGE_EQ)?;
                    data(w, NFTA_RANGE_FROM_DATA, &first.to_be_bytes())?;
                    data(w, NFTA_RANGE_TO_DATA, &last.to_be_bytes())
                })
            }
        }
        Expr::IcmpType { types } => {
            payload(w, NFT_PAYLOAD_TRANSPORT_HEADER, 0, 1)?;
            if needs_set(&types) {
                let set_id = *anonymous;
                *anonymous = set_id.saturating_add(1);
                lookup(w, ANONYMOUS_NAME, set_id)
            } else {
                let only = type_list(&types).next().ok_or(INVALID)?;
                cmp(w, NFT_CMP_EQ, &[only])
            }
        }
        Expr::IcmpTypeInSet { index } => {
            // An index without a set is refused, never encoded as a rule
            // without its match.
            let index = usize::from(index);
            refs.icmp.get(index).ok_or(INVALID)?;
            let set_id = refs
                .named
                .len()
                .checked_add(index)
                .and_then(|n| n.checked_add(1))
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(INVALID)?;
            payload(w, NFT_PAYLOAD_TRANSPORT_HEADER, 0, 1)?;
            lookup(w, icmp_set_name(index).as_str().as_bytes(), set_id)
        }
        Expr::Hoplimit(limit) => {
            payload(w, NFT_PAYLOAD_NETWORK_HEADER, 7, 1)?;
            cmp(w, NFT_CMP_EQ, &[limit])
        }
        Expr::CtState(mask) => {
            expression(w, b"ct", |w| {
                w.attr_be32(NFTA_CT_DREG, NFT_REG_1)?;
                w.attr_be32(NFTA_CT_KEY, NFT_CT_STATE)
            })?;
            bitwise(w, &mask.to_ne_bytes())?;
            cmp(w, NFT_CMP_NEQ, &0u32.to_ne_bytes())
        }
        Expr::Iif(index) => {
            meta(w, NFT_META_IIF)?;
            cmp(w, NFT_CMP_EQ, &index.to_ne_bytes())
        }
        Expr::Oif(index) => {
            meta(w, NFT_META_OIF)?;
            cmp(w, NFT_CMP_EQ, &index.to_ne_bytes())
        }
        Expr::SkUid(uid) => {
            meta(w, NFT_META_SKUID)?;
            cmp(w, NFT_CMP_EQ, &uid.to_ne_bytes())
        }
        Expr::Counter => expression(w, b"counter", |w| {
            w.attr_be64(NFTA_COUNTER_BYTES, 0)?;
            w.attr_be64(NFTA_COUNTER_PACKETS, 0)
        }),
        Expr::Limit => expression(w, b"limit", |w| {
            w.attr_be64(NFTA_LIMIT_RATE, 5)?;
            w.attr_be64(NFTA_LIMIT_UNIT, 60)?;
            w.attr_be32(NFTA_LIMIT_BURST, 5)?;
            w.attr_be32(NFTA_LIMIT_TYPE, NFT_LIMIT_PKTS)?;
            w.attr_be32(NFTA_LIMIT_FLAGS, 0)
        }),
        Expr::Log(prefix) => expression(w, b"log", |w| {
            w.attr_str(NFTA_LOG_PREFIX, prefix.as_str().as_bytes())
        }),
        Expr::Accept => verdict(w, NF_ACCEPT, None),
        Expr::Drop => verdict(w, NF_DROP, None),
        Expr::Jump(chain) => verdict(w, NFT_JUMP.cast_unsigned(), Some(chain)),
        Expr::RejectTcpReset => expression(w, b"reject", |w| {
            w.attr_be32(NFTA_REJECT_TYPE, NFT_REJECT_TCP_RST)
        }),
        Expr::RejectPortUnreachable => expression(w, b"reject", |w| {
            w.attr_be32(NFTA_REJECT_TYPE, NFT_REJECT_ICMPX_UNREACH)?;
            w.attr(NFTA_REJECT_ICMP_CODE, &[NFT_REJECT_ICMPX_PORT_UNREACH])
        }),
    }
}

/// The anonymous sets of a rule, then its NEWRULE. Returns the sequence number
/// of the NEWRULE.
fn rule(
    b: &mut BatchWriter<'_>,
    rule: &PlanRule,
    refs: SetRefs<'_>,
    next_set_id: &mut u32,
    flags: u16,
) -> Result<u32, ApplyFailure> {
    let family = if rule
        .exprs()
        .contains(&Expr::L4proto(surma_ipc::ruleset::Protocol::Icmpv6 as u8))
    {
        Family::Ipv6
    } else {
        Family::Ipv4
    };
    let datatype = icmp_datatype(family);
    let mut anonymous = *next_set_id;
    for expr in rule.exprs() {
        if let Expr::IcmpType { types } = expr
            && needs_set(types)
        {
            icmp_set(
                b,
                ANONYMOUS_NAME,
                NFT_SET_ANONYMOUS | NFT_SET_CONSTANT,
                types,
                datatype,
                *next_set_id,
            )?;
            *next_set_id = next_set_id.saturating_add(1);
        }
    }
    b.command(NFT_MSG_NEWRULE, NLM_F_CREATE | NLM_F_APPEND | flags, |w| {
        w.attr_str(NFTA_RULE_CHAIN, rule.chain().as_str().as_bytes())?;
        w.nest(NFTA_RULE_EXPRESSIONS, |w| {
            for expr in rule.exprs() {
                kernel_exprs(w, expr, refs, &mut anonymous)?;
            }
            Ok(())
        })?;
        if let Some(comment) = rule.comment() {
            // One udata attribute: type, length, the text and a NUL.
            let len = u8::try_from(comment.len().saturating_add(1)).map_err(|_| INVALID)?;
            w.attr_parts(
                NFTA_RULE_USERDATA,
                &[&[NFTNL_UDATA_RULE_COMMENT, len], comment.as_bytes(), &[0]],
            )?;
        }
        Ok(())
    })
}

fn chain(b: &mut BatchWriter<'_>, batch: &Batch<'_>, name: ChainName) -> Encode {
    let policy = batch.plan.policy(name);
    b.command(NFT_MSG_NEWCHAIN, NLM_F_CREATE, |w| {
        w.attr_str(NFTA_CHAIN_NAME, name.as_str().as_bytes())?;
        let Some(policy) = policy else {
            return Ok(());
        };
        let hook = if name == ChainName::Input {
            NF_INET_LOCAL_IN
        } else {
            NF_INET_LOCAL_OUT
        };
        w.nest(NFTA_CHAIN_HOOK, |w| {
            w.attr_be32(NFTA_HOOK_HOOKNUM, hook)?;
            w.attr_be32(NFTA_HOOK_PRIORITY, 0)
        })?;
        let policy = match policy {
            Policy::Accept => NF_ACCEPT,
            Policy::Drop => NF_DROP,
        };
        w.attr_be32(NFTA_CHAIN_POLICY, policy)?;
        w.attr_str(NFTA_CHAIN_TYPE, b"filter")
    })?;
    Ok(())
}

/// Writes the batch into `out`, which never grows beyond `limit`. Without
/// `end` there is no BATCH_END, so the kernel validates and aborts.
pub(super) fn encode(
    batch: &Batch<'_>,
    first_seq: u32,
    out: &mut Vec<u8>,
    limit: usize,
    end: bool,
) -> Result<Encoded, ApplyFailure> {
    if batch.plan.is_incomplete() {
        out.clear();
        return Err(TOO_LONG);
    }
    let (last, rules) = batch.plan.rules().split_last().ok_or(INVALID)?;
    let mut b = BatchWriter {
        writer: Writer::new(out, limit),
        next_seq: first_seq,
        messages: 0,
    };
    b.frame(NFNL_MSG_BATCH_BEGIN)?;
    // Create, delete, create: deleting a table that does not exist would fail
    // the batch (§42 Commit batch).
    let table_flags = |w: &mut Writer<'_>| w.attr_be32(NFTA_TABLE_FLAGS, 0);
    b.command(NFT_MSG_NEWTABLE, NLM_F_CREATE, table_flags)?;
    b.command(NFT_MSG_DELTABLE, 0, |_| Ok(()))?;
    b.command(NFT_MSG_NEWTABLE, NLM_F_CREATE, table_flags)?;

    let mut set_id = 1u32;
    let mut covered = 0usize;
    for (position, set) in batch.sets.iter().enumerate() {
        if usize::from(set.id) != position {
            return Err(INVALID);
        }
        named_set(&mut b, batch, set, set_id)?;
        covered = covered.saturating_add(intervals::of_set(batch.elements, set.id).len());
        set_id = set_id.saturating_add(1);
    }
    // Every element belongs to a declared set and none was passed over.
    if covered != batch.elements.len() {
        return Err(INVALID);
    }
    // The shared ICMP sets follow the named sets and come before the chains.
    let icmp = batch.plan.icmp_lists();
    shared_icmp_sets(&mut b, icmp, set_id)?;
    set_id = set_id.saturating_add(u32::try_from(icmp.len()).map_err(|_| INVALID)?);
    let refs = SetRefs {
        named: batch.sets,
        icmp,
    };
    for name in CHAINS {
        chain(&mut b, batch, name)?;
    }
    for r in rules {
        rule(&mut b, r, refs, &mut set_id, 0)?;
    }
    let ack_seq = rule(&mut b, last, refs, &mut set_id, NLM_F_ACK)?;
    if end {
        b.frame(NFNL_MSG_BATCH_END)?;
    }
    Ok(Encoded {
        ack_seq,
        next_seq: b.next_seq,
        messages: b.messages,
    })
}

/// Encodes the whole batch, BATCH_END included, numbering its messages from
/// `first_seq`. A batch longer than [`max_batch_len`] for the limits and host
/// of its plan is refused with `EMSGSIZE` (90).
pub fn encode_batch(
    batch: &Batch<'_>,
    first_seq: u32,
    out: &mut Vec<u8>,
) -> Result<(), ApplyFailure> {
    let limit = batch.plan.encoded_bound();
    let result = encode(batch, first_seq, out, limit, true);
    if result.is_err() {
        out.clear();
    }
    result.map(|_| ())
}

// Upper bounds on the parts of a batch, in bytes.
/// BATCH_BEGIN, BATCH_END and the three table messages.
const FRAMING_MAX: usize = 256;
/// NEWSET of a named set with a 31-character name.
const NAMED_SET_MAX: usize = 100;
/// NEWSET and the header of the NEWSETELEM of a shared ICMP set.
const ICMP_SET_MAX: usize = 180;
/// One element of a shared ICMP set.
const ICMP_ELEMENT_MAX: usize = 16;
/// A NEWSETELEM without its elements.
const ELEMENTS_HEADER_MAX: usize = 80;
/// The start and end elements of one IPv6 interval.
const INTERVAL_MAX: usize = 72;
const CHAIN_MAX: usize = 100;
/// The largest NEWRULE: a marker-sized comment and every expression a rule
/// can have, each at its longest, come to under 1300 bytes.
const RULE_MAX: usize = 1536;
/// NEWSET and NEWSETELEM of an anonymous set with all 256 ICMP types.
const ANONYMOUS_SET_MAX: usize = 4352;
/// The anonymous sets of the fixed parts.
const FIXED_ANONYMOUS_SETS: usize = 4;
/// Room for the startup probe's batch under any limits.
const PROBE_FLOOR: Limits = Limits {
    max_sets: 16,
    max_set_elements: 32,
    max_rules: 32,
    max_icmp_types: 32,
};

/// An upper bound on the length of any batch the limits and host allow
/// (ADR 0002, U2). The worst case is that every record is a LOG_DROP, that the
/// records use as many distinct ICMP lists as the limits allow, and that the
/// sets have the most elements, none adjacent.
/// Small limits are raised to what the startup probe needs.
pub fn max_batch_len(limits: Limits, host: &Host) -> usize {
    let raised = Limits {
        max_sets: limits.max_sets.max(PROBE_FLOOR.max_sets),
        max_set_elements: limits.max_set_elements.max(PROBE_FLOOR.max_set_elements),
        max_rules: limits.max_rules.max(PROBE_FLOOR.max_rules),
        max_icmp_types: limits.max_icmp_types.max(PROBE_FLOOR.max_icmp_types),
    };
    let count = |n: u32| usize::try_from(n).unwrap_or(usize::MAX);
    let sets = count(raised.max_sets);
    let elements = count(raised.max_set_elements);
    let records = count(raised.max_rules);
    let icmp_types = count(raised.max_icmp_types);

    // Each set may need one partly filled NEWSETELEM.
    let named = sets.saturating_mul(NAMED_SET_MAX + ELEMENTS_HEADER_MAX);
    let intervals = elements
        .saturating_mul(INTERVAL_MAX)
        .saturating_add((elements / INTERVALS_PER_MESSAGE).saturating_mul(ELEMENTS_HEADER_MAX));
    let fixed = host
        .base_chain_rules()
        .saturating_add(1)
        .saturating_add(host.failsafe_prefixes().len())
        .saturating_mul(RULE_MAX)
        .saturating_add(FIXED_ANONYMOUS_SETS * ANONYMOUS_SET_MAX);
    let record_rules = records.saturating_mul(2 * RULE_MAX);
    let shared = icmp_set_limit(raised)
        .saturating_mul(ICMP_SET_MAX)
        .saturating_add(icmp_types.saturating_mul(ICMP_ELEMENT_MAX));

    [
        FRAMING_MAX,
        named,
        intervals,
        CHAINS.len().saturating_mul(CHAIN_MAX),
        fixed,
        record_rules,
        shared,
    ]
    .into_iter()
    .fold(0, usize::saturating_add)
}
