//! Constants of the kernel interface (ADR 0002, "Netlink encoding"), each with
//! the Linux v5.15 UAPI header and symbol it comes from, under
//! `include/uapi/linux/`. They were written from memory and from the ADR, not
//! compared with the headers: Tier 2 (spec §44) runs them against a kernel.

// linux/netlink.h
/// `NLMSG_ERROR`.
pub(super) const NLMSG_ERROR: u16 = 2;
/// `NLMSG_DONE`.
pub(super) const NLMSG_DONE: u16 = 3;
/// `NLMSG_MIN_TYPE`.
const NLMSG_MIN_TYPE: u16 = 0x10;
/// `NLM_F_REQUEST`.
pub(super) const NLM_F_REQUEST: u16 = 0x1;
/// `NLM_F_ACK`.
pub(super) const NLM_F_ACK: u16 = 0x4;
/// `NLM_F_DUMP_INTR`.
pub(super) const NLM_F_DUMP_INTR: u16 = 0x10;
/// `NLM_F_DUMP` (`NLM_F_ROOT | NLM_F_MATCH`).
pub(super) const NLM_F_DUMP: u16 = 0x300;
/// `NLM_F_CREATE`.
pub(super) const NLM_F_CREATE: u16 = 0x400;
/// `NLM_F_APPEND`.
pub(super) const NLM_F_APPEND: u16 = 0x800;
/// `NLA_F_NESTED`.
pub(super) const NLA_F_NESTED: u16 = 0x8000;
/// `NLA_TYPE_MASK` (`~(NLA_F_NESTED | NLA_F_NET_BYTEORDER)`).
pub(super) const NLA_TYPE_MASK: u16 = 0x3FFF;
/// Size of `struct nlmsghdr`.
pub(super) const NLMSG_HDRLEN: usize = 16;
/// Size of `struct nlattr`.
pub(super) const NLA_HDRLEN: usize = 4;

// asm-generic/errno-base.h and asm-generic/errno.h
/// `ENOENT`.
pub(super) const ENOENT: u16 = 2;
/// `EAGAIN`.
pub(super) const EAGAIN: u16 = 11;
/// `EINVAL`.
pub(super) const EINVAL: u16 = 22;
/// `EMSGSIZE`.
pub(super) const EMSGSIZE: u16 = 90;
/// `ENOBUFS`.
pub(super) const ENOBUFS: u16 = 105;

// linux/netfilter.h
/// `NFPROTO_UNSPEC`.
pub(super) const NFPROTO_UNSPEC: u8 = 0;
/// `NFPROTO_INET`.
pub(super) const NFPROTO_INET: u8 = 1;
/// `NFPROTO_IPV4`.
pub(super) const NFPROTO_IPV4: u8 = 2;
/// `NFPROTO_IPV6`.
pub(super) const NFPROTO_IPV6: u8 = 10;
/// `NF_INET_LOCAL_IN`.
pub(super) const NF_INET_LOCAL_IN: u32 = 1;
/// `NF_INET_LOCAL_OUT`.
pub(super) const NF_INET_LOCAL_OUT: u32 = 3;
/// `NF_DROP`.
pub(super) const NF_DROP: u32 = 0;
/// `NF_ACCEPT`.
pub(super) const NF_ACCEPT: u32 = 1;

// linux/netfilter/nfnetlink.h
/// `NFNETLINK_V0`.
pub(super) const NFNETLINK_V0: u8 = 0;
/// `NFNL_SUBSYS_NFTABLES`.
pub(super) const NFNL_SUBSYS_NFTABLES: u16 = 10;
/// `NFNL_MSG_BATCH_BEGIN`.
pub(super) const NFNL_MSG_BATCH_BEGIN: u16 = NLMSG_MIN_TYPE;
/// `NFNL_MSG_BATCH_END`.
pub(super) const NFNL_MSG_BATCH_END: u16 = NLMSG_MIN_TYPE + 1;
/// Size of `struct nfgenmsg`.
pub(super) const NFGENMSG_LEN: usize = 4;

// linux/netfilter/nf_tables.h: enum nf_tables_msg_types
pub(super) const NFT_MSG_NEWTABLE: u16 = 0;
pub(super) const NFT_MSG_GETTABLE: u16 = 1;
pub(super) const NFT_MSG_DELTABLE: u16 = 2;
pub(super) const NFT_MSG_NEWCHAIN: u16 = 3;
pub(super) const NFT_MSG_GETCHAIN: u16 = 4;
pub(super) const NFT_MSG_DELCHAIN: u16 = 5;
pub(super) const NFT_MSG_NEWRULE: u16 = 6;
pub(super) const NFT_MSG_GETRULE: u16 = 7;
pub(super) const NFT_MSG_NEWSET: u16 = 9;
pub(super) const NFT_MSG_GETSET: u16 = 10;
pub(super) const NFT_MSG_NEWSETELEM: u16 = 12;
pub(super) const NFT_MSG_GETSETELEM: u16 = 13;
pub(super) const NFT_MSG_NEWGEN: u16 = 15;
pub(super) const NFT_MSG_GETGEN: u16 = 16;

/// The `nlmsg_type` of an nf_tables message.
pub(super) const fn nft_type(msg: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | msg
}

// linux/netfilter/nf_tables.h: attributes
/// `NFTA_LIST_ELEM`.
pub(super) const NFTA_LIST_ELEM: u16 = 1;
/// Attribute 1 of every nf_tables message about a table's object, for example
/// `NFTA_TABLE_NAME`, `NFTA_CHAIN_TABLE`, `NFTA_RULE_TABLE`, `NFTA_SET_TABLE`
/// and `NFTA_SET_ELEM_LIST_TABLE`.
pub(super) const NFTA_TABLE: u16 = 1;
/// `NFTA_TABLE_FLAGS`.
pub(super) const NFTA_TABLE_FLAGS: u16 = 2;
/// `NFTA_CHAIN_NAME`.
pub(super) const NFTA_CHAIN_NAME: u16 = 3;
/// `NFTA_CHAIN_HOOK`.
pub(super) const NFTA_CHAIN_HOOK: u16 = 4;
/// `NFTA_CHAIN_POLICY`.
pub(super) const NFTA_CHAIN_POLICY: u16 = 5;
/// `NFTA_CHAIN_TYPE`.
pub(super) const NFTA_CHAIN_TYPE: u16 = 7;
/// `NFTA_HOOK_HOOKNUM`.
pub(super) const NFTA_HOOK_HOOKNUM: u16 = 1;
/// `NFTA_HOOK_PRIORITY`.
pub(super) const NFTA_HOOK_PRIORITY: u16 = 2;
/// `NFTA_RULE_CHAIN`.
pub(super) const NFTA_RULE_CHAIN: u16 = 2;
/// `NFTA_RULE_EXPRESSIONS`.
pub(super) const NFTA_RULE_EXPRESSIONS: u16 = 4;
/// `NFTA_RULE_USERDATA`.
pub(super) const NFTA_RULE_USERDATA: u16 = 7;
/// `NFTA_SET_NAME`.
pub(super) const NFTA_SET_NAME: u16 = 2;
/// `NFTA_SET_FLAGS`.
pub(super) const NFTA_SET_FLAGS: u16 = 3;
/// `NFTA_SET_KEY_TYPE`.
pub(super) const NFTA_SET_KEY_TYPE: u16 = 4;
/// `NFTA_SET_KEY_LEN`.
pub(super) const NFTA_SET_KEY_LEN: u16 = 5;
/// `NFTA_SET_ID`.
pub(super) const NFTA_SET_ID: u16 = 10;
/// `NFTA_SET_ELEM_LIST_SET`.
pub(super) const NFTA_SET_ELEM_LIST_SET: u16 = 2;
/// `NFTA_SET_ELEM_LIST_ELEMENTS`.
pub(super) const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
/// `NFTA_SET_ELEM_LIST_SET_ID`.
pub(super) const NFTA_SET_ELEM_LIST_SET_ID: u16 = 4;
/// `NFTA_SET_ELEM_KEY`.
pub(super) const NFTA_SET_ELEM_KEY: u16 = 1;
/// `NFTA_SET_ELEM_FLAGS`.
pub(super) const NFTA_SET_ELEM_FLAGS: u16 = 3;
/// `NFTA_DATA_VALUE`.
pub(super) const NFTA_DATA_VALUE: u16 = 1;
/// `NFTA_DATA_VERDICT`.
pub(super) const NFTA_DATA_VERDICT: u16 = 2;
/// `NFTA_VERDICT_CODE`.
pub(super) const NFTA_VERDICT_CODE: u16 = 1;
/// `NFTA_VERDICT_CHAIN`.
pub(super) const NFTA_VERDICT_CHAIN: u16 = 2;
/// `NFTA_EXPR_NAME`.
pub(super) const NFTA_EXPR_NAME: u16 = 1;
/// `NFTA_EXPR_DATA`.
pub(super) const NFTA_EXPR_DATA: u16 = 2;
/// `NFTA_META_DREG`.
pub(super) const NFTA_META_DREG: u16 = 1;
/// `NFTA_META_KEY`.
pub(super) const NFTA_META_KEY: u16 = 2;
/// `NFTA_CMP_SREG`.
pub(super) const NFTA_CMP_SREG: u16 = 1;
/// `NFTA_CMP_OP`.
pub(super) const NFTA_CMP_OP: u16 = 2;
/// `NFTA_CMP_DATA`.
pub(super) const NFTA_CMP_DATA: u16 = 3;
/// `NFTA_PAYLOAD_DREG`.
pub(super) const NFTA_PAYLOAD_DREG: u16 = 1;
/// `NFTA_PAYLOAD_BASE`.
pub(super) const NFTA_PAYLOAD_BASE: u16 = 2;
/// `NFTA_PAYLOAD_OFFSET`.
pub(super) const NFTA_PAYLOAD_OFFSET: u16 = 3;
/// `NFTA_PAYLOAD_LEN`.
pub(super) const NFTA_PAYLOAD_LEN: u16 = 4;
/// `NFTA_BITWISE_SREG`.
pub(super) const NFTA_BITWISE_SREG: u16 = 1;
/// `NFTA_BITWISE_DREG`.
pub(super) const NFTA_BITWISE_DREG: u16 = 2;
/// `NFTA_BITWISE_LEN`.
pub(super) const NFTA_BITWISE_LEN: u16 = 3;
/// `NFTA_BITWISE_MASK`.
pub(super) const NFTA_BITWISE_MASK: u16 = 4;
/// `NFTA_BITWISE_XOR`.
pub(super) const NFTA_BITWISE_XOR: u16 = 5;
/// `NFTA_RANGE_SREG`.
pub(super) const NFTA_RANGE_SREG: u16 = 1;
/// `NFTA_RANGE_OP`.
pub(super) const NFTA_RANGE_OP: u16 = 2;
/// `NFTA_RANGE_FROM_DATA`.
pub(super) const NFTA_RANGE_FROM_DATA: u16 = 3;
/// `NFTA_RANGE_TO_DATA`.
pub(super) const NFTA_RANGE_TO_DATA: u16 = 4;
/// `NFTA_LOOKUP_SET`.
pub(super) const NFTA_LOOKUP_SET: u16 = 1;
/// `NFTA_LOOKUP_SREG`.
pub(super) const NFTA_LOOKUP_SREG: u16 = 2;
/// `NFTA_LOOKUP_SET_ID`.
pub(super) const NFTA_LOOKUP_SET_ID: u16 = 4;
/// `NFTA_CT_DREG`.
pub(super) const NFTA_CT_DREG: u16 = 1;
/// `NFTA_CT_KEY`.
pub(super) const NFTA_CT_KEY: u16 = 2;
/// `NFTA_COUNTER_BYTES`.
pub(super) const NFTA_COUNTER_BYTES: u16 = 1;
/// `NFTA_COUNTER_PACKETS`.
pub(super) const NFTA_COUNTER_PACKETS: u16 = 2;
/// `NFTA_LIMIT_RATE`.
pub(super) const NFTA_LIMIT_RATE: u16 = 1;
/// `NFTA_LIMIT_UNIT`.
pub(super) const NFTA_LIMIT_UNIT: u16 = 2;
/// `NFTA_LIMIT_BURST`.
pub(super) const NFTA_LIMIT_BURST: u16 = 3;
/// `NFTA_LIMIT_TYPE`.
pub(super) const NFTA_LIMIT_TYPE: u16 = 4;
/// `NFTA_LIMIT_FLAGS`.
pub(super) const NFTA_LIMIT_FLAGS: u16 = 5;
/// `NFTA_LOG_PREFIX`.
pub(super) const NFTA_LOG_PREFIX: u16 = 2;
/// `NFTA_IMMEDIATE_DREG`.
pub(super) const NFTA_IMMEDIATE_DREG: u16 = 1;
/// `NFTA_IMMEDIATE_DATA`.
pub(super) const NFTA_IMMEDIATE_DATA: u16 = 2;
/// `NFTA_REJECT_TYPE`.
pub(super) const NFTA_REJECT_TYPE: u16 = 1;
/// `NFTA_REJECT_ICMP_CODE`.
pub(super) const NFTA_REJECT_ICMP_CODE: u16 = 2;
/// `NFTA_GEN_ID`.
pub(super) const NFTA_GEN_ID: u16 = 1;

// linux/netfilter/nf_tables.h: values
/// `NFT_REG_VERDICT`.
pub(super) const NFT_REG_VERDICT: u32 = 0;
/// `NFT_REG_1`.
pub(super) const NFT_REG_1: u32 = 1;
/// `NFT_JUMP`, a negative verdict code.
pub(super) const NFT_JUMP: i32 = -3;
/// `NFT_SET_ANONYMOUS`.
pub(super) const NFT_SET_ANONYMOUS: u32 = 0x1;
/// `NFT_SET_CONSTANT`.
pub(super) const NFT_SET_CONSTANT: u32 = 0x2;
/// `NFT_SET_INTERVAL`.
pub(super) const NFT_SET_INTERVAL: u32 = 0x4;
/// `NFT_SET_ELEM_INTERVAL_END`.
pub(super) const NFT_SET_ELEM_INTERVAL_END: u32 = 0x1;
/// `NFT_META_IIF`.
pub(super) const NFT_META_IIF: u32 = 4;
/// `NFT_META_OIF`.
pub(super) const NFT_META_OIF: u32 = 5;
/// `NFT_META_SKUID`.
pub(super) const NFT_META_SKUID: u32 = 10;
/// `NFT_META_NFPROTO`.
pub(super) const NFT_META_NFPROTO: u32 = 15;
/// `NFT_META_L4PROTO`.
pub(super) const NFT_META_L4PROTO: u32 = 16;
/// `NFT_CT_STATE`.
pub(super) const NFT_CT_STATE: u32 = 0;
/// `NFT_CMP_EQ`.
pub(super) const NFT_CMP_EQ: u32 = 0;
/// `NFT_CMP_NEQ`.
pub(super) const NFT_CMP_NEQ: u32 = 1;
/// `NFT_RANGE_EQ`.
pub(super) const NFT_RANGE_EQ: u32 = 0;
/// `NFT_PAYLOAD_NETWORK_HEADER`.
pub(super) const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
/// `NFT_PAYLOAD_TRANSPORT_HEADER`.
pub(super) const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
/// `NFT_LIMIT_PKTS`.
pub(super) const NFT_LIMIT_PKTS: u32 = 0;
/// `NFT_REJECT_TCP_RST`.
pub(super) const NFT_REJECT_TCP_RST: u32 = 1;
/// `NFT_REJECT_ICMPX_UNREACH`.
pub(super) const NFT_REJECT_ICMPX_UNREACH: u32 = 2;
/// `NFT_REJECT_ICMPX_PORT_UNREACH`.
pub(super) const NFT_REJECT_ICMPX_PORT_UNREACH: u8 = 1;

// Not kernel constants: the kernel stores a set's key type without reading it.
// They are nftables' datatype numbers, `include/datatype.h` of nftables, for
// `nft` to print the set. UNVERIFIED: to be confirmed against the nftables
// version CI pins (ADR 0002, "Netlink encoding").
/// `TYPE_IPADDR`.
pub(super) const NFT_DATATYPE_IPADDR: u32 = 7;
/// `TYPE_IP6ADDR`.
pub(super) const NFT_DATATYPE_IP6ADDR: u32 = 8;
/// `TYPE_ICMP_TYPE`.
pub(super) const NFT_DATATYPE_ICMP_TYPE: u32 = 14;
/// `TYPE_ICMP6_TYPE`.
pub(super) const NFT_DATATYPE_ICMP6_TYPE: u32 = 29;

// libnftnl, `include/libnftnl/udata.h`.
/// `NFTNL_UDATA_RULE_COMMENT`.
pub(super) const NFTNL_UDATA_RULE_COMMENT: u8 = 0;
