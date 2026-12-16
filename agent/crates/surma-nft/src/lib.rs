//! nftables backend of the Firewall Helper (docs/linux-agent-security-spec.md §25, §27, §42; ADR 0002, docs/adr/0002-nftables-backend.md).
//!
//! The crate has three layers, each public so that it can be tested on its
//! own (ADR 0002 section 2):
//!
//! * [`Plan`]: a verified ruleset (or the failsafe policy) and the host's
//!   fixed configuration, translated into typed chains, rules and
//!   expressions.
//! * [`NftBackend`]: implements [`surma_ipc::Backend`]; keeps the view of the
//!   table, the reconciliation target, the status and the self-heal. It
//!   reaches the kernel only through the typed [`Kernel`] trait.
//! * [`NetlinkKernel`]: implements [`Kernel`] by building netlink messages
//!   and reading the replies, over the byte-level [`Socket`] trait.
//!
//! The crate performs no I/O, keeps no clock and has no global state. No
//! nftables script text exists here: the kernel gets only netlink messages
//! built from typed data (spec §25).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod backend;
mod config;
mod intervals;
mod kernel;
mod marker;
mod netlink;
mod plan;
mod probe;
mod text;

pub use backend::{Fatal, InitError, NftBackend};
pub use config::{Address, ConfigError, Host, HostConfig, Millis};
pub use kernel::{
    ApplyFailure, BaseChain, Batch, Events, Hook, Kernel, Observed, ObservedChain, ObservedSet,
    QueryError,
};
pub use marker::{Marker, MarkerText};
pub use netlink::{
    AckCollector, EventSocket, NetlinkKernel, Recv, Socket, classify_events, encode_batch,
    max_batch_len,
};
pub use plan::{
    AddrField, CHAINS, ChainName, Expr, IcmpList, LogPrefix, Plan, PlanRule, Policy, PortField,
};

/// The helper schema: the version of the fixed parts the helper builds itself
/// (spec §25 Translation, §42 Table marker).
pub const HELPER_SCHEMA: u16 = 1;
/// The most controller addresses accepted at bootstrap (spec §25).
pub const MAX_CONTROLLER_ADDRESSES: usize = 16;
/// The most failsafe prefixes accepted at bootstrap (spec §25).
pub const MAX_FAILSAFE_PREFIXES: usize = 64;
