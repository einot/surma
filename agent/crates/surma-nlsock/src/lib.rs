//! The two `NETLINK_NETFILTER` sockets of the Firewall Helper
//! (docs/linux-agent-security-spec.md §25, §27; ADR 0002,
//! docs/adr/0002-nftables-backend.md, section 2 and revisions N1-N7 and U1).
//!
//! `NetlinkSocket` implements `surma_nft::Socket` and
//! `surma_nft::EventSocket`. It is the whole of the helper's netlink I/O:
//!
//! - during initialization: open, bind, set and read socket options, and read
//!   the port ID;
//! - afterwards: send one datagram, receive one datagram, and, on the event
//!   socket only, `bind()` on the open descriptor, to leave the nf_tables
//!   group before each batch and to rejoin it afterwards (spec §25 "The
//!   batch").
//!
//! The helper's seccomp policy has to allow that `bind()` after
//! initialization, for the event socket's descriptor only (spec §27). On
//! operating systems other than Linux the crate is empty.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod socket;

#[cfg(target_os = "linux")]
pub use socket::NetlinkSocket;
