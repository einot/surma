//! The two `NETLINK_NETFILTER` sockets of the Firewall Helper
//! (docs/linux-agent-security-spec.md §25, §27; ADR 0002,
//! docs/adr/0002-nftables-backend.md, section 2 and revisions N1-N7).
//!
//! `NetlinkSocket` implements `surma_nft::Socket`: open, bind, set buffer
//! sizes, send one datagram, receive one datagram. It is the whole of the
//! helper's netlink I/O. On operating systems other than Linux the crate is
//! empty.

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod socket;

#[cfg(target_os = "linux")]
pub use socket::NetlinkSocket;
