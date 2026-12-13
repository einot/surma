//! The host configuration the bootstrap read (docs/linux-agent-security-spec.md
//! §9, §25 Translation; ADR 0002 "Public API", revision R1 and assumptions 5,
//! 29, 30).

use alloc::vec::Vec;

use surma_ipc::ruleset::{Family, Prefix};

use crate::{MAX_CONTROLLER_ADDRESSES, MAX_FAILSAFE_PREFIXES};

/// Monotonic time in milliseconds, given by the helper's loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Millis(pub u64);

/// An IP address; IPv4 uses the first four bytes of `addr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address {
    pub family: Family,
    pub addr: [u8; 16],
}

/// What the bootstrap read (§9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostConfig {
    pub controller_addresses: Vec<Address>,
    pub stream_port: u16,
    pub enrollment_port: u16,
    pub agent_uid: u32,
    /// `None` when no failsafe policy is configured.
    pub failsafe_ssh_from: Option<Vec<Prefix>>,
}

/// A validated and normalized [`HostConfig`]: addresses and failsafe prefixes
/// in the order of §25 and without duplicates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    addresses: Vec<Address>,
    ports: Vec<u16>,
    agent_uid: u32,
    failsafe: Option<Vec<Prefix>>,
}

/// Why a configuration is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    NoControllerAddress,
    TooManyAddresses,
    /// An IPv4 address with a non-zero byte after the first four.
    BadAddress,
    ZeroPort,
    TooManyFailsafePrefixes,
    /// A failsafe prefix of length 0, longer than its family allows, or with
    /// host bits or (IPv4) bytes after the fourth set.
    BadPrefix,
    /// `limits.max_sets` above 65535.
    LimitsTooLarge,
}

/// The size of an address of the family.
pub(crate) const fn address_len(family: Family) -> usize {
    match family {
        Family::Ipv4 => 4,
        Family::Ipv6 => 16,
    }
}

/// The length of a prefix that covers one address.
pub(crate) const fn full_prefix_len(family: Family) -> u8 {
    match family {
        Family::Ipv4 => 32,
        Family::Ipv6 => 128,
    }
}

/// The netmask byte `i` of a `len`-bit prefix.
pub(crate) fn net_mask(len: u8, i: usize) -> u8 {
    let covered = usize::from(len).saturating_sub(i.saturating_mul(8)).min(8);
    let host = u32::try_from(covered)
        .ok()
        .and_then(|bits| 0xFFu8.checked_shr(bits))
        .unwrap_or(0);
    !host
}

fn address_is_valid(a: &Address) -> bool {
    a.addr
        .iter()
        .skip(address_len(a.family))
        .all(|&byte| byte == 0)
}

fn failsafe_prefix_is_valid(p: &Prefix) -> bool {
    if p.len == 0 || p.len > full_prefix_len(p.family) {
        return false;
    }
    // Covers both the host bits and, for IPv4, bytes 4-15.
    p.addr
        .iter()
        .enumerate()
        .all(|(i, &byte)| byte & !net_mask(p.len, i) == 0)
}

impl Host {
    /// Checks, in this order: addresses (none, too many, bad), ports, failsafe
    /// prefixes (too many, bad). The limits count entries as configured,
    /// duplicates included.
    pub fn new(config: HostConfig) -> Result<Host, ConfigError> {
        let mut addresses = config.controller_addresses;
        if addresses.is_empty() {
            return Err(ConfigError::NoControllerAddress);
        }
        if addresses.len() > MAX_CONTROLLER_ADDRESSES {
            return Err(ConfigError::TooManyAddresses);
        }
        if !addresses.iter().all(address_is_valid) {
            return Err(ConfigError::BadAddress);
        }
        if config.stream_port == 0 || config.enrollment_port == 0 {
            return Err(ConfigError::ZeroPort);
        }
        let mut failsafe = config.failsafe_ssh_from;
        if let Some(prefixes) = failsafe.as_mut() {
            if prefixes.len() > MAX_FAILSAFE_PREFIXES {
                return Err(ConfigError::TooManyFailsafePrefixes);
            }
            if !prefixes.iter().all(failsafe_prefix_is_valid) {
                return Err(ConfigError::BadPrefix);
            }
            prefixes.sort_unstable_by_key(|p| (p.family as u8, p.addr, p.len));
            prefixes.dedup();
        }
        addresses.sort_unstable_by_key(|a| (a.family as u8, a.addr));
        addresses.dedup();
        let mut ports = Vec::from([config.stream_port, config.enrollment_port]);
        ports.sort_unstable();
        ports.dedup();
        Ok(Host {
            addresses,
            ports,
            agent_uid: config.agent_uid,
            failsafe,
        })
    }

    pub(crate) fn addresses(&self) -> &[Address] {
        &self.addresses
    }

    pub(crate) fn ports(&self) -> &[u16] {
        &self.ports
    }

    pub(crate) fn agent_uid(&self) -> u32 {
        self.agent_uid
    }

    /// Whether a failsafe policy is configured (`failsafe_ssh_from` was
    /// `Some`). The helper sets the state machine's `failsafe_configured`
    /// from this and from nothing else (spec §9 Helper inputs; ADR 0002 R1).
    pub fn has_failsafe(&self) -> bool {
        self.failsafe.is_some()
    }

    pub(crate) fn failsafe_prefixes(&self) -> &[Prefix] {
        self.failsafe.as_deref().unwrap_or(&[])
    }

    /// The number of rules of the two base chains (§25 Translation).
    pub(crate) fn base_chain_rules(&self) -> usize {
        // `input` has 13 rules and `output` 5 besides one self-preservation
        // rule each per controller address and port.
        self.addresses
            .len()
            .saturating_mul(self.ports.len())
            .saturating_mul(2)
            .saturating_add(18)
    }
}
