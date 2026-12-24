//! The line grammar of `surma.conf`, `agent.conf`, `helper.conf` and
//! `failsafe.conf`, and the values in them
//! (docs/linux-agent-security-spec.md §9, §25; ADR 0004 D4; ADR 0005 D2, D6,
//! U13).
//!
//! A file is checked as a whole and rejected as a whole. A section or key
//! that belongs in another file is unknown.

use alloc::vec::Vec;
use core::net::{Ipv4Addr, Ipv6Addr};

use surma_ipc::ruleset::{Family, Prefix};
use surma_nft::{Address, MAX_CONTROLLER_ADDRESSES, MAX_FAILSAFE_PREFIXES, Millis};

use crate::{AgentConfig, ControllerConfig, HelperConfig, ParseError, ParseErrorKind as Kind};

/// A known section and its known keys.
type Section = (&'static str, &'static [&'static str]);
/// The known sections of a file.
type Schema = &'static [Section];
/// The sections a file held.
type Seen = Vec<&'static str>;

/// The one section and key of `failsafe.conf` (ADR 0004 D4).
const FAILSAFE_CONF_KEYS: Schema = &[("failsafe", &["allow_ssh_from"])];

/// Parses `surma.conf`, the settings both services use: `[controller]`
/// `addresses`, `stream_port` and `enrollment_port`, all required (spec §9;
/// ADR 0004 D4; ADR 0005 D2, U13).
pub fn parse_surma_conf(text: &[u8]) -> Result<ControllerConfig, ParseError> {
    let mut addresses = None;
    let mut stream_port = None;
    let mut enrollment_port = None;
    let sections = parse_lines(text, crate::SURMA_CONF_KEYS, |section, key, value| {
        match (section, key) {
            ("controller", "addresses") => addresses = Some(parse_addresses(value)?),
            ("controller", "stream_port") => stream_port = Some(parse_port(value)?),
            ("controller", "enrollment_port") => enrollment_port = Some(parse_port(value)?),
            _ => {}
        }
        Ok(())
    })?;
    if !sections.contains(&"controller") {
        return Err(at(0, Kind::MissingSection));
    }
    let missing = || at(0, Kind::MissingKey);
    Ok(ControllerConfig {
        addresses: addresses.ok_or_else(missing)?,
        stream_port: stream_port.ok_or_else(missing)?,
        enrollment_port: enrollment_port.ok_or_else(missing)?,
    })
}

/// Parses `agent.conf`, the settings of the Network Agent only (ADR 0005 D2,
/// U13). `[controller]` `endpoint` is required. No value is interpreted yet:
/// every known key is accepted with any value, also an empty one.
pub fn parse_agent_conf(text: &[u8]) -> Result<AgentConfig, ParseError> {
    let mut endpoint = false;
    let sections = parse_lines(text, crate::AGENT_CONF_KEYS, |section, key, _| {
        if (section, key) == ("controller", "endpoint") {
            endpoint = true;
        }
        Ok(())
    })?;
    if !sections.contains(&"controller") {
        return Err(at(0, Kind::MissingSection));
    }
    if !endpoint {
        return Err(at(0, Kind::MissingKey));
    }
    Ok(AgentConfig {})
}

/// Parses `helper.conf`, the settings of the Firewall Helper only (spec §9;
/// ADR 0005 D2, D6, U13). Nothing is required: an empty file gives the
/// defaults. `[security]` `landlock_required` is accepted with any value for
/// now.
pub fn parse_helper_conf(text: &[u8]) -> Result<HelperConfig, ParseError> {
    let mut config = HelperConfig::default();
    parse_lines(text, crate::HELPER_CONF_KEYS, |section, key, value| {
        if (section, key) == ("timers", "boot_wait_limit") {
            config.boot_wait_limit = parse_boot_wait(value)?;
        }
        Ok(())
    })?;
    Ok(config)
}

/// Parses `failsafe.conf` (ADR 0004 D4). An empty `allow_ssh_from` is a
/// failsafe policy with no prefixes.
pub fn parse_failsafe_conf(text: &[u8]) -> Result<Vec<Prefix>, ParseError> {
    let mut prefixes = None;
    let sections = parse_lines(text, FAILSAFE_CONF_KEYS, |_, _, value| {
        // `allow_ssh_from` is the only key the schema admits.
        prefixes = Some(parse_prefixes(value)?);
        Ok(())
    })?;
    if !sections.contains(&"failsafe") {
        return Err(at(0, Kind::MissingSection));
    }
    prefixes.ok_or(at(0, Kind::MissingKey))
}

const fn at(line: u32, kind: Kind) -> ParseError {
    ParseError { line, kind }
}

/// Reads the file line by line and gives `pair` each pair, in file order,
/// with its section and key. Returns the sections the file held. The first
/// error, `pair`'s included, ends the file.
fn parse_lines<F>(text: &[u8], schema: Schema, mut pair: F) -> Result<Seen, ParseError>
where
    F: FnMut(&'static str, &'static str, &[u8]) -> Result<(), Kind>,
{
    if text.len() > crate::MAX_CONFIG_FILE {
        return Err(at(0, Kind::TooLarge));
    }
    let mut lines = Lines {
        schema,
        sections: Vec::new(),
        keys: Vec::new(),
        current: None,
    };
    let mut number: u32 = 0;
    for raw in text.split(|&b| b == b'\n') {
        number = number.saturating_add(1);
        if let Err(kind) = lines.line(raw, &mut pair) {
            return Err(at(number, kind));
        }
    }
    Ok(lines.sections)
}

/// The state of [`parse_lines`]. Both lists are bounded by the schema, since
/// an unknown name ends the file.
struct Lines {
    schema: Schema,
    sections: Seen,
    keys: Vec<(&'static str, &'static str)>,
    current: Option<Section>,
}

impl Lines {
    /// One line, without its LF.
    fn line<F>(&mut self, raw: &[u8], pair: &mut F) -> Result<(), Kind>
    where
        F: FnMut(&'static str, &'static str, &[u8]) -> Result<(), Kind>,
    {
        if raw.len() > crate::MAX_CONFIG_LINE {
            return Err(Kind::LineTooLong);
        }
        if !raw.iter().copied().all(is_allowed) {
            return Err(Kind::BadByte);
        }
        let content = raw.split(|&b| b == b'#').next().unwrap_or(raw);
        let line = trim(content);
        if line.is_empty() {
            return Ok(());
        }
        if let Some(inner) = line.strip_prefix(b"[") {
            return self.section(inner);
        }
        let (name, value) = split_once(line, b'=').ok_or(Kind::Syntax)?;
        let name = trim(name);
        let value = trim(value);
        if !is_name(name) {
            return Err(Kind::Syntax);
        }
        let (section, known) = self.current.ok_or(Kind::OutsideSection)?;
        let key = find_key(known, name).ok_or(Kind::UnknownKey)?;
        if self.keys.contains(&(section, key)) {
            return Err(Kind::DuplicateKey);
        }
        self.keys.push((section, key));
        pair(section, key, value)
    }

    /// A section line; `inner` follows the `[`.
    fn section(&mut self, inner: &[u8]) -> Result<(), Kind> {
        let name = trim(inner.strip_suffix(b"]").ok_or(Kind::Syntax)?);
        if !is_name(name) {
            return Err(Kind::Syntax);
        }
        let found = find_section(self.schema, name);
        let (section, keys) = found.ok_or(Kind::UnknownSection)?;
        if self.sections.contains(&section) {
            return Err(Kind::DuplicateSection);
        }
        self.sections.push(section);
        self.current = Some((section, keys));
        Ok(())
    }
}

fn find_section(schema: Schema, name: &[u8]) -> Option<Section> {
    schema
        .iter()
        .copied()
        .find(|(section, _)| section.as_bytes() == name)
}

fn find_key(keys: &'static [&'static str], name: &[u8]) -> Option<&'static str> {
    keys.iter().copied().find(|key| key.as_bytes() == name)
}

/// TAB and 0x20-0x7E; LF ends a line.
fn is_allowed(b: u8) -> bool {
    b == b'\t' || (0x20..=0x7E).contains(&b)
}

fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// `[a-z][a-z0-9_]*`.
fn is_name(text: &[u8]) -> bool {
    let starts = text.first().is_some_and(u8::is_ascii_lowercase);
    starts && text.iter().copied().all(is_name_byte)
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'
}

/// Without leading and trailing spaces and tabs.
fn trim(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_blank(*first) {
            break;
        }
        text = rest;
    }
    while let [rest @ .., last] = text {
        if !is_blank(*last) {
            break;
        }
        text = rest;
    }
    text
}

/// The bytes before and after the first `separator`.
fn split_once(text: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let index = text.iter().position(|&b| b == separator)?;
    let (head, tail) = text.split_at_checked(index)?;
    Some((head, tail.get(1..)?))
}

/// A decimal number without a sign or a leading zero; `0` itself is allowed.
/// `None` also if it does not fit in a `u32`.
pub(crate) fn parse_decimal(text: &[u8]) -> Option<u32> {
    if matches!(text, [] | [b'0', _, ..]) {
        return None;
    }
    let mut value: u32 = 0;
    for &b in text {
        if !b.is_ascii_digit() {
            return None;
        }
        let digit = u32::from(b).checked_sub(u32::from(b'0'))?;
        value = value.checked_mul(10)?.checked_add(digit)?;
    }
    Some(value)
}

/// 1 to 65535, decimal, no sign, no leading zero.
fn parse_port(value: &[u8]) -> Result<u16, Kind> {
    let port = parse_decimal(value).and_then(|n| u16::try_from(n).ok());
    port.filter(|&port| port != 0).ok_or(Kind::BadPort)
}

/// `BOOT_WAIT_MIN_SECONDS` to `BOOT_WAIT_MAX_SECONDS` seconds, decimal, no
/// sign, unit or leading zero (ADR 0005 D6, U13).
fn parse_boot_wait(value: &[u8]) -> Result<Millis, Kind> {
    let allowed = crate::BOOT_WAIT_MIN_SECONDS..=crate::BOOT_WAIT_MAX_SECONDS;
    let seconds = parse_decimal(value).filter(|s| allowed.contains(s));
    let millis = seconds.and_then(|s| u64::from(s).checked_mul(1_000));
    millis.map(Millis).ok_or(Kind::BadBootWaitLimit)
}

/// A comma-separated list of 1 to `MAX_CONTROLLER_ADDRESSES` addresses, in
/// file order.
fn parse_addresses(value: &[u8]) -> Result<Vec<Address>, Kind> {
    let mut addresses = Vec::new();
    for item in value.split(|&b| b == b',') {
        if addresses.len() >= MAX_CONTROLLER_ADDRESSES {
            return Err(Kind::TooManyAddresses);
        }
        let address = parse_address(trim(item), false).ok_or(Kind::BadAddress)?;
        addresses.push(address);
    }
    Ok(addresses)
}

/// A comma-separated list of 0 to `MAX_FAILSAFE_PREFIXES` prefixes; an empty
/// value is the empty list.
fn parse_prefixes(value: &[u8]) -> Result<Vec<Prefix>, Kind> {
    let mut prefixes = Vec::new();
    if value.is_empty() {
        return Ok(prefixes);
    }
    for item in value.split(|&b| b == b',') {
        if prefixes.len() >= MAX_FAILSAFE_PREFIXES {
            return Err(Kind::TooManyPrefixes);
        }
        let prefix = parse_prefix(trim(item)).ok_or(Kind::BadPrefix)?;
        prefixes.push(prefix);
    }
    Ok(prefixes)
}

/// *address* `/` *length*. The unspecified address is allowed; the length is
/// explicit, 1 to 32 or 128, and no host bit is set.
fn parse_prefix(text: &[u8]) -> Option<Prefix> {
    let (address, len) = split_once(text, b'/')?;
    let address = parse_address(address, true)?;
    let len = u8::try_from(parse_decimal(len)?).ok()?;
    let max = match address.family {
        Family::Ipv4 => 32,
        Family::Ipv6 => 128,
    };
    if len == 0 || len > max {
        return None;
    }
    let mut bytes = address.addr.iter().enumerate();
    if bytes.any(|(i, &byte)| byte & host_mask(len, i) != 0) {
        return None;
    }
    Some(Prefix {
        family: address.family,
        len,
        addr: address.addr,
    })
}

/// The bits of byte `i` of an address that a `len`-bit prefix leaves to the
/// host.
fn host_mask(len: u8, i: usize) -> u8 {
    let covered = usize::from(len).saturating_sub(i.saturating_mul(8)).min(8);
    let covered = u32::try_from(covered).unwrap_or(8);
    0xFFu8.checked_shr(covered).unwrap_or(0)
}

/// An IPv4 dotted quad or an IPv6 address in RFC 4291 text form, without a
/// zone or a length. Never the IPv4 broadcast address, multicast or
/// IPv4-mapped IPv6; the unspecified address only if `unspecified_ok`.
/// `core::net` rejects leading zeros and zones, and accepts IPv4-mapped
/// addresses, so those are checked here.
fn parse_address(text: &[u8], unspecified_ok: bool) -> Option<Address> {
    if text.iter().any(|&b| b == b'%' || b == b'/') {
        return None;
    }
    let text = core::str::from_utf8(text).ok()?;
    if let Ok(v4) = text.parse::<Ipv4Addr>() {
        if (v4.is_unspecified() && !unspecified_ok) || v4.is_broadcast() || v4.is_multicast() {
            return None;
        }
        let mut addr = [0u8; 16];
        let (first, _) = addr.split_first_chunk_mut::<4>()?;
        *first = v4.octets();
        return Some(Address {
            family: Family::Ipv4,
            addr,
        });
    }
    let v6 = text.parse::<Ipv6Addr>().ok()?;
    let addr = v6.octets();
    let mapped = matches!(addr, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, ..]);
    if (v6.is_unspecified() && !unspecified_ok) || v6.is_multicast() || mapped {
        return None;
    }
    Some(Address {
        family: Family::Ipv6,
        addr,
    })
}
