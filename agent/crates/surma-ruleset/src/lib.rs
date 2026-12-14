//! Canonical Surma host ruleset format: validation and signature
//! verification (docs/linux-agent-security-spec.md §19-§20).
//!
//! The encoding is fixed-format and little-endian, with no padding and no
//! optional fields:
//!
//! ```text
//! RulesetHeader || SetDecl* || SetElement* || RuleRecord*
//! ```
//!
//! [`Validator`] checks a ruleset one record at a time, the way the Firewall
//! Helper receives it over IPC, and hashes it as it goes. Its memory use is
//! fixed by [`Limits`] when it is created. [`decode`] and [`verify`] work on
//! a complete ruleset in memory.
//!
//! The Go implementation in the controller must agree with this crate on
//! every shared test vector in `testdata/ruleset/vectors.txt`, including the
//! rejection code.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt;

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// The only record format this crate reads.
pub const FORMAT_VERSION: u16 = 1;
/// The `required_features` bits this crate can apply exactly. None are
/// defined yet, so any set bit is rejected.
pub const SUPPORTED_FEATURES: u64 = 0;

pub const HEADER_SIZE: usize = 46;
pub const SET_DECL_SIZE: usize = 35;
pub const SET_ELEMENT_SIZE: usize = 20;
pub const RULE_RECORD_SIZE: usize = 122;
pub const SIGNATURE_SIZE: usize = 64;

/// Prepended to the ruleset before hashing, so that a signature over a
/// ruleset is never valid for any other kind of message.
pub const SIGNATURE_DOMAIN: &[u8] = b"surma-ruleset-v1";

const OFFSET_SIGNING_KEY_ID: usize = 35;
const SET_NAME_SIZE: usize = 32;
const LABEL_SIZE: usize = 24;

/// Why a ruleset was rejected. The codes, and the order in which checks are
/// made, are part of the format and shared with the Go implementation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    Truncated,
    UnsupportedFormat,
    UnknownFeature,
    BadHostId,
    BadGeneration,
    BadMode,
    LimitExceeded,
    BadLength,
    BadSetId,
    BadFamily,
    BadName,
    DuplicateName,
    UndeclaredSet,
    ElementOrder,
    BadPrefix,
    FamilyMismatch,
    ElementOverlap,
    BadRuleIndex,
    BadLayer,
    LayerOrder,
    BadDirection,
    BadAction,
    BadProtocol,
    BadLabel,
    BadMatch,
    BadPorts,
    BadIcmpTypes,
    UnknownKey,
    BadSignature,
    /// A record arrived out of order in a [`Validator`]. This is an IPC
    /// protocol error, not a property of a complete ruleset.
    UnexpectedRecord,
}

impl Code {
    pub const fn as_str(self) -> &'static str {
        match self {
            Code::Truncated => "truncated",
            Code::UnsupportedFormat => "unsupported_format",
            Code::UnknownFeature => "unknown_feature",
            Code::BadHostId => "bad_host_id",
            Code::BadGeneration => "bad_generation",
            Code::BadMode => "bad_mode",
            Code::LimitExceeded => "limit_exceeded",
            Code::BadLength => "bad_length",
            Code::BadSetId => "bad_set_id",
            Code::BadFamily => "bad_family",
            Code::BadName => "bad_name",
            Code::DuplicateName => "duplicate_name",
            Code::UndeclaredSet => "undeclared_set",
            Code::ElementOrder => "element_order",
            Code::BadPrefix => "bad_prefix",
            Code::FamilyMismatch => "family_mismatch",
            Code::ElementOverlap => "element_overlap",
            Code::BadRuleIndex => "bad_rule_index",
            Code::BadLayer => "bad_layer",
            Code::LayerOrder => "layer_order",
            Code::BadDirection => "bad_direction",
            Code::BadAction => "bad_action",
            Code::BadProtocol => "bad_protocol",
            Code::BadLabel => "bad_label",
            Code::BadMatch => "bad_match",
            Code::BadPorts => "bad_ports",
            Code::BadIcmpTypes => "bad_icmp_types",
            Code::UnknownKey => "unknown_key",
            Code::BadSignature => "bad_signature",
            Code::UnexpectedRecord => "unexpected_record",
        }
    }
}

/// Which record a rejection refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Record {
    Header,
    Set(u32),
    Element(u32),
    Rule(u32),
    End,
    Signature,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub code: Code,
    pub record: Record,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ruleset: {} ({:?})", self.code.as_str(), self.record)
    }
}

impl core::error::Error for Error {}

const fn err(code: Code, record: Record) -> Error {
    Error { code, record }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Ipv4 = 4,
    Ipv6 = 6,
}

impl Family {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            4 => Some(Family::Ipv4),
            6 => Some(Family::Ipv6),
            _ => None,
        }
    }

    const fn addr_len(self) -> usize {
        match self {
            Family::Ipv4 => 4,
            Family::Ipv6 => 16,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Enforce = 1,
    Audit = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Layer {
    Platform = 1,
    Tenant = 2,
    Team = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inbound = 1,
    Outbound = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Accept = 1,
    Drop = 2,
    Reject = 3,
    LogDrop = 4,
}

/// IANA protocol numbers, with 0 meaning any protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Any = 0,
    Icmp = 1,
    Tcp = 6,
    Udp = 17,
    Icmpv6 = 58,
    Sctp = 132,
}

impl Protocol {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Protocol::Any),
            1 => Some(Protocol::Icmp),
            6 => Some(Protocol::Tcp),
            17 => Some(Protocol::Udp),
            58 => Some(Protocol::Icmpv6),
            132 => Some(Protocol::Sctp),
            _ => None,
        }
    }

    const fn has_ports(self) -> bool {
        matches!(self, Protocol::Tcp | Protocol::Udp | Protocol::Sctp)
    }

    const fn is_icmp(self) -> bool {
        matches!(self, Protocol::Icmp | Protocol::Icmpv6)
    }
}

/// A validated prefix. IPv4 uses the first four bytes of `addr`; the rest
/// are zero, as are all host bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub family: Family,
    pub len: u8,
    pub addr: [u8; 16],
}

impl Prefix {
    /// The first and last address the prefix covers.
    fn bounds(&self) -> ([u8; 16], [u8; 16]) {
        let mut last = self.addr;
        for (i, b) in last.iter_mut().enumerate().take(self.family.addr_len()) {
            *b |= host_mask(self.len, i);
        }
        (self.addr, last)
    }
}

/// The host-bit mask for byte `i` of an address with a `len`-bit prefix.
fn host_mask(len: u8, i: usize) -> u8 {
    let covered = usize::from(len).saturating_sub(i.saturating_mul(8)).min(8);
    let shift = u32::try_from(covered).unwrap_or(8);
    0xFFu8.checked_shr(shift).unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match {
    Any,
    Prefix(Prefix),
    Set(u16),
}

/// Inclusive port range. 0-65535 means any port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

pub const ANY_PORT: PortRange = PortRange {
    first: 0,
    last: 65535,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub format_version: u16,
    pub required_features: u64,
    pub host_id: [u8; 16],
    pub generation: u64,
    pub mode: Mode,
    pub signing_key_id: u8,
    pub n_sets: u16,
    pub n_elements: u32,
    pub n_rules: u32,
}

impl Header {
    /// Total length of the canonical encoding announced by this header.
    pub fn encoded_len(&self) -> u64 {
        let sets = u64::from(self.n_sets).saturating_mul(SET_DECL_SIZE as u64);
        let elements = u64::from(self.n_elements).saturating_mul(SET_ELEMENT_SIZE as u64);
        let rules = u64::from(self.n_rules).saturating_mul(RULE_RECORD_SIZE as u64);
        (HEADER_SIZE as u64)
            .saturating_add(sets)
            .saturating_add(elements)
            .saturating_add(rules)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetDecl {
    pub id: u16,
    pub family: Family,
    name: [u8; SET_NAME_SIZE],
    name_len: usize,
}

impl SetDecl {
    pub fn name(&self) -> &str {
        text(&self.name, self.name_len)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetElement {
    pub set_id: u16,
    pub prefix: Prefix,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    pub index: u32,
    pub rule_id: [u8; 8],
    label: [u8; LABEL_SIZE],
    label_len: usize,
    pub layer: Layer,
    pub direction: Direction,
    pub action: Action,
    pub protocol: Protocol,
    pub src: Match,
    pub dst: Match,
    pub src_ports: PortRange,
    pub dst_ports: PortRange,
    /// Bitmap: type `t` is bit `t % 8` (least significant first) of byte
    /// `t / 8`. All zero means any type.
    pub icmp_types: [u8; 32],
}

impl Rule {
    pub fn label(&self) -> &str {
        text(&self.label, self.label_len)
    }
}

/// Names and labels are validated as ASCII before they are stored.
fn text(field: &[u8], len: usize) -> &str {
    field
        .get(..len)
        .and_then(|b| core::str::from_utf8(b).ok())
        .unwrap_or("")
}

/// Bounds on what a ruleset may contain. A [`Validator`] allocates its
/// working memory from these once, when it is created.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_sets: u32,
    pub max_set_elements: u32,
    pub max_rules: u32,
    /// The most ICMP types in lists: the sum, over all rule records with two
    /// or more types, of the number of types set. A record counts in full
    /// even if another record has the same list (spec §20; ADR 0002, U3).
    pub max_icmp_types: u32,
}

/// The helper's compiled-in limits.
pub const DEFAULT_LIMITS: Limits = Limits {
    max_sets: 1024,
    max_set_elements: 16384,
    max_rules: 4096,
    max_icmp_types: 4096,
};

/// Checks a ruleset one record at a time, in wire order, and hashes it.
///
/// Each method validates one fixed-size record and returns it typed. The
/// first error ends the ruleset: callers discard everything staged.
pub struct Validator {
    limits: Limits,
    header: Option<Header>,
    sets: Vec<SetDecl>,
    elements_seen: u32,
    rules_seen: u32,
    icmp_types_seen: u64,
    prev_element: Option<SetElement>,
    prev_layer: Option<Layer>,
    hasher: Sha256,
}

impl Validator {
    pub fn new(limits: Limits) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(SIGNATURE_DOMAIN);
        Validator {
            limits,
            header: None,
            sets: Vec::with_capacity(usize::try_from(limits.max_sets).unwrap_or(0)),
            elements_seen: 0,
            rules_seen: 0,
            icmp_types_seen: 0,
            prev_element: None,
            prev_layer: None,
            hasher,
        }
    }

    pub fn header(&mut self, b: &[u8; HEADER_SIZE]) -> Result<Header, Error> {
        let rec = Record::Header;
        if self.header.is_some() {
            return Err(err(Code::UnexpectedRecord, rec));
        }
        let mut r = Reader(b);
        let format_version = r.u16(rec)?;
        let required_features = r.u64(rec)?;
        let host_id = r.take::<16>(rec)?;
        let generation = r.u64(rec)?;
        let mode = r.u8(rec)?;
        let signing_key_id = r.u8(rec)?;
        let n_sets = r.u16(rec)?;
        let n_elements = r.u32(rec)?;
        let n_rules = r.u32(rec)?;

        if format_version != FORMAT_VERSION {
            return Err(err(Code::UnsupportedFormat, rec));
        }
        if required_features & !SUPPORTED_FEATURES != 0 {
            return Err(err(Code::UnknownFeature, rec));
        }
        if host_id == [0; 16] {
            return Err(err(Code::BadHostId, rec));
        }
        if generation == 0 {
            return Err(err(Code::BadGeneration, rec));
        }
        let mode = match mode {
            1 => Mode::Enforce,
            2 => Mode::Audit,
            _ => return Err(err(Code::BadMode, rec)),
        };
        if u32::from(n_sets) > self.limits.max_sets
            || n_elements > self.limits.max_set_elements
            || n_rules > self.limits.max_rules
        {
            return Err(err(Code::LimitExceeded, rec));
        }
        let h = Header {
            format_version,
            required_features,
            host_id,
            generation,
            mode,
            signing_key_id,
            n_sets,
            n_elements,
            n_rules,
        };
        self.hasher.update(b);
        self.header = Some(h);
        Ok(h)
    }

    pub fn set_decl(&mut self, b: &[u8; SET_DECL_SIZE]) -> Result<SetDecl, Error> {
        let i = u32::try_from(self.sets.len()).unwrap_or(u32::MAX);
        let rec = Record::Set(i);
        let h = self.header.ok_or(err(Code::UnexpectedRecord, rec))?;
        if i >= u32::from(h.n_sets) || self.elements_seen != 0 || self.rules_seen != 0 {
            return Err(err(Code::UnexpectedRecord, rec));
        }
        let mut r = Reader(b);
        let id = r.u16(rec)?;
        let family = r.u8(rec)?;
        let name = r.take::<SET_NAME_SIZE>(rec)?;

        if u32::from(id) != i {
            return Err(err(Code::BadSetId, rec));
        }
        let family = Family::from_u8(family).ok_or(err(Code::BadFamily, rec))?;
        let name_len = set_name_len(&name).ok_or(err(Code::BadName, rec))?;
        if self.sets.iter().any(|s| s.name == name) {
            return Err(err(Code::DuplicateName, rec));
        }
        let s = SetDecl {
            id,
            family,
            name,
            name_len,
        };
        self.hasher.update(b);
        self.sets.push(s);
        Ok(s)
    }

    pub fn element(&mut self, b: &[u8; SET_ELEMENT_SIZE]) -> Result<SetElement, Error> {
        let i = self.elements_seen;
        let rec = Record::Element(i);
        let h = self.header.ok_or(err(Code::UnexpectedRecord, rec))?;
        if self.sets.len() != usize::from(h.n_sets) || i >= h.n_elements || self.rules_seen != 0 {
            return Err(err(Code::UnexpectedRecord, rec));
        }
        let mut r = Reader(b);
        let set_id = r.u16(rec)?;
        let raw = r.prefix(rec)?;

        let set = self
            .sets
            .get(usize::from(set_id))
            .ok_or(err(Code::UndeclaredSet, rec))?;
        if let Some(prev) = self.prev_element
            && set_id < prev.set_id
        {
            return Err(err(Code::ElementOrder, rec));
        }
        let prefix = raw.validate().ok_or(err(Code::BadPrefix, rec))?;
        if prefix.family != set.family {
            return Err(err(Code::FamilyMismatch, rec));
        }
        if let Some(prev) = self.prev_element
            && set_id == prev.set_id
        {
            let (first, _) = prefix.bounds();
            let (prev_first, prev_last) = prev.prefix.bounds();
            if first < prev_first {
                return Err(err(Code::ElementOrder, rec));
            }
            if first <= prev_last {
                return Err(err(Code::ElementOverlap, rec));
            }
        }
        let e = SetElement { set_id, prefix };
        self.hasher.update(b);
        self.prev_element = Some(e);
        self.elements_seen = i.saturating_add(1);
        Ok(e)
    }

    pub fn rule(&mut self, b: &[u8; RULE_RECORD_SIZE]) -> Result<Rule, Error> {
        let i = self.rules_seen;
        let rec = Record::Rule(i);
        let h = self.header.ok_or(err(Code::UnexpectedRecord, rec))?;
        if self.sets.len() != usize::from(h.n_sets)
            || self.elements_seen != h.n_elements
            || i >= h.n_rules
        {
            return Err(err(Code::UnexpectedRecord, rec));
        }
        let mut r = Reader(b);
        let index = r.u32(rec)?;
        let rule_id = r.take::<8>(rec)?;
        let label = r.take::<LABEL_SIZE>(rec)?;
        let layer = r.u8(rec)?;
        let direction = r.u8(rec)?;
        let action = r.u8(rec)?;
        let protocol = r.u8(rec)?;
        let src = r.raw_match(rec)?;
        let dst = r.raw_match(rec)?;
        let src_ports = r.ports(rec)?;
        let dst_ports = r.ports(rec)?;
        let icmp_types = r.take::<32>(rec)?;

        if index != i {
            return Err(err(Code::BadRuleIndex, rec));
        }
        let layer = match layer {
            1 => Layer::Platform,
            2 => Layer::Tenant,
            3 => Layer::Team,
            _ => return Err(err(Code::BadLayer, rec)),
        };
        if self.prev_layer.is_some_and(|prev| layer < prev) {
            return Err(err(Code::LayerOrder, rec));
        }
        let direction = match direction {
            1 => Direction::Inbound,
            2 => Direction::Outbound,
            _ => return Err(err(Code::BadDirection, rec)),
        };
        let action = match action {
            1 => Action::Accept,
            2 => Action::Drop,
            3 => Action::Reject,
            4 => Action::LogDrop,
            _ => return Err(err(Code::BadAction, rec)),
        };
        let protocol = Protocol::from_u8(protocol).ok_or(err(Code::BadProtocol, rec))?;
        let label_len = label_len(&label).ok_or(err(Code::BadLabel, rec))?;
        let (src, src_family) = self.check_match(src, rec)?;
        let (dst, dst_family) = self.check_match(dst, rec)?;
        if let (Some(s), Some(d)) = (src_family, dst_family)
            && s != d
        {
            return Err(err(Code::FamilyMismatch, rec));
        }
        let family = src_family.or(dst_family);
        if (protocol == Protocol::Icmp && family == Some(Family::Ipv6))
            || (protocol == Protocol::Icmpv6 && family == Some(Family::Ipv4))
        {
            return Err(err(Code::FamilyMismatch, rec));
        }
        if protocol.has_ports() {
            if src_ports.first > src_ports.last || dst_ports.first > dst_ports.last {
                return Err(err(Code::BadPorts, rec));
            }
        } else if src_ports != ANY_PORT || dst_ports != ANY_PORT {
            return Err(err(Code::BadPorts, rec));
        }
        if !protocol.is_icmp() && icmp_types != [0; 32] {
            return Err(err(Code::BadIcmpTypes, rec));
        }
        // The last check of a record (spec §20, Limits): a list of two or
        // more types counts in full, also when another record has the same.
        // At most 256 per record, and u64 saturates, so it cannot wrap.
        let n_types = icmp_types
            .iter()
            .fold(0u64, |n, c| n.saturating_add(u64::from(c.count_ones())));
        let mut icmp_types_seen = self.icmp_types_seen;
        if n_types >= 2 {
            icmp_types_seen = icmp_types_seen.saturating_add(n_types);
            if icmp_types_seen > u64::from(self.limits.max_icmp_types) {
                return Err(err(Code::LimitExceeded, rec));
            }
        }

        let rule = Rule {
            index,
            rule_id,
            label,
            label_len,
            layer,
            direction,
            action,
            protocol,
            src,
            dst,
            src_ports,
            dst_ports,
            icmp_types,
        };
        self.hasher.update(b);
        self.prev_layer = Some(layer);
        self.icmp_types_seen = icmp_types_seen;
        self.rules_seen = i.saturating_add(1);
        Ok(rule)
    }

    fn check_match(&self, m: RawMatch, rec: Record) -> Result<(Match, Option<Family>), Error> {
        match m.kind {
            0 => {
                if m.set_id != 0 || !m.prefix.is_zero() {
                    return Err(err(Code::BadMatch, rec));
                }
                Ok((Match::Any, None))
            }
            1 => {
                if m.set_id != 0 {
                    return Err(err(Code::BadMatch, rec));
                }
                let p = m.prefix.validate().ok_or(err(Code::BadPrefix, rec))?;
                Ok((Match::Prefix(p), Some(p.family)))
            }
            2 => {
                if !m.prefix.is_zero() {
                    return Err(err(Code::BadMatch, rec));
                }
                let set = self
                    .sets
                    .get(usize::from(m.set_id))
                    .ok_or(err(Code::UndeclaredSet, rec))?;
                Ok((Match::Set(m.set_id), Some(set.family)))
            }
            _ => Err(err(Code::BadMatch, rec)),
        }
    }

    /// Checks that every announced record arrived and returns the header and
    /// the digest to verify the signature against.
    pub fn finish(self) -> Result<(Header, [u8; 32]), Error> {
        let rec = Record::End;
        let h = self.header.ok_or(err(Code::Truncated, rec))?;
        if self.sets.len() != usize::from(h.n_sets)
            || self.elements_seen != h.n_elements
            || self.rules_seen != h.n_rules
        {
            return Err(err(Code::BadLength, rec));
        }
        Ok((h, self.hasher.finalize().into()))
    }
}

/// A fully validated ruleset held in memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ruleset {
    pub header: Header,
    pub sets: Vec<SetDecl>,
    pub elements: Vec<SetElement>,
    pub rules: Vec<Rule>,
    pub digest: [u8; 32],
}

/// Parses and fully validates a complete ruleset. Checks are made in the
/// same order as the Go implementation: header, total length, then each
/// record in wire order.
pub fn decode(b: &[u8], limits: Limits) -> Result<Ruleset, Error> {
    let (hdr, mut rest) = b
        .split_first_chunk::<HEADER_SIZE>()
        .ok_or(err(Code::Truncated, Record::Header))?;
    let mut v = Validator::new(limits);
    let header = v.header(hdr)?;
    if u64::try_from(b.len()).ok() != Some(header.encoded_len()) {
        return Err(err(Code::BadLength, Record::Header));
    }
    let mut sets = Vec::with_capacity(usize::from(header.n_sets));
    let mut elements = Vec::with_capacity(usize::try_from(header.n_elements).unwrap_or(0));
    let mut rules = Vec::with_capacity(usize::try_from(header.n_rules).unwrap_or(0));
    for _ in 0..header.n_sets {
        let (rec, tail) = next::<SET_DECL_SIZE>(rest)?;
        sets.push(v.set_decl(rec)?);
        rest = tail;
    }
    for _ in 0..header.n_elements {
        let (rec, tail) = next::<SET_ELEMENT_SIZE>(rest)?;
        elements.push(v.element(rec)?);
        rest = tail;
    }
    for _ in 0..header.n_rules {
        let (rec, tail) = next::<RULE_RECORD_SIZE>(rest)?;
        rules.push(v.rule(rec)?);
        rest = tail;
    }
    let (header, digest) = v.finish()?;
    Ok(Ruleset {
        header,
        sets,
        elements,
        rules,
        digest,
    })
}

fn next<const N: usize>(b: &[u8]) -> Result<(&[u8; N], &[u8]), Error> {
    b.split_first_chunk::<N>()
        .ok_or(err(Code::BadLength, Record::End))
}

/// SHA-256(SIGNATURE_DOMAIN || ruleset): the value that is signed.
pub fn digest(ruleset: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(SIGNATURE_DOMAIN);
    h.update(ruleset);
    h.finalize().into()
}

/// A ruleset verification key, as installed in `/etc/surma/ruleset-keys/`.
#[derive(Clone, Copy, Debug)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Returns `None` if the bytes are not a valid Ed25519 public key.
    pub fn from_bytes(b: &[u8; 32]) -> Option<Self> {
        VerifyingKey::from_bytes(b).ok().map(PublicKey)
    }
}

/// Verifies a signature over a ruleset digest, using the key selected by
/// the header's signing key ID. Verification is strict: it also rejects
/// weak keys and non-canonical signatures.
pub fn verify_digest(
    digest: &[u8; 32],
    signing_key_id: u8,
    signature: &[u8],
    keys: &[(u8, PublicKey)],
) -> Result<(), Error> {
    let rec = Record::Signature;
    let (_, key) = keys
        .iter()
        .find(|(id, _)| *id == signing_key_id)
        .ok_or(err(Code::UnknownKey, rec))?;
    let sig: &[u8; SIGNATURE_SIZE] = signature
        .try_into()
        .map_err(|_| err(Code::BadSignature, rec))?;
    key.0
        .verify_strict(digest, &Signature::from_bytes(sig))
        .map_err(|_| err(Code::BadSignature, rec))
}

/// Verifies the signature on a complete ruleset. It does not validate the
/// ruleset; use [`decode`] for that.
pub fn verify(ruleset: &[u8], signature: &[u8], keys: &[(u8, PublicKey)]) -> Result<(), Error> {
    let key_id = if ruleset.len() < HEADER_SIZE {
        None
    } else {
        ruleset.get(OFFSET_SIGNING_KEY_ID).copied()
    };
    let key_id = key_id.ok_or(err(Code::Truncated, Record::Header))?;
    verify_digest(&digest(ruleset), key_id, signature, keys)
}

/// 1-31 characters, `[a-z][a-z0-9_]*`, NUL-padded.
fn set_name_len(f: &[u8; SET_NAME_SIZE]) -> Option<usize> {
    let n = padded_len(f)?;
    let (name, _) = f.split_at_checked(n)?;
    let (first, rest) = name.split_first()?;
    if !first.is_ascii_lowercase() {
        return None;
    }
    rest.iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        .then_some(n)
}

/// 0-23 characters, `[A-Za-z0-9_.-]`, NUL-padded.
fn label_len(f: &[u8; LABEL_SIZE]) -> Option<usize> {
    let n = padded_len(f)?;
    let (label, _) = f.split_at_checked(n)?;
    label
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
        .then_some(n)
}

/// Length of the text before the first NUL, if at least one NUL follows it
/// and every byte after it is NUL.
fn padded_len(f: &[u8]) -> Option<usize> {
    let n = f.iter().position(|&c| c == 0)?;
    let (_, pad) = f.split_at_checked(n)?;
    pad.iter().all(|&c| c == 0).then_some(n)
}

#[derive(Clone, Copy)]
struct RawPrefix {
    family: u8,
    len: u8,
    addr: [u8; 16],
}

impl RawPrefix {
    fn is_zero(&self) -> bool {
        self.family == 0 && self.len == 0 && self.addr == [0; 16]
    }

    fn validate(&self) -> Option<Prefix> {
        let family = Family::from_u8(self.family)?;
        if usize::from(self.len) > family.addr_len().saturating_mul(8) {
            return None;
        }
        // Covers both the host bits and, for IPv4, bytes 4-15.
        for (i, &b) in self.addr.iter().enumerate() {
            if b & host_mask(self.len, i) != 0 {
                return None;
            }
        }
        Some(Prefix {
            family,
            len: self.len,
            addr: self.addr,
        })
    }
}

#[derive(Clone, Copy)]
struct RawMatch {
    kind: u8,
    set_id: u16,
    prefix: RawPrefix,
}

/// Reads fixed-size fields from a record without indexing or panicking.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self, rec: Record) -> Result<[u8; N], Error> {
        let (head, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(err(Code::Truncated, rec))?;
        self.0 = rest;
        Ok(*head)
    }

    fn u8(&mut self, rec: Record) -> Result<u8, Error> {
        let [b] = self.take::<1>(rec)?;
        Ok(b)
    }

    fn u16(&mut self, rec: Record) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.take(rec)?))
    }

    fn u32(&mut self, rec: Record) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(rec)?))
    }

    fn u64(&mut self, rec: Record) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.take(rec)?))
    }

    fn prefix(&mut self, rec: Record) -> Result<RawPrefix, Error> {
        Ok(RawPrefix {
            family: self.u8(rec)?,
            len: self.u8(rec)?,
            addr: self.take(rec)?,
        })
    }

    fn raw_match(&mut self, rec: Record) -> Result<RawMatch, Error> {
        Ok(RawMatch {
            kind: self.u8(rec)?,
            set_id: self.u16(rec)?,
            prefix: self.prefix(rec)?,
        })
    }

    fn ports(&mut self, rec: Record) -> Result<PortRange, Error> {
        Ok(PortRange {
            first: self.u16(rec)?,
            last: self.u16(rec)?,
        })
    }
}
