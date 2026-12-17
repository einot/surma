//! Oracles for `decode`, `verify` and the record `Validator`
//! (docs/linux-agent-security-spec.md §19-§20).

use surma_ruleset::Code;
use surma_ruleset::{
    Error, Family, Header, Limits, Match, Prefix, Protocol, Record, Rule, Ruleset, SetDecl,
    SetElement, Validator, decode, digest, verify, verify_digest,
};

use crate::encode::encode;
use crate::hex::to_hex;
use crate::spec::{SPEC_LIMITS, SZ_ELEMENT, SZ_RULE, SZ_RULESET_HEADER, SZ_SET, check_tables};
use crate::vectors::{Expect, vectors};

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn err(code: Code, record: Record) -> Result<Ruleset, Error> {
    Err(Error { code, record })
}

/// The host-bit mask of byte `i` of an address with a `len`-bit prefix.
fn host_mask(len: u8, i: usize) -> u8 {
    let covered = usize::from(len).saturating_sub(i * 8).min(8);
    (0xFFu16 >> covered) as u8
}

fn addr_len(f: Family) -> usize {
    match f {
        Family::Ipv4 => 4,
        Family::Ipv6 => 16,
    }
}

fn family_bits(f: Family) -> usize {
    addr_len(f) * 8
}

fn prefix_valid(p: &Prefix) -> bool {
    if usize::from(p.len) > family_bits(p.family) {
        return false;
    }
    for (i, b) in p.addr.iter().enumerate() {
        if i >= addr_len(p.family) && *b != 0 {
            return false;
        }
        if b & host_mask(p.len, i) != 0 {
            return false;
        }
    }
    true
}

/// First and last address covered by a valid prefix.
fn bounds(p: &Prefix) -> ([u8; 16], [u8; 16]) {
    let mut last = p.addr;
    for (i, b) in last.iter_mut().enumerate().take(addr_len(p.family)) {
        *b |= host_mask(p.len, i);
    }
    (p.addr, last)
}

fn name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 31 {
        return false;
    }
    b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn label_ok(s: &str) -> bool {
    s.len() <= 23
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.' || c == b'-')
}

/// The number of types a rule record adds to the ICMP-types sum: the types
/// set in its bitmap if there are two or more, otherwise 0 (§20, Limits).
fn counted_types(bitmap: &[u8; 32]) -> u32 {
    let n: u32 = bitmap.iter().map(|b| b.count_ones()).sum();
    if n >= 2 { n } else { 0 }
}

fn fam_eq(a: Family, b: Family) -> bool {
    addr_len(a) == addr_len(b)
}

/// Every §20 rule, checked on a value `decode` accepted.
fn check_accepted(data: &[u8], rs: &Ruleset) {
    let h = &rs.header;
    let fail =
        |what: &str| -> ! { panic!("oracle: accepted ruleset violates {what}: {}", to_hex(data)) };
    if encode(h, &rs.sets, &rs.elements, &rs.rules) != data {
        fail("canonical re-encoding");
    }
    if digest(data) != rs.digest {
        fail("digest");
    }
    if h.format_version != 1 {
        fail("format version 1");
    }
    if h.required_features != 0 {
        fail("no required features");
    }
    if h.host_id == [0; 16] {
        fail("non-zero host ID");
    }
    if h.generation < 1 {
        fail("generation >= 1");
    }
    if usize::from(h.n_sets) != rs.sets.len()
        || usize::try_from(h.n_elements).ok() != Some(rs.elements.len())
        || usize::try_from(h.n_rules).ok() != Some(rs.rules.len())
    {
        fail("counts equal lengths");
    }
    if u32::from(h.n_sets) > SPEC_LIMITS.max_sets
        || h.n_elements > SPEC_LIMITS.max_set_elements
        || h.n_rules > SPEC_LIMITS.max_rules
    {
        fail("default limits");
    }
    let icmp_sum: u64 = rs
        .rules
        .iter()
        .map(|r| u64::from(counted_types(&r.icmp_types)))
        .sum();
    if icmp_sum > u64::from(SPEC_LIMITS.max_icmp_types) {
        fail("ICMP types limit");
    }
    check_sets(&rs.sets, &fail);
    check_elements(&rs.sets, &rs.elements, &fail);
    check_rules(&rs.sets, &rs.rules, &fail);
}

fn check_sets(sets: &[SetDecl], fail: &dyn Fn(&str) -> !) {
    for (i, s) in sets.iter().enumerate() {
        if usize::from(s.id) != i {
            fail("set id == index");
        }
        if !name_ok(s.name()) {
            fail("set name syntax");
        }
        if sets[..i].iter().any(|o| o.name() == s.name()) {
            fail("unique set names");
        }
    }
}

fn check_elements(sets: &[SetDecl], elements: &[SetElement], fail: &dyn Fn(&str) -> !) {
    let mut prev: Option<&SetElement> = None;
    for e in elements {
        let Some(set) = sets.get(usize::from(e.set_id)) else {
            fail("element set declared");
        };
        if let Some(p) = prev
            && e.set_id < p.set_id
        {
            fail("element set order");
        }
        if !fam_eq(e.prefix.family, set.family) {
            fail("element family equals set family");
        }
        if !prefix_valid(&e.prefix) {
            fail("element prefix");
        }
        if let Some(p) = prev
            && p.set_id == e.set_id
        {
            let (first, _) = bounds(&e.prefix);
            let (_, prev_last) = bounds(&p.prefix);
            if first <= prev_last {
                fail("element order and overlap");
            }
        }
        prev = Some(e);
    }
}

fn match_family(m: &Match, sets: &[SetDecl], fail: &dyn Fn(&str) -> !) -> Option<Family> {
    match m {
        Match::Any => None,
        Match::Prefix(p) => {
            if !prefix_valid(p) {
                fail("match prefix");
            }
            Some(p.family)
        }
        Match::Set(id) => match sets.get(usize::from(*id)) {
            Some(s) => Some(s.family),
            None => fail("match set declared"),
        },
    }
}

fn check_rules(sets: &[SetDecl], rules: &[Rule], fail: &dyn Fn(&str) -> !) {
    let mut prev_layer = 0u8;
    for (i, r) in rules.iter().enumerate() {
        if usize::try_from(r.index).ok() != Some(i) {
            fail("rule index == position");
        }
        let layer = match r.layer {
            surma_ruleset::Layer::Platform => 1,
            surma_ruleset::Layer::Tenant => 2,
            surma_ruleset::Layer::Team => 3,
        };
        if layer < prev_layer {
            fail("layer order");
        }
        prev_layer = layer;
        if !label_ok(r.label()) {
            fail("label syntax");
        }
        let sf = match_family(&r.src, sets, fail);
        let df = match_family(&r.dst, sets, fail);
        if let (Some(a), Some(b)) = (sf, df)
            && !fam_eq(a, b)
        {
            fail("src and dst families equal");
        }
        let family = sf.or(df);
        match (r.protocol, family) {
            (Protocol::Icmp, Some(Family::Ipv6)) | (Protocol::Icmpv6, Some(Family::Ipv4)) => {
                fail("ICMP family");
            }
            _ => {}
        }
        let any_port = |p: &surma_ruleset::PortRange| p.first == 0 && p.last == 65535;
        match r.protocol {
            Protocol::Any | Protocol::Icmp | Protocol::Icmpv6 => {
                if !any_port(&r.src_ports) || !any_port(&r.dst_ports) {
                    fail("ports of a protocol without ports");
                }
            }
            Protocol::Tcp | Protocol::Udp | Protocol::Sctp => {
                if r.src_ports.first > r.src_ports.last || r.dst_ports.first > r.dst_ports.last {
                    fail("port range order");
                }
            }
        }
        let is_icmp = matches!(r.protocol, Protocol::Icmp | Protocol::Icmpv6);
        if !is_icmp && r.icmp_types != [0; 32] {
            fail("ICMP types only for ICMP");
        }
    }
}

/// `ruleset_decode`: the input is a ruleset.
pub fn ruleset_decode(data: &[u8]) {
    check_tables();
    let r = decode(data, SPEC_LIMITS);
    let hex = || to_hex(data);
    if data.len() < SZ_RULESET_HEADER {
        oracle!(
            r == err_unit(Code::Truncated, Record::Header),
            "short input gave {r:?}: {}",
            hex()
        );
        return;
    }
    let ns = le16(data, 36);
    let ne = le32(data, 38);
    let nr = le32(data, 42);
    let pre = matches!(
        r,
        Err(Error {
            record: Record::Header,
            code: Code::UnsupportedFormat
                | Code::UnknownFeature
                | Code::BadHostId
                | Code::BadGeneration
                | Code::BadMode,
        })
    );
    let over = u32::from(ns) > SPEC_LIMITS.max_sets
        || ne > SPEC_LIMITS.max_set_elements
        || nr > SPEC_LIMITS.max_rules;
    if over && !pre {
        oracle!(
            r == err_unit(Code::LimitExceeded, Record::Header),
            "counts over the limits gave {r:?}: {}",
            hex()
        );
    } else {
        let exact = Limits {
            max_sets: u32::from(ns),
            max_set_elements: ne,
            max_rules: nr,
            max_icmp_types: SPEC_LIMITS.max_icmp_types,
        };
        let r2 = decode(data, exact);
        oracle!(
            r2 == r,
            "limits equal to the counts gave {r2:?}, not {r:?}: {}",
            hex()
        );
        let lowered = [(u32::from(ns), 0), (ne, 1), (nr, 2)];
        for (count, dim) in lowered {
            if count == 0 {
                continue;
            }
            let mut l = exact;
            match dim {
                0 => l.max_sets -= 1,
                1 => l.max_set_elements -= 1,
                _ => l.max_rules -= 1,
            }
            let r3 = decode(data, l);
            if pre {
                oracle!(
                    r3 == r,
                    "limit {dim} lowered by one changed a header rejection: {r3:?}, not {r:?}: {}",
                    hex()
                );
            } else {
                oracle!(
                    r3 == err_unit(Code::LimitExceeded, Record::Header),
                    "limit {dim} lowered by one gave {r3:?}: {}",
                    hex()
                );
            }
        }
    }
    if let Ok(rs) = &r {
        check_accepted(data, rs);
    }
    if !pre && !over {
        check_icmp_types(data, &r, ns, ne, nr);
    }
}

/// The ICMP-types limit of §20, Limits, checked on the raw bytes of an input
/// whose length is exactly that of its header's counts.
fn check_icmp_types(data: &[u8], r: &Result<Ruleset, Error>, ns: u16, ne: u32, nr: u32) {
    let hex = || to_hex(data);
    let expected = SZ_RULESET_HEADER as u64
        + SZ_SET as u64 * u64::from(ns)
        + SZ_ELEMENT as u64 * u64::from(ne)
        + SZ_RULE as u64 * u64::from(nr);
    if data.len() as u64 != expected {
        return;
    }
    let first_rule = SZ_RULESET_HEADER + SZ_SET * usize::from(ns) + SZ_ELEMENT * ne as usize;
    let limit = u64::from(SPEC_LIMITS.max_icmp_types);
    let mut sum = 0u64;
    let mut kstar: Option<u32> = None;
    let mut last_counted: Option<u32> = None;
    for i in 0..nr {
        let at = first_rule + SZ_RULE * i as usize;
        let Some(bitmap) = data.get(at + 90..at + 122) else {
            panic!("harness: rule {i} outside the input: {}", hex());
        };
        let n: u32 = bitmap.iter().map(|b| b.count_ones()).sum();
        if n >= 2 {
            sum += u64::from(n);
            last_counted = Some(i);
            if sum > limit && kstar.is_none() {
                kstar = Some(i);
            }
        }
    }
    if let Some(k) = kstar {
        let ok = matches!(
            r,
            Err(Error {
                record: Record::Set(_) | Record::Element(_),
                ..
            })
        ) || matches!(r, Err(Error { record: Record::Rule(j), .. }) if *j <= k);
        oracle!(
            ok,
            "ICMP types exceed the limit at rule {k} but decode gave {r:?}: {}",
            hex()
        );
    }
    if let Err(Error {
        code: Code::LimitExceeded,
        record: Record::Rule(j),
    }) = r
    {
        oracle!(
            kstar == Some(*j),
            "limit_exceeded at rule {j} but the ICMP types first exceed the limit at {kstar:?}: {}",
            hex()
        );
    }
    if r.is_ok() {
        let with_sum = Limits {
            max_icmp_types: sum as u32,
            ..SPEC_LIMITS
        };
        let r2 = decode(data, with_sum);
        oracle!(
            &r2 == r,
            "limit equal to the ICMP types sum {sum} gave {r2:?}, not {r:?}: {}",
            hex()
        );
        if sum > 0 {
            let below = Limits {
                max_icmp_types: sum as u32 - 1,
                ..SPEC_LIMITS
            };
            let r3 = decode(data, below);
            let Some(last) = last_counted else {
                panic!(
                    "harness: ICMP types sum {sum} without a counted rule: {}",
                    hex()
                );
            };
            let want = Err(Error {
                code: Code::LimitExceeded,
                record: Record::Rule(last),
            });
            oracle!(
                r3 == want,
                "limit below the ICMP types sum {sum} gave {r3:?}, wanted {want:?}: {}",
                hex()
            );
        }
    }
}

fn err_unit(code: Code, record: Record) -> Result<Ruleset, Error> {
    err(code, record)
}

/// `ruleset_verify`: byte 0 is the signature length, then the signature,
/// then the ruleset.
pub fn ruleset_verify(data: &[u8]) {
    check_tables();
    let v = vectors();
    let (l, rest) = match data.split_first() {
        Some((l, rest)) => (usize::from(*l), rest),
        None => (0, data),
    };
    let n = l.min(rest.len());
    let (sig, ruleset) = rest.split_at(n);
    let hex = || to_hex(data);
    let r = verify(ruleset, sig, &v.keys);
    if ruleset.len() < SZ_RULESET_HEADER {
        oracle!(
            r == Err(Error {
                code: Code::Truncated,
                record: Record::Header
            }),
            "short ruleset gave {r:?}: {}",
            hex()
        );
        return;
    }
    let key_id = ruleset[35];
    let r2 = verify_digest(&digest(ruleset), key_id, sig, &v.keys);
    oracle!(
        r == r2,
        "verify gave {r:?} but verify_digest gave {r2:?}: {}",
        hex()
    );
    let unknown = Err(Error {
        code: Code::UnknownKey,
        record: Record::Signature,
    });
    oracle!(
        verify(ruleset, sig, &[]) == unknown,
        "verify with no keys did not give unknown_key: {}",
        hex()
    );
    if !v.key_ids.contains(&key_id) {
        oracle!(r == unknown, "unknown key ID gave {r:?}: {}", hex());
    } else if sig.len() != 64 {
        oracle!(
            r == Err(Error {
                code: Code::BadSignature,
                record: Record::Signature
            }),
            "signature of {} bytes gave {r:?}: {}",
            sig.len(),
            hex()
        );
    }
    if r.is_ok() {
        let known = v
            .vectors
            .iter()
            .any(|x| x.verify == Expect::Ok && x.ruleset == ruleset && x.signature == sig);
        oracle!(
            known,
            "a signature verified that is in no vector: {}",
            hex()
        );
    }
}

fn record<const N: usize>(b: &[u8]) -> &[u8; N] {
    match <&[u8; N]>::try_from(b) {
        Ok(a) => a,
        Err(_) => panic!("harness: record of {} bytes, wanted {N}", b.len()),
    }
}

/// `ruleset_validator`: a sequence of tagged records.
pub fn ruleset_validator(data: &[u8]) {
    check_tables();
    let hex = || to_hex(data);
    let mut v = Validator::new(SPEC_LIMITS);
    let mut header_done = false;
    let mut bytes: Vec<u8> = Vec::new();
    let mut header: Option<Header> = None;
    let mut sets = Vec::new();
    let mut elements = Vec::new();
    let mut rules = Vec::new();
    let mut pos = 0usize;
    while let Some(&tag) = data.get(pos) {
        pos += 1;
        let kind = tag % 5;
        let size = match kind {
            0 => SZ_RULESET_HEADER,
            1 => SZ_SET,
            2 => SZ_ELEMENT,
            3 => SZ_RULE,
            _ => break,
        };
        let Some(rec) = data.get(pos..pos + size) else {
            break;
        };
        pos += size;
        let result: Result<(), Error> = match kind {
            0 => v.header(record(rec)).map(|h| header = Some(h)),
            1 => v.set_decl(record(rec)).map(|s| sets.push(s)),
            2 => v.element(record(rec)).map(|e| elements.push(e)),
            _ => v.rule(record(rec)).map(|r| rules.push(r)),
        };
        let out_of_order = (kind == 0 && header_done) || (kind != 0 && !header_done);
        match result {
            Ok(()) => {
                oracle!(
                    !out_of_order,
                    "a record of kind {kind} was accepted out of order: {}",
                    hex()
                );
                if kind == 0 {
                    header_done = true;
                }
                bytes.extend_from_slice(rec);
            }
            Err(e) => {
                if out_of_order {
                    oracle!(
                        e.code == Code::UnexpectedRecord,
                        "an out of order record of kind {kind} gave {e:?}: {}",
                        hex()
                    );
                }
                return;
            }
        }
    }
    let finished = v.finish();
    let decoded = decode(&bytes, SPEC_LIMITS);
    oracle!(
        finished.is_ok() == decoded.is_ok(),
        "finish gave {finished:?} but decode gave {:?} on the accepted records: {}",
        decoded.as_ref().map(|_| ()),
        hex()
    );
    if let (Ok((h, d)), Ok(rs)) = (finished, decoded) {
        oracle!(
            Some(h) == header && h == rs.header,
            "header differs: {}",
            hex()
        );
        oracle!(d == rs.digest, "digest differs from decode's: {}", hex());
        oracle!(
            sets == rs.sets && elements == rs.elements && rules == rs.rules,
            "records differ from decode's: {}",
            hex()
        );
        oracle!(
            digest(&bytes) == d,
            "digest is not that of the records: {}",
            hex()
        );
    }
}
