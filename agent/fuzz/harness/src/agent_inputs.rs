//! The `agent_inputs` target (ADR 0003 D4): the parsers of the bootstrap
//! files against recognisers written from the rules of ADR 0004 D4 and
//! ADR 0005 D2 and D6 (U13).
//!
//! Input layout: byte 0 modulo 11 selects the parser, and the rest is its
//! input. Empty data is an empty `surma.conf`.
//!
//! - 0: `surma.conf`
//! - 1: `failsafe.conf`
//! - 2: the name of a key file
//! - 3: a key file
//! - 4: `host-id`
//! - 5: `surma.conf`, padded
//! - 6: `failsafe.conf`, padded
//! - 7: `helper.conf`
//! - 8: `agent.conf`
//! - 9: `helper.conf`, padded
//! - 10: `agent.conf`, padded
//!
//! A padded file reaches the size limit from a short input. Byte 1 (0 if
//! absent) gives its length, 65,529 + (byte 1 & 15). It is bytes 2 and on,
//! an LF, and then comment lines of 1,023 `#` and an LF, cut off at exactly
//! that length.
//!
//! For the four configuration files the oracle computes the set of faults of
//! each line and never which of them the parser reports: ADR 0004 D4 orders
//! the lines, not the checks within one.

use std::sync::{LazyLock, Once};

use surma_agent_core::{
    AGENT_CONF_KEYS, AgentConfig, BOOT_WAIT_DEFAULT, BOOT_WAIT_MAX_SECONDS, BOOT_WAIT_MIN_SECONDS,
    ControllerConfig, HELPER_CONF_KEYS, HelperConfig, MAX_CONFIG_FILE, MAX_CONFIG_LINE,
    MAX_SAVED_RULESET, ParseError, ParseErrorKind, SURMA_CONF_KEYS, parse_agent_conf,
    parse_failsafe_conf, parse_helper_conf, parse_host_id, parse_key_file, parse_key_name,
    parse_surma_conf,
};
use surma_ipc::ruleset::{Family, Prefix, PublicKey};
use surma_nft::{Address, Millis};

use crate::agent_seeds::AgentObserved;
use crate::hex::{from_hex, to_hex};
use crate::spec::check_tables;
use crate::vectors::vectors;

/// Sections and the keys known in each.
type Table = &'static [(&'static str, &'static [&'static str])];

/// The section a file must have, and the keys it must have there; `None` if
/// nothing is required.
type Required<'a> = Option<(&'a str, &'a [&'a str])>;

/// The section and keys of `surma.conf` (ADR 0005 D2, U13).
const SURMA_KEYS: Table = &[(
    "controller",
    &["stream_port", "enrollment_port", "addresses"],
)];

/// The sections and keys of `agent.conf` (ADR 0005 D2, U13).
const AGENT_KEYS: Table = &[
    ("controller", &["endpoint", "ca_cert"]),
    ("bootstrap", &["token_file"]),
    ("security", &["landlock_required"]),
    (
        "timers",
        &[
            "heartbeat_interval",
            "status_poll_interval",
            "failsafe_timeout",
            "reconnect_max_backoff",
        ],
    ),
    ("logging", &["level"]),
];

/// The sections and keys of `helper.conf` (ADR 0005 D2, U13).
const HELPER_KEYS: Table = &[
    ("timers", &["boot_wait_limit"]),
    ("security", &["landlock_required"]),
];

/// The section and key of `failsafe.conf` (ADR 0004 D4).
const FAILSAFE_KEYS: Table = &[("failsafe", &["allow_ssh_from"])];

/// The Ed25519 base point, encoded: 0x58, then 31 times 0x66.
const BASE_POINT: [u8; 32] = {
    let mut b = [0x66; 32];
    b[0] = 0x58;
    b
};

/// Checks, once, the crate's constants against ADR 0004 D4 and ADR 0005 D2
/// and D6, and that the `Debug` text of a public key tells keys apart,
/// because the key file oracle compares keys by it.
fn check_constants() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        oracle!(
            MAX_CONFIG_FILE == 65_536,
            "MAX_CONFIG_FILE is {MAX_CONFIG_FILE}, not 65536"
        );
        oracle!(
            MAX_CONFIG_LINE == 1_024,
            "MAX_CONFIG_LINE is {MAX_CONFIG_LINE}, not 1024"
        );
        oracle!(
            MAX_SAVED_RULESET == 863_342,
            "MAX_SAVED_RULESET is {MAX_SAVED_RULESET}, not 863342"
        );
        oracle!(
            SURMA_CONF_KEYS == SURMA_KEYS,
            "SURMA_CONF_KEYS is {SURMA_CONF_KEYS:?}, not {SURMA_KEYS:?}"
        );
        oracle!(
            AGENT_CONF_KEYS == AGENT_KEYS,
            "AGENT_CONF_KEYS is {AGENT_CONF_KEYS:?}, not {AGENT_KEYS:?}"
        );
        oracle!(
            HELPER_CONF_KEYS == HELPER_KEYS,
            "HELPER_CONF_KEYS is {HELPER_CONF_KEYS:?}, not {HELPER_KEYS:?}"
        );
        oracle!(
            BOOT_WAIT_MIN_SECONDS == 10,
            "BOOT_WAIT_MIN_SECONDS is {BOOT_WAIT_MIN_SECONDS}, not 10"
        );
        oracle!(
            BOOT_WAIT_MAX_SECONDS == 300,
            "BOOT_WAIT_MAX_SECONDS is {BOOT_WAIT_MAX_SECONDS}, not 300"
        );
        oracle!(
            BOOT_WAIT_DEFAULT == Millis(30_000),
            "BOOT_WAIT_DEFAULT is {BOOT_WAIT_DEFAULT:?}, not 30000 ms"
        );
        let Some((_, key)) = vectors().keys.iter().find(|(id, _)| *id == 1) else {
            panic!("harness: vectors.txt has no key 1");
        };
        let Some(base) = PublicKey::from_bytes(&BASE_POINT) else {
            panic!("harness: the base point is not a public key");
        };
        oracle!(
            format!("{key:?}") != format!("{base:?}"),
            "the Debug text of PublicKey is the same for two keys"
        );
    });
}

// ---------------------------------------------------------------------
// The configuration files

/// Why the rules reject a file: the line, and every fault it has.
struct Refusal {
    line: u32,
    kinds: Vec<ParseErrorKind>,
}

/// The values of any of the files.
#[derive(Default)]
struct Values {
    addresses: Vec<Address>,
    stream_port: u16,
    enrollment_port: u16,
    prefixes: Vec<Prefix>,
    /// In seconds; `None` without the key.
    boot_wait_limit: Option<u32>,
}

/// The bytes `from..to` of a line; empty at first.
#[derive(Clone, Copy, Default)]
struct Span {
    from: usize,
    to: usize,
}

impl Span {
    /// Extends the span to the byte at `i`; the first call starts it there.
    fn add(&mut self, i: usize) {
        if self.to == 0 {
            self.from = i;
        }
        self.to = i + 1;
    }

    fn of(self, bytes: &[u8]) -> &[u8] {
        &bytes[self.from..self.to]
    }
}

/// Where in a line the scan is.
#[derive(Clone, Copy)]
enum At {
    Start,
    /// After `[`.
    Open,
    SectionName,
    /// After the blanks that follow a section name.
    SectionNamed,
    /// After `]`.
    Closed,
    Key,
    /// After the blanks that follow a key.
    KeyNamed,
    /// After the first `=`.
    Value,
    Wrong,
}

/// What a line without a fault of its own holds.
enum Line<'a> {
    Nothing,
    Section(&'a [u8]),
    Pair(&'a [u8], &'a [u8]),
}

fn is_blank(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// Reads a line, without its LF, in one pass over its bytes.
fn scan(line: &[u8]) -> Result<Line<'_>, Vec<ParseErrorKind>> {
    let mut at = At::Start;
    let mut name = Span::default();
    let mut value = Span::default();
    let mut bad_byte = false;
    let mut comment = false;
    for (i, &b) in line.iter().enumerate() {
        let blank = is_blank(b);
        bad_byte |= !blank && !(0x20..=0x7E).contains(&b);
        comment |= b == b'#';
        if comment {
            continue;
        }
        at = match (at, b) {
            (At::Start, b'[') => At::Open,
            (At::Open, b'a'..=b'z') => {
                name.add(i);
                At::SectionName
            }
            (At::Start, b'a'..=b'z') => {
                name.add(i);
                At::Key
            }
            (At::SectionName | At::Key, b'a'..=b'z' | b'0'..=b'9' | b'_') => {
                name.add(i);
                at
            }
            (At::SectionName | At::SectionNamed, b']') => At::Closed,
            (At::Key | At::KeyNamed, b'=') => At::Value,
            (At::Value, _) => {
                if !blank {
                    value.add(i);
                }
                At::Value
            }
            (At::Start | At::Open | At::Closed, _) if blank => at,
            (At::SectionName | At::SectionNamed, _) if blank => At::SectionNamed,
            (At::Key | At::KeyNamed, _) if blank => At::KeyNamed,
            _ => At::Wrong,
        };
    }
    let mut faults = Vec::new();
    if line.len() > 1_024 {
        faults.push(ParseErrorKind::LineTooLong);
    }
    if bad_byte {
        faults.push(ParseErrorKind::BadByte);
    }
    if !faults.is_empty() {
        return Err(faults);
    }
    match at {
        At::Start => Ok(Line::Nothing),
        At::Closed => Ok(Line::Section(name.of(line))),
        At::Value => Ok(Line::Pair(name.of(line), value.of(line))),
        _ => Err(vec![ParseErrorKind::Syntax]),
    }
}

/// The items of a comma-separated list, each without the blanks around it.
fn items(value: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut item = Span::default();
    for (i, &b) in value.iter().enumerate() {
        if b == b',' {
            out.push(item.of(value));
            item = Span::default();
        } else if !is_blank(b) {
            item.add(i);
        }
    }
    out.push(item.of(value));
    out
}

/// A decimal number of at most `max`, without a sign or a leading zero.
fn number(text: &[u8], max: u32) -> Option<u32> {
    if text.is_empty() || (text.len() > 1 && text[0] == b'0') {
        return None;
    }
    let mut n = 0u32;
    for b in text {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n * 10 + u32::from(b - b'0');
        if n > max {
            return None;
        }
    }
    Some(n)
}

/// An IPv4 dotted quad.
fn quad(text: &[u8]) -> Option<[u8; 4]> {
    let mut parts = text.split(|b| *b == b'.');
    let mut out = [0u8; 4];
    for o in &mut out {
        *o = u8::try_from(number(parts.next()?, 255)?).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// IPv6 text (RFC 4291 §2.2), without a zone.
fn ipv6(text: &[u8]) -> Option<[u8; 16]> {
    let mut bytes: Vec<u8> = Vec::new();
    // Where in `bytes` the `::` is.
    let mut gap = None;
    let mut rest = text;
    if let Some(r) = rest.strip_prefix(b"::") {
        gap = Some(0);
        rest = r;
    }
    while !rest.is_empty() {
        let n = rest.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        let (digits, after) = rest.split_at(n);
        if after.first() == Some(&b'.') {
            bytes.extend_from_slice(&quad(rest)?);
            break;
        }
        if !(1..=4).contains(&n) {
            return None;
        }
        let mut group = 0u16;
        for d in digits {
            let digit = char::from(*d).to_digit(16)?;
            group = (group << 4) | u16::try_from(digit).ok()?;
        }
        bytes.extend_from_slice(&group.to_be_bytes());
        if after.is_empty() {
            break;
        }
        // A single `:` must have a group after it.
        rest = after.strip_prefix(b":").filter(|r| !r.is_empty())?;
        if let Some(r) = rest.strip_prefix(b":") {
            if gap.is_some() {
                return None;
            }
            gap = Some(bytes.len());
            rest = r;
        }
    }
    let Some(at) = gap else {
        return <[u8; 16]>::try_from(bytes).ok();
    };
    // `::` stands for at least one group.
    if bytes.len() > 14 {
        return None;
    }
    let (head, tail) = bytes.split_at(at);
    let mut out = [0u8; 16];
    out[..at].copy_from_slice(head);
    out[16 - tail.len()..].copy_from_slice(tail);
    Some(out)
}

/// An address the rules allow. The unspecified address is allowed only if
/// `unspecified` says so.
fn address(text: &[u8], unspecified: bool) -> Option<Address> {
    let a = if text.contains(&b':') {
        Address {
            family: Family::Ipv6,
            addr: ipv6(text)?,
        }
    } else {
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&quad(text)?);
        Address {
            family: Family::Ipv4,
            addr,
        }
    };
    let refused = match a.family {
        // 224.0.0.0/4 and 255.255.255.255.
        Family::Ipv4 => (0xE0..=0xEF).contains(&a.addr[0]) || a.addr[..4] == [0xFF; 4],
        // ff00::/8 and ::ffff:0:0/96.
        Family::Ipv6 => {
            a.addr[0] == 0xFF || (a.addr[..10] == [0; 10] && a.addr[10..12] == [0xFF; 2])
        }
    };
    if refused || (a.addr == [0; 16] && !unspecified) {
        return None;
    }
    Some(a)
}

/// An item of `allow_ssh_from`: an address, `/` and a length.
fn prefix(text: &[u8]) -> Option<Prefix> {
    let slash = text.iter().position(|b| *b == b'/')?;
    let a = address(&text[..slash], true)?;
    let bits: u8 = match a.family {
        Family::Ipv4 => 32,
        Family::Ipv6 => 128,
    };
    let len = number(&text[slash + 1..], u32::from(bits))?;
    let len = u8::try_from(len).ok().filter(|l| *l != 0)?;
    let host_bits = (len..bits).any(|i| a.addr[usize::from(i / 8)] & (0x80 >> (i % 8)) != 0);
    if host_bits {
        return None;
    }
    Some(Prefix {
        family: a.family,
        len,
        addr: a.addr,
    })
}

/// Reads every item, at most `max` of them, into `out`. Returns the faults:
/// `bad` if any item is wrong, `many` if there are too many.
fn read_list<T>(
    items: &[&[u8]],
    max: usize,
    bad: ParseErrorKind,
    many: ParseErrorKind,
    read: impl Fn(&[u8]) -> Option<T>,
    out: &mut Vec<T>,
) -> Vec<ParseErrorKind> {
    let mut faults = Vec::new();
    match items.iter().map(|i| read(i)).collect::<Option<Vec<T>>>() {
        Some(v) => *out = v,
        None => faults.push(bad),
    }
    if items.len() > max {
        faults.push(many);
    }
    faults
}

fn read_port(value: &[u8], out: &mut u16) -> Vec<ParseErrorKind> {
    match number(value, 65_535).and_then(|n| u16::try_from(n).ok()) {
        Some(n) if n != 0 => {
            *out = n;
            Vec::new()
        }
        _ => vec![ParseErrorKind::BadPort],
    }
}

/// 10 to 300 seconds (ADR 0005 D6, U13).
fn read_boot_wait(value: &[u8], out: &mut Option<u32>) -> Vec<ParseErrorKind> {
    match number(value, 300) {
        Some(n) if n >= 10 => {
            *out = Some(n);
            Vec::new()
        }
        _ => vec![ParseErrorKind::BadBootWaitLimit],
    }
}

impl Values {
    /// Reads the value of `key`; returns the value's faults. A key without
    /// rules of its own takes any value.
    fn read(&mut self, key: &str, value: &[u8]) -> Vec<ParseErrorKind> {
        match key {
            "stream_port" => read_port(value, &mut self.stream_port),
            "enrollment_port" => read_port(value, &mut self.enrollment_port),
            "addresses" => read_list(
                &items(value),
                16,
                ParseErrorKind::BadAddress,
                ParseErrorKind::TooManyAddresses,
                |i| address(i, false),
                &mut self.addresses,
            ),
            "allow_ssh_from" if value.is_empty() => Vec::new(),
            "allow_ssh_from" => read_list(
                &items(value),
                64,
                ParseErrorKind::BadPrefix,
                ParseErrorKind::TooManyPrefixes,
                prefix,
                &mut self.prefixes,
            ),
            "boot_wait_limit" => read_boot_wait(value, &mut self.boot_wait_limit),
            _ => Vec::new(),
        }
    }
}

/// What the rules say about a file whose sections and keys are `table`, and
/// which must have what `required` names.
fn predict(text: &[u8], table: Table, required: Required<'_>) -> Result<Values, Refusal> {
    let whole_file = |kind| Refusal {
        line: 0,
        kinds: vec![kind],
    };
    if text.len() > 65_536 {
        return Err(whole_file(ParseErrorKind::TooLarge));
    }
    let mut values = Values::default();
    let mut sections: Vec<&str> = Vec::new();
    // No key is in two sections of a file, and no section is read twice.
    let mut keys: Vec<&str> = Vec::new();
    let mut current: Option<&[&str]> = None;
    for (number, line) in (1u32..).zip(text.split(|b| *b == b'\n')) {
        let faults = match scan(line) {
            Ok(Line::Nothing) => Vec::new(),
            Ok(Line::Section(name)) => match table.iter().find(|(s, _)| s.as_bytes() == name) {
                None => vec![ParseErrorKind::UnknownSection],
                Some((s, _)) if sections.contains(s) => vec![ParseErrorKind::DuplicateSection],
                Some((s, known)) => {
                    sections.push(s);
                    current = Some(known);
                    Vec::new()
                }
            },
            Ok(Line::Pair(name, value)) => match current {
                None => vec![ParseErrorKind::OutsideSection],
                Some(known) => match known.iter().find(|k| k.as_bytes() == name) {
                    None => vec![ParseErrorKind::UnknownKey],
                    Some(key) => {
                        let mut faults = values.read(key, value);
                        if keys.contains(key) {
                            faults.push(ParseErrorKind::DuplicateKey);
                        }
                        keys.push(key);
                        faults
                    }
                },
            },
            Err(faults) => faults,
        };
        if !faults.is_empty() {
            return Err(Refusal {
                line: number,
                kinds: faults,
            });
        }
    }
    if let Some((section, needed)) = required {
        if !sections.contains(&section) {
            return Err(whole_file(ParseErrorKind::MissingSection));
        }
        if needed.iter().any(|k| !keys.contains(k)) {
            return Err(whole_file(ParseErrorKind::MissingKey));
        }
    }
    Ok(values)
}

fn describe_family(f: Family) -> &'static str {
    match f {
        Family::Ipv4 => "ipv4",
        Family::Ipv6 => "ipv6",
    }
}

/// A configuration for a message: the addresses are printed as hex.
pub(crate) fn describe_config(c: &ControllerConfig) -> String {
    let addresses: Vec<String> = c
        .addresses
        .iter()
        .map(|a| format!("{} {}", describe_family(a.family), to_hex(&a.addr)))
        .collect();
    format!(
        "stream_port {} enrollment_port {} addresses [{}]",
        c.stream_port,
        c.enrollment_port,
        addresses.join(", ")
    )
}

/// The settings of `helper.conf` for a message.
pub(crate) fn describe_helper(c: &HelperConfig) -> String {
    format!("boot_wait_limit {} ms", c.boot_wait_limit.0)
}

/// The settings of `agent.conf` for a message; it has no field yet.
pub(crate) fn describe_agent(_: &AgentConfig) -> String {
    "accepted".to_string()
}

/// The prefixes for a message: the addresses are printed as hex.
pub(crate) fn describe_prefixes(prefixes: &[Prefix]) -> String {
    let prefixes: Vec<String> = prefixes
        .iter()
        .map(|p| {
            let family = describe_family(p.family);
            format!("{family} {}/{}", to_hex(&p.addr), p.len)
        })
        .collect();
    format!("prefixes [{}]", prefixes.join(", "))
}

/// What a configuration parser returned, for a message.
pub(crate) fn describe_result<T>(
    r: &Result<T, ParseError>,
    describe: impl Fn(&T) -> String,
) -> String {
    match r {
        Ok(v) => describe(v),
        Err(e) => format!("{:?} at line {}", e.kind, e.line),
    }
}

/// The oracle of the four files: equal values, or an error at the predicted line
/// that is one of that line's faults.
fn compare<T: PartialEq>(
    data: &[u8],
    parser: &str,
    got: &Result<T, ParseError>,
    want: &Result<T, Refusal>,
    describe: impl Fn(&T) -> String,
) {
    let same = match (got, want) {
        (Ok(g), Ok(w)) => g == w,
        (Err(g), Err(w)) => g.line == w.line && w.kinds.contains(&g.kind),
        _ => false,
    };
    let rules = || match want {
        Ok(v) => describe(v),
        Err(w) => format!("one of {:?} at line {}", w.kinds, w.line),
    };
    oracle!(
        same,
        "{parser} gave {}, the rules say {}: {}",
        describe_result(got, &describe),
        rules(),
        to_hex(data)
    );
}

fn surma_conf(data: &[u8], text: &[u8]) -> AgentObserved {
    let got = parse_surma_conf(text);
    let needed: &[&str] = &["addresses", "stream_port", "enrollment_port"];
    let values = predict(text, SURMA_KEYS, Some(("controller", needed)));
    let want = values.map(|v| ControllerConfig {
        addresses: v.addresses,
        stream_port: v.stream_port,
        enrollment_port: v.enrollment_port,
    });
    compare(data, "parse_surma_conf", &got, &want, describe_config);
    AgentObserved::SurmaConf(got)
}

/// Nothing is required; without the key the limit is 30 s.
fn helper_conf(data: &[u8], text: &[u8]) -> AgentObserved {
    let got = parse_helper_conf(text);
    let values = predict(text, HELPER_KEYS, None);
    let want = values.map(|v| HelperConfig {
        boot_wait_limit: Millis(u64::from(v.boot_wait_limit.unwrap_or(30)) * 1_000),
    });
    compare(data, "parse_helper_conf", &got, &want, describe_helper);
    AgentObserved::HelperConf(got)
}

fn agent_conf(data: &[u8], text: &[u8]) -> AgentObserved {
    let got = parse_agent_conf(text);
    let needed: &[&str] = &["endpoint"];
    let values = predict(text, AGENT_KEYS, Some(("controller", needed)));
    let want = values.map(|_| AgentConfig {});
    compare(data, "parse_agent_conf", &got, &want, describe_agent);
    AgentObserved::AgentConf(got)
}

fn failsafe_conf(data: &[u8], text: &[u8]) -> AgentObserved {
    let got = parse_failsafe_conf(text);
    let needed: &[&str] = &["allow_ssh_from"];
    let values = predict(text, FAILSAFE_KEYS, Some(("failsafe", needed)));
    let want = values.map(|v| v.prefixes);
    let describe = |v: &Vec<Prefix>| describe_prefixes(v);
    compare(data, "parse_failsafe_conf", &got, &want, describe);
    AgentObserved::FailsafeConf(got)
}

/// The text of a padded file (see the module's description).
fn padded(rest: &[u8]) -> Vec<u8> {
    let (extra, text) = match rest.split_first() {
        Some((b, text)) => (usize::from(b & 15), text),
        None => (0, rest),
    };
    let len = 65_529 + extra;
    let mut out = text.to_vec();
    out.push(b'\n');
    while out.len() < len {
        out.extend_from_slice(&[b'#'; 1_023]);
        out.push(b'\n');
    }
    out.truncate(len);
    out
}

// ---------------------------------------------------------------------
// The key files and the host ID

/// The input without its last byte, if that is an LF.
fn without_lf(text: &[u8]) -> &[u8] {
    text.strip_suffix(b"\n").unwrap_or(text)
}

fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

fn key_name(data: &[u8], name: &[u8]) -> AgentObserved {
    static NAMES: LazyLock<Vec<String>> =
        LazyLock::new(|| (0..=255u8).map(|n| format!("{n}.pub")).collect());
    let got = parse_key_name(name);
    let want = (0..=255u8)
        .zip(NAMES.iter())
        .find(|(_, s)| s.as_bytes() == name)
        .map(|(n, _)| n);
    oracle!(
        got == want,
        "parse_key_name gave {got:?}, the rules say {want:?}: {}",
        to_hex(data)
    );
    AgentObserved::KeyName(got)
}

/// The 32 bytes of a key file: 64 lowercase hex digits, and at most one LF.
fn key_bytes(text: &[u8]) -> Option<[u8; 32]> {
    let digits = without_lf(text);
    if digits.len() != 64 || !digits.iter().all(|b| is_lower_hex(*b)) {
        return None;
    }
    let digits = std::str::from_utf8(digits).ok()?;
    <[u8; 32]>::try_from(from_hex(digits).ok()?).ok()
}

fn key_file(data: &[u8], text: &[u8]) -> AgentObserved {
    let got = parse_key_file(text);
    let want = key_bytes(text).and_then(|b| PublicKey::from_bytes(&b));
    oracle!(
        got.is_some() == want.is_some(),
        "parse_key_file gave a key: {}, the rules say {}: {}",
        got.is_some(),
        want.is_some(),
        to_hex(data)
    );
    oracle!(
        format!("{got:?}") == format!("{want:?}"),
        "parse_key_file gave another key than the file's: {}",
        to_hex(data)
    );
    AgentObserved::KeyFile(got)
}

/// Whether the text is 36 bytes of lowercase hex digits with `-` at 8, 13,
/// 18 and 23, and not every digit is 0.
fn is_host_id(text: &[u8]) -> bool {
    text.len() == 36
        && text.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => is_lower_hex(*b),
        })
        && text.iter().any(|b| *b != b'-' && *b != b'0')
}

fn host_id(data: &[u8], text: &[u8]) -> AgentObserved {
    let got = parse_host_id(text);
    let body = without_lf(text);
    match &got {
        Some(id) => {
            oracle!(
                *id != [0; 16],
                "parse_host_id gave the zero ID: {}",
                to_hex(data)
            );
            let h = to_hex(id);
            let (a, b, c, d, e) = (&h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
            oracle!(
                body == format!("{a}-{b}-{c}-{d}-{e}").as_bytes(),
                "parse_host_id gave {h}, which is not the text: {}",
                to_hex(data)
            );
        }
        None => oracle!(
            !is_host_id(body),
            "parse_host_id refused a host ID: {}",
            to_hex(data)
        ),
    }
    AgentObserved::HostId(got)
}

/// `agent_inputs`: each parser gives exactly what the rules of ADR 0004 D4
/// and ADR 0005 D2 and D6 say. Returns what the crate gave, for the corpus
/// tool's check of a seed.
pub fn agent_inputs(data: &[u8]) -> AgentObserved {
    check_tables();
    check_constants();
    let (selector, rest) = match data.split_first() {
        Some((b, rest)) => (b % 11, rest),
        None => (0, data),
    };
    match selector {
        0 => surma_conf(data, rest),
        1 => failsafe_conf(data, rest),
        2 => key_name(data, rest),
        3 => key_file(data, rest),
        4 => host_id(data, rest),
        5 => surma_conf(data, &padded(rest)),
        6 => failsafe_conf(data, &padded(rest)),
        7 => helper_conf(data, rest),
        8 => agent_conf(data, rest),
        9 => helper_conf(data, &padded(rest)),
        _ => agent_conf(data, &padded(rest)),
    }
}
