//! The ruleset checks whose result follows from the bytes and the order of
//! the records alone, written from docs/linux-agent-security-spec.md §19
//! (Ruleset header, Order of checks) and §23 (Staging order): the header
//! checks, `unexpected_record` and the record count at commit.

use surma_ruleset::Code;

use crate::hex::to_hex;
use crate::spec::SZ_RULESET_HEADER;

/// A count of sets, elements and rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub sets: u32,
    pub elements: u32,
    pub rules: u32,
}

/// The kind of a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Header,
    Set,
    Element,
    Rule,
}

fn header_bytes(header: &[u8]) -> &[u8; SZ_RULESET_HEADER] {
    let Some(h) = header.get(..SZ_RULESET_HEADER) else {
        panic!(
            "harness: header of {} bytes: {}",
            header.len(),
            to_hex(header)
        );
    };
    match <&[u8; SZ_RULESET_HEADER]>::try_from(h) {
        Ok(a) => a,
        Err(_) => panic!("harness: header slice of {} bytes", h.len()),
    }
}

/// The counts a RulesetHeader announces: n_sets is u16 LE at bytes 36-37,
/// n_elements u32 LE at 38-41 and n_rules u32 LE at 42-45.
pub fn announced(header: &[u8]) -> Counts {
    let h = header_bytes(header);
    Counts {
        sets: u32::from(u16::from_le_bytes([h[36], h[37]])),
        elements: u32::from_le_bytes([h[38], h[39], h[40], h[41]]),
        rules: u32::from_le_bytes([h[42], h[43], h[44], h[45]]),
    }
}

/// The header checks of §19, in order, first failure wins. The limits check
/// follows these and is not part of this function.
pub fn header_rejection(header: &[u8]) -> Option<Code> {
    let h = header_bytes(header);
    if u16::from_le_bytes([h[0], h[1]]) != 1 {
        return Some(Code::UnsupportedFormat);
    }
    // No feature bit is defined.
    if h[2..10] != [0; 8] {
        return Some(Code::UnknownFeature);
    }
    if h[10..26] == [0; 16] {
        return Some(Code::BadHostId);
    }
    if h[26..34] == [0; 8] {
        return Some(Code::BadGeneration);
    }
    if h[34] != 1 && h[34] != 2 {
        return Some(Code::BadMode);
    }
    None
}

/// Whether a record of `kind` is `unexpected_record` (§23). `announced` is
/// `None` until a header has been accepted; `staged` counts the records
/// accepted since then. The order is decided before any check of the
/// record's contents.
pub fn unexpected(announced: Option<Counts>, staged: Counts, kind: Kind) -> bool {
    match (announced, kind) {
        (None, Kind::Header) => false,
        (None, _) => true,
        (Some(_), Kind::Header) => true,
        (Some(a), Kind::Set) => staged.sets >= a.sets || staged.elements > 0 || staged.rules > 0,
        (Some(a), Kind::Element) => {
            staged.sets < a.sets || staged.elements >= a.elements || staged.rules > 0
        }
        (Some(a), Kind::Rule) => {
            staged.sets < a.sets || staged.elements < a.elements || staged.rules >= a.rules
        }
    }
}

/// Whether all three staged counts equal the announced ones.
pub fn complete(announced: Counts, staged: Counts) -> bool {
    announced == staged
}
