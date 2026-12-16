//! A set's prefixes as the intervals the kernel holds: adjacent prefixes are
//! one interval (docs/linux-agent-security-spec.md §25 Translation; ADR 0002,
//! "Netlink encoding").

use surma_ipc::ruleset::{Family, Prefix, SetElement};

use crate::config::{address_len, net_mask};

/// An interval: its first address and, unless it ends at the last address of
/// the family, the first address after it.
#[derive(Clone, Copy)]
pub(crate) struct Interval {
    pub(crate) start: [u8; 16],
    pub(crate) end: Option<[u8; 16]>,
}

/// The elements of one set. `elements` is in canonical order (§20): grouped by
/// set ID in ascending order.
pub(crate) fn of_set(elements: &[SetElement], set_id: u16) -> &[SetElement] {
    let first = elements.partition_point(|e| e.set_id < set_id);
    let end = elements.partition_point(|e| e.set_id <= set_id);
    elements.get(first..end).unwrap_or(&[])
}

/// The last address a prefix covers.
fn last_address(prefix: &Prefix) -> [u8; 16] {
    let mut last = prefix.addr;
    for (i, byte) in last.iter_mut().take(address_len(prefix.family)).enumerate() {
        *byte |= !net_mask(prefix.len, i);
    }
    last
}

/// The address after `address`, or `None` after the family's last one.
fn successor(address: [u8; 16], family: Family) -> Option<[u8; 16]> {
    let mut next = address;
    for byte in next.iter_mut().take(address_len(family)).rev() {
        let (sum, carry) = byte.overflowing_add(1);
        *byte = sum;
        if !carry {
            return Some(next);
        }
    }
    None
}

/// The merged intervals of one set's elements, which are sorted and do not
/// overlap (§20).
pub(crate) struct Intervals<'a> {
    rest: &'a [SetElement],
}

impl<'a> Intervals<'a> {
    pub(crate) fn new(elements: &'a [SetElement]) -> Self {
        Intervals { rest: elements }
    }
}

impl Iterator for Intervals<'_> {
    type Item = Interval;

    fn next(&mut self) -> Option<Interval> {
        let (first, mut rest) = self.rest.split_first()?;
        let family = first.prefix.family;
        let mut end = successor(last_address(&first.prefix), family);
        while let Some((next, tail)) = rest.split_first() {
            if end != Some(next.prefix.addr) {
                break;
            }
            end = successor(last_address(&next.prefix), family);
            rest = tail;
        }
        self.rest = rest;
        Some(Interval {
            start: first.prefix.addr,
            end,
        })
    }
}
