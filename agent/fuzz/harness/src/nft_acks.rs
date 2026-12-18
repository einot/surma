//! The `nft_acks` target: `AckCollector` against the model of the outcome of
//! a batch (docs/linux-agent-security-spec.md §25 "Outcome of a batch"; ADR
//! 0002 "Public API for tests").

use surma_nft::{AckCollector, ApplyFailure};

use crate::hex::to_hex;
use crate::netlink as nl;
use crate::spec::check_tables;

/// One thing the collector is fed.
enum Item<'a> {
    Datagram(&'a [u8]),
    Errno(u16),
}

struct Input<'a> {
    first_seq: u32,
    ack_seq: u32,
    items: Vec<Item<'a>>,
}

/// Layout: `first_seq` and `ack_seq` as u32 LE (missing bytes are 0), then
/// items. An item is a kind byte: even, a datagram (a u16 LE length `L` and
/// `min(L, remaining)` bytes); odd, a u16 LE errno. A kind byte without a
/// complete length or errno ends the list.
fn parse(data: &[u8]) -> Input<'_> {
    let mut items = Vec::new();
    let mut rest = data.get(8..).unwrap_or(&[]);
    while let Some((&kind, r)) = rest.split_first() {
        let Some((l, r)) = r.split_first_chunk::<2>() else {
            break;
        };
        let l = u16::from_le_bytes(*l);
        if kind & 1 == 0 {
            let (d, r) = r.split_at(usize::from(l).min(r.len()));
            items.push(Item::Datagram(d));
            rest = r;
        } else {
            items.push(Item::Errno(l));
            rest = r;
        }
    }
    Input {
        first_seq: nl::le_u32_padded(data, 0),
        ack_seq: nl::le_u32_padded(data, 4),
        items,
    }
}

/// Runs the collector, as the target does.
fn run(input: &Input<'_>) -> Result<(), ApplyFailure> {
    let mut c = AckCollector::new(input.first_seq, input.ack_seq);
    for item in &input.items {
        match item {
            Item::Datagram(d) => c.feed(d),
            Item::Errno(e) => c.feed_errno(*e),
        }
    }
    c.finish()
}

/// What `finish` returns, by the model.
fn model(input: &Input<'_>) -> Result<(), ApplyFailure> {
    let mut refusal: Option<u16> = None;
    let mut acks = 0u32;
    let mut other = false;
    for item in &input.items {
        let Item::Datagram(d) = item else {
            other = true;
            continue;
        };
        if d.is_empty() {
            other = true;
        }
        let mut rest = *d;
        while !rest.is_empty() {
            let Ok((m, tail)) = nl::split(rest) else {
                other = true;
                break;
            };
            rest = tail;
            let error = nl::ne_i32(m.body, 0);
            match error {
                Some(error) if m.ty == nl::ERROR && m.body.len() >= 20 => {
                    let echo = nl::ne_u32(m.body, 12);
                    if error < 0 {
                        refusal.get_or_insert(nl::errno(error));
                    } else if error == 0 && m.seq == input.ack_seq && echo == Some(input.ack_seq) {
                        acks += 1;
                    } else {
                        other = true;
                    }
                }
                _ => other = true,
            }
        }
    }
    match refusal {
        Some(errno) => Err(ApplyFailure::Refused { errno }),
        None if acks == 1 && !other => Ok(()),
        None => Err(ApplyFailure::Ambiguous),
    }
}

/// What the collector returns, for the seed check.
pub(crate) fn observe(data: &[u8]) -> Result<(), ApplyFailure> {
    run(&parse(data))
}

/// `nft_acks`: feeds `AckCollector` and compares `finish` with the model.
pub fn nft_acks(data: &[u8]) {
    check_tables();
    let input = parse(data);
    let got = run(&input);
    let want = model(&input);
    oracle!(
        got == want,
        "AckCollector::finish gave {got:?}, the model says {want:?}: {}",
        to_hex(data)
    );
}
