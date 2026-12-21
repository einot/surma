//! The `nft_acks` target: `AckCollector` against the model of the outcome of
//! a batch (docs/linux-agent-security-spec.md §25 "Outcome of a batch"; ADR
//! 0002 "Public API for tests").

use surma_nft::{AckCollector, ApplyFailure};

use crate::hex::to_hex;
use crate::netlink as nl;
use crate::nft_seeds::NftObserved;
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

/// Oracle for the outcome of a batch: spec §25 (Outcome of a batch); ADR 0002 section 5 and
/// the `AckCollector::finish` rule.
fn model(input: &Input<'_>) -> Result<(), ApplyFailure> {
    let mut refusal: Option<u16> = None;
    let mut acks: u32 = 0;
    let mut other = false;
    for item in &input.items {
        let datagram = match item {
            Item::Errno(_) => {
                other = true;
                continue;
            }
            Item::Datagram(d) => *d,
        };
        if datagram.is_empty() {
            other = true;
            continue;
        }
        let mut rest = datagram;
        while !rest.is_empty() {
            let Ok((msg, after)) = nl::split(rest) else {
                other = true;
                break;
            };
            rest = after;
            let reply = if msg.ty == nl::ERROR && msg.body.len() >= 20 {
                nl::ne_i32(msg.body, 0).zip(nl::ne_u32(msg.body, 12))
            } else {
                None
            };
            match reply {
                Some((err, _)) if err < 0 => {
                    if refusal.is_none() {
                        refusal = Some(u16::try_from(err.unsigned_abs()).unwrap_or(0));
                    }
                }
                Some((0, echoed)) if msg.seq == input.ack_seq && echoed == input.ack_seq => {
                    acks += 1;
                }
                _ => other = true,
            }
        }
    }
    if let Some(errno) = refusal {
        Err(ApplyFailure::Refused { errno })
    } else if acks == 1 && !other {
        Ok(())
    } else {
        Err(ApplyFailure::Ambiguous)
    }
}

/// `nft_acks`: feeds `AckCollector` and compares `finish` with the model.
/// Returns what `finish` gave, for the corpus tool's check of a seed.
pub fn nft_acks(data: &[u8]) -> NftObserved {
    check_tables();
    let input = parse(data);
    let got = run(&input);
    let want = model(&input);
    oracle!(
        got == want,
        "AckCollector::finish gave {got:?}, the model says {want:?}: {}",
        to_hex(data)
    );
    NftObserved::Acks(got)
}
