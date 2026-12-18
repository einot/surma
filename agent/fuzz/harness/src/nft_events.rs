//! The `nft_events` target: `classify_events` and `drain_events` against the
//! model of what a change notification says (docs/linux-agent-security-spec.md
//! §42 "Changes by other tools"; ADR 0002 "Public API" and assumption 23).

use std::collections::VecDeque;

use surma_nft::{
    EventSocket, Events, Kernel, NetlinkKernel, QueryError, Recv, Socket, classify_events,
};

use crate::hex::to_hex;
use crate::netlink as nl;
use crate::nft_read::{LIMITS, host};
use crate::spec::check_tables;

/// A socket the target never touches: any call is an oracle violation.
pub(crate) struct Forbidden(pub(crate) &'static str);

impl Socket for Forbidden {
    fn send(&mut self, _datagram: &[u8]) -> Result<(), u16> {
        panic!("oracle: the {} was sent to", self.0);
    }

    fn recv(&mut self, _buf: &mut [u8], _wait: bool) -> Result<Recv, u16> {
        panic!("oracle: the {} was received from", self.0);
    }
}

impl EventSocket for Forbidden {
    fn leave(&mut self) -> Result<(), u16> {
        panic!("oracle: the {} left the nf_tables group", self.0);
    }

    fn join(&mut self) -> Result<(), u16> {
        panic!("oracle: the {} joined the nf_tables group", self.0);
    }
}

enum Item<'a> {
    Datagram(&'a [u8]),
    Truncated(&'a [u8]),
    Errno(u16),
    WouldBlock,
}

struct Input<'a> {
    initial: Events,
    items: Vec<Item<'a>>,
}

/// Layout: `data[0]` the initial bits (bit 0 `surma_touched`, bit 1
/// `foreign_chains_touched`, bit 2 `overrun`, bit 3 a generation is present),
/// `data[1..5]` the generation as u32 LE; missing bytes are 0. Then items,
/// by kind byte modulo 4: a datagram (a u16 LE length `L` and `min(L,
/// remaining)` bytes), the same as a truncated datagram, a u16 LE errno,
/// `WouldBlock`. A kind byte without its length or errno ends the list.
fn parse(data: &[u8]) -> Input<'_> {
    let bits = data.first().copied().unwrap_or(0);
    let initial = Events {
        surma_touched: bits & 1 != 0,
        foreign_chains_touched: bits & 2 != 0,
        overrun: bits & 4 != 0,
        generation: if bits & 8 != 0 {
            Some(nl::le_u32_padded(data, 1))
        } else {
            None
        },
    };
    let mut items = Vec::new();
    let mut rest = data.get(5..).unwrap_or(&[]);
    while let Some((&kind, r)) = rest.split_first() {
        rest = r;
        if kind & 3 == 3 {
            items.push(Item::WouldBlock);
            continue;
        }
        let Some((l, r)) = rest.split_first_chunk::<2>() else {
            break;
        };
        let l = u16::from_le_bytes(*l);
        if kind & 3 == 2 {
            items.push(Item::Errno(l));
            rest = r;
        } else {
            let (d, r) = r.split_at(usize::from(l).min(r.len()));
            items.push(if kind & 3 == 0 {
                Item::Datagram(d)
            } else {
                Item::Truncated(d)
            });
            rest = r;
        }
    }
    Input { initial, items }
}

/// The event socket of the drain path.
struct EventFake {
    items: VecDeque<Answer>,
}

enum Answer {
    Datagram { bytes: Vec<u8>, truncated: bool },
    Errno(u16),
    WouldBlock,
}

impl Socket for EventFake {
    fn send(&mut self, _datagram: &[u8]) -> Result<(), u16> {
        panic!("oracle: the event socket was sent to");
    }

    fn recv(&mut self, buf: &mut [u8], _wait: bool) -> Result<Recv, u16> {
        match self.items.pop_front() {
            Some(Answer::Datagram { bytes, truncated }) => {
                let n = bytes.len().min(buf.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..n), bytes.get(..n)) {
                    dst.copy_from_slice(src);
                }
                Ok(Recv::Data {
                    len: n,
                    truncated: truncated || bytes.len() > buf.len(),
                })
            }
            Some(Answer::Errno(e)) => Err(e),
            Some(Answer::WouldBlock) | None => Ok(Recv::WouldBlock),
        }
    }
}

impl EventSocket for EventFake {
    fn leave(&mut self) -> Result<(), u16> {
        panic!("oracle: the event socket left the nf_tables group");
    }

    fn join(&mut self) -> Result<(), u16> {
        panic!("oracle: the event socket joined the nf_tables group");
    }
}

/// `Events` after each datagram of the direct path.
fn run_direct(input: &Input<'_>) -> Vec<Events> {
    let mut ev = input.initial;
    let mut out = Vec::new();
    for item in &input.items {
        if let Item::Datagram(d) | Item::Truncated(d) = item {
            classify_events(d, &mut ev);
            out.push(ev);
        }
    }
    out
}

fn run_drain(input: &Input<'_>) -> Result<Events, QueryError> {
    let items = input
        .items
        .iter()
        .map(|item| match item {
            Item::Datagram(d) => Answer::Datagram {
                bytes: d.to_vec(),
                truncated: false,
            },
            Item::Truncated(d) => Answer::Datagram {
                bytes: d.to_vec(),
                truncated: true,
            },
            Item::Errno(e) => Answer::Errno(*e),
            Item::WouldBlock => Answer::WouldBlock,
        })
        .collect();
    let host = host();
    let mut kernel = NetlinkKernel::new(
        Forbidden("command socket"),
        EventFake { items },
        LIMITS,
        &host,
    );
    kernel.drain_events()
}

/// What the crate gives, for the seed check: `Events` after the last
/// datagram of the direct path, and what `drain_events` returns.
pub(crate) fn observe(data: &[u8]) -> (Events, Result<Events, QueryError>) {
    let input = parse(data);
    let direct = run_direct(&input).last().copied().unwrap_or(input.initial);
    (direct, run_drain(&input))
}

/// Applies one message to `ev`, by the model. Returns whether an attribute
/// the model consulted appears twice in the message's stream.
fn model_message(m: &nl::Msg<'_>, ev: &mut Events) -> bool {
    let (subsystem, msg) = (m.ty >> 8, m.ty & 0xff);
    let family = m.body.first().copied();
    let attributes = m.body.get(4..).and_then(nl::attrs);
    let (Some(family), Some(attributes)) = (family, attributes) else {
        ev.overrun = true;
        return false;
    };
    if subsystem != nl::SUBSYS {
        ev.overrun = true;
        return false;
    }
    if msg == nl::NEWGEN {
        let twice = nl::count(&attributes, nl::GEN_ID) > 1;
        match nl::first(&attributes, nl::GEN_ID).and_then(nl::be32) {
            Some(g) => ev.generation = Some(g),
            None => ev.overrun = true,
        }
        return twice;
    }
    let twice = nl::count(&attributes, nl::TABLE_NAME) > 1;
    match nl::first(&attributes, nl::TABLE_NAME) {
        None => ev.overrun = true,
        Some(table) => {
            if family == nl::FAMILY_INET && nl::string(table) == nl::SURMA {
                ev.surma_touched = true;
            } else if [nl::NEWTABLE, nl::DELTABLE, nl::NEWCHAIN, nl::DELCHAIN].contains(&msg) {
                ev.foreign_chains_touched = true;
            }
        }
    }
    twice
}

/// Applies a datagram to `ev`, by the model. Returns whether a stream had a
/// consulted attribute twice.
fn model_datagram(d: &[u8], ev: &mut Events) -> bool {
    let mut twice = false;
    if d.is_empty() {
        ev.overrun = true;
    }
    let mut rest = d;
    while !rest.is_empty() {
        let Ok((m, tail)) = nl::split(rest) else {
            ev.overrun = true;
            break;
        };
        rest = tail;
        twice |= model_message(&m, ev);
    }
    twice
}

/// What a change that only sets fields may not undo.
fn monotonic(before: &Events, after: &Events) -> bool {
    (!before.surma_touched || after.surma_touched)
        && (!before.foreign_chains_touched || after.foreign_chains_touched)
        && (!before.overrun || after.overrun)
        && (before.generation.is_none() || after.generation.is_some())
}

/// The drain model: the events and whether a stream had a consulted
/// attribute twice. The error is the errno.
fn model_drain(input: &Input<'_>) -> (Result<Events, u16>, bool) {
    let mut ev = Events {
        surma_touched: false,
        foreign_chains_touched: false,
        overrun: false,
        generation: None,
    };
    let mut twice = false;
    for item in &input.items {
        match item {
            Item::Datagram(d) => twice |= model_datagram(d, &mut ev),
            Item::Truncated(_) => ev.overrun = true,
            Item::Errno(nl::ENOBUFS) => ev.overrun = true,
            Item::Errno(e) => return (Err(*e), twice),
            Item::WouldBlock => return (Ok(ev), twice),
        }
    }
    (Ok(ev), twice)
}

/// `nft_events`: the direct path (`classify_events`) and the drain path
/// (`NetlinkKernel::drain_events`) against the model.
pub fn nft_events(data: &[u8]) {
    check_tables();
    let input = parse(data);

    // The direct path.
    let steps = run_direct(&input);
    let mut model = input.initial;
    let mut before = input.initial;
    let mut twice = false;
    let mut states = Vec::new();
    for item in &input.items {
        if let Item::Datagram(d) | Item::Truncated(d) = item {
            twice |= model_datagram(d, &mut model);
            states.push(model);
        }
    }
    oracle!(
        steps.len() == states.len(),
        "{} states of the direct path, the model has {}: {}",
        steps.len(),
        states.len(),
        to_hex(data)
    );
    for (i, (got, want)) in steps.iter().zip(&states).enumerate() {
        oracle!(
            monotonic(&before, got),
            "classify_events undid a field at datagram {i}: {before:?} then {got:?}: {}",
            to_hex(data)
        );
        before = *got;
        oracle!(
            twice || got == want,
            "classify_events gave {got:?} at datagram {i}, the model says {want:?}: {}",
            to_hex(data)
        );
    }

    // The drain path.
    let got = run_drain(&input);
    let (want, twice) = model_drain(&input);
    match (&got, &want) {
        (Ok(g), Ok(w)) => oracle!(
            twice || g == w,
            "drain_events gave {g:?}, the model says {w:?}: {}",
            to_hex(data)
        ),
        (Err(g), Err(w)) => oracle!(
            g.errno == *w,
            "drain_events failed with errno {}, the model says {w}: {}",
            g.errno,
            to_hex(data)
        ),
        _ => panic!(
            "oracle: drain_events gave {got:?}, the model says {want:?}: {}",
            to_hex(data)
        ),
    }
}
