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
use crate::nft_seeds::NftObserved;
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

/// What one field of `Events` may be, after the messages so far. A message
/// with an attribute twice (which the kernel never sends, and which neither
/// the spec nor ADR 0002 settles) leaves a field open if it could set it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flag {
    /// Nothing set it: it must be false.
    Clear,
    /// Something may have set it: it may be either.
    Open,
    /// Something set it: it must be true.
    Set,
}

impl Flag {
    fn of(value: bool) -> Flag {
        if value { Flag::Set } else { Flag::Clear }
    }

    /// A message without a duplicate sets the field, whatever it was.
    fn set(&mut self) {
        *self = Flag::Set;
    }

    /// A message with a duplicate may set the field; a set field stays set
    /// and an open one never goes back to clear.
    fn open(&mut self) {
        if *self == Flag::Clear {
            *self = Flag::Open;
        }
    }

    fn allows(self, value: bool) -> bool {
        match self {
            Flag::Clear => !value,
            Flag::Open => true,
            Flag::Set => value,
        }
    }
}

/// What `Events` may be, by the model.
#[derive(Clone, Debug)]
struct Model {
    surma_touched: Flag,
    foreign_chains_touched: Flag,
    overrun: Flag,
    /// The values `generation` may have.
    generation: Vec<Option<u32>>,
}

impl Model {
    /// The model of the direct path, which starts from the given events.
    fn from_events(ev: &Events) -> Model {
        Model {
            surma_touched: Flag::of(ev.surma_touched),
            foreign_chains_touched: Flag::of(ev.foreign_chains_touched),
            overrun: Flag::of(ev.overrun),
            generation: vec![ev.generation],
        }
    }

    /// The model of the drain path, which starts from nothing.
    fn fresh() -> Model {
        Model::from_events(&Events {
            surma_touched: false,
            foreign_chains_touched: false,
            overrun: false,
            generation: None,
        })
    }

    fn allows(&self, got: &Events) -> bool {
        self.surma_touched.allows(got.surma_touched)
            && self
                .foreign_chains_touched
                .allows(got.foreign_chains_touched)
            && self.overrun.allows(got.overrun)
            && self.generation.contains(&got.generation)
    }
}

/// Whether a table name of a message is `inet surma`.
fn is_surma(family: u8, name: &[u8]) -> bool {
    family == nl::FAMILY_INET && nl::string(name) == nl::SURMA
}

/// Applies one message to the model.
fn model_message(m: &nl::Msg<'_>, st: &mut Model) {
    let (subsystem, msg) = (m.ty >> 8, m.ty & 0xff);
    let family = m.body.first().copied();
    let attributes = m.body.get(4..).and_then(nl::attrs);
    let (Some(family), Some(attributes)) = (family, attributes) else {
        st.overrun.set();
        return;
    };
    if subsystem != nl::SUBSYS {
        st.overrun.set();
        return;
    }
    if msg == nl::NEWGEN {
        let ids = nl::values(&attributes, nl::GEN_ID);
        match ids.as_slice() {
            [] => st.overrun.set(),
            [id] => match nl::be32(id) {
                Some(g) => st.generation = vec![Some(g)],
                None => st.overrun.set(),
            },
            _ => {
                let good: Vec<u32> = ids.iter().copied().filter_map(nl::be32).collect();
                if good.is_empty() {
                    st.overrun.set();
                } else {
                    st.overrun.open();
                    st.generation.extend(good.into_iter().map(Some));
                }
            }
        }
        return;
    }
    let sets_foreign = [nl::NEWTABLE, nl::DELTABLE, nl::NEWCHAIN, nl::DELCHAIN].contains(&msg);
    let names = nl::values(&attributes, nl::TABLE_NAME);
    match names.as_slice() {
        [] => st.overrun.set(),
        [name] => {
            if is_surma(family, name) {
                st.surma_touched.set();
            } else if sets_foreign {
                st.foreign_chains_touched.set();
            }
        }
        _ => {
            st.overrun.open();
            if names.iter().any(|n| is_surma(family, n)) {
                st.surma_touched.open();
            }
            let other = names.iter().any(|n| !is_surma(family, n));
            if sets_foreign && (family != nl::FAMILY_INET || other) {
                st.foreign_chains_touched.open();
            }
        }
    }
}

/// Applies a datagram to the model.
fn model_datagram(d: &[u8], st: &mut Model) {
    if d.is_empty() {
        st.overrun.set();
    }
    let mut rest = d;
    while !rest.is_empty() {
        let Ok((m, tail)) = nl::split(rest) else {
            st.overrun.set();
            break;
        };
        rest = tail;
        model_message(&m, st);
    }
}

/// What a change that only sets fields may not undo.
fn monotonic(before: &Events, after: &Events) -> bool {
    (!before.surma_touched || after.surma_touched)
        && (!before.foreign_chains_touched || after.foreign_chains_touched)
        && (!before.overrun || after.overrun)
        && (before.generation.is_none() || after.generation.is_some())
}

/// The drain model: what `Events` may be, or the errno of the receive error.
/// It starts from nothing; a truncated datagram and `ENOBUFS` are lost
/// events, and `WouldBlock` ends the drain.
fn model_drain(input: &Input<'_>) -> Result<Model, u16> {
    let mut st = Model::fresh();
    for item in &input.items {
        match item {
            Item::Datagram(d) => model_datagram(d, &mut st),
            Item::Truncated(_) | Item::Errno(nl::ENOBUFS) => st.overrun.set(),
            Item::Errno(e) => return Err(*e),
            Item::WouldBlock => return Ok(st),
        }
    }
    Ok(st)
}

/// `nft_events`: the direct path (`classify_events`) and the drain path
/// (`NetlinkKernel::drain_events`) against the model. Returns what the crate
/// gave, for the corpus tool's check of a seed: `Events` after the last
/// datagram of the direct path, and what `drain_events` returned.
pub fn nft_events(data: &[u8]) -> NftObserved {
    check_tables();
    let input = parse(data);

    // The direct path.
    let steps = run_direct(&input);
    let mut model = Model::from_events(&input.initial);
    let mut before = input.initial;
    let mut states = Vec::new();
    for item in &input.items {
        if let Item::Datagram(d) | Item::Truncated(d) = item {
            model_datagram(d, &mut model);
            states.push(model.clone());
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
            want.allows(got),
            "classify_events gave {got:?} at datagram {i}, the model allows {want:?}: {}",
            to_hex(data)
        );
    }

    // The drain path.
    let got = run_drain(&input);
    let want = model_drain(&input);
    match (&got, &want) {
        (Ok(g), Ok(w)) => oracle!(
            w.allows(g),
            "drain_events gave {g:?}, the model allows {w:?}: {}",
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
    NftObserved::Events {
        direct: steps.last().copied().unwrap_or(input.initial),
        drained: got,
    }
}
