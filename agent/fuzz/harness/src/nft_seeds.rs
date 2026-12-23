//! Seeds of the `nft_*` targets, and what each must make the crate return,
//! which the corpus tool checks against the value the target function
//! returns. The seeds are built with the harness's own netlink writer
//! (`netlink.rs`), never with surma-nft (docs/linux-agent-security-spec.md
//! §25, §27, §42; ADR 0002).

use surma_ipc::ruleset::Mode;
use surma_nft::{
    ApplyFailure, BaseChain, Events, Hook, Marker, Observed, ObservedChain, ObservedSet, Policy,
    QueryError,
};

use crate::hex::to_hex;
use crate::netlink as nl;
use crate::nft_read::CallResult;
use crate::seeds::Seed;

/// What the crate returned on an input, as the target function gives it
/// back after its oracle compared it with the model.
#[derive(Debug)]
pub enum NftObserved {
    Acks(Result<(), ApplyFailure>),
    Events {
        direct: Events,
        drained: Result<Events, QueryError>,
    },
    /// The marker `Marker::parse` read and the text `Marker::encode` wrote
    /// for it; `None` if the input is unreadable.
    Marker(Option<(Marker, String)>),
    Read(Vec<CallResult>),
}

/// What `read_table` must return.
#[derive(Debug)]
pub enum TableExpected {
    /// `Ok` with exactly this table.
    Exact(Observed),
    /// `Ok` with `inconsistent` true; the other fields are not checked.
    Inconsistent,
    /// `Err`, with this errno if given.
    Err(Option<u16>),
}

/// What one call must return.
#[derive(Debug)]
pub enum CallExpected {
    Table(TableExpected),
    Generation(Result<u32, Option<u16>>),
    Foreign(Result<u16, Option<u16>>),
}

/// What a seed must make the crate return.
#[derive(Debug)]
pub enum NftExpected {
    Acks(Result<(), ApplyFailure>),
    Events {
        direct: Events,
        drained: Result<Events, u16>,
    },
    /// The marker that must be read and the text `encode` must write for
    /// it; `None` for an unreadable input.
    Marker(Option<(Marker, String)>),
    Read(Vec<CallExpected>),
}

fn errno_matches(want: Option<u16>, got: u16) -> bool {
    want.is_none_or(|w| w == got)
}

impl CallExpected {
    fn check(&self, got: &CallResult) -> Result<(), String> {
        let ok = match (self, got) {
            (CallExpected::Table(TableExpected::Exact(w)), CallResult::Table(Ok(g))) => w == g,
            (CallExpected::Table(TableExpected::Inconsistent), CallResult::Table(Ok(g))) => {
                g.inconsistent
            }
            (CallExpected::Table(TableExpected::Err(e)), CallResult::Table(Err(q))) => {
                errno_matches(*e, q.errno)
            }
            (CallExpected::Generation(Ok(w)), CallResult::Generation(Ok(g))) => w == g,
            (CallExpected::Generation(Err(e)), CallResult::Generation(Err(q))) => {
                errno_matches(*e, q.errno)
            }
            (CallExpected::Foreign(Ok(w)), CallResult::Foreign(Ok(g))) => w == g,
            (CallExpected::Foreign(Err(e)), CallResult::Foreign(Err(q))) => {
                errno_matches(*e, q.errno)
            }
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(format!("got {got:?}, expected {self:?}"))
        }
    }
}

fn differs(name: &str, what: String) -> Result<(), String> {
    Err(format!("seed {name}: {what}"))
}

fn check_events(
    name: &str,
    want: (&Events, &Result<Events, u16>),
    got: (&Events, &Result<Events, QueryError>),
) -> Result<(), String> {
    if want.0 != got.0 {
        return differs(
            name,
            format!("the direct path gave {:?}, expected {:?}", got.0, want.0),
        );
    }
    let same = match (want.1, got.1) {
        (Ok(w), Ok(g)) => w == g,
        (Err(w), Err(g)) => *w == g.errno,
        _ => false,
    };
    if same {
        Ok(())
    } else {
        differs(
            name,
            format!("drain_events gave {:?}, expected {:?}", got.1, want.1),
        )
    }
}

fn check_marker(
    name: &str,
    want: Option<&(Marker, String)>,
    got: Option<&(Marker, String)>,
) -> Result<(), String> {
    match (want, got) {
        (None, None) => Ok(()),
        (Some((want_marker, want_text)), Some((got_marker, got_text))) => {
            if want_marker != got_marker {
                differs(
                    name,
                    format!("parse gave {got_marker:?}, expected {want_marker:?}"),
                )
            } else if want_text != got_text {
                differs(
                    name,
                    format!("encode wrote {got_text:?}, expected {want_text:?}"),
                )
            } else {
                Ok(())
            }
        }
        _ => differs(name, format!("got {got:?}, expected {want:?}")),
    }
}

fn check_read(name: &str, want: &[CallExpected], got: &[CallResult]) -> Result<(), String> {
    if want.len() != got.len() {
        let what = format!("{} calls were made, expected {}", got.len(), want.len());
        return differs(name, what);
    }
    for (i, (w, g)) in want.iter().zip(got).enumerate() {
        if let Err(e) = w.check(g) {
            return differs(name, format!("call {i}: {e}"));
        }
    }
    Ok(())
}

impl NftExpected {
    /// Compares what the crate returned with the expectation; the error says
    /// what differs.
    pub fn check(&self, name: &str, got: &NftObserved) -> Result<(), String> {
        match (self, got) {
            (NftExpected::Acks(want), NftObserved::Acks(got)) => {
                if want == got {
                    Ok(())
                } else {
                    differs(name, format!("got {got:?}, expected {want:?}"))
                }
            }
            (
                NftExpected::Events { direct, drained },
                NftObserved::Events {
                    direct: got_direct,
                    drained: got_drained,
                },
            ) => check_events(name, (direct, drained), (got_direct, got_drained)),
            (NftExpected::Marker(want), NftObserved::Marker(got)) => {
                check_marker(name, want.as_ref(), got.as_ref())
            }
            (NftExpected::Read(want), NftObserved::Read(got)) => check_read(name, want, got),
            _ => differs(name, "the crate ran another kind of target".to_string()),
        }
    }
}

fn nft_seed(name: &str, bytes: Vec<u8>, expected: NftExpected) -> Seed {
    Seed {
        name: name.to_string(),
        bytes,
        expected: None,
        nft: Some(expected),
        agent: None,
    }
}

fn len16(d: &[u8]) -> u16 {
    let Ok(n) = u16::try_from(d.len()) else {
        panic!("harness: a datagram of {} bytes", d.len());
    };
    n
}

/// An item of kind `kind` with a u16 LE length and the bytes.
fn push_datagram(b: &mut Vec<u8>, kind: u8, d: &[u8]) {
    b.push(kind);
    b.extend_from_slice(&len16(d).to_le_bytes());
    b.extend_from_slice(d);
}

fn push_errno(b: &mut Vec<u8>, kind: u8, errno: u16) {
    b.push(kind);
    b.extend_from_slice(&errno.to_le_bytes());
}

/// The bytes 0 to 31.
fn digest0() -> [u8; 32] {
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap_or(0);
    }
    d
}

// ---------------------------------------------------------------------
// nft_acks

enum AckItem {
    Datagram(Vec<u8>),
    Errno(u16),
}

/// `first_seq` 100, `ack_seq` 105, and the items.
fn acks_input(items: &[AckItem]) -> Vec<u8> {
    let mut b = 100u32.to_le_bytes().to_vec();
    b.extend_from_slice(&105u32.to_le_bytes());
    for item in items {
        match item {
            AckItem::Datagram(d) => push_datagram(&mut b, 0, d),
            AckItem::Errno(e) => push_errno(&mut b, 1, *e),
        }
    }
    b
}

fn ack_case(name: &str, items: Vec<AckItem>, want: Result<(), ApplyFailure>) -> Seed {
    nft_seed(name, acks_input(&items), NftExpected::Acks(want))
}

/// The acknowledgement of the batch: error 0, echoing seq 105.
fn ack() -> Vec<u8> {
    nl::error_msg(105, 0, 105)
}

fn refusal(error: i32) -> Vec<u8> {
    nl::error_msg(101, error, 101)
}

fn refused(errno: u16) -> Result<(), ApplyFailure> {
    Err(ApplyFailure::Refused { errno })
}

fn ambiguous() -> Result<(), ApplyFailure> {
    Err(ApplyFailure::Ambiguous)
}

fn dg(d: Vec<u8>) -> AckItem {
    AckItem::Datagram(d)
}

/// A header whose `nlmsg_len` is 8.
fn short_len_header() -> Vec<u8> {
    let mut v = 8u32.to_ne_bytes().to_vec();
    v.extend_from_slice(&[0u8; 12]);
    v
}

pub(crate) fn acks() -> Vec<Seed> {
    let mut seeds = Vec::new();
    let items = vec![dg(ack())];
    seeds.push(ack_case("ack-only", items, Ok(())));
    let items = vec![dg(refusal(-22))];
    seeds.push(ack_case("refusal", items, refused(22)));
    let items = vec![dg(refusal(-1)), AckItem::Errno(105)];
    seeds.push(ack_case("refusal-then-errno", items, refused(1)));
    let items = vec![dg(ack()), dg(ack())];
    seeds.push(ack_case("two-acks", items, ambiguous()));
    seeds.push(ack_case("no-reply", Vec::new(), ambiguous()));
    let items = vec![dg(nl::error_msg(105, 0, 104))];
    seeds.push(ack_case("ack-wrong-echo", items, ambiguous()));
    let items = vec![dg(ack()), AckItem::Errno(105)];
    seeds.push(ack_case("ack-then-errno", items, ambiguous()));
    let items = vec![dg(refusal(-70000))];
    seeds.push(ack_case("refusal-large-errno", items, refused(0)));
    let items = vec![dg(refusal(i32::MIN))];
    seeds.push(ack_case("refusal-min-error", items, refused(0)));
    let mut multi = nl::msg(nl::NOOP, 0, 101, &[]);
    multi.extend_from_slice(&refusal(-13));
    let items = vec![dg(multi)];
    seeds.push(ack_case("multi-message-refusal", items, refused(13)));
    let items = vec![dg(vec![10, 0, 0, 0, 2, 0, 0, 0, 0, 0])];
    seeds.push(ack_case("malformed", items, ambiguous()));
    let mut short_body = (-1i32).to_ne_bytes().to_vec();
    short_body.extend_from_slice(&[0u8; 12]);
    let items = vec![dg(nl::msg(nl::ERROR, 0, 105, &short_body))];
    seeds.push(ack_case("short-error", items, ambiguous()));
    let items = vec![dg(nl::msg(nl::DONE, 0, 105, &0i32.to_ne_bytes()))];
    seeds.push(ack_case("other-type", items, ambiguous()));
    let items = vec![dg(short_len_header()), dg(refusal(-1))];
    seeds.push(ack_case("refusal-after-defect", items, refused(1)));
    let mut hidden = short_len_header();
    hidden.extend_from_slice(&refusal(-1));
    let items = vec![dg(hidden)];
    seeds.push(ack_case("defect-hides-refusal", items, ambiguous()));
    let items = vec![dg(refusal(-1)), dg(refusal(-2))];
    seeds.push(ack_case("two-refusals", items, refused(1)));
    let items = vec![dg(ack()), dg(refusal(-5))];
    seeds.push(ack_case("ack-and-refusal", items, refused(5)));
    seeds
}

// ---------------------------------------------------------------------
// nft_events

enum Note {
    Datagram(Vec<u8>),
    Truncated(Vec<u8>),
    Errno(u16),
    WouldBlock,
}

fn events_input(bits: u8, generation: u32, items: &[Note]) -> Vec<u8> {
    let mut b = vec![bits];
    b.extend_from_slice(&generation.to_le_bytes());
    for item in items {
        match item {
            Note::Datagram(d) => push_datagram(&mut b, 0, d),
            Note::Truncated(d) => push_datagram(&mut b, 1, d),
            Note::Errno(e) => push_errno(&mut b, 2, *e),
            Note::WouldBlock => b.push(3),
        }
    }
    b
}

fn ev(surma: bool, foreign: bool, overrun: bool, generation: Option<u32>) -> Events {
    Events {
        surma_touched: surma,
        foreign_chains_touched: foreign,
        overrun,
        generation,
    }
}

/// A notification: an nf_tables message with attributes.
fn note(msg: u16, family: u8, attributes: &[Vec<u8>]) -> Vec<u8> {
    nl::nf_msg(msg, 0, family, attributes)
}

fn table_attr(name: &[u8]) -> Vec<u8> {
    nl::str_attr(nl::TABLE_NAME, name)
}

/// A notification of `msg` for `table`, with a name attribute.
fn named(msg: u16, family: u8, table: &[u8]) -> Vec<u8> {
    let attributes = [table_attr(table), nl::str_attr(nl::CHAIN_NAME, b"input")];
    note(msg, family, &attributes)
}

fn gen_note(id: u32) -> Vec<u8> {
    let attributes = [
        nl::be32_attr(nl::GEN_ID, id),
        nl::be32_attr(nl::GEN_PROC_PID, 1234),
        nl::str_attr(nl::GEN_PROC_NAME, b"nft"),
    ];
    note(nl::NEWGEN, nl::FAMILY_UNSPEC, &attributes)
}

/// One datagram, a surma notification in the direct and the drain path.
fn single(name: &str, message: Vec<u8>, want: Events) -> Seed {
    let items = [Note::Datagram(message)];
    let expected = NftExpected::Events {
        direct: want,
        drained: Ok(want),
    };
    nft_seed(name, events_input(0, 0, &items), expected)
}

struct EventCase {
    bits: u8,
    generation: u32,
    items: Vec<Note>,
    direct: Events,
    drained: Result<Events, u16>,
}

fn event_case(name: &str, c: EventCase) -> Seed {
    let input = events_input(c.bits, c.generation, &c.items);
    let expected = NftExpected::Events {
        direct: c.direct,
        drained: c.drained,
    };
    nft_seed(name, input, expected)
}

/// A case that starts from nothing.
fn events_from_zero(items: Vec<Note>, direct: Events, drained: Result<Events, u16>) -> EventCase {
    EventCase {
        bits: 0,
        generation: 0,
        items,
        direct,
        drained,
    }
}

pub(crate) fn events() -> Vec<Seed> {
    let none = ev(false, false, false, None);
    let touched = ev(true, false, false, None);
    let foreign = ev(false, true, false, None);
    let overrun = ev(false, false, true, None);
    let mut seeds = Vec::new();
    let surma_rule = named(nl::NEWRULE, nl::FAMILY_INET, nl::SURMA);
    let foreign_chain = named(nl::NEWCHAIN, nl::FAMILY_IPV4, b"filter");

    seeds.push(single("surma-newrule", surma_rule.clone(), touched));
    seeds.push(single("foreign-newchain", foreign_chain.clone(), foreign));
    let message = named(nl::NEWRULE, nl::FAMILY_IPV4, b"filter");
    seeds.push(single("foreign-newrule", message, none));
    let generation = ev(false, false, false, Some(258));
    seeds.push(single("newgen", gen_note(258), generation));
    let message = named(nl::NEWTABLE, nl::FAMILY_IPV4, nl::SURMA);
    seeds.push(single("newtable-ip-surma", message, foreign));
    let message = named(nl::DELTABLE, nl::FAMILY_INET, nl::SURMA);
    seeds.push(single("deltable-surma", message, touched));

    // An attribute of length 3.
    let short_attribute = [3u16.to_ne_bytes(), 1u16.to_ne_bytes()].concat();
    let message = note(nl::NEWRULE, nl::FAMILY_INET, &[short_attribute]);
    seeds.push(single("malformed", message, overrun));
    // The type of another subsystem.
    let mut body = vec![nl::FAMILY_INET, 0, 0, 0];
    body.extend_from_slice(&table_attr(nl::SURMA));
    let message = nl::msg((1 << 8) | nl::NEWRULE, 0, 0, &body);
    seeds.push(single("other-subsystem", message, overrun));

    let case = events_from_zero(vec![Note::Errno(nl::ENOBUFS)], none, Ok(overrun));
    seeds.push(event_case("enobufs", case));
    let items = vec![Note::Datagram(surma_rule.clone()), Note::Errno(5)];
    let case = events_from_zero(items, touched, Err(5));
    seeds.push(event_case("recv-error", case));
    let items = vec![Note::Truncated(surma_rule.clone())];
    let case = events_from_zero(items, touched, Ok(overrun));
    seeds.push(event_case("truncated", case));

    let mixed = [gen_note(7), foreign_chain.clone(), surma_rule.clone()].concat();
    let want = ev(true, true, false, Some(7));
    seeds.push(single("mixed", mixed, want));

    let case = EventCase {
        bits: 0x0f,
        generation: 9,
        items: vec![Note::Datagram(gen_note(10))],
        direct: ev(true, true, true, Some(10)),
        drained: Ok(ev(false, false, false, Some(10))),
    };
    seeds.push(event_case("preset", case));

    let nested = nl::attr(0x8001, nl::SURMA_NUL);
    let message = note(nl::NEWRULE, nl::FAMILY_INET, &[nested]);
    seeds.push(single("nested-flag-table", message, touched));

    let items = vec![
        Note::Datagram(surma_rule.clone()),
        Note::WouldBlock,
        Note::Datagram(foreign_chain.clone()),
    ];
    let case = events_from_zero(items, ev(true, true, false, None), Ok(touched));
    seeds.push(event_case("wouldblock-midstream", case));

    let name_only = nl::str_attr(nl::CHAIN_NAME, b"input");
    let message = note(nl::NEWCHAIN, nl::FAMILY_INET, &[name_only]);
    seeds.push(single("newchain-no-table", message, overrun));
    seeds.push(single("empty-datagram", Vec::new(), overrun));
    let no_nul = nl::attr(nl::TABLE_NAME, nl::SURMA);
    let message = note(nl::NEWCHAIN, nl::FAMILY_INET, &[no_nul]);
    seeds.push(single("surma-no-nul", message, touched));
    let two_nuls = nl::attr(nl::TABLE_NAME, b"surma\0\0");
    let message = note(nl::NEWCHAIN, nl::FAMILY_INET, &[two_nuls]);
    seeds.push(single("surma-two-nuls", message, foreign));
    let message = named(nl::DELCHAIN, nl::FAMILY_IPV6, b"filter");
    seeds.push(single("foreign-delchain", message, foreign));
    let short_id = nl::attr(nl::GEN_ID, &[1, 2]);
    let message = note(nl::NEWGEN, nl::FAMILY_UNSPEC, &[short_id]);
    seeds.push(single("newgen-short", message, overrun));
    let twice = [gen_note(5), gen_note(6)].concat();
    let want = ev(false, false, false, Some(6));
    seeds.push(single("newgen-twice", twice, want));
    seeds
}

// ---------------------------------------------------------------------
// nft_marker

fn marker_value(
    generation: u64,
    schema: u16,
    mode: Mode,
    failsafe: bool,
    digest: [u8; 32],
) -> Marker {
    Marker {
        generation,
        schema,
        mode,
        failsafe,
        digest,
    }
}

/// A seed. `want` is the marker that must be read and the text `encode` must
/// write for it, which is the marker alone, without what a later schema may
/// append.
fn marker_case(name: &str, text: Vec<u8>, want: Option<(Marker, String)>) -> Seed {
    nft_seed(name, text, NftExpected::Marker(want))
}

pub(crate) fn marker() -> Vec<Seed> {
    let h = to_hex(&digest0());
    let enforce = |generation: u64, schema: u16, encoded: String| {
        let marker = marker_value(generation, schema, Mode::Enforce, false, digest0());
        Some((marker, encoded))
    };
    let current = format!("surma1 g=42 s=1 m=e f=0 d={h}");
    let longest = format!("surma1 g=18446744073709551615 s=65535 m=e f=0 d={h}");
    let mut seeds = Vec::new();

    let want = enforce(42, 1, format!("surma1 g=42 s=1 m=e f=0 d={h}"));
    seeds.push(marker_case("current", current.into_bytes(), want));
    let text = format!("surma1 g=7 s=1 m=a f=1 d={}", "ff".repeat(32));
    let marker = marker_value(7, 1, Mode::Audit, true, [0xff; 32]);
    let encoded = format!("surma1 g=7 s=1 m=a f=1 d={}", "ff".repeat(32));
    let want = Some((marker, encoded));
    seeds.push(marker_case("audit-failsafe", text.into_bytes(), want));
    let text = format!("surma1 g=0 s=1 m=e f=0 d={h}");
    let want = enforce(0, 1, format!("surma1 g=0 s=1 m=e f=0 d={h}"));
    seeds.push(marker_case("generation-zero", text.into_bytes(), want));
    let encoded = format!("surma1 g=18446744073709551615 s=65535 m=e f=0 d={h}");
    let want = enforce(u64::MAX, 65535, encoded);
    seeds.push(marker_case("longest", longest.clone().into_bytes(), want));
    let text = format!("surma1 g=1 s=2 m=e f=0 d={h} x=1");
    let want = enforce(1, 2, format!("surma1 g=1 s=2 m=e f=0 d={h}"));
    seeds.push(marker_case(
        "later-schema-appended",
        text.into_bytes(),
        want,
    ));
    let text = format!("surma1 g=1 s=1 m=e f=0 d={h} x=1");
    seeds.push(marker_case("current-appended", text.into_bytes(), None));
    let text = format!("surma1 g=042 s=1 m=e f=0 d={h}");
    seeds.push(marker_case("leading-zero", text.into_bytes(), None));
    let text = format!("surma1 g=42 s=1 m=e f=0 d={}", h.to_uppercase());
    seeds.push(marker_case("uppercase-hex", text.into_bytes(), None));
    let text = format!("{longest} x");
    seeds.push(marker_case("too-long", text.into_bytes(), None));
    // A schema-2 marker with ` x` appended is readable (the printable twin);
    // with the byte 0x7f after it, only the printable rule makes it unreadable.
    let text = format!("surma1 g=42 s=2 m=e f=0 d={h} x");
    let want = enforce(42, 2, format!("surma1 g=42 s=2 m=e f=0 d={h}"));
    let mut bytes = text.into_bytes();
    seeds.push(marker_case("printable-twin", bytes.clone(), want));
    bytes.push(0x7f);
    seeds.push(marker_case("nonprintable", bytes, None));
    let text = format!("surma1 g=42 s=0 m=e f=0 d={h}");
    seeds.push(marker_case("schema-zero", text.into_bytes(), None));
    let text = format!("surma1 g=18446744073709551616 s=1 m=e f=0 d={h}");
    seeds.push(marker_case("generation-overflow", text.into_bytes(), None));
    let short: String = h.chars().take(62).collect();
    let text = format!("surma1 g=42 s=1 m=e f=0 d={short}");
    seeds.push(marker_case("short-digest", text.into_bytes(), None));
    let text = format!("surma1 g=1 s=2 m=e f=0 d={h}x");
    seeds.push(marker_case("appended-no-space", text.into_bytes(), None));
    seeds
}

// ---------------------------------------------------------------------
// nft_read

/// One item of the fake command socket's script.
#[derive(Clone)]
enum Script {
    /// A datagram whose messages get the last request's sequence number.
    Stamped(Vec<u8>),
    /// A datagram as it is.
    Raw(Vec<u8>),
    StampedTruncated(Vec<u8>),
    RecvErr(u16),
    SendErr(u16),
    /// A receive that times out.
    WouldBlock,
}

fn read_input(op: u8, script: &[Script]) -> Vec<u8> {
    let mut b = vec![op];
    for item in script {
        match item {
            Script::Stamped(d) => push_datagram(&mut b, 0, d),
            Script::Raw(d) => push_datagram(&mut b, 1, d),
            Script::StampedTruncated(d) => push_datagram(&mut b, 2, d),
            Script::RecvErr(e) => push_errno(&mut b, 4, *e),
            Script::SendErr(e) => push_errno(&mut b, 6, *e),
            Script::WouldBlock => b.push(5),
        }
    }
    b
}

fn read_case(name: &str, op: u8, script: Vec<Script>, want: Vec<CallExpected>) -> Seed {
    nft_seed(name, read_input(op, &script), NftExpected::Read(want))
}

fn done() -> Vec<u8> {
    done_with(0)
}

fn done_with(error: i32) -> Vec<u8> {
    nl::msg(nl::DONE, nl::MULTI, 0, &error.to_ne_bytes())
}

fn error_reply(error: i32) -> Vec<u8> {
    nl::error_msg(0, error, 0)
}

fn newtable(flags: u32) -> Vec<u8> {
    let attributes = [table_attr(nl::SURMA), nl::be32_attr(nl::TABLE_FLAGS, flags)];
    nl::nf_msg(nl::NEWTABLE, 0, nl::FAMILY_INET, &attributes)
}

fn bits(n: i32) -> u32 {
    u32::from_ne_bytes(n.to_ne_bytes())
}

/// A base chain's hook.
#[derive(Clone, Copy)]
struct HookSpec {
    number: u32,
    priority: i32,
    policy: Option<u32>,
}

fn hooked(number: u32, priority: i32, policy: Option<u32>) -> Option<HookSpec> {
    Some(HookSpec {
        number,
        priority,
        policy,
    })
}

fn chain_msg(family: u8, table: &str, name: &str, hook: Option<HookSpec>, flags: u16) -> Vec<u8> {
    let mut attributes = vec![
        table_attr(table.as_bytes()),
        nl::str_attr(nl::CHAIN_NAME, name.as_bytes()),
    ];
    if let Some(h) = hook {
        let hook_attributes = [
            nl::be32_attr(nl::HOOK_NUM, h.number),
            nl::be32_attr(nl::HOOK_PRIORITY, bits(h.priority)),
        ];
        attributes.push(nl::nested(nl::CHAIN_HOOK, &hook_attributes));
        if let Some(p) = h.policy {
            attributes.push(nl::be32_attr(nl::CHAIN_POLICY, p));
        }
    }
    nl::nf_msg(nl::NEWCHAIN, flags, family, &attributes)
}

/// A chain of `table inet surma` in a dump.
fn plain_chain(name: &str) -> Vec<u8> {
    chain_msg(nl::FAMILY_INET, "surma", name, None, nl::MULTI)
}

fn rule_msg(family: u8, table: &str, chain: &str, userdata: Option<Vec<u8>>) -> Vec<u8> {
    let mut attributes = vec![
        table_attr(table.as_bytes()),
        nl::str_attr(nl::RULE_CHAIN, chain.as_bytes()),
    ];
    if let Some(u) = userdata {
        attributes.push(nl::attr(nl::RULE_USERDATA, &u));
    }
    nl::nf_msg(nl::NEWRULE, nl::MULTI, family, &attributes)
}

fn surma_rule_in(chain: &str) -> Vec<u8> {
    rule_msg(nl::FAMILY_INET, "surma", chain, None)
}

/// The userdata of a comment, as `nft` writes it: `[0, n, text, 0]`.
fn comment_userdata(text: &[u8]) -> Vec<u8> {
    let mut v = vec![0, u8::try_from(text.len() + 1).unwrap_or(0)];
    v.extend_from_slice(text);
    v.push(0);
    v
}

fn set_msg(name: &[u8], flags: Option<u32>) -> Vec<u8> {
    let mut attributes = vec![table_attr(nl::SURMA), nl::str_attr(nl::SET_NAME, name)];
    if let Some(f) = flags {
        attributes.push(nl::be32_attr(nl::SET_FLAGS, f));
    }
    nl::nf_msg(nl::NEWSET, nl::MULTI, nl::FAMILY_INET, &attributes)
}

/// One element: a key, and the flags if given.
fn element(flags: Option<u32>) -> Vec<u8> {
    let key = nl::attr(nl::ELEM_KEY, &[10, 0, 0, 1]);
    let mut parts = vec![nl::nested(nl::ELEM_KEY, &[key])];
    if let Some(f) = flags {
        parts.push(nl::be32_attr(nl::ELEM_FLAGS, f));
    }
    nl::nested(nl::LIST_ELEM, &parts)
}

/// A NEWSETELEM of `set` with one element per entry.
fn elements_msg(set: &str, flags: &[Option<u32>]) -> Vec<u8> {
    let elements: Vec<Vec<u8>> = flags.iter().map(|f| element(*f)).collect();
    let attributes = [
        table_attr(nl::SURMA),
        nl::str_attr(nl::LIST_SET, set.as_bytes()),
        nl::nested(nl::LIST_ELEMENTS, &elements),
    ];
    nl::nf_msg(nl::NEWSETELEM, nl::MULTI, nl::FAMILY_INET, &attributes)
}

fn marker_text() -> Vec<u8> {
    format!("surma1 g=42 s=1 m=e f=0 d={}", to_hex(&digest0())).into_bytes()
}

fn gen_reply(id: u32) -> Vec<Script> {
    vec![Script::Stamped(gen_note(id))]
}

fn empty_dump() -> Vec<Script> {
    vec![Script::Stamped(done())]
}

/// GETGEN and GETTABLE answered: generation 42, the table present.
fn head() -> Vec<Script> {
    vec![Script::Stamped(gen_note(42)), Script::Stamped(newtable(0))]
}

fn t_chains(interrupted: bool) -> Vec<Script> {
    let flags = if interrupted {
        nl::MULTI | nl::DUMP_INTR
    } else {
        nl::MULTI
    };
    let inet = nl::FAMILY_INET;
    let input = chain_msg(inet, "surma", "input", hooked(1, 0, Some(0)), nl::MULTI);
    let output = chain_msg(inet, "surma", "output", hooked(3, 0, Some(1)), nl::MULTI);
    let fwd = chain_msg(inet, "surma", "fwd", hooked(2, -150, None), flags);
    let ip = nl::FAMILY_IPV4;
    let foreign = chain_msg(ip, "filter", "INPUT", hooked(1, 0, Some(1)), nl::MULTI);
    let other = chain_msg(inet, "other", "x", None, nl::MULTI);
    let first = [input, output].concat();
    let second = [plain_chain("surma_meta"), fwd, foreign, other].concat();
    vec![
        Script::Stamped(first),
        Script::Stamped(second),
        Script::Stamped(done()),
    ]
}

fn t_rules() -> Vec<Script> {
    let comment = comment_userdata(&marker_text());
    let meta = rule_msg(nl::FAMILY_INET, "surma", "surma_meta", Some(comment));
    let foreign = rule_msg(nl::FAMILY_IPV4, "filter", "INPUT", None);
    let first = [
        surma_rule_in("input"),
        surma_rule_in("input"),
        surma_rule_in("output"),
    ]
    .concat();
    let second = [meta, surma_rule_in("missing"), foreign].concat();
    vec![
        Script::Stamped(first),
        Script::Stamped(second),
        Script::Stamped(done()),
    ]
}

fn t_sets() -> Vec<Script> {
    let sets = [
        set_msg(b"allowed", Some(0x4)),
        set_msg(b"icmp_1", Some(0x2)),
        set_msg(b"__set0", Some(0x3)),
    ]
    .concat();
    let allowed = elements_msg("allowed", &[None, Some(1), None, Some(1)]);
    let icmp = elements_msg("icmp_1", &[None, None, None]);
    vec![
        Script::Stamped(sets),
        Script::Stamped(done()),
        Script::Stamped([allowed, done()].concat()),
        Script::Stamped([icmp, done()].concat()),
    ]
}

/// The script `T` of the seed `table`: a full read of a table.
fn t_script(interrupted: bool, last_generation: u32) -> Vec<Script> {
    [
        head(),
        t_chains(interrupted),
        t_rules(),
        t_sets(),
        gen_reply(last_generation),
    ]
    .concat()
}

fn chain_obs(name: &str, base: Option<BaseChain>, rules: u32) -> ObservedChain {
    ObservedChain {
        name: name.to_string(),
        base,
        rules,
    }
}

fn set_obs(name: &str, anonymous: bool, elements: u32) -> ObservedSet {
    ObservedSet {
        name: name.to_string(),
        anonymous,
        elements,
    }
}

fn table_obs(
    chains: Vec<ObservedChain>,
    sets: Vec<ObservedSet>,
    meta_comments: Vec<Vec<u8>>,
    inconsistent: bool,
) -> Observed {
    Observed {
        present: true,
        table_flags: 0,
        chains,
        sets,
        meta_comments,
        inconsistent,
    }
}

fn base(hook: Hook, priority: i32, policy: Policy) -> Option<BaseChain> {
    Some(BaseChain {
        hook,
        priority,
        policy,
    })
}

/// The table `T` describes.
fn t_observed(inconsistent: bool) -> Observed {
    let chains = vec![
        chain_obs("input", base(Hook::Input, 0, Policy::Drop), 2),
        chain_obs("output", base(Hook::Output, 0, Policy::Accept), 1),
        chain_obs("surma_meta", None, 1),
        chain_obs("fwd", base(Hook::Other(2), -150, Policy::Accept), 0),
    ];
    let sets = vec![
        set_obs("allowed", false, 2),
        set_obs("icmp_1", false, 3),
        set_obs("__set0", true, 0),
    ];
    table_obs(chains, sets, vec![marker_text()], inconsistent)
}

fn exact(o: Observed) -> Vec<CallExpected> {
    vec![CallExpected::Table(TableExpected::Exact(o))]
}

fn fails(errno: Option<u16>) -> Vec<CallExpected> {
    vec![CallExpected::Table(TableExpected::Err(errno))]
}

fn absent_script() -> Vec<Script> {
    vec![
        Script::Stamped(gen_note(5)),
        Script::Stamped(error_reply(-2)),
        Script::Stamped(gen_note(5)),
    ]
}

/// One dump of `n` counted chains of `table ip filter` on hook 1.
fn foreign_dump(n: usize, interrupted: bool) -> Vec<Script> {
    let flags = if interrupted {
        nl::MULTI | nl::DUMP_INTR
    } else {
        nl::MULTI
    };
    let chains: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            let name = format!("c{i}");
            chain_msg(nl::FAMILY_IPV4, "filter", &name, hooked(1, 0, None), flags)
        })
        .collect();
    vec![Script::Stamped(chains.concat()), Script::Stamped(done())]
}

/// A chain of `table` whose hook has a number and no priority.
fn chain_without_priority(family: u8, table: &str) -> Vec<u8> {
    let hook = nl::nested(nl::CHAIN_HOOK, &[nl::be32_attr(nl::HOOK_NUM, 1)]);
    let attributes = [
        table_attr(table.as_bytes()),
        nl::str_attr(nl::CHAIN_NAME, b"c"),
        hook,
    ];
    nl::nf_msg(nl::NEWCHAIN, nl::MULTI, family, &attributes)
}

/// A chain of `table inet surma` whose hook is malformed (an attribute of
/// length 3) and comes before the table name.
fn chain_with_bad_hook_first() -> Vec<u8> {
    let short_attribute = [3u16.to_ne_bytes(), 1u16.to_ne_bytes()].concat();
    let attributes = [
        nl::str_attr(nl::CHAIN_NAME, b"c"),
        nl::nested(nl::CHAIN_HOOK, &[short_attribute]),
        table_attr(nl::SURMA),
    ];
    nl::nf_msg(nl::NEWCHAIN, nl::MULTI, nl::FAMILY_INET, &attributes)
}

/// A chain of another table or family, in a foreign dump.
fn foreign_chain_of(family: u8, table: &str, hook: Option<HookSpec>) -> Vec<u8> {
    chain_msg(family, table, "c", hook, nl::MULTI)
}

/// A chain dump of the chains `names`, three datagrams and the end.
fn chain_dump(names: &[String]) -> Vec<Script> {
    let mut dump: Vec<Script> = names
        .chunks(22)
        .map(|names| {
            let messages: Vec<Vec<u8>> = names.iter().map(|n| plain_chain(n)).collect();
            Script::Stamped(messages.concat())
        })
        .collect();
    dump.push(Script::Stamped(done()));
    dump
}

/// A set dump of anonymous constant sets named `names`.
fn set_dump(names: &[String]) -> Vec<Script> {
    let mut dump: Vec<Script> = names
        .chunks(25)
        .map(|names| {
            let messages: Vec<Vec<u8>> = names
                .iter()
                .map(|n| set_msg(n.as_bytes(), Some(0x3)))
                .collect();
            Script::Stamped(messages.concat())
        })
        .collect();
    dump.push(Script::Stamped(done()));
    dump
}

/// `surma_meta` as the only chain, then the rule dump `rules` and no sets.
fn meta_script(rules: Vec<Vec<u8>>) -> Vec<Script> {
    [
        head(),
        vec![Script::Stamped(plain_chain("surma_meta"))],
        empty_dump(),
        vec![Script::Stamped(rules.concat())],
        empty_dump(),
        empty_dump(),
        gen_reply(42),
    ]
    .concat()
}

fn meta_rule(userdata: Option<Vec<u8>>) -> Vec<u8> {
    rule_msg(nl::FAMILY_INET, "surma", "surma_meta", userdata)
}

pub(crate) fn read() -> Vec<Seed> {
    let mut seeds = Vec::new();

    let want = exact(t_observed(false));
    seeds.push(read_case("table", 0, t_script(false, 42), want));
    let want = exact(Observed::new());
    seeds.push(read_case("absent", 0, absent_script(), want));
    let want = exact(t_observed(true));
    seeds.push(read_case("interrupted", 0, t_script(true, 42), want));
    let want = exact(t_observed(true));
    seeds.push(read_case(
        "generation-changed",
        0,
        t_script(false, 43),
        want,
    ));

    // A set dump that fails with ENOENT, the generation changed or not.
    let set_enoent = |last: u32| {
        [
            head(),
            empty_dump(),
            empty_dump(),
            vec![Script::Stamped(error_reply(-2))],
            gen_reply(last),
        ]
        .concat()
    };
    let want = vec![CallExpected::Table(TableExpected::Inconsistent)];
    seeds.push(read_case("set-enoent-changed", 0, set_enoent(43), want));
    let want = fails(Some(2));
    seeds.push(read_case("set-enoent-same", 0, set_enoent(42), want));

    // A set whose name is not UTF-8: recorded as U+FFFD, and no elements.
    let unreadable = [set_msg(&[0xff], None), done()].concat();
    let script = [
        head(),
        empty_dump(),
        empty_dump(),
        vec![Script::Stamped(unreadable)],
        gen_reply(42),
    ]
    .concat();
    let sets = vec![set_obs("\u{FFFD}", false, 0)];
    let want = exact(table_obs(Vec::new(), sets, Vec::new(), false));
    seeds.push(read_case("unreadable-set-name", 0, script, want));

    let raw = vec![Script::Raw(plain_chain("input"))];
    let script = [head(), raw, gen_reply(42)].concat();
    seeds.push(read_case("seq-mismatch", 0, script, fails(None)));
    // The receive of the chain dump's first reply times out (`WouldBlock`).
    // The last GETGEN is answered, so only that request can fail the read.
    let script = [head(), vec![Script::WouldBlock], gen_reply(42)].concat();
    seeds.push(read_case("timeout", 0, script, fails(None)));
    let want = vec![CallExpected::Generation(Ok(0x0102_0304))];
    seeds.push(read_case("generation-op", 1, gen_reply(0x0102_0304), want));
    let script = vec![Script::Stamped(error_reply(-1))];
    let want = vec![CallExpected::Generation(Err(Some(1)))];
    seeds.push(read_case("generation-error", 1, script, want));

    // An error reply to either GETGEN of a read is `Err` with its errno,
    // whatever happened between the two (spec §25, ADR 0002).
    let script = vec![Script::Stamped(error_reply(-13))];
    let want = fails(Some(13));
    seeds.push(read_case("first-generation-error", 0, script, want));
    let mut script = t_script(false, 42);
    script.pop();
    script.push(Script::Stamped(error_reply(-11)));
    let want = fails(Some(11));
    seeds.push(read_case("last-generation-error", 0, script, want));

    // foreign_base_chains.
    let inet = nl::FAMILY_INET;
    let dump = [
        foreign_chain_of(nl::FAMILY_IPV4, "filter", hooked(1, 0, None)),
        foreign_chain_of(nl::FAMILY_IPV6, "filter", hooked(3, 0, None)),
        foreign_chain_of(inet, "fw", hooked(1, 0, None)),
        foreign_chain_of(inet, "surma", hooked(1, 0, None)),
        foreign_chain_of(nl::FAMILY_ARP, "filter", hooked(1, 0, None)),
        foreign_chain_of(nl::FAMILY_IPV4, "filter", hooked(2, 0, None)),
        foreign_chain_of(nl::FAMILY_IPV4, "filter", None),
        foreign_chain_of(nl::FAMILY_NETDEV, "filter", hooked(1, 0, None)),
    ]
    .concat();
    let script = vec![Script::Stamped(dump), Script::Stamped(done())];
    let want = vec![CallExpected::Foreign(Ok(3))];
    seeds.push(read_case("foreign", 2, script, want));
    let script = [foreign_dump(1, true), foreign_dump(2, false)].concat();
    let want = vec![CallExpected::Foreign(Ok(2))];
    seeds.push(read_case("foreign-interrupted", 2, script, want));
    let script = [
        foreign_dump(3, true),
        foreign_dump(2, true),
        foreign_dump(1, true),
    ]
    .concat();
    let want = vec![CallExpected::Foreign(Ok(1))];
    seeds.push(read_case("foreign-three-interrupted", 2, script, want));

    // An error reply to a dump is `Err` with its errno.
    let script = vec![Script::Stamped(error_reply(-22))];
    let want = vec![CallExpected::Foreign(Err(Some(22)))];
    seeds.push(read_case("foreign-error-reply", 2, script, want));
    let script = vec![Script::Stamped(done_with(-5))];
    let want = vec![CallExpected::Foreign(Err(Some(5)))];
    seeds.push(read_case("foreign-done-error", 2, script, want));
    // A defect in any chain fails the count, whatever its family or table:
    // a hook without a priority in an `arp` chain, and a malformed hook that
    // comes before the table name `surma`.
    let dump = chain_without_priority(nl::FAMILY_ARP, "filter");
    let script = vec![Script::Stamped(dump), Script::Stamped(done())];
    let want = vec![CallExpected::Foreign(Err(None))];
    seeds.push(read_case("foreign-arp-no-priority", 2, script, want));
    let dump = chain_with_bad_hook_first();
    let script = vec![Script::Stamped(dump), Script::Stamped(done())];
    let want = vec![CallExpected::Foreign(Err(None))];
    seeds.push(read_case("foreign-surma-bad-hook", 2, script, want));

    let script = [absent_script(), t_script(false, 42)].concat();
    let want = vec![
        CallExpected::Table(TableExpected::Exact(Observed::new())),
        CallExpected::Table(TableExpected::Exact(t_observed(false))),
    ];
    seeds.push(read_case("twice", 3, script, want));
    // The other way round: a read of an absent table clears what the read
    // before it recorded.
    let script = [t_script(false, 42), absent_script()].concat();
    let want = vec![
        CallExpected::Table(TableExpected::Exact(t_observed(false))),
        CallExpected::Table(TableExpected::Exact(Observed::new())),
    ];
    seeds.push(read_case("twice-full-first", 3, script, want));

    // The caps.
    let names: Vec<String> = (0..66).map(|i| format!("c{i:02}")).collect();
    let script = [
        head(),
        chain_dump(&names),
        empty_dump(),
        empty_dump(),
        gen_reply(42),
    ]
    .concat();
    let chains = names
        .iter()
        .take(64)
        .map(|n| chain_obs(n, None, 0))
        .collect();
    let want = exact(table_obs(chains, Vec::new(), Vec::new(), false));
    seeds.push(read_case("chain-cap", 0, script, want));
    let names: Vec<String> = (0..75).map(|i| format!("s{i:02}")).collect();
    let script = [
        head(),
        empty_dump(),
        empty_dump(),
        set_dump(&names),
        gen_reply(42),
    ]
    .concat();
    let sets = names.iter().take(74).map(|n| set_obs(n, true, 0)).collect();
    let want = exact(table_obs(Vec::new(), sets, Vec::new(), false));
    seeds.push(read_case("set-cap", 0, script, want));

    // Comments, all in `surma_meta`.
    let rules: Vec<Vec<u8>> = (0..5)
        .map(|i| meta_rule(Some(comment_userdata(format!("m{i}").as_bytes()))))
        .collect();
    let comments = (0..4).map(|i| format!("m{i}").into_bytes()).collect();
    let chains = vec![chain_obs("surma_meta", None, 5)];
    let want = exact(table_obs(chains, Vec::new(), comments, false));
    seeds.push(read_case("meta-comment-cap", 0, meta_script(rules), want));
    let mut off_by_one = comment_userdata(b"hello");
    if let Some(n) = off_by_one.get_mut(1) {
        *n = 5;
    }
    let no_nul = vec![0, 5, b'h', b'e', b'l', b'l', b'o'];
    let rules = vec![
        meta_rule(Some(comment_userdata(b"hello"))),
        meta_rule(Some(off_by_one)),
        meta_rule(Some(no_nul)),
        meta_rule(None),
    ];
    let comments = vec![b"hello".to_vec(), Vec::new(), Vec::new(), Vec::new()];
    let chains = vec![chain_obs("surma_meta", None, 4)];
    let want = exact(table_obs(chains, Vec::new(), comments, false));
    seeds.push(read_case("comment-forms", 0, meta_script(rules), want));

    // Failures. The next two failed on the crate before its fix (ADR 0003,
    // assumption 42): a failed read while the generation changed is an error,
    // and a receive error of ENOENT is not an absent table.
    let script = [
        head(),
        t_chains(false),
        vec![Script::Raw(surma_rule_in("input"))],
        gen_reply(43),
    ]
    .concat();
    let want = fails(None);
    seeds.push(read_case("failure-generation-changed", 0, script, want));
    let script = [gen_reply(42), vec![Script::RecvErr(2)], gen_reply(42)].concat();
    seeds.push(read_case("recv-enoent-table", 0, script, fails(None)));

    let ack_reply = vec![Script::Stamped(error_reply(0))];
    let script = [head(), ack_reply, gen_reply(42)].concat();
    seeds.push(read_case("ack-in-dump", 0, script, fails(None)));
    let truncated = vec![Script::StampedTruncated(plain_chain("input"))];
    let script = [head(), truncated, gen_reply(42)].concat();
    seeds.push(read_case("truncated", 0, script, fails(None)));
    let script = [head(), vec![Script::SendErr(1)], gen_reply(42)].concat();
    seeds.push(read_case("send-error", 0, script, fails(None)));
    let script = [
        head(),
        empty_dump(),
        vec![Script::Stamped(done_with(-16))],
        gen_reply(42),
    ]
    .concat();
    seeds.push(read_case("dump-error-reply", 0, script, fails(Some(16))));
    seeds
}
