//! `NetlinkKernel` over a fake `Socket`: how a batch is sent and its replies
//! read, the probe, and the event socket (spec §25 "The batch", "Outcome of a
//! batch", "Kernel features"; §42 "Changes by other tools"; ADR 0002 sections
//! 5 and 7).

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use common::*;
use surma_ipc::ruleset::{DEFAULT_LIMITS, Limits};
use surma_nft::{
    ApplyFailure, BaseChain, Batch, EventSocket, Events, Hook, Kernel, NetlinkKernel, Observed,
    ObservedChain, ObservedSet, Plan, Policy, QueryError, Recv, Socket,
};

#[derive(Clone)]
enum In {
    Data(Vec<u8>),
    Truncated(Vec<u8>),
    Fail(u16),
}

/// What the kernel interface did to the sockets, in order: leave and join on
/// the event socket, send and receive on the command socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Leave,
    Join,
    Send,
    Recv,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Side {
    #[default]
    Command,
    Events,
}

#[derive(Default)]
struct Wire {
    sent: Vec<Vec<u8>>,
    inbox: VecDeque<In>,
    waits: Vec<bool>,
    send_error: Option<u16>,
    /// Fails the send of one kind of request: its `NFT_MSG_*` number and an
    /// errno. The datagram is recorded in `sent`, nothing is served.
    refuse: Option<(u16, u16)>,
    /// Builds the replies to a batch from the seq of its last NEWRULE.
    reply: Option<fn(u32) -> Vec<In>>,
    /// Builds the replies to any datagram (the read requests).
    serve: Option<Serve>,
    /// The log both sockets write to.
    log: Rc<RefCell<Vec<Op>>>,
    side: Side,
    leave_error: Option<u16>,
    join_error: Option<u16>,
}

impl Wire {
    /// Sends and receives are logged for the command socket only.
    fn record_io(&self, op: Op) {
        if self.side == Side::Command {
            self.log.borrow_mut().push(op);
        }
    }
}

type Serve = Box<dyn FnMut(&[u8]) -> Vec<In>>;

struct Sock(Rc<RefCell<Wire>>);

impl EventSocket for Sock {
    fn leave(&mut self) -> Result<(), u16> {
        let w = self.0.borrow();
        w.log.borrow_mut().push(Op::Leave);
        match w.leave_error {
            Some(errno) => Err(errno),
            None => Ok(()),
        }
    }

    fn join(&mut self) -> Result<(), u16> {
        let w = self.0.borrow();
        w.log.borrow_mut().push(Op::Join);
        match w.join_error {
            Some(errno) => Err(errno),
            None => Ok(()),
        }
    }
}

impl Socket for Sock {
    fn send(&mut self, datagram: &[u8]) -> Result<(), u16> {
        let mut w = self.0.borrow_mut();
        w.record_io(Op::Send);
        w.sent.push(datagram.to_vec());
        if let Some(errno) = w.send_error {
            return Err(errno);
        }
        let refused = w.refuse.filter(|(msg, _)| request(datagram).msg == *msg);
        if let Some((_, errno)) = refused {
            return Err(errno);
        }
        if let Some(reply) = w.reply {
            let replies = reply(last_rule_seq(datagram));
            w.inbox.extend(replies);
        }
        if let Some(mut serve) = w.serve.take() {
            let replies = serve(datagram);
            w.inbox.extend(replies);
            w.serve = Some(serve);
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8], wait: bool) -> Result<Recv, u16> {
        let mut w = self.0.borrow_mut();
        w.record_io(Op::Recv);
        w.waits.push(wait);
        let (data, truncated) = match w.inbox.pop_front() {
            None => return Ok(Recv::WouldBlock),
            Some(In::Fail(errno)) => return Err(errno),
            Some(In::Data(d)) => (d, false),
            Some(In::Truncated(d)) => (d, true),
        };
        buf[..data.len()].copy_from_slice(&data);
        Ok(Recv::Data {
            len: data.len(),
            truncated,
        })
    }
}

struct Rig {
    kernel: NetlinkKernel<Sock, Sock>,
    command: Rc<RefCell<Wire>>,
    events: Rc<RefCell<Wire>>,
    log: Rc<RefCell<Vec<Op>>>,
}

fn rig_with(limits: Limits) -> Rig {
    let log = Rc::new(RefCell::new(Vec::new()));
    let command = Rc::new(RefCell::new(Wire {
        log: Rc::clone(&log),
        ..Wire::default()
    }));
    let events = Rc::new(RefCell::new(Wire {
        log: Rc::clone(&log),
        side: Side::Events,
        ..Wire::default()
    }));
    let kernel = NetlinkKernel::new(
        Sock(Rc::clone(&command)),
        Sock(Rc::clone(&events)),
        limits,
        &host(),
    );
    Rig {
        kernel,
        command,
        events,
        log,
    }
}

fn ops(r: &Rig) -> Vec<Op> {
    r.log.borrow().clone()
}

fn times(r: &Rig, op: Op) -> usize {
    r.log.borrow().iter().filter(|o| **o == op).count()
}

fn rig() -> Rig {
    rig_with(DEFAULT_LIMITS)
}

fn plan_of(rs: &Rs) -> Plan {
    let h = host();
    let mut plan = Plan::new(DEFAULT_LIMITS, &h);
    plan.build_ruleset(&h, &rs.view());
    plan
}

fn run(rig: &mut Rig, probe: bool) -> Result<(), ApplyFailure> {
    let rs = Rs::vector("reference");
    let plan = plan_of(&rs);
    let batch = Batch {
        plan: &plan,
        sets: &rs.sets,
        elements: &rs.elements,
    };
    if probe {
        rig.kernel.probe(&batch)
    } else {
        rig.kernel.apply(&batch)
    }
}

fn apply_with(reply: fn(u32) -> Vec<In>) -> Result<(), ApplyFailure> {
    let mut r = rig();
    r.command.borrow_mut().reply = Some(reply);
    run(&mut r, false)
}

fn ack(seq: u32) -> In {
    In::Data(kernel_ack(seq))
}

fn nak(seq: u32, errno: i32) -> In {
    In::Data(kernel_nak(errno, seq))
}

const AMBIGUOUS: Result<(), ApplyFailure> = Err(ApplyFailure::Ambiguous);

fn refused(errno: u16) -> Result<(), ApplyFailure> {
    Err(ApplyFailure::Refused { errno })
}

#[test]
fn apply_sends_one_complete_batch_and_reads_without_blocking() {
    let mut r = rig();
    r.command.borrow_mut().reply = Some(|seq| vec![ack(seq)]);
    assert_eq!(run(&mut r, false), Ok(()));

    let w = r.command.borrow();
    assert_eq!(w.sent.len(), 1, "one sendmsg");
    let list = messages(&w.sent[0]);
    assert_eq!(list[0].ty, BATCH_BEGIN);
    assert_eq!(list[list.len() - 1].ty, BATCH_END);
    assert!(!w.waits.is_empty());
    assert!(w.waits.iter().all(|wait| !wait), "{:?}", w.waits);
    assert!(r.events.borrow().sent.is_empty());
}

/// The probe omits BATCH_END, so the kernel validates and aborts: nothing may
/// change.
#[test]
fn the_probe_is_never_committed() {
    let mut r = rig();
    r.command.borrow_mut().reply = Some(|seq| vec![ack(seq)]);
    assert_eq!(run(&mut r, true), Ok(()));

    let w = r.command.borrow();
    assert_eq!(w.sent.len(), 1, "one sendmsg");
    let list = messages(&w.sent[0]);
    assert_eq!(list[0].ty, BATCH_BEGIN);
    assert!(list.iter().all(|m| m.ty != BATCH_END));
    let rules = list.iter().filter(|m| m.ty == nft_type(NEWRULE)).count();
    assert_eq!(rules, plan_of(&Rs::vector("reference")).rules().len());
}

#[test]
fn a_refused_probe_reports_the_errno() {
    let mut r = rig();
    r.command.borrow_mut().reply = Some(|seq| vec![nak(seq, 95), ack(seq)]);
    assert_eq!(run(&mut r, true), refused(95));
}

#[test]
fn a_failed_send_is_a_refusal() {
    let mut r = rig();
    r.command.borrow_mut().send_error = Some(1);
    assert_eq!(run(&mut r, false), refused(1));
}

#[test]
fn every_reply_is_read_before_deciding() {
    assert_eq!(apply_with(|s| vec![ack(s), nak(s, 17)]), refused(17));
    assert_eq!(apply_with(|s| vec![ack(s), ack(s)]), AMBIGUOUS);
    assert_eq!(apply_with(|s| vec![nak(s, 2), ack(s)]), refused(2));
}

#[test]
fn a_lost_truncated_or_missing_reply_is_ambiguous() {
    assert_eq!(apply_with(|_| Vec::new()), AMBIGUOUS, "no ack");
    assert_eq!(apply_with(|_| vec![In::Fail(105)]), AMBIGUOUS, "ENOBUFS");
    assert_eq!(
        apply_with(|s| vec![ack(s), In::Fail(105)]),
        AMBIGUOUS,
        "ENOBUFS after the ack"
    );
    assert_eq!(
        apply_with(|s| vec![In::Truncated(kernel_ack(s))]),
        AMBIGUOUS,
        "truncated"
    );
}

/// ADR 0002 section 5: a batch above the bound of the limits is never sent.
#[test]
fn a_batch_above_the_bound_is_refused_unsent() {
    let mut r = rig_with(Limits {
        max_sets: 1,
        max_set_elements: 1,
        max_rules: 1,
        max_icmp_types: 4096,
    });
    let rs = Rs::from_bytes(&heavy_ruleset(2, 1, 1000));
    let plan = plan_of(&rs);
    let batch = Batch {
        plan: &plan,
        sets: &rs.sets,
        elements: &rs.elements,
    };
    // EMSGSIZE.
    assert_eq!(r.kernel.apply(&batch), refused(90));
    assert!(r.command.borrow().sent.is_empty());
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

fn drain(inbox: Vec<In>) -> (Events, Rig) {
    let mut r = rig();
    r.events.borrow_mut().inbox = inbox.into();
    let events = r.kernel.drain_events().unwrap();
    (events, r)
}

#[test]
fn draining_reads_every_queued_datagram_without_blocking() {
    let rule = nft_msg(NEWRULE, INET, &[str_attr(1, "surma")]);
    let chain = nft_msg(NEWCHAIN, IP, &[str_attr(1, "filter")]);
    let (events, r) = drain(vec![In::Data(rule), In::Data(chain)]);
    assert_eq!(
        events,
        Events {
            surma_touched: true,
            foreign_chains_touched: true,
            overrun: false,
            generation: None,
        }
    );
    let w = r.events.borrow();
    assert!(w.inbox.is_empty());
    assert!(w.waits.iter().all(|wait| !wait));
    assert!(r.command.borrow().sent.is_empty());
}

#[test]
fn nothing_queued_is_no_event() {
    let (events, _) = drain(Vec::new());
    assert_eq!(
        events,
        Events {
            surma_touched: false,
            foreign_chains_touched: false,
            overrun: false,
            generation: None,
        }
    );
}

/// Spec §42: ENOBUFS means events were lost, which leads to a read, not to a
/// failure.
#[test]
fn an_overflowed_event_socket_is_an_overrun() {
    let (events, _) = drain(vec![In::Fail(105)]);
    assert!(events.overrun);
}

// ---------------------------------------------------------------------------
// Not listening during a batch (spec §25 The batch, §27; ADR 0002 U1)
// ---------------------------------------------------------------------------

/// Everything between the first and the last operation must be a receive on the
/// command socket (a failed send may have none).
fn assert_leave_send_receives_join(r: &Rig) {
    let log = ops(r);
    assert!(log.len() >= 3, "{log:?}");
    assert_eq!(log[0], Op::Leave, "{log:?}");
    assert_eq!(log[1], Op::Send, "{log:?}");
    assert_eq!(log[log.len() - 1], Op::Join, "{log:?}");
    assert!(
        log[2..log.len() - 1].iter().all(|o| *o == Op::Recv),
        "{log:?}"
    );
    assert_eq!(times(r, Op::Leave), 1);
    assert_eq!(times(r, Op::Send), 1);
    assert_eq!(times(r, Op::Join), 1);
}

#[test]
fn an_accepted_batch_leaves_sends_reads_the_replies_and_joins() {
    let mut r = rig();
    r.command.borrow_mut().reply = Some(|seq| vec![ack(seq)]);
    assert_eq!(run(&mut r, false), Ok(()));
    assert_leave_send_receives_join(&r);
    assert!(
        times(&r, Op::Recv) >= 1,
        "the reply is read before the join: {:?}",
        ops(&r)
    );
}

/// Spec §25 The batch, step 1: nothing below happens for a batch that cannot be
/// encoded.
#[test]
fn a_batch_that_cannot_be_encoded_touches_neither_socket() {
    let mut r = rig_with(Limits {
        max_sets: 1,
        max_set_elements: 1,
        max_rules: 1,
        max_icmp_types: 4096,
    });
    r.events.borrow_mut().join_error = Some(77);
    r.events.borrow_mut().leave_error = Some(13);
    let rs = Rs::from_bytes(&heavy_ruleset(2, 1, 1000));
    let plan = plan_of(&rs);
    let batch = Batch {
        plan: &plan,
        sets: &rs.sets,
        elements: &rs.elements,
    };
    // A queued event, so that a receive on the event socket leaves a trace.
    let rule = nft_msg(NEWRULE, INET, &[str_attr(1, "surma")]);
    r.events.borrow_mut().inbox = vec![In::Data(rule)].into();
    let (sent, waits) = {
        let w = r.events.borrow();
        (w.sent.len(), w.waits.len())
    };
    // EMSGSIZE.
    assert_eq!(r.kernel.apply(&batch), refused(90));
    assert_eq!(ops(&r), Vec::<Op>::new());
    assert!(r.command.borrow().sent.is_empty());
    assert!(r.command.borrow().waits.is_empty());
    let w = r.events.borrow();
    assert_eq!(w.sent.len(), sent, "nothing sent on the event socket");
    assert_eq!(w.waits.len(), waits, "nothing received on the event socket");
    assert_eq!(w.inbox.len(), 1, "the queued event was not read");
}

/// Spec §25 The batch, step 2: a failed leave sends nothing, joins once and
/// refuses with the errno of the leave; a failed join then wins.
#[test]
fn a_failed_leave_refuses_the_batch_unsent_and_joins() {
    for (join_error, want) in [
        (None, refused(13)),
        (Some(77), Err(ApplyFailure::EventsLost { errno: 77 })),
    ] {
        let mut r = rig();
        r.command.borrow_mut().reply = Some(|seq| vec![ack(seq)]);
        r.events.borrow_mut().leave_error = Some(13);
        r.events.borrow_mut().join_error = join_error;
        assert_eq!(run(&mut r, false), want, "{join_error:?}");
        assert_eq!(ops(&r), [Op::Leave, Op::Join], "{join_error:?}");
        assert!(r.command.borrow().sent.is_empty(), "{join_error:?}");
    }
}

/// Spec §25 The batch, step 4: the socket joins again whatever the outcome of
/// the send.
#[test]
fn a_failed_send_is_followed_by_the_join() {
    let mut r = rig();
    r.command.borrow_mut().send_error = Some(1);
    assert_eq!(run(&mut r, false), refused(1));
    assert_leave_send_receives_join(&r);

    let mut r = rig();
    r.command.borrow_mut().send_error = Some(1);
    r.events.borrow_mut().join_error = Some(77);
    assert_eq!(
        run(&mut r, false),
        Err(ApplyFailure::EventsLost { errno: 77 })
    );
    assert_leave_send_receives_join(&r);
}

/// Spec §25 The batch: if the join fails, the helper can no longer see changes,
/// whatever the outcome of the batch; and the join is not retried.
#[test]
fn a_failed_join_is_events_lost_whatever_the_outcome() {
    type Replies = fn(u32) -> Vec<In>;
    let outcomes: [Replies; 3] = [|s| vec![ack(s)], |s| vec![nak(s, 17)], |_| Vec::new()];
    let names = ["accepted", "refused", "ambiguous"];
    for (i, reply) in outcomes.into_iter().enumerate() {
        let what = names[i];
        let mut r = rig();
        r.command.borrow_mut().reply = Some(reply);
        r.events.borrow_mut().join_error = Some(77);
        assert_eq!(
            run(&mut r, false),
            Err(ApplyFailure::EventsLost { errno: 77 }),
            "{what}"
        );
        assert_leave_send_receives_join(&r);
    }
}

/// Spec §25 The batch: the startup probe never commits and raises no event, so
/// it, and every read, leave the group alone (ADR 0002 U1).
#[test]
fn only_a_batch_that_can_commit_leaves_and_joins() {
    let none = |r: &Rig, what: &str| {
        assert_eq!(times(r, Op::Leave), 0, "{what}");
        assert_eq!(times(r, Op::Join), 0, "{what}");
    };

    let r = rig();
    none(&r, "new");

    let mut r = rig();
    r.command.borrow_mut().reply = Some(|seq| vec![ack(seq)]);
    assert_eq!(run(&mut r, true), Ok(()));
    assert_eq!(times(&r, Op::Send), 1);
    none(&r, "probe");

    let (_, r) = read(surma_model());
    assert!(times(&r, Op::Send) > 0);
    none(&r, "read_table");

    let mut r = rig();
    serve(&mut r, model(), honest);
    assert_eq!(r.kernel.generation(), Ok(7));
    assert_eq!(times(&r, Op::Send), 1);
    none(&r, "generation");

    let mut r = rig();
    serve(&mut r, model(), honest);
    assert_eq!(r.kernel.foreign_base_chains(), Ok(0));
    assert_eq!(times(&r, Op::Send), 1);
    none(&r, "foreign_base_chains");

    let rule = nft_msg(NEWRULE, INET, &[str_attr(1, "surma")]);
    let (_, r) = drain(vec![In::Data(rule)]);
    none(&r, "drain_events");
}

/// Spec §27: the socket keeps the events already queued, and apply neither reads
/// nor drops them; the next drain delivers them.
#[test]
fn events_queued_before_a_batch_are_delivered_after_it() {
    let mut r = rig();
    let rule = nft_msg(NEWRULE, INET, &[str_attr(1, "surma")]);
    r.events.borrow_mut().inbox = vec![In::Data(rule)].into();
    r.command.borrow_mut().reply = Some(|seq| vec![ack(seq)]);
    assert_eq!(run(&mut r, false), Ok(()));
    assert_eq!(r.events.borrow().inbox.len(), 1, "not read, not dropped");

    let events = r.kernel.drain_events().unwrap();
    assert!(events.surma_touched);
    assert!(r.events.borrow().inbox.is_empty());
}

// ---------------------------------------------------------------------------
// A kernel that answers read requests (ADR 0002 "Read requests")
// ---------------------------------------------------------------------------

const GETTABLE: u16 = 1;
const GETCHAIN: u16 = 4;
const GETRULE: u16 = 7;
const GETSET: u16 = 10;
const GETSETELEM: u16 = 13;
const GETGEN: u16 = 16;
const NLMSG_DONE: u16 = 3;
const NLM_F_MULTI: u16 = 0x2;
const NLM_F_DUMP_INTR: u8 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const UNSPEC: u8 = 0;
const SET_ANONYMOUS_CONSTANT: u32 = 0x3;
const SET_INTERVAL: u32 = 0x4;

/// A request as sent: `msg` is the `NFT_MSG_*` number.
#[derive(Clone, Debug)]
struct Req {
    msg: u16,
    flags: u16,
    seq: u32,
    pid: u32,
    family: u8,
    version_and_res_id: [u8; 3],
    attrs: Vec<(u16, Vec<u8>)>,
    raw: Vec<u8>,
}

fn request(datagram: &[u8]) -> Req {
    let list = messages(datagram);
    assert_eq!(list.len(), 1, "one request per datagram");
    let m = &list[0];
    assert_eq!(m.ty >> 8, 10, "an nf_tables request");
    Req {
        msg: m.ty & 0xff,
        flags: m.flags,
        seq: m.seq,
        pid: m.pid,
        family: m.body[0],
        version_and_res_id: [m.body[1], m.body[2], m.body[3]],
        attrs: attrs(&m.body[4..])
            .into_iter()
            .map(|(t, v)| (t, v.to_vec()))
            .collect(),
        raw: datagram.to_vec(),
    }
}

fn requests(r: &Rig) -> Vec<Req> {
    r.command.borrow().sent.iter().map(|d| request(d)).collect()
}

/// An object the kernel reports: its family and attributes.
#[derive(Clone)]
struct Obj {
    family: u8,
    attrs: Vec<Vec<u8>>,
}

#[derive(Clone, Default)]
struct Model {
    /// The answers to GETGEN in turn; the last one repeats.
    generations: Vec<u32>,
    /// `None`: there is no `inet surma`.
    table_flags: Option<u32>,
    /// The reply to the `inet` chain dump.
    chains: Vec<Obj>,
    rules: Vec<Obj>,
    sets: Vec<Obj>,
    /// The NEWSETELEM messages of each set, by the set's name without its NUL.
    elements: Vec<(Vec<u8>, Vec<Obj>)>,
    /// The reply to the chain dump of every family.
    all_chains: Vec<Obj>,
}

fn model() -> Model {
    Model {
        generations: vec![7],
        table_flags: Some(0),
        ..Model::default()
    }
}

fn nul(name: &[u8]) -> Vec<u8> {
    [name, b"\0"].concat()
}

/// `base` is (hook number, priority, policy). The kernel does not set
/// `NLA_F_NESTED` in what it dumps.
fn chain_obj(family: u8, table: &str, name: &[u8], base: Option<(u32, i32, u32)>) -> Obj {
    let mut list = vec![str_attr(1, table), attr(3, &nul(name))];
    if let Some((hook, priority, policy)) = base {
        let nest = [
            attr(1, &hook.to_be_bytes()),
            attr(2, &priority.to_be_bytes()),
        ]
        .concat();
        list.push(attr(4, &nest));
        list.push(attr(5, &policy.to_be_bytes()));
        list.push(str_attr(7, "filter"));
    }
    Obj {
        family,
        attrs: list,
    }
}

/// The one-TLV userdata of spec §25.
fn comment(text: &str) -> Vec<u8> {
    let mut v = vec![0, u8::try_from(text.len() + 1).unwrap()];
    v.extend_from_slice(text.as_bytes());
    v.push(0);
    v
}

fn rule_obj(family: u8, table: &str, chain: &str, userdata: Option<Vec<u8>>) -> Obj {
    let mut list = vec![str_attr(1, table), str_attr(2, chain)];
    if let Some(u) = userdata {
        list.push(attr(7, &u));
    }
    Obj {
        family,
        attrs: list,
    }
}

fn set_obj(family: u8, table: &str, name: &[u8], flags: u32) -> Obj {
    Obj {
        family,
        attrs: vec![
            str_attr(1, table),
            attr(2, &nul(name)),
            attr(3, &flags.to_be_bytes()),
        ],
    }
}

/// One NEWSETELEM; each element is (IPv4 key, is an interval end).
fn elem_obj(family: u8, table: &str, set: &[u8], elements: &[([u8; 4], bool)]) -> Obj {
    let list: Vec<u8> = elements
        .iter()
        .flat_map(|(key, end)| {
            let mut fields = attr(1, &attr(1, key));
            if *end {
                fields.extend(attr(3, &1u32.to_be_bytes()));
            }
            attr(1, &fields)
        })
        .collect();
    Obj {
        family,
        attrs: vec![str_attr(1, table), attr(2, &nul(set)), attr(3, &list)],
    }
}

fn reply_message(msg: u16, flags: u16, seq: u32, object: &Obj) -> Vec<u8> {
    let mut payload = vec![object.family, 0, 0, 0];
    for a in &object.attrs {
        payload.extend_from_slice(a);
    }
    nlmsg(nft_type(msg), flags, seq, PORT_ID, &payload)
}

/// A dump's reply: the objects in one datagram, then `NLMSG_DONE`.
fn dump(msg: u16, objects: &[Obj], seq: u32) -> Vec<Vec<u8>> {
    let data: Vec<u8> = objects
        .iter()
        .flat_map(|o| reply_message(msg, NLM_F_MULTI, seq, o))
        .collect();
    let done = nlmsg(NLMSG_DONE, NLM_F_MULTI, seq, PORT_ID, &0i32.to_le_bytes());
    if data.is_empty() {
        vec![done]
    } else {
        vec![data, done]
    }
}

/// An error reply, echoing the whole request.
fn errno_reply(q: &Req, errno: i32) -> Vec<u8> {
    let mut payload = (-errno).to_le_bytes().to_vec();
    payload.extend_from_slice(&q.raw);
    nlmsg(NLMSG_ERROR, 0, q.seq, PORT_ID, &payload)
}

fn answer(m: &Model, q: &Req, generation: u32) -> Vec<Vec<u8>> {
    match q.msg {
        GETGEN => {
            let object = Obj {
                family: UNSPEC,
                attrs: vec![attr(1, &generation.to_be_bytes())],
            };
            vec![reply_message(NEWGEN, 0, q.seq, &object)]
        }
        GETTABLE => match m.table_flags {
            Some(flags) => {
                let object = Obj {
                    family: INET,
                    attrs: vec![str_attr(1, "surma"), attr(2, &flags.to_be_bytes())],
                };
                vec![reply_message(NEWTABLE, 0, q.seq, &object)]
            }
            None => vec![errno_reply(q, 2)],
        },
        GETCHAIN if q.family == UNSPEC => dump(NEWCHAIN, &m.all_chains, q.seq),
        GETCHAIN => dump(NEWCHAIN, &m.chains, q.seq),
        GETRULE => dump(NEWRULE, &m.rules, q.seq),
        GETSET => dump(NEWSET, &m.sets, q.seq),
        GETSETELEM => {
            let asked = q.attrs.iter().find(|(t, _)| *t == 2).map(|(_, v)| v);
            let found = m
                .elements
                .iter()
                .find(|(name, _)| asked == Some(&nul(name)));
            match found {
                Some((_, list)) => dump(NEWSETELEM, list, q.seq),
                None => vec![errno_reply(q, 2)],
            }
        }
        other => panic!("unexpected request {other}"),
    }
}

/// Answers every request from `model`; `tamper` decides what is received.
fn serve(
    r: &mut Rig,
    model: Model,
    mut tamper: impl FnMut(&Req, Vec<Vec<u8>>) -> Vec<In> + 'static,
) {
    let mut asked = 0usize;
    r.command.borrow_mut().serve = Some(Box::new(move |datagram: &[u8]| {
        let q = request(datagram);
        let generation = model.generations[asked.min(model.generations.len() - 1)];
        if q.msg == GETGEN {
            asked += 1;
        }
        let replies = answer(&model, &q, generation);
        tamper(&q, replies)
    }));
}

fn honest(_: &Req, replies: Vec<Vec<u8>>) -> Vec<In> {
    replies.into_iter().map(In::Data).collect()
}

fn read_with(
    model: Model,
    tamper: impl FnMut(&Req, Vec<Vec<u8>>) -> Vec<In> + 'static,
) -> (Result<(), QueryError>, Observed, Rig) {
    let mut r = rig();
    serve(&mut r, model, tamper);
    let mut out = Observed::new();
    let result = r.kernel.read_table(&mut out);
    (result, out, r)
}

fn read(model: Model) -> (Observed, Rig) {
    let (result, out, r) = read_with(model, honest);
    assert_eq!(result, Ok(()));
    (out, r)
}

/// `inet surma` with a little of everything, among other tables' objects.
fn surma_model() -> Model {
    let start = |a: [u8; 4]| (a, false);
    let end = |a: [u8; 4]| (a, true);
    let elements = vec![
        elem_obj(
            INET,
            "surma",
            b"s_v4",
            &[
                start([10, 0, 0, 0]),
                end([10, 0, 0, 2]),
                start([10, 0, 1, 0]),
                end([10, 0, 1, 1]),
            ],
        ),
        elem_obj(INET, "other", b"s_v4", &[start([10, 9, 0, 0])]),
        elem_obj(IP, "surma", b"s_v4", &[start([10, 9, 1, 0])]),
        elem_obj(INET, "surma", b"s_v4", &[start([255, 255, 255, 255])]),
    ];
    Model {
        chains: vec![
            chain_obj(INET, "surma", b"surma_meta", None),
            chain_obj(INET, "surma", b"platform_in", None),
            chain_obj(INET, "surma", b"input", Some((1, 0, 0))),
            chain_obj(INET, "surma", b"output", Some((3, 0, 1))),
            chain_obj(INET, "surma", b"odd", Some((2, -150, 5))),
            chain_obj(INET, "other", b"input", Some((1, 0, 1))),
            chain_obj(IP, "surma", b"elsewhere", None),
        ],
        rules: vec![
            rule_obj(INET, "surma", "surma_meta", Some(comment("the marker"))),
            rule_obj(INET, "surma", "platform_in", None),
            rule_obj(INET, "surma", "platform_in", Some(comment("c"))),
            rule_obj(INET, "surma", "input", None),
            rule_obj(INET, "surma", "input", None),
            rule_obj(INET, "surma", "input", None),
            rule_obj(INET, "other", "surma_meta", Some(comment("foreign"))),
            rule_obj(INET, "other", "input", None),
            rule_obj(IP, "surma", "platform_in", None),
        ],
        sets: vec![
            set_obj(INET, "surma", b"s_v4", SET_INTERVAL),
            set_obj(INET, "surma", b"__set0", SET_ANONYMOUS_CONSTANT),
            set_obj(INET, "other", b"foreign", SET_INTERVAL),
            set_obj(IP, "surma", b"ip_set", SET_INTERVAL),
        ],
        elements: vec![(b"s_v4".to_vec(), elements)],
        ..model()
    }
}

fn seen_chain(name: &str, base: Option<BaseChain>, rules: u32) -> ObservedChain {
    ObservedChain {
        name: name.to_string(),
        base,
        rules,
    }
}

fn base_chain(hook: Hook, priority: i32, policy: Policy) -> Option<BaseChain> {
    Some(BaseChain {
        hook,
        priority,
        policy,
    })
}

fn seen_set(name: &str, anonymous: bool, elements: u32) -> ObservedSet {
    ObservedSet {
        name: name.to_string(),
        anonymous,
        elements,
    }
}

// ---------------------------------------------------------------------------
// generation
// ---------------------------------------------------------------------------

#[test]
fn generation_asks_for_the_generation_and_returns_it() {
    let mut r = rig();
    let m = Model {
        generations: vec![0x0102_0304],
        ..model()
    };
    serve(&mut r, m, honest);
    assert_eq!(r.kernel.generation(), Ok(0x0102_0304));

    let sent = requests(&r);
    assert_eq!(sent.len(), 1);
    let q = &sent[0];
    assert_eq!((q.msg, q.flags, q.pid), (GETGEN, NLM_F_REQUEST, 0));
    assert_eq!((q.family, q.version_and_res_id), (UNSPEC, [0; 3]));
    assert!(q.attrs.is_empty(), "{:?}", q.attrs);
}

#[test]
fn an_error_reply_to_getgen_is_that_errno() {
    let mut r = rig();
    serve(&mut r, model(), |q, _| vec![In::Data(errno_reply(q, 1))]);
    assert_eq!(r.kernel.generation(), Err(QueryError { errno: 1 }));
}

#[test]
fn an_error_reply_to_getgen_beyond_the_errno_range_is_errno_0() {
    for (sent, reported) in [(65_535, 65_535), (65_536, 0), (70_000, 0)] {
        let mut r = rig();
        serve(&mut r, model(), move |q, _| {
            vec![In::Data(errno_reply(q, sent))]
        });
        assert_eq!(
            r.kernel.generation(),
            Err(QueryError { errno: reported }),
            "{sent}"
        );
    }
}

// ---------------------------------------------------------------------------
// read_table
// ---------------------------------------------------------------------------

#[test]
fn an_absent_table_is_read_as_nothing() {
    let m = Model {
        table_flags: None,
        ..surma_model()
    };
    let mut r = rig();
    serve(&mut r, m, honest);
    let mut out = Observed::new();
    out.present = true;
    out.table_flags = 1;
    out.inconsistent = true;
    out.chains = vec![seen_chain("stale", None, 1)];
    out.sets = vec![seen_set("stale", false, 1)];
    out.meta_comments = vec![b"stale".to_vec()];
    assert_eq!(r.kernel.read_table(&mut out), Ok(()));
    assert_eq!(out, Observed::new());

    let kinds: Vec<u16> = requests(&r).iter().map(|q| q.msg).collect();
    assert_eq!(kinds, [GETGEN, GETTABLE, GETGEN]);
}

#[test]
fn a_present_table_is_read_in_full_and_only_it() {
    let m = Model {
        table_flags: Some(1),
        ..surma_model()
    };
    let (mut out, _) = read(m);
    assert!(out.present);
    assert!(!out.inconsistent);
    assert_eq!(out.table_flags, 1);

    out.chains.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        out.chains,
        [
            seen_chain("input", base_chain(Hook::Input, 0, Policy::Drop), 3),
            seen_chain("odd", base_chain(Hook::Other(2), -150, Policy::Accept), 0),
            seen_chain("output", base_chain(Hook::Output, 0, Policy::Accept), 0),
            seen_chain("platform_in", None, 2),
            seen_chain("surma_meta", None, 1),
        ]
    );
    out.sets.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        out.sets,
        [seen_set("__set0", true, 0), seen_set("s_v4", false, 3)]
    );
    assert_eq!(out.meta_comments, [b"the marker".to_vec()]);
}

#[test]
fn read_requests_follow_the_contract() {
    let (_, r) = read(surma_model());
    let sent = requests(&r);
    assert_eq!(sent.len(), 7, "{sent:?}");
    assert_eq!(sent[0].msg, GETGEN);
    assert_eq!(sent[1].msg, GETTABLE);
    assert_eq!(sent[6].msg, GETGEN);

    let mut seqs: Vec<u32> = sent.iter().map(|q| q.seq).collect();
    seqs.sort_unstable();
    seqs.dedup();
    assert_eq!(seqs.len(), sent.len(), "each request has its own seq");

    for q in &sent {
        assert_eq!((q.pid, q.version_and_res_id), (0, [0; 3]), "{q:?}");
        let (family, flags) = match q.msg {
            GETGEN => (UNSPEC, NLM_F_REQUEST),
            GETTABLE => (INET, NLM_F_REQUEST),
            _ => (INET, NLM_F_REQUEST | NLM_F_DUMP),
        };
        assert_eq!((q.family, q.flags), (family, flags), "{q:?}");
    }

    let surma = (1, b"surma\0".to_vec());
    assert!(sent[0].attrs.is_empty());
    assert!(sent[6].attrs.is_empty());
    assert_eq!(sent[1].attrs, std::slice::from_ref(&surma));
    for msg in [GETCHAIN, GETRULE, GETSET] {
        assert_eq!(sent.iter().filter(|q| q.msg == msg).count(), 1, "{msg}");
    }
    let elements: Vec<&Req> = sent.iter().filter(|q| q.msg == GETSETELEM).collect();
    assert_eq!(elements.len(), 1, "only the named set of inet surma");
    assert_eq!(elements[0].attrs, [surma, (2, b"s_v4\0".to_vec())]);
}

/// Revision R3: the rule and set dumps name the table; the chain dump does
/// not.
#[test]
fn the_rule_and_set_dumps_name_the_table() {
    let (_, r) = read(surma_model());
    let sent = requests(&r);
    let attrs_of = |msg: u16| {
        sent.iter()
            .find(|q| q.msg == msg)
            .map(|q| q.attrs.clone())
            .expect("the dump")
    };
    let surma = vec![(1, b"surma\0".to_vec())];
    assert_eq!(attrs_of(GETRULE), surma, "NFTA_RULE_TABLE");
    assert_eq!(attrs_of(GETSET), surma, "NFTA_SET_TABLE");
    assert!(attrs_of(GETCHAIN).is_empty(), "no NFTA_CHAIN_TABLE");
}

#[test]
fn only_an_exact_comment_tlv_in_surma_meta_is_a_comment() {
    let meta = |userdata| rule_obj(INET, "surma", "surma_meta", userdata);
    let read_comments = |rules| {
        let m = Model {
            chains: vec![chain_obj(INET, "surma", b"surma_meta", None)],
            rules,
            ..model()
        };
        read(m).0.meta_comments
    };

    let two_tlvs = [comment("a"), comment("b")].concat();
    let got = read_comments(vec![
        meta(Some(comment("first"))),
        meta(None),
        meta(Some(two_tlvs)),
        // Type 1, not a comment.
        meta(Some(vec![1, 2, b'x', 0])),
    ]);
    let none = Vec::new();
    assert_eq!(
        got,
        [b"first".to_vec(), none.clone(), none.clone(), none.clone()]
    );

    let got = read_comments(vec![
        // No terminating NUL.
        meta(Some(vec![0, 2, b'a', b'b'])),
        // A length beyond the value.
        meta(Some(vec![0, 5, b'a', 0])),
        // A length short of the value.
        meta(Some(vec![0, 2, b'a', 0, 0])),
        meta(Some(comment("last"))),
    ]);
    assert_eq!(got, [none.clone(), none.clone(), none, b"last".to_vec()]);
}

#[test]
fn a_dump_marked_interrupted_makes_the_read_inconsistent() {
    for target in [GETCHAIN, GETRULE, GETSET, GETSETELEM] {
        // The data datagram, then NLMSG_DONE.
        for datagram in [0, 1] {
            let (result, out, _) = read_with(surma_model(), move |q, mut replies| {
                if q.msg == target {
                    replies[datagram][6] |= NLM_F_DUMP_INTR;
                }
                honest(q, replies)
            });
            assert_eq!(result, Ok(()), "request {target}, datagram {datagram}");
            assert!(out.inconsistent, "request {target}, datagram {datagram}");
        }
    }
}

#[test]
fn a_changed_generation_makes_the_read_inconsistent() {
    let m = Model {
        generations: vec![7, 8],
        ..surma_model()
    };
    assert!(read(m).0.inconsistent);
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    WrongSeq,
    WrongSeqAtTheEnd,
    WrongType,
    Truncated,
    Silence,
}

fn faulty(fault: Fault, mut replies: Vec<Vec<u8>>) -> Vec<In> {
    match fault {
        Fault::WrongSeq => replies[0][8] ^= 0x80,
        Fault::WrongSeqAtTheEnd => {
            let last = replies.len() - 1;
            replies[last][8] ^= 0x80;
        }
        Fault::WrongType => {
            replies[0][4..6].copy_from_slice(&nft_type(DELCHAIN).to_le_bytes());
        }
        Fault::Truncated => {
            let first = replies.remove(0);
            let mut out = vec![In::Truncated(first)];
            out.extend(replies.into_iter().map(In::Data));
            return out;
        }
        Fault::Silence => return Vec::new(),
    }
    replies.into_iter().map(In::Data).collect()
}

#[test]
fn a_reply_that_is_not_the_answer_fails_the_read() {
    for target in [GETGEN, GETTABLE, GETCHAIN, GETRULE, GETSET, GETSETELEM] {
        for fault in [
            Fault::WrongSeq,
            Fault::WrongSeqAtTheEnd,
            Fault::WrongType,
            Fault::Truncated,
            Fault::Silence,
        ] {
            let (result, _, _) = read_with(surma_model(), move |q, replies| {
                if q.msg == target {
                    faulty(fault, replies)
                } else {
                    honest(q, replies)
                }
            });
            assert!(result.is_err(), "{fault:?} on request {target}");
        }
    }
}

#[test]
fn a_dump_without_its_end_fails_the_read() {
    for target in [GETCHAIN, GETRULE, GETSET, GETSETELEM] {
        let (result, _, _) = read_with(surma_model(), move |q, mut replies| {
            if q.msg == target {
                replies.pop();
            }
            honest(q, replies)
        });
        assert!(result.is_err(), "request {target}");
    }
}

/// Spec §25 Reading the table: with an unchanged generation an error reply is a
/// failed read; with a changed one the read is inconsistent.
#[test]
fn an_error_reply_fails_the_read_unless_the_generation_changed() {
    for (target, errno) in [
        (GETTABLE, 1),
        (GETCHAIN, 1),
        (GETRULE, 1),
        (GETSET, 2),
        (GETSETELEM, 2),
    ] {
        for changed in [false, true] {
            let m = Model {
                generations: if changed { vec![7, 8] } else { vec![7] },
                ..surma_model()
            };
            let (result, out, _) = read_with(m, move |q, replies| {
                if q.msg == target {
                    vec![In::Data(errno_reply(q, errno))]
                } else {
                    honest(q, replies)
                }
            });
            if changed {
                assert_eq!(result, Ok(()), "request {target}");
                assert!(out.inconsistent, "request {target}");
            } else {
                let errno = u16::try_from(errno).unwrap();
                assert_eq!(result, Err(QueryError { errno }), "request {target}");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Failures that are not error replies (spec §25 Reading the table; ADR 0002
// assumption 37 and "Public API for tests")
// ---------------------------------------------------------------------------

const ALL_FIVE: [u16; 5] = [GETTABLE, GETCHAIN, GETRULE, GETSET, GETSETELEM];
const THE_FOUR_DUMPS: [u16; 4] = [GETCHAIN, GETRULE, GETSET, GETSETELEM];

fn changed_generation() -> Model {
    Model {
        generations: vec![7, 8],
        ..surma_model()
    }
}

fn unchanged_generation() -> Model {
    Model {
        generations: vec![7],
        ..surma_model()
    }
}

/// Answers `target` with `answer` and every other request honestly.
fn read_target(
    model: Model,
    target: u16,
    mut answer: impl FnMut(&Req, Vec<Vec<u8>>) -> Vec<In> + 'static,
) -> (Result<(), QueryError>, Observed, Rig) {
    read_with(model, move |q, replies| {
        if q.msg == target {
            answer(q, replies)
        } else {
            honest(q, replies)
        }
    })
}

/// Like `read_with` with every request honestly answered, except that the send
/// of the requests with this message number fails with this errno.
fn read_refusing(model: Model, refuse: (u16, u16)) -> (Result<(), QueryError>, Observed, Rig) {
    let mut r = rig();
    r.command.borrow_mut().refuse = Some(refuse);
    serve(&mut r, model, honest);
    let mut out = Observed::new();
    let result = r.kernel.read_table(&mut out);
    (result, out, r)
}

/// A fault with nothing queued after it, so that the last GETGEN is not given
/// a stale datagram instead of its own answer.
fn faulted(fault: Fault, replies: Vec<Vec<u8>>) -> Vec<In> {
    let mut out = faulty(fault, replies);
    if matches!(fault, Fault::WrongSeq | Fault::WrongType | Fault::Truncated) {
        out.truncate(1);
    }
    out
}

/// The read failed, and the last GETGEN was asked and answered by its own
/// reply. The errno is not checked here: the rules fix it only for an error
/// reply, and a test of one asserts it itself.
fn assert_failed_read(result: &Result<(), QueryError>, rig: &Rig, what: &str) {
    assert!(
        result.is_err(),
        "{what}: the read must fail, got {result:?}"
    );
    let queued = rig.command.borrow().inbox.len();
    assert_eq!(queued, 0, "{what}: datagrams left in the inbox");
    let kinds: Vec<u16> = requests(rig).iter().map(|q| q.msg).collect();
    let gens = kinds.iter().filter(|msg| **msg == GETGEN).count();
    assert_eq!(gens, 2, "{what}: two GETGENs expected, requests {kinds:?}");
    assert_eq!(
        kinds.last(),
        Some(&GETGEN),
        "{what}: the last request must be GETGEN, requests {kinds:?}"
    );
}

// A failure that is not an error reply from the kernel is a failed read, whatever the generation.

#[test]
fn a_wrong_sequence_number_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        for fault in [Fault::WrongSeq, Fault::WrongSeqAtTheEnd] {
            let (result, _, r) = read_target(changed_generation(), target, move |_, replies| {
                faulted(fault, replies)
            });
            let what = format!("{fault:?} on request {target}");
            assert_failed_read(&result, &r, &what);
        }
    }
}

#[test]
fn an_unexpected_type_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        let (result, _, r) = read_target(changed_generation(), target, |_, replies| {
            faulted(Fault::WrongType, replies)
        });
        let what = format!("WrongType on request {target}");
        assert_failed_read(&result, &r, &what);
    }
}

#[test]
fn a_truncated_datagram_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        let (result, _, r) = read_target(changed_generation(), target, |_, replies| {
            faulted(Fault::Truncated, replies)
        });
        let what = format!("Truncated on request {target}");
        assert_failed_read(&result, &r, &what);
    }
}

#[test]
fn a_missing_reply_or_end_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        let (result, _, r) = read_target(changed_generation(), target, |_, replies| {
            faulted(Fault::Silence, replies)
        });
        let what = format!("Silence on request {target}");
        assert_failed_read(&result, &r, &what);
    }
    for target in THE_FOUR_DUMPS {
        let (result, _, r) = read_target(changed_generation(), target, |q, mut replies| {
            replies.pop();
            honest(q, replies)
        });
        let what = format!("a dump without its last datagram on request {target}");
        assert_failed_read(&result, &r, &what);
    }
}

#[test]
fn a_receive_error_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        for errno in [5u16, 105] {
            let (result, _, r) = read_target(changed_generation(), target, move |_, _| {
                vec![In::Fail(errno)]
            });
            let what = format!("receive error {errno} on request {target}");
            assert_failed_read(&result, &r, &what);
        }
    }
}

#[test]
fn a_send_error_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        let (result, _, r) = read_refusing(changed_generation(), (target, 5));
        let what = format!("send error 5 on request {target}");
        assert_failed_read(&result, &r, &what);
    }
}

#[test]
fn an_error_message_with_error_0_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        let (result, _, r) = read_target(changed_generation(), target, |q, _| {
            vec![In::Data(errno_reply(q, 0))]
        });
        let what = format!("NLMSG_ERROR with error 0 on request {target}");
        assert_failed_read(&result, &r, &what);
    }
}

#[test]
fn a_receive_error_enoent_is_not_an_absent_table() {
    let (result, _, r) = read_target(unchanged_generation(), GETTABLE, |_, _| vec![In::Fail(2)]);
    assert_failed_read(&result, &r, "receive error 2 on GETTABLE");
}

#[test]
fn a_receive_error_enoent_is_not_an_absent_table_although_the_generation_changed() {
    let (result, _, r) = read_target(changed_generation(), GETTABLE, |_, _| vec![In::Fail(2)]);
    assert_failed_read(&result, &r, "receive error 2 on GETTABLE");
}

#[test]
fn a_send_error_enoent_is_not_an_absent_table_although_the_generation_changed() {
    let (result, _, r) = read_refusing(changed_generation(), (GETTABLE, 2));
    assert_failed_read(&result, &r, "send error 2 on GETTABLE");
}

#[test]
fn a_send_error_enoent_is_not_an_absent_table() {
    let (result, _, r) = read_refusing(unchanged_generation(), (GETTABLE, 2));
    assert_failed_read(&result, &r, "send error 2 on GETTABLE");
}

/// The reply type a read expects to its request.
fn reply_type(request: u16) -> u16 {
    match request {
        GETTABLE => NEWTABLE,
        GETCHAIN => NEWCHAIN,
        GETRULE => NEWRULE,
        GETSET => NEWSET,
        GETSETELEM => NEWSETELEM,
        other => panic!("no reply type for request {other}"),
    }
}

/// The honest first datagram of a reply, and nothing after it.
fn first_datagram(replies: Vec<Vec<u8>>) -> Vec<u8> {
    replies.into_iter().next().unwrap()
}

/// The honest end of a dump: `NLMSG_DONE` with `NLM_F_MULTI` and an error of 0.
fn end_of_dump(seq: u32) -> Vec<u8> {
    nlmsg(NLMSG_DONE, NLM_F_MULTI, seq, PORT_ID, &0i32.to_le_bytes())
}

#[test]
fn a_datagram_shorter_than_a_netlink_header_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        let (result, _, r) = read_target(changed_generation(), target, |_, replies| {
            let datagram = first_datagram(replies);
            vec![In::Data(datagram[..10].to_vec())]
        });
        let what = format!("a datagram of 10 bytes on request {target}");
        assert_failed_read(&result, &r, &what);
    }
}

#[test]
fn a_length_beyond_the_datagram_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        let (result, _, r) = read_target(changed_generation(), target, |_, replies| {
            let mut datagram = first_datagram(replies);
            let len = u32::try_from(datagram.len()).unwrap() + 16;
            datagram[..4].copy_from_slice(&len.to_le_bytes());
            vec![In::Data(datagram)]
        });
        let what = format!("nlmsg_len beyond the datagram on request {target}");
        assert_failed_read(&result, &r, &what);
    }
}

#[test]
fn a_length_below_the_header_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        let (result, _, r) = read_target(changed_generation(), target, |_, replies| {
            let mut datagram = first_datagram(replies);
            datagram[..4].copy_from_slice(&8u32.to_le_bytes());
            vec![In::Data(datagram)]
        });
        let what = format!("nlmsg_len 8 on request {target}");
        assert_failed_read(&result, &r, &what);
    }
}

#[test]
fn an_attribute_shorter_than_its_header_fails_the_read_although_the_generation_changed() {
    for target in ALL_FIVE {
        let (result, _, r) = read_target(changed_generation(), target, |q, _| {
            // nfgenmsg, then an attribute of length 2 (type 1), then padding.
            let payload = [INET, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 0];
            let dump = q.msg != GETTABLE;
            let flags = if dump { NLM_F_MULTI } else { 0 };
            let mut datagram = nlmsg(nft_type(reply_type(q.msg)), flags, q.seq, PORT_ID, &payload);
            if dump {
                // The honest end of the dump follows in the same datagram.
                datagram.extend(end_of_dump(q.seq));
            }
            vec![In::Data(datagram)]
        });
        let what = format!("an attribute of length 2 on request {target}");
        assert_failed_read(&result, &r, &what);
    }
}

#[test]
fn an_object_without_a_required_attribute_fails_the_read_although_the_generation_changed() {
    let table = || str_attr(1, "surma");
    let cases = [
        (
            "a chain without its name",
            GETCHAIN,
            NEWCHAIN,
            Obj {
                family: INET,
                attrs: vec![table()],
            },
        ),
        (
            "a rule without its chain",
            GETRULE,
            NEWRULE,
            Obj {
                family: INET,
                attrs: vec![table()],
            },
        ),
        (
            "a set without its name",
            GETSET,
            NEWSET,
            Obj {
                family: INET,
                attrs: vec![table(), attr(3, &SET_INTERVAL.to_be_bytes())],
            },
        ),
    ];
    for (case, target, msg, object) in cases {
        let (result, _, r) = read_target(changed_generation(), target, move |q, _| {
            let mut datagram = reply_message(msg, NLM_F_MULTI, q.seq, &object);
            datagram.extend(end_of_dump(q.seq));
            vec![In::Data(datagram)]
        });
        let what = format!("{case} on request {target}");
        assert_failed_read(&result, &r, &what);
    }
}

// A failed GETGEN, an error reply included, is always a failed read, whatever the generation
// (spec §25; ADR 0002, `read_table`).

/// Reads with the first GETGEN honest and every other request honest; `fail`
/// answers the second GETGEN.
fn read_failing_last_getgen(
    model: Model,
    mut fail: impl FnMut(&Req, Vec<Vec<u8>>) -> Vec<In> + 'static,
) -> (Result<(), QueryError>, Rig) {
    let mut asked = 0u32;
    let (result, _, r) = read_target(model, GETGEN, move |q, replies| {
        asked += 1;
        if asked == 1 {
            honest(q, replies)
        } else {
            fail(q, replies)
        }
    });
    (result, r)
}

/// An error reply to a GETGEN as the kernel sends it, and the errno the read
/// reports: the error's absolute value, or 0 above 65535.
const REPORTED_ERRNOS: [(i32, u16); 6] = [
    (1, 1),
    (13, 13),
    (2, 2),
    (65_535, 65_535),
    (65_536, 0),
    (70_000, 0),
];

#[test]
fn an_error_reply_to_the_last_getgen_fails_the_read_with_its_errno() {
    for (sent, reported) in REPORTED_ERRNOS {
        for model in [changed_generation(), unchanged_generation()] {
            let (result, r) =
                read_failing_last_getgen(model, move |q, _| vec![In::Data(errno_reply(q, sent))]);
            let what = format!("an error reply with errno {sent} to the last GETGEN");
            assert_failed_read(&result, &r, &what);
            assert_eq!(result, Err(QueryError { errno: reported }), "{what}");
        }
    }
}

#[test]
fn the_errno_of_the_last_getgen_is_reported_whatever_happened_between() {
    for target in ALL_FIVE {
        for model in [changed_generation(), unchanged_generation()] {
            let mut asked = 0u32;
            let (result, _, r) = read_with(model, move |q, replies| {
                if q.msg == GETGEN {
                    asked += 1;
                    if asked == 2 {
                        return vec![In::Data(errno_reply(q, 13))];
                    }
                } else if q.msg == target {
                    return vec![In::Data(errno_reply(q, 1))];
                }
                honest(q, replies)
            });
            let what = format!("error 1 on request {target}, then error 13 on the last GETGEN");
            assert_failed_read(&result, &r, &what);
            assert_eq!(result, Err(QueryError { errno: 13 }), "{what}");
        }
    }
}

#[test]
fn no_reply_to_the_last_getgen_fails_the_read() {
    for model in [changed_generation(), unchanged_generation()] {
        let (result, r) = read_failing_last_getgen(model, |_, _| Vec::new());
        assert_failed_read(&result, &r, "no reply to the last GETGEN");
    }
}

#[test]
fn a_wrong_sequence_number_on_the_last_getgen_fails_the_read() {
    for model in [changed_generation(), unchanged_generation()] {
        let (result, r) = read_failing_last_getgen(model, |_, replies| {
            let mut datagram = first_datagram(replies);
            let seq = u32::from_le_bytes(datagram[8..12].try_into().unwrap()) + 1;
            datagram[8..12].copy_from_slice(&seq.to_le_bytes());
            vec![In::Data(datagram)]
        });
        assert_failed_read(&result, &r, "a wrong sequence number on the last GETGEN");
    }
}

#[test]
fn a_receive_error_on_the_last_getgen_fails_the_read() {
    for model in [changed_generation(), unchanged_generation()] {
        let (result, r) = read_failing_last_getgen(model, |_, _| vec![In::Fail(5)]);
        assert_failed_read(&result, &r, "a receive error on the last GETGEN");
    }
}

#[test]
fn an_error_reply_to_the_first_getgen_fails_the_read_with_its_errno() {
    for (sent, reported) in REPORTED_ERRNOS {
        for model in [changed_generation(), unchanged_generation()] {
            let mut asked = 0u32;
            let (result, _, _) = read_target(model, GETGEN, move |q, replies| {
                asked += 1;
                if asked == 1 {
                    vec![In::Data(errno_reply(q, sent))]
                } else {
                    honest(q, replies)
                }
            });
            assert_eq!(
                result,
                Err(QueryError { errno: reported }),
                "an error reply with errno {sent} to the first GETGEN"
            );
        }
    }
}

// Error replies to a request between the two GETGENs keep their meaning: a dump ending in a
// negative NLMSG_DONE, ENOENT to GETTABLE (an absent table), and an error beyond the errno range.

#[test]
fn a_dump_that_ends_with_an_error_is_an_error_reply() {
    for target in THE_FOUR_DUMPS {
        for changed in [false, true] {
            let model = if changed {
                changed_generation()
            } else {
                unchanged_generation()
            };
            let (result, out, _) = read_target(model, target, |q, _| {
                let done = nlmsg(
                    NLMSG_DONE,
                    NLM_F_MULTI,
                    q.seq,
                    PORT_ID,
                    &(-16i32).to_le_bytes(),
                );
                vec![In::Data(done)]
            });
            let what = format!("NLMSG_DONE with error -16 on request {target}, changed {changed}");
            if changed {
                assert_eq!(result, Ok(()), "{what}");
                assert!(out.inconsistent, "{what}");
            } else {
                assert_eq!(result, Err(QueryError { errno: 16 }), "{what}");
            }
        }
    }
}

#[test]
fn an_error_reply_enoent_to_gettable_is_an_absent_table() {
    for changed in [false, true] {
        let base = if changed {
            changed_generation()
        } else {
            unchanged_generation()
        };
        let model = Model {
            table_flags: None,
            ..base
        };
        let (result, out, r) = read_with(model, honest);
        let what = format!("ENOENT to GETTABLE, changed {changed}");
        assert_eq!(result, Ok(()), "{what}");
        if changed {
            assert!(!out.present, "{what}");
            assert!(out.inconsistent, "{what}");
            assert!(out.chains.is_empty(), "{what}");
            assert!(out.sets.is_empty(), "{what}");
        } else {
            assert_eq!(out, Observed::new(), "{what}");
        }
        let kinds: Vec<u16> = requests(&r).iter().map(|q| q.msg).collect();
        assert_eq!(kinds, [GETGEN, GETTABLE, GETGEN], "{what}");
    }
}

#[test]
fn an_error_reply_beyond_the_errno_range_is_still_an_error_reply() {
    for changed in [false, true] {
        let model = if changed {
            changed_generation()
        } else {
            unchanged_generation()
        };
        let (result, out, _) =
            read_target(model, GETSET, |q, _| vec![In::Data(errno_reply(q, 70_000))]);
        let what = format!("error 70000 on GETSET, changed {changed}");
        if changed {
            assert_eq!(result, Ok(()), "{what}");
            assert!(out.inconsistent, "{what}");
        } else {
            assert_eq!(result, Err(QueryError { errno: 0 }), "{what}");
        }
    }
}

// ---------------------------------------------------------------------------
// Names (spec §25 Reading the table, revision R7)
// ---------------------------------------------------------------------------

/// Reads a table whose only set has this name. The kernel would answer a
/// request for any other name with ENOENT, and the generation stays the same.
fn read_one_set(name: &[u8]) -> (Observed, Vec<Req>) {
    let m = Model {
        sets: vec![set_obj(INET, "surma", name, SET_INTERVAL)],
        ..model()
    };
    let (out, r) = read(m);
    (out, requests(&r))
}

fn assert_recorded_as_replacement(name: &[u8]) {
    let (out, sent) = read_one_set(name);
    assert_eq!(out.sets, [seen_set("\u{FFFD}", false, 0)]);
    assert!(!out.inconsistent);
    assert!(sent.iter().all(|q| q.msg != GETSETELEM), "{sent:?}");
}

#[test]
fn a_set_name_that_is_not_utf8_is_not_shortened_or_asked_for() {
    let mut name = vec![b'a'; 254];
    name.push(0xff);
    assert_recorded_as_replacement(&name);
}

#[test]
fn a_set_name_with_an_interior_nul_is_not_shortened_or_asked_for() {
    assert_recorded_as_replacement(b"ab\0cd");
}

#[test]
fn a_valid_name_with_the_replacement_character_is_kept_and_not_asked_for() {
    let odd = "a\u{FFFD}b";
    let plain = "n\u{e4}me";
    let one = |name: &str| {
        let element = elem_obj(INET, "surma", name.as_bytes(), &[([10, 0, 0, 0], false)]);
        (name.as_bytes().to_vec(), vec![element])
    };
    let m = Model {
        sets: vec![
            set_obj(INET, "surma", odd.as_bytes(), SET_INTERVAL),
            set_obj(INET, "surma", plain.as_bytes(), SET_INTERVAL),
        ],
        elements: vec![one(odd), one(plain)],
        ..model()
    };
    let (mut out, r) = read(m);
    out.sets.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        out.sets,
        [seen_set(odd, false, 0), seen_set(plain, false, 1)]
    );

    let asked: Vec<Vec<u8>> = requests(&r)
        .into_iter()
        .filter(|q| q.msg == GETSETELEM)
        .map(|q| q.attrs[1].1.clone())
        .collect();
    assert_eq!(asked, [nul(plain.as_bytes())]);
}

#[test]
fn a_chain_name_that_is_not_utf8_is_recorded_as_the_replacement_character() {
    let m = Model {
        chains: vec![chain_obj(INET, "surma", b"x\xff", None)],
        ..model()
    };
    let (out, _) = read(m);
    assert_eq!(out.chains, [seen_chain("\u{FFFD}", None, 0)]);
}

// ---------------------------------------------------------------------------
// What `read_table` needs from the replies (ADR 0002 "Public API for tests"; ADR 0003 D4)
// ---------------------------------------------------------------------------

/// A model whose only chain is this one.
fn chain_model(chain: Obj) -> Model {
    Model {
        chains: vec![chain],
        ..model()
    }
}

/// A chain named `bad`, with this `NFTA_CHAIN_POLICY` value and, if `hooked`, a hook (number 1,
/// priority 0).
fn chain_with_policy(family: u8, table: &str, hooked: bool, policy: &[u8]) -> Obj {
    let mut attrs = vec![str_attr(1, table), attr(3, &nul(b"bad"))];
    if hooked {
        let nest = [attr(1, &1u32.to_be_bytes()), attr(2, &0u32.to_be_bytes())].concat();
        attrs.push(attr(4, &nest));
    }
    attrs.push(attr(5, policy));
    attrs.push(str_attr(7, "filter"));
    Obj { family, attrs }
}

/// A model with one object of this family and table, carrying this value in the attribute
/// under test; the value is the third argument of the build functions below.
type ModelWith = fn(u8, &str, &[u8]) -> Model;

fn model_with_hook_number(family: u8, table: &str, value: &[u8]) -> Model {
    let hook = [attr(1, value), attr(2, &0u32.to_be_bytes())].concat();
    chain_model(chain_with_hook(family, table, hook))
}

fn model_with_priority(family: u8, table: &str, value: &[u8]) -> Model {
    let hook = [attr(1, &1u32.to_be_bytes()), attr(2, value)].concat();
    chain_model(chain_with_hook(family, table, hook))
}

fn model_with_policy(family: u8, table: &str, value: &[u8]) -> Model {
    chain_model(chain_with_policy(family, table, true, value))
}

fn model_with_set_flags(family: u8, table: &str, value: &[u8]) -> Model {
    let set = Obj {
        family,
        attrs: vec![str_attr(1, table), attr(2, &nul(b"s")), attr(3, value)],
    };
    Model {
        sets: vec![set],
        elements: vec![(b"s".to_vec(), Vec::new())],
        ..model()
    }
}

fn model_with_element_flags(family: u8, table: &str, value: &[u8]) -> Model {
    let key = attr(1, &attr(1, &[10, 0, 0, 0]));
    let element = attr(1, &[key, attr(3, value)].concat());
    let list = Obj {
        family,
        attrs: vec![str_attr(1, table), attr(2, &nul(b"s")), attr(3, &element)],
    };
    Model {
        // The set is always the table's; only the element list has the case's family and table.
        sets: vec![set_obj(INET, "surma", b"s", SET_INTERVAL)],
        elements: vec![(b"s".to_vec(), vec![list])],
        ..model()
    }
}

/// Five of the attributes that are 4 bytes long where present (table flags and the generation ID
/// have tests of their own): its name, the model that carries it, and a sound value.
const LENGTH_CASES: [(&str, ModelWith, u32); 5] = [
    ("a hook number", model_with_hook_number, 1),
    ("a priority", model_with_priority, 0),
    ("a policy", model_with_policy, 1),
    ("set flags", model_with_set_flags, SET_INTERVAL),
    ("element flags", model_with_element_flags, 1),
];

#[test]
fn a_value_that_is_not_4_bytes_long_fails_the_read_of_inet_surma_only() {
    for (name, build, sound) in LENGTH_CASES {
        let good = sound.to_be_bytes();
        let short = good[2..].to_vec();
        let long = [good.to_vec(), vec![0; 4]].concat();

        let (result, out, _) = read_with(build(INET, "surma", &good), joined);
        assert_eq!(result, Ok(()), "{name}: the sound twin");
        assert!(!out.inconsistent, "{name}: the sound twin");

        for (length, value) in [("2 bytes", &short), ("8 bytes", &long)] {
            for generations in GENERATIONS {
                let m = changing(build(INET, "surma", value), generations);
                let (result, _, _) = read_with(m, joined);
                assert!(
                    result.is_err(),
                    "{name} of {length} in inet surma, generations {generations:?}, got {result:?}"
                );
            }
            for (family, table) in [(INET, "other"), (IP, "surma")] {
                let (result, out, _) = read_with(build(family, table, value), honest);
                let what = format!("{name} of {length} in family {family}, table {table}");
                assert_eq!(result, Ok(()), "{what}");
                assert!(!out.inconsistent, "{what}");
            }
        }
    }
}

/// The generation lists a failing read runs with: one that stays, and one that changes
/// during the read, so that only an error reply could make it inconsistent (assumption 37).
const GENERATIONS: [&[u32]; 2] = [&[7], &[7, 8]];

fn changing(model: Model, generations: &[u32]) -> Model {
    Model {
        generations: generations.to_vec(),
        ..model
    }
}

/// Every reply of a request in one datagram. A read that stops at a defect then leaves nothing
/// in the inbox, so the last GETGEN is answered by its own reply and not by a leftover `NLMSG_DONE`;
/// with a changing generation, a defect that counted as an error reply would show as `Ok`.
fn joined(_: &Req, replies: Vec<Vec<u8>>) -> Vec<In> {
    vec![In::Data(replies.concat())]
}

/// A stream whose only attribute has a length of 2, below the size of an attribute header.
const MALFORMED: [u8; 4] = [2, 0, 1, 0];

fn model_with_hook_stream(stream: &[u8]) -> Model {
    chain_model(chain_with_hook(INET, "surma", stream.to_vec()))
}

/// A model whose set `s` has one element list with this content.
fn model_with_element_list(content: &[u8]) -> Model {
    let list = Obj {
        family: INET,
        attrs: vec![str_attr(1, "surma"), attr(2, &nul(b"s")), attr(3, content)],
    };
    Model {
        sets: vec![set_obj(INET, "surma", b"s", SET_INTERVAL)],
        elements: vec![(b"s".to_vec(), vec![list])],
        ..model()
    }
}

#[test]
fn a_malformed_hook_element_list_or_element_fails_the_read() {
    let element = attr(1, &attr(1, &attr(1, &[10, 0, 0, 0])));
    let hook = [attr(1, &1u32.to_be_bytes()), attr(2, &0u32.to_be_bytes())].concat();
    // The sound hook followed by the malformed stream: the stream is the only defect.
    let bad_hook = [hook.clone(), MALFORMED.to_vec()].concat();
    let cases = [
        (
            "a hook",
            model_with_hook_stream(&hook),
            model_with_hook_stream(&bad_hook),
        ),
        (
            "an element list",
            model_with_element_list(&element),
            model_with_element_list(&MALFORMED),
        ),
        (
            "an element",
            model_with_element_list(&element),
            model_with_element_list(&attr(1, &MALFORMED)),
        ),
    ];
    for (name, sound, bad) in cases {
        let (result, out, _) = read_with(sound, joined);
        assert_eq!(result, Ok(()), "{name}: the sound twin");
        assert!(!out.inconsistent, "{name}: the sound twin");
        for generations in GENERATIONS {
            let (result, _, _) = read_with(changing(bad.clone(), generations), joined);
            assert!(
                result.is_err(),
                "{name} that is malformed, generations {generations:?}, got {result:?}"
            );
        }
    }
}

fn read_with_table_flags(value: Vec<u8>, generations: &[u32]) -> Result<(), QueryError> {
    let model = changing(surma_model(), generations);
    let (result, _, _) = read_target(model, GETTABLE, move |q, _| {
        let table = Obj {
            family: INET,
            attrs: vec![str_attr(1, "surma"), attr(2, &value)],
        };
        vec![In::Data(reply_message(NEWTABLE, 0, q.seq, &table))]
    });
    result
}

#[test]
fn table_flags_that_are_not_4_bytes_long_fail_the_read() {
    assert_eq!(
        read_with_table_flags(vec![0, 0, 0, 1], &[7]),
        Ok(()),
        "the sound twin"
    );
    for (length, value) in [
        ("2 bytes", vec![0, 1]),
        ("8 bytes", vec![0, 0, 0, 1, 0, 0, 0, 0]),
    ] {
        for generations in GENERATIONS {
            let result = read_with_table_flags(value.clone(), generations);
            assert!(
                result.is_err(),
                "table flags of {length}, generations {generations:?}, got {result:?}"
            );
        }
    }
}

#[test]
fn a_hook_without_a_hook_number_or_without_a_priority_fails_the_read() {
    let number = attr(1, &1u32.to_be_bytes());
    let priority = attr(2, &0u32.to_be_bytes());
    let read_hook = |hook: Vec<u8>, generations: &[u32]| {
        let chain = chain_with_hook(INET, "surma", hook);
        read_with(changing(chain_model(chain), generations), joined).0
    };
    assert_eq!(
        read_hook([number.clone(), priority.clone()].concat(), &[7]),
        Ok(()),
        "the sound twin"
    );
    for generations in GENERATIONS {
        let result = read_hook(priority.clone(), generations);
        assert!(
            result.is_err(),
            "a hook without a hook number, generations {generations:?}, got {result:?}"
        );
        let result = read_hook(number.clone(), generations);
        assert!(
            result.is_err(),
            "a hook without a priority, generations {generations:?}, got {result:?}"
        );
    }
}

#[test]
fn a_policy_of_the_wrong_length_in_a_chain_without_a_hook_is_not_read() {
    for value in [vec![0u8, 0], vec![0u8; 4], vec![0u8; 8]] {
        let chain = chain_with_policy(INET, "surma", false, &value);
        let (result, out, _) = read_with(chain_model(chain), honest);
        let what = format!("a policy of {} bytes without a hook", value.len());
        assert_eq!(result, Ok(()), "{what}");
        assert_eq!(out.chains, [seen_chain("bad", None, 0)], "{what}");
    }
}

#[test]
fn attributes_that_may_be_absent_read_as_the_rule_says() {
    let nest = [attr(1, &1u32.to_be_bytes()), attr(2, &0u32.to_be_bytes())].concat();
    let object = |attrs| Obj {
        family: INET,
        attrs,
    };
    let no_policy = object(vec![
        str_attr(1, "surma"),
        attr(3, &nul(b"b")),
        attr(4, &nest),
    ]);
    let no_flags = object(vec![str_attr(1, "surma"), attr(2, &nul(b"s"))]);
    let no_list = object(vec![str_attr(1, "surma"), attr(2, &nul(b"t"))]);
    let start = elem_obj(INET, "surma", b"s", &[([10, 0, 0, 0], false)]);
    let m = Model {
        chains: vec![no_policy],
        sets: vec![no_flags, set_obj(INET, "surma", b"t", SET_INTERVAL)],
        elements: vec![(b"s".to_vec(), vec![start]), (b"t".to_vec(), vec![no_list])],
        ..model()
    };
    let (result, mut out, _) = read_target(m, GETTABLE, move |q, _| {
        let table = object(vec![str_attr(1, "surma")]);
        vec![In::Data(reply_message(NEWTABLE, 0, q.seq, &table))]
    });
    assert_eq!(result, Ok(()));
    assert!(out.present);
    assert!(!out.inconsistent);
    assert_eq!(out.table_flags, 0, "absent table flags");
    let accept = base_chain(Hook::Input, 0, Policy::Accept);
    assert_eq!(out.chains, [seen_chain("b", accept, 0)], "absent policy");
    out.sets.sort_by(|a, b| a.name.cmp(&b.name));
    assert_eq!(
        out.sets,
        [seen_set("s", false, 1), seen_set("t", false, 0)],
        "absent set flags, absent element list"
    );
}

#[test]
fn an_object_beyond_the_recorded_chains_is_still_checked() {
    let beyond = |priority: &[u8]| {
        let mut chains: Vec<Obj> = (0..64)
            .map(|i| chain_obj(INET, "surma", format!("c{i:02}").as_bytes(), None))
            .collect();
        let hook = [attr(1, &1u32.to_be_bytes()), attr(2, priority)].concat();
        chains.push(chain_with_hook(INET, "surma", hook));
        read_with(Model { chains, ..model() }, honest)
    };
    let (result, out, _) = beyond(&0u32.to_be_bytes());
    assert_eq!(result, Ok(()), "the sound twin");
    assert_eq!(out.chains.len(), 64, "the sound twin");
    let (result, _, _) = beyond(&[0, 0]);
    assert!(
        result.is_err(),
        "a priority of 2 bytes in the 65th chain, got {result:?}"
    );
}

type Attrs = Vec<Vec<u8>>;

/// A GETGEN reply with these attributes.
fn getgen_with(q: &Req, attrs: Attrs) -> Vec<In> {
    let object = Obj {
        family: UNSPEC,
        attrs,
    };
    vec![In::Data(reply_message(NEWGEN, 0, q.seq, &object))]
}

/// `NFTA_GEN_ID` missing, and not 4 bytes long.
fn bad_generation_ids() -> [(&'static str, Attrs); 3] {
    [
        ("missing", Vec::new()),
        ("of 2 bytes", vec![attr(1, &[0, 7])]),
        ("of 8 bytes", vec![attr(1, &[0, 0, 0, 7, 0, 0, 0, 0])]),
    ]
}

#[test]
fn a_generation_id_that_is_missing_or_not_4_bytes_long_fails_generation() {
    let sound = vec![attr(1, &7u32.to_be_bytes())];
    let mut r = rig();
    serve(&mut r, model(), move |q, _| getgen_with(q, sound.clone()));
    assert_eq!(r.kernel.generation(), Ok(7), "the sound twin");

    for (what, attrs) in bad_generation_ids() {
        let mut r = rig();
        serve(&mut r, model(), move |q, _| getgen_with(q, attrs.clone()));
        let result = r.kernel.generation();
        assert!(result.is_err(), "a generation ID {what}, got {result:?}");
    }
}

#[test]
fn a_generation_id_that_is_missing_or_not_4_bytes_long_fails_the_read() {
    let sound = vec![attr(1, &7u32.to_be_bytes())];
    let (result, out, _) = read_target(unchanged_generation(), GETGEN, move |q, _| {
        getgen_with(q, sound.clone())
    });
    assert_eq!(result, Ok(()), "the sound twin");
    assert!(!out.inconsistent, "the sound twin");

    for (what, attrs) in bad_generation_ids() {
        let first = attrs.clone();
        let mut asked = 0u32;
        let (result, _, _) = read_target(unchanged_generation(), GETGEN, move |q, replies| {
            asked += 1;
            if asked == 1 {
                getgen_with(q, first.clone())
            } else {
                honest(q, replies)
            }
        });
        assert!(
            result.is_err(),
            "a generation ID {what} in the first GETGEN, got {result:?}"
        );

        for model in [changed_generation(), unchanged_generation()] {
            let last = attrs.clone();
            let (result, r) =
                read_failing_last_getgen(model, move |q, _| getgen_with(q, last.clone()));
            let what = format!("a generation ID {what} in the last GETGEN");
            assert_failed_read(&result, &r, &what);
        }
    }
}

// ---------------------------------------------------------------------------
// Bounds (ADR 0002 I5)
// ---------------------------------------------------------------------------

#[test]
fn a_read_keeps_at_most_64_chains() {
    let chains = (0..70)
        .map(|i| chain_obj(INET, "surma", format!("c{i:02}").as_bytes(), None))
        .collect();
    let m = Model { chains, ..model() };
    assert_eq!(read(m).0.chains.len(), 64);
}

#[test]
fn a_read_keeps_at_most_4_comments_of_surma_meta() {
    let rules = (0..5)
        .map(|i| {
            let text = comment(&format!("m{i}"));
            rule_obj(INET, "surma", "surma_meta", Some(text))
        })
        .collect();
    let m = Model {
        chains: vec![chain_obj(INET, "surma", b"surma_meta", None)],
        rules,
        ..model()
    };
    let got = read(m).0.meta_comments;
    let want: Vec<Vec<u8>> = (0..4).map(|i| format!("m{i}").into_bytes()).collect();
    assert_eq!(got, want);
}

const SET_CONSTANT: u32 = 0x2;

fn limits(max_sets: u32, max_rules: u32, max_icmp_types: u32) -> Limits {
    Limits {
        max_sets,
        max_set_elements: 32,
        max_rules,
        max_icmp_types,
    }
}

/// Every message of a dump in a datagram of its own, as a kernel may send it;
/// a big dump would not fit one datagram.
fn one_message_each(_: &Req, replies: Vec<Vec<u8>>) -> Vec<In> {
    let mut out = Vec::new();
    for datagram in replies {
        let mut rest = &datagram[..];
        while !rest.is_empty() {
            let size: [u8; 4] = rest[..4].try_into().unwrap();
            let len = usize::try_from(u32::from_le_bytes(size)).unwrap();
            let end = len.next_multiple_of(4).min(rest.len());
            out.push(In::Data(rest[..end].to_vec()));
            rest = &rest[end..];
        }
    }
    out
}

/// The sets a read records when `inet surma` has `n` sets, `ICMP_1` to
/// `ICMP_<n>`, which the kernel reports in this order.
fn kept_sets(limits: Limits, n: usize) -> usize {
    let names: Vec<String> = (1..=n).map(|i| format!("ICMP_{i}")).collect();
    let m = Model {
        sets: names
            .iter()
            .map(|name| set_obj(INET, "surma", name.as_bytes(), SET_CONSTANT))
            .collect(),
        elements: names
            .iter()
            .map(|name| (name.as_bytes().to_vec(), Vec::new()))
            .collect(),
        ..model()
    };
    let mut r = rig_with(limits);
    serve(&mut r, m, one_message_each);
    let mut out = Observed::new();
    assert_eq!(r.kernel.read_table(&mut out), Ok(()));
    assert!(!out.inconsistent);
    out.sets.len()
}

fn assert_kept(limits: Limits, n: usize, kept: usize) {
    assert_eq!(kept_sets(limits, n), kept, "{n} sets");
}

/// Spec §25 Reading the table, ADR 0002 I5 and U2: at most `MAX_SETS +
/// min(MAX_ICMP_TYPES / 2, MAX_RULES) + 68` sets, exactly at the bound and
/// above it, whichever of the two bounds the shared sets.
#[test]
fn a_read_keeps_at_most_max_sets_plus_the_shared_sets_plus_68_sets() {
    // MAX_ICMP_TYPES / 2 is the smaller: 16 + 20 + 68.
    for (n, kept) in [(103, 103), (104, 104), (105, 104), (140, 104)] {
        assert_kept(limits(16, 64, 40), n, kept);
    }
    // The division rounds down: 41 / 2 is 20.
    for (n, kept) in [(104, 104), (105, 104)] {
        assert_kept(limits(16, 64, 41), n, kept);
    }
    // MAX_RULES is the smaller: 16 + 32 + 68.
    for (n, kept) in [(115, 115), (116, 116), (117, 116), (200, 116)] {
        assert_kept(limits(16, 32, 4096), n, kept);
    }
}

/// ADR 0002 U2: 3140 sets by default, 1024 + 2048 + 68.
#[test]
fn a_read_with_the_default_limits_keeps_at_most_3140_sets() {
    for (n, kept) in [(3140, 3140), (3141, 3140)] {
        assert_kept(DEFAULT_LIMITS, n, kept);
    }
}

/// One-byte keys, as in a shared ICMP set.
fn icmp_elem_obj(set: &[u8], list: &[u8]) -> Obj {
    let elements: Vec<u8> = list
        .iter()
        .flat_map(|t| attr(1, &attr(1, &attr(1, &[*t]))))
        .collect();
    Obj {
        family: INET,
        attrs: vec![str_attr(1, "surma"), attr(2, &nul(set)), attr(3, &elements)],
    }
}

/// Spec §25 Reading the table: the number of intervals of a shared ICMP set is
/// its number of types.
#[test]
fn a_shared_icmp_set_is_read_with_its_number_of_types() {
    let elements = vec![icmp_elem_obj(b"ICMP_1", &[0, 8, 13])];
    let m = Model {
        sets: vec![set_obj(INET, "surma", b"ICMP_1", SET_CONSTANT)],
        elements: vec![(b"ICMP_1".to_vec(), elements)],
        ..model()
    };
    let (out, _) = read(m);
    assert_eq!(out.sets, [seen_set("ICMP_1", false, 3)]);
}

// ---------------------------------------------------------------------------
// foreign_base_chains (spec §25, §42)
// ---------------------------------------------------------------------------

#[test]
fn foreign_base_chains_counts_other_tables_on_input_and_output() {
    const NETDEV: u8 = 5;
    const BRIDGE: u8 = 7;
    let based = |family, table, hook| chain_obj(family, table, b"c", Some((hook, 0, 1)));
    let m = Model {
        all_chains: vec![
            // Counted.
            based(IP, "filter", 1),
            based(IP6, "filter", 3),
            based(INET, "other", 1),
            based(IP, "surma", 3),
            // Not counted.
            based(INET, "surma", 1),
            based(INET, "surma", 3),
            chain_obj(INET, "other", b"plain", None),
            based(INET, "other", 2),
            based(IP, "filter", 0),
            based(IP, "filter", 4),
            based(BRIDGE, "filter", 1),
            based(ARP, "filter", 1),
            based(NETDEV, "filter", 1),
        ],
        ..model()
    };
    let mut r = rig();
    serve(&mut r, m, honest);
    assert_eq!(r.kernel.foreign_base_chains(), Ok(4));

    let sent = requests(&r);
    assert_eq!(sent.len(), 1);
    let q = &sent[0];
    assert_eq!(
        (q.msg, q.family, q.flags),
        (GETCHAIN, UNSPEC, NLM_F_REQUEST | NLM_F_DUMP)
    );
    assert!(q.attrs.is_empty(), "{:?}", q.attrs);
}

/// ADR 0002 I6: three dumps in all, and the last count is used. The nth dump
/// here lists n chains.
#[test]
fn an_interrupted_chain_count_is_repeated_up_to_three_dumps() {
    for (interrupted, dumps, count) in [(0, 1, 1), (1, 2, 2), (2, 3, 3), (3, 3, 3), (5, 3, 3)] {
        let mut r = rig();
        let mut n = 0;
        serve(&mut r, model(), move |q, _| {
            n += 1;
            let chain = chain_obj(IP, "filter", b"input", Some((1, 0, 1)));
            let mut replies = dump(NEWCHAIN, &vec![chain; n], q.seq);
            if n <= interrupted {
                replies[0][6] |= NLM_F_DUMP_INTR;
            }
            honest(q, replies)
        });
        assert_eq!(r.kernel.foreign_base_chains(), Ok(count), "{interrupted}");
        assert_eq!(requests(&r).len(), dumps, "{interrupted}");
    }
}

// Failures of the count (ADR 0002, `foreign_base_chains`): an error reply is that errno, and any
// other failure, or a defect in any chain of a dump, is an `Err`.

const ARP: u8 = 3;

/// What `foreign_base_chains` returns when the kernel answers its dumps with `tamper`.
fn foreign_chains(
    all_chains: Vec<Obj>,
    tamper: impl FnMut(&Req, Vec<Vec<u8>>) -> Vec<In> + 'static,
) -> Result<u16, QueryError> {
    let mut r = rig();
    let m = Model {
        all_chains,
        ..model()
    };
    serve(&mut r, m, tamper);
    r.kernel.foreign_base_chains()
}

/// A chain that is counted: a base chain of `ip` table `filter` on the input hook.
fn counted_chain() -> Obj {
    chain_obj(IP, "filter", b"good", Some((1, 0, 1)))
}

fn negative_done(q: &Req, errno: i32) -> Vec<u8> {
    nlmsg(
        NLMSG_DONE,
        NLM_F_MULTI,
        q.seq,
        PORT_ID,
        &(-errno).to_le_bytes(),
    )
}

/// Writes an error reply with this errno to the request.
type ErrorForm = fn(&Req, i32) -> Vec<u8>;

/// The two forms of an error reply to a dump: an `NLMSG_ERROR` and a negative `NLMSG_DONE`.
const ERROR_FORMS: [(&str, ErrorForm); 2] = [
    ("NLMSG_ERROR", errno_reply),
    ("negative NLMSG_DONE", negative_done),
];

#[test]
fn an_error_reply_to_a_chain_dump_is_that_errno() {
    for (form, error) in ERROR_FORMS {
        for (sent, reported) in [(13, 13), (70_000, 0)] {
            let result = foreign_chains(vec![counted_chain()], move |q, _| {
                vec![In::Data(error(q, sent))]
            });
            assert_eq!(
                result,
                Err(QueryError { errno: reported }),
                "{form} with errno {sent}"
            );
        }
    }
}

#[test]
fn an_error_reply_to_the_second_chain_dump_is_that_errno() {
    for (form, error) in ERROR_FORMS {
        let mut asked = 0u32;
        let result = foreign_chains(vec![counted_chain()], move |q, mut replies| {
            asked += 1;
            if asked == 1 {
                replies[0][6] |= NLM_F_DUMP_INTR;
                honest(q, replies)
            } else {
                vec![In::Data(error(q, 13))]
            }
        });
        assert_eq!(
            result,
            Err(QueryError { errno: 13 }),
            "{form} to the second dump"
        );
    }
}

#[test]
fn a_chain_dump_that_is_not_the_answer_fails_the_count() {
    for fault in [
        Fault::Silence,
        Fault::WrongSeq,
        Fault::WrongSeqAtTheEnd,
        Fault::WrongType,
        Fault::Truncated,
    ] {
        let result = foreign_chains(vec![counted_chain()], move |_, replies| {
            faulty(fault, replies)
        });
        assert!(
            result.is_err(),
            "{fault:?}: the count must fail, got {result:?}"
        );
    }
}

#[test]
fn a_receive_error_on_the_chain_dump_fails_the_count() {
    let result = foreign_chains(vec![counted_chain()], |_, _| vec![In::Fail(5)]);
    assert!(
        result.is_err(),
        "a receive error on the dump, got {result:?}"
    );
}

/// A chain of this family and table whose `NFTA_CHAIN_HOOK` holds `hook`.
fn chain_with_hook(family: u8, table: &str, hook: Vec<u8>) -> Obj {
    Obj {
        family,
        attrs: vec![
            str_attr(1, table),
            attr(3, &nul(b"bad")),
            attr(4, &hook),
            attr(5, &1u32.to_be_bytes()),
            str_attr(7, "filter"),
        ],
    }
}

/// Chains with a defect, each with a message: in a chain that would be counted, in one that would
/// not (`arp`, or hook number 2), in `inet` table `surma`, and in a chain with no hook.
fn defective_chains() -> Vec<(String, Obj)> {
    let number = || attr(1, &1u32.to_be_bytes());
    let priority = || attr(2, &0u32.to_be_bytes());
    let malformed = || vec![2u8, 0, 1, 0];
    // A hook holding these two attributes one after the other, as `chain_obj` writes them.
    let hook_of = |first: Vec<u8>, second: Vec<u8>| [first, second].concat();
    let mut cases = Vec::new();
    for (family, place) in [(IP, "an ip chain that is counted"), (ARP, "an arp chain")] {
        // Each has one attribute that is good and one whose value is not 4 bytes long. A reader
        // that takes the first 4 bytes, or pads a short value on the left, sees hook number 1
        // or priority 0.
        let number_2 = hook_of(attr(1, &[0, 1]), priority());
        let number_8 = hook_of(attr(1, &[0, 0, 0, 1, 0, 0, 0, 0]), priority());
        let priority_2 = hook_of(number(), attr(2, &[0, 0]));
        let priority_8 = hook_of(number(), attr(2, &[0; 8]));
        let hooks = [
            ("a hook without a priority", number()),
            ("a hook without a number", priority()),
            ("a hook with malformed attributes", malformed()),
            ("a hook number of 2 bytes", number_2),
            ("a hook number of 8 bytes", number_8),
            ("a hook priority of 2 bytes", priority_2),
            ("a hook priority of 8 bytes", priority_8),
        ];
        for (what, hook) in hooks {
            let chain = chain_with_hook(family, "filter", hook);
            cases.push((format!("{what} in {place}"), chain));
        }
        let mut chain = chain_obj(family, "filter", b"bad", Some((1, 0, 1)));
        chain.attrs.push(malformed());
        cases.push((format!("a malformed attribute stream in {place}"), chain));
    }
    let chain = chain_with_hook(INET, "surma", number());
    cases.push((
        "a hook without a priority in an inet chain of table surma".to_string(),
        chain,
    ));
    let chain = chain_with_hook(IP, "filter", attr(1, &2u32.to_be_bytes()));
    cases.push((
        "a hook without a priority on hook number 2 in an ip chain".to_string(),
        chain,
    ));
    let mut chain = chain_obj(IP, "filter", b"bad", None);
    chain.attrs.push(malformed());
    cases.push((
        "a malformed attribute stream in an ip chain without a hook".to_string(),
        chain,
    ));
    cases
}

#[test]
fn a_defect_in_any_chain_of_the_dump_fails_the_count() {
    for (case, bad) in defective_chains() {
        // The good chain comes first: a kernel interface that skips the bad one returns Ok(1).
        let result = foreign_chains(vec![counted_chain(), bad], honest);
        assert!(
            result.is_err(),
            "{case}: the count must fail, got {result:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// The probe with tiny limits (ADR 0002 I2)
// ---------------------------------------------------------------------------

#[test]
fn a_probe_fits_however_small_the_limits_are() {
    let mut r = rig_with(Limits {
        max_sets: 1,
        max_set_elements: 1,
        max_rules: 1,
        max_icmp_types: 1,
    });
    r.command.borrow_mut().reply = Some(|seq| vec![ack(seq)]);
    assert_eq!(run(&mut r, true), Ok(()));
    assert_eq!(r.command.borrow().sent.len(), 1);
}
