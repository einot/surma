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
use surma_nft::{ApplyFailure, Batch, Events, Kernel, NetlinkKernel, Plan, Recv, Socket};

#[derive(Clone)]
enum In {
    Data(Vec<u8>),
    Truncated(Vec<u8>),
    Fail(u16),
}

#[derive(Default)]
struct Wire {
    sent: Vec<Vec<u8>>,
    inbox: VecDeque<In>,
    waits: Vec<bool>,
    send_error: Option<u16>,
    /// Builds the replies to a batch from the seq of its last NEWRULE.
    reply: Option<fn(u32) -> Vec<In>>,
}

struct Sock(Rc<RefCell<Wire>>);

impl Socket for Sock {
    fn send(&mut self, datagram: &[u8]) -> Result<(), u16> {
        let mut w = self.0.borrow_mut();
        w.sent.push(datagram.to_vec());
        if let Some(errno) = w.send_error {
            return Err(errno);
        }
        if let Some(reply) = w.reply {
            let replies = reply(last_rule_seq(datagram));
            w.inbox.extend(replies);
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8], wait: bool) -> Result<Recv, u16> {
        let mut w = self.0.borrow_mut();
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
}

fn rig_with(limits: Limits) -> Rig {
    let command = Rc::new(RefCell::new(Wire::default()));
    let events = Rc::new(RefCell::new(Wire::default()));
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
    }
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
