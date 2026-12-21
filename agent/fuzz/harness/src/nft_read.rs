//! The `nft_read` target: `read_table`, `generation` and
//! `foreign_base_chains` of `NetlinkKernel` against a fake command socket
//! and a model of the transcript (docs/linux-agent-security-spec.md §25
//! "Reading the table", §27, §42; ADR 0002 section 6, revisions R3 and R7,
//! "Read requests").
//!
//! The model walks what the fake recorded, send by send and receive by
//! receive, and derives from the replies the fake gave what the crate had to
//! ask next and what it had to return. A reply the rules do not settle
//! (`Stop::Unspec`) ends the order and result checks of that call; the
//! request checks and the caps always apply.

use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::rc::Rc;

use surma_ipc::ruleset::{Family, Limits};
use surma_nft::{
    Address, BaseChain, Hook, Host, HostConfig, Kernel, NetlinkKernel, Observed, ObservedChain,
    ObservedSet, Policy, QueryError, Recv, Socket,
};

use crate::hex::to_hex;
use crate::netlink as nl;
use crate::nft_events::Forbidden;
use crate::nft_seeds::NftObserved;
use crate::spec::check_tables;

/// The limits of the kernel under test.
pub(crate) const LIMITS: Limits = Limits {
    max_sets: 2,
    max_set_elements: 16,
    max_rules: 8,
    max_icmp_types: 8,
};

/// How much of a table is recorded (spec §25 Reading the table, §34).
const MAX_CHAINS: usize = 64;
const MAX_SETS: usize = 74;
const MAX_COMMENTS: usize = 4;
const MAX_COMMENT_LEN: usize = 255;
/// A name of this many bytes or more is not representable.
const NAME_LIMIT: usize = 256;
const REPLACEMENT: &str = "\u{FFFD}";
const HOOK_LOCAL_IN: u32 = 1;
const HOOK_LOCAL_OUT: u32 = 3;
const SET_ANONYMOUS: u32 = 0x1;
const SET_ELEM_INTERVAL_END: u32 = 0x1;
const NF_DROP: u32 = 0;
const META_CHAIN: &[u8] = b"surma_meta";

/// The host of the kernel under test.
pub(crate) fn host() -> Host {
    let config = HostConfig {
        controller_addresses: vec![Address {
            family: Family::Ipv4,
            addr: [192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        }],
        stream_port: 443,
        enrollment_port: 8443,
        agent_uid: 990,
        failsafe_ssh_from: None,
    };
    match Host::new(config) {
        Ok(h) => h,
        Err(e) => panic!("harness: Host::new failed: {e:?}"),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Table,
    Generation,
    Foreign,
}

/// What the fake command socket does at its next call.
enum Item {
    Datagram {
        bytes: Vec<u8>,
        stamped: bool,
        truncated: bool,
    },
    RecvErr(u16),
    SendErr(u16),
    WouldBlock,
}

/// The result of one call.
#[derive(Debug)]
pub enum CallResult {
    Table(Result<Observed, QueryError>),
    Generation(Result<u32, QueryError>),
    Foreign(Result<u16, QueryError>),
}

/// What a receive gave.
enum Ret {
    Data { bytes: Vec<u8>, truncated: bool },
    WouldBlock,
    Err,
}

/// The transcript of the fake command socket.
enum Ev {
    /// A call of the kernel begins.
    Boundary,
    Send {
        data: Vec<u8>,
        err: Option<u16>,
    },
    Recv {
        wait: bool,
        ret: Ret,
    },
}

struct Shared {
    items: VecDeque<Item>,
    log: Vec<Ev>,
    last_seq: Option<u32>,
}

struct Command(Rc<RefCell<Shared>>);

impl Socket for Command {
    fn send(&mut self, datagram: &[u8]) -> Result<(), u16> {
        let mut s = self.0.borrow_mut();
        let err = match s.items.front() {
            Some(Item::SendErr(e)) => Some(*e),
            _ => None,
        };
        if err.is_some() {
            s.items.pop_front();
        }
        s.last_seq = nl::ne_u32(datagram, 8);
        s.log.push(Ev::Send {
            data: datagram.to_vec(),
            err,
        });
        match err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn recv(&mut self, buf: &mut [u8], wait: bool) -> Result<Recv, u16> {
        let mut s = self.0.borrow_mut();
        let (result, ret) = match s.items.pop_front() {
            Some(Item::Datagram {
                mut bytes,
                stamped,
                truncated,
            }) => {
                if let (true, Some(seq)) = (stamped, s.last_seq) {
                    nl::stamp(&mut bytes, seq);
                }
                let n = bytes.len().min(buf.len());
                if let (Some(dst), Some(src)) = (buf.get_mut(..n), bytes.get(..n)) {
                    dst.copy_from_slice(src);
                }
                let truncated = truncated || bytes.len() > buf.len();
                bytes.truncate(n);
                (
                    Ok(Recv::Data { len: n, truncated }),
                    Ret::Data { bytes, truncated },
                )
            }
            Some(Item::RecvErr(e)) => (Err(e), Ret::Err),
            Some(Item::SendErr(_) | Item::WouldBlock) | None => {
                (Ok(Recv::WouldBlock), Ret::WouldBlock)
            }
        };
        s.log.push(Ev::Recv { wait, ret });
        result
    }
}

/// Layout: `data[0] & 3` is the operation (0 `read_table`, 1 `generation`,
/// 2 `foreign_base_chains`, 3 `read_table` twice into one `Observed`). Then
/// items, by `kind & 7`: 0 a stamped datagram, 1 a raw one, 2 a stamped
/// truncated one, 3 a raw truncated one (each a u16 LE length `L` and
/// `min(L, remaining)` bytes), 4 a receive errno (u16 LE), 5 and 7
/// `WouldBlock`, 6 a send errno (u16 LE). A cut item ends the list.
fn parse(data: &[u8]) -> (Vec<Op>, VecDeque<Item>) {
    let ops = match data.first().copied().unwrap_or(0) & 3 {
        0 => vec![Op::Table],
        1 => vec![Op::Generation],
        2 => vec![Op::Foreign],
        _ => vec![Op::Table, Op::Table],
    };
    let mut items = VecDeque::new();
    let mut rest = data.get(1..).unwrap_or(&[]);
    while let Some((&kind, r)) = rest.split_first() {
        rest = r;
        let kind = kind & 7;
        if kind == 5 || kind == 7 {
            items.push_back(Item::WouldBlock);
            continue;
        }
        let Some((l, r)) = rest.split_first_chunk::<2>() else {
            break;
        };
        let l = u16::from_le_bytes(*l);
        match kind {
            4 => {
                items.push_back(Item::RecvErr(l));
                rest = r;
            }
            6 => {
                items.push_back(Item::SendErr(l));
                rest = r;
            }
            _ => {
                let (d, r) = r.split_at(usize::from(l).min(r.len()));
                items.push_back(Item::Datagram {
                    bytes: d.to_vec(),
                    stamped: kind & 1 == 0,
                    truncated: kind & 2 != 0,
                });
                rest = r;
            }
        }
    }
    (ops, items)
}

/// Everything one run did.
struct Run {
    ops: Vec<Op>,
    results: Vec<CallResult>,
    /// `out` after each `read_table`.
    snapshots: Vec<Observed>,
    log: Vec<Ev>,
}

/// Runs the calls on a `NetlinkKernel` over the fake sockets, as the target
/// does.
fn execute(data: &[u8]) -> Run {
    let (ops, items) = parse(data);
    let shared = Rc::new(RefCell::new(Shared {
        items,
        log: Vec::new(),
        last_seq: None,
    }));
    let host = host();
    let mut kernel = NetlinkKernel::new(
        Command(Rc::clone(&shared)),
        Forbidden("event socket"),
        LIMITS,
        &host,
    );
    let mut observed = Observed::new();
    let mut results = Vec::new();
    let mut snapshots = Vec::new();
    for op in &ops {
        shared.borrow_mut().log.push(Ev::Boundary);
        results.push(match op {
            Op::Table => {
                let r = kernel.read_table(&mut observed);
                snapshots.push(observed.clone());
                CallResult::Table(r.map(|()| observed.clone()))
            }
            Op::Generation => CallResult::Generation(kernel.generation()),
            Op::Foreign => CallResult::Foreign(kernel.foreign_base_chains()),
        });
    }
    let log = std::mem::take(&mut shared.borrow_mut().log);
    Run {
        ops,
        results,
        snapshots,
        log,
    }
}

/// What the model says a call returns.
enum Expect<T> {
    Reads(T),
    /// `Ok` with `inconsistent` true; the other fields are not checked.
    Inconsistent,
    FailsWith(u16),
    Fails,
}

impl<T> Expect<T> {
    fn describe(&self) -> &'static str {
        match self {
            Expect::Reads(_) => "Ok",
            Expect::Inconsistent => "Ok with an inconsistent table",
            Expect::FailsWith(_) => "Err with an errno",
            Expect::Fails => "Err",
        }
    }
}

/// Why the model stops reading a reply: the kernel answered with an error,
/// the read failed, or the rules do not settle what the reply means.
enum Stop {
    /// The kernel answered with an error: its errno.
    ErrReply(u16),
    /// The read fails, with no error reply.
    Failure,
    /// The rules do not settle the reply; the call's order and result are
    /// not checked.
    Unspec,
}

type Res<T> = Result<T, Stop>;

/// The call has an unspecified point; its order and result are not checked.
struct Unspecified;

/// What an `NLMSG_ERROR` in reply to a read request is, by its body: an
/// error reply if it has a readable (4-byte) negative error, whatever its
/// length; any other is a failure.
fn error_stop(body: &[u8]) -> Stop {
    match nl::ne_i32(body, 0) {
        Some(error) if error < 0 => Stop::ErrReply(nl::errno(error)),
        _ => Stop::Failure,
    }
}

/// A request that was sent.
struct Req<'a> {
    msg: u16,
    seq: u32,
    attrs: nl::Attrs<'a>,
}

struct Sent<'a> {
    req: Req<'a>,
    err: Option<u16>,
}

/// The cursor over the transcript of one call.
struct Walk<'a, 'u> {
    data: &'a [u8],
    evs: &'a [Ev],
    pos: usize,
    ctx: Op,
    /// The sequence numbers of every request of this run so far.
    used: &'u mut HashSet<u32>,
}

/// The model of `table inet surma` as read.
struct TableModel {
    obs: Observed,
    /// The chain named by each rule, in kernel order.
    rule_chains: Vec<Vec<u8>>,
    interrupted: bool,
}

/// What the model says `read_table` does, and the chains whose `rules` it
/// does not settle.
struct TableVerdict {
    want: Expect<Observed>,
    /// Indices into the recorded chains, to leave out of the comparison of
    /// `rules`.
    loose: Vec<usize>,
}

impl TableVerdict {
    fn of(want: Expect<Observed>) -> TableVerdict {
        TableVerdict {
            want,
            loose: Vec::new(),
        }
    }
}

/// The recorded chains whose `rules` are not settled: those that share a name
/// with another recorded chain, when a rule names that name. If no rule names
/// it, their `rules` are 0 and stay compared.
fn loose_chains(chains: &[ObservedChain], rule_chains: &[Vec<u8>]) -> Vec<usize> {
    let mut loose = Vec::new();
    for (i, c) in chains.iter().enumerate() {
        let name = c.name.as_bytes();
        let shared = chains.iter().filter(|d| d.name.as_bytes() == name).count() > 1;
        let named = rule_chains.iter().any(|r| r.as_slice() == name);
        if shared && named {
            loose.push(i);
        }
    }
    loose
}

/// Whether the attributes of a request are those of a set element dump: the
/// table's name and the set's name.
fn elem_request(attrs: &[(u16, &[u8])]) -> bool {
    match attrs {
        [(nl::TABLE_NAME, t), (nl::LIST_SET, s)] => *t == nl::SURMA_NUL && s.last() == Some(&0),
        _ => false,
    }
}

impl<'a> Walk<'a, '_> {
    fn fail(&self, what: &str) -> ! {
        panic!("oracle: {what}: {}", to_hex(self.data));
    }

    /// The request checks, for every request of a call.
    fn parse_request(&mut self, data: &'a [u8]) -> Req<'a> {
        let Ok((m, tail)) = nl::split(data) else {
            self.fail("a request is not one framed message");
        };
        if !tail.is_empty() || m.len != data.len() {
            self.fail("a request does not fill its datagram");
        }
        if m.pid != 0 {
            self.fail("a request has a port ID");
        }
        let Some(&[family, version, res_id_high, res_id_low]) = m.body.first_chunk::<4>() else {
            self.fail("a request has no nfgenmsg");
        };
        if version != 0 || res_id_high != 0 || res_id_low != 0 {
            self.fail("a request has a version or a res_id");
        }
        let Some(attrs) = m.body.get(4..).and_then(nl::attrs) else {
            self.fail("the attributes of a request are malformed");
        };
        if m.ty >> 8 != nl::SUBSYS {
            self.fail("a request is not for the nf_tables subsystem");
        }
        if !self.used.insert(m.seq) {
            self.fail("a sequence number was used by two requests");
        }
        let table = [(nl::TABLE_NAME, nl::SURMA_NUL)];
        let msg = m.ty & 0xff;
        let ok = match (msg, self.ctx) {
            (nl::GETGEN, Op::Table | Op::Generation) => {
                m.flags == nl::REQUEST && family == nl::FAMILY_UNSPEC && attrs.is_empty()
            }
            (nl::GETTABLE, Op::Table) => {
                m.flags == nl::REQUEST && family == nl::FAMILY_INET && attrs == table
            }
            (nl::GETCHAIN, Op::Table) => {
                m.flags == nl::REQUEST_DUMP && family == nl::FAMILY_INET && attrs.is_empty()
            }
            (nl::GETCHAIN, Op::Foreign) => {
                m.flags == nl::REQUEST_DUMP && family == nl::FAMILY_UNSPEC && attrs.is_empty()
            }
            (nl::GETRULE | nl::GETSET, Op::Table) => {
                m.flags == nl::REQUEST_DUMP && family == nl::FAMILY_INET && attrs == table
            }
            (nl::GETSETELEM, Op::Table) => {
                m.flags == nl::REQUEST_DUMP && family == nl::FAMILY_INET && elem_request(&attrs)
            }
            _ => false,
        };
        if !ok {
            self.fail(&format!(
                "request type {msg}, flags {:#x}, family {family} is not allowed here",
                m.flags
            ));
        }
        Req {
            msg,
            seq: m.seq,
            attrs,
        }
    }

    /// The next event, which must be a request.
    fn send(&mut self) -> Sent<'a> {
        let evs = self.evs;
        match evs.get(self.pos) {
            Some(Ev::Send { data, err }) => {
                self.pos += 1;
                let req = self.parse_request(data);
                Sent { req, err: *err }
            }
            Some(Ev::Recv { .. } | Ev::Boundary) => {
                self.fail("a request was expected, but the crate received")
            }
            None => self.fail("a request was expected, but the call had ended"),
        }
    }

    /// The next event, which must be a receive that waited.
    fn recv(&mut self) -> &'a Ret {
        let evs = self.evs;
        match evs.get(self.pos) {
            Some(Ev::Recv { wait, ret }) => {
                self.pos += 1;
                if !*wait {
                    self.fail("a receive of a read did not wait");
                }
                ret
            }
            Some(Ev::Send { .. } | Ev::Boundary) => {
                self.fail("a reply was expected, but the crate sent a request")
            }
            None => self.fail("a reply was expected, but the call had ended"),
        }
    }

    /// The call may do nothing more.
    fn end(&self) {
        if self.pos != self.evs.len() {
            self.fail("the crate did more after the call's last request and reply");
        }
    }

    /// After an unspecified point: the request checks and the waits only.
    fn scan_rest(&mut self) {
        let evs = self.evs;
        for ev in evs.get(self.pos..).unwrap_or(&[]) {
            match ev {
                Ev::Send { data, .. } => {
                    let _ = self.parse_request(data);
                }
                Ev::Recv { wait, .. } => {
                    if !*wait {
                        self.fail("a receive of a read did not wait");
                    }
                }
                Ev::Boundary => {}
            }
        }
        self.pos = evs.len();
    }

    /// The datagram of a receive: not truncated and not empty.
    fn datagram(&mut self) -> Res<&'a [u8]> {
        match self.recv() {
            Ret::Data {
                bytes,
                truncated: false,
            } if !bytes.is_empty() => Ok(bytes.as_slice()),
            _ => Err(Stop::Failure),
        }
    }

    /// The attributes of the reply to a get request: one message of the
    /// expected type with the request's sequence number, or an error.
    fn get_reply(&mut self, seq: u32, expected: u16) -> Res<nl::Attrs<'a>> {
        let datagram = self.datagram()?;
        let Ok((m, tail)) = nl::split(datagram) else {
            return Err(Stop::Failure);
        };
        if !tail.is_empty() || m.seq != seq {
            return Err(Stop::Failure);
        }
        if m.ty == nl::ERROR {
            return Err(error_stop(m.body));
        }
        if m.ty != nl::nft(expected) {
            return Err(Stop::Failure);
        }
        m.body.get(4..).and_then(nl::attrs).ok_or(Stop::Failure)
    }

    /// The generation in the reply to a GETGEN.
    fn generation_after(&mut self, sent: &Sent<'a>) -> Res<u32> {
        if sent.err.is_some() {
            return Err(Stop::Failure);
        }
        let attrs = self.get_reply(sent.req.seq, nl::NEWGEN)?;
        if nl::count(&attrs, nl::GEN_ID) > 1 {
            return Err(Stop::Unspec);
        }
        nl::first(&attrs, nl::GEN_ID)
            .and_then(nl::be32)
            .ok_or(Stop::Failure)
    }

    /// The table flags in the reply to a GETTABLE.
    fn table_after(&mut self, sent: &Sent<'a>) -> Res<u32> {
        if sent.err.is_some() {
            return Err(Stop::Failure);
        }
        let attrs = self.get_reply(sent.req.seq, nl::NEWTABLE)?;
        if nl::count(&attrs, nl::TABLE_FLAGS) > 1 {
            return Err(Stop::Unspec);
        }
        match nl::first(&attrs, nl::TABLE_FLAGS) {
            None => Ok(0),
            Some(v) => nl::be32(v).ok_or(Stop::Failure),
        }
    }

    /// Reads a dump up to its `NLMSG_DONE`, giving `visit` the family and the
    /// attribute stream of each message of the expected type. Returns
    /// whether the kernel marked it interrupted.
    fn dump(
        &mut self,
        seq: u32,
        expected: u16,
        visit: &mut dyn FnMut(u8, &'a [u8]) -> Res<()>,
    ) -> Res<bool> {
        let mut interrupted = false;
        loop {
            let mut rest = self.datagram()?;
            while !rest.is_empty() {
                let Ok((m, tail)) = nl::split(rest) else {
                    return Err(Stop::Failure);
                };
                rest = tail;
                if m.seq != seq {
                    return Err(Stop::Failure);
                }
                if m.flags & nl::DUMP_INTR != 0 {
                    interrupted = true;
                }
                match m.ty {
                    nl::ERROR => {
                        if !tail.is_empty() {
                            return Err(Stop::Unspec);
                        }
                        return Err(error_stop(m.body));
                    }
                    nl::DONE => {
                        let Some(error) = nl::ne_i32(m.body, 0) else {
                            return Err(Stop::Unspec);
                        };
                        if error > 0 || !tail.is_empty() {
                            return Err(Stop::Unspec);
                        }
                        if error < 0 {
                            return Err(Stop::ErrReply(nl::errno(error)));
                        }
                        return Ok(interrupted);
                    }
                    ty if ty == nl::nft(expected) && m.body.len() >= 4 => {
                        let family = m.body.first().copied();
                        let (Some(family), Some(stream)) = (family, m.body.get(4..)) else {
                            return Err(Stop::Failure);
                        };
                        visit(family, stream)?;
                    }
                    _ => return Err(Stop::Failure),
                }
            }
        }
    }

    /// `dump` for a request that may have failed to send.
    fn run_dump(
        &mut self,
        sent: &Sent<'a>,
        expected: u16,
        visit: &mut dyn FnMut(u8, &'a [u8]) -> Res<()>,
    ) -> Res<bool> {
        if sent.err.is_some() {
            return Err(Stop::Failure);
        }
        self.dump(sent.req.seq, expected, visit)
    }

    fn walk_table(&mut self) -> Option<TableVerdict> {
        match self.table_inner() {
            Ok(v) => Some(v),
            Err(Unspecified) => {
                self.scan_rest();
                None
            }
        }
    }

    /// `read_table`: GETGEN, GETTABLE, the three dumps and the element dumps,
    /// and GETGEN again.
    fn table_inner(&mut self) -> Result<TableVerdict, Unspecified> {
        let first = self.send();
        if first.req.msg != nl::GETGEN {
            self.fail("the first request of read_table is not GETGEN");
        }
        let g1 = match self.generation_after(&first) {
            Ok(g) => g,
            Err(Stop::Unspec) => return Err(Unspecified),
            Err(Stop::ErrReply(e)) => {
                self.end();
                return Ok(TableVerdict::of(Expect::FailsWith(e)));
            }
            Err(Stop::Failure) => {
                self.end();
                return Ok(TableVerdict::of(Expect::Fails));
            }
        };
        let second = self.send();
        if second.req.msg != nl::GETTABLE {
            self.fail("the second request of read_table is not GETTABLE");
        }
        let mut model = TableModel {
            obs: Observed::new(),
            rule_chains: Vec::new(),
            interrupted: false,
        };
        let outcome = match self.table_after(&second) {
            Err(Stop::Unspec) => return Err(Unspecified),
            Err(Stop::ErrReply(nl::ENOENT)) => Outcome::Absent,
            Err(Stop::ErrReply(e)) => Outcome::Reply(e),
            Err(Stop::Failure) => Outcome::Failure,
            Ok(flags) => {
                model.obs.present = true;
                model.obs.table_flags = flags;
                match self.objects(&mut model) {
                    Ok(()) => Outcome::Done,
                    Err(Stop::Unspec) => return Err(Unspecified),
                    Err(Stop::ErrReply(e)) => Outcome::Reply(e),
                    Err(Stop::Failure) => Outcome::Failure,
                }
            }
        };
        let last = self.send();
        if last.req.msg != nl::GETGEN {
            self.fail("the last request of read_table is not GETGEN");
        }
        let g2 = match self.generation_after(&last) {
            Ok(g) => g,
            Err(Stop::Unspec) => return Err(Unspecified),
            Err(Stop::ErrReply(e)) => {
                self.end();
                return Ok(TableVerdict::of(Expect::FailsWith(e)));
            }
            Err(Stop::Failure) => {
                self.end();
                return Ok(TableVerdict::of(Expect::Fails));
            }
        };
        self.end();
        let changed = g2 != g1;
        Ok(match outcome {
            Outcome::Absent => {
                let mut o = Observed::new();
                o.inconsistent = changed;
                TableVerdict::of(Expect::Reads(o))
            }
            Outcome::Done => {
                for name in &model.rule_chains {
                    let chain = model
                        .obs
                        .chains
                        .iter_mut()
                        .find(|c| c.name.as_bytes() == name.as_slice());
                    if let Some(c) = chain {
                        c.rules = c.rules.saturating_add(1);
                    }
                }
                let loose = loose_chains(&model.obs.chains, &model.rule_chains);
                model.obs.inconsistent = model.interrupted || changed;
                TableVerdict {
                    want: Expect::Reads(model.obs),
                    loose,
                }
            }
            Outcome::Reply(_) if changed => TableVerdict::of(Expect::Inconsistent),
            Outcome::Reply(e) => TableVerdict::of(Expect::FailsWith(e)),
            Outcome::Failure => TableVerdict::of(Expect::Fails),
        })
    }

    /// The chain, rule, set and set element dumps, in the order the crate
    /// sends them. Ends with `Ok` when every dump was read.
    fn objects(&mut self, m: &mut TableModel) -> Res<()> {
        let (mut chains, mut rules, mut sets) = (false, false, false);
        // The named sets whose elements have not been asked for.
        let mut pending: Vec<String> = Vec::new();
        loop {
            if chains && rules && sets && pending.is_empty() {
                return Ok(());
            }
            let sent = self.send();
            match sent.req.msg {
                nl::GETCHAIN if !chains => {
                    chains = true;
                    let mut visit = |f: u8, s: &[u8]| visit_chain(&mut m.obs, f, s);
                    let r = self.run_dump(&sent, nl::NEWCHAIN, &mut visit)?;
                    m.interrupted |= r;
                }
                nl::GETRULE if !rules => {
                    rules = true;
                    let mut visit = |f: u8, s: &[u8]| visit_rule(m, f, s);
                    let r = self.run_dump(&sent, nl::NEWRULE, &mut visit)?;
                    m.interrupted |= r;
                }
                nl::GETSET if !sets => {
                    sets = true;
                    let mut visit = |f: u8, s: &[u8]| visit_set(&mut m.obs, f, s);
                    let r = self.run_dump(&sent, nl::NEWSET, &mut visit)?;
                    m.interrupted |= r;
                    pending = m
                        .obs
                        .sets
                        .iter()
                        .filter(|s| !s.anonymous && !s.name.contains(REPLACEMENT))
                        .map(|s| s.name.clone())
                        .collect();
                    let mut names = pending.clone();
                    names.sort();
                    names.dedup();
                    if names.len() != pending.len() {
                        return Err(Stop::Unspec);
                    }
                }
                nl::GETSETELEM if sets => {
                    let value = sent
                        .req
                        .attrs
                        .get(1)
                        .and_then(|(_, v)| v.strip_suffix(&[0]));
                    let index = value.and_then(|v| pending.iter().position(|p| p.as_bytes() == v));
                    let Some(index) = index else {
                        self.fail("a set element request for a set not asked for");
                    };
                    let name = pending.remove(index);
                    let mut count = 0u32;
                    let mut visit = |f: u8, s: &[u8]| visit_elements(&mut count, f, s);
                    let r = self.run_dump(&sent, nl::NEWSETELEM, &mut visit)?;
                    m.interrupted |= r;
                    let set = m
                        .obs
                        .sets
                        .iter_mut()
                        .find(|s| !s.anonymous && s.name == name);
                    if let Some(s) = set {
                        s.elements = count;
                    }
                }
                _ => self.fail("a request that read_table may not send now"),
            }
        }
    }

    fn walk_generation(&mut self) -> Option<Expect<u32>> {
        let sent = self.send();
        if sent.req.msg != nl::GETGEN {
            self.fail("generation did not send GETGEN");
        }
        let verdict = match self.generation_after(&sent) {
            Ok(g) => Expect::Reads(g),
            Err(Stop::ErrReply(e)) => Expect::FailsWith(e),
            Err(Stop::Failure) => Expect::Fails,
            Err(Stop::Unspec) => {
                self.scan_rest();
                return None;
            }
        };
        self.end();
        Some(verdict)
    }

    /// `foreign_base_chains`: up to three dumps of the chains of all
    /// families. `None` if unspecified. An error reply to a dump fails the
    /// count with its errno, any other failure fails it.
    fn walk_foreign(&mut self) -> Option<Expect<u16>> {
        let mut sent_count = 0u8;
        loop {
            let sent = self.send();
            sent_count += 1;
            if sent.req.msg != nl::GETCHAIN {
                self.fail("foreign_base_chains did not send GETCHAIN");
            }
            let mut count = 0u16;
            let mut visit = |f: u8, s: &[u8]| visit_foreign(&mut count, f, s);
            let verdict = match self.run_dump(&sent, nl::NEWCHAIN, &mut visit) {
                Ok(true) if sent_count < 3 => continue,
                Ok(_) => Expect::Reads(count),
                Err(Stop::Unspec) => {
                    self.scan_rest();
                    return None;
                }
                Err(Stop::ErrReply(e)) => Expect::FailsWith(e),
                Err(Stop::Failure) => Expect::Fails,
            };
            self.end();
            return Some(verdict);
        }
    }
}

/// How the table read ended, before the last GETGEN.
enum Outcome {
    Done,
    Absent,
    Reply(u16),
    Failure,
}

/// The attributes of an object of `table inet surma`; `None` if it is another
/// table's. Family first, then the attributes, then the table name. A
/// malformed stream of an `inet` object fails the read if no table name or
/// only `surma` comes before the defect, because the object may be the
/// table's; if another name comes before it, the outcome is unspecified.
fn table_object(family: u8, stream: &[u8]) -> Res<Option<nl::Attrs<'_>>> {
    if family != nl::FAMILY_INET {
        return Ok(None);
    }
    let (attrs, defect) = nl::attrs_prefix(stream);
    if defect {
        let names = nl::values(&attrs, nl::TABLE_NAME);
        return Err(if names.iter().all(|n| nl::string(n) == nl::SURMA) {
            Stop::Failure
        } else {
            Stop::Unspec
        });
    }
    if nl::count(&attrs, nl::TABLE_NAME) > 1 {
        return Err(Stop::Unspec);
    }
    match nl::first(&attrs, nl::TABLE_NAME) {
        Some(t) if nl::string(t) == nl::SURMA => Ok(Some(attrs)),
        _ => Ok(None),
    }
}

/// A name of the kernel: itself if UTF-8 without a NUL, else U+FFFD.
fn model_name(value: &[u8]) -> Res<String> {
    let bytes = nl::string(value);
    if bytes.len() >= NAME_LIMIT {
        return Err(Stop::Unspec);
    }
    Ok(match std::str::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => text.to_string(),
        _ => REPLACEMENT.to_string(),
    })
}

/// The only attribute of a type: `None` if absent, unspecified if it appears twice. Called
/// where the attribute is consulted, so a duplicate elsewhere does not matter.
fn only<'a>(attrs: &[(u16, &'a [u8])], ty: u16) -> Res<Option<&'a [u8]>> {
    if nl::count(attrs, ty) > 1 {
        return Err(Stop::Unspec);
    }
    Ok(nl::first(attrs, ty))
}

/// The hook number and priority of a nested HOOK attribute.
fn hook_of(hook: &[u8]) -> Res<(u32, u32)> {
    let nested = nl::attrs(hook).ok_or(Stop::Failure)?;
    let number = only(&nested, nl::HOOK_NUM)?
        .and_then(nl::be32)
        .ok_or(Stop::Failure)?;
    let priority = only(&nested, nl::HOOK_PRIORITY)?
        .and_then(nl::be32)
        .ok_or(Stop::Failure)?;
    Ok((number, priority))
}

fn visit_chain(obs: &mut Observed, family: u8, stream: &[u8]) -> Res<()> {
    let Some(attrs) = table_object(family, stream)? else {
        return Ok(());
    };
    let name = only(&attrs, nl::CHAIN_NAME)?.ok_or(Stop::Failure)?;
    let base = match only(&attrs, nl::CHAIN_HOOK)? {
        None => None,
        Some(hook) => {
            let (number, priority) = hook_of(hook)?;
            let policy = match only(&attrs, nl::CHAIN_POLICY)? {
                None => Policy::Accept,
                Some(v) => {
                    if nl::be32(v).ok_or(Stop::Failure)? == NF_DROP {
                        Policy::Drop
                    } else {
                        Policy::Accept
                    }
                }
            };
            let hook = match number {
                HOOK_LOCAL_IN => Hook::Input,
                HOOK_LOCAL_OUT => Hook::Output,
                n => Hook::Other(n),
            };
            Some(BaseChain {
                hook,
                priority: i32::from_ne_bytes(priority.to_ne_bytes()),
                policy,
            })
        }
    };
    if obs.chains.len() < MAX_CHAINS {
        obs.chains.push(ObservedChain {
            name: model_name(name)?,
            base,
            rules: 0,
        });
    }
    Ok(())
}

/// Oracle for the recorded rule comment: spec §25 (Comments, log prefixes and the marker);
/// ADR 0002 (`read_table`, `meta_comments`): exactly one type-0 TLV whose length byte equals
/// the rest and whose text ends with a NUL.
fn comment_text(userdata: Option<&[u8]>) -> Vec<u8> {
    let Some([0, len, value @ ..]) = userdata else {
        return Vec::new();
    };
    match value.split_last() {
        Some((0, text)) if usize::from(*len) == value.len() => text.to_vec(),
        _ => Vec::new(),
    }
}

fn visit_rule(m: &mut TableModel, family: u8, stream: &[u8]) -> Res<()> {
    let Some(attrs) = table_object(family, stream)? else {
        return Ok(());
    };
    let chain = nl::string(only(&attrs, nl::RULE_CHAIN)?.ok_or(Stop::Failure)?);
    m.rule_chains.push(chain.to_vec());
    if chain == META_CHAIN && m.obs.meta_comments.len() < MAX_COMMENTS {
        m.obs
            .meta_comments
            .push(comment_text(only(&attrs, nl::RULE_USERDATA)?));
    }
    Ok(())
}

fn visit_set(obs: &mut Observed, family: u8, stream: &[u8]) -> Res<()> {
    let Some(attrs) = table_object(family, stream)? else {
        return Ok(());
    };
    let name = only(&attrs, nl::SET_NAME)?.ok_or(Stop::Failure)?;
    let flags = match only(&attrs, nl::SET_FLAGS)? {
        None => 0,
        Some(v) => nl::be32(v).ok_or(Stop::Failure)?,
    };
    if obs.sets.len() < MAX_SETS {
        obs.sets.push(ObservedSet {
            name: model_name(name)?,
            anonymous: flags & SET_ANONYMOUS != 0,
            elements: 0,
        });
    }
    Ok(())
}

/// Counts the elements of a NEWSETELEM that do not end an interval.
fn visit_elements(count: &mut u32, family: u8, stream: &[u8]) -> Res<()> {
    let Some(attrs) = table_object(family, stream)? else {
        return Ok(());
    };
    let Some(list) = only(&attrs, nl::LIST_ELEMENTS)? else {
        return Ok(());
    };
    for (ty, element) in nl::attrs(list).ok_or(Stop::Failure)? {
        if ty != nl::LIST_ELEM {
            return Err(Stop::Unspec);
        }
        let element = nl::attrs(element).ok_or(Stop::Failure)?;
        let flags = match only(&element, nl::ELEM_FLAGS)? {
            None => 0,
            Some(v) => nl::be32(v).ok_or(Stop::Failure)?,
        };
        if flags & SET_ELEM_INTERVAL_END == 0 {
            *count = count.saturating_add(1);
        }
    }
    Ok(())
}

/// Oracle for a foreign base chain: spec §25 (Reading the table, last paragraph) and §42;
/// ADR 0002 (`foreign_base_chains`): hook 1 or 3, family inet/ip/ip6, not table `inet surma`.
fn is_foreign_base_chain(family: u8, hook: Option<u32>, table: Option<&[u8]>) -> bool {
    let on_our_hooks = matches!(hook, Some(1 | 3));
    let family_ok = matches!(family, nl::FAMILY_INET | nl::FAMILY_IPV4 | nl::FAMILY_IPV6);
    let ours = family == nl::FAMILY_INET && table.map(nl::string) == Some(nl::SURMA);
    on_our_hooks && family_ok && !ours
}

/// The numbers and the priorities of one HOOK attribute.
struct HookParts<'a> {
    numbers: Vec<&'a [u8]>,
    priorities: Vec<&'a [u8]>,
}

/// The parts of a HOOK attribute; `None` if its stream is malformed.
fn hook_parts(hook: &[u8]) -> Option<HookParts<'_>> {
    let nested = nl::attrs(hook)?;
    Some(HookParts {
        numbers: nl::values(&nested, nl::HOOK_NUM),
        priorities: nl::values(&nested, nl::HOOK_PRIORITY),
    })
}

/// A lone value that is not 4 bytes long.
fn lone_bad(values: &[&[u8]]) -> bool {
    matches!(values, [v] if nl::be32(v).is_none())
}

/// Two or more values, one of which is not 4 bytes long.
fn copy_bad(values: &[&[u8]]) -> bool {
    values.len() >= 2 && values.iter().any(|v| nl::be32(v).is_none())
}

/// A HOOK is defective if its stream is malformed, if the number or the
/// priority is missing, or if one that appears once is not 4 bytes long.
fn defective(hook: Option<&HookParts<'_>>) -> bool {
    let Some(parts) = hook else {
        return true;
    };
    parts.numbers.is_empty()
        || parts.priorities.is_empty()
        || lone_bad(&parts.numbers)
        || lone_bad(&parts.priorities)
}

/// A HOOK whose number or priority appears twice, with a copy that is not 4
/// bytes long.
fn bad_copy(hook: Option<&HookParts<'_>>) -> bool {
    hook.is_some_and(|p| copy_bad(&p.numbers) || copy_bad(&p.priorities))
}

/// Counts the base chains of other tables on the helper's hooks, by the
/// first step that applies (ADR 0003, D4 and assumption 41). Every step
/// looks at the whole stream, so the order of the attributes never matters.
fn visit_foreign(count: &mut u16, family: u8, stream: &[u8]) -> Res<()> {
    // 1. A malformed stream fails the count.
    let attrs = nl::attrs(stream).ok_or(Stop::Failure)?;
    let hooks: Vec<Option<HookParts<'_>>> = nl::values(&attrs, nl::CHAIN_HOOK)
        .into_iter()
        .map(hook_parts)
        .collect();
    // 2. So does a lone HOOK that is defective.
    if hooks.len() == 1 && hooks.iter().any(|h| defective(h.as_ref())) {
        return Err(Stop::Failure);
    }
    // 3. Several HOOKs of which one is defective, or a copy of a number or a
    // priority that is not 4 bytes long, is unspecified.
    let several_defective = hooks.len() >= 2 && hooks.iter().any(|h| defective(h.as_ref()));
    if several_defective || hooks.iter().any(|h| bad_copy(h.as_ref())) {
        return Err(Stop::Unspec);
    }
    // 4. A chain that the facts it surely has exclude is not counted. A
    // hook number that is not sure is taken to be on the helper's hooks, and
    // a table name that is not sure to be a single one is taken to be absent.
    let names = nl::values(&attrs, nl::TABLE_NAME);
    let number = match hooks.as_slice() {
        [] => None,
        [Some(p)] if p.numbers.len() == 1 => p.numbers.first().copied().and_then(nl::be32),
        _ => Some(1),
    };
    let table = match names.as_slice() {
        [name] if family == nl::FAMILY_INET => Some(*name),
        _ => None,
    };
    if !is_foreign_base_chain(family, number, table) {
        return Ok(());
    }
    // 5. A HOOK, a number, a priority or (in family inet) a table name that
    // appears twice is unspecified.
    let twice = hooks.len() >= 2
        || hooks
            .iter()
            .flatten()
            .any(|p| p.numbers.len() >= 2 || p.priorities.len() >= 2)
        || (family == nl::FAMILY_INET && names.len() >= 2);
    if twice {
        return Err(Stop::Unspec);
    }
    // 6. Otherwise it is counted.
    *count = count.saturating_add(1);
    Ok(())
}

/// The fields of two tables that differ, as numbers only: names come from
/// the input and are not printed.
fn observed_diff(got: &Observed, want: &Observed) -> String {
    let mut parts = Vec::new();
    if got.present != want.present {
        parts.push("present");
    }
    if got.table_flags != want.table_flags {
        parts.push("table_flags");
    }
    if got.chains != want.chains {
        parts.push("chains");
    }
    if got.sets != want.sets {
        parts.push("sets");
    }
    if got.meta_comments != want.meta_comments {
        parts.push("meta_comments");
    }
    if got.inconsistent != want.inconsistent {
        parts.push("inconsistent");
    }
    format!(
        "{} (chains {} against {}, sets {} against {}, comments {} against {})",
        parts.join(", "),
        got.chains.len(),
        want.chains.len(),
        got.sets.len(),
        want.sets.len(),
        got.meta_comments.len(),
        want.meta_comments.len()
    )
}

fn number_diff<T: std::fmt::Display>(got: &T, want: &T) -> String {
    format!("{got} against {want}")
}

/// Compares what a call returned with the model.
fn check<T: PartialEq>(
    data: &[u8],
    what: &str,
    want: Expect<T>,
    got: &Result<T, QueryError>,
    diff: fn(&T, &T) -> String,
    inconsistent: fn(&T) -> bool,
) {
    match (want, got) {
        (Expect::Fails, Err(_)) => {}
        (Expect::FailsWith(e), Err(q)) => oracle!(
            q.errno == e,
            "{what} failed with errno {}, the model says {e}: {}",
            q.errno,
            to_hex(data)
        ),
        (Expect::Reads(w), Ok(g)) => oracle!(
            *g == w,
            "{what} gave a result that differs from the model's: {}: {}",
            diff(g, &w),
            to_hex(data)
        ),
        (Expect::Inconsistent, Ok(g)) => oracle!(
            inconsistent(g),
            "{what} did not report an inconsistent read: {}",
            to_hex(data)
        ),
        (w, g) => panic!(
            "oracle: {what} {} where the model says {}: {}",
            if g.is_ok() { "succeeded" } else { "failed" },
            w.describe(),
            to_hex(data)
        ),
    }
}

/// The caps of a table read (spec §25 Reading the table, §34).
fn check_caps(data: &[u8], o: &Observed) {
    oracle!(
        o.chains.len() <= MAX_CHAINS,
        "{} chains were recorded: {}",
        o.chains.len(),
        to_hex(data)
    );
    oracle!(
        o.sets.len() <= MAX_SETS,
        "{} sets were recorded: {}",
        o.sets.len(),
        to_hex(data)
    );
    oracle!(
        o.meta_comments.len() <= MAX_COMMENTS,
        "{} comments were recorded: {}",
        o.meta_comments.len(),
        to_hex(data)
    );
    oracle!(
        o.meta_comments.iter().all(|c| c.len() <= MAX_COMMENT_LEN),
        "a comment of more than {MAX_COMMENT_LEN} bytes was recorded: {}",
        to_hex(data)
    );
}

/// Takes the `rules` of the chains at the indices `loose` from `got`, so that
/// they are not compared with the model's.
fn mask_rules(want: &mut Observed, got: &Observed, loose: &[usize]) {
    for &i in loose {
        if let (Some(w), Some(g)) = (want.chains.get_mut(i), got.chains.get(i)) {
            w.rules = g.rules;
        }
    }
}

fn verify(data: &[u8], run: &Run) {
    for o in &run.snapshots {
        check_caps(data, o);
    }
    let mut used = HashSet::new();
    let segments = run.log.split(|e| matches!(e, Ev::Boundary)).skip(1);
    for ((op, result), evs) in run.ops.iter().zip(&run.results).zip(segments) {
        let mut w = Walk {
            data,
            evs,
            pos: 0,
            ctx: *op,
            used: &mut used,
        };
        match result {
            CallResult::Table(got) => {
                if let Some(TableVerdict { mut want, loose }) = w.walk_table() {
                    // The `rules` of chains that share a name are not compared.
                    if let (Expect::Reads(table), Ok(read)) = (&mut want, got) {
                        mask_rules(table, read, &loose);
                    }
                    check(data, "read_table", want, got, observed_diff, |o| {
                        o.inconsistent
                    });
                }
            }
            CallResult::Generation(got) => {
                if let Some(want) = w.walk_generation() {
                    check(data, "generation", want, got, number_diff, |_| false);
                }
            }
            CallResult::Foreign(got) => {
                if let Some(want) = w.walk_foreign() {
                    check(data, "foreign_base_chains", want, got, number_diff, |_| {
                        false
                    });
                }
            }
        }
    }
}

/// `nft_read`: `read_table`, `generation` or `foreign_base_chains` over a
/// fake command socket, against the model of the transcript. Returns the
/// calls' results, for the corpus tool's check of a seed.
pub fn nft_read(data: &[u8]) -> NftObserved {
    check_tables();
    let run = execute(data);
    verify(data, &run);
    NftObserved::Read(run.results)
}
