//! Shared fixtures for the `surma-agent-core` integration tests (ADR 0004 D4,
//! D8, D9; spec §9, §20; ARCHITECTURE.md §24.1, §25.1, §25.3).
//!
//! It provides the vector file loader and the address and prefix helpers.
//! Expected values come from the spec and the ADR, never from the crate under
//! test.

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fmt::Write as _;

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

use surma_agent_core::{
    Answer, ChannelIo, HelperBackend, HelperIo, Notice, Phase, Received, Saved, SavedRuleset,
    ServiceStatus,
};
use surma_ipc::ruleset::{DEFAULT_LIMITS, Family, Prefix, PublicKey};
use surma_ipc::{
    ApplyError, Backend, Config, MAX_IPC_MESSAGE, Operation, RulesetView, StartupReason, Status,
    TableState, TableView, Transport,
};
use surma_nft::{
    Address, ApplyFailure, Batch, Events, Host, HostConfig, Kernel, Millis, Observed, QueryError,
};

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/ruleset/vectors.txt"
));

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn hex_of(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        write!(s, "{x:02x}").unwrap();
    }
    s
}

fn vector_field(name: &str, field: &str) -> &'static str {
    let head = format!("vector {name}");
    let prefix = format!("{field} ");
    VECTORS
        .lines()
        .skip_while(|l| *l != head)
        .take_while(|l| *l != "end")
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {field} in vector {name}"))
}

pub fn vector_bytes(name: &str) -> Vec<u8> {
    hex(vector_field(name, "ruleset"))
}

pub fn vector_signature(name: &str) -> Vec<u8> {
    hex(vector_field(name, "signature"))
}

pub fn vector_digest(name: &str) -> [u8; 32] {
    hex(vector_field(name, "digest")).try_into().unwrap()
}

/// The saved file of a vector: the ruleset bytes, then its signature.
pub fn file_of(name: &str) -> Vec<u8> {
    let mut file = vector_bytes(name);
    file.extend_from_slice(&vector_signature(name));
    file
}

/// The saved ruleset of vector `minimal`.
pub fn saved_minimal() -> SavedRuleset {
    SavedRuleset::new(file_of("minimal")).unwrap()
}

/// What the client holds of `ruleset.bin`.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Present,
    Missing,
    Invalid,
}

/// An `Answer` (ADR 0004 D7 Answers).
pub fn ans(phase: Phase, operation: Operation, status: u8, reason: u8, detail: u16) -> Answer {
    Answer {
        phase,
        operation,
        status,
        reason,
        detail,
    }
}

pub fn saved_of(kind: Kind) -> Saved {
    match kind {
        Kind::Present => Saved::Present(saved_minimal()),
        Kind::Missing => Saved::Missing,
        Kind::Invalid => Saved::Invalid,
    }
}

/// The `key <id>` line of the vector file.
pub fn vector_key(id: u8) -> [u8; 32] {
    let prefix = format!("key {id} ");
    let line = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no key {id}"));
    hex(line).try_into().unwrap()
}

/// An IPv4 address in the 16-byte form of spec §20.
pub fn a4(a: [u8; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&a);
    out
}

/// An IPv6 address from its eight groups.
pub fn a6(groups: [u16; 8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (chunk, g) in out.chunks_mut(2).zip(groups) {
        chunk.copy_from_slice(&g.to_be_bytes());
    }
    out
}

pub fn v4(a: [u8; 4]) -> Address {
    Address {
        family: Family::Ipv4,
        addr: a4(a),
    }
}

pub fn v6(addr: [u8; 16]) -> Address {
    Address {
        family: Family::Ipv6,
        addr,
    }
}

pub fn prefix4(a: [u8; 4], len: u8) -> Prefix {
    Prefix {
        family: Family::Ipv4,
        len,
        addr: a4(a),
    }
}

pub fn prefix6(addr: [u8; 16], len: u8) -> Prefix {
    Prefix {
        family: Family::Ipv6,
        len,
        addr,
    }
}

// ---------------------------------------------------------------------------
// Constants from the spec (§17, §19, §24)
// ---------------------------------------------------------------------------

/// Session ID S of spec §24.
pub const SESSION: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
pub const ZERO16: [u8; 16] = [0; 16];
/// Host ID of vector `minimal` (spec §24 "Common setup").
pub const HOST_ID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

pub const OP_HELLO: u8 = 0x01;
pub const OP_PING: u8 = 0x02;
pub const OP_GET_STATUS: u8 = 0x03;
pub const OP_SYNC_BEGIN: u8 = 0x10;
pub const OP_SYNC_SET: u8 = 0x11;
pub const OP_SYNC_ELEMENT: u8 = 0x12;
pub const OP_SYNC_RULE: u8 = 0x13;
pub const OP_SYNC_COMMIT: u8 = 0x14;
pub const OP_STARTUP_COMPLETE: u8 = 0x20;
pub const OP_FAILSAFE_ENTER: u8 = 0x21;

pub const ST_OK: u8 = 0;
pub const ST_BAD_MESSAGE: u8 = 1;
pub const ST_BAD_SESSION: u8 = 5;
pub const ST_BAD_REQUEST_ID: u8 = 6;
pub const ST_BAD_STATE: u8 = 7;
pub const ST_BAD_LENGTH: u8 = 8;
pub const ST_BAD_PAYLOAD: u8 = 9;
pub const ST_REJECTED: u8 = 10;
pub const ST_UNSUPPORTED: u8 = 11;
pub const ST_APPLY_FAILED: u8 = 12;

// ---------------------------------------------------------------------------
// Message builders (layout of spec §17)
// ---------------------------------------------------------------------------

/// A well-framed request: version 1, flags 0.
pub fn msg(op: u8, session: [u8; 16], id: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![1, op, 0, 0];
    v.extend_from_slice(&session);
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// A well-framed request in session S.
pub fn rq(op: u8, id: u64, payload: &[u8]) -> Vec<u8> {
    msg(op, SESSION, id, payload)
}

pub fn hello_payload(protocol_version: u16, session: [u8; 16]) -> Vec<u8> {
    let mut v = protocol_version.to_le_bytes().to_vec();
    v.extend_from_slice(&session);
    v
}

/// HELLO as in spec §24 E1: zero header session, payload (1, S).
pub fn hello_msg(id: u64) -> Vec<u8> {
    msg(OP_HELLO, ZERO16, id, &hello_payload(1, SESSION))
}

/// A response with the given status triple and body (spec §17).
pub fn resp(
    op: u8,
    session: [u8; 16],
    id: u64,
    (status, reason, detail): (u8, u8, u16),
    body: &[u8],
) -> Vec<u8> {
    let mut v = vec![1, op, 0, 0];
    v.extend_from_slice(&session);
    v.extend_from_slice(&id.to_le_bytes());
    let len = 4 + body.len();
    v.extend_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
    v.push(status);
    v.push(reason);
    v.extend_from_slice(&detail.to_le_bytes());
    v.extend_from_slice(body);
    v
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

pub fn keys() -> Vec<(u8, PublicKey)> {
    vec![(1, PublicKey::from_bytes(&vector_key(1)).unwrap())]
}

/// The "Common setup" of spec §24: host ID, key 1, default limits.
pub fn config() -> Config {
    Config {
        host_id: HOST_ID,
        keys: keys(),
        limits: DEFAULT_LIMITS,
        failsafe_configured: false,
    }
}

pub fn config_failsafe() -> Config {
    let mut c = config();
    c.failsafe_configured = true;
    c
}

/// A host with a failsafe policy.
pub fn host() -> Host {
    Host::new(HostConfig {
        controller_addresses: vec![v4([10, 46, 10, 5])],
        stream_port: 9444,
        enrollment_port: 9443,
        agent_uid: 64999,
        failsafe_ssh_from: Some(vec![prefix4([10, 46, 99, 0], 24)]),
    })
    .unwrap()
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// A Status with the given `table_state` and otherwise plain values.
pub fn status(table_state: u8) -> Status {
    Status {
        active_generation: 0,
        enforcement_mode: 0,
        table_state,
        protected: false,
        failsafe_active: false,
        restore_count: 0,
        drift_detected: false,
        foreign_base_chains: 0,
        kernel_generation: 0,
        ruleset_digest: [0; 32],
        helper_schema: 1,
        format_version: 1,
        supported_features: 0,
        max_sets: 1024,
        max_set_elements: 16384,
        max_rules: 4096,
        max_icmp_types: 4096,
    }
}

pub fn clone_status(s: &Status) -> Status {
    Status {
        active_generation: s.active_generation,
        enforcement_mode: s.enforcement_mode,
        table_state: s.table_state,
        protected: s.protected,
        failsafe_active: s.failsafe_active,
        restore_count: s.restore_count,
        drift_detected: s.drift_detected,
        foreign_base_chains: s.foreign_base_chains,
        kernel_generation: s.kernel_generation,
        ruleset_digest: s.ruleset_digest,
        helper_schema: s.helper_schema,
        format_version: s.format_version,
        supported_features: s.supported_features,
        max_sets: s.max_sets,
        max_set_elements: s.max_set_elements,
        max_rules: s.max_rules,
        max_icmp_types: s.max_icmp_types,
    }
}

// ---------------------------------------------------------------------------
// Mock Backend
// ---------------------------------------------------------------------------

/// A fake kernel and helper behind the `Backend` interface. `GET_STATUS`
/// reports `status`, not `table_state`.
pub struct Mock {
    pub table_state: TableState,
    pub marker_generation: u64,
    pub marker_digest: [u8; 32],
    pub failsafe_active: bool,
    pub status: Status,
    pub commits: usize,
    pub startups: Vec<StartupReason>,
    pub enters: usize,
    pub leaves: usize,
    pub status_calls: usize,
}

impl Mock {
    /// Table absent, failsafe inactive, the kernel accepts every batch, and a
    /// Status that reports the table present.
    pub fn new() -> Mock {
        Mock {
            table_state: TableState::Absent,
            marker_generation: 0,
            marker_digest: [0; 32],
            failsafe_active: false,
            status: status(1),
            commits: 0,
            startups: Vec::new(),
            enters: 0,
            leaves: 0,
            status_calls: 0,
        }
    }
}

impl Default for Mock {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for Mock {
    fn table(&mut self) -> TableView {
        TableView {
            state: self.table_state,
            generation: self.marker_generation,
            digest: self.marker_digest,
            failsafe_active: self.failsafe_active,
        }
    }

    fn commit(&mut self, _ruleset: &RulesetView<'_>) -> Result<(), ApplyError> {
        self.commits += 1;
        self.failsafe_active = false;
        Ok(())
    }

    fn startup_complete(&mut self, reason: StartupReason) {
        self.startups.push(reason);
    }

    fn failsafe_enter(&mut self) -> Result<(), ApplyError> {
        self.enters += 1;
        self.failsafe_active = true;
        Ok(())
    }

    fn failsafe_leave(&mut self, _committed: &RulesetView<'_>) -> Result<(), ApplyError> {
        self.leaves += 1;
        self.failsafe_active = false;
        Ok(())
    }

    fn status(&mut self) -> Status {
        self.status_calls += 1;
        clone_status(&self.status)
    }
}

// ---------------------------------------------------------------------------
// Shared log, fake backend
// ---------------------------------------------------------------------------

/// Events of one test in the order they happened: `recv`, `send`,
/// `notify:<Notice>` (its `Debug` form), `service` and `backend:<method>`.
pub type Log = Rc<RefCell<Vec<String>>>;

pub fn new_log() -> Log {
    Rc::new(RefCell::new(Vec::new()))
}

pub fn log_of(log: &Log) -> Vec<String> {
    log.borrow().clone()
}

/// A `Backend` method of `FakeBackend` (and `service`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Service,
    Table,
    Commit,
    StartupComplete,
    FailsafeEnter,
    FailsafeLeave,
    Status,
}

/// A `HelperBackend` around `Mock`. `service` records its call, advances the
/// shared clock by `advance_on_service` and then clears `deadline`.
pub struct FakeBackend {
    pub mock: Mock,
    pub log: Log,
    pub clock: Rc<Cell<u64>>,
    pub advance_on_service: u64,
    /// The clock at each `service` call.
    pub service_calls: Vec<u64>,
    pub deadline: Option<Millis>,
    pub ready: bool,
    pub fatal: bool,
    /// Becomes fatal when this method is called.
    pub fatal_on: Option<Method>,
    /// Becomes ready when this method is called.
    pub ready_on: Option<Method>,
}

impl FakeBackend {
    pub fn new(clock: &Rc<Cell<u64>>, log: &Log) -> FakeBackend {
        FakeBackend {
            mock: Mock::new(),
            log: Rc::clone(log),
            clock: Rc::clone(clock),
            advance_on_service: 0,
            service_calls: Vec::new(),
            deadline: None,
            ready: false,
            fatal: false,
            fatal_on: None,
            ready_on: None,
        }
    }

    fn touch(&mut self, method: Method, name: &str) {
        self.log.borrow_mut().push(format!("backend:{name}"));
        if self.fatal_on == Some(method) {
            self.fatal = true;
        }
        if self.ready_on == Some(method) {
            self.ready = true;
        }
    }
}

impl Backend for FakeBackend {
    fn table(&mut self) -> TableView {
        self.touch(Method::Table, "table");
        self.mock.table()
    }

    fn commit(&mut self, ruleset: &RulesetView<'_>) -> Result<(), ApplyError> {
        self.touch(Method::Commit, "commit");
        self.mock.commit(ruleset)
    }

    fn startup_complete(&mut self, reason: StartupReason) {
        self.touch(Method::StartupComplete, "startup_complete");
        self.mock.startup_complete(reason);
    }

    fn failsafe_enter(&mut self) -> Result<(), ApplyError> {
        self.touch(Method::FailsafeEnter, "failsafe_enter");
        self.mock.failsafe_enter()
    }

    fn failsafe_leave(&mut self, committed: &RulesetView<'_>) -> Result<(), ApplyError> {
        self.touch(Method::FailsafeLeave, "failsafe_leave");
        self.mock.failsafe_leave(committed)
    }

    fn status(&mut self) -> Status {
        self.touch(Method::Status, "status");
        self.mock.status()
    }
}

impl HelperBackend for FakeBackend {
    fn service(&mut self, now: Millis, _committed: Option<&RulesetView<'_>>) {
        self.log.borrow_mut().push("service".to_string());
        self.service_calls.push(now.0);
        if self.fatal_on == Some(Method::Service) {
            self.fatal = true;
        }
        if self.ready_on == Some(Method::Service) {
            self.ready = true;
        }
        self.clock.set(self.clock.get() + self.advance_on_service);
        self.deadline = None;
    }

    fn next_deadline(&self) -> Option<Millis> {
        self.deadline
    }

    fn ready(&self) -> bool {
        self.ready
    }

    fn is_fatal(&self) -> bool {
        self.fatal
    }
}

// ---------------------------------------------------------------------------
// Fake io
// ---------------------------------------------------------------------------

/// A scripted result of `recv`.
pub enum Scripted {
    Message(Vec<u8>, Transport),
    Nothing,
    Closed,
    Errno(u16),
}

pub type Queue = Rc<RefCell<VecDeque<Vec<u8>>>>;

/// `ChannelIo` and `HelperIo` over a shared clock. A `recv` takes the next
/// scripted result of `inbox`; with none left, a message from `link_in` (as
/// `Transport::CLEAN`) or `Nothing`. A `send` is recorded and goes to
/// `link_out`.
pub struct FakeIo {
    pub clock: Rc<Cell<u64>>,
    pub log: Log,
    pub inbox: VecDeque<Scripted>,
    pub sent: Vec<Vec<u8>>,
    /// The clock at each send.
    pub sent_at: Vec<u64>,
    pub send_script: VecDeque<Result<(), u16>>,
    /// The notices that succeeded.
    pub notices: Vec<Notice>,
    /// Every notify call, with the clock.
    pub attempts: Vec<(u64, Notice)>,
    pub ready_script: VecDeque<Result<(), u16>>,
    pub ready_default: Result<(), u16>,
    pub watchdog_script: VecDeque<Result<(), u16>>,
    pub watchdog_default: Result<(), u16>,
    /// The results of the next `ExtendStart` attempts; then `extend_default`.
    pub extend_script: VecDeque<Result<(), u16>>,
    pub extend_default: Result<(), u16>,
    /// The results of the next `Status` attempts; then `status_default`.
    pub status_script: VecDeque<Result<(), u16>>,
    pub status_default: Result<(), u16>,
    pub link_in: Option<Queue>,
    pub link_out: Option<Queue>,
}

impl FakeIo {
    pub fn new(clock: &Rc<Cell<u64>>, log: &Log) -> FakeIo {
        FakeIo {
            clock: Rc::clone(clock),
            log: Rc::clone(log),
            inbox: VecDeque::new(),
            sent: Vec::new(),
            sent_at: Vec::new(),
            send_script: VecDeque::new(),
            notices: Vec::new(),
            attempts: Vec::new(),
            ready_script: VecDeque::new(),
            ready_default: Ok(()),
            watchdog_script: VecDeque::new(),
            watchdog_default: Ok(()),
            extend_script: VecDeque::new(),
            extend_default: Ok(()),
            status_script: VecDeque::new(),
            status_default: Ok(()),
            link_in: None,
            link_out: None,
        }
    }

    fn next_from_peer(&mut self) -> Scripted {
        let queue = self.link_in.as_ref();
        match queue.and_then(|q| q.borrow_mut().pop_front()) {
            Some(m) => Scripted::Message(m, Transport::CLEAN),
            None => Scripted::Nothing,
        }
    }

    /// Queues a message that arrives with a clean transport.
    pub fn push(&mut self, message: Vec<u8>) {
        self.inbox
            .push_back(Scripted::Message(message, Transport::CLEAN));
    }

    pub fn count(&self, notice: Notice) -> usize {
        self.notices.iter().filter(|n| **n == notice).count()
    }

    /// How many times `notify` was called with `notice`.
    pub fn tries(&self, notice: Notice) -> usize {
        self.attempts.iter().filter(|(_, n)| *n == notice).count()
    }

    /// Every ExtendStart attempt: (clock, the notice's milliseconds).
    pub fn extends(&self) -> Vec<(u64, u64)> {
        self.attempts
            .iter()
            .filter_map(|(t, n)| match n {
                Notice::ExtendStart(by) => Some((*t, by.0)),
                _ => None,
            })
            .collect()
    }

    /// Every Status attempt: (clock, status).
    pub fn statuses(&self) -> Vec<(u64, ServiceStatus)> {
        self.attempts
            .iter()
            .filter_map(|(t, n)| match n {
                Notice::Status(status) => Some((*t, *status)),
                _ => None,
            })
            .collect()
    }
}

impl ChannelIo for FakeIo {
    fn now(&mut self) -> Millis {
        Millis(self.clock.get())
    }

    fn recv(&mut self, buf: &mut [u8; MAX_IPC_MESSAGE]) -> Result<Received, u16> {
        self.log.borrow_mut().push("recv".to_string());
        let next = match self.inbox.pop_front() {
            Some(s) => s,
            None => self.next_from_peer(),
        };
        match next {
            Scripted::Message(bytes, transport) => {
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(Received::Message {
                    len: bytes.len(),
                    transport,
                })
            }
            Scripted::Nothing => Ok(Received::Nothing),
            Scripted::Closed => Ok(Received::Closed),
            Scripted::Errno(e) => Err(e),
        }
    }

    fn send(&mut self, message: &[u8]) -> Result<(), u16> {
        self.log.borrow_mut().push("send".to_string());
        self.sent.push(message.to_vec());
        self.sent_at.push(self.clock.get());
        if let Some(q) = &self.link_out {
            q.borrow_mut().push_back(message.to_vec());
        }
        self.send_script.pop_front().unwrap_or(Ok(()))
    }
}

impl HelperIo for FakeIo {
    fn notify(&mut self, notice: Notice) -> Result<(), u16> {
        self.log.borrow_mut().push(format!("notify:{notice:?}"));
        self.attempts.push((self.clock.get(), notice));
        let result = match notice {
            Notice::Ready => self.ready_script.pop_front().unwrap_or(self.ready_default),
            Notice::Watchdog => self
                .watchdog_script
                .pop_front()
                .unwrap_or(self.watchdog_default),
            Notice::ExtendStart(_) => self
                .extend_script
                .pop_front()
                .unwrap_or(self.extend_default),
            Notice::Status(_) => self
                .status_script
                .pop_front()
                .unwrap_or(self.status_default),
        };
        if result.is_ok() {
            self.notices.push(notice);
        }
        result
    }
}

/// Two `FakeIo` as the ends of an in-memory channel: what one sends, the
/// other receives.
pub fn linked(clock: &Rc<Cell<u64>>, log: &Log) -> (FakeIo, FakeIo) {
    let a_to_b: Queue = Rc::new(RefCell::new(VecDeque::new()));
    let b_to_a: Queue = Rc::new(RefCell::new(VecDeque::new()));
    let mut a = FakeIo::new(clock, log);
    let mut b = FakeIo::new(clock, log);
    a.link_out = Some(Rc::clone(&a_to_b));
    a.link_in = Some(Rc::clone(&b_to_a));
    b.link_out = Some(b_to_a);
    b.link_in = Some(a_to_b);
    (a, b)
}

// ---------------------------------------------------------------------------
// Fake kernel (an absent table, every batch accepted)
// ---------------------------------------------------------------------------

pub struct Fake {
    pub applied: usize,
}

impl Kernel for Fake {
    fn generation(&mut self) -> Result<u32, QueryError> {
        Ok(77)
    }

    fn probe(&mut self, _batch: &Batch<'_>) -> Result<(), ApplyFailure> {
        Ok(())
    }

    fn apply(&mut self, _batch: &Batch<'_>) -> Result<(), ApplyFailure> {
        self.applied += 1;
        Ok(())
    }

    fn read_table(&mut self, out: &mut Observed) -> Result<(), QueryError> {
        *out = Observed::new();
        Ok(())
    }

    fn foreign_base_chains(&mut self) -> Result<u16, QueryError> {
        Ok(0)
    }

    fn drain_events(&mut self) -> Result<Events, QueryError> {
        Ok(Events {
            surma_touched: false,
            foreign_chains_touched: false,
            overrun: false,
            generation: None,
        })
    }
}
