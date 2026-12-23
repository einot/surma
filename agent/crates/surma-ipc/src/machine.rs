//! The session state machine and the parser's checks (spec §21-§24; ADR
//! 0001).
//!
//! [`Machine::handle`] is the single entry point. It runs the steps of §24 in
//! order, and the first that fails decides the response. A message that
//! passes steps 1-9 consumes its request ID (§22). It also restarts the
//! heartbeat, unless no session exists once it has been handled: before
//! HELLO, only the HELLO that establishes the session restarts it (§24,
//! §41). Any non-OK response while a ruleset is being staged discards it
//! (§23). When the connection ends, [`Machine::disconnect`] resets what
//! belongs to it and keeps the committed ruleset (§23; ADR 0005 D5).

use alloc::vec::Vec;
use core::hint::black_box;
use core::mem;

use surma_ruleset::{
    Code, Header, Limits, PublicKey, Rule, SetDecl, SetElement, Validator, verify_digest,
};

use crate::wire::{Reader, Writer};
use crate::{
    ApplyError, Backend, COMMIT_RESULT_SIZE, Capacity, Config, ERROR_OPERATION, HEADER_SIZE,
    MAX_IPC_MESSAGE, Operation, Outcome, PROTOCOL_VERSION, RESPONSE_STATUS_SIZE, RulesetView,
    STATUS_SIZE, StartupReason, State, Status, StatusCode, TableState, TableView, Transport,
    rejection_number, ruleset,
};

// `BAD_MESSAGE` reasons, in the order they are checked (§17).
const BM_TRUNCATED: u8 = 1;
const BM_CONTROL_TRUNCATED: u8 = 2;
const BM_ANCILLARY_DATA: u8 = 3;
const BM_TOO_SHORT: u8 = 4;
const BM_TOO_LONG: u8 = 5;
const BM_LENGTH_MISMATCH: u8 = 6;

// `BAD_PAYLOAD` reasons, in the order they are checked (§17).
const BP_PROTOCOL_VERSION: u8 = 1;
const BP_SESSION_ID: u8 = 2;
const BP_STARTUP_REASON: u8 = 3;

/// A ruleset's records, preallocated from the limits (§18). The machine
/// holds two of these: the committed one and the one being staged. A
/// successful commit swaps them.
struct RecordSet {
    /// `None` while the set holds no ruleset.
    header: Option<Header>,
    digest: [u8; 32],
    sets: Vec<SetDecl>,
    elements: Vec<SetElement>,
    rules: Vec<Rule>,
}

impl RecordSet {
    fn new(limits: Limits) -> Self {
        let capacity = |n: u32| usize::try_from(n).unwrap_or(0);
        RecordSet {
            header: None,
            digest: [0; 32],
            sets: Vec::with_capacity(capacity(limits.max_sets)),
            elements: Vec::with_capacity(capacity(limits.max_set_elements)),
            rules: Vec::with_capacity(capacity(limits.max_rules)),
        }
    }

    /// Forgets the records and keeps the allocations.
    fn clear(&mut self) {
        self.header = None;
        self.digest = [0; 32];
        self.sets.clear();
        self.elements.clear();
        self.rules.clear();
    }

    fn view(&self) -> Option<RulesetView<'_>> {
        let header = self.header?;
        Some(RulesetView {
            header,
            sets: &self.sets,
            elements: &self.elements,
            rules: &self.rules,
            digest: self.digest,
        })
    }
}

/// The Firewall Helper's IPC session state machine.
pub struct Machine {
    host_id: [u8; 16],
    keys: Vec<(u8, PublicKey)>,
    limits: Limits,
    failsafe_configured: bool,
    state: State,
    /// All zero until a `HELLO` has been accepted (§21).
    session: [u8; 16],
    /// The last consumed request ID; 0 when a connection starts (§22).
    last_request_id: u64,
    /// A `STARTUP_COMPLETE` was accepted (§19).
    startup_accepted: bool,
    /// The record validator of the ruleset being staged; `Some` exactly in
    /// the `Staging` state, except inside `SYNC_COMMIT`.
    staging: Option<Validator>,
    committed: RecordSet,
    staged: RecordSet,
}

/// What the response header says about the request (§17 Responses).
struct Context {
    /// The response operation byte.
    operation: u8,
    request_id: u64,
    /// The message passed the session check (§24 step 8).
    session_passed: bool,
}

/// A response, before it is written out.
struct Answer {
    status: StatusCode,
    reason: u8,
    detail: u16,
    body: [u8; STATUS_SIZE],
    body_len: usize,
}

impl Answer {
    const OK: Answer = Answer::status(StatusCode::Ok);

    const fn status(status: StatusCode) -> Answer {
        Answer {
            status,
            reason: 0,
            detail: 0,
            body: [0; STATUS_SIZE],
            body_len: 0,
        }
    }

    const fn with_reason(status: StatusCode, reason: u8) -> Answer {
        let mut a = Answer::status(status);
        a.reason = reason;
        a
    }

    fn bad_message(reason: u8) -> Answer {
        Answer::with_reason(StatusCode::BadMessage, reason)
    }

    fn bad_payload(reason: u8) -> Answer {
        Answer::with_reason(StatusCode::BadPayload, reason)
    }

    fn rejected(code: Code) -> Answer {
        Answer::with_reason(StatusCode::Rejected, rejection_number(code))
    }

    fn apply_failed(e: ApplyError) -> Answer {
        let mut a = Answer::status(StatusCode::ApplyFailed);
        a.detail = e.errno;
        a
    }

    fn from_apply(result: Result<(), ApplyError>) -> Answer {
        match result {
            Ok(()) => Answer::OK,
            Err(e) => Answer::apply_failed(e),
        }
    }

    /// `OK` with the `Status` body of §19.
    fn with_status(s: &Status) -> Answer {
        let mut a = Answer::OK;
        let mut w = Writer::new(&mut a.body);
        w.put_u64(s.active_generation);
        w.put_u8(s.enforcement_mode);
        w.put_u8(s.table_state);
        w.put_u8(u8::from(s.protected));
        w.put_u8(u8::from(s.failsafe_active));
        w.put_u32(s.restore_count);
        w.put_u8(u8::from(s.drift_detected));
        w.put_u16(s.foreign_base_chains);
        w.put_u32(s.kernel_generation);
        w.put(&s.ruleset_digest);
        w.put_u16(s.helper_schema);
        w.put_u16(s.format_version);
        w.put_u64(s.supported_features);
        w.put_u16(s.max_sets);
        w.put_u32(s.max_set_elements);
        w.put_u32(s.max_rules);
        w.put_u32(s.max_icmp_types);
        a.body_len = STATUS_SIZE;
        a
    }

    /// `OK` with the `CommitResult` body of §19.
    fn with_commit_result(generation: u64, digest: &[u8; 32]) -> Answer {
        let mut a = Answer::OK;
        let mut w = Writer::new(&mut a.body);
        w.put_u64(generation);
        w.put(digest);
        a.body_len = COMMIT_RESULT_SIZE;
        a
    }
}

/// The fields of a request header (§17).
struct RequestHeader {
    version: u8,
    operation: u8,
    flags: u16,
    session_id: [u8; 16],
    request_id: u64,
    payload_len: u16,
}

/// Splits a message into its header and the bytes after it. `None` if it is
/// shorter than a header.
fn parse_header(message: &[u8]) -> Option<(RequestHeader, &[u8])> {
    let (head, payload) = message.split_first_chunk::<HEADER_SIZE>()?;
    let mut r = Reader::new(head);
    let header = RequestHeader {
        version: r.u8()?,
        operation: r.u8()?,
        flags: r.u16()?,
        session_id: r.take()?,
        request_id: r.u64()?,
        payload_len: r.u16()?,
    };
    Some((header, payload))
}

/// Compares two session IDs by combining all 16 bytes before deciding, with
/// no early exit (§21). Without an external crate Rust cannot promise that
/// the optimizer keeps this branch-free; `black_box` makes it less likely
/// that it turns the fold back into a short-circuit.
fn session_matches(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

/// The generation rule of §19 "Order of checks". `digest` is `None` at
/// `SYNC_BEGIN`, where it is not yet known and case d is evaluated without
/// its last condition; `committed` is the generation of the ruleset this
/// process committed last, if any.
fn generation_rule(
    generation: u64,
    digest: Option<&[u8; 32]>,
    committed: Option<u64>,
    table: &TableView,
) -> bool {
    // Condition 1.
    if committed.is_some_and(|last| generation <= last) {
        return false;
    }
    // Condition 2, cases a-d.
    match table.state {
        TableState::Absent => true,
        TableState::SchemaOutdated => generation >= table.generation,
        TableState::Present => {
            generation > table.generation
                || (committed.is_none()
                    && generation == table.generation
                    && digest.is_none_or(|d| *d == table.digest))
        }
    }
}

impl Machine {
    /// Allocates the two record buffers from `config.limits` (§18) and starts
    /// without a session. Calls nothing on any backend.
    pub fn new(config: Config) -> Machine {
        Machine {
            host_id: config.host_id,
            keys: config.keys,
            limits: config.limits,
            failsafe_configured: config.failsafe_configured,
            state: State::NoSession,
            session: [0; 16],
            last_request_id: 0,
            startup_accepted: false,
            staging: None,
            committed: RecordSet::new(config.limits),
            staged: RecordSet::new(config.limits),
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// The last consumed request ID (§22).
    pub fn last_request_id(&self) -> u64 {
        self.last_request_id
    }

    /// The ruleset this process committed last. `None` until a commit
    /// succeeds.
    pub fn committed(&self) -> Option<RulesetView<'_>> {
        self.committed.view()
    }

    /// The capacities of the two record buffers, committed and staged, in no
    /// particular order (§18). From [`Machine::new`] on, every component of
    /// each value is at least the corresponding limit in `config.limits`
    /// (`max_sets`, `max_set_elements`, `max_rules`), and the two values,
    /// compared as an unordered pair, never change for the life of the
    /// machine, whatever is staged, committed, aborted or rejected. The order
    /// is unspecified so that a commit's swap of the buffers does not show
    /// through. This lets the rule of §18 that the buffers are sized once and
    /// never grow be tested without a counting allocator.
    pub fn record_capacity(&self) -> [Capacity; 2] {
        [&self.committed, &self.staged].map(|r| Capacity {
            sets: r.sets.capacity(),
            elements: r.elements.capacity(),
            rules: r.rules.capacity(),
        })
    }

    /// Handles one received message. Total: it never panics, and it writes
    /// exactly one response into `response[..outcome.len]` whatever the input
    /// (§16, §17, §24).
    pub fn handle(
        &mut self,
        message: &[u8],
        transport: Transport,
        backend: &mut dyn Backend,
        response: &mut [u8; MAX_IPC_MESSAGE],
    ) -> Outcome {
        let was_staging = self.state == State::Staging;
        let (context, answer, heartbeat) = self.process(message, transport, backend);
        // Any other response in STAGING discards the staged ruleset (§23).
        if was_staging && answer.status != StatusCode::Ok {
            self.discard_staging();
        }
        let session = if context.session_passed {
            self.session
        } else {
            [0; 16]
        };
        let len = write_response(response, &context, &session, &answer);
        Outcome {
            len,
            status: answer.status,
            heartbeat,
        }
    }

    /// The connection has ended (ADR 0005 D5). Discards the staged ruleset,
    /// sets the session ID to all zero and the last request ID to 0, and
    /// returns to NO_SESSION. Keeps the committed ruleset and whether a
    /// STARTUP_COMPLETE was accepted. Calls nothing on any backend. Calling
    /// it again changes nothing.
    pub fn disconnect(&mut self) {
        self.staging = None;
        self.staged.clear();
        self.session = [0; 16];
        self.last_request_id = 0;
        self.state = State::NoSession;
    }

    /// §24 steps 2-14. Returns the response header facts, the answer, and
    /// whether the heartbeat restarts: the message passed steps 1-9 and a
    /// session exists once it has been handled (§24, §41).
    fn process(
        &mut self,
        message: &[u8],
        transport: Transport,
        backend: &mut dyn Backend,
    ) -> (Context, Answer, bool) {
        let mut context = Context {
            operation: ERROR_OPERATION,
            request_id: 0,
            session_passed: false,
        };
        let parsed = parse_header(message);
        if let Some((header, _)) = &parsed {
            context.request_id = header.request_id;
            if header.version == PROTOCOL_VERSION
                && let Some(op) = Operation::from_code(header.operation)
            {
                context.operation = op.response_code();
            }
        }

        // Steps 2 and 3: the facts about recvmsg().
        if transport.truncated {
            return (context, Answer::bad_message(BM_TRUNCATED), false);
        }
        if transport.control_truncated {
            return (context, Answer::bad_message(BM_CONTROL_TRUNCATED), false);
        }
        if transport.ancillary {
            return (context, Answer::bad_message(BM_ANCILLARY_DATA), false);
        }

        // Step 4: the length.
        let Some((header, payload)) = parsed else {
            return (context, Answer::bad_message(BM_TOO_SHORT), false);
        };
        if message.len() > MAX_IPC_MESSAGE {
            return (context, Answer::bad_message(BM_TOO_LONG), false);
        }
        if payload.len() != usize::from(header.payload_len) {
            return (context, Answer::bad_message(BM_LENGTH_MISMATCH), false);
        }

        // Steps 5-7: version, operation, flags.
        if header.version != PROTOCOL_VERSION {
            return (context, Answer::status(StatusCode::BadVersion), false);
        }
        let Some(op) = Operation::from_code(header.operation) else {
            return (context, Answer::status(StatusCode::BadOperation), false);
        };
        if header.flags != 0 {
            return (context, Answer::status(StatusCode::BadFlags), false);
        }

        // Step 8: the session. Before HELLO the expected ID is all zero.
        if !session_matches(&header.session_id, &self.session) {
            return (context, Answer::status(StatusCode::BadSession), false);
        }
        context.session_passed = true;

        // Step 9: the request ID, which is consumed here (§22).
        if header.request_id <= self.last_request_id {
            return (context, Answer::status(StatusCode::BadRequestId), false);
        }
        self.last_request_id = header.request_id;

        // Steps 10-14.
        let answer = self.operate(op, payload, backend);
        // The heartbeat restarts only if a session exists once the message
        // has been handled (§24, §41): before HELLO, only the HELLO that
        // establishes the session counts.
        let heartbeat = self.state != State::NoSession;
        (context, answer, heartbeat)
    }

    /// §24 steps 10-14 for a message that passed steps 1-9.
    fn operate(&mut self, op: Operation, payload: &[u8], backend: &mut dyn Backend) -> Answer {
        // Step 10: the state, the §19 conditions and the configuration.
        if let Err(status) = self.check_state(op, backend) {
            return Answer::status(status);
        }
        // Step 11: the payload length.
        if payload.len() != op.payload_size() {
            return Answer::status(StatusCode::BadLength);
        }
        // Steps 12-14: decode, validate, execute.
        match op {
            Operation::Hello => self.hello(payload),
            Operation::Ping => Answer::OK,
            Operation::GetStatus => Answer::with_status(&backend.status()),
            Operation::SyncBegin => self.sync_begin(payload, backend),
            Operation::SyncSet => self.sync_set(payload),
            Operation::SyncElement => self.sync_element(payload),
            Operation::SyncRule => self.sync_rule(payload),
            Operation::SyncCommit => self.sync_commit(payload, backend),
            Operation::SyncAbort => {
                self.discard_staging();
                Answer::OK
            }
            Operation::StartupComplete => self.startup_complete(payload, backend),
            Operation::FailsafeEnter => Answer::from_apply(backend.failsafe_enter()),
            Operation::FailsafeLeave => match self.committed.view() {
                Some(view) => Answer::from_apply(backend.failsafe_leave(&view)),
                None => Answer::status(StatusCode::BadState),
            },
        }
    }

    /// The state-check table of §23, with the conditions of §19.
    fn check_state(&self, op: Operation, backend: &mut dyn Backend) -> Result<(), StatusCode> {
        let allowed = match (self.state, op) {
            (State::NoSession, Operation::Hello) => true,
            (State::NoSession, _) => false,
            (State::Idle, Operation::Ping | Operation::GetStatus | Operation::SyncBegin) => true,
            (State::Idle, Operation::StartupComplete) => {
                !self.startup_accepted
                    && self.committed.header.is_none()
                    && backend.table().state != TableState::Present
            }
            (State::Idle, Operation::FailsafeEnter) => {
                if !self.failsafe_configured {
                    return Err(StatusCode::Unsupported);
                }
                true
            }
            (State::Idle, Operation::FailsafeLeave) => {
                if !self.failsafe_configured {
                    return Err(StatusCode::Unsupported);
                }
                self.committed.header.is_some() && backend.table().failsafe_active
            }
            (State::Idle, _) => false,
            (
                State::Staging,
                Operation::Ping
                | Operation::GetStatus
                | Operation::SyncSet
                | Operation::SyncElement
                | Operation::SyncRule
                | Operation::SyncCommit
                | Operation::SyncAbort,
            ) => true,
            (State::Staging, _) => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(StatusCode::BadState)
        }
    }

    /// Drops the staged ruleset and returns to IDLE. Only called in STAGING
    /// (or for a message that is answered in STAGING).
    fn discard_staging(&mut self) {
        self.staging = None;
        self.staged.clear();
        self.state = State::Idle;
    }

    fn hello(&mut self, payload: &[u8]) -> Answer {
        let mut r = Reader::new(payload);
        let (Some(protocol_version), Some(session)) = (r.u16(), r.take::<16>()) else {
            return Answer::status(StatusCode::BadLength);
        };
        if protocol_version != u16::from(PROTOCOL_VERSION) {
            return Answer::bad_payload(BP_PROTOCOL_VERSION);
        }
        if session == [0; 16] {
            return Answer::bad_payload(BP_SESSION_ID);
        }
        self.session = session;
        self.state = State::Idle;
        Answer::OK
    }

    /// Checks the reason byte and calls the backend if it is valid. Only an
    /// accepted `STARTUP_COMPLETE` counts as the one allowed (§19).
    fn startup_complete(&mut self, payload: &[u8], backend: &mut dyn Backend) -> Answer {
        let reason = match payload.first() {
            Some(1) => StartupReason::NoRuleset,
            Some(2) => StartupReason::RulesetInvalid,
            _ => return Answer::bad_payload(BP_STARTUP_REASON),
        };
        backend.startup_complete(reason);
        self.startup_accepted = true;
        Answer::OK
    }

    fn committed_generation(&self) -> Option<u64> {
        self.committed.header.map(|h| h.generation)
    }

    fn sync_begin(&mut self, payload: &[u8], backend: &mut dyn Backend) -> Answer {
        let Some(record) = payload.first_chunk::<{ ruleset::HEADER_SIZE }>() else {
            return Answer::status(StatusCode::BadLength);
        };
        // The one allocation of a message (§18).
        let mut validator = Validator::new(self.limits);
        // The §20 header checks, then the host ID, then the generation rule.
        let header = match validator.header(record) {
            Ok(h) => h,
            Err(e) => return Answer::rejected(e.code),
        };
        if header.host_id != self.host_id {
            return Answer::rejected(Code::BadHostId);
        }
        let table = backend.table();
        if !generation_rule(header.generation, None, self.committed_generation(), &table) {
            return Answer::rejected(Code::BadGeneration);
        }
        self.staged.clear();
        self.staging = Some(validator);
        self.state = State::Staging;
        Answer::OK
    }

    fn sync_set(&mut self, payload: &[u8]) -> Answer {
        let Some(record) = payload.first_chunk::<{ ruleset::SET_DECL_SIZE }>() else {
            return Answer::status(StatusCode::BadLength);
        };
        let Some(validator) = self.staging.as_mut() else {
            return Answer::status(StatusCode::BadState);
        };
        match validator.set_decl(record) {
            Ok(set) => {
                self.staged.sets.push(set);
                Answer::OK
            }
            Err(e) => Answer::rejected(e.code),
        }
    }

    fn sync_element(&mut self, payload: &[u8]) -> Answer {
        let Some(record) = payload.first_chunk::<{ ruleset::SET_ELEMENT_SIZE }>() else {
            return Answer::status(StatusCode::BadLength);
        };
        let Some(validator) = self.staging.as_mut() else {
            return Answer::status(StatusCode::BadState);
        };
        match validator.element(record) {
            Ok(element) => {
                self.staged.elements.push(element);
                Answer::OK
            }
            Err(e) => Answer::rejected(e.code),
        }
    }

    fn sync_rule(&mut self, payload: &[u8]) -> Answer {
        let Some(record) = payload.first_chunk::<{ ruleset::RULE_RECORD_SIZE }>() else {
            return Answer::status(StatusCode::BadLength);
        };
        let Some(validator) = self.staging.as_mut() else {
            return Answer::status(StatusCode::BadState);
        };
        match validator.rule(record) {
            Ok(rule) => {
                self.staged.rules.push(rule);
                Answer::OK
            }
            Err(e) => Answer::rejected(e.code),
        }
    }

    /// `SYNC_COMMIT`: every announced record staged, the generation rule
    /// again (now with the digest), the signing key, the signature, and only
    /// then the backend (§19 Order of checks).
    fn sync_commit(&mut self, payload: &[u8], backend: &mut dyn Backend) -> Answer {
        let Some(signature) = payload.first_chunk::<{ ruleset::SIGNATURE_SIZE }>() else {
            return Answer::status(StatusCode::BadLength);
        };
        let Some(validator) = self.staging.take() else {
            return Answer::status(StatusCode::BadState);
        };
        let (header, digest) = match validator.finish() {
            Ok(done) => done,
            Err(e) => return Answer::rejected(e.code),
        };
        let table = backend.table();
        if !generation_rule(
            header.generation,
            Some(&digest),
            self.committed_generation(),
            &table,
        ) {
            return Answer::rejected(Code::BadGeneration);
        }
        if let Err(e) = verify_digest(&digest, header.signing_key_id, signature, &self.keys) {
            return Answer::rejected(e.code);
        }

        self.staged.header = Some(header);
        self.staged.digest = digest;
        let applied = match self.staged.view() {
            Some(view) => backend.commit(&view),
            None => return Answer::status(StatusCode::BadState),
        };
        match applied {
            Ok(()) => {
                // The staged ruleset becomes the committed one; the old
                // committed records become the next staging area.
                mem::swap(&mut self.committed, &mut self.staged);
                self.staged.clear();
                self.state = State::Idle;
                Answer::with_commit_result(header.generation, &digest)
            }
            Err(e) => Answer::apply_failed(e),
        }
    }
}

/// Writes the response of §17 and returns its length.
fn write_response(
    buf: &mut [u8; MAX_IPC_MESSAGE],
    context: &Context,
    session: &[u8; 16],
    answer: &Answer,
) -> usize {
    let body = answer.body.get(..answer.body_len).unwrap_or(&[]);
    let payload_len = RESPONSE_STATUS_SIZE.saturating_add(body.len());
    let mut w = Writer::new(buf);
    w.put_u8(PROTOCOL_VERSION);
    w.put_u8(context.operation);
    w.put_u16(0);
    w.put(session);
    w.put_u64(context.request_id);
    w.put_u16(u16::try_from(payload_len).unwrap_or(0));
    w.put_u8(answer.status.code());
    w.put_u8(answer.reason);
    w.put_u16(answer.detail);
    w.put(body);
    w.len().min(MAX_IPC_MESSAGE)
}
