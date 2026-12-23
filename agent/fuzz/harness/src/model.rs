//! The model of the session machine: predicts, from the spec alone
//! (§17-§24), what `Machine::handle` must answer and do for each message.

use surma_ipc::{State, TableState, TableView, Transport};
use surma_ruleset::{Code, Limits, PublicKey, Validator, verify_digest};

use crate::examples::HOST;
use crate::hex::to_hex;
use crate::order::{Counts, Kind, announced, complete, header_rejection, unexpected};
use crate::spec::*;

/// The backend calls one message must cause.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Calls {
    pub commit: usize,
    pub failsafe_enter: usize,
    pub failsafe_leave: usize,
    pub startup_complete: usize,
    pub status: usize,
}

/// A ruleset the model holds committed.
pub struct Committed {
    pub bytes: Vec<u8>,
    pub generation: u64,
    pub digest: [u8; 32],
}

/// What one message must produce.
pub struct Pred {
    pub status: u8,
    pub reason: u8,
    pub detail: u16,
    pub body: Vec<u8>,
    /// Byte 1 of the response.
    pub op_byte: u8,
    pub session_passed: bool,
    /// The message passed §24 step 9 and consumed its request ID.
    pub consumed: bool,
    pub calls: Calls,
    /// The ruleset a `commit` call must be given: bytes, generation, digest.
    pub commit_view: Option<(Vec<u8>, u64, [u8; 32])>,
    /// The ruleset a `failsafe_leave` call must be given.
    pub leave_view: Option<Vec<u8>>,
    pub heartbeat: bool,
}

struct Verdict {
    status: u8,
    reason: u8,
    detail: u16,
    body: Vec<u8>,
}

impl Verdict {
    fn status(status: u8) -> Self {
        Verdict {
            status,
            reason: 0,
            detail: 0,
            body: Vec::new(),
        }
    }

    fn reason(status: u8, reason: u8) -> Self {
        Verdict {
            reason,
            ..Verdict::status(status)
        }
    }

    fn rejected(code: Code) -> Self {
        Verdict::reason(ST_REJECTED, reject_number(code))
    }

    fn refused() -> Self {
        Verdict {
            detail: REFUSED_ERRNO,
            ..Verdict::status(ST_APPLY_FAILED)
        }
    }
}

pub struct Model {
    limits: Limits,
    keys: Vec<(u8, PublicKey)>,
    failsafe_configured: bool,
    pub session: [u8; 16],
    pub last_request_id: u64,
    pub state: State,
    startup_accepted: bool,
    pub committed: Option<Committed>,
    staged: Vec<u8>,
    /// The records accepted since the header (§23).
    counts: Counts,
    shadow: Option<Validator>,
}

/// The generation rule of §19, from the spec's wording. `digest` is absent
/// at `SYNC_BEGIN`; `committed` is the generation committed so far.
fn generation_rule(g: u64, d: Option<&[u8; 32]>, committed: Option<u64>, v: &TableView) -> bool {
    if let Some(c) = committed
        && g <= c
    {
        return false;
    }
    match v.state {
        TableState::Absent => true,
        TableState::SchemaOutdated => g >= v.generation,
        TableState::Present => {
            g > v.generation
                || (committed.is_none() && g == v.generation && d.is_none_or(|d| *d == v.digest))
        }
    }
}

/// The 81-byte Status of E8, at the offsets of §19.
pub fn e8_status_bytes() -> Vec<u8> {
    let mut b = vec![0u8; 81];
    b[0..8].copy_from_slice(&42u64.to_le_bytes());
    b[8] = 1;
    b[9] = 1;
    b[10] = 1;
    b[11] = 0;
    b[12..16].copy_from_slice(&3u32.to_le_bytes());
    b[16] = 1;
    b[17..19].copy_from_slice(&2u16.to_le_bytes());
    b[19..23].copy_from_slice(&0x1234u32.to_le_bytes());
    b[23..55].copy_from_slice(&e8_digest());
    b[55..57].copy_from_slice(&1u16.to_le_bytes());
    b[57..59].copy_from_slice(&1u16.to_le_bytes());
    b[59..67].copy_from_slice(&0u64.to_le_bytes());
    b[67..69].copy_from_slice(&1024u16.to_le_bytes());
    b[69..73].copy_from_slice(&16384u32.to_le_bytes());
    b[73..77].copy_from_slice(&4096u32.to_le_bytes());
    b[77..81].copy_from_slice(&4096u32.to_le_bytes());
    b
}

/// The digest from E7 (the `minimal` vector's digest).
pub const E8_DIGEST_HEX: &str = "f213bfa74b808a28be96fefc87dd51ace2dbb05a39226ce74e79f9faa482a050";

pub fn e8_digest() -> [u8; 32] {
    match crate::hex::from_hex(E8_DIGEST_HEX).map(|v| <[u8; 32]>::try_from(v.as_slice()).ok()) {
        Ok(Some(d)) => d,
        _ => panic!("harness: bad E8 digest literal"),
    }
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

impl Model {
    pub fn new(limits: Limits, keys: Vec<(u8, PublicKey)>, failsafe_configured: bool) -> Self {
        Model {
            limits,
            keys,
            failsafe_configured,
            session: [0; 16],
            last_request_id: 0,
            state: State::NoSession,
            startup_accepted: false,
            committed: None,
            staged: Vec::new(),
            counts: Counts::default(),
            shadow: None,
        }
    }

    /// The connection has ended (ADR 0005 D5): the session ID, the last
    /// request ID, the staged ruleset and the state are reset. The committed
    /// ruleset, and that a `STARTUP_COMPLETE` was accepted, are kept.
    pub fn disconnect(&mut self) {
        self.session = [0; 16];
        self.last_request_id = 0;
        self.state = State::NoSession;
        self.shadow = None;
        self.staged.clear();
        self.counts = Counts::default();
    }

    /// Predicts the outcome of one message and moves the model to the state
    /// the machine must be in afterwards. `view` is the table view when the
    /// message arrives; `refuse` says whether the backend refuses batches.
    pub fn predict(&mut self, msg: &[u8], t: Transport, view: &TableView, refuse: bool) -> Pred {
        let mut p = Pred {
            status: 0,
            reason: 0,
            detail: 0,
            body: Vec::new(),
            op_byte: 0xFF,
            session_passed: false,
            consumed: false,
            calls: Calls::default(),
            commit_view: None,
            leave_view: None,
            heartbeat: false,
        };
        if msg.len() >= HEADER_LEN && msg[0] == 1 && payload_size(msg[1]).is_some() {
            p.op_byte = msg[1] | 0x80;
        }
        let was_staging = self.state == State::Staging;
        let v = self.decide(&mut p, msg, t, view, refuse);
        p.status = v.status;
        p.reason = v.reason;
        p.detail = v.detail;
        p.body = v.body;
        // Any non-OK response while staging discards the staged ruleset.
        if was_staging && p.status != ST_OK {
            self.state = State::Idle;
            self.shadow = None;
            self.staged.clear();
            self.counts = Counts::default();
        }
        p.heartbeat = p.consumed && self.state != State::NoSession;
        p
    }

    fn decide(
        &mut self,
        p: &mut Pred,
        msg: &[u8],
        t: Transport,
        view: &TableView,
        refuse: bool,
    ) -> Verdict {
        // Steps 2-4.
        if t.truncated {
            return Verdict::reason(ST_BAD_MESSAGE, BM_TRUNCATED);
        }
        if t.control_truncated {
            return Verdict::reason(ST_BAD_MESSAGE, BM_CONTROL_TRUNCATED);
        }
        if t.ancillary {
            return Verdict::reason(ST_BAD_MESSAGE, BM_ANCILLARY_DATA);
        }
        if msg.len() < HEADER_LEN {
            return Verdict::reason(ST_BAD_MESSAGE, BM_TOO_SHORT);
        }
        if msg.len() > MAX_MESSAGE {
            return Verdict::reason(ST_BAD_MESSAGE, BM_TOO_LONG);
        }
        let plen = usize::from(le16(msg, 28));
        if msg.len() != HEADER_LEN + plen {
            return Verdict::reason(ST_BAD_MESSAGE, BM_LENGTH_MISMATCH);
        }
        // Steps 5-7.
        if msg[0] != 1 {
            return Verdict::status(ST_BAD_VERSION);
        }
        let opcode = msg[1];
        let Some(size) = payload_size(opcode) else {
            return Verdict::status(ST_BAD_OPERATION);
        };
        if msg[2] != 0 || msg[3] != 0 {
            return Verdict::status(ST_BAD_FLAGS);
        }
        // Step 8.
        if msg[4..20] != self.session {
            return Verdict::status(ST_BAD_SESSION);
        }
        p.session_passed = true;
        // Step 9.
        let rid = u64::from_le_bytes([
            msg[20], msg[21], msg[22], msg[23], msg[24], msg[25], msg[26], msg[27],
        ]);
        if rid <= self.last_request_id {
            return Verdict::status(ST_BAD_REQUEST_ID);
        }
        self.last_request_id = rid;
        p.consumed = true;
        // Step 10.
        let cfg = self.failsafe_configured;
        let allowed = match (self.state, opcode) {
            (State::NoSession, OP_HELLO) => true,
            (State::NoSession, _) => false,
            (State::Idle, OP_PING | OP_GET_STATUS | OP_SYNC_BEGIN) => true,
            (State::Idle, OP_STARTUP_COMPLETE) => {
                !self.startup_accepted
                    && self.committed.is_none()
                    && view.state != TableState::Present
            }
            (State::Idle, OP_FAILSAFE_ENTER) => {
                if !cfg {
                    return Verdict::status(ST_UNSUPPORTED);
                }
                true
            }
            (State::Idle, OP_FAILSAFE_LEAVE) => {
                if !cfg {
                    return Verdict::status(ST_UNSUPPORTED);
                }
                self.committed.is_some() && view.failsafe_active
            }
            (State::Idle, _) => false,
            (
                State::Staging,
                OP_PING | OP_GET_STATUS | OP_SYNC_SET | OP_SYNC_ELEMENT | OP_SYNC_RULE
                | OP_SYNC_COMMIT | OP_SYNC_ABORT,
            ) => true,
            (State::Staging, _) => false,
        };
        if !allowed {
            return Verdict::status(ST_BAD_STATE);
        }
        // Step 11.
        if plen != size {
            return Verdict::status(ST_BAD_LENGTH);
        }
        let payload = &msg[HEADER_LEN..];
        self.operate(p, opcode, payload, view, refuse)
    }

    fn operate(
        &mut self,
        p: &mut Pred,
        opcode: u8,
        payload: &[u8],
        view: &TableView,
        refuse: bool,
    ) -> Verdict {
        match opcode {
            OP_HELLO => {
                if le16(payload, 0) != 1 {
                    return Verdict::reason(ST_BAD_PAYLOAD, BP_PROTOCOL_VERSION);
                }
                if payload[2..18] == [0; 16] {
                    return Verdict::reason(ST_BAD_PAYLOAD, BP_SESSION_ID);
                }
                self.session.copy_from_slice(&payload[2..18]);
                self.state = State::Idle;
                Verdict::status(ST_OK)
            }
            OP_STARTUP_COMPLETE => {
                if payload[0] != 1 && payload[0] != 2 {
                    return Verdict::reason(ST_BAD_PAYLOAD, BP_STARTUP_REASON);
                }
                p.calls.startup_complete = 1;
                self.startup_accepted = true;
                Verdict::status(ST_OK)
            }
            OP_PING => Verdict::status(ST_OK),
            OP_SYNC_ABORT => {
                self.state = State::Idle;
                self.shadow = None;
                self.staged.clear();
                self.counts = Counts::default();
                Verdict::status(ST_OK)
            }
            OP_GET_STATUS => {
                p.calls.status = 1;
                Verdict {
                    body: e8_status_bytes(),
                    ..Verdict::status(ST_OK)
                }
            }
            OP_FAILSAFE_ENTER => {
                p.calls.failsafe_enter = 1;
                if refuse {
                    Verdict::refused()
                } else {
                    Verdict::status(ST_OK)
                }
            }
            OP_FAILSAFE_LEAVE => {
                p.calls.failsafe_leave = 1;
                p.leave_view = self.committed.as_ref().map(|c| c.bytes.clone());
                if refuse {
                    Verdict::refused()
                } else {
                    Verdict::status(ST_OK)
                }
            }
            OP_SYNC_BEGIN => self.begin(payload, view),
            OP_SYNC_SET | OP_SYNC_ELEMENT | OP_SYNC_RULE => self.record(opcode, payload),
            _ => self.commit(p, payload, view, refuse),
        }
    }

    fn begin(&mut self, payload: &[u8], view: &TableView) -> Verdict {
        if let Some(c) = header_rejection(payload) {
            return Verdict::rejected(c);
        }
        let a = announced(payload);
        if a.sets > self.limits.max_sets
            || a.elements > self.limits.max_set_elements
            || a.rules > self.limits.max_rules
        {
            return Verdict::rejected(Code::LimitExceeded);
        }
        let mut v = Validator::new(self.limits);
        if let Err(e) = v.header(arr(payload)) {
            panic!(
                "oracle: the validator rejected a header that passes the §19 checks and the limits with {e:?}: {}",
                to_hex(payload)
            );
        }
        if payload[10..26] != HOST {
            return Verdict::rejected(Code::BadHostId);
        }
        let generation = u64::from_le_bytes([
            payload[26],
            payload[27],
            payload[28],
            payload[29],
            payload[30],
            payload[31],
            payload[32],
            payload[33],
        ]);
        let c = self.committed.as_ref().map(|c| c.generation);
        if !generation_rule(generation, None, c, view) {
            return Verdict::rejected(Code::BadGeneration);
        }
        self.shadow = Some(v);
        self.staged = payload.to_vec();
        self.counts = Counts::default();
        self.state = State::Staging;
        Verdict::status(ST_OK)
    }

    fn record(&mut self, opcode: u8, payload: &[u8]) -> Verdict {
        let Some(v) = self.shadow.as_mut() else {
            panic!("harness: model is staging without a validator");
        };
        let kind = match opcode {
            OP_SYNC_SET => Kind::Set,
            OP_SYNC_ELEMENT => Kind::Element,
            _ => Kind::Rule,
        };
        let Some(header) = self.staged.get(..SZ_RULESET_HEADER) else {
            panic!("harness: model is staging without a header");
        };
        let a = announced(header);
        if unexpected(Some(a), self.counts, kind) {
            return Verdict::rejected(Code::UnexpectedRecord);
        }
        let r = match kind {
            Kind::Set => v.set_decl(arr(payload)).map(|_| ()),
            Kind::Element => v.element(arr(payload)).map(|_| ()),
            _ => v.rule(arr(payload)).map(|_| ()),
        };
        match r {
            Ok(()) => {
                match kind {
                    Kind::Set => self.counts.sets += 1,
                    Kind::Element => self.counts.elements += 1,
                    _ => self.counts.rules += 1,
                }
                self.staged.extend_from_slice(payload);
                Verdict::status(ST_OK)
            }
            Err(e) if e.code == Code::UnexpectedRecord => panic!(
                "oracle: the validator gave unexpected_record for a record in order ({kind:?}, {:?} of {a:?}): {}",
                self.counts,
                to_hex(payload)
            ),
            Err(e) => Verdict::rejected(e.code),
        }
    }

    fn commit(&mut self, p: &mut Pred, sig: &[u8], view: &TableView, refuse: bool) -> Verdict {
        let Some(v) = self.shadow.take() else {
            panic!("harness: model is staging without a validator");
        };
        let Some(header) = self.staged.get(..SZ_RULESET_HEADER) else {
            panic!("harness: model is staging without a header");
        };
        if !complete(announced(header), self.counts) {
            return Verdict::rejected(Code::BadLength);
        }
        let d = match v.finish() {
            Ok((_, d)) => d,
            Err(e) => panic!(
                "oracle: finish gave {e:?} for all the announced records: {}",
                to_hex(&self.staged)
            ),
        };
        let generation = u64::from_le_bytes([
            header[26], header[27], header[28], header[29], header[30], header[31], header[32],
            header[33],
        ]);
        let signing_key_id = header[35];
        let c = self.committed.as_ref().map(|c| c.generation);
        if !generation_rule(generation, Some(&d), c, view) {
            return Verdict::rejected(Code::BadGeneration);
        }
        if let Err(e) = verify_digest(&d, signing_key_id, sig, &self.keys) {
            return Verdict::rejected(e.code);
        }
        p.calls.commit = 1;
        p.commit_view = Some((self.staged.clone(), generation, d));
        if refuse {
            return Verdict::refused();
        }
        self.committed = Some(Committed {
            bytes: std::mem::take(&mut self.staged),
            generation,
            digest: d,
        });
        self.counts = Counts::default();
        self.state = State::Idle;
        let mut body = generation.to_le_bytes().to_vec();
        body.extend_from_slice(&d);
        Verdict {
            body,
            ..Verdict::status(ST_OK)
        }
    }
}

fn arr<const N: usize>(b: &[u8]) -> &[u8; N] {
    match <&[u8; N]>::try_from(b) {
        Ok(a) => a,
        Err(_) => panic!("harness: payload of {} bytes, wanted {N}", b.len()),
    }
}
