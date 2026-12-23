//! The `ipc_session` and `ipc_frame` targets: a `Machine` driven through
//! a fake backend, checked against the model on every message
//! (docs/linux-agent-security-spec.md §16-§24).

use surma_ipc::{
    ApplyError, Backend, Capacity, Config, Machine, RulesetView, StartupReason, State, Status,
    TableState, TableView, Transport,
};
use surma_ruleset::Limits;

use crate::encode::encode;
use crate::examples::{HOST, e, frame};
use crate::hex::to_hex;
use crate::model::{Calls, Model, Pred, e8_digest};
use crate::spec::*;
use crate::vectors::vectors;

/// The limits of the session machine.
pub(crate) const LIMITS: Limits = Limits {
    max_sets: 8,
    max_set_elements: 16,
    max_rules: 24,
    max_icmp_types: 4096,
};

/// Messages are cut to this many bytes, so that 257 and more can be sent.
const MAX_FRAME_MESSAGE: usize = 300;
const EVENT_SIZE: usize = 42;

/// What a session did: every response, and the backend calls.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionSummary {
    /// `(status, reason, detail)` of every response, in order.
    pub responses: Vec<(u8, u8, u16)>,
    pub commits: usize,
    pub accepted_commits: usize,
    pub failsafe_enters: usize,
    pub failsafe_leaves: usize,
    pub startup_completes: usize,
}

/// A ruleset a batch was given.
struct Captured {
    is_commit: bool,
    host_id: [u8; 16],
    bytes: Vec<u8>,
    digest: [u8; 32],
    generation: u64,
}

fn capture(is_commit: bool, v: &RulesetView<'_>) -> Captured {
    Captured {
        is_commit,
        host_id: v.header.host_id,
        bytes: encode(&v.header, v.sets, v.elements, v.rules),
        digest: v.digest,
        generation: v.header.generation,
    }
}

/// The fake backend of §H8.
struct Fake {
    view: TableView,
    refuse: bool,
    /// Some batch has returned `Ok`.
    batch_ok: bool,
    held: Option<(u64, [u8; 32])>,
    /// The generation and digest the last `failsafe_enter` that returned `Ok`
    /// wrote, until a `commit` or `failsafe_leave` returns `Ok`.
    target: Option<(u64, [u8; 32])>,
    calls: Calls,
    captured: Vec<Captured>,
    accepted_commits: usize,
}

impl Fake {
    fn new() -> Self {
        Fake {
            view: TableView {
                state: TableState::Absent,
                generation: 0,
                digest: [0; 32],
                failsafe_active: false,
            },
            refuse: false,
            batch_ok: false,
            held: None,
            target: None,
            calls: Calls::default(),
            captured: Vec::new(),
            accepted_commits: 0,
        }
    }

    fn refusal(&self) -> Result<(), ApplyError> {
        if self.refuse {
            Err(ApplyError {
                errno: REFUSED_ERRNO,
            })
        } else {
            Ok(())
        }
    }

    /// Applies a table event (§H9): state, generation and digest, and the
    /// failsafe flag only while no batch has succeeded; then it is the
    /// marker's flag, false if the table is absent (`Backend::table`).
    fn apply_event(&mut self, e: &[u8; EVENT_SIZE]) {
        match e[0] {
            1 => self.view.state = TableState::Present,
            2 => self.view.state = TableState::Absent,
            3 => self.view.state = TableState::SchemaOutdated,
            _ => {}
        }
        self.view.generation = u64::from_le_bytes([e[1], e[2], e[3], e[4], e[5], e[6], e[7], e[8]]);
        self.view.digest.copy_from_slice(&e[9..41]);
        if !self.batch_ok {
            self.view.failsafe_active = e[41] & 1 == 1 && self.view.state != TableState::Absent;
        }
    }
}

impl Backend for Fake {
    fn table(&mut self) -> TableView {
        self.view
    }

    fn commit(&mut self, ruleset: &RulesetView<'_>) -> Result<(), ApplyError> {
        self.calls.commit += 1;
        self.captured.push(capture(true, ruleset));
        self.refusal()?;
        self.accepted_commits += 1;
        self.batch_ok = true;
        self.held = Some((ruleset.header.generation, ruleset.digest));
        self.target = None;
        self.view = TableView {
            state: TableState::Present,
            generation: ruleset.header.generation,
            digest: ruleset.digest,
            failsafe_active: false,
        };
        Ok(())
    }

    fn startup_complete(&mut self, _reason: StartupReason) {
        self.calls.startup_complete += 1;
    }

    fn failsafe_enter(&mut self) -> Result<(), ApplyError> {
        self.calls.failsafe_enter += 1;
        self.refusal()?;
        self.batch_ok = true;
        let (generation, digest) = match (self.held, self.target, self.view.state) {
            (Some(h), _, _) => h,
            (None, Some(t), _) => t,
            (None, None, TableState::Absent) => (0, [0; 32]),
            (None, None, _) => (self.view.generation, self.view.digest),
        };
        self.target = Some((generation, digest));
        self.view = TableView {
            state: TableState::Present,
            generation,
            digest,
            failsafe_active: true,
        };
        Ok(())
    }

    fn failsafe_leave(&mut self, committed: &RulesetView<'_>) -> Result<(), ApplyError> {
        self.calls.failsafe_leave += 1;
        self.captured.push(capture(false, committed));
        self.refusal()?;
        self.batch_ok = true;
        self.target = None;
        self.view = TableView {
            state: TableState::Present,
            generation: committed.header.generation,
            digest: committed.digest,
            failsafe_active: false,
        };
        Ok(())
    }

    fn status(&mut self) -> Status {
        self.calls.status += 1;
        Status {
            active_generation: 42,
            enforcement_mode: 1,
            table_state: 1,
            protected: true,
            failsafe_active: false,
            restore_count: 3,
            drift_detected: true,
            foreign_base_chains: 2,
            kernel_generation: 0x1234,
            ruleset_digest: e8_digest(),
            helper_schema: 1,
            format_version: 1,
            supported_features: 0,
            max_sets: 1024,
            max_set_elements: 16384,
            max_rules: 4096,
            max_icmp_types: 4096,
        }
    }
}

fn same_capacity(now: &[Capacity; 2], first: &[Capacity; 2]) -> bool {
    (now[0] == first[0] && now[1] == first[1]) || (now[0] == first[1] && now[1] == first[0])
}

/// The machine holds the committed ruleset that the model holds. `context`
/// says in a failure where it was found.
fn check_committed(machine: &Machine, model: &Model, context: impl Fn() -> String) {
    match (machine.committed(), &model.committed) {
        (None, None) => {}
        (Some(view), Some(m)) => {
            let bytes = encode(&view.header, view.sets, view.elements, view.rules);
            oracle!(
                bytes == m.bytes
                    && view.header.generation == m.generation
                    && view.digest == m.digest,
                "committed ruleset differs from the model's: {}",
                context()
            );
        }
        (a, b) => panic!(
            "oracle: machine holds a committed ruleset: {}, model: {}: {}",
            a.is_some(),
            b.is_some(),
            context()
        ),
    }
}

/// What must hold right after an ended connection (ADR 0005 D5). `msg` is
/// the message of the frame that carries the disconnect, not yet handled.
fn check_disconnected(
    machine: &Machine,
    model: &Model,
    first_capacity: &[Capacity; 2],
    msg: &[u8],
) {
    let context = || format!("after a disconnect, before {}", to_hex(msg));
    oracle!(
        machine.state() == State::NoSession,
        "state {:?}, expected NoSession: {}",
        machine.state(),
        context()
    );
    oracle!(
        machine.last_request_id() == 0,
        "last request ID {}, expected 0: {}",
        machine.last_request_id(),
        context()
    );
    check_committed(machine, model, context);
    oracle!(
        same_capacity(&machine.record_capacity(), first_capacity),
        "record capacity changed: {}",
        context()
    );
}

/// Everything §H10 asserts after one `handle`.
struct Checked<'a> {
    msg: &'a [u8],
    pred: &'a Pred,
    model: &'a Model,
    fake: &'a Fake,
    machine: &'a Machine,
    first_capacity: &'a [Capacity; 2],
    outcome: surma_ipc::Outcome,
    resp: &'a [u8; MAX_MESSAGE],
}

fn check(c: &Checked<'_>) {
    let hex = || to_hex(c.msg);
    let (pred, resp) = (c.pred, c.resp);
    let len = c.outcome.len;
    // (a) and (b): the response.
    oracle!(
        (34..=MAX_MESSAGE).contains(&len),
        "response of {len} bytes to {}",
        hex()
    );
    let payload_len = usize::from(u16::from_le_bytes([resp[28], resp[29]]));
    oracle!(
        len == HEADER_LEN + payload_len,
        "response length {len} but payload_len {payload_len}: {}",
        hex()
    );
    oracle!(
        payload_len == 4 + pred.body.len(),
        "payload_len {payload_len} for a body of {}: {}",
        pred.body.len(),
        hex()
    );
    let got = (resp[30], resp[31], u16::from_le_bytes([resp[32], resp[33]]));
    oracle!(
        got == (pred.status, pred.reason, pred.detail),
        "response (status, reason, detail) {got:?}, expected {:?}: {}",
        (pred.status, pred.reason, pred.detail),
        hex()
    );
    oracle!(
        c.outcome.status.code() == resp[30],
        "outcome.status {:?} is not byte 30 ({}): {}",
        c.outcome.status,
        resp[30],
        hex()
    );
    oracle!(resp[0] == 1, "response version {}: {}", resp[0], hex());
    oracle!(resp[2] == 0 && resp[3] == 0, "response flags: {}", hex());
    oracle!(
        resp[1] == pred.op_byte,
        "response operation {:#x}, expected {:#x}: {}",
        resp[1],
        pred.op_byte,
        hex()
    );
    let rid: &[u8] = if c.msg.len() >= HEADER_LEN {
        &c.msg[20..28]
    } else {
        &[0; 8]
    };
    oracle!(&resp[20..28] == rid, "response request ID: {}", hex());
    let session = if pred.session_passed {
        c.model.session
    } else {
        [0; 16]
    };
    oracle!(resp[4..20] == session, "response session ID: {}", hex());
    oracle!(
        pred.reason == 0 || matches!(pred.status, ST_BAD_MESSAGE | ST_BAD_PAYLOAD | ST_REJECTED),
        "model gives a reason to status {}: {}",
        pred.status,
        hex()
    );
    oracle!(
        pred.detail == 0 || pred.status == ST_APPLY_FAILED,
        "model gives a detail to status {}: {}",
        pred.status,
        hex()
    );
    oracle!(
        resp[34..len] == pred.body[..],
        "response body {} expected {}: {}",
        to_hex(&resp[34..len]),
        to_hex(&pred.body),
        hex()
    );
    // (c) to (e).
    oracle!(
        c.outcome.heartbeat == pred.heartbeat,
        "heartbeat {}, expected {}: {}",
        c.outcome.heartbeat,
        pred.heartbeat,
        hex()
    );
    oracle!(
        c.machine.last_request_id() == c.model.last_request_id,
        "last request ID {}, expected {}: {}",
        c.machine.last_request_id(),
        c.model.last_request_id,
        hex()
    );
    oracle!(
        c.machine.state() == c.model.state,
        "state {:?}, expected {:?}: {}",
        c.machine.state(),
        c.model.state,
        hex()
    );
    // (f) the backend calls.
    oracle!(
        c.fake.calls == pred.calls,
        "backend calls {:?}, expected {:?}: {}",
        c.fake.calls,
        pred.calls,
        hex()
    );
    // (g) what the batches were given.
    let v = vectors();
    for cap in &c.fake.captured {
        oracle!(cap.host_id == HOST, "batch for another host: {}", hex());
        let Some(known) = v.signed_ruleset(&cap.bytes) else {
            panic!(
                "oracle: a batch was given a ruleset that is no signed vector: {} after {}",
                to_hex(&cap.bytes),
                hex()
            );
        };
        oracle!(
            cap.digest == known.digest,
            "batch digest differs from the vector's: {}",
            hex()
        );
        if cap.is_commit {
            let Some((bytes, generation, digest)) = &pred.commit_view else {
                panic!("oracle: unexpected commit: {}", hex());
            };
            oracle!(
                cap.bytes == *bytes && cap.generation == *generation && cap.digest == *digest,
                "commit was given a ruleset other than the staged one: {}",
                hex()
            );
        } else {
            oracle!(
                Some(&cap.bytes) == pred.leave_view.as_ref(),
                "failsafe_leave was not given the committed ruleset: {}",
                hex()
            );
        }
    }
    oracle!(
        c.fake.captured.len() == pred.calls.commit + pred.calls.failsafe_leave,
        "batches captured: {}",
        hex()
    );
    // (h) the committed ruleset.
    check_committed(c.machine, c.model, hex);
    // (i) the buffers never grow.
    oracle!(
        same_capacity(&c.machine.record_capacity(), c.first_capacity),
        "record capacity changed: {}",
        hex()
    );
}

/// `run_session` input: a config byte, then frames. A frame is `ctl`, then
/// the 42-byte table event if bit 4 of `ctl` is set, then `len` as u16 LE,
/// then `min(len, 300, remaining)` bytes of message. A frame with bit 4 set
/// and fewer than 42 bytes left, or with fewer than 2 bytes for `len`, ends
/// the input. Bit 5 of `ctl` (0x20) means that the connection ended before
/// this frame: both the machine and the model are disconnected before the
/// frame's table event and its message are handled. A frame that ends the
/// input does not disconnect.
pub fn run_session(data: &[u8]) -> SessionSummary {
    check_tables();
    let mut summary = SessionSummary::default();
    let Some((&cfg, mut rest)) = data.split_first() else {
        return summary;
    };
    let v = vectors();
    let failsafe_configured = cfg & 1 == 1;
    let mut machine = Machine::new(Config {
        host_id: HOST,
        keys: v.keys.clone(),
        limits: LIMITS,
        failsafe_configured,
    });
    let first_capacity = machine.record_capacity();
    for c in &first_capacity {
        oracle!(
            c.sets >= 8 && c.elements >= 16 && c.rules >= 24,
            "record capacity {c:?} is below the limits of the session machine"
        );
    }
    let mut model = Model::new(LIMITS, v.keys.clone(), failsafe_configured);
    let mut fake = Fake::new();
    while let Some((&ctl, r)) = rest.split_first() {
        rest = r;
        let mut event = None;
        if ctl & 0x10 != 0 {
            let Some((ev, r)) = rest.split_first_chunk::<EVENT_SIZE>() else {
                break;
            };
            event = Some(*ev);
            rest = r;
        }
        let Some((l, r)) = rest.split_first_chunk::<2>() else {
            break;
        };
        rest = r;
        let n = usize::from(u16::from_le_bytes(*l))
            .min(MAX_FRAME_MESSAGE)
            .min(rest.len());
        let (msg, r) = rest.split_at(n);
        rest = r;

        if ctl & 0x20 != 0 {
            machine.disconnect();
            model.disconnect();
            check_disconnected(&machine, &model, &first_capacity, msg);
        }
        if let Some(ev) = &event {
            fake.apply_event(ev);
        }
        let refuse = ctl & 0x08 != 0;
        fake.refuse = refuse;
        fake.calls = Calls::default();
        fake.captured.clear();
        let transport = Transport {
            truncated: ctl & 1 != 0,
            control_truncated: ctl & 2 != 0,
            ancillary: ctl & 4 != 0,
        };
        let view = fake.view;
        let pred = model.predict(msg, transport, &view, refuse);
        let mut resp = [0xEEu8; MAX_MESSAGE];
        let outcome = machine.handle(msg, transport, &mut fake, &mut resp);
        if outcome.len <= MAX_MESSAGE {
            check(&Checked {
                msg,
                pred: &pred,
                model: &model,
                fake: &fake,
                machine: &machine,
                first_capacity: &first_capacity,
                outcome,
                resp: &resp,
            });
        } else {
            panic!("oracle: response of {} bytes: {}", outcome.len, to_hex(msg));
        }
        summary
            .responses
            .push((resp[30], resp[31], u16::from_le_bytes([resp[32], resp[33]])));
        summary.commits += fake.calls.commit;
        summary.failsafe_enters += fake.calls.failsafe_enter;
        summary.failsafe_leaves += fake.calls.failsafe_leave;
        summary.startup_completes += fake.calls.startup_complete;
    }
    summary.accepted_commits = fake.accepted_commits;
    summary
}

/// `ipc_session`: `run_session`, without the summary.
pub fn ipc_session(data: &[u8]) {
    let _ = run_session(data);
}

/// `ipc_frame`: byte 0 is `ctl`, the rest is one message, handled in a
/// session prepared with the worked examples of §24.
pub fn ipc_frame(data: &[u8]) {
    let ctl = data.first().copied().unwrap_or(0);
    let rest = data.get(1..).unwrap_or(&[]);
    let msg = rest.get(..rest.len().min(MAX_FRAME_MESSAGE)).unwrap_or(&[]);
    let prepared: &[u64] = match (ctl >> 3) & 3 {
        0 => &[],
        1 => &[1],
        2 => &[1, 3],
        _ => &[1, 3, 4, 5, 6, 7],
    };
    let mut input = vec![u8::from(ctl & 0x20 != 0)];
    for n in prepared {
        input.extend_from_slice(&frame(0, None, &e(*n)));
    }
    let fuzz_ctl = (ctl & 7) | if ctl & 0x40 != 0 { 0x08 } else { 0 };
    input.extend_from_slice(&frame(fuzz_ctl, None, msg));
    let s = run_session(&input);
    oracle!(
        s.responses.len() == prepared.len() + 1,
        "{} responses for {} frames: {}",
        s.responses.len(),
        prepared.len() + 1,
        to_hex(data)
    );
    for (i, r) in s.responses.iter().take(prepared.len()).enumerate() {
        oracle!(
            *r == (0, 0, 0),
            "setup message {i} was answered {r:?}: {}",
            to_hex(data)
        );
    }
}
