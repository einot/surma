//! The minimal Network Agent: HELLO, GET_STATUS, then the restore, the
//! reload or STARTUP_COMPLETE, then the heartbeat (ADR 0004 D7; ADR 0005 D5;
//! docs/linux-agent-security-spec.md §16, §17, §19, §21, §22, §41, §42).

use surma_ipc as ipc;
use surma_nft::Millis;

use crate::{ChannelIo, Received, Saved, after};

/// Linux `EMSGSIZE`: the errno of a received length beyond the buffer.
const EMSGSIZE: u16 = 90;

const OK: u8 = ipc::StatusCode::Ok.code();
const BAD_VERSION: u8 = ipc::StatusCode::BadVersion.code();
const BAD_MESSAGE: u8 = ipc::StatusCode::BadMessage.code();
const BAD_STATE: u8 = ipc::StatusCode::BadState.code();
const BAD_PAYLOAD: u8 = ipc::StatusCode::BadPayload.code();
const REJECTED: u8 = ipc::StatusCode::Rejected.code();
const APPLY_FAILED: u8 = ipc::StatusCode::ApplyFailed.code();
/// The last defined status (§17); 13-255 are never sent.
const MAX_STATUS: u8 = ipc::StatusCode::ApplyFailed.code();
/// The last `BAD_MESSAGE`, `BAD_PAYLOAD` and `REJECTED` reasons (§17).
const MAX_BAD_MESSAGE_REASON: u8 = 6;
const MAX_BAD_PAYLOAD_REASON: u8 = 3;
const MAX_REJECTED_REASON: u8 = 30;

const PRESENT: u8 = ipc::TableState::Present as u8;
const ABSENT: u8 = ipc::TableState::Absent as u8;
const OUTDATED: u8 = ipc::TableState::SchemaOutdated as u8;

/// Offsets in the §19 `Status` body.
const STATUS_GENERATION: usize = 0;
const STATUS_ENFORCEMENT_MODE: usize = 8;
const STATUS_TABLE_STATE: usize = 9;
const STATUS_PROTECTED: usize = 10;
const STATUS_FAILSAFE_ACTIVE: usize = 11;
const STATUS_DRIFT_DETECTED: usize = 16;
const STATUS_DIGEST: usize = 23;

/// The size of the `Hello` payload (§19).
const HELLO_SIZE: usize = ipc::Operation::Hello.payload_size();
/// The payload of a request without one.
const EMPTY: &[u8] = &[];

const NO_RULESET: Phase = Phase::StartupComplete(ipc::StartupReason::NoRuleset);
const RULESET_INVALID: Phase = Phase::StartupComplete(ipc::StartupReason::RulesetInvalid);

/// Where the client is in its sequence (ADR 0004 D7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// `HELLO`.
    Hello,
    /// `GET_STATUS`.
    Status,
    /// The saved ruleset over an absent or schema-outdated table.
    Restore,
    /// The saved ruleset over a present table (spec §42 Reload).
    Reload,
    /// `STARTUP_COMPLETE` with this reason.
    StartupComplete(ipc::StartupReason),
    /// `PING` every `HEARTBEAT_INTERVAL` (spec §41).
    Steady,
}

/// The request awaiting its response (spec §16: at most one).
#[derive(Clone, Copy)]
struct Outstanding {
    operation: ipc::Operation,
    request_id: u64,
    /// `now` read after the send.
    sent: Millis,
}

/// A response the binary logs (ADR 0004 D7 Answers; spec §17, §42 Reboots).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The client's phase when the response arrived, before it moves on.
    pub phase: Phase,
    /// The request answered (not the response's code, which may be 0xFF).
    pub operation: ipc::Operation,
    pub status: u8,
    pub reason: u8,
    pub detail: u16,
}

/// Why the connection to the helper ended (ADR 0005 D5; spec §16, §17, §41).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    /// End of file: the helper closed the connection.
    Closed,
    /// A receive failed with this errno; `EMSGSIZE` also for a message longer
    /// than the buffer.
    RecvFailed(u16),
    /// A send failed with this errno.
    SendFailed(u16),
    /// No response within `HEARTBEAT_TIMEOUT` of the request.
    NoAnswer,
    /// A response failed a check, or its status is not one the phase allows.
    BadResponse,
    /// The helper speaks another protocol version (ADR 0005 D5, Version
    /// mismatch).
    Version,
}

impl Lost {
    /// How long after the end of the connection the next connect is made:
    /// `VERSION_RETRY_INTERVAL` after [`Lost::Version`], otherwise
    /// `RECONNECT_INTERVAL` (ADR 0005 D5).
    pub const fn retry_after(self) -> Millis {
        match self {
            Lost::Version => crate::VERSION_RETRY_INTERVAL,
            Lost::Closed
            | Lost::RecvFailed(_)
            | Lost::SendFailed(_)
            | Lost::NoAnswer
            | Lost::BadResponse => crate::RECONNECT_INTERVAL,
        }
    }
}

/// What the helper reported in the last `GET_STATUS` (ADR 0005 D5; spec §19).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// `active_generation`; 0 if the helper holds no ruleset.
    pub generation: u64,
    /// The digest reported with it.
    pub digest: [u8; 32],
    pub failsafe_active: bool,
}

/// A response that passed the checks (§17).
struct Checked<'m> {
    status: u8,
    reason: u8,
    detail: u16,
    body: &'m [u8],
}

/// The minimal Network Agent (ADR 0004 D7). One `Client` is one connection
/// and is never reused (ADR 0005 D5).
pub struct Client {
    session_id: [u8; 16],
    saved: Saved,
    /// `ruleset::digest` of the saved ruleset's canonical part, if present.
    digest: Option<[u8; 32]>,
    /// Answers not yet taken, oldest first (ADR 0004 D7 Answers).
    answers: [Option<Answer>; 2],
    /// From the last checked `GET_STATUS` response (ADR 0005 D5).
    held: Option<Held>,
    phase: Phase,
    /// The index of the saved ruleset's next message (Restore, Reload).
    next_message: usize,
    /// Request IDs start at 1 and increase by 1 (spec §22).
    next_request_id: u64,
    outstanding: Option<Outstanding>,
    /// `now` read after the last send.
    last_send: Millis,
}

impl Client {
    /// `None` if `session_id` is all zero (spec §21).
    pub fn new(session_id: [u8; 16], saved: Saved, now: Millis) -> Option<Client> {
        if session_id == [0; 16] {
            return None;
        }
        let digest = match &saved {
            Saved::Present(ruleset) => ruleset.digest(),
            Saved::Missing | Saved::Invalid => None,
        };
        Some(Client {
            session_id,
            saved,
            digest,
            answers: [None; 2],
            held: None,
            phase: Phase::Hello,
            next_message: 0,
            next_request_id: 1,
            outstanding: None,
            last_send: now,
        })
    }

    /// Receives once and checks any message, judges the response deadline,
    /// then, if nothing is outstanding, sends at most one request
    /// (ADR 0004 D7, "Behaviour per call"). A checked response whose status
    /// is not OK, or that answers `SYNC_COMMIT` or `STARTUP_COMPLETE`, is
    /// recorded for [`Client::take_answer`] (ADR 0004 D7 Answers).
    ///
    /// `Err` means that the connection has ended, and why (ADR 0005 D5). The
    /// caller then takes the answers still recorded, drops the `Client` and
    /// closes the descriptor; it does not call `turn` again.
    pub fn turn(&mut self, io: &mut dyn ChannelIo) -> Result<(), Lost> {
        let mut buf = [0u8; ipc::MAX_IPC_MESSAGE];
        match io.recv(&mut buf) {
            Ok(Received::Message { len, transport }) => {
                let message = buf.get(..len).ok_or(Lost::RecvFailed(EMSGSIZE))?;
                self.receive(message, transport)?;
            }
            Ok(Received::Nothing) => {}
            Ok(Received::Closed) => return Err(Lost::Closed),
            Err(errno) => return Err(Lost::RecvFailed(errno)),
        }
        if let Some(request) = self.outstanding {
            let deadline = after(request.sent, crate::HEARTBEAT_TIMEOUT);
            if io.now() >= deadline {
                return Err(Lost::NoAnswer);
            }
            return Ok(());
        }
        self.send_next(io)
    }

    /// `Millis(0)` when a request is to be sent now, the response deadline
    /// while one is outstanding, and the next PING time in Steady
    /// (ADR 0004 D7 Timing).
    pub fn wake_at(&self) -> Option<Millis> {
        if let Some(request) = self.outstanding {
            return Some(after(request.sent, crate::HEARTBEAT_TIMEOUT));
        }
        match self.phase {
            Phase::Steady => Some(after(self.last_send, crate::HEARTBEAT_INTERVAL)),
            _ => Some(Millis(0)),
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// What the helper reported in the last `GET_STATUS` response that passed
    /// the checks, and `None` before the first. A later commit does not change
    /// it (ADR 0005 D5).
    pub fn held(&self) -> Option<Held> {
        self.held
    }

    /// Removes and returns the oldest recorded answer (ADR 0004 D7 Answers).
    pub fn take_answer(&mut self) -> Option<Answer> {
        let [first, second] = &mut self.answers;
        let oldest = first.take();
        *first = second.take();
        oldest
    }

    /// Keeps `answer`, discarding the oldest if both slots are full
    /// (ADR 0004 D7 Answers).
    fn record(&mut self, answer: Answer) {
        let [first, second] = &mut self.answers;
        if second.is_some() {
            *first = second.take();
        }
        if first.is_none() {
            *first = Some(answer);
        } else {
            *second = Some(answer);
        }
    }

    /// A received message: it must answer the outstanding request and pass
    /// the checks; then the phase moves on (ADR 0004 D7). Another protocol
    /// version is judged before everything else (ADR 0005 D5).
    fn receive(&mut self, message: &[u8], transport: ipc::Transport) -> Result<(), Lost> {
        if other_version(message) {
            return Err(Lost::Version);
        }
        let request = self.outstanding.take().ok_or(Lost::BadResponse)?;
        if transport != ipc::Transport::CLEAN {
            return Err(Lost::BadResponse);
        }
        let checked = self.check(&request, message);
        let checked = checked.ok_or(Lost::BadResponse)?;
        let logged = matches!(
            request.operation,
            ipc::Operation::SyncCommit | ipc::Operation::StartupComplete
        );
        if checked.status != OK || logged {
            self.record(Answer {
                phase: self.phase,
                operation: request.operation,
                status: checked.status,
                reason: checked.reason,
                detail: checked.detail,
            });
        }
        let operation = request.operation;
        self.phase = self.next_phase(operation, checked.status, checked.body)?;
        Ok(())
    }

    /// The branch table and the Restore, Reload and STARTUP_COMPLETE rules
    /// (ADR 0004 D7 Sequence). A status not named for the phase is
    /// `BadResponse`.
    fn next_phase(
        &mut self,
        operation: ipc::Operation,
        status: u8,
        body: &[u8],
    ) -> Result<Phase, Lost> {
        let commit = operation == ipc::Operation::SyncCommit;
        let phase = match (self.phase, status) {
            (Phase::Hello, OK) => Phase::Status,
            (Phase::Status, OK) => self.branch(body)?,
            (Phase::Restore | Phase::Reload, OK) if commit => Phase::Steady,
            (phase @ (Phase::Restore | Phase::Reload), OK) => {
                let next = self.next_message.checked_add(1);
                self.next_message = next.ok_or(Lost::BadResponse)?;
                phase
            }
            // The helper has already discarded the staging (spec §23).
            (Phase::Restore, REJECTED | APPLY_FAILED) => RULESET_INVALID,
            (Phase::Reload, REJECTED | APPLY_FAILED) => Phase::Steady,
            // BAD_STATE can occur (spec §42 Failsafe at startup).
            (Phase::StartupComplete(_), OK | BAD_STATE) => Phase::Steady,
            (Phase::Steady, OK) => Phase::Steady,
            _ => return Err(Lost::BadResponse),
        };
        Ok(phase)
    }

    /// Step 2 of the sequence: records what the helper holds. If it holds a
    /// ruleset, nothing is left to offer (ADR 0005 D5); otherwise branch on
    /// `table_state` and the saved file (ADR 0004 D7).
    fn branch(&mut self, status: &[u8]) -> Result<Phase, Lost> {
        let held = held_from(status).ok_or(Lost::BadResponse)?;
        self.held = Some(held);
        if held.generation != 0 {
            return Ok(Phase::Steady);
        }
        let restore = match status.get(STATUS_TABLE_STATE).copied() {
            Some(PRESENT) => false,
            Some(ABSENT | OUTDATED) => true,
            _ => return Err(Lost::BadResponse),
        };
        self.next_message = 0;
        let phase = match (&self.saved, restore) {
            (Saved::Present(_), true) => Phase::Restore,
            (Saved::Present(_), false) => Phase::Reload,
            (Saved::Missing, true) => NO_RULESET,
            (Saved::Invalid, true) => RULESET_INVALID,
            (Saved::Missing | Saved::Invalid, false) => Phase::Steady,
        };
        Ok(phase)
    }

    /// §17 Response checks in the Network Agent (ADR 0004 D7 Checks).
    /// Returns the status, reason, detail and body.
    fn check<'m>(&self, request: &Outstanding, message: &'m [u8]) -> Option<Checked<'m>> {
        let [version, operation] = field::<2>(message, 0)?;
        let flags = u16::from_le_bytes(field(message, 2)?);
        let session: [u8; 16] = field(message, 4)?;
        let request_id = u64::from_le_bytes(field(message, 20)?);
        let payload_len = usize::from(u16::from_le_bytes(field(message, 28)?));
        // Reading the status also requires at least HEADER_SIZE + 4 bytes.
        let [status, reason] = field::<2>(message, 30)?;
        let detail = u16::from_le_bytes(field(message, 32)?);
        let body = message.get(34..)?;

        if ipc::HEADER_SIZE.checked_add(payload_len) != Some(message.len()) {
            return None;
        }
        if version != ipc::PROTOCOL_VERSION || flags != 0 {
            return None;
        }
        let answers = operation == request.operation.response_code();
        let error = operation == ipc::ERROR_OPERATION && status != OK;
        if !(answers || error) || request_id != request.request_id {
            return None;
        }
        let session_ok = session == self.session_id || (status != OK && session == [0; 16]);
        if !session_ok || !status_ok(status, reason, detail) {
            return None;
        }
        let body_len = if status == OK {
            body_size(request.operation)
        } else {
            0
        };
        if body.len() != body_len {
            return None;
        }
        if status == OK && !self.body_ok(request.operation, body) {
            return None;
        }
        Some(Checked {
            status,
            reason,
            detail,
            body,
        })
    }

    /// Every field of an `OK` body in range (§19).
    fn body_ok(&self, operation: ipc::Operation, body: &[u8]) -> bool {
        match operation {
            ipc::Operation::GetStatus => status_in_range(body),
            ipc::Operation::SyncCommit => self.commit_matches(body),
            _ => true,
        }
    }

    /// `CommitResult`: the saved header's generation, and the digest of the
    /// saved canonical encoding.
    fn commit_matches(&self, body: &[u8]) -> bool {
        let generation = match &self.saved {
            Saved::Present(saved) => saved.generation(),
            Saved::Missing | Saved::Invalid => return false,
        };
        let reported = field::<8>(body, 0).map(u64::from_le_bytes);
        let digest = field::<32>(body, 8);
        reported == Some(generation) && digest.is_some() && digest == self.digest
    }

    /// Sends the phase's next request if one is due (ADR 0004 D7). In
    /// Steady, a PING is due at `last_send + HEARTBEAT_INTERVAL`.
    fn send_next(&mut self, io: &mut dyn ChannelIo) -> Result<(), Lost> {
        if self.phase == Phase::Steady {
            let due = after(self.last_send, crate::HEARTBEAT_INTERVAL);
            if io.now() < due {
                return Ok(());
            }
        }
        let request_id = self.next_request_id;
        let mut buf = [0u8; ipc::MAX_IPC_MESSAGE];
        let encoded = self.encode_next(request_id, &mut buf);
        let (operation, len) = encoded.ok_or(Lost::BadResponse)?;
        let message = buf.get(..len).ok_or(Lost::BadResponse)?;
        io.send(message).map_err(Lost::SendFailed)?;
        let sent = io.now();
        self.outstanding = Some(Outstanding {
            operation,
            request_id,
            sent,
        });
        self.last_send = sent;
        let next = request_id.checked_add(1);
        self.next_request_id = next.ok_or(Lost::BadResponse)?;
        Ok(())
    }

    /// The phase's next request, encoded into `buf`.
    fn encode_next(
        &self,
        request_id: u64,
        buf: &mut [u8; ipc::MAX_IPC_MESSAGE],
    ) -> Option<(ipc::Operation, usize)> {
        let hello = hello_payload(self.session_id);
        let reason = match self.phase {
            Phase::StartupComplete(reason) => [reason as u8],
            _ => [0],
        };
        let (operation, payload) = match self.phase {
            Phase::Hello => (ipc::Operation::Hello, hello.as_slice()),
            Phase::Status => (ipc::Operation::GetStatus, EMPTY),
            Phase::Restore | Phase::Reload => self.saved_message()?,
            Phase::StartupComplete(_) => (ipc::Operation::StartupComplete, reason.as_slice()),
            Phase::Steady => (ipc::Operation::Ping, EMPTY),
        };
        // HELLO carries an all-zero session ID in its header (spec §21).
        let session = if operation == ipc::Operation::Hello {
            [0; 16]
        } else {
            self.session_id
        };
        let len = encode(buf, operation, &session, request_id, payload)?;
        Some((operation, len))
    }

    /// The saved ruleset's next message, in file order.
    fn saved_message(&self) -> Option<(ipc::Operation, &[u8])> {
        match &self.saved {
            Saved::Present(saved) => saved.message(self.next_message),
            Saved::Missing | Saved::Invalid => None,
        }
    }
}

/// `protocol_version` 1 and the session ID (§19 Hello).
fn hello_payload(session_id: [u8; 16]) -> [u8; HELLO_SIZE] {
    let mut payload = [0u8; HELLO_SIZE];
    let version = u16::from(ipc::PROTOCOL_VERSION).to_le_bytes();
    for (dst, src) in payload.iter_mut().zip(version.iter().chain(&session_id)) {
        *dst = *src;
    }
    payload
}

/// Writes a request into `buf`: the §17 header, little-endian, with flags 0,
/// then the payload. Returns its length.
fn encode(
    buf: &mut [u8; ipc::MAX_IPC_MESSAGE],
    operation: ipc::Operation,
    session: &[u8; 16],
    request_id: u64,
    payload: &[u8],
) -> Option<usize> {
    let payload_len = u16::try_from(payload.len()).ok()?.to_le_bytes();
    let request_id = request_id.to_le_bytes();
    let start = [ipc::PROTOCOL_VERSION, operation.code(), 0, 0];
    let parts: [&[u8]; 5] = [&start, session, &request_id, &payload_len, payload];
    let mut len: usize = 0;
    for part in parts {
        len = len.checked_add(part.len())?;
    }
    if len > buf.len() {
        return None;
    }
    for (dst, src) in buf.iter_mut().zip(parts.into_iter().flatten()) {
        *dst = *src;
    }
    Some(len)
}

/// `N` bytes of `bytes` at `offset`.
fn field<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    bytes.get(offset..end)?.try_into().ok()
}

/// Whether a response shows that the helper speaks another protocol version:
/// its first byte is not `PROTOCOL_VERSION`, or its status, the first byte
/// after the header, is `BAD_VERSION` (ADR 0005 D5). A byte the message is
/// too short for shows nothing.
fn other_version(message: &[u8]) -> bool {
    let version = message.first().copied();
    let status = message.get(ipc::HEADER_SIZE).copied();
    version.is_some_and(|version| version != ipc::PROTOCOL_VERSION) || status == Some(BAD_VERSION)
}

/// What a checked §19 `Status` body says the helper holds.
fn held_from(status: &[u8]) -> Option<Held> {
    Some(Held {
        generation: u64::from_le_bytes(field(status, STATUS_GENERATION)?),
        digest: field(status, STATUS_DIGEST)?,
        failsafe_active: *status.get(STATUS_FAILSAFE_ACTIVE)? == 1,
    })
}

/// The size of the `OK` body of the operation's response (§19).
fn body_size(operation: ipc::Operation) -> usize {
    match operation {
        ipc::Operation::GetStatus => ipc::STATUS_SIZE,
        ipc::Operation::SyncCommit => ipc::COMMIT_RESULT_SIZE,
        _ => 0,
    }
}

/// `status` is defined, and `reason` and `detail` are as §17 allows for it.
fn status_ok(status: u8, reason: u8, detail: u16) -> bool {
    let reason_ok = match status {
        BAD_MESSAGE => (1..=MAX_BAD_MESSAGE_REASON).contains(&reason),
        BAD_PAYLOAD => (1..=MAX_BAD_PAYLOAD_REASON).contains(&reason),
        REJECTED => (1..=MAX_REJECTED_REASON).contains(&reason),
        _ => reason == 0,
    };
    let detail_ok = status == APPLY_FAILED || detail == 0;
    status <= MAX_STATUS && reason_ok && detail_ok
}

/// Every field of a §19 `Status` in range: booleans 0 or 1, `table_state`
/// 1-3, `enforcement_mode` 0-2. Any value of the other fields' types is.
fn status_in_range(body: &[u8]) -> bool {
    let flag = |offset: usize| matches!(body.get(offset), Some(0 | 1));
    let mode = matches!(body.get(STATUS_ENFORCEMENT_MODE), Some(0..=2));
    let table = matches!(body.get(STATUS_TABLE_STATE), Some(1..=3));
    let flags = flag(STATUS_PROTECTED) && flag(STATUS_FAILSAFE_ACTIVE);
    mode && table && flags && flag(STATUS_DRIFT_DETECTED)
}
