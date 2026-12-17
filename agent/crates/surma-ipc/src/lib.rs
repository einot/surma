//! Firewall Helper IPC parser and session state machine
//! (docs/linux-agent-security-spec.md §16-§24, §41-§43; ADR 0001,
//! docs/adr/0001-ipc-wire-format.md).
//!
//! The crate performs no I/O and keeps no clock. The helper's event loop
//! reads one message with `recvmsg()` (§16) and gives [`Machine::handle`] the
//! bytes it read and three facts about the call ([`Transport`]). `handle`
//! applies the checks of §24 in order, writes exactly one response (§17)
//! into the buffer it is given, and reaches the kernel and the status
//! counters only through the [`Backend`] the helper implements.
//!
//! The ruleset format and its validation live in `surma-ruleset`, which this
//! crate re-exports as [`ruleset`].

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod machine;
mod wire;

use alloc::vec::Vec;

pub use machine::Machine;
pub use surma_ruleset as ruleset;

/// The only protocol version (§17 Version).
pub const PROTOCOL_VERSION: u8 = 1;
/// Size of the IPC header in bytes (§17).
pub const HEADER_SIZE: usize = 30;
/// The largest message in either direction (§17, §18).
pub const MAX_IPC_MESSAGE: usize = 256;
/// Size of the `ResponseStatus` that starts every response payload (§17).
pub const RESPONSE_STATUS_SIZE: usize = 4;
/// Size of the `Status` body of a `GET_STATUS` response (§19).
pub const STATUS_SIZE: usize = 81;
/// Size of the `CommitResult` body of a `SYNC_COMMIT` response (§19).
pub const COMMIT_RESULT_SIZE: usize = 40;
/// Set in the operation byte of a response (§17 Operation codes).
pub const RESPONSE_BIT: u8 = 0x80;
/// Operation byte of the response to a message whose operation cannot be
/// identified (§17 Responses).
pub const ERROR_OPERATION: u8 = 0xFF;

/// A request operation (§19 "Operation codes and payloads").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Operation {
    Hello = 0x01,
    Ping = 0x02,
    GetStatus = 0x03,
    SyncBegin = 0x10,
    SyncSet = 0x11,
    SyncElement = 0x12,
    SyncRule = 0x13,
    SyncCommit = 0x14,
    SyncAbort = 0x15,
    StartupComplete = 0x20,
    FailsafeEnter = 0x21,
    FailsafeLeave = 0x22,
}

impl Operation {
    /// The operation with this request code, if there is one. Response
    /// codes, `0x00`, `0x7F` and `0xFF` are not request codes (§17).
    pub const fn from_code(code: u8) -> Option<Operation> {
        Some(match code {
            0x01 => Operation::Hello,
            0x02 => Operation::Ping,
            0x03 => Operation::GetStatus,
            0x10 => Operation::SyncBegin,
            0x11 => Operation::SyncSet,
            0x12 => Operation::SyncElement,
            0x13 => Operation::SyncRule,
            0x14 => Operation::SyncCommit,
            0x15 => Operation::SyncAbort,
            0x20 => Operation::StartupComplete,
            0x21 => Operation::FailsafeEnter,
            0x22 => Operation::FailsafeLeave,
            _ => return None,
        })
    }

    pub const fn code(self) -> u8 {
        self as u8
    }

    /// The code of this operation's response: `code | 0x80`.
    pub const fn response_code(self) -> u8 {
        self.code() | RESPONSE_BIT
    }

    /// The size of the request payload (§19).
    pub const fn payload_size(self) -> usize {
        match self {
            Operation::Hello => 18,
            Operation::Ping
            | Operation::GetStatus
            | Operation::SyncAbort
            | Operation::FailsafeEnter
            | Operation::FailsafeLeave => 0,
            Operation::SyncBegin => ruleset::HEADER_SIZE,
            Operation::SyncSet => ruleset::SET_DECL_SIZE,
            Operation::SyncElement => ruleset::SET_ELEMENT_SIZE,
            Operation::SyncRule => ruleset::RULE_RECORD_SIZE,
            Operation::SyncCommit => ruleset::SIGNATURE_SIZE,
            Operation::StartupComplete => 1,
        }
    }
}

/// The status of a response (§17 "Status codes").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StatusCode {
    Ok = 0,
    BadMessage = 1,
    BadVersion = 2,
    BadOperation = 3,
    BadFlags = 4,
    BadSession = 5,
    BadRequestId = 6,
    BadState = 7,
    BadLength = 8,
    BadPayload = 9,
    Rejected = 10,
    Unsupported = 11,
    ApplyFailed = 12,
}

impl StatusCode {
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// The session state (§23 States).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    NoSession,
    Idle,
    Staging,
}

/// The helper's view of `table inet surma` (§19 Status, §42).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TableState {
    Present = 1,
    Absent = 2,
    SchemaOutdated = 3,
}

/// Why the Network Agent sends `STARTUP_COMPLETE` (§19).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StartupReason {
    NoRuleset = 1,
    RulesetInvalid = 2,
}

/// The wire number of a ruleset rejection code (§17 table). The numbers are
/// 1-30 in the declaration order of [`ruleset::Code`], and never change.
pub const fn rejection_number(code: ruleset::Code) -> u8 {
    use ruleset::Code;
    match code {
        Code::Truncated => 1,
        Code::UnsupportedFormat => 2,
        Code::UnknownFeature => 3,
        Code::BadHostId => 4,
        Code::BadGeneration => 5,
        Code::BadMode => 6,
        Code::LimitExceeded => 7,
        Code::BadLength => 8,
        Code::BadSetId => 9,
        Code::BadFamily => 10,
        Code::BadName => 11,
        Code::DuplicateName => 12,
        Code::UndeclaredSet => 13,
        Code::ElementOrder => 14,
        Code::BadPrefix => 15,
        Code::FamilyMismatch => 16,
        Code::ElementOverlap => 17,
        Code::BadRuleIndex => 18,
        Code::BadLayer => 19,
        Code::LayerOrder => 20,
        Code::BadDirection => 21,
        Code::BadAction => 22,
        Code::BadProtocol => 23,
        Code::BadLabel => 24,
        Code::BadMatch => 25,
        Code::BadPorts => 26,
        Code::BadIcmpTypes => 27,
        Code::UnknownKey => 28,
        Code::BadSignature => 29,
        Code::UnexpectedRecord => 30,
    }
}

/// Facts about the `recvmsg()` call (§16 Receiving).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Transport {
    /// `MSG_TRUNC` was set: the message was longer than the buffer.
    pub truncated: bool,
    /// `MSG_CTRUNC` was set.
    pub control_truncated: bool,
    /// Ancillary data arrived.
    pub ancillary: bool,
}

impl Transport {
    /// No flag set and no ancillary data.
    pub const CLEAN: Transport = Transport {
        truncated: false,
        control_truncated: false,
        ancillary: false,
    };
}

/// The helper's current view of `table inet surma` (§42).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableView {
    pub state: TableState,
    /// The marker's generation; ignored when the table is absent. A table
    /// whose marker is unreadable is reported as `SchemaOutdated` with
    /// generation 0 (§42 Table marker).
    pub generation: u64,
    /// The marker's digest; ignored unless the table is present.
    pub digest: [u8; 32],
    /// Whether the failsafe is active (§19 Startup and failsafe). Follows
    /// the reconciliation target, the last batch the helper applied (§42
    /// Changes by other tools), not the marker now in the kernel; while the
    /// helper has applied no batch, it is the marker's flag, and `false` if
    /// the table is absent or its marker cannot be read in full.
    pub failsafe_active: bool,
}

/// The `Status` of §19, encoded as given by `GET_STATUS`. Booleans encode as
/// 0 or 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub active_generation: u64,
    pub enforcement_mode: u8,
    pub table_state: u8,
    pub protected: bool,
    pub failsafe_active: bool,
    pub restore_count: u32,
    pub drift_detected: bool,
    pub foreign_base_chains: u16,
    pub kernel_generation: u32,
    pub ruleset_digest: [u8; 32],
    pub helper_schema: u16,
    pub format_version: u16,
    pub supported_features: u64,
    pub max_sets: u16,
    pub max_set_elements: u32,
    pub max_rules: u32,
    pub max_icmp_types: u32,
}

/// The kernel refused a netlink batch (§17 `APPLY_FAILED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplyError {
    /// The positive errno, or 0 if there was none or it does not fit.
    pub errno: u16,
}

/// A validated ruleset held by the machine, staged or committed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RulesetView<'a> {
    pub header: ruleset::Header,
    pub sets: &'a [ruleset::SetDecl],
    pub elements: &'a [ruleset::SetElement],
    pub rules: &'a [ruleset::Rule],
    /// SHA-256("surma-ruleset-v1" || canonical encoding).
    pub digest: [u8; 32],
}

/// The result of handling one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Bytes of the response buffer to send.
    pub len: usize,
    /// The status of the response; equals byte 30 of it.
    pub status: StatusCode,
    /// The message passed §24 steps 1-9 and [`Machine::state`] is not
    /// [`State::NoSession`] once it has been handled, so the heartbeat timer
    /// restarts once the response has been sent (§24, §41). Before a session
    /// exists only the accepted `HELLO` gives `true`; a message that passes
    /// steps 1-9 there and is rejected consumes its request ID (§22) but
    /// gives `false`.
    pub heartbeat: bool,
}

/// The capacity of one record buffer (§18): how many records of each kind it
/// can hold without reallocating. See [`Machine::record_capacity`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    pub sets: usize,
    pub elements: usize,
    pub rules: usize,
}

/// Trusted configuration read at bootstrap (§9).
#[derive(Clone, Debug)]
pub struct Config {
    pub host_id: [u8; 16],
    pub keys: Vec<(u8, ruleset::PublicKey)>,
    pub limits: ruleset::Limits,
    pub failsafe_configured: bool,
}

/// What the helper implements for the machine: the table, the kernel and the
/// status counters (§24 step 14).
pub trait Backend {
    /// The current view of the table (§42). The machine relies on no side
    /// effect and may call this any number of times while it handles a
    /// message. It reflects every batch the kernel has accepted (§19, §42):
    /// once `commit`, `failsafe_enter` or `failsafe_leave` has returned
    /// `Ok`, the table is present with the current schema until another
    /// tool changes it. Its `failsafe_active` follows the last batch the
    /// helper applied (the reconciliation target, §42), not later changes by
    /// other tools; while the helper has applied no batch, it is the
    /// marker's flag, and `false` if the table is absent or its marker
    /// cannot be read in full.
    fn table(&mut self) -> TableView;
    /// Applies a verified ruleset as one atomic whole-table batch (§42
    /// Commit batch), its default deny in the ruleset's enforcement mode.
    /// On `Ok`, the batch wrote the marker with the failsafe inactive, so
    /// `table()` reports `failsafe_active == false` from then on, whatever
    /// another tool does to the table, until a later `failsafe_enter`
    /// returns `Ok`. On `Err`, nothing changed and `table()` reports what
    /// it reported before.
    fn commit(&mut self, ruleset: &RulesetView<'_>) -> Result<(), ApplyError>;
    /// `STARTUP_COMPLETE` was accepted (§4, §19).
    fn startup_complete(&mut self, reason: StartupReason);
    /// Applies the failsafe policy as one atomic whole-table batch (§19,
    /// §42 Failsafe batch), whether the table is present, schema-outdated
    /// or absent, with the default deny always built as in ENFORCE and the
    /// marker recording ENFORCE and the generation and digest that §42
    /// Failsafe batch prescribes, from the first source that applies: the
    /// ruleset the helper holds committed; else the failsafe target, whose
    /// marker is written again unchanged; else, when the helper holds
    /// neither, the view's generation and the old marker's digest, which
    /// the backend reads itself when that marker is readable (an absent
    /// table or an unreadable marker gives generation 0 and an all-zero
    /// digest). On `Ok`, `table()` reports the table present with the
    /// current schema, and `failsafe_active == true` from then on,
    /// whatever another tool does to the table, until a later `commit` or
    /// `failsafe_leave` returns `Ok`. On `Err`, nothing changed and
    /// `table()` reports what it reported before.
    fn failsafe_enter(&mut self) -> Result<(), ApplyError>;
    /// Re-applies `committed` in place of the failsafe policy, as the
    /// commit batch would (§42 Commit batch), its default deny in the
    /// committed ruleset's enforcement mode. On `Ok`, `table()` reports
    /// `failsafe_active == false` from then on, whatever another tool does
    /// to the table, until a later `failsafe_enter` returns `Ok`. On `Err`,
    /// nothing changed and `table()` reports what it reported before.
    fn failsafe_leave(&mut self, committed: &RulesetView<'_>) -> Result<(), ApplyError>;
    /// The §19 Status. `active_generation`, `ruleset_digest` and
    /// `enforcement_mode` are those of the ruleset the helper holds
    /// committed, and 0, all zero and 0 while it holds none, whatever the
    /// table's marker records, except that `enforcement_mode` is ENFORCE
    /// while the failsafe is active (§19 Status, §42 Startup, Resend).
    fn status(&mut self) -> Status;
}
