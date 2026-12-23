# ADR 0001: Firewall Helper IPC wire format and state machine

- Status: Proposed
- Date: 2026-09-29
- Amended: 2026-09-30, recording the user's decisions on the first pass
  and adding the equal-generation reload (Amendment of 2026-09-30, below);
  2026-10-01, resolving the review and audit findings on the
  implementation (Amendment of 2026-10-01, below), and again on
  2026-10-01, resolving a senior audit finding on the failsafe and the
  self-heal (Amendment of 2026-10-01: the failsafe and the self-heal,
  below); 2026-10-02, recording the user's decisions on the items the
  two amendments of 2026-10-01 left open (User decisions of 2026-10-02,
  below); 2026-10-04, resolving a supervisor finding and three senior
  audit findings, with the user's approval (Amendment of 2026-10-04,
  below); 2026-10-05, recording the user's decisions D1-D3 and resolving
  the findings of a supervisor review and a senior re-audit (Amendment of
  2026-10-05, below), and again on 2026-10-05, clarifying D1 and D3
  (Amendment of 2026-10-05, second round, below), and a third time on
  2026-10-05, moving the controller's recovery procedure to
  `docs/controller-recovery-design.md` (Amendment of 2026-10-05, third
  round, below); the design is closed for this pull request (Open items
  for Milestone 1b, below); 2026-12-17, adding `max_icmp_types` to
  `Status` for issue einot/surma#106 (Amendment of 2026-12-17, below);
  2026-12-23, notes for the two services of ADR 0005 (next item)
- **Partly superseded on 2026-12-23 by ADR 0005** (two services). The text
  below is unchanged apart from notes with that date. The wire format, the
  generation rule and all codes stay. What differs once ADR 0005 is
  implemented (issue #29):
  - HELLO is sent once per connection, not once per process, and request
    IDs start again with each connection (decision 5; assumption 18);
  - a failed channel, a missed heartbeat or a bad response ends the
    connection, not the process (decision 1; assumptions 28-30 and 40);
    the helper keeps its committed ruleset;
  - the helper's timer starts when it accepts a connection, not when it
    enters its loop (assumption 40);
  - the two sides are separate programs, so their versions can differ, and
    from the first release on every change to the IPC format raises
    `PROTOCOL_VERSION` (assumptions 14 and 71).
- Scope: Milestone 1a, implementation step 2 of
  `docs/linux-agent-security-spec.md` §57 ("IPC parser and state machine,
  with fuzz targets")
- Spec sections: §16-§19, §21-§24, §41, §43 of
  `docs/linux-agent-security-spec.md`; the amendment of 2026-09-30 also
  changes §42 and §44, that of 2026-10-01 also changes §56, the
  second of 2026-10-01 changes §18, §19, §42, §44, §56 and §58, and the
  decisions of 2026-10-02 change §19, §42, §44 and §56 and
  ARCHITECTURE.md §8.4 step 2, §8.5, §13.1 and §25.3, and the amendment
  of 2026-10-04 changes §19, §42, §44 and §56 and ARCHITECTURE.md §4.4
  and §8.4 steps 3 and 6, the amendment of 2026-10-05 changes §19, §42,
  §44, §56 and §58 and ARCHITECTURE.md §8.4 step 3, its second round
  changes §42, §44 and §56 and ARCHITECTURE.md §8.4 step 3, and its third
  round moves the controller's procedure out of §42, §44, §56 and
  ARCHITECTURE.md §8.4 step 3 into `docs/controller-recovery-design.md`;
  the amendment of 2026-12-17 changes §17, §19 and §24, ARCHITECTURE.md
  §9.3 and `proto/surma/agent/v1/agent.proto`
- Implemented by: `agent/crates/surma-ipc` (new)

## Context

The spec fixed the 30-byte IPC header (§17), the operation names and the
SYNC_* payloads (§19), the status fields (§19), and the outline of the
session rules (§21), request IDs (§22), the authorization state machine
(§23) and the parser checklist (§24). It left open the numeric operation
codes, the response format, the status codes, the payloads of the
non-ruleset operations, the exact Status layout, the meaning of the
reserved `flags`, the exact request-ID and session rules, the full
transition table, what the parser does with each kind of malformed input,
and the resource bounds. An implementer could not write the parser without
deciding these, and two implementers would have decided them differently.

The ruleset record layouts, encoding values, canonical order, limits and
rejection codes of §19-§20 are implemented in Go and Rust and pinned by
`testdata/ruleset/vectors.txt`. This ADR changes none of them. It builds
on the public API of `agent/crates/surma-ruleset` as it stands
(`Validator`, `verify_digest`, `Code`, `Limits`, `PublicKey`, the record
types), without modifying that crate.

## Decision

The spec sections above now define the wire format completely. In summary:

1. **Transport (§16).** Strict request/response, at most one outstanding
   request. One `recvmsg()` per message into a 256-byte buffer; oversize is
   detected by `MSG_TRUNC`; a 0 return is end of file; received descriptors
   are closed before the message is looked at. Non-blocking send; a failed
   send is a channel failure.
2. **Header and codes (§17, §19).** Version 1. One-byte operation codes in
   ranges by purpose; a response is `code | 0x80`; `0xFF` answers a message
   whose operation cannot be identified. Every flag bit is must-understand.
3. **Responses (§17).** Every message gets exactly one response: the same
   header, then a 4-byte `ResponseStatus { status, reason, detail }`, then
   a body only when the status is `OK`. Thirteen status codes (0-12), with
   sub-reasons for `BAD_MESSAGE`, `BAD_PAYLOAD` and `REJECTED`; `REJECTED`
   carries the ruleset rejection code as a number.
4. **Payloads (§19).** `Hello` (18 bytes), `StartupComplete` (1 byte),
   `Signature` (64 bytes), `CommitResult` (40 bytes), `Status` (77 bytes,
   field order unchanged; 81 bytes since the amendment of 2026-12-17,
   which appends `max_icmp_types`); PING, GET_STATUS, SYNC_ABORT and
   FAILSAFE_* have empty payloads.
5. **Sessions and request IDs (§21, §22).** Expected session ID is zero
   before HELLO and the stored one after; constant-time comparison;
   HELLO once per process. Request IDs strictly increase, with gaps
   allowed, no wraparound, and consumption at the request-ID check.
   (2026-12-23: once per connection, ADR 0005 D5.)
6. **State machine (§23).** NO_SESSION, IDLE, STAGING; no terminal state;
   an explicit state-check table and transition table; any non-OK response
   in STAGING discards the staged ruleset; record order is enforced by the
   record validator (`unexpected_record`, `bad_length`).
7. **Parser (§24).** Fourteen steps with the status for each, the request-ID
   check moved before the state check, and normative worked examples in
   hex (E1-E8, X1-X20; the amendment adds E9 and X21-X24).
8. **Resources (§18).** Two record buffers allocated at initialization and
   swapped on commit; one `Validator` per staging; nothing else allocated
   per message; no IPC rate limit.
9. **Reload at equal generation (§19, §42; added by the amendment).** A
   restarted helper accepts the ruleset its table's marker records, with
   the same generation and digest, while it holds no ruleset, so that it
   can again restore the table and leave the failsafe.
10. **The self-heal and the failsafe (§19, §42; added by the second
    amendment of 2026-10-01).** The helper restores the table the last
    batch it applied built, so while the failsafe is active it restores
    the failsafe table, never the committed ruleset, and the failsafe
    ends only by a commit or FAILSAFE_LEAVE. Since the user's decisions
    of 2026-10-02, the failsafe table's default deny is always built as
    in ENFORCE.

### Public API of `surma-ipc`

This is the minimal interface the tests may rely on. The implementation
may add private items and may add public items, but tests use only what is
listed here. Signatures are given in Rust; everything not listed is
unspecified.

Crate properties:

- `#![no_std]` with `extern crate alloc`; `#![forbid(unsafe_code)]`;
  `[lints] workspace = true` (the workspace denies `unwrap`, `expect`,
  `panic`, indexing and unchecked arithmetic).
- Its only dependency is the path dependency on the sibling crate
  `surma-ruleset`, which it re-exports: `pub use surma_ruleset as ruleset;`.
- No I/O, no clock, no global or static mutable state, no features.

Constants:

```rust
pub const PROTOCOL_VERSION: u8 = 1;
pub const HEADER_SIZE: usize = 30;
pub const MAX_IPC_MESSAGE: usize = 256;
pub const RESPONSE_STATUS_SIZE: usize = 4;
pub const STATUS_SIZE: usize = 81;
pub const COMMIT_RESULT_SIZE: usize = 40;
pub const RESPONSE_BIT: u8 = 0x80;
pub const ERROR_OPERATION: u8 = 0xFF;
```

Enums (each `#[derive(Clone, Copy, Debug, PartialEq, Eq)]`):

```rust
#[repr(u8)]
pub enum Operation {
    Hello = 0x01, Ping = 0x02, GetStatus = 0x03,
    SyncBegin = 0x10, SyncSet = 0x11, SyncElement = 0x12, SyncRule = 0x13,
    SyncCommit = 0x14, SyncAbort = 0x15,
    StartupComplete = 0x20, FailsafeEnter = 0x21, FailsafeLeave = 0x22,
}
impl Operation {
    pub const fn from_code(code: u8) -> Option<Operation>; // request codes only
    pub const fn code(self) -> u8;
    pub const fn response_code(self) -> u8;                // code | 0x80
    pub const fn payload_size(self) -> usize;              // §19 request size
}

#[repr(u8)]
pub enum StatusCode {
    Ok = 0, BadMessage = 1, BadVersion = 2, BadOperation = 3, BadFlags = 4,
    BadSession = 5, BadRequestId = 6, BadState = 7, BadLength = 8,
    BadPayload = 9, Rejected = 10, Unsupported = 11, ApplyFailed = 12,
}
impl StatusCode {
    pub const fn code(self) -> u8;
}

pub enum State { NoSession, Idle, Staging }

#[repr(u8)]
pub enum TableState { Present = 1, Absent = 2, SchemaOutdated = 3 }

#[repr(u8)]
pub enum StartupReason { NoRuleset = 1, RulesetInvalid = 2 }
```

A mapping from the ruleset rejection code to its wire number (§17 table):

```rust
pub const fn rejection_number(code: ruleset::Code) -> u8;
```

Plain data (`#[derive(Clone, Copy, Debug, PartialEq, Eq)]` where the field
types allow, all fields public):

```rust
/// Facts about the recvmsg() call (§16). `Default` is all false.
#[derive(Default)]
pub struct Transport {
    pub truncated: bool,          // MSG_TRUNC was set
    pub control_truncated: bool,  // MSG_CTRUNC was set
    pub ancillary: bool,          // ancillary data arrived
}
impl Transport { pub const CLEAN: Transport; }   // all false

/// The helper's current view of `table inet surma` (§42).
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

/// §19 Status, encoded verbatim by GET_STATUS. Booleans encode as 0 or 1.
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

/// The kernel refused a batch; errno as in §17 (0 if none or > u16::MAX).
pub struct ApplyError { pub errno: u16 }

/// A validated ruleset held by the machine (staged or committed).
pub struct RulesetView<'a> {
    pub header: ruleset::Header,
    pub sets: &'a [ruleset::SetDecl],
    pub elements: &'a [ruleset::SetElement],
    pub rules: &'a [ruleset::Rule],
    pub digest: [u8; 32],         // SHA-256("surma-ruleset-v1" || encoding)
}

/// Result of handling one message.
pub struct Outcome {
    pub len: usize,               // bytes of the response buffer to send
    pub status: StatusCode,       // equals byte 30 of the response
    pub heartbeat: bool,          // the message passed §24 steps 1-9 and a
                                  // session exists after it was handled (§41)
}

/// The capacity of one record buffer (§18): how many records of each kind
/// it can hold without reallocating.
pub struct Capacity {
    pub sets: usize,
    pub elements: usize,
    pub rules: usize,
}

/// Trusted configuration read at bootstrap (§9). Clone + Debug.
pub struct Config {
    pub host_id: [u8; 16],
    pub keys: alloc::vec::Vec<(u8, ruleset::PublicKey)>,
    pub limits: ruleset::Limits,
    pub failsafe_configured: bool,
}
```

The interface the helper implements (object-safe):

```rust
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
```

The state machine:

```rust
pub struct Machine { /* private */ }
impl Machine {
    pub fn new(config: Config) -> Machine;
    pub fn handle(
        &mut self,
        message: &[u8],
        transport: Transport,
        backend: &mut dyn Backend,
        response: &mut [u8; MAX_IPC_MESSAGE],
    ) -> Outcome;
    pub fn state(&self) -> State;
    pub fn last_request_id(&self) -> u64;
    pub fn committed(&self) -> Option<RulesetView<'_>>;
    pub fn record_capacity(&self) -> [Capacity; 2];
}
```

Semantics:

- `Machine::new` allocates the two record buffers (§18) with capacity
  from `config.limits`, starts in `NoSession` with last request ID 0,
  nothing committed and no STARTUP_COMPLETE accepted. It calls nothing on
  any backend.
- `handle` is the single entry point and is total: for every `message` of
  any length, including empty and longer than `MAX_IPC_MESSAGE`, and every
  `transport`, it returns without panicking. It writes exactly one response
  into `response[..outcome.len]`, formatted as §17 requires, with
  `HEADER_SIZE + RESPONSE_STATUS_SIZE <= outcome.len <= MAX_IPC_MESSAGE`.
  Bytes after `outcome.len` are unspecified. It applies the checks of §24
  in order and the transitions of §23.
- Backend calls. `commit` is called exactly once for each SYNC_COMMIT
  that passed §24 steps 1-13, with the staged ruleset. `startup_complete`,
  `failsafe_enter`, `failsafe_leave` and `status` are each called exactly
  once for each STARTUP_COMPLETE, FAILSAFE_ENTER, FAILSAFE_LEAVE and
  GET_STATUS that passed steps 1-13. `failsafe_leave` receives the
  committed ruleset. None of these is called for any other message.
  `table` may be called while checking SYNC_BEGIN, SYNC_COMMIT,
  STARTUP_COMPLETE and FAILSAFE_LEAVE.
- `commit` returning `Ok` makes the staged ruleset the committed one (the
  buffers swap) and the response `OK` with `CommitResult`. `Err(e)` gives
  `APPLY_FAILED` with `detail = e.errno`, and the previously committed
  ruleset (if any) stays committed. Either way the state becomes `Idle`.
- `committed()` is `None` until a commit succeeds, and afterwards returns
  the last committed ruleset. Staging, aborting, rejecting or failing to
  apply a later ruleset never changes it.
- A reload at equal generation (§19 generation rule, case d) is an
  ordinary commit: `commit` is called with the staged ruleset, and on `Ok`
  the buffers swap, `committed()` becomes `Some` with that generation and
  digest, and the response is `OK` with `CommitResult`. The machine uses
  `TableView::digest` only for case d, and only at SYNC_COMMIT.
- `last_request_id()` is the last consumed request ID (§22).
- `Outcome::heartbeat` is `true` exactly when the message passed §24 steps
  1-9 and `state()` is not `NoSession` once `handle` returns (§24, §41).
  So in `NoSession` only an accepted HELLO gives `true`; a message that
  passes steps 1-9 there and is rejected (BAD_STATE, BAD_LENGTH,
  BAD_PAYLOAD) consumes its request ID but gives `false`. From the
  accepted HELLO on, `heartbeat` is `true` exactly for the messages that
  passed steps 1-9.
- The failsafe. The machine keeps no failsafe flag of its own: FAILSAFE_LEAVE
  reads `TableView::failsafe_active`, and the `Backend` contract above
  makes that view follow every accepted batch. In particular a successful
  SYNC_COMMIT, including a reload, ends the failsafe only because `commit`
  returning `Ok` obliges `table()` to report it inactive (§19). The
  self-heal of §42 is the helper's, outside the machine; it re-applies the
  reconciliation target, so it neither ends the failsafe nor changes what
  `table()` reports as `failsafe_active` (assumptions 44, 45).
- Allocation: `handle` allocates only when a SYNC_BEGIN reaches step 13,
  where it creates one `ruleset::Validator` from `config.limits`. Records
  are pushed into the preallocated buffers, which never grow.
- `record_capacity()` returns the capacities of the two record buffers, in
  no particular order. From `Machine::new` on, every component of each is
  at least the corresponding limit in `config.limits` (`max_sets`,
  `max_set_elements`, `max_rules`), and the two returned values, compared
  as an unordered pair, never change for the life of the `Machine`,
  whatever is staged, committed, aborted or rejected. It exists so that the §18 rule that the buffers are sized
  once and never grow can be tested without a counting allocator.
- Constant time: the session ID comparison is branch-free over all 16
  bytes (§21). This is best effort: without an external crate, Rust gives
  no guarantee that the optimizer keeps it branch-free.

## Assumptions

Each item below is a value or rule chosen here, not fixed by the spec
before this ADR, by `CLAUDE.md`, or by an earlier decision. Each is a
judgement call open to challenge.

1. **Operation code values and ranges.** 0x01-0x03, 0x10-0x15, 0x20-0x22,
   grouped by purpose, with 0x00 invalid and 0x7F never assigned. Any
   distinct values would do; ranges only aid reading dumps.
2. **Response marker `code | 0x80`, and `0xFF` as ERROR.** A response code
   derived from the request lets a reader pair them without a table.
3. **Every message is answered, even one too short to hold a header.**
   The alternative, silently dropping it, leaves the Network Agent waiting
   until its heartbeat expires and hides the cause. The answer carries
   request ID 0, which no valid request uses.
4. **Response `request_id` and `session_id` rules.** The request ID is
   echoed whenever the header was received; the session ID only if the
   message passed the session check, so a sender without the ID never
   learns it.
5. **A 4-byte `ResponseStatus` (`status`, `reason`, `detail`).** A
   separate `reason` byte keeps the status list short while giving every
   malformed-input case a distinct, testable answer. `detail` carries the
   kernel's errno for `APPLY_FAILED`; nothing else uses it.
6. **The status list and its values (0-12).** In particular: no `BUSY`
   (a single-threaded helper with one outstanding request is never busy,
   and a status that is never sent is an untested path); no `INTERNAL`
   (a broken invariant terminates the process, §35, so there is no one to
   answer); `UNSUPPORTED` exists only for a failsafe operation without a
   configured failsafe policy; `APPLY_FAILED` is separate from `REJECTED`
   because it is caused by the kernel, not by the ruleset.
7. **`BAD_MESSAGE` and `BAD_PAYLOAD` reason values and their order.**
8. **Wire numbers for the ruleset rejection codes**, 1-30 in the
   declaration order of `Code` in `surma-ruleset`, with `unexpected_record`
   last. The codes and their names are unchanged; only a number is added
   for the wire.
9. **`Hello` layout**: `protocol_version: u16` then `session_id`. The
   spec named the two fields; the widths and order are chosen here. The
   protocol version must be 1, which duplicates the header version; it is
   kept because §19 names it and it costs two bytes.
10. **`PING` carries no nonce**, since `request_id` already pairs PING and
    PONG.
11. **`StartupComplete.reason` values** `NO_RULESET = 1`,
    `RULESET_INVALID = 2`, 0 invalid.
12. **SYNC_COMMIT reports `CommitResult { generation, digest }`.** The
    Network Agent already knows both; returning them lets it confirm what
    the helper applied rather than assume it (§41: never assume an
    operation was applied because it was sent).
13. **Status value encodings**: `enforcement_mode` 0 means none; booleans
    are 0 or 1; `table_state` uses the values of `TableState` in
    `agent.proto`; the digest is all zero when no ruleset is active. The
    field order and widths are those §19 already listed.
14. **Flags are all must-understand, and there is no negotiation.** This
    rests on the observation that both processes are one executable
    (§8, §51), so a version or flag skew can only come from a bug.
    (2026-12-23: they are now two programs. Flags stay must-understand and
    there is still no negotiation; ADR 0005, D5 has the rule for a version
    mismatch.)
15. **Request IDs: strictly increasing with gaps allowed, starting above
    0, no wraparound.** Consecutive IDs were rejected: they would add a
    way for the two sides to fall out of step without a security benefit,
    since request IDs are not authorization (§22).
16. **A request ID is consumed at the request-ID check (step 9), whatever
    happens after.** This required swapping the spec's steps 9 and 10 (see
    Tightened sentences).
17. **Constant-time session comparison**, best effort, as defence in depth.
18. **A second HELLO is `BAD_SESSION`** (it carries a zero session ID) or
    `BAD_STATE` (if it carries the current one). A rejected HELLO does not
    use up the one allowed HELLO.
19. **Any non-OK response in STAGING discards the staged ruleset**,
    including messages that fail before the session check. The spec said
    "a rejected operation"; this reads it as broadly as possible, because
    in STAGING the only cost of discarding is that the agent starts again.
20. **Record-order violations are `REJECTED` with `unexpected_record`,
    and an early SYNC_COMMIT is `REJECTED` with `bad_length`, not
    `BAD_STATE`.** The record validator in `surma-ruleset` already
    enforces the order and reports these codes, so there is one
    implementation of the rule rather than two.
21. **Order of the IPC-only header checks**: the §20 header checks first,
    then host ID equality, then the generation rule.
22. **The generation rule also compares with the generation this helper
    process last committed, and is checked again at SYNC_COMMIT.** Without
    the first, an older ruleset could be restored while another tool has
    deleted the table and the rate-limited restore (§42) has not yet run.
    The second closes the window between SYNC_BEGIN and SYNC_COMMIT. For a
    schema-outdated table, a greater generation is accepted as well as an
    equal one.
23. **STARTUP_COMPLETE conditions are evaluated against the table view at
    the moment of the request**, and a rejected STARTUP_COMPLETE does not
    count as the one accepted.
24. **Failsafe**: `UNSUPPORTED` when no failsafe policy is configured
    (§9 says the failsafe prefixes are optional configuration);
    FAILSAFE_ENTER is idempotent; FAILSAFE_LEAVE needs the failsafe active
    and a committed ruleset in memory; a successful SYNC_COMMIT ends the
    failsafe. The failsafe itself is a Milestone 1b deliverable
    (ARCHITECTURE.md §23.2); in 1a the helper is built with no failsafe
    policy, so both operations answer `UNSUPPORTED`, and the codes are
    allocated now so that they never move. *Approved by the user on
    2026-09-30, including that a successful SYNC_COMMIT ends the
    failsafe.*
25. **Two record buffers, swapped on commit**, rather than one. §42 says
    the helper keeps the committed ruleset "in its preallocated staging
    buffers"; with one buffer, staging a new ruleset would destroy the
    copy needed to restore the table in the meantime. This doubles the
    ruleset memory (a few MiB at the provisional limits).
26. **One `Validator` allocation per SYNC_BEGIN.** `surma-ruleset`'s
    `Validator` cannot be reset, so a fresh one is created for each
    staging. Its size depends only on the configured limits. The
    alternative, adding a reset to `surma-ruleset`, was not needed.
27. **No IPC rate limit.** §40 lists "maximum operation rate" as an
    example of a protocol-level limit. With one peer, one outstanding
    request and bounded work per request, a rate limit removes no
    capability from a compromised Network Agent (§18). *Approved by the
    user on 2026-09-30.*
28. **Transport details for the later event-loop task**: a non-blocking
    socket; `EAGAIN` on send is a channel failure; a 0 return from
    `recvmsg()` is end of file even if it was an empty message; the
    helper never enables `SO_PASSCRED`. The control buffer's size is left
    to the implementation, since the kernel closes descriptors that do
    not fit.
29. **Heartbeat restart points (§41)**: the helper restarts its timer after
    sending the response to a message that passed steps 1-9 (since the
    amendment of 2026-10-01, only while a session exists; assumption 40),
    and the Network Agent measures only its outstanding request. The values of
    `HEARTBEAT_INTERVAL` and `HEARTBEAT_TIMEOUT` are not decided here; they
    remain examples in §41 until measured.
30. **No terminal state.** Request-ID exhaustion behaves like one (every
    request is rejected), and shared fate ends the process. (2026-12-23:
    the end of the connection now resets it, ADR 0005 D5.)
31. **The crate's API shape**: a `Backend` trait called from within
    `handle`, rather than `handle` returning an action for the caller to
    perform and a second call to report the result. The trait keeps a
    single entry point with no half-finished state between calls, which
    suits fuzzing and makes misuse impossible rather than merely detectable.

Assumptions 32-39 were added by the amendment of 2026-09-30. The user
approved the equal-generation reload **in principle** on 2026-09-30; the
exact design below is the architect's, for review.

32. **Case d of the generation rule, exactly.** An equal generation passes
    only if the table is present with the current schema, this process
    has committed no ruleset, and the marker's generation and digest both
    equal the ruleset's. The requirement to hold nothing and the digest
    comparison came from the user's approval; limiting case d to the
    current schema, and writing it as a fourth case of condition 2 rather
    than as a change to condition 1, are choices made here.
33. **Tentative acceptance at SYNC_BEGIN.** There the digest is unknown, so
    case d is evaluated without its digest condition. Nothing is applied
    at SYNC_BEGIN, so a tentative acceptance costs at most one staging.
34. **The digest is compared at SYNC_COMMIT after `finish` and before the
    signing key and signature checks**, as part of the generation rule's
    second evaluation, which already sat in that position. Reasons: the
    comparison is cheap and a mismatch is refused whatever the signature,
    so verifying first would spend an Ed25519 verification on a ruleset
    that is refused anyway; the order changes only which code a ruleset
    that is wrong in two ways receives; and nothing is applied until the
    signature has verified, so comparing an unauthenticated digest first
    admits nothing. The digest is not secret (the Network Agent holds the
    ruleset, and `GET_STATUS` reports a digest), so the comparison need not
    be constant time.
35. **`bad_generation` for every refusal under the rule**, including a
    digest mismatch. This was a constraint of the task, not a choice; it is
    recorded so that no one adds a code for it. The rejection codes and
    their numbers 1-30 are unchanged.
36. **The marker stores the full 32-byte digest, and `Present` means the
    whole marker was read.** The spec named "ruleset digest" as a marker
    field without a length; ARCHITECTURE.md §13.1's example shows eight hex
    digits. A 32-bit prefix would reduce the comparison to a checksum, so
    §42 now requires the full value. The kernel accepts rule userdata of up
    to 256 bytes (`NFT_USERDATA_MAXLEN`, Sources), so it fits. What the
    helper reports for a table whose marker it cannot read in full was
    left to the nftables-interface unit, with the one constraint that it
    is never `Present`. On 2026-10-05 the user decided it (D2): such a
    table is reported as `SchemaOutdated` with generation 0 (assumption
    56).
37. **The Network Agent re-sends its saved ruleset at every start while the
    table is present with the current schema**, and sends no
    STARTUP_COMPLETE if that is rejected (§42 Startup). The Network Agent's
    side is not part of this unit; this fixes only what it must do for the
    reload to happen.
38. **The reload ends the failsafe**, as any successful commit does
    (assumption 24, approved). It is not special-cased to preserve the
    marker's failsafe flag. The re-applied policy is the last signed
    ruleset, which is the fail-static default (ARCHITECTURE.md §8.5), and
    the Network Agent, which saw `failsafe_active` in `GET_STATUS`, can
    send FAILSAFE_ENTER again; when it should is the Network Agent's
    failsafe policy (Milestone 1b).
39. **The schema-outdated case (b) is unchanged**: an equal generation is
    accepted there without comparing digests, as the spec said before this
    ADR. Adding the digest comparison there too would make the rule
    uniform, but the gap did not need it and the user did not ask for it.

Assumptions 40-43 were added by the amendment of 2026-10-01. Each is the
architect's judgement call. The two questions they left to the user, a
counting-allocator test outside `surma-ipc` (42) and `ed25519-dalek` as a
dev-dependency (43), were decided by the user on 2026-10-02: neither is
added (User decisions of 2026-10-02, below).

40. **Before a session exists, only the accepted HELLO restarts the
    helper's heartbeat timer.** §41 said that a peer that never sends HELLO
    is treated as dead, while its exact rule (and the implementation)
    restarted the timer for any message that passed steps 1-9, including a
    zero-session message before HELLO that is answered BAD_STATE. The
    implementation changes, not the sentence, because (a) it is the
    fail-closed reading: a peer that keeps the helper alive without ever
    establishing a session is not the Network Agent this protocol
    describes, which sends HELLO first (§42 Startup); (b) §24 already
    justified the restart by the peer being "in the session", and before
    HELLO there is no session. Request-ID consumption is unchanged: such a
    message still consumes its ID (§22), so consumption and heartbeat now
    differ before HELLO, and only there. Consequence assumed: the Network
    Agent must send an accepted HELLO within `HEARTBEAT_TIMEOUT` of the
    helper entering its IPC loop; a rejected HELLO followed by a valid one
    is fine if both fall in that time.
41. **The failsafe obligation lives on `Backend`, not in the machine.** The
    machine already read the failsafe from `TableView`, and the spec
    already said that the marker records it, but nothing required the view
    to follow a successful commit. The alternative, a flag kept in the
    machine, was rejected: after a restart the marker is the only record of
    the failsafe, so the machine would need the table anyway. The contract
    is stated for `commit`, `failsafe_enter` and `failsafe_leave`, on both
    `Ok` and `Err`.
    As first written, this assumption also argued that a machine flag and
    the marker "could disagree". The second amendment of 2026-10-01 then
    made the view's flag follow the backend's reconciliation target rather
    than the kernel's marker (assumption 45), so the helper now keeps, on
    purpose, a record that can differ from the marker: after another tool
    rewrites or deletes the table, the target says what the helper will
    restore, and the marker is what it will overwrite. The argument that
    survives is about a single owner, not about a single copy. The backend
    applies every batch and must keep the target for the self-heal anyway,
    so it is the one place inside the helper process where the failsafe is
    recorded: the target while there is one, the marker read from the
    kernel while there is none (assumption 45). A flag in the machine would
    be a second copy of that record, kept by a different component: it
    would have to be seeded from the marker after a restart, which the
    machine never reads except through `TableView`, and kept in step with
    every batch. It would add a way for two records inside one process to
    disagree, with no other tool involved, and make nothing more accurate.
    The machine therefore still holds no failsafe flag and reads
    `TableView::failsafe_active` whenever it needs it.
42. **`Machine::record_capacity` is public API added for testability.** A
    counting `#[global_allocator]` would test the §18 allocation rule
    directly, but implementing `GlobalAlloc` needs `unsafe impl`, and the
    workspace's `unsafe_code = "forbid"` applies to every target of
    `surma-ipc`, including its integration tests; `forbid` cannot be
    lifted in a file. Whether to add such a test elsewhere was left to the
    user, who decided on 2026-10-02 not to add one (N1, User decisions of
    2026-10-02). The accessor catches a wrong `RecordSet` capacity and any growth
    of the two buffers; it does not catch a stray allocation elsewhere in
    `handle`, which remains a matter for review. The order of the returned
    pair is unspecified so that a commit's swap does not show through.
43. **The maximum-size test of §44 stages but does not commit at the
    limits.** The test cannot sign a generated ruleset: the signing seed
    is public (`testdata/ruleset/vectors.txt` header) but signing in Rust
    would need `ed25519-dalek` as a dev-dependency of `surma-ipc`, which
    the user decided on 2026-10-02 not to add (N3, User decisions of
    2026-10-02), and a maximum-size vector in `vectors.txt`
    would be about 3.7 MB of hex. Staging a maximum-size ruleset into each
    of the two buffers (before and after a commit of `minimal`, which swaps
    them), with SYNC_COMMIT then answered `bad_signature`, exercises both
    buffers at full capacity and the digest over the whole encoding. A
    successful commit at the limits is left to the nftables tests of §44.

Assumptions 44-50 were added by the second amendment of 2026-10-01 (the
failsafe and the self-heal), each as the architect's judgement call. On
2026-10-02 the user decided three of them, 48, 49 and 50, each time
following the architect's recommendation (User decisions of 2026-10-02,
below); their headings below now state the decision. Assumptions 44-47
remain the architect's judgement calls, with two exceptions in
assumption 47: its enforcement mode follows from the decision on 50, and
its digest rule for a schema-outdated table from the user's approval of
2026-10-04 (assumption 54).

44. **The self-heal re-applies a reconciliation target: the table the last
    batch the helper applied built.** The target is the committed ruleset
    after a successful commit (reload included) or FAILSAFE_LEAVE, the
    failsafe table after a successful FAILSAFE_ENTER, and nothing in a
    process that has applied no batch. It changes in the same step in
    which the kernel accepts the batch, so the event the batch itself
    raises finds the table equal to the target; the helper does not filter
    its own events. Two alternatives were rejected. *Comparing with the
    committed ruleset, but skipping the comparison while the kernel's
    marker shows the failsafe*: a deleted table has no marker, so the
    helper would then restore the committed ruleset and end the failsafe,
    which is the finding in its table-absent form; and any tool that can
    write a marker could switch the self-heal off by setting the flag.
    *Suspending the self-heal while the failsafe is active*: another tool's
    `flush ruleset` would then leave the host without Surma's rules until
    the failsafe ends, which is weaker than restoring the failsafe.
45. **The view's `failsafe_active` follows the target, not the kernel's
    marker; the marker is read only while there is no target.** The
    `Backend` contract already said "from then on" (assumption 41), and a
    deleted or rewritten table no longer carries the flag the helper
    wrote. A consequence assumed: while another tool has deleted the table
    and the rate-limited restore has not run, `GET_STATUS` reports the
    failsafe active and the table absent, which is accurate on both counts.
    After a service restart there is no target, so `failsafe_active` is
    read from the marker, and inactive if the table is absent or the
    marker cannot be read in full (the spec already said the marker is the
    only record of the failsafe after a restart).
46. **The failsafe batch rebuilds the whole table, in the shape of the
    commit batch.** The spec said FAILSAFE_ENTER "replaces the layer
    chains"; how was not specified. One whole-table batch is atomic, works
    whether the table is present, schema-outdated or absent, and is the
    same batch for FAILSAFE_ENTER and for a restore, so restoring the
    failsafe needs no second batch shape. Consequences assumed: the
    committed ruleset's sets are dropped while the failsafe is active (the
    failsafe policy uses none), counters restart from zero, and the fixed
    parts are rebuilt. The preamble and self-preservation rules are
    rebuilt identical for a table with the current schema, and become the
    current schema's for a schema-outdated table, as a commit would make
    them; ARCHITECTURE.md §8.5 and §25.3 now say so. The default deny is
    not always rebuilt identical: since decision 50 it is always built as
    in ENFORCE, so on a host in AUDIT mode it deliberately changes from
    log-and-accept to drop. As first written, this assumption read
    "identical" into the words "unchanged" (§8.5) and "stay as they are"
    (§25.3); both phrases have since been replaced.
47. **The failsafe marker's generation and digest come from the committed
    ruleset, else the failsafe target, else the view** (§42 Failsafe
    batch). For a view, since the amendment of 2026-10-04: the generation
    the view reports (0 if absent), and the old marker's digest whenever
    the helper can read it in full, which covers a table present with the
    current schema and a schema-outdated table whose marker an earlier
    helper wrote; an all-zero digest for an absent table or an unreadable
    marker. The rule was chosen so that the batch never widens what the
    §19 generation rule accepts; §42 gives the case analysis. As first
    written, a schema-outdated table always got an all-zero digest,
    because `TableView::digest` is defined only for a present table. A
    senior audit showed that this made the honest reload at the same
    generation impossible after a restart, so that the failsafe outlived
    the restart until the controller sent a greater generation (Amendment
    of 2026-10-04). The backend now reads the old digest itself while it
    builds the batch; the machine and `TableView` are unchanged. As first
    written, the marker's enforcement mode came from the same sources,
    with ENFORCE when none was recorded; since the decision on assumption
    50 the failsafe marker always records ENFORCE (assumption 51).
48. **A restarted helper does not adopt the failsafe recorded in its
    marker as a target.** *Decided by the user on 2026-10-02, following the
    architect's recommendation, together with S2 (N2).* It reports the
    failsafe from the marker but re-applies nothing until the reload, a
    commit or a FAILSAFE_ENTER gives it a target, as it already did for the
    committed ruleset. The alternative, restoring the failsafe table from
    the marker read at startup, would make that marker a source of state
    for the rest of the process, which is the same kind of change as the
    generation floor of S2; the user declined both. The window this leaves
    is the one the 2026-09-30 amendment already lists (Consequences): until
    the reload, the restarted helper only detects and reports.
49. **FAILSAFE_ENTER with the table absent creates the failsafe table.**
    *Decided by the user on 2026-10-02, following the architect's
    recommendation; §19, §42, §44 and §56 state it as behaviour.* The
    machine accepts FAILSAFE_ENTER in IDLE whenever a failsafe policy is
    configured, whatever the table (§23 State check; §19 Startup and
    failsafe, "allowed in IDLE whether or not the failsafe is already
    active"), and then calls `failsafe_enter`, so what an absent table
    means is the backend's to define. Building the failsafe table is the
    reading of "apply the local failsafe policy" that fails closed: the
    operator configured a failsafe, and on a host with none of Surma's
    rules any other answer leaves the host with no containment at all. It
    gives a compromised
    Network Agent one capability it did not have: on a host with no Surma
    table, it can cut traffic down to the failsafe policy. §19 and §56 say
    so. Two alternatives were rejected:
    - *The backend answers `APPLY_FAILED` while the table is absent.* It
      needs no change to the machine or its tests and adds no capability.
      It loses because `APPLY_FAILED` means that the kernel refused a
      batch and carries the kernel's errno (§17, assumption 6): here no
      batch would have been sent, so the Network Agent could not tell this
      refusal from a kernel fault, and the configured failsafe would not
      take effect on a host that has none of Surma's rules, which is the
      fail-open outcome.
    - *The machine answers `BAD_STATE` while the table is absent and
      nothing is committed.* It reports the cause accurately and also adds
      no capability. It loses because it puts a table condition on an
      operation the §23 state check so far accepts unconditionally, which
      changes the machine and its tests, and because it too leaves the
      configured failsafe without effect on exactly the hosts that have
      none of Surma's rules.
    How the failsafe batch on an absent or schema-outdated table interacts
    with STARTUP_COMPLETE is assumption 53.
50. **The failsafe's default deny is always built as in ENFORCE.**
    *Decided by the user on 2026-10-02, following the architect's
    recommendation.* As first written, this assumption kept the status
    quo: ARCHITECTURE.md §8.5 called the default deny "unchanged" in the
    failsafe, so on a host in AUDIT mode the failsafe's default deny logged
    and accepted, and the failsafe contained nothing. The decision reverses
    that: whatever mode the committed ruleset, or the table the batch
    replaces, records, the failsafe table drops what its policy does not
    allow (§19 Enforcement mode; §42 Failsafe batch; ARCHITECTURE.md §8.5,
    §25.3). The failsafe marker records ENFORCE (assumption 51), and the
    mode is never carried forward from it: the next successful SYNC_COMMIT
    (the reload included) or FAILSAFE_LEAVE builds the default deny in the
    mode of the ruleset it applies, from that ruleset's signed header, and
    writes that mode to the marker. Consequences: a compromised Network
    Agent can cut a host in AUDIT mode down to the failsafe policy, which
    it could not before (§19, §56); and on such a host the failsafe can
    lock out a management path that the failsafe policy does not cover,
    the case AUDIT mode exists for (ARCHITECTURE.md §4.4). Both follow from
    choosing containment, and the failsafe stays disabled unless
    configured (ARCHITECTURE.md §8.5, `failsafe_timeout` default 0).

Assumptions 51-53 were added on 2026-10-02 while recording the user's
decisions. The user decided the questions above; each item below is the
architect's judgement call on a detail the decisions left open, and is
open to challenge.

51. **The failsafe marker records ENFORCE.** Decision 50 fixes how the
    default deny is built, not what the marker says. The marker records
    ENFORCE, the mode the failsafe table is actually built in, rather than
    the committed ruleset's mode, so that the marker describes the table in
    the kernel. Nothing is lost: every batch that leaves the failsafe takes
    its mode from a signed ruleset header (decision 50), never from a
    marker. The rest of the failsafe marker is as in assumption 47.
52. **`GET_STATUS` reports `enforcement_mode` ENFORCE while the failsafe is
    active** (§19 Status). Without a rule, a helper that holds a committed
    AUDIT ruleset and a restarted helper reading the failsafe marker could
    report different modes for the same table. Reporting the mode the
    table is built in agrees with the marker (assumption 51); the
    controller still sees that the failsafe is active (`failsafe_active`)
    and knows the mode of the ruleset it sent. The alternative, reporting
    the committed ruleset's mode, would say AUDIT about a table that drops.
53. **The Network Agent finishes its startup sequence before any
    FAILSAFE_ENTER, and the machine's STARTUP_COMPLETE condition is not
    changed** (§19 Startup and failsafe; §42 Startup, Failsafe at startup).
    A FAILSAFE_ENTER accepted in IDLE before STARTUP_COMPLETE, while the
    table is absent or schema-outdated, builds the failsafe table
    (decision 49), so the view is then present with the current schema and
    a following STARTUP_COMPLETE is `BAD_STATE` (§19). READY=1 is then
    sent only by a later successful SYNC_COMMIT (§4, case 2); without one,
    the start times out after `TimeoutStartSec` (30 s), systemd restarts
    the unit without changing firewall state (§4 Stopping), and the new
    helper finds the failsafe table present with the current schema and
    sends READY=1 at startup (§4, case 1). The rule placed on the Network
    Agent is that it sends FAILSAFE_ENTER only after the startup branch it
    took has ended: a successful SYNC_COMMIT, an accepted
    STARTUP_COMPLETE, or, for a present table, an answered reload. The
    helper does not enforce it. Changing the machine instead (for example,
    accepting STARTUP_COMPLETE while the target is a failsafe table, or
    sending READY=1 after FAILSAFE_ENTER) was considered and not
    recommended: the honest Network Agent never needs it, since the
    failsafe follows a long loss of controller contact (ARCHITECTURE.md
    §8.5) and so comes after startup; and the cost of a compromised
    Network Agent ignoring the rule is a readiness delay of at most the
    start timeout, which it could already cause by withholding the
    restore. Assumed, not specified anywhere before: that the restarted
    unit's readiness at startup (§4, case 1) is the intended recovery, and
    that no §44 test is added for this sequence in this unit.

Assumptions 54-59 were added by the amendment of 2026-10-04. The user
approved the architect's recommendations for that round on 2026-10-04
("I approve your recommendations", relayed by the session). That approval
covers the direction stated in 54 and 59. The details marked as
judgement calls are the architect's and are open to challenge.

54. **The failsafe marker keeps the old marker's digest when it can be
    read** (§42 Failsafe batch, source 3). *Approved by the user on
    2026-10-04.* For a schema-outdated table, case d then admits exactly
    the ruleset the old marker records, where case b admitted any ruleset
    at that generation, so the rule is narrower than before the failsafe
    and the honest reload still passes. Judgement call: the backend reads
    the digest from the marker itself while it builds the batch, so
    `TableView::digest` keeps its meaning (ignored unless present) and the
    machine is unchanged.
55. **The marker's encoding never changes with the helper schema** (§42
    Table marker). Judgement call. A schema change changes only the fixed
    parts; later schemas may append marker fields. Without this rule, an
    upgrade could make the old digest unreadable, and assumption 54 would
    fail for exactly the upgrade case it is meant for. No helper has
    shipped yet, so the rule costs nothing now.
56. **A table whose marker is unreadable is reported as schema-outdated
    with generation 0, and a failsafe batch over it writes generation 0
    and an all-zero digest when the helper holds neither a committed
    ruleset nor a failsafe target** (§42 Table marker, Failsafe batch). *The
    classification was decided by the user on 2026-10-05 (D2), following
    the recommendation of the session, the architect and the auditor.*
    As first written on 2026-10-04, this assumption gave the failsafe
    marker "the view's generation" and left the classification open,
    claiming the batch was safe "whatever the view reports". By assumption
    55, every marker a Surma helper wrote is readable, so an unreadable
    marker means that another tool damaged it. Before a failsafe, case b
    with generation 0 admits every correctly signed ruleset for this host.
    After a failsafe batch, case c with generation 0 admits the same
    rulesets, and case d is not needed, so the honest reload passes after
    a restart without the controller. The helper does not report readiness
    for such a table at startup (§4), so the Network Agent restores over
    it. The window this accepts is that an older signed ruleset can be
    installed while this helper process has committed nothing (§56). It is
    the window of N2, which the user accepted on 2026-10-02: only a process
    with `CAP_NET_ADMIN` can damage a marker, and it could delete the table
    instead.
57. **`active_generation` and `ruleset_digest` describe the ruleset this
    helper process holds committed: 0 and all zero while it holds none**,
    whatever the marker records (§19 Status). Judgement call, settling
    item (ii) of the senior audit finding. The alternative, reporting the
    marker's generation, would let the controller believe that a helper
    which cannot restore its table or leave the failsafe is at the
    desired generation, and it would send nothing. In normal operation
    the reload succeeds before the agent connects (§42 Startup), so the
    controller sees the right generation. `enforcement_mode` follows the
    same rule (assumption 60).
58. **The controller's resend and recompile rules** (§42 Startup, Resend;
    the recompile in docs/controller-recovery-design.md since 2026-10-05;
    ARCHITECTURE.md §8.4 step 3).
    - **Resend.** The controller sends its desired ruleset whenever the
      reported active generation is lower, which by assumption 57 includes
      0. It never resends at an equal generation to a helper that reports
      it active, because condition 1 would refuse it. This is the
      architect's judgement call of 2026-10-04.
    - **Recompile; the agent's reports can be false; the architect's
      judgement calls within D1.** Moved to
      docs/controller-recovery-design.md on 2026-10-05.
59. **§56 states that the failsafe survives service restarts** until an
    acceptable SYNC_COMMIT (the reload, or the controller's ruleset) or,
    where its conditions hold, FAILSAFE_LEAVE. *Approved by the user on
    2026-10-04.*

Assumptions 60-62 were added by the amendment of 2026-10-05. Each is
labelled with who decided it. The user's decisions of that date, D1-D3,
are also folded into assumptions 36, 56 and 58. The D1 part of 58, and
assumption 61 (D3), were moved to docs/controller-recovery-design.md on
2026-10-05.

60. **`enforcement_mode` is 0 (none) while the helper holds no committed
    ruleset and the failsafe is inactive** (§19 Status). *Architect's
    judgement call*, resolving finding F2. It follows the same rule as
    `active_generation` and `ruleset_digest` (assumption 57), so that the
    three fields agree on whether the helper holds a ruleset. While the
    failsafe is active it is ENFORCE, whether or not a ruleset is
    committed (assumption 52). The alternative, reporting the marker's
    mode, would describe a ruleset the helper does not hold, beside an
    `active_generation` of 0. `table_state` and `failsafe_active` already
    describe the kernel's table.
61. Moved to docs/controller-recovery-design.md on 2026-10-05.
62. **The window of §56 also covers a present table whose marker records
    generation 0** (§19 generation rule, §56, §58). *Architect's judgement
    call* on the wording, resolving finding F1. It is not a new window:
    - case c with generation 0, after a failsafe on an absent table or on
      an unreadable marker, admits exactly what cases a and b with
      generation 0 admitted;
    - the bullet now names those cases, and §19 and §58 say the same.

Assumptions 63-67 were added by the second round of 2026-10-05 to
clarify D1 and D3. They concern only the controller's procedure and were
moved, with their labels, to docs/controller-recovery-design.md on
2026-10-05 (Amendment of 2026-10-05, third round). Their numbers are kept
here so that the numbering has no gaps.

63. Moved to docs/controller-recovery-design.md on 2026-10-05.
64. Moved to docs/controller-recovery-design.md on 2026-10-05.
65. Moved to docs/controller-recovery-design.md on 2026-10-05.
66. Moved to docs/controller-recovery-design.md on 2026-10-05.
67. Moved to docs/controller-recovery-design.md on 2026-10-05.

Assumptions 68-72 were added by the amendment of 2026-12-17 (the ICMP
type limit in `Status`).

68. **`max_icmp_types` is appended to `Status`, at offset 77.** Issue
    einot/surma#106 and ADR 0002 U4 asked for four more bytes, not for
    their place. Appending keeps every earlier offset, so the first 77
    bytes of E8 and the tests that pin them stay as they were, and the
    four limits stay together in the order of §20. *Architect's choice.*
69. **`max_icmp_types` is a `u32`**, like `max_set_elements`, `max_rules`,
    `Limits::max_icmp_types` in `surma-ruleset` and the `uint32` of
    `agent.proto`. The backend can therefore report every value it can be
    configured with, without the clamp that `max_sets`, a `u16`, needs.
    *Architect's choice.*
70. **Every value of the four limits is in range** for the response checks
    of §17. §19 never said what "in range" means for the three earlier
    limits; this reads it as the whole range of each field's type, and §19
    now says so for all four. The alternative, that the Network Agent
    require the limits it was built with, was not taken: the helper's
    limits come from `Config` (Public API above), the Network Agent
    forwards them rather than judges them, and the helper checks every
    limit itself whatever it reports (§20). *Architect's judgement call;
    it adds no check and removes none.*
71. **No version constant changes.**
    - `PROTOCOL_VERSION` stays 1. The Network Agent and the Firewall
      Helper are one executable, forked from one process, so they cannot
      disagree about this protocol (§17 Version; §8, §51). Nothing has
      been released, so no peer uses the 77-byte layout (ADR 0002, U4:
      "before the first release"). A disagreement, however it arose,
      still fails closed: the Network Agent accepts an `OK` body only of
      exactly the §19 size (§17 Response checks).
      (2026-12-23: "one executable" no longer holds, ADR 0005. The version
      stays 1 because nothing has been released.)
    - The helper schema (`HELPER_SCHEMA` in `surma-nft`) identifies the
      fixed parts of the kernel table (§42 Table marker), none of which
      change.
    - The ruleset format version and feature bits stay, because the limits
      are not part of the encoding (§20; ADR 0002, U3, "No new format
      version"). `testdata/ruleset/vectors.txt` does not change.
72. **`Limits.max_icmp_types` in `agent.proto` carries the IPC field
    unchanged, and its absence is given no meaning.** In proto3 a
    `uint32` that was not sent reads as 0, which is also a valid limit.
    No agent without the field exists, because nothing has been released.
    What the controller does with the field is outside this change, as
    scoped for issue einot/surma#106.

## Amendment of 2026-09-30: reload at equal generation

### Problem

After a service restart with `table inet surma` present, the helper holds
no ruleset in memory. It cannot restore the table if another tool deletes
or changes it (§42), and it cannot perform FAILSAFE_LEAVE. The ruleset it
would need is the one the Network Agent saved, whose generation equals the
marker's, and the rule of the first pass refused it while the table was
present.

### Decision

A fourth case is added to condition 2 of the §19 generation rule:

```
d. the table is present with the current schema, this helper process has
   committed no ruleset, G equals the generation in its marker, and D
   equals the digest in its marker.
```

- At SYNC_BEGIN, where `D` is unknown, case d is evaluated without its
  last condition (tentative acceptance, assumption 33).
- At SYNC_COMMIT, after every announced record is staged (`finish`), the
  whole rule is evaluated again against the table view at that moment,
  now with `D`, before `unknown_key` and `bad_signature` (assumption 34).
- Every refusal is `bad_generation` (assumption 35).
- A reload that passes is an ordinary commit: the backend's `commit`
  replaces the table in one batch (this is the restore), the buffers swap
  so `committed()` is `Some`, FAILSAFE_LEAVE and the §42 self-heal from
  memory work, and the response is `OK` with `CommitResult`.

### Why it stays fail-closed and rollback-proof

- The generation is inside the signed bytes, and `D` is SHA-256 over the
  domain string and all of them. A ruleset that passes case d and then the
  signature check is therefore the signed ruleset the marker records
  (short of a SHA-256 collision): applying it changes no policy and cannot
  roll anything back.
- An equal generation with a different digest is refused. The controller
  never reuses a generation (§42), so this can only be a fault, and the
  helper does not guess which of the two is right.
- Case d requires that this process has committed nothing. Once a ruleset
  is committed, condition 1 requires a greater generation, so an equal
  generation is refused whatever the table shows (X15, X22).
- Case d requires a present table with the current schema. An absent
  table falls under case a and a schema-outdated one under case b, both
  unchanged.

### Threat cases

- **A compromised Network Agent replays the same signed ruleset.** At
  most one replay per process succeeds; after it, condition 1 refuses the
  generation. Failed attempts (`APPLY_FAILED`, or refusals) change
  nothing and may be repeated, bounded only by the absence of an IPC rate
  limit (assumption 27), each costing one staging. The one success
  re-creates the table with identical policy: rule counters restart from
  zero, a kernel ruleset-change event is emitted, and the failsafe ends if
  it was active. Ending the failsafe is no new capability: the same agent
  can send FAILSAFE_LEAVE whenever the helper holds a ruleset, and it
  alone decides when the failsafe is entered. Restarting the service to
  get another replay needs the agent to exit, which it could already do
  to deny service, and `RestartSec=5s` (§4) spaces restarts.
- **The table changes between SYNC_BEGIN and SYNC_COMMIT.** Within one
  message the view cannot change, because the helper is single-threaded
  and handles netlink events between messages (§53). Between messages it
  can, and the rule is evaluated again at SYNC_COMMIT against the view at
  that moment: a marker that now shows another generation is refused
  (X24); a table that is now absent falls under case a and is accepted,
  exactly like a restore at boot.
- **A schema-outdated table.** Case d does not apply; case b, unchanged,
  accepts `G >= marker generation` (assumption 39).
- **The helper already holds a committed ruleset.** An equal generation
  is refused by condition 1, whether the table is present (X15) or absent
  (X22).
- **A forged marker.** Any process with `CAP_NET_ADMIN` can write a
  `table inet surma` with any marker. Case d then admits only a correctly
  signed ruleset for this host with the forged generation and digest, and
  a process that can forge the table already controls the host's
  firewall. The marker was unauthenticated before this amendment too
  (cases b and c trust its generation).
- **Residual window, not introduced here.** Between a restart and a
  successful reload, if another tool deletes the table, case a accepts
  any correctly signed ruleset for this host, including an older one.
  This window existed before the amendment, and the reload shortens it
  by giving the helper a committed ruleset early. Closing it would need
  the helper to remember the marker it saw at startup; see Consequences.

### Public API change

One field is added to `TableView`: `pub digest: [u8; 32]`, the marker's
digest, ignored unless `state` is `Present`. Nothing else in the public
API changes: no new type, function, trait method, status or rejection
code. Every test fixture that builds a `TableView` must set the field.

## Amendment of 2026-10-01: review and audit findings

The `reviewer` and the `senior-security-auditor` examined the
implementation (`agent/crates/surma-ipc`, branch `feat/ipc-wire-format`
at 9643477) and reported five findings, all low. This records how each is
resolved. The finding texts are as relayed by the session; the architect
did not read the original reports.

- **R1, the order of the SYNC_BEGIN checks is untested.** The order was
  already fixed (§19 Order of checks; assumption 21). Resolved by tests
  only: a wrong host ID together with a refused generation is
  `bad_host_id`, and a wrong host ID together with a §20 header failure is
  the §20 code. No document changes.
- **R2, the §18 allocation rule and the §44 maximum-size test have no
  test.** Resolved in part: `Machine::record_capacity` is added
  (assumption 42), and a test stages a ruleset at exactly the default
  limits into each buffer (assumption 43). A counting-allocator test is
  not possible in `surma-ipc` under the workspace lints; the user decided
  on 2026-10-02 not to add one elsewhere (N1, below).
- **R3, the machine relies on the backend to end the failsafe at a
  commit, and nothing says so.** Resolved by making the obligation part of
  the `Backend` contract (Public API, Semantics; assumption 41) and by a
  sentence in §19 Startup and failsafe. The machine does not change. The
  test fixture must model the obligation, and the test that relied on a
  backend breaking it changes.
- **S1, §41 and its exact rule disagree on a peer that never sends HELLO.**
  Resolved for the sentence, by changing the exact rule and the
  implementation (assumption 40): before a session exists, only the HELLO
  that establishes it restarts the timer. §24 and §41 are reworded; no
  worked example changes its bytes, and the preamble of the rejected
  messages now says that "Consumed" covers the heartbeat only because a
  session exists in every example.
- **S2, an older signed ruleset can be installed while the table is
  absent and nothing is committed.** This is the residual window of the
  2026-09-30 amendment (Threat cases), and the implementation matches the
  spec. §56 listed only the boot case; it now also names the case of a
  table deleted by another tool after a service restart and before the
  reload. Closing the restart case, by keeping the marker read at startup
  as a generation floor, was left to the user, who decided on 2026-10-02
  to accept the window (N2, below); nothing in the generation rule
  changes.

### User decisions of 2026-10-02 on this amendment

The architect's report on this amendment left three items to the user,
N1-N3. On 2026-10-02 the user decided all three, following the
architect's recommendation each time ("Proceed according to the
architects recommendations", relayed by the session):

- **N1, a counting-allocator test crate: not added.** The §18 allocation
  rule is checked by `Machine::record_capacity` (assumption 42) and by
  review; a stray allocation elsewhere in `handle` remains a matter for
  review.
- **N2, the marker as a generation floor (S2): not adopted.** The window
  documented in §56 and in the 2026-09-30 amendment (Threat cases,
  Residual window) is accepted, and the §19 generation rule is unchanged.
  Assumption 48 was decided with it.
- **N3, `ed25519-dalek` as a dev-dependency of `surma-ipc`: not added.**
  The maximum-size test stays as assumption 43 describes it; a commit at
  the limits is left to the nftables tests of §44. No dependency changes.

### Public API change

Added: the type `Capacity` and `Machine::record_capacity`. Changed in
meaning: `Outcome::heartbeat`, which is now `false` for a message handled
in `NoSession` that does not establish a session. Documented: the
`Backend` obligations on `table()` after `commit`, `failsafe_enter` and
`failsafe_leave`. Nothing else changes: no status, rejection code, wire
byte or worked example.

## Amendment of 2026-10-01: the failsafe and the self-heal

The `senior-security-auditor` reported one further low finding on branch
`feat/ipc-wire-format` at 0c50ea7 (S3). The finding text is as relayed by
the session; the architect did not read the original report.

### Problem

§42 told the helper, after every nftables event, to re-apply the committed
ruleset if the table's marker or object counts differ from it. A
successful FAILSAFE_ENTER changes both, and its own batch raises an event,
so the event loop (Milestone 1b) would re-apply the committed ruleset
within the 1 s rate limit: the failsafe would end without FAILSAFE_LEAVE,
and `failsafe_active` would turn false, against §19 and the `Backend`
contract (assumption 41). Nothing said what the helper restores while the
failsafe is active, what it does if another tool deletes the table then,
when no marker is left to show that the failsafe was active, or whether a
restarted helper takes the failsafe from the marker.

### Decision

- The self-heal compares the table with, and re-applies, a reconciliation
  target: the table the last batch the helper applied built (assumption
  44; §42 Changes by other tools). While the failsafe is active the target
  is the failsafe table, so the helper restores the failsafe, never the
  committed ruleset; only a successful SYNC_COMMIT or FAILSAFE_LEAVE ends
  the failsafe, as before.
- In the view, `failsafe_active` follows the target, and the marker only
  while there is none, after a service restart (assumption 45; §19
  Startup and failsafe). A restarted helper reports the failsafe from the
  marker and re-applies nothing until it has a target (assumption 48).
- FAILSAFE_ENTER and the restore of the failsafe use one whole-table batch
  (§42 Failsafe batch; assumption 46) whose marker records the enforcement
  mode ENFORCE (decision 50, assumption 51) and keeps the generation and
  digest the helper knows the table to have, taken from the three sources
  of assumption 47 (as revised on 2026-10-04). The failsafe can therefore be restored without the committed ruleset and
  without the table, including after FAILSAFE_ENTER in a restarted helper
  that holds no ruleset.
- FAILSAFE_ENTER on an absent table builds the failsafe table (assumption
  49, decided by the user on 2026-10-02); §19 and §56 state the capability
  this gives a compromised Network Agent.

### Why it weakens nothing

- The failsafe is at least as restrictive as before: its layer chains are
  the failsafe policy read at bootstrap, its fixed parts are the helper's
  own, its default deny is built as before in ENFORCE mode and, since the
  user's decision of 2026-10-02, as in ENFORCE in AUDIT mode too
  (assumption 50), and it is now restored against other tools instead of
  being replaced by the committed ruleset or left deleted.
- No ruleset becomes acceptable that was refused before: the failsafe
  marker never widens the §19 generation rule (§42 Failsafe batch), and
  condition 1 is untouched.
- The machine is unchanged: it already read the failsafe from `table()`,
  and the `Backend` contract already said "from then on". The amendment
  adds what "from then on" means when another tool changes the table.

### Threat cases

- **Another tool flushes the ruleset while the failsafe is active.** The
  table is absent; the view still shows the failsafe active; within the
  rate limit the helper rebuilds the failsafe table with the same marker.
  The committed ruleset is not applied. While the table is absent, if the
  helper holds a committed ruleset, condition 1 refuses every generation
  not greater than it; if it holds none, case a admits any correctly
  signed ruleset for this host, which is the residual window already in
  §56 (S2) and not widened.
- **Another tool rewrites the marker** (for example clears or sets the
  failsafe flag, or changes the generation). The table differs from the
  target, so the target is restored; the view's flag is not affected.
- **A compromised Network Agent** can enter and leave the failsafe as
  before. New: on a host whose table is absent it can create the failsafe
  table (assumption 49), and, since the decision of 2026-10-02, on a host
  in AUDIT mode the failsafe it enters drops what the failsafe policy does
  not allow (assumption 50). Sending FAILSAFE_ENTER before its startup
  sequence has ended delays READY=1 by at most the start timeout
  (assumption 53), which withholding the restore already could.
- **A service restart while the failsafe is active.** The new helper
  reports the failsafe from the marker. If another tool deletes the table
  before the reload, nothing is restored (no target) and the case a window
  applies, as for a restart without the failsafe. The reload, if it
  passes, ends the failsafe (assumption 38, approved); if the Network
  Agent instead sends FAILSAFE_ENTER first, the failsafe table becomes the
  target, with the marker's generation and digest, so a later reload under
  case d still passes.

### User decisions of 2026-10-02 on this amendment

The architect's report on this amendment left three items to the user.
On 2026-10-02 the user decided all three, following the architect's
recommendation each time ("Proceed according to the architects
recommendations", relayed by the session):

1. **FAILSAFE_ENTER on an absent table builds the failsafe table:
   confirmed** (assumption 49). The spec text written by this amendment
   stands; the alternatives, `APPLY_FAILED` from the backend and
   `BAD_STATE` from the machine, are rejected for the reasons given there.
2. **The failsafe's default deny is always built as in ENFORCE**,
   whatever mode the committed ruleset or the replaced table records
   (assumption 50, which first recorded the opposite status quo). The
   failsafe marker records ENFORCE, and the next successful SYNC_COMMIT
   or FAILSAFE_LEAVE takes the mode from the ruleset it applies
   (assumptions 51, 52). §19, §42, §44 and §56 and ARCHITECTURE.md §8.5
   and §25.3 change accordingly.
3. **A restarted helper does not adopt a failsafe recorded in its marker
   as its target: status quo** (assumption 48), decided together with N2
   of the first amendment of 2026-10-01 (S2, the generation floor, not
   adopted).

A `supervisor` review of the architect's draft of this amendment found
that the failsafe batch on an absent or schema-outdated table changes what a
following STARTUP_COMPLETE finds. That is resolved by assumption 53 (a
rule on the Network Agent; the machine is unchanged), which is the
architect's judgement call, not a user decision.

### Public API change

None in any signature. Documented: `TableView::failsafe_active` follows
the reconciliation target, and the marker only while there is none; the
`Backend` doc comments for `table`, `commit`, `failsafe_enter` and
`failsafe_leave` say "until" the next batch of the other kind and
"whatever another tool does to the table", that `failsafe_enter` works on
an absent table and leaves it present with the current schema, and the
enforcement mode each batch builds its default deny in. No status,
rejection code, wire byte, worked example or machine code changes, and no
test of the machine changes. One machine-visible behaviour does change,
through the table view the machine already reads: after a successful
FAILSAFE_ENTER on an absent or schema-outdated table, the view is present
with the current schema, so a STARTUP_COMPLETE that follows is
`BAD_STATE` (§19) and the helper does not send READY=1 for it (§4); §19
and §42 Startup therefore require the Network Agent to finish its startup
sequence before any FAILSAFE_ENTER (assumption 53). The implementation's
doc comments in `agent/crates/surma-ipc/src/lib.rs` should be brought in
line with this text.

## Amendment of 2026-10-04: the failsafe marker and recovery

A `supervisor` review and a `senior-security-auditor` audit examined the
architect's cumulative diff on branch `feat/ipc-wire-format`. The session
relayed the finding texts; the architect did not read the original
reports. On 2026-10-04 the user approved the architect's recommendations
for all of them ("I approve your recommendations").

### Findings and resolutions

- **Supervisor, low: two ADR passages still described the failsafe as it
  was before decision 50.** The failsafe amendment's Decision bullet now
  says that the marker records ENFORCE and takes only the generation and
  digest from the sources of assumption 47. Assumption 46 no longer reads
  "identical" into wording that §8.5 and §25.3 have since dropped, and it
  says that on a host in AUDIT mode the default deny changes on purpose.
- **Senior audit, medium (persistent denial of service): a failsafe on a
  schema-outdated table could not be left by the reload.** The failsafe
  marker recorded the old generation, the current schema and an all-zero
  digest. After a restart, the saved ruleset at that generation then
  failed every case: b because the schema is now current, c because the
  generation is equal, and d because no digest is zero. The failsafe
  lasted until the controller sent a greater generation. The controller
  would not send one either, if the helper reported the marker's
  generation as active (§8.4 step 3: "if its desired generation is
  higher"). Resolved as follows:
  - the marker keeps the old marker's digest when it can be read
    (assumption 54);
  - the marker's encoding is fixed across helper schemas (assumption 55);
  - an unreadable marker gives the view's generation and an all-zero
    digest (assumption 56; since 2026-10-05 the view's generation for it
    is 0, D2);
  - `active_generation` is 0 while the helper holds no committed ruleset
    (assumption 57);
  - the controller resends, and recompiles under a greater generation if
    the resend is refused (assumption 58; since 2026-10-05 bounded by the
    controller itself, D1; the recompile moved to
    docs/controller-recovery-design.md on 2026-10-05);
  - §56 states that the failsafe survives restarts (assumption 59).
- **Senior audit, low (two findings): ARCHITECTURE.md §4.4 and §8.4 step 6
  contradicted the spec.** §4.4 now says that the failsafe overrides AUDIT
  mode. §8.4 step 6 now describes the reconciliation target. The old and
  new texts are in Tightened sentences, block "Changed by the amendment of
  2026-10-04".

### The other marker sources, checked for the same problem

- **Source 1, the committed ruleset.** The marker records the committed
  generation and digest. After a restart, the saved ruleset is normally
  that ruleset, so the reload passes case d. If the agent exited between
  the commit and saving the file, the reload is refused; the helper then
  reports 0, and the controller's ruleset passes case c, or case d at the
  same generation and digest. Nothing persists.
- **Source 2, the existing failsafe target.** The marker is written again
  unchanged, so it inherits whichever of the other sources wrote it first.
- **An absent table.** Generation 0 and an all-zero digest: case c with
  generation 0 admits every ruleset that case a admitted, so the reload
  passes. Nothing persists.
- **A schema-outdated table whose marker an earlier helper wrote.** Fixed
  by assumption 54: the reload passes case d.
- **An unreadable marker.** As written on 2026-10-04: after a restart,
  only a greater generation is accepted, and recovery is the controller's
  recompile. Since D2 of 2026-10-05 the view reports such a table as
  schema-outdated with generation 0, so the failsafe marker records
  generation 0 and the reload passes case c without the controller
  (assumption 56). Nothing persists.

### Why it stays fail-closed

- No ruleset becomes acceptable that was refused before the failsafe
  batch. Case d still needs the generation and the full digest to match,
  and the signature to verify, so it admits only the signed ruleset that
  the replaced marker records. That is a subset of what case b admitted
  for the same table.
- A forged marker gains nothing new. A process that can write the old
  marker could already choose its generation for case b. Writing its
  digest now narrows what passes instead of widening it.
- Reporting `active_generation` 0 gives the agent nothing: the agent
  already relays the status, and could lie about it before. The controller
  only sends rulesets that it signed itself. The rest of this bullet, on
  the recompile bound, was moved to docs/controller-recovery-design.md on
  2026-10-05.

### Public API change

None in any signature, status, rejection code, wire byte or worked
example, and no change to the machine. The backend's obligations change
in its doc comments: `failsafe_enter` takes the marker's generation and
digest as §42 Failsafe batch says, and `status` reports the committed
ruleset's generation and digest, 0 and all zero while there is none. The
architect's report of 2026-10-04 gives the text for `lib.rs`.

### Left to the user, and decided on 2026-10-05

This amendment left one question open: how the view classifies a table
whose marker is unreadable (assumption 36). The architect recommended
schema-outdated with generation 0, over a generation no ruleset can
exceed. The user decided for the recommendation on 2026-10-05 (D2;
Amendment of 2026-10-05, assumption 56).

## Amendment of 2026-10-05: controller-enforced recompile bound, attribution, unreadable markers

A `supervisor` review and a `senior-security-auditor` re-audit examined
the architect's cumulative diff on branch `feat/ipc-wire-format`. The
session relayed the findings, and the architect did not read the
original reports. On 2026-10-05 the user approved the recommendations of
the session, the architect and the auditor ("I approve your
recommendations").

### User decisions of 2026-10-05

- **D1, the recompile bound.** Decided by the user on 2026-10-05; moved
  verbatim to docs/controller-recovery-design.md on 2026-10-05.
- **D2, unreadable markers** (assumptions 36, 56).
  - A table whose marker is unreadable is classified as schema-outdated
    with generation 0.
  - A failsafe batch over it writes generation 0 and an all-zero digest
    when the helper holds neither a committed ruleset nor a failsafe
    target (§42 Failsafe batch, source 3).
  - The honest reload passes case c without the controller.
  - The window accepted is that of N2.
- **D3, attribution.** Decided by the user on 2026-10-05; moved verbatim
  to docs/controller-recovery-design.md on 2026-10-05.

### Findings fixed

- **F1, low (§56): the window of older rulesets was described only for an
  absent table.** It now covers a present table whose marker records
  generation 0 too, and §19's generation rule and §58 say the same
  (assumption 62).
- **F2, low (§19 Status): `enforcement_mode` was undefined while nothing
  is committed and the failsafe is inactive.** It is now 0 (assumption
  60).
- **F3, low (ADR bookkeeping).** The tightened-sentence entries for
  ARCHITECTURE.md §4.4 and §8.4 step 6, approved on 2026-10-04, moved from
  the block of 2026-10-02 to the block of 2026-10-04. The cross-reference
  in the 2026-10-04 amendment now names that block.
- **F4 (supervisor, unverified earlier): the doc-comment text.** The ADR's
  `TableView` and `Backend` blocks are now word for word the text handed
  to `coder` for `agent/crates/surma-ipc/src/lib.rs`.

### Why it stays fail-closed

- D1: moved to docs/controller-recovery-design.md on 2026-10-05.
- D2 accepts no ruleset that deleting the table would not admit, and
  only a process with `CAP_NET_ADMIN` can produce either condition.
- D3: moved to docs/controller-recovery-design.md on 2026-10-05.

### Public API change

None in any signature, status code, rejection code, wire byte, worked
example, proto message or machine behaviour. The doc comments change:
- `TableView::generation`: an unreadable marker reads as generation 0;
- `Backend::failsafe_enter`: an unreadable marker gives generation 0
  when the helper holds neither a committed ruleset nor a failsafe
  target;
- `Backend::status`: `enforcement_mode` follows `active_generation`.

## Amendment of 2026-10-05, second round: clarifications of D1 and D3

This section concerned only the controller's procedure (findings G1-G4,
assumptions 63-67). It was moved verbatim to
docs/controller-recovery-design.md on 2026-10-05.

## Amendment of 2026-10-05, third round: split of the controller recovery procedure

The review loop on the controller-side recovery text did not converge:
after the second round, a `supervisor` review found three further low
findings and the `senior-security-auditor` six (relayed by the session;
the architect did not read the original reports). All nine concern the
controller's procedure, not the helper, the `surma-ipc` machine or
signing. The architect recommended splitting that procedure out of the
helper's spec and this ADR. The user gave the go-ahead on 2026-10-05:
"Go with your recommendation if that is what the architect suggests."
The move is mechanical: no rule was changed, added or removed, and the
nine findings were not fixed. They are the starting checklist of the new
note.

- **Moved to `docs/controller-recovery-design.md`:**
  - spec §42 Startup: the controller sentences of Resend (refusal causes,
    no equal-generation resend, resend limits), and the paragraphs
    Outcome attribution, Streams, Recompile (with the rollback-history
    paragraph), Recovery from the alert and Controller state;
  - the last clause of the §42 Failsafe batch restart paragraph;
  - the twelve controller entries of §44 Boot and service tests;
  - the recompile clause of the §56 false-status bullet;
  - here: the D1 and D3 parts of assumption 58, assumptions 61 and 63-67
    (stubs kept), D1 and D3 of the 2026-10-05 user decisions (verbatim),
    the D1 and D3 bullets of the 2026-10-05 "Why it stays fail-closed",
    the recompile sentences of the 2026-10-04 "Why it stays fail-closed",
    the second-round section, and open items 2, 3 and 6;
  - ARCHITECTURE.md §8.4 step 3: everything after its first added
    sentence.
- **Stayed:**
  - spec §19 Status;
  - §42 Table marker, Failsafe batch (without the moved clause),
    Changes by other tools, and Failsafe at startup;
  - §42 Resend, reduced to its helper-visible facts and the normative
    obligation "The controller SHALL send its desired ruleset whenever
    the reported active generation is lower than its desired generation"
    ("sends" became "SHALL send", so that the helper half of the
    2026-10-04 persistent-DoS fix keeps its controller counterpart);
  - §44 helper entries, and the end-to-end entry "service restart while
    the failsafe is active, reload refused → ...";
  - §56, including "The controller therefore bases no limit on these
    reports";
  - §58;
  - here: decisions 1-5, D2, F1-F4, assumptions 54-57, 59, 60 and 62, the
    resend bullet of 58, and open items 1, 4 and 5;
  - ARCHITECTURE.md §8.4 step 3's first added sentence, followed by one
    pointer sentence to the note.
- **Why:** this procedure is controller behaviour that the Firewall
  Helper and the `surma-ipc` machine neither see nor depend on. It entered
  the helper's spec only because a low finding on the §42 self-heal was
  routed here as a wording fix. It needs its own design pass with the
  controller code.
- **Public API change:** none, and the `lib.rs` doc-comment text is
  unchanged.

## Amendment of 2026-12-17: the ICMP type limit in `Status`

The user decided on 2026-12-14 that the agent reports its limit on ICMP
types in lists, `MAX_ICMP_TYPES` (spec §20), to the controller, as a
separate small change before the first release (ADR 0002, U3 and U4).
The owner approved issue einot/surma#106 the same day. Its text: "Add the
limit to the helper's IPC Status message (four bytes) and one field to the
limits message in `agent.proto`." ADR 0002 U4 proposed four more bytes in
`Status` (77 to 81) and a field 4 in `Limits`, and left the details to
this change.

### Decision

- `Status` (§19) gains `max_icmp_types: u32` as its last field, at offset
  77, little-endian like every other field. It is the `max_icmp_types` of
  the limits the helper was started with, as `max_sets`,
  `max_set_elements` and `max_rules` are theirs (assumptions 68, 69).
- `Status` is 81 bytes (`STATUS_SIZE`). A `GET_STATUS` response has
  `payload_len` 85 and is 115 bytes, still the largest response (§17) and
  within `MAX_IPC_MESSAGE` (256), which does not change. No buffer of §18
  changes.
- Any value of a limit's type is in range for the Network Agent's response
  checks (§17); §19 now says so for all four limits (assumption 70).
- E8 (§24) shows the field, `00100000` (4096), with the new lengths.
- `Limits` in `proto/surma/agent/v1/agent.proto` gains
  `uint32 max_icmp_types = 4`, which the Network Agent fills from the
  field unchanged; ARCHITECTURE.md §9.3 lists it (assumption 72).
- No version constant changes (assumption 71).

### Why it stays fail-closed

- The Network Agent accepts an `OK` `GET_STATUS` response only if its
  body has exactly the §19 size (§17 Response checks). A helper and an
  agent that disagreed about the layout would fail that check, and the
  agent would treat the channel as failed (§43) instead of reading a field
  at the wrong offset. Within one build they cannot disagree, because both
  processes are one executable (§17 Version).
- The field only informs the controller. A wrong value cannot widen what
  the helper accepts: the helper checks every limit itself, whatever it
  reports (§20), and a ruleset over its limit is still refused whole with
  `limit_exceeded`.
- The field adds four bytes to a fixed-size body. No length on the wire
  sizes an allocation or a copy (§18).

### Public API change

- `STATUS_SIZE` is 81.
- `Status` gains `pub max_icmp_types: u32` as its last field, after
  `max_rules`. Every place that builds a `Status` must set it: the
  nftables backend reports its configured `limits.max_icmp_types`; test
  fixtures and the fuzzing harness's fake backend and model set it as E8
  does (4096).
- Nothing else in the public API changes: no other type, constant,
  function, trait method, status code, rejection code or machine
  behaviour. The `Backend::status` doc comment is unchanged.
  `Machine::record_capacity` and its rule are unchanged, because
  `MAX_ICMP_TYPES` sizes no record buffer (§18).

## Open items for Milestone 1b

The design is closed for this pull request. These were noticed during the
2026-10-05 rounds and deliberately not addressed; each needs its own
change:

- The proto comments on `AgentStatus.active_generation`,
  `Heartbeat.active_generation`, `Pong.active_generation` and
  `AgentError.code` do not yet state the meaning of 0 or the outcome
  codes. This needs a proto comment change and regeneration (§19 Status;
  docs/controller-recovery-design.md, Outcome attribution).
- Two items on the controller (ARCHITECTURE.md §16.5 and the controller
  settings and alert state) were moved to the checklist of
  docs/controller-recovery-design.md on 2026-10-05.
- A marker written by a later helper schema (an agent downgrade) is not
  distinguished from an outdated one (§42 Table marker). Resolved by
  ADR 0004, D11: deliberately treated as outdated; spec §42 says so.
- No §44 test covers FAILSAFE_ENTER before STARTUP_COMPLETE at startup
  (§19 Startup and failsafe, §42 Failsafe at startup; assumption 53).
  Resolved by ADR 0004, D12: a §44 test.
- The item on controller-side tests in §44 was moved to the checklist of
  docs/controller-recovery-design.md on 2026-10-05.
- A helper-side test: FAILSAFE_ENTER with a committed ruleset after
  another tool deleted the table gives the committed generation and
  digest, not generation 0 (spec §44, §42 Failsafe batch). Resolved by
  ADR 0004, D12: a §44 test.

## Tightened sentences

Each sentence below was in the spec before this ADR. The new text is in the
section named.

- §17, `flags: u16, // no flags defined yet; must be 0`: now also defines
  the response direction and must-understand semantics (§17 Flags).
- §17, "Every response fits in one message and carries the `request_id` of
  the request it answers.": kept, with the one exception of a message too
  short to contain a `request_id` (§17, §17 Responses).
- §19, "`generation` is not greater than the active generation.
  Exceptions: the table is absent (restore at boot), or the generation is
  equal and the table's marker shows an older helper schema (§42);":
  extended so that the exceptions stop applying once this process has
  committed a ruleset; exact rule under §19 Order of checks.
- §19, "`STARTUP_COMPLETE` ... is accepted once, before the first commit,
  and only while the table is absent or its schema is outdated.": kept,
  followed by the exact conditions.
- §19, "`FAILSAFE_ENTER` replaces ... `FAILSAFE_LEAVE` re-applies the
  committed ruleset.": kept, followed by the exact conditions.
- §19, `struct Status`: field order and widths unchanged; offsets, value
  encodings and size (77 bytes) added.
- §21, "Requests with an unknown session ID SHALL be rejected.": "unknown"
  is now defined, including before HELLO.
- §22, "Each request SHALL contain a monotonically increasing request
  ID.": now strictly increasing, with gaps, consumption and no wraparound
  (§22 Rules).
- §23, the `—` cells of the table: now `BAD_STATE` (or `BAD_SESSION` for
  HELLO, which is stopped at the session check). The STAGING cells
  "while staging sets", "after sets, before rules", "after elements" and
  "all announced records staged" are now record-validator rejections
  (§23 Staging order). "A rejected operation during STAGING discards the
  staged ruleset and returns to IDLE.": now any non-OK response.
- §24, steps 9 and 10: **swapped**. The spec checked the state before the
  request ID. With that order, a request rejected for its state could not
  consume its ID without evaluating a later check, and its ID could then
  be accepted a second time, against §22 and the "request-ID reuse" test of
  §44. This is the only change of order; every other check keeps its
  position.
- §41, "Any valid message resets the timer, not just `PING` and `PONG`.":
  kept, followed by the exact rule for each side.
- §43: added which events count as the channel closing.
- §16 and §18 gained subsections (exchange model, receiving, sending,
  allocation, pending operations and rate); no earlier sentence in them
  changed.

Changed by the amendment of 2026-09-30. Sentences written by the first pass
of this ADR are marked "(first pass)"; the others were in the spec before
this ADR.

- §19 Validation, the `generation` bullet (first pass): a third exception
  added (reload after a service restart); "Neither exception applies"
  became "None of the exceptions applies".
- §19 Order of checks, SYNC_COMMIT row "the generation rule again, against
  the table as it is at this moment" (first pass): now ends "now with the
  digest".
- §19, the generation rule (first pass): "A ruleset with generation `G`"
  became "with generation `G` and digest `D` (...)"; the three cases of
  condition 2 are lettered a-c, unchanged in content, and case d added.
  Three paragraphs added after the existing paragraph on condition 1 (when
  `D` is evaluated, `bad_generation` for every refusal, why case d is
  safe); that paragraph is unchanged.
- §19 Startup and failsafe, the bullet "A successful `SYNC_COMMIT` ...
  ends the failsafe" (first pass): a sentence added saying this includes
  the reload.
- §24 Worked examples, the preamble of the rejected messages (first
  pass): the table view now also names the marker digest (the digest from
  E7). X15's explanation (first pass): now says it fails condition 1 and
  why case d does not apply; its bytes are unchanged. E9 and X21-X24
  added; E1-E8 and X1-X20 keep their numbers and bytes.
- §42 Table marker: a paragraph added requiring the full 32-byte digest
  and a fully read marker for a present table. The earlier sentences are
  unchanged.
- §42 Startup: the diagram's last branch "nothing restorable, or the
  restore was rejected" is no longer the last (its `└─` became `├─`), and
  a branch for the present table added; a paragraph "Reload." added.
- §42 Generations, "The helper SHALL reject a ruleset whose generation is
  not greater than the active one, except when restoring: the table is
  absent, or its schema is outdated and the generation is equal.": the
  reload added as a third exception, followed by "None of these
  exceptions applies once the helper process has committed a ruleset; the
  exact rule is in §19."
- §42 Changes by other tools, "The helper keeps the committed ruleset in
  its preallocated staging buffers.": kept, with a sentence added on when
  a restarted helper has one.
- §44 IPC tests and nftables tests: one entry added to each.

Changed by the amendment of 2026-10-01. Every sentence below was written by
an earlier pass of this ADR ("(first pass)" or "(2026-09-30)") or was in
the spec before it ("(original)").

- §19 Startup and failsafe (first pass): a bullet added after the one on
  SYNC_COMMIT ending the failsafe, saying that the failsafe is read from
  the table view and that the view follows every accepted batch.
- §24 Checks and statuses, "A message that passes steps 1-9 shows that the
  Network Agent is alive and in the session. Once the helper has sent the
  response to such a message, whatever its status, it restarts its
  heartbeat timer (§41)." (first pass): now restarts it only if a session
  exists at that point, with the pre-HELLO case spelled out.
- §24 Worked examples, the preamble's "Consumed" sentence (first pass):
  split into request ID and heartbeat, noting that they coincide because a
  session exists in every example.
- §41, the helper bullet, "It restarts each time ... whatever the rest of
  the checks decided. Nothing else restarts it: a peer that sends only
  malformed messages, or never sends `HELLO`, is treated as dead."
  (first pass): restarts now need a session to exist once the message has
  been handled; "never sends `HELLO`" became "does not establish a session
  within `HEARTBEAT_TIMEOUT` of the helper entering its IPC loop"; a
  sentence added that the Network Agent sends HELLO first.
- §56, "at boot, while the table is absent, restore an older ruleset
  signed for this host;" (original): now covers the helper process having
  committed nothing yet, and names the restart case beside the boot case.

Changed by the second amendment of 2026-10-01 (the failsafe and the
self-heal). Markers as above, with "(2026-10-01)" for the first amendment
of that date.

- §18 Allocation, "One holds the committed ruleset, which the helper
  re-applies from memory (§42)" (first pass): now "while it is the
  reconciliation target".
- §19 Startup and failsafe, "`FAILSAFE_ENTER` replaces the layer chains
  with the local failsafe policy read at bootstrap (§9)" (first pass):
  now says it does so in one whole-table batch (§42 Failsafe batch); a
  sentence added that the helper restores the failsafe table, never the
  committed ruleset, while the failsafe is active. "A compromised Network
  Agent can enter the failsafe, but it could already withhold rulesets, so
  this adds no capability." (first pass): kept, with the exception of an
  absent table added.
- §19 Startup and failsafe, the bullet "Whether the failsafe is active is
  read from the helper's current view of the table (§42), whose marker
  records it. ..." (2026-10-01): the view's failsafe flag now follows the
  reconciliation target, "until the next of these succeeds" added, and
  "whose marker records it" removed from that sentence; a bullet added for
  a helper without a target (the marker is read; nothing is ended or
  restored by itself). The bullet on `APPLY_FAILED` (first pass) now also
  says the target does not change.
- §42 Startup, the Reload paragraph, "Until it holds one, it cannot
  restore the table after another tool changes it ... it can only detect
  and report the change." (2026-09-30): now "restore the ruleset", and
  "unless a `FAILSAFE_ENTER` has succeeded in the meantime".
- §42 Changes by other tools, "After each event it checks `table inet
  surma`. If the table is missing, or its marker or object counts differ
  from the committed ruleset, the helper re-applies the ruleset from
  memory at once, ..." (original): now compares with and re-applies the
  reconciliation target. Bullets added defining the target and the
  behaviour without one; a paragraph added defining the helper's current
  view. "Milestone 1a compares table presence, the marker and object
  counts. Milestone 1b ... each committed rule's netlink attributes"
  (original): now "with the target" and "each of the target's rules'".
- §42: subsection Failsafe batch added after Commit batch.
- §44 nftables tests: three entries added (the failsafe and the
  self-heal, a restart while the failsafe is active, FAILSAFE_ENTER on an
  absent or schema-outdated table).
- §56, "enter the local failsafe policy;" (original): now says the helper
  restores it against other tools until a commit or FAILSAFE_LEAVE, and
  that on an absent table this creates the failsafe table.
- §58, "If another tool deletes or changes table inet surma, the helper
  restores it from memory without the controller." (original): now names
  what it restores, the committed ruleset or the failsafe table.

Changed by the user decisions of 2026-10-02 and assumptions 51-53.
Markers as above, with "(2026-10-01 failsafe)" for the second amendment of
2026-10-01.

- §19 Enforcement mode, "In AUDIT mode ... the self-preservation rules are
  unchanged." (original): kept; a paragraph added saying that the failsafe
  table's default deny is always built as in ENFORCE and that a commit or
  FAILSAFE_LEAVE takes the mode from its ruleset's signed header.
- §19 Startup and failsafe: a paragraph added after "Exactly: in IDLE
  (§23), `STARTUP_COMPLETE` is allowed only if ..." (first pass) on
  FAILSAFE_ENTER before STARTUP_COMPLETE (assumption 53); that paragraph
  is unchanged. "A compromised Network Agent can enter the failsafe ...
  with one exception: where the table is absent, ..." (2026-10-01
  failsafe): now "with two exceptions", the second being a host in AUDIT
  mode.
- §19 Status, the paragraph after the struct (first pass): a sentence
  added that `enforcement_mode` is ENFORCE while the failsafe is active
  (assumption 52).
- §42 Startup: a paragraph "Failsafe at startup." added after the Reload
  paragraph (assumption 53).
- §42 Failsafe batch (2026-10-01 failsafe): "with the default deny built
  in the enforcement mode that the marker below records (§19 Enforcement
  mode), and as in ENFORCE if it records none" became "except that the
  default deny is always built as in ENFORCE ..."; "The marker records the
  failsafe as active and the current helper schema. Its generation, digest
  and enforcement mode are taken from ..." became "... the current helper
  schema, and the enforcement mode ENFORCE ... Its generation and digest
  are taken from ..."; list item 3 no longer names a mode; a paragraph
  added saying the failsafe marker's mode is never carried forward.
- §44 nftables tests: one entry added (FAILSAFE_ENTER on a host in AUDIT
  mode).
- §56, the failsafe bullet (2026-10-01 failsafe): a clause added for a
  host in AUDIT mode.
- ARCHITECTURE.md §8.5, "The helper replaces the layer chains in table
  inet surma with a minimal policy:" and its "(unchanged)" items
  (original): now a whole-table batch, fixed parts rebuilt identically (or
  as the current helper version's), default deny always built as in
  ENFORCE. §25.3, "When triggered, the helper replaces the layer chains in
  table inet surma with:" and "The preamble, self-preservation rule and
  default deny stay as they are." (original): the same change. §13.1, the
  marker example's digest (original, eight hex digits): now a full
  64-hex-digit illustrative value (assumption 36).
- ARCHITECTURE.md §8.4 step 2, STARTUP (original), text approved by the
  user on 2026-10-02. Old: "Before connecting, the agent asks the helper
  for its status. If table inet surma is missing (the host rebooted) or
  was built by an older helper version, the agent sends the saved ruleset
  from /var/lib/surma/ruleset.bin, and the helper verifies and applies
  it." New: "Before connecting, the agent asks the helper for its status
  and then sends the saved ruleset from /var/lib/surma/ruleset.bin, if
  there is one; the helper verifies it as it would any ruleset. If table
  inet surma is missing (the host rebooted) or was built by an older
  helper version, this restores it. If the table survived a service
  restart, the helper accepts only the ruleset its marker records, with
  the same generation and digest, and replaces the table with it
  unchanged; from then on it holds the ruleset in memory again, so it can
  restore the table after another tool deletes it and leave the failsafe
  (spec §19, §42). If that ruleset is rejected, the table stays as it
  is." The following paragraph ("The helper tells systemd ...") is
  unchanged. The new text does not say that a reload ends an active
  failsafe (§19, §42 Reload), so "unchanged" there refers to the ruleset,
  not to the policy in force.

Changed by the amendment of 2026-10-04. Markers as above, with
"(2026-10-02)" for text written while recording the user decisions of
that date.

- §19 Status, the paragraph after the struct (first pass; 2026-10-02):
  two sentences added. A ruleset is active, for `active_generation` and
  `ruleset_digest`, only while this helper process holds it committed;
  otherwise they are 0 and all zero. The controller relies on this
  (assumption 57). The struct's comments, "0 if no ruleset is active" and
  "all zero if no ruleset is active", are unchanged and now read with
  that definition.
- §42 Table marker: a paragraph added saying that the marker's encoding
  never changes with the helper schema, and defining an unreadable
  marker (assumption 55).
- §42 Startup: a paragraph "Resend." added after "Failsafe at startup."
  (assumption 58). In the Reload paragraph (2026-09-30), "the helper holds
  no ruleset until the controller sends a newer one" became "... until
  the controller's ruleset is committed (Resend, below)", because that
  ruleset may have the marker's own generation and pass case d. The
  controller parts of Resend were moved to
  docs/controller-recovery-design.md on 2026-10-05.
- §42 Failsafe batch (2026-10-01 failsafe; 2026-10-02), list item 3, "if
  it is present with the current schema, its marker's generation and
  digest; if its schema is outdated, its marker's generation with an
  all-zero digest; if it is absent, generation 0 and an all-zero digest."
  became "the generation the view reports for it (0 if it is absent), and
  the digest from its marker if the helper can read the marker's full
  digest, ...; for an absent table or an unreadable marker, an all-zero
  digest." (assumptions 54, 56). In the "therefore" paragraph, the
  schema-outdated sentence ("case c ... takes the place of case b ... and
  case d cannot apply") became the analysis of cases c and d; the absent
  sentence is kept; a sentence added that, without a committed ruleset,
  the marker's generation is always the one the view reported for the
  replaced table. A paragraph added on leaving the failsafe after a
  service restart.
- §44 nftables tests: four entries added (schema-outdated table with
  FAILSAFE_ENTER and restart; an unreadable marker; reading the markers of
  earlier schemas; `active_generation` 0 after a refused reload). Boot
  and service tests: one entry added (the controller's resend and
  recompile). It was later split; the controller entries were moved to
  docs/controller-recovery-design.md on 2026-10-05.
- §56, the failsafe bullet (2026-10-01 failsafe; 2026-10-02): a sentence
  added saying that the failsafe table survives service restarts until an
  acceptable SYNC_COMMIT or, where its conditions hold, FAILSAFE_LEAVE
  (assumption 59).
- ARCHITECTURE.md §8.4 step 3, CONNECT (original): "If the controller's
  desired generation is higher, it streams a ruleset." is kept. Added
  after it: "The active generation is 0 while the helper holds no
  committed ruleset, for example after a service restart whose reload was
  refused, so the controller then streams its ruleset too; committing it
  also ends a failsafe that survived the restart. If the agent reports
  that ruleset refused for its generation while still at 0, the
  controller sends the same policy once under a new, greater generation
  (spec §42)." The text after "survived the restart." was moved to
  docs/controller-recovery-design.md on 2026-10-05.
- ARCHITECTURE.md §4.4 (original), approved by the user 2026-10-04 to
  align it with decision 50. Old: "A host in AUDIT is effectively
  accept-all with logging; a compromised controller could achieve the
  same with an accept-all rule, so the mode adds no capability." New: "A
  host in AUDIT is effectively accept-all with logging, except in the
  failsafe; a compromised controller could achieve the same with an
  accept-all rule, so the mode adds no capability." A paragraph added
  after it: "The failsafe (Section 8.5) overrides AUDIT: its default deny
  is always built as in ENFORCE and drops. AUDIT therefore does not
  protect against a lock-out while the failsafe is active. On a host in
  AUDIT, the failsafe policy (allow_ssh_from, Section 25.3) must cover the
  real management path, and the trade of availability for containment
  described in Section 8.5 applies to AUDIT hosts too." §8.5 is not
  changed for this.
- ARCHITECTURE.md §8.4 step 6, DRIFT AND SELF-HEALING (original),
  approved by the user 2026-10-04 to align it with the reconciliation
  target of spec §42 and §58. Old: "the helper re-applies its committed
  ruleset from memory at once, without waiting for the controller." New:
  "the helper re-applies from memory, at once and without waiting for the
  controller, the table its last batch built: the committed ruleset, or
  the failsafe table while the failsafe is active (spec §42). After a
  service restart it re-applies nothing until the reload, a commit or a
  FAILSAFE_ENTER has given it that target; until then it only detects and
  reports the change."
- ADR text corrected (supervisor finding): the failsafe amendment's
  Decision bullet on the failsafe batch, and assumption 46 (both
  2026-10-01 failsafe); assumption 47 revised.

Changed by the amendment of 2026-10-05. Markers as above, with
"(2026-10-04)" for text written by that amendment.

- §19, the generation-rule paragraph after the rule, "Condition 1 closes
  a window ..." (first pass): kept; a passage added saying that, until
  this helper process has committed a ruleset, any correctly signed
  ruleset for this host passes while the table is absent or its marker
  records generation 0, and that this window is accepted (§56; F1,
  assumption 62).
- §19 Status, the paragraph after the struct (2026-10-04): a sentence
  added that `enforcement_mode` is the committed ruleset's mode, and 0
  while nothing is committed and the failsafe is inactive (F2,
  assumption 60). The sentence on ENFORCE while the failsafe is active
  (2026-10-02) now ends "whether or not a ruleset is committed".
- §42 Table marker (2026-10-04): "how the view classifies it otherwise is
  not fixed here, and whatever it reports, the failsafe batch never
  widens what the generation rule accepts for that table" was replaced.
  An unreadable marker is now reported as schema-outdated with generation
  0, and the consequences and the accepted window are stated (D2,
  assumption 56).
- §42 Startup, Resend (2026-10-04): the sentences on when the
  controller's ruleset is refused, and on the recompile bound "again only
  after the Network Agent has reported an active generation other than
  0", were replaced. Two paragraphs were added: "Outcome attribution."
  (D3, assumption 61) and "Recompile." (D1, assumption 58). Moved to
  docs/controller-recovery-design.md on 2026-10-05.
- §42 Failsafe batch (2026-10-04): list item 3 now gives generation 0 and
  an all-zero digest for an absent table or an unreadable marker. In the
  "therefore" paragraph, "If the old marker's digest cannot be read, ...
  only a greater generation is accepted." was replaced by the analysis
  for an absent table and an unreadable marker. The restart paragraph now
  says the reload passes without the controller for an unreadable marker
  too, and names the recompile and the alert (D2). The clause naming the
  recompile and the alert was moved to docs/controller-recovery-design.md
  on 2026-10-05.
- §44 nftables tests (2026-10-04): the unreadable-marker entry was
  replaced by two (classification and restore; FAILSAFE_ENTER and
  restart, D2). The `active_generation` entry now also checks
  `enforcement_mode`. Boot and service tests (2026-10-04): the resend
  entry was split, and entries added for the recompile and alert, the
  recompile window, the rollback history and outcome attribution (D1,
  D3). The added controller entries were moved to
  docs/controller-recovery-design.md on 2026-10-05.
- §56 (original; 2026-10-01): the bullet "report false status to the
  controller;" now says that this includes `active_generation` and
  refusals, and that the recompile bound does not depend on them (D1).
  The recompile clause was moved to docs/controller-recovery-design.md on
  2026-10-05.
  The bullet "while the table is absent and the helper process has
  committed no ruleset yet, restore an older ruleset ..." now reads
  "while this helper process has committed no ruleset and the table is
  absent or its marker records generation 0, ...", naming cases a, b and
  c and the damaged-marker and failsafe cases (F1).
- §58, "The helper rejects rulesets with ... an older generation ...":
  kept; a sentence added naming the one accepted exception, the window of
  §56 (F1).
- ARCHITECTURE.md §8.4 step 3 (2026-10-04): from "If the agent reports
  that ruleset refused for its generation while still at 0, the
  controller sends the same policy once under a new, greater generation
  (spec §42)." became: "The controller has one ruleset outstanding per
  host and takes as its outcome only a later AgentStatus showing that
  generation active or a new ruleset error. If that outcome is a refusal
  for its generation, it sends the same policy under a new, greater
  generation, at most once per host per recompile window (a controller
  setting, default 24 hours) and never while the host's "needs attention"
  alert is open. A further refusal in the window raises that alert, which
  only an operator closes. The agent's reports can be false, so the bound
  never depends on them. A recompile is recorded against the stored
  ruleset it repeats, not as a new rollback point (Section 16.5; spec
  §42)." (D1, D3). Moved to docs/controller-recovery-design.md on
  2026-10-05.

Changed by the amendment of 2026-10-05, second round. Markers as above,
with "(2026-10-05)" for text written by the first round of that date.
Every entry in this block concerns text that was moved to
docs/controller-recovery-design.md on 2026-10-05; the entries are kept
as history.

- §42 Startup, Resend (2026-10-04): two sentences added on the resend
  limits (G2, assumption 64).
- §42 Startup, Outcome attribution (2026-10-05):
  - "until it has the outcome or the stream has ended" became "... the
    stream has ended, or the outcome timeout has passed", with the
    timeout defined (G1, assumption 63);
  - "(code `ruleset.` and the rejection code, for example
    `ruleset.bad_generation`)" was replaced by the table of outcome codes
    and the sentences after it (G3, assumption 65);
  - "a `ruleset.` error" became "an outcome code";
  - "If the stream ends before an outcome arrives" became "If the stream
    ends, or the outcome timeout passes, ...", and the consequence now
    also says that no alert is raised.
- §42 Startup: a paragraph "Streams." added (G3, assumption 66).
- §42 Startup, Recompile (2026-10-05):
  - the trigger is now a `ruleset.bad_generation` refusal of a snapshot
    that is not itself a recompile;
  - a sentence added on the window's anchoring (G4);
  - "If another attributed `bad_generation` refusal for the host arrives
    within the window after a recompile, the refusal of the recompiled
    ruleset included, ..." was replaced by a paragraph naming the two
    alert cases (any attributed refusal of a recompile, at any time; a
    recompile needed within the window), the absorption of further
    refusals (G2), and the guarantee and its limit (G1, assumption 63).
- §42 Startup: paragraphs "Recovery from the alert." and "Controller
  state." added (G4, assumption 67).
- §44 Boot and service tests (2026-10-05): entries added for a delayed
  report, the outcome timeout, the resend limits, an open alert, a close
  within the window, a controller restart, outcome codes and a second
  stream; in the attribution entry, "a new ruleset error" became "a new
  outcome code".
- §56, the bullet on false status (2026-10-05): "its recompile ... is
  bounded by its own per-host window and ends in a "needs attention"
  alert (§42 Startup, Resend)" became "... is bounded by its own per-host
  window, and any attributed refusal of a recompile raises a "needs
  attention" alert (§42 Startup, Recompile)". A sentence added on an
  agent that withholds outcomes (G1).
- ARCHITECTURE.md §8.4 step 3 (2026-10-05): from "The controller has one
  ruleset outstanding per host" to "(Section 16.5; spec §42)." was
  replaced. It now names the outcome timeout, the single stream per host,
  the resend limits, the window anchored at the recompile, the alert on
  any attributed refusal of the recompile, that closing the alert does
  not reset the window, and that the controller keeps and persists the
  limits (G1-G4).
- ADR: assumption 58 corrected (G1); assumptions 63-67 added.

Changed by the amendment of 2026-10-05, third round (the split). Every
change is a move to docs/controller-recovery-design.md, with a pointer
left behind; no rule changed.

- §42 Startup, Resend (2026-10-04; 2026-10-05): "The controller sends its
  desired ruleset" became "The controller SHALL send its desired ruleset".
  The sentences from "Against a marker that a helper wrote" through "does
  not rely on the Network Agent's reconnection backoff (ARCHITECTURE.md
  §8.4)." were moved, and a pointer sentence was added.
- §42 Startup: the paragraphs Outcome attribution, Streams, Recompile
  (three paragraphs), Recovery from the alert and Controller state
  (2026-10-05) were moved.
- §42 Failsafe batch, the restart paragraph (2026-10-04; 2026-10-05): the
  clause after "the controller's ruleset ends the failsafe (Startup,
  Resend)" was moved, and a pointer sentence was added.
- §44 Boot and service tests (2026-10-05): twelve controller entries were
  moved, and a pointer sentence was added after the block. The end-to-end
  entry stayed.
- §56, the false-status bullet (2026-10-05): the text after "The
  controller therefore bases no limit on these reports" was moved, and a
  pointer was added.
- ARCHITECTURE.md §8.4 step 3 (2026-10-05): the text after "committing it
  also ends a failsafe that survived the restart." was replaced by "What
  the controller does with the outcome (attribution, resend limits,
  recompile, alert, recovery) is specified in
  docs/controller-recovery-design.md."
- ADR: the moves listed in "Amendment of 2026-10-05, third round", with
  stubs for assumptions 61 and 63-67, for the moved parts of 58, and for
  the second-round section.
- ADR Public API, `Backend::failsafe_enter` (2026-10-05), "For a replaced
  table, the backend reads the old marker's digest itself when that
  marker is readable; an absent table or an unreadable marker gives
  generation 0 and an all-zero digest." became "..., from the first
  source that applies: the ruleset the helper holds committed; else the
  failsafe target, whose marker is written again unchanged; else, when
  the helper holds neither, the view's generation and the old marker's
  digest, which the backend reads itself when that marker is readable
  (an absent table or an unreadable marker gives generation 0 and an
  all-zero digest)." The same condition was added to assumption 56, the
  D2 bullet and the 2026-10-05 Public API change, and to the spec §44
  entry for an unreadable marker. Corrected after a supervisor finding on
  2026-10-05; the spec's rules are unchanged; nothing else changed.

## Consequences

- An implementer can write the parser, and a test author the tests, from
  the spec alone. The worked examples in §24 are normative.
- `surma-ipc` depends only on `surma-ruleset`. It adds no external
  dependency. On 2026-09-30 the user approved the manifest and lock
  change this needs: one `members` entry in `agent/Cargo.toml`, and in
  `agent/Cargo.lock` only the new `surma-ipc` package entry.
- The two record buffers double the helper's ruleset memory.
- The Network Agent's side of the protocol (request encoder, response
  checks) is specified (§17) but not part of this unit.
- The fuzz targets that §57 step 2 and §44 call for cannot be added until a
  pinned nightly toolchain and `cargo-fuzz` are approved (`CLAUDE.md`,
  Disabled CI coverage). Until then a deterministic robustness test,
  without dependencies, exercises `Machine::handle` with generated input.
  On 2026-09-30 the user approved adding the fuzz targets as a separate
  task, to be done before Milestone 1a ships, with a pinned nightly
  toolchain and `cargo-fuzz` whose exact versions and checksums the
  session will propose first. Neither exists in the repository yet, and
  nothing in this ADR assumes that they do. Superseded (noted 2026-12-17)
  by ADR 0003, which adds the fuzz targets with a pinned nightly toolchain
  and without `cargo-fuzz`.
- After a service restart the helper cannot restore its table or leave the
  failsafe until the reload succeeds (§42). If the saved ruleset is not
  the one the marker records, that lasts until the controller's ruleset
  is committed. Since the amendment of 2026-10-04 the helper reports
  active generation 0 meanwhile, so the controller resends (assumptions
  57, 58). A FAILSAFE_ENTER in the meantime lets it restore the
  failsafe table, but not the ruleset (assumption 48).
- The Milestone 1b event loop must keep the reconciliation target beside
  the machine: the committed ruleset (`Machine::committed`) or the
  failsafe policy with the marker its last failsafe batch wrote. The
  backend learns the committed ruleset's generation and digest from
  `commit` and `failsafe_leave`, which is what `failsafe_enter`, which has
  no argument, needs for its marker (assumption 47); the marker's mode is
  always ENFORCE (assumption 51).
- The residual window of the amendment's threat cases (a table deleted
  after a restart and before the reload admits any correctly signed
  ruleset for this host) is unchanged. A follow-up could close it by
  having the helper treat the marker it read at startup as a floor for
  the rest of the process; that would change the generation rule again
  and is not part of this ADR. The senior security audit of 2026-10-01
  raised it again (S2); on 2026-10-02 the user decided to accept the
  window and not to add the floor (N2). A floor cannot help at boot, where
  no marker survives.

## Alternatives considered

- **Status inside the header** (for example in `flags`): rejected; it
  would give `flags` two meanings and break the must-understand rule.
- **Silently dropping malformed messages**: rejected (assumption 3).
- **Record-order violations as `BAD_STATE`**: rejected (assumption 20).
- **A two-phase API** (`handle` returns an action; a second call reports
  the result): rejected (assumption 31).
- **Wrapping request IDs**: rejected (assumption 15).
- **Keeping the spec's check order and making BAD_STATE requests consume
  their ID as a special case**: rejected; it evaluates a later check to
  decide the outcome of an earlier one.

## Sources

- recv(2), Linux man-pages, https://man7.org/linux/man-pages/man2/recv.2.html
  — `MSG_TRUNC` in `msg_flags` means "the trailing portion of a datagram
  was discarded because the datagram was larger than the buffer supplied";
  `MSG_CTRUNC` means "some control data was discarded due to lack of space
  in the buffer for ancillary data"; a zero-size datagram and an orderly
  shutdown both return 0. Used in §16.
- unix(7), Linux man-pages, https://man7.org/linux/man-pages/man7/unix.7.html
  — `SOCK_SEQPACKET` preserves message boundaries; "If the buffer used to
  receive the ancillary data containing file descriptors is too small (or
  is absent), then the ancillary data is truncated (or discarded) and the
  excess file descriptors are automatically closed in the receiving
  process"; `SCM_CREDENTIALS` is attached only when `SO_PASSCRED` is
  enabled. Used in §16.
- `include/uapi/linux/netfilter/nf_tables.h`, Linux (mainline, read via
  https://github.com/torvalds/linux/blob/master/include/uapi/linux/netfilter/nf_tables.h
  on 2026-09-30; a GitHub mirror, since the kernel.org copy refused the
  request) — `#define NFT_USERDATA_MAXLEN 256` and
  "`NFTA_RULE_USERDATA`: user data (NLA_BINARY, NFT_USERDATA_MAXLEN)".
  Used in assumption 36: a 32-byte digest fits in the marker's userdata.
- `agent/crates/surma-ruleset/src/lib.rs` (read for the `Validator`'s
  record-order checks, its rejection codes and its allocation at
  construction) and `testdata/ruleset/vectors.txt` (vector `minimal`, used
  by the worked examples).
