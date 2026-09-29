# ADR 0001: Firewall Helper IPC wire format and state machine

- Status: Proposed
- Date: 2026-09-29
- Scope: Milestone 1a, implementation step 2 of
  `docs/linux-agent-security-spec.md` §57 ("IPC parser and state machine,
  with fuzz targets")
- Spec sections: §16-§19, §21-§24, §41, §43 of
  `docs/linux-agent-security-spec.md`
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
   field order unchanged); PING, GET_STATUS, SYNC_ABORT and FAILSAFE_* have
   empty payloads.
5. **Sessions and request IDs (§21, §22).** Expected session ID is zero
   before HELLO and the stored one after; constant-time comparison;
   HELLO once per process. Request IDs strictly increase, with gaps
   allowed, no wraparound, and consumption at the request-ID check.
6. **State machine (§23).** NO_SESSION, IDLE, STAGING; no terminal state;
   an explicit state-check table and transition table; any non-OK response
   in STAGING discards the staged ruleset; record order is enforced by the
   record validator (`unexpected_record`, `bad_length`).
7. **Parser (§24).** Fourteen steps with the status for each, the request-ID
   check moved before the state check, and normative worked examples in
   hex (E1-E8, X1-X20).
8. **Resources (§18).** Two record buffers allocated at initialization and
   swapped on commit; one `Validator` per staging; nothing else allocated
   per message; no IPC rate limit.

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
pub const STATUS_SIZE: usize = 77;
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

/// The helper's current view of table inet surma (§42).
pub struct TableView {
    pub state: TableState,
    pub generation: u64,          // marker generation; ignored when Absent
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
    pub heartbeat: bool,          // the message passed §24 steps 1-9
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
    /// Current view of the table. No side effect the machine relies on;
    /// may be called any number of times while a message is handled.
    fn table(&mut self) -> TableView;
    /// Apply a verified ruleset as one atomic batch (§42).
    fn commit(&mut self, ruleset: &RulesetView<'_>) -> Result<(), ApplyError>;
    /// STARTUP_COMPLETE was accepted (§4, §19).
    fn startup_complete(&mut self, reason: StartupReason);
    fn failsafe_enter(&mut self) -> Result<(), ApplyError>;
    /// Re-apply `committed` in place of the failsafe policy.
    fn failsafe_leave(&mut self, committed: &RulesetView<'_>) -> Result<(), ApplyError>;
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
- `last_request_id()` is the last consumed request ID (§22).
- Allocation: `handle` allocates only when a SYNC_BEGIN reaches step 13,
  where it creates one `ruleset::Validator` from `config.limits`. Records
  are pushed into the preallocated buffers, which never grow.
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
    allocated now so that they never move.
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
    capability from a compromised Network Agent (§18).
28. **Transport details for the later event-loop task**: a non-blocking
    socket; `EAGAIN` on send is a channel failure; a 0 return from
    `recvmsg()` is end of file even if it was an empty message; the
    helper never enables `SO_PASSCRED`. The control buffer's size is left
    to the implementation, since the kernel closes descriptors that do
    not fit.
29. **Heartbeat restart points (§41)**: the helper restarts its timer after
    sending the response to a message that passed steps 1-9, and the
    Network Agent measures only its outstanding request. The values of
    `HEARTBEAT_INTERVAL` and `HEARTBEAT_TIMEOUT` are not decided here; they
    remain examples in §41 until measured.
30. **No terminal state.** Request-ID exhaustion behaves like one (every
    request is rejected), and shared fate ends the process.
31. **The crate's API shape**: a `Backend` trait called from within
    `handle`, rather than `handle` returning an action for the caller to
    perform and a second call to report the result. The trait keeps a
    single entry point with no half-finished state between calls, which
    suits fuzzing and makes misuse impossible rather than merely detectable.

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

## Consequences

- An implementer can write the parser, and a test author the tests, from
  the spec alone. The worked examples in §24 are normative.
- `surma-ipc` depends only on `surma-ruleset`. It adds no external
  dependency.
- The two record buffers double the helper's ruleset memory.
- The Network Agent's side of the protocol (request encoder, response
  checks) is specified (§17) but not part of this unit.
- The fuzz targets that §57 step 2 and §44 call for cannot be added until a
  pinned nightly toolchain and `cargo-fuzz` are approved (`CLAUDE.md`,
  Disabled CI coverage). Until then a deterministic robustness test,
  without dependencies, exercises `Machine::handle` with generated input.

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
- `agent/crates/surma-ruleset/src/lib.rs` (read for the `Validator`'s
  record-order checks, its rejection codes and its allocation at
  construction) and `testdata/ruleset/vectors.txt` (vector `minimal`, used
  by the worked examples).
