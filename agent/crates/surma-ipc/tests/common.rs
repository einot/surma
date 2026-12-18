//! Shared fixtures for the `surma-ipc` integration tests (ADR 0001, "Public
//! API of surma-ipc"; spec §16-§24).
//!
//! This file is not a test target of its own in any useful sense (it holds no
//! tests); every other file in this directory includes it with `mod common;`.
//! It provides: the mock `Backend`, a `Rig` that drives a `Machine` and checks
//! the response invariants of spec §17 on every reply, request and response
//! builders that write the wire layout of §17 and §19 by hand, the worked
//! examples E1-E8 of §24 written as the spec's hex, and the vector file loader.
//!
//! Expected bytes come from the spec, never from the crate under test.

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
use std::sync::OnceLock;

use surma_ipc::ruleset::{
    DEFAULT_LIMITS, Header, Limits, PublicKey, Rule, SetDecl, SetElement, decode,
};
use surma_ipc::{
    ApplyError, Backend, Config, MAX_IPC_MESSAGE, Machine, RulesetView, StartupReason, State,
    Status, StatusCode, TableState, TableView, Transport,
};

// ---------------------------------------------------------------------------
// Constants from the spec
// ---------------------------------------------------------------------------

/// Session ID S of spec §24.
pub const SESSION: [u8; 16] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
];
pub const ZERO16: [u8; 16] = [0; 16];
/// Host ID of spec §24 "Common setup".
pub const HOST_ID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
/// The digest of vector `minimal` (E7's response, §24).
pub const E7_DIGEST_HEX: &str = "f213bfa74b808a28be96fefc87dd51ace2dbb05a39226ce74e79f9faa482a050";
/// The signature of E7 (§24), which is the `signature` line of `minimal`.
pub const E7_SIG_HEX: &str = "c2e76ddaa21bddca1fbda334973b495ace152b6e247c2fc0cdad08e13c2ae8374ab5f72b44458828ac5a19c89c52453999d06c544e0b174798ee440f373b1c05";

// Operation codes, §19 table.
pub const OP_HELLO: u8 = 0x01;
pub const OP_PING: u8 = 0x02;
pub const OP_GET_STATUS: u8 = 0x03;
pub const OP_SYNC_BEGIN: u8 = 0x10;
pub const OP_SYNC_SET: u8 = 0x11;
pub const OP_SYNC_ELEMENT: u8 = 0x12;
pub const OP_SYNC_RULE: u8 = 0x13;
pub const OP_SYNC_COMMIT: u8 = 0x14;
pub const OP_SYNC_ABORT: u8 = 0x15;
pub const OP_STARTUP_COMPLETE: u8 = 0x20;
pub const OP_FAILSAFE_ENTER: u8 = 0x21;
pub const OP_FAILSAFE_LEAVE: u8 = 0x22;

pub const REQUEST_CODES: [u8; 12] = [
    OP_HELLO,
    OP_PING,
    OP_GET_STATUS,
    OP_SYNC_BEGIN,
    OP_SYNC_SET,
    OP_SYNC_ELEMENT,
    OP_SYNC_RULE,
    OP_SYNC_COMMIT,
    OP_SYNC_ABORT,
    OP_STARTUP_COMPLETE,
    OP_FAILSAFE_ENTER,
    OP_FAILSAFE_LEAVE,
];

// Status codes, §17 table.
pub const ST_OK: u8 = 0;
pub const ST_BAD_MESSAGE: u8 = 1;
pub const ST_BAD_VERSION: u8 = 2;
pub const ST_BAD_OPERATION: u8 = 3;
pub const ST_BAD_FLAGS: u8 = 4;
pub const ST_BAD_SESSION: u8 = 5;
pub const ST_BAD_REQUEST_ID: u8 = 6;
pub const ST_BAD_STATE: u8 = 7;
pub const ST_BAD_LENGTH: u8 = 8;
pub const ST_BAD_PAYLOAD: u8 = 9;
pub const ST_REJECTED: u8 = 10;
pub const ST_UNSUPPORTED: u8 = 11;
pub const ST_APPLY_FAILED: u8 = 12;

// BAD_MESSAGE reasons, §17.
pub const BM_TRUNCATED: u8 = 1;
pub const BM_CONTROL_TRUNCATED: u8 = 2;
pub const BM_ANCILLARY: u8 = 3;
pub const BM_TOO_SHORT: u8 = 4;
pub const BM_TOO_LONG: u8 = 5;
pub const BM_LENGTH_MISMATCH: u8 = 6;

// REJECTED numbers used directly, §17.
pub const REJ_BAD_HOST_ID: u8 = 4;
pub const REJ_BAD_GENERATION: u8 = 5;
pub const REJ_LIMIT_EXCEEDED: u8 = 7;
pub const REJ_BAD_LENGTH: u8 = 8;
pub const REJ_UNKNOWN_KEY: u8 = 28;
pub const REJ_BAD_SIGNATURE: u8 = 29;
pub const REJ_UNEXPECTED_RECORD: u8 = 30;

/// The REJECTED numbers of §17, by the names used in vectors.txt.
pub fn rejection_number_of(name: &str) -> u8 {
    const TABLE: [&str; 30] = [
        "truncated",
        "unsupported_format",
        "unknown_feature",
        "bad_host_id",
        "bad_generation",
        "bad_mode",
        "limit_exceeded",
        "bad_length",
        "bad_set_id",
        "bad_family",
        "bad_name",
        "duplicate_name",
        "undeclared_set",
        "element_order",
        "bad_prefix",
        "family_mismatch",
        "element_overlap",
        "bad_rule_index",
        "bad_layer",
        "layer_order",
        "bad_direction",
        "bad_action",
        "bad_protocol",
        "bad_label",
        "bad_match",
        "bad_ports",
        "bad_icmp_types",
        "unknown_key",
        "bad_signature",
        "unexpected_record",
    ];
    // §17 numbers: column-major in the spec's table, but the numbering is
    // simply 1..=30 in this order.
    let pos = TABLE
        .iter()
        .position(|n| *n == name)
        .unwrap_or_else(|| panic!("unknown rejection code name {name:?}"));
    u8::try_from(pos + 1).unwrap()
}

/// Request payload size by operation code, §19 table.
pub fn payload_size_of(op: u8) -> usize {
    match op {
        OP_HELLO => 18,
        OP_PING | OP_GET_STATUS | OP_SYNC_ABORT | OP_FAILSAFE_ENTER | OP_FAILSAFE_LEAVE => 0,
        OP_SYNC_BEGIN => 46,
        OP_SYNC_SET => 35,
        OP_SYNC_ELEMENT => 20,
        OP_SYNC_RULE => 122,
        OP_SYNC_COMMIT => 64,
        OP_STARTUP_COMPLETE => 1,
        _ => panic!("not a request code: {op:#x}"),
    }
}

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Lower-case hex dump, for readable assertion failures.
pub fn hx(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        write!(s, "{x:02x}").unwrap();
    }
    s
}

/// Reads the spec's notation of §24: whitespace-separated hex fields, `S` for
/// the session ID, and `00xN` for N zero bytes (the spec writes `00×N`).
pub fn sp(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for tok in s.split_whitespace() {
        if tok == "S" {
            out.extend_from_slice(&SESSION);
        } else if let Some(n) = tok.strip_prefix("00x") {
            let n: usize = n.parse().unwrap();
            let new_len = out.len() + n;
            out.resize(new_len, 0);
        } else {
            out.extend(hex(tok));
        }
    }
    out
}

pub fn e7_digest() -> [u8; 32] {
    hex(E7_DIGEST_HEX).try_into().unwrap()
}

// ---------------------------------------------------------------------------
// Vector file
// ---------------------------------------------------------------------------

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../testdata/ruleset/vectors.txt"
));

pub struct Vector {
    pub name: String,
    pub ruleset: Vec<u8>,
    pub signature: Vec<u8>,
    pub digest: [u8; 32],
    pub decode: String,
    pub verify: String,
}

pub struct VectorFile {
    pub keys: Vec<(u8, [u8; 32])>,
    pub vectors: Vec<Vector>,
}

fn parse() -> VectorFile {
    let mut keys = Vec::new();
    let mut vectors = Vec::new();
    let mut cur: Option<Vector> = None;
    for (n, line) in VECTORS.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        match (f.as_slice(), cur.as_mut()) {
            (["limits", _, _, _, _], None) => {}
            (["key", id, k], None) => {
                let bytes: [u8; 32] = hex(k).try_into().unwrap();
                keys.push((id.parse().unwrap(), bytes));
            }
            (["vector", name], None) => {
                cur = Some(Vector {
                    name: (*name).to_string(),
                    ruleset: Vec::new(),
                    signature: Vec::new(),
                    digest: [0; 32],
                    decode: String::new(),
                    verify: String::new(),
                });
            }
            (["ruleset", h], Some(v)) => v.ruleset = hex(h),
            (["signature", h], Some(v)) => v.signature = hex(h),
            (["digest", h], Some(v)) => v.digest = hex(h).try_into().unwrap(),
            (["decode", r], Some(v)) => v.decode = (*r).to_string(),
            (["verify", r], Some(v)) => v.verify = (*r).to_string(),
            (["end"], Some(_)) => vectors.push(cur.take().unwrap()),
            _ => panic!("vectors line {}: {line:?}", n + 1),
        }
    }
    assert!(cur.is_none(), "unterminated vector");
    VectorFile { keys, vectors }
}

static FILE: OnceLock<VectorFile> = OnceLock::new();

pub fn file() -> &'static VectorFile {
    FILE.get_or_init(parse)
}

pub fn vector(name: &str) -> &'static Vector {
    file()
        .vectors
        .iter()
        .find(|v| v.name == name)
        .unwrap_or_else(|| panic!("no vector {name}"))
}

pub fn min_bytes() -> &'static [u8] {
    &vector("minimal").ruleset
}
/// Bytes 0..46 of `minimal`: the SYNC_BEGIN payload (E3).
pub fn min_hdr() -> &'static [u8] {
    &min_bytes()[0..46]
}
/// Bytes 46..81: the SYNC_SET payload (E4).
pub fn min_set() -> &'static [u8] {
    &min_bytes()[46..81]
}
/// Bytes 81..101: the SYNC_ELEMENT payload (E5).
pub fn min_elem() -> &'static [u8] {
    &min_bytes()[81..101]
}
/// Bytes 101..223: the SYNC_RULE payload (E6).
pub fn min_rule() -> &'static [u8] {
    &min_bytes()[101..223]
}
pub fn min_sig() -> &'static [u8] {
    &vector("minimal").signature
}

/// Counts (n_sets, n_elements, n_rules) from header bytes 36..46 (§19).
pub fn counts(b: &[u8]) -> (usize, usize, usize) {
    (
        usize::from(u16::from_le_bytes([b[36], b[37]])),
        usize::try_from(u32::from_le_bytes([b[38], b[39], b[40], b[41]])).unwrap(),
        usize::try_from(u32::from_le_bytes([b[42], b[43], b[44], b[45]])).unwrap(),
    )
}

/// The records of a ruleset, cut at the §19/§20 sizes.
pub struct Records<'a> {
    pub header: &'a [u8],
    pub sets: Vec<&'a [u8]>,
    pub elements: Vec<&'a [u8]>,
    pub rules: Vec<&'a [u8]>,
}

pub fn records(b: &[u8]) -> Records<'_> {
    let (ns, ne, nr) = counts(b);
    assert_eq!(b.len(), 46 + 35 * ns + 20 * ne + 122 * nr, "inconsistent");
    let mut off = 46;
    let mut sets = Vec::new();
    for _ in 0..ns {
        sets.push(&b[off..off + 35]);
        off += 35;
    }
    let mut elements = Vec::new();
    for _ in 0..ne {
        elements.push(&b[off..off + 20]);
        off += 20;
    }
    let mut rules = Vec::new();
    for _ in 0..nr {
        rules.push(&b[off..off + 122]);
        off += 122;
    }
    Records {
        header: &b[..46],
        sets,
        elements,
        rules,
    }
}

// ---------------------------------------------------------------------------
// Snapshots of ruleset views
// ---------------------------------------------------------------------------

/// A comparable copy of a `RulesetView` (or of a decoded `Ruleset`): header,
/// sets, elements and rules rendered field by field, plus generation and digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snap {
    pub generation: u64,
    pub digest: [u8; 32],
    pub fp: String,
}

pub fn fingerprint(
    h: &Header,
    sets: &[SetDecl],
    elements: &[SetElement],
    rules: &[Rule],
) -> String {
    let mut s = String::new();
    write!(
        s,
        "H {} {} {:?} {} {:?} {} {} {} {};",
        h.format_version,
        h.required_features,
        h.host_id,
        h.generation,
        h.mode,
        h.signing_key_id,
        h.n_sets,
        h.n_elements,
        h.n_rules
    )
    .unwrap();
    for x in sets {
        write!(s, "S {} {:?} {};", x.id, x.family, x.name()).unwrap();
    }
    for e in elements {
        write!(
            s,
            "E {} {:?} {} {:?};",
            e.set_id, e.prefix.family, e.prefix.len, e.prefix.addr
        )
        .unwrap();
    }
    for r in rules {
        write!(
            s,
            "R {} {:?} {} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?} {:?};",
            r.index,
            r.rule_id,
            r.label(),
            r.layer,
            r.direction,
            r.action,
            r.protocol,
            r.src,
            r.dst,
            r.src_ports,
            r.dst_ports,
            r.icmp_types
        )
        .unwrap();
    }
    s
}

pub fn snap_view(v: &RulesetView<'_>) -> Snap {
    Snap {
        generation: v.header.generation,
        digest: v.digest,
        fp: fingerprint(&v.header, v.sets, v.elements, v.rules),
    }
}

/// What `decode` (the reference decoder of spec §20) makes of a vector, with
/// the vector's own `digest` line.
pub fn snap_of_vector(v: &Vector) -> Snap {
    let r = decode(&v.ruleset, DEFAULT_LIMITS).unwrap();
    Snap {
        generation: r.header.generation,
        digest: v.digest,
        fp: fingerprint(&r.header, &r.sets, &r.elements, &r.rules),
    }
}

// ---------------------------------------------------------------------------
// Mock Backend
// ---------------------------------------------------------------------------

/// The Status of E8 (§24): generation 42, ENFORCE, table present, protected,
/// failsafe inactive, 3 restores, drift, 2 foreign base chains, kernel
/// generation 0x1234, E7's digest, schema 1, format 1, no features, limits.
pub fn e8_status() -> Status {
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
        ruleset_digest: e7_digest(),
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

/// A fake kernel and helper behind the `Backend` interface.
///
/// It honours the failsafe obligations of the `Backend` doc comments (ADR 0001,
/// Public API; amendment of 2026-10-01, R3 and assumption 41; spec §19
/// "Startup and failsafe"). It models only the failsafe flag: `commit`
/// returning `Ok` leaves `failsafe_active == false`, `failsafe_enter`
/// returning `Ok` sets it, `failsafe_leave` returning `Ok` clears it, and an
/// `Err` from any of them leaves it as it was. Nothing else is modelled: the
/// table state (Absent, Present or SchemaOutdated), marker generation and
/// marker digest change only when a test sets them explicitly. In particular `table()` does
/// not follow an accepted batch: after `commit` returns `Ok` the Mock still
/// reports the old table state and marker, so that default view is NOT what a
/// conforming helper would report.
pub struct Mock {
    pub table_state: TableState,
    pub marker_generation: u64,
    pub marker_digest: [u8; 32],
    pub failsafe_active: bool,
    pub commit_errno: Option<u16>,
    pub enter_errno: Option<u16>,
    pub leave_errno: Option<u16>,
    pub status: Status,
    pub table_calls: usize,
    pub commits: Vec<Snap>,
    pub startups: Vec<StartupReason>,
    pub enters: usize,
    pub leaves: Vec<Snap>,
    pub status_calls: usize,
}

impl Mock {
    /// Table absent, failsafe inactive, the kernel accepts every batch.
    pub fn new() -> Mock {
        Mock {
            table_state: TableState::Absent,
            marker_generation: 0,
            marker_digest: [0; 32],
            failsafe_active: false,
            commit_errno: None,
            enter_errno: None,
            leave_errno: None,
            status: e8_status(),
            table_calls: 0,
            commits: Vec::new(),
            startups: Vec::new(),
            enters: 0,
            leaves: Vec::new(),
            status_calls: 0,
        }
    }

    pub fn set_absent(&mut self) {
        self.table_state = TableState::Absent;
    }

    pub fn set_present(&mut self, generation: u64, digest: [u8; 32]) {
        self.table_state = TableState::Present;
        self.marker_generation = generation;
        self.marker_digest = digest;
    }

    pub fn set_outdated(&mut self, generation: u64, digest: [u8; 32]) {
        self.table_state = TableState::SchemaOutdated;
        self.marker_generation = generation;
        self.marker_digest = digest;
    }

    /// Number of state-changing calls so far.
    pub fn mutating_calls(&self) -> usize {
        self.commits.len() + self.startups.len() + self.enters + self.leaves.len()
    }

    pub fn clear_log(&mut self) {
        self.table_calls = 0;
        self.commits.clear();
        self.startups.clear();
        self.enters = 0;
        self.leaves.clear();
        self.status_calls = 0;
    }
}

impl Default for Mock {
    fn default() -> Self {
        Self::new()
    }
}

impl Backend for Mock {
    fn table(&mut self) -> TableView {
        self.table_calls += 1;
        TableView {
            state: self.table_state,
            generation: self.marker_generation,
            digest: self.marker_digest,
            failsafe_active: self.failsafe_active,
        }
    }

    fn commit(&mut self, ruleset: &RulesetView<'_>) -> Result<(), ApplyError> {
        self.commits.push(snap_view(ruleset));
        match self.commit_errno {
            Some(errno) => Err(ApplyError { errno }),
            None => {
                // ADR 0001 `Backend::commit`: on `Ok` the batch wrote the
                // marker with the failsafe inactive.
                self.failsafe_active = false;
                Ok(())
            }
        }
    }

    fn startup_complete(&mut self, reason: StartupReason) {
        self.startups.push(reason);
    }

    fn failsafe_enter(&mut self) -> Result<(), ApplyError> {
        self.enters += 1;
        match self.enter_errno {
            Some(errno) => Err(ApplyError { errno }),
            None => {
                // ADR 0001 `Backend::failsafe_enter`: on `Ok` the view
                // reports the failsafe active from then on.
                self.failsafe_active = true;
                Ok(())
            }
        }
    }

    fn failsafe_leave(&mut self, committed: &RulesetView<'_>) -> Result<(), ApplyError> {
        self.leaves.push(snap_view(committed));
        match self.leave_errno {
            Some(errno) => Err(ApplyError { errno }),
            None => {
                // ADR 0001 `Backend::failsafe_leave`: on `Ok` the view
                // reports the failsafe inactive from then on.
                self.failsafe_active = false;
                Ok(())
            }
        }
    }

    fn status(&mut self) -> Status {
        self.status_calls += 1;
        clone_status(&self.status)
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

pub fn keys() -> Vec<(u8, PublicKey)> {
    file()
        .keys
        .iter()
        .map(|(id, k)| (*id, PublicKey::from_bytes(k).unwrap()))
        .collect()
}

/// The "Common setup" of §24: host ID, key 1, default limits, no failsafe.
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

/// Small limits, for tests that build many machines or push many messages.
/// `minimal` (1 set, 1 element, 1 rule) fits.
pub fn small_limits() -> Limits {
    Limits {
        max_sets: 8,
        max_set_elements: 16,
        max_rules: 8,
        max_icmp_types: 64,
    }
}

pub fn config_small() -> Config {
    let mut c = config();
    c.limits = small_limits();
    c
}

// ---------------------------------------------------------------------------
// Message builders (layout of §17)
// ---------------------------------------------------------------------------

pub fn raw_msg(
    version: u8,
    op: u8,
    flags: u16,
    session: [u8; 16],
    id: u64,
    payload_len: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(30 + payload.len());
    v.push(version);
    v.push(op);
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&session);
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&payload_len.to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// A well-framed request: version 1, flags 0, `payload_len` matching.
pub fn msg(op: u8, session: [u8; 16], id: u64, payload: &[u8]) -> Vec<u8> {
    raw_msg(
        1,
        op,
        0,
        session,
        id,
        u16::try_from(payload.len()).unwrap(),
        payload,
    )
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

/// HELLO as in E1: zero header session, payload (1, S).
pub fn hello_msg(id: u64) -> Vec<u8> {
    msg(OP_HELLO, ZERO16, id, &hello_payload(1, SESSION))
}

/// A correctly sized payload for any request code (minimal's records).
pub fn sample_payload(op: u8) -> Vec<u8> {
    match op {
        OP_HELLO => hello_payload(1, SESSION),
        OP_SYNC_BEGIN => min_hdr().to_vec(),
        OP_SYNC_SET => min_set().to_vec(),
        OP_SYNC_ELEMENT => min_elem().to_vec(),
        OP_SYNC_RULE => min_rule().to_vec(),
        OP_SYNC_COMMIT => min_sig().to_vec(),
        OP_STARTUP_COMPLETE => vec![1],
        _ => Vec::new(),
    }
}

/// The 34-byte response to a failed request, by the layout of §17.
pub fn resp(op: u8, session: [u8; 16], id: u64, status: u8, reason: u8, detail: u16) -> Vec<u8> {
    let mut v = vec![1, op, 0, 0];
    v.extend_from_slice(&session);
    v.extend_from_slice(&id.to_le_bytes());
    v.extend_from_slice(&4u16.to_le_bytes());
    v.push(status);
    v.push(reason);
    v.extend_from_slice(&detail.to_le_bytes());
    v
}

/// The 34-byte `OK` response with no body, in session S.
pub fn ok_resp(op: u8, id: u64) -> Vec<u8> {
    resp(op | 0x80, SESSION, id, ST_OK, 0, 0)
}

// ---------------------------------------------------------------------------
// Worked examples E1-E8 (§24), as the spec's hex
// ---------------------------------------------------------------------------

/// The payload of E3-E7 (n = 3..=7), field by field as in §24.
pub fn e_payload(n: usize) -> Vec<u8> {
    match n {
        3 => sp(
            "0100 0000000000000000 00112233445566778899aabbccddeeff 2a00000000000000 01 01 0100 01000000 01000000",
        ),
        4 => sp("0000 04 705f6d676d745f686f7374735f7634 00x17"),
        5 => sp("0000 04 18 0a2e0a00 00x12"),
        6 => sp(
            "00000000 6f1c2a9e0b7d4e11 6d676d742d737368 00x16 01 01 01 06 02 0000 00x18 00x21 0000 ffff 1600 1600 00x32",
        ),
        7 => hex(E7_SIG_HEX),
        _ => panic!("no payload for E{n}"),
    }
}

/// The request of E1-E8 (n = 1..=8).
pub fn e_request(n: usize) -> Vec<u8> {
    let (head, payload): (&str, Vec<u8>) = match n {
        1 => ("01 01 0000 00x16 0100000000000000 1200", sp("0100 S")),
        2 => ("01 02 0000 S 0200000000000000 0000", Vec::new()),
        3 => ("01 10 0000 S 0300000000000000 2e00", e_payload(3)),
        4 => ("01 11 0000 S 0400000000000000 2300", e_payload(4)),
        5 => ("01 12 0000 S 0500000000000000 1400", e_payload(5)),
        6 => ("01 13 0000 S 0600000000000000 7a00", e_payload(6)),
        7 => ("01 14 0000 S 0700000000000000 4000", e_payload(7)),
        8 => ("01 03 0000 S 0800000000000000 0000", Vec::new()),
        _ => panic!("no example E{n}"),
    };
    let mut v = sp(head);
    v.extend(payload);
    v
}

/// The response of E1-E8 (n = 1..=8).
pub fn e_response(n: usize) -> Vec<u8> {
    match n {
        1 => sp("01 81 0000 S 0100000000000000 0400 00 00 0000"),
        2 => sp("01 82 0000 S 0200000000000000 0400 00 00 0000"),
        3 => sp("01 90 0000 S 0300000000000000 0400 00 00 0000"),
        4 => sp("01 91 0000 S 0400000000000000 0400 00 00 0000"),
        5 => sp("01 92 0000 S 0500000000000000 0400 00 00 0000"),
        6 => sp("01 93 0000 S 0600000000000000 0400 00 00 0000"),
        7 => sp(&format!(
            "01 94 0000 S 0700000000000000 2c00 00 00 0000 2a00000000000000 {E7_DIGEST_HEX}"
        )),
        8 => sp(&format!(
            "01 83 0000 S 0800000000000000 5500 00 00 0000 \
             2a00000000000000 01 01 01 00 03000000 01 0200 34120000 {E7_DIGEST_HEX} \
             0100 0100 0000000000000000 0004 00400000 00100000 00100000"
        )),
        _ => panic!("no example E{n}"),
    }
}

// ---------------------------------------------------------------------------
// Rig: a Machine, a Mock and a response buffer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Reply {
    pub raw: Vec<u8>,
    pub status: StatusCode,
    pub heartbeat: bool,
}

impl Reply {
    pub fn op(&self) -> u8 {
        self.raw[1]
    }
    pub fn session(&self) -> [u8; 16] {
        self.raw[4..20].try_into().unwrap()
    }
    pub fn request_id(&self) -> u64 {
        u64::from_le_bytes(self.raw[20..28].try_into().unwrap())
    }
    pub fn payload_len(&self) -> u16 {
        u16::from_le_bytes([self.raw[28], self.raw[29]])
    }
    pub fn status_byte(&self) -> u8 {
        self.raw[30]
    }
    pub fn reason(&self) -> u8 {
        self.raw[31]
    }
    pub fn detail(&self) -> u16 {
        u16::from_le_bytes([self.raw[32], self.raw[33]])
    }
    pub fn body(&self) -> &[u8] {
        &self.raw[34..]
    }
    pub fn is_ok(&self) -> bool {
        self.status == StatusCode::Ok
    }

    /// Asserts the whole response against the 34-byte layout of §17.
    pub fn expect(&self, op: u8, session: [u8; 16], id: u64, status: u8, reason: u8, detail: u16) {
        assert_eq!(
            hx(&self.raw),
            hx(&resp(op, session, id, status, reason, detail)),
            "response bytes"
        );
        assert_eq!(self.status.code(), status, "outcome.status");
    }

    /// Asserts a REJECTED response to the request with code `req_op` and ID `id`
    /// in session S, with the given §17 rejection number.
    pub fn expect_rejected(&self, req_op: u8, id: u64, number: u8) {
        self.expect(req_op | 0x80, SESSION, id, ST_REJECTED, number, 0);
    }
}

/// Checks the invariants that hold for every response (§17).
pub fn check_invariants(raw: &[u8], status: StatusCode) {
    assert!(
        (34..=256).contains(&raw.len()),
        "response length {}",
        raw.len()
    );
    assert_eq!(raw[0], 1, "version");
    assert_eq!(&raw[2..4], &[0, 0], "flags");
    let pl = usize::from(u16::from_le_bytes([raw[28], raw[29]]));
    assert_eq!(pl, raw.len() - 30, "payload_len");
    assert_eq!(raw[30], status.code(), "byte 30 vs outcome.status");
    assert!(
        raw[1] == 0xFF || raw[1] & 0x80 != 0,
        "response operation {:#x}",
        raw[1]
    );
    if status != StatusCode::Ok {
        assert_eq!(pl, 4, "a non-OK response has no body");
    }
}

pub struct Rig {
    pub m: Machine,
    pub b: Mock,
    buf: [u8; MAX_IPC_MESSAGE],
    /// The last ID handed out by `next_id` (helpers only).
    pub id: u64,
}

impl Rig {
    pub fn new() -> Rig {
        Rig::with(config())
    }

    pub fn with(cfg: Config) -> Rig {
        Rig {
            m: Machine::new(cfg),
            b: Mock::new(),
            buf: [0; MAX_IPC_MESSAGE],
            id: 0,
        }
    }

    /// A rig after a successful HELLO (request ID 1), state IDLE.
    pub fn idle() -> Rig {
        Rig::idle_with(config())
    }

    pub fn idle_with(cfg: Config) -> Rig {
        let mut r = Rig::with(cfg);
        r.ok_hello();
        r
    }

    /// `minimal` committed (IDLE, last request ID 6, table absent).
    pub fn with_minimal_committed() -> Rig {
        let mut r = Rig::idle();
        let reply = r.full(min_bytes(), min_sig());
        assert!(reply.is_ok(), "commit of minimal: {reply:?}");
        r
    }

    pub fn send(&mut self, msg: &[u8]) -> Reply {
        self.send_t(msg, Transport::default())
    }

    pub fn send_t(&mut self, msg: &[u8], t: Transport) -> Reply {
        // Poison the buffer: only response[..outcome.len] may be read.
        self.buf = [0xEE; MAX_IPC_MESSAGE];
        let out = self.m.handle(msg, t, &mut self.b, &mut self.buf);
        assert!(
            (34..=MAX_IPC_MESSAGE).contains(&out.len),
            "outcome.len {}",
            out.len
        );
        let raw = self.buf[..out.len].to_vec();
        check_invariants(&raw, out.status);
        Reply {
            raw,
            status: out.status,
            heartbeat: out.heartbeat,
        }
    }

    pub fn next_id(&mut self) -> u64 {
        self.id += 1;
        self.id
    }

    /// Sends a well-formed request in session S with the next ID.
    pub fn op(&mut self, op: u8, payload: &[u8]) -> Reply {
        let id = self.next_id();
        self.send(&rq(op, id, payload))
    }

    pub fn hello(&mut self) -> Reply {
        let id = self.next_id();
        self.send(&hello_msg(id))
    }

    pub fn ok_hello(&mut self) {
        let r = self.hello();
        assert!(r.is_ok(), "HELLO: {r:?}");
    }

    pub fn ok(&mut self, op: u8, payload: &[u8]) {
        let r = self.op(op, payload);
        assert!(r.is_ok(), "op {op:#x}: {r:?}");
    }

    pub fn begin(&mut self, header: &[u8]) -> Reply {
        self.op(OP_SYNC_BEGIN, header)
    }

    /// SYNC_BEGIN and every announced record; `Err` holds the first non-OK
    /// response. The ruleset must be consistently sized (see `records`).
    pub fn stage_records(&mut self, bytes: &[u8]) -> Result<(), Reply> {
        let recs = records(bytes);
        let r = self.op(OP_SYNC_BEGIN, recs.header);
        if !r.is_ok() {
            return Err(r);
        }
        for (op, list) in [
            (OP_SYNC_SET, &recs.sets),
            (OP_SYNC_ELEMENT, &recs.elements),
            (OP_SYNC_RULE, &recs.rules),
        ] {
            for rec in list {
                let r = self.op(op, rec);
                if !r.is_ok() {
                    return Err(r);
                }
            }
        }
        Ok(())
    }

    pub fn commit(&mut self, sig: &[u8]) -> Reply {
        self.op(OP_SYNC_COMMIT, sig)
    }

    /// Stages every record (must all be OK) and then commits.
    pub fn full(&mut self, bytes: &[u8], sig: &[u8]) -> Reply {
        if let Err(r) = self.stage_records(bytes) {
            panic!("staging failed: {r:?}");
        }
        self.commit(sig)
    }

    pub fn committed_snap(&self) -> Option<Snap> {
        self.m.committed().map(|v| snap_view(&v))
    }
}

impl Default for Rig {
    fn default() -> Self {
        Self::new()
    }
}
