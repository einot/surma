//! Deterministic robustness tests, the stand-in for the fuzz target until a
//! pinned nightly toolchain and cargo-fuzz exist (ADR 0001, Consequences; spec
//! §44 "IPC tests" and "Test harness", §58). `Machine::handle` is total: for
//! every message and every transport it returns one well-formed response
//! without panicking (§16, §17, §24).
//!
//! The generator is xorshift64 with a fixed seed, so every run is identical.
//!
//! Invariants asserted for every response (spec sections in brackets):
//! version 1, flags 0, `34 <= len <= 256`, `payload_len == len - 30`, byte 30
//! equals `outcome.status`, the operation byte is 0xFF or has the high bit
//! set, a non-OK response has `payload_len == 4` [§17]; the request ID and
//! operation echo rules of §17 "Responses"; the session ID is shown only to a
//! sender that passed the session check [§17, §21]; once a session exists the
//! heartbeat is restarted exactly for messages that passed steps 1-9, and
//! before one exists never, except by the HELLO that establishes it [§24, §41,
//! ADR 0001 assumption 40]; a request ID is consumed exactly for messages that
//! passed steps 1-9, session or not [§22]; a non-OK response in STAGING leaves
//! IDLE and a non-OK response changes neither the committed ruleset nor the
//! kernel [§23]; the backend is called only for messages that passed step 13
//! [ADR 0001].

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use surma_ipc::{Config, State, StatusCode, TableState, Transport};

// ---------------------------------------------------------------------------
// Generator
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
    fn byte(&mut self) -> u8 {
        u8::try_from(self.next_u64() >> 56).unwrap()
    }
    fn index(&mut self, n: usize) -> usize {
        usize::try_from(self.below(u64::try_from(n).unwrap())).unwrap()
    }
}

fn random_bytes(rng: &mut Rng, len: usize) -> Vec<u8> {
    (0..len).map(|_| rng.byte()).collect()
}

/// Step `k` (0..5) of the canonical `minimal` sequence: BEGIN, SET, ELEMENT,
/// RULE, COMMIT.
fn canonical(k: usize) -> (u8, Vec<u8>) {
    match k {
        0 => (OP_SYNC_BEGIN, min_hdr().to_vec()),
        1 => (OP_SYNC_SET, min_set().to_vec()),
        2 => (OP_SYNC_ELEMENT, min_elem().to_vec()),
        3 => (OP_SYNC_RULE, min_rule().to_vec()),
        _ => (OP_SYNC_COMMIT, min_sig().to_vec()),
    }
}

fn payload_for(rng: &mut Rng, op: u8) -> Vec<u8> {
    match op {
        OP_SYNC_BEGIN | OP_SYNC_SET | OP_SYNC_ELEMENT | OP_SYNC_RULE | OP_SYNC_COMMIT
        | OP_HELLO
            if !rng.chance(4) =>
        {
            sample_payload(op)
        }
        OP_STARTUP_COMPLETE => vec![rng.byte() % 5],
        _ => random_bytes(rng, payload_size_of(op)),
    }
}

fn mutate(rng: &mut Rng, msg: &mut Vec<u8>) {
    match rng.below(9) {
        0 => {
            if !msg.is_empty() {
                msg[0] = rng.byte();
            }
        }
        1 => {
            if msg.len() > 1 {
                msg[1] = if rng.chance(2) {
                    rng.byte()
                } else {
                    REQUEST_CODES[rng.index(12)]
                };
            }
        }
        2 => {
            if msg.len() > 3 {
                let i = 2 + rng.index(2);
                msg[i] = rng.byte();
            }
        }
        3 => {
            if msg.len() > 19 {
                let i = 4 + rng.index(16);
                msg[i] ^= 1 << rng.below(8);
            }
        }
        4 => {
            // Only the low 16 bits of the request ID: it stays small.
            if msg.len() > 21 {
                let i = 20 + rng.index(2);
                msg[i] = rng.byte();
            }
        }
        5 => {
            if msg.len() > 29 {
                msg[28] = rng.byte();
                msg[29] = rng.byte();
            }
        }
        6 => {
            if msg.len() > 30 {
                let i = 30 + rng.index(msg.len() - 30);
                msg[i] ^= 1 << rng.below(8);
            }
        }
        7 => {
            let n = rng.index(msg.len() + 1);
            msg.truncate(n);
        }
        _ => {
            let extra = rng.index(40);
            for _ in 0..extra {
                let b = rng.byte();
                msg.push(b);
            }
        }
    }
}

/// One generated message; `Some(k)` if it is step `k` of the canonical
/// sequence, unmutated.
fn gen_message(rng: &mut Rng, last: u64, seq: usize) -> (Vec<u8>, Option<usize>) {
    if rng.chance(2) {
        // Half: random bytes of 0-300 bytes.
        let len = rng.index(301);
        return (random_bytes(rng, len), None);
    }
    // Half: a valid header with random fields mutated.
    let canonical_step = rng.below(4) != 0;
    let (op, payload, step) = if canonical_step {
        let (op, p) = canonical(seq);
        (op, p, Some(seq))
    } else {
        let op = REQUEST_CODES[rng.index(12)];
        (op, payload_for(rng, op), None)
    };
    let id = if step.is_some() {
        last + 1
    } else {
        match rng.below(8) {
            0 => last,
            1 => last.saturating_sub(1),
            2 => 0,
            3 => last + 2,
            4 => last + 1 + rng.below(100),
            _ => last + 1,
        }
    };
    let mut msg = raw_msg(
        1,
        op,
        0,
        SESSION,
        id,
        u16::try_from(payload.len()).unwrap(),
        &payload,
    );
    let mutations = if step.is_some() {
        u64::from(rng.chance(4))
    } else {
        rng.below(3)
    };
    for _ in 0..mutations {
        mutate(rng, &mut msg);
    }
    let unmutated = mutations == 0;
    (msg, if unmutated { step } else { None })
}

// ---------------------------------------------------------------------------
// Invariants
// ---------------------------------------------------------------------------

struct Before {
    state: State,
    last: u64,
    committed: Option<[u8; 32]>,
}

fn check_step(ctx: &str, msg: &[u8], r: &Reply, rig: &Rig, before: &Before) {
    use StatusCode::{
        ApplyFailed, BadFlags, BadMessage, BadOperation, BadRequestId, BadSession, BadVersion, Ok,
    };
    // Heartbeat: exactly the messages that passed steps 1-9. A session exists
    // throughout (`fuzz` starts after an accepted HELLO and there is no way
    // back to NO_SESSION), so the "session exists" condition of §24 and §41
    // always holds here; the pre-HELLO case has its own test below.
    let early = matches!(
        r.status,
        BadMessage | BadVersion | BadOperation | BadFlags | BadSession | BadRequestId
    );
    assert_eq!(r.heartbeat, !early, "{ctx}: heartbeat vs {:?}", r.status);

    // The session ID is shown only to a sender that passed step 8.
    let no_session = matches!(
        r.status,
        BadMessage | BadVersion | BadOperation | BadFlags | BadSession
    );
    let want_session = if no_session { ZERO16 } else { SESSION };
    assert_eq!(r.session(), want_session, "{ctx}: session in response");

    // §17: operation and request_id of the response.
    if msg.len() >= 30 {
        let id = u64::from_le_bytes(msg[20..28].try_into().unwrap());
        assert_eq!(r.request_id(), id, "{ctx}: request_id echo");
        let known = msg[0] == 1 && REQUEST_CODES.contains(&msg[1]);
        let want_op = if known { msg[1] | 0x80 } else { 0xff };
        assert_eq!(r.op(), want_op, "{ctx}: response operation");
    } else {
        assert_eq!(r.request_id(), 0, "{ctx}: request_id of a short message");
        assert_eq!(r.op(), 0xff, "{ctx}: operation of a short message");
    }

    // §22: a message that passed step 9 consumes its ID; nothing else does.
    let after_last = rig.m.last_request_id();
    if r.heartbeat {
        let id = u64::from_le_bytes(msg[20..28].try_into().unwrap());
        assert_eq!(after_last, id, "{ctx}: ID consumed");
        assert!(after_last > before.last, "{ctx}: IDs strictly increase");
    } else {
        assert_eq!(after_last, before.last, "{ctx}: nothing consumed");
    }

    // §23: states.
    let after = rig.m.state();
    assert_ne!(after, State::NoSession, "{ctx}: no way back to NO_SESSION");
    if r.status != Ok && before.state != State::NoSession {
        assert_eq!(after, State::Idle, "{ctx}: non-OK leaves IDLE");
    }
    let committed_after = rig.m.committed().map(|v| v.digest);
    if r.status != Ok {
        assert_eq!(
            committed_after, before.committed,
            "{ctx}: committed changed"
        );
    }

    // OK bodies have the §19 sizes.
    if r.status == Ok {
        let want = match r.op() {
            0x83 => 77,
            0x94 => 40,
            _ => 0,
        };
        assert_eq!(r.body().len(), want, "{ctx}: OK body size");
        if r.op() == 0x94 {
            assert_eq!(rig.b.commits.len(), 1, "{ctx}");
            assert_eq!(committed_after, Some(rig.b.commits[0].digest), "{ctx}");
            assert_eq!(after, State::Idle, "{ctx}");
        }
    }

    // The backend is called only for messages that passed step 13.
    let b = &rig.b;
    assert!(
        b.commits.len() <= 1
            && b.leaves.len() <= 1
            && b.enters <= 1
            && b.startups.len() <= 1
            && b.status_calls <= 1,
        "{ctx}: more than one backend call"
    );
    assert!(b.mutating_calls() + b.status_calls <= 1, "{ctx}");
    if b.mutating_calls() == 1 {
        assert!(
            matches!(r.status, Ok | ApplyFailed),
            "{ctx}: backend called for {:?}",
            r.status
        );
    }
    if b.startups.len() + b.status_calls == 1 {
        assert_eq!(r.status, Ok, "{ctx}");
    }
    if r.status == ApplyFailed {
        assert_eq!(b.mutating_calls(), 1, "{ctx}");
    }
}

fn randomize_backend(rng: &mut Rng, b: &mut Mock) {
    b.clear_log();
    b.table_state = match rng.below(3) {
        0 => TableState::Absent,
        1 => TableState::Present,
        _ => TableState::SchemaOutdated,
    };
    b.marker_generation = 40 + rng.below(6);
    b.marker_digest = if rng.chance(2) {
        e7_digest()
    } else {
        let mut d = [0u8; 32];
        for x in &mut d {
            *x = rng.byte();
        }
        d
    };
    b.failsafe_active = rng.chance(2);
    let errno = |rng: &mut Rng| {
        if rng.chance(4) {
            Some(u16::try_from(rng.below(65536)).unwrap())
        } else {
            None
        }
    };
    b.commit_errno = errno(rng);
    b.enter_errno = errno(rng);
    b.leave_errno = errno(rng);
}

fn fuzz(cfg: Config, iterations: usize, seed: u64, staging_bias: bool) {
    let mut rng = Rng(seed);
    let mut rig = Rig::with(cfg);
    let r = rig.send(&hello_msg(1));
    assert!(r.is_ok());
    let mut seq = 0usize;
    let mut staged_rounds = 0usize;
    let mut non_ok_in_staging = 0usize;
    for i in 0..iterations {
        randomize_backend(&mut rng, &mut rig.b);
        if staging_bias && rig.m.state() == State::Idle {
            // Re-enter STAGING so that the random messages hit it. A fresh,
            // high generation keeps the generation rule satisfied whatever
            // the random table view says (the signature will not match, so
            // nothing is ever committed in this mode).
            let id = rig.m.last_request_id() + 1;
            let mut header = min_hdr().to_vec();
            let generation = 1000 + u64::try_from(i).unwrap();
            header[26..34].copy_from_slice(&generation.to_le_bytes());
            let r = rig.send(&rq(OP_SYNC_BEGIN, id, &header));
            if r.is_ok() {
                seq = 1;
            }
            rig.b.clear_log();
        }
        let (msg, step) = gen_message(&mut rng, rig.m.last_request_id(), seq);
        let tr = Transport {
            truncated: rng.chance(16),
            control_truncated: rng.chance(16),
            ancillary: rng.chance(16),
        };
        let before = Before {
            state: rig.m.state(),
            last: rig.m.last_request_id(),
            committed: rig.m.committed().map(|v| v.digest),
        };
        let r = rig.send_t(&msg, tr);
        let ctx = format!("seed {seed:#x} message {i}");
        check_step(&ctx, &msg, &r, &rig, &before);
        if before.state == State::Staging {
            staged_rounds += 1;
            if !r.is_ok() {
                non_ok_in_staging += 1;
                assert_eq!(rig.m.state(), State::Idle, "{ctx}");
            }
        }
        match step {
            Some(k) => seq = if r.is_ok() { (k + 1) % 5 } else { 0 },
            None => {
                if rig.m.state() == State::Idle {
                    seq = 0;
                }
            }
        }
    }
    if staging_bias {
        assert!(staged_rounds > iterations / 4, "STAGING was rarely hit");
        assert!(non_ok_in_staging > 0);
    }
}

#[test]
fn two_hundred_thousand_messages_after_hello_keep_every_invariant() {
    fuzz(config_small(), 200_000, 0x9e37_79b9_7f4a_7c15, false);
}

#[test]
fn messages_against_the_default_limits_keep_every_invariant() {
    fuzz(config(), 3_000, 0x1234_5678_9abc_def1, false);
}

#[test]
fn random_messages_in_staging_return_the_machine_to_idle_on_any_non_ok_response() {
    fuzz(config_small(), 60_000, 0x0bad_c0de_dead_beef, true);
}

#[test]
fn random_messages_with_a_failsafe_policy_keep_every_invariant() {
    let mut cfg = config_small();
    cfg.failsafe_configured = true;
    fuzz(cfg, 40_000, 0xfeed_face_cafe_f00d, false);
}

#[test]
fn random_messages_before_hello_never_establish_a_session_by_accident() {
    use StatusCode::{
        BadFlags, BadMessage, BadOperation, BadPayload, BadRequestId, BadSession, BadState,
        BadVersion,
    };
    // Even iterations: random bytes, a random session ID, never a valid HELLO.
    // Odd iterations: a message that, when the transport is clean and the
    // request ID is fresh, passes steps 1-9 before any session exists: version
    // 1, a request code, flags 0, the all-zero session ID that is expected
    // until a HELLO has been accepted (§21), and a request ID that is either
    // strictly greater than the last consumed one or deliberately not. The
    // HELLOs among them always carry an invalid payload (§21), so that no
    // session can be established.
    let mut rng = Rng(0x5eed_5eed_5eed_5eed);
    let mut rig = Rig::with(config_small());
    let mut passed_step_9 = 0usize;
    let mut bad_states = 0usize;
    let mut bad_payloads = 0usize;
    for i in 0..50_000usize {
        randomize_backend(&mut rng, &mut rig.b);
        let last = rig.m.last_request_id();
        // `Some((op, fresh))` for the structured messages.
        let (msg, structured) = if i % 2 == 0 {
            let len = rng.index(301);
            let mut msg = random_bytes(&mut rng, len);
            if msg.len() >= 4 && rng.chance(2) {
                msg[0] = 1;
                msg[1] = REQUEST_CODES[rng.index(12)];
                msg[2] = 0;
                msg[3] = 0;
            }
            (msg, None)
        } else {
            let op = REQUEST_CODES[rng.index(12)];
            let payload = if op == OP_HELLO {
                // Protocol version 2, or the all-zero session ID: both
                // BAD_PAYLOAD at step 13, never an accepted HELLO.
                if (i / 2) % 2 == 0 {
                    hello_payload(2, SESSION)
                } else {
                    hello_payload(1, ZERO16)
                }
            } else if rng.chance(2) {
                sample_payload(op)
            } else {
                random_bytes(&mut rng, payload_size_of(op))
            };
            let id = match rng.below(8) {
                0 => last,
                1 => 0,
                _ => last + 1 + rng.below(4),
            };
            let msg = raw_msg(
                1,
                op,
                0,
                ZERO16,
                id,
                u16::try_from(payload.len()).unwrap(),
                &payload,
            );
            (msg, Some((op, id > last)))
        };
        let tr = Transport {
            truncated: rng.chance(16),
            control_truncated: rng.chance(16),
            ancillary: rng.chance(16),
        };
        let clean = !(tr.truncated || tr.control_truncated || tr.ancillary);
        let r = rig.send_t(&msg, tr);
        // Random bytes may happen to be a HELLO only with probability ~2^-150.
        assert_ne!(r.status, StatusCode::Ok, "message {i}");
        // No session exists after any of them, so none restarts the helper's
        // heartbeat timer, whether or not it passed steps 1-9 (§24, §41, ADR
        // 0001 assumption 40).
        assert!(!r.heartbeat, "message {i}: heartbeat before a session");
        assert_eq!(rig.m.state(), State::NoSession, "message {i}");
        assert_eq!(rig.b.mutating_calls(), 0, "message {i}");
        assert_eq!(rig.b.status_calls, 0, "message {i}");

        // §22, §24: a message that passed step 9 consumes its request ID even
        // though no session exists; one rejected at steps 2-9 consumes nothing.
        // Every status other than these six is decided at step 10 or later.
        let early = matches!(
            r.status,
            BadMessage | BadVersion | BadOperation | BadFlags | BadSession | BadRequestId
        );
        let after = rig.m.last_request_id();
        if early {
            assert_eq!(
                after, last,
                "message {i}: nothing consumed by {:?}",
                r.status
            );
        } else {
            passed_step_9 += 1;
            assert!(
                msg.len() >= 30,
                "message {i}: {:?} for a short message",
                r.status
            );
            let id = u64::from_le_bytes(msg[20..28].try_into().unwrap());
            assert!(id > last, "message {i}: a stale ID passed step 9");
            assert_eq!(after, id, "message {i}: ID consumed by {:?}", r.status);
        }

        // The structured messages pin the outcome from the spec: a fresh ID
        // passes steps 1-9 and is then BAD_STATE (§23, NO_SESSION column) or,
        // for the HELLO with an invalid payload, BAD_PAYLOAD (§21, step 13); a
        // stale ID is BAD_REQUEST_ID (§22). A transport fault stops the
        // message at step 2 or 3.
        if let Some((op, fresh)) = structured {
            if !clean {
                assert_eq!(r.status, BadMessage, "message {i}: transport fault");
            } else if !fresh {
                assert_eq!(r.status, BadRequestId, "message {i}: stale ID");
            } else if op == OP_HELLO {
                assert_eq!(r.status, BadPayload, "message {i}: invalid HELLO");
                bad_payloads += 1;
            } else {
                assert_eq!(r.status, BadState, "message {i}: op {op:#x}");
                bad_states += 1;
            }
        }
    }
    // The rule was exercised: many messages passed steps 1-9 before a session.
    assert!(passed_step_9 > 5_000, "only {passed_step_9} passed step 9");
    assert!(bad_states > 1_000, "only {bad_states} BAD_STATE");
    assert!(bad_payloads > 100, "only {bad_payloads} invalid HELLOs");
}

// ---------------------------------------------------------------------------
// Each request of E1-E8: truncations and single-bit flips
// ---------------------------------------------------------------------------

/// A fresh rig that has been sent E1..E(k-1), so that request `k` is sent in
/// the right state.
fn rig_before(k: usize) -> Rig {
    let mut rig = Rig::with(config_small());
    for n in 1..k {
        let r = rig.send(&e_request(n));
        assert!(r.is_ok(), "E{n} while setting up for E{k}");
    }
    assert_eq!(rig.m.last_request_id(), u64::try_from(k - 1).unwrap());
    rig
}

fn expect_early_rejection(
    rig: &mut Rig,
    m: &[u8],
    k: usize,
    status: StatusCode,
    reason: Option<u8>,
    what: &str,
) {
    let r = rig.send(m);
    assert_eq!(r.status, status, "E{k}: {what}: {r:?}");
    if let Some(reason) = reason {
        assert_eq!(r.reason(), reason, "E{k}: {what}");
    }
    assert!(!r.heartbeat, "E{k}: {what}");
    assert_eq!(
        rig.m.last_request_id(),
        u64::try_from(k - 1).unwrap(),
        "E{k}: {what}: nothing consumed"
    );
    assert_eq!(r.session(), ZERO16, "E{k}: {what}");
}

#[test]
fn every_truncation_of_each_request_is_bad_message() {
    for k in 1..=8usize {
        let req = e_request(k);
        for len in 0..req.len() {
            let mut rig = rig_before(k);
            let reason = if len < 30 {
                BM_TOO_SHORT
            } else {
                BM_LENGTH_MISMATCH
            };
            expect_early_rejection(
                &mut rig,
                &req[..len],
                k,
                StatusCode::BadMessage,
                Some(reason),
                &format!("truncated to {len} bytes"),
            );
        }
    }
}

#[test]
fn every_extension_of_each_request_is_bad_message() {
    for k in 1..=8usize {
        let req = e_request(k);
        for extra in [1usize, 2, 30, 100] {
            let mut m = req.clone();
            m.resize(m.len() + extra, 0);
            let mut rig = rig_before(k);
            let reason = if m.len() > 256 {
                BM_TOO_LONG
            } else {
                BM_LENGTH_MISMATCH
            };
            expect_early_rejection(
                &mut rig,
                &m,
                k,
                StatusCode::BadMessage,
                Some(reason),
                &format!("extended by {extra} bytes"),
            );
        }
    }
}

fn flip_each_bit(
    range: std::ops::Range<usize>,
    status: StatusCode,
    reason: Option<u8>,
    what: &str,
) {
    for k in 1..=8usize {
        let req = e_request(k);
        for byte in range.clone() {
            for bit in 0..8 {
                let mut m = req.clone();
                m[byte] ^= 1 << bit;
                let mut rig = rig_before(k);
                expect_early_rejection(
                    &mut rig,
                    &m,
                    k,
                    status,
                    reason,
                    &format!("{what}: byte {byte} bit {bit}"),
                );
            }
        }
    }
}

#[test]
fn a_bit_flip_in_the_version_byte_is_bad_version() {
    flip_each_bit(0..1, StatusCode::BadVersion, None, "version");
}

#[test]
fn a_bit_flip_in_the_flags_is_bad_flags() {
    flip_each_bit(2..4, StatusCode::BadFlags, None, "flags");
}

#[test]
fn a_bit_flip_in_the_session_is_bad_session() {
    // From E2 on the header carries S; for E1 (HELLO) it is zero, and any
    // non-zero header session before HELLO is BAD_SESSION as well (§21).
    flip_each_bit(4..20, StatusCode::BadSession, None, "session");
}

#[test]
fn a_bit_flip_in_payload_len_is_length_mismatch() {
    flip_each_bit(
        28..30,
        StatusCode::BadMessage,
        Some(BM_LENGTH_MISMATCH),
        "payload_len",
    );
}

#[test]
fn a_bit_flip_in_the_request_id_is_either_accepted_or_bad_request_id() {
    // Flipping a bit of the request ID gives another ID: greater than the
    // last consumed one (accepted as a fresh ID, then rejected or accepted
    // on its merits) or not greater (BAD_REQUEST_ID).
    for k in 2..=8usize {
        let req = e_request(k);
        for bit in 0..64usize {
            let mut m = req.clone();
            m[20 + bit / 8] ^= 1 << (bit % 8);
            let mut rig = rig_before(k);
            let new_id = u64::from_le_bytes(m[20..28].try_into().unwrap());
            let last = u64::try_from(k - 1).unwrap();
            let r = rig.send(&m);
            if new_id > last {
                assert!(r.heartbeat, "E{k} bit {bit}: fresh ID passes step 9");
                assert_eq!(rig.m.last_request_id(), new_id);
            } else {
                assert_eq!(r.status, StatusCode::BadRequestId, "E{k} bit {bit}");
                assert!(!r.heartbeat);
                assert_eq!(rig.m.last_request_id(), last);
            }
        }
    }
}
