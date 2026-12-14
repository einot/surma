//! Ruleset validation over IPC: every vector of `testdata/ruleset/vectors.txt`
//! is fed through `SYNC_BEGIN`, `SYNC_SET`, `SYNC_ELEMENT`, `SYNC_RULE` and
//! `SYNC_COMMIT`, and must be rejected with the §17 number of the vector's
//! `decode` code, or committed with the vector's digest. Spec §19 ("Order of
//! checks", "Validation"), §20 (validation, shared test vectors) and §17 (the
//! REJECTED reason numbers); ADR 0001 assumptions 20 and 21.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::*;
use surma_ipc::ruleset::{DEFAULT_LIMITS, Limits};
use surma_ipc::{State, StatusCode};

#[derive(Default)]
struct Tally {
    exercised: usize,
    committed_ok: usize,
    committed_refused: usize,
    failures: Vec<String>,
}

fn check_rejected(v: &Vector, rig: &Rig, r: &Reply, stage: &str, tally: &mut Tally) {
    if v.decode == "ok" {
        tally.failures.push(format!(
            "{}: decode is ok but {stage} was answered {:?} (reason {})",
            v.name,
            r.status,
            r.reason()
        ));
        return;
    }
    let want = rejection_number_of(&v.decode);
    if r.status != StatusCode::Rejected || r.reason() != want {
        tally.failures.push(format!(
            "{}: {stage}: got status {:?} reason {}, want REJECTED {want} ({})",
            v.name,
            r.status,
            r.reason(),
            v.decode
        ));
    }
    if rig.m.state() != State::Idle {
        tally
            .failures
            .push(format!("{}: {stage}: state is not Idle", v.name));
    }
}

fn run_vector(v: &Vector, tally: &mut Tally) {
    let b = &v.ruleset;
    // Vectors that cannot be fed record by record.
    if b.len() < 46 || v.decode == "bad_length" || v.decode == "truncated" {
        return;
    }
    let mut cfg = config();
    let host: [u8; 16] = b[10..26].try_into().unwrap();
    if host != [0u8; 16] {
        cfg.host_id = host;
    }
    let mut rig = Rig::with(cfg);
    rig.ok_hello();

    let r = rig.begin(&b[..46]);
    if !r.is_ok() {
        tally.exercised += 1;
        check_rejected(v, &rig, &r, "SYNC_BEGIN", tally);
        return;
    }
    let (ns, ne, nr) = counts(b);
    if b.len() != 46 + 35 * ns + 20 * ne + 122 * nr {
        return; // trailing bytes: not representable as records
    }
    tally.exercised += 1;

    let recs = records(b);
    for (op, stage, list) in [
        (OP_SYNC_SET, "SYNC_SET", &recs.sets),
        (OP_SYNC_ELEMENT, "SYNC_ELEMENT", &recs.elements),
        (OP_SYNC_RULE, "SYNC_RULE", &recs.rules),
    ] {
        for rec in list {
            let r = rig.op(op, rec);
            if !r.is_ok() {
                check_rejected(v, &rig, &r, stage, tally);
                return;
            }
        }
    }
    if v.decode != "ok" {
        tally.failures.push(format!(
            "{}: every record was accepted but decode says {}",
            v.name, v.decode
        ));
        return;
    }
    if v.signature.len() != 64 {
        return;
    }

    let r = rig.commit(&v.signature);
    let id = r.request_id();
    match v.verify.as_str() {
        "ok" => {
            tally.committed_ok += 1;
            let mut want_body = b[26..34].to_vec(); // generation, from the header
            want_body.extend_from_slice(&v.digest);
            if r.status != StatusCode::Ok {
                tally.failures.push(format!(
                    "{}: commit answered {:?} reason {}",
                    v.name,
                    r.status,
                    r.reason()
                ));
            } else if r.body() != want_body.as_slice() || r.payload_len() != 44 {
                tally.failures.push(format!(
                    "{}: CommitResult {} want {}",
                    v.name,
                    hx(r.body()),
                    hx(&want_body)
                ));
            } else if r.op() != 0x94 || r.request_id() != id || r.session() != SESSION {
                tally
                    .failures
                    .push(format!("{}: commit response header", v.name));
            }
            let c = rig.committed_snap();
            if c.as_ref().map(|s| s.digest) != Some(v.digest) {
                tally
                    .failures
                    .push(format!("{}: committed() digest", v.name));
            }
            if rig.m.state() != State::Idle {
                tally
                    .failures
                    .push(format!("{}: state after commit", v.name));
            }
        }
        "unknown_key" | "bad_signature" => {
            tally.committed_refused += 1;
            let want = rejection_number_of(&v.verify);
            if r.status != StatusCode::Rejected || r.reason() != want {
                tally.failures.push(format!(
                    "{}: commit got {:?} reason {}, want REJECTED {want}",
                    v.name,
                    r.status,
                    r.reason()
                ));
            }
            if rig.m.state() != State::Idle
                || !rig.b.commits.is_empty()
                || rig.m.committed().is_some()
            {
                tally
                    .failures
                    .push(format!("{}: state after refused commit", v.name));
            }
        }
        other => tally
            .failures
            .push(format!("{}: unexpected verify value {other}", v.name)),
    }
}

#[test]
fn every_vector_behaves_over_ipc_as_the_decode_and_verify_lines_say() {
    let mut tally = Tally::default();
    for v in &file().vectors {
        run_vector(v, &mut tally);
    }
    assert!(tally.failures.is_empty(), "{}", tally.failures.join("\n"));
    assert!(
        tally.exercised >= 55,
        "only {} vectors exercised",
        tally.exercised
    );
    assert!(tally.committed_ok >= 6, "{} commits", tally.committed_ok);
    assert!(
        tally.committed_refused >= 3,
        "{} refused commits",
        tally.committed_refused
    );
}

// ---------------------------------------------------------------------------
// IPC-only header checks (§19 Order of checks)
// ---------------------------------------------------------------------------

#[test]
fn host_id_different_from_the_bootstrap_value_is_bad_host_id_at_sync_begin() {
    let mut cfg = config();
    cfg.host_id = [0x55; 16];
    let mut rig = Rig::idle_with(cfg);
    let r = rig.begin(min_hdr());
    let id = r.request_id();
    r.expect_rejected(OP_SYNC_BEGIN, id, REJ_BAD_HOST_ID);
    assert_eq!(rig.m.state(), State::Idle);

    // One differing byte is enough, at any position.
    for i in 0..16 {
        let mut cfg = config();
        cfg.host_id[i] ^= 0x01;
        let mut rig = Rig::idle_with(cfg);
        let r = rig.begin(min_hdr());
        assert_eq!(r.status, StatusCode::Rejected, "byte {i}");
        assert_eq!(r.reason(), REJ_BAD_HOST_ID, "byte {i}");
    }
}

#[test]
fn limits_of_zero_reject_the_header_with_limit_exceeded() {
    let mut cfg = config();
    cfg.limits = Limits {
        max_sets: 0,
        max_set_elements: 0,
        max_rules: 0,
        max_icmp_types: 0,
    };
    let mut rig = Rig::idle_with(cfg);
    let r = rig.begin(min_hdr());
    let id = r.request_id();
    r.expect_rejected(OP_SYNC_BEGIN, id, REJ_LIMIT_EXCEEDED);
    assert_eq!(rig.m.state(), State::Idle);
}

#[test]
fn each_limit_is_enforced_separately_and_minimal_fits_exactly() {
    for (s, e, r) in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] {
        let mut cfg = config();
        cfg.limits = Limits {
            max_sets: s,
            max_set_elements: e,
            max_rules: r,
            max_icmp_types: 0,
        };
        let mut rig = Rig::idle_with(cfg);
        let reply = rig.begin(min_hdr());
        assert_eq!(reply.status, StatusCode::Rejected, "limits {s}/{e}/{r}");
        assert_eq!(reply.reason(), REJ_LIMIT_EXCEEDED, "limits {s}/{e}/{r}");
    }
    let mut cfg = config();
    cfg.limits = Limits {
        max_sets: 1,
        max_set_elements: 1,
        max_rules: 1,
        max_icmp_types: 0,
    };
    let mut rig = Rig::idle_with(cfg);
    let r = rig.full(min_bytes(), min_sig());
    assert_eq!(r.status, StatusCode::Ok, "{r:?}");
}

#[test]
fn the_default_limits_are_the_ones_of_the_spec() {
    // §20 Limits: MAX_SETS 1024, MAX_SET_ELEMENTS 16384, MAX_RULES 4096,
    // MAX_ICMP_TYPES 4096.
    assert_eq!(DEFAULT_LIMITS.max_sets, 1024);
    assert_eq!(DEFAULT_LIMITS.max_set_elements, 16384);
    assert_eq!(DEFAULT_LIMITS.max_rules, 4096);
    assert_eq!(DEFAULT_LIMITS.max_icmp_types, 4096);
}

/// An ICMP ACCEPT record (§20): `minimal`'s rule with index `i`, protocol ICMP,
/// both matches ANY, both port ranges 0..=65535 and `first_byte` as the first
/// byte of the type bitmap (types 0 to 7).
fn icmp_rule(i: u32, first_byte: u8) -> Vec<u8> {
    let mut r = min_rule().to_vec();
    r[0..4].copy_from_slice(&i.to_le_bytes());
    r[39] = 1; // ICMP
    r[40..82].fill(0); // src and dst: ANY
    r[82..86].copy_from_slice(&[0, 0, 0xff, 0xff]);
    r[86..90].copy_from_slice(&[0, 0, 0xff, 0xff]);
    r[90..122].fill(0);
    r[90] = first_byte;
    r
}

#[test]
fn the_icmp_type_limit_rejects_the_sync_rule_whose_record_passes_it() {
    // §19 Validation: the header does not announce the ICMP type count, so the
    // ruleset is rejected at the SYNC_RULE whose record passes the limit.
    // Lists of 3, 2 and 2 types (0x0e, 0x03, 0x03) sum to 3, 5 and 7.
    let rules = [icmp_rule(0, 0x0e), icmp_rule(1, 0x03), icmp_rule(2, 0x03)];
    let mut hdr = min_hdr().to_vec();
    hdr[42..46].copy_from_slice(&3u32.to_le_bytes());
    let limits = |n| Limits {
        max_sets: 8,
        max_set_elements: 16,
        max_rules: 8,
        max_icmp_types: n,
    };

    // Limit 5: the third record is the first to pass it.
    let mut cfg = config();
    cfg.limits = limits(5);
    let mut rig = Rig::idle_with(cfg);
    assert!(rig.begin(&hdr).is_ok());
    assert!(rig.op(OP_SYNC_SET, &min_set().to_vec()).is_ok());
    assert!(rig.op(OP_SYNC_ELEMENT, &min_elem().to_vec()).is_ok());
    assert!(rig.op(OP_SYNC_RULE, &rules[0]).is_ok());
    assert!(rig.op(OP_SYNC_RULE, &rules[1]).is_ok(), "5 of 5 is allowed");
    let r = rig.op(OP_SYNC_RULE, &rules[2]);
    let id = rig.id;
    r.expect_rejected(OP_SYNC_RULE, id, REJ_LIMIT_EXCEEDED);
    assert!(r.heartbeat);
    // The staged ruleset is discarded, as for any rejected record.
    assert_eq!(rig.m.state(), State::Idle);
    assert_eq!(rig.m.last_request_id(), id);
    assert!(rig.b.commits.is_empty());
    assert!(rig.m.committed().is_none());
    // Nothing of it is left: a new SYNC_BEGIN is accepted.
    assert!(rig.begin(&hdr).is_ok());
    assert_eq!(rig.m.state(), State::Staging);

    // Limit 7: the same records are all accepted.
    let mut cfg = config();
    cfg.limits = limits(7);
    let mut rig = Rig::idle_with(cfg);
    assert!(rig.begin(&hdr).is_ok());
    assert!(rig.op(OP_SYNC_SET, &min_set().to_vec()).is_ok());
    assert!(rig.op(OP_SYNC_ELEMENT, &min_elem().to_vec()).is_ok());
    for (i, rule) in rules.iter().enumerate() {
        let r = rig.op(OP_SYNC_RULE, rule);
        assert!(r.is_ok(), "record {i}: {r:?}");
    }
}

#[test]
fn an_empty_key_list_is_unknown_key_at_commit() {
    let mut cfg = config();
    cfg.keys = Vec::new();
    let mut rig = Rig::idle_with(cfg);
    assert!(rig.stage_records(min_bytes()).is_ok());
    let r = rig.commit(min_sig());
    let id = r.request_id();
    r.expect_rejected(OP_SYNC_COMMIT, id, REJ_UNKNOWN_KEY);
    assert_eq!(rig.m.state(), State::Idle);
    assert!(rig.b.commits.is_empty());
    assert!(rig.m.committed().is_none());
}

#[test]
fn a_key_id_that_was_not_read_is_unknown_key() {
    let mut cfg = config();
    let (_, k) = cfg.keys.remove(0);
    cfg.keys.push((2, k));
    let mut rig = Rig::idle_with(cfg);
    let r = rig.full(min_bytes(), min_sig());
    assert_eq!(r.status, StatusCode::Rejected);
    assert_eq!(r.reason(), REJ_UNKNOWN_KEY);
}

#[test]
fn a_signature_of_another_ruleset_or_all_zero_is_bad_signature() {
    // The signature of `audit_mode` does not verify for `minimal`.
    let other = &vector("audit_mode").signature;
    let mut rig = Rig::idle();
    let r = rig.full(min_bytes(), other);
    assert_eq!(r.status, StatusCode::Rejected);
    assert_eq!(r.reason(), REJ_BAD_SIGNATURE);
    assert!(rig.b.commits.is_empty());

    let mut rig = Rig::idle();
    let r = rig.full(min_bytes(), &[0u8; 64]);
    assert_eq!(r.status, StatusCode::Rejected);
    assert_eq!(r.reason(), REJ_BAD_SIGNATURE);
    assert_eq!(rig.m.state(), State::Idle);

    // Every single-bit flip of the signature is refused (spot check on all
    // 512 positions would be slow in a debug build: sample every 37th).
    for bit in (0..512).step_by(37) {
        let mut sig = min_sig().to_vec();
        sig[bit / 8] ^= 1 << (bit % 8);
        let mut rig = Rig::idle();
        let r = rig.full(min_bytes(), &sig);
        assert_eq!(r.status, StatusCode::Rejected, "bit {bit}");
        assert_eq!(r.reason(), REJ_BAD_SIGNATURE, "bit {bit}");
    }
}

#[test]
fn a_tampered_record_makes_the_digest_and_so_the_signature_fail() {
    let mut bytes = min_bytes().to_vec();
    // Change dst_ports last from 22 to 23 (still a valid rule).
    let n = bytes.len();
    let pos = n - 32 - 2;
    assert_eq!(bytes[pos], 22);
    bytes[pos] = 23;
    let mut rig = Rig::idle();
    let r = rig.full(&bytes, min_sig());
    assert_eq!(r.status, StatusCode::Rejected);
    assert_eq!(r.reason(), REJ_BAD_SIGNATURE);
}

#[test]
fn the_commit_result_carries_the_generation_and_digest_of_the_ruleset() {
    let mut rig = Rig::idle();
    let v = vector("reference");
    let r = rig.full(&v.ruleset, &v.signature);
    assert_eq!(r.status, StatusCode::Ok);
    assert_eq!(r.payload_len(), 44);
    assert_eq!(r.raw.len(), 74);
    assert_eq!(&r.body()[..8], &42u64.to_le_bytes());
    assert_eq!(hx(&r.body()[8..]), hx(&v.digest));
    assert_eq!(rig.b.commits.len(), 1);
    assert_eq!(rig.b.commits[0], snap_of_vector(v));
}

// ---------------------------------------------------------------------------
// SYNC_BEGIN check order (§19 "Order of checks": the §20 header checks, then
// host ID equality, then the generation rule; ADR 0001 assumption 21)
// ---------------------------------------------------------------------------

// REJECTED numbers of §17 that `common` does not name.
const REJ_UNSUPPORTED_FORMAT: u8 = 2;
const REJ_UNKNOWN_FEATURE: u8 = 3;
const REJ_BAD_MODE: u8 = 6;

/// `minimal`'s SYNC_BEGIN payload, changed by `edit`. Header offsets (§19):
/// format_version 0..2, required_features 2..10, host_id 10..26, generation
/// 26..34, enforcement_mode 34, signing_key_id 35, n_sets 36..38, n_elements
/// 38..42, n_rules 42..46.
fn header_edited(edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
    let mut h = min_hdr().to_vec();
    edit(h.as_mut_slice());
    h
}

/// Changes byte `i` of the host ID, so that it differs from the bootstrap one.
fn flip_host_byte(h: &mut [u8], i: usize) {
    h[10 + i] ^= 0x01;
}

fn set_generation(h: &mut [u8], generation: u64) {
    h[26..34].copy_from_slice(&generation.to_le_bytes());
}

/// `minimal`'s header with a wrong host ID, and then `edit`.
fn wrong_host_and(edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
    header_edited(|h| {
        flip_host_byte(h, 5);
        edit(h);
    })
}

/// Sends SYNC_BEGIN with `header` and asserts the exact REJECTED response,
/// the IDLE state, that the request ID was consumed, that the heartbeat timer
/// restarts (the rig is in a session), and that no commit was made since the
/// rig's log was last cleared.
fn begin_rejected(rig: &mut Rig, header: &[u8], number: u8, label: &str) {
    let r = rig.begin(header);
    let id = rig.id;
    assert_eq!(r.status, StatusCode::Rejected, "{label}: status");
    assert_eq!(r.reason(), number, "{label}: reason");
    r.expect_rejected(OP_SYNC_BEGIN, id, number);
    assert!(r.heartbeat, "{label}: heartbeat");
    assert_eq!(rig.m.state(), State::Idle, "{label}: state");
    assert_eq!(rig.m.last_request_id(), id, "{label}: request ID consumed");
    assert!(rig.b.commits.is_empty(), "{label}: commits");
}

#[test]
fn wrong_host_id_with_a_refused_generation_is_bad_host_id_not_bad_generation() {
    // (a) `minimal` (generation 42) is committed here: 42 and 41 are refused
    // by condition 1 of the generation rule, whatever the table.
    for byte in [0, 7, 15] {
        let mut rig = Rig::with_minimal_committed();
        rig.b.clear_log();
        for g in [42u64, 41] {
            // Control: with the right host ID the refusal is bad_generation.
            let right = header_edited(|h| set_generation(h, g));
            let label = format!("committed 42, generation {g}, right host ID");
            begin_rejected(&mut rig, &right, REJ_BAD_GENERATION, &label);

            let wrong = header_edited(|h| {
                flip_host_byte(h, byte);
                set_generation(h, g);
            });
            let label = format!("committed 42, generation {g}, host byte {byte} changed");
            begin_rejected(&mut rig, &wrong, REJ_BAD_HOST_ID, &label);
        }
        assert_eq!(
            rig.committed_snap(),
            Some(snap_of_vector(vector("minimal")))
        );
    }

    // (b) Nothing committed, the table present with the current schema and
    // marker generation 50: generation 42 is refused by case c.
    let mut rig = Rig::idle();
    rig.b.set_present(50, e7_digest());
    begin_rejected(&mut rig, min_hdr(), REJ_BAD_GENERATION, "control");
    let wrong = wrong_host_and(|h| set_generation(h, 42));
    begin_rejected(&mut rig, &wrong, REJ_BAD_HOST_ID, "marker 50");
    assert!(rig.m.committed().is_none());
}

#[test]
fn wrong_host_id_with_a_section_20_header_failure_is_the_section_20_code() {
    let cases = [
        (
            "format_version 2",
            wrong_host_and(|h| h[0..2].copy_from_slice(&2u16.to_le_bytes())),
            REJ_UNSUPPORTED_FORMAT,
        ),
        (
            "required feature bit 0",
            wrong_host_and(|h| h[2] |= 0x01),
            REJ_UNKNOWN_FEATURE,
        ),
        (
            "generation 0",
            wrong_host_and(|h| set_generation(h, 0)),
            REJ_BAD_GENERATION,
        ),
        (
            "enforcement_mode 0",
            wrong_host_and(|h| h[34] = 0),
            REJ_BAD_MODE,
        ),
        (
            "enforcement_mode 3",
            wrong_host_and(|h| h[34] = 3),
            REJ_BAD_MODE,
        ),
        (
            "n_rules 4097",
            wrong_host_and(|h| h[42..46].copy_from_slice(&4097u32.to_le_bytes())),
            REJ_LIMIT_EXCEEDED,
        ),
        (
            "n_sets 1025",
            wrong_host_and(|h| h[36..38].copy_from_slice(&1025u16.to_le_bytes())),
            REJ_LIMIT_EXCEEDED,
        ),
    ];
    for (label, header, number) in &cases {
        let mut rig = Rig::idle();
        begin_rejected(&mut rig, header, *number, label);
        assert!(rig.m.committed().is_none(), "{label}");
    }
}

#[test]
fn a_section_20_failure_with_a_refused_generation_is_the_section_20_code() {
    let mut rig = Rig::with_minimal_committed();
    rig.b.clear_log();

    // Generation 42 is refused by condition 1; the mode is checked first.
    let control = header_edited(|h| set_generation(h, 42));
    begin_rejected(&mut rig, &control, REJ_BAD_GENERATION, "control 42");
    let mode_0 = header_edited(|h| h[34] = 0);
    begin_rejected(&mut rig, &mode_0, REJ_BAD_MODE, "mode 0, gen 42");

    // Generation 41 likewise; the limits are checked first.
    let control = header_edited(|h| set_generation(h, 41));
    begin_rejected(&mut rig, &control, REJ_BAD_GENERATION, "control 41");
    let rules = header_edited(|h| {
        set_generation(h, 41);
        h[42..46].copy_from_slice(&4097u32.to_le_bytes());
    });
    begin_rejected(&mut rig, &rules, REJ_LIMIT_EXCEEDED, "rules 4097, gen 41");

    assert_eq!(
        rig.committed_snap(),
        Some(snap_of_vector(vector("minimal")))
    );
}
